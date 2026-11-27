#[cfg(test)]
pub(super) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use brokk_bifrost_test_macros::hardwon;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::AnalyzerStore;

    include!("rust_forwarded_surface_tests.rs");
    include!("rust_interface_digest_tests.rs");
    include!("rust_symbolic_reference_census_tests.rs");
    include!("rust_summary_equality_tests.rs");
    include!("rust_cancelled_inventory_tests.rs");

    #[test]
    #[hardwon("#12913: Rust duplicated topology gap documents into the generic summary table")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of summary publication"
    )]
    fn rust_gap_publication_uses_only_dedicated_rows() {
        for (source, complete, expected_kinds) in [
            ("pub fn clean() {}", true, &[][..]),
            (
                "pub use missing::Item;",
                false,
                &["unresolved_reexport"][..],
            ),
            (
                "unknown_macro!(); #[cfg(unknown_option)] pub mod gated;",
                false,
                &["open_export_inventory", "unknown_activation"][..],
            ),
        ] {
            let fixture = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname='gap_rows'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("src/lib.rs", source)
                .file("src/gated.rs", "pub struct Gated;")
                .build();
            let workspace = workspace_with_impl_row_oracle(&fixture);
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            let generic: i64 = conn
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summary_gaps g
                 JOIN resolution_unit_summaries s USING(summary_id) WHERE s.lang='rust'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(generic, 0, "{source}");
            let rows: Vec<(bool, Option<String>)> = conn
                .prepare(
                    "SELECT s.complete, g.gap_kind FROM resolution_unit_summaries s
                 JOIN resolution_unit_summary_versions v USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 LEFT JOIN rust_resolution_unit_summary_gaps g USING(summary_id)
                 WHERE s.lang='rust' AND v.valid_until IS NULL AND c.target_kind='lib'
                 ORDER BY g.gap_kind",
                )
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(!rows.is_empty());
            assert!(
                rows.iter().all(|row| row.0 == complete),
                "{source}: {rows:?}"
            );
            if source == "pub use missing::Item;" {
                let unresolved: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM resolution_unit_summary_imports i
                     JOIN resolution_unit_summary_versions v USING(summary_id)
                     WHERE v.valid_until IS NULL AND i.state='unresolved'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(unresolved > 0);
            }
            for kind in expected_kinds {
                assert!(
                    rows.iter().any(|row| row.1.as_deref() == Some(kind)),
                    "{source}: {rows:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#14219: an absorbed detached summary remained selected alongside its Cargo unit")]
    fn absorbed_detached_summary_is_not_selected() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn root() {}\n")
            .file(
                "src/extra.rs",
                "pub fn extra() {}\npub fn caller() { extra(); }\n",
            )
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let selected = |workspace: &WorkspaceAnalyzer| {
            let store = workspace.store().unwrap();
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn)
                .unwrap();
            conn.execute("INSERT OR REPLACE INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
            brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            conn.prepare("SELECT topology.target_kind, topology.crate_name FROM selected_rust_unit_summaries selected JOIN rust_crate_topologies topology USING(topology_id) ORDER BY 1,2").unwrap()
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).unwrap()
                .collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let before = selected(&workspace);
        assert!(
            before.iter().any(|(kind, _)| kind == "detached"),
            "{before:?}"
        );
        let root = fixture.file("src/lib.rs");
        root.write("pub mod extra;\npub fn root() {}\n").unwrap();
        let workspace = workspace.update(&BTreeSet::from([root]));
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        let file = fixture.file("src/extra.rs");
        let source = "pub fn extra() {}\npub fn caller() { extra(); }\n";
        let start = source.rfind("extra()").unwrap();
        let replies = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + 5),
            }],
            file,
            std::sync::Arc::<str>::from(source),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let definitions: Vec<_> = replies[0]
            .0
            .definitions
            .iter()
            .map(|definition| definition.fq_name().to_string())
            .collect();
        let after = selected(&workspace);
        assert_eq!(after, vec![("lib".into(), "app".into())]);
        assert_eq!(definitions, vec!["app.extra.extra"]);
    }

    #[test]
    #[hardwon(
        "#14321: detached-root recovery restaged a carried detached key in temp.rust_discovery_features"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn retained_detached_root_recovers_missing_or_stale_summary_without_restaging_collision() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };

        let manifest = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n";
        let keep_src = "pub fn kept() {}\npub fn keep_caller() { kept(); }\n";
        let missing_src = "pub fn missing_fn() {}\npub fn missing_caller() { missing_fn(); }\n";
        let stale_src = "pub fn stale_fn() {}\npub fn stale_caller() { stale_fn(); }\n";
        let absorb_src = "pub fn absorbed_fn() {}\npub fn absorbed_caller() { absorbed_fn(); }\n";
        let updated_lib = "pub mod absorb_missing;\npub fn root() { let _ = 1; }\n";

        let fixture = InlineTestProject::new()
            .file("Cargo.toml", manifest)
            .file("src/lib.rs", "pub fn root() {}\n")
            .file("src/keep.rs", keep_src)
            .file("src/parent.rs", "mod shared_recover;")
            .file("src/shared_recover.rs", "pub struct Shared;")
            .file("src/recover_missing.rs", missing_src)
            .file("src/recover_stale.rs", stale_src)
            .file("src/absorb_missing.rs", absorb_src)
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            fixture.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();

        #[derive(Debug, PartialEq, Eq)]
        struct SelectedUnitRow {
            target_kind: String,
            crate_name: String,
            unit_key: Vec<u8>,
            output_digest: Vec<u8>,
            interface_digest: Vec<u8>,
        }

        #[derive(Debug, PartialEq, Eq)]
        struct FeatureRow {
            unit_key: Vec<u8>,
            projection_digest: Vec<u8>,
            complete: i64,
            manifest_path: String,
            configuration_directory: String,
        }

        let inspect = |workspace: &WorkspaceAnalyzer| -> (Vec<SelectedUnitRow>, Vec<FeatureRow>) {
            let store = workspace.store().unwrap();
            let snapshots = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap();
            let conn = store.read_conn_for_workspace(&snapshots).unwrap();
            brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            let units = conn
                .prepare(
                    "SELECT topology.target_kind, topology.crate_name,
                            summary.unit_key, summary.output_digest, summary.interface_digest
                     FROM selected_rust_unit_summaries selected
                     JOIN rust_crate_topologies topology USING(topology_id)
                     JOIN resolution_unit_summaries summary USING(summary_id)
                     ORDER BY topology.target_kind, topology.crate_name",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok(SelectedUnitRow {
                        target_kind: row.get(0)?,
                        crate_name: row.get(1)?,
                        unit_key: row.get(2)?,
                        output_digest: row.get(3)?,
                        interface_digest: row.get(4)?,
                    })
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let rust_snapshot = &snapshots["rust"];
            let features = conn
                .prepare(
                    "SELECT unit_key, projection_digest, complete, manifest_path, configuration_directory
                     FROM rust_feature_projections
                     WHERE workspace_id = ?1 AND generation = ?2
                       AND input_digest = (
                         SELECT input_digest FROM rust_feature_discoveries
                         WHERE workspace_id = ?1 AND generation = ?2 AND publication_revision = ?3
                       )
                     ORDER BY unit_key",
                )
                .unwrap()
                .query_map(
                    rusqlite::params![
                        rust_snapshot.workspace_id.as_str(),
                        rust_snapshot.generation.0,
                        rust_snapshot.revision,
                    ],
                    |row| {
                        Ok(FeatureRow {
                            unit_key: row.get(0)?,
                            projection_digest: row.get(1)?,
                            complete: row.get(2)?,
                            manifest_path: row.get(3)?,
                            configuration_directory: row.get(4)?,
                        })
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (units, features)
        };

        let (before_units, before_features) = inspect(&workspace);
        assert_eq!(before_units.len(), 7, "{before_units:?}");
        assert_eq!(before_features.len(), 7, "{before_features:?}");

        // Reopen on the same persisted store while R1 is current so the
        // in-memory frontier cache starts cold (matching a process restart,
        // upgrade, or memory eviction) without triggering a full reconcile.
        drop(workspace);
        let workspace = WorkspaceAnalyzer::build_persisted(
            fixture.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();

        // Interrupt summary publication for two detached roots (one that stays
        // detached and one that Cargo will absorb) and age one detached root's
        // summary derivation identity to simulate a summary-only lever upgrade,
        // while leaving `rust_crate_versions` and `rust_crate_reconciliations`
        // intact so the next scoped update carries the detached roots.
        let (shared_key, shared_summary_id) = {
            let store = workspace.store().unwrap();
            let database = store.db_path.clone().expect("persistent fixture store");
            let conn = rusqlite::Connection::open(&database).unwrap();
            conn.pragma_update(None, "foreign_keys", true).unwrap();
            // #13974: the detached parent also places the file whose own
            // detached receipt we withdraw. It must not absorb that root.
            let parent_places_child: bool = conn
                .query_row(
                    "SELECT EXISTS (
                       SELECT 1 FROM rust_crate_versions v
                       JOIN rust_crate_topologies t USING(topology_id)
                       JOIN rust_crate_container_sources source USING(topology_id)
                       WHERE v.valid_until IS NULL AND t.target_kind='detached'
                         AND t.crate_name='src/parent.rs'
                         AND source.rel_path='src/shared_recover.rs'
                     )",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(parent_places_child);
            let lookup = |crate_name: &str| -> (Vec<u8>, i64) {
                conn.query_row(
                    "SELECT v.unit_key, v.summary_id
                     FROM resolution_unit_summary_versions v
                     JOIN rust_resolution_unit_summary_versions rv
                       ON rv.workspace_id = v.workspace_id
                      AND rv.lang = v.lang
                      AND rv.generation = v.generation
                      AND rv.unit_key = v.unit_key
                      AND rv.valid_from = v.valid_from
                      AND rv.summary_id = v.summary_id
                     JOIN rust_crate_topologies t USING(topology_id)
                     WHERE v.lang = 'rust' AND v.valid_until IS NULL
                       AND t.target_kind = 'detached' AND t.crate_name = ?1",
                    [crate_name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap()
            };
            let (shared_key, shared_summary_id) = lookup("src/shared_recover.rs");
            assert_eq!(
                conn.execute(
                    "DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key = ?1",
                    [shared_key.as_slice()],
                )
                .unwrap(),
                1
            );
            let (missing_key, missing_summary_id) = lookup("src/recover_missing.rs");
            let (stale_key, stale_summary_id) = lookup("src/recover_stale.rs");
            let (absorb_key, absorb_summary_id) = lookup("src/absorb_missing.rs");

            // Simulate an interrupted summary + frontier publication for
            // `src/recover_missing.rs`: version withdrawn, summary left
            // incomplete, and frontier absent.
            assert_eq!(
                conn.execute(
                    "DELETE FROM resolution_unit_summary_versions WHERE unit_key = ?1",
                    [missing_key.as_slice()],
                )
                .unwrap(),
                1
            );
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_unit_summaries
                     SET publication_state = 'building', output_digest = NULL
                     WHERE summary_id = ?1",
                    [missing_summary_id],
                )
                .unwrap(),
                1
            );
            conn.execute(
                "DELETE FROM rust_content_frontiers WHERE consumer_unit = ?1",
                [missing_key.as_slice()],
            )
            .unwrap();

            // Simulate a summary-only lever upgrade with an evicted frontier
            // for `src/recover_stale.rs`: older derivation_identity,
            // summary_digest, and lookup_digest, and no retained frontier.
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_unit_summaries
                     SET derivation_identity = ?1, lookup_digest = ?2, summary_digest = ?3
                     WHERE summary_id = ?4",
                    rusqlite::params![
                        brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token().as_slice(),
                        [0xAA_u8; 32].as_slice(),
                        [0xBB_u8; 32].as_slice(),
                        stale_summary_id,
                    ],
                )
                .unwrap(),
                1
            );
            conn.execute(
                "DELETE FROM rust_content_frontiers WHERE consumer_unit = ?1",
                [stale_key.as_slice()],
            )
            .unwrap();

            // Simulate an interrupted summary + frontier publication for
            // `src/absorb_missing.rs`, which Cargo `app` also absorbs in the
            // same incremental update.
            assert_eq!(
                conn.execute(
                    "DELETE FROM resolution_unit_summary_versions WHERE unit_key = ?1",
                    [absorb_key.as_slice()],
                )
                .unwrap(),
                1
            );
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_unit_summaries
                     SET publication_state = 'building', output_digest = NULL
                     WHERE summary_id = ?1",
                    [absorb_summary_id],
                )
                .unwrap(),
                1
            );
            conn.execute(
                "DELETE FROM rust_content_frontiers WHERE consumer_unit = ?1",
                [absorb_key.as_slice()],
            )
            .unwrap();
            (shared_key, shared_summary_id)
        };

        // Scoped incremental edit touching only Cargo `src/lib.rs`:
        // - carries the detached roots initially
        // - `src/recover_missing.rs` and `src/recover_stale.rs` must recover
        //   via needs_topology without hitting a UNIQUE constraint in
        //   temp.rust_discovery_features
        // - `src/keep.rs` stays carried and healthy
        // - `src/absorb_missing.rs` is absorbed by `app` and cleanly retired
        let root = fixture.file("src/lib.rs");
        root.write(updated_lib).unwrap();
        let workspace = workspace.update(&BTreeSet::from([root]));

        // Ensure reconciliation actually advanced to the updated revision
        // instead of failing and leaving the workspace inventory incomplete.
        {
            let store = workspace.store().unwrap();
            let snapshots = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap();
            let rust_snapshot = &snapshots["rust"];
            let conn = store.read_conn_for_workspace(&snapshots).unwrap();
            let reconciled_revision: i64 = conn
                .query_row(
                    "SELECT revision FROM rust_crate_reconciliations
                     WHERE workspace_id = ?1 AND generation = ?2",
                    rusqlite::params![
                        rust_snapshot.workspace_id.as_str(),
                        rust_snapshot.generation.0,
                    ],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                reconciled_revision, rust_snapshot.revision,
                "incremental update must finish Rust crate reconciliation at the new revision"
            );
        }

        let (after_units, after_features) = inspect(&workspace);
        let fresh_project = InlineTestProject::new()
            .file("Cargo.toml", manifest)
            .file("src/lib.rs", updated_lib)
            .file("src/keep.rs", keep_src)
            .file("src/parent.rs", "mod shared_recover;")
            .file("src/shared_recover.rs", "pub struct Shared;")
            .file("src/recover_missing.rs", missing_src)
            .file("src/recover_stale.rs", stale_src)
            .file("src/absorb_missing.rs", absorb_src)
            .build();
        let fresh_workspace = fresh_project.certified_workspace_analyzer(AnalyzerConfig::default());
        let (fresh_units, fresh_features) = inspect(&fresh_workspace);

        let selected_names: Vec<(&str, &str)> = after_units
            .iter()
            .map(|row| (row.target_kind.as_str(), row.crate_name.as_str()))
            .collect();
        assert_eq!(
            selected_names,
            vec![
                ("detached", "src/keep.rs"),
                ("detached", "src/parent.rs"),
                ("detached", "src/recover_missing.rs"),
                ("detached", "src/recover_stale.rs"),
                ("detached", "src/shared_recover.rs"),
                ("lib", "app"),
            ]
        );
        assert_eq!(
            after_units, fresh_units,
            "recovered incremental summaries must match a forced fresh derive"
        );
        assert_eq!(
            after_features, fresh_features,
            "recovered incremental feature projections must match a forced fresh derive"
        );

        // A shared summary can be reused without changing its id. Reopen-style
        // recovery can also request just this detached root, while its parent
        // and the other selected topologies remain carried.
        {
            let store = workspace.store().unwrap();
            let snapshots = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap();
            let snapshot = &snapshots["rust"];
            let conn = store.read_conn_for_workspace(&snapshots).unwrap();
            let repaired_id: i64 = conn
                .query_row(
                    "SELECT summary_id FROM rust_resolution_unit_summary_versions attachment
                 JOIN resolution_unit_summary_versions versions
                 USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                 WHERE unit_key=?1 AND versions.valid_until IS NULL",
                    [shared_key.as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(repaired_id, shared_summary_id);
            drop(conn);
            store
                .conn
                .execute_fixture({
                    let shared_key = shared_key.clone();
                    move |conn| {
                        conn.execute(
                            "DELETE FROM resolution_unit_summary_versions WHERE unit_key=?1",
                            [shared_key],
                        )?;
                        Ok::<_, rusqlite::Error>(())
                    }
                })
                .unwrap();
            let report = store.reconcile_rust_crates_scoped_for_test(
                snapshot,
                brokk_bifrost_analysis::analyzer::store::rust_crates::CrateReconcileScope::Reached {
                    crates: [shared_key.try_into().expect("32-byte Rust unit key")].into_iter().collect(),
                    from_revision: snapshot.revision - 1,
                    created: Vec::new(),
                },
            ).unwrap();
            assert!(!report.cancelled && report.failed.is_empty(), "{report:?}");
            assert_eq!(inspect(&workspace), (fresh_units, fresh_features));
        }

        let resolve_call = |rel_path: &str, source: &str, call: &str| -> Vec<String> {
            let file = fixture.file(rel_path);
            let start = source.rfind(call).unwrap();
            let ident_len = call.find('(').unwrap();
            let replies = resolve_definition_batch_with_trace(
                workspace.analyzer(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + ident_len),
                }],
                file,
                std::sync::Arc::<str>::from(source),
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            );
            replies[0]
                .0
                .definitions
                .iter()
                .map(|definition| definition.fq_name().to_string())
                .collect()
        };

        assert_eq!(
            resolve_call("src/recover_missing.rs", missing_src, "missing_fn()"),
            vec!["app.recover_missing.missing_fn"]
        );
        assert_eq!(
            resolve_call("src/recover_stale.rs", stale_src, "stale_fn()"),
            vec!["app.recover_stale.stale_fn"]
        );
        assert_eq!(
            resolve_call("src/keep.rs", keep_src, "kept()"),
            vec!["app.keep.kept"]
        );
        assert_eq!(
            resolve_call("src/absorb_missing.rs", absorb_src, "absorbed_fn()"),
            vec!["app.absorb_missing.absorbed_fn"]
        );
    }

    #[test]
    #[hardwon(
        "#11173: warm recovery recorded carried consumed reads twice after generic bulk seeding"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: compare canonical durable consumed read multisets"
    )]
    fn warm_summary_recovery_keeps_each_consumed_read_once() {
        let fixture = crates_fixture(
            "app",
            &["mid"],
            "pub use mid::Item;",
            &[
                ("mid", &["kernel", "other"], "pub use kernel::Item;"),
                ("kernel", &[], "pub struct Item;"),
                ("other", &[], "pub struct Item;"),
            ],
        );
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                fixture.project_dyn().as_ref(),
            )
            .unwrap();
        // The read-coverage checker and independent family comparisons are
        // opt-in, including in test-support builds. Cost tests keep them off.
        let mut workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        let records = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            let mut statement = conn
                .prepare(
                    "SELECT hex(owner.unit_key),hex(read.consumed_unit_key),
                read.consumed_interface_digest=zeroblob(32),read.read_closure_bindings
                FROM resolution_unit_summary_versions version
                JOIN resolution_unit_summaries owner USING(summary_id)
                JOIN resolution_unit_summary_consumed_units read USING(summary_id)
                WHERE version.lang='rust' AND version.valid_until IS NULL
                ORDER BY 1,2,3,4",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, bool>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let initial = records(&workspace);
        assert_eq!(initial.len(), 1, "the app consumes one non-direct unit");
        assert!(!initial[0].2 && initial[0].3, "{initial:?}");
        eprintln!("M6 consumed multiset phase=cold rows={initial:?}");
        let mut routed = None;
        for (phase, path, source) in [
            (
                "body",
                "kernel/src/lib.rs",
                "pub struct Item; fn body() { let _n = 1; }\n",
            ),
            ("route", "mid/src/lib.rs", "pub use other::Item;\n"),
            (
                "surface",
                "other/src/lib.rs",
                "pub struct Item { pub value: u8 }\n",
            ),
        ] {
            let file = fixture.file(path);
            file.write(source).unwrap();
            workspace = workspace.update(&BTreeSet::from([file]));
            let reads = records(&workspace);
            eprintln!("M6 consumed multiset phase={phase} rows={reads:?}");
            match phase {
                "body" => assert_eq!(reads, initial, "body churn preserves consumed reads"),
                "route" => {
                    assert_eq!(reads.len(), 1);
                    assert_eq!(reads[0].0, initial[0].0);
                    assert_ne!(reads[0].1, initial[0].1, "the app now consumes other");
                    assert!(!reads[0].2 && reads[0].3, "{reads:?}");
                    routed = Some(reads);
                }
                "surface" => assert_eq!(
                    &reads,
                    routed.as_ref().unwrap(),
                    "a surface change preserves the symbolic consumed set"
                ),
                _ => unreachable!("registered fixture phase"),
            }
        }
        let before = records(&workspace);
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let outcome = workspace
            .store()
            .unwrap()
            .reconcile_rust_crates_unless_current(&snapshots["rust"]);
        let after = records(&workspace);
        eprintln!("M6 consumed multiset phase=warm rows={after:?}; outcome={outcome:?}");
        let report = outcome.unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(
            report.rows_written, 0,
            "warm recovery must reuse current summaries: {report:?}"
        );
        assert_eq!(
            before, after,
            "no consumed read may be lost or recorded twice"
        );
    }

    fn assert_no_carried_summary_worker_overlap(workspace: &WorkspaceAnalyzer) {
        let passes = workspace
            .store()
            .unwrap()
            .take_rust_witness_handoffs_for_test();
        eprintln!("Rust witness scheduler observations: {passes:?}");
        assert!(
            passes
                .iter()
                .all(|pass| pass.carried_summary_to_produced.is_empty()),
            "valid carried summary proofs must not overlap fresh worker handoffs: {passes:?}"
        );
    }

    fn assert_no_reuse_forced_work(workspace: &WorkspaceAnalyzer) {
        let passes = workspace
            .store()
            .unwrap()
            .take_rust_witness_handoffs_for_test();
        eprintln!("Rust warm/incremental witness handoffs: {passes:?}");
        assert!(
            passes
                .iter()
                .all(|pass| pass.carried_summary_to_produced.is_empty()
                    && pass.topology_only_to_produced.is_empty()),
            "ordinary warm/incremental reuse must not turn into produced summary work: {passes:?}"
        );
    }

    #[test]
    fn m6_staged_fixture_handoffs_keep_owned_rows_and_clear_the_pass() {
        for fixture in [
            lane2_fixture(),
            request_path_fixture(0),
            vector_reexport_fixture(),
        ] {
            let context =
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                    fixture.project_dyn().as_ref(),
                )
                .unwrap();
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                fixture.project_dyn(),
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            let store = workspace.store().unwrap();
            let measurements = store.take_rust_staged_measurements_for_test();
            assert!(!measurements.is_empty(), "fixture must derive staged rows");
            assert!(
                measurements
                    .iter()
                    .all(|entry| entry.rows > 0 && entry.bytes > 0)
            );
            // Each produced unit streamed through one worker spool, and no
            // spool file or connection outlived its request.
            assert!(
                measurements
                    .iter()
                    .all(|entry| entry.spool_logical_bytes > 0 && entry.spool_file_bytes > 0),
                "{measurements:?}"
            );
            let requests = store.assert_rust_spool_shapes_for_test("fixture handoffs");
            assert!(!requests.is_empty());
            let created: u64 = requests.iter().map(|request| request.spools_created).sum();
            assert!(created as usize >= measurements.len(), "{requests:?}");
            for request in &requests {
                assert_eq!(request.spool_cleanup_failures, 0, "{request:?}");
                assert!(
                    request.spools_peak <= request.spool_permit_limit.unwrap_or(usize::MAX),
                    "{request:?}"
                );
                assert!(
                    request
                        .spool_paths
                        .iter()
                        .all(|path| !path.try_exists().unwrap()),
                    "residual spool files: {:?}",
                    request.spool_paths
                );
            }
            store.assert_rust_staged_pass_empty_for_test();
        }
    }

    #[test]
    fn m6_cold_spools_stay_within_the_worker_permits_and_leave_no_files() {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                AnalyzerStore::set_rust_spool_permit_limit_for_test(0);
            }
        }
        // Far fewer permits than produced units: the request must queue
        // workers for permits rather than open a file per unit.
        AnalyzerStore::set_rust_spool_permit_limit_for_test(2);
        let _restore = Restore;
        let extra: [(&str, &[&str], &str); 7] = [
            ("extra_a", &[], "pub fn extra() {}"),
            ("extra_b", &[], "pub fn extra() {}"),
            ("extra_c", &[], "pub fn extra() {}"),
            ("extra_d", &[], "pub fn extra() {}"),
            ("extra_e", &[], "pub fn extra() {}"),
            ("extra_f", &[], "pub fn extra() {}"),
            ("extra_g", &[], "pub fn extra() {}"),
        ];
        let fixture = crates_fixture("stable", &[], "pub fn stable() {}", &extra);
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                fixture.project_dyn().as_ref(),
            )
            .unwrap();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        let store = workspace.store().unwrap();
        let measurements = store.take_rust_staged_measurements_for_test();
        let requests = store.assert_rust_spool_shapes_for_test("cold spools under two permits");
        assert!(measurements.len() >= 8, "{measurements:?}");
        let created: u64 = requests.iter().map(|request| request.spools_created).sum();
        assert!(created as usize >= measurements.len(), "{requests:?}");
        for request in &requests {
            assert_eq!(request.spool_permit_limit, Some(2), "{request:?}");
            assert!(request.spools_peak <= 2, "{request:?}");
            assert_eq!(request.spool_cleanup_failures, 0, "{request:?}");
            assert!(
                request
                    .spool_paths
                    .iter()
                    .all(|path| !path.try_exists().unwrap()),
                "residual spool files: {:?}",
                request.spool_paths
            );
        }
        assert!(
            requests.iter().map(|request| request.spools_peak).max() > Some(0),
            "{requests:?}"
        );
        store.assert_rust_staged_pass_empty_for_test();
    }

    #[test]
    fn m6_staged_file_maintenance_is_constant_for_two_and_eight_crates() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        let extra: [(&str, &[&str], &str); 7] = [
            ("extra_a", &[], "pub fn extra() {}"),
            ("extra_b", &[], "pub fn extra() {}"),
            ("extra_c", &[], "pub fn extra() {}"),
            ("extra_d", &[], "pub fn extra() {}"),
            ("extra_e", &[], "pub fn extra() {}"),
            ("extra_f", &[], "pub fn extra() {}"),
            ("extra_g", &[], "pub fn extra() {}"),
        ];
        let mut baseline = None;
        for crates in [2, 8] {
            let fixture = crates_fixture("stable", &[], "pub fn stable() {}", &extra[..crates - 1]);
            let context =
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                    fixture.project_dyn().as_ref(),
                )
                .unwrap();
            // Record complete maintenance SQL, including the lease read.
            // Row staging and child reads correctly scale with
            // crate count; file setup and disposal must not.
            let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let capture = observed.clone();
            let listener = context.store.conn.execute(move |conn| {
                attach_listener(
                    conn,
                    std::sync::Arc::new(move |event| {
                        if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                            && AnalyzerStore::is_rust_staged_file_sql_for_test(sql)
                            && [
                                "CREATE ",
                                "PRAGMA ",
                                "ATTACH ",
                                "DETACH ",
                                "SELECT count(*) FROM rust_summary_staging.sqlite_schema",
                            ]
                            .iter()
                            .any(|prefix| sql.trim_start().starts_with(prefix))
                        {
                            capture.lock().unwrap().push(sql.to_owned());
                        }
                    }),
                )
            });
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                fixture.project_dyn(),
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            let store = workspace.store().unwrap();
            assert_eq!(
                store.rust_staged_file_open_count_for_test(),
                1,
                "{crates} crates must share one pass file"
            );
            store.assert_rust_staged_pass_empty_for_test();
            let capture = observed.lock().unwrap();
            let mut shapes = BTreeMap::<String, usize>::new();
            for sql in capture.iter() {
                *shapes.entry(sql.clone()).or_default() += 1;
            }
            // One staging-schema read replaces BEGIN EXCLUSIVE and COMMIT:
            // 37 -> 36 setup statements. Two gap indexes move 36 -> 38.
            // #14160 adds three owned inventory staging tables and two
            // indexes. The final DETACH makes 44 in total.
            assert_eq!(capture.len(), 44, "{crates} crates: {shapes:#?}");
            eprintln!(
                "Rust staging maintenance: crates={crates} files=1 statements={} shapes={shapes:#?}",
                capture.len()
            );
            if let Some(baseline) = &baseline {
                assert_eq!(
                    &shapes, baseline,
                    "file maintenance must stay constant per pass"
                );
            } else {
                baseline = Some(shapes);
            }
            drop(capture);
            drop(listener);
        }
    }

    #[test]
    #[hardwon("#11173: warm Rust reopen counted carried units twice and re-hydrated every source")]
    fn warm_rust_reopen_counts_carried_unit_once() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::persistent_store_context_without_automatic_gc;
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};

        let fixture = crates_fixture("stable", &[], "pub fn stable() {}", &[]);
        let project = fixture.project_dyn();
        let context = persistent_store_context_without_automatic_gc(project.as_ref()).unwrap();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project.clone(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        drop(workspace);
        let context = persistent_store_context_without_automatic_gc(project.as_ref()).unwrap();
        let store = &context.store;
        let statements = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = statements.clone();
        let _listener = store.conn.execute(move |conn| {
            attach_listener(
                conn,
                std::sync::Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                        && (sql.contains("INSERT INTO temp.rust_unit_summary_carried\n")
                            || AnalyzerStore::is_rust_staged_file_sql_for_test(sql))
                    {
                        observed.lock().unwrap().push(sql.to_owned());
                    }
                }),
            )
        });
        let report = store
            .reconcile_rust_crates_unless_current(&snapshots["rust"])
            .unwrap();
        assert_eq!((report.units, report.unchanged), (1, 1), "{report:?}");
        assert_eq!(report.rows_written, 0, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        let statements = statements.lock().unwrap();
        assert!(
            matches!(statements.as_slice(), [sql]
                if sql.contains("INSERT INTO temp.rust_unit_summary_carried\n")),
            "only the preflight should check carried inputs, with no staged input SQL: {statements:?}"
        );
    }

    #[test]
    fn m6_staged_warm_reuse_and_unrelated_body_edit_do_not_force_products() {
        let fixture = crates_fixture(
            "stable",
            &[],
            "pub fn stable() {}",
            &[("unrelated", &[], "pub fn unrelated() { let _body = 1; }")],
        );
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                fixture.project_dyn().as_ref(),
            )
            .unwrap();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        assert!(
            !workspace
                .store()
                .unwrap()
                .take_rust_staged_measurements_for_test()
                .is_empty()
        );
        assert!(
            workspace
                .store()
                .unwrap()
                .assert_rust_spool_shapes_for_test("warm fixture cold pass")
                .iter()
                .any(|request| request.spools_created > 0),
            "cold products must stream through worker spools"
        );
        workspace
            .store()
            .unwrap()
            .take_rust_staged_input_assemblies_for_test();
        assert_no_reuse_forced_work(&workspace);
        let store = workspace.store().unwrap();
        let files_before = store.rust_staged_file_open_count_for_test();
        assert!(files_before > 0, "cold products must exercise file staging");
        let staging_sql = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = staging_sql.clone();
        let listener = store.conn.execute(move |conn| {
            brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                conn,
                std::sync::Arc::new(move |event| {
                    if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement {
                        sql: Some(sql),
                        ..
                    } = event
                        && AnalyzerStore::is_rust_staged_file_sql_for_test(sql)
                    {
                        observed.lock().unwrap().push(sql.to_owned());
                    }
                }),
            )
        });
        let workspace = workspace.update(&BTreeSet::new());
        assert_no_reuse_forced_work(&workspace);
        assert_eq!(
            workspace
                .store()
                .unwrap()
                .rust_staged_file_open_count_for_test(),
            files_before,
            "warm no-change must open no staging file"
        );
        let staging_sql = std::mem::take(&mut *staging_sql.lock().unwrap());
        assert!(
            staging_sql.is_empty(),
            "warm no-change ran staging SQL: {staging_sql:?}"
        );
        drop(listener);
        let warm = workspace
            .store()
            .unwrap()
            .assert_rust_spool_shapes_for_test("warm no-change");
        assert!(
            warm.iter().all(|request| request.spools_created == 0
                && request.spool_statements == 0
                && request.spool_paths.is_empty()),
            "a warm no-change request must create no spool: {warm:?}"
        );
        assert!(
            workspace
                .store()
                .unwrap()
                .take_rust_staged_measurements_for_test()
                .is_empty(),
            "a warm no-change request must neither derive nor stage products"
        );
        assert!(
            workspace
                .store()
                .unwrap()
                .take_rust_staged_input_assemblies_for_test()
                .is_empty(),
            "warm no-change assembles no staged inputs"
        );
        let body = fixture.file("unrelated/src/lib.rs");
        body.write("pub fn unrelated() { let _body = 2; }").unwrap();
        let updated = workspace.update(&BTreeSet::from([body]));
        assert_no_reuse_forced_work(&updated);
        let measurements = updated
            .store()
            .unwrap()
            .take_rust_staged_measurements_for_test();
        assert!(
            measurements
                .iter()
                .all(|entry| entry.crate_name != "stable" && !entry.forced_summary_products),
            "unrelated body churn must not regenerate a carried stable summary: {measurements:?}"
        );
        // The carried owner creates no spool: one spool per produced unit.
        let edited = updated
            .store()
            .unwrap()
            .assert_rust_spool_shapes_for_test("unrelated body edit");
        assert!(
            edited
                .iter()
                .flat_map(|request| &request.spool_units)
                .all(|unit| !unit.label.starts_with("stable [")),
            "a carried owner contributes no spool statements: {edited:?}"
        );
        assert_eq!(
            edited
                .iter()
                .map(|request| request.spools_created)
                .sum::<u64>() as usize,
            measurements.len(),
            "only units that produce products create spools: {edited:?}"
        );
        let assemblies = updated
            .store()
            .unwrap()
            .take_rust_staged_input_assemblies_for_test();
        assert!(
            assemblies.iter().all(|label| label == "unrelated [lib]"),
            "a body edit may assemble only its own crate, never unaffected owners: {assemblies:?}"
        );
        updated
            .store()
            .unwrap()
            .assert_rust_staged_pass_empty_for_test();
    }

    #[test]
    #[hardwon(
        "#11173: detached summary rotation deferred regeneration after the Cargo retry loop ended"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic read of the repaired detached publication's producer"
    )]
    fn m6_staged_detached_rotation_regenerates_before_finishing_the_owner() {
        use brokk_bifrost_analysis::analyzer::store::rust_crates::{
            S1Event, take_s1_events_for_test,
        };

        for interrupted in [false, true] {
            let fixture = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname='detached_rotation'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("src/lib.rs", "pub fn owned() {}\n")
                .file("loose.rs", "pub fn loose() {}\n")
                .build();
            let build = || {
                WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
                    .unwrap()
            };
            let workspace = build();
            let loose_key: [u8; 32] = workspace.store().unwrap().conn.execute(move |conn| {
                let _fixture = brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
                // A real producer rotation also changes both keys. The lookup
                // digest is authoritative: changing only the producer header
                // while keeping the current lookup is intact by design. Use the
                // existing rotation-fixture key recipe to represent an old row.
                let rotated = conn.execute("UPDATE resolution_unit_summaries SET derivation_identity=?1,
                    lookup_digest=CAST(printf('%032x', summary_id) AS BLOB),
                    summary_digest=CAST(printf('%032x', summary_id) AS BLOB)
                    WHERE summary_id IN (SELECT summary_id FROM rust_resolution_unit_summary_contexts
                                         WHERE target_kind='detached' AND crate_name='loose.rs')",
                    [brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token()])?;
                assert_eq!(rotated, 1, "the fixture must rotate an existing detached summary");
                // Exercise the full reconciliation's late detached-owner drain,
                // rather than the standalone warm summary-recovery entry point.
                let withdrawn = conn.execute("DELETE FROM rust_crate_reconciliations", [])?;
                assert_eq!(withdrawn, 1, "the fixture must withdraw its completed pass marker");
                let loose_key: [u8; 32] = conn.query_row(
                    "SELECT crate_key FROM rust_crate_topologies WHERE target_kind='detached' AND crate_name='loose.rs'",
                    [],
                    |row| row.get(0),
                )?;
                // A summary-only rotation cancelled after topology commit and before
                // the summary barrier leaves the old summary and an unattested frontier.
                if interrupted {
                    let unattested = conn.execute(
                        "UPDATE rust_content_frontiers SET summary_id=NULL, publication_context=NULL WHERE consumer_unit=?1",
                        [loose_key.as_slice()],
                    )?;
                    assert_eq!(unattested, 1, "the fixture must retain a topology-only frontier");
                }
                Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>(loose_key)
            }).unwrap();
            drop(workspace);
            let rebuilt = build();
            let store = rebuilt.store().unwrap();
            assert_no_carried_summary_worker_overlap(&rebuilt);
            let measurements = store.take_rust_staged_measurements_for_test();
            let events = take_s1_events_for_test(store);
            eprintln!(
                "Detached rotation recovery interrupted={interrupted}: events={events:?}, products={measurements:?}"
            );
            // The intact Cargo summary reuses its S1 proof. Only the detached
            // owner writes products, once through the corresponding retry route.
            let [products] = measurements.as_slice() else {
                panic!("expected one producing detached owner: {measurements:?}");
            };
            assert_eq!(products.target_kind, "detached");
            assert_eq!(products.crate_name, "loose.rs");
            assert_eq!(products.forced_summary_products, interrupted);
            let detached_events = events
                .into_iter()
                .filter(|event| match event {
                    S1Event::ExporterStarted(key)
                    | S1Event::SummaryDeriveStarted(key)
                    | S1Event::Hit(key)
                    | S1Event::Refused(key)
                    | S1Event::ReplayRefused(key)
                    | S1Event::LegacyTopologyVerified(key)
                    | S1Event::ReceiptBackfilled(key)
                    | S1Event::ReceiptBackfillSkipped(key) => *key == loose_key,
                })
                .collect::<Vec<_>>();
            assert_eq!(
                detached_events,
                [
                    S1Event::LegacyTopologyVerified(loose_key),
                    S1Event::ExporterStarted(loose_key),
                    S1Event::SummaryDeriveStarted(loose_key),
                ],
                "the detached retry must export once before deriving its summary"
            );
            store.assert_rust_staged_pass_empty_for_test();
            store.assert_rust_summary_differential_for_test();
            let conn = store.read_conn().unwrap();
            let producer: [u8; 32] = conn.query_row(
                "SELECT summaries.derivation_identity FROM resolution_unit_summary_versions versions
                 JOIN resolution_unit_summaries summaries USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                 WHERE versions.lang='rust' AND versions.valid_until IS NULL
                   AND context.target_kind='detached' AND context.crate_name='loose.rs'",
                [], |row| row.get(0),
            ).unwrap();
            assert_eq!(producer, brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity());
            drop(conn);
            drop(rebuilt);
            let warm = build();
            assert_no_reuse_forced_work(&warm);
            assert!(
                warm.store()
                    .unwrap()
                    .take_rust_staged_measurements_for_test()
                    .is_empty(),
                "valid detached reuse must not derive or stage products"
            );
        }
    }

    /// Local C1 memory/row census only. No timings or product cost claim; full
    /// legacy/staged child comparisons remain pending until C2-C5.
    /// glibc allocator statistics for the census: in-use and free bytes
    /// inside arenas, mmapped bytes, and the arena count. They separate live
    /// heap from freed-but-retained heap behind RssAnon. Test code only.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn malloc_stats() -> String {
        // SAFETY: mallinfo2 only reads allocator counters. open_memstream
        // gives a FILE that malloc_info writes XML into; after fclose the
        // buffer and length are final, and the buffer is ours to free.
        unsafe {
            let info = libc::mallinfo2();
            let mut buffer: *mut libc::c_char = std::ptr::null_mut();
            let mut length: libc::size_t = 0;
            let stream = libc::open_memstream(&mut buffer, &mut length);
            assert!(!stream.is_null(), "open_memstream failed");
            assert_eq!(libc::malloc_info(0, stream), 0, "malloc_info failed");
            assert_eq!(libc::fclose(stream), 0, "fclose of memstream failed");
            let xml = std::slice::from_raw_parts(buffer.cast::<u8>(), length);
            let arenas = xml.windows(9).filter(|w| w == b"<heap nr=").count();
            libc::free(buffer.cast());
            format!(
                "in_use={} free_in_arenas={} arena_system={} mmapped={} mmapped_chunks={} top_releasable={} arenas={arenas}",
                info.uordblks, info.fordblks, info.arena, info.hblkhd, info.hblks, info.keepcost
            )
        }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    fn malloc_stats() -> String {
        "unavailable (not glibc)".to_owned()
    }

    #[test]
    #[ignore = "operator-only bounded local workspace staging census"]
    fn m6_staged_workspace_memory_census() {
        let root = std::env::var_os("BIFROST_M6_WORKSPACE")
            .expect("set BIFROST_M6_WORKSPACE to this repository");
        let project = std::sync::Arc::new(brokk_bifrost_analysis::TestProject::new(
            std::path::PathBuf::from(root),
            brokk_bifrost_core::analyzer::model::Language::Rust,
        ));
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .unwrap();
        // No row oracle here: its digests are uncharged and scale with the
        // products, which would distort both accounted_peak and RSS. The
        // oracle runs on the fixture tests; this census measures memory.
        //
        // Attribute owner occupancy and evictions per region while the build
        // runs. The owner only lists live regions, so request-scoped regions
        // are visible only while they exist; periodic sampling catches them.
        let sampled_store = context.store.clone();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sampler_stop = stop.clone();
        let sampler = std::thread::spawn(move || {
            let interval: u64 = std::env::var("BIFROST_M6_CENSUS_REGION_SECS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(30);
            let malloc_interval: u64 = std::env::var("BIFROST_M6_CENSUS_MALLOC_SECS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(120);
            let mut waited = 0;
            let mut malloc_waited = 0;
            while !sampler_stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_secs(1));
                waited += 1;
                malloc_waited += 1;
                if malloc_waited >= malloc_interval {
                    malloc_waited = 0;
                    eprintln!(
                        "C1 malloc: {} owner_accounted={}",
                        malloc_stats(),
                        sampled_store.retention_budget().accounted_bytes()
                    );
                }
                if waited < interval {
                    continue;
                }
                waited = 0;
                let snapshot = sampled_store.retention_budget().snapshot();
                eprintln!(
                    "C1 owner regions: seq={} capacity={} accounted={} occupied={} process_required={} regions={:?}",
                    snapshot.sample_sequence,
                    snapshot.capacity_bytes,
                    snapshot.accounted_bytes,
                    snapshot.occupied_bytes,
                    snapshot.process_required_bytes,
                    snapshot
                        .regions
                        .iter()
                        .map(|region| (
                            region.name,
                            region.namespace,
                            region.stats.entries,
                            region.stats.accounted_bytes,
                            region.stats.evictions,
                            region.stats.refused_admissions,
                            region.stats.revivals,
                        ))
                        .collect::<Vec<_>>()
                );
            }
        });
        // Stop the sampler on every exit, including a panicking build, so
        // its store handle is released.
        struct StopSampler(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for StopSampler {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let stop_sampler = StopSampler(stop);
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project,
            AnalyzerConfig::default(),
            context,
        );
        drop(stop_sampler);
        let sampled = sampler.join();
        eprintln!("C1 malloc final: {}", malloc_stats());
        // A build failure is the result that matters; report it before a
        // sampler failure.
        let workspace = workspace.unwrap();
        sampled.expect("owner region sampler");
        let store = workspace.store().unwrap();
        let final_regions = store.retention_budget().snapshot();
        eprintln!("C1 owner regions final: {final_regions:?}");
        assert_no_carried_summary_worker_overlap(&workspace);
        let measurements = store.take_rust_staged_measurements_for_test();
        assert!(!measurements.is_empty());
        let largest = measurements.iter().max_by_key(|entry| entry.rows).unwrap();
        let peak = measurements
            .iter()
            .max_by_key(|entry| entry.live_bytes)
            .unwrap();
        eprintln!(
            "C1 workspace staged: largest_by_rows={largest:?}; observed_peak={peak:?}; all_units={measurements:?}"
        );
        store.assert_rust_staged_pass_empty_for_test();
        // Spool cost is reported apart from the pass maintenance and from the
        // live charged resident peaks above: files, statements, logical and file bytes.
        let requests = store.take_rust_staged_request_pressure_for_test();
        eprintln!("C1 workspace request pressure and spools: {requests:?}");
        for request in &requests {
            // Writer pass and spool SQL side by side, by shape.
            eprintln!(
                "C1 workspace traced SQL by shape (pinned pass traces + spool; complete totals in BIFROST_SQL_PROFILE): {:#?}",
                request.total_sql_by_shape()
            );
            match request.check_spool_shapes() {
                Ok(_) => {}
                Err(error) => eprintln!("C1 workspace spool shape check: {error}"),
            }
        }
        assert!(
            requests
                .iter()
                .all(|request| request.spool_cleanup_failures == 0
                    && request
                        .spool_paths
                        .iter()
                        .all(|path| !path.try_exists().unwrap())),
            "residual spool files or cleanup failures: {requests:?}"
        );
        eprintln!(
            "C1 workspace TEMP footprints: {:?}",
            store.take_rust_staged_temp_footprints_for_test()
        );
        let cleanup_failures = store.rust_staged_cleanup_failure_count_for_test();
        eprintln!("C1 workspace cleanup_failures={cleanup_failures}");
        assert_eq!(cleanup_failures, 0, "workspace staging cleanup failed");
    }

    // Entirely synthetic fixture: each group has a glob/re-export diamond and
    // long common prefixes, without relying on any external crate or corpus.
    fn closure_lookup_fixture(
        modules: usize,
        items: usize,
    ) -> crate::inline_project::BuiltInlineTestProject {
        use std::fmt::Write as _;
        let mut project = InlineTestProject::new().file(
            "Cargo.toml",
            "[package]\nname='closure_lookup'\nversion='0.1.0'\nedition='2021'\n",
        );
        let mut root = String::new();
        for module in 0..modules {
            writeln!(root, "pub mod shared_prefix_module_{module:04};").unwrap();
            let mut source = String::new();
            for item in 0..items {
                writeln!(
                    source,
                    "pub struct SharedPrefixForClosureLookupItem{module:04}Number{item:04};"
                )
                .unwrap();
            }
            if module % 4 != 0 {
                let previous = module - 1;
                let first = module - module % 4;
                writeln!(
                    source,
                    "pub use crate::shared_prefix_module_{previous:04}::*;"
                )
                .unwrap();
                writeln!(source, "pub use crate::shared_prefix_module_{first:04}::SharedPrefixForClosureLookupItem{first:04}Number0000 as ExplicitAlias;").unwrap();
                writeln!(
                    source,
                    "pub(crate) use crate::shared_prefix_module_{first:04} as ModuleAlias;"
                )
                .unwrap();
            }
            project = project.file(format!("src/shared_prefix_module_{module:04}.rs"), source);
        }
        project.file("src/lib.rs", root).build()
    }

    const CLOSURE_LOOKUP_STEMS: [&str; 8] = [
        "shared_prefix_level_zero",
        "shared_prefix_level_one",
        "shared_prefix_level_two",
        "shared_prefix_level_three",
        "shared_prefix_level_four",
        "shared_prefix_level_five",
        "shared_prefix_level_six",
        "shared_prefix_level_seven",
    ];

    fn closure_lookup_deep_fixture(
        modules: usize,
        items: usize,
    ) -> crate::inline_project::BuiltInlineTestProject {
        use std::fmt::Write as _;
        assert_eq!(modules % 12, 0);
        let mut project = InlineTestProject::new().file(
            "Cargo.toml",
            "[package]\nname='deep_closure_lookup'\nversion='0.1.0'\nedition='2021'\n",
        );
        let parent_path = CLOSURE_LOOKUP_STEMS.iter().collect::<std::path::PathBuf>();
        let parent_module = format!("crate::{}", CLOSURE_LOOKUP_STEMS.join("::"));
        let mut root = String::new();
        for stem in CLOSURE_LOOKUP_STEMS {
            writeln!(root, "pub mod {stem} {{").unwrap();
        }
        for module in 0..modules {
            writeln!(root, "pub mod shared_prefix_module_{module:04};").unwrap();
            let mut source = String::new();
            for item in 0..items {
                writeln!(
                    source,
                    "pub struct SameNameWithLongSharedPrefixItem{item:04};"
                )
                .unwrap();
                writeln!(
                    source,
                    "pub struct UniqueNameWithLongSharedPrefixModule{module:04}Item{item:04};"
                )
                .unwrap();
            }
            // Import toward increasing module numbers, so a forward pass cannot
            // finish the chain. The last module closes each 12-hop glob cycle.
            let next = module - module % 12 + (module + 1) % 12;
            writeln!(
                source,
                "pub use {parent_module}::shared_prefix_module_{next:04}::*;"
            )
            .unwrap();
            writeln!(source, "pub use {parent_module}::shared_prefix_module_{next:04}::UniqueNameWithLongSharedPrefixModule{next:04}Item0000 as ReexportAlias{module:04};").unwrap();
            let path = std::path::Path::new("src")
                .join(&parent_path)
                .join(format!("shared_prefix_module_{module:04}.rs"));
            project = project.file(path, source);
        }
        for _ in CLOSURE_LOOKUP_STEMS {
            root.push_str("}\n");
        }
        project.file("src/lib.rs", root).build()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "operator measurement of writer output, not an answer path"
    )]
    fn closure_lookup_row_counts(workspace: &WorkspaceAnalyzer) -> Vec<(String, i64)> {
        let conn = workspace.store().unwrap().read_conn().unwrap();
        [
            "rust_resolution_unit_summary_effective_bindings",
            "rust_resolution_unit_summary_import_route_provenance",
            "rust_resolution_unit_summary_binding_completeness",
        ]
        .into_iter()
        .map(|table| {
            let count = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (table.to_owned(), count)
        })
        .collect()
    }

    #[test]
    #[ignore = "operator timing: synthetic deep modules and 12-hop glob cycles"]
    fn measure_closure_lookup_deep_cycles() {
        let fixture = closure_lookup_deep_fixture(192, 16);
        let started = std::time::Instant::now();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        eprintln!("CLOSURE_LOOKUP_BUILD {:?}", started.elapsed());
        let counts = closure_lookup_row_counts(&workspace);
        eprintln!("CLOSURE_LOOKUP_COUNTS {counts:?}");
        assert!(counts[0].1 > 6000);
    }

    #[test]
    fn closure_lookup_chains_preserve_summary_rows() {
        let fixture = closure_lookup_deep_fixture(24, 3);
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let before = single_input_summary_rows(&workspace);
        let source = fixture.file(
            std::path::Path::new("src")
                .join(CLOSURE_LOOKUP_STEMS.iter().collect::<std::path::PathBuf>())
                .join("shared_prefix_module_0000.rs"),
        );
        let mut text = std::fs::read_to_string(source.abs_path()).unwrap();
        text.push_str("\npub struct AddedAfterInitialClosure;\n");
        std::fs::write(source.abs_path(), text).unwrap();
        let updated = workspace.update(&BTreeSet::from([source]));
        let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let after = single_input_summary_rows(&updated);
        assert_ne!(before, after);
        let fresh_rows = single_input_summary_rows(&fresh);
        assert_walk_receipts_agree("closure lookup", &updated, &fresh);
        for (table, rows) in &after {
            assert_eq!(rows, &fresh_rows[table], "{table}");
        }
        assert_eq!(after.len(), fresh_rows.len());
    }

    #[test]
    #[ignore = "operator timing: synthetic 200-module, 3200-item Rust crate"]
    fn measure_closure_lookup_synthetic_crate() {
        let fixture = closure_lookup_fixture(200, 16);
        let started = std::time::Instant::now();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        eprintln!("CLOSURE_LOOKUP_BUILD {:?}", started.elapsed());
        let counts = closure_lookup_row_counts(&workspace);
        eprintln!("CLOSURE_LOOKUP_COUNTS {counts:?}");
        assert!(counts[0].1 > 3200);
    }

    #[test]
    #[hardwon("#11173: a root-level include staged one carried detached unit twice")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: inspect publication ownership around a real scoped reconcile"
    )]
    fn detached_root_include_carries_one_inventory_handle_per_unit() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn app() {}\n")
            .file("orphan.rs", "include!(\"fragment.rs\");\n")
            .file("fragment.rs", "pub fn fragment() {}\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let snapshot = &snapshots["rust"];
        let members: i64 = store.read_conn().unwrap().query_row(
            "SELECT count(DISTINCT member.rel_path) FROM resolution_unit_summary_versions version
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN resolution_unit_summary_members member USING(summary_id)
             JOIN rust_resolution_unit_summary_placement_attributes placement USING(summary_id,member_ordinal)
             WHERE version.valid_until IS NULL AND context.crate_name='orphan.rs'
               AND context.target_kind='detached' AND placement.module_path='crate'", [], |row| row.get(0)).unwrap();
        assert_eq!(
            members, 2,
            "root and included member must share the root module"
        );
        let report = store
            .reconcile_rust_crates_after_changes(snapshot, snapshot, &["src/lib.rs".to_owned()])
            .unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        let outputs = |workspace: &WorkspaceAnalyzer| {
            workspace.store().unwrap().read_conn().unwrap().prepare(
                "SELECT hex(version.unit_key),hex(summary.output_digest) FROM resolution_unit_summary_versions version
                 JOIN resolution_unit_summaries summary USING(summary_id)
                 WHERE version.lang='rust' AND version.valid_until IS NULL ORDER BY version.unit_key")
                .unwrap().query_map([], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?)))
                .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert_eq!(
            outputs(&workspace),
            outputs(&fixture.certified_workspace_analyzer(AnalyzerConfig::default()))
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: producer-owned discovery and publication recovery, no answers"
    )]
    fn discovered_detached_unit_without_a_publication_is_recovered_on_a_warm_retry() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='root'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn root() {}\n")
            .file("orphan.rs", "pub fn orphan() {}\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let unit=store.conn.execute(|conn| {
            let _fixture=brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
            let key:Vec<u8>=conn.query_row("SELECT version.unit_key FROM resolution_unit_summary_versions version
                JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind='detached'",[],|row|row.get(0))?;
            conn.execute("DELETE FROM resolution_unit_summary_versions WHERE lang='rust' AND unit_key=?1",[&key])?;
            assert_eq!(conn.query_row("SELECT count(*) FROM rust_feature_projections WHERE unit_key=?1",[&key],|row|row.get::<_,i64>(0))?,1);
            Ok::<_,rusqlite::Error>(key)
        }).unwrap();
        let report = store
            .reconcile_rust_crates_unless_current(&snapshots["rust"])
            .unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        let conn = store.read_conn().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions version
            JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
            WHERE version.lang='rust' AND version.valid_until IS NULL AND version.unit_key=?1
              AND context.target_kind='detached'",
                [&unit],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert!(
            store
                .rust_crate_reconcile_scope(
                    &snapshots["rust"],
                    snapshots["rust"].revision,
                    &["orphan.rs".into()]
                )
                .is_ok()
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn rust_blocker_selector_changes_interface_but_private_body_does_not() {
        fn selector_rows(workspace: &WorkspaceAnalyzer) -> Vec<String> {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            let mut statement=conn.prepare("SELECT json_array(o.module_path,b.reason,b.evidence_kind,b.name,b.namespace,count(*))
                FROM rust_resolution_unit_summary_binding_blockers b
                JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id,owner_handle)
                JOIN resolution_unit_summary_versions v USING(summary_id)
                JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                WHERE v.valid_until IS NULL AND c.crate_name='a' AND o.kind='module'
                GROUP BY o.module_path,b.reason,b.evidence_kind,b.name,b.namespace ORDER BY 1").unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        }
        let source = "pub mod first { unknown!(); } fn body() { let _n = 1; }";
        let fixture = crates_fixture("b", &["a"], "pub use a::*;", &[("a", &[], source)]);
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = interface_states(&workspace);
        let original_selector = selector_rows(&workspace);
        assert!(!original_selector.is_empty());
        {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            let count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM rust_resolution_unit_summary_binding_blockers",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(count > 0, "fixture must publish surface blockers");
        }
        fixture
            .file("a/src/lib.rs")
            .write(source.replace("_n = 1", "_n = 2"))
            .unwrap();
        let changed = BTreeSet::from([fixture.file("a/src/lib.rs")]);
        let updated = workspace.update(&changed);
        let body = interface_states(&updated);
        assert_eq!(original_selector, selector_rows(&updated));
        assert_eq!(before["a"].interface, body["a"].interface);
        fixture
            .file("a/src/lib.rs")
            .write(
                source
                    .replace("first", "second")
                    .replace("_n = 1", "_n = 2"),
            )
            .unwrap();
        let updated = updated.update(&changed);
        let selector = interface_states(&updated);
        assert_ne!(original_selector, selector_rows(&updated));
        assert_ne!(body["a"].interface, selector["a"].interface);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn rust_symbolic_export_classes_are_interface_facts_without_foreign_coordinates() {
        let original = "pub mod m { pub struct Node { pub value: i32 } pub fn item() {} } fn body() { let _n = 1; }";
        let fixture = crates_fixture(
            "c",
            &["b"],
            "use b::m; pub fn run() { m::item(); }",
            &[("b", &["a"], "pub use a::m;"), ("a", &[], original)],
        );
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = interface_states(&workspace);
        fixture
            .file("a/src/lib.rs")
            .write(original.replace("_n = 1", "_n = 2"))
            .unwrap();
        let changed = BTreeSet::from([fixture.file("a/src/lib.rs")]);
        let updated = workspace.update(&changed);
        let body = interface_states(&updated);
        assert_eq!(
            before["a"].interface, body["a"].interface,
            "body bytes are not export classes"
        );
        fixture
            .file("a/src/lib.rs")
            .write("pub mod m { pub enum Node {} pub fn item() {} } fn body() { let _n = 2; }")
            .unwrap();
        let updated = updated.update(&changed);
        let enumeration = interface_states(&updated);
        assert_ne!(body["a"].interface, enumeration["a"].interface);
        assert_ne!(
            body["b"].id, enumeration["b"].id,
            "the dependent must observe a changed declaration class"
        );
        let store = updated.store().unwrap();
        let conn = store.read_conn().unwrap();
        let class: String = conn
            .query_row(
                "SELECT e.declaration_kind FROM rust_resolution_unit_summary_exports e
             JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
             JOIN resolution_unit_summary_versions v USING(summary_id)
             WHERE c.crate_name='a' AND e.name='Node' AND e.namespace='type'
             AND e.origin='declaration' AND v.valid_until IS NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(class, "enum");
        for sql in [
            "SELECT count(*) FROM rust_crate_exports WHERE owner_crate_key<>target_crate_key AND (declaration_blob_id IS NOT NULL OR declaration_site IS NOT NULL)",
            "SELECT count(*) FROM rust_crate_binding_alternatives WHERE owner_crate_key<>target_crate_key AND (declaration_blob_id IS NOT NULL OR declaration_site IS NOT NULL OR generated_declaration_id IS NOT NULL)",
        ] {
            assert_eq!(
                conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap(),
                0,
                "{sql}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14624: a cold detached-only Rust build persisted the selected root probe as absent, so incremental and fresh declared inputs differed"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn detached_only_cold_build_and_unchanged_reopen_match_fresh_declared_inputs() {
        /// Unit key, ordinal, path, role, value kind and rendered value of one input file.
        type InputFileRow = (String, i64, String, String, Option<String>, Option<String>);

        #[derive(Debug, PartialEq, Eq)]
        struct DeclaredInputsSnapshot {
            input_files: Vec<InputFileRow>,
            reads: Vec<(String, i64, String, String, String)>,
            walk_state: Vec<(String, bool, bool, bool)>,
            path_probes: Vec<(String, String)>,
        }

        fn snapshot_declared_inputs(workspace: &WorkspaceAnalyzer) -> DeclaredInputsSnapshot {
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            let input_files = conn
                .prepare(
                    "SELECT hex(s.unit_key), f.input_ordinal, f.rel_path, f.source_role,
                            f.input_value_kind,
                            CASE WHEN f.input_value IS NULL THEN NULL
                                 WHEN typeof(f.input_value) = 'blob' THEN hex(f.input_value)
                                 ELSE CAST(f.input_value AS TEXT) END
                     FROM resolution_unit_summary_versions v
                     JOIN resolution_unit_summaries s USING(summary_id)
                     JOIN resolution_unit_summary_input_files f USING(summary_id)
                     WHERE v.valid_until IS NULL AND v.lang = 'rust'
                     ORDER BY 1, 2, 3, 4",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let reads = conn
                .prepare(
                    "SELECT hex(s.unit_key), r.read_ordinal, r.kind, hex(r.key_digest), hex(r.digest)
                     FROM resolution_unit_summary_versions v
                     JOIN resolution_unit_summaries s USING(summary_id)
                     JOIN resolution_unit_summary_reads r USING(summary_id)
                     WHERE v.valid_until IS NULL AND v.lang = 'rust'
                     ORDER BY 1, 2, 3, 4",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let walk_state = conn
                .prepare(
                    "SELECT hex(s.unit_key), w.forced, w.walk_unbounded, w.depth_capped
                     FROM resolution_unit_summary_versions v
                     JOIN resolution_unit_summaries s USING(summary_id)
                     JOIN rust_resolution_unit_summary_walk_state w USING(summary_id)
                     WHERE v.valid_until IS NULL AND v.lang = 'rust'
                     ORDER BY 1",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let path_probes = conn
                .prepare(
                    "SELECT hex(v.crate_key), p.probe_key
                     FROM rust_crate_versions v
                     JOIN rust_crate_path_probes p USING(topology_id)
                     WHERE v.valid_until IS NULL
                     ORDER BY 1, 2",
                )
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            DeclaredInputsSnapshot {
                input_files,
                reads,
                walk_state,
                path_probes,
            }
        }

        fn live_summary_ids(workspace: &WorkspaceAnalyzer) -> Vec<(String, i64)> {
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            conn.prepare(
                "SELECT hex(v.unit_key), v.summary_id
                 FROM resolution_unit_summary_versions v
                 WHERE v.valid_until IS NULL AND v.lang = 'rust'
                 ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        }

        let make_fixture = || {
            InlineTestProject::new()
                .file(
                    "orphan.rs",
                    "pub struct Orphan { pub value: i32 }\npub fn make() -> Orphan { Orphan { value: 1 } }\n",
                )
                .file("other.rs", "pub fn other() -> i32 { 2 }\n")
                .build()
        };

        let project = make_fixture();
        let cold =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("cold detached-only build");
        let cold_ids = live_summary_ids(&cold);
        assert_eq!(cold_ids.len(), 2, "expected two detached Rust units");
        let cold_snapshot = snapshot_declared_inputs(&cold);
        let mut root_probes: Vec<(&str, Option<&str>, bool)> = cold_snapshot
            .input_files
            .iter()
            .filter(|(_, _, _, role, _, _)| role == "path_probe")
            .map(|(_, _, rel_path, _, kind, value)| {
                (rel_path.as_str(), kind.as_deref(), value.is_some())
            })
            .collect();
        root_probes.sort_unstable();
        assert_eq!(
            root_probes,
            vec![
                ("orphan.rs", Some("fingerprint"), true),
                ("other.rs", Some("fingerprint"), true),
            ],
            "cold detached-only root path_probes must persist fingerprints, not absent"
        );
        drop(cold);

        let reopened =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("unchanged reopened detached-only build");
        let reopened_ids = live_summary_ids(&reopened);
        assert_eq!(
            cold_ids, reopened_ids,
            "unchanged reopen must reuse detached summaries without re-deriving"
        );
        let reopened_snapshot = snapshot_declared_inputs(&reopened);
        drop(reopened);

        let fresh_project = make_fixture();
        let fresh = WorkspaceAnalyzer::build_persisted(
            fresh_project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("fresh detached-only build");
        let fresh_snapshot = snapshot_declared_inputs(&fresh);

        assert_eq!(
            cold_snapshot, fresh_snapshot,
            "cold detached-only declared inputs must match a fresh build row by row"
        );
        assert_eq!(
            reopened_snapshot, fresh_snapshot,
            "unchanged reopened detached-only declared inputs must match a fresh build row by row"
        );
    }

    #[test]
    #[hardwon(
        "4bc856c8d60c: carried closure proof became stale when a later wave selected a new dependency topology"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn carried_proof_tracks_later_wave_topology() {
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='vector'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='b'}\n")
            .file("src/lib.rs", "use b::m; pub fn run() { m::item(); }\n")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
            .file("b/src/lib.rs", "pub use a::m;\n")
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
            .file("a/src/lib.rs", "pub mod m { pub fn item() {} }\npub mod anchor { pub struct Item; pub trait Trait {} }\nmod body;\n")
            .file("a/src/body.rs", "fn private_body() {}\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        fixture
            .file("a/src/body.rs")
            .write("fn private_body() { impl crate::anchor::Trait for crate::anchor::Item {} }\n")
            .unwrap();
        let updated = workspace.update(&BTreeSet::from([fixture.file("a/src/body.rs")]));
        assert_no_reuse_forced_work(&updated);
        let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
            brokk_bifrost_rust_analysis::RustAnalyzer,
        >(updated.analyzer())
        .unwrap();
        assert!(
            rust.inner.workspace_package_inventory_complete(),
            "later-wave verification must not mark inventory incomplete"
        );
        assert_eq!(
            live_summaries(&updated).len(),
            3,
            "all summaries must remain complete after the later wave"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        let evidence = |workspace: &WorkspaceAnalyzer| {
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            let mut statement = conn.prepare("SELECT t.crate_name,hex(t.topology_digest),t.inventory_complete,hex(s.output_digest),hex(s.summary_digest) FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id) JOIN resolution_unit_summary_versions sv ON sv.unit_key=v.crate_key AND sv.valid_until IS NULL JOIN resolution_unit_summaries s USING(summary_id) WHERE v.valid_until IS NULL AND t.target_kind='lib' ORDER BY t.crate_name").unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, bool>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(
            evidence(&updated),
            evidence(&fresh),
            "selected topology and summary proof identities must match fresh"
        );
        assert_vector_matches_fresh_store(&fixture, &updated);
    }

    #[test]
    #[hardwon(
        "#10979: a missing required Rust root recipe was accepted by the outgoing-call context"
    )]
    fn missing_root_recipe_makes_call_relations_incomplete() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='root_recipe'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "mod hidden;\npub use hidden::target as exported;\npub fn call() { exported(); }\n",
            )
            .file("src/hidden.rs", "pub fn target() {}\n")
            .build();
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationDiagnosticCode, CallRelationService,
        };
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
        let lookup = |workspace: &WorkspaceAnalyzer| {
            let analyzer = workspace.analyzer();
            let caller = analyzer
                .declarations(&fixture.file("src/lib.rs"))
                .into_iter()
                .find(|unit| unit.identifier() == "call")
                .unwrap();
            let scope = AnalyzerQueryScope::new(analyzer);
            CallRelationService::outgoing(analyzer, scope.token(), &caller, 16)
        };
        let control = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let expected = lookup(&control);
        assert!(!expected.cancelled && !expected.truncated, "{expected:#?}");
        assert!(expected.diagnostics.is_empty(), "{expected:#?}");
        assert!(
            expected.sites.iter().any(
                |site| site.callee.source().rel_path() == std::path::Path::new("src/hidden.rs")
            ),
            "{expected:#?}"
        );
        drop(control);

        let damaged = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let changed = damaged.store().unwrap().conn.execute(|conn| {
            conn.execute_batch("DROP TRIGGER resolution_identity_recipe_update_guard").unwrap();
            conn.execute(
                "UPDATE resolution_identities SET semantic_language=NULL, namespace=NULL, spelling=NULL
                 WHERE spelling='call'", [],
            ).unwrap()
        });
        assert!(
            changed > 0,
            "the fixture must lose a producer-registered route recipe"
        );
        let result = lookup(&damaged);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::AnalysisFailed),
            "a missing required recipe must report analysis failure: {result:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#13047: a carried detached unit recorded ancestor Cargo config inputs, so a scoped update re-keyed it"
    )]
    fn detached_configuration_inputs_match_fresh_after_scoped_update() {
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn rows(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, (i64, String, String)> {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT t.crate_name,s.summary_id,hex(s.lookup_digest),
                (SELECT json_group_array(json_array(source_role,rel_path)) FROM
                 (SELECT source_role,rel_path FROM resolution_unit_summary_input_files
                  WHERE summary_id=s.summary_id ORDER BY source_role,rel_path))
                FROM resolution_unit_summary_versions v
                JOIN resolution_unit_summaries s USING(summary_id)
                JOIN rust_crate_versions c ON c.workspace_id=v.workspace_id AND c.generation=v.generation
                  AND c.crate_key=v.unit_key AND c.valid_until IS NULL
                JOIN rust_crate_topologies t USING(topology_id)
                WHERE v.lang='rust' AND v.valid_until IS NULL AND t.target_kind='detached'")
                .unwrap().query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))
                .unwrap().collect::<rusqlite::Result<_>>().unwrap()
        }
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "pub fn app() {}\n")
            .file("nested/a.rs", "pub struct A;\n")
            .file("nested/deeper/b.rs", "pub struct B;\n")
            .file(
                "nested/.cargo/config.toml",
                "[build]\nrustflags=['--cfg', 'nested']\n",
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let before = rows(&workspace);
        assert_eq!(before.len(), 2);
        let source = project.file("src/lib.rs");
        std::fs::write(source.abs_path(), "pub fn app() { let _value = 1; }\n").unwrap();
        let updated = workspace.update(&BTreeSet::from([source]));
        let after = rows(&updated);
        let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let expected = rows(&fresh);
        for (name, (id, lookup, inputs)) in &after {
            eprintln!(
                "{name}: initial={:?}; updated={:?}; fresh={:?}",
                before[name], after[name], expected[name]
            );
            assert_eq!(inputs, &expected[name].2, "{name}: declared inputs");
            assert_eq!(lookup, &expected[name].1, "{name}: lookup digest");
            // IDs are store-local: compare with this store's fresh discovery.
            assert_eq!(*id, before[name].0, "{name}: detached unit was re-derived");
        }
        assert_eq!(after.len(), expected.len());
    }

    #[test]
    #[hardwon(
        "#12447: deleting rust-toolchain.toml failed workspace configuration capture instead of recording absence"
    )]
    fn deleted_workspace_configuration_matches_fresh_analysis() {
        // A listing whose ignore inputs are inside the capture race window is
        // deliberately uncertified, so its next update re-lists. Keep the
        // fixture under a parent this test owns, then age the Git exclude and
        // repository directories so the deletion update exercises the cached
        // membership patch rather than the fail-closed refresh.
        let temp = tempfile::tempdir().unwrap();
        let _env = brokk_bifrost_core::analyzer::project::IgnoreTestEnvironment::new(
            &temp.path().join("home"),
        );
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        for (rel_path, contents) in [
            (
                "Cargo.toml",
                "[package]\nname='config_deletion'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "pub fn probe() {}\n"),
            ("rust-toolchain.toml", "[toolchain]\nchannel='1.81.0'\n"),
            (
                ".cargo/config.toml",
                "[build]\nrustflags=['--cfg', 'configured']\n",
            ),
            (".cargo/config", "[build]\nrustflags=['--cfg', 'legacy']\n"),
            ("removed/a.rs", "pub struct A;\n"),
            ("removed/b.rs", "pub struct B;\n"),
            ("removed/c.rs", "pub struct C;\n"),
        ] {
            brokk_bifrost_core::analyzer::model::ProjectFile::new(root.clone(), rel_path)
                .write(contents)
                .unwrap();
        }
        crate::inline_project::init_git_repo_with_identity(&root);
        crate::inline_project::run_git(&root, &["add", "-A"]);
        crate::inline_project::run_git(&root, &["commit", "-m", "initial commit"]);
        // Every ignore input is under this private parent, so a quiet window
        // certifies them without depending on the shared temporary directory.
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let cache = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::project::WorkspaceFileListingCache::new(root.clone()),
        );
        let project = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::with_cached_listing(
                &root,
                std::sync::Arc::clone(&cache),
            )
            .unwrap(),
        );
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.clone(), AnalyzerConfig::default()).unwrap();
        let walks = cache.walk_count();
        let deleted = BTreeSet::from([
            brokk_bifrost_core::analyzer::model::ProjectFile::new(
                root.clone(),
                "rust-toolchain.toml",
            ),
            brokk_bifrost_core::analyzer::model::ProjectFile::new(
                root.clone(),
                ".cargo/config.toml",
            ),
            brokk_bifrost_core::analyzer::model::ProjectFile::new(root.clone(), ".cargo/config"),
            brokk_bifrost_core::analyzer::model::ProjectFile::new(root.clone(), "removed/a.rs"),
            brokk_bifrost_core::analyzer::model::ProjectFile::new(root.clone(), "removed/b.rs"),
            brokk_bifrost_core::analyzer::model::ProjectFile::new(root.clone(), "removed/c.rs"),
        ]);
        for file in &deleted {
            std::fs::remove_file(file.abs_path()).unwrap();
        }
        std::fs::remove_dir(root.join("removed")).unwrap();
        let updated = workspace.update(&deleted);
        assert_eq!(
            cache.walk_count(),
            walks,
            "deletions must patch the listing"
        );
        let listing =
            brokk_bifrost_core::analyzer::project::Project::all_files_shared(project.as_ref())
                .unwrap();
        assert!(deleted.iter().all(|file| !listing.contains(file)));
        let context = std::sync::Arc::new(
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext::default(),
        );
        let attribution = context.enter();
        updated.analyzer().begin_query(&context);
        let mut actual = updated
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.identifier().to_string())
            .collect::<Vec<_>>();
        let error = context.store_error();
        updated.analyzer().end_query(&context);
        drop(attribution);
        assert!(error.is_none(), "{error:?}");
        assert!(!actual.is_empty());
        let fresh = WorkspaceAnalyzer::build_ephemeral_footgun(
            std::sync::Arc::new(
                brokk_bifrost_analysis::TestProject::from_root_with_inferred_languages(
                    root.clone(),
                )
                .unwrap(),
            ),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let mut expected = fresh
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .map(|unit| unit.identifier().to_string())
            .collect::<Vec<_>>();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
    }

    #[test]
    #[hardwon("#10381: any Cargo.toml edit invalidated every Rust unit summary")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_feature_projection_tracks_consumers_and_config_candidates() {
        fn fixture(
            sibling: &str,
            member: Option<&str>,
        ) -> crate::inline_project::BuiltInlineTestProject {
            let mut project = InlineTestProject::new()
                .file("Cargo.toml", "[workspace]\nmembers=['a','consumer','sibling','unrelated','members/*']\nexclude=['shared']\nresolver='2'\n")
                .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../shared',default-features=false}\n[features]\nmember_only=[]\n")
                .file("a/src/lib.rs", "pub use shared::Always;\n")
                .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
                .file("consumer/src/lib.rs", "pub use a::Always;\n")
                .file("sibling/Cargo.toml", sibling)
                .file("sibling/src/lib.rs", "pub fn sibling() {}\n")
                .file("unrelated/Cargo.toml", "[package]\nname='unrelated'\nversion='0.1.0'\nedition='2021'\n")
                .file("unrelated/src/lib.rs", "pub use std::vec::Vec; pub fn unrelated() {}\n")
                .file("shared/Cargo.toml", "[package]\nname='shared'\nversion='0.1.0'\nedition='2021'\n[features]\nx=[]\n")
                .file("shared/src/lib.rs", "pub struct Always;\n")
                .file("island/Cargo.toml", "[package]\nname='island'\nversion='0.1.0'\nedition='2021'\n[workspace]\n")
                .file("island/src/lib.rs", "pub fn island() {}\n")
                .file("orphan.rs", "pub fn detached() {}\n");
            if let Some(member) = member {
                project = project
                    .file("members/new/Cargo.toml", member)
                    .file("members/new/src/lib.rs", "pub fn added() {}\n");
            }
            project.build()
        }
        fn assert_ready(workspace: &WorkspaceAnalyzer) {
            let context = std::sync::Arc::new(
                brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext::default(),
            );
            let attribution = context.enter();
            workspace.analyzer().begin_query(&context);
            let update_error = context.store_error();
            workspace.analyzer().end_query(&context);
            drop(attribution);
            assert!(
                workspace.test_pending_update_paths().is_empty(),
                "update did not apply: {update_error:?}; pending={:?}",
                workspace.test_pending_update_paths()
            );
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn projections(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, (Vec<u8>, bool)> {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT t.crate_name,p.projection_digest,p.complete FROM rust_feature_projections p
                JOIN rust_crate_versions v ON v.workspace_id=p.workspace_id AND v.generation=p.generation AND v.crate_key=p.unit_key
                JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL AND t.target_kind='lib' ORDER BY t.crate_name")
                .unwrap().query_map([], |row| Ok((row.get::<_, String>(0)?, (row.get(1)?, row.get(2)?))))
                .unwrap().collect::<rusqlite::Result<_>>().unwrap()
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn unit_rows(workspace: &WorkspaceAnalyzer) -> Vec<(String, String)> {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT t.crate_name,json_array(hex(s.lookup_digest),hex(s.output_digest),s.complete,
                (SELECT json_group_array(json_array(input_ordinal,rel_path,source_role)) FROM
                    (SELECT input_ordinal,rel_path,source_role FROM resolution_unit_summary_input_files WHERE summary_id=s.summary_id ORDER BY input_ordinal)))
                FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id)
                JOIN rust_crate_versions c ON c.workspace_id=v.workspace_id AND c.generation=v.generation AND c.crate_key=v.unit_key AND c.valid_until IS NULL
                JOIN rust_crate_topologies t USING(topology_id)
                WHERE v.lang='rust' AND v.valid_until IS NULL AND t.target_kind='lib' ORDER BY t.crate_name")
                .unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?)))
                .unwrap().collect::<rusqlite::Result<_>>().unwrap()
        }
        let sibling = "[package]\nname='sibling'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../shared',default-features=false}\n";
        let project = fixture(sibling, None);
        let mut workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        // Members already activate every declared feature, even without this request.
        let before_member_request = projections(&workspace);
        let before_member_rows = live_summaries(&workspace);
        let consumer_manifest = project.file("consumer/Cargo.toml");
        let original_consumer = std::fs::read_to_string(consumer_manifest.abs_path()).unwrap();
        std::fs::write(
            consumer_manifest.abs_path(),
            original_consumer.replace(
                "a={path='../a'}",
                "a={path='../a',features=['member_only']}",
            ),
        )
        .unwrap();
        workspace = workspace.update(&BTreeSet::from([consumer_manifest.clone()]));
        assert_eq!(before_member_request, projections(&workspace));
        assert_eq!(before_member_rows["a"], live_summaries(&workspace)["a"]);
        std::fs::write(consumer_manifest.abs_path(), original_consumer).unwrap();
        workspace = workspace.update(&BTreeSet::from([consumer_manifest]));
        let detached_summary = |workspace: &WorkspaceAnalyzer| -> i64 {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.query_row("SELECT s.summary_id FROM resolution_unit_summary_versions s
                JOIN rust_crate_versions v ON v.workspace_id=s.workspace_id AND v.generation=s.generation AND v.crate_key=s.unit_key
                JOIN rust_crate_topologies t USING(topology_id)
                WHERE s.lang='rust' AND s.valid_until IS NULL AND v.valid_until IS NULL
                  AND t.target_kind='detached' AND t.crate_name='orphan.rs'", [], |row| row.get(0)).unwrap()
        };
        let carried = detached_summary(&workspace);
        let source = project.file("a/src/lib.rs");
        std::fs::write(
            source.abs_path(),
            "pub use shared::Always;\n// scoped body change\n",
        )
        .unwrap();
        workspace = workspace.update(&BTreeSet::from([source.clone()]));
        assert_ready(&workspace);
        assert_eq!(
            carried,
            detached_summary(&workspace),
            "a scoped pass must retain an unreached detached summary"
        );
        std::fs::write(source.abs_path(), "pub use shared::Always;\n").unwrap();
        workspace = workspace.update(&BTreeSet::from([source]));
        assert_ready(&workspace);
        let initial = live_summaries(&workspace);
        let initial_features = projections(&workspace);
        let toolchain = project.file("rust-toolchain.toml");
        for channel in ["1.80.0", "1.81.0"] {
            std::fs::write(
                toolchain.abs_path(),
                format!("[toolchain]\nchannel='{channel}'\n"),
            )
            .unwrap();
            workspace = workspace.update(&BTreeSet::from([toolchain.clone()]));
            assert_eq!(
                initial,
                live_summaries(&workspace),
                "stdlib pack selection is not a crate summary input"
            );
        }
        let manifest = project.file("sibling/Cargo.toml");
        std::fs::write(manifest.abs_path(), format!("{sibling}# unrelated edit\n")).unwrap();
        workspace = workspace.update(&BTreeSet::from([manifest.clone()]));
        let unchanged = live_summaries(&workspace);
        assert_eq!(initial_features, projections(&workspace));
        for name in ["a", "shared", "unrelated", "island"] {
            assert_eq!(
                initial[name], unchanged[name],
                "{name}: sibling comment invalidated a summary"
            );
        }
        let changed = sibling.replace(
            "default-features=false",
            "default-features=false,features=['x']",
        );
        std::fs::write(manifest.abs_path(), &changed).unwrap();
        workspace = workspace.update(&BTreeSet::from([manifest.clone()]));
        assert_ready(&workspace);
        let unified = projections(&workspace);
        let feature_rows: Vec<String> = workspace.store().unwrap().read_conn().unwrap()
            .prepare("SELECT json_array(manifest_path,json(features),complete) FROM rust_feature_projection_packages ORDER BY unit_key,manifest_path").unwrap()
            .query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let summaries = live_summaries(&workspace);
        for name in ["a", "shared"] {
            assert_ne!(
                initial_features[name].0, unified[name].0,
                "{name}: shared features must move the projection: initial={initial_features:?}; final={unified:?}; rows={feature_rows:?}"
            );
            assert_ne!(
                unchanged[name].0, summaries[name].0,
                "{name}: changed projection must invalidate the summary"
            );
        }
        assert_eq!(
            unchanged["a"].1, summaries["a"].1,
            "direct dependent output remains equal"
        );
        assert_eq!(initial_features["consumer"], unified["consumer"]);
        assert_eq!(
            unchanged["consumer"], summaries["consumer"],
            "indirect feature changes stop at equal direct output"
        );
        assert_eq!(initial_features["unrelated"], unified["unrelated"]);
        assert_eq!(unchanged["unrelated"], summaries["unrelated"]);
        let fresh = fixture(&changed, None);
        let fresh_workspace = fresh.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(unified, projections(&fresh_workspace));
        assert_eq!(unit_rows(&workspace), unit_rows(&fresh_workspace));
        assert_eq!(
            summaries
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect::<BTreeMap<_, _>>(),
            live_summaries(&fresh_workspace)
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect()
        );

        // Admission through an existing glob must refresh discovery before lookup.
        std::fs::write(manifest.abs_path(), sibling).unwrap();
        workspace = workspace.update(&BTreeSet::from([manifest]));
        let before_glob = projections(&workspace);
        let new_fixture = fixture(
            sibling,
            Some(
                "[package]\nname='new_member'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared={path='../../shared',features=['x']}\n",
            ),
        );
        for path in ["members/new/Cargo.toml", "members/new/src/lib.rs"] {
            let destination = project.root().join(path);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::copy(new_fixture.root().join(path), &destination).unwrap();
        }
        workspace = workspace.update(&BTreeSet::from([
            project.file("members/new/Cargo.toml"),
            project.file("members/new/src/lib.rs"),
        ]));
        assert_ne!(before_glob["a"].0, projections(&workspace)["a"].0);
        let fresh_workspace = new_fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(projections(&workspace), projections(&fresh_workspace));
        assert_eq!(unit_rows(&workspace), unit_rows(&fresh_workspace));
        let before_redundant = live_summaries(&workspace);
        let before_redundant_features = projections(&workspace);
        let sibling_file = project.file("sibling/Cargo.toml");
        std::fs::write(sibling_file.abs_path(), &changed).unwrap();
        workspace = workspace.update(&BTreeSet::from([sibling_file]));
        assert_eq!(
            before_redundant_features,
            projections(&workspace),
            "the glob member already enabled x"
        );
        assert_eq!(before_redundant["a"], live_summaries(&workspace)["a"]);

        // Config candidates are scoped to the build root; legacy wins at its level.
        let island_before = live_summaries(&workspace);
        let before_config_rows = unit_rows(&workspace);
        let modern = project.file("island/.cargo/config.toml");
        std::fs::create_dir_all(modern.abs_path().parent().unwrap()).unwrap();
        std::fs::write(
            modern.abs_path(),
            "[build]\nrustflags=['--cfg','island_flag']\n",
        )
        .unwrap();
        workspace = workspace.update(&BTreeSet::from([modern.clone()]));
        let modern_rows = live_summaries(&workspace);
        assert_ne!(island_before["island"].0, modern_rows["island"].0);
        assert_eq!(island_before["a"], modern_rows["a"]);
        let legacy = project.file("island/.cargo/config");
        std::fs::write(
            legacy.abs_path(),
            "[build]\nrustflags=['--cfg','legacy_flag']\n",
        )
        .unwrap();
        workspace = workspace.update(&BTreeSet::from([legacy.clone()]));
        let legacy_rows = live_summaries(&workspace);
        std::fs::write(
            modern.abs_path(),
            "[build]\nrustflags=['--cfg','ignored_flag']\n",
        )
        .unwrap();
        workspace = workspace.update(&BTreeSet::from([modern.clone()]));
        assert_eq!(legacy_rows["island"], live_summaries(&workspace)["island"]);
        // Keep this full refresh focused on feature projections; incremental
        // configuration deletion is covered by
        // deleted_workspace_configuration_matches_fresh_analysis.
        std::fs::remove_file(legacy.abs_path()).unwrap();
        workspace = workspace.update_all();
        assert_ready(&workspace);
        assert_ne!(
            legacy_rows["island"].0,
            live_summaries(&workspace)["island"].0
        );
        assert_eq!(island_before["a"], live_summaries(&workspace)["a"]);
        std::fs::remove_file(modern.abs_path()).unwrap();
        workspace = workspace.update_all();
        assert_ready(&workspace);
        assert_eq!(before_config_rows, unit_rows(&workspace));
        assert_eq!(
            island_before["island"].1,
            live_summaries(&workspace)["island"].1
        );
        assert_eq!(island_before["a"], live_summaries(&workspace)["a"]);

        let opaque = fixture(
            &changed,
            Some(
                "[package]\nname='new_member'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmissing={path='../../missing'}\n",
            ),
        );
        let opaque_manifest = project.file("members/new/Cargo.toml");
        std::fs::remove_file(opaque_manifest.abs_path()).unwrap();
        std::fs::copy(
            opaque.root().join("members/new/Cargo.toml"),
            opaque_manifest.abs_path(),
        )
        .unwrap();
        workspace = workspace.update(&BTreeSet::from([opaque_manifest]));
        let opaque_workspace = opaque.certified_workspace_analyzer(AnalyzerConfig::default());
        assert!(!projections(&opaque_workspace)["shared"].1);
        assert!(!projections(&workspace)["shared"].1);
        assert_eq!(projections(&workspace), projections(&opaque_workspace));
        assert_eq!(unit_rows(&workspace), unit_rows(&opaque_workspace));
        let conn = opaque_workspace.store().unwrap().read_conn().unwrap();
        let reasons: Vec<String> = conn
            .prepare("SELECT DISTINCT reason FROM rust_feature_projections WHERE complete=0")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(reasons, ["activation_not_established"]);
    }

    fn select_export_endpoints(conn: &rusqlite::Connection) {
        // Populate the pooled connection's existing revisioned selection table
        // without dropping `selected_workspace_file_versions`, whose `revision`
        // column is read by subsequent store queries on the same connection.
        conn.execute_batch(
            "DELETE FROM selected_workspace_revisions;
INSERT INTO selected_workspace_revisions(workspace_id, lang, generation, revision)
SELECT DISTINCT workspace_id, lang, generation, revision FROM workspace_heads;
CREATE TEMP VIEW IF NOT EXISTS test_export_endpoints AS SELECT e.*, a.blob_id AS endpoint_blob, d.dense_id AS endpoint_site
                   FROM resolution_unit_summary_exports e
                   JOIN selected_unit_member_blobs a ON a.summary_id=e.summary_id AND a.member_ordinal=e.declaration_member_ordinal
                   JOIN surface_dense d ON d.blob_id=a.blob_id AND d.id_space=0 AND d.surface_ordinal=e.site_surface_ordinal
                   WHERE e.target_kind='own'
                   UNION ALL
                   SELECT e.*, r.blob_id, target.declaration_site
                   FROM resolution_unit_summary_exports e
                   JOIN resolution_unit_summary_versions v ON v.valid_until IS NULL
                   JOIN rust_resolution_unit_summary_exports target ON target.summary_id=v.summary_id
                     AND target.namespace=e.namespace AND target.origin='declaration'
                     AND EXISTS (SELECT 1 FROM rust_resolution_unit_summary_exports child
                       WHERE child.summary_id=e.summary_id AND child.identity_id=e.identity_id
                         AND child.namespace=e.namespace AND child.alias_dependency_ordinal=e.alias_dependency_ordinal
                         AND child.origin<>'declaration' AND child.target_unit_key=v.unit_key
                         AND child.target_module_path=target.module_path AND child.target_name=target.name)
                   /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
                   JOIN resolution_unit_summary_members r ON r.summary_id=target.summary_id AND r.member_ordinal=target.declaration_member_ordinal
                   WHERE e.target_kind='foreign';").unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn manifest_feature_toggle_local_import_matches_cold() {
        let manifest = "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\ndep={path=\"dep\"}\n";
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", manifest)
            .file(
                "src/lib.rs",
                "pub fn run() { #[cfg(feature = \"f\")] use dep::thing; thing(); }\n",
            )
            .file(
                "dep/Cargo.toml",
                "[package]\nname=\"dep\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("dep/src/lib.rs", "pub fn thing() {}\n")
            .build();
        let state = |workspace: &WorkspaceAnalyzer| {
            let answer = crate::searchtools::get_definitions_by_reference(
                workspace.analyzer(),
                crate::searchtools::GetDefinitionByReferenceParams {
                    references: vec![crate::searchtools::DefinitionContextReferenceQuery {
                        symbol: "app.run".into(),
                        context: "thing();".into(),
                        target: "thing".into(),
                    }],
                },
            );
            let conn = workspace.store().unwrap().read_conn().unwrap();
            let routes = conn
                .prepare(
                    "SELECT route.module_path, route.bound_name, route.target_module_path,
                        route.target_name, json(context.cfg_atoms)
                 FROM rust_resolution_unit_summary_import_routes route
                 JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                 JOIN resolution_unit_summary_versions version USING(summary_id)
                 WHERE version.valid_until IS NULL AND context.crate_name='app'
                   AND context.target_kind='lib' AND route.bound_name='thing'
                 ORDER BY route.module_path, route.binder_scope, route.route_ordinal",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (routes, serde_json::to_value(answer).unwrap())
        };
        let mut warm = fixture.workspace_analyzer(AnalyzerConfig::default());
        let initial = state(&warm);
        assert!(
            initial.1["results"][0]["definitions"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{initial:#?}"
        );
        for enabled in [true, false, true] {
            let declaration = if enabled { "[features]\nf=[]\n" } else { "" };
            let file = fixture.file("Cargo.toml");
            file.write(format!("{manifest}{declaration}")).unwrap();
            warm = warm.update(&BTreeSet::from([file]));
            let actual = state(&warm);
            let cold = state(&fixture.workspace_analyzer(AnalyzerConfig::default()));
            assert_eq!(
                actual, cold,
                "manifest-only f={enabled}: warm import routes/context and dependent answer must equal cold"
            );
            assert_eq!(
                !actual.0.is_empty(),
                enabled,
                "local import route activation f={enabled}: {actual:#?}"
            );
            eprintln!("manifest-only feature f={enabled}: routes and dependent answer {actual:#?}");
            for route in &actual.0 {
                let atoms: Vec<String> = serde_json::from_str(&route.4).unwrap();
                assert_eq!(
                    atoms.iter().any(|atom| atom == "feature = \"f\""),
                    enabled,
                    "{actual:#?}"
                );
            }
            let definitions = actual.1["results"][0]["definitions"].as_array();
            assert_eq!(
                definitions
                    .is_some_and(|definitions| definitions.iter().any(|d| d["fqn"] == "dep.thing")),
                enabled,
                "{actual:#?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn previous_summary_version_rederives_summary_representations() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"summary_upgrade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "#[cfg(any())] mod inactive;\n#[cfg(any())] mod absent;\npub use missing::Thing;\n",
            )
            .file("src/inactive.rs", "pub struct Inactive;")
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
                .unwrap()
        };
        let workspace = build();
        {
            let store = workspace.store().unwrap();
            store
                .conn
                .execute(|conn| {
                    let _fixture =
                        brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(
                            conn,
                        );
                    conn.execute("UPDATE resolution_unit_summaries SET derivation_identity=?1 WHERE lang='rust'", [brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token()])?;
                    conn.execute_batch("UPDATE resolution_unit_summaries SET interface_digest=NULL,
                     summary_digest=CAST(printf('%032x', summary_id) AS BLOB),
                     lookup_digest=CAST(printf('%032x', summary_id) AS BLOB)
                 WHERE lang='rust';
                DELETE FROM rust_resolution_unit_summary_inactive_placements;
                DELETE FROM resolution_unit_summary_input_files;
                DELETE FROM rust_resolution_unit_summary_public_surface_gaps;
                UPDATE rust_resolution_unit_summary_contexts SET broad_complete=0;",
                    )
                })
                .unwrap();
        }
        drop(workspace);
        let workspace = build();
        let store = workspace.store().unwrap();
        let measurements = store.take_rust_staged_measurements_for_test();
        let forced = measurements
            .iter()
            .filter(|entry| entry.forced_summary_products)
            .count();
        eprintln!("C2 producer-rotation forced derivations={forced}; products={measurements:?}");
        // #11173: the upgrade above rotates ALL Rust summaries, including
        // the inactive file's separate detached owner. Both changed producers
        // require regeneration; this is recovery, not ordinary warm reuse.
        assert_eq!(
            measurements
                .iter()
                .filter(|entry| entry.forced_summary_products
                    && entry.crate_name == "summary_upgrade"
                    && entry.target_kind == "lib")
                .count(),
            1,
            "the upgraded library regenerates once: {measurements:?}"
        );
        assert_eq!(
            measurements
                .iter()
                .filter(|entry| entry.forced_summary_products
                    && entry.crate_name == "src/inactive.rs"
                    && entry.target_kind == "detached")
                .count(),
            1,
            "the upgraded detached owner regenerates once: {measurements:?}"
        );
        assert_eq!(
            forced, 2,
            "both rotated owners regenerate through ordinary workers: {measurements:?}"
        );
        assert_eq!(
            measurements.len(),
            2,
            "no other owner needs products: {measurements:?}"
        );
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let versions = conn.prepare("SELECT summaries.summary_id,summaries.derivation_identity FROM resolution_unit_summary_versions versions JOIN resolution_unit_summaries summaries USING(summary_id) WHERE versions.valid_until IS NULL AND summaries.lang='rust'")
            .unwrap().query_map([], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,[u8;32]>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(!versions.is_empty());
        assert_eq!(conn.query_row("SELECT count(*) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND s.interface_digest IS NULL", [], |row| row.get::<_,i64>(0)).unwrap(), 0,
            "old NULL interfaces must not be reused; re-derivation fills the digest");
        assert!(
            versions.iter().all(|(_, version)| *version
                == brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity()),
            "live summaries: {versions:?}"
        );
        let inputs = conn
            .prepare("SELECT rel_path FROM resolution_unit_summary_input_files WHERE source_role='inactive_source' ORDER BY rel_path")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(inputs, ["src/inactive.rs"]);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn persisted_input_files_are_the_declared_list_that_placements_reference() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"declared\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "#[cfg(any())] mod zeta;\n#[cfg(any())] mod alpha;\n",
            )
            .file("src/alpha.rs", "pub struct Alpha;")
            .file("src/zeta.rs", "pub struct Zeta;")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let files = conn
            .prepare("SELECT input_ordinal, source_role, rel_path FROM resolution_unit_summary_input_files WHERE source_role='inactive_source' ORDER BY summary_id, input_ordinal")
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            files,
            [
                // Canonical cargo_config roles precede the inactive sources.
                (2, "inactive_source".to_owned(), "src/alpha.rs".to_owned()),
                (3, "inactive_source".to_owned(), "src/zeta.rs".to_owned()),
            ]
        );
        let placed = conn
            .prepare("SELECT placements.module_path, files.rel_path FROM rust_resolution_unit_summary_inactive_placements placements JOIN resolution_unit_summary_input_files files ON files.summary_id = placements.summary_id AND files.input_ordinal = placements.input_file_ordinal ORDER BY placements.module_path")
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            placed,
            [
                ("crate::alpha".to_owned(), "src/alpha.rs".to_owned()),
                ("crate::zeta".to_owned(), "src/zeta.rs".to_owned()),
            ]
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn previous_summary_version_rederives_binding_authority() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"binding_upgrade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod inner { pub fn run() {} pub struct Item; }\nuse inner::*;\npub use inner::run as again;\nmod missing_file;\n",
            )
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
                .unwrap()
        };
        let workspace = build();
        {
            let store = workspace.store().unwrap();
            store
                .conn
                .execute(|conn| {
                    let _fixture =
                        brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(
                            conn,
                        );
                    conn.execute("UPDATE resolution_unit_summaries SET derivation_identity=?1 WHERE lang='rust'", [brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token()])?;
                    conn.execute_batch("UPDATE resolution_unit_summaries SET
                     lookup_digest=CAST(printf('%032x', summary_id) AS BLOB),
                     summary_digest=CAST(printf('%032x', summary_id) AS BLOB)
                 WHERE lang='rust';
                DELETE FROM rust_resolution_unit_summary_binding_blockers;
                DELETE FROM rust_resolution_unit_summary_binding_alternatives;
                DELETE FROM rust_resolution_unit_summary_binding_names;
                DELETE FROM rust_resolution_unit_summary_binding_owners;",
                    )
                })
                .unwrap();
        }
        drop(workspace);
        let workspace = build();
        let store = workspace.store().unwrap();
        // The differential compares every copied row with its topology row.
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let live = conn.prepare("SELECT summaries.summary_id, summaries.derivation_identity,
                    (SELECT count(*) FROM rust_resolution_unit_summary_binding_owners o WHERE o.summary_id=summaries.summary_id),
                    (SELECT count(*) FROM rust_resolution_unit_summary_binding_names n WHERE n.summary_id=summaries.summary_id),
                    (SELECT count(*) FROM rust_resolution_unit_summary_binding_alternatives a WHERE a.summary_id=summaries.summary_id)
             FROM resolution_unit_summary_versions versions JOIN resolution_unit_summaries summaries USING(summary_id)
             WHERE versions.valid_until IS NULL AND summaries.lang='rust'")
            .unwrap().query_map([], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,[u8;32]>(1)?,row.get::<_,i64>(2)?,row.get::<_,i64>(3)?,row.get::<_,i64>(4)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(!live.is_empty());
        assert!(
            live.iter()
                .all(|(_, version, owners, names, alternatives)| {
                    *version
                        == brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity()
                        && *owners > 0
                        && *names > 0
                        && *alternatives > 0
                }),
            "every live summary re-derives its binding authority: {live:?}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn cfg_alternative_declarations_keep_every_binding_row() {
        // Two statically active cfg alternatives of one module each declare `g1`, and
        // one glob import reaches both. Same-module duplicates collapse in the
        // topology itself, so the alternatives differ by module.
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers = [\"dep\", \"app\"]\nresolver = \"2\"\n")
            .file(
                "dep/Cargo.toml",
                "[package]\nname = \"cfg_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "dep/src/lib.rs",
                "#[cfg(all())]\nmod left { pub fn g1() {} }\n#[cfg(not(any()))]\nmod right { pub fn g1() {} }\npub use left::*;\npub use right::*;\n",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname = \"cfg_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ncfg_dep = { path = \"../dep\" }\n",
            )
            .file("app/src/lib.rs", "pub use cfg_dep::g1;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        // The differential proves the mirror equals the topology rows, multiplicity included.
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let rows = |crate_name: &str, origin: &str| {
            conn.prepare(
                "SELECT a.target_form, a.target_module_path, a.target_site, a.target_form='foreign'
                 FROM rust_resolution_unit_summary_binding_alternatives a
                 JOIN resolution_unit_summary_versions v ON v.summary_id=a.summary_id AND v.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=a.summary_id
                 JOIN rust_resolution_unit_summary_binding_owners o ON o.summary_id=a.summary_id AND o.owner_handle=a.owner_handle
                 WHERE c.crate_name=?1 AND c.target_kind='lib' AND o.module_path='crate' AND o.kind='module'
                   AND a.name='g1' AND a.namespace='value' AND a.origin=?2
                 ORDER BY a.target_module_path",
            )
            .unwrap()
            .query_map([crate_name, origin], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let own = rows("cfg_dep", "glob");
        assert_eq!(own.len(), 2, "cfg_dep glob alternatives: {own:?}");
        assert!(
            own.iter().all(|row| row.0 == "local_site" && !row.3),
            "{own:?}"
        );
        assert_eq!(
            own.iter().map(|row| row.1.as_str()).collect::<Vec<_>>(),
            ["crate::left", "crate::right"]
        );
        assert_ne!(own[0].2, own[1].2, "distinct dense sites: {own:?}");
        // The importing crate names them by unit key and module path; both stay,
        // and a consumer of the name `g1` must treat it as ambiguous.
        let foreign = rows("cfg_app", "named_import");
        assert_eq!(foreign.len(), 2, "cfg_app alternatives: {foreign:?}");
        assert!(
            foreign
                .iter()
                .all(|row| row.0 == "foreign" && row.3 && row.2.is_none())
        );
    }

    #[hardwon(
        "#11173: a binding-authority mirror attached a declaration to an identical file in another module"
    )]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn binding_authority_mirror_places_identical_files_in_their_own_module() {
        // `a.rs` and `b.rs` are byte-identical, so they share one blob, yet they are
        // distinct members placed in distinct modules. A declaration is attached to
        // the member its module path places, never to the first member of its blob.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"twins\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "mod a;\nmod b;\npub use a::Item as AItem;\npub use b::Item as BItem;\n",
            )
            .file("src/a.rs", "pub struct Item;\n")
            .file("src/b.rs", "pub struct Item;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let rows = conn
            .prepare(
                "SELECT a.name, a.target_module_path, tm.rel_path
                 FROM rust_resolution_unit_summary_binding_alternatives a
                 JOIN resolution_unit_summary_versions v ON v.summary_id=a.summary_id AND v.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=a.summary_id
                 LEFT JOIN resolution_unit_summary_members tm ON tm.summary_id=a.summary_id AND tm.member_ordinal=a.target_member_ordinal
                 WHERE c.crate_name='twins' AND a.name IN ('AItem', 'BItem')
                 ORDER BY a.name, a.target_module_path, tm.rel_path",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        let expected = BTreeSet::from([
            (
                "AItem".to_owned(),
                "crate::a".to_owned(),
                Some("src/a.rs".to_owned()),
            ),
            (
                "BItem".to_owned(),
                "crate::b".to_owned(),
                Some("src/b.rs".to_owned()),
            ),
        ]);
        assert_eq!(rows, expected);
    }

    #[hardwon(
        "#11173: identical macro_export twins in two modules must be analyzed and named deterministically"
    )]
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn binding_authority_mirror_names_identical_macro_export_twins_by_lowest_path() {
        // A `#[macro_export]` macro is re-homed to the crate root, so its topology
        // row names no declaring module. `a.rs` and `b.rs` are byte-identical and
        // both declare `m` in the crate root: one blob, one dense site, two members
        // placed in two modules. They are twins in ONE module (the crate root), so
        // the same-bytes-declare-once rule names the lowest rel_path, and the
        // choice changes only provenance. rustc rejects the duplicate (E0428), but
        // an invalid crate is analyzed, not refused: the build must succeed, the
        // differential must agree, and the choice must be deterministic.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"macro_twins\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "mod a;\nmod b;\npub use crate::m as mm;\n")
            .file(
                "src/a.rs",
                "#[macro_export]\nmacro_rules! m { () => {}; }\n",
            )
            .file(
                "src/b.rs",
                "#[macro_export]\nmacro_rules! m { () => {}; }\n",
            )
            .build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("an invalid crate with identical macro_export twins is still analyzed");
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let paths = conn
            .prepare(
                "SELECT DISTINCT tm.rel_path
                 FROM rust_resolution_unit_summary_binding_alternatives a
                 JOIN resolution_unit_summary_versions v ON v.summary_id=a.summary_id AND v.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=a.summary_id
                 JOIN resolution_unit_summary_members tm ON tm.summary_id=a.summary_id AND tm.member_ordinal=a.target_member_ordinal
                 WHERE c.crate_name='macro_twins' AND a.name IN ('m', 'mm') AND a.namespace='macro'",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        assert_eq!(paths, BTreeSet::from(["src/a.rs".to_owned()]));
    }

    fn lane2_fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"mid\", \"kernel\"]\nresolver = \"2\"\n\
                 [dependencies]\nmid = { path = \"mid\" }\n",
            )
            .file("src/lib.rs", "pub use mid::Named;\npub use mid::Extra;\npub use mid::Ev;\n")
            .file(
                "mid/Cargo.toml",
                "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nkernel = { path = \"../kernel\" }\n",
            )
            .file(
                "mid/src/lib.rs",
                "pub use kernel::provider::*;\npub use kernel::rival::*;\npub use kernel::event::*;\n\
                 pub use kernel::provider::Extra as Named;\npub use kernel::m as mm;\npub use kernel::Dup;\n",
            )
            .file(
                "kernel/Cargo.toml",
                "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "kernel/src/lib.rs",
                "macro_rules! generate { ($($item:item)*) => { $(#[cfg(all())] $item)* }; }\n\
                 pub mod provider;\npub mod rival;\npub mod event;\nmod a;\nmod b;\n\
                 // An invalid crate is still analyzed: two included files (two blobs) each declare\n\
                 // `Dup` in the root module. Binding publication keeps ONE alternative, so the\n\
                 // rankless count stays 1 and the own-duplicate gap carries the conflict. A count\n\
                 // of 2 is not reachable from source; commit 3 tests it on rows.\n\
                 include!(\"dup_a.rs\");\ninclude!(\"dup_b.rs\");\n",
            )
            .file(
                "kernel/src/provider.rs",
                "generate! { pub struct Extra; pub(crate) struct Hidden; pub mod inner {} }\n",
            )
            .file("kernel/src/rival.rs", "generate! { pub struct Extra; }\n")
            .file("kernel/src/dup_a.rs", "pub struct Dup;\n")
            .file("kernel/src/dup_b.rs", "pub struct Dup;\npub struct Other;\n")
            .file("kernel/src/event.rs", "pub struct Ev;\nunknown!();\n")
            .file("kernel/src/a.rs", "#[macro_export]\nmacro_rules! m { () => {}; }\n")
            .file("kernel/src/b.rs", "#[macro_export]\nmacro_rules! m { () => {}; }\n")
            .build()
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "test-only reader differential")]
    fn m6_reader_seven_foreign_captures_equal_topology_and_feed_equal_rows() {
        use brokk_bifrost_analysis::analyzer::{
            store::rust_crates::derivation::capture_equality,
            tree_sitter_analyzer::ephemeral_store_context,
        };
        let fixtures = [
            lane2_fixture(),
            walk_fixture(
                "pub use kernel as facade; pub use kernel::event; pub use event::*;",
                "pub use mid::facade::*; pub use mid::event; pub use event::*; use mid::AbsentName;",
                "pub mod event { mod left { pub struct Event; } mod right { pub struct Event; } pub use left::*; pub use right::*; }",
            ),
            walk_fixture(
                "pub use kernel::*; pub use event::*;",
                "pub use mid::*; pub use event::*;",
                "pub mod event { pub struct Event; pub struct Event; }",
            ),
            walk_fixture(
                "pub use kernel::*; pub use kernel::shared::T; pub use kernel::lone::T as Other;",
                "pub use mid::*; pub fn probe(_: T) { let _ = T; }",
                "pub mod a { pub struct T; } pub mod b { pub struct T; } pub mod private_first { use crate::a::*; pub use crate::b::*; } pub mod public_first { pub use crate::b::*; use crate::a::*; } pub mod shared { use crate::private_first::*; use crate::a::*; pub fn probe(_: T) { let _ = T; } } pub mod lone { use crate::private_first::*; pub fn probe(_: T) { let _ = T; } }",
            ),
        ];
        let mut counts = BTreeMap::<String, usize>::new();
        for (case, fixture) in fixtures.into_iter().enumerate() {
            let context = ephemeral_store_context(fixture.project_dyn().as_ref()).unwrap();
            capture_equality::begin_capture(&context.store.read_conn().unwrap());
            let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                fixture.project_dyn(),
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            let conn = workspace.store().unwrap().read_conn().unwrap();
            let case_counts = capture_equality::finish_capture(&conn);
            eprintln!("B1 intact case {case} capture/SQL costs: {case_counts:?}");
            let explicit = case_counts["rust_binding_authority_explicit_names"];
            assert_eq!(case_counts["cost.explicit_names_sql"], explicit);
            assert_eq!(case_counts["cost.late_binding_open_sql"], explicit);
            assert_eq!(case_counts["rust_binding_foreign_open"], 2 * explicit);
            assert_eq!(
                case_counts
                    .get("cost.damage_path_sql")
                    .copied()
                    .unwrap_or(0),
                0
            );
            for (reader, count) in case_counts {
                *counts.entry(reader).or_default() += count;
            }
            // The same selected revision takes the normal marker/recovery path.
            // It must execute neither the old capture nor its added late replay.
            capture_equality::begin_capture(&conn);
            let snapshots = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap();
            workspace
                .store()
                .unwrap()
                .reconcile_rust_crates_unless_current(&snapshots["rust"])
                .unwrap();
            let warm_counts = capture_equality::finish_capture(&conn);
            eprintln!("B1 intact case {case} warm no-change capture/SQL costs: {warm_counts:?}");
            assert!(
                warm_counts.is_empty(),
                "warm no-change work: {warm_counts:?}"
            );
        }
        eprintln!("B1 paired capture and consumer comparisons: {counts:?}");

        for reader in [
            "rust_binding_foreign_root",
            "rust_binding_foreign_open",
            "rust_binding_authority_explicit_names",
            "rust_binding_foreign_conflict",
            "rust_binding_uncertain",
            "rust_binding_pending",
            "rust_binding_gap_names",
        ] {
            assert!(
                counts.get(reader).is_some_and(|count| *count > 0),
                "missing {reader}: {counts:?}"
            );
            assert!(
                counts
                    .get(&format!("{reader}.hit"))
                    .is_some_and(|count| *count > 0),
                "no hits for {reader}: {counts:?}"
            );
            assert!(
                counts
                    .get(&format!("{reader}.miss"))
                    .is_some_and(|count| *count > 0),
                "no misses for {reader}: {counts:?}"
            );
        }
    }

    /// Canonical captured rows per key, then the consumer rows they feed (no dense ids).
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn lane2_rendering(store: &AnalyzerStore) -> String {
        let mut rendered = String::from("# canonical rows captured per key\n");
        rendered.push_str(&store.rust_lane2_capture_dump_for_test());
        let conn = store.read_conn().unwrap();
        fn join_cells(cells: Vec<String>) -> String {
            cells.join(" | ")
        }
        // Gap detail carries dense ids (blob ids, source sites, invocation numbers) that move
        // when a fixture file changes and name nothing a reader can see; a nonzero id becomes
        // "#" and the structure, including module-level zeros, stays.
        fn join_gap_cells(mut cells: Vec<String>) -> String {
            let detail = cells.pop().expect("gap detail is the last cell");
            let mut json: serde_json::Value =
                serde_json::from_str(&detail).expect("gap detail is JSON");
            let mut stack = vec![&mut json];
            while let Some(value) = stack.pop() {
                match value {
                    serde_json::Value::Object(map) => {
                        for (key, child) in map.iter_mut() {
                            let dense = matches!(
                                key.as_str(),
                                "member_blob" | "blob" | "site" | "invocation_occurrence"
                            );
                            if dense && child.as_i64().is_some_and(|id| id != 0) {
                                *child = serde_json::Value::String("#".to_owned());
                            } else {
                                stack.push(child);
                            }
                        }
                    }
                    serde_json::Value::Array(items) => stack.extend(items.iter_mut()),
                    _ => {}
                }
            }
            cells.push(json.to_string());
            cells.join(" | ")
        }
        let section =
            |title: &str, sql: &str, join: fn(Vec<String>) -> String, rendered: &mut String| {
                rendered.push_str(&format!("# {title}\n"));
                let mut rows = conn
                    .prepare(sql)
                    .unwrap()
                    .query_map([], |row| {
                        (0..row.as_ref().column_count())
                            .map(|column| {
                                Ok(match row.get_ref(column)? {
                                    rusqlite::types::ValueRef::Null => "NULL".to_owned(),
                                    rusqlite::types::ValueRef::Integer(value) => value.to_string(),
                                    rusqlite::types::ValueRef::Text(text) => {
                                        String::from_utf8_lossy(text).into_owned()
                                    }
                                    other => format!("{other:?}"),
                                })
                            })
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .map(join)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                rows.sort();
                for row in rows {
                    rendered.push_str(&row);
                    rendered.push('\n');
                }
            };
        let crate_of = |column: &str| {
            format!(
                "(SELECT crate_name FROM rust_crate_topologies WHERE crate_key={column} LIMIT 1)"
            )
        };
        section(
            "consumer binding alternatives (no dense ids)",
            &format!(
                "SELECT topology.crate_name, owner.module_path, alternative.namespace, alternative.name,
                        {target}, alternative.target_module_path, alternative.target_name,
                        alternative.origin, alternative.visibility, alternative.restricted_module_path
                 FROM rust_crate_versions version JOIN rust_crate_topologies topology USING(topology_id)
                 JOIN rust_crate_binding_owners owner USING(topology_id)
                 JOIN rust_crate_binding_alternatives alternative USING(owner_id)
                 WHERE version.valid_until IS NULL AND topology.target_kind='lib' AND owner.kind='module'",
                target = crate_of("alternative.target_crate_key")
            ),
            join_cells,
            &mut rendered,
        );
        section(
            "consumer binding blockers (no dense ids)",
            &format!(
                "SELECT topology.crate_name, owner.module_path, blocker.namespace, blocker.name,
                        blocker.reason, blocker.boundary, {evidence}, blocker.evidence_module_path,
                        blocker.evidence_rel_path, blocker.evidence_kind, blocker.evidence_key
                 FROM rust_crate_versions version JOIN rust_crate_topologies topology USING(topology_id)
                 JOIN rust_crate_binding_owners owner USING(topology_id)
                 JOIN rust_crate_binding_blockers blocker USING(owner_id)
                 WHERE version.valid_until IS NULL AND topology.target_kind='lib' AND owner.kind='module'",
                evidence = crate_of("blocker.evidence_crate_key")
            ),
            join_cells,
            &mut rendered,
        );
        section(
            "consumer gaps",
            "SELECT topology.crate_name, gap.gap_kind, gap.subject,
                    replace(replace(json(gap.detail), (SELECT hex(crate_key) FROM rust_crate_topologies WHERE crate_name='kernel' LIMIT 1), '<kernel>'),
                            (SELECT hex(crate_key) FROM rust_crate_topologies WHERE crate_name='mid' LIMIT 1), '<mid>')
             FROM rust_crate_versions version JOIN rust_crate_topologies topology USING(topology_id)
             JOIN rust_crate_gaps gap USING(topology_id)
             WHERE version.valid_until IS NULL AND topology.target_kind='lib'",
            join_gap_cells,
            &mut rendered,
        );
        rendered
    }

    /// Editing only the visibility of a generated name in the dependency (the item a
    /// decorating macro replays) changes what the generated-name reader captures, so the
    /// consumer must derive again, and the result must be the fresh-store result (#11173 M5
    /// lane 2). The reader reads the dependency's summary rows, and the canonical witness is
    /// what carries this edit to the consumer.
    #[test]
    fn lane2_generated_name_visibility_edit_rederives_the_consumer_like_a_fresh_store() {
        let fixture = lane2_fixture();
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = lane2_rendering(workspace.store().unwrap());
        let provider = fixture.file("kernel/src/provider.rs");
        provider
            .write("generate! { pub(crate) struct Extra; pub(crate) struct Hidden; pub mod inner {} }\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([provider]));
        let incremental = lane2_rendering(workspace.store().unwrap());
        assert_ne!(
            before, incremental,
            "the visibility edit is visible to the readers"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert!(!std::ptr::eq(
            workspace.store().unwrap().as_ref(),
            fresh.store().unwrap().as_ref()
        ));
        assert_eq!(
            incremental,
            lane2_rendering(fresh.store().unwrap()),
            "incremental and fresh-store consumer rows"
        );
        workspace
            .store()
            .unwrap()
            .assert_rust_summary_differential_for_test();
    }

    /// Moving only the evidence key of a blocker in the dependency (the invocation occurrence of
    /// `unknown!()` in kernel's `event` module, by adding an unrelated macro definition before
    /// it) leaves every name, reason and path as they were. The blocker capture reads that key
    /// for evidence in the unit itself, so the consumer must derive again and match a fresh
    /// store (#11173 M5 lane 2). The editing, not the cutoff, decides: the dependency's output
    /// digest does not hash the key.
    #[test]
    fn lane2_blocker_evidence_key_edit_rederives_the_consumer_like_a_fresh_store() {
        let fixture = lane2_fixture();
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = lane2_rendering(workspace.store().unwrap());
        let event = fixture.file("kernel/src/event.rs");
        event
            .write("pub struct Ev;\nmacro_rules! unused { () => {}; }\nunknown!();\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([event]));
        let incremental = lane2_rendering(workspace.store().unwrap());
        assert_ne!(
            before, incremental,
            "the key edit is visible to the blocker reader"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert!(!std::ptr::eq(
            workspace.store().unwrap().as_ref(),
            fresh.store().unwrap().as_ref()
        ));
        assert_eq!(
            incremental,
            lane2_rendering(fresh.store().unwrap()),
            "incremental and fresh-store consumer rows"
        );
        workspace
            .store()
            .unwrap()
            .assert_rust_summary_differential_for_test();
    }

    /// The request-path reader fixture: the shapes the two readers handle, and `noise` unrelated
    /// libraries so that a keyed seek can be told from a scan of the selected units.
    fn request_path_fixture(noise: usize) -> crate::inline_project::BuiltInlineTestProject {
        let mut builder = InlineTestProject::new()
            .file(
                "Cargo.toml",
                format!(
                    "[workspace]\nmembers = [\"legacy\", \"dep\", \"chain\", \"cyc_a\", \"cyc_b\"{}]\nresolver = \"2\"\n",
                    (0..noise).map(|i| format!(", \"noise{i}\"")).collect::<String>()
                ),
            )
            .file(
                "dep/Cargo.toml",
                "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "dep/src/lib.rs",
                "pub mod inner { pub struct Thing; }\npub use inner::Thing;\n\
                 pub use inner as aliased_inner;\npub mod prefix { pub mod deep { pub struct X; } }\n\
                 pub use prefix::deep as deeper;\npub fn func() {}\n\
                 #[macro_export]\nmacro_rules! dmac { () => {}; }\n\
                 mod hidden { pub struct G; }\npub use hidden::*;\n",
            )
            .file(
                "legacy/Cargo.toml",
                "[package]\nname = \"legacy\"\nversion = \"0.1.0\"\nedition = \"2015\"\n\
                 [dependencies]\ndep = { path = \"../dep\" }\n",
            )
            .file(
                "legacy/src/lib.rs",
                "extern crate core as alias_core;\n\
                 mod helpers { pub fn std() {} pub struct Both; pub mod inner { pub struct Deep; }\n\
                 struct Private; pub(crate) struct CrateOnly; pub enum E { A } pub trait T {} }\n\
                 use helpers::std;\nuse helpers::Both;\nuse helpers::inner;\n\
                 use helpers::inner::Deep as D2;\nuse dep::Thing;\nuse dep::inner as dep_inner;\n\
                 use dep::func;\nuse dep::dmac;\nuse dep::deeper;\n\
                 use helpers::CrateOnly;\nuse helpers::Private;\nuse helpers::E::A as VariantA;\n\
                 use helpers::T as Trait;\nuse self::helpers::Both as SelfBoth;\n\
                 use dep::G;\nuse dep::Missing;\n\
                 use ::std::str::from_utf8 as parse;\n\
                 #[cfg(any())] use helpers::Both as Gated;\n\
                 use some_dep::thing as ext_thing;\nuse helpers::*;\n\
                 mod nested { pub use ::std::str::from_utf8 as inside; }\npub mod m;\n\
                 pub use dep::prefix as reexported_prefix;\n",
            )
            .file(
                "legacy/src/m.rs",
                "use helpers::Both as ChildBoth;\npub use dep::Thing as ChildThing;\n",
            )
            // A dependency cycle between two libraries (Cargo rejects it; the analyzer still
            // derives both): each crate's root imports a name its peer provides.
            .file(
                "cyc_a/Cargo.toml",
                "[package]\nname = \"cyc_a\"\nversion = \"0.1.0\"\nedition = \"2015\"\n\
                 [dependencies]\ncyc_b = { path = \"../cyc_b\" }\n",
            )
            .file(
                "cyc_a/src/lib.rs",
                "pub struct FromA;\nuse cyc_b::FromB;\nuse cyc_b::FromB as std;\n",
            )
            .file(
                "cyc_b/Cargo.toml",
                "[package]\nname = \"cyc_b\"\nversion = \"0.1.0\"\nedition = \"2015\"\n\
                 [dependencies]\ncyc_a = { path = \"../cyc_a\" }\n",
            )
            .file(
                "cyc_b/src/lib.rs",
                "pub struct FromB;\nuse cyc_a::FromA;\nuse cyc_a::FromA as std;\n",
            )
            .file(
                "chain/Cargo.toml",
                "[package]\nname = \"chain\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\ndep = { path = \"../dep\" }\nlegacy = { path = \"../legacy\" }\n",
            )
            .file(
                "chain/src/lib.rs",
                "pub use legacy::reexported_prefix;\npub use dep::aliased_inner as chained_inner;\n\
                 pub use reexported_prefix::deep as chained_deep;\npub use legacy::m;\n\
                 pub mod own { pub mod nested { pub struct Local; } }\npub use own::nested;\n",
            )
            ;
        for index in 0..noise {
            builder = builder
                .file(
                    format!("noise{index}/Cargo.toml"),
                    format!("[package]\nname = \"noise{index}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
                )
                .file(format!("noise{index}/src/lib.rs"), "pub fn noise() {}\n");
        }
        builder.build()
    }

    /// The two request-path readers that read summary rows (#11173 M5 lane 2, commit 6) must seek
    /// one unit's rows by keyed indexes however many units are selected: 17 here, with the plan
    /// asserted in both planner-statistics states. Properties only, never plan text: the keyed
    /// searches of the summary tables, no AUTOMATIC index and no scan of the tables they read,
    /// with controls that show each assertion can fail.
    #[test]
    fn request_path_readers_seek_summary_rows_in_both_statistics_states() {
        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::{
            PinnedQuery, explain_pin, pinned_queries, prepare_pin_context,
        };
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::types::Value;

        let project = request_path_fixture(12);
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        let store = analyzer.store().unwrap();
        let conn = store.conn.lock().unwrap();
        brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        prepare_pin_context(&conn);
        brokk_bifrost_analysis::analyzer::store::rust_crates::register_point_export_functions(
            &conn,
        )
        .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
        brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        let selected: i64 = conn
            .query_row(
                "SELECT count(*) FROM selected_rust_unit_summaries",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(selected >= 17, "many units are selected: {selected}");
        let topology = |name: &str| -> i64 {
            conn.query_row(
                "SELECT unit.summary_id FROM selected_rust_unit_summaries AS unit
                 JOIN rust_resolution_unit_summary_contexts AS contexts USING(summary_id)
                 WHERE contexts.crate_name=?1 AND contexts.target_kind='lib'",
                [name],
                |row| row.get(0),
            )
            .unwrap()
        };
        let (chain, legacy) = (topology("chain"), topology("legacy"));
        let int = Value::Integer;
        let text = |value: &str| Value::Text(value.to_owned());
        let pinned = |name: &str| {
            pinned_queries()
                .into_iter()
                .find(|query| query.name == name)
                .unwrap_or_else(|| panic!("{name} is registered"))
        };
        let prefix = pinned("rust_published_module_prefix");
        let imports = pinned("rust_absolute_root_imports");
        let prefix_args = vec![
            int(chain),
            text("crate"),
            text("type"),
            text("chained_inner"),
            int(chain),
            text("crate"),
        ];
        let import_args = vec![int(legacy), text("std")];
        let run = |conn: &rusqlite::Connection, sql: &str, args: &[Value]| {
            let mut statement = conn.prepare(sql).unwrap();
            let rows = statement
                .query_map(rusqlite::params_from_iter(args.iter()), |_| Ok(()))
                .unwrap()
                .count();
            let scans = statement.get_status(rusqlite::StatementStatus::FullscanStep);
            let plan = explain_pin(
                conn,
                &PinnedQuery {
                    name: "request-path".into(),
                    sql: sql.into(),
                    params: args.to_vec(),
                },
            );
            (rows, scans, plan)
        };
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, query, args, tables) in [
                (
                    "module prefix route",
                    &prefix,
                    &prefix_args,
                    ["rust_resolution_unit_summary_container_attributes"].as_slice(),
                ),
                (
                    "absolute-root import probe",
                    &imports,
                    &import_args,
                    [
                        "rust_resolution_unit_summary_import_route_provenance",
                        "rust_resolution_unit_summary_effective_bindings",
                        "rust_resolution_unit_summary_import_routes",
                    ]
                    .as_slice(),
                ),
            ] {
                let (rows, scans, plan) = run(&conn, &query.sql, args);
                eprintln!("{state:?} {name}: rows={rows} fullscan_steps={scans} {plan:?}");
                assert!(
                    rows > 0,
                    "{state:?} {name}: the fixture must make the reader answer"
                );
                assert!(
                    i64::from(scans) < selected,
                    "{state:?} {name}: scans over {selected} selected units: {scans} {plan:?}"
                );
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")),
                    "{state:?} {name}: no AUTOMATIC index: {plan:?}"
                );
                for table in tables {
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH") && step.contains(table)),
                        "{state:?} {name}: no keyed search of {table}: {plan:?}"
                    );
                    assert!(
                        plan.iter()
                            .all(|step| !(step.starts_with("SCAN") && step.contains(table))),
                        "{state:?} {name}: a scan of {table}: {plan:?}"
                    );
                }
            }
            // Controls: with the module path or the import ordinal unkeyed the searches lose
            // that key, so the assertions below can fail.
            let unkeyed = prefix.sql.replace(
                "container.module_path=CASE WHEN",
                "container.module_path||''=CASE WHEN",
            );
            assert_ne!(unkeyed, prefix.sql);
            let (_, _, plan) = run(&conn, &unkeyed, &prefix_args);
            assert!(
                plan.iter().all(|step| !(step.starts_with("SEARCH")
                    && step.contains("container_attributes")
                    && step.contains("module_path=?"))),
                "{state:?}: the control still searches by module path: {plan:?}"
            );
            let unkeyed = imports.sql.replace(
                "route.import_ordinal=import.ordinal",
                "route.import_ordinal+0=import.ordinal",
            );
            assert_ne!(unkeyed, imports.sql);
            let (_, _, plan) = run(&conn, &unkeyed, &import_args);
            assert!(
                plan.iter().all(|step| !(step.starts_with("SEARCH")
                    && step.contains("import_route_provenance")
                    && step.contains("import_ordinal=?"))),
                "{state:?}: the control still searches by import ordinal: {plan:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn previous_summary_version_rederives_inherent_impls() {
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers = [\"dep\", \"app\"]\nresolver = \"2\"\n")
            .file(
                "dep/Cargo.toml",
                "[package]\nname = \"impl_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("dep/src/lib.rs", "pub struct Exposed;\n")
            .file(
                "app/Cargo.toml",
                "[package]\nname = \"impl_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nimpl_dep = { path = \"../dep\" }\n",
            )
            .file(
                "app/src/lib.rs",
                "pub struct Local;\nimpl Local { pub fn go(&self) {} }\nimpl impl_dep::Exposed { pub fn extra(&self) {} }\nimpl Missing { pub fn nope(&self) {} }\n",
            )
            .build();
        let build = || {
            WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
                .unwrap()
        };
        let workspace = build();
        {
            let store = workspace.store().unwrap();
            store
                .conn
                .execute(|conn| {
                    let _fixture =
                        brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(
                            conn,
                        );
                    conn.execute("UPDATE resolution_unit_summaries SET derivation_identity=?1 WHERE lang='rust'", [brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token()])?;
                    conn.execute_batch("UPDATE resolution_unit_summaries SET
                     lookup_digest=CAST(printf('%032x', summary_id) AS BLOB),
                     summary_digest=CAST(printf('%032x', summary_id) AS BLOB)
                 WHERE lang='rust';
                DELETE FROM rust_resolution_unit_summary_unresolved_inherent_impls;
                DELETE FROM rust_resolution_unit_summary_inherent_impls;",
                    )
                })
                .unwrap();
        }
        drop(workspace);
        let workspace = build();
        let store = workspace.store().unwrap();
        // The differential compares every copied row with its topology row.
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let live = conn
            .prepare(
                "SELECT summaries.derivation_identity, c.crate_name,
                        (SELECT group_concat(subject_form, ',') FROM (SELECT subject_form FROM rust_resolution_unit_summary_inherent_impls i WHERE i.summary_id=summaries.summary_id ORDER BY subject_form)),
                        (SELECT group_concat(reason, ',') FROM rust_resolution_unit_summary_unresolved_inherent_impls u WHERE u.summary_id=summaries.summary_id)
                 FROM resolution_unit_summary_versions versions
                 JOIN resolution_unit_summaries summaries USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=summaries.summary_id
                 WHERE versions.valid_until IS NULL AND summaries.lang='rust' AND c.target_kind='lib'
                 ORDER BY c.crate_name",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, [u8;32]>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            live,
            [
                (
                    brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity(),
                    "impl_app".to_owned(),
                    Some("foreign,local_site".to_owned()),
                    Some("unbound".to_owned())
                ),
                (
                    brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity(),
                    "impl_dep".to_owned(),
                    None,
                    None,
                ),
            ],
            "every live summary re-derives its inherent impls"
        );
    }

    pub(super) fn workspace_with_impl_row_oracle(
        fixture: &brokk_bifrost_analysis::inline_project::BuiltInlineTestProject,
    ) -> WorkspaceAnalyzer {
        let project = fixture.project_dyn();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .unwrap();
        WorkspaceAnalyzer::build_with_store_context_for_test(
            project,
            AnalyzerConfig::default(),
            context,
        )
        .unwrap()
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn cfg_alternative_impl_subjects_of_one_name_stay_distinct_or_unresolved() {
        // Two statically active cfg alternatives each declare `S` and implement it in
        // their own module, and the crate root re-exports both by glob. Inside the
        // declaring crate each impl keeps its own subject. A dependent that writes
        // `dep::S` names both declarations: the binding is ambiguous, so the impl is
        // recorded as unresolved and never attached to the first match.
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers = [\"dep\", \"app\"]\nresolver = \"2\"\n")
            .file(
                "dep/Cargo.toml",
                "[package]\nname = \"alt_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "dep/src/lib.rs",
                "#[cfg(all())]\nmod left { pub struct S; impl S { pub fn l(&self) {} } }\n#[cfg(not(any()))]\nmod right { pub struct S; impl S { pub fn r(&self) {} } }\npub use left::*;\npub use right::*;\n",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname = \"alt_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nalt_dep = { path = \"../dep\" }\n",
            )
            .file("app/src/lib.rs", "impl alt_dep::S { pub fn x(&self) {} }\n")
            .build();
        let workspace = workspace_with_impl_row_oracle(&fixture);
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let local = |crate_name: &str| {
            conn.prepare(
                "SELECT h.subject_form, h.subject_site, m.rel_path
                 FROM rust_resolution_unit_summary_inherent_impls h
                 JOIN resolution_unit_summary_versions v ON v.summary_id=h.summary_id AND v.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=h.summary_id
                 JOIN resolution_unit_summary_members m ON m.summary_id=h.summary_id AND m.member_ordinal=h.subject_member_ordinal
                 WHERE c.crate_name=?1 AND c.target_kind='lib'
                 ORDER BY h.subject_site",
            )
            .unwrap()
            .query_map([crate_name], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let own = local("alt_dep");
        assert_eq!(own.len(), 2, "alt_dep inherent impls: {own:?}");
        assert!(
            own.iter()
                .all(|row| row.0 == "local_site" && row.2 == "dep/src/lib.rs")
        );
        assert_ne!(own[0].1, own[1].1, "distinct dense subject sites: {own:?}");
        assert!(local("alt_app").is_empty());
        let unresolved = conn
            .prepare(
                "SELECT u.reason, u.spelling
                 FROM rust_resolution_unit_summary_unresolved_inherent_impls u
                 JOIN resolution_unit_summary_versions v ON v.summary_id=u.summary_id AND v.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=u.summary_id
                 WHERE c.crate_name='alt_app' AND c.target_kind='lib'",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            unresolved.len(),
            1,
            "alt_app unresolved impls: {unresolved:?}"
        );
    }

    #[test]
    fn source_members_cover_mixed_crate_placements() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"placements\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                r#"
mod ordinary;
mod inline { pub enum Item { Value } }
#[path = "mapped.rs"] mod relocated;
include!("splice.rs");
macro_rules! replay { ($($item:item)*) => { $($item)* }; }
replay! { mod replayed; }
#[cfg(any())] mod inactive;
"#,
            )
            .file("src/main.rs", "mod ordinary; fn main() {}")
            .file("src/ordinary.rs", "pub struct Ordinary;")
            .file("src/mapped.rs", "pub struct Mapped;")
            .file("src/splice.rs", "pub struct Spliced;")
            .file("src/replayed.rs", "pub struct Replayed;")
            .file("src/inactive.rs", "pub struct Inactive;")
            .file("src/detached.rs", "pub struct Detached;")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.conn.lock().unwrap();
        // Guard against vacuous coverage: both publishers must actually see
        // each source kind, including one file placed in multiple targets.
        let kinds = conn.prepare("SELECT DISTINCT source_kind FROM rust_crate_container_sources ORDER BY source_kind")
            .unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(kinds, ["declared", "include"]);
        let targets: i64 = conn.query_row("SELECT count(DISTINCT topology_id) FROM rust_crate_container_sources WHERE rel_path = 'src/ordinary.rs'", [], |row| row.get(0)).unwrap();
        assert!(
            targets >= 2,
            "ordinary.rs must be owned by two targets: {targets}"
        );
        drop(conn);
        // Mutate the published member key, leaving placements intact. This
        // simulates an omitted member without cascading away the evidence.
        for kind in ["declared", "include"] {
            let (summary, ordinal, path): (i64, i64, String) = {
                let conn = store.conn.lock().unwrap();
                let _fixture =
                    brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(&conn);
                let member = conn
                    .query_row(
                        "SELECT summary_id, member_ordinal, rel_path
                     FROM resolution_unit_summary_members WHERE source_role = ?1
                     ORDER BY summary_id, member_ordinal LIMIT 1",
                        [kind],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .unwrap();
                conn.execute(
                    "UPDATE resolution_unit_summary_members SET rel_path = 'omitted.rs'
                              WHERE summary_id = ?1 AND member_ordinal = ?2",
                    rusqlite::params![member.0, member.1],
                )
                .unwrap();
                member
            };
            let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.assert_rust_summary_differential_for_test();
            }));
            {
                let conn = store.conn.lock().unwrap();
                let _fixture =
                    brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(&conn);
                conn.execute(
                    "UPDATE resolution_unit_summary_members SET rel_path = ?3
                     WHERE summary_id = ?1 AND member_ordinal = ?2",
                    rusqlite::params![summary, ordinal, path],
                )
                .unwrap();
            }
            let failure = failure.expect_err("omitting a published member key must fail");
            let message = failure.downcast_ref::<String>().unwrap();
            assert!(
                message.contains("sources missing members"),
                "{kind}: {message}"
            );
            store.assert_rust_summary_differential_for_test();
        }
    }

    #[test]
    fn unindexed_trait_impl_subject_is_found_by_identity_through_renamed_imports() {
        let mut results = Vec::new();
        for subject in ["W", "Alias"] {
            let project = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname = \"trait_subject\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file(
                    "src/lib.rs",
                    format!(
                        "pub struct Item;\npub struct W(Item);\nuse W as Alias;\n\
                         impl std::ops::Deref for {subject} {{\n\
                             type Target = Item;\n\
                             fn deref(&self) -> &Self::Target {{ &self.0 }}\n\
                         }}\n"
                    ),
                )
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let store = workspace.store().unwrap();
            let conn = store.conn.lock().unwrap();
            brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn)
                .unwrap();
            brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(&conn);
            conn.execute("INSERT OR REPLACE INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
            brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
            let (unit_key, module_path, identity): (Vec<u8>, String, i64) = conn
                .query_row(
                    "SELECT units.unit_key, exports.module_path, exports.identity_id
                     FROM selected_rust_unit_summaries AS units
                     JOIN rust_resolution_unit_summary_exports AS exports
                       ON exports.summary_id=units.summary_id
                     WHERE exports.name='W' AND exports.namespace='type'
                       AND exports.origin='declaration'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            const PROBE: &str = "SELECT trait.endpoint_state, trait.unresolved_spelling
                FROM rust_resolution_unit_summary_trait_endpoints AS subject
                  INDEXED BY rust_resolution_unit_summary_trait_endpoints_target
                CROSS JOIN selected_rust_unit_summaries AS owner
                  ON owner.summary_id=subject.summary_id
                CROSS JOIN rust_resolution_unit_summary_trait_endpoints AS trait
                  ON trait.summary_id=subject.summary_id
                 AND trait.member_ordinal=subject.member_ordinal
                 AND trait.owner_module_path=subject.owner_module_path
                 AND trait.source_relation_key=subject.source_relation_key
                 AND trait.endpoint_role='trait'
                WHERE subject.target_unit_key=?1 AND subject.target_module_path=?2
                  AND subject.target_identity_id=?3 AND subject.endpoint_role='subject'
                  AND subject.endpoint_state='resolved'";
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {PROBE}"))
                .unwrap()
                .query_map(rusqlite::params![unit_key, module_path, identity], |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                plan.iter().any(
                    |step| step.contains("rust_resolution_unit_summary_trait_endpoints_target")
                ),
                "subject identity probe must seek its index: {plan:?}"
            );
            println!("subject={subject}; selected-snapshot QEP: {plan:#?}");
            let endpoints = conn
                .prepare(PROBE)
                .unwrap()
                .query_map(rusqlite::params![unit_key, module_path, identity], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            results.push((subject, endpoints));
        }
        assert_eq!(
            results,
            ["W", "Alias"]
                .map(|subject| (subject, vec![("unresolved".to_owned(), "Deref".to_owned())])),
            "both impl headers must be found by W's identity with an unindexed trait"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn reused_topology_without_a_handoff_regenerates_before_publishing() {
        let fixture = vector_reexport_fixture();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let store = workspace.store().unwrap();
        store.conn.execute(|conn| {
            let _fixture = brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch("DELETE FROM resolution_unit_summary_versions WHERE lang='rust'; DELETE FROM resolution_unit_summaries WHERE lang='rust';")?;
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        let report = store
            .reconcile_unit_summaries(
                &snapshots["rust"],
                brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::RustUnitSummaries,
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            )
            .unwrap();
        assert!(
            report.failed.is_empty(),
            "topology-owned recovery must regenerate its witnesses: {report:?}"
        );
        assert!(
            report.derived > 0,
            "recovery must derive fresh summaries: {report:?}"
        );
        let published: i64 = store.read_conn().unwrap().query_row("SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL", [], |row| row.get(0)).unwrap();
        assert_eq!(
            published, 3,
            "recovery must regenerate all three witnesses before publishing"
        );
    }

    /// The eight walk-receipt tables. A receipt is evidence, not an answer: a
    /// unit without one reads Unavailable to the live reader, which fails
    /// closed. The current design leaves a summary without a receipt on two
    /// routes, so an incremental store may lack one that a fresh build seals:
    /// a summary carried or reused by an attested hit keeps whatever receipt
    /// it had (an attested hit writes none), and a summary the barrier writes
    /// after rejecting a nomination from a verified legacy topology gets none.
    /// `assert_walk_receipts_agree` compares these tables; every other summary
    /// relation keeps strict equality.
    const WALK_RECEIPT_TABLES: [&str; 8] = [
        "rust_resolution_unit_summary_dependencies",
        "rust_resolution_unit_summary_dropped_edges",
        "rust_resolution_unit_summary_path_question_results",
        "rust_resolution_unit_summary_path_questions",
        "rust_resolution_unit_summary_walk_occurrences",
        "rust_resolution_unit_summary_walk_receipts",
        "rust_resolution_unit_summary_walk_rows",
        "rust_resolution_unit_summary_walk_scopes",
    ];

    // Shared with the Rust derivation migration's single-input differential.
    // Store-local row IDs are addresses, not cache identity. Each row is its
    // unit's key and its canonical values.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summary_table_rows(
        workspace: &WorkspaceAnalyzer,
        include: impl Fn(&str) -> bool,
    ) -> BTreeMap<String, Vec<(String, String)>> {
        let conn = workspace.store().unwrap().read_conn().unwrap();
        let tables = conn.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'resolution_unit_summary_%' OR name LIKE 'rust_resolution_unit_summary_%' OR name='resolution_unit_summaries') AND name NOT LIKE '%_versions' ORDER BY name")
            .unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let mut result = BTreeMap::new();
        for table in tables.into_iter().filter(|table| include(table)) {
            let columns = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap()
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let expressions = columns.iter().filter(|column| !matches!(column.as_str(), "summary_id" | "root_route_id"))
                .map(|column| match column.as_str() {
                    "blob_id" => "(SELECT blob_oid FROM blobs WHERE id=child.blob_id)".to_owned(),
                    "consumed_summary_id" => "(SELECT hex(summary_digest) FROM resolution_unit_summaries WHERE summary_id=child.consumed_summary_id)".to_owned(),
                    "identity_id" | "alias_identity_id" | "target_identity_id" => format!("(SELECT hex(identity_digest) FROM resolution_identities WHERE id=child.{column})"),
                    _ => format!("child.{column}"),
                }).collect::<Vec<_>>();
            let sql = format!(
                "SELECT hex(version.unit_key), {} FROM {table} child JOIN resolution_unit_summary_versions version USING(summary_id) WHERE version.lang='rust' AND version.valid_until IS NULL",
                expressions.join(",")
            );
            let mut statement = conn.prepare(&sql).unwrap();
            let mut rows = statement.query([]).unwrap();
            let mut canonical = Vec::new();
            while let Some(row) = rows.next().unwrap() {
                let values = (0..=expressions.len())
                    .map(|index| format!("{:?}", row.get_ref(index).unwrap()))
                    .collect::<Vec<_>>();
                canonical.push((row.get::<_, String>(0).unwrap(), format!("{values:?}")));
            }
            canonical.sort();
            result.insert(table, canonical);
        }
        result
    }

    fn single_input_summary_rows(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, Vec<String>> {
        summary_table_rows(workspace, |table| !WALK_RECEIPT_TABLES.contains(&table))
            .into_iter()
            .map(|(table, rows)| (table, rows.into_iter().map(|(_, row)| row).collect()))
            .collect()
    }

    /// Wherever an incremental store has a unit's walk receipt, a fresh build
    /// has the same receipt and the same child rows. Only the incremental side
    /// may lack one (see `WALK_RECEIPT_TABLES`): a fresh build always takes the
    /// full path and seals every receipt it can.
    pub(crate) fn assert_walk_receipts_agree(
        category: &str,
        incremental: &WorkspaceAnalyzer,
        fresh: &WorkspaceAnalyzer,
    ) {
        let by_unit = |workspace: &WorkspaceAnalyzer| {
            let mut units: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
            for (table, rows) in
                summary_table_rows(workspace, |table| WALK_RECEIPT_TABLES.contains(&table))
            {
                for (unit, row) in rows {
                    units
                        .entry(unit)
                        .or_default()
                        .entry(table.clone())
                        .or_default()
                        .push(row);
                }
            }
            units.retain(|_, tables| {
                tables.contains_key("rust_resolution_unit_summary_walk_receipts")
            });
            units
        };
        let fresh_units = by_unit(fresh);
        for (unit, tables) in by_unit(incremental) {
            assert_eq!(
                Some(&tables),
                fresh_units.get(&unit),
                "{category}: unit {unit}'s incremental walk receipt differs from the fresh build's"
            );
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn single_input_summary_keys(
        workspace: &WorkspaceAnalyzer,
    ) -> BTreeMap<String, (Vec<u8>, Vec<u8>)> {
        let conn = workspace.store().unwrap().read_conn().unwrap();
        conn.prepare("SELECT hex(version.unit_key), summary.lookup_digest, summary.summary_digest FROM resolution_unit_summary_versions version JOIN resolution_unit_summaries summary USING(summary_id) WHERE version.lang='rust' AND version.valid_until IS NULL ORDER BY version.unit_key")
            .unwrap().query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))
            .unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }

    struct SingleInputFixture {
        project: InlineTestProject,
        declared_read: Option<&'static str>,
        configure: Option<fn(&WorkspaceAnalyzer, bool)>,
    }

    impl From<InlineTestProject> for SingleInputFixture {
        fn from(project: InlineTestProject) -> Self {
            Self {
                project,
                declared_read: None,
                configure: None,
            }
        }
    }

    fn declared_fixture(project: InlineTestProject, read: &'static str) -> SingleInputFixture {
        SingleInputFixture {
            project,
            declared_read: Some(read),
            configure: None,
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of summary input declarations and fixture state"
    )]
    fn single_input_declared_values(
        workspace: &WorkspaceAnalyzer,
        name: &str,
    ) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let conn = workspace.store().unwrap().read_conn().unwrap();
        let units=conn.prepare("SELECT unit_key,summary_id FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL")
            .unwrap().query_map([],|row|Ok((row.get::<_,[u8;32]>(0)?,row.get::<_,i64>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        units.into_iter().map(|(unit,summary)| {
            let key=brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::declared_input_key_for_test(name,&unit);
            let value=conn.query_row("SELECT digest FROM resolution_unit_summary_reads WHERE summary_id=?1 AND key_digest=?2",rusqlite::params![summary,key.as_slice()],|row|row.get::<_,Vec<u8>>(0)).unwrap();
            (unit.to_vec(),value)
        }).collect()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of summary input declarations and fixture state"
    )]
    fn reconcile_fixture_store(workspace: &WorkspaceAnalyzer) {
        use brokk_bifrost_analysis::analyzer::store::{
            GenerationId, WorkspaceId, WorkspaceSnapshotId,
        };
        let store = workspace.store().unwrap();
        let snapshot = store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
                [],
                |row| {
                    Ok(WorkspaceSnapshotId {
                        workspace_id: WorkspaceId(row.get(0)?),
                        lang: "rust".into(),
                        generation: GenerationId::from_persisted(row.get(1)?),
                        revision: row.get(2)?,
                    })
                },
            )
            .unwrap();
        let report = store.reconcile_rust_crates(&snapshot).unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
    }

    fn assert_single_input_differential(
        category: &str,
        fixture: impl Into<SingleInputFixture>,
        edit: impl FnOnce(
            &crate::inline_project::BuiltInlineTestProject,
        ) -> BTreeSet<brokk_bifrost_core::analyzer::model::ProjectFile>,
    ) {
        assert_single_input_differential_with(category, fixture, move |fixture, workspace| {
            let paths = edit(fixture);
            workspace.update(&paths)
        });
    }

    fn assert_single_input_differential_with(
        category: &str,
        fixture: impl Into<SingleInputFixture>,
        update: impl FnOnce(
            &crate::inline_project::BuiltInlineTestProject,
            &WorkspaceAnalyzer,
        ) -> WorkspaceAnalyzer,
    ) {
        let specification = fixture.into();
        let fixture = specification.project.build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        if let Some(configure) = specification.configure {
            configure(&workspace, false);
        }
        let before_declared = specification
            .declared_read
            .map(|name| single_input_declared_values(&workspace, name));
        let before = single_input_summary_keys(&workspace);
        assert!(!before.is_empty(), "{category}: no initial summaries");
        let incremental = update(&fixture, &workspace);
        if let Some(configure) = specification.configure {
            configure(&incremental, true);
        }
        if let Some(before_declared) = before_declared {
            let after_declared =
                single_input_declared_values(&incremental, specification.declared_read.unwrap());
            assert!(
                before_declared
                    .iter()
                    .any(|(unit, old)| after_declared.get(unit).is_some_and(|new| new != old)),
                "{category}: explicit declared read did not move for any retained unit"
            );
        }
        let after = single_input_summary_keys(&incremental);
        assert_ne!(
            before, after,
            "{category}: STOP: input mutation did not move a lookup/summary key"
        );
        for (unit, (lookup, summary)) in &before {
            if let Some((new_lookup, new_summary)) = after.get(unit)
                && (lookup, summary) != (new_lookup, new_summary)
            {
                assert_ne!(
                    lookup, new_lookup,
                    "{category}: {unit} lookup key did not move"
                );
                assert_ne!(
                    summary, new_summary,
                    "{category}: {unit} summary key did not move"
                );
            }
        }
        let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        if let Some(configure) = specification.configure {
            configure(&fresh, true);
        }
        assert!(!std::ptr::eq(
            incremental.store().unwrap().as_ref(),
            fresh.store().unwrap().as_ref()
        ));
        let incremental_rows = single_input_summary_rows(&incremental);
        let fresh_rows = single_input_summary_rows(&fresh);
        for (table, rows) in &incremental_rows {
            if fresh_rows.get(table) != Some(rows) {
                eprintln!(
                    "{category}: differing relation {table}: incremental={rows:?}; fresh={:?}",
                    fresh_rows.get(table)
                );
            }
        }
        assert_eq!(
            after,
            single_input_summary_keys(&fresh),
            "{category}: incremental/fresh keys"
        );
        assert_eq!(
            incremental_rows, fresh_rows,
            "{category}: incremental/fresh rows"
        );
        assert_walk_receipts_agree(category, &incremental, &fresh);
    }

    #[test]
    #[hardwon("#11187: cfg-gated same-name exports shared one declaration kind")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn same_name_glob_exports_keep_each_targets_metadata() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        let source =
            "mod a { pub struct X; } mod b { pub enum X { V } } pub use a::*; pub use b::*;";
        let caller = "pub use api::*; pub fn consume(_: api::X) {}";
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[workspace]\nmembers=['api']\n[dependencies]\napi={path='api'}\n")
            .file("api/Cargo.toml", "[package]\nname='api'\nversion='0.1.0'\nedition='2021'\n")
            .file("api/src/lib.rs", source)
            .file("src/lib.rs", caller)
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let start = caller.rfind('X').unwrap();
        let replies = resolve_definition_batch_with_trace(
            analyzer,
            vec![DefinitionLookupRequest {
                file: fixture.file("src/lib.rs"),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + 1),
            }],
            fixture.file("src/lib.rs"),
            std::sync::Arc::<str>::from(caller),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let mut definitions: Vec<_> = replies[0]
            .0
            .definitions
            .iter()
            .map(|unit| unit.fq_name())
            .collect();
        definitions.sort();
        assert_eq!(
            format!("{:?}", replies[0].0.status),
            "Ambiguous",
            "{replies:?}"
        );
        assert_eq!(
            definitions,
            vec!["api.a.X".to_owned(), "api.b.X".to_owned()],
            "{replies:?}"
        );
        assert!(replies[0].0.incomplete_evidence.is_some(), "{replies:?}");
        drop(scope);
        let conn = workspace.store().unwrap().read_conn().unwrap();
        let (key, summary): (String, i64) = conn.query_row(
            "SELECT hex(v.unit_key),v.summary_id FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.valid_until IS NULL AND c.crate_name='api' AND c.target_kind='lib' ORDER BY v.summary_id LIMIT 1", [], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
        let metadata = conn.prepare("SELECT declaration_kind,occurrences,target_module_path FROM rust_resolution_unit_summary_exports WHERE summary_id=?1 AND module_path='crate' AND namespace='type' AND name='X' ORDER BY declaration_kind,target_module_path").unwrap().query_map([summary],|row|Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?,row.get::<_,String>(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(
            metadata,
            vec![
                ("enum".to_owned(), 1, "crate::b".to_owned()),
                ("struct".to_owned(), 1, "crate::a".to_owned())
            ],
            "each export carries its own target metadata"
        );
        conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS cr_foreign_summary(crate_key BLOB PRIMARY KEY,summary_id INTEGER NOT NULL) WITHOUT ROWID; DELETE FROM temp.cr_foreign_summary; CREATE TEMP TABLE IF NOT EXISTS cr_capture_keys(ordinal INTEGER PRIMARY KEY,crate_key BLOB NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL) STRICT; DELETE FROM temp.cr_capture_keys;").unwrap();
        conn.execute(
            "INSERT INTO cr_foreign_summary VALUES(unhex(?1),?2)",
            rusqlite::params![key, summary],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.cr_capture_keys VALUES(0,unhex(?1),'module','crate','','')",
            [&key],
        )
        .unwrap();
        let capture = brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::pinned_queries().into_iter().find(|pin| pin.name=="rust_crate_public_surface_bindings_capture").unwrap();
        let rows = conn
            .prepare(&capture.sql)
            .unwrap()
            .query_map(["test"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        // Reexports retain their target's container classification: enum X is
        // a container and struct X is not. Both target rows must survive.
        let mut classifications: Vec<_> = rows
            .iter()
            .map(|row| serde_json::from_str::<serde_json::Value>(row).unwrap())
            .filter(|row| row[0] == "type" && row[1] == "X")
            .map(|row| row[3].as_i64().unwrap())
            .collect();
        classifications.sort();
        assert_eq!(
            classifications,
            vec![0, 1],
            "metadata={metadata:?}, captured={rows:?}"
        );
        eprintln!(
            "#11187 metadata={metadata:?} classifications={classifications:?} definitions={definitions:?}"
        );
    }

    #[test]
    #[hardwon("#11187: export kind change missed by topology change buckets")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn export_metadata_changes_recheck_transitive_consumers() {
        use brokk_bifrost_analysis::analyzer::store::rust_crates::derivation::take_foreign_verification_events_for_test;

        // B's foreign exports have no blob/site witness. C only depends on B,
        // so A's changed local source coordinates cannot mask a missed bucket.
        let fixture = crates_fixture(
            "c",
            &["b"],
            "pub use b::*; pub fn consume(_: X) {}",
            &[
                ("b", &["a"], "pub use a::*;"),
                ("a", &[], "pub struct X {}"),
            ],
        );
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let export_rows = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT c.crate_name,json_array(e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,hex(e.target_unit_key),e.target_module_path,e.target_name,e.declaration_kind,e.occurrences) FROM rust_resolution_unit_summary_exports e JOIN resolution_unit_summary_versions v USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.valid_until IS NULL ORDER BY 1,2")
                .unwrap().query_map([], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let topology_rows = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT json_array(e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,e.declaration_blob_id,e.declaration_site,hex(e.target_crate_key),e.target_module_path,e.target_name,e.target_kind,e.target_occurrences,e.target_declaration_kind) FROM rust_crate_exports e JOIN rust_crate_versions v USING(topology_id) JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL AND t.crate_name='b' ORDER BY 1")
                .unwrap().query_map([], |row| row.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let keys = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT t.crate_name,hex(t.topology_digest),hex(s.lookup_digest),hex(s.interface_digest),hex(s.output_digest) FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id) JOIN resolution_unit_summary_versions sv ON sv.unit_key=v.crate_key AND sv.valid_until IS NULL JOIN resolution_unit_summaries s USING(summary_id) WHERE v.valid_until IS NULL ORDER BY 1")
                .unwrap().query_map([], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,String>(3)?,row.get::<_,String>(4)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let declaration_sites = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT e.declaration_site FROM rust_crate_exports e JOIN rust_crate_versions v USING(topology_id) JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL AND t.crate_name='a' AND e.origin='declaration' AND e.namespace='type' AND e.name='X' ORDER BY 1")
                    .unwrap().query_map([], |row| row.get::<_,i64>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let original_sites = declaration_sites(&workspace);
        assert_eq!(original_sites.len(), 1);
        let before = interface_states(&workspace);
        let old_rows = topology_rows(&workspace);
        let unit_keys: BTreeMap<String, [u8;32]> = workspace.store().unwrap().read_conn().unwrap()
            .prepare("SELECT t.crate_name,t.crate_key FROM rust_crate_topologies t JOIN rust_crate_versions v USING(topology_id) WHERE v.valid_until IS NULL").unwrap()
            .query_map([], |row| Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        take_foreign_verification_events_for_test(workspace.store().unwrap());
        fixture
            .file("a/src/lib.rs")
            .write("pub trait  X {}")
            .unwrap();
        let updated = workspace.update(&BTreeSet::from([fixture.file("a/src/lib.rs")]));
        let events = take_foreign_verification_events_for_test(updated.store().unwrap());
        let current_sites = declaration_sites(&updated);
        assert_eq!(
            original_sites[0], current_sites[0],
            "the original declaration keeps its source site"
        );
        let new_rows = topology_rows(&updated);
        assert_eq!(old_rows.len(), 1, "{old_rows:?}");
        assert_eq!(new_rows.len(), 1, "{new_rows:?}");
        let old: serde_json::Value = serde_json::from_str(&old_rows[0]).unwrap();
        let new: serde_json::Value = serde_json::from_str(&new_rows[0]).unwrap();
        assert_eq!(old[13], "struct");
        assert_eq!(new[13], "trait");
        assert_eq!(old[12], 1);
        assert_eq!(new[12], 1);
        for column in 0..14 {
            if column != 13 {
                assert_eq!(
                    old[column], new[column],
                    "column {column}: only the carried metadata changes in B's export"
                );
            }
        }
        eprintln!(
            "#11187 metadata={old:?}->{new:?} verification={:?}",
            events
                .iter()
                .map(|event| (
                    event.consumer,
                    event.consumed,
                    event.reader,
                    event.skipped_unchanged
                ))
                .collect::<Vec<_>>()
        );
        assert!(
            events.iter().any(|event| event.consumer == unit_keys["c"]
                && event.consumed == unit_keys["b"]
                && !event.skipped_unchanged),
            "C must recheck B's witnessed export keys: {events:?}"
        );
        let after = interface_states(&updated);
        assert_ne!(
            before["c"].id, after["c"].id,
            "C must republish the changed class"
        );
        let answers =
            rendered_rust_answers(&updated, &["a/src/lib.rs", "b/src/lib.rs", "src/lib.rs"]);
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(keys(&updated), keys(&fresh), "incremental/fresh keys");
        assert_eq!(
            export_rows(&updated),
            export_rows(&fresh),
            "incremental/fresh published exports"
        );
        assert_eq!(
            answers,
            rendered_rust_answers(&fresh, &["a/src/lib.rs", "b/src/lib.rs", "src/lib.rs"])
        );
    }

    fn symbolic_chain_fixture(source: &str) -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers=['a','b','d']\nresolver='2'\n[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='b'}\n")
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
            .file("d/Cargo.toml", "[package]\nname='d'\nversion='0.1.0'\nedition='2021'\n")
            .file("a/src/lib.rs", source)
            .file("b/src/lib.rs", "pub use a::m; pub struct Consumer; impl m::Trait for Consumer { fn method(&self) {} }\n")
            .file("src/lib.rs", "use b::m; pub fn run() { m::item(); }\n")
            .file("d/src/lib.rs", "pub fn independent() {}\n")
            .build()
    }

    const SYMBOLIC_CHAIN_SOURCE: &str =
        "pub mod m { pub fn item() {} pub trait Trait { fn method(&self); } }\n";

    // Render product identities, placements and completion evidence. Store-local summary
    // ids are absent: warm and fresh stores allocate those independently.
    pub(in crate::engine_tests) fn rendered_rust_answers(
        workspace: &WorkspaceAnalyzer,
        paths: &[&str],
    ) -> String {
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::UsageFinder;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let render = |unit: &brokk_bifrost_core::analyzer::model::CodeUnit| {
            format!(
                "{} {:?} {:?} {:?}",
                unit.fq_name(),
                unit.declaration_id(),
                unit.source().rel_path(),
                analyzer.ranges(unit)
            )
        };
        let mut output = Vec::new();
        for path in paths.iter().copied().collect::<BTreeSet<_>>() {
            let file = brokk_bifrost_analysis::ProjectFile::new(
                analyzer.project().root().to_path_buf(),
                path,
            );
            for unit in analyzer.declarations(&file).iter() {
                output.push(format!("declaration {}", render(unit)));
                let usages =
                    UsageFinder::new().query(analyzer, std::slice::from_ref(unit), 1000, 1000);
                let mut hits = Vec::new();
                for hit in usages.result.all_hits_including_imports() {
                    hits.push(format!(
                        "{}:{}:{}-{} in {}",
                        hit.file.rel_path().display(),
                        hit.line,
                        hit.start_offset,
                        hit.end_offset,
                        render(&hit.enclosing)
                    ));
                    let source = std::fs::read_to_string(
                        analyzer.project().root().join(hit.file.rel_path()),
                    )
                    .unwrap();
                    let definition = resolve_definition_batch_with_trace(
                        analyzer,
                        vec![DefinitionLookupRequest {
                            file: hit.file.clone(),
                            line: None,
                            column: None,
                            start_byte: Some(hit.start_offset),
                            end_byte: Some(hit.end_offset),
                        }],
                        hit.file.clone(),
                        std::sync::Arc::<str>::from(source),
                        &brokk_bifrost_core::cancellation::CancellationToken::new(),
                    );
                    let mut definitions: Vec<_> =
                        definition[0].0.definitions.iter().map(&render).collect();
                    definitions.sort();
                    output.push(format!(
                        "definition {}:{}-{} {:?} {definitions:?} {:?}",
                        hit.file.rel_path().display(),
                        hit.start_offset,
                        hit.end_offset,
                        definition[0].0.status,
                        definition[0].0.incomplete_evidence
                    ));
                }
                hits.sort();
                output.push(format!(
                    "usages {} {:?} {hits:?}",
                    render(unit),
                    usages.completion
                ));
                if let Some(provider) = analyzer.type_hierarchy_provider() {
                    for (direction, answer) in [
                        ("ancestors", provider.get_direct_ancestors(unit)),
                        ("descendants", provider.get_direct_descendants(unit)),
                    ] {
                        let mut edges: Vec<_> = answer.edges.iter().map(&render).collect();
                        edges.sort();
                        let mut ambiguous: Vec<Vec<_>> = answer
                            .ambiguous
                            .iter()
                            .map(|group| {
                                let mut group: Vec<_> = group.iter().map(&render).collect();
                                group.sort();
                                group
                            })
                            .collect();
                        ambiguous.sort();
                        output.push(format!(
                            "{direction} {} {edges:?} {ambiguous:?} {:?}",
                            render(unit),
                            answer.open
                        ));
                    }
                }
                let implementations = analyzer.abstract_member_implementations(unit).map(|items| {
                    let mut items = items.iter().map(&render).collect::<Vec<_>>();
                    items.sort();
                    items
                });
                output.push(format!("impl {} {implementations:?}", render(unit)));
            }
        }
        output.sort();
        output.join("\n")
    }

    fn symbolic_chain_answers(workspace: &WorkspaceAnalyzer) -> String {
        format!(
            "{}\n{}",
            chain_answers(workspace),
            rendered_rust_answers(
                workspace,
                &["a/src/lib.rs", "b/src/lib.rs", "src/lib.rs", "d/src/lib.rs"]
            )
        )
    }

    #[test]
    #[hardwon(
        "#11203: foreign declaration renumbering must preserve warm and fresh product answers"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn symbolic_export_prefix_edits_match_fresh_answers() {
        for (label, prefix) in CHAIN_EDITS {
            let prefix = if label == "attribute" {
                "#[allow(dead_code)]"
            } else {
                prefix
            };
            let fixture = symbolic_chain_fixture(SYMBOLIC_CHAIN_SOURCE);
            let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let file = fixture.file("a/src/lib.rs");
            file.write(format!("{prefix}\n{SYMBOLIC_CHAIN_SOURCE}"))
                .unwrap();
            let updated = workspace.update(&BTreeSet::from([file]));
            let answers = symbolic_chain_answers(&updated);
            let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(answers, symbolic_chain_answers(&fresh), "{label}");
            let topologies = |workspace: &WorkspaceAnalyzer| {
                let conn = workspace.store().unwrap().read_conn().unwrap();
                conn.prepare("SELECT hex(v.crate_key),hex(t.topology_digest) FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL ORDER BY 1").unwrap()
                    .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
            };
            assert_eq!(
                topologies(&updated),
                topologies(&fresh),
                "{label}: scoped and fresh topology digests"
            );
            let scoped = topologies(&updated);
            let snapshots = updated
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap();
            updated
                .store()
                .unwrap()
                .reconcile_rust_crates(&snapshots["rust"])
                .unwrap();
            assert_eq!(
                scoped,
                topologies(&updated),
                "{label}: scoped and full topology digests"
            );
        }
        // A renamed transitive alias must select Item, never the adjacent
        // declaration Other, after its defining source positions move.
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };
        let top_source = "pub use mid::*; pub fn consume(_: Alias) {}";
        let kernel_source = "pub struct Item; pub struct Other;";
        let fixture = walk_fixture("pub use kernel::Item as Alias;", top_source, kernel_source);
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let alias_target = |workspace: &WorkspaceAnalyzer| {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let file = fixture.file("src/lib.rs");
            let start = top_source.find("Alias").unwrap();
            let answers = resolve_definition_batch_with_trace(
                workspace.analyzer(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + "Alias".len()),
                }],
                file,
                std::sync::Arc::<str>::from(top_source),
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            );
            assert_eq!(
                answers[0].0.status,
                DefinitionLookupStatus::Resolved,
                "{answers:?}"
            );
            answers[0]
                .0
                .definitions
                .iter()
                .map(|unit| unit.fq_name().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(alias_target(&workspace), ["kernel.Item"]);
        let file = fixture.file("kernel/src/lib.rs");
        file.write(format!("// moved\n{kernel_source}")).unwrap();
        let updated = workspace.update(&BTreeSet::from([file]));
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(alias_target(&updated), ["kernel.Item"]);
        assert_eq!(alias_target(&updated), alias_target(&fresh));
        let paths = ["src/lib.rs", "mid/src/lib.rs", "kernel/src/lib.rs"];
        assert_eq!(
            rendered_rust_answers(&updated, &paths),
            rendered_rust_answers(&fresh, &paths)
        );
    }

    #[test]
    #[hardwon("#11187: referenced-file body edits must reuse symbolic downstream summaries")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection pins the consumed edge that invalidates a summary"
    )]
    fn symbolic_export_body_edits_reuse_downstream_keys() {
        let body_edits = [
            ("ordinary", SYMBOLIC_CHAIN_SOURCE.to_owned()),
            ("cfg duplicates", "pub mod m { #[cfg(one)] pub fn item() {} #[cfg(two)] pub fn item() {} pub trait Trait { fn method(&self); } }\n".to_owned()),
            ("generated", "macro_rules! make { () => { pub fn generated() {} } } make!();\n".to_owned() + SYMBOLIC_CHAIN_SOURCE),
            ("repeated placements", "#[path=\"shared.rs\"] pub mod first; #[path=\"shared.rs\"] pub mod second;\n".to_owned() + SYMBOLIC_CHAIN_SOURCE),
            ("foreign blocker", "pub mod opaque { unknown!(); }\n".to_owned() + SYMBOLIC_CHAIN_SOURCE),
        ].into_iter().map(|(label, source)| {
            let source = source + "fn body() { let _n = 1; }\n";
            let edited = source.replace("_n = 1", "_n = 2");
            (label, source, edited, &["a"][..], &["b", "c", "d"][..], &[][..])
        });
        // Attributes, comments and order-only moves change positions without
        // adding a declaration. Private name additions conservatively change
        // a's interface, but not b's or c's. c consumes a directly through
        // the module re-export, so #13974 must narrow that projection before
        // either b or c can be reused for a private-name addition.
        let position_edits = ["#[allow(dead_code)]\n", "// shifted\n", "\n"]
            .into_iter()
            .map(|prefix| {
                (
                    prefix,
                    SYMBOLIC_CHAIN_SOURCE.to_owned(),
                    format!("{prefix}{SYMBOLIC_CHAIN_SOURCE}"),
                    &["a"][..],
                    &["b", "c", "d"][..],
                    &[][..],
                )
            });
        let body = "fn body() { let _n = 1; }\n";
        let order_edit = std::iter::once((
            "existing private item reordered",
            format!("{SYMBOLIC_CHAIN_SOURCE}{body}"),
            format!("{body}{SYMBOLIC_CHAIN_SOURCE}"),
            &["a"][..],
            &["b", "c", "d"][..],
            &[][..],
        ));
        let name_edits = ["fn hidden() {}\n", "struct Hidden;\n", "mod hidden {}\n"]
            .into_iter()
            .map(|prefix| {
                (
                    prefix,
                    SYMBOLIC_CHAIN_SOURCE.to_owned(),
                    format!("{prefix}{SYMBOLIC_CHAIN_SOURCE}"),
                    &["b", "c"][..],
                    &["d"][..],
                    &[("c", "a")][..],
                )
            });
        for (label, source, edited, unchanged_interfaces, reused, consumed_edges) in body_edits
            .chain(position_edits)
            .chain(order_edit)
            .chain(name_edits)
        {
            let fixture = symbolic_chain_fixture(&source);
            std::fs::write(
                fixture.root().join("a/src/shared.rs"),
                "pub struct Shared;\n",
            )
            .unwrap();
            let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let before = interface_states(&workspace);
            let file = fixture.file("a/src/lib.rs");
            file.write(edited).unwrap();
            let updated = workspace.update(&BTreeSet::from([file]));
            let after = interface_states(&updated);
            for &name in unchanged_interfaces {
                assert_eq!(
                    before[name].interface, after[name].interface,
                    "{label}: {name} interface"
                );
            }
            let conn = updated.store().unwrap().read_conn().unwrap();
            for &(consumer, dependency) in consumed_edges {
                match label {
                    "fn hidden() {}\n" | "struct Hidden;\n" => assert_eq!(
                        before[consumer].lookup, after[consumer].lookup,
                        "{label}: {consumer} lookup"
                    ),
                    "mod hidden {}\n" => {
                        // A new module also moves the structured topology read.
                        let moved: Vec<_> = before[consumer]
                            .reads
                            .iter()
                            .filter(|(key, value)| after[consumer].reads.get(*key) != Some(*value))
                            .map(|(key, _)| key.as_str())
                            .collect();
                        assert!(
                            matches!(moved.as_slice(), [key] if key.starts_with("context_publication:")),
                            "{label}: {moved:?}"
                        );
                        assert_ne!(
                            before[consumer].lookup, after[consumer].lookup,
                            "{label}: {consumer} lookup"
                        );
                    }
                    _ => unreachable!("only private name additions have the consumed-edge check"),
                }
                for states in [&before, &after] {
                    let digest: Vec<u8> = conn.query_row(
                        "SELECT r.consumed_interface_digest FROM resolution_unit_summary_consumed_units r
                         JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=r.consumed_summary_id
                         WHERE r.summary_id=?1 AND c.crate_name=?2 AND r.read_closure_bindings=1",
                        rusqlite::params![states[consumer].id, dependency], |row| row.get(0),
                    ).unwrap();
                    assert_eq!(
                        digest, states[dependency].interface,
                        "{label}: {consumer} consumes {dependency}"
                    );
                }
            }
            for &name in reused {
                assert_eq!(
                    before[name].lookup, after[name].lookup,
                    "{label}: {name} key"
                );
                assert_eq!(before[name].id, after[name].id, "{label}: {name} reused");
                assert_eq!(
                    before[name].reads, after[name].reads,
                    "{label}: {name} reads"
                );
            }
            let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(
                symbolic_chain_answers(&updated),
                symbolic_chain_answers(&fresh),
                "{label}"
            );
        }
    }

    #[test]
    #[hardwon("#11187: symbolic topology keys must cover dependency enumeration, absence and gaps")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn symbolic_dependency_enumeration_absence_and_gaps_move_topology_keys() {
        for (case, before_source, after_source, consumer) in [
            (
                "glob import",
                "pub mod m { pub fn known() {} }",
                "pub mod m { pub fn known() {} pub fn added() {} }",
                "use a::m::*; pub fn run() { known(); }",
            ),
            (
                "glob reexport",
                "pub mod m { pub fn known() {} }",
                "pub mod m { pub fn known() {} pub fn added() {} }",
                "pub use a::m::*;",
            ),
            (
                "absent name appears",
                "pub mod m { pub fn known() {} }",
                "pub mod m { pub fn known() {} pub fn added() {} }",
                "pub use a::m::added;",
            ),
            (
                "open inventory",
                "pub mod m { pub fn known() {} }",
                "pub mod m { pub fn known() {} unknown!(); }",
                "pub use a::m::*;",
            ),
        ] {
            let fixture = crates_fixture("b", &["a"], consumer, &[("a", &[], before_source)]);
            let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let digest = |workspace: &WorkspaceAnalyzer| {
                workspace.store().unwrap().read_conn().unwrap().query_row("SELECT t.topology_digest FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL AND t.crate_name='b' AND t.target_kind='lib'",[],|row|row.get::<_,Vec<u8>>(0)).unwrap()
            };
            let before = digest(&workspace);
            let file = fixture.file("a/src/lib.rs");
            file.write(after_source).unwrap();
            let updated = workspace.update(&BTreeSet::from([file]));
            assert_ne!(
                before,
                digest(&updated),
                "{case}: the canonical dependency fact moves the topology key"
            );
            let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(
                digest(&updated),
                digest(&fresh),
                "{case}: warm/fresh topology identity"
            );
            assert_eq!(
                rendered_rust_answers(&updated, &["a/src/lib.rs", "src/lib.rs"]),
                rendered_rust_answers(&fresh, &["a/src/lib.rs", "src/lib.rs"]),
                "{case}: current product answers and evidence"
            );
        }
    }

    #[test]
    #[hardwon("#11187: symbolic capture must keep ambiguous same-name endpoints")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
    )]
    fn symbolic_same_name_foreign_endpoints_remain_ambiguous() {
        let source = "pub mod left { pub fn item() {} } pub mod right { pub fn item() {} } pub mod m { #[cfg(one)] pub use crate::left::item; #[cfg(two)] pub use crate::right::item; pub trait Trait { fn method(&self); } } fn body() { let _n = 1; }";
        let fixture = symbolic_chain_fixture(source);
        fixture.file("b/src/lib.rs").write("pub use a::m; pub use a::left::*; pub use a::right::*; pub struct Consumer; impl m::Trait for Consumer { fn method(&self) {} }").unwrap();
        fixture
            .file("src/lib.rs")
            .write("use b::item; pub fn run() { item(); }")
            .unwrap();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let alternatives = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare("SELECT DISTINCT c.crate_name,hex(a.target_unit_key),a.target_module_path,a.target_name FROM rust_resolution_unit_summary_binding_alternatives a JOIN resolution_unit_summary_versions v USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.valid_until IS NULL AND c.crate_name IN ('a','b') AND a.name='item' ORDER BY 1,2,3,4").unwrap()
                .query_map([], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, String>(2)?,row.get::<_, String>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let before = alternatives(&workspace);
        for owner in ["a", "b"] {
            for endpoint in ["crate::left", "crate::right"] {
                assert!(
                    before
                        .iter()
                        .any(|(name, _, module, _)| name == owner && module == endpoint),
                    "{owner}: {endpoint}: {before:?}"
                );
            }
        }
        let file = fixture.file("a/src/lib.rs");
        file.write(source.replace("_n = 1", "_n = 2")).unwrap();
        let updated = workspace.update(&BTreeSet::from([file]));
        assert_eq!(before, alternatives(&updated));
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            symbolic_chain_answers(&updated),
            symbolic_chain_answers(&fresh)
        );
        // A retains its cfg-gated aliases; B's public globs preserve both endpoint
        // candidates. Lookup must report ambiguity and its incomplete evidence.
        assert!(
            chain_answers(&updated)
                .starts_with("definition: status=Ambiguous definitions=[\"a.left.item\", \"a.right.item\"] incomplete=true"),
            "{}",
            chain_answers(&updated)
        );
    }

    #[test]
    #[hardwon(
        "#14219: a dependency's twin include!d files published a local type with occurrences 1, so a consumer's impl chased it to a unique target"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn twin_included_dependency_declaration_keeps_the_consumer_impl_open() {
        // `dep` includes two byte-identical files into its root module, so both
        // placements share one blob and one declaration site. They are still two
        // declarations of `Item`; `top`'s impl subject must stay unresolved.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"dep\"]\nresolver = \"2\"\n\
                 [dependencies]\ndep = { path = \"dep\" }\n",
            )
            .file(
                "src/lib.rs",
                "pub trait Local {}\nimpl Local for dep::Item {}\n",
            )
            .file(
                "dep/Cargo.toml",
                "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "dep/src/lib.rs",
                "include!(\"a.rs\");\ninclude!(\"b.rs\");\n",
            )
            .file("dep/src/a.rs", "pub struct Item;\n")
            .file("dep/src/b.rs", "pub struct Item;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let conn = workspace.store().unwrap().read_conn().unwrap();
        let subjects: Vec<(String, Option<String>)> = conn
            .prepare(
                "SELECT endpoints.endpoint_state, endpoints.target_module_path
                 FROM rust_resolution_unit_summary_trait_endpoints AS endpoints
                 JOIN resolution_unit_summary_versions AS versions USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
                 WHERE versions.valid_until IS NULL AND context.crate_name = 'top'
                   AND endpoints.endpoint_role = 'subject'
                 ORDER BY 1, 2",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(!subjects.is_empty(), "top's impl has a subject endpoint");
        assert!(
            subjects.iter().all(|(state, _)| state != "resolved"),
            "two placements of dep::Item must not resolve to one subject: {subjects:?}"
        );
        let occurrences: Vec<(String, i64)> = conn
            .prepare(
                "SELECT exports.module_path, exports.occurrences
                 FROM rust_resolution_unit_summary_exports AS exports
                 JOIN resolution_unit_summary_versions AS versions USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
                 WHERE versions.valid_until IS NULL AND context.crate_name = 'dep'
                   AND exports.namespace = 'type' AND exports.name = 'Item'
                   AND exports.origin = 'declaration'
                 ORDER BY 1, 2",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(occurrences, [("crate".to_owned(), 2)], "{occurrences:?}");
    }

    #[test]
    fn rust_single_input_differential_source_body() {
        assert_single_input_differential("private source body", readiness_fixture(), |fixture| {
            let file = fixture.file("src/lib.rs");
            file.write("pub struct Item; fn private() -> u32 { 2 }\n")
                .unwrap();
            BTreeSet::from([file])
        });
    }

    #[test]
    fn rust_single_input_differential_manifest_edition() {
        assert_single_input_differential("manifest edition", readiness_fixture(), |fixture| {
            let file = fixture.file("Cargo.toml");
            let source = std::fs::read_to_string(file.abs_path()).unwrap();
            file.write(source.replace("edition='2021'", "edition='2024'"))
                .unwrap();
            BTreeSet::from([file])
        });
    }

    #[test]
    fn rust_single_input_differential_features() {
        assert_single_input_differential("declared features", readiness_fixture(), |fixture| {
            let file = fixture.file("Cargo.toml");
            let source = std::fs::read_to_string(file.abs_path()).unwrap();
            file.write(format!("{source}second=[]\n")).unwrap();
            BTreeSet::from([file])
        });
    }

    #[test]
    fn rust_single_input_differential_cargo_configuration() {
        assert_single_input_differential(
            "Cargo cfg atoms",
            readiness_fixture().file(
                ".cargo/config.toml",
                "[build]\nrustflags=['--cfg', 'first']\n",
            ),
            |fixture| {
                let file = fixture.file(".cargo/config.toml");
                file.write("[build]\nrustflags=['--cfg', 'second']\n")
                    .unwrap();
                BTreeSet::from([file])
            },
        );
    }

    #[test]
    fn rust_single_input_differential_source_membership() {
        assert_single_input_differential(
            "previously absent module",
            readiness_fixture().file("src/lib.rs", "pub mod extra;\npub struct Item;\n"),
            |fixture| {
                let file = fixture.file("src/extra.rs");
                file.write("pub struct Added;\n").unwrap();
                BTreeSet::from([file])
            },
        );
    }

    #[test]
    fn rust_single_input_differential_target_membership() {
        assert_single_input_differential(
            "automatic target membership",
            readiness_fixture(),
            |fixture| {
                let file = fixture.file("src/main.rs");
                file.write("fn main() {}\n").unwrap();
                BTreeSet::from([file])
            },
        );
    }

    #[test]
    fn rust_single_input_differential_consumed_surface() {
        assert_single_input_differential("dependency export surface", readiness_fixture()
            .file("Cargo.toml", "[package]\nname='readiness'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nprovider={path='provider'}\n")
            .file("src/lib.rs", "pub use provider::*;\n")
            .file("provider/Cargo.toml", "[package]\nname='provider'\nversion='0.1.0'\nedition='2021'\n")
            .file("provider/src/lib.rs", "pub struct Item;\n"), |fixture| {
            let file = fixture.file("provider/src/lib.rs");
            file.write("pub struct Renamed;\n").unwrap();
            BTreeSet::from([file])
        });
    }

    #[test]
    fn rust_single_input_differential_external_cargo_configuration() {
        const CHILD: &str = "BIFROST_12998_EXTERNAL_CONFIG_CHILD";
        if std::env::var_os(CHILD).is_some() {
            eprintln!("EXTERNAL_CONFIG_CHILD_RAN");
            assert_single_input_differential(
                "external Cargo cfg",
                readiness_fixture(),
                |fixture| {
                    let home = std::path::PathBuf::from(std::env::var_os("CARGO_HOME").unwrap());
                    std::fs::write(
                        home.join("config.toml"),
                        "[build]\nrustflags=['--cfg', 'second']\n",
                    )
                    .unwrap();
                    // Notify through an unchanged configuration path. Only the external
                    // configuration bytes changed; no workspace file or revision moved.
                    BTreeSet::from([fixture.file("Cargo.toml")])
                },
            );
            return;
        }
        let home = tempfile::tempdir().unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            "[build]\nrustflags=['--cfg', 'first']\n",
        )
        .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::rust_unit_summaries::tests::rust_single_input_differential_external_cargo_configuration", "--nocapture"])
            .env(CHILD, "1").env("CARGO_HOME", home.path())
            .env_remove("RUSTFLAGS").env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stderr.contains("EXTERNAL_CONFIG_CHILD_RAN"),
            "child test body did not run:\n{stdout}\n{stderr}"
        );
    }

    #[test]
    fn rust_single_input_differential_derivation_identity() {
        const CHILD: &str = "BIFROST_12998_DERIVATION_CHILD";
        if std::env::var_os(CHILD).is_some() {
            eprintln!("DERIVATION_CHILD_RAN");
            use brokk_bifrost_analysis::analyzer::store::rust_crates::{
                derivation_identity_before_last_token, set_derivation_identity,
            };
            let old = derivation_identity_before_last_token();
            set_derivation_identity(Some(old));
            assert_eq!(old, brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity());
            assert_single_input_differential_with(
                "crate producer identity",
                readiness_fixture(),
                |_, workspace| {
                    set_derivation_identity(None);
                    assert_ne!(old, brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity());
                    workspace.update_all()
                },
            );
            return;
        }
        // The override is process-global. A child keeps the one-input mutation
        // isolated from other tests, including if an assertion panics.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::rust_unit_summaries::tests::rust_single_input_differential_derivation_identity", "--nocapture"])
            .env(CHILD, "1").output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stderr.contains("DERIVATION_CHILD_RAN"),
            "child test body did not run:\n{stdout}\n{stderr}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#12998: a directory omission made incremental Cargo cfg differ from fresh analysis")]
    fn rust_single_input_differential_listing_certificate() {
        assert_single_input_differential(
            "directory omission certificate",
            readiness_fixture()
                .with_git()
                .file("src/data.txt", "data\n")
                .file("shared/data.txt", "shared\n"),
            |fixture| {
                std::os::unix::fs::symlink("../shared", fixture.root().join("src/bin")).unwrap();
                BTreeSet::from([fixture.file("src/bin")])
            },
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#12998: listing-only publication must reacquire a changed Cargo include")]
    fn listing_only_update_reacquires_unnotified_cargo_include() {
        let fixture = readiness_fixture()
            .with_git()
            .file(".cargo/config.toml", "include='flags.toml'\n")
            .file(
                ".cargo/flags.toml",
                "[build]\nrustflags=['--cfg', 'first']\n",
            )
            .file("shared/data.txt", "shared\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let before = single_input_summary_keys(&workspace);
        // The notification names only the listing change. The recorded include
        // also changed before admission, so carrying its old acquisition is stale.
        fixture
            .file(".cargo/flags.toml")
            .write("[build]\nrustflags=['--cfg', 'second']\n")
            .unwrap();
        std::os::unix::fs::symlink("../shared", fixture.root().join("src/bin")).unwrap();
        let incremental = workspace.update(&BTreeSet::from([fixture.file("src/bin")]));
        assert_ne!(before, single_input_summary_keys(&incremental));
        let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            single_input_summary_keys(&incremental),
            single_input_summary_keys(&fresh)
        );
        assert_eq!(
            single_input_summary_rows(&incremental),
            single_input_summary_rows(&fresh)
        );
        assert_walk_receipts_agree("incremental", &incremental, &fresh);
    }

    #[test]
    #[hardwon("#12998: a settled private edit incurred a second Everything traversal on readiness")]
    fn settled_private_edit_readiness_retry_skips_everything() {
        const CHILD: &str = "BIFROST_12998_READINESS_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let fixture = readiness_fixture().build();
            let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            let file = fixture.file("src/lib.rs");
            file.write("pub struct Item; fn private() -> u32 { 2 }\n")
                .unwrap();
            let workspace = workspace.update(&BTreeSet::from([file]));
            let before = single_input_summary_rows(&workspace);
            eprintln!("READINESS_RETRY_BEGIN");
            let workspace = workspace.update_all();
            let workspace = workspace.update_all();
            assert_eq!(before, single_input_summary_rows(&workspace));
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::rust_unit_summaries::tests::settled_private_edit_readiness_retry_skips_everything", "--nocapture"])
            .env(CHILD, "1").env("BIFROST_TIMING", "1")
            .output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("READINESS_RETRY_BEGIN"),
            "child test body did not run:\n{stderr}"
        );
        let (_, retry) = stderr
            .split_once("READINESS_RETRY_BEGIN")
            .expect("child reached settled readiness retry");
        assert!(
            !retry.contains("scope Everything"),
            "readiness repeated Everything: {retry}"
        );
    }

    #[test]
    #[hardwon("#11173: retained manifest reads scaled with every carried Rust unit")]
    fn rust_declared_snapshot_manifest_reads_do_not_scale_with_units() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let mut counts = Vec::new();
        for size in [1, 8] {
            let members = (0..size)
                .map(|index| format!("'p{index}'"))
                .collect::<Vec<_>>()
                .join(",");
            let mut project = InlineTestProject::new()
                .language(brokk_bifrost_core::analyzer::model::Language::Rust)
                .file(
                    "Cargo.toml",
                    format!("[workspace]\nmembers=[{members}]\nresolver='2'\n"),
                );
            for index in 0..size {
                project = project
                    .file(
                        format!("p{index}/Cargo.toml"),
                        format!("[package]\nname='p{index}'\nversion='0.1.0'\nedition='2021'\n"),
                    )
                    .file(
                        format!("p{index}/src/lib.rs"),
                        "pub fn value() -> u32 { 1 }\n",
                    );
            }
            let fixture = project.build();
            let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            let fallback_scans = Arc::new(AtomicUsize::new(0));
            let digest_reads = Arc::new(AtomicUsize::new(0));
            let observed_fallback = fallback_scans.clone();
            let observed_digest = digest_reads.clone();
            let guard = workspace.store().unwrap().conn.execute(move |conn| {
                attach_listener(
                    conn,
                    Arc::new(move |event| {
                        if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                            if sql.contains("SELECT files.rel_path,source.content_oid IS NOT NULL")
                            {
                                observed_fallback.fetch_add(1, Ordering::Relaxed);
                            }
                            if sql.contains("FROM main.rust_snapshot_manifest_set_digests")
                                || sql.contains("FROM rust_snapshot_manifest_set_digests")
                            {
                                observed_digest.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }),
                )
            });
            let changed = fixture.file("p0/src/lib.rs");
            changed.write("pub fn value() -> u32 { 2 }\n").unwrap();
            let incremental = workspace.update(&BTreeSet::from([changed]));
            drop(guard);
            let actual_fallback = fallback_scans.load(Ordering::Relaxed);
            let actual_digest = digest_reads.load(Ordering::Relaxed);
            assert_eq!(
                actual_fallback, 0,
                "source-only edit must hit durable manifest-set digest fast path, not full scan"
            );
            assert!(
                actual_digest > 0,
                "the source-only edit must read rust_snapshot_manifest_set_digests"
            );
            eprintln!(
                "retained manifest SELECT executions: packages={size}, digest_reads={actual_digest}, fallback_scans={actual_fallback}"
            );
            counts.push(actual_digest);
            drop(incremental);
        }
        assert_eq!(
            counts[0], counts[1],
            "snapshot manifest reads scale with unit count: {counts:?}"
        );
    }

    #[test]
    fn rust_declared_retained_manifest_source_differential() {
        fn configure(workspace: &WorkspaceAnalyzer, changed: bool) {
            if changed {
                workspace.store().unwrap().conn.execute_fixture(|conn| {
                    conn.execute("DELETE FROM workspace_input_sources WHERE content_oid IN (SELECT blob_oid FROM workspace_file_versions WHERE rel_path='unused/Cargo.toml')",[])?;
                    Ok::<_,rusqlite::Error>(())
                }).unwrap();
            }
            reconcile_fixture_store(workspace);
        }
        let mut fixture = declared_fixture(
            readiness_fixture().file(
                "unused/Cargo.toml",
                "[package]\nname='unused'\nversion='0.1.0'\nedition='2021'\n",
            ),
            "rust-retained-manifest-source",
        );
        fixture.configure = Some(configure);
        assert_single_input_differential("retained manifest source only", fixture, |_| {
            BTreeSet::new()
        });
    }

    #[test]
    fn rust_declared_acquired_host_cfg_differential() {
        fn configure(workspace: &WorkspaceAnalyzer, changed: bool) {
            let mut atoms = BTreeSet::from(["m6_host_base".to_owned()]);
            if changed {
                atoms.insert("m6_host_changed".to_owned());
            }
            workspace
                .store()
                .unwrap()
                .replace_rust_acquired_host_cfg_for_test(atoms, true)
                .unwrap();
            reconcile_fixture_store(workspace);
        }
        let mut fixture = declared_fixture(readiness_fixture(), "rust-acquired-host-cfg");
        fixture.configure = Some(configure);
        assert_single_input_differential("acquired host cfg only", fixture, |_| BTreeSet::new());
        fn configure_admission(workspace: &WorkspaceAnalyzer, changed: bool) {
            workspace
                .store()
                .unwrap()
                .replace_rust_acquired_host_cfg_for_test(
                    BTreeSet::from(["m6_host_base".to_owned()]),
                    !changed,
                )
                .unwrap();
            reconcile_fixture_store(workspace);
        }
        let mut fixture = declared_fixture(readiness_fixture(), "rust-acquired-host-cfg");
        fixture.configure = Some(configure_admission);
        assert_single_input_differential("acquired host admission only", fixture, |_| {
            BTreeSet::new()
        });
    }

    #[test]
    fn rust_declared_case_fold_hits_differential() {
        assert_single_input_differential(
            "folded candidate",
            declared_fixture(
                readiness_fixture().file("src/lib.rs", "mod foo; mod missing;\n"),
                "rust-case-fold-candidates",
            ),
            |fixture| {
                let file = fixture.file("src/Foo.rs");
                file.write("pub struct Foo;\n").unwrap();
                BTreeSet::from([file])
            },
        );
    }

    #[test]
    fn rust_declared_probe_candidate_set_differential() {
        const CHILD: &str = "BIFROST_M6_PROBE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            fn configure(workspace: &WorkspaceAnalyzer, changed: bool) {
                brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::set_path_probe_for_test(
                    Some(if changed { "only_changed_probe.rs" } else { "only_base_probe.rs" }.to_owned()));
                reconcile_fixture_store(workspace);
            }
            let mut fixture = declared_fixture(readiness_fixture(), "rust-probe-candidates");
            fixture.configure = Some(configure);
            assert_single_input_differential("absent candidate probe only", fixture, |_| {
                BTreeSet::new()
            });
            eprintln!("PROBE_INPUT_CHILD_RAN");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::rust_unit_summaries::tests::rust_declared_probe_candidate_set_differential", "--nocapture"])
            .env(CHILD,"1").output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("PROBE_INPUT_CHILD_RAN"));
    }

    #[test]
    fn rust_declared_fact_publication_differential() {
        const CHILD: &str = "BIFROST_M6_PUBLICATION_CHILD";
        if std::env::var_os(CHILD).is_some() {
            eprintln!("PUBLICATION_INPUT_CHILD_RAN");
            let mut missing = None;
            assert_single_input_differential(
                "source fact publication",
                declared_fixture(
                    readiness_fixture().file("src/lib.rs", "mod absent;\n"),
                    "rust-source-fact-publication",
                ),
                |fixture| {
                    missing=Some(brokk_bifrost_analysis::analyzer::store::rust_crates::missing_fact_publication_for_test());
                    BTreeSet::from([fixture.file("Cargo.toml")])
                },
            );
            drop(missing);
            return;
        }
        let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","engine_tests::rust_unit_summaries::tests::rust_declared_fact_publication_differential","--nocapture"]).env(CHILD,"1").output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("PUBLICATION_INPUT_CHILD_RAN"));
    }

    #[test]
    fn rust_declared_legacy_listing_differential() {
        fn configure(workspace: &WorkspaceAnalyzer, changed: bool) {
            workspace.store().unwrap().conn.execute_fixture(move |conn| {
                conn.execute_batch("UPDATE rust_source_listing_certificates SET complete=0; INSERT OR IGNORE INTO rust_source_listing_failures SELECT workspace_id,lang,generation,revision,'omitted-one','fixture omission' FROM rust_source_listing_certificates;")?;
                if changed {conn.execute_batch("INSERT OR IGNORE INTO rust_source_listing_failures SELECT workspace_id,lang,generation,revision,'omitted-two','fixture omission' FROM rust_source_listing_certificates;")?;}
                Ok::<_,rusqlite::Error>(())
            }).unwrap();
            reconcile_fixture_store(workspace);
        }
        let mut fixture = declared_fixture(
            readiness_fixture().file("src/lib.rs", "mod absent;\n"),
            "rust-legacy-listing",
        );
        fixture.configure = Some(configure);
        assert_single_input_differential("legacy listing failure set", fixture, |_| {
            BTreeSet::new()
        });
    }

    #[test]
    fn rust_declared_forced_input_differential() {
        const CHILD: &str = "BIFROST_M6_FORCED_CHILD";
        if std::env::var_os(CHILD).is_some() {
            eprintln!("FORCED_INPUT_CHILD_RAN");
            use brokk_bifrost_analysis::analyzer::store::rust_crates::set_forced_input_for_test;
            set_forced_input_for_test(Some(false));
            assert_single_input_differential(
                "forced bit",
                declared_fixture(
                    readiness_fixture().file("src/lib.rs", "mod absent;\n"),
                    "rust-scheduler-forced",
                ),
                |fixture| {
                    set_forced_input_for_test(Some(true));
                    BTreeSet::from([fixture.file("Cargo.toml")])
                },
            );
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "engine_tests::rust_unit_summaries::tests::rust_declared_forced_input_differential",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("FORCED_INPUT_CHILD_RAN"));
    }

    #[test]
    fn rust_declared_three_cycle_and_break_differential() {
        let manifest = |name: &str, dep: &str| {
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n{dep}")
        };
        let base = || {
            InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[workspace]\nmembers=['alpha','beta','gamma']\nresolver='2'\n",
                )
                .file(
                    "alpha/Cargo.toml",
                    manifest("alpha", "[dependencies]\nbeta={path='../beta'}\n"),
                )
                .file(
                    "beta/Cargo.toml",
                    manifest("beta", "[dependencies]\ngamma={path='../gamma'}\n"),
                )
                .file("gamma/Cargo.toml", manifest("gamma", ""))
                .file("alpha/src/lib.rs", "pub struct Alpha;\n")
                .file("beta/src/lib.rs", "pub struct Beta;\n")
                .file("gamma/src/lib.rs", "pub struct Gamma;\n")
        };
        let cycle = manifest("gamma", "[dependencies]\nalpha={path='../alpha'}\n");
        assert_single_input_differential(
            "three-cycle closing",
            declared_fixture(base(), "rust-scheduler-forced"),
            |fixture| {
                let file = fixture.file("gamma/Cargo.toml");
                file.write(&cycle).unwrap();
                BTreeSet::from([file])
            },
        );
        assert_single_input_differential(
            "three-cycle breaking",
            declared_fixture(
                base().file("gamma/Cargo.toml", &cycle),
                "rust-scheduler-forced",
            ),
            |fixture| {
                let file = fixture.file("gamma/Cargo.toml");
                file.write(manifest("gamma", "")).unwrap();
                BTreeSet::from([file])
            },
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of summary input declarations and fixture state"
    )]
    fn rust_walk_state_unknown_after_old_writer_reopens_and_rederives() {
        let fixture = readiness_fixture().build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            fixture.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let before = single_input_summary_keys(&workspace);
        workspace
            .store()
            .unwrap()
            .conn
            .execute_fixture(|conn| {
                conn.execute_batch(
                    "UPDATE resolution_unit_summaries SET complete=complete WHERE lang='rust';",
                )
            })
            .unwrap();
        assert_eq!(
            workspace
                .store()
                .unwrap()
                .read_conn()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM rust_resolution_unit_summary_walk_state",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        drop(workspace);
        let reopened = WorkspaceAnalyzer::build_persisted(
            fixture.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(before, single_input_summary_keys(&reopened));
        assert_eq!(
            single_input_summary_rows(&reopened),
            single_input_summary_rows(&fresh)
        );
        assert_walk_receipts_agree("reopened", &reopened, &fresh);
        assert!(
            reopened
                .store()
                .unwrap()
                .read_conn()
                .unwrap()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state)",
                    [],
                    |row| row.get::<_, bool>(0)
                )
                .unwrap()
        );
    }

    #[test]
    #[hardwon("#14624: one unverified carried walk recipe forced every Rust unit to rewalk")]
    fn rust_missing_walk_recipe_retries_only_reached_cargo_and_detached_units() {
        const CHILD: &str = "BIFROST_SCOPED_WALK_RECIPE_CHILD";
        if let Some(damaged) = std::env::var_os(CHILD) {
            let damaged = damaged.to_str().unwrap().to_owned();
            let damaged_path = if damaged == "detached.rs" {
                "detached.rs"
            } else {
                "repair/src/lib.rs"
            };
            let repair_source = "pub struct Item;\npub fn make(_: Item) {}";
            let mut project = InlineTestProject::new().file(
                "Cargo.toml",
                "[workspace]\nmembers=['changed','repair','untouched']\nresolver='2'",
            );
            for name in ["changed", "repair", "untouched"] {
                project = project
                    .file(
                        format!("{name}/Cargo.toml"),
                        format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'"),
                    )
                    .file(format!("{name}/src/lib.rs"), "pub fn value() -> u32 { 1 }");
            }
            let fixture = project
                .file("repair/src/lib.rs", repair_source)
                .file("detached.rs", repair_source)
                .file("unreached.rs", "pub struct Unreached;")
                .build();
            let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            remove_rust_walk_recipe(&workspace, damaged);
            let source = fixture.file("changed/src/lib.rs");
            source.write("pub fn value() -> u32 { 2 }").unwrap();
            eprintln!("SCOPED_WALK_RECIPE_UPDATE_BEGIN");
            let updated = workspace.update(&BTreeSet::from([source]));
            eprintln!("SCOPED_WALK_RECIPE_UPDATE_END");
            let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            let definitions = |workspace: &WorkspaceAnalyzer| {
                let params = serde_json::from_value(serde_json::json!({
                    "references": [{"path": damaged_path, "line": 2, "column": 17}]
                }))
                .unwrap();
                let result =
                    crate::searchtools::get_definitions_by_location(workspace.analyzer(), params);
                assert_eq!(result.results[0].status, "resolved", "{result:?}");
                assert_eq!(result.results[0].definitions.len(), 1, "{result:?}");
                assert_eq!(
                    result.results[0].definitions[0].path, damaged_path,
                    "{result:?}"
                );
                serde_json::to_value(result).unwrap()
            };
            assert_eq!(definitions(&updated), definitions(&fresh));
            assert_eq!(
                single_input_summary_rows(&updated),
                single_input_summary_rows(&fresh)
            );
            assert_eq!(
                single_input_summary_keys(&updated),
                single_input_summary_keys(&fresh)
            );
            return;
        }

        for (damaged, kind) in [("repair", "lib"), ("detached.rs", "detached")] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "engine_tests::rust_unit_summaries::tests::rust_missing_walk_recipe_retries_only_reached_cargo_and_detached_units",
                    "--nocapture",
                ])
                .env(CHILD, damaged)
                .env("BIFROST_TIMING", "1")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "{stderr}\n{}",
                String::from_utf8_lossy(&output.stdout)
            );
            let update = stderr
                .split_once("SCOPED_WALK_RECIPE_UPDATE_BEGIN")
                .unwrap()
                .1
                .split_once("SCOPED_WALK_RECIPE_UPDATE_END")
                .unwrap()
                .0;
            let mut walks = update
                .lines()
                .filter_map(|line| {
                    line.split_once("BEGIN rust_crates.module_walk ")
                        .map(|(_, owner)| owner)
                })
                .collect::<Vec<_>>();
            walks.sort_unstable();
            assert_eq!(
                walks,
                [
                    "name=changed kind=lib",
                    &format!("name={damaged} kind={kind}")
                ]
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of selected detached publications"
    )]
    fn repairing_a_detached_root_preserves_it_until_cargo_places_the_file() {
        let detached_roots = |workspace: &WorkspaceAnalyzer| {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            conn.prepare(
                "SELECT context.crate_name FROM rust_resolution_unit_summary_contexts context
                 JOIN resolution_unit_summary_versions version USING(summary_id)
                 WHERE context.target_kind='detached' AND version.valid_until IS NULL",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap()
        };
        for cargo_absorbs in [false, true] {
            let mut project = InlineTestProject::new()
                .file("parent.rs", "mod child; pub struct Parent;")
                .file("child.rs", "pub struct Child;")
                .file("unrelated.rs", "pub fn different() -> u32 { 1 }");
            if cargo_absorbs {
                project = project
                    .file(
                        "Cargo.toml",
                        "[package]\nname='cargo_owner'\nversion='0.1.0'\nedition='2021'",
                    )
                    .file("src/lib.rs", "pub struct Library;");
            }
            let fixture = project.build();
            let cold = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            let before = detached_roots(&cold);
            assert!(
                before.contains("parent.rs") && before.contains("child.rs"),
                "{before:?}"
            );
            remove_rust_walk_recipe(&cold, "child.rs".to_owned());

            let edit = if cargo_absorbs {
                let root = fixture.file("src/lib.rs");
                root.write("#[path = \"../child.rs\"] mod child; pub struct Library;")
                    .unwrap();
                root
            } else {
                let unrelated = fixture.file("unrelated.rs");
                unrelated.write("pub fn different() -> u32 { 2 }").unwrap();
                unrelated
            };
            let updated = cold.update(&BTreeSet::from([edit]));
            let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            for workspace in [&updated, &fresh] {
                let summaries = detached_roots(workspace);
                assert!(summaries.contains("parent.rs"), "{summaries:?}");
                assert_eq!(
                    summaries.contains("child.rs"),
                    !cargo_absorbs,
                    "{summaries:?}"
                );
            }
            assert_eq!(
                single_input_summary_rows(&updated),
                single_input_summary_rows(&fresh),
                "cargo_absorbs={cargo_absorbs}"
            );
        }
    }

    fn remove_rust_walk_recipe(workspace: &WorkspaceAnalyzer, owner: String) {
        let removed = workspace
            .store()
            .unwrap()
            .conn
            .execute_fixture(move |conn| {
                conn.execute(
                    "DELETE FROM rust_resolution_unit_summary_walk_state
                 WHERE summary_id IN (
                   SELECT context.summary_id
                   FROM rust_resolution_unit_summary_contexts context
                   JOIN resolution_unit_summary_versions version USING(summary_id)
                   WHERE context.crate_name=?1 AND version.valid_until IS NULL)",
                    [&owner],
                )
            })
            .unwrap();
        assert_eq!(removed, 1, "one published recipe was removed");
    }

    #[test]
    #[hardwon(
        "#11173: selected summary currentness must follow published inputs on a fresh reader"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "fixture inspects sealed publications and the read-only selection"
    )]
    fn rust_selected_publication_currentness() {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
            SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
            SelectedResolutionOverlayMask,
        };
        use brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::RustSummaryCurrentness::{
            Current, Stale, Unavailable,
        };
        use brokk_bifrost_analysis::analyzer::store::{
            GenerationId, WorkspaceConfigurationInput, WorkspaceFileRow, WorkspaceId,
            WorkspaceSnapshotId, WorkspaceSnapshots,
        };
        use brokk_bifrost_core::{CancellationToken, analyzer::Language};

        const ROOT: &str = "[workspace]\nmembers=['crates/*']\nresolver='2'\n";
        const APP: &str = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='../dep'}\n";
        const DEP: &str = "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n";
        const APP_SRC: &str =
            "#[cfg(any())] mod inactive;\npub use dep::Item;\npub fn value() -> u32 { 1 }\n";
        const APP_BODY_EDIT: &str =
            "#[cfg(any())] mod inactive;\npub use dep::Item;\npub fn value() -> u32 { 2 }\n";
        const DEP_SRC: &str = "pub struct Item;\n";
        const DEP_EXPORT_EDIT: &str = "pub struct Changed;\n";
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", ROOT)
            .file("crates/app/Cargo.toml", APP)
            .file("crates/dep/Cargo.toml", DEP)
            .file("crates/app/src/lib.rs", APP_SRC)
            .file("crates/app/src/inactive.rs", "pub struct Inactive;")
            .file("crates/dep/src/lib.rs", DEP_SRC)
            .file("alternate.rs", APP_BODY_EDIT)
            .file("changed.rs", DEP_EXPORT_EDIT)
            .build();
        let workspace = WorkspaceAnalyzer::build_persisted(
            fixture.certified_project_dyn(),
            AnalyzerConfig::default(),
        )
        .unwrap();
        let store = workspace.store().unwrap();
        let db_path = store.db_path().unwrap().to_owned();
        let (snapshot, units) = {
            let conn = store.read_conn().unwrap();
            let snapshot = conn.query_row(
                "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
                [], |row| Ok(WorkspaceSnapshotId {
                    workspace_id: WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation: GenerationId::from_persisted(row.get(1)?),
                    revision: row.get(2)?,
                }),
            ).unwrap();
            let units = conn.prepare(
                "SELECT context.crate_name,version.unit_key,summary.summary_digest,summary.summary_id
                 FROM resolution_unit_summary_versions version
                 JOIN resolution_unit_summaries summary USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                 WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind='lib'",
            ).unwrap().query_map([], |row| {
                Ok((row.get::<_, String>(0)?, (row.get::<_, [u8; 32]>(1)?,
                    row.get::<_, [u8; 32]>(2)?, row.get::<_, i64>(3)?)))
            }).unwrap().collect::<rusqlite::Result<BTreeMap<_, _>>>().unwrap();
            let original =
                git2::Oid::hash_object(git2::ObjectType::Blob, APP_SRC.as_bytes()).unwrap();
            let edited =
                git2::Oid::hash_object(git2::ObjectType::Blob, APP_BODY_EDIT.as_bytes()).unwrap();
            assert_ne!(original, edited);
            let surface_equal: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM blobs original
                   JOIN surface_sets a ON a.blob_id=original.id
                   JOIN blobs edited ON edited.lang=original.lang AND edited.generation=original.generation
                   JOIN surface_sets b ON b.blob_id=edited.id AND b.list_digest=a.list_digest
                   WHERE original.lang='rust' AND original.blob_oid=?1 AND edited.blob_oid=?2
                     AND a.fingerprint=b.fingerprint)",
                rusqlite::params![original.to_string(), edited.to_string()], |row| row.get(0),
            ).unwrap();
            assert!(
                surface_equal,
                "the changed body must retain the same published surface"
            );
            (snapshot, units)
        };
        drop(workspace);
        let (app, app_digest, app_summary) = units["app"];
        let (dep, dep_digest, _) = units["dep"];
        assert_ne!(app, dep);
        let store = AnalyzerStore::open_persistent(&db_path).unwrap();
        let cancel = CancellationToken::new();
        let check = |snapshot: &WorkspaceSnapshotId, key: &[u8; 32], expected| {
            let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
            let selection = match store
                .open_selected_resolution_mount_inventory(
                    &snapshot.workspace_id,
                    &snapshots,
                    &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                    &[],
                    &cancel,
                )
                .unwrap()
            {
                SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
                SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                    panic!("stale fixture selection: {reason:?}")
                }
                SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                    panic!("missing fixture selection: {reason:?}")
                }
                SelectedResolutionMountInventoryOutcome::Cancelled => {
                    panic!("cancelled fixture selection")
                }
            };
            let conn = selection.connection();
            assert!(conn.is_readonly(rusqlite::MAIN_DB).unwrap());
            let temp = || {
                conn.prepare("SELECT name FROM sqlite_temp_schema ORDER BY name")
                    .unwrap()
                    .query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            let before = temp();
            begin_production_selected_sql_trace_on_connection(conn);
            let verdict = selection.rust_summary_currentness_for_test(key, &cancel);
            let trace = finish_production_selected_sql_trace_on_connection(conn);
            let executions = |prefix: &str| {
                trace
                    .statements
                    .iter()
                    .filter(|sql| sql.starts_with(prefix))
                    .count()
            };
            let publication_queries = executions("WITH versions AS MATERIALIZED");
            let source_queries =
                executions("SELECT rel_path,blob_oid FROM temp.selected_workspace_file_versions");
            eprintln!(
                "selected currentness at revision {}: {} statements, {publication_queries} publications, {source_queries} source partitions",
                snapshot.revision,
                trace.statement_count()
            );
            assert_eq!(verdict.unwrap(), expected);
            assert!(source_queries <= 1);
            assert!(
                trace.statements.iter().all(|sql| {
                    !["CREATE ", "INSERT ", "UPDATE ", "DELETE ", "REPLACE "]
                        .iter()
                        .any(|prefix| sql.starts_with(prefix))
                }),
                "{:?}",
                trace.statements
            );
            if matches!(expected, Current { .. }) {
                assert_eq!(publication_queries, if key == &dep { 1 } else { 2 });
            }
            assert_eq!(temp(), before);
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert!(
                selection
                    .rust_summary_currentness_for_test(key, &cancelled)
                    .unwrap_err()
                    .is_cancelled()
            );
        };
        // 4a: both summaries survived reopening without any writer staging.
        check(
            &snapshot,
            &dep,
            Current {
                summary_digest: dep_digest,
            },
        );
        check(
            &snapshot,
            &app,
            Current {
                summary_digest: app_digest,
            },
        );

        // A published-input verdict can borrow an overlay selection only when
        // every checked unit sees its retained inputs. The transitive dependency
        // and an inactive recorded input matter even when the owner's members
        // have identical bytes.
        let overlay_verdict =
            |edit: Option<(&str, &str)>, masks: &[SelectedResolutionOverlayMask]| {
                let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
                let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                    .open_selected_resolution_mount_inventory(
                        &snapshot.workspace_id,
                        &snapshots,
                        &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                        masks,
                        &cancel,
                    )
                    .unwrap()
                else {
                    panic!("fixture must open its selected inventory");
                };
                if let Some((path, source)) = edit {
                    let overlay = brokk_bifrost_core::analyzer::project::OverlayProject::new(
                        fixture.certified_project_dyn(),
                    );
                    assert!(overlay.set(fixture.root().join(path), source.to_owned()));
                    selection
                        .capture_project_overlay_oids(&overlay.snapshot())
                        .unwrap();
                }
                selection
                    .rust_summary_currentness_for_test(&app, &cancel)
                    .unwrap()
            };
        let has_inactive_input: bool = store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_input_files
             WHERE summary_id=?1 AND rel_path='crates/app/src/inactive.rs')",
                [app_summary],
                |row| row.get(0),
            )
            .unwrap();
        assert!(has_inactive_input, "fixture must record the inactive path");
        assert_eq!(
            overlay_verdict(Some(("alternate.rs", DEP_SRC)), &[]),
            Current {
                summary_digest: app_digest
            },
        );
        for (path, replacement) in [
            ("crates/app/src/lib.rs", APP_BODY_EDIT),
            ("crates/app/src/inactive.rs", DEP_SRC),
            ("crates/dep/src/lib.rs", DEP_EXPORT_EDIT),
        ] {
            assert_eq!(
                overlay_verdict(Some((path, replacement)), &[]),
                Stale,
                "{path}"
            );
        }
        for (path, replacement) in [
            ("Cargo.toml", "[workspace]\nmembers=[]"),
            (".bifrostignore", "crates/"),
            ("new.rs", DEP_SRC),
        ] {
            assert_eq!(
                overlay_verdict(Some((path, replacement)), &[]),
                Unavailable,
                "{path}"
            );
        }
        assert_eq!(
            overlay_verdict(
                None,
                &[SelectedResolutionOverlayMask::removal(
                    "rust",
                    "alternate.rs"
                )]
            ),
            Unavailable,
        );

        // The producer records absent reads with a zero interface digest.
        // Inject one into this real publication, then publish only discovery
        // of the provider. Even an unpublished provider invalidates absence.
        let absent = [76_u8; 32];
        store.conn.execute_fixture(move |conn| {
            let walk: (bool, bool, bool) = conn.query_row(
                "SELECT forced,walk_unbounded,depth_capped FROM rust_resolution_unit_summary_walk_state WHERE summary_id=?1",
                [app_summary], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            conn.execute("INSERT INTO resolution_unit_summary_consumed_units
                 (summary_id,consumed_unit_key,consumed_interface_digest,consumed_summary_id,
                  read_reexport_hop,read_module_hop,read_endpoint,read_absence,read_closure_bindings,read_trait_endpoint)
                 VALUES(?1,?2,zeroblob(32),NULL,0,0,0,1,0,0)",
                rusqlite::params![app_summary, absent.as_slice()])?;
            conn.execute("UPDATE resolution_unit_summaries SET consumed_count=consumed_count+1 WHERE summary_id=?1", [app_summary])?;
            conn.execute("INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,?2,?3,?4)",
                rusqlite::params![app_summary, walk.0, walk.1, walk.2])?;
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        check(
            &snapshot,
            &app,
            Current {
                summary_digest: app_digest,
            },
        );
        store.conn.execute_fixture(move |conn| {
            let inserted = conn.execute(
                "INSERT INTO rust_feature_projections
                 (workspace_id,generation,input_digest,unit_key,projection_digest,complete,reason,manifest_path,configuration_directory)
                 SELECT workspace_id,generation,input_digest,?1,projection_digest,complete,reason,manifest_path,configuration_directory
                 FROM rust_feature_projections WHERE unit_key=?2",
                rusqlite::params![absent.as_slice(), dep.as_slice()],
            )?;
            assert_eq!(inserted, 1);
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        check(&snapshot, &app, Stale);
        store.conn.execute_fixture(move |conn| {
            conn.execute("DELETE FROM rust_feature_projections WHERE unit_key=?1", [absent.as_slice()])?;
            let walk: (bool, bool, bool) = conn.query_row(
                "SELECT forced,walk_unbounded,depth_capped FROM rust_resolution_unit_summary_walk_state WHERE summary_id=?1",
                [app_summary], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            conn.execute("DELETE FROM resolution_unit_summary_consumed_units WHERE summary_id=?1 AND consumed_unit_key=?2",
                rusqlite::params![app_summary, absent.as_slice()])?;
            conn.execute("UPDATE resolution_unit_summaries SET consumed_count=consumed_count-1 WHERE summary_id=?1", [app_summary])?;
            conn.execute("INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,?2,?3,?4)",
                rusqlite::params![app_summary, walk.0, walk.1, walk.2])?;
            Ok::<_, rusqlite::Error>(())
        }).unwrap();

        let publish_inputs =
            |app_src: &str, dep_src: &str, app_manifest: &str, add_member: bool| {
                let files = [
                    ("crates/app/src/lib.rs", app_src),
                    ("crates/dep/src/lib.rs", dep_src),
                    ("alternate.rs", APP_BODY_EDIT),
                    ("changed.rs", DEP_EXPORT_EDIT),
                ]
                .map(|(path, source)| WorkspaceFileRow {
                    rel_path: path.into(),
                    blob_oid: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                        .unwrap(),
                    decision: None,
                });
                let mut config = vec![
                    ("Cargo.toml", ROOT),
                    ("crates/app/Cargo.toml", app_manifest),
                    ("crates/dep/Cargo.toml", DEP),
                ];
                if add_member {
                    config.push((
                        "crates/new/Cargo.toml",
                        "[package]\nname='new'\nversion='0.1.0'\n",
                    ));
                }
                let config: Vec<_> = config
                    .into_iter()
                    .map(|(path, bytes)| {
                        WorkspaceConfigurationInput::new(path.into(), bytes.as_bytes().into())
                    })
                    .collect();
                store
                    .sync_workspace_inputs_for_workspace(
                        &snapshot.workspace_id,
                        "rust",
                        snapshot.generation,
                        &files,
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &config,
                        &[],
                        &[],
                    )
                    .unwrap()
            };
        let dependency_edited = publish_inputs(APP_SRC, DEP_EXPORT_EDIT, APP, false);
        check(&dependency_edited, &dep, Stale);
        check(&dependency_edited, &app, Stale);
        // 4b: the manifest set is unchanged, but a declared manifest OID moved.
        let edited_manifest = publish_inputs(APP_SRC, DEP_SRC, &APP.replace("2021", "2024"), false);
        check(&edited_manifest, &app, Stale);
        // 4c: the original manifests are unchanged and discovery has not run.
        let added_manifest = publish_inputs(APP_SRC, DEP_SRC, APP, true);
        check(&added_manifest, &app, Stale);
        // 4e: the signature and all exports are unchanged.
        let edited_body = publish_inputs(APP_BODY_EDIT, DEP_SRC, APP, false);
        check(&edited_body, &app, Stale);

        // 4d: missing acquisition takes precedence over drift in the member.
        let revision = edited_body.revision;
        store.conn.execute_fixture(move |conn| {
            let changed = conn.execute(
                "UPDATE rust_snapshot_manifest_set_digests SET state='never_computed', manifest_set_digest=NULL WHERE revision=?1",
                [revision],
            )?;
            assert_eq!(changed, 1);
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        check(&edited_body, &app, Unavailable);
        store
            .conn
            .execute_fixture(move |conn| {
                let removed = conn.execute(
                    "DELETE FROM rust_snapshot_manifest_set_digests WHERE revision=?1",
                    [revision],
                )?;
                assert_eq!(removed, 1);
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        check(&edited_body, &app, Unavailable);
    }

    fn readiness_fixture() -> InlineTestProject {
        InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='readiness'\nversion='0.1.0'\nedition='2021'\n[features]\nextra=[]\n")
            .file("src/lib.rs", "pub struct Item; fn private() -> u32 { 1 }\n")
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn live_summaries(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, (i64, Vec<u8>)> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let mut statement = conn
            .prepare(
                "SELECT topology.crate_name, summaries.summary_id, summaries.output_digest
                 FROM rust_crate_versions AS topology_versions
                 JOIN rust_crate_topologies AS topology USING(topology_id)
                 JOIN resolution_unit_summary_versions AS summary_versions
                   ON summary_versions.workspace_id = topology_versions.workspace_id
                  AND summary_versions.lang = topology_versions.lang
                  AND summary_versions.generation = topology_versions.generation
                  AND summary_versions.unit_key = topology_versions.crate_key
                  AND summary_versions.valid_until IS NULL
                 JOIN resolution_unit_summaries AS summaries
                   ON summaries.summary_id = summary_versions.summary_id
                 WHERE topology_versions.lang = 'rust'
                   AND topology_versions.valid_until IS NULL
                   AND topology.target_kind = 'lib'
                   AND summaries.publication_state = 'complete'
                 ORDER BY topology.crate_name",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .unwrap()
            .map(|row| {
                let (name, summary_id, output_digest) = row.unwrap();
                (name, (summary_id, output_digest))
            })
            .collect()
    }

    fn changed_summaries(
        before: &BTreeMap<String, (i64, Vec<u8>)>,
        after: &BTreeMap<String, (i64, Vec<u8>)>,
    ) -> BTreeSet<String> {
        assert_eq!(
            before.keys().collect::<Vec<_>>(),
            after.keys().collect::<Vec<_>>()
        );
        before
            .iter()
            .filter(|(name, (summary_id, _))| after[*name].0 != *summary_id)
            .map(|(name, _)| name.clone())
            .collect()
    }

    type SummaryRootRoute = (i64, String, i64, i64, Vec<u8>, String, String);

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summary_root_routes(
        workspace: &WorkspaceAnalyzer,
        summary_id: i64,
    ) -> Vec<SummaryRootRoute> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        conn.prepare(
            "SELECT member_ordinal, module_path, route_key, reference_source_site,
                    target_unit_key, target_module_path, target_name
             FROM rust_placement_root_routes route
             JOIN rust_placement_root_route_publications coverage USING(authority_digest)
             JOIN workspace_heads head USING(workspace_id,lang,generation,revision)
             WHERE route.summary_id = ?1
             ORDER BY member_ordinal,module_path,route_key,target_unit_key,target_module_path,target_name",
        )
        .unwrap()
        .query_map([summary_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    }

    fn selected_route_authority(workspace: &WorkspaceAnalyzer) -> [u8; 32] {
        let store = workspace.store().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.query_row(
            "SELECT coverage.authority_digest FROM rust_placement_root_route_publications coverage
             JOIN workspace_heads head USING(workspace_id,lang,generation,revision)
             WHERE head.lang='rust'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    #[hardwon("ae10707fd23b: Rust topology ids and multi-namespace declarations were misread")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summary_detail_rows_crosswalk_the_selected_topology() {
        let names = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];
        let members = names
            .iter()
            .map(|name| format!("\"pkg_{name}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let mut fixture = InlineTestProject::new().file(
            "Cargo.toml",
            format!("[workspace]\nmembers = [{members}]\nresolver = \"2\"\n"),
        );
        for name in names {
            fixture = fixture
                .file(
                    format!("pkg_{name}/Cargo.toml"),
                    format!(
                        "[package]\nname = \"unit_{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                    ),
                )
                .file(
                    format!("pkg_{name}/src/lib.rs"),
                    format!("pub struct {name}Item;\npub fn {name}() {{}}\n"),
                );
        }
        let fixture = fixture.build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let rows = conn
            .prepare(
                "SELECT topology.crate_name, contexts.crate_name
                 FROM rust_crate_versions AS topology_versions
                 JOIN rust_crate_topologies AS topology USING(topology_id)
                 JOIN resolution_unit_summary_versions AS summary_versions
                   ON summary_versions.workspace_id = topology_versions.workspace_id
                  AND summary_versions.lang = topology_versions.lang
                  AND summary_versions.generation = topology_versions.generation
                  AND summary_versions.unit_key = topology_versions.crate_key
                  AND summary_versions.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_versions AS rust_versions
                   ON rust_versions.summary_id = summary_versions.summary_id
                 JOIN rust_resolution_unit_summary_contexts AS contexts
                   ON contexts.summary_id = rust_versions.summary_id
                 WHERE topology_versions.lang = 'rust'
                   AND topology_versions.valid_until IS NULL
                   AND topology.target_kind = 'lib'
                 ORDER BY topology.crate_name",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows.len(), names.len(), "published Rust contexts: {rows:?}");
        assert!(
            rows.iter()
                .all(|(topology_name, summary_name)| topology_name == summary_name),
            "summary detail rows must join their selected topology: {rows:?}"
        );
    }

    #[test]
    fn rust_summary_binding_surface_reader_seeks_in_both_statistics_states() {
        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::explain_pin;

        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::pinned;

        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::types::Value;

        let fixture = InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Rust,
        )
        .file(
            "Cargo.toml",
            "[package]\nname = \"binding_surface_plan\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .file("src/lib.rs", "pub struct Item; pub fn run() {}\n")
        .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().expect("fixture store");
        let conn = store.conn.lock().expect("fixture store connection");
        brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn)
            .expect("revisioned workspace views");
        conn.execute("DELETE FROM selected_workspace_revisions", [])
            .expect("clear workspace selections");
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id, lang, generation, revision FROM workspace_heads
             WHERE lang = 'rust'",
            [],
        )
        .expect("select fixture Rust workspace");
        brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        prepare_pin_context(&conn);
        let mut pin = pinned("rust_unit_summary_import_graph_binding_surfaces");
        pin.params = vec![Value::Text(serde_json::json!(["src/lib.rs"]).to_string())];

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pin);
            for index in [
                "rust_resolution_unit_summary_effective_bindings_member_name",
                "rust_resolution_unit_summary_import_route_provenance_binding",
                "rust_resolution_unit_summary_effective_bindings_module_name",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(index)),
                    "{state:?}: binding surface reader must seek {index}: {plan:?}"
                );
            }
            assert!(
                plan.iter()
                    .all(|row| !row.contains("AUTOMATIC") && !row.contains("TEMP B-TREE")),
                "{state:?}: binding surface reader builds no transient index or sort: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_summary_binding_completeness_reader_seeks_in_both_statistics_states() {
        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::explain_pin;

        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::pinned;

        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::types::Value;

        let fixture = InlineTestProject::with_language(brokk_bifrost_core::analyzer::model::Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"binding_completeness_plan\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub struct Item; pub fn run() {}\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().expect("fixture store");
        let conn = store.conn.lock().expect("fixture store connection");
        brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(&conn)
            .expect("revisioned workspace views");
        conn.execute("DELETE FROM selected_workspace_revisions", [])
            .expect("clear workspace selections");
        conn.execute(
            "INSERT INTO selected_workspace_revisions
             SELECT workspace_id, lang, generation, revision FROM workspace_heads
             WHERE lang = 'rust'",
            [],
        )
        .expect("select fixture Rust workspace");
        brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(&conn).unwrap();
        prepare_pin_context(&conn);
        let mut pin = pinned("rust_unit_summary_import_graph_binding_completeness");
        pin.params = vec![Value::Text(serde_json::json!(["src/lib.rs"]).to_string())];

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pin);
            assert!(
                plan.iter()
                    .any(|row| row
                        .contains("rust_resolution_unit_summary_binding_completeness_member")),
                "{state:?}: binding completeness reader must seek its member index: {plan:?}"
            );
            assert!(
                plan.iter()
                    .any(|row| row.contains("SEARCH gaps USING PRIMARY KEY (summary_id=?)")),
                "{state:?}: binding completeness reader must seek unit gaps: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|row| !row.contains("AUTOMATIC") && !row.contains("TEMP B-TREE")),
                "{state:?}: binding completeness reader builds no transient index or sort: {plan:?}"
            );
        }
    }

    #[test]
    fn rust_summary_module_candidate_reader_seeks_in_both_statistics_states() {
        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::explain_pin;

        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::pinned;

        use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::types::Value;

        let store = AnalyzerStore::open_ephemeral().expect("ephemeral planner store");
        let conn = store.conn.lock().expect("planner store connection");
        prepare_pin_context(&conn);
        let mut pin = pinned("rust_unit_summary_import_graph_module_candidates");
        pin.params = vec![Value::Text(
            serde_json::json!([[0, 1, "crate"]]).to_string(),
        )];

        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pin);
            for access in [
                "SEARCH containers USING PRIMARY KEY",
                "SEARCH placements USING PRIMARY KEY",
                "SEARCH members USING PRIMARY KEY",
            ] {
                assert!(
                    plan.iter().any(|row| row.contains(access)),
                    "{state:?}: module candidate reader must seek by primary key at {access}: {plan:?}"
                );
            }
            assert!(
                plan.iter()
                    .all(|row| !row.contains("AUTOMATIC") && !row.contains("TEMP B-TREE")),
                "{state:?}: module candidate reader builds no transient index or sort: {plan:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#4920: one enum reexported through two dependencies failed Rust summary reconciliation"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn reexport_routes_to_one_declaration_keep_the_smallest_dependency_ordinal() {
        // Swap the module paths as well as source order so EXPORTS_SQL visits
        // the direct and indirect dependency routes in both orders.
        for selection_source in [
            "pub mod traits { pub use infer::traits::*; pub mod project { pub use middle::traits::Reveal; } }\n",
            "pub mod traits { pub use middle::traits::Reveal; pub mod project { pub use infer::traits::*; } }\n",
        ] {
            let fixture = InlineTestProject::new()
                .file("Cargo.toml", "[workspace]\nmembers = [\"middle\", \"infer\", \"selection\"]\nresolver = \"2\"\n")
                .file("middle/Cargo.toml", "[package]\nname = \"middle\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
                .file("middle/src/lib.rs", "pub mod traits { pub enum Reveal { UserFacing, All } }\n")
                .file("infer/Cargo.toml", "[package]\nname = \"infer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmiddle = { path = \"../middle\" }\n")
                .file("infer/src/lib.rs", "pub mod traits { pub mod project { pub use middle::traits::Reveal; } pub use self::project::Reveal; pub use middle::traits::*; }\n")
                .file("selection/Cargo.toml", "[package]\nname = \"selection\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmiddle = { path = \"../middle\" }\ninfer = { path = \"../infer\" }\n")
                .file("selection/src/lib.rs", selection_source)
                .build();
            let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            // A failed unit publishes nothing; every library must have a live
            // summary after fresh reconciliation (also checked by differential).
            let summaries = live_summaries(&workspace);
            assert_eq!(summaries.len(), 3, "live Rust summaries: {summaries:?}");
            let conn = workspace.store().unwrap().read_conn().unwrap();
            select_export_endpoints(&conn);
            let (count, ordinal, minimum): (i64, i64, i64) = conn
                .query_row(
                    "SELECT count(*), MIN(exports.alias_dependency_ordinal),
                       (SELECT MIN(dependency_ordinal)
                        FROM resolution_unit_summary_dependencies WHERE summary_id = ?1)
                     FROM test_export_endpoints AS exports
                     JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                     JOIN test_export_endpoints AS declaration
                       ON declaration.summary_id = ?2
                      AND declaration.identity_id = exports.identity_id
                      AND declaration.namespace = exports.namespace
                      AND declaration.endpoint_blob = exports.endpoint_blob
                      AND declaration.endpoint_site = exports.endpoint_site
                     WHERE exports.summary_id = ?1 AND identities.spelling = 'Reveal'
                       AND exports.namespace = 'type' AND exports.origin = 'reexport'",
                    rusqlite::params![summaries["selection"].0, summaries["middle"].0],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(count, 1, "one shared export for the enum declaration");
            assert_eq!(ordinal, minimum, "smallest dependency ordinal wins");
        }
    }

    fn vector_reexport_fixture() -> crate::inline_project::BuiltInlineTestProject {
        // Vector's root package depends only on vector-lib. The declaration
        // lives in vector-core, which is deliberately not a direct dependency
        // of vector. Keep this fixture free of external packs and dependencies.
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"vector\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"lib/vector-lib\", \"lib/vector-core\"]\nresolver = \"2\"\n\
                 [dependencies]\nvector-lib = { path = \"lib/vector-lib\" }\n",
            )
            .file("src/lib.rs", "pub use vector_lib::event::Event;\n")
            .file(
                "lib/vector-lib/Cargo.toml",
                "[package]\nname = \"vector-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nvector-core = { path = \"../vector-core\" }\n",
            )
            .file("lib/vector-lib/src/lib.rs", "pub use vector_core::event;\n")
            .file(
                "lib/vector-core/Cargo.toml",
                "[package]\nname = \"vector-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("lib/vector-core/src/lib.rs", "pub mod event;\n")
            .file("lib/vector-core/src/event.rs", "pub enum Event { Log, Metric }\n")
            .build()
    }

    #[test]
    #[hardwon("#5133: a public module alias can leave a forwarded module's physical subtree")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn vector_forwarded_module_alias_outside_subtree_publishes_first_hop() {
        let fixture = vector_reexport_fixture();
        fixture
            .file("lib/vector-core/src/lib.rs")
            .write("pub mod event;\npub mod outside;\n")
            .unwrap();
        fixture
            .file("lib/vector-core/src/event.rs")
            .write("pub use crate::outside as alias;\n")
            .unwrap();
        std::fs::write(
            fixture.root().join("lib/vector-core/src/outside.rs"),
            "pub enum Event { Log, Metric }\n",
        )
        .unwrap();
        fixture
            .file("src/lib.rs")
            .write("pub use vector_lib::event::alias::Event;\n")
            .unwrap();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let topologies = vector_topologies(&workspace);
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let targets = conn
            .prepare(brokk_bifrost_analysis::analyzer::store::rust_unit_summaries::NAMED_REEXPORT_TARGETS_SQL)
            .unwrap()
            .query_map(
                rusqlite::params![topologies["vector"], "crate", "type", "Event"],
                |row| Ok((row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            targets,
            vec![("crate::outside".to_owned(), "Event".to_owned())],
            "the shared route algorithm must retain the canonical module alias target"
        );
        let topology_has_event: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM rust_crate_exports
                 WHERE topology_id = ?1 AND module_path = 'crate'
                   AND namespace = 'type' AND name = 'Event' AND visibility = 'public')",
                [topologies["vector"]],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            topology_has_event,
            "the legal alias must exist in the topology oracle"
        );
        drop(conn);
        assert_vector_event_export(
            &workspace,
            "vector",
            "lib/vector-core/src/outside.rs",
            "vector_lib",
        );
    }

    #[test]
    #[hardwon("#5133: a transitive reexport disappeared from the shared Rust summary")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn vector_transitive_reexport_publishes_the_direct_dependency_and_complete_header() {
        let fixture = vector_reexport_fixture();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        assert_eq!(summaries.len(), 3, "live Rust summaries: {summaries:?}");
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        select_export_endpoints(&conn);
        let rows = conn
            .prepare(
                "SELECT identities.spelling, exports.namespace, exports.origin,
                        dependency_names.extern_name, declaration_members.rel_path,
                        summaries.complete, summaries.publication_state,
                        rust_exports.target_unit_key = leaf.unit_key,
                        rust_exports.target_module_path, rust_exports.target_name,
                        rust_exports.alias_identity_id = declaration.identity_id
                 FROM test_export_endpoints AS exports
                 JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                 JOIN resolution_unit_summaries AS summaries USING(summary_id)
                 JOIN rust_unit_summary_dependency_names AS dependency_names
                   ON dependency_names.summary_id = exports.summary_id
                  AND dependency_names.dependency_ordinal = exports.alias_dependency_ordinal
                 JOIN test_export_endpoints AS declaration
                   ON declaration.summary_id = ?2
                  AND declaration.endpoint_blob = exports.endpoint_blob
                  AND declaration.endpoint_site = exports.endpoint_site
                  AND declaration.namespace = exports.namespace
                 JOIN resolution_unit_summary_members AS declaration_members
                   ON declaration_members.summary_id = declaration.summary_id
                  AND declaration_members.blob_id = declaration.endpoint_blob
                 JOIN resolution_unit_summaries AS leaf ON leaf.summary_id = declaration.summary_id
                 JOIN rust_resolution_unit_summary_exports AS rust_exports
                   ON rust_exports.summary_id = exports.summary_id
                  AND rust_exports.module_path = 'crate'
                  AND rust_exports.name = identities.spelling
                  AND rust_exports.namespace = exports.namespace
                 WHERE exports.summary_id = ?1 AND identities.spelling = 'Event'
                 ORDER BY exports.namespace",
            )
            .unwrap()
            .query_map(
                rusqlite::params![summaries["vector"].0, summaries["vector_core"].0],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, bool>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, bool>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, bool>(10)?,
                    ))
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![(
                "Event".to_owned(),
                "type".to_owned(),
                "reexport".to_owned(),
                "vector_lib".to_owned(),
                "lib/vector-core/src/event.rs".to_owned(),
                true,
                "complete".to_owned(),
                true,
                "crate::event".to_owned(),
                "Event".to_owned(),
                true,
            )],
            "the shared first hop is vector_lib and the Rust target is the canonical vector_core leaf"
        );
    }

    /// A consumed unit's crate name, its read kinds, and whether it was
    /// available when read.
    type ConsumedRow = (String, Vec<&'static str>, bool);

    /// Each live library summary's recorded consumed units, by crate name.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn consumed_sets(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, Vec<ConsumedRow>> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let mut statement = conn
            .prepare(
                "SELECT consumer.crate_name, consumed.crate_name, units.read_reexport_hop,
                        units.read_module_hop, units.read_endpoint, units.read_absence,
                        units.read_closure_bindings, units.read_trait_endpoint,
                        units.consumed_summary_id IS NOT NULL
                 FROM rust_crate_versions AS consumer_versions
                 JOIN rust_crate_topologies AS consumer USING(topology_id)
                 JOIN resolution_unit_summary_versions AS versions
                   ON versions.unit_key = consumer_versions.crate_key
                  AND versions.valid_until IS NULL
                 JOIN resolution_unit_summary_consumed_units AS units
                   ON units.summary_id = versions.summary_id
                 JOIN rust_crate_versions AS consumed_versions
                   ON consumed_versions.crate_key = units.consumed_unit_key
                  AND consumed_versions.valid_until IS NULL
                 JOIN rust_crate_topologies AS consumed
                   ON consumed.topology_id = consumed_versions.topology_id
                 WHERE consumer_versions.valid_until IS NULL AND consumer.target_kind = 'lib'
                   AND consumed.target_kind = 'lib'
                 ORDER BY consumer.crate_name, consumed.crate_name",
            )
            .unwrap();
        let rows = statement
            .query_map([], |row| {
                let kinds: Vec<&'static str> = [
                    "reexport_hop",
                    "module_hop",
                    "endpoint",
                    "absence",
                    "closure_bindings",
                    "trait_endpoint",
                ]
                .into_iter()
                .enumerate()
                .filter(|(index, _)| row.get::<_, bool>(2 + index).unwrap())
                .map(|(_, kind)| kind)
                .collect();
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    kinds,
                    row.get::<_, bool>(8)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let mut sets: BTreeMap<String, Vec<_>> = BTreeMap::new();
        for (consumer, consumed, kinds, available) in rows {
            sets.entry(consumer)
                .or_default()
                .push((consumed, kinds, available));
        }
        sets
    }

    #[test]
    fn vector_records_the_transitive_endpoint_with_its_read_kinds() {
        let fixture = vector_reexport_fixture();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        // vector_lib is vector's direct dependency, so the dependencies table
        // holds it; vector_core is reached through it and is recorded. The whole
        // module `pub use vector_core::event;` in vector_lib is a module hop.
        // vector_lib's only dependency is vector_core, also direct there.
        let sets = consumed_sets(&workspace);
        assert_eq!(
            sets.get("vector"),
            Some(&vec![(
                "vector_core".to_owned(),
                vec!["module_hop", "endpoint", "closure_bindings"],
                true
            )]),
            "{sets:?}"
        );
        assert!(!sets.contains_key("vector_lib"), "{sets:?}");
    }

    /// `top` re-exports `Event` through `mid`, which re-exports `kernel` by glob
    /// or by module, depending on `mid_source`; `kernel_source` is kernel's root.
    fn walk_fixture(
        mid_source: &str,
        top_source: &str,
        kernel_source: &str,
    ) -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"mid\", \"kernel\"]\nresolver = \"2\"\n\
                 [dependencies]\nmid = { path = \"mid\" }\n",
            )
            .file("src/lib.rs", top_source)
            .file(
                "mid/Cargo.toml",
                "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nkernel = { path = \"../kernel\" }\n",
            )
            .file("mid/src/lib.rs", mid_source)
            .file(
                "kernel/Cargo.toml",
                "[package]\nname = \"kernel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("kernel/src/lib.rs", kernel_source)
            .file("kernel/src/event.rs", "pub enum Event { Log, Metric }\n")
            .build()
    }

    #[test]
    #[hardwon("#11173: foreign gap binding evidence retained another unit's blob and site")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn foreign_gap_bindings_use_name_forms_and_keep_conflicts() {
        for (case, mid, top, kernel) in [
            (
                "named",
                "pub use kernel::event; pub use event::*;",
                "pub use mid::event; pub use event::*;",
                "pub mod event { mod left { pub struct Event; } mod right { pub struct Event; } pub use left::*; pub use right::*; }",
            ),
            (
                "glob",
                "pub use kernel::*; pub use event::*;",
                "pub use mid::*; pub use event::*;",
                "pub mod event { mod left { pub struct Event; } mod right { pub struct Event; } pub use left::*; pub use right::*; }",
            ),
            (
                "same_name",
                "pub use kernel::event; pub use kernel::event as second; pub use event::*; pub use second::*;",
                "pub use mid::*;",
                "pub mod event { pub struct Event; pub struct Event; }",
            ),
        ] {
            let fixture = walk_fixture(mid, top, kernel);
            let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            // Scan ALL Rust units and the dedicated summary table, plus the topology
            // source. Macro invocation member_blob/invocation_occurrence are
            // deliberately exempt in phase A; they need dependency resolution.
            let rows = conn
                .prepare(
                    "SELECT 'rust', hex(s.unit_key), c.crate_name, json(g.detail)
                 FROM rust_resolution_unit_summary_gaps g
                 JOIN resolution_unit_summaries s USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                 UNION ALL
                 SELECT 'topology', hex(t.crate_key), t.crate_name, json(g.detail)
                 FROM rust_crate_gaps g JOIN rust_crate_topologies t USING(topology_id)",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let mut foreign = BTreeSet::new();
            let mut conflicts = BTreeSet::new();
            for (table, publishing_unit, crate_name, detail) in &rows {
                let detail: serde_json::Value = serde_json::from_str(detail).unwrap();
                let mut pending = vec![&detail];
                while let Some(item) = pending.pop() {
                    match item {
                        serde_json::Value::Array(items) => pending.extend(items),
                        serde_json::Value::Object(fields) => {
                            if item["reason"] == "InconsistentPrecedence" {
                                conflicts.insert((table.as_str(), crate_name.as_str()));
                            }
                            if let (Some(target_unit), Some(binding)) =
                                (item["crate"].as_str(), fields.get("binding"))
                                && target_unit != publishing_unit
                                && !binding.is_null()
                            {
                                assert!(
                                    binding.get("blob").is_none() && binding.get("site").is_none(),
                                    "{case}/{table}/{crate_name}: {item}"
                                );
                                assert_eq!(binding["unit_key"], target_unit);
                                assert_eq!(binding["module_path"], item["module"]);
                                assert_eq!(binding["name"], item["name"]);
                                assert_eq!(binding["origin"], "declaration");
                                assert!(
                                    binding["kind"].is_string() && binding["namespace"].is_string()
                                );
                                foreign.insert((table.as_str(), crate_name.as_str()));
                            }
                            pending.extend(fields.values());
                        }
                        _ => {}
                    }
                }
            }
            for table in ["rust", "topology"] {
                for unit in ["mid", "top"] {
                    assert!(
                        conflicts.contains(&(table, unit)),
                        "{case}: missing conflict {table}/{unit}: {rows:?}"
                    );
                    assert!(
                        foreign.contains(&(table, unit)),
                        "{case}: missing foreign evidence {table}/{unit}: {rows:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#11173: a function-body invocation of the same macro suppressed a covered generated definition"
    )]
    fn forwarded_macro_gap_requires_every_matching_invocation_anchor() {
        use brokk_bifrost_analysis::analyzer::semantic_model::*;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        // Original test-only generator. An empty invocation emits no anchor.
        const MODEL: &str = FORWARDED_GENERATOR_MODEL;
        for (tail, expected) in [
            ("unknown!();", 0),
            ("unknown!(missing);", 2),
            ("fn f() { unknown!(); }", 1),
        ] {
            let source = "use kernel::event::missing; fn caller() { missing(); }";
            let fixture = walk_fixture(
                "pub use kernel::event;",
                source,
                &format!("pub mod event {{ unknown!(missing); {tail} }}"),
            );
            // Generated-function spelling resolution already supports direct
            // Cargo imports; transitive re-export routing is a separate surface.
            let manifest = fixture.file("Cargo.toml");
            manifest
                .write(format!(
                    "{}kernel = {{ path = \"kernel\" }}\n",
                    manifest.read_to_string().unwrap()
                ))
                .unwrap();
            fixture
                .file(".bifrost/semantic-models/invocation.yaml")
                .write(MODEL)
                .unwrap();
            let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let registration = register_workspace_semantic_models(
                fixture.root(),
                &catalog,
                WorkspaceSemanticModelOptions::default(),
            )
            .unwrap();
            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                evidence: registration.evidence,
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            };
            let activation = acquire_active_semantic_models(
                workspace.analyzer(),
                &catalog,
                None,
                &request,
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            );
            assert!(
                matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
                "{activation:?}"
            );
            let file = fixture.file("src/lib.rs");
            let start = source.rfind("missing()").unwrap();
            let answer = resolve_definition_batch_with_trace(
                workspace.analyzer(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + 7),
                }],
                file,
                std::sync::Arc::<str>::from(source),
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            );
            assert_eq!(
                answer[0].0.modeled_definitions.len(),
                expected,
                "{tail}: {answer:#?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#11173: foreign invocation gaps retained local coordinates and missed live module membership"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn foreign_macro_invocation_reads_track_module_members_independently_of_output() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_analysis::analyzer::read_verification::{
            LookupReplayLimits, NoSummaryAnswers, replay_lookup,
        };
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        let source = "use mid::event::missing; fn caller() { missing(); }";
        let fixture = walk_fixture(
            "pub use kernel::event;",
            source,
            "pub mod event { unknown!(); unknown!(); mod child { unknown!(); } } pub mod other;",
        );
        fixture
            .file("kernel/src/other.rs")
            .write("unknown!();")
            .unwrap();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let file = fixture.file("src/lib.rs");
        let start = source.rfind("missing()").unwrap();
        let (outcomes, captured) = {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            capture_query_reads(workspace.analyzer(), || {
                resolve_definition_batch_with_trace(
                    workspace.analyzer(),
                    vec![DefinitionLookupRequest {
                        file: file.clone(),
                        line: None,
                        column: None,
                        start_byte: Some(start),
                        end_byte: Some(start + 7),
                    }],
                    file,
                    std::sync::Arc::<str>::from(source),
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
            })
        };
        let keys = captured.keys();
        let (question, before) = keys
            .iter()
            .find_map(|key| match key {
                ReadKey::Lookup {
                    kind: LookupKind::RustMacroInvocations,
                    question,
                    digest,
                } => Some((question.clone(), *digest)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("the consumer must record the dependency module invocation lookup: keys={keys:?}, outcomes={outcomes:?}"));
        let replay = |head: &WorkspaceAnalyzer| {
            let _scope = AnalyzerQueryScope::new(head.analyzer());
            replay_lookup(
                head,
                LookupKind::RustMacroInvocations,
                &question,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
            )
            .unwrap()
        };
        assert_eq!(replay(&workspace), before);
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let answer = workspace
            .store()
            .unwrap()
            .rust_macro_invocations_answer(
                snapshots.as_ref(),
                &question,
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            answer.invocations.len(),
            2,
            "child module invocations cannot cover the parent"
        );
        assert!(
            answer
                .invocations
                .iter()
                .all(|row| row.relative_path == "kernel/src/lib.rs")
        );
        let store = workspace.store().unwrap();
        {
            let conn = store.read_conn().unwrap();
            let rows=conn.prepare("SELECT hex(s.unit_key),json(g.detail) FROM rust_resolution_unit_summary_gaps g JOIN resolution_unit_summaries s USING(summary_id) UNION ALL SELECT hex(t.crate_key),json(g.detail) FROM rust_crate_gaps g JOIN rust_crate_topologies t USING(topology_id)").unwrap().query_map([], |row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            let mut foreign = 0;
            for (owner, detail) in rows {
                let value: serde_json::Value = serde_json::from_str(&detail).unwrap();
                let mut pending = vec![&value];
                while let Some(item) = pending.pop() {
                    match item {
                        serde_json::Value::Array(items) => pending.extend(items),
                        serde_json::Value::Object(fields) => {
                            if item["reason"] == "UnsupportedMacroGeneratedModule" {
                                assert_eq!(item["kind"], "macro_invocation");
                                assert!(item["unit_key"].is_string(), "{item}");
                            }
                            if item["kind"] == "macro_invocation"
                                && item["unit_key"].as_str() != Some(owner.as_str())
                            {
                                assert!(
                                    !fields.contains_key("member_blob")
                                        && !fields.contains_key("invocation_occurrence"),
                                    "foreign coordinates: {item}"
                                );
                                foreign += 1;
                            }
                            pending.extend(fields.values());
                        }
                        _ => {}
                    }
                }
            }
            assert!(foreign > 0);
        }
        // A placement without a producer gap does not add an invocation
        // obligation. The producer alone decides which invocations open inventory.
        let changed=store.conn.execute(|conn| {
            let _fixture=brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch("INSERT INTO resolution_unit_summary_placements SELECT summary_id,'crate::event',member_ordinal,scope_surface_ordinal FROM resolution_unit_summary_placements WHERE container_path='crate::other';
INSERT INTO rust_resolution_unit_summary_placement_attributes(summary_id,container_path,member_ordinal,placement,source_kind,enum_scope_node_key) SELECT summary_id,'crate::event',member_ordinal,placement,source_kind,enum_scope_node_key FROM rust_resolution_unit_summary_placement_attributes WHERE container_path='crate::other';")?;
            Ok::<_,rusqlite::Error>(conn.changes())
        }).unwrap();
        assert!(changed > 0);
        assert_eq!(
            replay(&workspace),
            before,
            "a placement without producer evidence adds no invocation obligation"
        );
        store.conn.execute(|conn| {
            let _fixture=brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute("DELETE FROM resolution_unit_summary_placements WHERE container_path='crate::event' AND member_ordinal IN (SELECT member_ordinal FROM resolution_unit_summary_placements p WHERE p.summary_id=resolution_unit_summary_placements.summary_id AND p.container_path='crate::other')", [])
        }).unwrap();
        assert_eq!(
            replay(&workspace),
            before,
            "removing the added placement restores the original relation"
        );
        store
            .conn
            .execute(|conn| {
                let _fixture =
                    brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
                conn.execute(
                    "UPDATE resolution_unit_summary_members SET rel_path=rel_path",
                    [],
                )
            })
            .unwrap();
        assert_eq!(
            replay(&workspace),
            before,
            "identical member republication cannot invalidate"
        );
        drop(snapshots);
        let old_summary = live_summaries(&workspace)["kernel"].0;
        let other = fixture.file("kernel/src/other.rs");
        other.write("unknown!(); pub struct Unrelated;\n").unwrap();
        let republished = workspace.update(&BTreeSet::from([other]));
        assert_ne!(live_summaries(&republished)["kernel"].0, old_summary);
        assert_eq!(
            replay(&republished),
            before,
            "a new publication with identical queried module members must stay reusable"
        );
        let event = fixture.file("kernel/src/lib.rs");
        event
            .write("pub mod event { unknown!(); unknown!(); mod child { unknown!(); } } pub mod other; // changed content\n")
            .unwrap();
        let updated = republished.update(&BTreeSet::from([event]));
        assert_ne!(
            replay(&updated),
            before,
            "member content changes invalidate even with identical invocation ranges"
        );
    }

    #[test]
    #[hardwon("#11974: worker-reopened prefetch dropped the RustMacroInvocations read")]
    fn worker_prefetch_macro_invocation_reads_track_dependency_edits() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            AnalyzerQueryScope, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey};
        use brokk_bifrost_analysis::analyzer::read_verification::{
            LookupReplayLimits, NoSummaryAnswers, replay_lookup,
        };
        let source = "use mid::event::missing; fn caller() { missing(); }";
        let fixture = walk_fixture(
            "pub use kernel::event;",
            source,
            "pub mod event { unknown!(); unknown!(); mod child { unknown!(); } } pub mod other;",
        );
        fixture
            .file("kernel/src/other.rs")
            .write("unknown!();")
            .unwrap();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let file = fixture.file("src/lib.rs");
        let start = source.rfind("missing()").unwrap();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: start,
            end_byte: start + 7,
            start_line: 0,
            end_line: 0,
        };
        let (outcomes, captured) = pool.install(|| {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            capture_query_reads(workspace.analyzer(), || {
                let mut cache = brokk_bifrost_analysis::analyzer::usages::call_relations::CallBindingCache::default();
                cache.prefetch_selected_call_targets(&workspace, [(file.clone(), range)], None).unwrap();
                cache.resolved_call_target(workspace.analyzer(), &file, range, None)
            })
        });
        let keys = captured.keys();
        let (question, before) = keys
            .iter()
            .find_map(|key| match key {
                ReadKey::Lookup {
                    kind: LookupKind::RustMacroInvocations,
                    question,
                    digest,
                } => Some((question.clone(), *digest)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("the consumer must record the dependency module invocation lookup: keys={keys:?}, outcomes={outcomes:?}"));
        let replay = |head: &WorkspaceAnalyzer| {
            let _scope = AnalyzerQueryScope::new(head.analyzer());
            replay_lookup(
                head,
                LookupKind::RustMacroInvocations,
                &question,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
            )
            .unwrap()
        };
        assert_eq!(replay(&workspace), before);
        let event = fixture.file("kernel/src/lib.rs");
        event.write("pub mod event { unknown!(); unknown!(); unknown!(); mod child { unknown!(); } } pub mod other;\n").unwrap();
        let updated = workspace.update(&BTreeSet::from([event]));
        assert_ne!(
            replay(&updated),
            before,
            "dependency invocation edits invalidate the worker receipt"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        pool.install(|| {
            let mut cache =
                brokk_bifrost_analysis::analyzer::usages::call_relations::CallBindingCache::default(
                );
            cache
                .prefetch_selected_call_targets(&fresh, [(file.clone(), range)], None)
                .unwrap();
        });
        let invocations = |head: &WorkspaceAnalyzer| {
            let snapshots = head
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap();
            head.store()
                .unwrap()
                .rust_macro_invocations_answer(
                    snapshots.as_ref(),
                    &question,
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                )
                .unwrap()
                .invocations
                .into_iter()
                .map(|row| {
                    (
                        row.relative_path,
                        row.macro_name,
                        row.start_byte,
                        row.end_byte,
                        row.private_module_route,
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            invocations(&updated),
            invocations(&fresh),
            "incremental and fresh invocation answers agree"
        );
    }

    #[test]
    #[hardwon(
        "#11173+#11994: a forwarded name form without a name must refuse; an unmatched one must stay incomplete"
    )]
    fn forwarded_macro_inventory_name_forms_refuse_malformed_and_keep_unmatched_incomplete() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, DefinitionLookupStatus,
            trace::resolve_definition_batch_with_trace,
        };

        for missing in [true, false] {
            let source = "use mid::event::missing; fn caller() { missing(); }";
            let fixture = walk_fixture(
                "pub use kernel::event;",
                source,
                "pub mod event { unknown!(); }",
            );
            let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let store = workspace.store().unwrap();
            let changed = store
                .conn
                .execute(move |conn| {
                    let _fixture =
                        brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(
                            conn,
                        );
                    let rows = conn
                        .prepare(
                            "SELECT g.summary_id,g.gap_kind,g.subject,json(g.detail)
                     FROM rust_resolution_unit_summary_gaps g
                     JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                     WHERE c.crate_name='top' AND c.target_kind='lib'",
                        )?
                        .query_map([], |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                            ))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let mut changed = 0;
                    for (summary, kind, subject, detail) in rows {
                        let mut detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
                        let mut pending = vec![&mut detail];
                        let mut mutated = false;
                        while let Some(item) = pending.pop() {
                            match item {
                                serde_json::Value::Array(items) => pending.extend(items),
                                serde_json::Value::Object(fields) => {
                                    if fields.get("reason").and_then(serde_json::Value::as_str)
                                        == Some("UnsupportedMacroGeneratedModule")
                                    {
                                        // The fixture must contain an actual forwarded invocation.
                                        assert_eq!(fields["kind"], "macro_invocation");
                                        assert!(!fields.contains_key("member_blob"));
                                        if missing {
                                            fields.remove("name");
                                        } else {
                                            fields.insert(
                                                "name".into(),
                                                serde_json::json!("not_an_invoked_macro"),
                                            );
                                        }
                                        mutated = true;
                                    }
                                    pending.extend(fields.values_mut());
                                }
                                _ => {}
                            }
                        }
                        if mutated {
                            changed += conn.execute(
                                "UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb(?4)
                             WHERE summary_id=?1 AND gap_kind=?2 AND subject=?3",
                                rusqlite::params![summary, kind, subject, detail.to_string()],
                            )?;
                        }
                    }
                    Ok::<_, rusqlite::Error>(changed)
                })
                .unwrap();
            assert!(changed > 0, "fixture must forward a macro inventory to top");
            let file = fixture.file("src/lib.rs");
            let start = source.rfind("missing()").unwrap();
            let results = resolve_definition_batch_with_trace(
                workspace.analyzer(),
                vec![DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + "missing".len()),
                }],
                file,
                std::sync::Arc::<str>::from(source),
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            );
            if missing {
                // A name form without a name is malformed evidence: refused.
                assert_eq!(
                    results[0].0.status,
                    DefinitionLookupStatus::Unavailable,
                    "{results:#?}"
                );
                assert!(
                    results[0].0.diagnostics.iter().any(|diagnostic| {
                        diagnostic.kind == "native_store_error"
                            && diagnostic
                                .message
                                .contains("Rust macro inventory invocation cannot be resolved")
                    }),
                    "{results:#?}"
                );
            } else {
                // A name form no producer verdict matches stays an unanchored
                // obligation: incomplete, never covered.
                assert_eq!(
                    results[0].0.status,
                    DefinitionLookupStatus::UnresolvableImportBoundary,
                    "{results:#?}"
                );
                assert!(
                    results[0].0.diagnostics.iter().any(|diagnostic| {
                        diagnostic.kind == "UnsupportedMacroGeneratedSurface"
                            && diagnostic.message.contains("\"rel_path\":null")
                    }),
                    "{results:#?}"
                );
            }
        }
    }

    /// The crate names `top` published a re-export of `name` through, with the
    /// extern name of the first-hop dependency.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn first_hops(workspace: &WorkspaceAnalyzer, name: &str) -> Vec<(String, String)> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        conn.prepare(
            "SELECT topology.crate_name, names.extern_name
             FROM rust_crate_versions AS crate_versions
             JOIN rust_crate_topologies AS topology USING(topology_id)
             JOIN resolution_unit_summary_versions AS versions
               ON versions.unit_key = crate_versions.crate_key AND versions.valid_until IS NULL
             JOIN rust_resolution_unit_summary_exports AS exports
               ON exports.summary_id = versions.summary_id
             JOIN rust_unit_summary_dependency_names AS names
               ON names.summary_id = exports.summary_id
              AND names.dependency_ordinal = exports.alias_dependency_ordinal
             WHERE crate_versions.valid_until IS NULL AND topology.target_kind = 'lib'
               AND exports.origin <> 'declaration' AND exports.name = ?1
             ORDER BY topology.crate_name, names.extern_name",
        )
        .unwrap()
        .query_map([name], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    }

    #[test]
    fn a_glob_reexport_of_a_module_is_found_through_the_glob_and_records_the_absence() {
        // `mid` re-exports kernel's items by glob, so `event` is a module hop
        // that lands in kernel and `Item` is a name that lands on no module. Both
        // reads are kernel's, and neither is a direct dependency of `top`.
        let fixture = walk_fixture(
            "pub use kernel::*;\n",
            "pub use mid::event::Event;\n",
            "pub mod event;\npub struct Item;\n",
        );
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let sets = consumed_sets(&workspace);
        let kernel = sets
            .get("top")
            .and_then(|rows| rows.iter().find(|row| row.0 == "kernel"))
            .unwrap_or_else(|| panic!("top consumed kernel: {sets:?}"));
        for kind in ["module_hop", "endpoint", "absence"] {
            assert!(kernel.1.contains(&kind), "{kind} in {kernel:?}");
        }
        assert!(kernel.2, "kernel was available: {kernel:?}");
        assert_eq!(
            first_hops(&workspace, "Event"),
            vec![("top".to_owned(), "mid".to_owned())],
            "the first hop is the dependency that exposes the module"
        );
    }

    #[test]
    fn a_module_reexport_cycle_terminates_and_records_the_unit() {
        let fixture = walk_fixture(
            "pub use kernel::a;\n",
            "pub use mid::a::b::Event;\n",
            "pub mod a { pub use super::b; }\npub mod b { pub use super::a; pub use crate::event::Event; }\npub mod event;\n",
        );
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let sets = consumed_sets(&workspace);
        let kernel = sets
            .get("top")
            .and_then(|rows| rows.iter().find(|row| row.0 == "kernel"))
            .unwrap_or_else(|| panic!("top consumed kernel: {sets:?}"));
        assert!(kernel.1.contains(&"module_hop"), "{kernel:?}");
        assert_eq!(
            first_hops(&workspace, "Event"),
            vec![("top".to_owned(), "mid".to_owned())]
        );
    }

    /// The kernel of the perturbation table. `top` reaches `Event` through `mid`, so kernel is a
    /// unit `top` consumes without depending on it directly. Each part of the source is the
    /// subject of a perturbation below.
    const KERNEL_BASELINE: &str = "\
pub mod event;
pub mod event2 { pub enum Event { Log } }
pub trait Marker {}
pub struct Item;
pub struct Other;
pub(crate) struct Hidden;
use event::Event;
impl Marker for Item {}
pub use event::Event as Facade;
pub fn run() -> u32 { 1 }
";

    #[test]
    fn m5_only_foreign_crate_name_or_glob_route_rederives_consumer() {
        for (field, trigger) in [
            ("crate_name", "CREATE TEMP TRIGGER m5_context AFTER INSERT ON main.rust_crate_topologies
             WHEN NEW.crate_name='kernel' BEGIN
             UPDATE rust_crate_topologies SET crate_name='renamed'
             WHERE topology_id=NEW.topology_id; END;
             CREATE TEMP TRIGGER m6_context AFTER INSERT ON main.rust_resolution_unit_summary_contexts
             WHEN NEW.crate_name='kernel' BEGIN
             UPDATE rust_resolution_unit_summary_contexts SET crate_name='renamed'
             WHERE summary_id=NEW.summary_id; END;"),
            ("public glob endpoint", "CREATE TEMP TRIGGER m5_glob AFTER INSERT ON main.rust_crate_glob_reexport_routes
             WHEN NEW.target_module_path='crate::a' BEGIN
             UPDATE rust_crate_glob_reexport_routes SET target_module_path='crate::b'
             WHERE topology_id=NEW.topology_id AND module_path=NEW.module_path
             AND target_crate_key=NEW.target_crate_key AND target_module_path=NEW.target_module_path; END;
             CREATE TEMP TRIGGER m6_glob AFTER INSERT ON main.rust_resolution_unit_summary_glob_reexport_routes
             WHEN NEW.target_module_path='crate::a' BEGIN
             UPDATE rust_resolution_unit_summary_glob_reexport_routes SET target_module_path='crate::b'
             WHERE summary_id=NEW.summary_id AND module_path=NEW.module_path
             AND target_unit_key=NEW.target_unit_key AND target_module_path=NEW.target_module_path; END;"),
        ] {
            let baseline = format!("{KERNEL_BASELINE}\npub mod a {{}}\npub mod b {{}}\npub use a::*;\n");
            let fixture = walk_fixture("pub use kernel::event;\n", "pub use mid::event::Event;\n", &baseline);
            let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let before = live_summaries(&workspace);
            let kernel = fixture.file("kernel/src/lib.rs");
            let control = baseline.replace("{ 1 }", "{ 2 + 3 }");
            kernel.write(&control).unwrap();
            workspace = workspace.update(&BTreeSet::from([kernel.clone()]));
            let unchanged = live_summaries(&workspace);
            assert_eq!(before["kernel"].1, unchanged["kernel"].1, "{field}: unrelated body edit");
            // #11187: symbolic foreign captures make the body-only control reusable.
            assert_eq!(before["top"].0, unchanged["top"].0, "{field}: symbolic control reused");
            assert_eq!(before["top"].1, unchanged["top"].1, "{field}: control output stayed equal");
            workspace.store().unwrap().conn.execute(move |conn| conn.execute_batch(trigger)).unwrap();
            // Perturb both legacy and staged summary representations after
            // the worker hash, before the output seal. Summary publication no
            // longer copies topology payloads, so a topology-only trigger
            // would miss the actual published context/route. Keep both sides
            // equal for the independent representation oracle.
            // The source edit remains name-level equivalent and would otherwise cut off.
            kernel.write(control.replace("{ 2 + 3 }", "{ 4 + 5 }")).unwrap();
            workspace = workspace.update(&BTreeSet::from([kernel]));
            let mut after = live_summaries(&workspace);
            if let Some(renamed) = after.remove("renamed") { after.insert("kernel".to_owned(), renamed); }
            assert_ne!(unchanged["kernel"].1, after["kernel"].1, "{field}: dependency output moved");
            assert_ne!(unchanged["top"].0, after["top"].0, "{field}: consumer derived again");
        }
    }

    #[test]
    fn m5_only_foreign_authority_field_rederives_consumer() {
        let (field, trigger) = (
            "owner closed",
            "CREATE TEMP TRIGGER m5_owner AFTER INSERT ON main.rust_crate_binding_owners
             WHEN NEW.module_path='crate' AND NEW.kind='module'
              AND NEW.topology_id IN (SELECT topology_id FROM rust_crate_topologies
                                      WHERE crate_name='kernel') BEGIN
             UPDATE rust_crate_binding_owners SET closed=0 WHERE owner_id=NEW.owner_id; END;
             CREATE TEMP TRIGGER m6_owner AFTER INSERT ON main.rust_resolution_unit_summary_binding_owners
             WHEN NEW.module_path='crate' AND NEW.kind='module'
              AND NEW.summary_id IN (SELECT summary.summary_id FROM resolution_unit_summaries AS summary
                                     JOIN rust_crate_topologies AS topology ON topology.crate_key=summary.unit_key
                                     WHERE topology.crate_name='kernel') BEGIN
             UPDATE rust_resolution_unit_summary_binding_owners SET closed=0
             WHERE summary_id=NEW.summary_id AND owner_handle=NEW.owner_handle; END;",
        );
        let baseline =
            format!("{KERNEL_BASELINE}\npub mod a {{}}\npub mod b {{}}\npub use a::*;\n");
        let fixture = walk_fixture(
            "pub use kernel::event;\n",
            "pub use mid::event::Event;\n",
            &baseline,
        );
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace);
        let kernel = fixture.file("kernel/src/lib.rs");
        let control = baseline.replace("{ 1 }", "{ 2 + 3 }");
        kernel.write(&control).unwrap();
        workspace = workspace.update(&BTreeSet::from([kernel.clone()]));
        let unchanged = live_summaries(&workspace);
        assert_eq!(
            before["kernel"].1, unchanged["kernel"].1,
            "{field}: unrelated body edit"
        );
        // #11187: unchanged symbolic authority does not depend on the defining blob.
        assert_eq!(
            before["top"].0, unchanged["top"].0,
            "{field}: symbolic control reused"
        );
        assert_eq!(
            before["top"].1, unchanged["top"].1,
            "{field}: control output stayed equal"
        );
        workspace
            .store()
            .unwrap()
            .conn
            .execute(move |conn| conn.execute_batch(trigger))
            .unwrap();
        // Inject the one field after topology hashing, before the output seal.
        // Summary publication takes `closed` from owned staging, not from the
        // topology table, so the summary owner insert is perturbed as well.
        // Both triggers are limited to kernel: the consumer re-publishes its
        // summary over a reused topology, so an unscoped summary trigger
        // would perturb only one side of top's paired oracle.
        // The source edit remains name-level equivalent and would otherwise cut off.
        kernel
            .write(control.replace("{ 2 + 3 }", "{ 4 + 5 }"))
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([kernel]));
        let after = live_summaries(&workspace);
        assert_ne!(
            unchanged["kernel"].1, after["kernel"].1,
            "{field}: dependency output moved"
        );
        assert_ne!(
            unchanged["top"].0, after["top"].0,
            "{field}: consumer derived again"
        );
    }

    #[test]
    fn m5_only_foreign_gap_detail_leaf_rederives_consumer() {
        let (field, trigger) = (
            "gap detail boundary",
            "CREATE TEMP TRIGGER m5_gap AFTER INSERT ON main.rust_crate_gaps
             WHEN NEW.gap_kind='open_export_inventory' BEGIN
             UPDATE rust_crate_gaps SET detail=jsonb_set(detail,'$.evidence[0].boundary','external_declared_unindexed')
             WHERE topology_id=NEW.topology_id AND gap_kind=NEW.gap_kind AND subject=NEW.subject; END;
             CREATE TEMP TRIGGER m6_gap AFTER INSERT ON main.rust_resolution_unit_summary_gaps
             WHEN NEW.gap_kind='open_export_inventory' BEGIN
             UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb_set(detail,'$.evidence[0].boundary','external_declared_unindexed')
             WHERE summary_id=NEW.summary_id AND gap_kind=NEW.gap_kind AND subject=NEW.subject; END;",
        );
        let baseline = format!(
            "{KERNEL_BASELINE}\nmissing!();\npub mod a {{}}\npub mod b {{}}\npub use a::*;\n"
        );
        let fixture = walk_fixture(
            "pub use kernel::event;\n",
            "pub use mid::event::Event;\n",
            &baseline,
        );
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace);
        let kernel = fixture.file("kernel/src/lib.rs");
        let control = baseline.replace("{ 1 }", "{ 2 + 3 }");
        kernel.write(&control).unwrap();
        workspace = workspace.update(&BTreeSet::from([kernel.clone()]));
        let unchanged = live_summaries(&workspace);
        assert_eq!(
            before["kernel"].1, unchanged["kernel"].1,
            "{field}: unrelated body edit"
        );
        // #11187: unchanged symbolic authority does not depend on the defining blob.
        assert_eq!(
            before["top"].0, unchanged["top"].0,
            "{field}: symbolic control reused"
        );
        assert_eq!(
            before["top"].1, unchanged["top"].1,
            "{field}: control output stayed equal"
        );
        workspace
            .store()
            .unwrap()
            .conn
            .execute(move |conn| conn.execute_batch(trigger))
            .unwrap();
        // Perturb the actual staged summary gap before its output is sealed,
        // and mirror that same leaf in legacy topology for the differential.
        // A topology-only mutation is no longer a changed published input:
        // the independent worker source still stages the original gap leaf.
        // The source edit remains name-level equivalent and would otherwise cut off.
        kernel
            .write(control.replace("{ 2 + 3 }", "{ 4 + 5 }"))
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([kernel]));
        let after = live_summaries(&workspace);
        assert_ne!(
            unchanged["kernel"].1, after["kernel"].1,
            "{field}: dependency output moved"
        );
        assert_ne!(
            unchanged["top"].0, after["top"].0,
            "{field}: consumer derived again"
        );
    }

    #[test]
    #[hardwon(
        "#11173: ordinary consumer edits installed carried proofs then forced summary products"
    )]
    fn each_child_column_a_consumer_reads_moves_the_output_and_no_dense_edit_does() {
        // (what the edit changes, the replacements it makes, whether the output must move).
        // Name-level edits change a column that a foreign reader reads; dense edits move
        // only declaration sites, byte offsets and ordinals, which no reader may depend on.
        // Reordering declarations is not a row: it moves a position-derived declaration digest in
        // the topology's binding-authority alternatives, which the output still hashes (slice report).
        type Edit = (&'static str, &'static str);
        let table: [(&str, &[Edit], bool); 11] = [
            (
                "exports.visibility (a non-public declaration)",
                &[("pub(crate) struct Hidden;", "struct Hidden;")],
                true,
            ),
            (
                "exports.name (a non-public declaration)",
                &[("pub(crate) struct Hidden;", "pub(crate) struct Hidden2;")],
                true,
            ),
            (
                "container_attributes.module_path (module presence)",
                &[("pub struct Other;", "pub struct Other;\nmod ghost {}")],
                true,
            ),
            (
                "exports.target_module_path (a facade retargeted to an equal name)",
                &[(
                    "pub use event::Event as Facade;",
                    "pub use event2::Event as Facade;",
                )],
                true,
            ),
            (
                "effective_bindings.visibility_kind",
                &[("use event::Event;", "pub(crate) use event::Event;")],
                true,
            ),
            (
                "effective_bindings.name",
                &[("use event::Event;", "use event::Event as Evt;")],
                true,
            ),
            (
                "trait_endpoints.target_identity_id (an impl moved to another subject)",
                &[("impl Marker for Item {}", "impl Marker for Other {}")],
                true,
            ),
            (
                "effective_bindings.target_module_path (a private import retargeted to an equal name)",
                &[("use event::Event;", "use event2::Event;")],
                true,
            ),
            (
                "trait_endpoints (a second impl)",
                &[(
                    "impl Marker for Item {}",
                    "impl Marker for Item {}\nimpl Marker for Other {}",
                )],
                true,
            ),
            (
                "dense: a body edit",
                &[("pub fn run() -> u32 { 1 }", "pub fn run() -> u32 { 2 + 3 }")],
                false,
            ),
            (
                "dense: comment lines move every site and byte offset",
                &[("pub mod event;\n", "// moved\n// moved\npub mod event;\n")],
                false,
            ),
        ];
        let mut failures = Vec::new();
        for (column, edits, moves) in table {
            let mut to = KERNEL_BASELINE.to_owned();
            for (from, replacement) in edits {
                assert!(to.contains(from), "{column}: {from:?} is in the kernel");
                to = to.replacen(from, replacement, 1);
            }
            let fixture = walk_fixture(
                "pub use kernel::event;\n",
                "pub use mid::event::Event;\n",
                KERNEL_BASELINE,
            );
            let context =
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                    fixture.project_dyn().as_ref(),
                )
                .unwrap();
            let work = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            *context.store.crate_statement_counter.lock().unwrap() = Some(work.clone());
            eprintln!("Rust child-column phase: case={column:?} pass=cold");
            let mut workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
                fixture.project_dyn(),
                AnalyzerConfig::default(),
                context,
            )
            .unwrap();
            assert_no_reuse_forced_work(&workspace);
            workspace
                .store()
                .unwrap()
                .assert_rust_spool_shapes_for_test(&format!("{column}: dense cold pass"));
            let consumed = consumed_sets(&workspace);
            assert!(
                consumed
                    .get("top")
                    .is_some_and(|rows| rows.iter().any(|row| row.0 == "kernel")),
                "{column}: top consumes kernel without depending on it: {consumed:?}"
            );
            let before = live_summaries(&workspace);
            let kernel = fixture.file("kernel/src/lib.rs");
            kernel.write(&to).unwrap();
            eprintln!(
                "Rust child-column phase: case={column:?} pass=incremental output_must_move={moves}"
            );
            let work_before = work.load(std::sync::atomic::Ordering::Relaxed);
            workspace = workspace.update(&BTreeSet::from([kernel]));
            let edit_statements = work.load(std::sync::atomic::Ordering::Relaxed) - work_before;
            if !moves {
                // #11173: frozen M5 moves 1870 to 1871. One staging-schema
                // read replaces BEGIN EXCLUSIVE and COMMIT: 37 -> 36 setup
                // statements per pass. The two gap indexes move 36 -> 38
                // (ATTACH 1, PRAGMAs 4, read 1, CREATEs 32).
                // Oracle bookkeeping stays excluded and reuse stays empty.
                // The M6 seam merge adds 96 (1909 -> 2005), measured by a
                // statement trace of both heads. About 90 per dense edit come
                // from M5 base work the seam carries (base 1069bcfbbe, newer
                // than C3's M5 base): transient surface source tables set up
                // and cleared, 56; captured-foreign TEMP cleanup, 29; Rust
                // package route versions, 5. About 6 come from merged
                // placement and root route queries. C4 and C5-A add none.
                // Merging B2 (M6-0 declared inputs, B3 feature roster, B2
                // summary-backed frontier, and master) adds 160 (2005 -> 2165).
                // Merging #13974(b) (final carried publish check before settle_pass) adds 4 (2165 -> 2169).
                // #15321: excluding the 6 debug_assertions-only diagnostic SQL checks
                // (LIVE_AVAILABILITY_SQL, debug_assert_crate_functions + internal
                // PRAGMA function_list, 2x EXTERN_RHS_INVARIANTS_SQL, and the
                // unavailable-target carrier check) from production work counters
                // aligns dev and measure profiles identically at 2169.
                // #13926 and #14727 add 44 statements in measure for route input
                // intervals, publication, and projection fencing (2169 -> 2213).
                // #13454: skipping empty resolution_unit_summary_gaps batches drops
                // 1 wasted statement per gap-free unit publish (2213 -> 2212).
                // #14160 adds 23 statements for inventory publication (2212 -> 2235).
                // #15125 adds 1 batched CHANGED_FOOTPRINTS_SQL statement on the
                // family shortcut to verify changed providers' footprint rows
                // against each reader's authenticated footprint_digest (2235 -> 2236).
                // Surface derivation skips the old root demand fixpoint and
                // topology/summary root row publication.
                assert_eq!(edit_statements, 1936, "{column}: dense edit SQL work");
            }
            workspace
                .store()
                .unwrap()
                .assert_rust_spool_shapes_for_test(&format!("{column}: dense incremental pass"));
            let after = live_summaries(&workspace);
            let kernel_moved = before["kernel"].1 != after["kernel"].1;
            let top_derived = before["top"].0 != after["top"].0;
            eprintln!(
                "Rust child-column outcome: case={column:?} output_must_move={moves} kernel_output_moved={kernel_moved} top_derived={top_derived}"
            );
            let handoffs = workspace
                .store()
                .unwrap()
                .take_rust_witness_handoffs_for_test();
            eprintln!(
                "Rust child-column work: case={column:?} incremental_statements={edit_statements} handoffs={handoffs:?}"
            );
            if handoffs.iter().any(|pass| {
                !pass.carried_summary_to_produced.is_empty()
                    || !pass.topology_only_to_produced.is_empty()
            }) {
                failures.push(format!(
                    "{column}: ordinary incremental reuse forced produced work: {handoffs:?}"
                ));
            }
            // #11187: only symbolic interface edits refresh top. Current locations
            // for a reused summary are materialized through the selected owner.
            if !moves {
                let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
                assert_eq!(
                    rendered_rust_answers(
                        &workspace,
                        &[
                            "src/lib.rs",
                            "mid/src/lib.rs",
                            "kernel/src/lib.rs",
                            "kernel/src/event.rs"
                        ]
                    ),
                    rendered_rust_answers(
                        &fresh,
                        &[
                            "src/lib.rs",
                            "mid/src/lib.rs",
                            "kernel/src/lib.rs",
                            "kernel/src/event.rs"
                        ]
                    ),
                    "{column}: reused answers have current identities, ranges and evidence"
                );
            }
            if kernel_moved != moves || top_derived != moves {
                failures.push(format!(
                    "{column}: expected the output {} and top {}; kernel's output {}, top {}",
                    if moves { "to move" } else { "to stay" },
                    if moves { "derived again" } else { "reused" },
                    if kernel_moved { "moved" } else { "stayed" },
                    if top_derived {
                        "was derived again"
                    } else {
                        "was reused"
                    },
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon(
        "#11173: removing a trait impl in a crate reached only through another crate dropped the dependent's trait endpoints incrementally"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn changing_the_declaring_unit_of_a_trait_impl_derives_the_dependent_summary_again() {
        // `top` implements its own trait for `mid::Item`, which `mid` re-exports by glob
        // from `kernel`, the declaring unit. `kernel` is not a direct dependency of `top`,
        // so only a recorded read keeps `top`'s endpoint honest when `kernel` changes.
        // After each edit, top's endpoints must be those of a store built from the edited
        // sources. Symbolic captures and consumed interfaces track the declaring names;
        // point readers obtain the current locations from the selected owner. The answers
        // must agree with a fresh store whether top reuses its summary or publishes again.
        // The last two edits change a trait impl of `kernel` and leave `mid`'s source and
        // `kernel`'s exports alone; whether `top` is derived again is not asserted for them.
        // Removing the impl was red before the endpoint was read by name: `top` kept only its
        // trait endpoint, where a fresh store has the subject endpoints too. Likely cause (not
        // isolated): `kernel`'s file got a new blob, `top`'s topology kept the old `(blob, site)`
        // of `Item` because no public surface changed, and the content-address join found nothing.
        // (what the edit does, kernel's new source, whether top must be derived again)
        const KERNEL: &str = "pub struct Item;\npub struct Other;\n\
                              pub trait Marker { fn a(&self) {} }\nimpl Marker for Item {}\n";
        let edits = [
            (
                "renamed",
                "pub struct Renamed;\npub struct Other;\n\
                 pub trait Marker { fn a(&self) {} }\n",
                Some(true),
            ),
            (
                "removed",
                "pub struct Other;\npub trait Marker { fn a(&self) {} }\n",
                Some(true),
            ),
            (
                "made private",
                "struct Item;\npub struct Other;\n\
                 pub trait Marker { fn a(&self) {} }\nimpl Marker for Item {}\n",
                Some(true),
            ),
            (
                "moved to a submodule and re-exported",
                "mod inner { pub struct Item; }\npub use inner::Item;\npub struct Other;\n\
                 pub trait Marker { fn a(&self) {} }\nimpl Marker for Item {}\n",
                Some(true),
            ),
            (
                "a comment before it, which moves its file and site",
                "// moved\npub struct Item;\npub struct Other;\n\
                 pub trait Marker { fn a(&self) {} }\nimpl Marker for Item {}\n",
                // #11187: foreign impl endpoints carry names, with current locations read on demand.
                Some(false),
            ),
            (
                "its impl removed",
                "pub struct Item;\npub struct Other;\npub trait Marker { fn a(&self) {} }\n",
                None,
            ),
            (
                "its trait's method set changed",
                "pub struct Item;\npub struct Other;\n\
                 pub trait Marker { fn a(&self) {} fn b(&self) {} }\nimpl Marker for Item {}\n",
                None,
            ),
        ];
        let top_source = "pub trait Local {}\nimpl Local for mid::Item {}\n\
                          impl mid::Marker for mid::Other {}\n";
        let endpoints = |workspace: &WorkspaceAnalyzer| -> Vec<(String, String, Option<String>)> {
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            conn.prepare(
                "SELECT endpoints.endpoint_role, endpoints.endpoint_state,
                        endpoints.target_module_path
                 FROM rust_resolution_unit_summary_trait_endpoints AS endpoints
                 JOIN resolution_unit_summary_versions AS versions
                   ON versions.summary_id = endpoints.summary_id
                  AND versions.valid_until IS NULL
                 JOIN rust_crate_versions AS crate_versions
                   ON crate_versions.crate_key = versions.unit_key
                  AND crate_versions.valid_until IS NULL
                 JOIN rust_crate_topologies AS topology USING(topology_id)
                 WHERE topology.crate_name = 'top' AND topology.target_kind = 'lib'
                 ORDER BY 1, 2, 3",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let mut failures = Vec::new();
        for (what, edited, moves) in edits {
            let fixture = walk_fixture("pub use kernel::*;\n", top_source, KERNEL);
            let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
            let before = live_summaries(&workspace);
            let before_endpoints = endpoints(&workspace);
            assert!(
                before_endpoints
                    .iter()
                    .any(|row| row.0 == "subject" && row.1 == "resolved"),
                "{what}: top's subject endpoint is resolved: {before_endpoints:?}"
            );
            let kernel = fixture.file("kernel/src/lib.rs");
            kernel.write(edited).unwrap();
            workspace = workspace.update(&BTreeSet::from([kernel]));
            let after = live_summaries(&workspace);
            let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
            assert_eq!(
                rendered_rust_answers(
                    &workspace,
                    &[
                        "src/lib.rs",
                        "mid/src/lib.rs",
                        "kernel/src/lib.rs",
                        "kernel/src/event.rs"
                    ]
                ),
                rendered_rust_answers(
                    &fresh,
                    &[
                        "src/lib.rs",
                        "mid/src/lib.rs",
                        "kernel/src/lib.rs",
                        "kernel/src/event.rs"
                    ]
                ),
                "{what}: trait/impl answers and ranges match fresh"
            );
            if endpoints(&workspace) != endpoints(&fresh) {
                failures.push(format!(
                    "{what}: top's endpoints {:?} differ from a fresh store's {:?}",
                    endpoints(&workspace),
                    endpoints(&fresh)
                ));
            }
            let derived_again = before["top"].0 != after["top"].0;
            if moves == Some(true) && !derived_again {
                failures.push(format!("{what}: top's summary was reused"));
            }
            if moves == Some(false) && derived_again {
                failures.push(format!("{what}: top's summary was derived again"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon(
        "#11173: a transitive change that left the direct dependency's output equal left the consumer's summary reused"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_moved_transitive_output_derives_the_consumer_again_and_cuts_off_on_equal_output() {
        let fixture = vector_reexport_fixture();
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_no_reuse_forced_work(&workspace);
        let before = live_summaries(&workspace);
        let core = fixture.file("lib/vector-core/src/lib.rs");
        core.write("pub mod event;\npub fn unrelated() {}\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([core]));
        assert_no_reuse_forced_work(&workspace);
        let after = live_summaries(&workspace);
        assert_ne!(before["vector_core"].1, after["vector_core"].1);
        assert_eq!(
            before["vector_lib"].1, after["vector_lib"].1,
            "the direct dependency's output did not move"
        );
        assert_ne!(
            before["vector"].0, after["vector"].0,
            "vector recorded vector_core, whose output moved"
        );
        assert_eq!(
            before["vector"].1, after["vector"].1,
            "equal output cuts off"
        );
        let recorded: Vec<u8> = workspace
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT consumed_interface_digest FROM resolution_unit_summary_consumed_units
                 WHERE summary_id = ?1",
                [after["vector"].0],
                |row| row.get(0),
            )
            .unwrap();
        let interface: Vec<u8> = workspace
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT interface_digest FROM resolution_unit_summaries WHERE summary_id=?1",
                [after["vector_core"].0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recorded, interface);
    }

    #[test]
    #[hardwon("#11904: rejected duplicate placements are not proven external endpoints")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_half_without_a_single_declaration_is_written_as_an_unresolved_endpoint() {
        // Three impls whose halves cannot name one declaration, in three shapes: `Twin` is
        // declared by two byte-identical files that both mount as module `x` (an invalid
        // duplicate module, analyzed all the same); `mid::Item` and `mid::Marker` are
        // declared by one file that `left` and `right` both mount and `mid` globs both of.
        // The binder already rejects each as `unbound`, so the chase never reaches two
        // placements from source; the chase's own two-placement filter binds nothing for
        // the same effect and is defensive. Either way no `rust_crate_trait_impls` row
        // exists (it names two declarations), and each half must still be present in the
        // summary as an endpoint written unresolved, never absent.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"mid\", \"left\", \"right\"]\nresolver = \"2\"\n\
                 [dependencies]\nmid = { path = \"mid\" }\n",
            )
            .file(
                "src/lib.rs",
                "#[path = \"x1.rs\"]\npub mod x;\n#[path = \"x2.rs\"]\npub mod x;\n\
                 pub struct Own;\npub trait Local {}\n\
                 impl Local for x::Twin {}\n\
                 impl Local for mid::Item {}\nimpl mid::Marker for Own {}\n",
            )
            .file("src/x1.rs", "pub struct Twin;\n")
            .file("src/x2.rs", "pub struct Twin;\n")
            .file(
                "mid/Cargo.toml",
                "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nleft = { path = \"../left\" }\nright = { path = \"../right\" }\n",
            )
            .file(
                "mid/src/lib.rs",
                "pub use left::types::*;\npub use right::types::*;\n",
            )
            .file(
                "left/Cargo.toml",
                "[package]\nname = \"left\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "left/src/lib.rs",
                "#[path = \"../../shared/types.rs\"]\npub mod types;\n",
            )
            .file(
                "right/Cargo.toml",
                "[package]\nname = \"right\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "right/src/lib.rs",
                "#[path = \"../../shared/types.rs\"]\npub mod types;\n",
            )
            .file("shared/types.rs", "pub struct Item;\npub trait Marker {}\n")
            .build();
        let workspace = workspace_with_impl_row_oracle(&fixture);
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let endpoints: BTreeSet<(String, String, String)> = conn
            .prepare(
                "SELECT endpoints.endpoint_role, endpoints.endpoint_state,
                        COALESCE(endpoints.unresolved_spelling, '') || ':'
                            || COALESCE(endpoints.unresolved_reason, '')
                 FROM rust_resolution_unit_summary_trait_endpoints AS endpoints
                 JOIN resolution_unit_summary_versions AS versions
                   ON versions.summary_id = endpoints.summary_id
                  AND versions.valid_until IS NULL
                 JOIN rust_crate_versions AS crate_versions
                   ON crate_versions.crate_key = versions.unit_key
                  AND crate_versions.valid_until IS NULL
                 JOIN rust_crate_topologies AS topology USING(topology_id)
                 WHERE topology.crate_name = 'top' AND topology.target_kind = 'lib'",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for (role, spelling) in [
            // Rejected module placements do not certify a complete duplicate-only route.
            ("subject", "Twin:unbound_incomplete"),
            // Item has competing declarations in the left and right crates.
            ("subject", "Item:ambiguous"),
            // Marker has competing trait declarations in the left and right crates.
            ("trait", "Marker:ambiguous"),
        ] {
            assert!(
                endpoints.contains(&(
                    role.to_owned(),
                    "unresolved".to_owned(),
                    spelling.to_owned()
                )),
                "the {role} half spelled {spelling} is an unresolved endpoint: {endpoints:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#11904: impl children were reported complete beside an unresolved impl half behind an open route"
    )]
    fn impl_children_unresolved_subjects_follow_dependency_reach() {
        use crate::analyzer::{RustAnalyzer, resolve_analyzer};

        let hidden = "mod other { pub use unknown::*; } mod inner { pub use crate::other::Thing as Hidden; } use inner::*; impl Clone for Hidden { fn clone(&self) -> Self { todo!() } }";
        for (case, source, in_top, reaches, expected_complete) in [
            ("same crate hidden rename", hidden, true, false, false),
            ("unrelated crate hidden rename", hidden, false, false, true),
            (
                "closed absent subject",
                "mod closed {} impl Clone for closed::Missing {}",
                true,
                false,
                true,
            ),
            (
                "dependent ambiguous subject",
                "mod left { pub struct Item; } mod right { pub struct Item; } use left::*; use right::*; impl Clone for Item {}",
                false,
                true,
                false,
            ),
        ] {
            let dependency = if reaches {
                "top = { path = \"..\" }\n"
            } else {
                ""
            };
            let fixture = InlineTestProject::new()
                .file("Cargo.toml", "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\nmembers = [\"other\"]\n[dependencies]\nunknown = { path = \"absent\" }\n")
                .file("src/lib.rs", format!("pub struct Target;\n{}", if in_top { source } else { "" }))
                .file("other/Cargo.toml", format!("[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nunknown = {{ path = \"../absent\" }}\n{dependency}"))
                .file("other/src/lib.rs", if in_top { "" } else { source })
                .build();
            let workspace = workspace_with_impl_row_oracle(&fixture);
            let analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
            let target = workspace
                .analyzer()
                .get_all_declarations()
                .into_iter()
                .find(|unit| unit.identifier() == "Target")
                .expect("fixture declares Target");
            let children = analyzer.inner.direct_children_limited(&target, 32);
            assert_eq!(children.complete, expected_complete, "{case}");
        }
    }

    #[test]
    #[hardwon(
        "#11904: an unresolved inherent impl subject left a type's children reported complete"
    )]
    fn impl_children_unresolved_inherent_subjects_are_same_crate_only() {
        use crate::analyzer::{RustAnalyzer, resolve_analyzer};

        let hidden = "mod other { pub use unknown::*; } mod inner { pub use crate::other::Thing as Hidden; } use inner::*; impl Hidden { pub fn m(&self) {} }";
        for in_top in [true, false] {
            let fixture = InlineTestProject::new()
                .file("Cargo.toml", "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\nmembers = [\"other\"]\n[dependencies]\nunknown = { path = \"absent\" }\n")
                .file("src/lib.rs", format!("pub struct Target;\n{}", if in_top { hidden } else { "" }))
                .file("other/Cargo.toml", "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ntop = { path = \"..\" }\nunknown = { path = \"../absent\" }\n")
                .file("other/src/lib.rs", if in_top { "" } else { hidden })
                .build();
            let workspace = workspace_with_impl_row_oracle(&fixture);
            let analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
            let target = workspace
                .analyzer()
                .get_all_declarations()
                .into_iter()
                .find(|unit| unit.identifier() == "Target")
                .expect("fixture declares Target");
            let children = analyzer.inner.direct_children_limited(&target, 32);
            assert_eq!(
                children.complete, !in_top,
                "inherent impl in asked crate: {in_top}"
            );
        }
    }

    #[test]
    #[hardwon("#11904: an impl half behind an open route was certified unbound_external")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn unresolved_impl_halves_require_a_closed_or_sysroot_route() {
        let cases = [
            (
                "std",
                "impl std::fmt::Display for Local {}",
                "unbound_external",
            ),
            (
                "absolute std",
                "impl ::std::fmt::Display for Local {}",
                "unbound_external",
            ),
            (
                "closed shadowed std",
                "mod std { pub use missing::*; } impl std::Marker for Local {}",
                "unbound_external",
            ),
            (
                "open shadowed std",
                "mod std { pub use unknown::*; } impl std::Marker for Local {}",
                "unbound_incomplete",
            ),
            (
                "closed absence",
                "mod closed {} impl closed::Missing for Local {}",
                "unbound_external",
            ),
            (
                "dependency glob",
                "use dep::*; impl Missing for Local {}",
                "unbound_incomplete",
            ),
            (
                "hidden rename",
                "mod other { pub use unknown::*; } mod inner { pub use crate::other::Thing as Hidden; } use inner::*; impl Hidden for Local {}",
                "unbound_incomplete",
            ),
        ];
        for (case, source, expected) in cases {
            // `unknown` is declared but has no source or topology in the fixture.
            // `missing` is undeclared: the closed shadowed std is certified by
            // complete zero-candidate lookup, not by the sysroot exception.
            // The open shadowed std must retain its non-sysroot boundary.
            let fixture = InlineTestProject::new()
                .file("Cargo.toml", "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\nmembers = [\"dep\"]\n[dependencies]\ndep = { path = \"dep\" }\nunknown = { path = \"absent\" }\n")
                .file("src/lib.rs", format!("pub struct Local;\n{source}\n"))
                .file("dep/Cargo.toml", "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nunknown = { path = \"../absent\" }\n")
                .file("dep/src/lib.rs", "pub use unknown::*;\n")
                .build();
            let workspace = workspace_with_impl_row_oracle(&fixture);
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            let endpoints: Vec<(String, String, String)> = conn
                .prepare(
                    "SELECT endpoints.endpoint_state,
                            COALESCE(endpoints.unresolved_spelling, ''),
                            COALESCE(endpoints.unresolved_reason, '')
                     FROM rust_resolution_unit_summary_trait_endpoints AS endpoints
                     JOIN resolution_unit_summary_versions AS versions
                       ON versions.summary_id = endpoints.summary_id
                      AND versions.valid_until IS NULL
                     JOIN rust_crate_versions AS crate_versions
                       ON crate_versions.crate_key = versions.unit_key
                      AND crate_versions.valid_until IS NULL
                     JOIN rust_crate_topologies AS topology USING(topology_id)
                     WHERE topology.crate_name = 'top' AND topology.target_kind = 'lib'
                       AND endpoints.endpoint_role = 'trait'",
                )
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(endpoints.len(), 1, "{case}: {endpoints:?}");
            assert_eq!(endpoints[0].0, "unresolved", "{case}: {endpoints:?}");
            assert_eq!(endpoints[0].2, expected, "{case}: {endpoints:?}");
        }
    }

    /// The recorded consumed set and the first-hop ordinals of a consumer that
    /// reaches one declaration through two direct dependencies, rendered.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn two_route_consumed_set() -> String {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"mid-a\", \"mid-b\", \"mid-c\", \"core\"]\nresolver = \"2\"\n\
                 [dependencies]\nmid-a = { path = \"mid-a\" }\nmid-b = { path = \"mid-b\" }\nmid-c = { path = \"mid-c\" }\n",
            )
            .file(
                "src/lib.rs",
                "pub use mid_a::event::Event;\npub use mid_b::event::Event as EventB;\npub use mid_c::event::Event as EventC;\n",
            )
            .file("core/Cargo.toml", "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("core/src/lib.rs", "pub mod event;\n")
            .file("core/src/event.rs", "pub enum Event { Log }\n")
            .file("mid-a/Cargo.toml", "[package]\nname = \"mid-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore = { path = \"../core\" }\n")
            .file("mid-a/src/lib.rs", "pub use core::event;\n")
            .file("mid-b/Cargo.toml", "[package]\nname = \"mid-b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore = { path = \"../core\" }\n")
            .file("mid-b/src/lib.rs", "pub use core::event;\n")
            .file("mid-c/Cargo.toml", "[package]\nname = \"mid-c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore = { path = \"../core\" }\n")
            .file("mid-c/src/lib.rs", "pub use core::event;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let sets = consumed_sets(&workspace);
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let hops: Vec<(String, String, Option<i64>)> = conn
            .prepare(
                "SELECT topology.crate_name, exports.name, exports.alias_dependency_ordinal
                 FROM rust_crate_versions AS crate_versions
                 JOIN rust_crate_topologies AS topology USING(topology_id)
                 JOIN resolution_unit_summary_versions AS versions
                   ON versions.unit_key = crate_versions.crate_key AND versions.valid_until IS NULL
                 JOIN rust_resolution_unit_summary_exports AS exports
                   ON exports.summary_id = versions.summary_id
                 WHERE crate_versions.valid_until IS NULL AND topology.target_kind = 'lib'
                   AND exports.origin <> 'declaration'
                 ORDER BY topology.crate_name, exports.name",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        format!("{sets:?}\n{hops:?}")
    }

    #[test]
    #[hardwon(
        "#11173: canonical_export_target probed direct dependencies in hash-map order, so the probes made varied between runs"
    )]
    fn the_recorded_consumed_set_is_identical_in_two_fresh_processes() {
        const DUMP: &str = "BIFROST_11173_DUMP_CONSUMED_SET";
        if std::env::var_os(DUMP).is_some() {
            eprintln!("CONSUMED_SET_CHILD_RAN");
            println!("<<{}>>", two_route_consumed_set());
            return;
        }
        let run = || {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "engine_tests::rust_unit_summaries::tests::the_recorded_consumed_set_is_identical_in_two_fresh_processes",
                    "--nocapture",
                ])
                .env(DUMP, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.contains("CONSUMED_SET_CHILD_RAN"),
                "child test body did not run: {stderr}"
            );
            let start = stdout.find("<<").expect("dump start") + 2;
            let end = stdout.find(">>").expect("dump end");
            stdout[start..end].to_owned()
        };
        let first = run();
        assert!(
            first.contains("core"),
            "the consumed set names core: {first}"
        );
        assert!(
            first.contains("EventB"),
            "the re-exports published: {first}"
        );
        assert_eq!(first, run());
        assert_eq!(first, two_route_consumed_set(), "and in this process");
    }

    #[test]
    #[hardwon("#5133: local imports polluted module aliases and suppressed module glob exports")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn module_native_reexport_selector_5133_keeps_local_bindings_and_restricted_exports() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"module_scope\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                r#"pub mod chosen {
    pub enum Item { First }
    pub enum ModuleHidden { First }
}
pub mod other {
    pub enum Item { Second }
    pub enum ModuleHidden { Second }
    pub enum LocalOnly { Second }
}
pub use crate::chosen as Alias;
pub use crate::chosen::*;
use crate::other::ModuleHidden;
pub(crate) use crate::chosen::Item as RestrictedNamed;
pub mod restricted {
    pub(crate) use crate::chosen::*;
}
pub fn public_local() {
    pub use crate::other as Alias;
    pub use crate::other::Item;
    pub use crate::other::*;
    pub(crate) use crate::other::LocalOnly as LocalRestricted;
}
pub fn private_local() {
    use crate::other as Alias;
    use crate::other::Item;
}
pub fn enclosing() {
    pub mod nested {
        pub use crate::chosen::Item as NestedItem;
    }
}
"#,
            )
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        assert_eq!(summaries.len(), 1, "complete module summary: {summaries:?}");
        let conn = workspace.store().unwrap().read_conn().unwrap();
        let summary_id = summaries["module_scope"].0;
        let rows = conn
            .prepare(
                "SELECT module_path, name, visibility, target_module_path, target_name
                 FROM rust_resolution_unit_summary_exports
                 WHERE summary_id = ?1 AND namespace = 'type'
                   AND origin IN ('reexport', 'glob_reexport')
                 ORDER BY module_path, name",
            )
            .unwrap()
            .query_map([summary_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let expected = [
            ("crate", "Alias", "public", "crate", "chosen"),
            ("crate", "Item", "public", "crate::chosen", "Item"),
            ("crate", "RestrictedNamed", "crate", "crate::chosen", "Item"),
            (
                "crate::nested",
                "NestedItem",
                "public",
                "crate::chosen",
                "Item",
            ),
            (
                "crate::restricted",
                "Item",
                "crate",
                "crate::chosen",
                "Item",
            ),
            (
                "crate::restricted",
                "ModuleHidden",
                "crate",
                "crate::chosen",
                "ModuleHidden",
            ),
        ]
        .map(|(module, name, visibility, target_module, target)| {
            (
                module.to_owned(),
                name.to_owned(),
                visibility.to_owned(),
                target_module.to_owned(),
                target.to_owned(),
            )
        });
        assert_eq!(rows, expected, "only module-native imports produce exports");
        let retained: (i64, i64) = conn
            .query_row(
                "SELECT count(*), count(DISTINCT imports.binder_scope)
                 FROM rust_resolution_unit_summary_import_routes AS imports
                 WHERE imports.summary_id = ?1 AND imports.module_path = 'crate'
                   AND imports.bound_name = 'Alias' AND imports.namespace = 'type'",
                [summary_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            retained,
            (3, 3),
            "module, public local, and private local aliases remain usable"
        );
        let gaps: Vec<(String, String)> = conn
            .prepare(
                "SELECT gap_kind, subject FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id = ?1 ORDER BY gap_kind, subject",
            )
            .unwrap()
            .query_map([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            gaps.is_empty(),
            "valid local public imports are not reexport gaps: {gaps:?}"
        );
    }

    // Keep cross-store comparisons independent of database-local ids. The
    // declaration path and source site identify the same source in either store.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn vector_surface(workspace: &WorkspaceAnalyzer) -> Vec<(String, String, String, i64)> {
        let summary_id = live_summaries(workspace)["vector"].0;
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        select_export_endpoints(&conn);
        conn.prepare(
            "SELECT identities.spelling, exports.namespace, members.rel_path, exports.endpoint_site
             FROM test_export_endpoints AS exports
             JOIN resolution_identities AS identities ON identities.id = exports.identity_id
             JOIN resolution_unit_summary_members AS members
               ON members.blob_id = exports.endpoint_blob
             WHERE exports.summary_id = ?1
             GROUP BY identities.spelling, exports.namespace, members.rel_path, exports.endpoint_site
             ORDER BY identities.spelling, exports.namespace, members.rel_path, exports.endpoint_site",
        )
        .unwrap()
        .query_map([summary_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn vector_topologies(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, i64> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        conn.prepare(
            "SELECT topology.crate_name, versions.topology_id
             FROM rust_crate_versions AS versions
             JOIN rust_crate_topologies AS topology USING(topology_id)
             WHERE versions.lang = 'rust' AND versions.valid_until IS NULL
               AND topology.target_kind = 'lib'
             ORDER BY topology.crate_name",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn vector_lib_surface_digest(workspace: &WorkspaceAnalyzer) -> Vec<u8> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        conn.query_row(
            "SELECT topologies.export_surface_digest
             FROM rust_crate_versions AS versions
             JOIN rust_crate_topologies AS topologies USING(topology_id)
             WHERE versions.lang = 'rust' AND versions.valid_until IS NULL
               AND topologies.crate_name = 'vector_lib' AND topologies.target_kind = 'lib'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn assert_vector_event_export(
        workspace: &WorkspaceAnalyzer,
        unit: &str,
        expected_path: &str,
        expected_first_hop: &str,
    ) {
        let summary_id = live_summaries(workspace)[unit].0;
        let conn = workspace.store().unwrap().read_conn().unwrap();
        select_export_endpoints(&conn);
        let rows = conn
            .prepare(
                "SELECT DISTINCT identities.spelling, exports.namespace, exports.origin,
                        exports.visibility, members.rel_path,
                        exports.alias_dependency_ordinal, names.extern_name,
                        summaries.complete, summaries.publication_state
                 FROM test_export_endpoints AS exports
                 JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                 JOIN resolution_unit_summaries AS summaries USING(summary_id)
                 JOIN resolution_unit_summary_members AS members
                   ON members.blob_id = exports.endpoint_blob
                 LEFT JOIN rust_unit_summary_dependency_names AS names
                   ON names.summary_id = exports.summary_id
                  AND names.dependency_ordinal = exports.alias_dependency_ordinal
                 WHERE exports.summary_id = ?1 AND identities.spelling = 'Event'
                 ORDER BY exports.namespace",
            )
            .unwrap()
            .query_map([summary_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, bool>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![(
                "Event".to_owned(),
                "type".to_owned(),
                "reexport".to_owned(),
                "exported".to_owned(),
                expected_path.to_owned(),
                Some(0),
                Some(expected_first_hop.to_owned()),
                true,
                "complete".to_owned(),
            )],
            "{unit} retains its actual Event export with a complete header"
        );
        let gaps: Vec<(String, String)> = conn
            .prepare(
                "SELECT gap_kind, subject FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id = ?1 ORDER BY gap_kind, subject",
            )
            .unwrap()
            .query_map([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert!(
            gaps.iter().all(|(kind, _)| {
                !matches!(
                    kind.as_str(),
                    "open_export_inventory" | "unresolved_visibility"
                )
            }),
            "{unit} has no blocking inventory gap: {gaps:?}"
        );
    }

    fn vector_terminal_alias_fixture() -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"vector\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [workspace]\nmembers = [\"lib/vector-lib\", \"lib/vector-core\"]\nresolver = \"2\"\n\
                 [dependencies]\nvector-lib = { path = \"lib/vector-lib\" }\n",
            )
            .file("src/lib.rs", "pub use vector_lib::Event;\n")
            .file(
                "lib/vector-lib/Cargo.toml",
                "[package]\nname = \"vector-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nvector-core = { path = \"../vector-core\" }\n",
            )
            .file("lib/vector-lib/src/lib.rs", "pub use vector_core::Event;\n")
            .file(
                "lib/vector-core/Cargo.toml",
                "[package]\nname = \"vector-core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "lib/vector-core/src/lib.rs",
                "pub enum Event { Log, Metric }\nfn private_body() -> u8 { 1 }\n",
            )
            .build()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn assert_vector_body_then_manifest_churn(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        declaration_path: &str,
        body_changed_source: &str,
        manifest_path: &str,
        facade_event_path: &str,
    ) {
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        // #11187: neither terminal aliases nor module facades retain a foreign blob.
        let answer_paths = [
            declaration_path,
            "lib/vector-core/src/lib.rs",
            "lib/vector-lib/src/lib.rs",
            "src/lib.rs",
        ];
        let _warm_answers = rendered_rust_answers(&workspace, &answer_paths);
        let initial = live_summaries(&workspace);
        let initial_keys = interface_states(&workspace);
        let initial_topologies = vector_topologies(&workspace);
        assert_eq!(initial.len(), 3, "initial vector summaries: {initial:?}");
        assert_eq!(initial_topologies.len(), 3, "initial vector topologies");
        assert_vector_event_export(&workspace, "vector", facade_event_path, "vector_lib");
        assert_vector_matches_fresh_store(fixture, &workspace);

        let initial_blob: i64 = workspace
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT members.blob_id FROM resolution_unit_summary_exports AS exports JOIN resolution_unit_summary_members AS members ON members.summary_id=exports.summary_id AND members.member_ordinal=exports.declaration_member_ordinal
                 JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                 WHERE exports.summary_id = ?1 AND identities.spelling = 'Event'
                   AND exports.origin = 'declaration'",
                [initial["vector_core"].0],
                |row| row.get(0),
            )
            .unwrap();

        let declaration = fixture.file(declaration_path);
        declaration.write(body_changed_source).unwrap();
        workspace = workspace.update(&BTreeSet::from([declaration]));
        let warm_answers = rendered_rust_answers(&workspace, &answer_paths);
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            warm_answers,
            rendered_rust_answers(&fresh, &answer_paths),
            "#11187: body edit warm and fresh product answers, identities, ranges and completion"
        );
        let after_body = live_summaries(&workspace);
        let after_keys = interface_states(&workspace);
        let before_consumer = &initial_keys["vector"];
        let after_consumer = &after_keys["vector"];
        assert!(
            !before_consumer.reads.is_empty(),
            "the consumer has computed declared reads"
        );
        assert_eq!(
            before_consumer.reads, after_consumer.reads,
            "#11187: vector declared reads are unchanged after actual product queries"
        );
        assert_eq!(
            before_consumer.dependencies, after_consumer.dependencies,
            "#11187: vector consumed interfaces are unchanged"
        );
        assert_eq!(before_consumer.interface, after_consumer.interface);
        eprintln!(
            "VECTOR_REUSE_INPUTS reads={:?} dependencies={:?} interface={:?}",
            after_consumer.reads, after_consumer.dependencies, after_consumer.interface
        );
        let before_facade = &initial_keys["vector_lib"];
        let after_facade = &after_keys["vector_lib"];
        let moved_reads: BTreeSet<_> = before_facade
            .reads
            .keys()
            .chain(after_facade.reads.keys())
            .filter(|key| before_facade.reads.get(*key) != after_facade.reads.get(*key))
            .collect();
        eprintln!(
            "VECTOR_BODY_KEYS declaration={declaration_path} facade_interface_moved={} facade_lookup_moved={} moved_reads={moved_reads:?} dependencies_moved={}",
            before_facade.interface != after_facade.interface,
            before_facade.lookup != after_facade.lookup,
            before_facade.dependencies != after_facade.dependencies
        );
        assert_eq!(before_facade.interface, after_facade.interface);
        assert_eq!(before_facade.dependencies, after_facade.dependencies);
        assert_eq!(
            before_facade.lookup, after_facade.lookup,
            "#11187: symbolic facade key is reused"
        );
        assert!(moved_reads.is_empty(), "{moved_reads:?}");
        assert_eq!(
            changed_summaries(&initial, &after_body),
            // #11187 removed the defining-file witness that forced vector to refresh.
            BTreeSet::from(["vector_core".to_owned()]),
            "#11187: unchanged consumer reads and fresh-equal answers permit reuse"
        );
        let after_body_topologies = vector_topologies(&workspace);
        assert_eq!(
            initial_topologies["vector_lib"], after_body_topologies["vector_lib"],
            "#11187: facade topology has only symbolic dependency inputs"
        );
        assert_eq!(
            initial_topologies["vector"], after_body_topologies["vector"],
            "#11187: current definition coordinates are read from the selected declaring summary"
        );
        assert_ne!(
            initial["vector_core"].0, after_body["vector_core"].0,
            "core summary is rederived for the new declaration blob"
        );
        let after_body_blob: i64 = workspace
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT members.blob_id FROM resolution_unit_summary_exports AS exports JOIN resolution_unit_summary_members AS members ON members.summary_id=exports.summary_id AND members.member_ordinal=exports.declaration_member_ordinal
                 JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                 WHERE exports.summary_id = ?1 AND identities.spelling = 'Event'
                   AND exports.origin = 'declaration'",
                [after_body["vector_core"].0],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(
            initial_blob, after_body_blob,
            "core Event declaration blob changes"
        );
        assert_eq!(
            initial["vector_core"].1, after_body["vector_core"].1,
            "private body does not change core's published output"
        );
        assert_eq!(
            initial["vector_lib"].0, after_body["vector_lib"].0,
            "#11187: the symbolic facade summary is reused"
        );
        assert_eq!(
            initial["vector_lib"].1, after_body["vector_lib"].1,
            "facade output is unchanged"
        );
        assert_eq!(
            initial["vector"].0, after_body["vector"].0,
            "#11187: the request-time consumer reuses its symbolic summary"
        );
        assert_eq!(
            initial["vector"].1, after_body["vector"].1,
            "consumer output is unchanged"
        );
        assert_vector_event_export(&workspace, "vector", facade_event_path, "vector_lib");
        assert_vector_matches_fresh_store(fixture, &workspace);

        let manifest = fixture.file(manifest_path);
        let manifest_path = fixture.root().join(manifest_path);
        let manifest_text = std::fs::read_to_string(&manifest_path).unwrap();
        std::fs::write(&manifest_path, format!("{manifest_text}# refresh\n")).unwrap();
        workspace = workspace.update(&BTreeSet::from([manifest]));
        let after_manifest = live_summaries(&workspace);
        assert_ne!(
            after_body["vector"].0, after_manifest["vector"].0,
            "manifest raw-read refresh rederives the consumer summary"
        );
        assert_eq!(
            after_body_topologies["vector"],
            vector_topologies(&workspace)["vector"],
            "manifest refresh retains the consumer topology frame"
        );
        assert_eq!(
            after_body_blob,
            workspace
                .store()
                .unwrap()
                .read_conn()
                .unwrap()
                .query_row(
                    "SELECT members.blob_id FROM resolution_unit_summary_exports AS exports JOIN resolution_unit_summary_members AS members ON members.summary_id=exports.summary_id AND members.member_ordinal=exports.declaration_member_ordinal
                     JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                     WHERE exports.summary_id = ?1 AND identities.spelling = 'Event'
                       AND exports.origin = 'declaration'",
                    [after_manifest["vector_core"].0],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            "manifest refresh leaves the current core declaration blob intact"
        );
        assert_vector_event_export(&workspace, "vector", facade_event_path, "vector_lib");
        assert_vector_matches_fresh_store(fixture, &workspace);
    }

    #[test]
    // Also pins #5133: retained module exports hid declaration blob churn on manifest refresh.
    #[hardwon(
        "#12600: a source-neutral manifest edit left a carried summary that read the manifest stale"
    )]
    fn vector_module_reexport_body_churn_then_manifest_refresh_matches_fresh_store() {
        let fixture = vector_reexport_fixture();
        fixture
            .file("lib/vector-core/src/event.rs")
            .write("pub enum Event { Log, Metric }\nfn private_body() -> u8 { 1 }\n")
            .unwrap();
        assert_vector_body_then_manifest_churn(
            &fixture,
            "lib/vector-core/src/event.rs",
            "pub enum Event { Log, Metric }\nfn private_body() -> u8 { 2 }\n",
            "Cargo.toml",
            "lib/vector-core/src/event.rs",
        );
    }

    #[test]
    // Also pins #5133: retained terminal aliases hid declaration blob churn on manifest refresh.
    #[hardwon(
        "#12600: a source-neutral manifest edit left a carried summary that read the manifest stale"
    )]
    fn vector_terminal_alias_body_churn_then_manifest_refresh_matches_fresh_store() {
        let fixture = vector_terminal_alias_fixture();
        assert_vector_body_then_manifest_churn(
            &fixture,
            "lib/vector-core/src/lib.rs",
            "pub enum Event { Log, Metric }\nfn private_body() -> u8 { 2 }\n",
            "Cargo.toml",
            "lib/vector-core/src/lib.rs",
        );
    }

    /// Control for the carried input-file check: a comment-only edit of one
    /// crate's own manifest re-derives that crate, and crates that do not read
    /// that manifest and consume an equal output stay carried.
    #[test]
    fn comment_only_member_manifest_edit_keeps_unaffected_summaries_carried() {
        let fixture = vector_terminal_alias_fixture();
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace);
        let manifest = fixture.file("lib/vector-core/Cargo.toml");
        let path = fixture.root().join("lib/vector-core/Cargo.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}# comment only\n")).unwrap();
        workspace = workspace.update(&BTreeSet::from([manifest]));
        let after = live_summaries(&workspace);
        assert_ne!(
            before["vector_core"].0, after["vector_core"].0,
            "the crate that reads the manifest re-derives"
        );
        assert_eq!(before["vector_core"].1, after["vector_core"].1);
        assert_eq!(
            before["vector_lib"].0, after["vector_lib"].0,
            "a crate that does not read the manifest stays carried"
        );
        assert_eq!(
            before["vector"].0, after["vector"].0,
            "a consumer of an equal output stays carried"
        );
        assert_vector_matches_fresh_store(&fixture, &workspace);
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn assert_vector_consumed_live_facade(workspace: &WorkspaceAnalyzer) {
        let summaries = live_summaries(workspace);
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let consumed: Vec<u8> = conn
            .query_row(
                "SELECT dependencies.consumed_interface_digest
             FROM resolution_unit_summary_dependencies AS dependencies
             JOIN resolution_unit_summaries AS facade
               ON facade.unit_key = dependencies.dependency_unit_key AND facade.summary_id = ?2
             WHERE dependencies.summary_id = ?1",
                rusqlite::params![summaries["vector"].0, summaries["vector_lib"].0],
                |row| row.get(0),
            )
            .unwrap();
        let interface: Vec<u8> = conn
            .query_row(
                "SELECT interface_digest FROM resolution_unit_summaries WHERE summary_id=?1",
                [summaries["vector_lib"].0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            consumed, interface,
            "consumer recorded the live facade interface"
        );
    }

    fn assert_vector_matches_fresh_store(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        workspace: &WorkspaceAnalyzer,
    ) {
        // This constructor opens a new ephemeral store. Reconciliation against
        // the incremental store would reuse the very summary keys under test.
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert!(!std::ptr::eq(
            workspace.store().unwrap().as_ref(),
            fresh.store().unwrap().as_ref(),
        ));
        let digests = |analyzer: &WorkspaceAnalyzer| {
            live_summaries(analyzer)
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(
            digests(workspace),
            digests(&fresh),
            "fresh-store published outputs"
        );
        assert_eq!(
            vector_surface(workspace),
            vector_surface(&fresh),
            "fresh-store consumer exports"
        );
    }

    #[test]
    #[hardwon("#5133: withdrawing a forwarded module must republish its named downstream alias")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn vector_transitive_reexport_edits_match_fresh_store_and_cut_off_equal_output() {
        let fixture = vector_reexport_fixture();
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let mut previous = live_summaries(&workspace);
        assert_eq!(vector_surface(&workspace).len(), 1, "initial Event export");
        assert_vector_consumed_live_facade(&workspace);
        for (path, source, expected_changed) in [
            (
                "lib/vector-core/src/lib.rs",
                "pub mod event;\nfn private_body() -> u8 { 2 }\n",
                // Adding a private declaration changes the complete own-binding
                // inventory. Refresh its direct consumer; equal facade output
                // still cuts off propagation to vector below. vector recorded
                // vector_core as read through the facade, so it derives again
                // (#11173 walk slice 2a) and republishes an equal output.
                BTreeSet::from([
                    "vector".to_owned(),
                    "vector_core".to_owned(),
                    "vector_lib".to_owned(),
                ]),
            ),
            // An unrelated child export is outside the module the facade forwards.
            (
                "lib/vector-core/src/lib.rs",
                "pub mod event;\npub fn unrelated() {}\n",
                BTreeSet::from([
                    "vector".to_owned(),
                    "vector_core".to_owned(),
                    "vector_lib".to_owned(),
                ]),
            ),
        ] {
            let file = fixture.file(path);
            file.write(source).unwrap();
            workspace = workspace.update(&BTreeSet::from([file]));
            let incremental = live_summaries(&workspace);
            assert_eq!(
                changed_summaries(&previous, &incremental),
                expected_changed,
                "{path}"
            );
            assert_eq!(
                previous["vector_lib"].1, incremental["vector_lib"].1,
                "equal facade output: {path}"
            );
            assert_eq!(
                previous["vector"].1, incremental["vector"].1,
                "equal consumer output: {path}"
            );
            assert_vector_consumed_live_facade(&workspace);
            assert_vector_matches_fresh_store(&fixture, &workspace);
            previous = incremental;
        }

        // Withdraw the module that actually supplies vector::Event, rather than
        // adding an unrelated facade name that leaves that route intact.
        let facade = fixture.file("lib/vector-lib/src/lib.rs");
        facade.write("// event is no longer forwarded\n").unwrap();
        workspace = workspace.update(&BTreeSet::from([facade.clone()]));
        let withdrawn = live_summaries(&workspace);
        assert_eq!(
            changed_summaries(&previous, &withdrawn),
            BTreeSet::from(["vector_lib".to_owned(), "vector".to_owned(),])
        );
        assert_ne!(previous["vector_lib"].1, withdrawn["vector_lib"].1);
        assert_ne!(previous["vector"].1, withdrawn["vector"].1);
        assert!(
            vector_surface(&workspace).is_empty(),
            "withdrawn Event must not survive in shared rows"
        );
        let header: (bool, String) = workspace.store().unwrap().read_conn().unwrap().query_row(
            "SELECT complete, publication_state FROM resolution_unit_summaries WHERE summary_id = ?1",
            [withdrawn["vector"].0], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(
            header,
            (false, "complete".to_owned()),
            "unresolved reexport seals an incomplete header"
        );
        assert_vector_consumed_live_facade(&workspace);
        assert_vector_matches_fresh_store(&fixture, &workspace);

        facade.write("pub use vector_core::event;\n").unwrap();
        workspace = workspace.update(&BTreeSet::from([facade]));
        let restored = live_summaries(&workspace);
        assert_eq!(
            changed_summaries(&withdrawn, &restored),
            BTreeSet::from(["vector_lib".to_owned(), "vector".to_owned(),])
        );
        assert_eq!(previous["vector_lib"].1, restored["vector_lib"].1);
        assert_eq!(previous["vector"].1, restored["vector"].1);
        assert_eq!(vector_surface(&workspace).len(), 1, "restored Event export");
        assert_vector_consumed_live_facade(&workspace);
        assert_vector_matches_fresh_store(&fixture, &workspace);
    }

    #[test]
    #[hardwon(
        "#5133: a removed descendant of a forwarded module must not leave a stale consumer export"
    )]
    fn vector_transitive_reexport_descendant_removal_withdraws_consumer() {
        let fixture = vector_reexport_fixture();
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace);
        let original_facade_surface_digest = vector_lib_surface_digest(&workspace);
        assert_eq!(vector_surface(&workspace).len(), 1);
        let leaf = fixture.file("lib/vector-core/src/event.rs");
        leaf.write("// Event was removed; the forwarded event module still exists\n")
            .unwrap();
        workspace = workspace.update(&BTreeSet::from([leaf]));
        let after = live_summaries(&workspace);
        // Print before assertions so a contract gap identifies the precise
        // cutoff and digests even when the stale consumer fails the test.
        eprintln!(
            "descendant removal before={before:?}, after={after:?}, consumer={:?}",
            vector_surface(&workspace)
        );
        assert_ne!(before["vector_core"].1, after["vector_core"].1);
        assert_ne!(
            before["vector_lib"].1, after["vector_lib"].1,
            "the facade publishes the forwarded module's descendant surface"
        );
        assert_ne!(
            original_facade_surface_digest,
            vector_lib_surface_digest(&workspace),
            "the facade topology digest includes the forwarded descendant surface"
        );
        assert_ne!(
            before["vector"].0, after["vector"].0,
            "consumer must republish"
        );
        assert!(
            vector_surface(&workspace).is_empty(),
            "removed Event must not survive in shared rows"
        );
        assert_vector_consumed_live_facade(&workspace);
        assert_vector_matches_fresh_store(&fixture, &workspace);

        let leaf = fixture.file("lib/vector-core/src/event.rs");
        leaf.write("pub enum Event { Log, Metric }\n").unwrap();
        workspace = workspace.update(&BTreeSet::from([leaf]));
        let restored = live_summaries(&workspace);
        assert_eq!(
            changed_summaries(&after, &restored),
            BTreeSet::from([
                "vector_core".to_owned(),
                "vector_lib".to_owned(),
                "vector".to_owned()
            ])
        );
        assert_eq!(
            original_facade_surface_digest,
            vector_lib_surface_digest(&workspace),
            "restoring the original descendant restores the facade surface digest"
        );
        assert_eq!(vector_surface(&workspace).len(), 1, "restored Event export");
        assert_vector_consumed_live_facade(&workspace);
        assert_vector_matches_fresh_store(&fixture, &workspace);
    }

    #[test]
    #[hardwon(
        "#5133: restricted tuple constructors escaped through enclosing and cross-crate reexports"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn restricted_tuple_constructor_is_not_exported_but_public_constructor_is() {
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers = [\"core\", \"facade\", \"consumer\"]\nresolver = \"2\"\n")
            .file("core/Cargo.toml", "[package]\nname = \"constructor_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("core/src/lib.rs", "pub mod transform;\n")
            .file("core/src/transform/mod.rs", "mod outputs;\npub use outputs::{OutputBuffer, Mixed, Public, Unit, Empty, NonExhaustive};\n")
            .file("core/src/transform/outputs.rs", "pub struct OutputBuffer(pub(super) Vec<u8>);\n\
                pub struct Mixed(pub u8, pub(crate) u8, u8);\n\
                pub struct Public(pub u8);\n\
                pub struct Unit;\n\
                pub struct Empty();\n\
                #[non_exhaustive]\npub struct NonExhaustive(pub u8);\n")
            .file("facade/Cargo.toml", "[package]\nname = \"constructor_facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nconstructor_core = { path = \"../core\" }\n")
            .file("facade/src/lib.rs", "pub use constructor_core::transform;\n")
            .file("consumer/Cargo.toml", "[package]\nname = \"constructor_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nconstructor_facade = { path = \"../facade\" }\n")
            .file("consumer/src/lib.rs", "pub use constructor_facade::transform::{OutputBuffer, Mixed, Public, Unit, Empty, NonExhaustive};\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        assert_eq!(summaries.len(), 3, "constructor summaries: {summaries:?}");
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let expected = vec![
            ("Empty".to_owned(), "type".to_owned()),
            ("Empty".to_owned(), "value".to_owned()),
            ("Mixed".to_owned(), "type".to_owned()),
            ("NonExhaustive".to_owned(), "type".to_owned()),
            ("OutputBuffer".to_owned(), "type".to_owned()),
            ("Public".to_owned(), "type".to_owned()),
            ("Public".to_owned(), "value".to_owned()),
            ("Unit".to_owned(), "type".to_owned()),
            ("Unit".to_owned(), "value".to_owned()),
        ];
        for (name, module) in [
            ("constructor_core", "crate::transform::outputs"),
            ("constructor_core", "crate::transform"),
            ("constructor_consumer", "crate"),
        ] {
            let summary_id = summaries[name].0;
            // The topology is the differential oracle: assert the corrected
            // visibility there independently instead of accepting oracle agreement.
            for sql in [
                "SELECT name, namespace FROM rust_crate_exports AS exports
                 JOIN rust_crate_versions AS versions USING(topology_id)
                 JOIN resolution_unit_summary_versions AS summaries
                   ON summaries.workspace_id = versions.workspace_id
                  AND summaries.lang = versions.lang AND summaries.generation = versions.generation
                  AND summaries.unit_key = versions.crate_key AND summaries.valid_until IS NULL
                 WHERE summaries.summary_id = ?1 AND versions.valid_until IS NULL
                   AND exports.module_path = ?2 AND exports.visibility = 'public'
                 ORDER BY name, namespace",
                "SELECT name, namespace FROM rust_resolution_unit_summary_exports
                 WHERE summary_id = ?1 AND module_path = ?2 AND visibility = 'public'
                 ORDER BY name, namespace",
            ] {
                let rows = conn
                    .prepare(sql)
                    .unwrap()
                    .query_map(rusqlite::params![summary_id, module], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(
                    rows, expected,
                    "{name} {module}: type survives; only legal constructors are public; query={sql}"
                );
            }
        }
        // A module facade has no copied descendant export rows. Its published
        // module must keep the core target, not flatten OutputBuffer into a value.
        let facade_route: (bool, String, String) = conn.query_row(
            "SELECT exports.target_unit_key = core.unit_key, exports.target_module_path, exports.target_name
             FROM rust_resolution_unit_summary_exports AS exports
             JOIN resolution_unit_summaries AS core ON core.summary_id = ?2
             WHERE exports.summary_id = ?1 AND exports.module_path = 'crate'
               AND exports.name = 'transform' AND exports.namespace = 'type'",
            rusqlite::params![summaries["constructor_facade"].0, summaries["constructor_core"].0],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert_eq!(
            facade_route,
            (true, "crate".to_owned(), "transform".to_owned())
        );
        for name in [
            "constructor_core",
            "constructor_facade",
            "constructor_consumer",
        ] {
            let rows = conn
                .prepare(
                    "SELECT identities.spelling, exports.namespace
                 FROM resolution_unit_summary_exports AS exports
                 JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                 WHERE exports.summary_id = ?1 AND identities.spelling IN
                   ('OutputBuffer', 'Mixed', 'Public', 'Unit', 'Empty', 'NonExhaustive')
                 ORDER BY identities.spelling, exports.namespace",
                )
                .unwrap()
                .query_map([summaries[name].0], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let expected_rows = if name == "constructor_facade" {
                Vec::new()
            } else {
                expected.clone()
            };
            assert_eq!(
                rows, expected_rows,
                "{name}: shared public constructor projection"
            );
        }
    }

    #[test]
    #[hardwon("#5133: a tuple field attribute before pub hid a legal public constructor")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn attributed_public_tuple_fields_keep_the_constructor_public() {
        let fixture = InlineTestProject::with_language(brokk_bifrost_core::analyzer::model::Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"attributed_constructor\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "#![allow(dead_code)]\n\
                 pub struct Attributed(#[allow(dead_code)] pub u8, #[allow(dead_code)] pub String);\n\
                 pub struct Mixed(#[allow(dead_code)] pub u8, #[allow(dead_code)] u8);\n",
            )
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        assert_eq!(summaries.len(), 1, "fixture summaries: {summaries:?}");

        // Rust permits construction of Attributed because every tuple field is
        // public, even though each field has an attribute before its modifier.
        // Mixed remains non-constructible outside the crate because one field
        // is private.
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        select_export_endpoints(&conn);
        for sql in [
            "SELECT name, namespace FROM rust_crate_exports
             JOIN rust_crate_versions USING(topology_id)
             JOIN resolution_unit_summary_versions
               ON resolution_unit_summary_versions.workspace_id = rust_crate_versions.workspace_id
              AND resolution_unit_summary_versions.lang = rust_crate_versions.lang
              AND resolution_unit_summary_versions.generation = rust_crate_versions.generation
              AND resolution_unit_summary_versions.unit_key = rust_crate_versions.crate_key
              AND resolution_unit_summary_versions.valid_until IS NULL
             WHERE resolution_unit_summary_versions.summary_id = ?1
               AND rust_crate_versions.valid_until IS NULL
               AND rust_crate_exports.module_path = 'crate'
               AND rust_crate_exports.visibility = 'public'
               AND rust_crate_exports.name IN ('Attributed', 'Mixed')
             ORDER BY name, namespace",
            "SELECT identities.spelling, exports.namespace
             FROM rust_resolution_unit_summary_exports AS exports
             JOIN resolution_identities AS identities ON identities.id = exports.identity_id
             WHERE exports.summary_id = ?1 AND exports.module_path = 'crate'
               AND exports.visibility = 'public'
               AND identities.spelling IN ('Attributed', 'Mixed')
             ORDER BY identities.spelling, exports.namespace",
            "SELECT identities.spelling, exports.namespace
             FROM resolution_unit_summary_exports AS exports
             JOIN resolution_identities AS identities ON identities.id = exports.identity_id
             WHERE exports.summary_id = ?1 AND exports.visibility = 'exported'
               AND identities.spelling IN ('Attributed', 'Mixed')
             ORDER BY identities.spelling, exports.namespace",
        ] {
            let rows = conn
                .prepare(sql)
                .unwrap()
                .query_map([summaries["attributed_constructor"].0], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                rows,
                vec![
                    ("Attributed".to_owned(), "type".to_owned()),
                    ("Attributed".to_owned(), "value".to_owned()),
                    ("Mixed".to_owned(), "type".to_owned()),
                ],
                "public Rust tuple constructor rows from analyzer store; query={sql}"
            );
        }
        let complete: bool = conn
            .query_row(
                "SELECT complete = 1 FROM resolution_unit_summaries WHERE summary_id = ?1",
                [summaries["attributed_constructor"].0],
                |row| row.get(0),
            )
            .unwrap();
        assert!(complete, "shared summary header must be complete");
    }

    #[test]
    #[hardwon("#5133: an earlier narrow glob route hid the same declaration's later public route")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn restricted_tuple_constructor_wider_glob_route_reaches_named_downstream_alias() {
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers = [\"core\", \"facade\", \"consumer\"]\nresolver = \"2\"\n")
            .file("core/Cargo.toml", "[package]\nname = \"glob_core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("core/src/lib.rs", "pub enum Item { First, Second }\n")
            .file("facade/Cargo.toml", "[package]\nname = \"glob_facade\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nglob_core = { path = \"../core\" }\n")
            .file("facade/src/lib.rs", "mod narrow { pub(crate) use glob_core::*; }\n\
                mod wide { pub use glob_core::*; }\n\
                pub mod api {\n\
                    pub(crate) use crate::narrow::*;\n\
                    pub use crate::wide::*;\n\
                }\n\
                pub use api::Item as Exported;\n")
            .file("consumer/Cargo.toml", "[package]\nname = \"glob_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nglob_facade = { path = \"../facade\" }\n")
            .file("consumer/src/lib.rs", "pub use glob_facade::Exported as Visible;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        select_export_endpoints(&conn);
        let rows = conn.prepare(
            "SELECT contexts.crate_name, exports.module_path, exports.name, exports.visibility
             FROM rust_resolution_unit_summary_exports AS exports
             JOIN rust_resolution_unit_summary_contexts AS contexts USING(summary_id)
             JOIN resolution_unit_summary_versions AS versions
               ON versions.summary_id = exports.summary_id AND versions.valid_until IS NULL
             WHERE (contexts.crate_name = 'glob_facade' AND
                      ((exports.module_path = 'crate::api' AND exports.name = 'Item') OR
                       (exports.module_path = 'crate' AND exports.name = 'Exported')))
                OR (contexts.crate_name = 'glob_consumer' AND exports.module_path = 'crate' AND exports.name = 'Visible')
             ORDER BY contexts.crate_name, exports.module_path, exports.name",
        ).unwrap().query_map([], |row| Ok((
            row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(
            rows,
            vec![
                (
                    "glob_consumer".to_owned(),
                    "crate".to_owned(),
                    "Visible".to_owned(),
                    "public".to_owned(),
                ),
                (
                    "glob_facade".to_owned(),
                    "crate".to_owned(),
                    "Exported".to_owned(),
                    "public".to_owned(),
                ),
                (
                    "glob_facade".to_owned(),
                    "crate::api".to_owned(),
                    "Item".to_owned(),
                    "public".to_owned(),
                ),
            ],
            "the later wider route must widen and reschedule the same declaration"
        );
        let shared: Vec<(String, String)> = conn.prepare(
            "SELECT contexts.crate_name, identities.spelling
             FROM resolution_unit_summary_exports AS exports
             JOIN resolution_identities AS identities ON identities.id = exports.identity_id
             JOIN rust_resolution_unit_summary_contexts AS contexts USING(summary_id)
             JOIN resolution_unit_summary_versions AS versions
               ON versions.summary_id = exports.summary_id AND versions.valid_until IS NULL
             WHERE identities.spelling IN ('Exported', 'Visible') ORDER BY contexts.crate_name, identities.spelling",
        ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(
            shared,
            vec![
                ("glob_consumer".to_owned(), "Visible".to_owned()),
                ("glob_facade".to_owned(), "Exported".to_owned())
            ]
        );
        let core_sources: Vec<String> = conn
            .prepare(
                "SELECT DISTINCT members.rel_path
             FROM test_export_endpoints AS exports
             JOIN resolution_identities AS identities ON identities.id = exports.identity_id
             JOIN resolution_unit_summary_members AS members
               ON members.summary_id = ?2
              AND members.blob_id = exports.endpoint_blob
             WHERE exports.summary_id = ?1 AND identities.spelling = 'Visible'
             ORDER BY members.rel_path",
            )
            .unwrap()
            .query_map(
                rusqlite::params![summaries["glob_consumer"].0, summaries["glob_core"].0],
                |row| row.get(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<String>>>()
            .unwrap();
        assert_eq!(core_sources, vec!["core/src/lib.rs"]);
    }

    #[test]
    #[hardwon("#5133: a private glob candidate caused a false ambiguity with a public item")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_glob_export_ignores_inaccessible_private_candidate() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"glob_visibility\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "mod a { pub fn item() {} }\nmod b { fn item() {} }\npub use a::*;\npub use b::*;\n",
            )
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        let summary_id = summaries["glob_visibility"].0;
        let conn = workspace.store().unwrap().read_conn().unwrap();

        let shared: Vec<(String, String)> = conn
            .prepare(
                "SELECT identities.spelling, exports.namespace
                 FROM resolution_unit_summary_exports AS exports
                 JOIN resolution_identities AS identities ON identities.id = exports.identity_id
                 WHERE exports.summary_id = ?1
                   AND identities.spelling = 'item' AND exports.visibility = 'exported'
                 ORDER BY identities.spelling, exports.namespace",
            )
            .unwrap()
            .query_map([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(shared, vec![("item".to_owned(), "value".to_owned())]);

        let rust_root: Vec<(String, String, String)> = conn
            .prepare(
                "SELECT name, namespace, visibility
                 FROM rust_resolution_unit_summary_exports
                 WHERE summary_id = ?1 AND module_path = 'crate' AND name = 'item'
                 ORDER BY name, namespace",
            )
            .unwrap()
            .query_map([summary_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rust_root,
            vec![("item".to_owned(), "value".to_owned(), "public".to_owned())]
        );
    }

    /// Live summary ids of every Rust target, keyed by crate name and target kind.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn live_target_summaries(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, i64> {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let mut statement = conn
            .prepare(
                "SELECT topology.crate_name || ' [' || topology.target_kind || ']',
                        summary_versions.summary_id
                 FROM rust_crate_versions AS topology_versions
                 JOIN rust_crate_topologies AS topology USING(topology_id)
                 JOIN resolution_unit_summary_versions AS summary_versions
                   ON summary_versions.workspace_id = topology_versions.workspace_id
                  AND summary_versions.lang = topology_versions.lang
                  AND summary_versions.generation = topology_versions.generation
                  AND summary_versions.unit_key = topology_versions.crate_key
                  AND summary_versions.valid_until IS NULL
                 WHERE topology_versions.lang = 'rust'
                   AND topology_versions.valid_until IS NULL",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    #[hardwon(
        "#11822: editing one binary's main.rs re-derived every Rust unit through a content-keyed configuration read"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_target_root_body_edit_and_presence_leave_unrelated_units_unchanged() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\", \"other\"]\nresolver = \"2\"\n",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname = \"app_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("app/src/lib.rs", "pub fn app() -> u32 { 1 }\n")
            .file("app/src/bin/tool/main.rs", "fn main() { let _ = 1; }\n")
            .file(
                "other/Cargo.toml",
                "[package]\nname = \"other_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("other/src/lib.rs", "pub fn other() -> u32 { 1 }\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let initial = live_target_summaries(&workspace);
        assert!(
            initial.keys().any(|name| name.starts_with("tool ")),
            "the directory-style target root is its own unit: {initial:?}"
        );

        // Target discovery retains the root as configuration; its bytes belong
        // to its own unit and its presence no longer invalidates unrelated units.
        let configuration_rows: i64 = workspace
            .store()
            .unwrap()
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM workspace_file_versions
                 WHERE input_kind = 'configuration' AND valid_until IS NULL
                   AND rel_path = 'app/src/bin/tool/main.rs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            configuration_rows, 1,
            "the target root is a configuration input"
        );

        // A full refresh recaptures configuration; `update` keeps an existing
        // target root's captured bytes, so it could not exercise the read.
        std::fs::write(
            fixture.root().join("app/src/bin/tool/main.rs"),
            "fn main() { let _ = 2; }\n",
        )
        .unwrap();
        let edited = workspace.update_all();
        let after_edit = live_target_summaries(&edited);
        let moved: BTreeSet<_> = initial
            .iter()
            .filter(|(name, id)| after_edit.get(*name) != Some(*id))
            .map(|(name, _)| name.clone())
            .collect();
        assert!(
            moved.iter().all(|name| name.starts_with("tool ")),
            "a target root's body belongs to its own unit only; moved {moved:?} of {initial:?}"
        );
        assert!(
            !moved.is_empty(),
            "the edited root's own unit derives again: {initial:?} -> {after_edit:?}"
        );

        std::fs::create_dir_all(fixture.root().join("app/src/bin/second")).unwrap();
        std::fs::write(
            fixture.root().join("app/src/bin/second/main.rs"),
            "fn main() {}\n",
        )
        .unwrap();
        let added = edited.update_all();
        let after_add = live_target_summaries(&added);
        assert_eq!(
            after_edit["other_unit [lib]"], after_add["other_unit [lib]"],
            "a new target belongs to its own inventory; unrelated inputs stay equal: {after_edit:?} -> {after_add:?}"
        );

        std::fs::remove_file(fixture.root().join("app/src/bin/second/main.rs")).unwrap();
        let removed = added.update_all();
        let after_remove = live_target_summaries(&removed);
        assert_eq!(
            after_add["other_unit [lib]"], after_remove["other_unit [lib]"],
            "removing a target leaves unrelated inputs equal: {after_add:?} -> {after_remove:?}"
        );
    }

    #[test]
    #[hardwon(
        "#11905: a fn-local demand added a module-level binding name and re-derived every dependent"
    )]
    fn body_edit_reuses_symbolic_dependents_and_public_item_changes_their_interfaces() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"base\", \"alpha\", \"beta\", \"leaf\", \"sibling\"]\nresolver = \"2\"\n",
            )
            .file(
                "base/Cargo.toml",
                "[package]\nname = \"base_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("base/src/lib.rs", "pub fn first() -> u32 { 1 }\n")
            .file(
                "alpha/Cargo.toml",
                "[package]\nname = \"alpha_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbase_unit = { path = \"../base\" }\n",
            )
            .file(
                "alpha/src/lib.rs",
                "pub use base_unit::first; pub fn alpha() -> u32 { crate::first() }\n",
            )
            .file(
                "beta/Cargo.toml",
                "[package]\nname = \"beta_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbase_unit = { path = \"../base\" }\n",
            )
            .file(
                "beta/src/lib.rs",
                "pub use base_unit::first; pub fn beta() -> u32 { crate::first() }\n",
            )
            .file(
                "leaf/Cargo.toml",
                "[package]\nname = \"leaf_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nalpha_unit = { path = \"../alpha\" }\n",
            )
            .file(
                "leaf/src/lib.rs",
                "pub fn leaf() -> u32 { ::alpha_unit::alpha() + ::alpha_unit::first() }\n",
            )
            .file(
                "sibling/Cargo.toml",
                "[package]\nname = \"sibling_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("sibling/src/lib.rs", "pub struct Sibling;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let store = workspace.store().unwrap();
        store.take_rust_staged_measurements_for_test();
        let initial = live_summaries(&workspace);
        assert_eq!(initial.len(), 5, "live Rust summaries: {initial:?}");
        let initial_alpha_routes = summary_root_routes(&workspace, initial["alpha_unit"].0);
        let initial_beta_routes = summary_root_routes(&workspace, initial["beta_unit"].0);
        let initial_leaf_routes = summary_root_routes(&workspace, initial["leaf_unit"].0);
        let initial_authority = selected_route_authority(&workspace);
        assert!(
            initial_leaf_routes.iter().any(|row| row.6 == "first"),
            "leaf should have a body-only route through alpha to base's reexport: {initial_leaf_routes:?}"
        );
        assert!(
            !initial_alpha_routes.is_empty(),
            "alpha root routes: {initial_alpha_routes:?}"
        );
        assert!(
            !initial_beta_routes.is_empty(),
            "beta root routes: {initial_beta_routes:?}"
        );

        let base_path = fixture.root().join("base/src/lib.rs");
        let body_edit = "pub fn first() -> u32 { struct Second; let _ = Second; 2 }\n";
        std::fs::write(&base_path, body_edit).unwrap();
        let body_update = workspace.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        let after_body = live_summaries(&body_update);
        assert_ne!(selected_route_authority(&body_update), initial_authority);
        assert_eq!(after_body["alpha_unit"], initial["alpha_unit"]);
        assert_eq!(after_body["leaf_unit"], initial["leaf_unit"]);
        assert_eq!(
            summary_root_routes(&body_update, after_body["leaf_unit"].0),
            initial_leaf_routes,
            "same selected client summary must retain its routes under the renewed authority"
        );
        let body_products = store.take_rust_staged_measurements_for_test();
        assert!(
            !body_products.is_empty()
                && body_products
                    .iter()
                    .all(|entry| entry.crate_name == "base_unit"),
            "only the edited crate should produce fresh rows: {body_products:?}"
        );
        assert_eq!(
            changed_summaries(&initial, &after_body),
            BTreeSet::from(["base_unit".to_owned()]),
            "#11187: body-only edit reuses every symbolic dependent"
        );
        assert_eq!(
            initial["base_unit"].1, after_body["base_unit"].1,
            "body-only edit must preserve the crate output digest"
        );
        assert_eq!(
            summary_root_routes(&body_update, after_body["alpha_unit"].0),
            initial_alpha_routes,
            "body-only target edits leave alpha's live root-route rows untouched"
        );
        assert_eq!(
            summary_root_routes(&body_update, after_body["beta_unit"].0),
            initial_beta_routes,
            "body-only target edits leave beta's live root-route rows untouched"
        );

        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            summary_table_rows(&body_update, |table| !WALK_RECEIPT_TABLES.contains(&table)),
            summary_table_rows(&fresh, |table| !WALK_RECEIPT_TABLES.contains(&table)),
            "carried dependents and the unrelated sibling publish the same rows as a fresh derive"
        );
        assert_walk_receipts_agree("body edit", &body_update, &fresh);
        let fresh_summaries = live_summaries(&fresh);
        for name in ["alpha_unit", "beta_unit", "leaf_unit"] {
            assert_eq!(after_body[name].1, fresh_summaries[name].1);
            assert_eq!(
                summary_root_routes(&body_update, after_body[name].0),
                summary_root_routes(&fresh, fresh_summaries[name].0),
                "incremental dependent answers equal fresh answers for {name}"
            );
        }

        let public_item_edit = format!("{body_edit}pub struct Second;\n");
        std::fs::write(&base_path, public_item_edit).unwrap();
        let public_update = body_update.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        let after_public_item = live_summaries(&public_update);
        assert_eq!(
            changed_summaries(&after_body, &after_public_item),
            BTreeSet::from([
                "alpha_unit".to_owned(),
                "base_unit".to_owned(),
                "beta_unit".to_owned(),
            ]),
            "an exported item should derive its crate and direct dependents only"
        );
        assert_eq!(
            summary_root_routes(&public_update, after_public_item["alpha_unit"].0),
            initial_alpha_routes,
            "an exported target change republishes alpha's root routes with its new summary"
        );
        assert_eq!(
            summary_root_routes(&public_update, after_public_item["beta_unit"].0),
            initial_beta_routes,
            "an exported target change republishes beta's root routes with its new summary"
        );
        assert_eq!(
            after_body["alpha_unit"].1, after_public_item["alpha_unit"].1,
            "an importing crate keeps its output digest"
        );
        assert_eq!(
            after_body["beta_unit"].1, after_public_item["beta_unit"].1,
            "an importing crate keeps its output digest"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            summary_table_rows(&public_update, |table| !WALK_RECEIPT_TABLES
                .contains(&table)),
            summary_table_rows(&fresh, |table| !WALK_RECEIPT_TABLES.contains(&table)),
            "public interface change converges with a fresh derive"
        );
        assert_walk_receipts_agree("public interface change", &public_update, &fresh);
    }

    #[test]
    #[ignore = "finds real bug: the legacy topology reconcile keeps a glob-chain export after its target unit drops the name; the test-only differential reports it"]
    fn a_name_reached_through_a_glob_chain_follows_its_target_on_edit() {
        // leaf names `first` through its own glob re-export of alpha, and alpha
        // glob-re-exports base_unit. leaf's stored route is a pointer to its own
        // crate root, so the answer depends on alpha's live glob rows and on
        // base_unit's live exports. Removing `first` from base_unit must make the
        // answer unresolved, whichever summary rows are stale.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"base\", \"alpha\", \"leaf\"]\nresolver = \"2\"\n",
            )
            .file(
                "base/Cargo.toml",
                "[package]\nname = \"base_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("base/src/lib.rs", "pub fn first() -> u32 { 1 }\n")
            .file(
                "alpha/Cargo.toml",
                "[package]\nname = \"alpha_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbase_unit = { path = \"../base\" }\n",
            )
            .file("alpha/src/lib.rs", "pub use base_unit::*;\n")
            .file(
                "leaf/Cargo.toml",
                "[package]\nname = \"leaf_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nalpha_unit = { path = \"../alpha\" }\n",
            )
            .file(
                "leaf/src/lib.rs",
                "pub use alpha_unit::*;\npub fn leaf() -> u32 { crate::first() }\n",
            )
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let status_of = |analyzer: &WorkspaceAnalyzer| {
            let result = crate::searchtools::get_definitions_by_location_with_cancellation(
                analyzer.analyzer(),
                crate::searchtools::GetDefinitionParams {
                    references: vec![crate::searchtools::DefinitionReferenceQuery {
                        path: "leaf/src/lib.rs".to_owned(),
                        line: Some(2),
                        column: Some(31),
                    }],
                },
                None,
            );
            result.results[0].status.clone()
        };
        assert_eq!(
            status_of(&workspace),
            "resolved",
            "crate::first resolves before the edit"
        );

        std::fs::write(
            fixture.root().join("base/src/lib.rs"),
            "pub fn second() -> u32 { 2 }\n",
        )
        .unwrap();
        let update = workspace.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        assert_ne!(
            status_of(&update),
            "resolved",
            "crate::first must not resolve once base_unit no longer exports first"
        );
    }

    type BindingProjection = Vec<(String, String, String, Vec<u8>, String)>;
    type ProvenanceProjection = Vec<(i64, i64, String, Vec<u8>, String)>;

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summary_binding_projection(
        workspace: &WorkspaceAnalyzer,
        summary_id: i64,
    ) -> BindingProjection {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        conn.prepare(
            "SELECT module_path, name, namespace, target_unit_key, target_name
             FROM rust_resolution_unit_summary_effective_bindings
             WHERE summary_id = ?1
             ORDER BY module_path, name, namespace, target_unit_key",
        )
        .unwrap()
        .query_map([summary_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summary_provenance_projection(
        workspace: &WorkspaceAnalyzer,
        summary_id: i64,
    ) -> ProvenanceProjection {
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        conn.prepare(
            "SELECT import_ordinal, hop_ordinal, target_binding_name, target_unit_key, namespace
             FROM rust_resolution_unit_summary_import_route_provenance
             WHERE summary_id = ?1
             ORDER BY import_ordinal, hop_ordinal, target_unit_key",
        )
        .unwrap()
        .query_map([summary_id], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
    }

    #[test]
    #[hardwon(
        "#5780: canonical endpoints discarded distinct facade dependencies and their output digest"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn canonical_binding_provenance_retains_facades_and_invalidates_consumers() {
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", "[workspace]\nmembers=['api','facade','consumer']\nresolver='2'\n")
            .file("api/Cargo.toml", "[package]\nname='api_unit'\nversion='0.1.0'\nedition='2024'\n")
            .file("api/src/lib.rs", "pub struct Item;\n")
            .file("facade/Cargo.toml", "[package]\nname='facade_unit'\nversion='0.1.0'\nedition='2024'\n[dependencies]\napi_unit={path='../api'}\n")
            .file("facade/src/lib.rs", "pub mod one { pub use api_unit::Item as Alias; } pub mod two { pub use api_unit::Item as Alias; }\n")
            .file("consumer/Cargo.toml", "[package]\nname='consumer_unit'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nfacade_unit={path='../facade'}\n")
            .file("consumer/src/lib.rs", "pub use facade_unit::one::Alias as First; pub use facade_unit::two::Alias as Second;\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace);
        let before_interfaces = interface_states(&workspace);
        {
            let conn = workspace.store().unwrap().read_conn().unwrap();
            let providers: Vec<(String, String, String)> = conn
                .prepare(
                    "SELECT DISTINCT p.bound_name,p.provider_module_path,p.target_name
                 FROM rust_crate_binding_provenance p
                 JOIN rust_crate_topologies t USING(topology_id)
                 JOIN rust_crate_versions v USING(topology_id)
                 WHERE t.crate_name='consumer_unit' AND v.valid_until IS NULL
                 ORDER BY 1,2,3",
                )
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(
                providers,
                vec![
                    ("First".into(), "crate::one".into(), "Item".into()),
                    ("Second".into(), "crate::two".into(), "Item".into())
                ]
            );
        }
        // Same canonical exports, different admitted first-hop dependencies.
        // A dependent reads that provenance, so the output digest must move.
        std::fs::write(fixture.root().join("facade/src/lib.rs"),
            "pub mod one { pub use crate::two::Alias; } pub mod two { pub use api_unit::Item as Alias; }\n").unwrap();
        let changed = workspace.update(&BTreeSet::from([fixture.file("facade/src/lib.rs")]));
        let after = live_summaries(&changed);
        assert_ne!(
            before["facade_unit"].1, after["facade_unit"].1,
            "dependency-visible provenance belongs in the output digest"
        );
        let after_interfaces = interface_states(&changed);
        assert_eq!(
            before_interfaces["facade_unit"].interface, after_interfaces["facade_unit"].interface,
            "#11187: internal provenance changed, but every dependency-readable facade fact stayed equal"
        );
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            rendered_rust_answers(
                &changed,
                &["api/src/lib.rs", "facade/src/lib.rs", "consumer/src/lib.rs"]
            ),
            rendered_rust_answers(
                &fresh,
                &["api/src/lib.rs", "facade/src/lib.rs", "consumer/src/lib.rs"]
            ),
            "#5780: canonical provenance keeps current consumer answers"
        );
        assert_eq!(
            before["consumer_unit"].0, after["consumer_unit"].0,
            "#11187: equal facade interface reuses the consumer"
        );
        std::fs::write(
            fixture.root().join("facade/src/lib.rs"),
            "pub mod one {} pub mod two { pub use api_unit::Item as Alias; }\n",
        )
        .unwrap();
        let removed = changed.update(&BTreeSet::from([fixture.file("facade/src/lib.rs")]));
        let conn = removed.store().unwrap().read_conn().unwrap();
        let first: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_crate_binding_provenance p
             JOIN rust_crate_topologies t USING(topology_id)
             JOIN rust_crate_versions v USING(topology_id)
             WHERE t.crate_name='consumer_unit' AND v.valid_until IS NULL AND p.bound_name='First'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            first, 0,
            "removing one facade cannot reuse its former canonical endpoint"
        );
    }

    #[test]
    fn target_body_edits_reuse_importer_and_preserve_symbolic_bindings() {
        // `alpha` re-exports `base_unit::first`, so its effective bindings and
        // import-route provenance depend on base's binding closure. #11187:
        // body edits reuse alpha's symbolic summary; a changed export interface
        // still republishes it with unchanged binding and provenance rows.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"base\", \"alpha\"]\nresolver = \"2\"\n",
            )
            .file(
                "base/Cargo.toml",
                "[package]\nname = \"base_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("base/src/lib.rs", "pub fn first() -> u32 { 1 }\n")
            .file(
                "alpha/Cargo.toml",
                "[package]\nname = \"alpha_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nbase_unit = { path = \"../base\" }\n",
            )
            .file(
                "alpha/src/lib.rs",
                "pub use base_unit::first; pub fn alpha() -> u32 { crate::first() }\n",
            )
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let initial = live_summaries(&workspace);
        let alpha_id = initial["alpha_unit"].0;
        let initial_bindings = summary_binding_projection(&workspace, alpha_id);
        let initial_provenance = summary_provenance_projection(&workspace, alpha_id);
        assert!(
            initial_bindings.iter().any(|row| row.1 == "first"),
            "alpha effective bindings must carry the re-exported target: {initial_bindings:?}"
        );
        assert!(
            !initial_provenance.is_empty(),
            "alpha import-route provenance must cite the re-exported import"
        );

        let base_path = fixture.root().join("base/src/lib.rs");
        std::fs::write(&base_path, "pub fn first() -> u32 { 2 }\n").unwrap();
        let body_update = workspace.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        let after_body = live_summaries(&body_update);
        let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
        assert_eq!(
            rendered_rust_answers(&body_update, &["base/src/lib.rs", "alpha/src/lib.rs"]),
            rendered_rust_answers(&fresh, &["base/src/lib.rs", "alpha/src/lib.rs"]),
            "#11187: body edit preserves current answer identities, byte ranges and completion"
        );
        assert_eq!(
            after_body["alpha_unit"].0, alpha_id,
            "#11187: reuse the importer's symbolic summary for a target body edit"
        );
        assert_eq!(
            after_body["alpha_unit"].1, initial["alpha_unit"].1,
            "body edit preserves alpha's output"
        );
        assert_eq!(
            summary_binding_projection(&body_update, after_body["alpha_unit"].0),
            initial_bindings,
            "a body-only target edit must leave alpha's effective bindings unchanged"
        );
        assert_eq!(
            summary_provenance_projection(&body_update, after_body["alpha_unit"].0),
            initial_provenance,
            "a body-only target edit must leave alpha's import-route provenance unchanged"
        );

        std::fs::write(
            &base_path,
            "pub fn first() -> u32 { 2 }\npub fn second() -> u32 { 2 }\n",
        )
        .unwrap();
        let export_update = body_update.update(&BTreeSet::from([fixture.file("base/src/lib.rs")]));
        let after_export = live_summaries(&export_update);
        let republished_id = after_export["alpha_unit"].0;
        assert_ne!(
            republished_id, alpha_id,
            "an exported target change must republish alpha under a new summary"
        );
        assert_eq!(
            summary_binding_projection(&export_update, republished_id),
            initial_bindings,
            "an exported target change must republish alpha's effective bindings with the same rows"
        );
        assert_eq!(
            summary_provenance_projection(&export_update, republished_id),
            initial_provenance,
            "an exported target change must republish alpha's import-route provenance with the same rows"
        );
    }

    fn two_crate_output_fixture(
        dep_source: &str,
        app_source: &str,
    ) -> crate::inline_project::BuiltInlineTestProject {
        InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"dep\", \"app\"]\nresolver = \"2\"\n",
            )
            .file(
                "dep/Cargo.toml",
                "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("dep/src/lib.rs", dep_source)
            .file(
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = { path = \"../dep\" }\n",
            )
            .file("app/src/lib.rs", app_source)
            .build()
    }

    fn assert_dep_output_transition(before: &[u8], after: &[u8], changed: bool) {
        assert_eq!(before != after, changed, "dep output digest transition");
    }

    #[test]
    fn output_cutoff_changes_for_added_public_item() {
        let fixture = two_crate_output_fixture("pub fn first() {}\n", "pub fn app() {}\n");
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace)["dep"].1.clone();
        std::fs::write(
            fixture.root().join("dep/src/lib.rs"),
            "pub fn first() {}\npub fn added() {}\n",
        )
        .unwrap();
        let after = workspace.update(&BTreeSet::from([fixture.file("dep/src/lib.rs")]));
        assert_dep_output_transition(&before, &live_summaries(&after)["dep"].1, true);
    }

    #[test]
    fn output_cutoff_changes_when_pub_use_binding_changes() {
        let fixture = two_crate_output_fixture(
            "mod inner { pub fn first() {} pub fn second() {} }\npub use inner::first;\n",
            "pub fn app() {}\n",
        );
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace)["dep"].1.clone();
        std::fs::write(
            fixture.root().join("dep/src/lib.rs"),
            "mod inner { pub fn first() {} pub fn second() {} }\npub use inner::second;\n",
        )
        .unwrap();
        let after = workspace.update(&BTreeSet::from([fixture.file("dep/src/lib.rs")]));
        assert_dep_output_transition(&before, &live_summaries(&after)["dep"].1, true);
    }

    #[test]
    fn output_cutoff_changes_for_export_visibility_or_kind() {
        let fixture = two_crate_output_fixture("pub fn item() {}\n", "pub fn app() {}\n");
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace)["dep"].1.clone();
        std::fs::write(fixture.root().join("dep/src/lib.rs"), "pub struct item;\n").unwrap();
        let after = workspace.update(&BTreeSet::from([fixture.file("dep/src/lib.rs")]));
        assert_dep_output_transition(&before, &live_summaries(&after)["dep"].1, true);
    }

    #[test]
    fn output_cutoff_unchanged_for_body_only_edit() {
        let fixture = two_crate_output_fixture("pub fn item() -> u8 { 1 }\n", "pub fn app() {}\n");
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let before = live_summaries(&workspace)["dep"].1.clone();
        std::fs::write(
            fixture.root().join("dep/src/lib.rs"),
            "pub fn item() -> u8 { 2 }\n",
        )
        .unwrap();
        let after = workspace.update(&BTreeSet::from([fixture.file("dep/src/lib.rs")]));
        assert_dep_output_transition(&before, &live_summaries(&after)["dep"].1, false);
    }

    #[test]
    #[hardwon(
        "73413900c759: a private import of a name its target binds twice failed the provenance insert and aborted the crate's summary pass"
    )]
    fn private_import_of_a_twice_bound_name_deduplicates_the_endpoint() {
        // `mod agent` reaches `select` through an explicit public re-export
        // and through a crate-visible glob that the explicit one shadows.
        // #5780 admits the named binding before flattening the glob, so one
        // canonical endpoint reaches each source import without duplicate proof
        // rows. The original summary-insert crash must remain impossible.
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"shadow\"]\nresolver = \"2\"\n",
            )
            .file(
                "shadow/Cargo.toml",
                "[package]\nname = \"shadow_unit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "shadow/src/lib.rs",
                "mod inner { pub fn select() -> u32 { 1 } }\n\
                 mod agent {\n\
                     pub(crate) use crate::inner::*;\n\
                     pub use crate::inner::select;\n\
                 }\n\
                 mod user {\n\
                     use crate::agent::select;\n\
                     pub fn run() -> u32 { select() }\n\
                 }\n",
            )
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let summaries = live_summaries(&workspace);
        let summary_id = summaries
            .get("shadow_unit")
            .expect("a double-bound private import must not abort the crate's summary pass")
            .0;
        let provenance = summary_provenance_projection(&workspace, summary_id);
        let mut rows_per_import = std::collections::BTreeMap::<i64, usize>::new();
        for row in &provenance {
            *rows_per_import.entry(row.0).or_default() += 1;
        }
        assert!(
            !rows_per_import.is_empty() && rows_per_import.values().all(|count| *count == 1),
            "each import keeps one row for the canonical endpoint: {provenance:?}"
        );
    }

    #[test]
    #[hardwon(
        "d04c9b381fde: a dev-dependency cycle ordered a consumer before its provider and left its trait endpoint unnamed"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn dev_dependency_cycle_does_not_leave_a_consumers_trait_endpoint_open() {
        // `cycle_a` depends on `cycle_b` and `cycle_b` dev-depends on `cycle_a`,
        // as Vector's vector-config and vector-config-macros do. Every chain
        // crate depends on the next one and the last on `cycle_a`, so the chain
        // consumes the cycle. A dev-dependency is an input of the test targets,
        // not of the library, so it must not order the library units; otherwise
        // the whole chain lands in the unordered remainder, and a crate can be
        // derived before the crate whose trait it implements.
        const CHAIN: usize = 8;
        let mut members = vec!["\"cycle_a\"".to_owned(), "\"cycle_b\"".to_owned()];
        members.extend((0..CHAIN).map(|index| format!("\"chain_{index}\"")));
        let mut fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                format!(
                    "[workspace]\nmembers = [{}]\nresolver = \"2\"\n",
                    members.join(", ")
                ),
            )
            .file(
                "cycle_a/Cargo.toml",
                "[package]\nname = \"cycle_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\ncycle_b = { path = \"../cycle_b\" }\n",
            )
            .file("cycle_a/src/lib.rs", "pub fn a() {}\n")
            .file(
                "cycle_b/Cargo.toml",
                "[package]\nname = \"cycle_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dev-dependencies]\ncycle_a = { path = \"../cycle_a\" }\n",
            )
            .file("cycle_b/src/lib.rs", "pub fn b() {}\n");
        for index in 0..CHAIN {
            let next = if index + 1 < CHAIN {
                format!("chain_{}", index + 1)
            } else {
                "cycle_a".to_owned()
            };
            let source = if index + 1 < CHAIN {
                format!(
                    "pub trait Tr{index} {{}}\npub struct S{index};\nimpl {next}::Tr{next_index} for S{index} {{}}\n",
                    next_index = index + 1
                )
            } else {
                format!("pub trait Tr{index} {{}}\n")
            };
            fixture = fixture
                .file(
                    format!("chain_{index}/Cargo.toml"),
                    format!(
                        "[package]\nname = \"chain_{index}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                         [dependencies]\n{next} = {{ path = \"../{next}\" }}\n"
                    ),
                )
                .file(format!("chain_{index}/src/lib.rs"), source);
        }
        let fixture = fixture.build();
        let workspace = workspace_with_impl_row_oracle(&fixture);
        let summaries = live_summaries(&workspace);
        assert_eq!(
            summaries.len(),
            CHAIN + 2,
            "every unit publishes a summary: {:?}",
            summaries.keys().collect::<Vec<_>>()
        );
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let live_endpoints = |state: &str| -> Vec<(String, String)> {
            conn.prepare(
                "SELECT summaries.summary_id, endpoints.endpoint_role
                 FROM rust_resolution_unit_summary_trait_endpoints AS endpoints
                 JOIN resolution_unit_summary_versions AS versions
                   ON versions.summary_id = endpoints.summary_id AND versions.valid_until IS NULL
                 JOIN resolution_unit_summaries AS summaries
                   ON summaries.summary_id = versions.summary_id
                 WHERE endpoints.endpoint_state = ?1
                 ORDER BY summaries.summary_id, endpoints.endpoint_role",
            )
            .unwrap()
            .query_map([state], |row| {
                Ok((row.get::<_, i64>(0)?.to_string(), row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let resolved = live_endpoints("resolved");
        let unresolved = live_endpoints("unresolved");
        assert_eq!(
            resolved.len(),
            2 * (CHAIN - 1),
            "every chain impl names its subject and its trait: {resolved:?}"
        );
        assert!(
            unresolved.is_empty(),
            "no consumer was derived before its provider: {unresolved:?}"
        );
        let unavailable: Vec<(String, String)> = conn
            .prepare(
                "SELECT hex(summaries.unit_key), summaries.lang
                 FROM resolution_unit_summaries AS summaries
                 JOIN resolution_unit_summary_versions AS versions
                   ON versions.summary_id = summaries.summary_id AND versions.valid_until IS NULL
                 WHERE summaries.lang = 'rust' AND summaries.complete = 0",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            unavailable.is_empty(),
            "a dev-dependency derived later is consumed once it exists: {unavailable:?}"
        );
    }

    /// The integration test target `t` of `cycle_b` re-exports from `cycle_a`, which `cycle_b`
    /// dev-depends on and which depends on `cycle_b`. Its closure-binding read of
    /// `cycle_a` crosses a dev-dependency edge, which does not order the units, so
    /// the read can find `cycle_a` unsettled and is retried once it settles
    /// (#11173 D6c). The closure read skips the dependency-witness check, so that
    /// retry keeps the summary correct: after `cycle_a`'s output moves, the
    /// incremental store holds what a fresh store derives.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_closure_binding_read_across_a_dev_dependency_converges_to_the_fresh_store() {
        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"cycle_a\", \"cycle_b\"]\nresolver = \"2\"\n",
            )
            .file(
                "cycle_a/Cargo.toml",
                "[package]\nname = \"cycle_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\ncycle_b = { path = \"../cycle_b\" }\n",
            )
            .file("cycle_a/src/lib.rs", "pub fn a() {}\n")
            .file(
                "cycle_b/Cargo.toml",
                "[package]\nname = \"cycle_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dev-dependencies]\ncycle_a = { path = \"../cycle_a\" }\n",
            )
            .file("cycle_b/src/lib.rs", "pub fn b() {}\n")
            .file("cycle_b/tests/t.rs", "pub use cycle_a::a;\n")
            .build();
        // Every live summary, by crate and target kind: (output digest, the
        // dependency outputs it recorded, its effective bindings).
        type Published = BTreeMap<(String, String), (Vec<u8>, Vec<Vec<u8>>, BindingProjection)>;
        let state = |workspace: &WorkspaceAnalyzer| -> Published {
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            let rows: Vec<(String, String, i64, Vec<u8>)> = conn
                .prepare(
                    "SELECT topology.crate_name, topology.target_kind, summaries.summary_id,
                            summaries.interface_digest
                     FROM rust_crate_versions AS crate_versions
                     JOIN rust_crate_topologies AS topology USING(topology_id)
                     JOIN resolution_unit_summary_versions AS versions
                       ON versions.unit_key = crate_versions.crate_key AND versions.valid_until IS NULL
                     JOIN resolution_unit_summaries AS summaries
                       ON summaries.summary_id = versions.summary_id
                     WHERE crate_versions.valid_until IS NULL
                       AND summaries.publication_state = 'complete'",
                )
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            rows.into_iter()
                .map(|(name, kind, summary_id, output)| {
                    let mut recorded: Vec<Vec<u8>> = conn
                        .prepare(
                            "SELECT consumed_interface_digest
                             FROM resolution_unit_summary_dependencies WHERE summary_id = ?1",
                        )
                        .unwrap()
                        .query_map([summary_id], |row| row.get(0))
                        .unwrap()
                        .collect::<rusqlite::Result<_>>()
                        .unwrap();
                    recorded.sort();
                    let bindings = summary_binding_projection(workspace, summary_id);
                    ((name, kind), (output, recorded, bindings))
                })
                .collect()
        };
        let mut workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let initial = state(&workspace);
        let test_target = ("t".to_owned(), "test".to_owned());
        let lib = ("cycle_a".to_owned(), "lib".to_owned());
        assert!(initial.contains_key(&test_target), "{:?}", initial.keys());
        assert!(
            initial[&test_target]
                .2
                .iter()
                .any(|binding| binding.1 == "a"),
            "the test target binds the re-exported name: {:?}",
            initial[&test_target].2
        );

        let file = fixture.file("cycle_a/src/lib.rs");
        file.write("pub fn a() {}\npub fn extra() {}\n").unwrap();
        workspace = workspace.update(&BTreeSet::from([file]));
        let incremental = state(&workspace);
        assert_ne!(
            initial[&lib].0, incremental[&lib].0,
            "cycle_a interface moved"
        );
        assert!(
            incremental[&test_target].1.contains(&incremental[&lib].0),
            "the test target recorded cycle_a's final interface: {:?}",
            incremental[&test_target].1
        );
        let fresh = state(&fixture.workspace_analyzer(AnalyzerConfig::default()));
        assert_eq!(incremental, fresh, "incremental equals a fresh store");
    }

    #[test]
    fn impl_children_of_one_same_named_type_among_many_units_are_its_own() {
        // Twelve crates each declare `Widget`, with an inherent and a trait impl in another file. The
        // children of one crate's `Widget` are that crate's impl members only: the
        // reader finds impls by the declaration they name, not by the type's spelling.
        use brokk_bifrost_core::analyzer::model::CodeUnitType;

        const CRATES: usize = 12;
        let members = (0..CRATES)
            .map(|index| format!("\"unit_{index}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let mut fixture = InlineTestProject::new().file(
            "Cargo.toml",
            format!("[workspace]\nmembers = [{members}]\nresolver = \"2\"\n"),
        );
        for index in 0..CRATES {
            fixture = fixture
                .file(
                    format!("unit_{index}/Cargo.toml"),
                    format!(
                        "[package]\nname = \"unit_{index}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                    ),
                )
                .file(
                    format!("unit_{index}/src/lib.rs"),
                    "pub struct Widget;\npub trait Tr { fn t(&self); }\nmod impls;\n",
                )
                // The impls are in a second file, so their members are cross-file children.
                .file(
                    format!("unit_{index}/src/impls.rs"),
                    format!(
                        "use crate::{{Tr, Widget}};\n\
                         impl Widget {{ pub fn inherent_{index}() {{}} }}\n\
                         impl Tr for Widget {{ fn t(&self) {{}} fn trait_{index}(&self) {{}} }}\n"
                    ),
                );
        }
        let fixture = fixture.build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let widgets = analyzer
            .get_all_declarations()
            .into_iter()
            .filter(|unit| unit.kind() == CodeUnitType::Class && unit.identifier() == "Widget")
            .collect::<Vec<_>>();
        assert_eq!(widgets.len(), CRATES, "{widgets:?}");
        for widget in widgets {
            let path = brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                widget.source().rel_path(),
            );
            let index: usize = path
                .strip_prefix("unit_")
                .and_then(|rest| rest.split('/').next())
                .and_then(|number| number.parse().ok())
                .expect("fixture crate path");
            let mut names = analyzer
                .direct_children(&widget)
                .into_iter()
                .filter(|child| child.is_function())
                .map(|child| child.identifier().to_owned())
                .collect::<Vec<_>>();
            names.sort();
            let mut expected = vec![
                format!("inherent_{index}"),
                format!("trait_{index}"),
                "t".to_owned(),
            ];
            expected.sort();
            assert_eq!(names, expected, "{path}");
        }
    }

    fn widget_declaration(
        workspace: &WorkspaceAnalyzer,
    ) -> brokk_bifrost_core::analyzer::model::CodeUnit {
        use brokk_bifrost_core::analyzer::model::CodeUnitType;

        workspace
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.kind() == CodeUnitType::Class && unit.identifier() == "Widget")
            .expect("fixture declares Widget")
    }

    fn widget_children_for(
        workspace: &WorkspaceAnalyzer,
        widget: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> (bool, Vec<String>) {
        use crate::analyzer::{RustAnalyzer, resolve_analyzer};

        let analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
        let children = analyzer.inner.direct_children_limited(widget, 32);
        let mut names = children
            .rows
            .iter()
            .filter(|unit| unit.is_function())
            .map(|unit| unit.identifier().to_owned())
            .collect::<Vec<_>>();
        names.sort();
        (children.complete, names)
    }

    /// The children `Widget` gets from its impls, and whether they are complete.
    pub(in crate::engine_tests) fn widget_children(
        workspace: &WorkspaceAnalyzer,
    ) -> (bool, Vec<String>) {
        let widget = widget_declaration(workspace);
        widget_children_for(workspace, &widget)
    }

    /// A one-crate project whose `Widget` is declared in `lib.rs` and impl'd in `impls.rs`.
    fn widget_workspace(
        impls: &str,
    ) -> (
        brokk_bifrost_analysis::inline_project::BuiltInlineTestProject,
        WorkspaceAnalyzer,
    ) {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub struct Widget;\npub trait Tr {}\nmod impls;\n",
            )
            .file("src/impls.rs", impls)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        (project, workspace)
    }

    /// The inventory readiness projection before the topology bits moved onto the
    /// summary publication (#11173 M6b), kept to compare reasons on real stores.
    const TOPOLOGY_READINESS: &str = "SELECT
 EXISTS(SELECT 1 FROM selected_workspace_revisions WHERE lang='rust'),
 NOT EXISTS(SELECT 1 FROM selected_workspace_file_versions f
 LEFT JOIN live_workspace_files live ON live.file_id=f.file_version_id
 LEFT JOIN source_fact_manifests seal ON seal.blob_id=live.blob_id
 WHERE f.lang='rust' AND (live.blob_id IS NULL OR seal.publication_state IS NOT 'complete')),
 NOT EXISTS(SELECT 1 FROM selected_workspace_revisions s
 CROSS JOIN workspace_source_refusals r ON r.workspace_id=s.workspace_id AND r.lang=s.lang AND r.generation=s.generation
 WHERE s.lang='rust' AND r.valid_from<=s.revision AND (r.valid_until IS NULL OR s.revision<r.valid_until)),
 NOT EXISTS(SELECT 1 FROM live_workspace_files live
 WHERE live.lang='rust' AND NOT EXISTS(
 SELECT 1 FROM resolution_unit_summary_members m
 JOIN selected_rust_unit_summaries u ON u.summary_id=m.summary_id
 WHERE m.blob_id=live.blob_id AND m.rel_path=live.rel_path)),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 JOIN resolution_unit_summaries s ON s.summary_id=u.summary_id
 WHERE s.derivation_identity<>?1 OR s.publication_state<>'complete'),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 JOIN rust_crate_topologies t ON t.topology_id=u.topology_id
 WHERE t.publication_state<>'complete'),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 LEFT JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=u.summary_id
 WHERE c.inventory_complete IS NOT 1),
 NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u
 JOIN rust_crate_topologies t ON t.topology_id=u.topology_id
 WHERE t.inventory_complete<>1)
 AND NOT EXISTS(SELECT 1 FROM selected_workspace_revisions s
 JOIN rust_package_route_versions p ON p.workspace_id=s.workspace_id AND p.generation=s.generation
  AND p.valid_from<=s.revision AND (p.valid_until IS NULL OR s.revision<p.valid_until)
 JOIN rust_package_unavailable_targets u ON u.route_set_id=p.route_set_id
 WHERE s.lang='rust')
";

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: compares two readiness projections on one selected reader"
    )]
    fn inventory_readiness_from_summaries_matches_the_topology_projection() {
        use brokk_bifrost_analysis::analyzer::store::{
            rust_inventory::readiness_sql,
            rust_unit_summaries::rust_unit_summary_derivation_identity,
        };

        let readiness = |workspace: &WorkspaceAnalyzer| {
            let store = workspace.store().unwrap();
            let analyzer = crate::analyzer::resolve_analyzer::<crate::analyzer::RustAnalyzer>(
                workspace.analyzer(),
            )
            .unwrap();
            let snapshots = analyzer.inner.selected_workspace_snapshots();
            let conn = store.read_conn_for_workspace(snapshots.as_ref()).unwrap();
            let bits = |sql: &str| {
                conn.query_row(sql, [rust_unit_summary_derivation_identity()], |row| {
                    (0..8)
                        .map(|column| row.get::<_, bool>(column))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
            };
            (bits(TOPOLOGY_READINESS), bits(readiness_sql()))
        };
        let manifest = |name: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        };
        let complete = InlineTestProject::new()
            .file("Cargo.toml", manifest("app"))
            .file("src/lib.rs", "pub struct W;\npub trait Tr {}\nmod impls;\n")
            .file("src/impls.rs", "use crate::{Tr, W};\nimpl Tr for W {}\n")
            .build();
        // One complete crate and one whose module inventory has an unplaced module.
        let mixed = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"good\", \"open\"]\nresolver = \"2\"\n",
            )
            .file("good/Cargo.toml", manifest("good"))
            .file("good/src/lib.rs", "pub struct G;\n")
            .file("open/Cargo.toml", manifest("open"))
            .file("open/src/lib.rs", "pub struct O;\nmod missing;\n")
            .build();
        let mut seen = BTreeSet::new();
        for (label, project, damage) in [
            ("complete", &complete, None),
            ("unplaced module", &mixed, None),
            // A unit whose generic publication row is gone is not selected:
            // its files lose membership in both projections.
            (
                "missing crosswalk",
                &complete,
                Some("DELETE FROM rust_resolution_unit_summary_versions"),
            ),
        ] {
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            if let Some(sql) = damage {
                rewrite_summary_rows(&workspace, sql);
            }
            let (old, new) = readiness(&workspace);
            assert_eq!(new, old, "{label}");
            seen.insert((label, new));
        }
        // The cases exercise the moved bits in both states.
        let bits = seen
            .iter()
            .map(|(_, bits)| bits.clone())
            .collect::<Vec<_>>();
        assert!(bits.iter().any(|bits| !bits[7]), "{seen:?}");
        assert!(bits.iter().any(|bits| bits[7] && bits[5]), "{seen:?}");
        assert!(bits.iter().any(|bits| !bits[3]), "{seen:?}");
    }

    #[test]
    #[hardwon(
        "#11173: a publication can be withdrawn between filling the Rust selection and opening the read"
    )]
    fn impl_children_refuse_a_selection_withdrawn_before_its_read() {
        use brokk_bifrost_analysis::analyzer::store::rust_impl_children::after_impl_child_selection_for_test;

        let (_project, workspace) =
            widget_workspace("use crate::{Tr, Widget};\nimpl Tr for Widget { fn known() {} }\n");
        assert_eq!(
            widget_children(&workspace),
            (true, vec!["known".to_owned()])
        );
        // Between filling the selection and the read, withdraw the crate's
        // selected publication and advance the epoch.
        let withdrawn = std::rc::Rc::new(std::cell::Cell::new(0));
        let observed = std::rc::Rc::clone(&withdrawn);
        after_impl_child_selection_for_test(move |store| {
            let rows = store
                .conn
                .execute(|conn| {
                    let _fixture =
                        brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(
                            conn,
                        );
                    Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>(
                        conn.execute("DELETE FROM rust_resolution_unit_summary_versions", [])?,
                    )
                })
                .unwrap();
            observed.set(rows);
        });
        let (complete, names) = widget_children(&workspace);
        assert_eq!(
            withdrawn.get(),
            1,
            "the hook withdrew the one Rust publication"
        );
        assert_eq!(
            names,
            Vec::<String>::new(),
            "no child of the replaced selection is returned"
        );
        assert!(
            !complete,
            "the lost publication makes the answer incomplete, not empty and complete"
        );
        // A new lookup rebinding to the changed epoch still has no subject.
        assert_eq!(widget_children(&workspace), (false, Vec::new()));
    }

    #[test]
    #[hardwon("#11173: a withdrawn Rust publication must make impl children incomplete")]
    fn impl_children_are_incomplete_when_a_publication_is_missing() {
        let (_project, workspace) =
            widget_workspace("use crate::{Tr, Widget};\nimpl Tr for Widget { fn known() {} }\n");
        // No selected summary holds the crate's files or names the subject.
        rewrite_summary_rows(
            &workspace,
            "DELETE FROM rust_resolution_unit_summary_versions",
        );
        for _ in 0..2 {
            assert_eq!(widget_children(&workspace), (false, Vec::new()));
        }
    }

    #[test]
    #[hardwon("#11173: repeated impl-child reads must preserve the retained Rust selection")]
    fn impl_children_reuse_the_retained_selection() {
        let (_project, workspace) =
            widget_workspace("use crate::{Tr, Widget};\nimpl Tr for Widget { fn known() {} }\n");
        let store = workspace.store().unwrap();
        for _ in 0..2 {
            assert_eq!(
                widget_children(&workspace),
                (true, vec!["known".to_owned()])
            );
        }
        let warm = store.workspace_selection_counts_for_test();
        for _ in 0..3 {
            assert_eq!(
                widget_children(&workspace),
                (true, vec!["known".to_owned()])
            );
        }
        assert_eq!(
            store.workspace_selection_counts_for_test(),
            warm,
            "repeated lookups on an unchanged snapshot rewrite no selection rows"
        );
    }

    #[test]
    #[hardwon(
        "#14741: a newer reconcile cannot certify the impl children of a pinned older revision"
    )]
    fn impl_children_require_current_owners_at_the_pinned_revision() {
        use brokk_bifrost_analysis::analyzer::store::rust_impl_children::take_impl_child_owner_admissions_for_test as admissions;

        let (project, workspace) =
            widget_workspace("use crate::{Tr, Widget};\nimpl Tr for Widget { fn known() {} }\n");
        let assert_admissions = |admitted| {
            let evaluated = admissions();
            // One publication owns both the declaration and its impl.
            assert_eq!(
                evaluated
                    .iter()
                    .map(|owner| owner.is_subject)
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from([false, true]),
                "{evaluated:?}"
            );
            assert!(
                evaluated.iter().all(|owner| owner.admitted == admitted),
                "{evaluated:?}"
            );
        };

        admissions();
        // Keep `Widget` before the update: after a newer reconcile, #15123's
        // latest-reconcile hydration gate withholds declarations on the older
        // pinned revision before impl-child owner admission runs (#14741 tracks
        // moving placement consumers to #15374's exact per-revision receipt).
        let pinned_widget = widget_declaration(&workspace);
        assert_eq!(
            widget_children_for(&workspace, &pinned_widget),
            (true, vec!["known".to_owned()])
        );
        assert_admissions(true);

        let impls = project.file("src/impls.rs");
        impls
            .write("use crate::{Tr, Widget};\nimpl Tr for Widget { fn known() {} fn added() {} }\n")
            .unwrap();
        let updated = workspace.update(&BTreeSet::from([impls]));
        assert_eq!(
            widget_children(&updated),
            (true, vec!["added".to_owned(), "known".to_owned()])
        );
        assert_admissions(true);
        // Currentness requires feature discovery certified at the exact
        // selected revision. The newer reconcile replaced that marker.
        assert_eq!(
            widget_children_for(&workspace, &pinned_widget),
            (false, Vec::new())
        );
        assert_admissions(false);

        // Keep the current revision's publication and reconcile marker, but
        // change the recorded input so both owner roles fail currentness.
        rewrite_summary_rows(
            &updated,
            "UPDATE rust_snapshot_manifest_set_digests
             SET manifest_set_digest=zeroblob(32) WHERE state='computed'",
        );
        assert_eq!(widget_children(&updated), (false, Vec::new()));
        assert_admissions(false);
    }

    #[test]
    #[hardwon(
        "#11904: members of a trait impl whose trait is unresolved were missing from the subject's children"
    )]
    fn impl_children_unresolved_traits_keep_subject_members() {
        use crate::analyzer::{RustAnalyzer, resolve_analyzer};

        for (source, member) in [
            (
                "impl std::fmt::Display for D { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { todo!() } }",
                "fmt",
            ),
            ("use unknown::*; impl Missing for D { fn m(&self) {} }", "m"),
        ] {
            let project = InlineTestProject::new()
                .file("Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nunknown = { path = \"absent\" }\n")
                .file("src/lib.rs", "pub struct D; mod impls;")
                .file("src/impls.rs", format!("use crate::D; {source}"))
                .build();
            let workspace = workspace_with_impl_row_oracle(&project);
            let analyzer = resolve_analyzer::<RustAnalyzer>(workspace.analyzer()).unwrap();
            let owner = workspace
                .analyzer()
                .get_all_declarations()
                .into_iter()
                .find(|unit| unit.identifier() == "D")
                .unwrap();
            let children = analyzer.inner.direct_children_limited(&owner, 32);
            let names = children
                .rows
                .iter()
                .filter(|unit| unit.is_function())
                .map(|unit| unit.identifier().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(names, vec![member.to_owned()], "{source}");
            assert!(children.complete, "{source}");
        }
    }

    fn rewrite_summary_rows(workspace: &WorkspaceAnalyzer, sql: &'static str) {
        workspace
            .store()
            .unwrap()
            .conn
            .execute(move |conn| {
                let _fixture =
                    brokk_bifrost_analysis::analyzer::store::sealed_families::Fixture::new(conn);
                conn.execute_batch(sql)?;
                Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>(())
            })
            .expect("rewrite published summary rows");
    }

    #[test]
    #[hardwon(
        "#11173: an impl the summary cannot attribute to its owner left an empty Complete child list"
    )]
    fn impl_children_are_incomplete_when_an_impl_cannot_be_attributed_to_the_owner() {
        // The impls are in a second file: members in the owner's own file are file-state
        // children and never reach the summaries.
        let resolved = "use crate::{Tr, Widget};\nimpl Tr for Widget { fn known() {} }\n";
        // Control: every impl resolves, so the children are complete.
        let (_project, workspace) = widget_workspace(resolved);
        assert_eq!(
            widget_children(&workspace),
            (true, vec!["known".to_owned()])
        );

        // A trait no route binds (std or another external trait) is not a gap: no
        // workspace declaration exists for it. Its members belong to the resolved subject.
        let (_project, workspace) = widget_workspace(&format!(
            "{resolved}impl Clone for Widget {{ fn clone(&self) -> Self {{ Widget }} }}\n"
        ));
        assert_eq!(
            widget_children(&workspace),
            (true, vec!["clone".to_owned(), "known".to_owned()])
        );

        // A trait a route bound but the summary could not name: its impl's members
        // are still listed through the resolved subject.
        let (_project, workspace) = widget_workspace(resolved);
        rewrite_summary_rows(
            &workspace,
            "UPDATE rust_resolution_unit_summary_trait_endpoints
             SET endpoint_state='unresolved', target_unit_key=NULL, target_identity_id=NULL,
                 local_target_member_ordinal=NULL, dependency_ordinal=NULL,
                 unresolved_spelling='Tr', unresolved_reason='bound_without_declaration'
             WHERE endpoint_role='trait'",
        );
        let (complete, names) = widget_children(&workspace);
        assert!(
            complete,
            "an unnamed trait endpoint does not hide children: {names:?}"
        );
        assert_eq!(names, vec!["known".to_owned()]);

        // The subject endpoint the summary could not name, as a unit derived on a
        // dependency cycle leaves it: unresolved, with only its spelling.
        let (_project, workspace) = widget_workspace(resolved);
        rewrite_summary_rows(
            &workspace,
            "UPDATE rust_resolution_unit_summary_trait_endpoints
             SET endpoint_state='unresolved', target_unit_key=NULL, target_identity_id=NULL,
                 local_target_member_ordinal=NULL, dependency_ordinal=NULL,
                 unresolved_spelling='Widget', unresolved_reason='bound_without_declaration'
             WHERE endpoint_role='subject'",
        );
        let (complete, names) = widget_children(&workspace);
        assert!(
            !complete,
            "an unnamed subject endpoint hides children: {names:?}"
        );
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    #[hardwon("#11173: an aliased bound subject silently lost impl children on a dependency cycle")]
    fn impl_children_alias_bound_without_declaration_is_incomplete() {
        let (_project, workspace) = widget_workspace(
            "use crate::{Tr, Widget as Alias};\nimpl Tr for Alias { fn made() {} }\n",
        );
        assert_eq!(widget_children(&workspace), (true, vec!["made".to_owned()]));
        // Reuse D2's dependency-cycle mirror shape: the provider had no live
        // summary when the consumer was derived. The seek name is the target,
        // while the source relation still spells Alias.
        rewrite_summary_rows(
            &workspace,
            "UPDATE rust_resolution_unit_summary_trait_endpoints
             SET endpoint_state='unresolved', target_unit_key=NULL, target_identity_id=NULL,
                 local_target_member_ordinal=NULL, dependency_ordinal=NULL,
                 unresolved_spelling='Widget', unresolved_reason='bound_without_declaration'
             WHERE endpoint_role='subject'",
        );
        let (complete, names) = widget_children(&workspace);
        assert!(!complete, "{names:?}");
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    #[hardwon("#11173: cfg alternative subjects each received the same trait impl as Complete")]
    fn impl_children_of_an_ambiguous_trait_subject_are_incomplete() {
        let (_project, workspace) =
            widget_workspace("use crate::{Tr, Widget};\nimpl Tr for Widget { fn made() {} }\n");
        assert_eq!(widget_children(&workspace), (true, vec!["made".to_owned()]));
        // Two declaration exports carry the subject's name (cfg alternatives
        // in one module): its identity is per spelling, so the trait impl
        // cannot be attributed to either declaration.
        rewrite_summary_rows(
            &workspace,
            "INSERT INTO rust_resolution_unit_summary_exports(
                 summary_id, module_path, namespace, name, identity_id, visibility,
                 restricted_module_path, origin, declaration_member_ordinal, declaration_site,
                 alias_dependency_ordinal, target_unit_key, alias_identity_id,
                 target_module_path, target_name, declaration_kind)
             SELECT summary_id, module_path, namespace, name, identity_id, visibility,
                    restricted_module_path, origin, declaration_member_ordinal,
                    declaration_site + 1000, alias_dependency_ordinal, target_unit_key,
                    alias_identity_id, target_module_path, target_name, declaration_kind
             FROM rust_resolution_unit_summary_exports
             WHERE name='Widget' AND origin='declaration';",
        );
        let (complete, names) = widget_children(&workspace);
        assert!(
            !complete,
            "an ambiguous trait subject must be incomplete: {names:?}"
        );
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    fn a_foreign_inherent_subject_resolves_only_through_exactly_one_export() {
        let (_project, workspace) =
            widget_workspace("use crate::Widget;\nimpl Widget { fn made() {} }\n");
        assert_eq!(widget_children(&workspace), (true, vec!["made".to_owned()]));

        // One export carries the name form: the impl is attributed to it.
        rewrite_summary_rows(
            &workspace,
            "UPDATE rust_resolution_unit_summary_inherent_impls
             SET subject_form='foreign', subject_member_ordinal=NULL, subject_site=NULL,
                 subject_unit_key=(SELECT unit_key FROM resolution_unit_summaries
                                   WHERE summary_id=rust_resolution_unit_summary_inherent_impls.summary_id),
                 subject_module_path='crate', subject_kind='declaration', subject_namespace='type',
                 subject_name='Widget', subject_origin='declaration';",
        );
        assert_eq!(widget_children(&workspace), (true, vec!["made".to_owned()]));

        // Two exports carry it (cfg alternatives): neither can claim the impl.
        rewrite_summary_rows(
            &workspace,
            "INSERT INTO rust_resolution_unit_summary_exports(
                 summary_id, module_path, namespace, name, identity_id, visibility,
                 restricted_module_path, origin, declaration_member_ordinal, declaration_site,
                 alias_dependency_ordinal, target_unit_key, alias_identity_id,
                 target_module_path, target_name, declaration_kind)
             SELECT summary_id, module_path, namespace, name, identity_id, visibility,
                    restricted_module_path, origin, declaration_member_ordinal,
                    declaration_site + 1000, alias_dependency_ordinal, target_unit_key,
                    alias_identity_id, target_module_path, target_name, declaration_kind
             FROM rust_resolution_unit_summary_exports
             WHERE name='Widget' AND origin='declaration';",
        );
        let (complete, names) = widget_children(&workspace);
        assert!(
            !complete,
            "an ambiguous name form must be incomplete: {names:?}"
        );
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    #[ignore = "operator measurement: needs BIFROST_RUST_UNIT_SUMMARY_CORPUS, a writable Rust repository copy"]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn measure_rust_unit_summary_reconcile_on_a_corpus() {
        use std::sync::Arc;
        use std::time::Instant;

        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_core::analyzer::model::ProjectFile;

        use brokk_bifrost_core::analyzer::project::TestProject;

        let root = std::path::PathBuf::from(
            std::env::var("BIFROST_RUST_UNIT_SUMMARY_CORPUS")
                .expect("BIFROST_RUST_UNIT_SUMMARY_CORPUS names a writable Rust repository copy"),
        )
        .canonicalize()
        .unwrap();
        let project: Arc<dyn brokk_bifrost_core::analyzer::project::Project> =
            Arc::new(TestProject::new(root.clone(), Language::Rust));
        let started = Instant::now();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("build the real Rust workspace");
        eprintln!("MEASURE Rust fresh build {:?}", started.elapsed());

        let report_rows = |label: &str, workspace: &WorkspaceAnalyzer| {
            let store = workspace.store().unwrap();
            let conn = store.read_conn().unwrap();
            let mut statement = conn
                .prepare(
                    "SELECT topology.crate_name, summaries.summary_id,
                       2
                       + (SELECT count(*) FROM resolution_unit_summary_members AS members
                          WHERE members.summary_id = summaries.summary_id)
                       + (SELECT count(*) FROM resolution_unit_summary_dependencies AS dependencies
                          WHERE dependencies.summary_id = summaries.summary_id)
                       + (SELECT count(*) FROM resolution_unit_summary_reads AS reads
                          WHERE reads.summary_id = summaries.summary_id)
                       + (SELECT count(*) FROM resolution_unit_summary_exports AS exports
                          WHERE exports.summary_id = summaries.summary_id)
                       + (SELECT count(*) FROM resolution_unit_summary_imports AS imports
                          WHERE imports.summary_id = summaries.summary_id)
                       + (SELECT count(*) FROM rust_resolution_unit_summary_gaps AS gaps
                          WHERE gaps.summary_id = summaries.summary_id)
                     FROM rust_crate_versions AS topology_versions
                     JOIN rust_crate_topologies AS topology USING(topology_id)
                     JOIN resolution_unit_summary_versions AS summary_versions
                       ON summary_versions.workspace_id = topology_versions.workspace_id
                      AND summary_versions.lang = topology_versions.lang
                      AND summary_versions.generation = topology_versions.generation
                      AND summary_versions.unit_key = topology_versions.crate_key
                      AND summary_versions.valid_until IS NULL
                     JOIN resolution_unit_summaries AS summaries
                       ON summaries.summary_id = summary_versions.summary_id
                     WHERE topology_versions.lang = 'rust'
                       AND topology_versions.valid_until IS NULL
                       AND topology.publication_state = 'complete'
                     ORDER BY topology.crate_name, topology.target_kind",
                )
                .unwrap();
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!("MEASURE {label} summary rows per crate: {rows:?}");
            rows
        };

        let fresh = report_rows("fresh", &workspace);
        assert!(
            !fresh.is_empty(),
            "the Rust workspace published no summaries"
        );
        let store = workspace.store().unwrap();
        let member = store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT rel_path FROM resolution_unit_summary_members
                 ORDER BY rel_path LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap();
        let path = root.join(&member);
        let mut source = std::fs::read_to_string(&path).unwrap();
        source.push_str("\n// Rust unit summary measurement edit\n");
        std::fs::write(&path, source).unwrap();
        let started = Instant::now();
        let updated = workspace.update(&BTreeSet::from([ProjectFile::new(
            root.clone(),
            std::path::PathBuf::from(&member),
        )]));
        eprintln!(
            "MEASURE Rust one-file edit/update {:?} ({member})",
            started.elapsed()
        );
        let after = report_rows("one-file-edit", &updated);
        let fresh_summary_ids = fresh
            .iter()
            .map(|(_, summary_id, _)| *summary_id)
            .collect::<BTreeSet<_>>();
        let derived = after
            .iter()
            .filter(|(_, summary_id, _)| !fresh_summary_ids.contains(summary_id))
            .map(|(crate_name, summary_id, rows)| (crate_name.clone(), *summary_id, *rows))
            .collect::<Vec<_>>();
        eprintln!("MEASURE Rust one-file edit derived crate summaries: {derived:?}");
        assert_eq!(
            derived.len(),
            1,
            "a body-only edit should derive its crate summary and no dependents"
        );
    }

    #[test]
    #[hardwon("#5898: scoped ambiguity must not hide a mixed unresolved-glob inventory")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn mixed_ambiguity_and_glob_gap_declines_incremental_import_batch() {
        use crate::analyzer::{RustAnalyzer, resolve_analyzer};
        use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='mixed_inventory'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "mod one; mod two; use one::*; use two::*; pub fn run() { shadowed(); }\n",
            )
            .file("src/one.rs", "pub fn shadowed() {}\n")
            .file("src/two.rs", "pub fn other() {}\n")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        // Simulate two independent producers sharing a rendered gap subject.
        // The additional evidence represents an unresolved glob boundary; an
        // existential check for ambiguity would wrongly discharge that boundary.
        workspace.store().unwrap().conn.execute(|conn| {
            conn.execute_batch(
                "CREATE TEMP TRIGGER mixed_inventory AFTER INSERT ON rust_resolution_unit_summary_gaps
                 WHEN NEW.subject = 'crate::shadowed' AND NEW.gap_kind = 'open_export_inventory'
                 BEGIN
                   UPDATE rust_resolution_unit_summary_gaps
                   SET detail = jsonb_insert(detail, '$.evidence[#]', json_object(
                     'reason', 'OpenBoundary', 'namespace', 'value', 'member_blob', 0,
                     'binder_scope', 0, 'boundary', 'external_declared_unindexed',
                     'import_paths', json_array(json_array('unindexed'))))
                   WHERE summary_id = NEW.summary_id AND gap_kind = NEW.gap_kind
                     AND subject = NEW.subject;
                 END;",
            )?;
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        fixture
            .file("src/two.rs")
            .write("pub fn other() {} pub fn shadowed() {}\n")
            .unwrap();
        let changed = workspace.update(&BTreeSet::from([fixture.file("src/two.rs")]));
        {
            let conn = changed.store().unwrap().read_conn().unwrap();
            let rows: Vec<(bool, String, String, i64)> = conn.prepare(
                "SELECT completeness.complete, completeness.gap_kind, completeness.gap_subject,
                        json_array_length(gaps.detail, '$.evidence')
                 FROM resolution_unit_summary_versions AS version
                 JOIN rust_resolution_unit_summary_binding_completeness AS completeness USING(summary_id)
                 JOIN rust_resolution_unit_summary_gaps AS gaps USING(summary_id)
                 WHERE version.valid_until IS NULL AND gaps.gap_kind = 'open_export_inventory'
                   AND gaps.subject = 'crate::shadowed'",
            ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
                .unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert_eq!(rows, vec![(true, "complete".into(), "".into(), 2); 3]);
        }
        let analyzer = resolve_analyzer::<RustAnalyzer>(changed.analyzer()).unwrap();
        let completeness = changed
            .store()
            .unwrap()
            .rust_summary_binding_completeness_rows(
                &analyzer.inner.selected_workspace_snapshots(),
                &[
                    "src/lib.rs".into(),
                    "src/one.rs".into(),
                    "src/two.rs".into(),
                ],
            )
            .unwrap();
        assert_eq!(
            completeness
                .iter()
                .map(|row| (row.rel_path.as_str(), row.complete))
                .collect::<Vec<_>>(),
            vec![
                ("src/lib.rs", false),
                ("src/one.rs", false),
                ("src/two.rs", false)
            ],
        );
        let client = fixture.file("src/lib.rs");
        let selected = crate::hash::HashMap::from_iter([(client.clone(), vec![1])]);
        let mut visited = Vec::new();
        assert!(
            analyzer
                .for_each_import_edge_facts_from_infos(
                    &[fixture.file("src/two.rs"), client],
                    None,
                    &selected,
                    None,
                    &mut |file, _| {
                        visited.push(file.clone());
                        true
                    },
                )
                .is_none()
        );
        assert!(
            visited.is_empty(),
            "an incomplete batch publishes no edges: {visited:?}"
        );
    }
}

#[cfg(test)]
mod included_impl_subject_placement {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#7226: rust_crate_unresolved_trait_impls keyed no placing module, so two module placements of one included impl kept one row"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn included_impl_subjects_preserve_module_placement() {
        let project = InlineTestProject::new()
            .file("Cargo.toml", "[package]\nname='placed_impl'\nversion='0.1.0'\nedition='2021'\n")
            .file("src/lib.rs", "pub mod one { pub struct W; include!(\"shared.rs\"); }\npub mod two { pub struct W; include!(\"shared.rs\"); }\n")
            .file("src/shared.rs", "impl std::ops::Deref for W { type Target = u8; fn deref(&self) -> &u8 { &0 } }\n")
            .build();
        let workspace = super::tests::workspace_with_impl_row_oracle(&project);
        let store = workspace.store().unwrap();
        let conn = store.read_conn().unwrap();
        let subjects = conn
            .prepare(
                "SELECT endpoint.owner_module_path, target.module_path, target.name
             FROM rust_resolution_unit_summary_trait_endpoints AS endpoint
             JOIN resolution_unit_summary_versions AS versions USING(summary_id)
             JOIN rust_resolution_unit_summary_exports AS target
               ON target.summary_id=endpoint.summary_id
              AND target.identity_id=endpoint.target_identity_id
              AND target.module_path=endpoint.target_module_path
              AND target.namespace='type' AND target.origin='declaration'
             WHERE versions.valid_until IS NULL AND endpoint.endpoint_role='subject'
               AND endpoint.endpoint_state='resolved'
             ORDER BY endpoint.owner_module_path, target.module_path",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            subjects,
            vec![
                (
                    "crate::one".to_owned(),
                    "crate::one".to_owned(),
                    "W".to_owned()
                ),
                (
                    "crate::two".to_owned(),
                    "crate::two".to_owned(),
                    "W".to_owned()
                ),
            ]
        );
    }

    #[test]
    #[hardwon(
        "#14990: trait-endpoint differential census overcounted an inline impl under its include host role"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn included_inline_module_trait_impl_matches_differential_census() {
        let project = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[package]\nname='enum_probe'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file(
                "src/lib.rs",
                "include!(\"gen.rs\");\npub trait Marker {}\npub struct Top;\n\
                 pub mod host_a { include!(\"shared.rs\"); }\n\
                 pub mod host_b { include!(\"shared.rs\"); }\n",
            )
            .file(
                "src/gen.rs",
                "impl crate::Marker for crate::Top {}\n\
                 pub mod nested {\n\
                     pub struct X;\n\
                     impl crate::Marker for X {}\n\
                 }\n",
            )
            .file(
                "src/shared.rs",
                "pub struct Z;\nimpl crate::Marker for Z {}\n\
                 pub mod inner {\n\
                     pub struct Y;\n\
                     impl crate::Marker for Y {}\n\
                 }\n",
            )
            .build();
        let workspace = super::tests::workspace_with_impl_row_oracle(&project);
        let store = workspace.store().unwrap();
        store.assert_rust_summary_differential_for_test();
        let conn = store.read_conn().unwrap();
        let rows = conn
            .prepare(
                "SELECT endpoint.owner_module_path, member.source_role, target.name
                 FROM rust_resolution_unit_summary_trait_endpoints AS endpoint
                 JOIN resolution_unit_summary_versions AS versions USING(summary_id)
                 JOIN resolution_unit_summary_members AS member
                   ON member.summary_id = endpoint.summary_id
                  AND member.member_ordinal = endpoint.member_ordinal
                 JOIN rust_resolution_unit_summary_exports AS target
                   ON target.summary_id = endpoint.summary_id
                  AND target.identity_id = endpoint.target_identity_id
                  AND target.module_path = endpoint.target_module_path
                  AND target.namespace = 'type' AND target.origin = 'declaration'
                 WHERE versions.valid_until IS NULL
                   AND endpoint.endpoint_role = 'subject'
                   AND endpoint.endpoint_state = 'resolved'
                 ORDER BY endpoint.owner_module_path, member.source_role, target.name",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("crate".to_owned(), "include".to_owned(), "Top".to_owned()),
                (
                    "crate::host_a".to_owned(),
                    "include".to_owned(),
                    "Z".to_owned()
                ),
                (
                    "crate::host_a::inner".to_owned(),
                    "declared".to_owned(),
                    "Y".to_owned()
                ),
                (
                    "crate::host_b".to_owned(),
                    "include".to_owned(),
                    "Z".to_owned()
                ),
                (
                    "crate::host_b::inner".to_owned(),
                    "declared".to_owned(),
                    "Y".to_owned()
                ),
                (
                    "crate::nested".to_owned(),
                    "declared".to_owned(),
                    "X".to_owned()
                ),
            ]
        );
    }
}
