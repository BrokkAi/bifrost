#[cfg(test)]
mod rust_departing_wave2_root_tests {
    use crate::engine_tests::rust_analyzer_store_resolution_operation_tests::rust_departing_root_tests::*;

    use std::collections::BTreeMap;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::FactReverseResolutionMetrics;

    use std::path::Path;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLocalKey;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionLocated;

    use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustBindingDefinitionUnitsOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustContextOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustDefinitionProjection;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustDefinitionSemanticMapOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_operation::take_selected_mount_table_visits_for_test;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn immutable_selected_point_reads_hit_without_changing_evidence() {
        let fixture = RustRootResolutionOperationFixture::new_with_unrelated_crate_source_count(1);
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let ready = &operation.ready;
        let (ordinal, key, site) = ready
            .inventory
            .connection()
            .query_row(
                "SELECT mount.mount_ordinal, semantic.semantic_key, semantic.source_site
             FROM temp.selected_resolution_mounts AS mount
             JOIN main.resolution_semantic_sites AS semantic ON semantic.blob_id=mount.blob_id
             WHERE semantic.source_site IS NOT NULL
             ORDER BY mount.mount_ordinal, semantic.semantic_key LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .expect("fixture has a persisted semantic site");
        let first = ready
            .stable_point_read_probe_for_test(ordinal, key, site)
            .unwrap();
        let fills = ready.stable_point_read_fill_counts_for_test();
        assert!(
            fills.iter().all(|count| *count > 0),
            "each cold reader fills: {fills:?}"
        );
        let second = ready
            .stable_point_read_probe_for_test(ordinal, key, site)
            .unwrap();
        assert_eq!(second, first);
        assert_eq!(ready.stable_point_read_fill_counts_for_test(), fills);
    }

    /// The macro-input memo is caller-keyed by the capsule's blob, the exact
    /// fill input: the rows it returns are the sealed rows of that blob, and a
    /// second read is a hit that returns the same rows and fills nothing.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_macro_inputs_hit_with_the_fill_rows() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_path_key;
        let mut fixture = RustRootResolutionOperationFixture::new_with_scale_sources(
            4,
            0,
            "",
            macro_definition_scale_source,
        );
        fixture.replace_persisted_consumer_source(
            r#"
#[macro_use] mod scale_0000;
pub fn caller(t: &Tensor) {
    let _first = dispatch!(permute(t.datum_type())(t));
}
"#,
        );
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        assert!(
            operation
                .ensure_selected_rust_inputs(&cancellation)
                .unwrap()
        );
        let capsule = operation
            .rust_macro_capsule(&selected_path_key(Path::new(RUST_ROOT_CONSUMER_PATH)))
            .unwrap()
            .unwrap();
        // What a fill reads: the blob's sealed rows, through the same reader.
        let sealed = capsule
            .macro_rows()
            .unwrap()
            .input_rows(
                operation.ready.inventory.connection(),
                capsule.blob_id(),
                &|| true,
            )
            .unwrap()
            .expect("an uncancelled read returns rows");
        assert!(!sealed.is_empty(), "the caller invokes a macro");
        let sealed = format!("{sealed:?}");
        let (first, held) = operation
            .selected_macro_input_rows_probe_for_test(&capsule, &cancellation)
            .unwrap();
        assert_eq!(first, sealed, "the memo returns exactly the sealed rows");
        assert!(held >= 1, "the read leaves its rows in the memo");
        let (second, held_after) = operation
            .selected_macro_input_rows_probe_for_test(&capsule, &cancellation)
            .unwrap();
        assert_eq!(second, sealed, "a hit returns the fill's rows");
        assert_eq!(
            held_after, held,
            "the second read is a hit and fills nothing"
        );
    }

    const CFG_IMPORT_CONSUMER: &str = r#"
pub fn helper() -> u8 { 1 }
#[cfg(test)]
use crate::helper as test_helper;
#[cfg(unix)]
use crate::helper as unix_helper;
pub fn caller() -> u8 { helper() }
"#;

    /// The import-provenance memo is caller-keyed by the blob, the exact fill
    /// input: a hit returns the fill's index and builds nothing, `clear` (as
    /// `Drop` does) empties the region, and a budget that retains nothing
    /// returns the same index, rebuilding it for each read.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_rust_import_provenance_hits_with_the_fill_rows() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperation;
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_access::{
            build_rust_import_provenance_rows_for_test,
            clear_selected_rust_import_provenance_for_test,
            selected_rust_import_provenance_probe_for_test,
            selected_rust_import_provenance_stats_for_test,
            take_rust_import_provenance_builds_for_test,
        };
        let consumer_blob = |operation: &SelectedResolutionOperation<'_, '_>| -> i64 {
            operation
                .ready
                .inventory
                .connection()
                .query_row(
                    "SELECT blob_id FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                    [RUST_ROOT_CONSUMER_PATH],
                    |row| row.get(0),
                )
                .expect("the consumer is a selected mount")
        };
        let cancellation = CancellationToken::new();

        let mut fixture = RustRootResolutionOperationFixture::new();
        fixture.replace_persisted_consumer_source(CFG_IMPORT_CONSUMER);
        let operation = fixture.open_ready(&cancellation);
        let blob = consumer_blob(&operation);
        let sealed = build_rust_import_provenance_rows_for_test(
            operation.ready.inventory.connection(),
            blob,
        )
        .unwrap();
        assert!(
            sealed.len() >= 2,
            "both conditional imports are indexed: {sealed:?}"
        );
        take_rust_import_provenance_builds_for_test();
        let (first, held) = selected_rust_import_provenance_probe_for_test(
            &operation.ready.inventory,
            blob,
            &cancellation,
        )
        .unwrap();
        assert_eq!(
            first, sealed,
            "the region returns exactly the builder's rows"
        );
        assert_eq!(held, 1);
        assert_eq!(take_rust_import_provenance_builds_for_test(), 1);
        let (second, held_after) = selected_rust_import_provenance_probe_for_test(
            &operation.ready.inventory,
            blob,
            &cancellation,
        )
        .unwrap();
        assert_eq!(second, sealed, "a hit returns the fill's rows");
        assert_eq!(held_after, held);
        assert_eq!(
            take_rust_import_provenance_builds_for_test(),
            0,
            "the second read is a hit and builds nothing"
        );
        clear_selected_rust_import_provenance_for_test(&operation.ready.inventory);
        assert_eq!(
            selected_rust_import_provenance_stats_for_test(&operation.ready.inventory).entries,
            0
        );
        assert_eq!(
            selected_rust_import_provenance_probe_for_test(
                &operation.ready.inventory,
                blob,
                &cancellation
            )
            .unwrap()
            .0,
            sealed,
            "an invalidated entry is rebuilt by the same builder"
        );

        // Refusal: nothing is retained, every read rebuilds, answers agree.
        let mut refusing = RustRootResolutionOperationFixture::new_with_sources_and_budget(
            3,
            0,
            "",
            default_scale_source,
            default_unrelated_source,
            Some(brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing()),
        );
        refusing.replace_persisted_consumer_source(CFG_IMPORT_CONSUMER);
        let operation = refusing.open_ready(&cancellation);
        let blob = consumer_blob(&operation);
        take_rust_import_provenance_builds_for_test();
        for _ in 0..3 {
            let (rows, held) = selected_rust_import_provenance_probe_for_test(
                &operation.ready.inventory,
                blob,
                &cancellation,
            )
            .unwrap();
            assert_eq!(rows, sealed, "refusal does not change the answer");
            assert_eq!(held, 0, "an oversized or refused value stays uncached");
        }
        assert_eq!(take_rust_import_provenance_builds_for_test(), 3);
    }

    /// The main hydration statement must seek a fixed requested declaration,
    /// even when the workspace or that declaration's own blob grows. VM steps
    /// measure SQLite work; the mount-visit regression below measures Rust work.
    #[test]
    #[hardwon(
        "ed9135b9cc0a: definition hydration scanned units outside the requested declaration keys"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_definition_hydration_vm_work_is_bounded_by_requested_keys() {
        use brokk_bifrost_core::analyzer::model::CodeUnitType;

        use brokk_bifrost_store::analyzer::store::selected_definition::SELECTED_DEFINITION_UNITS_SQL;

        use brokk_bifrost_store::analyzer::store::selected_definition::SelectedDefinitionUnitReadOutcome;

        use brokk_bifrost_store::analyzer::store::selected_definition::take_selected_definition_unit_sql_work;

        let mut old_workspace_growth = Vec::new();
        for sampled_statistics in [false, true] {
            let mut measurements = Vec::new();
            for (mounts, extra_units) in [(16, 0), (48, 0), (3, 16), (3, 512)] {
                let suffix = (0..extra_units)
                    .map(|index| format!("pub fn unrelated_unit_{index:04}() {{}}\n"))
                    .collect::<String>();
                let fixture = if extra_units == 0 {
                    // Three base mounts plus the unrelated crate's root and files.
                    // The requested consumer source is identical at both sizes.
                    RustRootResolutionOperationFixture::new_with_unrelated_crate_source_count(
                        mounts - 4,
                    )
                } else {
                    RustRootResolutionOperationFixture::new_with_scale_sources(
                        3,
                        0,
                        &suffix,
                        default_scale_source,
                    )
                };
                let caller_oid = fixture
                    .selected_sources
                    .iter()
                    .find(|source| source.relative_path == Path::new(RUST_ROOT_CONSUMER_PATH))
                    .expect("fixture source authority for caller")
                    .content_oid;
                fixture
                    .store
                    .clear_planner_statistics()
                    .expect("clear fixture statistics");
                if sampled_statistics {
                    fixture
                        .store
                        .refresh_planner_statistics()
                        .expect("production sampled statistics and reader recycling");
                }
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let inventory = &operation.ready.inventory;
                let conn = inventory.connection();
                let selected_blobs: usize = conn
                    .query_row(
                        "SELECT COUNT(DISTINCT blob_id) FROM temp.selected_resolution_mounts",
                        [],
                        |row| row.get(0),
                    )
                    .expect("observed selected blobs");
                assert_eq!(selected_blobs, mounts);
                let caller_units: usize = conn.query_row(
                "SELECT COUNT(*) FROM code_units WHERE blob_id=(SELECT blob_id FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1)",
                [RUST_ROOT_CONSUMER_PATH], |row| row.get(0),
            ).expect("observed requested-blob units");
                let coordinates = conn.prepare(
                "SELECT mount.mount_ordinal, crosswalk.definition_semantic_key, units.short_name
                 FROM temp.selected_resolution_mounts AS mount
                 JOIN resolution_definition_unit_crosswalks AS crosswalk ON crosswalk.blob_id=mount.blob_id
                 JOIN code_units AS units ON units.blob_id=crosswalk.blob_id AND units.unit_key=crosswalk.unit_key
                 WHERE (mount.persisted_relative_path=?1 AND units.short_name='caller')
                    OR (mount.persisted_relative_path=?2 AND units.short_name='target')
                 ORDER BY mount.mount_ordinal, crosswalk.definition_semantic_key"
            ).expect("known parsed declaration coordinates").query_map(
                rusqlite::params![RUST_ROOT_CONSUMER_PATH, RUST_ROOT_PROVIDER_PATH],
                |row| Ok((SelectedResolutionMountOrdinal::new(row.get(0)?),
                    ResolutionLocalKey::new(row.get(1)?), row.get::<_, String>(2)?)),
            ).expect("query known declarations").collect::<rusqlite::Result<Vec<_>>>()
                .expect("known declarations");
                assert_eq!(coordinates.len(), 2);
                let caller = coordinates.iter().find(|row| row.2 == "caller").unwrap();
                let request = [(caller.0, caller.1)];

                take_selected_definition_unit_sql_work();
                let SelectedDefinitionUnitReadOutcome::Ready(empty) = inventory
                    .selected_definition_units(&[], &cancellation)
                    .expect("empty projection")
                else {
                    panic!("empty projection is ready")
                };
                assert!(empty.is_empty());
                assert_eq!(take_selected_definition_unit_sql_work(), (0, 0));
                let SelectedDefinitionUnitReadOutcome::Ready(rows) = inventory
                    .selected_definition_units(&request, &cancellation)
                    .expect("caller projection")
                else {
                    panic!("caller projection is ready")
                };
                let work = take_selected_definition_unit_sql_work();
                assert_eq!(work.0, 1);
                assert_eq!(rows.len(), 1);
                assert_eq!((rows[0].0, rows[0].1), request[0]);
                assert_eq!(rows[0].2.blob_oid, caller_oid);
                assert_eq!(rows[0].2.lang, "rust");
                assert_eq!(rows[0].2.short_name, "caller");
                assert_eq!(rows[0].2.kind, CodeUnitType::Function);
                assert!(
                    rows[0].2.fq.is_some(),
                    "parsed declaration identity is hydrated"
                );
                let SelectedDefinitionUnitReadOutcome::Ready(repeated) = inventory
                    .selected_definition_units(&request, &cancellation)
                    .expect("repeated caller projection")
                else {
                    panic!("repeated caller projection is ready")
                };
                assert_eq!(repeated, rows);
                assert_eq!(take_selected_definition_unit_sql_work(), (0, 0));
                use brokk_bifrost_store::analyzer::store::selected_definition::{
                    SelectedLexicalDefinitionReadOutcome,
                    take_selected_lexical_definition_sql_executions,
                };
                take_selected_lexical_definition_sql_executions();
                let SelectedLexicalDefinitionReadOutcome::Ready(lexical) = inventory
                    .selected_lexical_definitions(&request, &cancellation)
                    .expect("caller lexical projection")
                else {
                    panic!("caller lexical projection is ready")
                };
                assert_eq!(take_selected_lexical_definition_sql_executions(), 1);
                let SelectedLexicalDefinitionReadOutcome::Ready(repeated_lexical) = inventory
                    .selected_lexical_definitions(&request, &cancellation)
                    .expect("repeated caller lexical projection")
                else {
                    panic!("repeated caller lexical projection is ready")
                };
                assert_eq!(format!("{repeated_lexical:?}"), format!("{lexical:?}"));
                assert_eq!(take_selected_lexical_definition_sql_executions(), 0);

                // Run the pre-correction query for the same request. This is the
                // causal control, not the oracle for the requested declaration's
                // expected answer. It needs the request table that drove it:
                // with #6594's json_each array the reordered joins stay bounded,
                // so the control restores that table's schema and columns.
                conn.execute_batch(
                    "CREATE TEMP TABLE old_hydration_requests(
                       mount_ordinal INTEGER NOT NULL CHECK(mount_ordinal >= 0),
                       key0          INTEGER NOT NULL CHECK(key0 >= 0),
                       PRIMARY KEY(mount_ordinal, key0)
                     ) WITHOUT ROWID, STRICT",
                )
                .expect("old request table");
                conn.execute(
                    "INSERT INTO temp.old_hydration_requests(mount_ordinal, key0) VALUES (?1, ?2)",
                    rusqlite::params![caller.0.get(), caller.1.get()],
                )
                .expect("old request row");
                let mut old_sql = SELECTED_DEFINITION_UNITS_SQL.to_string();
                for (current, old) in [
                    (
                        "FROM json_each(?1) AS request",
                        "FROM temp.old_hydration_requests AS request",
                    ),
                    (
                        "json_extract(request.value, '$[0]')",
                        "request.mount_ordinal",
                    ),
                    ("json_extract(request.value, '$[1]')", "request.key0"),
                    (
                        "ORDER BY request.rowid",
                        "ORDER BY request.mount_ordinal, request.key0",
                    ),
                ] {
                    assert!(old_sql.contains(current), "{current}");
                    old_sql = old_sql.replace(current, old);
                }
                assert!(!old_sql.contains("json_"), "{old_sql}");
                for table in [
                    "temp.selected_resolution_mounts",
                    "main.resolution_fragment_interiors",
                    "main.resolution_definition_unit_crosswalks",
                    "main.code_units",
                    "main.blobs",
                    "main.blob_meta",
                ] {
                    let keyed_join = format!("CROSS JOIN {table} AS ");
                    assert_eq!(old_sql.matches(&keyed_join).count(), 1);
                    old_sql = old_sql.replacen(&keyed_join, &format!("JOIN {table} AS "), 1);
                }
                let mut old = conn.prepare(&old_sql).expect("old hydration statement");
                let old_names = old
                    .query_map([], |row| row.get::<_, String>(4))
                    .expect("old hydration query")
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .expect("old hydration rows");
                assert_eq!(old_names, ["caller"]);
                let old_steps = old.get_status(rusqlite::StatementStatus::VmStep);
                drop(old);
                conn.execute_batch("DROP TABLE temp.old_hydration_requests")
                    .expect("drop old request table");

                let batch = coordinates
                    .iter()
                    .map(|row| (row.0, row.1))
                    .collect::<Vec<_>>();
                let SelectedDefinitionUnitReadOutcome::Ready(rows) = inventory
                    .selected_definition_units(&batch, &cancellation)
                    .expect("batched projection")
                else {
                    panic!("batch projection is ready")
                };
                assert_eq!(
                    rows.iter()
                        .map(|row| row.2.short_name.as_str())
                        .collect::<Vec<_>>(),
                    coordinates
                        .iter()
                        .map(|row| row.2.as_str())
                        .collect::<Vec<_>>()
                );
                assert_eq!(take_selected_definition_unit_sql_work().0, 1);
                assert!(
                    inventory
                        .selected_definition_units(&[request[0], request[0]], &cancellation)
                        .is_err()
                );
                assert_eq!(take_selected_definition_unit_sql_work(), (0, 0));
                let cancelled = CancellationToken::new();
                cancelled.cancel();
                assert!(matches!(
                    inventory
                        .selected_definition_units(&request, &cancelled)
                        .unwrap(),
                    SelectedDefinitionUnitReadOutcome::Cancelled
                ));
                assert_eq!(take_selected_definition_unit_sql_work(), (0, 0));
                for (_, _, row) in rows.iter() {
                    let path = match row.short_name.as_str() {
                        "caller" => RUST_ROOT_CONSUMER_PATH,
                        "target" => RUST_ROOT_PROVIDER_PATH,
                        name => panic!("unexpected parsed declaration {name}"),
                    };
                    let source = fixture
                        .selected_sources
                        .iter()
                        .find(|source| source.relative_path == Path::new(path))
                        .unwrap();
                    assert_eq!(row.blob_oid, source.content_oid);
                    assert_eq!(row.lang, "rust");
                }
                measurements.push((
                    mounts,
                    extra_units,
                    caller.1,
                    work.1,
                    old_steps,
                    selected_blobs,
                    caller_units,
                ));
            }
            eprintln!(
                "main hydration VM steps sampled_statistics={sampled_statistics}: {measurements:?}"
            );
            assert_eq!((measurements[0].5, measurements[1].5), (16, 48));
            assert_eq!(
                measurements[0].6, measurements[1].6,
                "workspace axis preserves requested-blob units"
            );
            assert_eq!((measurements[2].5, measurements[3].5), (3, 3));
            assert_eq!(
                measurements[3].6 - measurements[2].6,
                512 - 16,
                "same-blob axis adds only the specified unrelated declarations"
            );
            assert_eq!(
                measurements[0].2, measurements[1].2,
                "workspace growth keeps the requested key"
            );
            assert_eq!(
                measurements[2].2, measurements[3].2,
                "same-blob growth keeps the requested key"
            );
            assert_eq!(
                measurements[0].3, measurements[1].3,
                "unrelated mounts add no main-query VM work"
            );
            assert_eq!(
                measurements[2].3, measurements[3].3,
                "unrelated units add no main-query VM work"
            );
            old_workspace_growth.push((sampled_statistics, measurements[0].4, measurements[1].4));
        }
        assert!(
            old_workspace_growth
                .iter()
                .any(|(_, small, large)| large > small),
            "the old query must expose workspace-proportional VM work: {old_workspace_growth:?}"
        );
    }

    /// A reverse answer's projection and a graph build's definition projection ask
    /// the mount table a fixed number of questions, whatever the selection holds.
    ///
    /// Both used to `find` linearly through the operation's mount table: once per
    /// reference in the reverse answer (`selected_reference_source_sites`) and once
    /// per projected definition (`project_rust_source_definitions`, which is what
    /// `stage_rust_reference_edge_batches_in_files` calls for every reference
    /// batch). Each lookup was therefore O(selection), and the per-request cost was
    /// the product of the two.
    ///
    /// The oracle is the same one `rust_point_request_interior_productions_do_not_
    /// grow_with_the_workspace` uses: run the identical request at two workspace
    /// sizes and require the measurement to be equal. The measurement here counts
    /// mount-table entries the readers examined, so a walk shows up as growth with
    /// the selection and an index does not. The per-item assertions state the shape
    /// the audit asked for; the totals are equal because the fixture asks the same
    /// question of both workspaces.
    #[test]
    #[hardwon(
        "1b8b6ec326d9: reverse answers and definition projection walked the entire mount table"
    )]
    fn a_reverse_answer_and_a_definition_projection_do_not_walk_the_mount_table() {
        let rows = [16usize, 48].map(|files| {
            let fixture = RustRootResolutionOperationFixture::new_with_source_mount_count(files);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            assert_eq!(
                operation.mount_table().mount_count(),
                files,
                "the fixture selects one mount per source file"
            );
            let SelectedRustBindingDefinitionUnitsOutcome::Ready(units) = operation
                .rust_binding_definition_units(&cancellation)
                .expect("selected declaration inventory")
            else {
                panic!("fixture inventory must be ready");
            };
            let target = units
                .values()
                .find(|unit| {
                    unit.source().rel_path() == std::path::Path::new(RUST_ROOT_PROVIDER_PATH)
                        && unit.short_name() == "target"
                })
                .cloned()
                .expect("provider target declaration");
            let provider = operation
                .rust_definition_mount_for_target(&target)
                .expect("the provider target names a selected mount")
                .expect("the provider target is selected");
            let SelectedRustDefinitionSemanticMapOutcome::Ready(semantics) = operation
                .selected_rust_definition_semantics_for_mount(provider, &cancellation)
                .expect("provider definition semantics")
            else {
                panic!("provider definition semantics must be ready");
            };
            let mut definitions = semantics.into_values().collect::<Vec<_>>();
            definitions.sort_unstable();

            take_selected_mount_table_visits_for_test();
            let SelectedRustDefinitionProjection::Complete(projected) = operation
                .project_rust_definitions(&definitions, &cancellation)
                .expect("the provider definitions project")
            else {
                panic!("the provider definitions must project completely");
            };
            let projection_visits = take_selected_mount_table_visits_for_test();

            let SelectedRustContextOutcome::Ready(context) = operation
                .rust_context_for_all_crates(&cancellation)
                .expect("selected crate-key context")
            else {
                panic!("fixture context must be ready");
            };
            take_selected_mount_table_visits_for_test();
            let outcome = operation
                .references_to_rust_definition(
                    context,
                    64,
                    &target,
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                    &mut FactReverseResolutionMetrics::default(),
                )
                .expect("the reverse answer is an operational result");
            let reverse_visits = take_selected_mount_table_visits_for_test();
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) = outcome
            else {
                panic!("the provider target must have a native reverse answer");
            };
            (
                files,
                projected.len(),
                projection_visits,
                answer.source_sites.len(),
                reverse_visits,
            )
        });
        eprintln!(
            "mount-table visits (files, definitions, projection visits, references, reverse visits): {rows:?}"
        );
        assert!(
            rows[0].1 > 0 && rows[0].3 > 0,
            "the measurement is vacuous unless both projections produce items: {rows:?}"
        );
        assert_eq!(
            (rows[0].1, rows[0].3),
            (rows[1].1, rows[1].3),
            "both workspace sizes must be asked the same question: {rows:?}"
        );
        assert_eq!(
            rows[0].2, rows[1].2,
            "a definition projection must examine the same mount-table entries at both workspace sizes: {rows:?}"
        );
        assert_eq!(
            rows[0].4, rows[1].4,
            "a reverse answer must examine the same mount-table entries at both workspace sizes: {rows:?}"
        );
        assert_eq!(
            rows[1].2, rows[1].1,
            "a definition projection must examine one mount-table entry per projected definition: {rows:?}"
        );
    }

    #[test]
    #[hardwon(
        "#22695: a graph unit kept a dependency's only saved placement after an edit let its own crate mount any file"
    )]
    fn a_graph_unit_withholds_saved_placements_when_an_edit_invalidates_its_crate() {
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::tests::rust_root_test_support::parsed_operation_source_state;
        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
        use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;
        use brokk_bifrost_store::analyzer::operation::stage::{
            GraphStageOperation, RustGraphDefinition,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustBindingDefinition;
        use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionOverlayMask;

        // A file that includes itself invalidates every placement of its own
        // crate, and of no other crate.
        let edited_source = format!("{RUST_ROOT_CONSUMER_SOURCE}include!(\"lib.rs\");\n");
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let masks = [SelectedResolutionOverlayMask::replacement(
            "rust",
            RUST_ROOT_CONSUMER_PATH,
        )];
        let provider_projections = |edited: bool| {
            let operation = if edited {
                let (state, _) = parsed_operation_source_state(
                    fixture._project_root.path(),
                    RUST_ROOT_CONSUMER_PATH,
                    &edited_source,
                    &RustAdapter::for_tests(),
                );
                let replacement = fixture.publish_counterfactual_content(
                    RUST_ROOT_CONSUMER_PATH,
                    &edited_source,
                    &state,
                    &cancellation,
                );
                fixture.open_content_selected(&masks, vec![replacement], &cancellation)
            } else {
                fixture.open_ready(&cancellation)
            };
            let SelectedRustBindingDefinitionUnitsOutcome::Ready(units) = operation
                .rust_binding_definition_units(&cancellation)
                .expect("selected declaration inventory")
            else {
                panic!("fixture inventory must be ready");
            };
            let target = units
                .iter()
                .find(|(_, unit)| {
                    unit.source().rel_path() == std::path::Path::new(RUST_ROOT_PROVIDER_PATH)
                        && unit.short_name() == "target"
                })
                .map(|(SelectedRustBindingDefinition::Stable(semantic), _)| *semantic)
                .expect("provider target declaration");
            [RUST_ROOT_CONSUMER_PATH, RUST_ROOT_PROVIDER_PATH].map(|path| {
                let keys = operation
                    .rust_crate_keys_for_file(std::path::Path::new(path), &cancellation)
                    .expect("crate of the file");
                assert_eq!(keys.len(), 1, "{path}");
                let projected = GraphStageOperation::project_rust_graph_definitions(
                    &operation,
                    &keys,
                    &[target],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .expect("graph projection")
                .expect("not cancelled");
                assert_eq!(projected.len(), 1);
                matches!(projected[0].1, RustGraphDefinition::Unit(_))
            })
        };
        assert_eq!(provider_projections(false), [true, true]);
        // The provider's own unit cannot reach the edited crate.
        assert_eq!(provider_projections(true), [false, true]);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn root_prefix_public_reader_preserves_admission_order_pages_and_cancellation() {
        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateMatch;

        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchCandidateRequest;

        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionFragmentSource;

        use brokk_bifrost_analysis::analyzer::resolution::batch::CandidatePathIdentity;

        use brokk_bifrost_analysis::analyzer::resolution::model::EndpointSignature;

        use brokk_bifrost_analysis::analyzer::resolution::model::PartialPathId;

        use brokk_bifrost_analysis::analyzer::resolution::model::PartialScopedSymbol;

        use brokk_bifrost_analysis::analyzer::resolution::model::StackPattern;

        use brokk_bifrost_analysis::analyzer::resolution::model::StackVariableId;
        let fixture = RustRootResolutionOperationFixture::new();
        let cancellation = CancellationToken::new();
        let operation = fixture.open_ready(&cancellation);
        let source = operation.ready.lexical_source();
        let connection = operation.ready.inventory.connection();
        let mut candidates = Vec::new();
        for mount in operation.ready.inventory.mounts().unwrap() {
            let identities = connection
            .prepare(
                "SELECT path FROM resolution_paths WHERE blob_id=?1 AND end_node=-1 ORDER BY path",
            )
            .unwrap()
            .query_map([mount.blob_id()], |row| row.get::<_, u32>(0))
            .unwrap()
            .map(|path| {
                CandidatePathIdentity::new(
                    mount.fragment_id(),
                    PartialPathId::local(mount.ordinal().get(), path.unwrap()),
                )
            })
            .collect::<Vec<_>>();
            for page in identities.chunks(256) {
                candidates.extend(source.hydrate_candidate_paths(page, &cancellation).unwrap());
            }
        }
        assert!(!candidates.is_empty());
        let mut requests = candidates
            .iter()
            .take(15)
            .enumerate()
            .map(|(ordinal, (_, path))| BatchCandidateRequest::new(ordinal, path.end().clone()))
            .collect::<Vec<_>>();
        requests.push(BatchCandidateRequest::new(
            requests.len(),
            EndpointSignature::new_scoped(
                brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId::universal_root(
                ),
                StackPattern::new(
                    Vec::<PartialScopedSymbol>::new(),
                    Some(StackVariableId::operation_local(0)),
                ),
                StackPattern::new(
                    Vec::<brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId>::new(
                    ),
                    None,
                ),
            ),
        ));
        let mut actual = Vec::new();
        let completion = source
            .visit_reverse_candidate_match_pages(&requests, &cancellation, &mut |page| {
                assert!(page.len() <= 256);
                actual.extend_from_slice(page);
                Ok(true)
            })
            .unwrap();
        let mut expected = requests
            .iter()
            .enumerate()
            .flat_map(|(ordinal, request)| {
                candidates.iter().filter_map(move |(identity, path)| {
                    request
                        .admits_candidate(path.end())
                        .then_some(BatchCandidateMatch::new(*identity, ordinal))
                })
            })
            .collect::<Vec<_>>();
        expected.sort_unstable();
        let mut sorted = actual.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, expected);
        let mut ordered = BTreeMap::<_, Vec<_>>::new();
        for row in &actual {
            ordered
                .entry((row.request_ordinal(), row.candidate().fragment()))
                .or_default()
                .push(row.candidate());
        }
        for identities in ordered.values() {
            assert!(
                identities.windows(2).all(|pair| pair[0] < pair[1]),
                "{identities:?}"
            );
        }
        let mut first_page = Vec::new();
        let stopped = source
            .visit_reverse_candidate_match_pages(&requests, &cancellation, &mut |page| {
                first_page.extend_from_slice(page);
                Ok(false)
            })
            .unwrap();
        assert_eq!(first_page, actual[..first_page.len()]);
        assert_eq!(stopped, completion);
        let cancelled = CancellationToken::new();
        let result = source
            .visit_reverse_candidate_match_pages(&requests, &cancelled, &mut |_| {
                cancelled.cancel();
                Ok(true)
            })
            .unwrap();
        assert!(cancelled.is_cancelled());
        assert!(
            matches!(result.unconditional_completion(), crate::analyzer::resolution::ResolutionCompletion::Incomplete(reasons) if reasons.iter().any(|reason| *reason == crate::analyzer::resolution::ResolutionIncompleteReason::Cancelled))
        );
        assert_eq!(result.branch_completions(), completion.branch_completions());
    }
}
