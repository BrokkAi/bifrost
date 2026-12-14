// Synthetic cancellation regression for #14219/#14309; no product pack.
mod cancelled_inventory {
    use super::*;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_context::PUBLISHED_OPEN_INVENTORY;

    const TOP: &str = "use mid::emit; emit! { pub fn known() {} } pub use mid::*; fn caller() { crate::missing(); }";
    const MACRO: &str = "#[macro_export] macro_rules! emit { ($($item:item)*) => { $($item)* }; }";

    fn select(conn: &rusqlite::Connection) {
        use brokk_bifrost_analysis::analyzer::store;
        store::planner_statistics::pinned_plans::prepare_pin_context(conn);
        store::rust_crates::register_point_export_functions(conn).unwrap();
        conn.execute_batch(
            "DELETE FROM selected_workspace_revisions; DELETE FROM selected_resolution_mounts;",
        )
        .unwrap();
        conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust' AND generation=(SELECT generation FROM analysis_epochs WHERE lang='rust')", []).unwrap();
        store::fill_selected_rust_units(conn).unwrap();
        conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,persisted_relative_path) SELECT row_number() OVER(),blob.id,'rust','rust',file.rel_path FROM selected_workspace_file_versions file JOIN blobs blob ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid AND blob.parse_variant=file.parse_variant WHERE file.lang='rust'", []).unwrap();
        conn.execute_batch(
            store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL,
        )
        .unwrap();
    }

    fn inventories(conn: &rusqlite::Connection, label: &str) -> usize {
        select(conn);
        let owners = conn.prepare("SELECT DISTINCT unit.summary_id,owner.module_path,b.namespace FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id) JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle) WHERE owner.kind='module'").unwrap()
            .query_map([], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let mut queried = 0;
        for (topology, path, namespace) in owners {
            let rows = conn
                .prepare(PUBLISHED_OPEN_INVENTORY)
                .unwrap()
                .query_map(
                    rusqlite::params![topology, path, namespace, "missing", topology, path],
                    |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                rows.iter().all(|r| r.1.is_none()),
                "{label}: {topology}/{path}/{namespace}: {rows:#?}"
            );
            queried += 1;
        }
        eprintln!(
            "M5_INVENTORIES {label}: {queried} owner/namespace inventories, no stale blockers"
        );
        queried
    }

    #[test]
    #[hardwon(
        "#14219: cancelled reconciliation lost independent inventory reasons and made stale macro evidence a store error"
    )]
    fn rust_local_glob_cancelled_reconciliation_preserves_independent_and_stale_macro_obligations()
    {
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
        use brokk_bifrost_store::analyzer::store::{
            RustListingInput, WorkspaceConfigurationInput, WorkspaceFileRow,
            rust_source_listing_derivation_identity,
        };
        let fixture = walk_fixture("pub use kernel::*;", TOP, &format!("{MACRO} unknown!();"));
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let snapshots = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap();
        let original = snapshots["rust"].clone();
        let capture = || {
            let conn = store.conn.lock().unwrap();
            select(&conn);
            conn.prepare(
                "SELECT rel_path,blob_oid FROM selected_workspace_file_versions WHERE lang='rust'",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .into_iter()
            .map(|(rel_path, oid)| WorkspaceFileRow {
                rel_path,
                blob_oid: git2::Oid::from_str(&oid).unwrap(),
                decision: None,
            })
            .collect::<Vec<_>>()
        };
        let before = capture();
        let kernel = fixture.file("kernel/src/lib.rs");
        kernel
            .write(format!("{MACRO} unknown!(); unknown!();"))
            .unwrap();
        let top = fixture.file("src/lib.rs");
        top.write(TOP.replace("known", "newly_generated")).unwrap();
        let updated = workspace.update(&BTreeSet::from([kernel, top]));
        crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
        let after = capture();
        assert_ne!(before, after);
        let mut configuration = ["Cargo.toml", "mid/Cargo.toml", "kernel/Cargo.toml"].map(|path| {
            WorkspaceConfigurationInput::new(
                path.into(),
                std::fs::read(fixture.root().join(path))
                    .unwrap()
                    .into_boxed_slice(),
            )
        }).to_vec();
        // Capture the same real Cargo configuration authority used by the
        // certified workspace analyzer, not just the manifest source bytes.
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
        let project = fixture.certified_project_dyn();
        brokk_bifrost_rust_analysis::analyzer::rust::RustSupport
            .acquire_configuration_inputs(project.as_ref(), &mut configuration)
            .unwrap();
        assert!(WorkspaceConfigurationInput::rust_cargo_acquisition(&configuration)
            .is_some_and(|view| view.complete));
        // Reuse authentic parsed blobs, publishing revisions through the ordinary
        // input API. No topology, summary, blocker or gap row is edited here.
        let publish = |files: &[WorkspaceFileRow]| {
            store
                .sync_workspace_inputs_with_rust_listing(
                    &original.workspace_id,
                    "rust",
                    original.generation,
                    files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                    &[],
                    Some(RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        Vec::new(),
                    )),
                )
                .unwrap()
        };
        let mut reproduced = false;
        let mut retried_snapshot = None;
        for checks in [1, 3, 10, 30, 100, 300, 1000, 3000] {
            let baseline = publish(&before);
            store.reconcile_rust_crates(&baseline).unwrap();
            let changed = publish(&after);
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let report = store
                .reconcile_unit_summaries(&changed, RustUnitSummaries, &cancellation)
                .unwrap_or_else(|error| {
                    panic!("checks={checks}: cancellation must return a typed report, not an error: {error:?}")
                });
            eprintln!(
                "M5_CANCEL checks={checks} tripped={} report={report:#?}",
                cancellation.cancel_after_checks_tripped_for_test()
            );
            assert!(report.failed.is_empty(), "{report:?}");
            if cancellation.cancel_after_checks_tripped_for_test() {
                assert!(
                    report.cancelled,
                    "checks={checks}: tripped cancellation must set report.cancelled: {report:?}"
                );
            }
            let (stale, edited, unanchored) = {
                let conn = store.conn.lock().unwrap();
                select(&conn);
                let summary_id: i64 = conn.query_row("SELECT unit.summary_id FROM selected_rust_unit_summaries unit JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE context.crate_name='top' AND context.target_kind='lib'",[],|r|r.get(0)).unwrap();
                let args =
                    rusqlite::params![summary_id, "crate", "value", "missing", summary_id, "crate"];
                let rows = conn
                    .prepare(PUBLISHED_OPEN_INVENTORY)
                    .unwrap()
                    .query_map(args, |r| {
                        Ok((
                            r.get::<_, Option<String>>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                if rows.iter().any(|row| row.1.is_some()) {
                    use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::local_glob_stale_causes_for_test;
                    let causes = local_glob_stale_causes_for_test(
                        &conn, summary_id, "crate", "value", "missing",
                    )
                    .unwrap()
                    .expect("the glob inventory sees the stale selector");
                    assert!(
                        causes.iter().any(|cause| cause.contains("EditedMacroHost")),
                        "{causes:?}"
                    );
                    assert!(causes.len() > 1, "{causes:?}");
                }
                eprintln!("M5_CANCEL_INVENTORY checks={checks}: {rows:#?}");
                (
                    rows.iter().any(|r| r.1.is_some()),
                    rows.iter()
                        .any(|r| r.0.as_ref().is_some_and(|s| s.contains("EditedMacroHost"))),
                    rows.iter().filter_map(|r| r.2.as_ref()).any(|cause| {
                        let cause: serde_json::Value = serde_json::from_str(cause).unwrap();
                        let evidence = &cause["evidence"][0];
                        evidence["reason"] == "UnsupportedMacroGeneratedModule"
                            && evidence["name"] == ""
                            && evidence.get("invocation_occurrence").is_none()
                    }),
                )
            };
            if stale {
                assert!(cancellation.cancel_after_checks_tripped_for_test());
                assert!(
                    report.cancelled,
                    "stale frame must follow cancellation: {report:?}"
                );
                reproduced = true;
                let answer = native_head_answer(
                    store,
                    &changed,
                    &fixture,
                    &TOP.replace("known", "newly_generated"),
                );
                eprintln!("M5_INTERRUPTED_PRODUCT checks={checks}: {answer:#?}");
                // The edit changes the selected surface. A native caller
                // profile cannot use its old placement until reconciliation.
                assert!(
                    answer.expect("interrupted reads must not error").is_none(),
                    "a caller cannot use coordinates from an unverified summary attachment"
                );
                assert!(
                    edited,
                    "stale inventory must preserve independent EditedMacroHost"
                );
                assert!(unanchored, "stale macro obligation must stay unanchored");
            }
            store.reconcile_rust_crates(&changed).unwrap();
            inventories(&store.conn.lock().unwrap(), "retry completed");
            if reproduced {
                retried_snapshot = Some(changed);
                break;
            }
        }
        assert!(
            reproduced,
            "cancellation points must reach the stale selector branch"
        );
        let outputs = |workspace: &WorkspaceAnalyzer| {
            live_summaries(workspace)
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect::<BTreeMap<_, _>>()
        };
        // Read both publications and the point answer directly at the retried
        // snapshot before any constructor can run recovery on that store.
        let retry_outputs = outputs(&workspace);
        let source = TOP.replace("known", "newly_generated");
        let retry_answer = native_head_answer(store, retried_snapshot.as_ref().unwrap(), &fixture, &source)
            .unwrap()
            .expect("explicit retry must produce a typed Incomplete answer without another build");
        let fresh = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
        assert_eq!(
            retry_outputs,
            outputs(&fresh),
            "retry and fresh publications converge"
        );
        let fresh_snapshot = fresh
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let assert_complete_receipts = |store: &ConcreteAnalyzerStore, snapshot: &brokk_bifrost_store::analyzer::store::WorkspaceSnapshotId| {
            let conn = store.conn.lock().unwrap();
            let receipts = conn.prepare("SELECT roster,discovery_complete FROM rust_unit_manifest_binding_receipts WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3 AND derivation_identity=?4 ORDER BY roster").unwrap()
                .query_map(rusqlite::params![snapshot.workspace_id.as_str(), snapshot.generation.0, snapshot.revision, brokk_bifrost_store::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity()], |row| Ok((row.get::<_,String>(0)?,row.get::<_,bool>(1)?))).unwrap()
                .collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(receipts, [("cargo".to_owned(), true), ("detached".to_owned(), true)], "both roster receipts must certify the same configuration authority");
        };
        assert_complete_receipts(store, retried_snapshot.as_ref().unwrap());
        assert_complete_receipts(brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(fresh.store().unwrap().as_ref()), &fresh_snapshot);
        let fresh_answer = native_head_answer(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref(),
            ),
            &fresh_snapshot,
            &fixture,
            &source,
        )
        .unwrap()
        .expect("fresh analysis must produce a typed Incomplete answer");
        assert_eq!(
            retry_answer, fresh_answer,
            "retry and fresh typed blockers and invocation anchors converge without rebuilding the retried store"
        );
    }

    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct InventoryMacroInvocation {
        macro_name: String,
        anchor: Option<(String, usize, usize)>,
        private_module_route: bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct InventoryPointAnswer {
        edited_host: bool,
        unanchored_stale_macro: bool,
        reasons: Vec<(&'static str, Option<String>)>,
        evidence: Vec<String>,
        invocations: Vec<InventoryMacroInvocation>,
        definitions: Vec<String>,
    }

    fn native_head_answer(
        store: &ConcreteAnalyzerStore,
        snapshot: &brokk_bifrost_store::analyzer::store::WorkspaceSnapshotId,
        fixture: &crate::inline_project::BuiltInlineTestProject,
        source: &str,
    ) -> std::result::Result<Option<InventoryPointAnswer>, String> {
        use brokk_bifrost_analysis::analyzer::resolution::{
            ResolutionCompletion, batch::ResolutionBatchMetrics,
            local_identity::SelectedSemanticLocator,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::rust_crate_rows::RustCrateRows;
        use brokk_bifrost_store::analyzer::store::resolution_operation::{
            ReferenceInventoryCompleteness, SelectedResolutionContextMetrics,
            SelectedResolutionLocated, SelectedResolutionOperationInput,
            SelectedResolutionOperationOpenOutcome, SelectedResolutionOperationOutcome,
            SelectedRustCallerReferenceOutcome,
        };
        use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;
        let project = fixture.certified_project_dyn();
        let snapshots = std::iter::once(("rust".to_owned(), snapshot.clone())).collect();
        let languages = [SelectedResolutionLanguage::new(
            "rust",
            brokk_bifrost_core::analyzer::model::Language::Rust,
        )];
        let cancellation = CancellationToken::new();
        let opened = store.open_selected_resolution_operation(
            SelectedResolutionOperationInput::new(
                project.as_ref(),
                &snapshot.workspace_id,
                &snapshots,
                &languages,
                &[],
            ),
            &cancellation,
        );
        let mut operation = match opened {
            Ok(SelectedResolutionOperationOpenOutcome::Ready(operation)) => operation,
            other => return Err(format!("open: {other:?}")),
        };
        let start = source.rfind("missing()").unwrap();
        let locator =
            SelectedSemanticLocator::for_reference_range("rust", "src/lib.rs", start, start + 7);
        let result = operation.resolve_rust_reference_for_caller_bounded(
            std::path::Path::new("src/lib.rs"),
            &locator,
            brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default(),
            &cancellation,
            &mut SelectedResolutionContextMetrics,
            &mut ResolutionBatchMetrics::default(),
        );
        let expected=RustCrateRows::new(&operation.ready).inventory_completion_for_test(vec![serde_json::json!({"evidence":[{"rel_path":"src/lib.rs","reason":"EditedMacroHost"}]}).to_string()]).unwrap();
        eprintln!("M5_EXPECTED_EDITED {expected:?}");
        use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
        let result = result.map(|bounded| match bounded {
            BoundedResolution::Complete { value, .. } => value,
            _ => panic!("unexpected bounded stop"),
        });
        match result {
            Err(error) => Err(format!("store error: {error:?}")),
            Ok(SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                    answers,
                )),
            )) => {
                use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::public_reason_details;
                assert_eq!(answers.len(), 1, "fixture has one caller profile");
                let answer = answers.into_iter().next().unwrap();
                let (
                    ResolutionCompletion::Incomplete(reasons),
                    ResolutionCompletion::Incomplete(expected),
                ) = (answer.resolution.completion(), &expected)
                else {
                    return Err(format!(
                        "wrong completion: {:?}",
                        answer.resolution.completion()
                    ));
                };
                let mut normalized = InventoryPointAnswer {
                    edited_host: expected.iter().all(|e| reasons.iter().any(|r| r == e)),
                    unanchored_stale_macro: answer.macro_expansion_gaps.iter().any(|gap|gap.anchor.is_none() && gap.macro_name.is_empty()),
                    reasons: reasons.iter().map(|reason| (public_reason_details(reason).0, match reason {
                        brokk_bifrost_analysis::analyzer::resolution::ResolutionIncompleteReason::OpenBoundary {status,..} => Some(format!("{status:?}")),
                        _ => None,
                    })).collect(),
                    evidence: Vec::new(),
                    invocations: answer
                        .macro_expansion_gaps
                        .into_iter()
                        .map(|gap| InventoryMacroInvocation {
                            macro_name: gap.macro_name,
                            anchor: gap
                                .anchor
                                .map(|anchor| (anchor.relative_path, anchor.start_byte, anchor.end_byte)),
                            private_module_route: gap.private_module_route,
                        })
                        .collect(),
                    definitions: answer.definitions.iter().map(|unit|unit.declaration_id().to_string()).collect(),
                };
                // Public inventory evidence already replaces allocated blob IDs
                // with source paths. Preserve every typed reason and complete
                // evidence object, normalizing only ordering and operation IDs.
                for (kind, detail) in answer.named_reasons.into_iter().chain(
                    answer
                        .inventory_details
                        .into_iter()
                        .map(|detail| ("inventory", detail)),
                ) {
                    let detail = brokk_bifrost_core::sorted_json::key_sorted_json(
                        serde_json::from_str(&detail).unwrap(),
                    );
                    normalized.evidence.push(format!("{kind}: {detail}"));
                }
                normalized.reasons.sort();
                normalized.evidence.sort();
                normalized.invocations.sort();
                normalized.definitions.sort();
                eprintln!("M5_NATIVE_NORMALIZED {normalized:#?}");
                Ok(Some(normalized))
            }
            Ok(
                SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile
                | SelectedRustCallerReferenceOutcome::Operation(
                    SelectedResolutionOperationOutcome::Unavailable(_)
                    | SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(
                        ReferenceInventoryCompleteness::Unavailable
                        | ReferenceInventoryCompleteness::Incomplete(_, _),
                    )),
                ),
            ) => Ok(None),
            Ok(_) => Err("unexpected reference outcome".into()),
        }
    }

    #[test]
    #[hardwon(
        "#14219: a cancelled first Rust pass left an uncertified empty selection read as complete"
    )]
    fn retry_after_cancelled_first_rust_pass_discovers_and_summarizes_crate() {
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
        use brokk_bifrost_store::analyzer::store::unit_summaries::{
            UnitSummaryDiscovery, UnitSummaryLanguage,
        };
        use brokk_bifrost_store::analyzer::store::{
            RustListingInput, WorkspaceConfigurationInput, WorkspaceFileRow, WorkspaceId,
            rust_source_listing_derivation_identity,
        };

        const MANIFEST: &str = "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n";
        const SOURCE: &str = "pub fn exported() {}\n";
        let fixture = InlineTestProject::new()
            .file("Cargo.toml", MANIFEST)
            .file("src/lib.rs", SOURCE)
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let generation = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .generation;
        // Reuse the fixture's parsed blob in a fresh workspace selection. Its
        // inputs are published, but its first topology pass has yet to run.
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[WorkspaceFileRow {
                    rel_path: "src/lib.rs".into(),
                    blob_oid: git2::Oid::hash_object(git2::ObjectType::Blob, SOURCE.as_bytes())
                        .unwrap(),
                    decision: None,
                }],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    "Cargo.toml".into(),
                    MANIFEST.as_bytes().into(),
                )],
                &[],
                &[],
                &[],
                Some(RustListingInput::new(
                    rust_source_listing_derivation_identity(),
                    Vec::new(),
                )),
            )
            .unwrap();
        let publications = || {
            store
                .conn
                .lock()
                .unwrap()
                .query_row(
                    "SELECT
                       (SELECT count(*) FROM rust_feature_discoveries
                        WHERE workspace_id=?1 AND generation=?2 AND publication_revision=?3),
                       (SELECT count(*) FROM rust_resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
                        WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from=?3 AND c.crate_name='app'),
                       (SELECT count(*) FROM resolution_unit_summary_versions
                        WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND valid_from=?3)",
                    rusqlite::params![
                        snapshot.workspace_id.as_str(),
                        generation.get(),
                        snapshot.revision
                    ],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
                )
                .unwrap()
        };
        let cancellation = CancellationToken::cancel_after_checks_for_test(1);
        let cancelled = store
            .reconcile_unit_summaries(&snapshot, RustUnitSummaries, &cancellation)
            .unwrap();
        assert!(cancellation.cancel_after_checks_tripped_for_test());
        assert!(
            cancelled.cancelled && cancelled.failed.is_empty(),
            "{cancelled:?}"
        );
        assert_eq!(publications(), (0, 0, 0));
        assert!(matches!(
            RustUnitSummaries
                .discovery_status(&store.conn.lock().unwrap(), &snapshot)
                .unwrap(),
            UnitSummaryDiscovery::Required
        ));

        let retry = store
            .reconcile_unit_summaries(&snapshot, RustUnitSummaries, &CancellationToken::new())
            .unwrap();
        assert!(!retry.cancelled && retry.failed.is_empty(), "{retry:?}");
        assert_eq!(retry.units, 1, "{retry:?}");
        assert_eq!(publications(), (1, 1, 1));
    }

    #[test]
    #[hardwon(
        "#14219: review found a cancel after finish_pass left summary retirement committed without topology retirement"
    )]
    fn cancellation_during_rust_certificate_publication_preserves_retirements_for_retry() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
        use brokk_bifrost_store::analyzer::store::{
            RustListingInput, WorkspaceSnapshotId, rust_source_listing_derivation_identity,
        };
        use std::sync::Arc;

        let setup = || {
            let fixture = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("src/lib.rs", "pub fn exported() {}\n")
                .build();
            let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
            let original = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap()["rust"]
                .clone();
            let removed = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            )
            .sync_workspace_inputs_with_rust_listing(
                &original.workspace_id,
                "rust",
                original.generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(RustListingInput::new(
                    rust_source_listing_derivation_identity(),
                    Vec::new(),
                )),
            )
            .unwrap();
            assert!(removed.revision > original.revision);
            (fixture, workspace, original.revision, removed)
        };
        let rows = |store: &ConcreteAnalyzerStore, snapshot: &WorkspaceSnapshotId, opened: i64| {
            let conn = store.conn.lock().unwrap();
            conn.query_row(
                "SELECT summary.valid_until, rust.summary_id IS NOT NULL, marker.revision,
                        discovery.publication_revision
                 FROM resolution_unit_summary_versions AS summary
                 LEFT JOIN rust_resolution_unit_summary_versions AS rust
                   USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                 LEFT JOIN rust_crate_reconciliations AS marker
                   ON marker.workspace_id=summary.workspace_id AND marker.generation=summary.generation
                 LEFT JOIN rust_feature_discoveries AS discovery
                   ON discovery.workspace_id=marker.workspace_id AND discovery.generation=marker.generation
                  AND discovery.publication_revision=marker.revision
                 WHERE summary.workspace_id=?1 AND summary.lang='rust' AND summary.generation=?2
                   AND summary.valid_from=?3",
                rusqlite::params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    opened
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, bool>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                },
            )
            .unwrap()
        };
        let (_fixture, workspace, opened, snapshot) = setup();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let before = rows(store, &snapshot, opened);
        assert_eq!((before.0, before.1), (None, true));
        assert_ne!(before.2, Some(snapshot.revision));
        assert_ne!(before.3, Some(snapshot.revision));

        let cancellation = CancellationToken::new();
        let cancel_publication = cancellation.clone();
        // The final marker write runs after summary settlement and before the
        // last cancellation fence. No timing or check-count race is involved.
        let listener = store.conn.execute(move |conn| {
            attach_listener(
                conn,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                        && sql.starts_with("INSERT INTO rust_crate_reconciliations(")
                    {
                        cancel_publication.cancel();
                    }
                }),
            )
        });
        let interrupted = store
            .reconcile_unit_summaries(&snapshot, RustUnitSummaries, &cancellation)
            .unwrap();
        drop(listener);
        assert!(
            interrupted.cancelled && interrupted.failed.is_empty(),
            "{interrupted:?}"
        );
        assert_eq!(rows(store, &snapshot, opened), before);
        assert_eq!(interrupted.closed_versions, 0, "{interrupted:?}");
        assert!(interrupted.closed.is_empty(), "{interrupted:?}");

        let retry = store.reconcile_rust_unit_summaries(&snapshot).unwrap();
        assert!(!retry.cancelled && retry.failed.is_empty(), "{retry:?}");
        assert_eq!(retry.closed_versions, 1, "{retry:?}");
        let (_fresh_fixture, fresh, fresh_opened, fresh_snapshot) = setup();
        let fresh_store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            fresh.store().unwrap().as_ref(),
        );
        let complete = fresh_store
            .reconcile_rust_unit_summaries(&fresh_snapshot)
            .unwrap();
        assert!(
            !complete.cancelled && complete.failed.is_empty(),
            "{complete:?}"
        );
        assert_eq!(retry.closed, complete.closed);
        assert_eq!(
            rows(store, &snapshot, opened),
            rows(fresh_store, &fresh_snapshot, fresh_opened)
        );
        let retired = Some(snapshot.revision);
        assert_eq!(
            rows(store, &snapshot, opened),
            (retired, true, retired, retired)
        );
    }

    #[test]
    #[hardwon(
        "#14219: cancellation during a Rust derivation wave, carried-frontier verification, or detached-file derivation returned a generic wave error or StoreError::cancelled instead of report.cancelled"
    )]
    fn rust_topology_reconciliation_cancellation_returns_typed_report_for_detached_files() {
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
        use brokk_bifrost_store::analyzer::store::{
            RustListingInput, WorkspaceFileRow, rust_source_listing_derivation_identity,
        };

        let fixture = InlineTestProject::new()
            .file("detached_a.rs", "pub fn alpha() -> i32 { 1 }\n")
            .file("detached_b.rs", "pub fn beta() -> i32 { 2 }\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let original = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let capture = || {
            let conn = store.conn.lock().unwrap();
            select(&conn);
            conn.prepare(
                "SELECT rel_path, blob_oid FROM selected_workspace_file_versions WHERE lang = 'rust'",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .into_iter()
            .map(|(rel_path, oid)| WorkspaceFileRow {
                rel_path,
                blob_oid: git2::Oid::from_str(&oid).unwrap(),
                decision: None,
            })
            .collect::<Vec<_>>()
        };
        let before = capture();
        let a = fixture.file("detached_a.rs");
        a.write("pub fn alpha() -> i32 { 10 }\n").unwrap();
        let b = fixture.file("detached_b.rs");
        b.write("pub fn beta() -> i32 { 20 }\n").unwrap();
        let updated = workspace.update(&BTreeSet::from([a, b]));
        crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
        let after = capture();
        let publish = |files: &[WorkspaceFileRow]| {
            store
                .sync_workspace_inputs_with_rust_listing(
                    &original.workspace_id,
                    "rust",
                    original.generation,
                    files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    Some(RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        Vec::new(),
                    )),
                )
                .unwrap()
        };
        let mut saw_cancelled = false;
        for checks in 1..=25 {
            let baseline = publish(&before);
            store.reconcile_rust_crates(&baseline).unwrap();
            let changed = publish(&after);
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let report = store
                .reconcile_unit_summaries(&changed, RustUnitSummaries, &cancellation)
                .unwrap_or_else(|error| {
                    panic!(
                        "detached checks={checks}: cancellation must return Ok(report), not {error:?}"
                    )
                });
            assert!(report.failed.is_empty(), "{report:?}");
            if cancellation.cancel_after_checks_tripped_for_test() {
                assert!(
                    report.cancelled,
                    "detached checks={checks}: tripped cancellation must set report.cancelled: {report:?}"
                );
                saw_cancelled = true;
            }
        }
        assert!(
            saw_cancelled,
            "check sweep must trip cancellation during detached Rust reconciliation"
        );
    }

    #[test]
    #[hardwon(
        "#14219: cancelling Rust summary reconciliation after deferring crate A and before visiting crate B retired both live summary versions"
    )]
    fn cancelled_rust_reconcile_after_deferred_unit_preserves_deferred_and_unvisited_versions() {
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
        use brokk_bifrost_store::analyzer::store::{
            RustListingInput, WorkspaceConfigurationInput, WorkspaceFileRow,
            rust_source_listing_derivation_identity,
        };

        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = ['crate_a', 'crate_b']\nresolver = '2'\n",
            )
            .file(
                "crate_a/Cargo.toml",
                "[package]\nname = 'crate_a'\nversion = '0.1.0'\nedition = '2021'\n",
            )
            .file("crate_a/src/lib.rs", "pub fn alpha() -> i32 { 1 }\n")
            .file(
                "crate_b/Cargo.toml",
                "[package]\nname = 'crate_b'\nversion = '0.1.0'\nedition = '2021'\n",
            )
            .file("crate_b/src/lib.rs", "pub fn beta() -> i32 { 2 }\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let original = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let capture = || {
            let conn = store.conn.lock().unwrap();
            select(&conn);
            conn.prepare(
                "SELECT rel_path, blob_oid FROM selected_workspace_file_versions WHERE lang = 'rust'",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .into_iter()
            .map(|(rel_path, oid)| WorkspaceFileRow {
                rel_path,
                blob_oid: git2::Oid::from_str(&oid).unwrap(),
                decision: None,
            })
            .collect::<Vec<_>>()
        };
        let before = capture();
        let a_file = fixture.file("crate_a/src/lib.rs");
        a_file.write("pub fn alpha() -> i32 { 10 }\n").unwrap();
        let b_file = fixture.file("crate_b/src/lib.rs");
        b_file.write("pub fn beta() -> i32 { 20 }\n").unwrap();
        let updated = workspace.update(&BTreeSet::from([a_file, b_file]));
        crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
        let after = capture();
        assert_ne!(before, after);
        let configuration =
            ["Cargo.toml", "crate_a/Cargo.toml", "crate_b/Cargo.toml"].map(|path| {
                WorkspaceConfigurationInput::new(
                    path.into(),
                    std::fs::read(fixture.root().join(path))
                        .unwrap()
                        .into_boxed_slice(),
                )
            });
        let publish = |files: &[WorkspaceFileRow]| {
            store
                .sync_workspace_inputs_with_rust_listing(
                    &original.workspace_id,
                    "rust",
                    original.generation,
                    files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                    &[],
                    Some(RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        Vec::new(),
                    )),
                )
                .unwrap()
        };
        let baseline = publish(&before);
        store.reconcile_rust_crates(&baseline).unwrap();
        let changed = publish(&after);

        // Check 1 visits crate A (deferring it to needs_topology); check 2 trips
        // cancellation before crate B is visited. Neither A nor B may be retired.
        let cancellation = CancellationToken::cancel_after_checks_for_test(2);
        let report = store
            .reconcile_unit_summaries(&changed, RustUnitSummaries, &cancellation)
            .expect("cancelled reconciliation returns Ok(report)");
        assert!(cancellation.cancel_after_checks_tripped_for_test());
        assert!(report.cancelled, "{report:?}");
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(
            report.closed_versions, 0,
            "cancelled Rust pass must not close deferred or unvisited summary versions: {report:?}"
        );

        let (open_versions, selected_crates) = {
            let conn = store.conn.lock().unwrap();
            let open_versions: i64 = conn
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summary_versions
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
                       AND valid_until IS NULL",
                    rusqlite::params![original.workspace_id.as_str(), original.generation.get()],
                    |row| row.get(0),
                )
                .unwrap();
            select(&conn);
            let mut selected_crates = conn
                .prepare(
                    "SELECT context.crate_name
                     FROM selected_rust_unit_summaries AS unit
                     JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
                     ORDER BY context.crate_name",
                )
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            selected_crates.sort();
            (open_versions, selected_crates)
        };
        assert_eq!(open_versions, 2, "both A and B must stay open");
        assert_eq!(
            selected_crates,
            vec!["crate_a".to_owned(), "crate_b".to_owned()],
            "both A and B must remain live at the cancelled revision"
        );

        // Retry without cancellation completes cleanly.
        let retry = store
            .reconcile_unit_summaries(&changed, RustUnitSummaries, &CancellationToken::new())
            .unwrap();
        assert!(!retry.cancelled && retry.failed.is_empty(), "{retry:?}");
    }

    #[test]
    #[hardwon(
        "#14219: cancelling during carried frontier verification in Rust reconciliation must return Ok(report) with cancelled=true and preserve open summaries"
    )]
    fn cancelled_rust_reconcile_during_carried_frontier_reload_returns_cancelled_report() {
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
        use brokk_bifrost_store::analyzer::store::{
            RustListingInput, WorkspaceConfigurationInput, WorkspaceFileRow,
            rust_source_listing_derivation_identity,
        };

        let fixture = InlineTestProject::new()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = ['crate_a', 'crate_b']\nresolver = '2'\n",
            )
            .file(
                "crate_a/Cargo.toml",
                "[package]\nname = 'crate_a'\nversion = '0.1.0'\nedition = '2021'\n",
            )
            .file("crate_a/src/lib.rs", "pub fn alpha() -> i32 { 1 }\n")
            .file(
                "crate_b/Cargo.toml",
                "[package]\nname = 'crate_b'\nversion = '0.1.0'\nedition = '2021'\n[dependencies]\ncrate_a = { path = '../crate_a' }\n",
            )
            .file(
                "crate_b/src/lib.rs",
                "pub fn beta() -> i32 { crate_a::alpha() }\n",
            )
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let original = workspace
            .analyzer()
            .selected_workspace_snapshots_for_reads()
            .unwrap()["rust"]
            .clone();
        let capture = || {
            let conn = store.conn.lock().unwrap();
            select(&conn);
            conn.prepare(
                "SELECT rel_path, blob_oid FROM selected_workspace_file_versions WHERE lang = 'rust'",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .into_iter()
            .map(|(rel_path, oid)| WorkspaceFileRow {
                rel_path,
                blob_oid: git2::Oid::from_str(&oid).unwrap(),
                decision: None,
            })
            .collect::<Vec<_>>()
        };
        let before = capture();
        let a_file = fixture.file("crate_a/src/lib.rs");
        a_file
            .write("pub fn alpha() -> i32 { 1 }\npub fn gamma() -> i32 { 2 }\n")
            .unwrap();
        let updated = workspace.update(&BTreeSet::from([a_file]));
        crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
        let after = capture();
        assert_ne!(before, after);
        let configuration =
            ["Cargo.toml", "crate_a/Cargo.toml", "crate_b/Cargo.toml"].map(|path| {
                WorkspaceConfigurationInput::new(
                    path.into(),
                    std::fs::read(fixture.root().join(path))
                        .unwrap()
                        .into_boxed_slice(),
                )
            });
        let publish = |files: &[WorkspaceFileRow]| {
            store
                .sync_workspace_inputs_with_rust_listing(
                    &original.workspace_id,
                    "rust",
                    original.generation,
                    files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                    &[],
                    Some(RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        Vec::new(),
                    )),
                )
                .unwrap()
        };
        let baseline = publish(&before);
        store.reconcile_rust_crates(&baseline).unwrap();
        let changed = publish(&after);

        // Sweep every check within retained frontier verification.
        // Cancelled passes do not publish, so each iteration sees the same
        // inputs. The first pass that completes proves the preceding checks
        // covered the verifier's entire executed path.
        use std::sync::{Arc, Mutex};
        const OUTER: &str = "test: reconciliation";
        const VERIFY: &str = "test: rust retained frontier verification";
        let mut completed = false;
        for checks in 1..=65_536 {
            let cancellation = CancellationToken::cancel_after_checks_for_test(usize::MAX);
            let observed = cancellation.clone();
            let count = Arc::new(Mutex::new((false, 0usize)));
            let recorded = Arc::clone(&count);
            let cancellation = cancellation.with_phase_sink(move |phase| {
                let mut state = recorded.lock().unwrap();
                if phase == VERIFY {
                    assert!(!state.0, "nested frontier verification");
                    observed.set_cancel_after_checks_for_test(checks - state.1);
                    state.0 = true;
                } else if phase == OUTER && state.0 {
                    let remaining = observed.cancel_after_checks_remaining_for_test().unwrap();
                    state.1 = checks - remaining;
                    state.0 = false;
                    if !observed.cancel_after_checks_tripped_for_test() {
                        observed.set_cancel_after_checks_for_test(usize::MAX);
                    }
                }
            });
            let outer = cancellation.enter_phase(OUTER);
            let report = store
                .reconcile_unit_summaries(&changed, RustUnitSummaries, &cancellation)
                .unwrap_or_else(|error| {
                    panic!("checks={checks} leaked error instead of Ok(report): {error:?}")
                });
            drop(outer);
            let (active, observed_checks) = *count.lock().unwrap();
            assert!(!active, "frontier verification did not exit");
            if cancellation.cancel_after_checks_tripped_for_test() {
                assert_eq!(observed_checks, checks, "cancellation missed verification");
                assert!(report.cancelled, "checks={checks}: {report:?}");
                assert!(report.failed.is_empty(), "checks={checks}: {report:?}");
                assert_eq!(report.closed_versions, 0, "checks={checks}: {report:?}");
            } else {
                assert_eq!(observed_checks, checks - 1, "verifier check count changed");
                assert!(observed_checks >= 2, "expected multiple verifier cancellation points: {observed_checks}");
                assert!(!report.cancelled, "checks={checks}: {report:?}");
                assert!(report.failed.is_empty(), "checks={checks}: {report:?}");
                completed = true;
                break;
            }
        }
        assert!(completed, "verification did not complete within 65536 checks");
    }

    #[test]
    #[hardwon(
        "#14219: cancellation during carried-consumer provider certification held the summary-pass lease and the writer until every provider family was compared"
    )]
    fn cancellation_stops_provider_certification_between_providers() {
        use brokk_bifrost_store::analyzer::store::rust_crates::RUST_PROVIDER_CERTIFICATION_PHASE;
        let replay = KernelCommentReplay::new();
        let first = replay.first_check_after(RUST_PROVIDER_CERTIFICATION_PHASE);
        let observed = replay.run(first, RUST_PROVIDER_CERTIFICATION_PHASE);
        assert!(
            observed.timed_out
                && observed.recorded.as_deref() == Some(RUST_PROVIDER_CERTIFICATION_PHASE),
            "checks={first}: the first check after certification began ran outside it: {observed:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14219: cancellation while settling carried summaries layer by layer held the summary-pass lease and the writer until the dependency chain settled"
    )]
    fn cancellation_stops_carried_settlement_between_layers() {
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RUST_CARRIED_SETTLEMENT_PHASE;
        let replay = KernelCommentReplay::chain();
        // The chain settles b, c and top in three
        // layers of one settlement entry. Some three consecutive checks must all
        // run inside settlement with strictly more settled summaries each time:
        // the middle run returned cancelled after one layer settled and before a
        // later layer, which the next run settles, could settle. A check only
        // before and after the loop yields at most two such checks per entry.
        // Record the check count at each settlement entry in one full replay,
        // then probe only the three checks that could span its three layers.
        let warmup = replay.run(usize::MAX, RUST_CARRIED_SETTLEMENT_PHASE);
        assert!(!warmup.timed_out && warmup.unchanged == 3, "{warmup:#?}");
        let mut observed = Vec::new();
        let inside =
            |run: &PhaseCheck| run.recorded.as_deref() == Some(RUST_CARRIED_SETTLEMENT_PHASE);
        for first in warmup.phase_checks {
            for checks in first..first + 3 {
                observed.push((checks, replay.run(checks, RUST_CARRIED_SETTLEMENT_PHASE)));
            }
            let runs = &observed[observed.len() - 3..];
            if runs.iter().all(|(_, run)| inside(run))
                && runs[0].1.unchanged < runs[1].1.unchanged
                && runs[1].1.unchanged < runs[2].1.unchanged
            {
                break;
            }
        }
        assert!(observed.first().is_some_and(|(_, run)| inside(run)), "first check after settlement entry ran outside it: {observed:#?}");
        assert!(
            observed
                .as_chunks::<3>().0.iter()
                .any(|runs| runs.iter().all(|(_, run)| inside(run))
                    && runs[0].1.unchanged < runs[1].1.unchanged
                    && runs[1].1.unchanged < runs[2].1.unchanged),
            "no cancellation stopped settlement between two settled layers: {observed:#?}"
        );
    }

    #[derive(Debug)]
    struct PhaseCheck {
        entered: bool,
        timed_out: bool,
        recorded: Option<String>,
        unchanged: usize,
        phase_checks: Vec<usize>,
    }

    /// A comment-only kernel edit, replayed as an incremental update: a full
    /// baseline reconcile records top's frontier against the old kernel digest,
    /// and the scoped reconcile of the edit carries mid and top through the
    /// carried-summary settlement and a provider transition.
    struct KernelCommentReplay {
        workspace: WorkspaceAnalyzer,
        original: brokk_bifrost_store::analyzer::store::WorkspaceSnapshotId,
        before: Vec<brokk_bifrost_store::analyzer::store::WorkspaceFileRow>,
        after: Vec<brokk_bifrost_store::analyzer::store::WorkspaceFileRow>,
        configuration: Vec<brokk_bifrost_store::analyzer::store::WorkspaceConfigurationInput>,
        edited: &'static str,
        _fixture: crate::inline_project::BuiltInlineTestProject,
    }

    impl KernelCommentReplay {
        fn new() -> Self {
            // A comment moves kernel's topology digest but not its captures, so
            // top's carried summary keeps its frontier through a provider certificate.
            const KERNEL: &str = "pub struct Item;\npub struct Other;\n\
                                  pub trait Marker { fn a(&self) {} }\nimpl Marker for Item {}\n";
            let fixture = walk_fixture(
                "pub use kernel::*;\n",
                "pub trait Local {}\nimpl Local for mid::Item {}\nimpl mid::Marker for mid::Other {}\n",
                KERNEL,
            );
            Self::replay(
                fixture,
                "kernel/src/lib.rs",
                &format!("// moved\n{KERNEL}"),
                &["Cargo.toml", "mid/Cargo.toml", "kernel/Cargo.toml"],
            )
        }

        /// A comment-only edit of `a` in the chain `top -> c -> b -> a`, where each
        /// crate re-exports the previous one's type: after `a` publishes an
        /// unchanged interface, `b`, `c` and `top` settle one layer each.
        fn chain() -> Self {
            let package = |name: &str, dependency: Option<&str>| {
                let dependency = dependency
                    .map(|dep| format!("[dependencies]\n{dep} = {{ path = \"../{dep}\" }}\n"))
                    .unwrap_or_default();
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{dependency}"
                )
            };
            let fixture = InlineTestProject::new()
                .file(
                    "Cargo.toml",
                    "[package]\nname = \"top\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                     [workspace]\nmembers = [\"a\", \"b\", \"c\"]\nresolver = \"2\"\n\
                     [dependencies]\nc = { path = \"c\" }\n",
                )
                .file("src/lib.rs", "pub use c::Item;\npub struct Top;\n")
                .file("a/Cargo.toml", package("a", None))
                .file("a/src/lib.rs", "pub struct Item;\n")
                .file("b/Cargo.toml", package("b", Some("a")))
                .file("b/src/lib.rs", "pub use a::Item;\npub struct B;\n")
                .file("c/Cargo.toml", package("c", Some("b")))
                .file("c/src/lib.rs", "pub use b::Item;\npub struct C;\n")
                .build();
            Self::replay(
                fixture,
                "a/src/lib.rs",
                "// moved\npub struct Item;\n",
                &["Cargo.toml", "a/Cargo.toml", "b/Cargo.toml", "c/Cargo.toml"],
            )
        }

        fn replay(
            fixture: crate::inline_project::BuiltInlineTestProject,
            edited: &'static str,
            edit: &str,
            manifests: &[&str],
        ) -> Self {
            use brokk_bifrost_store::analyzer::store::{
                WorkspaceConfigurationInput, WorkspaceFileRow,
            };
            let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
            crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
            let original = workspace
                .analyzer()
                .selected_workspace_snapshots_for_reads()
                .unwrap()["rust"]
                .clone();
            let capture = |workspace: &WorkspaceAnalyzer| {
                let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref(),
                )
                .conn
                .lock()
                .unwrap();
                select(&conn);
                conn.prepare(
                    "SELECT rel_path, blob_oid FROM selected_workspace_file_versions WHERE lang = 'rust'",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .into_iter()
                .map(|(rel_path, oid)| WorkspaceFileRow {
                    rel_path,
                    blob_oid: git2::Oid::from_str(&oid).unwrap(),
                    decision: None,
                })
                .collect::<Vec<_>>()
            };
            let before = capture(&workspace);
            let file = fixture.file(edited);
            file.write(edit).unwrap();
            let updated = workspace.update(&BTreeSet::from([file]));
            crate::engine_tests::ensure_test_analyzer_resolution(updated.analyzer());
            let after = capture(&workspace);
            assert_ne!(before, after);
            let mut configuration = manifests
                .iter()
                .map(|path| {
                    WorkspaceConfigurationInput::new(
                        (*path).into(),
                        std::fs::read(fixture.root().join(path))
                            .unwrap()
                            .into_boxed_slice(),
                    )
                })
                .collect::<Vec<_>>();
            // This replay publishes exact inputs directly, so attach the
            // fixture's complete, empty Cargo acquisition as well.
            use brokk_bifrost_rust::cargo_config::{
                RustCargoConfiguration, acquired::RustCargoAcquiredConfigView,
            };
            let empty = RustCargoConfiguration::from_files(std::iter::empty())
                .with_acquisition_complete(true);
            let mut acquired = RustCargoAcquiredConfigView {
                complete: true,
                ..Default::default()
            };
            for manifest in manifests {
                let directory = std::path::Path::new(manifest)
                    .parent()
                    .unwrap()
                    .to_path_buf();
                acquired.owners.insert(
                    directory.clone(),
                    empty.acquired_owner_facts(&directory, directory.clone(), Vec::new()),
                );
            }
            WorkspaceConfigurationInput::attach_rust_cargo_acquisition(
                &mut configuration,
                acquired,
            );
            Self {
                workspace,
                original,
                before,
                after,
                configuration,
                edited,
                _fixture: fixture,
            }
        }

        fn publish(
            &self,
            files: &[brokk_bifrost_store::analyzer::store::WorkspaceFileRow],
        ) -> brokk_bifrost_store::analyzer::store::WorkspaceSnapshotId {
            use brokk_bifrost_store::analyzer::store::{
                RustListingInput, rust_source_listing_derivation_identity,
            };
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                self.workspace.store().unwrap().as_ref(),
            )
            .sync_workspace_inputs_with_rust_listing(
                &self.original.workspace_id,
                "rust",
                self.original.generation,
                files,
                &[],
                &[],
                &[],
                &[],
                &[],
                &self.configuration,
                &[],
                &[],
                &[],
                Some(RustListingInput::new(
                    rust_source_listing_derivation_identity(),
                    Vec::new(),
                )),
            )
            .unwrap()
        }

        /// Replay the edit, stopping at the `checks`th cancellation check, and
        /// report whether `phase` was entered and the phase that check ran in.
        fn run(&self, checks: usize, phase: &'static str) -> PhaseCheck {
            use std::sync::{Arc, Mutex};
            use std::sync::atomic::{AtomicBool, Ordering};
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                self.workspace.store().unwrap().as_ref(),
            );
            let baseline = self.publish(&self.before);
            store.reconcile_rust_crates(&baseline).unwrap();
            let changed = self.publish(&self.after);
            let scope = store
                .rust_crate_reconcile_scope(&changed, baseline.revision, &[self.edited.to_owned()])
                .unwrap();
            let entered = Arc::new(AtomicBool::new(false));
            let seen = Arc::clone(&entered);
            let counter = CancellationToken::cancel_after_checks_for_test(usize::MAX);
            let counting = counter.clone();
            let phase_checks = Arc::new(Mutex::new(Vec::new()));
            let phase_counts = Arc::clone(&phase_checks);
            let cancellation = CancellationToken::timeout_after_checks_for_test(checks)
                .with_phase_sink(move |entered_phase| {
                    if entered_phase == phase {
                        seen.store(true, Ordering::SeqCst);
                        let remaining = counting.cancel_after_checks_remaining_for_test().unwrap();
                        phase_counts.lock().unwrap().push(usize::MAX - remaining + 1);
                    }
                })
                .combined_with_observing_self(&counter);
            let report = store
                .reconcile_rust_crates_scoped_cancellable_for_test(&changed, scope, &cancellation)
                .unwrap_or_else(|error| {
                    panic!("checks={checks}: cancellation must return Ok(report), not {error:?}")
                });
            assert!(report.failed.is_empty(), "checks={checks}: {report:?}");
            let timed_out = cancellation.is_timed_out();
            assert_eq!(report.cancelled, timed_out, "checks={checks}: {report:?}");
            let phase_checks = phase_checks.lock().unwrap().clone();
            PhaseCheck {
                entered: entered.load(Ordering::SeqCst),
                timed_out,
                recorded: cancellation.deadline_phase(),
                unchanged: report.unchanged,
                phase_checks,
            }
        }

        /// The first cancellation check after `phase` begins. A run stopped at
        /// its Nth check enters the phase only when N lies past the phase's
        /// start, so search for the first such N.
        fn first_check_after(&self, phase: &'static str) -> usize {
            let mut low = 0;
            let mut high = 1;
            loop {
                let run = self.run(high, phase);
                if run.entered {
                    break;
                }
                assert!(
                    run.timed_out,
                    "checks={high}: reconciliation completed without entering {phase:?}"
                );
                low = high;
                high *= 2;
            }
            while high - low > 1 {
                let middle = low + (high - low) / 2;
                if self.run(middle, phase).entered {
                    high = middle;
                } else {
                    low = middle;
                }
            }
            high
        }
    }
}
