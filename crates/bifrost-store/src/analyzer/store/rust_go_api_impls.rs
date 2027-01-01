//! Concrete forwarding for the SQL-free Rust, Go and unit-summary capabilities.
use super::*;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::project::Project;
pub use brokk_bifrost_resolution::store_rust_go_api::AnalyzerStoreRustGoApi;
use brokk_bifrost_resolution::store_rust_go_types::{
    GoDomainMembershipRows, GoSelectedProviderPackage, WorkspaceConfigurationInputView,
};
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{LookupKind, LookupQuestion};
use brokk_bifrost_store_api::go_package_context::{
    GoContextIdentity, GoContextPublicationOutcome, GoInputObservation, GoInputObservationOutcome,
    GoUnitSummaryAdmission, GoUnitSummaryRequest,
};
use brokk_bifrost_store_api::language_adapter::StoreLanguageAdapter;
use brokk_bifrost_store_api::rust_copy_absence::RustCopyAbsenceRead;
use brokk_bifrost_store_api::rust_crates::{NonRsModuleProbe, RustImplChild, RustImplChildren};
use brokk_bifrost_store_api::rust_drop_inventory::RustDropCrateInventory;
use brokk_bifrost_store_api::rust_inventory::{RustInventoryAnswer, RustInventoryReadinessMemo};
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshots;
use brokk_bifrost_store_api::unit_summaries::UnitSummaryReconciliation;
use std::path::{Path, PathBuf};

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
impl AnalyzerStoreRustGoApi for AnalyzerStore {
    fn go_selected_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(PathBuf, String)>> {
        AnalyzerStore::go_selected_configuration_inputs(self, snapshot)
    }
    fn go_selected_provider_packages(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<GoSelectedProviderPackage>> {
        AnalyzerStore::go_selected_provider_packages(self, snapshot, base)
    }
    fn go_domain_membership_rows(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        directory: &str,
        work: &str,
    ) -> Result<GoDomainMembershipRows> {
        AnalyzerStore::go_domain_membership_rows(self, snapshot, base, directory, work)
    }
    fn go_selected_summary_contexts(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<([u8; 32], i64)>> {
        AnalyzerStore::go_selected_summary_contexts(self, snapshot, base)
    }
    fn go_selected_contexts_summaries_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        producer_epoch: &str,
        expected_incarnation: WorkspaceProjectionIncarnation,
        attempted_failed_units: &[brokk_bifrost_resolution::store_rust_go_api::GoDomainAttemptedFailures<'_>],
    ) -> Result<Option<Vec<([u8; 32], i64)>>> {
        AnalyzerStore::go_selected_contexts_summaries_ready(
            self,
            snapshot,
            base,
            producer_epoch,
            expected_incarnation,
            attempted_failed_units,
        )
    }
    fn observe_go_context_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        project: &dyn Project,
        cancellation: &CancellationToken,
    ) -> Result<GoInputObservationOutcome> {
        AnalyzerStore::observe_go_context_inputs(self, snapshot, project, cancellation)
    }
    fn publish_go_package_context(
        &self,
        snapshot: WorkspaceSnapshotId,
        root: PathBuf,
        expected_head: Option<GoContextIdentity>,
        before: &GoInputObservation,
        after: &GoInputObservation,
        discovery: brokk_bifrost_go::package_discovery::GoPackageDiscovery,
        cancellation: &CancellationToken,
    ) -> Result<GoContextPublicationOutcome> {
        AnalyzerStore::publish_go_package_context(
            self,
            snapshot,
            root,
            expected_head,
            before,
            after,
            discovery,
            cancellation,
        )
    }
    fn go_context_summaries_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context_id: i64,
        profile: &[u8; 32],
        producer_epoch: &str,
        attempted_failed_units: &[[u8; 32]],
    ) -> Result<bool> {
        AnalyzerStore::go_context_summaries_ready(
            self,
            snapshot,
            context_id,
            profile,
            producer_epoch,
            attempted_failed_units,
        )
    }
    fn reconcile_go_unit_summaries_in_projection(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        request: GoUnitSummaryRequest,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        let language = go_unit_summaries::GoUnitSummaries {
            context_id: request.context_id,
            profile: request.profile,
        };
        match request.admission {
            GoUnitSummaryAdmission::Full => self.reconcile_unit_summaries_batch_in_projection(
                snapshot,
                incarnation,
                language,
                cancellation,
            ),
            GoUnitSummaryAdmission::Retained => self.reconcile_unit_summaries_batch_in_projection(
                snapshot,
                incarnation,
                go_unit_summaries::RetainedGoUnitSummaries(language),
                cancellation,
            ),
        }
    }

    fn publish_rust_source_listing(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        listing: RustListingInput,
        acquired: brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView,
    ) -> Result<WorkspaceSnapshotId> {
        AnalyzerStore::publish_rust_source_listing(self, snapshot, incarnation, listing, acquired)
    }
    fn rust_resolution_context_ready(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool> {
        AnalyzerStore::rust_resolution_context_ready(self, snapshot)
    }
    fn rust_selected_summaries_unpublished(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool> {
        AnalyzerStore::rust_selected_summaries_unpublished(self, snapshot)
    }
    fn rust_non_rs_changes_need_reconcile(&self, changed_paths: &[String]) -> Result<bool> {
        AnalyzerStore::rust_non_rs_changes_need_reconcile(self, changed_paths)
    }
    fn reconcile_rust_crates_after_changes_with_probe(
        &self,
        previous: &WorkspaceSnapshotId,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        changed_paths: &[String],
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        AnalyzerStore::reconcile_rust_crates_after_changes_with_probe(
            self,
            previous,
            snapshot,
            incarnation,
            changed_paths,
            non_rs_probe,
            cancellation,
        )
    }
    fn reconcile_rust_crates_unless_current_with_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        AnalyzerStore::reconcile_rust_crates_unless_current_with_probe(
            self,
            snapshot,
            incarnation,
            non_rs_probe,
            cancellation,
        )
    }
    fn reconcile_rust_crates_unless_current_with_probe_and_changes(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
        check_offline_non_rs_probes: bool,
        extra_changed_paths: &[String],
        non_rs_overflow: bool,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation> {
        AnalyzerStore::reconcile_rust_crates_unless_current_with_probe_and_changes(
            self,
            snapshot,
            incarnation,
            non_rs_probe,
            check_offline_non_rs_probes,
            extra_changed_paths,
            non_rs_overflow,
            cancellation,
        )
    }
    fn rust_copy_absence_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        selection: Option<&dyn brokk_bifrost_resolution::inventory::SelectedMountInventory>,
        question: &LookupQuestion,
        selected_stdlib_revision: Option<&str>,
        cancellation: &CancellationToken,
        charge_row: &mut dyn FnMut(),
    ) -> Result<Option<RustCopyAbsenceRead>> {
        AnalyzerStore::rust_copy_absence_answer(
            self,
            snapshots,
            selection,
            question,
            selected_stdlib_revision,
            cancellation,
            charge_row,
        )
    }
    fn rust_drop_inventory_crate(
        &self,
        snapshots: &WorkspaceSnapshots,
        owning_unit: StableDigest,
        config_digest: StableDigest,
        selected_stdlib_revision: Option<&str>,
        cancellation: &CancellationToken,
        charge_row: &mut dyn FnMut(),
    ) -> Result<Option<(RustDropCrateInventory, usize)>> {
        AnalyzerStore::rust_drop_inventory_crate(
            self,
            snapshots,
            owning_unit,
            config_digest,
            selected_stdlib_revision,
            cancellation,
            charge_row,
        )
    }
    fn rust_impl_children(
        &self,
        oid: Oid,
        generation: GenerationId,
        snapshots: &WorkspaceSnapshots,
        adapter: &dyn StoreLanguageAdapter,
        owner: &CodeUnit,
        limit: usize,
        project_root: &Path,
    ) -> Result<RustImplChildren> {
        let found =
            self.rust_impl_child_candidates(oid, generation, snapshots, adapter, owner, limit)?;
        let rows = found
            .rows
            .into_iter()
            .map(|row| {
                let rel_path = row.candidate.rel_path;
                let primary_range = row.candidate.primary_range;
                let unit = hydrate_mounted_candidate(
                    adapter,
                    project_root,
                    row.candidate.candidate,
                    rel_path.clone(),
                );
                RustImplChild {
                    unit,
                    rel_path,
                    primary_range,
                    impl_crate_key: row.impl_crate_key,
                    impl_owner_module_path: row.impl_owner_module_path,
                }
            })
            .collect::<Vec<_>>();
        Ok(RustImplChildren {
            rows,
            placements_by_path: found.placements_by_path,
            placement_reads: found.placement_reads,
            incomplete: found.incomplete,
        })
    }
    fn rust_inventory_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        kind: LookupKind,
        question: &LookupQuestion,
        cancellation: &CancellationToken,
        row_budget: usize,
        readiness: &RustInventoryReadinessMemo,
    ) -> Result<Option<RustInventoryAnswer>> {
        AnalyzerStore::rust_inventory_answer(
            self,
            snapshots,
            kind,
            question,
            cancellation,
            row_budget,
            readiness,
        )
    }
    fn sync_workspace_inputs_with_rust_listing(
        &self,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        files: &[WorkspaceFileRow],
        path_symbols: &[PathSymbolRow],
        packages: &[String],
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
        anchors: &[WorkspaceAnchorRow],
        configuration: &[&dyn WorkspaceConfigurationInputView],
        unavailable: &[brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationInput],
        foreign_source_paths: &[String],
        refusals: &[WorkspaceSourceRefusalRow],
        inventories: &[WorkspaceFileDefinitionInventory],
        rust_listing: Option<RustListingInput>,
    ) -> Result<WorkspaceSnapshotId> {
        let inputs = configuration_inputs_from_views(configuration)?;
        AnalyzerStore::sync_workspace_inputs_with_unavailable_configuration(
            self,
            workspace_id,
            lang,
            generation,
            files,
            path_symbols,
            packages,
            package_files,
            package_edges,
            anchors,
            &inputs,
            unavailable,
            foreign_source_paths,
            refusals,
            inventories,
            rust_listing,
        )
    }
    fn sync_workspace_inputs_with_rust_capture(
        &self,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        files: &[WorkspaceFileRow],
        path_symbols: &[PathSymbolRow],
        packages: &[String],
        package_files: &[WorkspacePackageFileRow],
        package_edges: &[WorkspacePackageEdgeRow],
        anchors: &[WorkspaceAnchorRow],
        configuration: &[&dyn WorkspaceConfigurationInputView],
        unavailable: &[brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationInput],
        listing_omissions: Option<&[(String, String)]>,
        foreign_source_paths: &[String],
        refusals: &[WorkspaceSourceRefusalRow],
        inventories: &[WorkspaceFileDefinitionInventory],
        withheld_paths: &brokk_bifrost_core::hash::HashSet<String>,
        rust_listing: Option<RustListingInput>,
        acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
    ) -> Result<WorkspaceSnapshotId> {
        let inputs = configuration_inputs_from_views(configuration)?;
        AnalyzerStore::sync_workspace_inputs_with_acquired_configuration(
            self,
            workspace_id,
            lang,
            generation,
            files,
            path_symbols,
            packages,
            package_files,
            package_edges,
            anchors,
            &inputs,
            unavailable,
            listing_omissions,
            foreign_source_paths,
            refusals,
            inventories,
            withheld_paths,
            rust_listing,
            acquired,
        )
    }
}

/// Rebuild store configuration inputs from views, refusing what
/// `WorkspaceConfigurationInput::new` would panic on or silently drop.
fn configuration_inputs_from_views(
    views: &[&dyn WorkspaceConfigurationInputView],
) -> Result<Vec<WorkspaceConfigurationInput>> {
    views
        .iter()
        .map(|view| {
            let path = view.relative_path();
            if path.is_empty()
                || !Path::new(path)
                    .components()
                    .all(|component| matches!(component, std::path::Component::Normal(_)))
            {
                return Err(StoreError::corrupt(format!(
                    "configuration input path {path:?} must be non-empty and workspace relative"
                )));
            }
            if !view.file_present() && !view.source_bytes().is_empty() {
                return Err(StoreError::corrupt(format!(
                    "absent configuration input {path:?} carries {} source bytes",
                    view.source_bytes().len()
                )));
            }
            let mut input = if view.file_present() {
                WorkspaceConfigurationInput::new(path.to_owned(), view.source_bytes().into())
            } else {
                WorkspaceConfigurationInput::absent(path.to_owned())
            };
            if let Some(acquisition) = view.rust_cargo_acquisition() {
                WorkspaceConfigurationInput::attach_rust_cargo_acquisition(
                    std::slice::from_mut(&mut input),
                    acquisition.clone(),
                );
            }
            let reads = view.rust_cargo_external_reads();
            if !reads.is_empty() {
                WorkspaceConfigurationInput::attach_rust_cargo_external_reads(
                    std::slice::from_mut(&mut input),
                    reads.to_vec(),
                );
            }
            Ok(input)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct View(&'static str, &'static [u8], bool);
    impl WorkspaceConfigurationInputView for View {
        fn relative_path(&self) -> &str {
            self.0
        }
        fn source_bytes(&self) -> &[u8] {
            self.1
        }
        fn file_present(&self) -> bool {
            self.2
        }
        fn rust_cargo_external_reads(
            &self,
        ) -> std::sync::Arc<
            [brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalDiscoveryRead],
        > {
            Default::default()
        }
        fn rust_cargo_acquisition(
            &self,
        ) -> Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>
        {
            None
        }
    }

    #[test]
    fn invalid_views_are_corrupt_errors_not_panics_or_byte_loss() {
        for view in [
            View("", b"x", true),
            View("../Cargo.toml", b"x", true),
            View("/abs/Cargo.toml", b"x", true),
            View("Cargo.toml", b"lost", false),
        ] {
            let error = configuration_inputs_from_views(&[&view])
                .err()
                .expect("invalid view is refused");
            assert!(format!("{error:?}").contains("Corrupt"), "{error:?}");
        }
        let ok = configuration_inputs_from_views(&[
            &View("Cargo.toml", b"x", true),
            &View("a/Cargo.lock", b"", false),
        ])
        .unwrap();
        assert_eq!(ok.len(), 2);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22308: zero-row Cargo capture survives publication")]
    fn rust_go_api_empty_capture_persists_acquisition() {
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_resolution::workspace_inputs::{
            UnavailableConfigurationCause, UnavailableConfigurationInput,
        };
        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
        }
        let _rules = neutral_fixture::demand_installer_fixture(Language::Rust, &OptIn);
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("store.db");
        let conn = crate::cache_db::open_unified_connection(&db).unwrap();
        let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            64 * 1024 * 1024,
        );
        let store = AnalyzerStore::from_parts(conn, db.clone(), None, None, &config, &budget);
        let id = WorkspaceId("a".repeat(64));
        let gap = UnavailableConfigurationInput {
            rel_path: "Cargo.toml".into(),
            cause: UnavailableConfigurationCause::Oversized,
        };
        let first_view = brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView {
            host_triple: "test-host".into(),
            complete: false,
            ..Default::default()
        };
        let first = store
            .sync_workspace_inputs_with_acquired_configuration(
                &id,
                "rust",
                GenerationId::BOOTSTRAP,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                std::slice::from_ref(&gap),
                None,
                &[],
                &[],
                &[],
                &Default::default(),
                None,
                Some(&first_view),
            )
            .unwrap();
        let selected = |store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId| {
            let snapshot = snapshot.clone();
            store.conn.execute(move |conn| {
                super::super::rust_acquired_cargo_config::selected(
                    conn,
                    &snapshot,
                    &super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
                )
                .unwrap()
                .unwrap()
            })
        };
        assert_eq!(selected(&store, &first).digest(), first_view.digest());
        let source = WorkspaceFileRow {
            rel_path: "src/lib.rs".into(),
            blob_oid: Oid::hash_object(git2::ObjectType::Blob, b"pub fn x() {}\n").unwrap(),
            decision: None,
        };
        let second = store
            .sync_workspace_inputs_with_acquired_configuration(
                &id,
                "rust",
                GenerationId::BOOTSTRAP,
                std::slice::from_ref(&source),
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                std::slice::from_ref(&gap),
                None,
                &[],
                &[],
                &[],
                &Default::default(),
                None,
                None,
            )
            .unwrap();
        assert!(second.revision > first.revision);
        assert_eq!(selected(&store, &second).digest(), first_view.digest());
        let snapshots: WorkspaceSnapshots =
            [("rust".to_owned(), second.clone())].into_iter().collect();
        let generations = [("rust".to_owned(), GenerationId::BOOTSTRAP)]
            .into_iter()
            .collect();
        let incarnations = store
            .capture_workspace_projection_incarnations(&snapshots)
            .unwrap();
        let mut second_view = first_view.clone();
        second_view.host_triple = "changed-host".into();
        let (third, _) = store
            .replace_configuration_input_with_acquired(
                &id,
                &snapshots,
                &incarnations,
                &["rust".into()],
                &generations,
                WorkspaceConfigurationInput::new("Cargo.lock".into(), b"changed".as_slice().into()),
                None,
                Some(&second_view),
            )
            .unwrap();
        assert_eq!(
            selected(&store, &third["rust"]).digest(),
            second_view.digest()
        );
        drop(store);
        let reopened = AnalyzerStore::open_persistent(&db).unwrap();
        assert_eq!(selected(&reopened, &first).digest(), first_view.digest());
        assert_eq!(
            selected(&reopened, &third["rust"]).digest(),
            second_view.digest()
        );
    }
}
