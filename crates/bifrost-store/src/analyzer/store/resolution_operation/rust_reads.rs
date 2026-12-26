//! Selected Rust route and configuration reads on the operation's pinned reader.
//!
//! Every method here is a store read function that used to take the
//! inventory's connection from its caller. The bodies are unchanged; the
//! connection no longer leaves the store.

use crate::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity;
use crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory;
use crate::analyzer::store::rust_crates::SelectedRustTopologyCoverage;
use crate::analyzer::store::rust_unit_summaries::{
    self, RustFileUnitAvailabilityEntry, RustSummaryCargoRouteRow, RustSummaryPackageRow,
    RustUnitAvailability,
};
use crate::analyzer::store::{AnalyzerStore, GenerationId, Result, WorkspaceSnapshotId};
use crate::hash::HashMap;
use brokk_bifrost_core::analyzer::rust_facts::RustModuleRouteFacts;
use brokk_bifrost_core::cache_db::publication_lineage::{
    PublicationLineageError, require_publication_nonce,
};
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence, RustGlobNamespace};
use brokk_bifrost_rust::selected_context::RustSelectedManifestMount;
use brokk_bifrost_store_api::unit_summary::UnitLive;
use git2::Oid;

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: relocated existing unmigrated reads; preserve read attribution in this interface-only slice"
)]
impl SelectedResolutionMountInventory<'_> {
    pub fn rust_unit_availability(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<RustUnitAvailability>> {
        self.read_rust_membership(s, |conn, memo| match memo {
            Some(memo) => {
                let roster = memo.verified_roster_in_pinned_read(conn, s)?;
                rust_unit_summaries::availability::unit_availability_with_verified_roster(
                    conn, s, unit, &roster,
                )
            }
            None => rust_unit_summaries::rust_unit_availability(conn, s, unit),
        })
    }

    /// Whether the unit has a summary in this operation's selected temp set.
    pub fn rust_unit_in_temp_selected(&self, unit: &[u8; 32]) -> Result<bool> {
        Ok(self
            .connection()
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.selected_rust_unit_summaries WHERE unit_key=?1)",
            )?
            .query_row([unit.as_slice()], |row| row.get(0))?)
    }

    pub fn rust_selected_file_unit_keys(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<[u8; 32]>> {
        rust_unit_summaries::rust_selected_file_unit_keys(self.connection(), s, path)
    }

    pub fn rust_file_unit_availability_all(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<([u8; 32], RustFileUnitAvailabilityEntry)>> {
        self.read_rust_membership(s, |conn, memo| match memo {
            Some(memo) => {
                let roster = memo.verified_roster_in_pinned_read(conn, s)?;
                rust_unit_summaries::availability::rust_file_unit_availability_all_with_roster(
                    conn,
                    s,
                    path,
                    Some(&roster),
                )
            }
            None => rust_unit_summaries::rust_file_unit_availability_all(conn, s, path),
        })
    }

    pub fn rust_published_unit_inputs_digest(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<[u8; 32]>> {
        rust_unit_summaries::published_unit_inputs_digest(self.connection(), s, unit)
    }

    pub fn rust_file_unit_availability(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
        self.read_rust_membership(s, |conn, memo| match memo {
            Some(memo) => {
                let roster = memo.verified_roster_in_pinned_read(conn, s)?;
                rust_unit_summaries::availability::rust_file_unit_availability_with_roster(
                    conn,
                    s,
                    path,
                    Some(&roster),
                )
            }
            None => rust_unit_summaries::rust_file_unit_availability(conn, s, path),
        })
    }

    pub fn rust_name_unit_availability(
        &self,
        s: &WorkspaceSnapshotId,
        name: &str,
    ) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
        self.read_rust_membership(s, |conn, memo| match memo {
            Some(memo) => {
                let roster = memo.verified_roster_in_pinned_read(conn, s)?;
                rust_unit_summaries::availability::rust_name_unit_availability_with_roster(
                    conn,
                    s,
                    name,
                    Some(&roster),
                )
            }
            None => rust_unit_summaries::rust_name_unit_availability(conn, s, name),
        })
    }

    pub fn rust_selected_package_rows_for_unit(
        &self,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryPackageRow>> {
        AnalyzerStore::rust_selected_package_rows_for_unit(self.connection(), snapshot, unit_key)
    }

    #[expect(
        clippy::type_complexity,
        reason = "the wrapped store read already returns this row tuple"
    )]
    pub fn rust_broad_placement_rows(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Vec<(String, String, String, i64, Option<String>)>> {
        rust_unit_summaries::rust_broad_placement_rows(self.connection(), s, unit)
    }

    pub fn rust_unit_file_activity(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Vec<(String, RustBlobActivity)>> {
        rust_unit_summaries::rust_unit_file_activity(self.connection(), s, unit)
    }

    #[expect(
        clippy::type_complexity,
        reason = "the wrapped store read already returns this row tuple"
    )]
    pub fn rust_unit_placement_activity(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Vec<(String, String, RustBlobActivity, bool, bool)>> {
        rust_unit_summaries::rust_unit_placement_activity(self.connection(), s, unit)
    }

    pub fn rust_selected_manifest_mounts_at_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<(Vec<RustSelectedManifestMount>, [u8; 32], Vec<String>)> {
        AnalyzerStore::rust_selected_manifest_mounts_at_paths(self.connection(), snapshot, paths)
    }

    pub fn rust_summary_cargo_route_rows_for_unit(
        &self,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryCargoRouteRow>> {
        AnalyzerStore::rust_summary_cargo_route_rows_for_unit(self.connection(), snapshot, unit_key)
    }

    pub fn rust_selected_cargo_configuration_at_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<std::result::Result<RustCargoConfiguration, Vec<String>>> {
        AnalyzerStore::rust_selected_cargo_configuration_at_paths(
            self.connection(),
            snapshot,
            paths,
        )
    }

    pub fn rust_unit_inputs(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<([u8; 32], bool)>> {
        self.read_rust_membership(s, |conn, memo| match memo {
            Some(memo) => {
                let roster = memo.verified_roster_in_pinned_read(conn, s)?;
                rust_unit_summaries::route_questions::rust_unit_inputs_with_roster(
                    conn,
                    s,
                    unit,
                    Some(&roster),
                )
            }
            None => rust_unit_summaries::rust_unit_inputs(conn, s, unit),
        })
    }

    pub fn rust_unit_dependents(
        &self,
        s: &WorkspaceSnapshotId,
        target: &[u8; 32],
    ) -> Result<Vec<([u8; 32], String)>> {
        rust_unit_summaries::rust_unit_dependents(self.connection(), s, target)
    }

    pub fn selected_rust_topology_coverage(
        &self,
        path: &str,
    ) -> Result<Option<SelectedRustTopologyCoverage>> {
        crate::analyzer::store::rust_crates::selected_rust_topology_coverage(
            self.connection(),
            path,
        )
    }

    pub fn rust_module_route_facts(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        oids: &[Oid],
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<HashMap<Oid, RustModuleRouteFacts>>> {
        let _snapshot = self.source_fact_read_lease()?;
        AnalyzerStore::rust_module_route_facts_on_connection(
            self.connection(),
            key,
            generation,
            oids,
            keep_going,
        )
    }

    pub fn rust_file_units(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<[u8; 32]>> {
        rust_unit_summaries::rust_file_units(self.connection(), s, path)
    }

    pub fn rust_broad_file_units(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<[u8; 32]>> {
        rust_unit_summaries::rust_broad_file_units(self.connection(), s, path)
    }

    pub fn rust_detached_file_units(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<[u8; 32]>> {
        rust_unit_summaries::rust_detached_file_units(self.connection(), s, path)
    }

    pub fn rust_package_units(
        &self,
        s: &WorkspaceSnapshotId,
        package: &str,
    ) -> Result<Vec<([u8; 32], u32)>> {
        rust_unit_summaries::rust_package_units(self.connection(), s, package)
    }

    pub fn rust_unit_package_rows(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<(Vec<RustSummaryPackageRow>, bool)>> {
        rust_unit_summaries::rust_unit_package_rows(self.connection(), s, unit)
    }

    pub fn rust_crate_name_units(
        &self,
        s: &WorkspaceSnapshotId,
        name: &str,
    ) -> Result<Vec<([u8; 32], String, String)>> {
        rust_unit_summaries::rust_crate_name_units(self.connection(), s, name)
    }

    pub fn rust_selection_overlay_paths(&self) -> Result<Vec<String>> {
        rust_unit_summaries::rust_selection_overlay_paths(self.connection())
    }

    pub fn rust_selection_has_overlay(&self) -> Result<bool> {
        rust_unit_summaries::rust_selection_has_overlay(self.connection())
    }

    pub fn rust_local_glob_closure_reads_paths(
        &self,
        file: &str,
        paths: &[String],
    ) -> Result<bool> {
        rust_unit_summaries::rust_local_glob_closure_reads_paths(self.connection(), file, paths)
    }

    pub fn rust_local_glob_name_absence(
        &self,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: RustGlobNamespace,
        name: &str,
    ) -> Result<RustGlobNameAbsence> {
        AnalyzerStore::rust_local_glob_name_absence(
            self.connection(),
            file,
            start,
            segments,
            namespace,
            name,
        )
    }

    pub fn rust_local_glob_name_absence_with_evidence(
        &self,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: RustGlobNamespace,
        name: &str,
    ) -> Result<crate::analyzer::store::resolution_operation::rust_crate_context::RustLocalGlobNameAbsenceEvidence>{
        AnalyzerStore::rust_local_glob_name_absence_with_evidence(
            self.connection(),
            file,
            start,
            segments,
            namespace,
            name,
        )
    }

    pub fn rust_units_read_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        units: &[[u8; 32]],
        paths: &[String],
    ) -> Result<bool> {
        rust_unit_summaries::rust_units_read_paths(self.connection(), snapshot, units, paths)
    }

    pub fn rust_added_edge_targets_path(&self, path: &str) -> Result<bool> {
        rust_unit_summaries::rust_added_edge_targets_path(self.connection(), path)
    }

    pub fn rust_acquired_configuration_for_standard_root(
        &self,
        snapshot: &WorkspaceSnapshotId,
        directory: &std::path::Path,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::cargo_config::RustCargoConfiguration,
            brokk_bifrost_store_api::read_ledger::ReadKey,
        )>,
    > {
        use super::super::dependency_file_evidence::EvidenceReadRecorder;
        struct Recorder(std::cell::RefCell<Option<brokk_bifrost_store_api::read_ledger::ReadKey>>);
        impl EvidenceReadRecorder for Recorder {
            fn record(&self, key: brokk_bifrost_store_api::read_ledger::ReadKey) {
                *self.0.borrow_mut() = Some(key);
            }
            fn refuse_reuse(&self) {}
        }
        let recorder = Recorder(Default::default());
        let config =
            super::super::rust_acquired_cargo_config::selected_configuration_with_reads_at_directory(
                self.connection(),
                self,
                snapshot,
                &recorder,
                directory,
            )?;
        Ok(config.zip(recorder.0.into_inner()))
    }

    pub fn rust_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(String, String, Vec<u8>)>> {
        AnalyzerStore::rust_configuration_inputs_on_connection(&self.counted_connection(), snapshot)
    }

    pub fn rust_unavailable_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<crate::analyzer::store::UnavailableConfigurationInput>> {
        if !super::super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
            return Ok(Vec::new());
        }
        let cancellation = self.selected_read_cancellation();
        let conn = self.counted_connection();
        super::super::resolution::read_resolution_statement(&conn, &cancellation, |conn| {
            super::super::workspace_inputs::read_selected_unavailable_configuration(conn, snapshot)
                .map(Some)
        })
        .inspect_err(|error| {
            if !error.is_cancelled() {
                conn.failures.bump();
            }
        })?
        .ok_or_else(|| {
            crate::analyzer::store::StoreError::cancelled(
                "selected unavailable Rust configuration read",
            )
        })
    }

    pub fn require_publication_nonce(
        &self,
    ) -> std::result::Result<[u8; 16], PublicationLineageError> {
        require_publication_nonce(self.connection())
    }

    pub fn live_unit_summary(
        &self,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
        producer_epoch: &str,
        derivation_identity: [u8; 32],
    ) -> Result<UnitLive> {
        crate::analyzer::store::unit_summaries::live_unit_summary(
            self.connection(),
            snapshot,
            unit_key,
            producer_epoch,
            derivation_identity,
        )
    }
}

impl SelectedResolutionMountInventory<'_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: reviewed measurement-only reader; statements depend on dynamically discovered units and paths and statement-budget stops"
    )]
    pub fn rust_glob_external_import_with_evidence(
        &self,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: RustGlobNamespace,
        name: &str,
    ) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence> {
        AnalyzerStore::rust_glob_external_import_with_evidence(
            self.connection(),
            file,
            start,
            segments,
            namespace,
            name,
        )
    }
}
