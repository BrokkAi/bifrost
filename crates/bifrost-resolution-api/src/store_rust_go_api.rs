//! SQL-free Rust, Go and unit-summary capabilities of the analyzer store.
use crate::inventory::SelectedMountInventory;
use crate::store_rust_go_types::{
    GoDomainMembershipRows, GoSelectedProviderPackage, WorkspaceConfigurationInputView,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_go::package_discovery::GoPackageDiscovery;
use brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView;
use brokk_bifrost_semantic::analyzer::semantic::{
    ids::StableDigest,
    read_ledger::{LookupKind, LookupQuestion},
};
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::{
    blob_declaration::PathSymbolRow,
    error::Result,
    go_package_context::{
        GoContextIdentity, GoContextPublicationOutcome, GoInputObservation,
        GoInputObservationOutcome, GoUnitSummaryRequest,
    },
    language_adapter::StoreLanguageAdapter,
    rust_copy_absence::RustCopyAbsenceRead,
    rust_crates::{NonRsModuleProbe, RustImplChildren},
    rust_drop_inventory::RustDropCrateInventory,
    rust_inventory::{RustInventoryAnswer, RustInventoryReadinessMemo},
    snapshot::{
        GenerationId, WorkspaceId, WorkspaceProjectionIncarnation, WorkspaceSnapshotId,
        WorkspaceSnapshots,
    },
    unit_summaries::UnitSummaryReconciliation,
    workspace_inputs::{
        RustListingInput, WorkspaceAnchorRow, WorkspaceFileDefinitionInventory, WorkspaceFileRow,
        WorkspacePackageEdgeRow, WorkspacePackageFileRow, WorkspaceSourceRefusalRow,
    },
};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct GoDomainAttemptedFailures<'a> {
    pub profile: [u8; 32],
    pub context_id: i64,
    pub failed_units: &'a [[u8; 32]],
}

/// Go package-context, unit-summary and Rust source-listing capabilities whose
/// signatures need `brokk-bifrost-go` or `brokk-bifrost-rust` vocabulary.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait AnalyzerStoreRustGoApi: Send + Sync {
    /// The selected Go configuration files of `snapshot`: workspace-relative
    /// path and source.
    fn go_selected_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(PathBuf, String)>>;
    /// Every module and standard-library package of every selected domain.
    fn go_selected_provider_packages(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<GoSelectedProviderPackage>>;
    fn go_domain_membership_rows(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        directory: &str,
        work: &str,
    ) -> Result<GoDomainMembershipRows>;
    /// Every selected domain's profile and context for this base profile.
    fn go_selected_summary_contexts(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<([u8; 32], i64)>>;
    fn go_selected_contexts_summaries_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        producer_epoch: &str,
        expected_incarnation: WorkspaceProjectionIncarnation,
        attempted_failed_units: &[GoDomainAttemptedFailures<'_>],
    ) -> Result<Option<Vec<([u8; 32], i64)>>>;
    fn observe_go_context_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        project: &dyn Project,
        cancellation: &CancellationToken,
    ) -> Result<GoInputObservationOutcome>;
    fn publish_go_package_context(
        &self,
        snapshot: WorkspaceSnapshotId,
        root: PathBuf,
        expected_head: Option<GoContextIdentity>,
        before: &GoInputObservation,
        after: &GoInputObservation,
        discovery: GoPackageDiscovery,
        cancellation: &CancellationToken,
    ) -> Result<GoContextPublicationOutcome>;
    fn go_context_summaries_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context_id: i64,
        profile: &[u8; 32],
        producer_epoch: &str,
        attempted_failed_units: &[[u8; 32]],
    ) -> Result<bool>;
    /// The Go form of `reconcile_unit_summaries_in_projection`: the store builds
    /// its `UnitSummaryLanguage`, which is SQL-bound and so cannot cross this trait.
    fn reconcile_go_unit_summaries_in_projection(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        request: GoUnitSummaryRequest,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>;

    fn publish_rust_source_listing(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        listing: RustListingInput,
        acquired: RustCargoAcquiredConfigView,
    ) -> Result<WorkspaceSnapshotId>;
    fn rust_resolution_context_ready(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool>;
    #[doc(hidden)]
    fn rust_selected_summaries_unpublished(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool>;
    fn rust_non_rs_changes_need_reconcile(&self, changed_paths: &[String]) -> Result<bool>;
    fn reconcile_rust_crates_after_changes_with_probe(
        &self,
        previous: &WorkspaceSnapshotId,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        changed_paths: &[String],
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>;
    fn reconcile_rust_crates_unless_current_with_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>;
    #[expect(
        clippy::too_many_arguments,
        reason = "bounded non-Rust change overflow requires conservative reconciliation"
    )]
    fn reconcile_rust_crates_unless_current_with_probe_and_changes(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
        check_offline_non_rs_probes: bool,
        extra_changed_paths: &[String],
        non_rs_overflow: bool,
        cancellation: &CancellationToken,
    ) -> Result<UnitSummaryReconciliation>;
    fn rust_copy_absence_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        selection: Option<&dyn SelectedMountInventory>,
        question: &LookupQuestion,
        selected_stdlib_revision: Option<&str>,
        cancellation: &CancellationToken,
        charge_row: &mut dyn FnMut(),
    ) -> Result<Option<RustCopyAbsenceRead>>;
    fn rust_drop_inventory_crate(
        &self,
        snapshots: &WorkspaceSnapshots,
        owning_unit: StableDigest,
        config_digest: StableDigest,
        selected_stdlib_revision: Option<&str>,
        cancellation: &CancellationToken,
        charge_row: &mut dyn FnMut(),
    ) -> Result<Option<(RustDropCrateInventory, usize)>>;
    /// Children the selected summaries place under `owner`, hydrated against
    /// `project_root`.
    fn rust_impl_children(
        &self,
        oid: Oid,
        generation: GenerationId,
        snapshots: &WorkspaceSnapshots,
        adapter: &dyn StoreLanguageAdapter,
        owner: &CodeUnit,
        limit: usize,
        project_root: &Path,
    ) -> Result<RustImplChildren>;
    fn rust_inventory_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        kind: LookupKind,
        question: &LookupQuestion,
        cancellation: &CancellationToken,
        row_budget: usize,
        readiness: &RustInventoryReadinessMemo,
    ) -> Result<Option<RustInventoryAnswer>>;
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
        unavailable: &[crate::workspace_inputs::UnavailableConfigurationInput],
        foreign_source_paths: &[String],
        refusals: &[WorkspaceSourceRefusalRow],
        inventories: &[WorkspaceFileDefinitionInventory],
        rust_listing: Option<RustListingInput>,
    ) -> Result<WorkspaceSnapshotId>;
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
        unavailable: &[crate::workspace_inputs::UnavailableConfigurationInput],
        listing_omissions: Option<&[(String, String)]>,
        foreign_source_paths: &[String],
        refusals: &[WorkspaceSourceRefusalRow],
        inventories: &[WorkspaceFileDefinitionInventory],
        withheld_paths: &brokk_bifrost_core::hash::HashSet<String>,
        rust_listing: Option<RustListingInput>,
        acquired: Option<&RustCargoAcquiredConfigView>,
    ) -> Result<WorkspaceSnapshotId>;
}

// Compile every method on the dyn aggregate, not just the trait declaration.
const _: fn(&dyn crate::store_api::AnalyzerStoreApi) = |store| {
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::go_domain_membership_rows;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::go_selected_contexts_summaries_ready;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::observe_go_context_inputs;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::publish_go_package_context;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::reconcile_go_unit_summaries_in_projection;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::publish_rust_source_listing;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_resolution_context_ready;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_non_rs_changes_need_reconcile;
    let _ =
        <dyn crate::store_api::AnalyzerStoreApi>::reconcile_rust_crates_after_changes_with_probe;
    let _ =
        <dyn crate::store_api::AnalyzerStoreApi>::reconcile_rust_crates_unless_current_with_probe;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::reconcile_rust_crates_unless_current_with_probe_and_changes;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_copy_absence_answer;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_drop_inventory_crate;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_impl_children;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::rust_inventory_answer;
    let _ = <dyn crate::store_api::AnalyzerStoreApi>::sync_workspace_inputs_with_rust_listing;
    let _: &dyn AnalyzerStoreRustGoApi = store;
};
