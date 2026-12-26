//! Forwarding implementations of the inventory and update-projection traits of
//! `brokk-bifrost-resolution`.
//!
//! Each trait body is the declaration in `brokk_bifrost_resolution::inventory`
//! repeated verbatim; `forward_inventory_api!` turns every method into a call of
//! the inherent method of the same name, and the trailing `const` makes a
//! missing or mismatched method a compile error. A consumer that holds
//! `&dyn SelectedMountInventory` therefore sees exactly the inherent behavior.

use super::resolution_selection::{DerivationReadLease, SelectedResolutionMountInventory};
use super::update_projection_read::UpdateProjectionRead;
use super::*;
use brokk_bifrost_core::analyzer::rust_facts::{RustModuleRouteFacts, RustUsageFacts};
use brokk_bifrost_core::cache_db::publication_lineage::PublicationLineageError;
use brokk_bifrost_core::gitblob::ParseVariant;
use brokk_bifrost_resolution::inventory::{
    DerivationRead, RustBlobActivity, RustFileUnitAvailabilityEntry,
    RustLocalGlobNameAbsenceEvidence, RustSelectedReads, RustSelectedUnitsPublication,
    RustUnitAvailability, SelectedMountInventory, StoreInventoryPtr, UpdateProjectionReads,
};
use brokk_bifrost_resolution::resolution::{SelectedResolutionMountOrdinal, SharedNameInterner};
use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence, RustGlobNamespace};
use brokk_bifrost_rust::selected_context::RustSelectedManifestMount;
use brokk_bifrost_store_api::python_unit_summaries::PythonUnknownNameRead;
use brokk_bifrost_store_api::reader_binding::ReaderBinding;
use brokk_bifrost_store_api::rust_crates::SelectedRustTopologyCoverage;
use brokk_bifrost_store_api::rust_unit_summaries::{
    RustSummaryCargoRouteRow, RustSummaryPackageRow,
};
use brokk_bifrost_store_api::selection::{
    SelectedContentComparison, SelectedResolutionLanguageState,
};
use brokk_bifrost_store_api::unit_summary::UnitLive;
use brokk_bifrost_store_api::workspace_inputs::WorkspaceContentPackageFacts;

macro_rules! forward_api {
    ($trait:ident for $type:ty {
        $(fn $name:ident (&self $(, $arg:ident : $ty:ty)* $(,)?) $(-> $ret:ty)?;)*
    }) => {
        #[allow(clippy::too_many_arguments, clippy::type_complexity)]
        impl $trait for $type {
            $(fn $name(&self $(, $arg: $ty)*) $(-> $ret)? {
                <$type>::$name(self $(, $arg)*)
            })*
        }
    };
}

forward_api! { RustSelectedReads for SelectedResolutionMountInventory<'_> {
    fn rust_unit_availability(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<RustUnitAvailability>>;
    fn rust_unit_in_temp_selected(&self, unit: &[u8; 32]) -> Result<bool>;
    fn rust_selected_file_unit_keys(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<[u8; 32]>>;
    fn rust_file_unit_availability_all(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<([u8; 32], RustFileUnitAvailabilityEntry)>>;
    fn rust_published_unit_inputs_digest(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<[u8; 32]>>;
    fn rust_local_glob_name_absence_with_evidence(
        &self,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: RustGlobNamespace,
        name: &str,
    ) -> Result<RustLocalGlobNameAbsenceEvidence>;
    fn rust_glob_external_import_with_evidence(
        &self, file: &str, start: usize, segments: &[String], namespace: RustGlobNamespace, name: &str,
    ) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence>;
    fn rust_units_read_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        units: &[[u8; 32]],
        paths: &[String],
    ) -> Result<bool>;
    fn rust_invocation_identity(
        &self,
        record: &dyn Fn(
            crate::analyzer::semantic::derivation::DerivationKindId,
            &crate::analyzer::semantic::derivation::DerivationQuestion,
        ),
        file: &Path,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        cancellation: &CancellationToken,
        charge: &mut dyn FnMut(usize) -> bool,
        root_prelude: &mut dyn FnMut(
            &Path,
            brokk_bifrost_store_api::Oid,
        ) -> std::result::Result<
            brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
        >,
        services: &dyn brokk_bifrost_resolution::operation::services::SelectedAnalyzerServices,
        rootless_prelude: &mut dyn FnMut(
        ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
    ) -> Result<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>;
    fn rust_file_unit_availability(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<([u8; 32], RustUnitAvailability)>>;
    fn rust_name_unit_availability(
        &self,
        s: &WorkspaceSnapshotId,
        name: &str,
    ) -> Result<Vec<([u8; 32], RustUnitAvailability)>>;
    fn rust_selected_units_known(
        &self,
        s: &WorkspaceSnapshotId,
    ) -> Result<RustSelectedUnitsPublication>;
    fn rust_selected_units_known_for_path(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<RustSelectedUnitsPublication>;
    fn rust_source_listing_complete(
        &self,
        snapshot: &WorkspaceSnapshotId,
        derivation_identity: [u8; 32],
    ) -> Result<bool>;
    fn rust_selected_package_rows_for_unit(
        &self,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryPackageRow>>;
    fn rust_broad_placement_rows(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Vec<(String, String, String, i64, Option<String>)>>;
    fn rust_unit_file_activity(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Vec<(String, RustBlobActivity)>>;
    fn rust_unit_placement_activity(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Vec<(String, String, RustBlobActivity, bool, bool)>>;
    fn rust_selected_manifest_mounts_at_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<(Vec<RustSelectedManifestMount>, [u8; 32], Vec<String>)>;
    fn rust_summary_cargo_route_rows_for_unit(
        &self,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryCargoRouteRow>>;
    fn rust_selected_cargo_configuration_at_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<std::result::Result<RustCargoConfiguration, Vec<String>>>;
    fn rust_unit_inputs(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<([u8; 32], bool)>>;
    fn rust_unit_dependents(
        &self,
        s: &WorkspaceSnapshotId,
        target: &[u8; 32],
    ) -> Result<Vec<([u8; 32], String)>>;
    fn selected_rust_topology_coverage(
        &self,
        path: &str,
    ) -> Result<Option<SelectedRustTopologyCoverage>>;
    fn rust_module_route_facts(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        oids: &[Oid],
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<HashMap<Oid, RustModuleRouteFacts>>>;
    fn rust_file_units(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<[u8; 32]>>;
    fn rust_broad_file_units(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<[u8; 32]>>;
    fn rust_detached_file_units(
        &self,
        s: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<Vec<[u8; 32]>>;
    fn rust_package_units(
        &self,
        s: &WorkspaceSnapshotId,
        package: &str,
    ) -> Result<Vec<([u8; 32], u32)>>;
    fn rust_unit_package_rows(
        &self,
        s: &WorkspaceSnapshotId,
        unit: &[u8; 32],
    ) -> Result<Option<(Vec<RustSummaryPackageRow>, bool)>>;
    fn rust_crate_name_units(
        &self,
        s: &WorkspaceSnapshotId,
        name: &str,
    ) -> Result<Vec<([u8; 32], String, String)>>;
    fn rust_selection_overlay_paths(&self) -> Result<Vec<String>>;
    fn rust_selection_has_overlay(&self) -> Result<bool>;
    fn rust_local_glob_closure_reads_paths(&self, file: &str, paths: &[String]) -> Result<bool>;
    fn rust_local_glob_name_absence(
        &self,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: RustGlobNamespace,
        name: &str,
    ) -> Result<RustGlobNameAbsence>;
    fn rust_added_edge_targets_path(&self, path: &str) -> Result<bool>;
    fn rust_acquired_configuration_for_standard_root(
        &self,
        snapshot: &WorkspaceSnapshotId,
        directory: &std::path::Path,
    ) -> Result<Option<(RustCargoConfiguration, brokk_bifrost_store_api::read_ledger::ReadKey)>>;
    fn rust_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(String, String, Vec<u8>)>>;
    fn rust_unavailable_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<crate::analyzer::store::UnavailableConfigurationInput>>;
    fn rust_file_compilation_targets_for_selection(
        &self,
        path: &std::path::Path,
    ) -> Result<(Vec<[u8; 32]>, brokk_bifrost_resolution::operation::rust::RustFileConfigurationTargets)>;
    fn with_rust_configuration_preparation_slot(
        &self,
        init: fn() -> Box<dyn std::any::Any>,
        visit: &mut dyn FnMut(&mut dyn std::any::Any),
    ) -> Result<()>;
    fn require_publication_nonce(&self) -> std::result::Result<[u8; 16], PublicationLineageError>;
    fn live_unit_summary(
        &self,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
        producer_epoch: &str,
        derivation_identity: [u8; 32],
    ) -> Result<UnitLive>;
    fn read_rust_usage_facts(&self, key: &BlobKey) -> Result<RustUsageFacts>;
    fn rust_fact_blob_published(&self, oid: Oid) -> Result<bool>;
    fn rust_inner_attributes(&self, oid: Oid) -> Result<Vec<(String, String)>>;
    fn rust_root_has_parse_error(&self, oid: Oid) -> Result<Option<bool>>;
    fn selected_rust_unit_closure(&self, root_unit_key: &[u8; 32]) -> Result<Vec<[u8; 32]>>;
} }

// Methods whose trait signature is the inherent one are forwarded; the few that
// the trait narrows or boxes are written out below.
macro_rules! forward_inventory_methods {
    ($(fn $name:ident (&self $(, $arg:ident : $ty:ty)* $(,)?) $(-> $ret:ty)?;)*) => {
        $(fn $name(&self $(, $arg: $ty)*) $(-> $ret)? {
            SelectedResolutionMountInventory::$name(self $(, $arg)*)
        })*
    };
}

impl SelectedMountInventory for SelectedResolutionMountInventory<'_> {
    fn pinned_selection_reads(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads> {
        Some(&self.conn)
    }

    fn selected_read_memo_identity(
        &self,
    ) -> Result<Option<brokk_bifrost_resolution::inventory::SelectedReadMemoIdentity>> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision;
        let binding = self.derivation_reader_binding()?;
        if !binding.is_established() || !self.derivation_read_still_bound(&binding) {
            return Ok(None);
        }
        Ok(Some(
            brokk_bifrost_resolution::inventory::SelectedReadMemoIdentity::from_selected_reader(
                self.store_inventory_ptr()
                    .expect("store supplies its inventory token"),
                self.store_identity(),
                self.selected_read_request_identity(),
                self.pooled_reader_serial(),
                self.selected_read_epoch(),
            ),
        ))
    }

    forward_inventory_methods! {
        fn fingerprint(&self) -> [u8; 32];
        fn store_identity(&self) -> usize;
        fn workspace_id(&self) -> &str;
        fn languages(&self) -> Result<&[SelectedResolutionLanguageState]>;
        fn scope_identity(&self) -> [u8; 32];
        fn staged_read_epoch(&self) -> (u64, u64);
        fn has_unstaged_workspace_scope(&self) -> bool;
        fn reader_binding(&self) -> Result<ReaderBinding>;
        fn derivation_reader_binding(&self) -> Result<ReaderBinding>;
        fn derivation_read_still_bound(&self, binding: &ReaderBinding) -> bool;
        fn rust_topology_coverage_binding(&self) -> Result<ReaderBinding>;
        fn proves_configuration_only_selection(&self) -> Result<bool>;
        fn proves_configuration_route_recipe(&self, binding: &ReaderBinding) -> bool;
        fn proves_declared_rust_route_recipe(&self, binding: &ReaderBinding) -> bool;
        fn stamp_declared_rust_route_recipe(&self);
        fn clear_site_row_memo_for_file_window(&self);
        fn python_unknown_name_reads(&self, summary_id: i64) -> Result<Vec<PythonUnknownNameRead>>;
        fn reader_is_autocommit(&self) -> bool;
        fn note_stage_content_commit(&self);
        fn pause_stage_read(&self) -> Result<()>;
        fn resume_stage_read(&self) -> Result<()>;
    }

    fn derivation_read_boxed(&self) -> Result<Option<Box<dyn DerivationRead + '_>>> {
        Ok(self
            .derivation_read()?
            .map(|lease| Box::new(lease) as Box<dyn DerivationRead + '_>))
    }

    fn mount_file_version_id(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<Option<i64>> {
        Ok(self.mount_record_by_ordinal(ordinal)?.file_version_id())
    }

    fn selection_mounts_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<bool> {
        Ok(self
            .mount_record_for_path(storage_language, persisted_relative_path)?
            .is_some())
    }

    fn store_inventory_ptr(&self) -> Option<StoreInventoryPtr<'_>> {
        // SAFETY: `self` is a valid `SelectedResolutionMountInventory` and the
        // returned token is bound to the borrow of `self`.
        Some(unsafe { StoreInventoryPtr::from_store_inventory(std::ptr::from_ref(self).cast()) })
    }

    fn selected_read_cancellation(&self) -> brokk_bifrost_core::CancellationToken {
        SelectedResolutionMountInventory::selected_read_cancellation(self)
    }

    fn selected_source_membership(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        path: &str,
    ) -> Result<bool> {
        super::selected_read::selected_source_membership(self, language, path)
    }

    fn selected_dependency_evidence_digest(
        &self,
        language: Language,
    ) -> Result<Option<crate::analyzer::semantic::ids::StableDigest>> {
        super::dependency_file_evidence::selected_inventory_digest(self, language)
    }

    fn rust_summary_current_digest(
        &self,
        owning_unit: &[u8; 32],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<[u8; 32]>> {
        use super::rust_unit_summaries::RustSummaryCurrentness;
        Ok(
            match self.rust_summary_currentness(owning_unit, cancellation)? {
                RustSummaryCurrentness::Current { summary_digest } => Some(summary_digest),
                RustSummaryCurrentness::Stale | RustSummaryCurrentness::Unavailable => None,
            },
        )
    }

    fn go_package_definitions(
        &self,
        definitions: &[brokk_bifrost_resolution::resolution::SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Vec<brokk_bifrost_resolution::resolution::SemanticId>> {
        use brokk_bifrost_resolution::resolution::BatchResolutionFragmentSource;
        let source =
            super::resolution_lexical::SelectedResolutionLexicalSource::new_on_demand(self);
        let rows = source.lookup_definition_nodes(definitions, cancellation)?;
        let pairs = rows
            .iter()
            .filter_map(|row| row.node().map(|node| (node, row.definition())))
            .collect::<Vec<_>>();
        let nodes = pairs.iter().map(|(node, _)| *node).collect::<Vec<_>>();
        let Some(namespaces) = source.go_definition_namespaces(&nodes, &pairs, cancellation)?
        else {
            return Ok(Vec::new());
        };
        Ok(pairs
            .into_iter()
            .filter_map(|(node, definition)| {
                namespaces
                    .get(&node)
                    .is_some_and(|set| set.includes_package())
                    .then_some(definition)
            })
            .collect())
    }

    fn python_is_module_definition(
        &self,
        definition: brokk_bifrost_resolution::resolution::SemanticId,
    ) -> Result<bool> {
        super::resolution_operation::python_demand::is_module_definition(
            self,
            definition,
            &self.python_module_sites,
        )
    }

    fn python_definition_module_anchor(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        file: &brokk_bifrost_core::analyzer::ProjectFile,
    ) -> Result<Option<brokk_bifrost_core::analyzer::fq_name::FqName>> {
        super::resolution_operation::native_units::python_definition_module_anchor(
            self, ordinal, file,
        )
    }

    fn python_receiver_seed(
        &self,
        slot: brokk_bifrost_resolution::resolution::SemanticId,
        context: &brokk_bifrost_resolution::resolution::ConditionalTypeSeedContext<'_>,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<brokk_bifrost_resolution::resolution::ConditionalTypeSeedRead> {
        super::python_member_rows::receiver_seed(self, slot, context, cancellation)
    }

    fn go_definition_module_anchor(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<Option<brokk_bifrost_core::analyzer::fq_name::FqName>> {
        super::resolution_operation::native_units::go_definition_module_anchor(self, ordinal)
    }

    fn selected_content_comparisons(
        &self,
        recorded: &[SelectedContentComparison],
        relevant: &dyn Fn(&Path) -> bool,
    ) -> Result<Vec<SelectedContentComparison>> {
        SelectedResolutionMountInventory::selected_content_comparisons(self, recorded, relevant)
    }

    fn shared_names(&self) -> Box<dyn SharedNameInterner + '_> {
        Box::new(SelectedResolutionMountInventory::shared_names(self))
    }
}

/// The store's concrete inventory behind a trait object.
///
/// Transitional: `SelectedRead` and the Python mutation reads still take the
/// concrete inventory because their parameter types (`SelectedAnalyzerServices`,
/// `PythonMutationQuery`) have not left the store. The store's
/// `SelectedMountInventory` implementation is the only one that returns a
/// pointer, and it returns its own. Any other implementation yields `None`.
#[doc(hidden)]
pub fn concrete_inventory<'a>(
    inventory: &'a dyn SelectedMountInventory,
) -> Option<&'a SelectedResolutionMountInventory<'a>> {
    let ptr = inventory.store_inventory_ptr()?;
    // SAFETY: `StoreInventoryPtr<'a>` can only be built by the unsafe
    // `from_store_inventory`, whose contract is a valid store inventory that
    // stays live and borrowed for `'a`.
    Some(unsafe { &*ptr.as_ptr().cast::<SelectedResolutionMountInventory<'a>>() })
}

impl DerivationRead for DerivationReadLease<'_, '_> {}

forward_api! { UpdateProjectionReads for UpdateProjectionRead<'_> {
    fn had_failure(&self) -> bool;
    fn require_epoch(&self, language: &str, generation: GenerationId) -> Result<()>;
    fn selected_set_complete(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool>;
    fn parsed_blob_keys(
        &self,
        entries: &[BlobKey],
        generations: &HashMap<String, GenerationId>,
    ) -> Result<HashSet<BlobKey>>;
    fn selected_variants(
        &self,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<Vec<Option<ParseVariant>>>;
    fn source_refused(&self, snapshot: &WorkspaceSnapshotId, path: &str, oid: Oid) -> Result<bool>;
    fn package_facts(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        oids: &[Oid],
        anchor: Option<PackageAnchor>,
    ) -> Result<WorkspaceContentPackageFacts>;
    fn hydrate(
        &self,
        key: &BlobKey,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Option<FileState>>;
    fn index_digests(
        &self,
        adapter: &dyn StoreLanguageAdapter,
        state: &FileState,
        blob: &BlobKey,
        generation: GenerationId,
        path_symbol: Option<&PathSymbolRow>,
        packages: &[String],
    ) -> Result<Option<Vec<IndexEntryDigest>>>;
} }

// Object safety and supertrait elaboration, checked at compile time.
const _: () = {
    fn inventory<'a, 'store: 'a>(
        inventory: &'a SelectedResolutionMountInventory<'store>,
    ) -> &'a dyn SelectedMountInventory {
        inventory
    }
    fn rust_reads(inventory: &dyn SelectedMountInventory) -> &dyn RustSelectedReads {
        inventory
    }
    fn update_projection<'a, 'store: 'a>(
        read: &'a UpdateProjectionRead<'store>,
    ) -> &'a dyn UpdateProjectionReads {
        read
    }
    let _ = (inventory, rust_reads, update_projection);
};

#[cfg(test)]
mod tests {
    // Deliberately not importing `RustSelectedReads`: the supertrait methods
    // must be callable through `&dyn SelectedMountInventory` alone.
    use super::super::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome, tests as selection,
    };
    use super::*;
    use brokk_bifrost_core::CancellationToken;
    use brokk_bifrost_resolution::inventory::{SelectedMountInventory, UpdateProjectionReads};
    use brokk_bifrost_resolution::resolution::{
        ConditionalTypeSeedContext, ConditionalTypeSeedRead, SemanticId,
    };

    /// A `SelectedMountInventory` that is not the store's: it forwards every
    /// read but keeps the default `store_inventory_ptr`, which is `None`.
    struct NonStoreInventory<'a>(&'a dyn SelectedMountInventory);

    macro_rules! delegate_to_inner {
        ($(fn $name:ident (&self $(, $arg:ident : $ty:ty)* $(,)?) $(-> $ret:ty)?;)*) => {
            $(fn $name(&self $(, $arg: $ty)*) $(-> $ret)? {
                self.0.$name($($arg),*)
            })*
        };
    }

    impl brokk_bifrost_resolution::inventory::RustSelectedReads for NonStoreInventory<'_> {
        delegate_to_inner! {
            fn rust_unit_availability( &self, s: &WorkspaceSnapshotId, unit: &[u8; 32], ) -> Result<Option<RustUnitAvailability>>;
            fn rust_unit_in_temp_selected(&self, unit: &[u8; 32]) -> Result<bool>;
            fn rust_selected_file_unit_keys(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<[u8; 32]>>;
            fn rust_file_unit_availability_all(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<([u8; 32], RustFileUnitAvailabilityEntry)>>;
            fn rust_published_unit_inputs_digest(&self, s: &WorkspaceSnapshotId, unit: &[u8; 32]) -> Result<Option<[u8; 32]>>;
            fn rust_local_glob_name_absence_with_evidence(&self, file: &str, start: usize, segments: &[String], namespace: RustGlobNamespace, name: &str) -> Result<RustLocalGlobNameAbsenceEvidence>;
            fn rust_glob_external_import_with_evidence(&self, file: &str, start: usize, segments: &[String], namespace: RustGlobNamespace, name: &str) -> Result<brokk_bifrost_resolution::inventory::RustGlobExternalImportEvidence>;
            fn rust_units_read_paths(&self, snapshot: &WorkspaceSnapshotId, units: &[[u8; 32]], paths: &[String]) -> Result<bool>;
            fn rust_invocation_identity(
                &self,
                record: &dyn Fn(
                    crate::analyzer::semantic::derivation::DerivationKindId,
                    &crate::analyzer::semantic::derivation::DerivationQuestion,
                ),
                file: &Path,
                syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
                cancellation: &CancellationToken,
                charge: &mut dyn FnMut(usize) -> bool,
                root_prelude: &mut dyn FnMut(
                    &Path,
                    brokk_bifrost_store_api::Oid,
                ) -> std::result::Result<
                    brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
                    brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
                >,
                services: &dyn brokk_bifrost_resolution::operation::services::SelectedAnalyzerServices,
        rootless_prelude: &mut dyn FnMut(
                ) -> brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
            ) -> Result<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>;
            fn rust_file_unit_availability( &self, s: &WorkspaceSnapshotId, path: &str, ) -> Result<Vec<([u8; 32], RustUnitAvailability)>>;
            fn rust_name_unit_availability( &self, s: &WorkspaceSnapshotId, name: &str, ) -> Result<Vec<([u8; 32], RustUnitAvailability)>>;
            fn rust_selected_units_known( &self, s: &WorkspaceSnapshotId, ) -> Result<RustSelectedUnitsPublication>;
            fn rust_selected_units_known_for_path( &self, s: &WorkspaceSnapshotId, path: &str, ) -> Result<RustSelectedUnitsPublication>;
            fn rust_source_listing_complete( &self, snapshot: &WorkspaceSnapshotId, derivation_identity: [u8; 32], ) -> Result<bool>;
            fn rust_selected_package_rows_for_unit( &self, snapshot: &WorkspaceSnapshotId, unit_key: &[u8; 32], ) -> Result<Vec<RustSummaryPackageRow>>;
            fn rust_broad_placement_rows( &self, s: &WorkspaceSnapshotId, unit: &[u8; 32], ) -> Result<Vec<(String, String, String, i64, Option<String>)>>;
            fn rust_unit_file_activity( &self, s: &WorkspaceSnapshotId, unit: &[u8; 32], ) -> Result<Vec<(String, RustBlobActivity)>>;
            fn rust_unit_placement_activity( &self, s: &WorkspaceSnapshotId, unit: &[u8; 32], ) -> Result<Vec<(String, String, RustBlobActivity, bool, bool)>>;
            fn rust_selected_manifest_mounts_at_paths( &self, snapshot: &WorkspaceSnapshotId, paths: &[String], ) -> Result<(Vec<RustSelectedManifestMount>, [u8; 32], Vec<String>)>;
            fn rust_summary_cargo_route_rows_for_unit( &self, snapshot: &WorkspaceSnapshotId, unit_key: &[u8; 32], ) -> Result<Vec<RustSummaryCargoRouteRow>>;
            fn rust_selected_cargo_configuration_at_paths( &self, snapshot: &WorkspaceSnapshotId, paths: &[String], ) -> Result<std::result::Result<RustCargoConfiguration, Vec<String>>>;
            fn rust_unit_inputs( &self, s: &WorkspaceSnapshotId, unit: &[u8; 32], ) -> Result<Option<([u8; 32], bool)>>;
            fn rust_unit_dependents( &self, s: &WorkspaceSnapshotId, target: &[u8; 32], ) -> Result<Vec<([u8; 32], String)>>;
            fn selected_rust_topology_coverage( &self, path: &str, ) -> Result<Option<SelectedRustTopologyCoverage>>;
            fn rust_module_route_facts( &self, key: &BlobKey, generation: GenerationId, oids: &[Oid], keep_going: &dyn Fn() -> bool, ) -> Result<Option<HashMap<Oid, RustModuleRouteFacts>>>;
            fn rust_file_units(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<[u8; 32]>>;
            fn rust_broad_file_units(&self, s: &WorkspaceSnapshotId, path: &str) -> Result<Vec<[u8; 32]>>;
            fn rust_detached_file_units( &self, s: &WorkspaceSnapshotId, path: &str, ) -> Result<Vec<[u8; 32]>>;
            fn rust_package_units( &self, s: &WorkspaceSnapshotId, package: &str, ) -> Result<Vec<([u8; 32], u32)>>;
            fn rust_unit_package_rows( &self, s: &WorkspaceSnapshotId, unit: &[u8; 32], ) -> Result<Option<(Vec<RustSummaryPackageRow>, bool)>>;
            fn rust_crate_name_units( &self, s: &WorkspaceSnapshotId, name: &str, ) -> Result<Vec<([u8; 32], String, String)>>;
            fn rust_selection_overlay_paths(&self) -> Result<Vec<String>>;
            fn rust_selection_has_overlay(&self) -> Result<bool>;
            fn rust_local_glob_closure_reads_paths(&self, file: &str, paths: &[String]) -> Result<bool>;
            fn rust_local_glob_name_absence( &self, file: &str, start: usize, segments: &[String], namespace: RustGlobNamespace, name: &str, ) -> Result<RustGlobNameAbsence>;
            fn rust_added_edge_targets_path(&self, path: &str) -> Result<bool>;
            fn rust_acquired_configuration_for_standard_root(
                &self,
                snapshot: &WorkspaceSnapshotId,
                directory: &std::path::Path,
            ) -> Result<Option<(RustCargoConfiguration, brokk_bifrost_store_api::read_ledger::ReadKey)>>;
            fn rust_root_has_parse_error(&self, oid: Oid) -> Result<Option<bool>>;
            fn rust_configuration_inputs( &self, snapshot: &WorkspaceSnapshotId, ) -> Result<Vec<(String, String, Vec<u8>)>>;
            fn rust_unavailable_configuration_inputs(
                &self,
                snapshot: &WorkspaceSnapshotId,
            ) -> Result<Vec<crate::analyzer::store::UnavailableConfigurationInput>>;
            fn require_publication_nonce(&self) -> std::result::Result<[u8; 16], PublicationLineageError>;
            fn live_unit_summary( &self, snapshot: &WorkspaceSnapshotId, unit_key: &[u8; 32], producer_epoch: &str, derivation_identity: [u8; 32], ) -> Result<UnitLive>;
            fn read_rust_usage_facts(&self, key: &BlobKey) -> Result<RustUsageFacts>;
            fn rust_fact_blob_published(&self, oid: Oid) -> Result<bool>;
            fn rust_inner_attributes(&self, oid: Oid) -> Result<Vec<(String, String)>>;
            fn selected_rust_unit_closure(&self, root_unit_key: &[u8; 32]) -> Result<Vec<[u8; 32]>>;
        }
    }

    impl SelectedMountInventory for NonStoreInventory<'_> {
        delegate_to_inner! {
            fn fingerprint(&self) -> [u8; 32];
            fn store_identity(&self) -> usize;
            fn workspace_id(&self) -> &str;
            fn languages(&self) -> Result<&[SelectedResolutionLanguageState]>;
            fn scope_identity(&self) -> [u8; 32];
            fn staged_read_epoch(&self) -> (u64, u64);
            fn has_unstaged_workspace_scope(&self) -> bool;
            fn reader_binding(&self) -> Result<ReaderBinding>;
            fn derivation_reader_binding(&self) -> Result<ReaderBinding>;
            fn derivation_read_still_bound(&self, binding: &ReaderBinding) -> bool;
            fn rust_topology_coverage_binding(&self) -> Result<ReaderBinding>;
            fn derivation_read_boxed(&self) -> Result<Option<Box<dyn DerivationRead + '_>>>;
            fn proves_configuration_only_selection(&self) -> Result<bool>;
            fn proves_configuration_route_recipe(&self, binding: &ReaderBinding) -> bool;
            fn proves_declared_rust_route_recipe(&self, binding: &ReaderBinding) -> bool;
            fn stamp_declared_rust_route_recipe(&self);
            fn mount_file_version_id(&self, ordinal: SelectedResolutionMountOrdinal) -> Result<Option<i64>>;
            fn selection_mounts_path( &self, storage_language: &str, persisted_relative_path: &str, ) -> Result<bool>;
            fn selected_read_cancellation(&self) -> CancellationToken;
            fn selected_source_membership(&self, language: Language, path: &str) -> Result<bool>;
            fn selected_dependency_evidence_digest(&self, language: Language) -> Result<Option<crate::analyzer::semantic::ids::StableDigest>>;
            fn rust_summary_current_digest( &self, owning_unit: &[u8; 32], cancellation: &CancellationToken, ) -> Result<Option<[u8; 32]>>;
            fn go_package_definitions(&self, definitions: &[SemanticId], cancellation: &CancellationToken) -> Result<Vec<SemanticId>>;
            fn python_is_module_definition(&self, definition: SemanticId) -> Result<bool>;
            fn python_definition_module_anchor( &self, ordinal: SelectedResolutionMountOrdinal, file: &ProjectFile, ) -> Result<Option<FqName>>;
            fn python_receiver_seed( &self, slot: SemanticId, context: &ConditionalTypeSeedContext<'_>, cancellation: &CancellationToken, ) -> Result<ConditionalTypeSeedRead>;
            fn go_definition_module_anchor( &self, ordinal: SelectedResolutionMountOrdinal, ) -> Result<Option<FqName>>;
            fn selected_content_comparisons( &self, recorded: &[SelectedContentComparison], relevant: &dyn Fn(&std::path::Path) -> bool, ) -> Result<Vec<SelectedContentComparison>>;
                fn clear_site_row_memo_for_file_window(&self);
            fn shared_names(&self) -> Box<dyn SharedNameInterner + '_>;
            fn python_unknown_name_reads(&self, summary_id: i64) -> Result<Vec<PythonUnknownNameRead>>;
            fn reader_is_autocommit(&self) -> bool;
            fn note_stage_content_commit(&self);
            fn pause_stage_read(&self) -> Result<()>;
            fn resume_stage_read(&self) -> Result<()>;
        }
    }

    struct NoServices;
    impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal for NoServices {
        fn refuse_read_reuse(&self) {}
    }
    impl super::super::resolution_operation::SelectedAnalyzerServices for NoServices {
        fn selected_read_recorder(
            &self,
        ) -> Option<super::super::selected_read::SelectedReadRecorder<'_>> {
            None
        }
        fn record_selected_dependency(
            &self,
            _: &super::super::selected_read::SelectedDependency,
        ) -> Result<()> {
            Ok(())
        }
        fn declarations_named(
            &self,
            _: &brokk_bifrost_core::analyzer::ProjectFile,
            _: &str,
        ) -> Vec<brokk_bifrost_core::analyzer::CodeUnit> {
            Vec::new()
        }
        fn verified_declaration(
            &self,
            _: &brokk_bifrost_core::analyzer::CodeUnit,
        ) -> Option<brokk_bifrost_core::analyzer::CodeUnit> {
            None
        }
        fn external_inventory_providers(
            &self,
            _: &super::super::active_models::ResolvedActiveSemanticModels,
        ) -> std::result::Result<
            Vec<String>,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        > {
            Ok(Vec::new())
        }
        fn active_models(
            &self,
        ) -> Option<std::sync::Arc<super::super::active_models::ResolvedActiveSemanticModels>>
        {
            None
        }
        fn model_authority(
            &self,
        ) -> Option<
            std::sync::Arc<
                dyn super::super::resolution_operation::SelectedModelAuthority + Send + Sync,
            >,
        > {
            None
        }
    }

    #[test]
    fn selected_read_refuses_a_non_store_inventory_with_a_typed_error() {
        let (store, workspace, snapshots) = selection::qualifier_completion_gap_fixture();
        let SelectedResolutionMountInventoryOutcome::Ready(concrete) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory");
        };
        let store_backed: &dyn SelectedMountInventory = &*concrete;
        assert!(concrete_inventory(store_backed).is_some());
        assert!(
            super::super::selected_read::SelectedRead::from_inventory(store_backed, &NoServices)
                .is_ok()
        );
        let foreign = NonStoreInventory(store_backed);
        let foreign_inventory: &dyn SelectedMountInventory = &foreign;
        let error = foreign_inventory
            .rust_file_compilation_targets_for_selection(Path::new("src/lib.rs"))
            .unwrap_err();
        assert!(error.to_string().contains("unsupported"), "{error}");
        let mut visited = false;
        let error = foreign_inventory
            .with_rust_configuration_preparation_slot(|| Box::new(()), &mut |_| visited = true)
            .unwrap_err();
        assert!(error.to_string().contains("unsupported"), "{error}");
        assert!(!visited, "unsupported inventories must not create a slot");
        assert!(concrete_inventory(&foreign).is_none());
        let error =
            super::super::selected_read::SelectedRead::from_inventory(&foreign, &NoServices)
                .err()
                .expect("a non-store inventory cannot back a SelectedRead");
        assert!(error.to_string().contains("store-backed"), "{error}");
    }

    #[test]
    fn inventory_trait_object_answers_through_the_supertrait_and_ends_derivation_reads() {
        let (store, workspace, snapshots) = selection::qualifier_completion_gap_fixture();
        let SelectedResolutionMountInventoryOutcome::Ready(concrete) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory");
        };
        let inventory: &dyn SelectedMountInventory = &*concrete;

        assert_eq!(inventory.fingerprint(), concrete.fingerprint());
        assert_eq!(inventory.store_identity(), concrete.store_identity());
        assert_eq!(inventory.workspace_id(), workspace.as_str());
        let languages = inventory.languages().unwrap();
        assert_eq!(languages.len(), 1);
        assert_eq!(languages[0].snapshot_id(), snapshots["go"]);
        // Supertrait method, no `RustSelectedReads` import in scope.
        assert!(!inventory.rust_selection_has_overlay().unwrap());

        assert!(inventory.reader_is_autocommit());
        let lease = inventory
            .derivation_read_boxed()
            .unwrap()
            .expect("no stage read is active, so the demand holds its own");
        assert!(!inventory.reader_is_autocommit());
        let binding = inventory.derivation_reader_binding().unwrap();
        assert!(inventory.derivation_read_still_bound(&binding));
        // A second demand borrows the active read instead of nesting one.
        assert!(inventory.derivation_read_boxed().unwrap().is_none());
        drop(lease);
        assert!(inventory.reader_is_autocommit());
    }

    #[test]
    fn update_projection_trait_object_records_a_failed_read() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let old = store
            .ensure_language_epoch_value("python", "before")
            .unwrap();
        let new = store
            .ensure_language_epoch_value("python", "after")
            .unwrap();
        let store: &dyn brokk_bifrost_resolution::store_api::AnalyzerStoreApi = &store;
        let handle = store.begin_update_projection_read_handle().unwrap();
        let read: &dyn UpdateProjectionReads = handle.as_ref();
        assert!(!read.had_failure());
        read.require_epoch("python", new).unwrap();
        assert!(!read.had_failure());
        assert!(read.require_epoch("python", old).is_err());
        assert!(read.had_failure());
        assert!(handle.had_failure());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: selected unavailable Rust scan dropped non-cancellation failure accounting"
    )]
    fn rust_unavailable_configuration_inputs_counts_only_non_cancellation_errors() {
        use super::super::language_support::{StoreLanguageSupport, neutral_fixture};
        use super::super::{UnavailableConfigurationCause, UnavailableConfigurationInput};

        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
        }

        let (store, workspace, snapshots) = selection::qualifier_completion_gap_fixture();
        let generation = store
            .ensure_language_epoch_value("rust", "r4-counter-test")
            .unwrap();
        let rules = neutral_fixture::demand_installer_fixture(Language::Rust, &OptIn);
        let rust_snapshot = store
            .sync_workspace_inputs_with_unavailable_configuration(
                &workspace,
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[UnavailableConfigurationInput {
                    rel_path: "Cargo.toml".to_owned(),
                    cause: UnavailableConfigurationCause::Refused,
                }],
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();

        let token = CancellationToken::new();
        let SelectedResolutionMountInventoryOutcome::Ready(concrete) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &token,
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory");
        };
        let inventory: &dyn SelectedMountInventory = &*concrete;
        let baseline = store.selected_failure_counter.current();

        let rows = inventory
            .rust_unavailable_configuration_inputs(&rust_snapshot)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].rel_path, "Cargo.toml");
        assert_eq!(rows[0].cause, UnavailableConfigurationCause::Refused);
        assert_eq!(store.selected_failure_counter.current(), baseline);

        token.cancel();
        let cancelled = inventory
            .rust_unavailable_configuration_inputs(&rust_snapshot)
            .unwrap_err();
        assert!(cancelled.is_cancelled(), "{cancelled}");
        assert_eq!(store.selected_failure_counter.current(), baseline);
        drop(concrete);

        let workspace_id = workspace.as_str().to_owned();
        let generation_id = generation.get();
        store
            .conn
            .execute(move |connection| {
                connection.execute(
                    "UPDATE workspace_unavailable_configuration_inputs
                     SET cause = 'bogus_cause'
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
                    rusqlite::params![workspace_id, generation_id],
                )?;
                Ok::<(), super::super::StoreError>(())
            })
            .unwrap();
        let fresh_token = CancellationToken::new();
        let SelectedResolutionMountInventoryOutcome::Ready(concrete) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &fresh_token,
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory");
        };
        let inventory: &dyn SelectedMountInventory = &*concrete;
        let corrupt = inventory
            .rust_unavailable_configuration_inputs(&rust_snapshot)
            .unwrap_err();
        assert!(!corrupt.is_cancelled(), "{corrupt}");
        assert_eq!(store.selected_failure_counter.current(), baseline + 1);

        drop(rules);
        assert!(
            inventory
                .rust_unavailable_configuration_inputs(&rust_snapshot)
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.selected_failure_counter.current(), baseline + 1);
    }
}
