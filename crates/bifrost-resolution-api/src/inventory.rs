//! Object-safe capabilities of one selected resolution read.
//!
//! The store owns the connection-bound types behind these traits. The traits
//! carry exactly what the engine and the language analyses ask of them, so the
//! consumers can hold `&dyn SelectedMountInventory` without naming a connection
//! or a transaction. Reads that return `Result` use the store-neutral error of
//! `brokk-bifrost-store-api`.

mod rust_availability;

pub use rust_availability::{
    RustBlobActivity, RustFileUnitAvailabilityEntry, RustGlobExternalImportEvidence,
    RustGlobExternalImportLeaf, RustGlobRootEvidence, RustGlobUndeterminedParent,
    RustLocalGlobNameAbsenceEvidence, RustSelectedUnitsPublication, RustUnavailableUnitCause,
    RustUnitAvailability,
};

use crate::resolution::{
    ConditionalTypeSeedContext, ConditionalTypeSeedRead, SelectedResolutionMountOrdinal,
    SemanticId, SharedNameInterner,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::PackageAnchor;
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::rust_facts::{RustModuleRouteFacts, RustUsageFacts};
use brokk_bifrost_core::analyzer::{Language, ProjectFile};
use brokk_bifrost_core::cache_db::publication_lineage::PublicationLineageError;
use brokk_bifrost_core::gitblob::{BlobKey, ParseVariant};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence, RustGlobNamespace};
use brokk_bifrost_rust::selected_context::RustSelectedManifestMount;
use brokk_bifrost_store_api::IndexEntryDigest;
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::blob_declaration::PathSymbolRow;
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::file_state::FileState;
use brokk_bifrost_store_api::language_adapter::StoreLanguageAdapter;
use brokk_bifrost_store_api::python_unit_summaries::PythonUnknownNameRead;
use brokk_bifrost_store_api::reader_binding::ReaderBinding;
use brokk_bifrost_store_api::rust_crates::SelectedRustTopologyCoverage;
use brokk_bifrost_store_api::rust_unit_summaries::{
    RustSummaryCargoRouteRow, RustSummaryPackageRow,
};
use brokk_bifrost_store_api::selection::{
    SelectedContentComparison, SelectedResolutionLanguageState,
};
use brokk_bifrost_store_api::snapshot::{GenerationId, WorkspaceSnapshotId};
use brokk_bifrost_store_api::unit_summary::UnitLive;
use brokk_bifrost_store_api::workspace_inputs::WorkspaceContentPackageFacts;

/// Opaque, lifetime-bound pointer to `brokk-bifrost-store`'s concrete
/// `SelectedResolutionMountInventory`.
///
/// Transitional until `SelectedRead` moves off concrete inventory in S3k-2.
/// Safe implementations of `SelectedMountInventory` cannot construct this
/// token and must leave `store_inventory_ptr` returning `None`.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct StoreInventoryPtr<'a> {
    ptr: *const (),
    _borrow: std::marker::PhantomData<&'a ()>,
}

impl<'a> StoreInventoryPtr<'a> {
    /// # Safety
    /// `ptr` must point to a valid
    /// `brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionMountInventory`
    /// that remains live and immutably borrowed for `'a`.
    pub unsafe fn from_store_inventory(ptr: *const ()) -> Self {
        Self {
            ptr,
            _borrow: std::marker::PhantomData,
        }
    }

    pub fn as_ptr(self) -> *const () {
        self.ptr
    }
}

/// A derivation demand's read transaction, held while this value lives.
///
/// Dropping it ends the read, so a holder keeps it only for the demand. It has
/// no methods: the transaction it holds is the one the inventory already reads.
pub trait DerivationRead {}

/// Selected Rust route, availability and configuration reads on the
/// inventory's pinned reader.
///
/// Every method answers from the inventory's own read transaction, so a
/// derivation that holds the inventory sees one consistent snapshot.
pub trait RustSelectedReads {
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

    /// Conditional selected source leaf; the caller must supply the namespace claim.
    fn rust_glob_external_import_with_evidence(
        &self,
        file: &str,
        start: usize,
        segments: &[String],
        namespace: RustGlobNamespace,
        name: &str,
    ) -> Result<RustGlobExternalImportEvidence>;

    fn rust_units_read_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
        units: &[[u8; 32]],
        paths: &[String],
    ) -> Result<bool>;

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn rust_invocation_identity(
        &self,
        record: &dyn Fn(
            brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
        ),
        file: &std::path::Path,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        cancellation: &CancellationToken,
        charge: &mut dyn FnMut(usize) -> bool,
        root_prelude: &mut dyn FnMut(
            &std::path::Path,
            brokk_bifrost_store_api::Oid,
        ) -> std::result::Result<
            brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
            brokk_bifrost_rust::macro_matcher::StandardMacroIdentityUnknown,
        >,
        services: &dyn crate::operation::services::SelectedAnalyzerServices,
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

    #[allow(clippy::type_complexity)]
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

    #[allow(clippy::type_complexity)]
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

    /// Acquired Cargo inputs and the selected evidence read binding their identity.
    fn rust_acquired_configuration_for_standard_root(
        &self,
        snapshot: &WorkspaceSnapshotId,
        directory: &std::path::Path,
    ) -> Result<
        Option<(
            RustCargoConfiguration,
            brokk_bifrost_store_api::read_ledger::ReadKey,
        )>,
    >;

    fn rust_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(String, String, Vec<u8>)>>;

    fn rust_unavailable_configuration_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<crate::workspace_inputs::UnavailableConfigurationInput>>;

    /// The selected file's compilation units and configuration targets.
    fn rust_file_compilation_targets_for_selection(
        &self,
        _path: &std::path::Path,
    ) -> Result<(
        Vec<[u8; 32]>,
        crate::operation::rust::RustFileConfigurationTargets,
    )> {
        Err(brokk_bifrost_store_api::error::StoreError::new(
            "Rust compilation targets unsupported by selected inventory",
        ))
    }

    /// A fence-bound preparation slot; the value is erased because its type
    /// belongs to the Rust analysis consumer, rather than the inventory API.
    fn with_rust_configuration_preparation_slot(
        &self,
        _init: fn() -> Box<dyn std::any::Any>,
        _visit: &mut dyn FnMut(&mut dyn std::any::Any),
    ) -> Result<()> {
        Err(brokk_bifrost_store_api::error::StoreError::new(
            "Rust configuration preparation unsupported by selected inventory",
        ))
    }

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

    /// Published whole-file Rust parser error state; None means unavailable.
    fn rust_root_has_parse_error(&self, oid: Oid) -> Result<Option<bool>>;

    fn selected_rust_unit_closure(&self, root_unit_key: &[u8; 32]) -> Result<Vec<[u8; 32]>>;
}

/// One selected resolution read: the exact mount inventory a request binds into,
/// plus the reader bindings and derivation reads that certify what it computed.
///
/// `RustSelectedReads` is a supertrait so `&dyn SelectedMountInventory` answers
/// the Rust reads without a second import. The inventory borrows its store, so
/// the trait object is never `'static`.
/// Request-local authority bound to an established selected reader and all
/// epochs which can change its reads. Inventories mint it only after pinning.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SelectedReadMemoIdentity {
    store: usize,
    request: u64,
    reader_serial: u64,
    epoch: (u64, u64, [u8; 32], (u64, u64)),
}
impl SelectedReadMemoIdentity {
    #[doc(hidden)]
    pub fn from_selected_reader(
        _inventory: StoreInventoryPtr<'_>,
        store: usize,
        request: u64,
        reader_serial: u64,
        epoch: (u64, u64, [u8; 32], (u64, u64)),
    ) -> Self {
        Self {
            store,
            request,
            reader_serial,
            epoch,
        }
    }

    /// Whether both identities name the same pooled reader and continuous
    /// read snapshot, irrespective of staged-content and binding epochs.
    pub fn same_reader_snapshot(self, other: Self) -> bool {
        self.store == other.store
            && self.request == other.request
            && self.reader_serial == other.reader_serial
            && self.epoch.1 == other.epoch.1
    }
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for SelectedReadMemoIdentity {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

pub trait SelectedMountInventory: RustSelectedReads {
    /// The selected reader, when it can answer borrowed configuration reads.
    fn pinned_selection_reads(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads> {
        None
    }

    /// A request memo may be used only while this reader remains pinned at
    /// this identity. Unsupported inventories refuse reuse.
    fn selected_read_memo_identity(&self) -> Result<Option<SelectedReadMemoIdentity>> {
        Ok(None)
    }

    /// Digest of the whole selection: which mounts, at which content.
    fn fingerprint(&self) -> [u8; 32];

    /// Identity of the store that owns the reader, stable for its lifetime.
    fn store_identity(&self) -> usize;

    fn workspace_id(&self) -> &str;

    /// The selected languages, each at its exact workspace snapshot.
    fn languages(&self) -> Result<&[SelectedResolutionLanguageState]>;

    /// Digest of the mounts the request may currently bind into.
    fn scope_identity(&self) -> [u8; 32];

    /// Version of the staged content this reader's reads see.
    fn staged_read_epoch(&self) -> (u64, u64);

    /// True when no scope narrowing is in effect over the workspace selection.
    fn has_unstaged_workspace_scope(&self) -> bool;

    /// A lease from this inventory's live, pooled, main-read-only stage snapshot.
    fn reader_binding(&self) -> Result<ReaderBinding>;

    fn derivation_reader_binding(&self) -> Result<ReaderBinding>;

    fn derivation_read_still_bound(&self, binding: &ReaderBinding) -> bool;

    /// Authority only for the published Rust topology coverage derivation.
    fn rust_topology_coverage_binding(&self) -> Result<ReaderBinding>;

    /// Borrow an active crate-stage snapshot, or hold one for this demand.
    /// `None` means a stage read is already active and needs no extra hold.
    fn derivation_read_boxed(&self) -> Result<Option<Box<dyn DerivationRead + '_>>>;

    fn proves_configuration_only_selection(&self) -> Result<bool>;

    fn proves_configuration_route_recipe(&self, binding: &ReaderBinding) -> bool;

    fn proves_declared_rust_route_recipe(&self, binding: &ReaderBinding) -> bool;

    fn stamp_declared_rust_route_recipe(&self);

    /// The selected mount's `file_version_id`; `None` for an unpublished overlay.
    fn mount_file_version_id(&self, ordinal: SelectedResolutionMountOrdinal)
    -> Result<Option<i64>>;

    /// True when the selection mounts content at `persisted_relative_path`.
    fn selection_mounts_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<bool>;

    /// Transitional bridge for store-owned recorded reads whose parameter types
    /// have not left the store yet. Only the store's implementation returns
    /// `Some`; every other implementation keeps the `None` default, because
    /// `StoreInventoryPtr` cannot be built without `unsafe`.
    #[doc(hidden)]
    fn store_inventory_ptr(&self) -> Option<StoreInventoryPtr<'_>> {
        None
    }

    /// The request cancellation every read on this inventory observes.
    fn selected_read_cancellation(&self) -> CancellationToken;

    /// Whether this exact pinned selection mounts `path` for `language`. Both
    /// answers are certified by the pinned reader binding, never by raw disk.
    fn selected_source_membership(&self, language: Language, path: &str) -> Result<bool>;

    /// Digest of the dependency evidence selected by this bound inventory.
    /// Missing or unsupported selections cannot certify a digest.
    fn selected_dependency_evidence_digest(
        &self,
        _language: Language,
    ) -> Result<Option<brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest>> {
        Ok(None)
    }

    /// The owning unit's Current summary digest, or `None` when the summary is
    /// stale or unavailable. Cancellation is an error.
    fn rust_summary_current_digest(
        &self,
        owning_unit: &[u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<Option<[u8; 32]>>;

    /// Go definitions whose endpoint namespace includes Package.
    fn go_package_definitions(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<Vec<SemanticId>>;

    /// Python: whether `definition` is the nameless module declaration of its
    /// mounted file. The inventory memoizes the per-blob site for this request.
    fn python_is_module_definition(&self, definition: SemanticId) -> Result<bool>;

    /// Python: the canonical module placement published for a mounted file's
    /// OwnModule anchor; `None` when the publication has no such anchor.
    fn python_definition_module_anchor(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        file: &ProjectFile,
    ) -> Result<Option<FqName>>;

    /// Python: bounded conditional receiver evidence for one slot.
    fn python_receiver_seed(
        &self,
        slot: SemanticId,
        context: &ConditionalTypeSeedContext<'_>,
        cancellation: &CancellationToken,
    ) -> Result<ConditionalTypeSeedRead>;

    /// Go: the package placement authority for a selected definition's
    /// OwnModule anchor; `None` when the selection has no placement.
    fn go_definition_module_anchor(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<Option<FqName>>;

    fn selected_content_comparisons(
        &self,
        recorded: &[SelectedContentComparison],
        relevant: &dyn Fn(&std::path::Path) -> bool,
    ) -> Result<Vec<SelectedContentComparison>>;

    fn clear_site_row_memo_for_file_window(&self);

    /// The request's shared-name interner, over the store's interned identities.
    fn shared_names(&self) -> Box<dyn SharedNameInterner + '_>;

    fn python_unknown_name_reads(&self, summary_id: i64) -> Result<Vec<PythonUnknownNameRead>>;

    /// True when the reader holds no open transaction.
    fn reader_is_autocommit(&self) -> bool;

    fn note_stage_content_commit(&self);

    fn pause_stage_read(&self) -> Result<()>;

    fn resume_stage_read(&self) -> Result<()>;
}

/// One frozen read authority for watcher certification and fact projection.
///
/// Request-local: it never escapes the update's carry operation. A failed read
/// forbids certification even when a caller consumes the error.
pub trait UpdateProjectionReads {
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

    /// Hydrate one blob's file state on the frozen connection. The adapter's
    /// connection-taking hooks run on that same read.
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
}
