//! Rust point and type consumers of the selected native operation.
//!
//! Source authority, canonical binding identity, and typed completion are
//! established inside the selected operation before public result projection.

use brokk_bifrost_analysis::analyzer::native_points::NativePointOpen;
use brokk_bifrost_analysis::analyzer::operation::RustSelectedOperation;
use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause as StopCause;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;

use crate::analyzer::rust::RustAnalyzer;
use brokk_bifrost_analysis::analyzer::derivation_host::read_frame::OperationReadFrame;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;

use brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition;

use brokk_bifrost_resolution::resolution::fact_resolution::FactResolutionAnswer;

use brokk_bifrost_resolution::resolution::batch::ResolutionBatchMetrics;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_core::analyzer::type_layers::TypeLayers;

use brokk_bifrost_resolution::resolution::local_identity::SelectedSemanticLocator;

use brokk_bifrost_resolution::resolution::model::SemanticId;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionLocated;

#[cfg(test)]
use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationInput;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustCallerReferenceOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustReferenceAnswer;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustSourceDefinition;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustSourceDefinitionProjection;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustTypeProjection;

use brokk_bifrost_analysis::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionContentMountRequest;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionLanguage;

use brokk_bifrost_analysis::analyzer::store::resolution_selection::SelectedResolutionOverlayMask;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::ClaimSubjectRole;
use brokk_bifrost_analysis::analyzer::usages::get_definition::{CallApplicationKind, CallEvidence};

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::get_definition::{
    DefinitionLookupEvidence, DefinitionLookupOutcome, DefinitionLookupReason,
};

use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_definition::UnindexedClaim;

use brokk_bifrost_analysis::analyzer::usages::get_type::projection_target_kind;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupStatus;

use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupType;

use brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::analyzer::resolution_facts::{
    BindingProjectionKind, ResolutionNamespace, ResolutionSiteKind,
};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_core::sorted_json::key_sorted_json;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
#[path = "native_points/tests.rs"]
mod tests;

/// Classifies each completion reason before a Rust consumer applies its own
/// boundary or surface policy. A surface is content only when its semantic is
/// in the caller's certified set; unknown evidence remains open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RustIncompleteReasonClass {
    ExternalBoundary(crate::analyzer::structural::BoundaryStatus),
    ContentSurface,
    Other,
}

pub(crate) fn classify_rust_incomplete_reason(
    reason: &crate::analyzer::resolution::ResolutionIncompleteReason,
    std_derive_surfaces: &[SemanticId],
) -> RustIncompleteReasonClass {
    use crate::analyzer::resolution::ResolutionIncompleteReason as Reason;
    use crate::analyzer::structural::BoundaryStatus;

    match reason {
        Reason::OpenBoundary { status, .. } => match status {
            BoundaryStatus::ExternalDeclaredUnindexed | BoundaryStatus::ExternalUnknown => {
                RustIncompleteReasonClass::ExternalBoundary(*status)
            }
            BoundaryStatus::WorkspaceLocal | BoundaryStatus::ExternalIndexed => {
                RustIncompleteReasonClass::Other
            }
        },
        Reason::UnsupportedSemantic(semantic) if std_derive_surfaces.contains(semantic) => {
            RustIncompleteReasonClass::ContentSurface
        }
        Reason::Cancelled
        | Reason::CyclicExpansion(_)
        | Reason::CyclicPrefixDependency(_)
        | Reason::ProviderPublicationChanged(_)
        | Reason::InconsistentPrecedence(_)
        | Reason::UnsupportedSemantic(_)
        | Reason::RustUnownedReverseCaller(_)
        | Reason::ReceiverBudgetExhausted(_)
        | Reason::TimeBudgetExceeded(_)
        | Reason::UnmountedFile { .. }
        | Reason::ReceiverSubclassObligation(_)
        | Reason::Unclassified(_)
        | Reason::OverlayFrontierUnknown(_)
        | Reason::InactiveCfgTarget(_)
        | Reason::StoredGap { .. } => RustIncompleteReasonClass::Other,
    }
}

// Return whether every real external reason is a declared boundary. The
// impl-trait inventory exception is shared by status projection and tracing.
fn rust_external_boundary_reasons(
    completion: &ResolutionCompletion,
    impl_trait_path: bool,
    gap_origins: &[(SemanticId, crate::analyzer::resolution::LoweringGapOrigin)],
) -> Option<bool> {
    use crate::analyzer::resolution::ResolutionIncompleteReason as Reason;
    use crate::analyzer::structural::BoundaryStatus;
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    let mut declared = true;
    let mut has_external = false;
    for reason in reasons.iter() {
        match classify_rust_incomplete_reason(reason, &[]) {
            RustIncompleteReasonClass::ExternalBoundary(status) => {
                has_external = true;
                declared &= status == BoundaryStatus::ExternalDeclaredUnindexed;
            }
            _ if impl_trait_path
                && match reason {
                    Reason::UnsupportedSemantic(semantic) => {
                        gap_origins.iter().any(|(id, origin)| {
                            id == semantic && super::rust_impl_trait_inventory_gap(*origin)
                        })
                    }
                    Reason::StoredGap { origin, .. } => {
                        super::rust_impl_trait_inventory_gap(*origin)
                    }
                    _ => false,
                } => {}
            _ => return None,
        }
    }
    has_external.then_some(declared)
}

/// Query-only native result and the call proof derived during its selection.
pub(crate) type RustBoundaryCoordinates =
    Vec<Vec<brokk_bifrost_resolution::operation::rust::SelectedRustBoundaryImport>>;
pub(crate) type RustDefinitionLookup = (
    BoundedResolution<DefinitionLookupOutcome>,
    CallEvidence,
    RustSelectionFacts,
);

/// What the selected reference answers say about the site itself. A consumer
/// needs these after the answers are projected to a definition outcome.
#[derive(Clone, Debug, Default)]
pub(crate) struct RustSelectionFacts {
    pub(crate) boundary_coordinates: Option<RustBoundaryCoordinates>,
    /// The reference is a method name, and the resolver proved no owner for it.
    pub(crate) unproven_method_site: bool,
}

/// Operation-scoped key for Rust modeled-member import memos.
/// Bound to one open selected operation via its pure in-memory
/// [`OperationLocalMemoStamp`] plus project generation, analyzer input epoch,
/// active model set hash, and caller file path, and dropped with the owning
/// factory. Zero SQLite statements are needed to build or compare this key, so
/// repeated calls on the same unchanged operation hit in memory without running
/// SQLite freshness PRAGMAs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ModeledOperationFileKey {
    pub(crate) stamp:
        brokk_bifrost_analysis::analyzer::store::resolution_operation::OperationLocalMemoStamp,
    pub(crate) project_analysis_generation: u64,
    pub(crate) analyzer_input_epoch: u64,
    pub(crate) active_model_set_hash: String,
    pub(crate) rel_path: String,
}

impl ModeledOperationFileKey {
    pub(crate) fn from_operation(
        operation: &dyn RustSelectedOperation<'_>,
        project_analysis_generation: u64,
        analyzer_input_epoch: u64,
        active_model_set_hash: &str,
        rel_path: &str,
    ) -> Option<Self> {
        let stamp = operation.operation_local_memo_stamp(project_analysis_generation)?;
        Some(Self {
            stamp,
            project_analysis_generation,
            analyzer_input_epoch,
            active_model_set_hash: active_model_set_hash.to_owned(),
            rel_path: rel_path.to_owned(),
        })
    }

    pub(crate) fn retained_heap_bytes(&self) -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(self.active_model_set_hash.capacity())
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.rel_path.capacity(),
            ))
    }
}

pub(crate) struct CachedFilePreludeAndImports {
    pub(crate) prelude: (String, String),
    pub(crate) imports: Arc<Vec<brokk_bifrost_core::analyzer::model::ImportInfo>>,
    pub(crate) receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

pub(crate) struct CachedVisibleImportEntry {
    pub(crate) visible_index: usize,
    pub(crate) import_outcome: DefinitionLookupOutcome,
    pub(crate) root_outcome: Option<(String, DefinitionLookupOutcome)>,
}

pub(crate) struct CachedVisibleImportResolutions {
    pub(crate) entries: Vec<CachedVisibleImportEntry>,
    pub(crate) receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

/// Request-scoped key for Rust modeled-member file imports & prelude when the
/// selected operation has clean single-caller macro/workspace TEMP state
/// (`request_memo_caller_macro_stage_state(caller).is_some()`).
/// `main_data_version` is connection-local (`PRAGMA main.data_version`), so it
/// is scoped to `(store_identity, reader_serial)` so two distinct pooled SQLite
/// readers can never collide across a mid-request publication write.
/// `operation_analysis_generation`, `project_analysis_generation`, and
/// `overlay_oids_digest` cover configuration/overlay edits (such as
/// `Cargo.toml`) even when no parsed Rust mount changed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RequestModeledFileKey {
    pub(crate) inventory_fingerprint: [u8; 32],
    pub(crate) routing_digest: [u8; 32],
    pub(crate) overlay_oids_digest: [u8; 32],
    pub(crate) scope_identity: [u8; 32],
    pub(crate) store_identity: usize,
    pub(crate) reader_serial: u64,
    pub(crate) main_data_version: i64,
    pub(crate) analyzer_input_epoch: u64,
    pub(crate) operation_analysis_generation: u64,
    pub(crate) project_analysis_generation: u64,
    pub(crate) canonical_caller_path: String,
    pub(crate) source_oid: [u8; 20],
    pub(crate) active_model_set_hash: String,
    pub(crate) caller_macro_staged: bool,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequestModeledFileKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.canonical_caller_path.capacity(),
            ))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.active_model_set_hash.capacity(),
            ))
    }
}

/// Request-scoped key for batched visible-import resolutions when the selected
/// operation has clean single-caller macro/workspace TEMP state
/// (`request_memo_caller_macro_stage_state(caller).is_some()`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RequestVisibleImportsKey {
    pub(crate) file: RequestModeledFileKey,
    pub(crate) visible_indices: Vec<usize>,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequestVisibleImportsKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.file.canonical_caller_path.capacity(),
            ))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.file.active_model_set_hash.capacity(),
            ))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.visible_indices.capacity() * std::mem::size_of::<usize>(),
            ))
    }
}

fn retained_import_info_bytes(import: &brokk_bifrost_core::analyzer::model::ImportInfo) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let mut bytes = allocation_size(import.raw_snippet.capacity());
    if let Some(id) = &import.identifier {
        bytes = bytes.saturating_add(allocation_size(id.capacity()));
    }
    if let Some(alias) = &import.alias {
        bytes = bytes.saturating_add(allocation_size(alias.capacity()));
    }
    if let Some(path) = &import.path {
        bytes = bytes.saturating_add(allocation_size(
            path.segments.capacity() * std::mem::size_of::<String>(),
        ));
        for seg in &path.segments {
            bytes = bytes.saturating_add(allocation_size(seg.capacity()));
        }
        bytes = bytes.saturating_add(allocation_size(
            path.lexical_prefixes.capacity() * std::mem::size_of::<String>(),
        ));
        for prefix in &path.lexical_prefixes {
            bytes = bytes.saturating_add(allocation_size(prefix.capacity()));
        }
        bytes = bytes.saturating_add(allocation_size(
            path.lexical_scopes.capacity()
                * std::mem::size_of::<brokk_bifrost_core::analyzer::model::StructuredImportScope>(),
        ));
    }
    bytes
}

fn retained_file_prelude_and_imports_heap_bytes(
    prelude: &(String, String),
    imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    imports_capacity: usize,
    receipt: &brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let mut bytes = allocation_size(prelude.0.capacity())
        .saturating_add(allocation_size(prelude.1.capacity()))
        .saturating_add(allocation_size(
            imports_capacity
                * std::mem::size_of::<brokk_bifrost_core::analyzer::model::ImportInfo>(),
        ));
    for import in imports {
        bytes = bytes.saturating_add(retained_import_info_bytes(import));
    }
    bytes.saturating_add(receipt.retained_bytes())
}

fn retained_visible_import_resolutions_heap_bytes(
    entries: &[CachedVisibleImportEntry],
    entries_capacity: usize,
    receipt: &brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let mut bytes =
        allocation_size(entries_capacity * std::mem::size_of::<CachedVisibleImportEntry>());
    for entry in entries {
        bytes = bytes.saturating_add(entry.import_outcome.retained_heap_bytes());
        if let Some((root_name, root_outcome)) = &entry.root_outcome {
            bytes = bytes
                .saturating_add(allocation_size(root_name.capacity()))
                .saturating_add(root_outcome.retained_heap_bytes());
        }
    }
    bytes.saturating_add(receipt.retained_bytes())
}

impl CachedFilePreludeAndImports {
    pub(crate) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
            .saturating_add(allocation_size(
                std::mem::size_of::<Vec<brokk_bifrost_core::analyzer::model::ImportInfo>>()
                    + 2 * std::mem::size_of::<usize>(),
            ))
            .saturating_add(retained_file_prelude_and_imports_heap_bytes(
                &self.prelude,
                &self.imports,
                self.imports.capacity(),
                &self.receipt,
            ))
    }
}

impl CachedVisibleImportResolutions {
    pub(crate) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
            .saturating_add(retained_visible_import_resolutions_heap_bytes(
                &self.entries,
                self.entries.capacity(),
                &self.receipt,
            ))
    }
}

/// Request-retained file prelude & imports stored directly (no `Arc` escape
/// hatches) inside a sealed `ReplayingRegion`.
pub(crate) struct RetainedFilePreludeAndImports {
    pub(crate) prelude: (String, String),
    pub(crate) imports: Vec<brokk_bifrost_core::analyzer::model::ImportInfo>,
    pub(crate) receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

pub(crate) struct RetainedSelectedImports {
    pub(crate) imports: Vec<brokk_bifrost_core::analyzer::model::ImportInfo>,
    pub(crate) receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

#[derive(Clone, Hash, PartialEq, Eq)]
pub(crate) struct RequestSelectedImportsKey {
    pub(crate) inventory_fingerprint: [u8; 32],
    pub(crate) routing_digest: [u8; 32],
    pub(crate) overlay_oids_digest: [u8; 32],
    pub(crate) scope_identity: [u8; 32],
    pub(crate) store_identity: usize,
    pub(crate) reader_serial: u64,
    pub(crate) main_data_version: i64,
    pub(crate) analyzer_input_epoch: u64,
    pub(crate) operation_analysis_generation: u64,
    pub(crate) project_analysis_generation: u64,
    pub(crate) canonical_caller_path: String,
    pub(crate) active_model_set_hash: String,
    pub(crate) caller_macro_staged: bool,
    pub(crate) non_derive_content_epoch: u64,
    pub(crate) read_snapshot_epochs: (u64, u64),
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequestSelectedImportsKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.canonical_caller_path.capacity(),
            ))
            .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                self.active_model_set_hash.capacity(),
            ))
    }
}

impl brokk_bifrost_core::domain_memo::ReplayEntry for RetainedSelectedImports {}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RetainedSelectedImports {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(retained_file_prelude_and_imports_heap_bytes(
            &(String::new(), String::new()),
            &self.imports,
            self.imports.capacity(),
            &self.receipt,
        ))
    }
}

impl brokk_bifrost_core::domain_memo::ReplayEntry for RetainedFilePreludeAndImports {}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RetainedFilePreludeAndImports {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(retained_file_prelude_and_imports_heap_bytes(
            &self.prelude,
            &self.imports,
            self.imports.capacity(),
            &self.receipt,
        ))
    }
}

/// Request-retained visible-import outcomes stored directly (no `Arc` escape
/// hatches) inside a sealed `ReplayingRegion`.
pub(crate) struct RetainedVisibleImportResolutions {
    pub(crate) entries: Vec<CachedVisibleImportEntry>,
    pub(crate) receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
}

impl brokk_bifrost_core::domain_memo::ReplayEntry for RetainedVisibleImportResolutions {}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RetainedVisibleImportResolutions {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(retained_visible_import_resolutions_heap_bytes(
            &self.entries,
            self.entries.capacity(),
            &self.receipt,
        ))
    }
}

brokk_bifrost_core::domain_memo_set! {
    /// Request-scoped memo reusing Rust modeled-member file-import and batched
    /// visible-import resolutions across short-lived `RustDefinitionOperationFactory`
    /// instances within one active query domain. Charged to `RetentionBudget` and
    /// retired wholesale with the request.
    pub(crate) struct ModeledImportScopeRequestMemo {
        pub(crate) selected_imports: brokk_bifrost_core::domain_memo::ReplayingRegion<
            RequestSelectedImportsKey,
            RetainedSelectedImports,
        >,
        pub(crate) selected_import_hits: brokk_bifrost_core::domain_memo::Counter<std::sync::atomic::AtomicUsize>,
        pub(crate) file_imports: brokk_bifrost_core::domain_memo::ReplayingRegion<
            RequestModeledFileKey,
            RetainedFilePreludeAndImports,
        >,
        pub(crate) visible_imports: brokk_bifrost_core::domain_memo::ReplayingRegion<
            RequestVisibleImportsKey,
            RetainedVisibleImportResolutions,
        >,
        pub(crate) file_import_hits: brokk_bifrost_core::domain_memo::Counter<std::sync::atomic::AtomicUsize>,
        pub(crate) file_import_misses: brokk_bifrost_core::domain_memo::Counter<std::sync::atomic::AtomicUsize>,
        pub(crate) visible_import_hits: brokk_bifrost_core::domain_memo::Counter<std::sync::atomic::AtomicUsize>,
        pub(crate) visible_import_misses: brokk_bifrost_core::domain_memo::Counter<std::sync::atomic::AtomicUsize>,
    }
}

#[derive(Clone)]
pub(crate) enum FactoryFileImportsEntry {
    Factory {
        entry: Arc<CachedFilePreludeAndImports>,
        _entry_charge: Option<Arc<brokk_bifrost_core::retention_budget::AllocationCharge>>,
    },
    Request {
        retained: brokk_bifrost_core::retention_budget::Retained<RetainedFilePreludeAndImports>,
        main_data_version: i64,
        read_snapshot_epochs: (u64, u64),
        _entry_charge: Arc<brokk_bifrost_core::retention_budget::AllocationCharge>,
    },
}

#[derive(Clone)]
pub(crate) enum FactoryVisibleImportsEntry {
    Factory {
        entry: Arc<CachedVisibleImportResolutions>,
        _entry_charge: Option<Arc<brokk_bifrost_core::retention_budget::AllocationCharge>>,
    },
    Request {
        retained: brokk_bifrost_core::retention_budget::Retained<RetainedVisibleImportResolutions>,
        prep_receipt: Option<Arc<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt>>,
        main_data_version: i64,
        read_snapshot_epochs: (u64, u64),
        _entry_charge: Arc<brokk_bifrost_core::retention_budget::AllocationCharge>,
    },
}

#[derive(Default)]
pub(crate) struct ModeledImportScopeMemo {
    pub(crate) file_imports: HashMap<ModeledOperationFileKey, FactoryFileImportsEntry>,
    pub(crate) visible_import_resolutions:
        HashMap<(ModeledOperationFileKey, Vec<usize>), FactoryVisibleImportsEntry>,
    #[cfg(test)]
    pub(crate) visible_import_hits: usize,
    #[cfg(test)]
    pub(crate) visible_import_misses: usize,
}

impl ModeledImportScopeMemo {
    fn allocation_charge_arc_bytes() -> usize {
        brokk_bifrost_core::allocation_size::allocation_size(
            std::mem::size_of::<brokk_bifrost_core::retention_budget::AllocationCharge>()
                + 2 * std::mem::size_of::<usize>(),
        )
    }

    pub(crate) fn insert_factory_file_imports(
        &mut self,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        key: ModeledOperationFileKey,
        entry: Arc<CachedFilePreludeAndImports>,
    ) {
        let _ = self.file_imports.remove(&key);
        let entry_charge = match budget {
            Some(budget) => {
                let bytes =
                    std::mem::size_of::<(ModeledOperationFileKey, FactoryFileImportsEntry)>()
                        .saturating_add(key.retained_heap_bytes())
                        .saturating_add(entry.retained_bytes())
                        .saturating_add(Self::allocation_charge_arc_bytes());
                let charge =
                    brokk_bifrost_core::retention_budget::AllocationCharge::acquire(budget, bytes);
                if !charge.is_charged() {
                    return;
                }
                Some(Arc::new(charge))
            }
            None => None,
        };
        self.file_imports.insert(
            key,
            FactoryFileImportsEntry::Factory {
                entry,
                _entry_charge: entry_charge,
            },
        );
    }

    pub(crate) fn insert_factory_visible_imports(
        &mut self,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        key: (ModeledOperationFileKey, Vec<usize>),
        entry: Arc<CachedVisibleImportResolutions>,
    ) {
        let _ = self.visible_import_resolutions.remove(&key);
        let entry_charge = match budget {
            Some(budget) => {
                let bytes = std::mem::size_of::<(
                    (ModeledOperationFileKey, Vec<usize>),
                    FactoryVisibleImportsEntry,
                )>()
                .saturating_add(key.0.retained_heap_bytes())
                .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                    key.1.capacity() * std::mem::size_of::<usize>(),
                ))
                .saturating_add(entry.retained_bytes())
                .saturating_add(Self::allocation_charge_arc_bytes());
                let charge =
                    brokk_bifrost_core::retention_budget::AllocationCharge::acquire(budget, bytes);
                if !charge.is_charged() {
                    return;
                }
                Some(Arc::new(charge))
            }
            None => None,
        };
        self.visible_import_resolutions.insert(
            key,
            FactoryVisibleImportsEntry::Factory {
                entry,
                _entry_charge: entry_charge,
            },
        );
    }

    pub(crate) fn insert_promoted_file_imports(
        &mut self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        key: ModeledOperationFileKey,
        retained: brokk_bifrost_core::retention_budget::Retained<RetainedFilePreludeAndImports>,
        main_data_version: i64,
        read_snapshot_epochs: (u64, u64),
    ) {
        let _ = self.file_imports.remove(&key);
        let bytes = std::mem::size_of::<(ModeledOperationFileKey, FactoryFileImportsEntry)>()
            .saturating_add(key.retained_heap_bytes())
            .saturating_add(Self::allocation_charge_arc_bytes());
        let charge = brokk_bifrost_core::retention_budget::AllocationCharge::acquire(budget, bytes);
        if !charge.is_charged() {
            return;
        }
        self.file_imports.insert(
            key,
            FactoryFileImportsEntry::Request {
                retained,
                main_data_version,
                read_snapshot_epochs,
                _entry_charge: Arc::new(charge),
            },
        );
    }

    pub(crate) fn insert_promoted_visible_imports(
        &mut self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        key: (ModeledOperationFileKey, Vec<usize>),
        retained: brokk_bifrost_core::retention_budget::Retained<RetainedVisibleImportResolutions>,
        prep_receipt: Option<Arc<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt>>,
        main_data_version: i64,
        read_snapshot_epochs: (u64, u64),
    ) {
        let _ = self.visible_import_resolutions.remove(&key);
        let prep_bytes = prep_receipt.as_ref().map_or(0, |receipt| {
            brokk_bifrost_core::allocation_size::allocation_size(
                std::mem::size_of::<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt>(
                ) + 2 * std::mem::size_of::<usize>(),
            )
            .saturating_add(receipt.retained_bytes())
        });
        let bytes = std::mem::size_of::<(
            (ModeledOperationFileKey, Vec<usize>),
            FactoryVisibleImportsEntry,
        )>()
        .saturating_add(key.0.retained_heap_bytes())
        .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
            key.1.capacity() * std::mem::size_of::<usize>(),
        ))
        .saturating_add(prep_bytes)
        .saturating_add(Self::allocation_charge_arc_bytes());
        let charge = brokk_bifrost_core::retention_budget::AllocationCharge::acquire(budget, bytes);
        if !charge.is_charged() {
            return;
        }
        self.visible_import_resolutions.insert(
            key,
            FactoryVisibleImportsEntry::Request {
                retained,
                prep_receipt,
                main_data_version,
                read_snapshot_epochs,
                _entry_charge: Arc::new(charge),
            },
        );
    }

    pub(crate) fn note_visible_import_hit(&mut self) {
        #[cfg(test)]
        {
            self.visible_import_hits += 1;
        }
    }

    pub(crate) fn note_visible_import_miss(&mut self) {
        #[cfg(test)]
        {
            self.visible_import_misses += 1;
        }
    }
}

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::retention_budget::{BudgetedValue, RetainedBytes};

#[derive(Clone, Eq, PartialEq, Hash)]
pub(super) struct ReceiverFactsKey {
    file: ProjectFile,
    blob: git2::Oid,
    variant: brokk_bifrost_core::gitblob::ParseVariant,
}

impl RetainedBytes for ReceiverFactsKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() - std::mem::size_of::<ProjectFile>()
            + self.file.retained_bytes()
    }
}

/// Keep the allocation inside the charged handle, including after eviction.
pub(crate) struct CachedReceiverFacts(super::RustReceiverTypeFacts);
pub(crate) type ReceiverFacts = BudgetedValue<CachedReceiverFacts>;

impl std::ops::Deref for CachedReceiverFacts {
    type Target = super::RustReceiverTypeFacts;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl RetainedBytes for CachedReceiverFacts {
    fn retained_bytes(&self) -> usize {
        self.0.retained_bytes()
    }
}

// The caller reads the source. The projection itself has an empty receipt.
impl brokk_bifrost_core::domain_memo::ReplayEntry for CachedReceiverFacts {}

brokk_bifrost_core::domain_memo_set! {
    pub(super) struct RustReceiverFactsMemo {
        pub(super) entries: brokk_bifrost_core::domain_memo::ReplayingRegion<
            ReceiverFactsKey,
            CachedReceiverFacts,
        >,
    }
}

pub(crate) struct ReceiverFactsRequest {
    memo: Option<Arc<RustReceiverFactsMemo>>,
    cancellation: CancellationToken,
}

fn same_source_text(left: &str, right: &str) -> bool {
    std::ptr::eq(left, right) || left == right
}

impl ReceiverFactsRequest {
    pub(crate) fn new(
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> Self {
        let cancellation = match (analyzer.active_query_cancellation(), cancellation) {
            (Some(active), Some(operation)) => active.combined_with(operation),
            (active, operation) => active.or_else(|| operation.cloned()).unwrap_or_default(),
        };
        Self {
            memo: analyzer.owned_lookup_memo().and_then(|owner| owner.memo()),
            cancellation,
        }
    }

    pub(super) fn prepared(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
    ) -> ReceiverFacts {
        if let Some(memo) = &self.memo
            && !memo.entries.is_closed()
        {
            let key = ReceiverFactsKey {
                file: file.clone(),
                blob: prepared.source_oid(),
                variant: prepared.parse_variant(),
            };
            let result = memo.entries.get_or_try_build(
                &key,
                &self.cancellation,
                || {
                    let facts = CachedReceiverFacts(super::RustReceiverTypeFacts::from_tree(
                        prepared.source(),
                        prepared.tree(),
                    ));
                    if self.cancellation.is_cancelled() {
                        return Err(Box::new(facts));
                    }
                    brokk_bifrost_core::profile_count!("rust.receiver_type_facts.fills", 1);
                    if brokk_bifrost_core::profiling::enabled() {
                        brokk_bifrost_core::profile_count!(
                            "rust.receiver_type_facts.retained_bytes",
                            facts.retained_bytes() as u64
                        );
                    }
                    Ok(facts)
                },
                |_| brokk_bifrost_core::profile_count!("rust.receiver_type_facts.hits", 1),
            );
            match result {
                Ok(Some(value)) => return value,
                Err(value) => return BudgetedValue::request_only(*value),
                Ok(None) => {}
            }
        }
        // Infallible syntax consumers still need a value without admission.
        CachedReceiverFacts::local(prepared.source(), prepared.tree())
    }

    /// Look up request-scoped receiver facts for caller-owned syntax without
    /// adding indexed reads or failures to the enclosing proof receipt.
    pub(crate) fn for_proof_source(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        rust: &RustAnalyzer,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
    ) -> ReceiverFacts {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, QueryReadReceipt};
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        if self
            .memo
            .as_ref()
            .is_some_and(|memo| !memo.entries.is_closed())
            && !self.cancellation.is_cancelled()
            && let Some(Some(prepared)) = QueryReadReceipt::inspect(analyzer, || {
                let scope = AnalyzerQueryScope::new(analyzer);
                rust.prepared_syntax(scope.token(), file)
            })
            && same_source_text(prepared.source(), source)
            && prepared.tree().included_ranges() == tree.included_ranges()
        {
            return self.prepared(file, &prepared);
        }
        CachedReceiverFacts::local(source, tree)
    }
}

impl CachedReceiverFacts {
    pub(crate) fn local(source: &str, tree: &tree_sitter::Tree) -> ReceiverFacts {
        brokk_bifrost_core::profile_count!("rust.receiver_type_facts.bypasses", 1);
        BudgetedValue::request_only(Self(super::RustReceiverTypeFacts::from_tree(source, tree)))
    }
}

#[derive(Default)]
struct RustFactoryOperationCaches {
    /// Active single-file receiver facts handle; replaced on key change so
    /// repeated lookups on one factory reuse the work under admission refusal
    /// or standalone scopes without accumulating across files.
    receiver_facts: Mutex<Option<(ReceiverFactsKey, ReceiverFacts)>>,
    modeled_import_scope_memo: Mutex<ModeledImportScopeMemo>,
}

/// This producer runs only after the selected evaluator has yielded. Source
/// identity is certified by the selected operation before this call.
struct RustSelectedCallContextProducer<'a> {
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
}

/// The per-reference derivation returns only source-proved structural facts.
#[derive(Clone, Debug)]
pub(super) struct RustCallContextValue(
    brokk_bifrost_resolution::resolution::selected_type_reads::SelectedLanguageCallContext,
);
impl brokk_bifrost_core::retention_budget::RetainedBytes for RustCallContextValue {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_resolution::resolution::selected_type_reads::{
            SelectedContextFact, SelectedLanguageCallContext,
        };
        let mut bytes = std::mem::size_of::<Self>();
        if let SelectedLanguageCallContext::Rust(context) = &self.0 {
            bytes += std::mem::size_of_val(context.as_ref());
            if let SelectedContextFact::Known(name) = &context.method_name {
                bytes += name.capacity();
            }
            if let SelectedContextFact::Known(args) = &context.argument_types {
                bytes += args.capacity()
                    * std::mem::size_of::<
                        SelectedContextFact<
                            brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef,
                        >,
                    >();
            }
        }
        bytes
    }
}

pub(super) struct RustCallContextDerivation;
#[cfg(test)]
thread_local! {
    static CANCEL_CALL_CONTEXT_EXTRACTION_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static UNAVAILABLE_CALL_CONTEXT_SYNTAX_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
impl brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind
    for RustCallContextDerivation
{
    type Key = (String, String);
    type Output = RustCallContextValue;
    const ID: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId =
        brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId(
            "derivation:rust_call_context:v1",
        );
    const QUESTION_SHAPE:
        brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily =
        brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily::new(
            Self::ID,
            true,
            false,
            true,
            true,
        );
    const STRATUM: u16 = 0;
    const VERIFY: brokk_bifrost_semantic::analyzer::semantic::derivation::Verification =
        brokk_bifrost_semantic::analyzer::semantic::derivation::Verification::BaseInputs;
    const CHILDREN: &'static [(
        brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
        u16,
    )] = &[];
    fn question(
        key: &Self::Key,
    ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion {
        brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion {
            language: Some(brokk_bifrost_core::analyzer::model::Language::Rust),
            subject: None,
            rel_path: Some(key.0.clone().into()),
            name: Some(key.1.clone().into()),
        }
    }
    fn key_from_question(
        q: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
    ) -> Option<Self::Key> {
        if q.language != Some(brokk_bifrost_core::analyzer::model::Language::Rust)
            || q.subject.is_some()
        {
            return None;
        }
        Some((q.rel_path.as_deref()?.into(), q.name.as_deref()?.into()))
    }
    fn compute<
        R: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision,
        A: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationAuthority,
    >(
        &self,
        _: &mut brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationFrame<'_, R, A>,
        key: &Self::Key,
    ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::Computed<Self::Output> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Computed, UnavailableCause};
        let Ok((start, end, oid)) = serde_json::from_str::<(usize, usize, String)>(&key.1) else {
            return Computed::Unavailable(UnavailableCause::ValidationFailed);
        };
        brokk_bifrost_analysis::analyzer::derivation_host::with_current_analyzer(|analyzer| {
            let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
                return Computed::Unavailable(UnavailableCause::ValidationFailed);
            };
            let file = brokk_bifrost_core::analyzer::model::ProjectFile::new(
                analyzer.project().root(),
                &key.0,
            );
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            if cancellation.is_cancelled() {
                return Computed::Unavailable(UnavailableCause::Cancelled);
            }
            brokk_bifrost_analysis::analyzer::i_analyzer::record_position_read(analyzer, &file);
            let Ok(oid) = git2::Oid::from_str(&oid) else {
                return Computed::Unavailable(UnavailableCause::ValidationFailed);
            };
            match extract_rust_call_context(analyzer, rust, &file, oid, start, end, &cancellation) {
                Ok(None) => Computed::Unavailable(UnavailableCause::ValidationFailed),
                Ok(Some(inspected)) => {
                    publish_inspected_rust_call_context(inspected, &cancellation)
                }
                Err(error) => {
                    Computed::Unavailable(UnavailableCause::Failed(error.to_string().into()))
                }
            }
        })
    }
    fn output_projection(
        value: &Self::Output,
        hash: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
    ) {
        hash.value(format!("{:?}", value.0).as_bytes());
    }
}

// Constructed only after acquiring syntax whose bytes match the certified OID.
// Retention is permitted only through the publication gate below.
struct InspectedRustCallContext {
    _syntax: Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>,
    context: brokk_bifrost_resolution::resolution::selected_type_reads::SelectedLanguageCallContext,
}

fn publish_inspected_rust_call_context(
    inspected: InspectedRustCallContext,
    cancellation: &CancellationToken,
) -> brokk_bifrost_semantic::analyzer::semantic::derivation::Computed<RustCallContextValue> {
    use brokk_bifrost_semantic::analyzer::semantic::derivation::{
        Computed, ReuseValidity, UnavailableCause,
    };
    if cancellation.is_cancelled() {
        return Computed::Unavailable(UnavailableCause::Cancelled);
    }
    Computed::Available {
        value: RustCallContextValue(inspected.context),
        complete: true,
        validity: ReuseValidity::Reusable,
        reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
    }
}

fn extract_rust_call_context(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    rust: &RustAnalyzer,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    expected_oid: git2::Oid,
    start: usize,
    end: usize,
    cancellation: &CancellationToken,
) -> brokk_bifrost_analysis::analyzer::store::Result<Option<InspectedRustCallContext>> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    #[cfg(test)]
    if CANCEL_CALL_CONTEXT_EXTRACTION_ONCE.with(|flag| flag.replace(false)) {
        cancellation.cancel();
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    #[cfg(test)]
    let prepared = if UNAVAILABLE_CALL_CONTEXT_SYNTAX_ONCE.with(|flag| flag.replace(false)) {
        None
    } else {
        rust.prepared_syntax(scope.token(), file)
    };
    #[cfg(not(test))]
    let prepared = rust.prepared_syntax(scope.token(), file);
    let Some(prepared) = prepared else {
        return Ok(None);
    };
    if prepared.source_oid() != expected_oid {
        return Ok(None);
    }
    let context = inspect_certified_rust_call_syntax(&prepared, start, end);
    Ok(Some(InspectedRustCallContext {
        _syntax: prepared,
        context,
    }))
}

fn inspect_certified_rust_call_syntax(
    prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    start: usize,
    end: usize,
) -> brokk_bifrost_resolution::resolution::selected_type_reads::SelectedLanguageCallContext {
    use brokk_bifrost_resolution::resolution::selected_type_reads::{
        RustModelCallContext, RustModelCallForm, SelectedContextFact as Fact,
        SelectedLanguageCallContext as Context,
    };
    let tree = prepared.tree();
    let source = prepared.source();
    let Some(mut node) = tree.root_node().named_descendant_for_byte_range(start, end) else {
        return Context::Unknown;
    };
    let (call, function) = loop {
        if node.kind() == "call_expression"
            && let Some(function) = node.child_by_field_name("function")
            && function.start_byte() <= start
            && end <= function.end_byte()
        {
            break (node, function);
        }
        let Some(parent) = node.parent() else {
            return Context::Unknown;
        };
        node = parent;
    };
    // Tree-sitter propagates ERROR and MISSING descendants through has_error.
    // A recovered call cannot certify any of its syntax-derived facts.
    if call.has_error() || call.is_missing() {
        return Context::Unknown;
    }
    let Some((receiver, member)) = brokk_bifrost_rust::structural::rust_method_call_parts(function)
    else {
        return Context::Unknown;
    };
    if member.start_byte() != start || member.end_byte() != end {
        return Context::Unknown;
    }
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Context::Unknown;
    };
    let Some(arguments) = brokk_bifrost_rust::structural::rust_call_arguments(arguments) else {
        return Context::Unknown;
    };
    let count = arguments.len();
    let Ok(arity) = u32::try_from(count) else {
        return Context::Unknown;
    };
    let (positional_arity, argument_types) =
        (Fact::Known(arity), Fact::Known(vec![Fact::Unknown; count]));
    let mut inner = receiver;
    while inner.kind() == "parenthesized_expression" {
        let mut cursor = inner.walk();
        let Some(child) = inner
            .named_children(&mut cursor)
            .find(brokk_bifrost_rust::structural::rust_non_extra_node)
        else {
            return Context::Unknown;
        };
        inner = child;
    }
    let borrowed = if inner.kind() == "reference_expression" {
        Fact::Known(!brokk_bifrost_rust::structural::rust_reference_is_raw(
            inner,
        ))
    } else {
        Fact::Unknown
    };
    Context::Rust(Box::new(RustModelCallContext {
        method_name: Fact::Known(
            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                brokk_bifrost_rust::declarations::rust_node_text(member, source),
            )
            .to_owned(),
        ),
        positional_arity,
        form: Fact::Known(RustModelCallForm::Method),
        written_receiver: Fact::Unknown,
        receiver_is_borrowed: borrowed,
        exact_shared_reference: Fact::Unknown,
        bare_qualifier: Fact::Unknown,
        explicit_self: Fact::Unknown,
        named_trait: Fact::Unknown,
        argument_types,
    }))
}

impl brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedLanguageCallContextProducer for RustSelectedCallContextProducer<'_> {
    fn produce(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source_oid: git2::Oid,
        site: brokk_bifrost_resolution::resolution::FactReferenceSiteMetadata,
        inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<brokk_bifrost_resolution::resolution::selected_type_reads::SelectedLanguageCallContext>> {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};
        if cancellation.is_cancelled() { return Ok(None); }
        let Some(host) = self.analyzer.derivations() else { return Ok(None) };
        let key = (brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path()),
                   serde_json::to_string(&(site.start_byte(), site.end_byte(), source_oid.to_string())).expect("byte range serializes"));
        let _scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::with_cancellation(self.analyzer, cancellation);
        let result = host.demand::<RustCallContextDerivation>(self.analyzer, inventory, &key);
        if cancellation.is_cancelled() { return Ok(None); }
        Ok(match result {
            Demanded::Available { value, .. } => Some(value.0.clone()),
            Demanded::Unavailable(UnavailableCause::ValidationFailed) => None,
            Demanded::Unavailable(UnavailableCause::Failed(message)) => return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(message.to_string())),
            Demanded::Unavailable(UnavailableCause::StoreFailure) => return Err(brokk_bifrost_analysis::analyzer::store::StoreError::new("Rust call context derivation encountered a store failure")),
            Demanded::Unavailable(_) => None,
        })
    }
}

/// Inputs for selected Rust point operations in one source-definition batch.
/// The factory retains overlay masks and content mounts across that batch's
/// selected operations.
pub(crate) struct RustDefinitionOperationFactory<'analyzer> {
    analyzer: &'analyzer dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    rust: &'analyzer RustAnalyzer,
    snapshots: Arc<brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>,
    languages: [SelectedResolutionLanguage; 1],
    overlay_inputs: OnceLock<RustDefinitionOverlayInputs>,
    caches: Box<RustFactoryOperationCaches>,
}

#[cfg(test)]
thread_local! {
    static DISABLE_MACRO_FRONTIER_CACHE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn macro_frontier_cache_enabled() -> bool {
    #[cfg(test)]
    if DISABLE_MACRO_FRONTIER_CACHE.with(std::cell::Cell::get) {
        return false;
    }
    true
}

#[cfg(test)]
fn set_macro_frontier_cache_disabled_for_test(disabled: bool) {
    DISABLE_MACRO_FRONTIER_CACHE.with(|cell| cell.set(disabled));
}

struct RustDefinitionOverlayInputs {
    masks: Vec<SelectedResolutionOverlayMask>,
    content_mounts: Vec<SelectedResolutionContentMountRequest>,
}

impl<'analyzer> RustDefinitionOperationFactory<'analyzer> {
    pub(crate) fn rust_analyzer(&self) -> &'analyzer RustAnalyzer {
        self.rust
    }

    pub(crate) fn new(
        analyzer: &'analyzer dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        let rust = resolve_analyzer::<RustAnalyzer>(analyzer)?;
        if cancellation.is_cancelled()
            || !rust.inner.workspace_declaration_identities_authoritative()
        {
            return None;
        }
        let snapshots = rust.inner.selected_workspace_snapshots();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        Some(Self {
            analyzer,
            rust,
            snapshots,
            languages,
            overlay_inputs: OnceLock::new(),
            caches: Box::default(),
        })
    }

    pub(crate) fn receiver_facts(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        cancellation: Option<&CancellationToken>,
    ) -> ReceiverFacts {
        let key = ReceiverFactsKey {
            file: file.clone(),
            blob: prepared.source_oid(),
            variant: prepared.parse_variant(),
        };
        if let Some(cached) = self
            .caches
            .receiver_facts
            .lock()
            .expect("receiver facts cache poisoned")
            .as_ref()
            .filter(|(cached_key, _)| cached_key == &key)
            .map(|(_, facts)| facts.clone())
        {
            return cached;
        }
        let facts = ReceiverFactsRequest::new(self.analyzer, cancellation).prepared(file, prepared);
        *self
            .caches
            .receiver_facts
            .lock()
            .expect("receiver facts cache poisoned") = Some((key, facts.clone()));
        facts
    }

    pub(crate) fn receiver_facts_for_source(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        file: &ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        cancellation: Option<&CancellationToken>,
    ) -> ReceiverFacts {
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        if let Some(prepared) = self.rust.prepared_syntax(scope.token(), file)
            && same_source_text(prepared.source(), source)
            && prepared.tree().included_ranges() == tree.included_ranges()
        {
            return self.receiver_facts(file, &prepared, cancellation);
        }
        CachedReceiverFacts::local(source, tree)
    }

    pub(crate) fn modeled_import_scope_memo(&self) -> &Mutex<ModeledImportScopeMemo> {
        &self.caches.modeled_import_scope_memo
    }

    pub(crate) fn retention_budget(
        &self,
    ) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        self.rust.inner.analyzer_store().retention_budget()
    }

    pub(crate) fn operation_read_frame<'input>(
        &self,
        operation: &dyn RustSelectedOperation<'input>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<OperationReadFrame<'input>> {
        self.rust.operation_read_frame(operation)
    }

    pub(crate) fn open(
        &self,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<SelectedOperationOpenOutcome<'analyzer>>
    {
        self.open_with_frame(cancellation, None)
    }

    pub(crate) fn rust_snapshot(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshotId> {
        self.snapshots.get("rust")
    }

    pub(crate) fn open_with_frame(
        &self,
        cancellation: &CancellationToken,
        frame: Option<&dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::RetainedRustOperationFrame>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<SelectedOperationOpenOutcome<'analyzer>>
    {
        let _perf_open = brokk_bifrost_core::profiling::scope("perf_dispatch::factory_open");
        if self.overlay_inputs.get().is_none() {
            note_rust_definition_overlay_preparation();
            let inputs = match self
                .rust
                .inner
                .selected_rust_resolution_overlay_inputs_for_frame(
                    self.snapshots.as_ref(),
                    cancellation,
                    frame,
                )? {
                SelectedResolutionOverlayInputsOutcome::Ready {
                    masks,
                    content_mounts,
                } => RustDefinitionOverlayInputs {
                    masks,
                    content_mounts,
                },
                SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                    return Ok(SelectedOperationOpenOutcome::Unavailable(reason));
                }
                SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                    return Ok(SelectedOperationOpenOutcome::Stale(reason));
                }
                SelectedResolutionOverlayInputsOutcome::Cancelled => {
                    return Ok(SelectedOperationOpenOutcome::Cancelled);
                }
            };
            assert!(
                self.overlay_inputs.set(inputs).is_ok(),
                "selected Rust batch overlay inputs initialize once"
            );
        }
        let overlay_inputs = self
            .overlay_inputs
            .get()
            .expect("selected Rust batch overlay inputs were initialized");
        note_rust_definition_operation_open();
        let store = self.rust.inner.analyzer_store();
        let input = self
            .rust
            .selected_resolution_operation_input(
                self.snapshots.as_ref(),
                &self.languages,
                &overlay_inputs.masks,
            )
            .with_content_mounts(overlay_inputs.content_mounts.clone())
            .with_language_call_context(
                Arc::new(RustSelectedCallContextProducer {
                    analyzer: self.analyzer,
                }),
                Arc::new(brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self.analyzer)),
                Arc::new(brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(&self.rust.inner)),
            )
            .with_rust_deref_models(brokk_bifrost_analysis::analyzer::store::resolution_operation::RustDerefModelCapability {
                snapshot: brokk_bifrost_analysis::analyzer::i_analyzer::rust_deref_model_snapshot(self.analyzer),
                recorder: Arc::new(brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self.analyzer)),
            })
            .with_classification_models(
                brokk_bifrost_analysis::analyzer::i_analyzer::request_classification_models(
                    self.analyzer,
                ),
            );
        match frame {
            Some(frame) => frame.open_deferred(store.as_ref(), input, cancellation),
            None => store.open_selected_operation(input, cancellation),
        }
        .map(|outcome| match outcome {
            SelectedOperationOpenOutcome::Ready(mut operation) => {
                if macro_frontier_cache_enabled() {
                    operation.install_macro_frontier_reads(Box::new(self.analyzer));
                }
                SelectedOperationOpenOutcome::Ready(operation)
            }
            other => other,
        })
    }

    pub(crate) fn resolve(
        &self,
        operation: &mut dyn RustSelectedOperation<'_>,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        let _operation_frame = operation.enter_retained_rust_operation_frame_if_released();
        let result = resolve_rust_definition_in_operation(query, operation);
        operation.observe_macro_retention_result(macro_retention_allowed(&result));
        result
    }

    /// Resolve native definition facts without the call-evidence projection.
    pub(crate) fn resolve_definition_only(
        &self,
        operation: &mut dyn RustSelectedOperation<'_>,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        let _operation_frame = operation.enter_retained_rust_operation_frame_if_released();
        let cancellation = query.cancellation.cloned().unwrap_or_default();
        let mut projection = DefinitionOnly::default();
        let result = resolve_rust_definition_with_operation(
            query,
            self.rust,
            operation,
            &cancellation,
            &mut projection,
        );
        operation.observe_macro_retention_result(macro_retention_allowed(&result));
        if projection.unproven_method_site {
            return guard_external_method_boundary(&query, result);
        }
        result
    }

    pub(crate) fn resolve_with_evidence(
        &self,
        operation: &mut dyn RustSelectedOperation<'_>,
        query: BoundedReceiverQuery<'_>,
    ) -> RustDefinitionLookup {
        let _operation_frame = operation.enter_retained_rust_operation_frame_if_released();
        let mut evidence = CallEvidence::default();
        let mut selection = RustSelectionFacts::default();
        let outcome = resolve_rust_definition_in_operation_with_evidence(
            query,
            operation,
            &mut evidence,
            &mut selection,
        );
        operation.observe_macro_retention_result(macro_retention_allowed(&outcome));
        (outcome, evidence, selection)
    }

    pub(crate) fn resolve_many(
        &self,
        operation: &mut dyn RustSelectedOperation<'_>,
        queries: &[BoundedReceiverQuery<'_>],
        cancellation: &CancellationToken,
    ) -> Vec<Option<RustDefinitionLookup>> {
        let _operation_frame = operation.enter_retained_rust_operation_frame_if_released();
        let mut evidence = vec![CallEvidence::default(); queries.len()];
        let mut selection = vec![RustSelectionFacts::default(); queries.len()];
        let results = resolve_rust_definitions_in_operation(
            self.rust,
            operation,
            queries,
            cancellation,
            &mut evidence,
            &mut selection,
        )
        .into_iter()
        .zip(evidence)
        .zip(selection)
        .map(|((outcome, evidence), selection)| {
            outcome.map(|outcome| (outcome, evidence, selection))
        })
        .collect::<Vec<_>>();
        operation.observe_macro_retention_result(results.iter().all(|result| {
            result
                .as_ref()
                .is_some_and(|(outcome, _, _)| macro_retention_allowed(outcome))
        }));
        results
    }

    /// Resolve a batch of same-file Rust point queries (including import
    /// declarations and path heads) through one shared caller window.
    /// Deduplicates identical reference spans within the batch.
    pub(crate) fn resolve_points_batched(
        &self,
        operation: &mut dyn RustSelectedOperation<'_>,
        queries: &[BoundedReceiverQuery<'_>],
        cancellation: &CancellationToken,
    ) -> Vec<BoundedResolution<DefinitionLookupOutcome>> {
        if queries.is_empty() {
            return Vec::new();
        }
        if queries.len() == 1 {
            return vec![self.resolve(operation, queries[0])];
        }
        resolve_rust_points_batched_in_operation(self.rust, operation, queries, cancellation)
    }
}

// Rust deliberately classifies every store error as native_store_error, even
// typed stale errors. Do not use NativePointOpen::from_result here.
fn rust_point_open<T>(
    result: brokk_bifrost_analysis::analyzer::store::Result<NativePointOpen<T>>,
) -> NativePointOpen<T> {
    result.unwrap_or_else(|error| NativePointOpen::Unavailable {
        kind: "native_store_error",
        message: error.to_string(),
    })
}

pub(crate) fn rust_definition_operation_open_failure(
    outcome: brokk_bifrost_analysis::analyzer::store::Result<SelectedOperationOpenOutcome<'_>>,
) -> NativePointOpen<std::convert::Infallible> {
    rust_point_open(outcome.map(NativePointOpen::from))
        .map(|_| unreachable!("ready selected Rust operation is not an open failure"))
}

fn rust_open_failure_cause(kind: &str) -> StopCause {
    match kind {
        "native_stale" => StopCause::Snapshot,
        "native_unavailable" | "native_store_error" => StopCause::Provider,
        _ => unreachable!("unexpected Rust open failure kind: {kind}"),
    }
}

fn rust_point_open_message(kind: &str, message: &str, operation: &str) -> String {
    match kind {
        "native_unavailable" => {
            format!("selected Rust {operation} operation is unavailable: {message}")
        }
        "native_stale" => format!("selected Rust {operation} operation is stale: {message}"),
        "native_store_error" => {
            format!("selected Rust {operation} operation failed to open: {message}")
        }
        _ => unreachable!("unexpected Rust open failure kind: {kind}"),
    }
}

pub(crate) fn resolve_rust_definition_open_failure(
    query: BoundedReceiverQuery<'_>,
    outcome: brokk_bifrost_analysis::analyzer::store::Result<SelectedOperationOpenOutcome<'_>>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    resolve_rust_definition_open_failure_for_batch(
        query,
        &rust_definition_operation_open_failure(outcome),
    )
}

pub(crate) fn resolve_rust_definition_open_failure_for_batch(
    query: BoundedReceiverQuery<'_>,
    failure: &NativePointOpen<std::convert::Infallible>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    match failure {
        NativePointOpen::Unavailable { kind, message } => unavailable_definition(
            rust_open_failure_cause(kind),
            query.site,
            *kind,
            rust_point_open_message(kind, message, "point"),
        )
        .into_complete_resolution(),
        NativePointOpen::Cancelled => BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        },
        NativePointOpen::Ready(never) => match *never {},
    }
}

pub(crate) fn resolve_rust_definition_in_operation(
    query: BoundedReceiverQuery<'_>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let result = resolve_rust_definition_in_operation_with_evidence(
        query,
        operation,
        &mut CallEvidence::default(),
        &mut RustSelectionFacts::default(),
    );
    // Nominal proofs also enter here directly, without a factory observer.
    operation.observe_macro_retention_result(macro_retention_allowed(&result));
    result
}

fn resolve_rust_definition_in_operation_with_evidence(
    query: BoundedReceiverQuery<'_>,
    operation: &mut dyn RustSelectedOperation<'_>,
    evidence: &mut CallEvidence,
    selection: &mut RustSelectionFacts,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let cancellation = query.cancellation.cloned().unwrap_or_default();
    let Some(rust) = resolve_analyzer::<RustAnalyzer>(query.analyzer) else {
        return unavailable_definition(
            StopCause::Provider,
            query.site,
            "rust_analyzer_unavailable",
            "Rust analyzer is unavailable for the selected native point operation",
        )
        .into_complete_resolution();
    };
    let prover = BatchVariantProver::new(query);
    resolve_rust_definition_with_operation(
        query,
        rust,
        operation,
        &cancellation,
        &mut WithCallEvidence(evidence, selection, &prover),
    )
}

#[cfg(test)]
thread_local! {
    static RUST_DEFINITION_OPERATION_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static RUST_DEFINITION_OVERLAY_PREPARATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn note_rust_definition_operation_open() {
    #[cfg(test)]
    RUST_DEFINITION_OPERATION_OPENS.with(|count| count.set(count.get() + 1));
}

fn note_rust_definition_overlay_preparation() {
    #[cfg(test)]
    RUST_DEFINITION_OVERLAY_PREPARATIONS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
pub(crate) fn reset_rust_definition_operation_open_count_for_test() {
    RUST_DEFINITION_OPERATION_OPENS.with(|count| count.set(0));
}

#[cfg(test)]
pub(crate) fn rust_definition_operation_open_count_for_test() -> usize {
    RUST_DEFINITION_OPERATION_OPENS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn reset_rust_definition_overlay_preparation_count_for_test() {
    RUST_DEFINITION_OVERLAY_PREPARATIONS.with(|count| count.set(0));
}

#[cfg(test)]
pub(crate) fn rust_definition_overlay_preparation_count_for_test() -> usize {
    RUST_DEFINITION_OVERLAY_PREPARATIONS.with(std::cell::Cell::get)
}

/// Adapt one selected native Rust reference into the definition lookup
/// vocabulary without consulting a legacy candidate or lexical resolver.
#[doc(hidden)]
pub fn resolve_rust_definition_bounded(
    query: BoundedReceiverQuery<'_>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    resolve_rust_definition_bounded_with_after_open(query, || {})
}

pub(crate) fn resolve_rust_definition_only_bounded(
    query: BoundedReceiverQuery<'_>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let cancellation = query.cancellation.cloned().unwrap_or_default();
    let Some(rust) = resolve_analyzer::<RustAnalyzer>(query.analyzer) else {
        return unavailable_definition(
            StopCause::Provider,
            query.site,
            "rust_analyzer_unavailable",
            "Rust analyzer is unavailable for the selected native point operation",
        )
        .into_complete_resolution();
    };
    if cancellation.is_cancelled() {
        return BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        };
    }
    if !rust.inner.workspace_declaration_identities_authoritative() {
        return RUST_IDENTITY_AUTHORITY_UNAVAILABLE.definition(query.site);
    }
    let Some(factory) = RustDefinitionOperationFactory::new(query.analyzer, &cancellation) else {
        return if cancellation.is_cancelled() {
            BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            }
        } else {
            RUST_IDENTITY_AUTHORITY_UNAVAILABLE.definition(query.site)
        };
    };
    match factory.open(&cancellation) {
        Ok(SelectedOperationOpenOutcome::Ready(mut operation)) => {
            factory.resolve_definition_only(&mut *operation, query).map(
                brokk_bifrost_analysis::analyzer::usages::get_definition::hold_rust_answer_to_its_proof,
            )
        }
        other => resolve_rust_definition_open_failure(query, other),
    }
}

/// Variant used by stale/cancellation fixtures to observe the operation after
/// opening the selected snapshot but before reading the focused reference.
pub(crate) fn resolve_rust_definition_bounded_with_after_open(
    query: BoundedReceiverQuery<'_>,
    after_open: impl FnOnce(),
) -> BoundedResolution<DefinitionLookupOutcome> {
    let mut selection = RustSelectionFacts::default();
    let result = resolve_rust_definition_bounded_with_after_open_and_evidence(
        query,
        after_open,
        &mut CallEvidence::default(),
        &mut selection,
    );
    // Receiver queries publish this answer's diagnostics.
    if selection.unproven_method_site {
        guard_external_method_boundary(&query, result)
    } else {
        result
    }
}

pub(crate) fn resolve_rust_definition_bounded_with_evidence(
    query: BoundedReceiverQuery<'_>,
) -> RustDefinitionLookup {
    let mut evidence = CallEvidence::default();
    let mut selection = RustSelectionFacts::default();
    let outcome = resolve_rust_definition_bounded_with_after_open_and_evidence(
        query,
        || {},
        &mut evidence,
        &mut selection,
    );
    (outcome, evidence, selection)
}

fn resolve_rust_definition_bounded_with_after_open_and_evidence(
    query: BoundedReceiverQuery<'_>,
    after_open: impl FnOnce(),
    evidence: &mut CallEvidence,
    selection: &mut RustSelectionFacts,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let cancellation = query.cancellation.cloned().unwrap_or_default();
    let Some(rust) = resolve_analyzer::<RustAnalyzer>(query.analyzer) else {
        return unavailable_definition(
            StopCause::Provider,
            query.site,
            "rust_analyzer_unavailable",
            "Rust analyzer is unavailable for the selected native point operation",
        )
        .into_complete_resolution();
    };
    if !cancellation.is_cancelled() && !rust.inner.workspace_declaration_identities_authoritative()
    {
        return RUST_IDENTITY_AUTHORITY_UNAVAILABLE.definition(query.site);
    }

    let report = rust.open_selected_rust_operation(&cancellation);
    // Existing counter readers observe completed calls. Record returned attempt
    // progress before projecting failures or invoking the after-open callback.
    note_rust_definition_overlay_preparation();
    if report.store_open_attempted {
        note_rust_definition_operation_open();
    }
    let mut operation: Box<dyn RustSelectedOperation<'_> + '_> =
        match rust_point_open(report.outcome.map(NativePointOpen::from)) {
            NativePointOpen::Ready(mut operation) => {
                if macro_frontier_cache_enabled() {
                    operation.install_macro_frontier_reads(Box::new(query.analyzer));
                }
                operation
            }
            NativePointOpen::Unavailable { kind, message } => {
                return unavailable_definition(
                    rust_open_failure_cause(kind),
                    query.site,
                    kind,
                    rust_point_open_message(kind, &message, "point"),
                )
                .into_complete_resolution();
            }
            NativePointOpen::Cancelled => {
                return BoundedResolution::Cancelled {
                    work: ReceiverAnalysisWork::default(),
                };
            }
        };
    after_open();

    let prover = BatchVariantProver::new(query);
    let result = resolve_rust_definition_with_operation(
        query,
        rust,
        &mut *operation,
        &cancellation,
        &mut WithCallEvidence(evidence, selection, &prover),
    );
    operation.observe_macro_retention_result(macro_retention_allowed(&result));
    result
}

fn macro_retention_allowed(outcome: &BoundedResolution<DefinitionLookupOutcome>) -> bool {
    matches!(outcome, BoundedResolution::Complete { value, .. }
    if !matches!(value.status, DefinitionLookupStatus::Unavailable)
        && !value.diagnostics.iter().any(|diagnostic| {
            matches!(diagnostic.kind.as_str(), "native_stale" | "native_store_error" | "native_unavailable")
        }))
}

fn resolve_rust_definition_with_operation<P: DefinitionProjection>(
    query: BoundedReceiverQuery<'_>,
    rust: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: &CancellationToken,
    projection: &mut P,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let source_matches = rust
        .inner
        .source_matches_selected_native_content(query.file, query.source);
    if cancellation.is_cancelled() {
        return BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        };
    }
    if !source_matches {
        return RUST_SOURCE_MISMATCH.definition(query.site);
    }

    // Rust's wildcard token, inferred type, and unnamed import alias have no
    // declaration. The grammar represents the latter two as identifiers, so
    // inspect the focused AST token rather than asking the reference locator
    // for a fact the producer deliberately does not emit.
    if query.tree.is_some_and(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
            .is_some_and(|node| {
                node.kind() == "_"
                    || (matches!(node.kind(), "identifier" | "type_identifier")
                        && node.utf8_text(query.source.as_bytes()) == Ok("_"))
            })
    }) {
        return complete_definition(
            query.site,
            DefinitionLookupStatus::NoDefinition,
            "rust_non_reference_syntax",
            "the focused Rust wildcard, inferred type, or unnamed alias has no declaration",
        )
        .into_complete_resolution();
    }

    // An explicit crate anchor is syntax, not a reference to a declaration.
    // The producer deliberately omits its binder demand: no scope exports a
    // declaration named by this keyword. Preserve the focused token instead
    // of looking up the terminal of the containing path or reporting a
    // missing fact. This also applies inside macro token trees.
    if query.tree.is_some_and(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
            .is_some_and(|node| node.kind() == "crate")
    }) {
        return complete_definition(
            query.site,
            DefinitionLookupStatus::NoDefinition,
            "crate_anchor",
            "the focused crate anchor has no source declaration",
        )
        .into_complete_resolution();
    }

    // Relative module anchors in a macro transcriber belong to the invocation
    // module. The definition-site token alone does not select an expansion,
    // so resolving it against the containing source module would invent a
    // target. Inspect the original AST, before any template-path projection.
    if query.tree.is_some_and(|tree| {
        let Some(node) = tree
            .root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
        else {
            return false;
        };
        if !matches!(node.kind(), "self" | "super") {
            return false;
        }
        let mut ancestor = node.parent();
        while let Some(parent) = ancestor {
            if parent.kind() == "macro_rule" {
                return parent.child_by_field_name("right").is_some_and(|body| {
                    body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
                });
            }
            ancestor = parent.parent();
        }
        false
    }) {
        return complete_definition(
            query.site,
            DefinitionLookupStatus::Incomplete,
            "macro_expansion_context_required",
            "the relative module anchor in this macro template requires an invocation context",
        )
        .with_reason(DefinitionLookupReason::MacroExpansionContextRequired)
        .with_selection_reason("macro_expansion_context_required")
        .into_complete_resolution();
    }

    // A Rust lifetime names a binder introduced by a generic parameter list, a
    // `for<..>` clause or an impl header, and no analyzer publishes such a
    // binder as a CodeUnit. The producer emits neither a name nor a reference
    // site for one on purpose (`brokk_bifrost_rust::resolution`,
    // `lifetimes_do_not_hide_classified_value_and_type_references`), so the
    // point route has to decide this token instead of reporting the absent
    // fact: every lifetime was answering `unavailable`, which the census
    // grades as inconclusive rather than as the local binding it is. The
    // grammar keeps the tick and the name inside one `lifetime` node, so read
    // the retained AST rather than the source text.
    if query.tree.is_some_and(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
            .is_some_and(|node| {
                node.kind() == "lifetime"
                    || node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "lifetime")
            })
    }) {
        return complete_definition(
            query.site,
            DefinitionLookupStatus::NoDefinition,
            brokk_bifrost_analysis::analyzer::usages::get_definition::LOCAL_VARIABLE_REFERENCE_DIAGNOSTIC_KIND,
            "the focused Rust lifetime is a local binder, not a reference to a declaration",
        )
        .into_complete_resolution();
    }

    let conditional_site_cfg = match crate::analyzer::rust::site_activation::rust_site_activation(
        query.tree,
        query.source,
        query.site.focus_start_byte..query.site.focus_end_byte,
        |condition| {
            operation.rust_cfg_activation_for_caller_under_site_cfg(
                query.file.rel_path(),
                condition,
                cancellation,
            )
        },
    ) {
        Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Active)) => None,
        Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Unknown {
            conditional_site_cfg: Some(condition),
        })) => Some(condition),
        Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::NoNode)) => None,
        Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Inactive {
            ..
        })) => {
            return complete_definition(
                query.site,
                DefinitionLookupStatus::NoDefinition,
                "inactive_cfg",
                "the selected Rust cfg predicate is refuted",
            )
            .into_complete_resolution();
        }
        Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Unknown {
            conditional_site_cfg: None,
        })) => {
            return complete_definition(
                query.site,
                DefinitionLookupStatus::Incomplete,
                "unknown_activation",
                "the selected Rust cfg predicate contains an undecidable atom",
            )
            .with_reason(DefinitionLookupReason::UnknownActivation)
            .with_selection_reason("unknown_activation")
            .into_complete_resolution();
        }
        Ok(None) => {
            return BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            };
        }
        Err(error) => {
            return unavailable_definition(
                StopCause::Provider,
                query.site,
                "native_store_error",
                format!("selected Rust cfg lookup failed: {error}"),
            )
            .into_complete_resolution();
        }
    };

    let macro_invocation = query.tree.and_then(|tree| {
        let token = tree
            .root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)?;
        brokk_bifrost_rust::macro_matcher::enclosing_macro_invocation_for_argument(token)
    });
    let macro_binding = if let Some(invocation) = macro_invocation {
        let local = brokk_bifrost_rust::macro_matcher::match_local_macro_invocation(
            invocation,
            query.source,
        );
        let matched = if local.is_some() {
            local
        } else if let Some(head) = invocation.child_by_field_name("macro")
            && head.kind() == "identifier"
            && let Some(arguments) = invocation.child_by_field_name("token_tree").or_else(|| {
                let mut cursor = invocation.walk();
                invocation
                    .named_children(&mut cursor)
                    .find(|node| node.kind() == "token_tree")
            })
        {
            match operation.match_selected_textual_macro(
                query.file.rel_path(),
                invocation.start_byte(),
                arguments.start_byte(),
                &query.source[head.byte_range()],
                cancellation,
            ) {
                Ok(matched) => matched,
                Err(error) => {
                    return unavailable_definition(
                        StopCause::Provider,
                        query.site,
                        "native_store_error",
                        format!("selected macro replay failed: {error}"),
                    )
                    .into_complete_resolution();
                }
            }
        } else {
            None
        };
        Some(matched)
    } else {
        None
    };
    let mut matcher_diagnostic = None;
    let mut matcher_namespace_undecided = false;
    if let Some(matched) = macro_binding {
        use brokk_bifrost_rust::macro_matcher::{
            MacroMatchError, MacroNamespaceEvidence, classify_fragment_interior,
            token_namespace_evidence,
        };
        match matched {
            Some(Err(MacroMatchError::NoArmMatched)) => {
                return complete_definition(
                    query.site,
                    DefinitionLookupStatus::NoDefinition,
                    "macro_matcher_failed",
                    "no arm in the visible macro definition matches the invocation",
                )
                .into_complete_resolution();
            }
            Some(Ok(arm)) => {
                let start = query.site.focus_start_byte;
                let end = query.site.focus_end_byte;
                match token_namespace_evidence(&arm, start, end) {
                    // The matcher bound the focused token to a declaration
                    // position. The token denotes itself; that is an answer,
                    // and the whole selection is irrelevant to it.
                    Some(MacroNamespaceEvidence::Declaration) => {
                        return complete_definition(
                            query.site,
                            DefinitionLookupStatus::NoDefinition,
                            brokk_bifrost_analysis::analyzer::usages::get_definition::MACRO_MATCHER_DECLARATION_DIAGNOSTIC_KIND,
                            "the matched token binds a declaration position, so it denotes itself",
                        )
                        .into_complete_resolution();
                    }
                    // A fragment specifier alone may not carry a namespace,
                    // but structured transcriber replay can have already
                    // published an ordinary reference at this input span.
                    // Let that producer authority answer before abstaining.
                    Some(MacroNamespaceEvidence::NoNamespace) => {
                        matcher_namespace_undecided = true;
                    }
                    // The matcher bound the token inside a parsed fragment.
                    // Which namespace it is in is the fragment's own syntax to
                    // answer, so classify it there rather than treating the
                    // whole interior as undecided: a declaration name inside an
                    // `item` fragment denotes itself and is not a forward
                    // reference to anything.
                    Some(MacroNamespaceEvidence::Interior(fragment)) => {
                        let binding = arm
                            .binding_containing(start, end)
                            .expect("interior evidence comes from a containing binding");
                        let interior = classify_fragment_interior(
                            fragment,
                            &query.source[binding.start_byte..binding.end_byte],
                            start - binding.start_byte,
                            end - binding.start_byte,
                        );
                        if interior == Some(MacroNamespaceEvidence::Declaration) {
                            return complete_definition(
                                query.site,
                                DefinitionLookupStatus::NoDefinition,
                                brokk_bifrost_analysis::analyzer::usages::get_definition::MACRO_MATCHER_DECLARATION_DIAGNOSTIC_KIND,
                                "the matched token binds a declaration position, so it denotes itself",
                            )
                            .into_complete_resolution();
                        }
                    }
                    _ => {}
                }
                matcher_diagnostic =
                    arm.binding_containing(start, end)
                        .map(|binding| DefinitionLookupDiagnostic {
                            claim: None,
                            kind: "macro_matcher_binding".to_owned(),
                            message: format!(
                                "arm={} fragment={}",
                                arm.arm_index,
                                binding.fragment.as_str()
                            ),
                        });
            }
            // No visible `macro_rules!` matches this invocation's head. That
            // is a fact about the macro, not about the focused token: a
            // definition-less macro's token tree is enumerated as expression
            // fragments and lowered by the ordinary walk, so the token has
            // ordinary reference sites. Fall through to them. Only a group
            // the enumeration could not lower keeps a macro gap, and it keeps
            // it as the producer's own gap rather than as an early return
            // that claims the whole workspace does not contain the name.
            None => {}
            Some(Err(_)) => {}
        }
    }

    // Declaration identifiers denote themselves, even when there is no
    // reference row at the focused range. The selected lookup serves both
    // persisted source bridges and transient native declaration facts.
    let declaration = operation.rust_declaration_at_range_bounded(
        &SelectedSemanticLocator::for_declaration_range(
            "rust",
            rel_path_string(query.file),
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        ),
        query.budget,
        cancellation,
    );
    match declaration {
        Ok(None) => {}
        Ok(Some(result)) => {
            return match result {
                BoundedResolution::Exceeded { limit, work } => {
                    BoundedResolution::Exceeded { limit, work }
                }
                BoundedResolution::Unavailable { reason, work } => {
                    BoundedResolution::Unavailable { reason, work }
                }
                BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
                BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
                    value: {
                        let mut value = adapt_declaration_value(query.site, value);
                        if let Some(condition) = &conditional_site_cfg {
                            value
                                .diagnostics
                                .push(conditional_cfg_diagnostic(condition));
                        }
                        value
                    },
                    work,
                },
            };
        }
        Err(error) => {
            return unavailable_definition(
                StopCause::Provider,
                query.site,
                "native_store_error",
                format!("selected Rust declaration lookup failed: {error}"),
            )
            .into_complete_resolution();
        }
    }

    let locator = SelectedSemanticLocator::for_reference_range(
        "rust",
        rel_path_string(query.file),
        query.site.focus_start_byte,
        query.site.focus_end_byte,
    );
    let mut context_metrics = SelectedResolutionContextMetrics;
    let mut point_metrics = ResolutionBatchMetrics::default();
    let result = operation.resolve_rust_reference_for_caller_bounded(
        query.file.rel_path(),
        &locator,
        query.budget,
        cancellation,
        &mut context_metrics,
        &mut point_metrics,
    );
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            return unavailable_definition(
                StopCause::Provider,
                query.site,
                "native_store_error",
                format!("selected Rust point operation failed: {error}"),
            )
            .into_complete_resolution();
        }
    };

    finish_rust_reference_resolution(
        &query,
        result,
        projection,
        cancellation,
        operation,
        matcher_namespace_undecided,
        conditional_site_cfg.as_ref(),
        matcher_diagnostic,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_rust_reference_resolution<P: DefinitionProjection>(
    query: &BoundedReceiverQuery<'_>,
    result: BoundedResolution<SelectedRustCallerReferenceOutcome>,
    projection: &mut P,
    cancellation: &CancellationToken,
    operation: &mut dyn RustSelectedOperation<'_>,
    matcher_namespace_undecided: bool,
    conditional_site_cfg: Option<&brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
    matcher_diagnostic: Option<DefinitionLookupDiagnostic>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    match result {
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Complete { value, work } => {
            let mut outcome = projection.adapt(query, value, cancellation, operation);
            if matcher_namespace_undecided
                && outcome
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.kind == "native_reference_missing")
            {
                outcome = complete_definition(
                    query.site,
                    DefinitionLookupStatus::Incomplete,
                    brokk_bifrost_analysis::analyzer::usages::get_definition::MACRO_FRAGMENT_NO_NAMESPACE_DIAGNOSTIC_KIND,
                    "the matched macro fragment carries no namespace and has no replayed reference site",
                ).with_reason(DefinitionLookupReason::MacroFragmentNoNamespace)
                .with_selection_reason(brokk_bifrost_analysis::analyzer::usages::get_definition::MACRO_FRAGMENT_NO_NAMESPACE_DIAGNOSTIC_KIND)
                .into_complete_value();
            }

            if let Some(condition) = conditional_site_cfg {
                outcome
                    .diagnostics
                    .push(conditional_cfg_diagnostic(condition));
            }
            outcome.diagnostics.extend(matcher_diagnostic);
            name_unresolved_receiver_owner(query.tree, query.source, query.site, &mut outcome);
            if cancellation.is_cancelled() {
                BoundedResolution::Cancelled { work }
            } else {
                BoundedResolution::Complete {
                    value: outcome,
                    work,
                }
            }
        }
    }
}

fn clone_bounded_definition(
    resolution: &BoundedResolution<DefinitionLookupOutcome>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    match resolution {
        BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
            value: value.clone(),
            work: *work,
        },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded {
            limit: *limit,
            work: *work,
        },
        BoundedResolution::Unavailable { reason, work } => BoundedResolution::Unavailable {
            reason,
            work: *work,
        },
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work: *work },
    }
}

fn resolve_rust_points_batched_in_operation(
    rust: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    queries: &[BoundedReceiverQuery<'_>],
    cancellation: &CancellationToken,
) -> Vec<BoundedResolution<DefinitionLookupOutcome>> {
    let first = &queries[0];
    if cancellation.is_cancelled()
        || queries.iter().any(|query| {
            query.file != first.file
                || query.source.as_ptr() != first.source.as_ptr()
                || query.source.len() != first.source.len()
                || query.budget != first.budget
        })
        || !rust
            .inner
            .source_matches_selected_native_content(first.file, first.source)
    {
        return queries
            .iter()
            .copied()
            .map(|query| resolve_rust_definition_in_operation(query, operation))
            .collect();
    }

    let mut results: Vec<Option<BoundedResolution<DefinitionLookupOutcome>>> =
        std::iter::repeat_with(|| None)
            .take(queries.len())
            .collect();

    struct UniqueBatchItem {
        representative_query: usize,
        locator: SelectedSemanticLocator,
        conditional_site_cfg: Option<brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
        query_indices: Vec<usize>,
    }

    let mut unique_items: Vec<UniqueBatchItem> = Vec::new();
    let mut span_to_unique: HashMap<(usize, usize), usize> = HashMap::new();
    let mut fallback_indices: Vec<usize> = Vec::new();

    for (index, query) in queries.iter().enumerate() {
        if cancellation.is_cancelled() {
            results[index] = Some(BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            });
            continue;
        }
        // Only batch non-macro-argument sites with a syntax tree; macro
        // arguments and non-reference AST tokens fall back to the point route.
        let Some(tree) = query.tree else {
            fallback_indices.push(index);
            continue;
        };
        let Some(token) = tree
            .root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
        else {
            fallback_indices.push(index);
            continue;
        };
        if token.kind() == "_"
            || (matches!(token.kind(), "identifier" | "type_identifier")
                && token.utf8_text(query.source.as_bytes()) == Ok("_"))
            || token.kind() == "crate"
            || matches!(token.kind(), "self" | "super" | "lifetime")
            || token
                .parent()
                .is_some_and(|parent| parent.kind() == "lifetime")
            || brokk_bifrost_rust::macro_matcher::enclosing_macro_invocation_for_argument(token)
                .is_some()
        {
            fallback_indices.push(index);
            continue;
        }

        let span = (query.site.focus_start_byte, query.site.focus_end_byte);
        if let Some(&unique_idx) = span_to_unique.get(&span) {
            let rep = queries[unique_items[unique_idx].representative_query].site;
            if rep.range == query.site.range
                && rep.path == query.site.path
                && rep.text == query.site.text
            {
                unique_items[unique_idx].query_indices.push(index);
                continue;
            }
        }

        let conditional_site_cfg =
            match crate::analyzer::rust::site_activation::rust_site_activation(
                query.tree,
                query.source,
                query.site.focus_start_byte..query.site.focus_end_byte,
                |condition| {
                    operation.rust_cfg_activation_for_caller_under_site_cfg(
                        query.file.rel_path(),
                        condition,
                        cancellation,
                    )
                },
            ) {
                Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Active))
                | Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::NoNode)) => {
                    None
                }
                Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Unknown {
                    conditional_site_cfg: Some(condition),
                })) => Some(condition),
                Ok(Some(
                    crate::analyzer::rust::site_activation::RustSiteActivation::Inactive { .. },
                ))
                | Ok(Some(crate::analyzer::rust::site_activation::RustSiteActivation::Unknown {
                    conditional_site_cfg: None,
                }))
                | Ok(None)
                | Err(_) => {
                    fallback_indices.push(index);
                    continue;
                }
            };

        let declaration = operation.rust_declaration_at_range_bounded(
            &SelectedSemanticLocator::for_declaration_range(
                "rust",
                rel_path_string(query.file),
                query.site.focus_start_byte,
                query.site.focus_end_byte,
            ),
            query.budget,
            cancellation,
        );
        match declaration {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => {
                fallback_indices.push(index);
                continue;
            }
        }

        let locator = SelectedSemanticLocator::for_reference_range(
            "rust",
            rel_path_string(query.file),
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        );

        let unique_idx = unique_items.len();
        span_to_unique.entry(span).or_insert(unique_idx);
        unique_items.push(UniqueBatchItem {
            representative_query: index,
            locator,
            conditional_site_cfg,
            query_indices: vec![index],
        });
    }

    let prover = BatchVariantProver::new(*first);
    if !unique_items.is_empty() {
        let locator_refs = unique_items
            .iter()
            .map(|item| &item.locator)
            .collect::<Vec<_>>();
        let batch_outcomes = match operation.resolve_rust_references_for_caller_bounded_per_locator(
            first.file.rel_path(),
            &locator_refs,
            first.budget,
            cancellation,
        ) {
            Ok(outcomes) => Some(outcomes),
            Err(error) => {
                for item in &unique_items {
                    for &query_index in &item.query_indices {
                        results[query_index] = Some(
                            unavailable_definition(
                                StopCause::Provider,
                                queries[query_index].site,
                                "native_store_error",
                                format!("selected Rust point operation failed: {error}"),
                            )
                            .into_complete_resolution(),
                        );
                    }
                }
                None
            }
        };
        if let Some(batch_outcomes) = batch_outcomes {
            for (item, outcome) in unique_items.into_iter().zip(batch_outcomes) {
                // No external-method guard here. The one production caller sends
                // import path tokens, never method calls, and the fallback below
                // is the raw point route that exact external proofs start from.
                let mut evidence = CallEvidence::default();
                let resolved = finish_rust_reference_resolution(
                    &queries[item.representative_query],
                    outcome,
                    &mut WithCallEvidence(
                        &mut evidence,
                        &mut RustSelectionFacts::default(),
                        &prover,
                    ),
                    cancellation,
                    operation,
                    false,
                    item.conditional_site_cfg.as_ref(),
                    None,
                );
                for &query_index in item.query_indices.iter().skip(1) {
                    results[query_index] = Some(clone_bounded_definition(&resolved));
                }
                results[item.representative_query] = Some(resolved);
            }
        }
        operation
            .observe_macro_retention_result(results.iter().flatten().all(macro_retention_allowed));
    }

    for index in fallback_indices {
        results[index] = Some(resolve_rust_definition_in_operation(
            queries[index],
            operation,
        ));
    }

    results
        .into_iter()
        .map(|entry| entry.expect("every batched query produces a resolution"))
        .collect()
}

/// What the forward reference route does with one query before the store
/// resolves it. The batch over one caller file and a certified lent window
/// both use it, so they agree on which sites the forward route answers.
enum RustForwardQuery {
    /// Answered without the store's reference route (a refuted or undecidable
    /// cfg, a cancelled or failed cfg lookup).
    Answered(Box<BoundedResolution<DefinitionLookupOutcome>>),
    /// The forward route does not handle this site; the point route does.
    PointRoute,
    /// Probe `declaration` first: a declaration answer there leaves the site to
    /// the point route. Otherwise resolve `reference`.
    Forward {
        declaration: SelectedSemanticLocator,
        reference: SelectedSemanticLocator,
        conditional_cfg: Option<brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
    },
}

impl RustForwardQuery {
    fn answered(answer: BoundedResolution<DefinitionLookupOutcome>) -> Self {
        Self::Answered(Box::new(answer))
    }
}

fn prepare_rust_forward_query(
    operation: &dyn RustSelectedOperation<'_>,
    query: &BoundedReceiverQuery<'_>,
    cancellation: &CancellationToken,
) -> RustForwardQuery {
    let Some(tree) = query.tree else {
        return RustForwardQuery::PointRoute;
    };
    let Some(token) = tree
        .root_node()
        .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
    else {
        return RustForwardQuery::PointRoute;
    };
    if brokk_bifrost_rust::macro_matcher::enclosing_macro_invocation_for_argument(token).is_some() {
        return RustForwardQuery::PointRoute;
    }
    let condition =
        brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(token, query.source);
    let conditional_cfg =
        if condition != brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always {
            use brokk_bifrost_rust::selected_context::RustSelectedActivation;
            match operation.rust_cfg_activation_for_caller_under_site_cfg(
                query.file.rel_path(),
                &condition,
                cancellation,
            ) {
                Ok(Some((RustSelectedActivation::Active, conditional))) => {
                    conditional.then_some(condition)
                }
                Ok(Some((RustSelectedActivation::Inactive, _))) => {
                    return RustForwardQuery::answered(
                        complete_definition(
                            query.site,
                            DefinitionLookupStatus::NoDefinition,
                            "inactive_cfg",
                            "the selected Rust cfg predicate is refuted",
                        )
                        .into_complete_resolution(),
                    );
                }
                Ok(Some((RustSelectedActivation::Unknown, _))) => {
                    return RustForwardQuery::answered(
                        complete_definition(
                            query.site,
                            DefinitionLookupStatus::Incomplete,
                            "unknown_activation",
                            "the selected Rust cfg predicate contains an undecidable atom",
                        )
                        .with_reason(DefinitionLookupReason::UnknownActivation)
                        .with_selection_reason("unknown_activation")
                        .into_complete_resolution(),
                    );
                }
                Ok(None) => {
                    return RustForwardQuery::answered(BoundedResolution::Cancelled {
                        work: ReceiverAnalysisWork::default(),
                    });
                }
                Err(error) => {
                    return RustForwardQuery::answered(
                        unavailable_definition(
                            StopCause::Provider,
                            query.site,
                            "native_store_error",
                            format!("selected Rust cfg lookup failed: {error}"),
                        )
                        .into_complete_resolution(),
                    );
                }
            }
        } else {
            None
        };
    if focused_route_head(query)
        || crate::analyzer::rust::external_calls::call_path_for_site(tree, query.site).is_none()
    {
        return RustForwardQuery::PointRoute;
    }
    RustForwardQuery::Forward {
        declaration: SelectedSemanticLocator::for_declaration_range(
            "rust",
            rel_path_string(query.file),
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        ),
        reference: SelectedSemanticLocator::for_reference_range(
            "rust",
            rel_path_string(query.file),
            query.site.focus_start_byte,
            query.site.focus_end_byte,
        ),
        conditional_cfg,
    }
}

fn resolve_rust_definitions_in_operation(
    rust: &RustAnalyzer,
    operation: &mut dyn RustSelectedOperation<'_>,
    queries: &[BoundedReceiverQuery<'_>],
    cancellation: &CancellationToken,
    evidence: &mut [CallEvidence],
    selection: &mut [RustSelectionFacts],
) -> Vec<Option<BoundedResolution<DefinitionLookupOutcome>>> {
    let mut results = std::iter::repeat_with(|| None)
        .take(queries.len())
        .collect::<Vec<_>>();
    if queries.len() < 2 || cancellation.is_cancelled() {
        return results;
    }
    let first = &queries[0];
    if queries.iter().any(|query| {
        query.file != first.file
            || query.source.as_ptr() != first.source.as_ptr()
            || query.source.len() != first.source.len()
    }) || !rust
        .inner
        .source_matches_selected_native_content(first.file, first.source)
    {
        return results;
    }

    let mut positions = Vec::new();
    let mut locators = Vec::new();
    let mut conditional_cfgs = Vec::new();
    for (index, query) in queries.iter().enumerate() {
        if cancellation.is_cancelled() {
            return results;
        }
        let (declaration, reference, conditional_cfg) =
            match prepare_rust_forward_query(operation, query, cancellation) {
                RustForwardQuery::Answered(answer) => {
                    results[index] = Some(*answer);
                    continue;
                }
                RustForwardQuery::PointRoute => continue,
                RustForwardQuery::Forward {
                    declaration,
                    reference,
                    conditional_cfg,
                } => (declaration, reference, conditional_cfg),
            };
        match operation.rust_declaration_at_range_bounded(&declaration, query.budget, cancellation)
        {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => continue,
        }
        positions.push(index);
        conditional_cfgs.push(conditional_cfg);
        locators.push(reference);
    }
    if locators.len() < 2 {
        return results;
    }
    let budget = queries[positions[0]].budget;
    assert!(
        positions
            .iter()
            .all(|&index| queries[index].budget == budget)
    );
    let locator_refs = locators.iter().collect::<Vec<_>>();
    let references = match operation.resolve_rust_references_for_caller_bounded_per_locator(
        first.file.rel_path(),
        &locator_refs,
        budget,
        cancellation,
    ) {
        Ok(references) => references,
        Err(error) => {
            for &index in &positions {
                results[index] = Some(
                    unavailable_definition(
                        StopCause::Provider,
                        queries[index].site,
                        "native_store_error",
                        format!("selected Rust point operation failed: {error}"),
                    )
                    .into_complete_resolution(),
                );
            }
            return results;
        }
    };
    convert_rust_reference_projections(
        operation,
        queries,
        RustProjectionOutputs {
            evidence,
            selection,
        },
        cancellation,
        &mut results,
        positions.into_iter().zip(conditional_cfgs),
        references,
    );
    results
}

struct RustProjectionOutputs<'a> {
    evidence: &'a mut [CallEvidence],
    selection: &'a mut [RustSelectionFacts],
}

/// Convert selected-store projections for both the ordinary operation and a
/// certified lent window. Neither caller changes the definition adapter.
fn convert_rust_reference_projections(
    operation: &mut dyn RustSelectedOperation<'_>,
    queries: &[BoundedReceiverQuery<'_>],
    outputs: RustProjectionOutputs<'_>,
    cancellation: &CancellationToken,
    results: &mut [Option<BoundedResolution<DefinitionLookupOutcome>>],
    positions: impl ExactSizeIterator<
        Item = (
            usize,
            Option<brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition>,
        ),
    >,
    references: Vec<BoundedResolution<SelectedRustCallerReferenceOutcome>>,
) {
    let RustProjectionOutputs {
        evidence,
        selection,
    } = outputs;
    assert_eq!(references.len(), positions.len());
    let prover = BatchVariantProver::new(queries[0]);
    for ((index, conditional_cfg), query_result) in positions.zip(references) {
        let query = &queries[index];
        results[index] = Some(match query_result {
            BoundedResolution::Exceeded { limit, work } => {
                BoundedResolution::Exceeded { limit, work }
            }
            BoundedResolution::Unavailable { reason, work } => {
                BoundedResolution::Unavailable { reason, work }
            }
            BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
            BoundedResolution::Complete { value, work } => {
                let mut outcome = WithCallEvidence(
                    &mut evidence[index],
                    &mut selection[index],
                    &prover,
                )
                .adapt(query, value, cancellation, operation);
                if let Some(condition) = &conditional_cfg {
                    outcome
                        .diagnostics
                        .push(conditional_cfg_diagnostic(condition));
                }
                name_unresolved_receiver_owner(query.tree, query.source, query.site, &mut outcome);
                if cancellation.is_cancelled() {
                    BoundedResolution::Cancelled { work }
                } else {
                    BoundedResolution::Complete {
                        value: outcome,
                        work,
                    }
                }
            }
        });
    }
}

fn conditional_cfg_diagnostic(
    condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
) -> DefinitionLookupDiagnostic {
    DefinitionLookupDiagnostic {
        claim: None,
        kind: "conditional_cfg".to_owned(),
        message: format!("the answer is conditional on Rust cfg {condition:?}"),
    }
}

/// Name the owner type a `self.member` read reached when the member did not
/// resolve to any indexed declaration.
///
/// `impl Mystery { fn poll(&self) { self.inner ... } }`, where `Mystery` is
/// declared nowhere the workspace indexes, leaves the receiver's type
/// unresolved. The generic "no source-backed definition" wording then names
/// neither the owner the read tried nor a next query, which is the dead end
/// #1019 reported. The enclosing `impl` still writes its self type, so the
/// diagnostic reads it from that `impl_item`'s own `type` field and names a
/// concrete retry. The answer itself does not change: the member really has no
/// indexed definition.
fn name_unresolved_receiver_owner(
    tree: Option<&tree_sitter::Tree>,
    source: &str,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    outcome: &mut DefinitionLookupOutcome,
) {
    if outcome.status != DefinitionLookupStatus::NoDefinition {
        return;
    }
    let Some(node) = tree.and_then(|tree| {
        tree.root_node()
            .descendant_for_byte_range(site.focus_start_byte, site.focus_end_byte)
    }) else {
        return;
    };
    let member_of_self_receiver = node.parent().is_some_and(|parent| {
        parent.kind() == "field_expression"
            && parent.child_by_field_name("field") == Some(node)
            && parent
                .child_by_field_name("value")
                .map(|value| brokk_bifrost_rust::syntax::inert_expression_payload(value, source))
                .is_some_and(|receiver| receiver.kind() == "self")
    });
    if !member_of_self_receiver {
        return;
    }
    let Some(owner) = enclosing_impl_self_type_name(node, source) else {
        return;
    };
    let member = &source[node.byte_range()];
    for diagnostic in &mut outcome.diagnostics {
        if diagnostic.kind == "no_indexed_definition" {
            diagnostic.message = format!(
                "`{member}` looks like a member of `{owner}`, but `{owner}` has no indexed Rust \
                 declaration; try get_symbol_sources with \"{owner}.{member}\" or search_symbols \
                 for \"{member}\""
            );
        }
    }
}

/// The name the nearest enclosing `impl` writes for its self type, read from
/// the `impl_item`'s `type` field and its own structured children. An `impl`
/// whose self type is not a named path (a reference, a tuple, `dyn Trait`)
/// names no owner and yields `None`.
fn enclosing_impl_self_type_name<'source>(
    node: tree_sitter::Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    let mut current = node.parent()?;
    let mut self_type = loop {
        if current.kind() == "impl_item" {
            break current.child_by_field_name("type")?;
        }
        current = current.parent()?;
    };
    loop {
        match self_type.kind() {
            "generic_type" => self_type = self_type.child_by_field_name("type")?,
            "scoped_type_identifier" => self_type = self_type.child_by_field_name("name")?,
            "type_identifier" => return Some(&source[self_type.byte_range()]),
            _ => return None,
        }
    }
}

/// The resolver's named reason for a path head an active pack declares. It is
/// internal: the projection turns it into the head's import boundary.
const PACK_DECLARED_EXTERN_REASON: &str = "pack_declared_extern";

/// Whether the focused token is the first segment of a multi-segment path and
/// not one of the explicit module anchors. The head of a grouped `use`
/// (`pkg` in `use pkg::{A, B};`) is the `path` of its `scoped_use_list`.
fn focused_route_head(query: &BoundedReceiverQuery<'_>) -> bool {
    query.tree.is_some_and(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
            .and_then(|token| Some((token, token.parent()?)))
            .is_some_and(|(token, path)| {
                matches!(
                    path.kind(),
                    "scoped_identifier" | "scoped_type_identifier" | "scoped_use_list"
                ) && path.child_by_field_name("path").map(|head| head.id()) == Some(token.id())
                    && !matches!(token.kind(), "crate" | "self" | "super" | "metavariable")
            })
    })
}

// Suppress root diagnostics only when structure proves a later path segment.
// Unknown shapes keep them, so a new syntax form fails closed.
fn focused_later_route_segment(query: &BoundedReceiverQuery<'_>) -> bool {
    query.tree.is_some_and(|tree| {
        let Some(mut child) = tree
            .root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
        else {
            return false;
        };
        // A grouped `self` names the enclosing use path, which can itself
        // select a member. The import projection supplies its full segments.
        if child.kind() == "self" {
            let Some(mut list) = child.parent() else {
                return false;
            };
            if list.kind() == "use_as_clause" {
                if list.child_by_field_name("path") != Some(child) {
                    return false;
                }
                let Some(parent) = list.parent() else {
                    return false;
                };
                list = parent;
            }
            if list.kind() != "use_list"
                || !list.parent().is_some_and(|parent| {
                    parent.kind() == "scoped_use_list"
                        && parent.child_by_field_name("list") == Some(list)
                })
            {
                return false;
            }
            return brokk_bifrost_rust::imports::rust_focused_use_path(child, query.source)
                .is_some_and(|path| path.segments.len() > 1);
        }
        while let Some(parent) = child.parent() {
            match parent.kind() {
                "scoped_identifier" | "scoped_type_identifier" => {
                    if parent.child_by_field_name("name") == Some(child) {
                        return true;
                    }
                    if parent.child_by_field_name("path") != Some(child) {
                        return false;
                    }
                }
                "scoped_use_list" => {
                    if parent.child_by_field_name("list") == Some(child)
                        && parent.child_by_field_name("path").is_some()
                    {
                        return true;
                    }
                    if parent.child_by_field_name("path") != Some(child) {
                        return false;
                    }
                }
                "use_list" => {}
                "use_as_clause" if parent.child_by_field_name("path") == Some(child) => {}
                "use_wildcard" if parent.named_child(0) == Some(child) => {}
                _ => return false,
            }
            child = parent;
        }
        false
    })
}

// Follow only the trait path, never its generic arguments.
fn focused_impl_trait_path(query: &BoundedReceiverQuery<'_>) -> bool {
    let Some(mut node) = query.tree.and_then(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
    }) else {
        return false;
    };
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "scoped_identifier" | "scoped_type_identifier" => node = parent,
            "generic_type" if parent.child_by_field_name("type") == Some(node) => node = parent,
            "impl_item" => return parent.child_by_field_name("trait") == Some(node),
            _ => return false,
        }
    }
    false
}

fn focused_qualified_type_route(query: &BoundedReceiverQuery<'_>) -> bool {
    if focused_route_head(query) {
        return true;
    }
    query.tree.is_some_and(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
            .and_then(|token| Some((token, token.parent()?)))
            .is_some_and(|(token, path)| {
                matches!(path.kind(), "scoped_identifier" | "scoped_type_identifier")
                    && path
                        .child_by_field_name("name")
                        .is_some_and(|name| name.id() == token.id())
            })
    })
}

/// Whether the name that heads the focused route is decided by one explicit,
/// non-glob `use` at the item level of the reference's own module.
///
/// The caller uses this to ignore attribute-macro frontiers, so the answer
/// must hold whatever an attribute expansion adds. An item added to the module
/// under the imported name would define that name twice (rustc E0255). An item
/// added to a block that encloses the reference would shadow the import, so a
/// block that holds any attribute refuses.
fn rust_module_import_decides_route_head(query: &BoundedReceiverQuery<'_>) -> bool {
    let Some(tree) = query.tree else {
        return false;
    };
    let root = tree.root_node();
    let Some(token) =
        root.descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
    else {
        return false;
    };
    let mut head = token;
    if let Some(route) = token.parent()
        && matches!(route.kind(), "scoped_identifier" | "scoped_type_identifier")
        && route.child_by_field_name("name").map(|name| name.id()) == Some(token.id())
    {
        head = route;
        while matches!(head.kind(), "scoped_identifier" | "scoped_type_identifier") {
            let Some(path) = head.child_by_field_name("path") else {
                return false;
            };
            head = path;
        }
    }
    if !matches!(head.kind(), "identifier" | "type_identifier") {
        return false;
    }
    let mut ancestor = head.parent();
    while let Some(node) = ancestor {
        if node.kind() == "mod_item" {
            break;
        }
        let mut cursor = node.walk();
        if node.kind() == "block"
            && node.named_children(&mut cursor).any(|child| {
                matches!(
                    child.kind(),
                    "attribute_item"
                        | "inner_attribute_item"
                        | "declaration_with_attribute"
                        | "expression_with_attribute"
                        | "block_expression_with_attribute"
                )
            })
        {
            return false;
        }
        ancestor = node.parent();
    }
    let rust = resolve_analyzer::<RustAnalyzer>(query.analyzer)
        .expect("Rust point projection requires Rust");
    let imports = brokk_bifrost_rust::lexical_scope::visible_import_declarations_in_tree_with(
        rust.inner.adapter().lexical_caches(),
        root,
        query.source,
        head.start_byte(),
        &query.source[head.byte_range()],
    );
    let [import] = imports.as_slice() else {
        return false;
    };
    let Some(path) = import.path.as_ref() else {
        return false;
    };
    if import.is_wildcard
        || !path.lexical_scopes.is_empty()
        || path.kind
            == Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::ExternCrate)
    {
        return false;
    }
    // An attribute on the `use` itself can remove or rewrite the import.
    let mut declaration =
        root.descendant_for_byte_range(path.declaration_start_byte, path.declaration_start_byte);
    while let Some(node) = declaration {
        match node.kind() {
            "use_declaration" => {
                return node
                    .parent()
                    .is_some_and(|parent| parent.kind() != "declaration_with_attribute");
            }
            "declaration_with_attribute" => return false,
            _ => declaration = node.parent(),
        }
    }
    false
}

fn adapt_declaration_value(
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    value: SelectedResolutionOperationOutcome<SelectedRustSourceDefinitionProjection>,
) -> DefinitionLookupOutcome {
    let rows = match value {
        SelectedResolutionOperationOutcome::Native(
            SelectedRustSourceDefinitionProjection::Complete(rows),
        ) => rows,
        SelectedResolutionOperationOutcome::Native(
            SelectedRustSourceDefinitionProjection::Cancelled,
        )
        | SelectedResolutionOperationOutcome::Cancelled(_) => {
            return complete_definition(
                site,
                DefinitionLookupStatus::Incomplete,
                "native_cancelled",
                "selected Rust declaration lookup was cancelled",
            )
            .with_reason(DefinitionLookupReason::Execution(
                brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Cancelled,
            ))
            .0;
        }
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            return unavailable_definition(
                StopCause::Provider,
                site,
                "native_unavailable",
                format!("selected Rust declaration lookup is unavailable: {reason:?}"),
            )
            .0;
        }
        SelectedResolutionOperationOutcome::Stale(reason) => {
            return unavailable_definition(
                StopCause::Snapshot,
                site,
                "native_stale",
                format!("selected Rust declaration lookup is stale: {reason:?}"),
            )
            .0;
        }
    };
    // One alternative without an answer leaves the point's set open.
    let Some(rows) = rows
        .into_iter()
        .map(|(_, definition)| definition.ok())
        .collect::<Option<Vec<_>>>()
    else {
        return unavailable_definition(
            StopCause::Provider,
            site,
            "native_definition_projection_unavailable",
            "selected Rust declaration has no source projection",
        )
        .0;
    };
    let mut definitions = Vec::new();
    let mut selected_sites = Vec::new();
    let mut lexical = Vec::new();
    let mut withdrawn = 0usize;
    for definition in rows {
        match definition {
            SelectedRustSourceDefinition::Unit(unit, declaration_range) => {
                selected_sites.push(
                    brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationTarget {
                        code_unit: unit.clone(),
                        declaration_range,
                    },
                );
                definitions.push(unit);
            }
            SelectedRustSourceDefinition::Lexical(row) => lexical.push(row),
            // The parser published neither a `CodeUnit` nor a lexical binder
            // for this declaration, so neither vocabulary has a row to carry
            // it. `WithoutUnit` is one alternative's own answer, so it
            // withdraws that alternative and the point answers from the rest.
            // Refusing the whole point for it threw away the alternatives that
            // did project, which is what the reverse batch used to do too.
            SelectedRustSourceDefinition::WithoutUnit { .. } => withdrawn += 1,
            // A language universe entry (`i64`) declares no `CodeUnit` and
            // binds no lexical name, so no vocabulary here carries it either;
            // the alternative withdraws itself exactly as `WithoutUnit` does.
            SelectedRustSourceDefinition::UniverseEntry => withdrawn += 1,
        }
    }
    definitions.sort_unstable();
    definitions.dedup();
    lexical.dedup();
    // Every alternative withdrew itself, so the point has no source-backed
    // answer to publish and says so once, for the whole point.
    if definitions.is_empty() && lexical.is_empty() {
        assert!(
            withdrawn > 0,
            "a complete Rust declaration projection publishes at least one alternative"
        );
        return unavailable_definition(
            StopCause::Provider,
            site,
            "native_definition_projection_unavailable",
            "selected Rust declaration has no source projection",
        )
        .0;
    }
    selected_sites.sort_by(|left, right| {
        (&left.code_unit, left.declaration_range).cmp(&(&right.code_unit, right.declaration_range))
    });
    selected_sites.dedup();
    let status = if selected_sites.len() + lexical.len() == 1 {
        DefinitionLookupStatus::Resolved
    } else {
        DefinitionLookupStatus::Ambiguous
    };
    let outcome = DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites,
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status,
        reference: None,
        definitions,
        lexical_definition: (lexical.len() == 1).then(|| lexical.remove(0)),
        diagnostics: Vec::new(),
    };
    brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_selected_units(
        &outcome,
    );
    brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_selected_lexical(
        &outcome,
    );
    outcome
}

/// Adapt one selected native Rust type projection into the type lookup
/// vocabulary. Type exactness is decided by the selected typed frontiers, not
/// by binding completion or by the order in which slots happen to be stored.
pub(crate) fn resolve_rust_type_bounded(
    query: BoundedReceiverQuery<'_>,
) -> BoundedResolution<TypeLookupOutcome> {
    let cancellation = query.cancellation.cloned().unwrap_or_default();
    let Some(rust) = resolve_analyzer::<RustAnalyzer>(query.analyzer) else {
        return complete_type(
            query.site,
            TypeLookupStatus::Unavailable,
            "rust_analyzer_unavailable",
            "Rust analyzer is unavailable for the selected native type operation",
            TypeLookupTargetKind::ValueExpression,
        )
        .into_complete_resolution();
    };
    if !cancellation.is_cancelled() && !rust.inner.workspace_declaration_identities_authoritative()
    {
        return RUST_IDENTITY_AUTHORITY_UNAVAILABLE.value_type(query.site);
    }

    let snapshots = rust.inner.selected_workspace_snapshots();
    let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
    let (masks, content_mounts) = match rust_point_open(
        rust.inner
            .selected_rust_resolution_overlay_inputs(snapshots.as_ref(), &cancellation)
            .map(NativePointOpen::from),
    ) {
        NativePointOpen::Ready((masks, content_mounts)) => (masks, content_mounts),
        NativePointOpen::Unavailable { kind, message } => {
            return complete_type(
                query.site,
                TypeLookupStatus::Unavailable,
                kind,
                rust_point_open_message(kind, &message, "type"),
                TypeLookupTargetKind::ValueExpression,
            )
            .into_complete_resolution();
        }
        NativePointOpen::Cancelled => {
            return BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            };
        }
    };
    let input = rust
        .selected_resolution_operation_input(snapshots.as_ref(), &languages, &masks)
        .with_content_mounts(content_mounts);
    let mut operation: Box<dyn RustSelectedOperation<'_> + '_> = match rust_point_open(
        rust.inner
            .analyzer_store()
            .open_selected_operation(input, &cancellation)
            .map(NativePointOpen::from),
    ) {
        NativePointOpen::Ready(operation) => operation,
        NativePointOpen::Unavailable { kind, message } => {
            return complete_type(
                query.site,
                TypeLookupStatus::Unavailable,
                kind,
                rust_point_open_message(kind, &message, "type"),
                TypeLookupTargetKind::ValueExpression,
            )
            .into_complete_resolution();
        }
        NativePointOpen::Cancelled => {
            return BoundedResolution::Cancelled {
                work: ReceiverAnalysisWork::default(),
            };
        }
    };

    let source_matches = rust
        .inner
        .source_matches_selected_native_content(query.file, query.source);
    if cancellation.is_cancelled() {
        return BoundedResolution::Cancelled {
            work: ReceiverAnalysisWork::default(),
        };
    }
    if !source_matches {
        return RUST_SOURCE_MISMATCH.value_type(query.site);
    }

    let mut conditional_site_cfg = None;

    // A type answer cannot escape the activation of its enclosing source body.
    if let Some(node) = query.tree.and_then(|tree| {
        tree.root_node()
            .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
    }) {
        let condition =
            brokk_bifrost_rust::lexical_scope::rust_effective_cfg_condition(node, query.source);
        if condition != brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition::Always {
            use brokk_bifrost_rust::selected_context::RustSelectedActivation;
            match operation.rust_cfg_activation_for_caller_under_site_cfg(
                query.file.rel_path(),
                &condition,
                &cancellation,
            ) {
                Ok(Some((RustSelectedActivation::Active, conditional))) => {
                    if conditional {
                        conditional_site_cfg = Some(condition.clone());
                    }
                }
                Ok(Some((RustSelectedActivation::Inactive, _))) => {
                    return complete_type(
                        query.site,
                        TypeLookupStatus::NoType,
                        "inactive_cfg",
                        "the selected Rust cfg predicate is refuted",
                        TypeLookupTargetKind::ValueExpression,
                    )
                    .into_complete_resolution();
                }
                Ok(Some((RustSelectedActivation::Unknown, _))) => {
                    return complete_type(
                        query.site,
                        TypeLookupStatus::Incomplete,
                        "unknown_activation",
                        "the selected Rust cfg predicate contains an undecidable atom",
                        TypeLookupTargetKind::ValueExpression,
                    )
                    .into_complete_resolution();
                }
                Ok(None) => {
                    return BoundedResolution::Cancelled {
                        work: ReceiverAnalysisWork::default(),
                    };
                }
                Err(error) => {
                    return complete_type(
                        query.site,
                        TypeLookupStatus::Unavailable,
                        "native_store_error",
                        format!("selected Rust cfg lookup failed: {error}"),
                        TypeLookupTargetKind::ValueExpression,
                    )
                    .into_complete_resolution();
                }
            }
        }
    }

    let expression = query
        .tree
        .and_then(|tree| {
            tree.root_node()
                .descendant_for_byte_range(query.site.focus_start_byte, query.site.focus_end_byte)
        })
        .map(brokk_bifrost_rust::structural::rust_receiver_operand);
    let name = expression.and_then(brokk_bifrost_rust::structural::expression_name_node);
    let locator = SelectedSemanticLocator::for_reference_range(
        "rust",
        rel_path_string(query.file),
        name.map_or(query.site.focus_start_byte, |name| name.start_byte()),
        name.map_or(query.site.focus_end_byte, |name| name.end_byte()),
    );
    let mut context_metrics = SelectedResolutionContextMetrics;
    let mut point_metrics = ResolutionBatchMetrics::default();
    let result = operation.resolve_rust_type_for_caller_bounded(
        query.file.rel_path(),
        &locator,
        query.budget,
        &cancellation,
        &mut context_metrics,
        &mut point_metrics,
    );
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            return complete_type(
                query.site,
                TypeLookupStatus::Unavailable,
                "native_store_error",
                format!("selected Rust type operation failed: {error}"),
                TypeLookupTargetKind::ValueExpression,
            )
            .into_complete_resolution();
        }
    };

    match result {
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Complete { value, work } => {
            let mut value = adapt_type_value(query, rust, value, &mut *operation);
            if value.status == TypeLookupStatus::Incomplete
                && let Some(factory) =
                    RustDefinitionOperationFactory::new(query.analyzer, &cancellation)
                && let Some(modeled) = expression.and_then(|expression| {
                    modeled_expression_type(&query, expression, &factory, &mut *operation)
                })
            {
                value = modeled;
            }
            if expression
                .is_some_and(|node| matches!(node.kind(), "call_expression" | "struct_expression"))
            {
                value.target_kind = TypeLookupTargetKind::ValueExpression;
            }
            if let Some(condition) = &conditional_site_cfg {
                value.diagnostics.push(TypeLookupDiagnostic {
                    kind: "conditional_cfg".to_owned(),
                    message: format!("the answer is conditional on Rust cfg {condition:?}"),
                });
            }
            BoundedResolution::Complete { value, work }
        }
    }
}

/// The activated model type a value expression evaluates to when native
/// resolution names no workspace type for it. Native facts stop at the
/// external crate boundary, so this reuses the receiver-owner proof that binds
/// a modeled method call: the declared type of the binding or field, or the
/// declared return of a modeled call, proven external by the resolver. Only a
/// nominal struct, enum, or union record answers; a trait bound is a dispatch
/// surface, not the value's type (#9050).
fn modeled_expression_type<'analyzer>(
    query: &BoundedReceiverQuery<'analyzer>,
    expression: tree_sitter::Node<'_>,
    factory: &RustDefinitionOperationFactory<'analyzer>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> Option<TypeLookupOutcome> {
    use crate::analyzer::rust::std_types::RustReceiverOwner;
    use crate::analyzer::semantic_model::SemanticModelSymbolKind;
    let RustReceiverOwner::Path(owner) =
        crate::analyzer::rust::std_types::rust_expression_receiver_owner_with_operation(
            query.analyzer,
            query.file,
            query.source,
            expression.byte_range(),
            factory,
            operation,
            query.cancellation,
        )?
    else {
        return None;
    };
    let overlay = query.analyzer.semantic_model_overlay_read().published()?;
    let symbol = overlay
        .symbols_named_in_family(&owner, "rust", SemanticModelNamespace::TypeOrModule)
        .unique()?;
    if !matches!(
        symbol.kind,
        SemanticModelSymbolKind::Struct
            | SemanticModelSymbolKind::Enum
            | SemanticModelSymbolKind::Union
    ) {
        return None;
    }
    let mut outcome =
        brokk_bifrost_analysis::analyzer::usages::get_type::exact_semantic_model_type_outcome(
            query.analyzer,
            query.file,
            Language::Rust,
            &owner,
            TypeLookupTargetKind::ValueExpression,
        )?;
    outcome.reference = Some(query.site.clone());
    Some(outcome)
}

/// The receiver form the selected member declares. `Reference` and
/// `MutableReference` are `&self` and `&mut self`; a typed self has no form.
/// The member is the trait's own item for a trait call, so the form covers
/// every implementor. An unknown deref count leaves the form undeclared.
fn declared_receiver(
    selected: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustMemberAttribution,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::DeclaredReceiver> {
    use brokk_bifrost_analysis::analyzer::semantic::{DeclaredReceiver, ReceiverPassingMode};
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableReceiverForm as Form;
    let mode = match selected.receiver_form? {
        Form::Reference => ReceiverPassingMode::Shared,
        Form::MutableReference => ReceiverPassingMode::Mutable,
        Form::Value => ReceiverPassingMode::Owned,
    };
    Some(DeclaredReceiver {
        mode,
        deref_steps: selected.receiver_user_deref_steps?,
    })
}

/// Read the category of the receiver selected by native member lookup.
/// This consumes selection evidence; it never re-infers a receiver expression.
fn selected_member_call_evidence(
    query: &BoundedReceiverQuery<'_>,
    answers: &[SelectedRustReferenceAnswer],
) -> CallEvidence {
    use crate::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind;

    let Some(_) = query
        .tree
        .and_then(|tree| {
            crate::analyzer::rust::external_calls::call_path_for_site(tree, query.site)
        })
        .and_then(brokk_bifrost_rust::structural::rust_method_call_parts)
    else {
        // `T::m`, `Trait::m` and `<T as Trait>::m` search the trait itself, so
        // they name its item without selecting the body that runs.
        let searches_trait = answers
            .iter()
            .flat_map(|answer| &answer.member_attributions)
            .any(|member| member.receiver_kind == Some(RustDeclarationKind::Trait));
        return CallEvidence {
            dispatch_extensibility: searches_trait
                .then_some(brokk_bifrost_core::analyzer::model::DispatchExtensibility::Open),
            ..CallEvidence::default()
        };
    };
    if answers.is_empty() {
        return CallEvidence::default();
    }
    let mut extensibility = None;
    let mut members = Vec::new();
    for answer in answers {
        let [target] = answer.resolution.binding().targets() else {
            return CallEvidence::default();
        };
        let Some(selected) = answer
            .member_attributions
            .iter()
            .find(|member| member.target == *target)
        else {
            return CallEvidence::default();
        };
        let kind = if selected.receiver_is_intrinsic {
            SemanticModelSymbolKind::Class
        } else {
            match selected.receiver_kind {
                Some(RustDeclarationKind::Struct) => SemanticModelSymbolKind::Struct,
                Some(RustDeclarationKind::Enum) => SemanticModelSymbolKind::Enum,
                Some(RustDeclarationKind::Union) => SemanticModelSymbolKind::Union,
                Some(RustDeclarationKind::Trait) => SemanticModelSymbolKind::Trait,
                _ => return CallEvidence::default(),
            }
        };
        extensibility = super::modeled_members::receiver_dispatch_extensibility(kind, None);
        if extensibility.is_none() {
            return CallEvidence::default();
        }
        let [definition] = answer.definitions.as_slice() else {
            return CallEvidence::default();
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            MemberReceiverPreparation, ReceiverOwnerRelation,
        };
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableReceiverForm;
        let relation = if selected.receiver_user_deref_steps == Some(0)
            && selected.receiver_kind != Some(RustDeclarationKind::Trait)
            && matches!(selected.reach, brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustMemberReach::Direct { declared_by_trait_implementation: false })
        {
            ReceiverOwnerRelation::Direct
        } else if selected.receiver_user_deref_steps.is_some_and(|depth| depth > 0) {
            ReceiverOwnerRelation::Promoted
        } else {
            ReceiverOwnerRelation::Unknown
        };
        let preparation = match (selected.receiver_form, selected.written_reference_depth) {
            (Some(ResolutionCallableReceiverForm::Reference), Some(depth)) if depth > 0 => {
                Some(MemberReceiverPreparation::Reference)
            }
            (Some(ResolutionCallableReceiverForm::Reference), Some(0)) => {
                Some(MemberReceiverPreparation::AddressOfPlace)
            }
            (Some(ResolutionCallableReceiverForm::Value), Some(0)) => {
                Some(MemberReceiverPreparation::ByValue)
            }
            _ => None,
        };
        members.push(
            brokk_bifrost_analysis::analyzer::usages::get_definition::SourceMemberCallEvidence {
                definition: definition.clone(),
                kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind::Method,
                call_application: CallApplicationKind::BoundReceiver,
                method_owner_is_interface: None,
                receiver_preparation: preparation,
                receiver_owner_relation: relation,
                declared_receiver: declared_receiver(selected),
                field_anchor: None,
            },
        );
    }
    CallEvidence {
        call_application: CallApplicationKind::BoundReceiver,
        dispatch_extensibility: extensibility,
        source_member_evidence: Some(members.into_boxed_slice()),
        ..CallEvidence::default()
    }
}

fn certify_glob_name_absence(
    rust: &RustAnalyzer,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    import: &brokk_bifrost_core::analyzer::model::ImportInfo,
    namespace: brokk_bifrost_rust::graph_support::RustGlobNamespace,
    name: &str,
) -> Result<(), PrimitiveUniverseRefusal> {
    use brokk_bifrost_rust::graph_support::{RustFactSource, RustGlobNameAbsence};
    let Some(path) = import.path.as_ref() else {
        return Err(PrimitiveUniverseRefusal::ShadowSurface);
    };
    match rust.local_glob_name_absence(
        file,
        path.declaration_start_byte,
        &path.segments,
        namespace,
        name,
    ) {
        RustGlobNameAbsence::ClosedAbsent => Ok(()),
        RustGlobNameAbsence::Present => Err(PrimitiveUniverseRefusal::Imports),
        RustGlobNameAbsence::Incomplete => Err(PrimitiveUniverseRefusal::ShadowSurface),
        RustGlobNameAbsence::ExternalGlobInventoryUnavailable => {
            Err(PrimitiveUniverseRefusal::ExternalGlobInventoryUnavailable)
        }
        RustGlobNameAbsence::SelectedGlobRouteMissing => {
            Err(PrimitiveUniverseRefusal::SelectedGlobRouteMissing)
        }
    }
}

/// Whether the stored wildcard import `info` is in scope at `byte`, by the
/// shared owner rule on the same file's projected imports. A glob with no
/// projected counterpart has an unknown scope and counts: fail closed.
fn primitive_glob_is_visible(
    projected: &[brokk_bifrost_rust::imports::RustProjectedImport],
    module: (usize, usize),
    byte: usize,
    info: &brokk_bifrost_core::analyzer::model::ImportInfo,
) -> bool {
    let Some(path) = info.path.as_ref() else {
        return true;
    };
    let mut counterparts = projected
        .iter()
        .filter(|candidate| {
            candidate
                .import
                .info
                .path
                .as_ref()
                .is_some_and(|candidate| {
                    candidate.declaration_start_byte == path.declaration_start_byte
                        && candidate.segments == path.segments
                })
        })
        .peekable();
    counterparts.peek().is_none()
        || counterparts.any(|candidate| candidate.owner.visible_at(module, byte))
}

/// A conservative whole-file proof, shared by the reference and crate roots.
/// Operand fragments live only for this proof; no new cross-request state.
///
/// `glob_site` is the byte of the query site when `file` is the query's own
/// file. Only a glob import visible there (`RustImportOwner::visible_at`: its
/// own module or an enclosing block, never a parent, child or sibling module
/// or another function's body) can bind the path head, so only those globs
/// are asked about. `None` is for a crate root other than the query's file:
/// its module is not the query's module, and the proof below refuses every
/// macro invocation but four standard ones, so no `include!` can place the
/// query's file inside it.
fn primitive_shadow_surface_is_closed(
    rust: &RustAnalyzer,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    tree: &tree_sitter::Tree,
    source: &str,
    spelling: &str,
    glob_site: Option<usize>,
    cancellation: &CancellationToken,
) -> Result<(), PrimitiveUniverseRefusal> {
    use brokk_bifrost_analysis::analyzer::{QueryScope, i_analyzer::AnalyzerQueryScope};
    use brokk_bifrost_rust::declarations::rust_node_text;
    use brokk_bifrost_rust::macro_matcher::{
        ExportedMacroDefinitions, StandardMacroIdentity, parse_macro_operands,
        standard_macro_identity,
    };
    use brokk_bifrost_rust::owner_proof::RustOwnerProof;
    let root = tree.root_node();
    let scope = AnalyzerQueryScope::new(rust);
    let keep_going = || !cancellation.is_cancelled();
    let proof = RustOwnerProof::new_while(rust, scope.token(), &keep_going, true)
        .map_err(|_| PrimitiveUniverseRefusal::Routes)?;
    let exported = ExportedMacroDefinitions::from_root(root, source);
    let file_imports = brokk_bifrost_rust::imports::rust_import_projection(root, source, "");
    let mut fragments: Vec<tree_sitter::Tree> = Vec::new();
    let mut fragment_ranges = Vec::new();
    let mut fragment_index = 0;
    loop {
        let selected_root = if fragment_index == 0 {
            root
        } else {
            let (start, end) = fragment_ranges[fragment_index - 1];
            fragments[fragment_index - 1]
                .root_node()
                .descendant_for_byte_range(start, end)
                .expect("validated macro operand retains its exact range")
        };
        if selected_root.has_error() {
            return Err(PrimitiveUniverseRefusal::Syntax);
        }
        // Includes operand-local imports, which selected_import_infos for the
        // original file cannot see inside a token tree.
        let imports =
            brokk_bifrost_rust::imports::rust_import_projection(selected_root, source, "");
        // Each tree measures its own module extents, as `rust_import_owner`
        // does for the imports it projects.
        let site_module = glob_site.map(|byte| {
            let mut tree_root = selected_root;
            while let Some(parent) = tree_root.parent() {
                tree_root = parent;
            }
            (
                byte,
                brokk_bifrost_rust::imports::rust_module_extent_at(tree_root, source, byte),
            )
        });
        for import in &imports {
            if import.import.binding_name().is_glob()
                && site_module.is_some_and(|(byte, module)| import.owner.visible_at(module, byte))
            {
                // A fragment without matching selected import coordinates has
                // no recoverable requester and the question refuses it.
                certify_glob_name_absence(
                    rust,
                    file,
                    &import.import.info,
                    brokk_bifrost_rust::graph_support::RustGlobNamespace::Type,
                    spelling,
                )?;
            }
            if import.import.binding_name().named().is_some_and(|name| {
                brokk_bifrost_rust::imports::rust_binding_name_matches(name, spelling)
            }) {
                return Err(PrimitiveUniverseRefusal::Imports);
            }
        }
        let mut next_fragments = Vec::new();
        let mut pending = vec![selected_root];
        while let Some(node) = pending.pop() {
            if cancellation.is_cancelled() {
                return Err(PrimitiveUniverseRefusal::Cancelled);
            }
            match node.kind() {
                "attribute_item" | "inner_attribute_item" => {
                    // These exact built-in names cannot introduce declarations.
                    // Derive, cfg_attr, qualified paths and unknown names stay open.
                    if ![
                        "allow",
                        "warn",
                        "deny",
                        "forbid",
                        "expect",
                        "doc",
                        "inline",
                        "cold",
                        "must_use",
                        "deprecated",
                        "repr",
                        "test",
                        "ignore",
                        "should_panic",
                        "non_exhaustive",
                        "track_caller",
                        "cfg",
                    ]
                    .iter()
                    .any(|name| {
                        brokk_bifrost_rust::syntax::attribute_item_has_path(node, source, name)
                    }) {
                        return Err(PrimitiveUniverseRefusal::ShadowSurface);
                    }
                }
                // Every leaf was checked through the structured projection above.
                "use_wildcard" => continue,
                "macro_definition" => return Err(PrimitiveUniverseRefusal::ShadowSurface),
                "macro_invocation" => {
                    // The shared resolver owns identity, including textual scope.
                    // A positive target in a partial route is insufficient here
                    // (#11527); this new negative proof requires closed routes.
                    // A cancelled route walk reports an incomplete route;
                    // keep the cancellation cause rather than a route gap.
                    if !proof.file_routes(file).is_complete() {
                        return Err(if cancellation.is_cancelled() {
                            PrimitiveUniverseRefusal::Cancelled
                        } else {
                            PrimitiveUniverseRefusal::Routes
                        });
                    }
                    let lexical_context = root
                        .descendant_for_byte_range(node.start_byte(), node.end_byte())
                        .ok_or(PrimitiveUniverseRefusal::Syntax)?;
                    let identity = standard_macro_identity(
                        rust,
                        scope.token(),
                        &keep_going,
                        file,
                        node,
                        source,
                        tree,
                        Some(&exported),
                        lexical_context,
                        &fragments,
                    );
                    if !proof.routes_are_complete() {
                        return Err(if cancellation.is_cancelled() {
                            PrimitiveUniverseRefusal::Cancelled
                        } else {
                            PrimitiveUniverseRefusal::Routes
                        });
                    }
                    match identity {
                        StandardMacroIdentity::Standard { member, .. }
                            if matches!(
                                member.as_str(),
                                "vec" | "println" | "format" | "assert"
                            ) =>
                        {
                            // An unresolved named import must not fall through
                            // to the prelude without an indexed external target.
                            if file_imports.iter().chain(&imports).any(|import| {
                                import.import.binding_name().named().is_some_and(|name| {
                                    brokk_bifrost_rust::imports::rust_binding_name_matches(
                                        name, &member,
                                    )
                                })
                            }) {
                                return Err(PrimitiveUniverseRefusal::MacroIdentity);
                            }
                        }
                        StandardMacroIdentity::Standard { .. }
                        | StandardMacroIdentity::NotStandard
                        | StandardMacroIdentity::LocallyBound
                        | StandardMacroIdentity::SourceDefinition { .. }
                        | StandardMacroIdentity::Shadowed
                        | StandardMacroIdentity::Unknown(_) => {
                            return Err(PrimitiveUniverseRefusal::MacroIdentity);
                        }
                    }
                    // A standard macro cannot introduce a caller-visible item,
                    // but an operand block can contain declarations. Parse each
                    // operand with the existing fragment grammar, then apply the
                    // same shadow checks to its AST. Never inspect opaque tokens
                    // as if they were already parsed declarations.
                    let operands = parse_macro_operands(node, source)
                        .ok_or(PrimitiveUniverseRefusal::MacroOperands)?;
                    next_fragments.extend(operands);
                    continue;
                }
                // Named type/module items, block-local items, generic parameters,
                // and value items that can bind a path head. Walking all descendants
                // also covers associated types and extern-block declarations.
                "struct_item"
                | "enum_item"
                | "union_item"
                | "trait_item"
                | "trait_alias"
                | "type_item"
                | "associated_type"
                | "mod_item"
                | "function_item"
                | "function_signature_item"
                | "const_item"
                | "static_item"
                | "type_parameter"
                | "const_parameter"
                | "extern_crate_declaration" => {
                    for field in ["name", "alias"] {
                        if node.child_by_field_name(field).is_some_and(|name| {
                            let value = rust_node_text(name, source);
                            brokk_bifrost_rust::imports::rust_binding_name_matches(value, spelling)
                        }) {
                            return Err(PrimitiveUniverseRefusal::ShadowSurface);
                        }
                    }
                }
                _ => {}
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        for operand in next_fragments {
            fragment_ranges.push((operand.binding.start_byte, operand.binding.end_byte));
            fragments.push(operand.tree);
        }
        if fragment_index == fragments.len() {
            break;
        }
        fragment_index += 1;
    }
    Ok(())
}

/// A live prepared tree must describe the selected blob whose imports we read.
/// A concurrent edit cannot supply the negative half of an older selection.
pub(crate) fn primitive_source_is_selected(
    rust: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
) -> bool {
    primitive_source_selection(rust, operation, file, source) == SourceSelection::Selected
}

/// [`primitive_source_is_selected`] with its three answers kept apart: a
/// mismatch is a content fact (the bytes differ from the selected blob), a
/// failed mount-table read is an operational one.
pub(crate) fn primitive_source_selection(
    rust: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
) -> SourceSelection {
    #[cfg(test)]
    if let Some(forced) = FORCED_SOURCE_SELECTION.with(std::cell::Cell::get) {
        return forced;
    }
    match operation
        .mount_table()
        .blob_oid_for_path("rust", &rel_path_string(file))
    {
        Ok(Some(oid)) if rust.inner.source_matches_blob_oid(file, source, oid) => {
            SourceSelection::Selected
        }
        Ok(_) => SourceSelection::Mismatch,
        // A resolution invalidated under the read is a snapshot fact.
        Err(error) if error.is_stale_resolution() => SourceSelection::Mismatch,
        Err(error) if error.is_cancelled() => SourceSelection::Cancelled,
        Err(error) => {
            rust.inner.record_store_error(error);
            SourceSelection::Unavailable
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only: the answer every source-selection check gives on this thread.
    pub(crate) static FORCED_SOURCE_SELECTION: std::cell::Cell<Option<SourceSelection>> =
        const { std::cell::Cell::new(None) };
}

/// Whether a source is the blob an operation selected for its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceSelection {
    Selected,
    /// The bytes differ from the selected blob: a snapshot fact.
    Mismatch,
    /// The operation could not be opened or read: an operational failure.
    Unavailable,
    /// The request was cancelled before the operation answered.
    Cancelled,
}

#[derive(Debug)]
enum PrimitiveUniverseRefusal {
    Syntax,
    Cancelled,
    ReadFrame,
    SelectedContent,
    Imports,
    ShadowSurface,
    ExternalGlobInventoryUnavailable,
    SelectedGlobRouteMissing,
    MacroIdentity,
    MacroOperands,
    Routes,
    Membership,
    RootSyntax,
    Targets,
    ConfigurationUnavailable(
        brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause,
    ),
    // Kept distinct from unavailable configuration: feature closure alone
    // does not constrain the conservative extern-prelude absence proof.
    #[allow(dead_code)]
    ConfigurationIncomplete,
    ExternPrelude,
}

use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::RustConfigurationTarget;
use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;

fn primitive_extern_configuration(
    rust: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    file: &brokk_bifrost_core::analyzer::ProjectFile,
    spelling: &str,
    cancellation: &CancellationToken,
) -> Result<(bool, bool), PrimitiveUniverseRefusal> {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::RustCfgAuthority;
    let targets = operation
        .rust_file_configuration_targets(file.rel_path(), cancellation)
        .map_err(|error| rust.inner.record_store_error(error))
        .map_err(|_| PrimitiveUniverseRefusal::Targets)?;
    // The caller separately decides whether route membership is complete.
    if targets.targets.is_empty() {
        return Err(PrimitiveUniverseRefusal::Targets);
    }
    let targets = targets.targets.into_iter().map(|target| {
        (target.cfg_authority == RustCfgAuthority::Configuration)
            .then_some(target)
            .ok_or(UnavailableCause::ChildUnavailable)
    });
    target_extern_configuration(rust, operation, targets, &[spelling])
        .map(|facts| (facts.extern_prelude_open, facts.matching_extern))
        .map_err(PrimitiveUniverseRefusal::ConfigurationUnavailable)
}

#[derive(Default)]
pub(super) struct TargetExternConfiguration {
    pub(super) extern_prelude_open: bool,
    pub(super) matching_extern: bool,
    /// Each unit with a reaching failure, or whose standard-root
    /// configuration gaps are unavailable (`None`) or not empty.
    pub(super) config_gaps: Vec<(
        super::configuration_kinds::RustUnitConfigurationKey,
        Option<super::configuration_kinds::ReachabilityFailure>,
        Option<Vec<brokk_bifrost_rust::cargo_config::RustStandardRootConfigGap>>,
    )>,
}

/// Read extern premises and names in target order, preserving the caller's
/// authority checks and stopping at the first unavailable configuration.
pub(super) fn target_extern_configuration(
    rust: &RustAnalyzer,
    operation: &dyn RustSelectedOperation<'_>,
    targets: impl Iterator<Item = Result<RustConfigurationTarget, UnavailableCause>>,
    spellings: &[&str],
) -> Result<TargetExternConfiguration, UnavailableCause> {
    use super::configuration_kinds::{RustUnitConfiguration, RustUnitConfigurationKey};
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    use brokk_bifrost_semantic::analyzer::semantic::derivation::Demanded;
    let host = rust.inner.derivations().expect("Rust owns derivations");
    let mut facts = TargetExternConfiguration::default();
    for target in targets {
        let target = target?;
        facts.extern_prelude_open |= target.extern_prelude_open;
        let key = RustUnitConfigurationKey {
            manifest_path: target.manifest_path,
            target_kind: target.target_kind,
            target_name: target.target_name,
        };
        let value = match host.demand_in_operation::<RustUnitConfiguration>(rust, operation, &key) {
            Demanded::Available { value, .. } => value,
            Demanded::Unavailable(cause) => {
                return Err(cause);
            }
        };
        // extern_names includes optional and target-specific dependencies
        // independently of feature activation. Unknown dependency feature
        // requests cannot enlarge this root-declared superset. The caller
        // separately checks route membership and source closure.
        // Authority is workspace-only: process RUSTFLAGS and
        // CARGO_ENCODED_RUSTFLAGS are intentionally unread, as documented in
        // bifrost-rust/src/cargo_config.rs:11-13.
        let gaps = &value.0.standard_root_config_gaps;
        if value.1.is_some() || gaps.as_ref().is_none_or(|gaps| !gaps.is_empty()) {
            facts.config_gaps.push((key, value.1.clone(), gaps.clone()));
        }
        facts.matching_extern |= value.0.extern_names.iter().any(|name| {
            spellings.iter().any(|spelling| {
                brokk_bifrost_rust::imports::rust_binding_name_matches(name, spelling)
            })
        });
    }
    Ok(facts)
}

/// Certify only a source-free universe projection with a closed shadow surface.
/// This walk deliberately checks the entire referencing file (including nested
/// blocks), a conservative superset of the module and its enclosing scopes.
fn primitive_universe_reason(
    query: &BoundedReceiverQuery<'_>,
    operation: &dyn RustSelectedOperation<'_>,
    cancellation: &CancellationToken,
) -> Result<DefinitionLookupReason, PrimitiveUniverseRefusal> {
    use brokk_bifrost_analysis::analyzer::QueryScope;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::record_definition_probe_reads;
    let tree = query.tree.ok_or(PrimitiveUniverseRefusal::Syntax)?;
    let root = tree.root_node();
    if cancellation.is_cancelled() {
        return Err(PrimitiveUniverseRefusal::Cancelled);
    }
    if root.has_error() {
        return Err(PrimitiveUniverseRefusal::Syntax);
    }
    let spelling = query
        .source
        .get(query.site.focus_start_byte..query.site.focus_end_byte)
        .ok_or(PrimitiveUniverseRefusal::Syntax)?;
    let rust = resolve_analyzer::<RustAnalyzer>(query.analyzer)
        .expect("Rust universe proof requires Rust");
    let _frame = rust
        .retained_operation_read_frame(operation)
        .map_err(|error| rust.inner.record_store_error(error))
        .map_err(|_| PrimitiveUniverseRefusal::ReadFrame)?;
    if !primitive_source_is_selected(rust, operation, query.file, query.source) {
        return Err(PrimitiveUniverseRefusal::SelectedContent);
    }
    // This lookup's own frame records the file, even on an import memo hit.
    let imports = super::std_types::selected_import_infos(
        query.analyzer,
        operation,
        query.file,
        cancellation,
    )
    .ok_or(PrimitiveUniverseRefusal::Imports)?;
    record_definition_probe_reads(query.analyzer, Language::Rust, query.site, query.source);
    let site = query.site.focus_start_byte;
    let site_module = brokk_bifrost_rust::imports::rust_module_extent_at(root, query.source, site);
    let projected = brokk_bifrost_rust::imports::rust_import_projection(root, query.source, "");
    for import in imports.iter().filter(|import| import.is_wildcard) {
        if !primitive_glob_is_visible(&projected, site_module, site, import) {
            continue;
        }
        certify_glob_name_absence(
            rust,
            query.file,
            import,
            brokk_bifrost_rust::graph_support::RustGlobNamespace::Type,
            spelling,
        )?;
    }
    if imports.iter().any(|import| {
        !import.is_wildcard
            && import.local_name().is_some_and(|name| {
                brokk_bifrost_rust::imports::rust_binding_name_matches(name, spelling)
            })
    }) {
        return Err(PrimitiveUniverseRefusal::Imports);
    }
    primitive_shadow_surface_is_closed(
        rust,
        query.file,
        tree,
        query.source,
        spelling,
        Some(site),
        cancellation,
    )?;
    let routes = rust
        .file_routes(query.file, Some(&|| !cancellation.is_cancelled()))
        .map_err(|_| PrimitiveUniverseRefusal::Routes)?;
    match routes.has_available_declared_dependency(query.file, spelling) {
        Some(false) => {}
        Some(true) => return Err(PrimitiveUniverseRefusal::Membership),
        None => {
            if primitive_extern_configuration(rust, operation, query.file, spelling, cancellation)
                .is_ok_and(|(extern_prelude_open, _)| extern_prelude_open)
            {
                return Err(PrimitiveUniverseRefusal::ExternPrelude);
            }
            return Err(PrimitiveUniverseRefusal::Membership);
        }
    }
    let roots = routes.target_roots(query.file);
    // A detached file has no Cargo authority for the negative extern lookup.
    if roots.is_empty() {
        return Err(PrimitiveUniverseRefusal::Membership);
    }
    for root in &roots {
        // A root macro can add an extern alias visible in every child module.
        // The same own-frame File read must close that frontier as well.
        let scope =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(query.analyzer);
        // Only syntax is needed; indexed preparation also hydrates FileState.
        let prepared = rust
            .inner
            .prepared_syntax_limited(scope.token(), root, usize::MAX)
            .map_err(|stop| match stop {
                brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedStop::Exceeded(_)
                | brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedStop::Stopped(_) => PrimitiveUniverseRefusal::RootSyntax,
            })?
            .ok_or(PrimitiveUniverseRefusal::RootSyntax)?
            .1;
        if !primitive_source_is_selected(rust, operation, root, prepared.source()) {
            return Err(PrimitiveUniverseRefusal::SelectedContent);
        }
        primitive_shadow_surface_is_closed(
            rust,
            root,
            prepared.tree(),
            prepared.source(),
            spelling,
            (root == query.file).then_some(site),
            cancellation,
        )?;
        let imports =
            super::std_types::selected_import_infos(query.analyzer, operation, root, cancellation)
                .ok_or(PrimitiveUniverseRefusal::Imports)?;
        if imports.iter().any(|import| {
            import.local_name().is_some_and(|name| {
                brokk_bifrost_rust::imports::rust_binding_name_matches(name, spelling)
            })
        }) {
            return Err(PrimitiveUniverseRefusal::Imports);
        }
    }
    // Membership was certified by file_routes in this operation's read frame.
    let (extern_prelude_open, matching_extern) =
        primitive_extern_configuration(rust, operation, query.file, spelling, cancellation)?;
    if extern_prelude_open || matching_extern {
        return Err(PrimitiveUniverseRefusal::ExternPrelude);
    }
    Ok(DefinitionLookupReason::UnprojectedDefinition {
        target_files: Vec::new(),
    })
}

enum ExternalCalleeLookupFailure {
    Cancelled,
    StoreError(String),
    ProofIncomplete {
        reason: &'static str,
        cause: Option<brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause>,
    },
}

/// The selected batch owns this cache, so the prover cannot cross a snapshot.
/// Its source acquisition receipt is replayed on reuse, just as the prover's
/// file-level module-chain memo replays its own receipt.
struct BatchVariantProver<'a> {
    query: BoundedReceiverQuery<'a>,
    cached: std::cell::OnceCell<(
        crate::analyzer::rust::std_types::SelectedRustStdVariantProver<'a>,
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    )>,
}

impl<'a> BatchVariantProver<'a> {
    fn new(query: BoundedReceiverQuery<'a>) -> Self {
        Self {
            query,
            cached: std::cell::OnceCell::new(),
        }
    }

    fn variant(
        &self,
        member: tree_sitter::Node<'_>,
        outcome: &DefinitionLookupOutcome,
        operation: &mut dyn RustSelectedOperation<'_>,
        cancellation: &CancellationToken,
    ) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant> {
        use crate::analyzer::rust::std_types::SelectedRustStdVariantProver;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        if let Some((prover, receipt)) = self.cached.get() {
            receipt.replay(self.query.analyzer);
            return prover.variant_for_selected(
                operation,
                cancellation,
                member.byte_range(),
                outcome,
            );
        }
        let (prover, receipt) = QueryReadReceipt::capture(self.query.analyzer, || {
            SelectedRustStdVariantProver::new(
                self.query.analyzer,
                self.query.file,
                self.query.source,
                operation,
                cancellation,
            )
        });
        let prover = prover?;
        if receipt.reusable_closed_component() {
            assert!(self.cached.set((prover, receipt)).is_ok());
            self.cached
                .get()
                .expect("prover just stored")
                .0
                .variant_for_selected(operation, cancellation, member.byte_range(), outcome)
        } else {
            prover.variant_for_selected(operation, cancellation, member.byte_range(), outcome)
        }
    }
}

fn selected_std_variant_proved(
    query: &BoundedReceiverQuery<'_>,
    member: tree_sitter::Node<'_>,
    outcome: &DefinitionLookupOutcome,
    cancellation: &CancellationToken,
    prover: &BatchVariantProver<'_>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> Result<bool, ExternalCalleeLookupFailure> {
    use crate::analyzer::rust::std_types::{RustProofAttempt, completed_proof};
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    match completed_proof(query.analyzer, Some(cancellation), || {
        prover.variant(member, outcome, operation, cancellation)
    }) {
        RustProofAttempt::Complete(value) => Ok(value.is_some()),
        RustProofAttempt::Incomplete {
            cause: Some(DerivationExecutionCause::Cancelled),
            ..
        } => Err(ExternalCalleeLookupFailure::Cancelled),
        RustProofAttempt::Incomplete { reason, cause, .. } => {
            Err(ExternalCalleeLookupFailure::ProofIncomplete { reason, cause })
        }
    }
}

fn rust_unmodeled_external_callee_identity(
    query: &BoundedReceiverQuery<'_>,
    tree: &tree_sitter::Tree,
    outcome: &DefinitionLookupOutcome,
    boundary_import_witnesses: &[(Vec<String>, String)],
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: &CancellationToken,
    prover: &BatchVariantProver<'_>,
) -> Result<
    Option<brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity>,
    ExternalCalleeLookupFailure,
>{
    let site = query.site;
    if outcome.status != DefinitionLookupStatus::UnresolvableImportBoundary
        || !outcome.definitions.is_empty()
        || outcome.lexical_definition.is_some()
        || !outcome.modeled_definitions.is_empty()
    {
        return Ok(None);
    }
    let Some(callee) = crate::analyzer::rust::external_calls::call_path_for_site(tree, site) else {
        return Ok(None);
    };
    let Some(segments) = brokk_bifrost_rust::graph_support::rust_path_segments(callee) else {
        return Ok(None);
    };
    let Some((member_node, owner_nodes)) = segments.split_last() else {
        return Ok(None);
    };
    let base = if callee.kind() == "generic_function" {
        callee.child_by_field_name("function").unwrap_or(callee)
    } else {
        callee
    };
    let focused = (member_node.start_byte() <= site.focus_start_byte
        && site.focus_end_byte <= member_node.end_byte())
        || (base.start_byte() == site.focus_start_byte && site.focus_end_byte == base.end_byte())
        || (callee.start_byte() == site.focus_start_byte
            && site.focus_end_byte == callee.end_byte());
    if !focused {
        return Ok(None);
    }
    let text = |node: tree_sitter::Node<'_>| {
        brokk_bifrost_rust::declarations::rust_node_text(node, query.source)
    };
    let admit_identity = |identity: brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity| {
        (!rust_external_identity_covered_by_active_model(
            query.analyzer,
            identity.owner_fqn(),
            identity.member(),
        ))
        .then_some(identity)
    };
    if owner_nodes.is_empty() {
        if let [(owner_segments, imported_name)] = boundary_import_witnesses
            && !matches!(
                owner_segments.first().map(String::as_str),
                Some("crate" | "self" | "super")
            )
        {
            return Ok(admit_identity(
                brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity::new(
                    Language::Rust,
                    owner_segments.join("."),
                    imported_name.clone(),
                ),
            ));
        }
        let Some((crate_name, name)) =
            crate::analyzer::rust::std_types::prelude_item_identity_of(outcome, "value")
        else {
            return Ok(None);
        };
        if text(*member_node) != name {
            return Ok(None);
        }
        let is_constructor =
            brokk_bifrost_rust::prelude::rust_std_constructor_fact(&name).is_some();
        let Some(owner) = brokk_bifrost_rust::prelude::rust_prelude_value_owner(&crate_name, &name)
        else {
            return Ok(None);
        };
        let Some(identity) = admit_identity(
            brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity::new(
                Language::Rust, owner, name,
            ),
        ) else { return Ok(None); };
        if is_constructor
            && !selected_std_variant_proved(
                query,
                *member_node,
                outcome,
                cancellation,
                prover,
                operation,
            )?
        {
            return Ok(None);
        }
        return Ok(Some(identity));
    }
    let head_node = owner_nodes[0];
    let head_text = text(head_node);
    let member_text = text(*member_node);
    let type_identity = crate::analyzer::rust::std_types::prelude_item_identity_of(outcome, "type");
    let has_type_identity = type_identity.is_some();
    if !brokk_bifrost_rust::graph_support::rust_path_is_leading_absolute(head_node)
        && let Some((crate_name, name)) = type_identity
        && head_text == name
        && let Some(mut owners) =
            brokk_bifrost_rust::prelude::rust_prelude_type_path(&crate_name, &name)
    {
        owners.extend(owner_nodes[1..].iter().map(|node| text(*node).to_owned()));
        let Some(identity) = admit_identity(
            brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity::new(
                Language::Rust, owners.join("."), member_text,
            ),
        ) else { return Ok(None); };
        if brokk_bifrost_rust::prelude::rust_std_constructor_fact(member_text).is_some()
            && !selected_std_variant_proved(
                query,
                *member_node,
                outcome,
                cancellation,
                prover,
                operation,
            )?
        {
            return Ok(None);
        }
        return Ok(Some(identity));
    }
    if matches!(head_text, "crate" | "self" | "super" | "Self") || has_type_identity {
        return Ok(None);
    }
    if cancellation.is_cancelled() {
        return Err(ExternalCalleeLookupFailure::Cancelled);
    }
    let absolute_root = operation
        .rust_absolute_root(
            query.file,
            head_text,
            ResolutionNamespace::Type,
            cancellation,
        )
        .map_err(|error| {
            if cancellation.is_cancelled() {
                ExternalCalleeLookupFailure::Cancelled
            } else {
                ExternalCalleeLookupFailure::StoreError(error.to_string())
            }
        })?;
    let mut crate_segments = match absolute_root {
        brokk_bifrost_analysis::analyzer::store::resolution_operation::RustAbsoluteRoot::External(
            crate_segments,
        ) => crate_segments,
        brokk_bifrost_analysis::analyzer::store::resolution_operation::RustAbsoluteRoot::Unavailable {
            deterministic: false,
            ..
        } if cancellation.is_cancelled() => {
            return Err(ExternalCalleeLookupFailure::Cancelled);
        }
        _ => return Ok(None),
    };
    if !brokk_bifrost_rust::graph_support::rust_path_is_leading_absolute(head_node) {
        if !boundary_import_witnesses.is_empty()
            || outcome.diagnostics.iter().any(|diagnostic| {
                diagnostic.claim.as_ref().is_some_and(|claim| {
                    claim.kind
                        == brokk_bifrost_analysis::analyzer::usages::get_definition::UnindexedClaimKind::ExternalBoundary
                })
            })
        {
            return Ok(None);
        }
        if rust_enclosing_scopes_declare_type_name(head_node, head_text, query.source) {
            return Ok(None);
        }
        if cancellation.is_cancelled() {
            return Err(ExternalCalleeLookupFailure::Cancelled);
        }
        let Some((_, imports)) = operation
            .selected_rust_import_infos(query.file, None, cancellation)
            .map_err(|error| {
                if cancellation.is_cancelled() {
                    ExternalCalleeLookupFailure::Cancelled
                } else {
                    ExternalCalleeLookupFailure::StoreError(error.to_string())
                }
            })?
        else {
            if cancellation.is_cancelled() {
                return Err(ExternalCalleeLookupFailure::Cancelled);
            }
            return Ok(None);
        };
        if imports.iter().any(|import| {
            !import.is_wildcard
                && import.local_name() == Some(head_text)
                && import.path.as_ref().is_none_or(|path| {
                    crate::analyzer::rust::rust_import_binder_visible_at_byte(
                        path,
                        head_node.start_byte(),
                        tree,
                    )
                })
        }) {
            return Ok(None);
        }
        if !crate::analyzer::rust::external_calls::selected_relative_extern_root_survives_globs(
            query.analyzer,
            operation,
            query.file,
            tree,
            query.source,
            head_node,
            head_text,
        ) {
            if cancellation.is_cancelled() {
                return Err(ExternalCalleeLookupFailure::Cancelled);
            }
            return Ok(None);
        }
    }
    crate_segments.extend(owner_nodes[1..].iter().map(|node| text(*node).to_owned()));
    let identity = brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity::new(
        Language::Rust,
        crate_segments.join("."),
        member_text,
    );
    Ok(admit_identity(identity))
}

fn rust_external_identity_covered_by_active_model(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    owner: &str,
    member: &str,
) -> bool {
    let mut candidates = vec![owner.to_owned()];
    if let Some(rest) = owner.strip_prefix("std.") {
        candidates.push(format!("core.{rest}"));
        candidates.push(format!("alloc.{rest}"));
    } else if let Some(rest) = owner.strip_prefix("core.") {
        candidates.push(format!("std.{rest}"));
        candidates.push(format!("alloc.{rest}"));
    } else if let Some(rest) = owner.strip_prefix("alloc.") {
        candidates.push(format!("std.{rest}"));
        candidates.push(format!("core.{rest}"));
    }
    if let Some(active) = analyzer.active_semantic_models() {
        for candidate in &candidates {
            if matches!(
                active.has_receiverless_procedure_summary_member("rust", candidate, member),
                brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence::Present
                    | brokk_bifrost_analysis::analyzer::store::active_models::FamilyPresence::Open(
                        _
                    )
            ) || active.gapped_member_surface(candidate, member).is_some()
            {
                return true;
            }
        }
    }
    if let Some(overlay) = analyzer.semantic_model_overlay_read().published() {
        for candidate in &candidates {
            let member_fqn = format!("{candidate}.{member}");
            for name in [candidate.as_str(), member_fqn.as_str()] {
                let matched = overlay.symbols_named_for(name, "rust");
                if matches!(
                    matched.disposition,
                    brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition::Open(_)
                ) || matched.records.iter().any(|symbol| {
                    symbol.language == "rust"
                        && (symbol.qualified_name == *candidate
                            || symbol.qualified_name == member_fqn)
                }) {
                    return true;
                }
            }
        }
    }
    false
}

fn rust_enclosing_scopes_declare_type_name(
    head_node: tree_sitter::Node<'_>,
    name: &str,
    source: &str,
) -> bool {
    let mut current = head_node.parent();
    while let Some(scope) = current {
        if matches!(scope.kind(), "source_file" | "declaration_list" | "block") {
            let mut cursor = scope.walk();
            for child in scope.named_children(&mut cursor) {
                let type_declaration = matches!(
                    child.kind(),
                    "enum_item"
                        | "mod_item"
                        | "struct_item"
                        | "trait_item"
                        | "type_item"
                        | "union_item"
                );
                if type_declaration
                    && child
                        .child_by_field_name("name")
                        .is_some_and(|declaration_name| {
                            brokk_bifrost_rust::declarations::rust_node_text(
                                declaration_name,
                                source,
                            ) == name
                        })
                {
                    return true;
                }
            }
        }
        if let Some(type_parameters) = scope.child_by_field_name("type_parameters") {
            let mut cursor = type_parameters.walk();
            for param in type_parameters.named_children(&mut cursor) {
                let param_name = match param.kind() {
                    "type_identifier" => Some(param),
                    "type_parameter" => param.child_by_field_name("name"),
                    "constrained_type_parameter" => param.child_by_field_name("left"),
                    "optional_type_parameter" => param.child_by_field_name("name"),
                    _ => None,
                };
                if param_name.is_some_and(|ident| {
                    brokk_bifrost_rust::declarations::rust_node_text(ident, source) == name
                }) {
                    return true;
                }
            }
        }
        if scope.kind() == "mod_item" {
            break;
        }
        current = scope.parent();
    }
    false
}

// The two implementations are private and statically dispatched. The
// definition-only specialization has no call-evidence capability or edge.
trait DefinitionProjection {
    fn adapt(
        &mut self,
        query: &BoundedReceiverQuery<'_>,
        value: SelectedRustCallerReferenceOutcome,
        cancellation: &CancellationToken,
        operation: &mut dyn RustSelectedOperation<'_>,
    ) -> DefinitionLookupOutcome;
}

#[derive(Default)]
struct DefinitionOnly {
    /// As in [`RustSelectionFacts::unproven_method_site`].
    unproven_method_site: bool,
}
struct WithCallEvidence<'a, 'b, 'query>(
    &'a mut CallEvidence,
    &'a mut RustSelectionFacts,
    &'b BatchVariantProver<'query>,
);

#[cfg(test)]
thread_local! {
    static CANCEL_DURING_DEFINITION_ADAPTATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CANCEL_DURING_EXTERNAL_CALLEE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CANCEL_SELECTED_EXTERNAL_PROOF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Preserve whether this was a native answer as well as the selected-site
// metadata, which is consumed by adaptation before the final outcome is known.
fn definition_trace_site(
    value: &SelectedRustCallerReferenceOutcome,
) -> Option<Option<brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata>> {
    let SelectedRustCallerReferenceOutcome::Operation(SelectedResolutionOperationOutcome::Native(
        SelectedResolutionLocated::Found(answers),
    )) = value
    else {
        return None;
    };
    Some(
        answers
            .first()
            .and_then(|answer| answer.resolution.site_metadata())
            .filter(|site| {
                answers.iter().all(|answer| {
                    answer.resolution.site_metadata().is_some_and(|other| {
                        other.namespace() == site.namespace()
                            && other.unqualified() == site.unqualified()
                    })
                })
            }),
    )
}

fn record_final_definition_trace(
    query: &BoundedReceiverQuery<'_>,
    outcome: &DefinitionLookupOutcome,
    trace_site: Option<
        Option<brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata>,
    >,
) {
    let Some(selected_site) = trace_site else {
        return;
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace;
    trace::record_selected_units(outcome);
    if outcome.status == DefinitionLookupStatus::Resolved {
        trace::record_selected_lexical(outcome);
    }
    if !outcome.modeled_definitions.is_empty() {
        trace::record_selected_modeled(outcome);
    }
    record_selected_external_boundary(query, outcome, selected_site);
}

impl DefinitionProjection for DefinitionOnly {
    fn adapt(
        &mut self,
        query: &BoundedReceiverQuery<'_>,
        value: SelectedRustCallerReferenceOutcome,
        cancellation: &CancellationToken,
        operation: &mut dyn RustSelectedOperation<'_>,
    ) -> DefinitionLookupOutcome {
        // A completed unique source declaration, indexed or block-local, is
        // already selected without call evidence. Refuse other resolved
        // callables, while retaining ambiguity, incompleteness, and
        // operational outcomes as reported.
        let callable = matches!(
            &value,
            SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answers)),
            ) if answers.iter().any(|answer| answer.resolution.site_metadata().is_some_and(|site| matches!(
                site.site_kind(), ResolutionSiteKind::MemberReference | ResolutionSiteKind::CallableReference
            )))
        );
        self.unproven_method_site = matches!(
            &value,
            SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(answers)),
            ) if answers.iter().any(unproven_method_site)
        );
        let trace_site = definition_trace_site(&value);
        let mut outcome = adapt_definition_step(query, value, cancellation, operation);
        let source_declarations =
            outcome.definitions.len() + usize::from(outcome.lexical_definition.is_some());
        let source_only = source_declarations == 1 && outcome.modeled_definitions.is_empty();
        if callable && outcome.status == DefinitionLookupStatus::Resolved && !source_only {
            outcome = unavailable_definition(
                StopCause::Provider,
                query.site,
                "call_evidence_required",
                "the selected reference requires call evidence",
            )
            .into_complete_value();
        }
        record_final_definition_trace(query, &outcome, trace_site);
        outcome
    }
}

pub(crate) fn prove_selected_external_import(
    query: &BoundedReceiverQuery<'_>,
    groups: &[Vec<brokk_bifrost_resolution::operation::rust::SelectedRustBoundaryImport>],
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: &CancellationToken,
    evaluated: &[(
        brokk_bifrost_core::analyzer::ProjectFile,
        brokk_bifrost_core::analyzer::structural::facts::Span,
    )],
) -> Option<crate::analyzer::usages::get_definition::rust::RustExactProof> {
    use brokk_bifrost_analysis::analyzer::QueryScope;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    let tree = query.tree?;
    let callee = crate::analyzer::rust::external_calls::call_path_for_site(tree, query.site)?;
    let segments = brokk_bifrost_rust::graph_support::rust_path_segments(callee)?;
    let arity =
        crate::analyzer::rust::external_calls::rust_call_written_arity(tree, callee.start_byte())?;
    let scope = AnalyzerQueryScope::new(query.analyzer);
    let rust = resolve_analyzer::<RustAnalyzer>(query.analyzer)?;
    let factory = RustDefinitionOperationFactory::new(query.analyzer, cancellation)?;
    let _frame = factory.operation_read_frame(operation).ok()?;
    let mut selected = None;
    let mut selected_suffix: Option<Vec<String>> = None;
    for group in groups {
        if group.is_empty() {
            return None;
        }
        for terminal in group {
            let suffix = if segments.len() == 1 {
                Vec::new()
            } else {
                let hits = segments
                    .iter()
                    .enumerate()
                    .filter(|(_, node)| {
                        let name =
                            brokk_bifrost_rust::declarations::rust_node_text(**node, query.source);
                        brokk_bifrost_rust::imports::rust_binding_name_matches(
                            &terminal.bound_name,
                            name,
                        )
                    })
                    .map(|(i, _)| i)
                    .collect::<Vec<_>>();
                let [index] = hits.as_slice() else {
                    return None;
                };
                segments[index + 1..]
                    .iter()
                    .map(|node| {
                        brokk_bifrost_rust::declarations::rust_node_text(*node, query.source)
                            .to_owned()
                    })
                    .collect()
            };
            if selected_suffix
                .as_ref()
                .is_some_and(|prior| *prior != suffix)
            {
                return None;
            }
            selected_suffix = Some(suffix.clone());
            let file = query.file.with_rel_path(&terminal.relative_path);
            if evaluated.iter().any(|(evaluated_file, span)| {
                *evaluated_file == file
                    && span.start_byte == terminal.binder_start
                    && span.end_byte == terminal.binder_end
            }) {
                return None;
            }
            let prepared = rust.prepared_syntax(scope.token(), &file)?;
            if !rust
                .inner
                .source_matches_selected_native_content(&file, prepared.source())
            {
                return None;
            }
            let imports = crate::analyzer::rust::std_types::selected_import_infos(
                query.analyzer,
                operation,
                &file,
                cancellation,
            )?;
            let matched = imports
                .iter()
                .filter(|import| {
                    import.binder_span.is_some_and(|span| {
                        span.start_byte == terminal.binder_start
                            && span.end_byte == terminal.binder_end
                    })
                })
                .collect::<Vec<_>>();
            let [import] = matched.as_slice() else {
                return None;
            };
            let path = import.path.as_ref()?;
            let (owner, member) = if suffix.is_empty() {
                let (member, owner) = path.segments.split_last()?;
                (owner.to_vec(), member.clone())
            } else {
                let (member, middle) = suffix.split_last()?;
                (
                    path.segments
                        .iter()
                        .cloned()
                        .chain(middle.iter().cloned())
                        .collect(),
                    member.clone(),
                )
            };
            let proof = crate::analyzer::rust::external_calls::rust_import_binder_external_callee(
                query.analyzer,
                scope.token(),
                &file,
                prepared.source(),
                prepared.tree(),
                arity,
                import,
                &imports,
                &member,
                &owner,
                &factory,
                operation,
                Some(cancellation),
            )?;
            if selected.as_ref().is_some_and(|prior| *prior != proof) {
                return None;
            }
            selected = Some(proof);
        }
    }
    #[cfg(test)]
    if selected.is_some() {
        CANCEL_SELECTED_EXTERNAL_PROOF.with(|cancel| {
            if cancel.replace(false) {
                cancellation.cancel();
            }
        });
    }
    selected
}

impl DefinitionProjection for WithCallEvidence<'_, '_, '_> {
    fn adapt(
        &mut self,
        query: &BoundedReceiverQuery<'_>,
        value: SelectedRustCallerReferenceOutcome,
        cancellation: &CancellationToken,
        operation: &mut dyn RustSelectedOperation<'_>,
    ) -> DefinitionLookupOutcome {
        let call_input = match &value {
            SelectedRustCallerReferenceOutcome::Operation(
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                    answer,
                )),
            ) => {
                *self.0 = selected_member_call_evidence(query, answer);
                self.1.unproven_method_site = answer.iter().any(unproven_method_site);
                let coordinates = answer
                    .iter()
                    .flat_map(|answer| answer.boundary_import_coordinates.iter().cloned())
                    .collect::<Vec<_>>();
                let all_coordinates = !answer.is_empty()
                    && answer
                        .iter()
                        .all(|answer| !answer.boundary_import_coordinates.is_empty());
                let mut witnesses = answer
                    .iter()
                    .flat_map(|answer| answer.boundary_import_witnesses.iter().cloned())
                    .collect::<Vec<_>>();
                witnesses.sort_unstable();
                witnesses.dedup();
                Some((witnesses, all_coordinates.then_some(coordinates)))
            }
            _ => None,
        };
        let trace_site = definition_trace_site(&value);
        let mut outcome = adapt_definition_step(query, value, cancellation, operation);
        if let Some((boundary_import_witnesses, coordinates)) = call_input {
            let boundary_only = outcome.status
                == DefinitionLookupStatus::UnresolvableImportBoundary
                && outcome.definitions.is_empty()
                && outcome.lexical_definition.is_none()
                && matches!(outcome.incomplete_evidence.as_ref().map(|e| &e.completion), Some(ResolutionCompletion::Incomplete(reasons)) if !reasons.is_empty() && reasons.iter().all(|reason| matches!(classify_rust_incomplete_reason(reason, &[]), RustIncompleteReasonClass::ExternalBoundary(_))));
            if boundary_only {
                self.1.boundary_coordinates = coordinates;
            }
            apply_call_evidence(
                query,
                &mut outcome,
                self,
                &boundary_import_witnesses,
                operation,
                cancellation,
            );
        }
        record_final_definition_trace(query, &outcome, trace_site);
        outcome
    }
}

fn apply_call_evidence(
    query: &BoundedReceiverQuery<'_>,
    outcome: &mut DefinitionLookupOutcome,
    mode: &mut WithCallEvidence<'_, '_, '_>,
    boundary_import_witnesses: &[(Vec<String>, String)],
    operation: &mut dyn RustSelectedOperation<'_>,
    cancellation: &CancellationToken,
) {
    let evidence = &mut *mode.0;
    let site = query.site;
    if evidence.external_callee_identity.is_none()
        && let Some(tree) = query.tree
    {
        #[cfg(test)]
        CANCEL_DURING_EXTERNAL_CALLEE.with(|cancel| {
            if outcome.status == DefinitionLookupStatus::UnresolvableImportBoundary
                && cancel.replace(false)
            {
                cancellation.cancel();
            }
        });
        match rust_unmodeled_external_callee_identity(
            query,
            tree,
            outcome,
            boundary_import_witnesses,
            operation,
            cancellation,
            mode.2,
        ) {
            Ok(identity) => evidence.external_callee_identity = identity,
            Err(ExternalCalleeLookupFailure::Cancelled) => {
                *outcome = complete_definition(
                                site,
                                DefinitionLookupStatus::Cancelled,
                                "native_cancelled",
                                "selected Rust external callee lookup was cancelled",
                            )
                            .with_reason(DefinitionLookupReason::Execution(
                                brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Cancelled,
                            ))
                            .into_complete_value();
            }
            Err(ExternalCalleeLookupFailure::ProofIncomplete { reason, cause }) => {
                let incomplete = complete_definition(
                    site,
                    DefinitionLookupStatus::Incomplete,
                    "rust_variant_proof_incomplete",
                    format!("Rust standard variant proof was incomplete: {reason}"),
                )
                .with_selection_reason("rust_variant_proof_incomplete");
                *outcome = if let Some(cause) = cause {
                    incomplete
                        .with_reason(DefinitionLookupReason::Execution(cause))
                        .into_complete_value()
                } else {
                    incomplete.into_complete_value()
                };
            }
            Err(ExternalCalleeLookupFailure::StoreError(error)) => {
                *outcome = unavailable_definition(StopCause::Provider,
                                site,

                                "native_store_error",
                                format!("selected Rust external callee lookup failed: {error}"),
                            )
                            .with_reason(DefinitionLookupReason::Execution(
                                brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider,
                            ))
                            .into_complete_value();
            }
        }
    }
}

use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

/// The named reason of a boundary whose exact built-in derive the resolver
/// proved from the receiver type. No same-named method can contradict it.
const DERIVED_MEMBER_REASON: &str = "rust_builtin_derive_member";

/// Whether an external claim for this answer would rest on the method name
/// alone, so [`external_method_refusal`] must decide it.
pub(crate) fn unproven_method_site<T>(answer: &SelectedRustReferenceAnswer<T>) -> bool {
    // `named_reasons` holds the same fact but stays empty in a call scan.
    let derived = matches!(
        answer.resolution.call_target_completion(),
        ResolutionCompletion::Incomplete(reasons) if reasons.len() == 1
    ) && matches!(
        answer.call_target_reasons.as_slice(),
        [reason] if reason.named.as_ref().is_some_and(|(kind, _)| *kind == DERIVED_MEMBER_REASON)
    );
    !derived
        && answer
            .resolution
            .site_metadata()
            .is_some_and(|site| rust_method_site(&site))
}

/// Whether a selected reference site is the member name of a method call.
fn rust_method_site(
    site: &brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata,
) -> bool {
    site.site_kind() == ResolutionSiteKind::MemberReference
        && site.namespace() == ResolutionNamespace::Callable
}

/// Why a method call may not claim an external target.
///
/// A method call can reach a workspace body that no receiver evidence names. An
/// unindexed function can return a workspace type, an external wrapper can
/// dereference to one, and a workspace trait can be implemented for an external
/// type. Every authored body reached this way has the member's name, so the
/// external claim stands only while the workspace declares no such method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExternalMethodRefusal {
    WorkspaceMethod,
    /// The name lookup itself did not finish, so absence is not proven.
    LookupIncomplete,
}

impl ExternalMethodRefusal {
    pub(crate) fn definition_reason(self) -> DefinitionLookupReason {
        match self {
            Self::WorkspaceMethod => DefinitionLookupReason::WorkspaceMethodRival,
            Self::LookupIncomplete => DefinitionLookupReason::Execution(
                brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider,
            ),
        }
    }

    /// The same stop for a consumer that reports read causes.
    pub(crate) fn read_cause(self) -> crate::analyzer::QueryReadIncomplete {
        DefinitionLookupEvidence {
            completion: ResolutionCompletion::Complete,
            reasons: vec![self.definition_reason()],
            snapshot_stops: Vec::new(),
            frozen_reasons: Vec::new(),
        }
        .incomplete_reads()
        .next()
        .expect("a refusal has exactly one read cause")
    }
}

pub(crate) struct RetainedWorkspaceMethodPresence {
    declared: bool,
    /// What the search cost. A reuse charges it again, so reported work does
    /// not depend on which call of the request came first.
    scope_steps: usize,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}

impl brokk_bifrost_core::domain_memo::ReplayEntry for RetainedWorkspaceMethodPresence {}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RetainedWorkspaceMethodPresence {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<(bool, usize)>().saturating_add(self.receipt.retained_bytes())
    }
}

brokk_bifrost_core::domain_memo_set! {
    /// Whether the workspace declares a method of one name. Common names repeat
    /// across a file, and each miss reads every declaration of the name.
    pub(crate) struct WorkspaceMethodRequestMemo {
        by_name: brokk_bifrost_core::domain_memo::ReplayingRegion<
            String,
            RetainedWorkspaceMethodPresence,
        >,
    }
}

/// Decide whether the method call focused at `focus` may claim an external
/// target. `None` admits the claim. A stopped `session` never admits it, and
/// the caller reports the stop.
pub(crate) fn external_method_refusal(
    rust: &RustAnalyzer,
    source: &str,
    focus: std::ops::Range<usize>,
    session: &ResolutionSession,
) -> Option<ExternalMethodRefusal> {
    if !session.scope_step() {
        return Some(ExternalMethodRefusal::LookupIncomplete);
    }
    let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
        source
            .get(focus)
            .expect("a selected method site lies inside its source"),
    );
    // Rust compares names after NFC, but the index holds the written spelling.
    // An ASCII name is its own NFC form, and its only other spelling writes `K`
    // as U+212A KELVIN SIGN. Any name with a second spelling can be declared in
    // one the lookup misses, so its absence is never proven.
    if !name.is_ascii() || name.contains('K') {
        return Some(ExternalMethodRefusal::WorkspaceMethod);
    }
    if !rust.inner.workspace_declaration_identities_authoritative() {
        return Some(ExternalMethodRefusal::LookupIncomplete);
    }
    let memo = rust
        .inner
        .active_query_request_memo::<WorkspaceMethodRequestMemo>();
    if let Some(hit) = memo.as_ref().and_then(|memo| {
        memo.by_name
            .get(&name.to_owned(), |entry| entry.receipt.replay())
    }) {
        if !session.scope_steps_in_bulk(hit.scope_steps) {
            return Some(ExternalMethodRefusal::LookupIncomplete);
        }
        return hit
            .declared
            .then_some(ExternalMethodRefusal::WorkspaceMethod);
    }
    let steps_before = session.scope_step_calls();
    let (declared, receipt) =
        brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(rust, || {
            workspace_declares_method(rust, name, session)
        });
    let Some(declared) = declared else {
        return Some(ExternalMethodRefusal::LookupIncomplete);
    };
    // A failed read is recorded, not returned. A found method decides the
    // question whatever else was missed.
    if !declared
        && (receipt.has_unpinned_execution_dependences() || !receipt.stable_reasons().is_empty())
    {
        return Some(ExternalMethodRefusal::LookupIncomplete);
    }
    if let Some(memo) = memo
        && receipt.request_memo_admissible()
    {
        memo.by_name.insert(
            name.to_owned(),
            RetainedWorkspaceMethodPresence {
                declared,
                scope_steps: session.scope_step_calls() - steps_before,
                receipt,
            },
        );
    }
    declared.then_some(ExternalMethodRefusal::WorkspaceMethod)
}

/// `None` when the search stopped before it could decide.
fn workspace_declares_method(
    rust: &RustAnalyzer,
    name: &str,
    session: &ResolutionSession,
) -> Option<bool> {
    use brokk_bifrost_core::analyzer::CodeUnitIndex as _;
    let found = rust.inner.lookup_declarations_by_identifier_limited(
        name,
        session.scope_lookahead_limit(),
        || session.observe_cancellation(),
    );
    if !session.scope_steps(found.inspected.max(found.rows.len())) || !found.complete {
        return None;
    }
    for unit in found.rows.iter().filter(|unit| unit.is_callable()) {
        if !session.scope_step() {
            return None;
        }
        // Free and associated functions are static. One name can have several
        // cfg variants, and a missing signature proves nothing.
        let signatures = rust.inner.signature_metadata(unit);
        if signatures.is_empty()
            || signatures
                .iter()
                .any(|signature| !signature.callable_is_static())
        {
            return Some(true);
        }
    }
    session.observe_cancellation().then_some(false)
}

/// Withdraw an external claim that a workspace method can contradict. The
/// search adds its work to the resolution's, and a stop replaces the answer.
pub(crate) fn guard_external_method_boundary(
    query: &BoundedReceiverQuery<'_>,
    resolution: BoundedResolution<DefinitionLookupOutcome>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    const BOUNDARY: &str = brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_UNINDEXED_IMPORT_BOUNDARY_DIAGNOSTIC_KIND;
    let (mut outcome, resolved) = match resolution {
        BoundedResolution::Complete { value, work }
            if value.status == DefinitionLookupStatus::UnresolvableImportBoundary
                && value.diagnostics.iter().any(|d| d.kind == BOUNDARY) =>
        {
            (value, work)
        }
        other => return other,
    };
    let rust = resolve_analyzer::<RustAnalyzer>(query.analyzer)
        .expect("Rust point projection requires Rust");
    let focus = query.site.focus_start_byte..query.site.focus_end_byte;
    let searched = ResolutionSession::run_bounded(query.budget, query.cancellation, |session| {
        external_method_refusal(rust, query.source, focus.clone(), session)
    });
    let work = resolved.saturating_add(searched.work());
    let refusal = match searched {
        BoundedResolution::Complete { value, .. } => value,
        BoundedResolution::Exceeded { limit, .. } => {
            return BoundedResolution::Exceeded { limit, work };
        }
        BoundedResolution::Unavailable { reason, .. } => {
            return BoundedResolution::Unavailable { reason, work };
        }
        BoundedResolution::Cancelled { .. } => return BoundedResolution::Cancelled { work },
    };
    let Some(refusal) = refusal else {
        return BoundedResolution::Complete {
            value: outcome,
            work,
        };
    };
    let name = &query.source[focus];
    let (label, message) = match refusal {
        ExternalMethodRefusal::WorkspaceMethod => (
            "workspace_method_rival",
            format!("the external method call may dispatch to a workspace method named `{name}`"),
        ),
        ExternalMethodRefusal::LookupIncomplete => (
            "workspace_method_lookup_incomplete",
            format!(
                "the search for workspace methods named `{name}` did not finish, so the external method call is not proven"
            ),
        ),
    };
    outcome.status = DefinitionLookupStatus::Incomplete;
    outcome.selection_reason = Some(label);
    outcome.diagnostics.retain(|d| d.kind != BOUNDARY);
    outcome.diagnostics.push(DefinitionLookupDiagnostic {
        claim: None,
        kind: "incomplete_binding".to_owned(),
        message,
    });
    // The rival is why the call is undecided. The external boundary gaps no
    // longer are, but every other stop still applies.
    if let Some(evidence) = &mut outcome.incomplete_evidence
        && let ResolutionCompletion::Incomplete(reasons) = &evidence.completion
    {
        let remaining = reasons
            .iter()
            .filter(|reason| {
                !matches!(
                    classify_rust_incomplete_reason(reason, &[]),
                    RustIncompleteReasonClass::ExternalBoundary(_)
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        evidence.completion = if remaining.is_empty() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete(remaining)
        };
    }
    outcome.add_incomplete_reason(refusal.definition_reason());
    BoundedResolution::Complete {
        value: outcome,
        work,
    }
}

#[cfg(test)]
mod external_method_guard_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::usages::reference_site::ResolvedReferenceSite;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16731: a cancelled search for workspace methods kept the external claim"
    )]
    fn a_stopped_method_search_never_keeps_or_memoizes_the_claim() {
        let source = "struct Local; impl Local { fn close(&self) {} fn open() {} }\n\
                      pub fn run() { let x = ext::make(); x.close(); x.open(); }";
        let (fixture, rust) =
            super::super::test_support::inline_source_project("stopped_method_search", source);
        let file = fixture.file("src/lib.rs");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        // One request, so a partial answer that was memoized would be reused.
        let _scope = AnalyzerQueryScope::new(&rust);
        for (name, expected) in [
            ("close", DefinitionLookupStatus::Incomplete),
            ("open", DefinitionLookupStatus::UnresolvableImportBoundary),
        ] {
            let start = source.rfind(name).unwrap();
            let end = start + name.len();
            let site = ResolvedReferenceSite {
                path: "src/lib.rs".into(),
                text: name.into(),
                range: brokk_bifrost_analysis::analyzer::Range {
                    start_byte: start,
                    end_byte: end,
                    start_line: 1,
                    end_line: 1,
                },
                focus_start_byte: start,
                focus_end_byte: end,
            };
            let query = BoundedReceiverQuery {
                analyzer: &rust,
                file: &file,
                source,
                tree: Some(&tree),
                site: &site,
                budget: ReceiverAnalysisBudget::default(),
                cancellation: None,
            };
            let mut stopped = 0;
            loop {
                let (resolved, _, selection) = resolve_rust_definition_bounded_with_evidence(query);
                assert!(selection.unproven_method_site);
                let before = resolved.work();
                assert!(
                    matches!(&resolved, BoundedResolution::Complete { value, .. }
                    if value.status == DefinitionLookupStatus::UnresolvableImportBoundary)
                );
                let token = CancellationToken::cancel_after_checks_for_test(stopped);
                let cancellable = BoundedReceiverQuery {
                    cancellation: Some(&token),
                    ..query
                };
                match guard_external_method_boundary(&cancellable, resolved) {
                    BoundedResolution::Cancelled { .. } => stopped += 1,
                    BoundedResolution::Complete { value, work } => {
                        assert_eq!(value.status, expected, "{name}: {value:#?}");
                        assert!(work.scope_nodes > before.scope_nodes, "{name}: {work:?}");
                        // Receiver queries publish the same answer. This reuses
                        // the search above and must report the same work.
                        let published = resolve_rust_definition_bounded(query);
                        assert_eq!(published.work(), work, "{name}");
                        assert!(
                            matches!(&published, BoundedResolution::Complete { value, .. }
                            if value.status == expected),
                            "{name}: {published:#?}"
                        );
                        break;
                    }
                    other => panic!("{name} after {stopped} checks: {other:#?}"),
                }
            }
            assert!(stopped > 1, "{name}: the search must observe cancellation");
        }
    }
}

fn adapt_definition_step(
    query: &BoundedReceiverQuery<'_>,
    value: SelectedRustCallerReferenceOutcome,
    cancellation: &CancellationToken,
    operation: &dyn RustSelectedOperation<'_>,
) -> DefinitionLookupOutcome {
    let site = query.site;
    match value {
        // No selected Cargo target compiles the caller (it is outside the Rust
        // mount or owns no crate key). That is a deterministic property of the
        // workspace, not an operational stop: the site's activation is unknown,
        // so the lookup is an incomplete content gap that dispatch can reuse.
        SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile => complete_definition(
            site,
            DefinitionLookupStatus::Incomplete,
            "unsupported_caller_profile",
            "the selected Rust caller profile is not supported by native resolution",
        )
        .with_reason(DefinitionLookupReason::UnknownActivation)
        .with_selection_reason("unsupported_caller_profile")
        .into_complete_value(),
        SelectedRustCallerReferenceOutcome::Operation(outcome) => match outcome {
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(_)) => {
                unavailable_definition(
                    StopCause::Provider,
                    site,
                    "native_reference_missing",
                    "the structured Rust reference site is absent from selected native facts",
                )
                .into_complete_value()
            }
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) => {
                #[cfg(test)]
                CANCEL_DURING_DEFINITION_ADAPTATION.with(|cancel| {
                    if cancel.replace(false) {
                        cancellation.cancel();
                    }
                });
                let Some(completion) = ResolutionCompletion::combine_all_with_poll(
                    answer
                        .iter()
                        .map(|answer| answer.resolution.binding().completion()),
                    &mut || cancellation.is_cancelled(),
                ) else {
                    return complete_definition(
                        site,
                        DefinitionLookupStatus::Cancelled,
                        "cancelled",
                        "selected Rust point operation was cancelled",
                    )
                    .into_complete_value();
                };
                brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
                    query.analyzer,
                    &completion,
                    &[],
                );
                // Native resolution has released its writer loan. Only model projection
                // asks route questions here; keep its frame out of native resolution.
                let modeled = (|| {
                    let rust = resolve_analyzer::<RustAnalyzer>(query.analyzer)
                        .expect("Rust point projection requires Rust");
                    let _frame =
                        rust.retained_operation_read_frame(operation)
                            .map_err(|error| {
                                rust.inner.record_store_error(error);
                                brokk_bifrost_rust::graph_support::RustCargoRouteError::Unavailable
                            })?;
                    modeled_macro_definitions(query, &answer)
                })();
                let mut outcome = adapt_definition_answer(
                    site,
                    answer,
                    completion,
                    focused_qualified_type_route(query),
                    !focused_later_route_segment(query),
                    rust_module_import_decides_route_head(query),
                    focused_impl_trait_path(query),
                );
                match modeled {
                    Ok(definitions) if !definitions.is_empty() => {
                        outcome.status =
                            if definitions.len() == 1 && !definitions[0].provenance.ambiguous {
                                DefinitionLookupStatus::Resolved
                            } else {
                                DefinitionLookupStatus::Ambiguous
                            };
                        outcome
                            .diagnostics
                            .retain(|diagnostic| diagnostic.kind != "incomplete_binding");
                        outcome.incomplete_evidence = None;
                        outcome.modeled_definitions = definitions;
                    }
                    Ok(_) => {}
                    Err(error) => outcome.diagnostics.push(DefinitionLookupDiagnostic {
                        claim: None,
                        kind: "rust_generated_route_unavailable".to_owned(),
                        message: format!("Rust generated declaration route failed: {error:?}"),
                    }),
                }
                outcome
            }
            SelectedResolutionOperationOutcome::Unavailable(reason) => {
                use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
                    MissingDefinitionReason, SelectedResolutionUnavailable,
                };
                let mut primitive_refusal = None;
                let (status, lookup_reason) = match &reason {
                    SelectedResolutionUnavailable::MissingDefinitionUnit { reason, .. } => (
                        DefinitionLookupStatus::Incomplete,
                        match reason {
                            MissingDefinitionReason::UnprojectedDefinition { target_files } => {
                                let reason = DefinitionLookupReason::UnprojectedDefinition { target_files: target_files.clone() };
                                brokk_bifrost_analysis::analyzer::usages::get_definition::record_unprojected_definition_read(query.analyzer, &reason);
                                reason
                            },
                            MissingDefinitionReason::UniverseDefinition => primitive_universe_reason(query, operation, cancellation)
                                .unwrap_or_else(|refusal| {
                                    let cause = if matches!(refusal, PrimitiveUniverseRefusal::Cancelled | PrimitiveUniverseRefusal::ConfigurationUnavailable(brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause::Cancelled)) {
                                        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Cancelled
                                    } else {
                                        brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider
                                    };
                                    let selected_route_missing = matches!(refusal, PrimitiveUniverseRefusal::SelectedGlobRouteMissing);
                                    primitive_refusal = Some(refusal);
                                    if selected_route_missing { DefinitionLookupReason::SelectedGlobRouteMissing } else { DefinitionLookupReason::Execution(cause) }
                                }),
                            MissingDefinitionReason::RustPlacementUnpublished => {
                                use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
                                use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
                                query.analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementUnpublished), scope: QueryReadIncomplete::GLOBAL_STOP,
                                });
                                DefinitionLookupReason::Execution(DerivationExecutionCause::Provider)
                            }
                            MissingDefinitionReason::UncertifiedDefinition => DefinitionLookupReason::Execution(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider),
                            MissingDefinitionReason::UnplacedDefinition => DefinitionLookupReason::UnplacedDefinition,
                        },
                    ),
                    _ => (DefinitionLookupStatus::Unavailable, DefinitionLookupReason::Execution(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider)),
                };
                let selection_reason = match &lookup_reason {
                    DefinitionLookupReason::UnprojectedDefinition { .. } => {
                        Some("unprojected_definition")
                    }
                    DefinitionLookupReason::UnplacedDefinition => Some("unplaced_definition"),
                    DefinitionLookupReason::SelectedGlobRouteMissing => {
                        Some("selected_glob_route_missing")
                    }
                    _ => None,
                };
                let mut outcome = complete_definition(
                    site,
                    status,
                    "native_unavailable",
                    format!("selected Rust point operation is unavailable: {reason:?}"),
                )
                .with_reason(lookup_reason)
                .into_complete_value();
                outcome.selection_reason = selection_reason;
                if let Some(refusal) = primitive_refusal {
                    outcome.diagnostics.push(DefinitionLookupDiagnostic {
                        claim: None,
                        kind: "primitive_universe_refused".to_owned(),
                        message: if matches!(refusal, PrimitiveUniverseRefusal::SelectedGlobRouteMissing) { "primitive universe certification refused: ExternalGlobInventoryUnavailable".to_owned() } else { format!("primitive universe certification refused: {refusal:?}") },
                    });
                }
                outcome
            }
            SelectedResolutionOperationOutcome::Stale(reason) => unavailable_definition(
                StopCause::Snapshot,
                site,
                "native_stale",
                format!("selected Rust point operation is stale: {reason:?}"),
            )
            .into_complete_value(),
            SelectedResolutionOperationOutcome::Cancelled(_) => complete_definition(
                site,
                DefinitionLookupStatus::Cancelled,
                "cancelled",
                "selected Rust point operation was cancelled",
            )
            .into_complete_value(),
        },
    }
}

/// No binding, producer projection, or transfer-owned identity was examined.
/// A lexical negative can legitimately have this shape; an observed type
/// frontier, including an abstract one, cannot.
fn reference_answer_has_no_candidate(resolution: &FactResolutionAnswer) -> bool {
    resolution.binding().targets().is_empty()
        && matches!(
            resolution.binding().completion(),
            ResolutionCompletion::Complete
        )
        && resolution.projections().is_empty()
        && resolution.observed_type_identity().is_none()
}

/// An unqualified type occurrence without any observed identity is not a
/// proved lexical absence. Complete transfer observations are exposed separately
/// from binding projections and do not take this abstention path.
fn definition_answer_abstains(resolution: &FactResolutionAnswer) -> bool {
    reference_answer_has_no_candidate(resolution)
        && resolution.site_metadata().is_some_and(|metadata| {
            metadata.site_kind() == ResolutionSiteKind::TypeReference && metadata.unqualified()
        })
}

/// Name every reason one selected binding is incomplete, for a public
/// diagnostic.
///
/// The site used to format `{completion:?}`, so each reason printed a
/// `SemanticId` as a 32-byte array and the message named no gap at all. Each
/// reason retains its kind and the boundary status for an open boundary.
/// `ResolutionIncompleteReason::kind` covers only persistable reason kinds,
/// so operation-specific cancellation and budget reasons are matched here too.
///
/// A semantic that is one of the binding's own targets keeps the name from
/// the `(SemanticId, definition)` pairing the answer carries. Local and
/// shared semantics use the store's portable projection. Operation and
/// selected-context semantics keep their runtime marker without an ordinal.
/// The reason and any target name remain available to the caller.
fn describe_incomplete_binding(
    completion: &ResolutionCompletion,
    names: &std::collections::BTreeMap<SemanticId, String>,
    identities: &std::collections::BTreeMap<SemanticId, String>,
) -> String {
    use brokk_bifrost_resolution::resolution::model::ResolutionIncompleteReason as Reason;
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        unreachable!("an incomplete binding diagnostic requires an incomplete completion")
    };
    let named = |semantic: &SemanticId| {
        let identity = if semantic.operation_local_number().is_some() {
            "runtime semantic".to_owned()
        } else {
            identities.get(semantic).cloned().unwrap_or_else(|| brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_diagnostic_identity("semantic", None, None, None))
        };
        match names.get(semantic) {
            Some(name) => format!("{identity}, {name}"),
            None => identity,
        }
    };
    let mut described = Vec::with_capacity(reasons.len());
    let mut described_boundaries = std::collections::BTreeSet::new();
    for reason in reasons.iter() {
        if let Reason::OpenBoundary {
            semantic, status, ..
        } = reason
            && !described_boundaries.insert((*semantic, *status))
        {
            continue;
        }
        described.push(match reason {
            Reason::Cancelled => "cancelled".to_owned(),
            Reason::CyclicExpansion(path) => format!("cyclic_expansion({path})"),
            Reason::ProviderPublicationChanged(semantic) => {
                format!("jvm_provider_publication_changed({})", named(semantic))
            }
            Reason::CyclicPrefixDependency(semantic) => {
                format!("cyclic_prefix_dependency({})", named(semantic))
            }
            Reason::InconsistentPrecedence(semantic) => {
                format!("inconsistent_precedence({})", named(semantic))
            }
            Reason::OpenBoundary {
                semantic, status, ..
            } => {
                format!("open_boundary({}, {})", status.label(), named(semantic))
            }
            Reason::StoredGap { semantic, .. }
            | Reason::UnsupportedSemantic(semantic)
            | Reason::ReceiverSubclassObligation(semantic) => {
                format!("unsupported_semantic({})", named(semantic))
            }
            Reason::RustUnownedReverseCaller(semantic) => {
                format!("rust_unowned_reverse_caller({})", named(semantic))
            }
            Reason::ReceiverBudgetExhausted(semantic) => {
                format!("receiver_budget_exhausted({})", named(semantic))
            }
            Reason::TimeBudgetExceeded(semantic) => {
                format!("time_budget_exceeded({})", named(semantic))
            }
            Reason::UnmountedFile { fragment } => format!("unmounted_file({fragment})"),
            Reason::Unclassified(semantic) => format!("unclassified({semantic})"),
            Reason::OverlayFrontierUnknown(semantic) => {
                format!("overlay_frontier_unknown({})", named(semantic))
            }
            Reason::InactiveCfgTarget(semantic) => {
                format!("inactive_cfg_target({})", named(semantic))
            }
        });
    }
    // Every identity space can change encounter order across fresh stores.
    described.sort_unstable();
    described.join(", ")
}

/// Preserve the implicit standard-crate boundary the selected resolver proved.
/// Its evidence already accounts for edition, no_std, disabled preludes and
/// shadowing. Recording must not replace that authority with the written name
/// when discovery stops being truncated (#13869).
fn record_selected_external_boundary(
    query: &BoundedReceiverQuery<'_>,
    outcome: &DefinitionLookupOutcome,
    selected_site: Option<brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata>,
) {
    use crate::analyzer::rust::crate_identity::RustOverlayCrates;
    use crate::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::RustReexportNamespace;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace;
    if !trace::recording() {
        return;
    }
    if outcome.incomplete_evidence.as_ref().and_then(|evidence| {
        rust_external_boundary_reasons(&evidence.completion, focused_impl_trait_path(query), &[])
    }) != Some(true)
    {
        return;
    }
    // The published answer withdraws this boundary, so it is not a route.
    if selected_site.as_ref().is_some_and(rust_method_site)
        && !outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == DERIVED_MEMBER_REASON)
        && resolve_analyzer::<RustAnalyzer>(query.analyzer).is_some_and(|rust| {
            external_method_refusal(
                rust,
                query.source,
                query.site.focus_start_byte..query.site.focus_end_byte,
                &ResolutionSession::bounded(query.budget, query.cancellation),
            )
            .is_some()
        })
    {
        return;
    }
    // The native operation already retained the canonical import route. A
    // written alias must not discard that structured external provenance.
    let imports = outcome
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "unindexed_import_boundary")
        .filter_map(|diagnostic| diagnostic.claim.as_ref())
        .filter(|claim| {
            claim.kind
                == crate::analyzer::usages::get_definition::UnindexedClaimKind::ExternalBoundary
        })
        .flat_map(|claim| claim.subjects.iter())
        .collect::<Vec<_>>();
    if !imports.is_empty() {
        let overlay = query.analyzer.semantic_model_overlay_read().published();
        let crates = RustOverlayCrates::new(overlay.as_deref());
        let target = match imports.as_slice() {
            [name] => selected_site.and_then(|site| {
                // The selected import is only the route prefix. Keep the
                // reference's structural tail, stopping at its focused token.
                let suffix = query.tree.and_then(|tree| {
                    let focused = tree.root_node().named_descendant_for_byte_range(
                        query.site.focus_start_byte, query.site.focus_end_byte)?;
                    let path = super::generated_model::reference_path(focused);
                    let parts = brokk_bifrost_rust::graph_support::rust_path_segments(path)?
                        .into_iter().take_while(|part| part.end_byte() <= query.site.focus_end_byte)
                        .collect::<Vec<_>>();
                    if parts.last()?.end_byte() != query.site.focus_end_byte { return None; }
                    Some(parts.iter().skip(1).map(|part|
                        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                            brokk_bifrost_rust::declarations::rust_node_text(*part, query.source)).to_owned()
                    ).collect::<Vec<_>>())
                }).or_else(|| site.unqualified().then(Vec::new))?;
                let path = super::crate_identity::expand_import_reference(name, &suffix)?;
                let namespace = site.namespace();
                let model_namespace = match namespace {
                    ResolutionNamespace::Type => RustReexportNamespace::TypeOrModule,
                    ResolutionNamespace::Value | ResolutionNamespace::Callable => {
                        RustReexportNamespace::Value
                    }
                    ResolutionNamespace::Macro => RustReexportNamespace::Unknown,
                    _ => return None,
                };
                crates
                    .referenceable_symbol_in_namespace(&RustOverlayCrates::pack_name(&path), model_namespace)
                    .filter(|symbol| {
                        namespace != ResolutionNamespace::Macro
                            || symbol.kind == SemanticModelSymbolKind::Macro
                    })
            }),
            _ => None,
        };
        if let Some(target) = target {
            trace::record_named_boundary_with_target(query.site.text.clone(), target.id.clone());
        } else if query
            .analyzer
            .dependency_discovery_evidence(Language::Rust)
            .is_some_and(|evidence| {
                imports
                    .iter()
                    .all(|name| super::is_declared_crate_path(&evidence, name))
            })
        {
            trace::record_named_boundary_declared_unindexed(query.site.text.clone());
        }
        return;
    }
    let Some(evidence) = super::std_types::prelude_item_evidence_of(outcome) else {
        return;
    };
    let namespace = match evidence["namespace"].as_str() {
        Some("type") => RustReexportNamespace::TypeOrModule,
        Some("value") => RustReexportNamespace::Value,
        Some("macro") => RustReexportNamespace::Unknown,
        _ => return,
    };
    let is_macro = evidence["namespace"].as_str() == Some("macro");
    let overlay = query.analyzer.semantic_model_overlay_read().published();
    let crates = RustOverlayCrates::new(overlay.as_deref());
    let target = (|| {
        let path = [
            evidence["crate"].as_str()?.to_owned(),
            "prelude".to_owned(),
            evidence["prelude"].as_str()?.to_owned(),
            evidence["name"].as_str()?.to_owned(),
        ];
        crates
            .referenceable_symbol_in_namespace(&RustOverlayCrates::pack_name(&path), namespace)
            // The model namespace inventory has no macro arm. Never let a
            // same-named trait stand in for the selected derive macro.
            .filter(|symbol| !is_macro || symbol.kind == SemanticModelSymbolKind::Macro)
    })();
    if let Some(target) = target {
        trace::record_named_boundary_with_target(query.site.text.clone(), target.id.clone());
    } else {
        trace::record_named_boundary_declared_unindexed(query.site.text.clone());
    }
}

/// Stage the member attribution the selected operation recorded, so the
/// candidate rows the trace publishes carry the owner the resolver found the
/// member on instead of no attribution at all.
///
/// Only targets the member lookup itself selected have a row. An associated
/// call that resolves through the scoped-owner path names no owner and is
/// deliberately left unattributed: absence is the correct report, and a depth
/// of zero would be a claim the resolver never made.
fn stage_rust_member_attribution(answers: &[SelectedRustReferenceAnswer]) {
    use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustMemberReach;

    use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

    use brokk_bifrost_core::analyzer::structural::resolution::MemberDispatchTier;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::HierarchyHopRecord;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::MemberEnrichment;
    use brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict;

    let staged = answers
        .iter()
        .flat_map(|answer| {
            answer.member_attributions.iter().filter_map(|attribution| {
                let name = answer
                    .definition_names
                    .iter()
                    .find(|(semantic, _)| *semantic == attribution.target)
                    .map(|(_, name)| name.clone())?;
                let (hierarchy_depth, dispatch_tier, route) = match &attribution.reach {
                    SelectedRustMemberReach::Direct {
                        declared_by_trait_implementation,
                    } => (
                        0,
                        if *declared_by_trait_implementation {
                            MemberDispatchTier::TraitOrInterface
                        } else {
                            MemberDispatchTier::InherentOrDirect
                        },
                        Vec::new(),
                    ),
                    SelectedRustMemberReach::Hierarchy {
                        owner_path,
                        implementation_hop,
                    } => (
                        owner_path.len() - 1,
                        MemberDispatchTier::TraitOrInterface,
                        owner_path
                            .windows(2)
                            .enumerate()
                            .map(|(hop, pair)| HierarchyHopRecord {
                                hop,
                                from: pair[0].clone(),
                                to: pair[1].clone(),
                                relation: if hop == 0 && *implementation_hop {
                                    HierarchyRelation::TraitImpl
                                } else {
                                    HierarchyRelation::Supertype
                                },
                            })
                            .collect(),
                    ),
                };
                Some((
                    name,
                    MemberEnrichment {
                        owner: attribution.owner.clone(),
                        hierarchy_depth,
                        dispatch_tier,
                        // The Rust member seam checks the member's namespace
                        // and nothing about the call shape, so the
                        // applicability axis is untested here.
                        applicability: ApplicabilityVerdict::Unknown,
                        route,
                    },
                ))
            })
        })
        .collect::<Vec<_>>();
    if staged.is_empty() {
        return;
    }
    brokk_bifrost_analysis::analyzer::usages::get_definition::trace::stage_member_context(staged);
}

/// An explicit modeled declaration can account for the exact invocation
/// that blocked binding, including an import boundary carrying that exact
/// inventory identity. Every remaining reason and every selected Cargo view
/// must be covered; an unrelated macro or native candidate remains incomplete.
fn modeled_macro_definitions(
    query: &BoundedReceiverQuery<'_>,
    answers: &[SelectedRustReferenceAnswer],
) -> Result<
    Vec<std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>>,
    brokk_bifrost_rust::graph_support::RustCargoRouteError,
> {
    use crate::analyzer::semantic_model::SemanticModelLocation;
    use brokk_bifrost_resolution::resolution::model::ResolutionIncompleteReason;
    if answers.is_empty()
        || answers.iter().any(|answer| {
            !answer.resolution.binding().targets().is_empty()
                || !answer.definitions.is_empty()
                || !answer.lexical_definitions.is_empty()
                || !matches!(answer.resolution.binding().completion(),
                ResolutionCompletion::Incomplete(reasons) if reasons.iter().all(|reason| {
                    matches!(reason,
                        ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                        | ResolutionIncompleteReason::OpenBoundary {
                            semantic,
                            status: crate::analyzer::structural::BoundaryStatus::WorkspaceLocal,
                         ..}
                        if answer.macro_expansion_gaps.iter().any(|gap| gap.semantic == *semantic))
                }))
        })
    {
        return Ok(Vec::new());
    }
    let Some(overlay) = query.analyzer.semantic_model_overlay_read().published() else {
        return Ok(Vec::new());
    };
    let records = crate::analyzer::rust::generated_model::resolve_generated_functions(
        query.analyzer,
        &overlay,
        query.file,
        query.site,
    )?;
    let gaps = answers
        .iter()
        .flat_map(|answer| &answer.macro_expansion_gaps)
        .collect::<Vec<_>>();
    let covers = |symbol: &crate::analyzer::semantic_model::SemanticModelSymbol,
                  gap: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustMacroExpansionGap| {
        let Some(gap) = &gap.anchor else { return false; };
        matches!(&symbol.location, SemanticModelLocation::Authored(anchor)
            if anchor.path == gap.relative_path
                && gap.start_byte <= anchor.range.start_byte
                && anchor.range.end_byte <= gap.end_byte)
    };
    if gaps.is_empty()
        || gaps
            .iter()
            .any(|gap| !records.iter().any(|symbol| covers(symbol, gap)))
        || records
            .iter()
            .any(|symbol| !gaps.iter().any(|gap| covers(symbol, gap)))
    {
        return Ok(Vec::new());
    }
    Ok(records)
}

/// The attribute-macro frontiers that cannot change which declaration one Rust
/// callable reference binds to, and the shape that closes them.
enum AttributeFrontierClosure {
    /// The reference binds a written inherent method.
    WrittenInherentMethod(
        Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontier>,
    ),
    /// The reference is an unqualified macro invocation that no workspace
    /// declaration answers and that names a standard prelude macro.
    ExternalMacro(
        Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontier>,
    ),
    /// The reference binds through an explicit, non-glob `use` of an item of
    /// an unindexed external crate.
    ExplicitExternalImport(
        Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontier>,
    ),
}

/// Decide whether the attribute-macro frontiers a lookup retained can be
/// ignored for the binding of one callable reference.
///
/// An attribute macro can add items, so a frontier is a gap in what the
/// module may declare. It cannot change the binding in these three shapes:
///
/// - A written inherent method. A duplicate inherent method would be a
///   compile error, and inherent methods take precedence over trait methods.
/// - An unqualified standard prelude macro (`println!`, `format!`, ...) that
///   no workspace declaration answers. An attribute expansion could change
///   this binding only by defining a `macro_rules!` with the same name earlier
///   in the module. This is an accepted assumption: Bifrost assumes no
///   attribute expansion does that, which matches what an expanding analyzer
///   sees for this binding. Owner decision, 2026-10-09, for the Rust
///   cleartext-logging parity work.
/// - A route whose head an explicit, non-glob `use` of the reference's own
///   module binds to an item of an unindexed external crate (#14209).
///   `rust_module_import_decides_route_head` proves the import from the
///   syntax tree and says why no expansion can rebind the name. The lookup
///   stays an external boundary, as it is in a module without the attribute.
///
/// The native lookup has no prelude model for the macro namespace, so the
/// prelude macro has no canonical target or definition. Its name is decided
/// by the same standard-macro table the dispatch side uses.
fn rust_attribute_frontier_cannot_change_binding(
    answers: &[SelectedRustReferenceAnswer],
    completion: &ResolutionCompletion,
    canonical_targets: &std::collections::BTreeSet<SemanticId>,
    definitions: &[CodeUnit],
    lexical: &[LexicalDefinition],
    callee_name: &str,
    module_import_decides_route_head: bool,
) -> Option<AttributeFrontierClosure> {
    rust_written_inherent_method_frontiers(
        answers,
        completion,
        canonical_targets,
        definitions,
        lexical,
    )
    .map(AttributeFrontierClosure::WrittenInherentMethod)
    .or_else(|| {
        rust_external_macro_frontiers(
            answers,
            completion,
            canonical_targets,
            definitions,
            lexical,
            callee_name,
        )
        .map(AttributeFrontierClosure::ExternalMacro)
    })
    .or_else(|| {
        if !module_import_decides_route_head {
            return None;
        }
        rust_explicit_external_import_frontiers(
            answers,
            completion,
            canonical_targets,
            definitions,
            lexical,
        )
        .map(AttributeFrontierClosure::ExplicitExternalImport)
    })
}

/// The explicit external import shape. The caller has proved the import from
/// the syntax tree. The lookup must have no workspace answer and must have
/// reached the unindexed external boundary through that import. Every other incomplete reason
/// must be an unsupported semantic that names a retained attribute-macro
/// frontier, or the operation-minted reason of a route prefix that the import
/// binds.
fn rust_explicit_external_import_frontiers(
    answers: &[SelectedRustReferenceAnswer],
    completion: &ResolutionCompletion,
    canonical_targets: &std::collections::BTreeSet<SemanticId>,
    definitions: &[CodeUnit],
    lexical: &[LexicalDefinition],
) -> Option<
    Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontier>,
> {
    use crate::analyzer::resolution::ResolutionIncompleteReason;
    // `boundary_import_names` is the store's proof that the open boundary is a
    // non-glob import of an external dependency. Without it the import may
    // name a workspace item that an attribute withholds.
    if !canonical_targets.is_empty()
        || !definitions.is_empty()
        || !lexical.is_empty()
        || answers
            .iter()
            .all(|answer| answer.boundary_import_names.is_empty())
    {
        return None;
    }
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    // A member reference under the imported name (`Archive::new`) cannot place
    // its prefix while the frontier is open. That is the only operation-minted
    // reason this shape admits.
    let only_external_prefix_reasons = answers
        .iter()
        .flat_map(|answer| answer.named_reasons.iter())
        .filter(|(kind, _)| !matches!(*kind, "GeneratedItemSurface" | "pack_declared_extern"))
        .all(|(kind, evidence)| {
            if *kind != "UnplacedRoutePrefix" {
                return false;
            }
            let parsed: serde_json::Value =
                serde_json::from_str(evidence).expect("UnplacedRoutePrefix carries JSON evidence");
            parsed["evidence"].as_array().is_some_and(|evidence| {
                evidence
                    .iter()
                    .all(|item| item["prefix_class"] == "external_crate")
            })
        });
    let retained_gap_frontiers = answers
        .iter()
        .flat_map(|answer| answer.retained_gap_frontiers.iter().copied())
        .collect::<Vec<_>>();
    let mut external_boundary = false;
    let mut frontiers = Vec::new();
    for reason in reasons.iter() {
        match (classify_rust_incomplete_reason(reason, &[]), reason) {
            (
                RustIncompleteReasonClass::ExternalBoundary(
                    crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed,
                ),
                _,
            ) => external_boundary = true,
            (_, ResolutionIncompleteReason::UnsupportedSemantic(semantic)) => {
                let frontier = retained_gap_frontiers
                    .iter()
                    .find(|frontier| frontier.semantic == *semantic)?;
                if frontier.kind.is_attribute_macro_frontier() {
                    frontiers.push(*frontier);
                } else if semantic.operation_local_number().is_none()
                    || !only_external_prefix_reasons
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if !external_boundary || frontiers.is_empty() {
        return None;
    }
    frontiers.sort_unstable_by_key(|frontier| (frontier.semantic, frontier.kind.evidence_name()));
    frontiers.dedup();
    Some(frontiers)
}

/// The written inherent method shape. Its gate is the one on master: every
/// retained frontier must be an attribute-macro frontier, and the reference
/// must bind exactly one written inherent method.
fn rust_written_inherent_method_frontiers(
    answers: &[SelectedRustReferenceAnswer],
    completion: &ResolutionCompletion,
    canonical_targets: &std::collections::BTreeSet<SemanticId>,
    definitions: &[CodeUnit],
    lexical: &[LexicalDefinition],
) -> Option<
    Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontier>,
> {
    let target = canonical_targets.iter().next()?;
    let [definition] = definitions else {
        return None;
    };
    if canonical_targets.len() != 1
        || !lexical.is_empty()
        || definition.is_synthetic()
        || !definition.is_callable()
    {
        return None;
    }
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    if reasons.is_empty() {
        return None;
    }
    let retained_gap_frontiers = answers
        .iter()
        .flat_map(|answer| answer.retained_gap_frontiers.iter().copied())
        .collect::<Vec<_>>();
    let retained_semantics = retained_gap_frontiers
        .iter()
        .map(|frontier| frontier.semantic)
        .collect::<std::collections::BTreeSet<_>>();
    if !reasons.iter().all(|reason| {
        matches!(
            reason,
            crate::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                if retained_semantics.contains(semantic)
        )
    }) || retained_gap_frontiers.is_empty()
        || retained_gap_frontiers
            .iter()
            .any(|frontier| !frontier.kind.is_attribute_macro_frontier())
    {
        return None;
    }
    let callable_member_reference = answers.iter().any(|answer| {
        answer.resolution.site_metadata().is_some_and(|metadata| {
            metadata.namespace() == ResolutionNamespace::Callable
                && matches!(
                    metadata.site_kind(),
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MemberReference
                )
        })
    });
    if !callable_member_reference {
        return None;
    }
    let mut matching_inherent_members = answers
        .iter()
        .flat_map(|answer| answer.member_attributions.iter())
        .filter(|attribution| attribution.target == *target)
        .filter(|attribution| {
            matches!(
                &attribution.reach,
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustMemberReach::Direct {
                    declared_by_trait_implementation: false
                }
            ) && attribution.owner.is_class()
                && !attribution.owner.is_synthetic()
        });
    let _written_method = matching_inherent_members.next()?;
    if matching_inherent_members.next().is_some() {
        return None;
    }
    Some(retained_gap_frontiers)
}

/// The unqualified standard prelude macro shape. The reference must be an
/// unqualified macro reference whose name the standard-macro table owns, and
/// the lookup must have no workspace answer. Every incomplete reason must be
/// an operation-minted reason, or an unsupported semantic that names a
/// retained attribute-macro frontier.
fn rust_external_macro_frontiers(
    answers: &[SelectedRustReferenceAnswer],
    completion: &ResolutionCompletion,
    canonical_targets: &std::collections::BTreeSet<SemanticId>,
    definitions: &[CodeUnit],
    lexical: &[LexicalDefinition],
    callee_name: &str,
) -> Option<
    Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontier>,
> {
    if !canonical_targets.is_empty()
        || !definitions.is_empty()
        || !lexical.is_empty()
        || brokk_bifrost_rust::macro_matcher::rust_standard_macro_prelude_owner(callee_name)
            .is_none()
    {
        return None;
    }
    let unqualified_macro_reference = answers.iter().any(|answer| {
        answer.resolution.site_metadata().is_some_and(|metadata| {
            metadata.namespace() == ResolutionNamespace::Macro
                && metadata.site_kind() == ResolutionSiteKind::MacroReference
                && metadata.unqualified()
        })
    });
    if !unqualified_macro_reference {
        return None;
    }
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    let retained_gap_frontiers = answers
        .iter()
        .flat_map(|answer| answer.retained_gap_frontiers.iter().copied())
        .collect::<Vec<_>>();
    let mut frontiers = Vec::new();
    for reason in reasons.iter() {
        let brokk_bifrost_resolution::resolution::model::ResolutionIncompleteReason::UnsupportedSemantic(semantic) =
            reason
        else {
            return None;
        };
        // An operation-minted reason is generated-surface noise to the same
        // gate in `generated_surface_only_completion`. Only this shape admits it.
        if semantic.operation_local_number().is_some() {
            continue;
        }
        let frontier = retained_gap_frontiers
            .iter()
            .find(|frontier| frontier.semantic == *semantic)?;
        if !frontier.kind.is_attribute_macro_frontier() {
            return None;
        }
        frontiers.push(*frontier);
    }
    // A completion of operation-minted reasons alone names no attribute
    // frontier, so it does not close on the frontier this rule is about.
    if frontiers.is_empty() {
        return None;
    }
    frontiers.sort_unstable_by_key(|frontier| (frontier.semantic, frontier.kind.evidence_name()));
    frontiers.dedup();
    Some(frontiers)
}

// Only known inventory evidence names become static labels. Unknown evidence
// remains class-only; nothing from the JSON is retained in an occurrence row.
fn inventory_selection_reason(reason: &str) -> Option<&'static str> {
    match reason {
        "UnsupportedMacroGeneratedModule" => Some("UnsupportedMacroGeneratedModule"),
        "UnsupportedGlobConflictVisibility" => Some("UnsupportedGlobConflictVisibility"),
        "InconsistentPrecedence" => Some("InconsistentPrecedence"),
        "OpenBoundary" => Some("OpenBoundary"),
        "CyclicExpansion" => Some("CyclicExpansion"),
        "GeneratedItemSurface" => Some("GeneratedItemSurface"),
        "UnloweredDeclaration" => Some("UnloweredDeclaration"),
        "UnsupportedImportTarget" => Some("UnsupportedImportTarget"),
        "UnresolvedVisibility" => Some("UnresolvedVisibility"),
        "UnknownActivation" => Some("UnknownActivation"),
        "public_module_ambiguous" => Some("public_module_ambiguous"),
        "public_module_unavailable" => Some("public_module_unavailable"),
        "public_module_inventory_unavailable" => Some("public_module_inventory_unavailable"),
        "EditedMacroHost" => Some("EditedMacroHost"),
        "AmbiguousGlobSource" => Some("AmbiguousGlobSource"),
        "OverlayUnplacedModule" => Some("OverlayUnplacedModule"),
        "OverlayAddedModule" => Some("OverlayAddedModule"),
        "ambiguous" => Some("ambiguous"),
        "unbound_external" => Some("unbound_external"),
        "unbound_incomplete" => Some("unbound_incomplete"),
        "bound_without_declaration" => Some("bound_without_declaration"),
        "AmbiguousGeneratedDeclaration" => Some("AmbiguousGeneratedDeclaration"),
        "MissingVariantDefinition" => Some("MissingVariantDefinition"),
        "UnavailableLocalDependency" => Some("UnavailableLocalDependency"),
        "MacroModuleItem" => Some("MacroModuleItem"),
        "UnstagedMacroItem" => Some("UnstagedMacroItem"),
        "PlacedOutsideRequestCrates" => Some("PlacedOutsideRequestCrates"),
        "UnloweredExportedDeclaration" => Some("UnloweredExportedDeclaration"),
        "UnavailableAbsoluteRoot" => Some("UnavailableAbsoluteRoot"),
        "UnplacedRoutePrefix" => Some("UnplacedRoutePrefix"),
        "MixedRoutePrefix" => Some("MixedRoutePrefix"),
        "UnexportedRouteSegment" => Some("UnexportedRouteSegment"),
        "UnresolvedConsultedImport" => Some("UnresolvedConsultedImport"),
        "UncertifiedExternalGlob" => Some("UncertifiedExternalGlob"),
        "RustImplicitPreludeUnknown" => Some("RustImplicitPreludeUnknown"),
        _ => None,
    }
}

fn adapt_definition_answer(
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    answers: Vec<SelectedRustReferenceAnswer>,
    completion: ResolutionCompletion,
    qualified_route_head: bool,
    route_head: bool,
    module_import_decides_route_head: bool,
    impl_trait_path: bool,
) -> DefinitionLookupOutcome {
    let canonical_targets = answers
        .iter()
        .flat_map(|answer| answer.resolution.binding().targets().iter().copied())
        .collect::<std::collections::BTreeSet<_>>();
    let authored_member_candidate = answers
        .iter()
        .any(|answer| !answer.member_attributions.is_empty());

    let diagnostic_identities = answers
        .iter()
        .flat_map(|answer| answer.diagnostic_identities.iter().cloned())
        .collect::<BTreeMap<_, _>>();
    let project_identity = |semantic: &SemanticId| {
        diagnostic_identities.get(semantic).cloned().unwrap_or_else(|| brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_diagnostic_identity("semantic", None, None, None))
    };
    let definition_names = answers
        .iter()
        .flat_map(|answer| answer.definition_names.iter().cloned())
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut inventory_details = answers
        .iter()
        .flat_map(|answer| answer.inventory_details.iter().cloned())
        .collect::<Vec<_>>();
    inventory_details.sort_unstable();
    inventory_details.dedup();
    let undecided_macro_module = inventory_details
        .iter()
        .map(String::as_str)
        .chain(
            answers
                .iter()
                .flat_map(|answer| answer.named_reasons.iter())
                .filter_map(|(kind, evidence)| {
                    (*kind == "UnsupportedMacroGeneratedModule").then_some(evidence.as_str())
                }),
        )
        .any(|detail| {
            let parsed: serde_json::Value =
                serde_json::from_str(detail).expect("an open inventory detail is JSON");
            parsed["evidence"].as_array().is_some_and(|evidence| {
                evidence.iter().any(|item| {
                    item["reason"] == "UnsupportedMacroGeneratedModule"
                        && item["decided"].as_bool() == Some(false)
                })
            })
        });
    let macro_expansion_gaps = answers
        .iter()
        .flat_map(|answer| answer.macro_expansion_gaps.iter().cloned())
        .collect::<Vec<_>>();
    let generated_surface_gaps = answers
        .iter()
        .flat_map(|answer| answer.generated_surface_gaps.iter().copied())
        .collect::<std::collections::BTreeSet<_>>();
    let generated_item_surface = answers.iter().any(|answer| {
        answer
            .named_reasons
            .iter()
            .any(|(kind, _)| *kind == "GeneratedItemSurface")
    }) || inventory_details.iter().any(|detail| {
        let parsed: serde_json::Value =
            serde_json::from_str(detail).expect("an open inventory detail is JSON");
        parsed["evidence"].as_array().is_some_and(|evidence| {
            evidence
                .iter()
                .any(|item| item["reason"] == "GeneratedItemSurface")
        })
    });
    let has_inventory_import_conflict = inventory_details.iter().any(|detail| {
        let parsed: serde_json::Value =
            serde_json::from_str(detail).expect("an open inventory detail is JSON");
        parsed["evidence"].as_array().is_some_and(|evidence| {
            evidence.iter().any(|item| match item["reason"].as_str() {
                Some(
                    "InconsistentPrecedence"
                    | "CyclicExpansion"
                    | "UnsupportedImportTarget"
                    | "UnsupportedGlobConflictVisibility"
                    | "AmbiguousGlobSource",
                ) => true,
                Some("UnknownActivation") => item["import_ordinal"].is_i64(),
                _ => false,
            })
        })
    });
    let macro_generated_surface = macro_expansion_gaps
        .iter()
        .any(|gap| gap.macro_name != "include")
        || answers.iter().any(|answer| {
            answer.named_reasons.iter().any(|(kind, evidence)| {
                *kind == "UnsupportedMacroGeneratedModule"
                    && !evidence.contains("\"macro\":\"include\"")
            })
        });
    let callable_generated_surface = answers.iter().any(|answer| {
        answer.resolution.site_metadata().is_some_and(|metadata| {
            metadata.namespace() == ResolutionNamespace::Value
                && metadata.site_kind() == ResolutionSiteKind::CallableReference
        })
    }) && (generated_item_surface || macro_generated_surface);
    let member_generated_surface = macro_generated_surface
        && answers.iter().any(|answer| {
            answer
                .resolution
                .site_metadata()
                .is_some_and(|metadata| metadata.site_kind() == ResolutionSiteKind::MemberReference)
        });
    let qualified_type_generated_surface = generated_item_surface
        && qualified_route_head
        && answers.iter().any(|answer| {
            answer.resolution.site_metadata().is_some_and(|metadata| {
                metadata.namespace() == ResolutionNamespace::Type
                    && metadata.site_kind() == ResolutionSiteKind::TypeReference
            })
        });
    let named_reasons = brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedNamedReasons::deduplicated_details(
        answers.iter().map(|answer| &answer.named_reasons),
    );
    let mut boundary_import_names = answers
        .iter()
        .flat_map(|answer| answer.boundary_import_names.iter().cloned())
        .collect::<Vec<_>>();
    boundary_import_names.sort_unstable();
    boundary_import_names.dedup();
    let prelude_value_member_reference = named_reasons
        .iter()
        .any(|(name, _)| *name == "rust_prelude_item")
        && answers.iter().any(|answer| {
            answer.resolution.site_metadata().is_some_and(|metadata| {
                metadata.site_kind() == ResolutionSiteKind::MemberReference
                    && metadata.namespace() == ResolutionNamespace::Value
            })
        });
    stage_rust_member_attribution(&answers);
    let mut selected_sites = Vec::new();
    let mut definitions = Vec::new();
    let mut lexical = Vec::new();
    let mut examined_answers = 0usize;
    for answer in &answers {
        if !definition_answer_abstains(&answer.resolution) {
            examined_answers += 1;
        }
        selected_sites.extend(answer.definition_sites.iter().map(
            |(code_unit, declaration_range)| {
                brokk_bifrost_analysis::analyzer::usages::get_definition::NavigationTarget {
                    code_unit: code_unit.clone(),
                    declaration_range: *declaration_range,
                }
            },
        ));
        definitions.extend(answer.definitions.iter().cloned());
        lexical.extend(answer.lexical_definitions.iter().cloned());
    }
    definitions.sort_unstable();
    definitions.dedup();
    lexical.sort_by(|left, right| {
        left.identifier
            .cmp(&right.identifier)
            .then_with(|| {
                left.declaration_range
                    .start_byte
                    .cmp(&right.declaration_range.start_byte)
            })
            .then_with(|| {
                left.declaration_range
                    .end_byte
                    .cmp(&right.declaration_range.end_byte)
            })
    });
    lexical.dedup();
    // Details and evidence can arrive in any order. Select the lexical minimum
    // recognized reason so the label is stable across equivalent inventories.
    let selection_reason = inventory_details
        .iter()
        .flat_map(|detail| {
            let parsed: serde_json::Value =
                serde_json::from_str(detail).expect("an open inventory detail is JSON");
            parsed["evidence"]
                .as_array()
                .expect("an open inventory detail lists its evidence")
                .iter()
                .filter_map(|evidence| {
                    evidence["reason"]
                        .as_str()
                        .and_then(inventory_selection_reason)
                })
                .collect::<Vec<_>>()
        })
        // The store suppresses a duplicate inventory detail when its binding
        // semantic already has named evidence. Require the named evidence to
        // contain the same inventory reason, rather than trusting its position.
        .chain(named_reasons.iter().filter_map(|(kind, detail)| {
            let label = inventory_selection_reason(kind)?;
            // Consulted import and glob obligations are already selected by
            // the producer's binding completion; their detail is not an
            // inventory evidence array (and may be prose).
            if matches!(
                *kind,
                "UnresolvedConsultedImport"
                    | "UncertifiedExternalGlob"
                    | "UnsupportedGlobConflictVisibility"
                    | "RustImplicitPreludeUnknown"
            ) {
                return Some(label);
            }
            let parsed: serde_json::Value = serde_json::from_str(detail).ok()?;
            parsed["evidence"]
                .as_array()?
                .iter()
                .any(|item| item["reason"].as_str() == Some(*kind))
                .then_some(label)
        }))
        .min();
    // One open inventory can be open for more than one reason (an undecided
    // item macro, a withheld declaration); each reason its evidence names is
    // one diagnostic kind, carrying the whole detail.
    let mut diagnostics = inventory_details
        .into_iter()
        .flat_map(|detail| {
            let parsed: serde_json::Value =
                serde_json::from_str(&detail).expect("an open inventory detail is JSON");
            let mut reasons = parsed["evidence"]
                .as_array()
                .expect("an open inventory detail lists its evidence")
                .iter()
                .map(|evidence| {
                    evidence["reason"]
                        .as_str()
                        .expect("open inventory evidence names its reason")
                        .to_owned()
                })
                .collect::<Vec<_>>();
            reasons.sort_unstable();
            reasons.dedup();
            reasons
                .into_iter()
                .map(move |kind| DefinitionLookupDiagnostic {
                    claim: None,
                    kind,
                    message: detail.clone(),
                })
        })
        .chain(
            named_reasons
                .into_iter()
                .map(|(name, evidence)| DefinitionLookupDiagnostic {
                    claim: None,
                    kind: name.to_owned(),
                    message: evidence,
                }),
        )
        .collect::<Vec<_>>();
    for gap in &macro_expansion_gaps {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "UnsupportedMacroGeneratedSurface".to_owned(),
            message: key_sorted_json(serde_json::json!({
                "evidence": [{
                    "reason": "UnexpandedMacroBoundary",
                    "macro": gap.macro_name,
                    "rel_path": gap.anchor.as_ref().map(|anchor| &anchor.relative_path),
                    "start_byte": gap.anchor.as_ref().map(|anchor| anchor.start_byte),
                    "end_byte": gap.anchor.as_ref().map(|anchor| anchor.end_byte),
                }]
            })),
        });
    }
    let mut public_generated_surface_gaps = generated_surface_gaps
        .iter()
        .map(project_identity)
        .collect::<Vec<_>>();
    public_generated_surface_gaps.sort_unstable();
    for semantic in public_generated_surface_gaps {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "GeneratedItemSurface".to_owned(),
            message: generated_surface_message(&semantic),
        });
    }
    if lexical.len() > 1 {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "ambiguous_lexical_definition".to_owned(),
            message: format!(
                "selected Rust binding has multiple lexical definitions; no winner was selected: {lexical:?}"
            ),
        });
    }
    // The shape and its reasons are decided by
    // `rust_attribute_frontier_cannot_change_binding`, which documents why an
    // attribute frontier cannot change this binding.
    let attribute_frontier_closure = rust_attribute_frontier_cannot_change_binding(
        &answers,
        &completion,
        &canonical_targets,
        &definitions,
        &lexical,
        &site.text,
        module_import_decides_route_head,
    );
    // An open frontier is labeled by its own producer kind: a function-local
    // scope or binder gap is not a generated item surface (#23294).
    let open_attribute_frontier_reasons = if attribute_frontier_closure.is_none() {
        answers
            .iter()
            .flat_map(|answer| &answer.retained_gap_frontiers)
            .filter(|frontier| frontier.kind.is_attribute_macro_frontier())
            .map(|frontier| frontier.kind.evidence_name())
            .collect::<std::collections::BTreeSet<_>>()
    } else {
        std::collections::BTreeSet::new()
    };
    let open_macro_frontier = answers
        .iter()
        .flat_map(|answer| &answer.retained_gap_frontiers)
        .any(|frontier| frontier.kind.evidence_name() == "explicit_macro_invocation");
    // A reference that reached a block-local item names it, although the item
    // has no parser unit; see `rust_block_local_binding_is_decided`.
    let binding_complete = matches!(completion, ResolutionCompletion::Complete)
        || brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_block_local_binding_is_decided(
            &definitions,
            &lexical,
            &completion,
        )
        || attribute_frontier_closure.is_some();
    let lexical_count = lexical.len();
    let lexical_definition = (lexical_count == 1).then(|| lexical.remove(0));
    // Display CodeUnits can compare equal for distinct source declarations.
    // Deduplicate aliases by canonical target identity, before projecting that
    // identity into the public presentation vocabulary.
    let canonical_target_count = canonical_targets.len();
    // A conflicting intermediate binding remains ambiguous after its routes
    // converge on one endpoint. The completion, not the displayed target
    // count, records whether the language orders the alternatives.
    let unordered_candidates =
        brokk_bifrost_analysis::analyzer::native_points::is_precedence_ambiguity(&completion);
    // A value member reached through a named Rust prelude item is still an
    // open member lookup. The prelude boundary does not establish that the
    // selected member belongs to std.
    let has_unresolved_consulted_import = answers
        .iter()
        .flat_map(|answer| answer.named_reasons.iter())
        .any(|(name, _)| *name == "UnresolvedConsultedImport");
    let mut gap_origins = answers
        .iter()
        .flat_map(|answer| answer.gap_origins.iter().copied())
        .collect::<Vec<_>>();
    gap_origins.sort_unstable();
    gap_origins.dedup();
    let external_boundary = !prelude_value_member_reference
        && canonical_target_count == 0
        && lexical_definition.is_none()
        && (matches!(
            attribute_frontier_closure,
            Some(AttributeFrontierClosure::ExplicitExternalImport(_))
        ) || rust_external_boundary_reasons(&completion, impl_trait_path, &gap_origins)
            .is_some());
    // A selected source or lexical candidate can be only the authored side of
    // an unexpanded generated surface. When the completion contains no other
    // kind of gap and no displayable definition, preserve the partial local
    // binding while grading the missing generated member as a boundary.
    let macro_module_boundary = diagnostics.iter().any(|diagnostic| {
        diagnostic.kind == "UnsupportedMacroGeneratedModule"
            && !diagnostic.message.contains("\"macro\":\"include\"")
    });
    let private_macro_module_boundary = macro_expansion_gaps
        .iter()
        .any(|gap| gap.private_module_route);
    let generated_surface_completion = macro_module_boundary
        || callable_generated_surface
        || member_generated_surface
        || qualified_type_generated_surface
        || diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "UnplacedRoutePrefix")
        || !generated_surface_gaps.is_empty();
    let generated_surface_only_completion = generated_surface_completion
        && matches!(&completion, ResolutionCompletion::Incomplete(reasons)
        if !reasons.is_empty() && reasons.iter().all(|reason| match reason {
            crate::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                generated_surface_gaps.contains(semantic)
                    || semantic.operation_local_number().is_some()
                    || callable_generated_surface
                    || member_generated_surface
                    || qualified_type_generated_surface
            }
            crate::analyzer::resolution::ResolutionIncompleteReason::OpenBoundary { .. } => {
                callable_generated_surface
                    || (member_generated_surface && diagnostics.iter().any(|diagnostic| {
                        diagnostic.kind == "UnsupportedMacroGeneratedSurface"
                    }))
            }
            _ => false,
        }));
    // Keep the specific structured reason beside the boundary status so
    // census consumers distinguish unsupported macro/attribute surfaces from
    // external crates.
    let generated_surface_evidence = generated_surface_only_completion
        && ((callable_generated_surface && (generated_item_surface || macro_module_boundary))
            || (macro_module_boundary && private_macro_module_boundary)
            || member_generated_surface
            || qualified_type_generated_surface
            || !generated_surface_gaps.is_empty())
        && diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.kind.as_str(),
                "UnsupportedMacroGeneratedModule"
                    | "UnsupportedMacroGeneratedSurface"
                    | "UnloweredDeclaration"
                    | "GeneratedItemSurface"
            )
        });
    // A macro boundary on an ordinary member lookup leaves the authored
    // member candidate undecided. An explicit generated-item or generated
    // module fact is required before that surface closes the lookup.
    let member_generated_surface_boundary = member_generated_surface
        && (generated_item_surface || !generated_surface_gaps.is_empty() || macro_module_boundary);
    // A macro gate in a different module file is a concrete selected route
    // from this reference to that generated surface. A direct lookup in the
    // file with the undecided module declaration stays open.
    let explicit_macro_gated_import_route = macro_module_boundary
        && macro_expansion_gaps.iter().any(|gap| {
            gap.anchor
                .as_ref()
                .is_some_and(|anchor| anchor.relative_path != site.path)
        });
    let has_external_declared_unindexed_boundary = matches!(
        &completion,
        ResolutionCompletion::Incomplete(reasons)
            if reasons.iter().any(|reason| matches!(
                classify_rust_incomplete_reason(reason, &[]),
                RustIncompleteReasonClass::ExternalBoundary(
                    crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed
                )
            ))
    );
    let generated_surface_boundary = generated_surface_evidence
        && !authored_member_candidate
        && definitions.is_empty()
        && lexical_count == 0
        && (!undecided_macro_module
            || explicit_macro_gated_import_route
            || (member_generated_surface_boundary && !has_external_declared_unindexed_boundary))
        && (!member_generated_surface || member_generated_surface_boundary);
    // An undecided macro module accounts for the unresolved name, so its
    // generic route gap adds nothing. An unrelated generated surface must not
    // erase the evidence for a genuine unplaced prefix.
    let generated_surface_replaces_route_gap =
        generated_surface_boundary || (macro_module_boundary && undecided_macro_module);
    if generated_surface_replaces_route_gap {
        diagnostics.retain(|diagnostic| diagnostic.kind != "UnplacedRoutePrefix");
    }
    if generated_surface_boundary {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_UNSUPPORTED_GENERATED_SURFACE_BOUNDARY_DIAGNOSTIC_KIND
                .to_owned(),
            message: "selected Rust binding stops at a structured macro or attribute surface"
                .to_owned(),
        });
    }
    let inactive_cfg_boundary = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.kind == "InactiveCfgPlacement");
    if inactive_cfg_boundary {
        diagnostics.retain(|diagnostic| {
            diagnostic.kind != "UnplacedRoutePrefix"
                && diagnostic.kind != "UnresolvedConsultedImport"
        });
    }
    if !route_head {
        // The resolver classifies the root of a whole route for every segment
        // site; only the focused first segment is that root.
        diagnostics.retain(|diagnostic| {
            diagnostic.kind
                != brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_WORKSPACE_CRATE_NAMESPACE_DIAGNOSTIC_KIND
                && diagnostic.kind != "MacroModuleHeadUnbound"
                && diagnostic.kind != PACK_DECLARED_EXTERN_REASON
        });
    }
    let mut macro_module_head_unbound = false;
    let status = if external_boundary {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: (!boundary_import_names.is_empty()).then(|| {
                UnindexedClaim::external_boundary_many(boundary_import_names, ClaimSubjectRole::Any)
            }),
            kind: "unindexed_import_boundary".to_owned(),
            message: format!("selected Rust binding reaches an unindexed import: {}", brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_completion_details(&completion, |id| project_identity(&id))),
        });
        DefinitionLookupStatus::UnresolvableImportBoundary
    } else if generated_surface_boundary || inactive_cfg_boundary {
        DefinitionLookupStatus::UnresolvableImportBoundary
    } else if unordered_candidates {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "unordered_candidates".to_owned(),
            message: format!(
                "the language orders none of these candidates over the others (for Rust trait items, rustc E0034: multiple applicable items in scope): {:?}; {}",
                definitions.iter().map(CodeUnit::fq_name).collect::<Vec<_>>(),
                describe_incomplete_binding(&completion, &definition_names, &diagnostic_identities)
            ),
        });
        DefinitionLookupStatus::Ambiguous
    } else if !binding_complete {
        diagnostics.retain(|diagnostic| {
            if diagnostic.kind == "MacroModuleHeadUnbound" {
                macro_module_head_unbound = true;
                false
            } else {
                true
            }
        });
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "incomplete_binding".to_owned(),
            message: if macro_module_head_unbound {
                "the focused Rust path head names a module an item macro declares in this \
                 module; a path head is bound lexically, and a macro-declared module has no \
                 lexical binder"
                    .to_owned()
            } else {
                format!(
                    "selected Rust binding is incomplete: {}",
                    describe_incomplete_binding(
                        &completion,
                        &definition_names,
                        &diagnostic_identities
                    )
                )
            },
        });
        DefinitionLookupStatus::Incomplete
    } else if canonical_target_count > 1 {
        DefinitionLookupStatus::Ambiguous
    } else if definitions.is_empty() {
        if lexical_definition.is_some() {
            DefinitionLookupStatus::Resolved
        } else if examined_answers == 0 {
            // No selected alternative exposed a binding or type observation.
            // Do not turn unexamined type syntax into a proved absence.
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: "unprojected_type_frontier".to_owned(),
                message: "selected Rust reference carries no binding candidate, so its definition frontier was not examined".to_owned(),
            });
            DefinitionLookupStatus::Incomplete
        } else if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "MacroModuleHeadUnbound")
        {
            macro_module_head_unbound = true;
            diagnostics.retain(|diagnostic| {
                diagnostic.kind != "MacroModuleHeadUnbound"
                    && diagnostic.kind
                        != brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_NO_INDEXED_DEFINITION_DIAGNOSTIC_KIND
            });
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: "incomplete_binding".to_owned(),
                message: "the focused Rust path head names a module an item macro declares in this \
                          module; a path head is bound lexically, and a macro-declared module has no \
                          lexical binder"
                    .to_owned(),
            });
            DefinitionLookupStatus::Incomplete
        } else if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == PACK_DECLARED_EXTERN_REASON)
        {
            // An active pack declares this root, so it left the workspace: the
            // path head is an import boundary, as it was before the resolver
            // classified roots.
            diagnostics.retain(|diagnostic| {
                diagnostic.kind
                    != brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_NO_INDEXED_DEFINITION_DIAGNOSTIC_KIND
            });
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_UNINDEXED_IMPORT_BOUNDARY_DIAGNOSTIC_KIND
                    .to_owned(),
                message: "the focused Rust path head names no module this workspace compiles"
                    .to_owned(),
            });
            DefinitionLookupStatus::UnresolvableImportBoundary
        } else if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_WORKSPACE_CRATE_NAMESPACE_DIAGNOSTIC_KIND)
        {
            // The focused head token, not the expanded reference expression.
            let head = site
                .focus_start_byte
                .checked_sub(site.range.start_byte)
                .zip(site.focus_end_byte.checked_sub(site.range.start_byte))
                .and_then(|(start, end)| site.text.get(start..end))
                .map_or_else(
                    // The site text is trimmed and `build_reference_site` accepts any
                    // offsets, so the focus can fall outside it; name no head then.
                    || "the focused head".to_owned(),
                    |head| format!("`{head}`"),
                );
            for diagnostic in &mut diagnostics {
                if diagnostic.kind == brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_WORKSPACE_CRATE_NAMESPACE_DIAGNOSTIC_KIND {
                    let crate_name = diagnostic.message.clone();
                    diagnostic.message = format!(
                        "{head} names the Rust crate `{crate_name}` in this workspace; a crate root is a \
                         namespace, not a single indexed declaration"
                    );
                }
            }
            DefinitionLookupStatus::NoDefinition
        } else {
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: "no_indexed_definition".to_owned(),
                message: "the selected Rust binding has no source-backed definition".to_owned(),
            });
            DefinitionLookupStatus::NoDefinition
        }
    } else if definitions.len() == 1 && lexical_definition.is_none() {
        DefinitionLookupStatus::Resolved
    } else if definitions.len() == 1 && lexical_definition.is_some() {
        DefinitionLookupStatus::Ambiguous
    } else {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "ambiguous_definition".to_owned(),
            message: "selected Rust binding resolved to multiple workspace definitions".to_owned(),
        });
        DefinitionLookupStatus::Ambiguous
    };
    diagnostics.retain(|diagnostic| {
        diagnostic.kind != PACK_DECLARED_EXTERN_REASON
            && diagnostic.kind != "MacroModuleHeadUnbound"
    });
    // The resolver names a crate-root head on every empty binding. Only a
    // head that stays an undefined namespace keeps that diagnostic; a head
    // that also reached a definition or candidates is not a bare namespace.
    if !(status == DefinitionLookupStatus::NoDefinition && definitions.is_empty()) {
        diagnostics.retain(|diagnostic| {
            diagnostic.kind != brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_WORKSPACE_CRATE_NAMESPACE_DIAGNOSTIC_KIND
        });
    }
    let mut attribute_frontier_evidence = answers
        .iter()
        .flat_map(|answer| answer.retained_gap_frontiers.iter().copied())
        .filter(|frontier| frontier.kind.is_attribute_macro_frontier())
        .collect::<Vec<_>>();
    attribute_frontier_evidence
        .sort_unstable_by_key(|frontier| (frontier.semantic, frontier.kind.evidence_name()));
    attribute_frontier_evidence.dedup();
    attribute_frontier_evidence.sort_unstable_by_key(|frontier| {
        (
            project_identity(&frontier.semantic),
            frontier.kind.evidence_name(),
        )
    });
    let mut emitted = std::collections::BTreeSet::new();
    if attribute_frontier_closure.is_none() {
        for frontier in attribute_frontier_evidence {
            let reason = frontier.kind.evidence_name();
            // Only a generated-item record covers a short generated-item message.
            if frontier.kind
                == brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedRustGapFrontierKind::GeneratedItemSurface
            {
                emitted.insert(frontier.semantic);
            }
            diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
                kind: reason.to_owned(),
                // #6112: diagnostic JSON keys stay stable across feature unification.
                message: key_sorted_json(serde_json::json!({
                    "evidence": [{
                        "gap_kind": reason,
                        "native_macro_invocation": false,
                        "reason": reason,
                        "semantic": project_identity(&frontier.semantic),
                    }]
                })),
            });
        }
    }
    if let Some(closure) = attribute_frontier_closure {
        let (kind, reason, mut frontiers) = match closure {
            AttributeFrontierClosure::WrittenInherentMethod(frontiers) => (
                "attribute_macro_frontier_cannot_change_inherent_dispatch",
                "attribute macro frontier cannot change inherent dispatch",
                frontiers,
            ),
            AttributeFrontierClosure::ExternalMacro(frontiers) => (
                "attribute_macro_frontier_cannot_change_external_macro_binding",
                "attribute macro frontier cannot change external macro binding",
                frontiers,
            ),
            AttributeFrontierClosure::ExplicitExternalImport(frontiers) => (
                "attribute_macro_frontier_cannot_change_explicit_import_binding",
                "attribute macro frontier cannot change explicit import binding",
                frontiers,
            ),
        };
        frontiers.sort_unstable_by_key(|frontier| {
            (
                project_identity(&frontier.semantic),
                frontier.kind.evidence_name(),
            )
        });
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: kind.to_owned(),
            message: key_sorted_json(serde_json::json!({
                "evidence": frontiers.iter().map(|frontier| serde_json::json!({
                    "gap_kind": frontier.kind.evidence_name(),
                    "semantic": project_identity(&frontier.semantic),
                })).collect::<Vec<_>>(),
                "reason": reason,
            })),
        });
    }
    if generated_surface_evidence && status == DefinitionLookupStatus::Incomplete {
        let incomplete = diagnostics
            .iter()
            .position(|diagnostic| diagnostic.kind == "incomplete_binding")
            .expect("an incomplete generated surface has an incomplete-binding diagnostic");
        let diagnostic = diagnostics.remove(incomplete);
        diagnostics.insert(0, diagnostic);
    }
    if status == DefinitionLookupStatus::Ambiguous
        && !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "ambiguous_definition")
        && definitions.len() > 1
    {
        diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "ambiguous_definition".to_owned(),
            message: "selected Rust binding resolved to multiple workspace definitions".to_owned(),
        });
    }
    let mut snapshot_stops = answers
        .iter()
        .flat_map(|answer| answer.snapshot_stops.iter().copied())
        .collect::<Vec<_>>();
    snapshot_stops.sort_unstable();
    snapshot_stops.dedup();
    let mut frozen_reasons = answers
        .iter()
        .flat_map(|answer| answer.frozen_reasons.iter().copied())
        .collect::<Vec<_>>();
    frozen_reasons.sort_unstable_by_key(|entry| entry.semantic);
    frozen_reasons.dedup();
    assert!(
        frozen_reasons
            .windows(2)
            .all(|pair| pair[0].semantic != pair[1].semantic),
        "one semantic cannot have conflicting frozen labels"
    );
    let consulted_import_gap = matches!(
        status,
        DefinitionLookupStatus::Incomplete | DefinitionLookupStatus::Ambiguous
    ) && (has_unresolved_consulted_import
        || has_inventory_import_conflict
        || answers
            .iter()
            .any(|answer| answer.has_rust_import_precedence_conflict)
        || matches!(
            &completion,
            ResolutionCompletion::Incomplete(reasons)
                if reasons.iter().any(|reason| matches!(
                    reason,
                    crate::analyzer::resolution::ResolutionIncompleteReason::CyclicExpansion(_)
                ))
        )
        || diagnostics
            .iter()
            .any(|diagnostic| match diagnostic.kind.as_str() {
                "UnsupportedImportTarget" | "UnsupportedGlobConflictVisibility" => true,
                "UnknownActivation" => {
                    serde_json::from_str::<serde_json::Value>(&diagnostic.message)
                        .ok()
                        .and_then(|value| value["evidence"].as_array().cloned())
                        .is_some_and(|evidence| {
                            evidence.iter().any(|item| item["import_ordinal"].is_i64())
                        })
                }
                _ => false,
            }));
    let mut lookup_reasons = Vec::new();
    if macro_module_head_unbound {
        lookup_reasons.push(DefinitionLookupReason::MacroModuleHeadUnbound);
    } else if binding_complete
        && examined_answers == 0
        && status == DefinitionLookupStatus::Incomplete
    {
        lookup_reasons.push(DefinitionLookupReason::UnprojectedTypeFrontier);
    }
    if consulted_import_gap {
        lookup_reasons.push(DefinitionLookupReason::ConsultedImportGap);
    }
    // All applicable producer reasons participate in one lexical minimum,
    // independent of answer or evidence order. Closed frontiers are excluded.
    let completion = completion.with_gap_origins(&gap_origins);
    let selection_reason = selection_reason
        .into_iter()
        .chain((!generated_surface_gaps.is_empty()).then_some("GeneratedItemSurface"))
        .chain(open_attribute_frontier_reasons.iter().copied())
        .chain((!macro_expansion_gaps.is_empty()).then_some("UnsupportedMacroGeneratedSurface"))
        .chain(open_macro_frontier.then_some("explicit_macro_invocation"))
        .chain(macro_module_head_unbound.then_some("MacroModuleHeadUnbound"))
        .chain((binding_complete && examined_answers == 0).then_some("unprojected_type_frontier"))
        .min()
        .or_else(|| {
            brokk_bifrost_analysis::analyzer::native_points::selection_reason_from_completion(
                &completion,
            )
        });
    // After every decision that reads `diagnostics`, so only presentation changes.
    remove_covered_surface_messages(
        &mut diagnostics,
        &generated_surface_gaps,
        &emitted,
        project_identity,
    );
    // Every helper above reads the bare completion. The typed origin of a
    // stored gap is attached only to the evidence the lookup publishes, where
    // `incomplete_reads` certifies a gap by it.
    DefinitionLookupOutcome {
        selection_reason: (status == DefinitionLookupStatus::Incomplete)
            .then_some(selection_reason)
            .flatten(),
        selected_sites,
        inventory_evidence: None,
        incomplete_evidence: Some(DefinitionLookupEvidence {
            completion,
            snapshot_stops,
            frozen_reasons,
            reasons: lookup_reasons,
        }),
        modeled_definitions: Vec::new(),
        status,
        reference: Some(site.clone()),
        definitions,
        lexical_definition,
        diagnostics,
    }
}

fn generated_surface_message(semantic: &str) -> String {
    key_sorted_json(serde_json::json!({
        "evidence": [{
            "reason": "GeneratedItemSurface",
            "semantic": semantic,
        }]
    }))
}

/// Drops a short `GeneratedItemSurface` record whose cause an emitted
/// attribute-frontier record already carries with more evidence (#21177).
fn remove_covered_surface_messages(
    diagnostics: &mut Vec<DefinitionLookupDiagnostic>,
    gaps: &std::collections::BTreeSet<SemanticId>,
    emitted: &std::collections::BTreeSet<SemanticId>,
    project: impl Fn(&SemanticId) -> String,
) {
    // Different internal witnesses can share a public identity. Suppress a
    // short message only if every witness it represents has richer evidence.
    let mut covered = HashMap::new();
    for gap in gaps {
        let message = generated_surface_message(&project(gap));
        *covered.entry(message).or_insert(true) &= emitted.contains(gap);
    }
    diagnostics.retain(|item| {
        item.kind != "GeneratedItemSurface" || covered.get(&item.message) != Some(&true)
    });
}

fn adapt_type_value(
    query: BoundedReceiverQuery<'_>,
    rust: &RustAnalyzer,
    value: SelectedRustCallerReferenceOutcome<SelectedRustTypeProjection>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> TypeLookupOutcome {
    let site = query.site;
    match value {
        SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile => complete_type(
            site,
            TypeLookupStatus::Unavailable,
            "unsupported_caller_profile",
            "the selected Rust caller profile is not supported by native resolution",
            TypeLookupTargetKind::ValueExpression,
        )
        .into_complete_value(),
        SelectedRustCallerReferenceOutcome::Operation(outcome) => match outcome {
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(_)) => {
                complete_type(
                    site,
                    TypeLookupStatus::Unavailable,
                    "native_reference_missing",
                    "the structured Rust reference site is absent from selected native facts",
                    TypeLookupTargetKind::ValueExpression,
                )
                .into_complete_value()
            }
            SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) => adapt_type_answer(query, rust, answer, operation),
            SelectedResolutionOperationOutcome::Unavailable(reason) => complete_type(
                site,
                TypeLookupStatus::Unavailable,
                "native_unavailable",
                format!("selected Rust type operation is unavailable: {reason:?}"),
                TypeLookupTargetKind::ValueExpression,
            )
            .into_complete_value(),
            SelectedResolutionOperationOutcome::Stale(reason) => complete_type(
                site,
                TypeLookupStatus::Unavailable,
                "native_stale",
                format!("selected Rust type operation is stale: {reason:?}"),
                TypeLookupTargetKind::ValueExpression,
            )
            .into_complete_value(),
            SelectedResolutionOperationOutcome::Cancelled(_) => complete_type(
                site,
                TypeLookupStatus::Cancelled,
                "cancelled",
                "selected Rust type operation was cancelled",
                TypeLookupTargetKind::ValueExpression,
            )
            .into_complete_value(),
        },
    }
}

fn adapt_type_answer(
    query: BoundedReceiverQuery<'_>,
    rust: &RustAnalyzer,
    answers: Vec<SelectedRustReferenceAnswer<SelectedRustTypeProjection>>,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> TypeLookupOutcome {
    for answer in &answers {
        brokk_bifrost_analysis::analyzer::native_points::join_selected_binding_stop(
            query.analyzer,
            answer.resolution.binding().completion(),
            &[],
        );
    }
    let site = query.site;
    let diagnostic_identities = answers
        .iter()
        .flat_map(|answer| {
            answer
                .projection
                .diagnostic_identities
                .iter()
                .chain(answer.diagnostic_identities.iter())
        })
        .cloned()
        .collect::<BTreeMap<_, _>>();
    let project_identity = |semantic: SemanticId| {
        diagnostic_identities.get(&semantic).cloned().unwrap_or_else(|| brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_diagnostic_identity("semantic", None, None, None))
    };

    let local_declaration = match answers.as_slice() {
        [answer] if answer.definitions.is_empty() => match answer.lexical_definitions.as_slice() {
            [definition] => Some(definition.clone()),
            _ => None,
        },
        _ => None,
    };
    let mut diagnostics = Vec::new();
    let mut canonical_types = BTreeMap::<(SemanticId, TypeLayers), (String, Vec<CodeUnit>)>::new();
    let mut typed_complete = true;
    let mut target_kind = None;
    let mut projected_answers = 0usize;
    for answer in &answers {
        diagnostics.extend(
            answer
                .projection
                .named_reasons
                .iter()
                .map(|(kind, message)| TypeLookupDiagnostic {
                    kind: (*kind).to_owned(),
                    message: message.clone(),
                }),
        );
        if reference_answer_has_no_candidate(&answer.resolution) {
            continue;
        }
        // A member-owner projection names the declaration whose members a
        // literal writes, not the type of the expression that writes them:
        // `Enum::Variant { .. }` has type `Enum` and writes `Variant`'s
        // fields. The owner path carries distinct projection outputs on one
        // occurrence, so a type query reads the type frontier and leaves the
        // member-owner frontier to the field lookup that asked for it.
        if answer.resolution.observed_type_identity().is_none()
            && !answer.resolution.projections().is_empty()
            && answer
                .resolution
                .projections()
                .iter()
                .all(|projection| projection.kind() == BindingProjectionKind::TargetMemberOwnerType)
        {
            continue;
        }
        projected_answers += 1;
        let observed_identity = answer.resolution.observed_type_identity();
        let (alternative_kind, selected_projection_kind, projection_kinds) =
            if observed_identity.is_some() {
                (
                    TypeLookupTargetKind::TypeReference,
                    Some(BindingProjectionKind::TargetTypeIdentity),
                    vec![BindingProjectionKind::TargetTypeIdentity],
                )
            } else {
                projection_target_kind(answer.resolution.projections())
            };
        target_kind = Some(match target_kind {
            Some(existing) if existing != alternative_kind => TypeLookupTargetKind::ValueExpression,
            _ => alternative_kind,
        });
        let mut selected_frontier_count = 0usize;
        if answer.resolution.projections().is_empty() && observed_identity.is_none() {
            typed_complete = false;
            diagnostics.push(TypeLookupDiagnostic {
                kind: "missing_type_projection".to_owned(),
                message: "selected Rust reference has no typed projection metadata".to_owned(),
            });
        }
        if !matches!(
            answer.resolution.binding().completion(),
            ResolutionCompletion::Complete
        ) {
            typed_complete = false;
            diagnostics.push(TypeLookupDiagnostic {
                kind: "incomplete_binding".to_owned(),
                message: "selected Rust binding is incomplete; its type is not exact".to_owned(),
            });
        }
        let output_slots = answer
            .resolution
            .projections()
            .iter()
            .filter(|projection| Some(projection.kind()) == selected_projection_kind)
            .map(|projection| projection.output_slot())
            .chain(observed_identity);
        for output_slot in output_slots {
            let Some(frontier) = answer
                .resolution
                .projected_frontiers()
                .iter()
                .find(|frontier| frontier.slot() == output_slot)
            else {
                typed_complete = false;
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "missing_typed_frontier".to_owned(),
                    message: format!(
                        "selected Rust projection {:?} has no output frontier",
                        selected_projection_kind
                    ),
                });
                continue;
            };
            selected_frontier_count += 1;
            if !matches!(frontier.completion(), ResolutionCompletion::Complete) {
                typed_complete = false;
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "incomplete_typed_frontier".to_owned(),
                    message: format!(
                        "selected Rust type frontier is incomplete: {}",
                        brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::public_completion_details(frontier.completion(), project_identity)
                    ),
                });
            }
            let generic_shape = answer.resolution.projected_type_shapes().iter().find(|shape| {
                shape.output_slot() == output_slot && shape.nodes().iter().any(|node| {
                    matches!(node.form(), brokk_bifrost_resolution::resolution::FactProjectedTypeNodeForm::Applied(_))
                })
            });
            if let Some(shape) = generic_shape {
                let rendered_shape =
                    brokk_bifrost_analysis::analyzer::native_points::render_type_shape_with(
                        shape,
                        |node, rendered| {
                            use brokk_bifrost_resolution::resolution::FactProjectedTypeNodeForm;
                            let head = || {
                                answer
                                    .projection
                                    .intrinsic_types
                                    .iter()
                                    .find(|descriptor| descriptor.identity() == node.identity())
                                    .map(|descriptor| descriptor.spelling().to_owned())
                                    .or_else(|| {
                                        answer.projection.nominal_types.iter().find_map(
                                            |(identity, definition)| {
                                                if *identity != node.identity() {
                                                    return None;
                                                }
                                                match definition {
                                                    SelectedRustSourceDefinition::Unit(unit, _) => {
                                                        Some(unit.fq_name())
                                                    }
                                                    _ => None,
                                                }
                                            },
                                        )
                                    })
                            };
                            let text = match node.form() {
                                FactProjectedTypeNodeForm::Leaf => head()?,
                                FactProjectedTypeNodeForm::Alias(child) => {
                                    rendered.get(child)?.clone()
                                }
                                FactProjectedTypeNodeForm::Applied(arguments) => {
                                    let arguments = arguments
                                        .iter()
                                        .map(|argument| rendered.get(argument).cloned())
                                        .collect::<Option<Vec<_>>>()?;
                                    format!("{}<{}>", head()?, arguments.join(", "))
                                }
                                _ => return None,
                            };
                            render_type_spelling(&text, node.layers)
                        },
                    );
                if let Some(fqn) = rendered_shape
                    && shape.supported()
                    && matches!(shape.completion(), ResolutionCompletion::Complete)
                {
                    canonical_types
                        .entry((output_slot, TypeLayers::NONE))
                        .or_insert((fqn, Vec::new()));
                    continue;
                }
                typed_complete = false;
                diagnostics.push(TypeLookupDiagnostic {
                    kind: "unsupported_substituted_type_shape".into(),
                    message: "selected Rust generic type shape is incomplete".into(),
                });
            }
            for value in frontier.possible_values() {
                let layers = value.ty().layers();
                if layers.indirection() != layers.references() {
                    typed_complete = false;
                    diagnostics.push(TypeLookupDiagnostic {
                        kind: "unsupported_type_indirection".into(),
                        message: format!("unsupported Rust type indirection: {layers:?}"),
                    });
                    continue;
                }
                let identity = value.ty().identity();
                if let Some(descriptor) = answer
                    .projection
                    .intrinsic_types
                    .iter()
                    .find(|descriptor| descriptor.identity() == identity)
                {
                    let fqn = render_type_spelling(descriptor.spelling(), layers)
                        .expect("reference layers");
                    canonical_types
                        .entry((identity, layers))
                        .or_insert((fqn, Vec::new()));
                    continue;
                }
                let Some(source_definition) = answer
                    .projection
                    .nominal_types
                    .iter()
                    .find(|(candidate, _)| *candidate == identity)
                    .map(|(_, definition)| definition)
                else {
                    typed_complete = false;
                    diagnostics.push(TypeLookupDiagnostic {
                        kind: "missing_nominal_type_definition".to_owned(),
                        message: format!(
                            "selected Rust type identity {} has no source definition",
                            project_identity(identity)
                        ),
                    });
                    continue;
                };
                match source_definition {
                    SelectedRustSourceDefinition::Unit(unit, _) => {
                        let fqn = render_type_spelling(&unit.fq_name(), layers)
                            .expect("reference layers");
                        canonical_types
                            .entry((identity, layers))
                            .or_insert_with(|| (fqn, Vec::new()))
                            .1
                            .push(unit.clone());
                    }
                    SelectedRustSourceDefinition::Lexical(definition) => {
                        typed_complete = false;
                        diagnostics.push(TypeLookupDiagnostic {
                        kind: "unsupported_lexical_type_definition".to_owned(),
                        message: format!(
                            "selected Rust type identity has lexical source evidence but no nominal CodeUnit: {definition:?}"
                        ),
                    });
                    }
                    SelectedRustSourceDefinition::WithoutUnit {
                        source_file,
                        declaration_range,
                    } => {
                        typed_complete = false;
                        diagnostics.push(TypeLookupDiagnostic {
                            kind: "unsupported_unit_less_type_definition".to_owned(),
                            message: format!(
                                "selected Rust type identity is declared where the parser published no CodeUnit: {source_file:?} {declaration_range:?}"
                            ),
                        });
                    }
                    // A language universe entry (`i64`) is a type with no
                    // source declaration at all.
                    SelectedRustSourceDefinition::UniverseEntry => {
                        typed_complete = false;
                        diagnostics.push(TypeLookupDiagnostic {
                            kind: "unsupported_unit_less_type_definition".to_owned(),
                            message: format!(
                                "selected Rust type identity {} is a language universe entry with no source declaration", project_identity(identity)
                            ),
                        });
                    }
                }
            }
        }
        if selected_frontier_count == 0 && !answer.resolution.projections().is_empty() {
            typed_complete = false;
        }
        if projection_kinds.len() > 1 {
            diagnostics.push(TypeLookupDiagnostic {
            kind: "ambiguous_type_projection_kind".to_owned(),
            message: format!(
                "selected Rust reference has projection kinds {projection_kinds:?}; only {selected_projection_kind:?} was projected"
            ),
        });
        }
    }
    let canonical_type_count = canonical_types.len();
    let mut canonical_keys = canonical_types
        .keys()
        .map(|(identity, layers)| (project_identity(*identity), layers.indirection()))
        .collect::<Vec<_>>();
    canonical_keys.sort_unstable();
    let mut types = BTreeMap::<String, Vec<CodeUnit>>::new();
    for (fqn, definitions) in canonical_types.into_values() {
        types.entry(fqn).or_default().extend(definitions);
    }
    for definitions in types.values_mut() {
        definitions.sort_unstable();
        definitions.dedup();
    }
    let mut types = types
        .into_iter()
        .map(|(fqn, definitions)| TypeLookupType {
            fqn,
            definitions,
            semantic_model_id: None,
        })
        .collect::<Vec<_>>();
    let status = if !typed_complete {
        TypeLookupStatus::Incomplete
    } else if projected_answers == 0 {
        // No selected alternative exposed a type producer or observation.
        diagnostics.push(TypeLookupDiagnostic {
            kind: "unprojected_type_frontier".to_owned(),
            message: "selected Rust reference carries no typed projection, so its type frontier was not examined".to_owned(),
        });
        TypeLookupStatus::Incomplete
    } else if types.is_empty() {
        // The type frontier was examined and named nothing. Say so: the status
        // alone cannot tell a proved absence from a route that never looked,
        // and the decided-negative guard reads the kind, not the status.
        diagnostics.push(TypeLookupDiagnostic {
            kind: brokk_bifrost_analysis::analyzer::usages::get_definition::RUST_NO_TYPED_PROJECTION_DIAGNOSTIC_KIND
                .to_owned(),
            message: "the selected Rust type frontier was complete and named no type".to_owned(),
        });
        TypeLookupStatus::NoType
    } else if canonical_type_count == 1 {
        TypeLookupStatus::Resolved
    } else {
        diagnostics.push(TypeLookupDiagnostic {
            kind: "ambiguous_type".to_owned(),
            message: format!(
                "selected Rust typed projections retain multiple canonical types: keys={canonical_keys:?}, displayed={:?}",
                types.iter().map(|ty| &ty.fqn).collect::<Vec<_>>()
            ),
        });
        TypeLookupStatus::Ambiguous
    };
    if status == TypeLookupStatus::Resolved
        && let [candidate] = types.as_mut_slice()
        && let Some(definition) = local_declaration.as_ref()
        && let Some(alias_fqn) =
            rust_local_type_alias_display_fqn(query, rust, definition, operation)
    {
        // Keep the written local alias as the type's display name while the
        // candidate definitions retain the canonical target used by member
        // resolution.
        candidate.fqn = alias_fqn;
    }
    TypeLookupOutcome {
        status,
        reference: Some(site.clone()),
        types,
        diagnostics,
        target_kind: target_kind.unwrap_or(TypeLookupTargetKind::ValueExpression),
    }
}

fn rust_local_type_alias_display_fqn(
    query: BoundedReceiverQuery<'_>,
    rust: &RustAnalyzer,
    definition: &brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition,
    operation: &mut dyn RustSelectedOperation<'_>,
) -> Option<String> {
    assert!(
        definition
            .source_file
            .as_ref()
            .is_none_or(|file| file == query.file),
        "local Rust binding belongs to another source file: {:?}",
        definition.source_file
    );
    let tree = query.tree?;
    let range = &definition.declaration_range;
    let mut declaration = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    while !matches!(
        declaration.kind(),
        "let_declaration" | "parameter" | "closure_parameter"
    ) {
        declaration = declaration.parent()?;
    }
    let alias_type = declaration.child_by_field_name("type")?;
    if !matches!(
        alias_type.kind(),
        "type_identifier" | "scoped_type_identifier" | "scoped_identifier"
    ) {
        return None;
    }
    let site = brokk_bifrost_core::analyzer::usages::reference_site::resolve_reference_site(
        &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest {
            file: query.file.clone(),
            line: None,
            column: None,
            start_byte: Some(alias_type.start_byte()),
            end_byte: Some(alias_type.end_byte()),
        },
        query.source,
        Some(tree.root_node()),
    )
    .ok()?;
    let resolution = resolve_rust_definition_in_operation(
        BoundedReceiverQuery {
            site: &site,
            ..query
        },
        operation,
    );
    let BoundedResolution::Complete { value, .. } = resolution else {
        return None;
    };
    let [alias] = value.definitions.as_slice() else {
        return None;
    };
    (value.status == DefinitionLookupStatus::Resolved && rust.is_type_alias(alias))
        .then(|| alias.fq_name().to_owned())
}

pub(crate) fn render_type_spelling(spelling: &str, layers: TypeLayers) -> Option<String> {
    if layers.indirection() != layers.references() {
        return None;
    }
    let mut rendered = String::new();
    for mutable in layers.reference_mutability().rev() {
        rendered.push_str(if mutable { "&mut " } else { "&" });
    }
    rendered.push_str(spelling);
    Some(rendered)
}

struct CompleteOutcome<T>(T);

impl<T> CompleteOutcome<T> {
    fn into_complete_value(self) -> T {
        self.0
    }

    fn into_complete_resolution(self) -> BoundedResolution<T> {
        BoundedResolution::Complete {
            value: self.0,
            work: ReceiverAnalysisWork::default(),
        }
    }
}

impl CompleteOutcome<DefinitionLookupOutcome> {
    fn with_reason(mut self, reason: DefinitionLookupReason) -> Self {
        self.0.add_incomplete_reason(reason);
        self
    }

    fn with_selection_reason(mut self, reason: &'static str) -> Self {
        assert_eq!(self.0.status, DefinitionLookupStatus::Incomplete);
        self.0.selection_reason = Some(reason);
        self
    }
}

// Predicates stay at their lifecycle sites: these constructors share only
// the stop diagnostic and projection, never the ordering of authority reads.
struct RustPointPreflightStop {
    kind: &'static str,
    message: &'static str,
}

const RUST_IDENTITY_AUTHORITY_UNAVAILABLE: RustPointPreflightStop = RustPointPreflightStop {
    kind: "native_identity_authority_unavailable",
    message: "selected Rust declaration identity inputs are not authoritative",
};
const RUST_SOURCE_MISMATCH: RustPointPreflightStop = RustPointPreflightStop {
    kind: "native_source_mismatch",
    message: "supplied Rust reference text is not backed by the admitted selected source",
};

impl RustPointPreflightStop {
    fn definition(
        &self,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        unavailable_definition(StopCause::Provider, site, self.kind, self.message)
            .into_complete_resolution()
    }

    fn value_type(
        &self,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    ) -> BoundedResolution<TypeLookupOutcome> {
        complete_type(
            site,
            TypeLookupStatus::Unavailable,
            self.kind,
            self.message,
            TypeLookupTargetKind::ValueExpression,
        )
        .into_complete_resolution()
    }
}

fn unavailable_definition(
    cause: StopCause,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    kind: impl Into<String>,
    message: impl Into<String>,
) -> CompleteOutcome<DefinitionLookupOutcome> {
    definition_with_cause(
        site,
        DefinitionLookupStatus::Unavailable,
        kind,
        message,
        cause,
    )
}

fn complete_definition(
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    status: DefinitionLookupStatus,
    kind: impl Into<String>,
    message: impl Into<String>,
) -> CompleteOutcome<DefinitionLookupOutcome> {
    definition_with_cause(site, status, kind, message, StopCause::Provider)
}

fn definition_with_cause(
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    status: DefinitionLookupStatus,
    kind: impl Into<String>,
    message: impl Into<String>,
    cause: StopCause,
) -> CompleteOutcome<DefinitionLookupOutcome> {
    let mut outcome = DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: None,
        incomplete_evidence: None,
        modeled_definitions: Vec::new(),
        status,
        reference: Some(site.clone()),
        definitions: Vec::new(),
        lexical_definition: None,
        diagnostics: vec![DefinitionLookupDiagnostic {
            claim: None,
            kind: kind.into(),
            message: message.into(),
        }],
    };
    if status == DefinitionLookupStatus::Unavailable {
        outcome.add_incomplete_reason(DefinitionLookupReason::Execution(cause));
    }
    assert!(
        status != DefinitionLookupStatus::Unavailable
            || outcome
                .incomplete_evidence
                .as_ref()
                .and_then(|e| e.execution_cause())
                .is_some()
    );
    CompleteOutcome(outcome)
}

fn complete_type(
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    status: TypeLookupStatus,
    kind: impl Into<String>,
    message: impl Into<String>,
    target_kind: TypeLookupTargetKind,
) -> CompleteOutcome<TypeLookupOutcome> {
    CompleteOutcome(TypeLookupOutcome {
        status,
        reference: Some(site.clone()),
        types: Vec::new(),
        diagnostics: vec![TypeLookupDiagnostic {
            kind: kind.into(),
            message: message.into(),
        }],
        target_kind,
    })
}

#[cfg(any(test, feature = "test-support"))]
impl<'analyzer> RustDefinitionOperationFactory<'analyzer> {
    pub(crate) fn open_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome<
            'analyzer,
        >,
    > {
        Ok(
            match self.open_concrete_for_test(cancellation)? {
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Ready(operation)
                }
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(reason) => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Unavailable(reason)
                }
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason) => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Stale(reason)
                }
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled => {
                    brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome::Cancelled
                }
            },
        )
    }
    /// The same operation the factory opens for production callers, with the
    /// concrete outcome master's tests drive `ready` and macro state through.
    pub(crate) fn open_concrete_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<
            'analyzer,
            'analyzer,
        >,
    >{
        self.open_concrete_for_test_with_producer(
            cancellation,
            Arc::new(RustSelectedCallContextProducer {
                analyzer: self.analyzer,
            }),
        )
    }

    fn open_concrete_for_test_with_producer(
        &self,
        cancellation: &CancellationToken,
        producer: Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedLanguageCallContextProducer + 'analyzer>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'analyzer, 'analyzer>,
    >{
        self.open_concrete_for_test_with_certifier(
            cancellation,
            producer,
            Arc::new(
                brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                    &self.rust.inner,
                ),
            ),
        )
    }

    fn open_concrete_for_test_with_certifier(
        &self,
        cancellation: &CancellationToken,
        producer: Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedLanguageCallContextProducer + 'analyzer>,
        certifier: Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedAnalyzerServices + 'analyzer>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome<'analyzer, 'analyzer>,
    >{
        let _perf_open = brokk_bifrost_core::profiling::scope("perf_dispatch::factory_open");
        if self.overlay_inputs.get().is_none() {
            note_rust_definition_overlay_preparation();
            let inputs = match self
                .rust
                .inner
                .selected_rust_resolution_overlay_inputs(self.snapshots.as_ref(), cancellation)?
            {
                SelectedResolutionOverlayInputsOutcome::Ready {
                    masks,
                    content_mounts,
                } => RustDefinitionOverlayInputs {
                    masks,
                    content_mounts,
                },
                SelectedResolutionOverlayInputsOutcome::Unavailable(reason) => {
                    return Ok(brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(reason));
                }
                SelectedResolutionOverlayInputsOutcome::Stale(reason) => {
                    return Ok(brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason));
                }
                SelectedResolutionOverlayInputsOutcome::Cancelled => {
                    return Ok(brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled);
                }
            };
            assert!(
                self.overlay_inputs.set(inputs).is_ok(),
                "selected Rust batch overlay inputs initialize once"
            );
        }
        let overlay_inputs = self
            .overlay_inputs
            .get()
            .expect("selected Rust batch overlay inputs were initialized");
        note_rust_definition_operation_open();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            self.rust.inner.analyzer_store().as_ref(),
        );
        let input = self
            .rust
            .selected_resolution_operation_input(
                self.snapshots.as_ref(),
                &self.languages,
                &overlay_inputs.masks,
            )
            .with_content_mounts(overlay_inputs.content_mounts.clone())
            .with_language_call_context(
                producer,
                Arc::new(
                    brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(
                        self.analyzer,
                    ),
                ),
                certifier,
            )
            .with_classification_models(
                brokk_bifrost_analysis::analyzer::i_analyzer::request_classification_models(
                    self.analyzer,
                ),
            );
        store.open_selected_resolution_operation(input, cancellation).map(
            |outcome| match outcome {
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(mut operation) => {
                if macro_frontier_cache_enabled() { operation.install_macro_frontier_reads(Box::new(self.analyzer)); }
                brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation)
            }
            other => other,
        })
    }
}

#[cfg(test)]
mod definition_only_outcome_tests {
    use super::CANCEL_DURING_DEFINITION_ADAPTATION;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupOutcome, DefinitionLookupRequest, DefinitionLookupStatus,
        resolve_definition_only_batch_with_source_tree,
    };
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::sync::Arc;

    fn lookup(
        source: &str,
        name: &str,
        cancellation: Option<&CancellationToken>,
    ) -> DefinitionLookupOutcome {
        let (fixture, rust) =
            super::super::test_support::inline_source_project("callable_outcome", source);
        let file = fixture.file("src/lib.rs");
        let start = source.rfind(name).unwrap();
        resolve_definition_only_batch_with_source_tree(
            &rust,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + name.len()),
            }],
            file,
            Arc::from(source),
            None,
            cancellation,
        )
        .pop()
        .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16329: cancellation during callable adaptation was erased"
    )]
    fn definition_only_callable_preserves_mid_adaptation_cancellation() {
        let token = CancellationToken::new();
        CANCEL_DURING_DEFINITION_ADAPTATION.with(|cancel| cancel.set(true));
        let result = lookup(
            "struct S; impl S { fn run(&self) {} } fn f(x: S) { x.run(); }",
            "run",
            Some(&token),
        );
        assert!(token.is_cancelled(), "adaptation hook must run");
        assert_eq!(
            result.status,
            DefinitionLookupStatus::Cancelled,
            "{result:#?}"
        );
        assert!(
            result.diagnostics.iter().any(|d| d.kind == "cancelled"),
            "{result:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16329: ambiguous trait methods lost candidates in definition-only mode"
    )]
    fn definition_only_callable_preserves_ambiguous_trait_candidates() {
        let source = "struct S; trait A { fn run(&self); } trait B { fn run(&self); } impl A for S { fn run(&self) {} } impl B for S { fn run(&self) {} } fn f(x: S) { x.run(); }";
        let result = lookup(source, "run", None);
        assert_eq!(
            result.status,
            DefinitionLookupStatus::Ambiguous,
            "{result:#?}"
        );
        assert!(result.definitions.len() >= 2, "{result:#?}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.kind == "unordered_candidates"),
            "{result:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16329: incomplete callable binding lost its structured reason"
    )]
    fn definition_only_callable_preserves_incomplete_reason() {
        let source = "pub trait Base { fn base() -> Self; } pub trait Sub: Base + external::Unknown {} pub fn made<T: Sub>() -> T { T::base() }";
        let result = lookup(source, "base", None);
        assert_eq!(
            result.status,
            DefinitionLookupStatus::Incomplete,
            "{result:#?}"
        );
        assert!(
            result
                .incomplete_evidence
                .as_ref()
                .is_some_and(|e| matches!(&e.completion, super::ResolutionCompletion::Incomplete(reasons) if !reasons.is_empty())),
            "{result:#?}"
        );
    }
}
