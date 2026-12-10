//! Link-time store backend and GC ownership contracts.
use crate::store_api::AnalyzerStoreApi;
use brokk_bifrost_core::{
    analyzer::{Language, config::AnalyzerConfig},
    retention_budget::RetentionBudget,
};
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::language_adapter::StoreLanguageAdapter;
use brokk_bifrost_store_api::traits::StoreIdentities;
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::AtomicU8};

#[doc(hidden)]
pub use brokk_bifrost_store_api::gc::GcCoordinator;
#[doc(hidden)]
pub trait AnalyzerStoreGcApi: Send + Sync {
    fn new_gc_coordinator(self: Arc<Self>, automatic: bool) -> Arc<dyn GcCoordinator>;
}
#[doc(hidden)]
pub trait RetainedRustOperationFrame {
    #[doc(hidden)]
    fn as_store_frame(&self) -> &dyn std::any::Any;
}

impl dyn RetainedRustOperationFrame + '_ {
    #[doc(hidden)]
    pub fn open_deferred<'store, 'project, 'selection>(
        &self,
        store: &'store dyn AnalyzerStoreApi,
        input: crate::operation::open::SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<crate::operation::open::SelectedOperationOpenOutcome<'project>>
    where
        'store: 'project,
    {
        store.open_deferred_rust_selected_operation(self, input, cancellation)
    }
}

#[doc(hidden)]
pub trait StoreBackend: Send + Sync {
    fn rust_demand_installer(&self) -> crate::language_support::NativeDemandInstaller;
    fn csharp_demand_installer(&self) -> Option<crate::language_support::NativeDemandInstaller>;
    fn rust_declaration_placement_provider(
        &self,
    ) -> &'static dyn crate::declaration_placements::DeclarationPlacementProvider;
    fn rust_macro_source_rows(&self) -> crate::language_support::SelectedMacroSourceRowsHandle;

    fn enter_retained_rust_operation_frame(&self) -> Box<dyn RetainedRustOperationFrame>;
    fn retained_rust_operation_frame_active(&self) -> bool;
    fn retained_rust_operation_frame_allows_deferred_open(
        &self,
        frame: &dyn RetainedRustOperationFrame,
    ) -> bool;
    fn rust_selected_operation_active(&self) -> bool;
    fn writer_attribution_snapshot(
        &self,
    ) -> brokk_bifrost_store_api::writer_attribution::WriterAttribution;
    fn open_persistent_with_config(
        &self,
        db_path: &Path,
        config: &AnalyzerConfig,
        budget: &RetentionBudget,
    ) -> Result<Arc<dyn AnalyzerStoreApi>>;
    fn open_ephemeral_with_config(
        &self,
        config: &AnalyzerConfig,
        budget: &RetentionBudget,
    ) -> Result<Arc<dyn AnalyzerStoreApi>>;
    fn open_for_workspace(
        &self,
        workspace_root: &Path,
        budget: &RetentionBudget,
    ) -> Result<Arc<dyn AnalyzerStoreApi>>;
    fn analyzer_db_path(&self, workspace_root: &Path) -> PathBuf;
    fn disabled_gc_coordinator(&self) -> Arc<dyn GcCoordinator>;
    fn identities(&self) -> &'static dyn StoreIdentities;
    fn base_epoch_for(&self, language: Language, grammar: &tree_sitter::Language) -> &'static str;
    fn module_member_mutation_producer_epoch(&self) -> &'static str;
    fn parse_maven_xml(&self, source: &str) -> Option<crate::maven_xml::XmlNode>;
}
#[doc(hidden)]
pub static CONTRACT_INSTANCE: AtomicU8 = AtomicU8::new(0);
unsafe extern "C" {
    fn __brokk_bifrost_store_backend_v1(expected_contract: *const AtomicU8) -> *const ();
}
#[doc(hidden)]
pub fn store_backend() -> &'static dyn StoreBackend {
    // SAFETY: the provider checks this contract instance and returns a pointer
    // to its static trait-object reference, which lives for the entire process.
    unsafe {
        *__brokk_bifrost_store_backend_v1(&raw const CONTRACT_INSTANCE)
            .cast::<&'static dyn StoreBackend>()
    }
}

/// The producer epoch an adapter publishes under: its override when it names
/// one, else the store's bundle epoch for its language. The store evaluates
/// the lever, so adapters never name a lever-backed value by default.
#[doc(hidden)]
pub fn resolution_producer_epoch<A: StoreLanguageAdapter + ?Sized>(adapter: &A) -> &'static str {
    adapter
        .resolution_producer_epoch_override()
        .unwrap_or_else(|| {
            store_backend()
                .identities()
                .resolution_bundle_epoch(adapter.language())
        })
}
