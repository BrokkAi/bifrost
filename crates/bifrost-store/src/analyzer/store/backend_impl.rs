//! Concrete provider for the neutral store backend.
use super::{
    AnalyzerStore, analyzer_db_path, api_impls::StoreIdentitiesImpl, epoch,
    gc::AnalyzerGcCoordinator,
};
use brokk_bifrost_core::{
    analyzer::{Language, config::AnalyzerConfig},
    cache_gc::{ForceGcError, GcOutcome},
    retention_budget::RetentionBudget,
};
use brokk_bifrost_resolution::{
    backend::{AnalyzerStoreGcApi, CONTRACT_INSTANCE, GcCoordinator, StoreBackend},
    store_api::AnalyzerStoreApi,
};
use brokk_bifrost_store_api::{error::Result, gc::StoreGcApi, traits::StoreIdentities};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicU8},
};

impl StoreGcApi for AnalyzerStore {
    fn maybe_gc_for_analyzer(
        &self,
        repo: &git2::Repository,
        root: &Path,
    ) -> std::result::Result<GcOutcome, String> {
        super::cache_gc::maybe_gc_for_analyzer(self, repo, root)
    }
    fn force_gc_for_analyzer(
        &self,
        repo: &git2::Repository,
        root: &Path,
    ) -> std::result::Result<GcOutcome, ForceGcError> {
        super::cache_gc::force_gc_for_analyzer(self, repo, root)
    }
}
struct BoundGcCoordinator {
    // Field order ensures workers are cancelled and joined before the store drops.
    coordinator: AnalyzerGcCoordinator,
    store: Arc<AnalyzerStore>,
}
impl GcCoordinator for BoundGcCoordinator {
    fn schedule(&self, root: &Path) {
        self.coordinator.schedule(root, Arc::clone(&self.store));
    }
}
struct DisabledGcCoordinator(AnalyzerGcCoordinator);
impl GcCoordinator for DisabledGcCoordinator {
    fn schedule(&self, _root: &Path) {
        let _coordinator = &self.0;
    }
}
impl AnalyzerStoreGcApi for AnalyzerStore {
    fn new_gc_coordinator(self: Arc<Self>, automatic: bool) -> Arc<dyn GcCoordinator> {
        if !automatic {
            return Arc::new(DisabledGcCoordinator(AnalyzerGcCoordinator::disabled()));
        }
        Arc::new(BoundGcCoordinator {
            coordinator: AnalyzerGcCoordinator::default(),
            store: self,
        })
    }
}
struct StoreBackendImpl;
static BACKEND: &dyn StoreBackend = &StoreBackendImpl;
impl brokk_bifrost_resolution::backend::RetainedRustOperationFrame
    for super::resolution_operation::RetainedRustOperationFrame
{
    fn as_store_frame(&self) -> &dyn std::any::Any {
        self
    }
}
impl StoreBackend for StoreBackendImpl {
    fn rust_demand_installer(
        &self,
    ) -> brokk_bifrost_resolution::language_support::NativeDemandInstaller {
        super::resolution_operation::rust_demand::RUST_DEMAND_INSTALLER
    }
    fn csharp_demand_installer(
        &self,
    ) -> Option<brokk_bifrost_resolution::language_support::NativeDemandInstaller> {
        #[cfg(any(test, feature = "test-support"))]
        {
            Some(super::resolution_operation::csharp_demand::CSHARP_DEMAND_INSTALLER)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            None
        }
    }
    fn rust_declaration_placement_provider(
        &self,
    ) -> &'static dyn brokk_bifrost_resolution::declaration_placements::DeclarationPlacementProvider
    {
        &super::rust_crates::declaration_placements::RUST_DECLARATION_PLACEMENT_PROVIDER
    }
    fn rust_macro_source_rows(
        &self,
    ) -> brokk_bifrost_resolution::language_support::SelectedMacroSourceRowsHandle {
        brokk_bifrost_resolution::language_support::SelectedMacroSourceRowsHandle::new_opaque(
            &super::resolution_operation::StoreMacroSourceRows(
                &super::source_facts::rust::RustMacroSourceRows,
            ),
        )
    }

    fn enter_retained_rust_operation_frame(
        &self,
    ) -> Box<dyn brokk_bifrost_resolution::backend::RetainedRustOperationFrame> {
        Box::new(super::resolution_operation::RetainedRustOperationFrame::enter())
    }
    fn retained_rust_operation_frame_allows_deferred_open(
        &self,
        frame: &dyn brokk_bifrost_resolution::backend::RetainedRustOperationFrame,
    ) -> bool {
        frame
            .as_store_frame()
            .downcast_ref::<super::resolution_operation::RetainedRustOperationFrame>()
            .is_some_and(
                super::resolution_operation::RetainedRustOperationFrame::allows_deferred_open,
            )
    }
    fn retained_rust_operation_frame_active(&self) -> bool {
        super::resolution_operation::retained_rust_operation_frame_active()
    }
    fn rust_selected_operation_active(&self) -> bool {
        super::resolution_operation::rust_selected_operation_active()
    }
    fn writer_attribution_snapshot(
        &self,
    ) -> brokk_bifrost_store_api::writer_attribution::WriterAttribution {
        super::writer::attribution::snapshot()
    }
    fn open_persistent_with_config(
        &self,
        path: &Path,
        config: &AnalyzerConfig,
        budget: &RetentionBudget,
    ) -> Result<Arc<dyn AnalyzerStoreApi>> {
        Ok(Arc::new(AnalyzerStore::open_persistent_with_config(
            path, config, budget,
        )?))
    }
    fn open_ephemeral_with_config(
        &self,
        config: &AnalyzerConfig,
        budget: &RetentionBudget,
    ) -> Result<Arc<dyn AnalyzerStoreApi>> {
        Ok(Arc::new(AnalyzerStore::open_ephemeral_with_config(
            config, budget,
        )?))
    }
    fn open_for_workspace(
        &self,
        root: &Path,
        budget: &RetentionBudget,
    ) -> Result<Arc<dyn AnalyzerStoreApi>> {
        Ok(Arc::new(AnalyzerStore::open_for_workspace(root, budget)?))
    }
    fn analyzer_db_path(&self, root: &Path) -> PathBuf {
        analyzer_db_path(root)
    }
    fn disabled_gc_coordinator(&self) -> Arc<dyn GcCoordinator> {
        Arc::new(DisabledGcCoordinator(AnalyzerGcCoordinator::disabled()))
    }
    fn identities(&self) -> &'static dyn StoreIdentities {
        &StoreIdentitiesImpl
    }
    fn base_epoch_for(&self, language: Language, grammar: &tree_sitter::Language) -> &'static str {
        epoch::base_epoch_for(language, grammar)
    }
    fn module_member_mutation_producer_epoch(&self) -> &'static str {
        epoch::module_member_mutation_producer_epoch()
    }
    fn parse_maven_xml(
        &self,
        source: &str,
    ) -> Option<brokk_bifrost_resolution::maven_xml::XmlNode> {
        super::maven_xml::parse_xml(source)
    }
}
fn check_contract_instance(expected_contract: *const AtomicU8) {
    assert_eq!(
        expected_contract, &raw const CONTRACT_INSTANCE,
        "brokk-bifrost-store was compiled against a different brokk-bifrost-resolution crate instance"
    );
}
#[unsafe(no_mangle)]
extern "C" fn __brokk_bifrost_store_backend_v1(expected_contract: *const AtomicU8) -> *const () {
    check_contract_instance(expected_contract);
    (&raw const BACKEND).cast::<()>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_resolution::backend::store_backend;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: store backend link symbol must reject foreign brokk-bifrost-resolution crate instance"
    )]
    #[should_panic(expected = "different brokk-bifrost-resolution crate instance")]
    fn foreign_contract() {
        static FOREIGN: AtomicU8 = AtomicU8::new(0);
        check_contract_instance(&raw const FOREIGN);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: foreign frame implementations must not authorize nested Rust overlay selection"
    )]
    fn deferred_open_requires_store_issued_frame_at_outermost_depth() {
        struct FakeFrame;
        impl brokk_bifrost_resolution::backend::RetainedRustOperationFrame for FakeFrame {
            fn as_store_frame(&self) -> &dyn std::any::Any {
                self
            }
        }
        let backend = store_backend();
        let outer = super::super::resolution_operation::RetainedRustOperationFrame::enter();
        assert!(!backend.retained_rust_operation_frame_allows_deferred_open(&FakeFrame));
        assert!(backend.retained_rust_operation_frame_allows_deferred_open(&outer));
        {
            let inner = super::super::resolution_operation::RetainedRustOperationFrame::enter();
            assert!(!backend.retained_rust_operation_frame_allows_deferred_open(&inner));
            assert!(!backend.retained_rust_operation_frame_allows_deferred_open(&outer));
        }
        assert!(backend.retained_rust_operation_frame_allows_deferred_open(&outer));
    }

    #[test]
    fn backend_contract_and_gc_ownership() {
        check_contract_instance(&raw const CONTRACT_INSTANCE);
        assert_eq!(
            __brokk_bifrost_store_backend_v1(&raw const CONTRACT_INSTANCE),
            (&raw const BACKEND).cast::<()>()
        );
        let backend = store_backend();
        let grammar = tree_sitter_rust::LANGUAGE.into();
        assert_eq!(
            backend.base_epoch_for(Language::Rust, &grammar),
            epoch::base_epoch_for(Language::Rust, &grammar)
        );
        let store = backend
            .open_ephemeral_with_config(&Default::default(), &RetentionBudget::for_tests())
            .unwrap();
        let weak = Arc::downgrade(&store);
        let disabled = Arc::clone(&store).new_gc_coordinator(false);
        assert_eq!(Arc::strong_count(&store), 1);
        let enabled = Arc::clone(&store).new_gc_coordinator(true);
        enabled.schedule(Path::new("."));
        assert_eq!(Arc::strong_count(&store), 2);
        drop(store);
        drop(enabled);
        assert!(weak.upgrade().is_none());
        disabled.schedule(Path::new("."));
        backend.disabled_gc_coordinator().schedule(Path::new("."));
        assert_eq!(
            backend
                .identities()
                .structural_format_identity(Language::Rust),
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                Language::Rust
            )
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15556: bound GC coordinator drop must join workers before releasing the store"
    )]
    fn bound_drop_joins_worker() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            AnalyzerStore::open_persistent_with_config(
                &dir.path().join("store.db"),
                &Default::default(),
                &RetentionBudget::for_tests(),
            )
            .unwrap(),
        );
        let weak = Arc::downgrade(&store);
        let hold = Arc::new(super::super::gc::WorkerHold::default());
        let coordinator = BoundGcCoordinator {
            coordinator: AnalyzerGcCoordinator::holding_workers_for_test(Arc::clone(&hold)),
            store,
        };
        coordinator.schedule(dir.path());
        hold.wait_until_parked();
        let (tx, rx) = std::sync::mpsc::channel();
        let dropping = std::thread::spawn(move || {
            drop(coordinator);
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(100))
                .is_err()
        );
        hold.release();
        dropping.join().unwrap();
        rx.recv().unwrap();
        assert!(weak.upgrade().is_none());
    }
}
