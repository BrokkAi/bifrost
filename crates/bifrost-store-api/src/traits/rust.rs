//! Rust reads whose signatures use only L1 vocabulary.
//!
//! Deferred: `rust_selected_cargo_configuration_at_paths` and
//! `rust_selected_manifest_mounts_at_paths` (`brokk-bifrost-rust` types and
//! `&Connection`), and the `*_on_connection` / `*_for_unit` readers that take
//! `&Connection`. The other Rust capabilities are in
//! `brokk_bifrost_resolution::store_rust_go_api`.

use crate::{
    error::Result,
    rust_drop_inventory::{RustDropInventoryReason, RustDropInventorySubject},
    rust_macro_invocations::RustMacroInvocationsAnswer,
    rust_unit_summaries::*,
    snapshot::{WorkspaceSnapshotId, WorkspaceSnapshots},
};
use brokk_bifrost_core::{analyzer::rust_facts::RustUsageFacts, gitblob::BlobKey};
use brokk_bifrost_semantic_api::analyzer::semantic::{StableDigest, read_ledger::LookupQuestion};
use git2::Oid;

/// Storage-neutral Rust reads.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait RustStoreApi: Send + Sync {
    fn rust_drop_proof_publication_stamp(&self) -> Option<(u64, i64)>;
    fn rust_export_blobs(&self, lang: &str, exported_name: &str) -> Result<Vec<Oid>>;
    fn rust_import_target_blobs(&self, lang: &str, module_path: &str) -> Result<Vec<Oid>>;
    fn rust_parent_import_target_blobs(&self, lang: &str) -> Result<Vec<Oid>>;
    fn rust_include_blobs(&self, lang: &str, file_name: &str) -> Result<Vec<Oid>>;
    fn rust_include_host_blobs(&self, lang: &str) -> Result<Vec<Oid>>;
    fn rust_trait_impl_spellings(
        &self,
        snapshots: &WorkspaceSnapshots,
        key: &BlobKey,
        declaration_id: u32,
        rel_path: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<String>>>;
    fn rust_traits_of_impl(
        &self,
        snapshots: &WorkspaceSnapshots,
        impl_key: &BlobKey,
        impl_declaration_id: u32,
        impl_rel_path: &str,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<(Oid, u32, String)>>>;
    fn rust_types_implementing(
        &self,
        snapshots: &WorkspaceSnapshots,
        key: &BlobKey,
        declaration_id: u32,
        rel_path: &str,
    ) -> Result<Vec<(Oid, u32, String)>>;
    fn rust_usage_facts(&self, key: &BlobKey) -> Result<RustUsageFacts>;
    fn rust_trait_import_aliases(&self, key: &BlobKey, spelling: &str) -> Result<Vec<String>>;
    fn rust_cargo_file_owner_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<RustCargoFileOwners>;
    fn rust_summary_binding_completeness_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingCompletenessRow>>;
    fn rust_summary_binding_prefix_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<(usize, Vec<RustSummaryBindingSurfaceRow>)>>;
    fn rust_summary_certified_binding_surfaces(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<(Vec<String>, Vec<RustSummaryBindingSurfaceRow>)>>;
    fn rust_summary_complete_binding_surfaces(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<Option<Vec<RustSummaryBindingSurfaceRow>>>>;
    fn rust_summary_binding_surface_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingSurfaceRow>>;
    fn rust_summary_importing_file_paths(
        &self,
        snapshots: &WorkspaceSnapshots,
        blob_oid: &str,
        rel_path: &str,
        target_names: &[(String, String)],
    ) -> Result<Vec<String>>;
    fn rust_summary_module_candidate_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        candidates: &[(i64, String)],
    ) -> Result<Vec<RustSummaryModuleCandidateRow>>;
    fn rust_copy_absence_question(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_path: &str,
        blob_oid: &Oid,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<Option<LookupQuestion>>;
    fn rust_drop_inventory_overlay_affects(
        &self,
        snapshots: &WorkspaceSnapshots,
        owning_unit: StableDigest,
        rel_path: &str,
        overlay_oid: &Oid,
    ) -> Result<bool>;
    fn rust_drop_inventory_subject(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_path: &str,
        blob_oid: &Oid,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<std::result::Result<RustDropInventorySubject, RustDropInventoryReason>>;
    fn rust_macro_invocations_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        question: &LookupQuestion,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<RustMacroInvocationsAnswer>;
    fn has_live_partial_non_rs_crate_probes(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool>;
    fn has_rust_crate_path_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        probe_key: &str,
    ) -> Result<bool>;
}
