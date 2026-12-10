//! Workspace-input and Rust source-listing reads whose signatures use only L1
//! vocabulary.
//!
//! Deferred: `replace_configuration_input` (takes the store-owned
//! `WorkspaceConfigurationInput`); `semantic_pack_active_set` and
//! `replace_semantic_pack_active_set` (`SemanticPackActiveSet`,
//! `SemanticPackActiveReference`); `rust_source_listing_complete_on_connection`
//! (`&Connection`); `dependency_file_evidence`, `dependency_file_locations` and
//! `selected_dependency_evidence_digest` (store-owned `EvidenceReadRecorder`).
//! `publish_rust_source_listing` and `sync_workspace_inputs_with_rust_listing` are in
//! `brokk_bifrost_resolution::store_rust_go_api`.

use crate::{
    bounded_listing::BoundedTreeRecord,
    error::Result,
    snapshot::{PinnedWorkspaceInputRow, WorkspaceSnapshotId},
};
use brokk_bifrost_core::analyzer::{Language, project::Project};

/// Storage-neutral workspace-input and Rust source-listing reads.
#[doc(hidden)]
pub trait StoreWorkspaceInputsApi: Send + Sync {
    /// Reacquire membership and optional configuration before exact reuse.
    fn workspace_inputs_match_project(
        &self,
        project: &dyn Project,
        snapshot: &WorkspaceSnapshotId,
        language: Language,
    ) -> Result<bool>;
    fn pinned_workspace_input_rows(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<PinnedWorkspaceInputRow>>;
    fn rust_listing_certificates_differ(
        &self,
        left: &WorkspaceSnapshotId,
        right: &WorkspaceSnapshotId,
    ) -> Result<bool>;
    fn rust_source_listing_complete(
        &self,
        snapshot: &WorkspaceSnapshotId,
        derivation_identity: [u8; 32],
    ) -> Result<bool>;
    fn rust_source_listing_bounded_record(
        &self,
        snapshot: &WorkspaceSnapshotId,
        derivation_identity: [u8; 32],
    ) -> Result<Option<BoundedTreeRecord>>;
    fn rust_source_listing_failures(
        &self,
        snapshot: &WorkspaceSnapshotId,
        derivation_identity: [u8; 32],
    ) -> Result<Option<Vec<(String, String)>>>;
}
