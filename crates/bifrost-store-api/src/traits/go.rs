//! Go package-context reads and publication whose signatures use only L1
//! vocabulary.
//!
//! Deferred: `close_absent_go_domains` and `go_discovery_domain_inputs`
//! (`GoDiscoveryDomain`, owned by `brokk-bifrost-go`). The other Go and unit-summary
//! capabilities are in `brokk_bifrost_resolution::store_rust_go_api`.

use crate::{
    error::Result,
    go_package_context::{GoContextHeadStatus, GoContextIdentity, GoContextPublicationOutcome},
    snapshot::WorkspaceSnapshotId,
};
use brokk_bifrost_core::CancellationToken;
use std::path::Path;

/// Storage-neutral Go package-context reads and publication.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait GoStoreApi: Send + Sync {
    fn go_context_for_reconciliation(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &[u8; 32],
    ) -> Result<Option<GoContextIdentity>>;
    fn go_context_head_status(
        &self,
        identity: &GoContextIdentity,
        cancellation: &CancellationToken,
    ) -> Result<GoContextHeadStatus>;
    fn go_contexts_for_file(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Vec<(GoContextIdentity, [u8; 32])>>;
    fn go_files_outside_selected_build(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<String>>;
    fn go_owner_context_for_file(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Vec<(GoContextIdentity, [u8; 32])>>;
    fn go_reconciliation_inputs(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context: &GoContextIdentity,
    ) -> Result<(Vec<u8>, bool)>;
    fn go_selected_domain_keys(
        &self,
        snapshot: &WorkspaceSnapshotId,
        base: &[u8; 32],
    ) -> Result<Vec<(String, String)>>;
    fn go_source_inventory_membership_unchanged(
        &self,
        snapshot: &WorkspaceSnapshotId,
        context: &GoContextIdentity,
        root: &Path,
        paths: &[String],
        cancellation: &CancellationToken,
    ) -> Result<bool>;
    fn publish_go_source_context(
        &self,
        snapshot: WorkspaceSnapshotId,
        root: &Path,
        cancellation: &CancellationToken,
    ) -> Result<GoContextPublicationOutcome>;
    fn selected_go_context(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &[u8; 32],
    ) -> Result<Option<GoContextIdentity>>;
}
