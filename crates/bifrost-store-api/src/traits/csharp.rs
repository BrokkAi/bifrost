//! C# compilation-decision reads whose signatures use only L1 vocabulary.
//!
//! Deferred: `csharp_owner_environment`, `csharp_selected_compilation_set`,
//! `derive_csharp_compilation_set`, `selected_csharp_compilations` and
//! `csharp_selected_unseen_branch_census` name `CSharpCompilationSetRef`,
//! `CSharpOwnerEnvironment`, `SelectedCSharpCompilations` or
//! `SelectedUnseenBranchCensus` (store-owned); `derive_csharp_compilation_set`
//! also takes `WorkspaceConfigurationInput`.

use crate::{
    blob_declaration::FileVersionDecision,
    csharp_compilation::UnseenBranchFile,
    error::Result,
    snapshot::{GenerationId, WorkspaceId, WorkspaceSnapshotId},
};
use brokk_bifrost_core::{gitblob::BlobKey, hash::HashMap};
use git2::Oid;

/// Storage-neutral C# compilation-decision reads.
#[doc(hidden)]
pub trait CSharpStoreApi: Send + Sync {
    fn csharp_file_version_decision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
    ) -> Result<Option<FileVersionDecision>>;
    fn csharp_missing_decision_count(
        &self,
        workspace: &WorkspaceId,
        generation: GenerationId,
    ) -> Result<u64>;
    fn csharp_referenced_symbols(&self, key: &BlobKey) -> Result<Vec<String>>;
    fn csharp_selected_file_decision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        rel_path: &str,
    ) -> Result<Option<Option<FileVersionDecision>>>;
    fn csharp_selected_refusal_paths(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<HashMap<String, Oid>>;
    fn unseen_branch_files(&self, snapshot: &WorkspaceSnapshotId) -> Result<Vec<UnseenBranchFile>>;
}
