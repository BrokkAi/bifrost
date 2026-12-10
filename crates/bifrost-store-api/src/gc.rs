//! Neutral analyzer-store garbage collection contract.
use brokk_bifrost_core::cache_gc::{ForceGcError, GcOutcome};
use std::path::Path;

#[doc(hidden)]
pub trait StoreGcApi: Send + Sync {
    fn maybe_gc_for_analyzer(
        &self,
        repo: &git2::Repository,
        workspace_root: &Path,
    ) -> Result<GcOutcome, String>;
    fn force_gc_for_analyzer(
        &self,
        repo: &git2::Repository,
        workspace_root: &Path,
    ) -> Result<GcOutcome, ForceGcError>;
}

#[doc(hidden)]
pub trait GcCoordinator: Send + Sync {
    fn schedule(&self, workspace_root: &Path);
}
