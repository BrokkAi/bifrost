//! Identities and listing evidence for published workspace snapshots.

use brokk_bifrost_core::hash::HashMap;
use git2::Oid;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct WorkspaceId(#[doc(hidden)] pub String);

impl WorkspaceId {
    #[doc(hidden)]
    pub fn for_root(root: &Path) -> Self {
        Self(brokk_bifrost_core::gitblob::workspace_cache_identity(root))
    }

    #[doc(hidden)]
    /// A partial listing must never reconcile under a live root's identity,
    /// or under another session's identity even when their roots coincide.
    pub fn for_session() -> Self {
        use brokk_bifrost_core::analyzer::canonical_hash::{hash_domain_bytes, lower_hex_string};

        Self(lower_hex_string(&hash_domain_bytes(
            b"bifrost-cache-workspace-session-v1",
            uuid::Uuid::new_v4().as_bytes(),
        )))
    }

    #[doc(hidden)]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct WorkspaceSnapshotId {
    #[doc(hidden)]
    pub workspace_id: WorkspaceId,
    #[doc(hidden)]
    pub lang: String,
    #[doc(hidden)]
    pub generation: GenerationId,
    #[doc(hidden)]
    pub revision: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenerationId(#[doc(hidden)] pub i64);

impl brokk_bifrost_core::retention_budget::RetainedBytes for GenerationId {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl GenerationId {
    /// Rehydrate an epoch identity from a schema-checked generation column.
    #[doc(hidden)]
    pub fn from_persisted(value: i64) -> Self {
        assert!(value >= 0, "persisted generations are nonnegative");
        Self(value)
    }

    #[doc(hidden)]
    pub const BOOTSTRAP: Self = Self(0);

    #[doc(hidden)]
    pub const fn get(self) -> i64 {
        self.0
    }
}

#[doc(hidden)]
pub type WorkspaceSnapshots = HashMap<String, WorkspaceSnapshotId>;

/// Workspace snapshots whose source enumeration the producing analyzer
/// observed complete. The definition-inventory enumerator reads at exactly
/// these snapshots, so a completeness fact cannot be paired with another
/// snapshot. A storage language absent from the map has no proven snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct ListedSnapshots(WorkspaceSnapshots);

impl ListedSnapshots {
    /// Only an analyzer that published each snapshot in its own sync and saw
    /// that sync's listing complete may name it here.
    #[doc(hidden)]
    pub fn new(snapshots: WorkspaceSnapshots) -> Self {
        Self(snapshots)
    }

    #[doc(hidden)]
    pub fn snapshots(&self) -> &WorkspaceSnapshots {
        &self.0
    }
}

/// The store-wide sequence value assigned to the first revision of a projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct WorkspaceProjectionIncarnation(i64);

impl WorkspaceProjectionIncarnation {
    /// Rehydrate the incarnation recorded by the workspace projection store.
    #[doc(hidden)]
    pub const fn from_persisted(value: i64) -> Self {
        Self(value)
    }

    #[doc(hidden)]
    pub const fn get(self) -> i64 {
        self.0
    }
}

#[doc(hidden)]
pub type WorkspaceProjectionIncarnations = HashMap<String, WorkspaceProjectionIncarnation>;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[doc(hidden)]
pub enum PinnedWorkspaceInputKind {
    Source,
    Configuration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PinnedWorkspaceInputRow {
    pub input_kind: PinnedWorkspaceInputKind,
    pub rel_path: String,
    pub blob_oid: Oid,
    pub file_present: Option<bool>,
}
