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

/// The producer authority expected for one storage language during a seed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SeedWorkspaceEpochs {
    pub lang: String,
    pub analysis: String,
    pub resolution: String,
    pub semantic_ir: Option<String>,
}

/// A reason a set of snapshots could not be adopted as workspace heads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum PublishWorkspaceHeadsRefusal {
    InvalidSnapshot(WorkspaceSnapshotId),
    HeadAlreadyExists(WorkspaceSnapshotId),
    RevisionMissingOrRetiring(WorkspaceSnapshotId),
    /// The revision's generation is no longer the language's current
    /// analysis generation, so current-head discovery would not select it.
    StaleGeneration(WorkspaceSnapshotId),
}

/// Why the source cannot be copied into the requested workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum SeedWorkspaceRefusal {
    InvalidSource,
    SameWorkspace,
    DestinationNotEmpty { table: String },
    SourceMissingOrRetiring(WorkspaceSnapshotId),
    StaleGeneration(WorkspaceSnapshotId),
    ProducerEpochMismatch { lang: String },
    IncompleteSelection(WorkspaceSnapshotId),
    StaleLanguageContext { lang: String },
    PendingCandidate,
    SkippedFamilyWouldReadEmpty { table: String },
    InconsistentSource { table: String },
}

/// A successful headless seed holds the new revisions against collection.
#[derive(Debug)]
#[doc(hidden)]
pub enum SeedWorkspaceOutcome {
    Seeded {
        snapshots: WorkspaceSnapshots,
        pin: crate::revision_pins::RevisionPin,
    },
    Refused(SeedWorkspaceRefusal),
}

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

impl WorkspaceSnapshotId {
    #[doc(hidden)]
    pub fn as_pinned_ref(
        &self,
    ) -> brokk_bifrost_core::analyzer::pinned_reads::PinnedSnapshotRef<'_> {
        brokk_bifrost_core::analyzer::pinned_reads::PinnedSnapshotRef {
            workspace_id: self.workspace_id.as_str(),
            lang: &self.lang,
            generation: self.generation.get(),
            revision: self.revision,
        }
    }
}
