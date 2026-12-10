//! Recorded Cargo lock associations shared by selected Rust consumers.
use std::path::PathBuf;

/// The selected owner/declaration, including the source facts that make the
/// association and its negative cases replayable.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CargoLockAssociationKey {
    pub owner_manifest: PathBuf,
    pub owner_manifest_oid: git2::Oid,
    pub dependency_key: String,
    pub dependency_kind: crate::selected_context::RustCargoDependencyKind,
    pub target_predicate: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CargoLockChecksum {
    Missing,
    Sha256(String),
    Malformed(String),
}

/// The effective source class for a locked package. Other consumers may add
/// source-specific evidence without fabricating a local manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CargoLockSourceKind {
    Path,
    CratesIo,
    AlternativeRegistry,
    Git,
    Unknown,
}

/// One package named by a single unambiguous edge of this exact owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CargoLockedPackage {
    pub key: CargoLockAssociationKey,
    pub lock_path: PathBuf,
    pub lock_oid: git2::Oid,
    pub dependency_reference: String,
    pub name: String,
    pub version: String,
    pub source_kind: CargoLockSourceKind,
    /// Cargo's raw source id; `None` denotes a local path package.
    pub source: Option<String>,
    pub checksum: CargoLockChecksum,
}

/// The exact local manifest selected for a patch candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CargoLocalPatchEvidence {
    pub manifest: PathBuf,
    pub manifest_oid: git2::Oid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CargoLockAssociation {
    LocalPatch {
        package: Box<CargoLockedPackage>,
        evidence: CargoLocalPatchEvidence,
    },
    MissingLockfile,
    InvalidLockfile,
    MissingOwner,
    AmbiguousOwner,
    MissingEdge,
    AmbiguousEdge,
    ConditionalAmbiguity,
    SourceOrVersionMismatch,
    MalformedChecksum,
    UnexpectedChecksum,
}

/// The association for each selected dependency declaration in a workspace.
pub type CargoLockAssociations =
    std::collections::HashMap<CargoLockAssociationKey, CargoLockAssociation>;
