use crate::snapshot::WorkspaceSnapshotId;

/// A scalar handle. It is meaningful only together with the exact selected
/// snapshot passed to `with_python_runtime_acquisition`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeAcquisitionId(i64);

impl PythonRuntimeAcquisitionId {
    /// Construct the handle returned by a durable provider publication.
    #[doc(hidden)]
    pub fn from_raw(value: i64) -> Self {
        Self(value)
    }

    #[doc(hidden)]
    pub fn get(self) -> i64 {
        self.0
    }
}

/// The durable acquisition and the workspace revision produced by its
/// atomic publication.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeProviderPublication {
    #[doc(hidden)]
    pub acquisition_id: PythonRuntimeAcquisitionId,
    #[doc(hidden)]
    pub snapshot: WorkspaceSnapshotId,
    /// Stable complete provider-input identity. Unlike acquisition_id this
    /// value is safe to include in semantic snapshot/cache identity.
    #[doc(hidden)]
    pub evidence_digest: [u8; 32],
}

use brokk_bifrost_core::analyzer::config::PythonDeclaredEnvironmentConfig;
use brokk_bifrost_semantic_api::analyzer::semantic_model::csmi::CsmiArtifactDigest;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum PythonRuntimeStatus {
    ArchiveVerified,
    Incomplete,
    Unresolved,
    Conflicting,
    Cancelled,
    BytesMatched,
    StubOnly,
    MissingInstalled,
    ContentMismatch,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum PythonRuntimeMemberRole {
    Runtime,
    Stub,
    RuntimeAndStub,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum PythonRuntimeBindingStatus {
    Unresolved,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum PythonRuntimeFrontierKind {
    ExtraInstalledCandidate,
    SourceShadowCandidate,
    CompetingRuntimeProvider,
    NamespaceContributor,
    PackageInitializerEffects,
    CandidatePathCollision,
    CandidateIdentityUnknown,
    MissingInstalledCandidate,
    SymlinkSkipped,
    PathUnreadable,
    ScanLimit,
    ScanDepthLimit,
    ImportPathOrderUnknown,
    ImportHookSemanticsUnknown,
}

/// One configured Python source scope. Invalid or unresolved roots remain as
/// rows with a NULL normalized scope path and are returned as frontiers for
/// every provider request; they are never silently dropped.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeEnvironmentInput {
    #[doc(hidden)]
    pub source_scope: PathBuf,
    #[doc(hidden)]
    pub status: PythonRuntimeStatus,
    #[doc(hidden)]
    pub diagnostic: Option<String>,
    #[doc(hidden)]
    pub artifacts: Vec<PythonRuntimeArtifactInput>,
    #[doc(hidden)]
    pub frontiers: Vec<PythonRuntimeFrontierInput>,
    #[doc(hidden)]
    pub declared_environment: Option<PythonDeclaredEnvironmentConfig>,
    #[doc(hidden)]
    pub project_config: Option<CsmiArtifactDigest>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeArtifactInput {
    /// The exact package URL reported for the archive, when metadata resolved.
    #[doc(hidden)]
    pub purl: Option<String>,
    #[doc(hidden)]
    pub raw_version: Option<String>,
    /// SHA-256 of the original archive bytes, distinct from the acquisition
    /// digest that identifies the complete provider input set.
    #[doc(hidden)]
    pub archive_sha256: Option<String>,
    #[doc(hidden)]
    pub archive_path: PathBuf,
    #[doc(hidden)]
    pub installed_root: PathBuf,
    #[doc(hidden)]
    pub status: PythonRuntimeStatus,
    #[doc(hidden)]
    pub diagnostic: Option<String>,
    #[doc(hidden)]
    pub members: Vec<PythonRuntimeMemberInput>,
    #[doc(hidden)]
    pub providers: Vec<PythonRuntimeProviderInput>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeMemberInput {
    #[doc(hidden)]
    pub archive_member_path: PathBuf,
    #[doc(hidden)]
    pub installed_path: Option<PathBuf>,
    #[doc(hidden)]
    pub member_sha256: Option<String>,
    #[doc(hidden)]
    pub installed_sha256: Option<String>,
    #[doc(hidden)]
    pub installed_bytes_match: Option<bool>,
    #[doc(hidden)]
    pub role: PythonRuntimeMemberRole,
    #[doc(hidden)]
    pub status: PythonRuntimeStatus,
    #[doc(hidden)]
    pub diagnostic: Option<String>,
}

/// An import-name candidate can point to any member in its artifact. Several
/// rows for one name are intentional: ambiguity is evidence, not a reason to
/// pick one provider or prune the others.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeProviderInput {
    #[doc(hidden)]
    pub import_name: String,
    #[doc(hidden)]
    pub member_index: Option<usize>,
    #[doc(hidden)]
    pub status: PythonRuntimeBindingStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeFrontierInput {
    #[doc(hidden)]
    pub kind: PythonRuntimeFrontierKind,
    #[doc(hidden)]
    pub root: PathBuf,
    #[doc(hidden)]
    pub path: Option<PathBuf>,
    #[doc(hidden)]
    pub import_name: Option<String>,
    #[doc(hidden)]
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeScopeAncestor {
    #[doc(hidden)]
    pub path: String,
    #[doc(hidden)]
    pub depth: i64,
}

#[derive(Debug, Clone)]
pub struct PythonRuntimeScopeRow {
    #[doc(hidden)]
    pub environment_id: i64,
    #[doc(hidden)]
    pub source_scope: String,
    #[doc(hidden)]
    pub scope_path: Option<String>,
    #[doc(hidden)]
    pub scope_depth: Option<i64>,
    #[doc(hidden)]
    pub status: String,
    #[doc(hidden)]
    pub diagnostic: Option<String>,
}
#[derive(Debug, Clone)]
pub struct PythonRuntimeProviderCandidateRow {
    #[doc(hidden)]
    pub provider_id: i64,
    #[doc(hidden)]
    pub environment_id: i64,
    #[doc(hidden)]
    pub artifact_id: i64,
    #[doc(hidden)]
    pub member_id: Option<i64>,
    #[doc(hidden)]
    pub import_name: String,
    #[doc(hidden)]
    pub binding_status: String,
    #[doc(hidden)]
    pub purl: Option<String>,
    #[doc(hidden)]
    pub raw_version: Option<String>,
    #[doc(hidden)]
    pub archive_sha256: Option<String>,
    #[doc(hidden)]
    pub archive_path: String,
    #[doc(hidden)]
    pub installed_root: String,
    #[doc(hidden)]
    pub artifact_status: String,
    #[doc(hidden)]
    pub archive_member_path: Option<String>,
    #[doc(hidden)]
    pub installed_path: Option<String>,
    #[doc(hidden)]
    pub member_sha256: Option<String>,
    #[doc(hidden)]
    pub installed_sha256: Option<String>,
    #[doc(hidden)]
    pub installed_bytes_match: Option<bool>,
    #[doc(hidden)]
    pub member_role: Option<String>,
    #[doc(hidden)]
    pub member_status: Option<String>,
}
#[derive(Debug, Clone)]
pub struct PythonRuntimeFrontierRow {
    #[doc(hidden)]
    pub frontier_id: i64,
    #[doc(hidden)]
    pub kind: String,
    #[doc(hidden)]
    pub root_path: String,
    #[doc(hidden)]
    pub path: Option<String>,
    #[doc(hidden)]
    pub import_name: Option<String>,
    #[doc(hidden)]
    pub message: String,
}
#[derive(Debug, Clone)]
pub struct PythonRuntimeArtifactMemberRow {
    #[doc(hidden)]
    pub member_id: i64,
    #[doc(hidden)]
    pub artifact_id: i64,
    #[doc(hidden)]
    pub archive_member_path: String,
    #[doc(hidden)]
    pub installed_path: Option<String>,
    #[doc(hidden)]
    pub member_sha256: Option<String>,
    #[doc(hidden)]
    pub installed_sha256: Option<String>,
    #[doc(hidden)]
    pub installed_bytes_match: Option<bool>,
    #[doc(hidden)]
    pub member_role: String,
    #[doc(hidden)]
    pub status: String,
    #[doc(hidden)]
    pub diagnostic: Option<String>,
}
#[derive(Debug, Clone)]
pub struct PythonRuntimeArtifactInventory {
    #[doc(hidden)]
    pub artifact_id: i64,
    #[doc(hidden)]
    pub purl: Option<String>,
    #[doc(hidden)]
    pub raw_version: Option<String>,
    #[doc(hidden)]
    pub archive_sha256: Option<String>,
    #[doc(hidden)]
    pub archive_path: String,
    #[doc(hidden)]
    pub installed_root: String,
    #[doc(hidden)]
    pub status: String,
    #[doc(hidden)]
    pub members: Vec<PythonRuntimeArtifactMemberRow>,
}
#[derive(Debug)]
pub struct PythonRuntimeLookupRows {
    #[doc(hidden)]
    pub scopes: Vec<PythonRuntimeScopeRow>,
    #[doc(hidden)]
    pub has_scope_ambiguity: bool,
    #[doc(hidden)]
    pub unresolved_scopes: Vec<PythonRuntimeScopeRow>,
    #[doc(hidden)]
    pub candidates: Vec<PythonRuntimeProviderCandidateRow>,
}

/// Workspace configuration path owned by Python runtime selection.
pub const PYTHON_RUNTIME_SELECTION_PATH: &str = ".bifrost/python-runtime-selection.json";
