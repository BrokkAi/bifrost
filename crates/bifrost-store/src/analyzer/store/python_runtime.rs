//! Durable, snapshot-bound Python runtime provider evidence.
//!
//! The store owns transaction and cancellation boundaries. Semantic readers
//! issue their SQL through `with_python_runtime_acquisition`; result rows live
//! only for that query and no workspace-sized Rust index is retained.

use super::workspace_inputs::WorkspaceConfigurationInputStorage;
pub use brokk_bifrost_store_api::python_runtime::{
    PythonRuntimeArtifactInput, PythonRuntimeBindingStatus, PythonRuntimeEnvironmentInput,
    PythonRuntimeFrontierInput, PythonRuntimeFrontierKind, PythonRuntimeMemberInput,
    PythonRuntimeMemberRole, PythonRuntimeProviderInput, PythonRuntimeScopeAncestor,
    PythonRuntimeStatus,
};

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use brokk_bifrost_core::analyzer::config::{
    PYTHON_DECLARED_PROJECT_CONFIG_CANONICALIZATION_URI, PythonDeclaredConfigInput,
    PythonDeclaredConfigInputRole, PythonDeclaredEditableInstallMode, PythonDeclaredEntryMode,
    PythonDeclaredEnvironmentConfig, PythonDeclaredEnvironmentMode, PythonDeclaredFinderMode,
    PythonDeclaredImportPathMode, PythonDeclaredInterpreter, PythonDeclaredIsolationMode,
    PythonDeclaredLaunchSemantics, PythonDeclaredNativeExtensionMode, PythonDeclaredRootRole,
    PythonDeclaredRootSlot, PythonDeclaredSiteStartupMode,
};
use brokk_bifrost_core::path_normalization::NormalizePath;
use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::CancellationToken;
use crate::analyzer::semantic_model::csmi::{CsmiArtifactDigest, CsmiDigestAlgorithm};

use super::workspace_inputs::{self, WorkspaceInputKind};
use super::{
    AnalyzerStore, Connection, Result, StoreError, WorkspaceConfigurationInput,
    WorkspaceProjectionIncarnation, WorkspaceSnapshotId,
};

const MAX_PUBLICATION_ROWS: usize = 250_000;
const MAX_CELL_BYTES: usize = 1 << 20;
const PYTHON_DECLARED_PROJECT_CONFIG_COVERAGE: &str = "resolver-affecting-config";

pub use brokk_bifrost_store_api::python_runtime::{
    PythonRuntimeAcquisitionId, PythonRuntimeProviderPublication,
};

trait PythonRuntimeStatusStoreExt: Copy {
    fn as_sql(self) -> &'static str;
}
impl PythonRuntimeStatusStoreExt for PythonRuntimeStatus {
    fn as_sql(self) -> &'static str {
        match self {
            Self::ArchiveVerified => "archive_verified",
            Self::Incomplete => "incomplete",
            Self::Unresolved => "unresolved",
            Self::Conflicting => "conflicting",
            Self::Cancelled => "cancelled",
            Self::BytesMatched => "bytes_matched",
            Self::StubOnly => "stub_only",
            Self::MissingInstalled => "missing_installed",
            Self::ContentMismatch => "content_mismatch",
            Self::Unsupported => "unsupported",
        }
    }
}

trait PythonRuntimeMemberRoleStoreExt: Copy {
    fn as_sql(self) -> &'static str;
}
impl PythonRuntimeMemberRoleStoreExt for PythonRuntimeMemberRole {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Stub => "stub",
            Self::RuntimeAndStub => "runtime_stub",
            Self::Other => "other",
        }
    }
}

trait PythonRuntimeBindingStatusStoreExt: Copy {
    fn as_sql(self) -> &'static str;
}
impl PythonRuntimeBindingStatusStoreExt for PythonRuntimeBindingStatus {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Unresolved => "unresolved",
            Self::Conflict => "conflict",
        }
    }
}

trait PythonRuntimeFrontierKindStoreExt: Copy {
    const ALL: [Self; 14];
    fn as_sql(self) -> &'static str;
}
impl PythonRuntimeFrontierKindStoreExt for PythonRuntimeFrontierKind {
    const ALL: [Self; 14] = [
        Self::ExtraInstalledCandidate,
        Self::SourceShadowCandidate,
        Self::CompetingRuntimeProvider,
        Self::NamespaceContributor,
        Self::PackageInitializerEffects,
        Self::CandidatePathCollision,
        Self::CandidateIdentityUnknown,
        Self::MissingInstalledCandidate,
        Self::SymlinkSkipped,
        Self::PathUnreadable,
        Self::ScanLimit,
        Self::ScanDepthLimit,
        Self::ImportPathOrderUnknown,
        Self::ImportHookSemanticsUnknown,
    ];

    fn as_sql(self) -> &'static str {
        match self {
            Self::ExtraInstalledCandidate => "extra_installed_candidate",
            Self::SourceShadowCandidate => "source_shadow_candidate",
            Self::CompetingRuntimeProvider => "competing_runtime_provider",
            Self::NamespaceContributor => "namespace_contributor",
            Self::PackageInitializerEffects => "package_initializer_effects",
            Self::CandidatePathCollision => "candidate_path_collision",
            Self::CandidateIdentityUnknown => "candidate_identity_unknown",
            Self::MissingInstalledCandidate => "missing_installed_candidate",
            Self::SymlinkSkipped => "symlink_skipped",
            Self::PathUnreadable => "path_unreadable",
            Self::ScanLimit => "scan_limit",
            Self::ScanDepthLimit => "scan_depth_limit",
            Self::ImportPathOrderUnknown => "import_path_order_unknown",
            Self::ImportHookSemanticsUnknown => "import_hook_semantics_unknown",
        }
    }
}

pub use brokk_bifrost_resolution::store_jvm_python_api::PythonRuntimeScopeRow;

trait PythonRuntimeScopeRowStoreExt: Sized {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self>;
}
impl PythonRuntimeScopeRowStoreExt for PythonRuntimeScopeRow {
    #[doc(hidden)]
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            environment_id: row.get(0)?,
            source_scope: row.get(1)?,
            scope_path: row.get(2)?,
            scope_depth: row.get(3)?,
            status: row.get(4)?,
            diagnostic: row.get(5)?,
        })
    }
}

pub use brokk_bifrost_resolution::store_jvm_python_api::PythonRuntimeProviderCandidateRow;

trait PythonRuntimeProviderCandidateRowStoreExt: Sized {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self>;
}
impl PythonRuntimeProviderCandidateRowStoreExt for PythonRuntimeProviderCandidateRow {
    #[doc(hidden)]
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            provider_id: row.get(0)?,
            environment_id: row.get(1)?,
            artifact_id: row.get(2)?,
            member_id: row.get(3)?,
            import_name: row.get(4)?,
            binding_status: row.get(5)?,
            purl: row.get(6)?,
            raw_version: row.get(7)?,
            archive_sha256: row.get(8)?,
            archive_path: row.get(9)?,
            installed_root: row.get(10)?,
            artifact_status: row.get(11)?,
            archive_member_path: row.get(12)?,
            installed_path: row.get(13)?,
            member_sha256: row.get(14)?,
            installed_sha256: row.get(15)?,
            installed_bytes_match: read_installed_bytes_match(row, 16)?,
            member_role: row.get(17)?,
            member_status: row.get(18)?,
        })
    }
}

/// Exact equality query for each `PythonRuntimeScopeAncestor`. Call it for
/// every `Path::ancestors` result; never replace it with string-prefix logic.
#[doc(hidden)]
pub const PYTHON_RUNTIME_SCOPE_AT_PATH_SQL: &str =
    "SELECT environment_id, source_scope, scope_path, scope_depth, status, diagnostic
     FROM python_runtime_environments INDEXED BY python_runtime_environments_by_scope
     WHERE acquisition_id = ?1 AND scope_path = ?2";

/// Unknown source roots are global uncertainty for this acquisition and must
/// accompany even a deeper valid scope result.
#[doc(hidden)]
pub const PYTHON_RUNTIME_UNRESOLVED_SCOPES_SQL: &str =
    "SELECT environment_id, source_scope, scope_path, scope_depth, status, diagnostic
     FROM python_runtime_environments INDEXED BY python_runtime_environments_by_scope
     WHERE acquisition_id = ?1 AND scope_path IS NULL";

/// Candidate rows are selected by both the acquisition and exact import name.
/// `?2` is one deepest applicable environment row. Tied rows are queried
/// independently so all alternatives survive. `?1` additionally binds the
/// same acquisition ID in the selected snapshot to prevent cross-snapshot
/// reads even when this SQL is called outside the checked callback.
#[doc(hidden)]
pub const PYTHON_RUNTIME_IMPORT_CANDIDATES_SQL: &str =
    "SELECT provider.provider_id, provider.environment_id, provider.artifact_id,
            provider.member_id, provider.import_name, provider.binding_status,
            artifact.purl, artifact.raw_version, artifact.archive_sha256,
            artifact.archive_path, artifact.installed_root, artifact.status,
            member.archive_member_path, member.installed_path, member.member_sha256,
            member.installed_sha256, member.installed_bytes_match, member.member_role,
            member.status
     FROM python_runtime_import_providers AS provider
       INDEXED BY python_runtime_import_providers_by_import
     JOIN python_runtime_artifacts AS artifact
       ON artifact.artifact_id = provider.artifact_id
      AND artifact.environment_id = provider.environment_id
     LEFT JOIN python_runtime_artifact_members AS member
       ON member.member_id = provider.member_id
      AND member.artifact_id = provider.artifact_id
     WHERE provider.acquisition_id = ?1
       AND provider.environment_id = ?2
       AND provider.import_name = ?3
       AND EXISTS(
         SELECT 1 FROM python_runtime_acquisitions AS acquisition
         WHERE acquisition.acquisition_id = provider.acquisition_id
           AND acquisition.workspace_id = ?4 AND acquisition.lang = ?5
           AND acquisition.generation = ?6 AND acquisition.revision = ?7
       )";

/// All installed runtime artifacts owned by one explicit environment.
/// `?1` is the environment row and `?2` is the checked acquisition handle.
#[doc(hidden)]
pub const PYTHON_RUNTIME_ARTIFACTS_FOR_ENVIRONMENT_SQL: &str =
    "SELECT artifact_id, purl, raw_version, archive_sha256, archive_path,
            installed_root, status
     FROM python_runtime_artifacts INDEXED BY python_runtime_artifacts_by_environment
     WHERE environment_id = ?1 AND acquisition_id = ?2
     ORDER BY artifact_id";

/// Installed roots that belong to both a declared environment and an
/// archive-verified artifact in one acquisition. The acquisition has already
/// been tied to the selected Python snapshot by
/// `with_python_runtime_acquisition`.
#[doc(hidden)]
pub const PYTHON_RUNTIME_DECLARED_ARCHIVE_VERIFIED_INSTALLED_ROOTS_SQL: &str =
    "SELECT DISTINCT artifact.installed_root
     FROM python_runtime_environments AS environment
       INDEXED BY python_runtime_environments_by_scope
     JOIN python_runtime_artifacts AS artifact
       INDEXED BY python_runtime_artifacts_by_environment
       ON artifact.environment_id = environment.environment_id
      AND artifact.acquisition_id = environment.acquisition_id
     JOIN python_runtime_declared_environments AS declared
       INDEXED BY python_runtime_declared_environments_by_environment
       ON declared.environment_id = environment.environment_id
      AND declared.acquisition_id = environment.acquisition_id
     WHERE environment.acquisition_id = ?1
       AND environment.status = 'archive_verified'
       AND artifact.status = 'archive_verified'
     ORDER BY artifact.installed_root";

/// Read only roots backed by a declared, archive-verified environment in the
/// selected acquisition. Normalize their path identity to match ProjectFile's
/// roots, including Windows verbatim prefixes; stored evidence stays unchanged.
/// The returned rows belong to the caller's query.
#[doc(hidden)]
pub fn python_runtime_declared_archive_verified_installed_roots(
    tx: &Connection,
    acquisition_id: PythonRuntimeAcquisitionId,
) -> Result<Vec<PathBuf>> {
    let mut statement =
        tx.prepare_cached(PYTHON_RUNTIME_DECLARED_ARCHIVE_VERIFIED_INSTALLED_ROOTS_SQL)?;
    Ok(statement
        .query_map([acquisition_id.get()], |row| {
            row.get::<_, String>(0)
                .map(|path| PathBuf::from(path).normalize())
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Complete inventory for independent archive and installed-byte
/// revalidation. This is intentionally an indexed point/range query per
/// artifact, not an analyzer-resident member index.
#[doc(hidden)]
pub const PYTHON_RUNTIME_ARTIFACT_MEMBERS_SQL: &str =
    "SELECT member_id, artifact_id, archive_member_path, installed_path,
            member_sha256, installed_sha256, installed_bytes_match,
            member_role, status, diagnostic
     FROM python_runtime_artifact_members INDEXED BY python_runtime_artifact_members_by_acquisition_artifact
     WHERE acquisition_id = ?1 AND artifact_id = ?2";

#[doc(hidden)]
pub const PYTHON_RUNTIME_SCOPE_FRONTIERS_SQL: &str =
    "SELECT frontier_id, kind, root_path, path, import_name, message
     FROM python_runtime_scope_frontiers INDEXED BY python_runtime_frontiers_by_scope
     WHERE acquisition_id = ?1 AND environment_id = ?2 AND import_name = ?3";

#[doc(hidden)]
pub const PYTHON_RUNTIME_UNNAMED_SCOPE_FRONTIERS_SQL: &str =
    "SELECT frontier_id, kind, root_path, path, import_name, message
     FROM python_runtime_scope_frontiers INDEXED BY python_runtime_frontiers_by_scope
     WHERE acquisition_id = ?1 AND environment_id = ?2 AND import_name IS NULL";

/// Resolve a declared environment only when both its scope row and acquisition
/// match. The roots, config inputs and extras are positional JSONB arrays on
/// the same row, ordered by ordinal.
#[doc(hidden)]
pub const PYTHON_RUNTIME_DECLARED_ENVIRONMENT_SQL: &str =
    "SELECT producer_version, resolver_version,
            interpreter_path, interpreter_sha256, interpreter_implementation,
            interpreter_python_version, interpreter_abi, interpreter_platform,
            isolation_mode, site_startup_mode, environment_mode, import_path_mode,
            finder_mode, editable_installs_mode, native_extensions_mode,
            entry_mode, entry_root_slot_id, entry_relative_path,
            working_directory_root_slot_id, working_directory,
            project_config_algorithm, project_config_coverage,
            project_config_canonicalization, project_config_digest,
            json(extras_jsonb), json(inputs_jsonb), json(roots_jsonb)
     FROM python_runtime_declared_environments INDEXED BY python_runtime_declared_environments_by_environment
     WHERE acquisition_id = ?1 AND environment_id = ?2";

pub use brokk_bifrost_resolution::store_jvm_python_api::PythonRuntimeFrontierRow;

trait PythonRuntimeFrontierRowStoreExt: Sized {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self>;
}
impl PythonRuntimeFrontierRowStoreExt for PythonRuntimeFrontierRow {
    #[doc(hidden)]
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let kind: String = row.get(1)?;
        if !PythonRuntimeFrontierKind::ALL
            .iter()
            .any(|candidate| candidate.as_sql() == kind)
        {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                Box::new(StoreError::corrupt(format!(
                    "invalid Python runtime frontier kind {kind:?}"
                ))),
            ));
        }
        Ok(Self {
            frontier_id: row.get(0)?,
            kind,
            root_path: row.get(2)?,
            path: row.get(3)?,
            import_name: row.get(4)?,
            message: row.get(5)?,
        })
    }
}

fn read_installed_bytes_match(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<bool>> {
    match row.get::<_, Option<i64>>(column)? {
        None => Ok(None),
        Some(0) => Ok(Some(false)),
        Some(1) => Ok(Some(true)),
        Some(value) => Err(rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(StoreError::corrupt(format!(
                "invalid Python runtime installed_bytes_match {value}: expected NULL, 0 or 1"
            ))),
        )),
    }
}

pub use brokk_bifrost_resolution::store_jvm_python_api::PythonRuntimeArtifactMemberRow;

trait PythonRuntimeArtifactMemberRowStoreExt: Sized {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self>;
}
impl PythonRuntimeArtifactMemberRowStoreExt for PythonRuntimeArtifactMemberRow {
    #[doc(hidden)]
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let member = Self {
            member_id: row.get(0)?,
            artifact_id: row.get(1)?,
            archive_member_path: row.get(2)?,
            installed_path: row.get(3)?,
            member_sha256: row.get(4)?,
            installed_sha256: row.get(5)?,
            installed_bytes_match: read_installed_bytes_match(row, 6)?,
            member_role: row.get(7)?,
            status: row.get(8)?,
            diagnostic: row.get(9)?,
        };
        validate_member(
            &member.status,
            &member.member_role,
            member.installed_path.as_deref(),
            member.member_sha256.as_deref(),
            member.installed_sha256.as_deref(),
            member.installed_bytes_match,
        )
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                8,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
        Ok(member)
    }
}

struct PythonRuntimeDeclaredEnvironmentRow {
    producer_version: String,
    resolver_version: String,
    interpreter_path: String,
    interpreter_sha256: String,
    interpreter_implementation: String,
    interpreter_python_version: String,
    interpreter_abi: String,
    interpreter_platform: String,
    isolation_mode: String,
    site_startup_mode: String,
    environment_mode: String,
    import_path_mode: String,
    finder_mode: String,
    editable_installs_mode: String,
    native_extensions_mode: String,
    entry_mode: String,
    entry_root_slot_id: String,
    entry_relative_path: String,
    working_directory_root_slot_id: String,
    working_directory: String,
    project_config_algorithm: String,
    project_config_coverage: String,
    project_config_canonicalization: String,
    project_config_digest: String,
    extras_json: String,
    inputs_json: String,
    roots_json: String,
}

impl PythonRuntimeDeclaredEnvironmentRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            producer_version: row.get(0)?,
            resolver_version: row.get(1)?,
            interpreter_path: row.get(2)?,
            interpreter_sha256: row.get(3)?,
            interpreter_implementation: row.get(4)?,
            interpreter_python_version: row.get(5)?,
            interpreter_abi: row.get(6)?,
            interpreter_platform: row.get(7)?,
            isolation_mode: row.get(8)?,
            site_startup_mode: row.get(9)?,
            environment_mode: row.get(10)?,
            import_path_mode: row.get(11)?,
            finder_mode: row.get(12)?,
            editable_installs_mode: row.get(13)?,
            native_extensions_mode: row.get(14)?,
            entry_mode: row.get(15)?,
            entry_root_slot_id: row.get(16)?,
            entry_relative_path: row.get(17)?,
            working_directory_root_slot_id: row.get(18)?,
            working_directory: row.get(19)?,
            project_config_algorithm: row.get(20)?,
            project_config_coverage: row.get(21)?,
            project_config_canonicalization: row.get(22)?,
            project_config_digest: row.get(23)?,
            extras_json: row.get(24)?,
            inputs_json: row.get(25)?,
            roots_json: row.get(26)?,
        })
    }
}

/// Reconstruct the complete declared import contract for exactly one existing
/// environment/acquisition pair. Roots, inputs and extras come from the
/// declaration row's positional JSONB arrays; position is the ordinal.
#[doc(hidden)]
pub fn python_runtime_declared_environment(
    tx: &Connection,
    acquisition_id: i64,
    environment_id: i64,
) -> Result<Option<(PythonDeclaredEnvironmentConfig, CsmiArtifactDigest)>> {
    let Some(row) = tx
        .prepare_cached(PYTHON_RUNTIME_DECLARED_ENVIRONMENT_SQL)?
        .query_row(
            params![acquisition_id, environment_id],
            PythonRuntimeDeclaredEnvironmentRow::from_row,
        )
        .optional()?
    else {
        return Ok(None);
    };
    let (root_slots, config_inputs, extras) =
        decode_declared_arrays(&row.extras_json, &row.inputs_json, &row.roots_json)?;

    let project_config = CsmiArtifactDigest {
        algorithm: parse_declared_digest_algorithm(&row.project_config_algorithm)?,
        coverage: row.project_config_coverage,
        canonicalization: Some(row.project_config_canonicalization),
        value: row.project_config_digest,
    };
    validate_project_config(&project_config)?;

    Ok(Some((
        PythonDeclaredEnvironmentConfig {
            producer_version: row.producer_version,
            resolver_version: row.resolver_version,
            interpreter: PythonDeclaredInterpreter {
                path: PathBuf::from(row.interpreter_path),
                sha256: row.interpreter_sha256,
                implementation: row.interpreter_implementation,
                python_version: row.interpreter_python_version,
                abi: row.interpreter_abi,
                platform: row.interpreter_platform,
            },
            launch: PythonDeclaredLaunchSemantics {
                isolation: parse_declared_isolation_mode(&row.isolation_mode)?,
                site_startup: parse_declared_site_startup_mode(&row.site_startup_mode)?,
                environment: parse_declared_environment_mode(&row.environment_mode)?,
                import_path: parse_declared_import_path_mode(&row.import_path_mode)?,
                finder: parse_declared_finder_mode(&row.finder_mode)?,
                editable_installs: parse_declared_editable_mode(&row.editable_installs_mode)?,
                native_extensions: parse_declared_native_extensions_mode(
                    &row.native_extensions_mode,
                )?,
            },
            entry_point: brokk_bifrost_core::analyzer::config::PythonDeclaredEntryPoint {
                mode: parse_declared_entry_mode(&row.entry_mode)?,
                root_slot_id: row.entry_root_slot_id,
                relative_path: PathBuf::from(row.entry_relative_path),
                working_directory_root_slot_id: row.working_directory_root_slot_id,
                working_directory: PathBuf::from(row.working_directory),
            },
            extras,
            config_inputs,
            root_slots,
        },
        project_config,
    )))
}

/// Component-wise source ancestors, deepest first, including the workspace
/// root as `.`. Paths with absolute roots, parent traversal, or platform
/// prefixes are rejected before they reach SQL.
#[doc(hidden)]
pub fn python_runtime_scope_ancestors(
    source_path: &Path,
) -> Result<Vec<PythonRuntimeScopeAncestor>> {
    if source_path.is_absolute() {
        return Err(StoreError::new(
            "Python runtime source path must be workspace-relative",
        ));
    }
    let mut ancestors = Vec::new();
    for ancestor in source_path.ancestors() {
        let (path, depth) = normalized_scope(ancestor).ok_or_else(|| {
            StoreError::new("Python runtime source path must contain normal relative components")
        })?;
        if ancestors
            .last()
            .is_some_and(|previous: &PythonRuntimeScopeAncestor| previous.path == path)
        {
            continue;
        }
        ancestors.push(PythonRuntimeScopeAncestor {
            path,
            depth: i64::try_from(depth).expect("source path depth fits i64"),
        });
    }
    if ancestors.last().is_none_or(|ancestor| ancestor.path != ".") {
        ancestors.push(PythonRuntimeScopeAncestor {
            path: ".".to_owned(),
            depth: 0,
        });
    }
    Ok(ancestors)
}

/// Reserved configuration row owned by Python runtime publication.
#[doc(hidden)]
pub use brokk_bifrost_store_api::python_runtime::PYTHON_RUNTIME_SELECTION_PATH;

enum RuntimeConfigurationChange {
    Keep,
    Set(WorkspaceConfigurationInput),
    Withdraw,
}

impl AnalyzerStore {
    /// Publish one immutable acquisition atomically with an optional exact
    /// workspace configuration version. The returned ID is an opaque scalar;
    /// readers must pair it with the exact selected snapshot.
    #[doc(hidden)]
    pub fn publish_python_runtime_providers(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration_input: Option<WorkspaceConfigurationInput>,
        evidence_digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        cancellation: &CancellationToken,
    ) -> Result<PythonRuntimeProviderPublication> {
        self.publish_python_runtime_providers_with_active_set(
            base_snapshot,
            incarnation,
            configuration_input,
            evidence_digest,
            environments,
            None,
            None,
            cancellation,
        )
        .map(|(publication, _)| publication)
    }

    /// Commit the selected Python revision and desired model membership together.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn publish_python_runtime_providers_with_active_set(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration_input: Option<WorkspaceConfigurationInput>,
        evidence_digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        desired: Option<super::SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<super::PublishedSemanticPackActiveSet>,
    )> {
        self.commit_python_runtime_selection(
            base_snapshot,
            incarnation,
            configuration_input.map_or(
                RuntimeConfigurationChange::Keep,
                RuntimeConfigurationChange::Set,
            ),
            evidence_digest,
            environments,
            desired,
            not_after,
            cancellation,
        )
    }

    /// Close the runtime-owned input and record exact absence at the new head.
    #[doc(hidden)]
    pub fn withdraw_python_runtime_providers_with_active_set(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        desired: Option<super::SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<super::PublishedSemanticPackActiveSet>,
    )> {
        self.commit_python_runtime_selection(
            base_snapshot,
            incarnation,
            RuntimeConfigurationChange::Withdraw,
            crate::analyzer::canonical_hash::sha256_bytes(b"[]"),
            vec![],
            desired,
            not_after,
            cancellation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_python_runtime_selection(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration: RuntimeConfigurationChange,
        evidence_digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        desired: Option<super::SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<super::PublishedSemanticPackActiveSet>,
    )> {
        let row_count = publication_row_count(&environments)?;
        if row_count > MAX_PUBLICATION_ROWS {
            return Err(StoreError::resource_bound(format!(
                "Python runtime provider publication has {row_count} rows, limit is {MAX_PUBLICATION_ROWS}"
            )));
        }
        for environment in &environments {
            validate_declared_environment_pair(environment)?;
        }
        let base_snapshot = base_snapshot.clone();
        let cancellation = cancellation.clone();
        let csharp_rule_budget = self.retention_budget().clone();
        self.conn.execute(move |conn| -> Result<(PythonRuntimeProviderPublication, Option<super::PublishedSemanticPackActiveSet>)> {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Python runtime provider publication cancelled"));
            }
            let mut _retained_rust_write = None;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(not_after) = not_after { Self::check_activation_write_deadline(not_after)?; }
            if base_snapshot.lang != "python" {
                return Err(StoreError::new(format!(
                    "Python runtime providers require a python workspace snapshot, got {}",
                    base_snapshot.lang
                )));
            }
            super::require_workspace_projection_incarnation(&tx, &base_snapshot, incarnation)?;
            super::require_current_generation(&tx, &base_snapshot.lang, base_snapshot.generation)?;
            let head: Option<i64> = tx.prepare_cached("SELECT revision FROM workspace_heads
                     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3")?.query_row(
                    params![
                        base_snapshot.workspace_id.as_str(),
                        base_snapshot.lang,
                        base_snapshot.generation.0,
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            if head != Some(base_snapshot.revision) {
                return Err(StoreError::stale_resolution(format!(
                    "Python runtime provider base revision {} is not the current workspace head {head:?}",
                    base_snapshot.revision
                )));
            }

            let mut snapshot = base_snapshot.clone();
            let configuration_path = match &configuration {
                RuntimeConfigurationChange::Keep => None,
                RuntimeConfigurationChange::Set(input) => {
                    _retained_rust_write = input.retain(&tx)?;
                    Some(input.relative_path())
                }
                RuntimeConfigurationChange::Withdraw => Some(PYTHON_RUNTIME_SELECTION_PATH),
            };
            if let Some(path) = configuration_path {
                let old: Option<(i64, String)> = tx.prepare_cached("SELECT file_version_id, blob_oid FROM workspace_file_versions
                         WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
                           AND input_kind = 'configuration' AND rel_path = ?4
                           AND valid_until IS NULL")?.query_row(
                        params![
                            base_snapshot.workspace_id.as_str(),
                            base_snapshot.lang,
                            base_snapshot.generation.0,
                            path,
                        ],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let replacement = match &configuration {
                    RuntimeConfigurationChange::Set(input) => Some(input.row()),
                    _ => None,
                };
                let new_oid = replacement.as_ref().map(|row| row.content_oid.to_string());
                if old.as_ref().map(|(_, oid)| oid) != new_oid.as_ref() {
                    if cancellation.is_cancelled() {
                        return Err(StoreError::cancelled("Python runtime provider publication cancelled"));
                    }
                    let closed = old.map(|(id, _)| id).into_iter().collect::<Vec<_>>();
                    let replacement = replacement.as_ref().map(|row| (WorkspaceInputKind::Configuration, row));
                    (snapshot, _) = workspace_inputs::publish_workspace_input_changes(
                        &tx,
                        &csharp_rule_budget,
                        &base_snapshot.workspace_id,
                        &base_snapshot.lang,
                        base_snapshot.generation,
                        head,
                        &closed,
                        replacement.as_slice(),
                        &Default::default(),
                        &Default::default(),
                        None,
                    )?;
                }
            }

            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Python runtime provider publication cancelled"));
            }
            let inserted = tx.prepare_cached("INSERT OR IGNORE INTO python_runtime_acquisitions(
                   workspace_id, lang, generation, revision, evidence_digest
                 ) VALUES(?1, ?2, ?3, ?4, ?5)")?.execute(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    snapshot.revision,
                    evidence_digest.as_slice(),
                ],
            )?;
            let acquisition_id = tx.prepare_cached("SELECT acquisition_id FROM python_runtime_acquisitions
                 WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
                   AND revision = ?4 AND evidence_digest = ?5")?.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    snapshot.revision,
                    evidence_digest.as_slice(),
                ],
                |row| row.get::<_, i64>(0),
            )?;
            if inserted == 1 {
                insert_environments(&tx, acquisition_id, &environments, &cancellation)?;
            }
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Python runtime provider publication cancelled"));
            }
            let published = desired.map(|active_set| {
                let generation = Self::write_semantic_pack_active_set_on(
                    &tx, &active_set, crate::cache_db::now_unix_seconds(),
                )?;
                Ok::<_, StoreError>(super::PublishedSemanticPackActiveSet { generation, active_set })
            }).transpose()?;
            tx.commit()?;
            Ok((PythonRuntimeProviderPublication {
                acquisition_id: PythonRuntimeAcquisitionId::from_raw(acquisition_id),
                snapshot,
                evidence_digest,
            }, published))
        })
    }

    /// Recovery may reuse the failed runtime recipe only while this exact
    /// provider input still belongs to the durable workspace head.
    #[doc(hidden)]
    pub fn matches_python_runtime_recovery(
        &self,
        publication: &PythonRuntimeProviderPublication,
    ) -> Result<bool> {
        let snapshot = &publication.snapshot;
        self.with_python_runtime_acquisition(publication.acquisition_id, snapshot, |tx| {
            let mut stmt = tx.prepare_cached(
                "SELECT EXISTS (
                    SELECT 1 FROM workspace_heads AS head
                    JOIN python_runtime_acquisitions AS acquisition
                      ON acquisition.workspace_id = head.workspace_id
                     AND acquisition.lang = head.lang
                     AND acquisition.generation = head.generation
                     AND acquisition.revision = head.revision
                    WHERE acquisition.acquisition_id = ?1
                      AND acquisition.evidence_digest = ?2
                      AND NOT EXISTS (
                          SELECT 1 FROM python_runtime_acquisitions AS other
                          WHERE other.workspace_id = head.workspace_id
                            AND other.lang = head.lang
                            AND other.generation = head.generation
                            AND other.revision = head.revision
                            AND other.evidence_digest != acquisition.evidence_digest
                      )
                )",
            )?;
            Ok(stmt.query_row(
                params![
                    publication.acquisition_id.get(),
                    publication.evidence_digest.as_slice()
                ],
                |row| row.get(0),
            )?)
        })
    }

    /// Validate the acquisition against the selected Python snapshot and
    /// current analyzer generation, then lend the read transaction to the
    /// semantic reader for its indexed SQL. The transaction pins both the
    /// generation check and every result row to one SQLite snapshot.
    #[doc(hidden)]
    pub fn with_python_runtime_acquisition<T>(
        &self,
        acquisition_id: PythonRuntimeAcquisitionId,
        selected_snapshot: &WorkspaceSnapshotId,
        read: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        if selected_snapshot.lang != "python" {
            return Err(StoreError::stale_resolution(format!(
                "Python runtime acquisition cannot be read through {} snapshot",
                selected_snapshot.lang
            )));
        }
        let mut conn = self.revision_read(&super::WorkspaceSnapshots::from_iter([(
            selected_snapshot.lang.clone(),
            selected_snapshot.clone(),
        )]))?;
        conn.with_read_transaction(|tx| {
        super::require_current_generation(
            tx,
            &selected_snapshot.lang,
            selected_snapshot.generation,
        )?;
        let snapshot_exists: bool = tx
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM workspace_revisions
             WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision = ?4)",
            )?
            .query_row(
                params![
                    selected_snapshot.workspace_id.as_str(),
                    selected_snapshot.lang,
                    selected_snapshot.generation.0,
                    selected_snapshot.revision,
                ],
                |row| row.get(0),
            )?;
        if !snapshot_exists {
            return Err(StoreError::stale_generation(format!(
                "selected Python workspace snapshot revision {} was reclaimed",
                selected_snapshot.revision
            )));
        }
        let acquisition_matches: bool = tx
            .prepare_cached(
                "SELECT EXISTS(
               SELECT 1 FROM python_runtime_acquisitions AS acquisition
               JOIN workspace_revisions AS revision
                 ON revision.workspace_id = acquisition.workspace_id
                AND revision.lang = acquisition.lang
                AND revision.generation = acquisition.generation
                AND revision.revision = acquisition.revision
               WHERE acquisition.acquisition_id = ?1
                 AND acquisition.workspace_id = ?2 AND acquisition.lang = ?3
                 AND acquisition.generation = ?4 AND acquisition.revision = ?5
             )",
            )?
            .query_row(
                params![
                    acquisition_id.get(),
                    selected_snapshot.workspace_id.as_str(),
                    selected_snapshot.lang,
                    selected_snapshot.generation.0,
                    selected_snapshot.revision,
                ],
                |row| row.get(0),
            )?;
        if !acquisition_matches {
            return Err(StoreError::stale_resolution(format!(
                "Python runtime acquisition {} does not belong to the selected workspace snapshot",
                acquisition_id.get()
            )));
        }
        let value = read(tx)?;
        Ok(value)
        })
    }
}

fn publication_row_count(environments: &[PythonRuntimeEnvironmentInput]) -> Result<usize> {
    let mut rows = 1_usize;
    for environment in environments {
        rows = add_publication_rows(rows, 1)?;
        rows = add_publication_rows(rows, environment.frontiers.len())?;
        if let Some(config) = &environment.declared_environment {
            rows = add_publication_rows(rows, 1)?;
            rows = add_publication_rows(rows, config.root_slots.len())?;
            rows = add_publication_rows(rows, config.config_inputs.len())?;
            rows = add_publication_rows(rows, config.extras.len())?;
        }
        for artifact in &environment.artifacts {
            rows = add_publication_rows(rows, 1)?;
            rows = add_publication_rows(rows, artifact.members.len())?;
            rows = add_publication_rows(rows, artifact.providers.len())?;
        }
    }
    Ok(rows)
}

fn add_publication_rows(total: usize, additional: usize) -> Result<usize> {
    total
        .checked_add(additional)
        .ok_or_else(|| StoreError::resource_bound("Python runtime provider row count overflow"))
}

fn insert_environments(
    tx: &Transaction<'_>,
    acquisition_id: i64,
    environments: &[PythonRuntimeEnvironmentInput],
    cancellation: &CancellationToken,
) -> Result<()> {
    for environment in environments {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Python runtime provider publication cancelled",
            ));
        }
        let original_scope = stored_path(&environment.source_scope)?;
        let scope = normalized_scope(&environment.source_scope);
        let (scope_path, scope_depth, status) = match scope {
            Some((path, depth)) => (
                Some(path),
                Some(i64::try_from(depth).expect("scope depth fits i64")),
                environment.status,
            ),
            None => (None, None, PythonRuntimeStatus::Unresolved),
        };
        check_cell(&original_scope)?;
        check_optional_cell(environment.diagnostic.as_deref())?;
        tx.prepare_cached(
            "INSERT INTO python_runtime_environments(
               acquisition_id, source_scope, scope_path, scope_depth, status, diagnostic
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        )?
        .execute(params![
            acquisition_id,
            original_scope,
            scope_path,
            scope_depth,
            status.as_sql(),
            environment.diagnostic,
        ])?;
        let environment_id = tx.last_insert_rowid();
        if let Some(config) = &environment.declared_environment {
            let digest = environment
                .project_config
                .as_ref()
                .expect("paired declared-environment digest was validated before publication");
            insert_declared_environment(
                tx,
                acquisition_id,
                environment_id,
                config,
                digest,
                cancellation,
            )?;
        }
        insert_artifacts(
            tx,
            acquisition_id,
            environment_id,
            environment,
            cancellation,
        )?;
    }
    Ok(())
}

fn insert_declared_environment(
    tx: &Transaction<'_>,
    acquisition_id: i64,
    environment_id: i64,
    config: &PythonDeclaredEnvironmentConfig,
    digest: &CsmiArtifactDigest,
    cancellation: &CancellationToken,
) -> Result<()> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "Python runtime provider publication cancelled",
        ));
    }
    let interpreter_path = declared_path(&config.interpreter.path)?;
    let entry_relative_path = declared_path(&config.entry_point.relative_path)?;
    let working_directory = declared_path(&config.entry_point.working_directory)?;
    let canonicalization = digest
        .canonicalization
        .as_deref()
        .expect("project-config canonicalization was validated before publication");
    let (extras_json, inputs_json, roots_json) = encode_declared_arrays(config)?;
    tx.prepare_cached(
        "INSERT INTO python_runtime_declared_environments(
           environment_id, acquisition_id, producer_version, resolver_version,
           interpreter_path, interpreter_sha256, interpreter_implementation,
           interpreter_python_version, interpreter_abi, interpreter_platform,
           isolation_mode, site_startup_mode, environment_mode, import_path_mode,
           finder_mode, editable_installs_mode, native_extensions_mode,
           entry_mode, entry_root_slot_id, entry_relative_path,
           working_directory_root_slot_id, working_directory,
           project_config_algorithm, project_config_coverage,
           project_config_canonicalization, project_config_digest,
           extras_jsonb, inputs_jsonb, roots_jsonb
         ) VALUES(
           ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
           ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26,
           jsonb(?27), jsonb(?28), jsonb(?29)
         )",
    )?
    .execute(params![
        environment_id,
        acquisition_id,
        config.producer_version,
        config.resolver_version,
        interpreter_path,
        config.interpreter.sha256,
        config.interpreter.implementation,
        config.interpreter.python_version,
        config.interpreter.abi,
        config.interpreter.platform,
        declared_isolation_mode_sql(config.launch.isolation),
        declared_site_startup_mode_sql(config.launch.site_startup),
        declared_environment_mode_sql(config.launch.environment),
        declared_import_path_mode_sql(config.launch.import_path),
        declared_finder_mode_sql(config.launch.finder),
        declared_editable_mode_sql(config.launch.editable_installs),
        declared_native_extensions_mode_sql(config.launch.native_extensions),
        declared_entry_mode_sql(config.entry_point.mode),
        config.entry_point.root_slot_id,
        entry_relative_path,
        config.entry_point.working_directory_root_slot_id,
        working_directory,
        declared_digest_algorithm_sql(digest.algorithm),
        digest.coverage,
        canonicalization,
        digest.value,
        extras_json,
        inputs_json,
        roots_json,
    ])?;
    Ok(())
}

/// Positional JSONB wire format of the arrays folded onto
/// `python_runtime_declared_environments` (migration 0581); position is the
/// ordinal. extras: `[extra, ...]`; inputs: `[[input_id, role, path, sha256],
/// ...]`; roots: `[[semantic_id, role, path, artifact_index|null], ...]`.
/// Publication validates the values (`validate_declared_environment`); the
/// writer only serializes.
fn encode_declared_arrays(
    config: &PythonDeclaredEnvironmentConfig,
) -> Result<(String, String, String)> {
    let extras = serde_json::to_string(&config.extras)
        .map_err(|error| StoreError::new(format!("Python declared extras encode: {error}")))?;
    let inputs = config
        .config_inputs
        .iter()
        .map(|input| {
            Ok(serde_json::json!([
                input.input_id,
                declared_input_role_sql(input.role),
                declared_path(&input.path)?,
                input.sha256,
            ]))
        })
        .collect::<Result<Vec<_>>>()?;
    let roots = config
        .root_slots
        .iter()
        .map(|slot| {
            Ok(serde_json::json!([
                slot.slot_id,
                declared_root_role_sql(slot.role),
                declared_path(&slot.path)?,
                slot.artifact_index,
            ]))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((
        extras,
        serde_json::Value::Array(inputs).to_string(),
        serde_json::Value::Array(roots).to_string(),
    ))
}

type DeclaredArrays = (
    Vec<PythonDeclaredRootSlot>,
    Vec<PythonDeclaredConfigInput>,
    Vec<String>,
);

/// Total, fail-closed decoder of the three persisted arrays. It enforces
/// every invariant the dropped child tables enforced in SQL: cell sizes,
/// roles, SHA-256 shape, per-environment ID uniqueness, `artifact_index` in
/// u32 range, per-array and combined row bounds, and exact element arity.
fn decode_declared_arrays(
    extras_json: &str,
    inputs_json: &str,
    roots_json: &str,
) -> Result<DeclaredArrays> {
    let roots = declared_array(roots_json, "roots")?;
    let inputs = declared_array(inputs_json, "inputs")?;
    let extras = declared_array(extras_json, "extras")?;
    let total = 1_usize
        .saturating_add(roots.len())
        .saturating_add(inputs.len())
        .saturating_add(extras.len());
    if total > MAX_PUBLICATION_ROWS {
        return Err(StoreError::corrupt(format!(
            "Python declared-environment arrays exceed {MAX_PUBLICATION_ROWS} rows: {total}"
        )));
    }

    let mut slot_ids = HashSet::with_capacity(roots.len());
    let mut root_slots = Vec::with_capacity(roots.len());
    for (position, item) in roots.into_iter().enumerate() {
        let [slot_id, role, path, artifact_index] = declared_tuple(item, "root")?;
        let slot_id = declared_cell(slot_id, "root semantic ID")?;
        if !slot_ids.insert(slot_id.clone()) {
            return Err(StoreError::corrupt(format!(
                "duplicate persisted Python declared root semantic ID {slot_id:?}"
            )));
        }
        let role = declared_cell(role, "root role")?;
        let path = declared_cell(path, "root path")?;
        let artifact_index = match artifact_index {
            serde_json::Value::Null => None,
            serde_json::Value::Number(number) => Some(
                number
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or_else(|| {
                        StoreError::corrupt(format!(
                            "persisted Python root artifact index is outside u32 range: {number}"
                        ))
                    })?,
            ),
            other => {
                return Err(StoreError::corrupt(format!(
                    "persisted Python root artifact index is not null or an integer: {other}"
                )));
            }
        };
        root_slots.push(PythonDeclaredRootSlot {
            ordinal: u32::try_from(position).expect("declared root count is bounded"),
            slot_id,
            role: parse_declared_root_role(&role).map_err(corrupt_from)?,
            path: PathBuf::from(path),
            artifact_index,
        });
    }

    let mut input_ids = HashSet::with_capacity(inputs.len());
    let mut config_inputs = Vec::with_capacity(inputs.len());
    for (position, item) in inputs.into_iter().enumerate() {
        let [input_id, role, path, sha256] = declared_tuple(item, "config input")?;
        let input_id = declared_cell(input_id, "config-input ID")?;
        if !input_ids.insert(input_id.clone()) {
            return Err(StoreError::corrupt(format!(
                "duplicate persisted Python declared config-input ID {input_id:?}"
            )));
        }
        let role = declared_cell(role, "config-input role")?;
        let path = declared_cell(path, "config-input path")?;
        let sha256 = declared_cell(sha256, "config-input SHA-256")?;
        validate_digest(Some(&sha256)).map_err(corrupt_from)?;
        config_inputs.push(PythonDeclaredConfigInput {
            ordinal: u32::try_from(position).expect("declared input count is bounded"),
            input_id,
            role: parse_declared_input_role(&role).map_err(corrupt_from)?,
            path: PathBuf::from(path),
            sha256,
        });
    }

    let extras = extras
        .into_iter()
        .map(|item| declared_cell(item, "extra"))
        .collect::<Result<Vec<_>>>()?;
    Ok((root_slots, config_inputs, extras))
}

fn corrupt_from(error: StoreError) -> StoreError {
    StoreError::corrupt(error.to_string())
}

fn declared_array(json: &str, field: &str) -> Result<Vec<serde_json::Value>> {
    let value = serde_json::from_str::<serde_json::Value>(json).map_err(|error| {
        StoreError::corrupt(format!("persisted Python declared {field}: {error}"))
    })?;
    let serde_json::Value::Array(items) = value else {
        return Err(StoreError::corrupt(format!(
            "persisted Python declared {field} is not a JSON array"
        )));
    };
    if items.len() > MAX_PUBLICATION_ROWS {
        return Err(StoreError::corrupt(format!(
            "persisted Python declared {field} has {} entries, limit is {MAX_PUBLICATION_ROWS}",
            items.len()
        )));
    }
    Ok(items)
}

fn declared_tuple<const N: usize>(
    item: serde_json::Value,
    field: &str,
) -> Result<[serde_json::Value; N]> {
    let serde_json::Value::Array(items) = item else {
        return Err(StoreError::corrupt(format!(
            "persisted Python declared {field} is not a JSON array"
        )));
    };
    let len = items.len();
    <[serde_json::Value; N]>::try_from(items).map_err(|_| {
        StoreError::corrupt(format!(
            "persisted Python declared {field} has {len} elements, expected {N}"
        ))
    })
}

/// A string cell of 1..=MAX_CELL_BYTES bytes; every persisted cell is nonempty.
fn declared_cell(value: serde_json::Value, field: &str) -> Result<String> {
    let serde_json::Value::String(value) = value else {
        return Err(StoreError::corrupt(format!(
            "persisted Python declared {field} is not a string"
        )));
    };
    if value.is_empty() || value.len() > MAX_CELL_BYTES {
        return Err(StoreError::corrupt(format!(
            "persisted Python declared {field} has {} bytes, expected 1..={MAX_CELL_BYTES}",
            value.len()
        )));
    }
    Ok(value)
}

fn insert_artifacts(
    tx: &Transaction<'_>,
    acquisition_id: i64,
    environment_id: i64,
    environment: &PythonRuntimeEnvironmentInput,
    cancellation: &CancellationToken,
) -> Result<()> {
    for artifact in &environment.artifacts {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Python runtime provider publication cancelled",
            ));
        }
        validate_digest(artifact.archive_sha256.as_deref())?;
        for value in [
            artifact.purl.as_deref(),
            artifact.raw_version.as_deref(),
            artifact.archive_sha256.as_deref(),
            artifact.diagnostic.as_deref(),
        ] {
            check_optional_cell(value)?;
        }
        let archive_path = stored_path(&artifact.archive_path)?;
        let installed_root = stored_path(&artifact.installed_root)?;
        check_cell(&archive_path)?;
        check_cell(&installed_root)?;
        tx.prepare_cached(
            "INSERT INTO python_runtime_artifacts(
               environment_id, acquisition_id, purl, raw_version, archive_sha256,
               archive_path, installed_root, status, diagnostic
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?
        .execute(params![
            environment_id,
            acquisition_id,
            artifact.purl,
            artifact.raw_version,
            artifact.archive_sha256,
            archive_path,
            installed_root,
            artifact.status.as_sql(),
            artifact.diagnostic,
        ])?;
        let artifact_id = tx.last_insert_rowid();
        let mut member_ids = Vec::with_capacity(artifact.members.len());
        for member in &artifact.members {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "Python runtime provider publication cancelled",
                ));
            }
            let member_sha256 = member.member_sha256.as_deref();
            validate_digest(member_sha256)?;
            validate_digest(member.installed_sha256.as_deref())?;
            check_optional_cell(member.diagnostic.as_deref())?;
            let archive_member_path = stored_normalized_relative_path(&member.archive_member_path)?;
            let installed_path = member
                .installed_path
                .as_deref()
                .map(stored_path)
                .transpose()?;
            validate_member(
                member.status.as_sql(),
                member.role.as_sql(),
                installed_path.as_deref(),
                member_sha256,
                member.installed_sha256.as_deref(),
                member.installed_bytes_match,
            )?;
            check_cell(&archive_member_path)?;
            check_optional_cell(installed_path.as_deref())?;
            tx.prepare_cached(
                "INSERT INTO python_runtime_artifact_members(
                   artifact_id, environment_id, acquisition_id, archive_member_path,
                   installed_path, member_sha256, installed_sha256,
                   installed_bytes_match, member_role, status, diagnostic
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?
            .execute(params![
                artifact_id,
                environment_id,
                acquisition_id,
                archive_member_path,
                installed_path,
                member_sha256,
                member.installed_sha256,
                member.installed_bytes_match,
                member.role.as_sql(),
                member.status.as_sql(),
                member.diagnostic,
            ])?;
            member_ids.push(tx.last_insert_rowid());
        }
        for provider in &artifact.providers {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "Python runtime provider publication cancelled",
                ));
            }
            check_cell(&provider.import_name)?;
            let member_id = provider
                .member_index
                .map(|index| {
                    member_ids.get(index).copied().ok_or_else(|| {
                        StoreError::new(format!(
                            "Python runtime provider member index {index} is outside its artifact inventory"
                        ))
                    })
                })
                .transpose()?;
            tx.prepare_cached(
                "INSERT INTO python_runtime_import_providers(
                   acquisition_id, environment_id, artifact_id, member_id,
                   import_name, binding_status
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                acquisition_id,
                environment_id,
                artifact_id,
                member_id,
                provider.import_name,
                provider.status.as_sql(),
            ])?;
        }
        for frontier in &environment.frontiers {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "Python runtime provider publication cancelled",
                ));
            }
            let root_path = stored_path(&frontier.root)?;
            let path = frontier.path.as_deref().map(stored_path).transpose()?;
            check_cell(&root_path)?;
            check_optional_cell(path.as_deref())?;
            check_optional_cell(frontier.import_name.as_deref())?;
            check_cell(&frontier.message)?;
            tx.prepare_cached(
                "INSERT INTO python_runtime_scope_frontiers(
                   acquisition_id, environment_id, kind, root_path, path,
                   import_name, message
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                acquisition_id,
                environment_id,
                frontier.kind.as_sql(),
                root_path,
                path,
                frontier.import_name,
                frontier.message,
            ])?;
        }
    }
    Ok(())
}

fn normalized_scope(path: &Path) -> Option<(String, usize)> {
    if path.is_absolute() {
        return None;
    }
    let mut components = Vec::new();
    for component in path.components() {
        let Component::Normal(value) = component else {
            return None;
        };
        let value = value.to_str()?;
        let bytes = value.as_bytes();
        let has_windows_drive_prefix = components.is_empty()
            && bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':';
        if value.contains('\\') || has_windows_drive_prefix {
            return None;
        }
        components.push(value);
    }
    if components.is_empty() {
        Some((".".to_owned(), 0))
    } else {
        Some((components.join("/"), components.len()))
    }
}

fn stored_path(path: &Path) -> Result<String> {
    let value = if path.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        path.to_string_lossy().into_owned()
    };
    check_cell(&value)?;
    Ok(value)
}

fn stored_normalized_relative_path(path: &Path) -> Result<String> {
    if path.is_absolute() {
        return Err(StoreError::new(
            "Python runtime archive member path must be relative",
        ));
    }
    let mut components = Vec::new();
    for component in path.components() {
        let Component::Normal(value) = component else {
            return Err(StoreError::new(
                "Python runtime archive member path must contain normal components",
            ));
        };
        let value = value.to_str().ok_or_else(|| {
            StoreError::new("Python runtime archive member path is not valid UTF-8")
        })?;
        if value.is_empty() {
            return Err(StoreError::new(
                "Python runtime archive member path has an empty component",
            ));
        }
        components.push(value);
    }
    if components.is_empty() {
        return Err(StoreError::new(
            "Python runtime archive member path cannot be empty",
        ));
    }
    let normalized = components.join("/");
    check_cell(&normalized)?;
    Ok(normalized)
}

fn validate_declared_environment_pair(environment: &PythonRuntimeEnvironmentInput) -> Result<()> {
    match (
        environment.declared_environment.as_ref(),
        environment.project_config.as_ref(),
    ) {
        (None, None) => Ok(()),
        (Some(config), Some(digest)) => validate_declared_environment(config, digest),
        _ => Err(StoreError::new(
            "Python declared environment and project-config digest must be supplied together",
        )),
    }
}

fn validate_declared_environment(
    config: &PythonDeclaredEnvironmentConfig,
    digest: &CsmiArtifactDigest,
) -> Result<()> {
    validate_project_config(digest)?;
    for (field, value) in [
        ("producer version", config.producer_version.as_str()),
        ("resolver version", config.resolver_version.as_str()),
        (
            "interpreter implementation",
            config.interpreter.implementation.as_str(),
        ),
        (
            "interpreter Python version",
            config.interpreter.python_version.as_str(),
        ),
        ("interpreter ABI", config.interpreter.abi.as_str()),
        ("interpreter platform", config.interpreter.platform.as_str()),
        (
            "entry root slot ID",
            config.entry_point.root_slot_id.as_str(),
        ),
        (
            "working-directory root slot ID",
            config.entry_point.working_directory_root_slot_id.as_str(),
        ),
    ] {
        check_nonempty_declared_cell(field, value)?;
    }
    validate_digest(Some(&config.interpreter.sha256))?;
    check_declared_path(&config.interpreter.path, "interpreter path", false)?;
    check_declared_path(
        &config.entry_point.relative_path,
        "entry relative path",
        true,
    )?;
    check_declared_path(
        &config.entry_point.working_directory,
        "working directory",
        true,
    )?;

    let mut root_slot_ids = HashSet::with_capacity(config.root_slots.len());
    for (position, slot) in config.root_slots.iter().enumerate() {
        let expected = u32::try_from(position).expect("declared root count is bounded");
        if slot.ordinal != expected {
            return Err(StoreError::new(format!(
                "Python declared root ordinal {} must match its position {expected}",
                slot.ordinal
            )));
        }
        check_nonempty_declared_cell("root semantic ID", &slot.slot_id)?;
        if !root_slot_ids.insert(slot.slot_id.as_str()) {
            return Err(StoreError::new(format!(
                "duplicate Python declared root semantic ID {:?}",
                slot.slot_id
            )));
        }
        check_declared_path(&slot.path, "root path", false)?;
    }
    for slot_id in [
        config.entry_point.root_slot_id.as_str(),
        config.entry_point.working_directory_root_slot_id.as_str(),
    ] {
        if !root_slot_ids.contains(slot_id) {
            return Err(StoreError::new(format!(
                "Python declared entry point references unknown root slot {slot_id:?}"
            )));
        }
    }

    let mut input_ids = HashSet::with_capacity(config.config_inputs.len());
    for (position, input) in config.config_inputs.iter().enumerate() {
        let expected = u32::try_from(position).expect("declared input count is bounded");
        if input.ordinal != expected {
            return Err(StoreError::new(format!(
                "Python declared config-input ordinal {} must match its position {expected}",
                input.ordinal
            )));
        }
        check_nonempty_declared_cell("config-input ID", &input.input_id)?;
        if !input_ids.insert(input.input_id.as_str()) {
            return Err(StoreError::new(format!(
                "duplicate Python declared config-input ID {:?}",
                input.input_id
            )));
        }
        check_declared_path(&input.path, "config-input path", false)?;
        validate_digest(Some(&input.sha256))?;
    }
    for extra in &config.extras {
        check_nonempty_declared_cell("enabled extra", extra)?;
    }
    Ok(())
}

fn validate_project_config(digest: &CsmiArtifactDigest) -> Result<()> {
    if digest.algorithm != CsmiDigestAlgorithm::Sha256
        || digest.coverage != PYTHON_DECLARED_PROJECT_CONFIG_COVERAGE
        || digest.canonicalization.as_deref()
            != Some(PYTHON_DECLARED_PROJECT_CONFIG_CANONICALIZATION_URI)
    {
        return Err(StoreError::new(
            "Python project-config digest must use sha-256, resolver-affecting-config coverage, and the declared-environment v1 canonicalization URI",
        ));
    }
    check_nonempty_declared_cell("project-config coverage", &digest.coverage)?;
    check_nonempty_declared_cell(
        "project-config canonicalization URI",
        digest
            .canonicalization
            .as_deref()
            .expect("canonical URI checked"),
    )?;
    check_nonempty_declared_cell("project-config digest", &digest.value)?;
    validate_digest(Some(&digest.value))
}

fn check_declared_path(path: &Path, field: &str, allow_empty: bool) -> Result<()> {
    let value = path
        .to_str()
        .ok_or_else(|| StoreError::new(format!("Python declared {field} is not valid UTF-8")))?;
    if !allow_empty && value.is_empty() {
        return Err(StoreError::new(format!("Python declared {field} is empty")));
    }
    check_cell(value)
}

fn declared_path(path: &Path) -> Result<String> {
    let value = path.to_str().ok_or_else(|| {
        StoreError::new("Python declared path is not valid UTF-8 and cannot be reconstructed")
    })?;
    check_cell(value)?;
    Ok(value.to_owned())
}

fn check_nonempty_declared_cell(field: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(StoreError::new(format!("Python declared {field} is empty")));
    }
    check_cell(value)
}

fn declared_isolation_mode_sql(value: PythonDeclaredIsolationMode) -> &'static str {
    match value {
        PythonDeclaredIsolationMode::Isolated => "isolated",
        PythonDeclaredIsolationMode::EnvironmentSensitive => "environment_sensitive",
    }
}

fn parse_declared_isolation_mode(value: &str) -> Result<PythonDeclaredIsolationMode> {
    match value {
        "isolated" => Ok(PythonDeclaredIsolationMode::Isolated),
        "environment_sensitive" => Ok(PythonDeclaredIsolationMode::EnvironmentSensitive),
        _ => Err(invalid_declared_value("isolation mode", value)),
    }
}

fn declared_site_startup_mode_sql(value: PythonDeclaredSiteStartupMode) -> &'static str {
    match value {
        PythonDeclaredSiteStartupMode::Disabled => "disabled",
        PythonDeclaredSiteStartupMode::Enabled => "enabled",
    }
}

fn parse_declared_site_startup_mode(value: &str) -> Result<PythonDeclaredSiteStartupMode> {
    match value {
        "disabled" => Ok(PythonDeclaredSiteStartupMode::Disabled),
        "enabled" => Ok(PythonDeclaredSiteStartupMode::Enabled),
        _ => Err(invalid_declared_value("site-startup mode", value)),
    }
}

fn declared_environment_mode_sql(value: PythonDeclaredEnvironmentMode) -> &'static str {
    match value {
        PythonDeclaredEnvironmentMode::Cleared => "cleared",
        PythonDeclaredEnvironmentMode::ExplicitInputs => "explicit_inputs",
        PythonDeclaredEnvironmentMode::Ambient => "ambient",
    }
}

fn parse_declared_environment_mode(value: &str) -> Result<PythonDeclaredEnvironmentMode> {
    match value {
        "cleared" => Ok(PythonDeclaredEnvironmentMode::Cleared),
        "explicit_inputs" => Ok(PythonDeclaredEnvironmentMode::ExplicitInputs),
        "ambient" => Ok(PythonDeclaredEnvironmentMode::Ambient),
        _ => Err(invalid_declared_value("environment mode", value)),
    }
}

fn declared_import_path_mode_sql(value: PythonDeclaredImportPathMode) -> &'static str {
    match value {
        PythonDeclaredImportPathMode::DeclaredRootsOnly => "declared_roots_only",
        PythonDeclaredImportPathMode::EnvironmentAugmented => "environment_augmented",
    }
}

fn parse_declared_import_path_mode(value: &str) -> Result<PythonDeclaredImportPathMode> {
    match value {
        "declared_roots_only" => Ok(PythonDeclaredImportPathMode::DeclaredRootsOnly),
        "environment_augmented" => Ok(PythonDeclaredImportPathMode::EnvironmentAugmented),
        _ => Err(invalid_declared_value("import-path mode", value)),
    }
}

fn declared_finder_mode_sql(value: PythonDeclaredFinderMode) -> &'static str {
    match value {
        PythonDeclaredFinderMode::StandardFilesystem => "standard_filesystem",
        PythonDeclaredFinderMode::CustomHooks => "custom_hooks",
    }
}

fn parse_declared_finder_mode(value: &str) -> Result<PythonDeclaredFinderMode> {
    match value {
        "standard_filesystem" => Ok(PythonDeclaredFinderMode::StandardFilesystem),
        "custom_hooks" => Ok(PythonDeclaredFinderMode::CustomHooks),
        _ => Err(invalid_declared_value("finder mode", value)),
    }
}

fn declared_editable_mode_sql(value: PythonDeclaredEditableInstallMode) -> &'static str {
    match value {
        PythonDeclaredEditableInstallMode::Disabled => "disabled",
        PythonDeclaredEditableInstallMode::Enabled => "enabled",
    }
}

fn parse_declared_editable_mode(value: &str) -> Result<PythonDeclaredEditableInstallMode> {
    match value {
        "disabled" => Ok(PythonDeclaredEditableInstallMode::Disabled),
        "enabled" => Ok(PythonDeclaredEditableInstallMode::Enabled),
        _ => Err(invalid_declared_value("editable-installs mode", value)),
    }
}

fn declared_native_extensions_mode_sql(value: PythonDeclaredNativeExtensionMode) -> &'static str {
    match value {
        PythonDeclaredNativeExtensionMode::Disabled => "disabled",
        PythonDeclaredNativeExtensionMode::Enabled => "enabled",
    }
}

fn parse_declared_native_extensions_mode(value: &str) -> Result<PythonDeclaredNativeExtensionMode> {
    match value {
        "disabled" => Ok(PythonDeclaredNativeExtensionMode::Disabled),
        "enabled" => Ok(PythonDeclaredNativeExtensionMode::Enabled),
        _ => Err(invalid_declared_value("native-extensions mode", value)),
    }
}

fn declared_entry_mode_sql(value: PythonDeclaredEntryMode) -> &'static str {
    match value {
        PythonDeclaredEntryMode::Script => "script",
        PythonDeclaredEntryMode::Module => "module",
        PythonDeclaredEntryMode::CommandString => "command_string",
    }
}

fn parse_declared_entry_mode(value: &str) -> Result<PythonDeclaredEntryMode> {
    match value {
        "script" => Ok(PythonDeclaredEntryMode::Script),
        "module" => Ok(PythonDeclaredEntryMode::Module),
        "command_string" => Ok(PythonDeclaredEntryMode::CommandString),
        _ => Err(invalid_declared_value("entry mode", value)),
    }
}

fn declared_root_role_sql(value: PythonDeclaredRootRole) -> &'static str {
    match value {
        PythonDeclaredRootRole::Source => "source",
        PythonDeclaredRootRole::StandardLibrary => "standard_library",
        PythonDeclaredRootRole::InstalledDistribution => "installed_distribution",
    }
}

fn parse_declared_root_role(value: &str) -> Result<PythonDeclaredRootRole> {
    match value {
        "source" => Ok(PythonDeclaredRootRole::Source),
        "standard_library" => Ok(PythonDeclaredRootRole::StandardLibrary),
        "installed_distribution" => Ok(PythonDeclaredRootRole::InstalledDistribution),
        _ => Err(invalid_declared_value("root role", value)),
    }
}

fn declared_input_role_sql(value: PythonDeclaredConfigInputRole) -> &'static str {
    match value {
        PythonDeclaredConfigInputRole::ResolverConfiguration => "resolver_configuration",
        PythonDeclaredConfigInputRole::StartupConfiguration => "startup_configuration",
        PythonDeclaredConfigInputRole::EnvironmentConfiguration => "environment_configuration",
        PythonDeclaredConfigInputRole::ExtrasConfiguration => "extras_configuration",
        PythonDeclaredConfigInputRole::EntryConfiguration => "entry_configuration",
    }
}

fn parse_declared_input_role(value: &str) -> Result<PythonDeclaredConfigInputRole> {
    match value {
        "resolver_configuration" => Ok(PythonDeclaredConfigInputRole::ResolverConfiguration),
        "startup_configuration" => Ok(PythonDeclaredConfigInputRole::StartupConfiguration),
        "environment_configuration" => Ok(PythonDeclaredConfigInputRole::EnvironmentConfiguration),
        "extras_configuration" => Ok(PythonDeclaredConfigInputRole::ExtrasConfiguration),
        "entry_configuration" => Ok(PythonDeclaredConfigInputRole::EntryConfiguration),
        _ => Err(invalid_declared_value("config-input role", value)),
    }
}

fn declared_digest_algorithm_sql(value: CsmiDigestAlgorithm) -> &'static str {
    match value {
        CsmiDigestAlgorithm::Sha256 => "sha-256",
        CsmiDigestAlgorithm::Sha384 => "sha-384",
        CsmiDigestAlgorithm::Sha512 => "sha-512",
    }
}

fn parse_declared_digest_algorithm(value: &str) -> Result<CsmiDigestAlgorithm> {
    match value {
        "sha-256" => Ok(CsmiDigestAlgorithm::Sha256),
        "sha-384" => Ok(CsmiDigestAlgorithm::Sha384),
        "sha-512" => Ok(CsmiDigestAlgorithm::Sha512),
        _ => Err(invalid_declared_value("digest algorithm", value)),
    }
}

fn invalid_declared_value(field: &str, value: &str) -> StoreError {
    StoreError::new(format!(
        "invalid persisted Python declared {field}: {value:?}"
    ))
}

fn validate_digest(digest: Option<&str>) -> Result<()> {
    if let Some(digest) = digest
        && (digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    {
        return Err(StoreError::new(format!(
            "Python runtime SHA-256 must be 64 lowercase hexadecimal characters, got {digest:?}"
        )));
    }
    Ok(())
}

fn check_cell(value: &str) -> Result<()> {
    if value.len() > MAX_CELL_BYTES {
        return Err(StoreError::resource_bound(format!(
            "Python runtime provider cell is {} bytes, limit is {MAX_CELL_BYTES}",
            value.len()
        )));
    }
    Ok(())
}

fn check_optional_cell(value: Option<&str>) -> Result<()> {
    if let Some(value) = value {
        check_cell(value)?;
    }
    Ok(())
}

/// The configured source scope of one environment of the checked acquisition.
/// `?1` is the environment row and `?2` is the checked acquisition handle.
#[doc(hidden)]
pub const PYTHON_RUNTIME_ENVIRONMENT_SOURCE_SCOPE_SQL: &str =
    "SELECT source_scope FROM python_runtime_environments
     WHERE environment_id = ?1 AND acquisition_id = ?2";

/// One installed artifact of an environment, before its members are read.
pub use brokk_bifrost_resolution::store_jvm_python_api::PythonRuntimeArtifactInventory;

pub use brokk_bifrost_resolution::store_jvm_python_api::PythonRuntimeLookupRows;

/// Provider candidates for `import` read from `source`: the deepest
/// applicable scopes, every unresolved scope, and each deepest scope's
/// candidates. Call it inside `with_python_runtime_acquisition`.
#[doc(hidden)]
pub fn python_runtime_provider_lookup(
    tx: &Connection,
    id: PythonRuntimeAcquisitionId,
    snapshot: &WorkspaceSnapshotId,
    source: &Path,
    import: &str,
) -> Result<PythonRuntimeLookupRows> {
    let mut scopes = Vec::new();
    for ancestor in python_runtime_scope_ancestors(source)? {
        scopes.extend(
            tx.prepare_cached(PYTHON_RUNTIME_SCOPE_AT_PATH_SQL)?
                .query_map(
                    params![id.get(), ancestor.path],
                    PythonRuntimeScopeRow::from_row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
    }
    let unresolved_scopes = tx
        .prepare_cached(PYTHON_RUNTIME_UNRESOLVED_SCOPES_SQL)?
        .query_map([id.get()], PythonRuntimeScopeRow::from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let deepest_scope_depth = scopes.iter().filter_map(|scope| scope.scope_depth).max();
    let selected = scopes
        .iter()
        .filter(|scope| scope.scope_depth == deepest_scope_depth)
        .collect::<Vec<_>>();
    let mut candidates = Vec::new();
    for scope in &selected {
        candidates.extend(
            tx.prepare_cached(PYTHON_RUNTIME_IMPORT_CANDIDATES_SQL)?
                .query_map(
                    params![
                        id.get(),
                        scope.environment_id,
                        import,
                        snapshot.workspace_id.as_str(),
                        snapshot.lang,
                        snapshot.generation.get(),
                        snapshot.revision
                    ],
                    PythonRuntimeProviderCandidateRow::from_row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
    }
    let has_scope_ambiguity = selected.len() > 1;
    Ok(PythonRuntimeLookupRows {
        scopes,
        has_scope_ambiguity,
        unresolved_scopes,
        candidates,
    })
}

/// The configured source scope of `environment`.
#[doc(hidden)]
pub fn python_runtime_environment_source_scope(
    tx: &Connection,
    id: PythonRuntimeAcquisitionId,
    environment: i64,
) -> Result<String> {
    Ok(tx
        .prepare_cached(PYTHON_RUNTIME_ENVIRONMENT_SOURCE_SCOPE_SQL)?
        .query_row(params![environment, id.get()], |row| row.get(0))?)
}

#[doc(hidden)]
pub fn python_runtime_artifacts_for_environment(
    tx: &Connection,
    id: PythonRuntimeAcquisitionId,
    environment: i64,
) -> Result<Vec<PythonRuntimeArtifactInventory>> {
    let mut statement = tx.prepare_cached(PYTHON_RUNTIME_ARTIFACTS_FOR_ENVIRONMENT_SQL)?;
    Ok(statement
        .query_map(params![environment, id.get()], |row| {
            Ok(PythonRuntimeArtifactInventory {
                artifact_id: row.get(0)?,
                purl: row.get(1)?,
                raw_version: row.get(2)?,
                archive_sha256: row.get(3)?,
                archive_path: row.get(4)?,
                installed_root: row.get(5)?,
                status: row.get(6)?,
                members: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

#[doc(hidden)]
pub fn python_runtime_artifact_member_inventory(
    tx: &Connection,
    id: PythonRuntimeAcquisitionId,
    artifact: i64,
) -> Result<Vec<PythonRuntimeArtifactMemberRow>> {
    Ok(tx
        .prepare_cached(PYTHON_RUNTIME_ARTIFACT_MEMBERS_SQL)?
        .query_map(
            params![id.get(), artifact],
            PythonRuntimeArtifactMemberRow::from_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

#[doc(hidden)]
pub fn python_runtime_scope_frontiers(
    tx: &Connection,
    id: PythonRuntimeAcquisitionId,
    environment: i64,
    import: &str,
) -> Result<Vec<PythonRuntimeFrontierRow>> {
    let mut rows = tx
        .prepare_cached(PYTHON_RUNTIME_SCOPE_FRONTIERS_SQL)?
        .query_map(
            params![id.get(), environment, import],
            PythonRuntimeFrontierRow::from_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.extend(
        tx.prepare_cached(PYTHON_RUNTIME_UNNAMED_SCOPE_FRONTIERS_SQL)?
            .query_map(
                params![id.get(), environment],
                PythonRuntimeFrontierRow::from_row,
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    );
    Ok(rows)
}

fn validate_member(
    status: &str,
    role: &str,
    installed_path: Option<&str>,
    member_sha256: Option<&str>,
    installed_sha256: Option<&str>,
    bytes_match: Option<bool>,
) -> Result<()> {
    let valid_status = matches!(
        status,
        "bytes_matched"
            | "stub_only"
            | "missing_installed"
            | "content_mismatch"
            | "unsupported"
            | "unresolved"
    );
    let valid_role = matches!(role, "runtime" | "stub" | "runtime_stub" | "other");
    let valid_shape = (bytes_match != Some(true)
        || (member_sha256.is_some() && installed_sha256 == member_sha256))
        && (status == "unresolved" || member_sha256.is_some())
        && (status != "bytes_matched"
            || (matches!(role, "runtime" | "runtime_stub")
                && installed_path.is_some()
                && installed_sha256.is_some()
                && bytes_match == Some(true)))
        && (status != "stub_only" || matches!(role, "stub" | "runtime_stub"))
        && (status != "missing_installed" || bytes_match == Some(false))
        && (status != "content_mismatch"
            || (installed_path.is_some()
                && installed_sha256.is_some()
                && bytes_match == Some(false)));
    if !valid_status || !valid_role || !valid_shape {
        return Err(StoreError::corrupt(format!(
            "invalid Python runtime member status/shape {status:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use std::path::Path;

    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use rusqlite::{Connection, params};

    use super::*;
    use crate::analyzer::store::planner_statistics::tests::{explain_pin, pinned};
    use crate::analyzer::store::{AnalyzerStore as ConcreteAnalyzerStore, WorkspaceId};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23322: Python runtime environment insertion returned untyped StoreError on cancellation, so is_cancelled() was false"
    )]
    fn typed_cancellation_python_runtime() {
        let environment = PythonRuntimeEnvironmentInput {
            source_scope: PathBuf::from("src"),
            status: PythonRuntimeStatus::ArchiveVerified,
            diagnostic: None,
            artifacts: vec![],
            frontiers: vec![],
            declared_environment: None,
            project_config: None,
        };
        let cancellation = crate::CancellationToken::new();
        cancellation.cancel();
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        let err = insert_environments(&tx, 1, &[environment], &cancellation).unwrap_err();
        assert!(err.is_cancelled(), "{err:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15702: unknown persisted Python runtime frontier kinds bypassed row validation"
    )]
    fn corrupt_frontier_kind_fails_closed() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch("INSERT INTO python_runtime_scope_frontiers(acquisition_id,environment_id,kind,root_path,message) VALUES(1,1,'scan_limit','/site','limit');").unwrap();
        let read = || {
            conn.query_row(
                PYTHON_RUNTIME_UNNAMED_SCOPE_FRONTIERS_SQL,
                [1, 1],
                PythonRuntimeFrontierRow::from_row,
            )
        };
        assert_eq!(read().unwrap().kind, "scan_limit");
        conn.execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE python_runtime_scope_frontiers SET kind='bogus_kind'; PRAGMA ignore_check_constraints=OFF;").unwrap();
        let error: StoreError = read().unwrap_err().into();
        assert!(error.is_corrupt(), "{error:?}");
        assert!(error.to_string().contains("bogus_kind"), "{error}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15702: non-Boolean persisted installed_bytes_match integers decoded as true"
    )]
    fn corrupt_installed_bytes_match_fails_closed_in_member_and_candidate_rows() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch("INSERT INTO python_runtime_artifact_members(artifact_id,environment_id,acquisition_id,archive_member_path,member_role,status,member_sha256,installed_sha256) VALUES(1,1,1,'example.py','runtime','unresolved',printf('%064d',0),printf('%064d',0));").unwrap();
        let member = || {
            conn.query_row(
                PYTHON_RUNTIME_ARTIFACT_MEMBERS_SQL,
                [1, 1],
                PythonRuntimeArtifactMemberRow::from_row,
            )
        };
        // The candidate SELECT reads the same member column at position 16.
        let candidate = || {
            conn.query_row("SELECT 1,1,artifact_id,member_id,'example','unresolved',NULL,NULL,NULL,'/archives/example.whl','/site','incomplete',archive_member_path,installed_path,member_sha256,installed_sha256,installed_bytes_match,member_role,status FROM python_runtime_artifact_members", [], PythonRuntimeProviderCandidateRow::from_row)
        };
        for (value, expected) in [(None, None), (Some(0), Some(false)), (Some(1), Some(true))] {
            conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            conn.execute(
                "UPDATE python_runtime_artifact_members SET installed_bytes_match=?1",
                [value],
            )
            .unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                .unwrap();
            assert_eq!(member().unwrap().installed_bytes_match, expected);
            assert_eq!(candidate().unwrap().installed_bytes_match, expected);
        }
        for value in [-1_i64, 2, i64::MAX] {
            conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            conn.execute(
                "UPDATE python_runtime_artifact_members SET installed_bytes_match=?1",
                [value],
            )
            .unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                .unwrap();
            for error in [
                StoreError::from(member().unwrap_err()),
                StoreError::from(candidate().unwrap_err()),
            ] {
                assert!(error.is_corrupt(), "{value}: {error:?}");
                assert!(
                    error.to_string().contains("installed_bytes_match"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14727: runtime acquisitions could attach to a recreated projection"
    )]
    fn python_runtime_publication_rejects_recreated_projection() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let snapshot = empty_python_snapshot(&store, &workspace, "projection-aba");
        let incarnation = store
            .capture_workspace_projection_incarnation(&snapshot)
            .unwrap();
        let config = WorkspaceConfigurationInput::new(
            ".bifrost/python-runtime-selection.json".into(),
            Box::from(&b"{}"[..]),
        );
        assert_eq!(
            super::super::workspace_inputs::projection_incarnation_tests::delete_projection_for_aba(
                &store, &workspace
            ),
            1
        );
        assert_eq!(
            empty_python_snapshot(&store, &workspace, "projection-aba"),
            snapshot
        );

        let error = store
            .publish_python_runtime_providers(
                &snapshot,
                incarnation,
                Some(config),
                [0xab; 32],
                Vec::new(),
                &CancellationToken::default(),
            )
            .expect_err("obsolete runtime acquisition must fail");
        assert!(error.is_stale_generation(), "{error:?}");
        assert!(
            error.to_string().contains("captured incarnation"),
            "{error:?}"
        );
        store.conn.execute(|conn| {
            let rows: (i64, i64, i64) = conn
                .query_row(
                    "SELECT (SELECT count(*) FROM python_runtime_acquisitions),
                        (SELECT count(*) FROM workspace_file_versions),
                        (SELECT count(*) FROM workspace_revisions)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(rows, (0, 0, 1));
        });
    }

    #[test]
    fn publication_is_idempotent_snapshot_bound_and_cascades_with_projection_drop() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let workspace_id = WorkspaceId("a".repeat(64));
        let base = empty_python_snapshot(&store, &workspace_id, "python-runtime-publication-v1");
        let digest = [0x5a; 32];
        let config = || {
            WorkspaceConfigurationInput::new(
                ".bifrost/python-runtime-selection.json".to_owned(),
                br#"{"version":1}"#.to_vec().into_boxed_slice(),
            )
        };
        let cancellation = CancellationToken::default();
        let publication = store
            .publish_python_runtime_providers(
                &base,
                store
                    .capture_workspace_projection_incarnation(&base)
                    .unwrap(),
                Some(config()),
                digest,
                Vec::new(),
                &cancellation,
            )
            .unwrap();
        assert_eq!(publication.snapshot.revision, base.revision + 1);
        assert_eq!(publication.evidence_digest, digest);

        let repeated = store
            .publish_python_runtime_providers(
                &publication.snapshot,
                store
                    .capture_workspace_projection_incarnation(&publication.snapshot)
                    .unwrap(),
                Some(config()),
                digest,
                Vec::new(),
                &cancellation,
            )
            .unwrap();
        assert_eq!(repeated.snapshot, publication.snapshot);
        assert_eq!(repeated.acquisition_id, publication.acquisition_id);

        let foreign_snapshot = empty_python_snapshot(
            &store,
            &WorkspaceId("b".repeat(64)),
            "python-runtime-publication-v1",
        );
        let wrong_snapshot = store.with_python_runtime_acquisition(
            publication.acquisition_id,
            &foreign_snapshot,
            |_| Ok(()),
        );
        assert!(wrong_snapshot.is_err_and(|error| error.is_stale_resolution()));

        store
            .delete_workspace_projection(&workspace_id)
            .expect("drop workspace projection");
        let dropped_snapshot = store.with_python_runtime_acquisition(
            publication.acquisition_id,
            &publication.snapshot,
            |_| Ok(()),
        );
        assert!(dropped_snapshot.is_err_and(|error| error.is_stale_generation()));
        let conn = store.conn.lock().unwrap();
        let acquisition_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM python_runtime_acquisitions",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            acquisition_count, 0,
            "revision deletion must cascade evidence"
        );
    }

    #[test]
    fn publication_read_rejects_a_changed_analysis_generation() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let workspace_id = WorkspaceId("c".repeat(64));
        let snapshot = empty_python_snapshot(&store, &workspace_id, "python-runtime-epoch-a");
        let publication = store
            .publish_python_runtime_providers(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                None,
                [0x33; 32],
                Vec::new(),
                &CancellationToken::default(),
            )
            .unwrap();
        store
            .ensure_language_epoch_value("python", "python-runtime-epoch-b")
            .unwrap();

        let stale = store.with_python_runtime_acquisition(
            publication.acquisition_id,
            &snapshot,
            |_| Ok(()),
        );
        assert!(stale.is_err_and(|error| error.is_stale_generation()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4488: verified installed roots kept Windows verbatim prefixes"
    )]
    fn populated_provider_publication_reads_back_exact_artifact_member_candidate() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let workspace_id = WorkspaceId("f".repeat(64));
        let base_snapshot = empty_python_snapshot(
            &store,
            &workspace_id,
            "python-runtime-provider-roundtrip-v1",
        );
        let archive_sha256 = "c".repeat(64);
        let member_sha256 = "a".repeat(64);
        let installed_directory = tempfile::tempdir().unwrap();
        let installed_root = installed_directory.path().canonicalize().unwrap();
        let (declared_environment, project_config) = declared_environment_fixture();
        let publication = store
            .publish_python_runtime_providers(
                &base_snapshot,
                store
                    .capture_workspace_projection_incarnation(&base_snapshot)
                    .unwrap(),
                None,
                [0x66; 32],
                vec![PythonRuntimeEnvironmentInput {
                    source_scope: PathBuf::from("src/pkg"),
                    status: PythonRuntimeStatus::ArchiveVerified,
                    diagnostic: None,
                    artifacts: vec![PythonRuntimeArtifactInput {
                        purl: Some("pkg:pypi/example@1.2".to_owned()),
                        raw_version: Some("1.2".to_owned()),
                        archive_sha256: Some(archive_sha256.clone()),
                        archive_path: PathBuf::from("/archives/example-1.2.whl"),
                        installed_root: installed_root.clone(),
                        status: PythonRuntimeStatus::ArchiveVerified,
                        diagnostic: None,
                        members: vec![PythonRuntimeMemberInput {
                            archive_member_path: PathBuf::from("pkg/mod.py"),
                            installed_path: Some(PathBuf::from("/venv/site-packages/pkg/mod.py")),
                            member_sha256: Some(member_sha256.clone()),
                            installed_sha256: Some(member_sha256.clone()),
                            installed_bytes_match: Some(true),
                            role: PythonRuntimeMemberRole::Runtime,
                            status: PythonRuntimeStatus::BytesMatched,
                            diagnostic: None,
                        }],
                        providers: vec![PythonRuntimeProviderInput {
                            import_name: "pkg.mod".to_owned(),
                            member_index: Some(0),
                            status: PythonRuntimeBindingStatus::Unresolved,
                        }],
                    }],
                    frontiers: Vec::new(),
                    declared_environment: Some(declared_environment.clone()),
                    project_config: Some(project_config.clone()),
                }],
                &CancellationToken::default(),
            )
            .unwrap();
        let acquisition_id = publication.acquisition_id.get();
        let selected_snapshot = publication.snapshot;
        let workspace_key = selected_snapshot.workspace_id.as_str().to_owned();
        let lang = selected_snapshot.lang.clone();
        let generation = selected_snapshot.generation.0;
        let revision = selected_snapshot.revision;

        let (candidate, reconstructed, installed_roots) = store
            .with_python_runtime_acquisition(publication.acquisition_id, &selected_snapshot, |tx| {
                let environment = tx.query_row(
                    PYTHON_RUNTIME_SCOPE_AT_PATH_SQL,
                    params![acquisition_id, "src/pkg"],
                    PythonRuntimeScopeRow::from_row,
                )?;
                let candidate = tx.query_row(
                    PYTHON_RUNTIME_IMPORT_CANDIDATES_SQL,
                    params![
                        acquisition_id,
                        environment.environment_id,
                        "pkg.mod",
                        workspace_key,
                        lang,
                        generation,
                        revision,
                    ],
                    PythonRuntimeProviderCandidateRow::from_row,
                )?;
                let reconstructed = python_runtime_declared_environment(
                    tx,
                    acquisition_id,
                    environment.environment_id,
                )?;
                let cross_acquisition = python_runtime_declared_environment(
                    tx,
                    acquisition_id + 1,
                    environment.environment_id,
                )?;
                assert!(cross_acquisition.is_none());
                let installed_roots = python_runtime_declared_archive_verified_installed_roots(
                    tx,
                    publication.acquisition_id,
                )?;
                Ok((candidate, reconstructed, installed_roots))
            })
            .unwrap();

        assert_eq!(candidate.import_name, "pkg.mod");
        assert_eq!(candidate.purl.as_deref(), Some("pkg:pypi/example@1.2"));
        assert_eq!(candidate.raw_version.as_deref(), Some("1.2"));
        assert_eq!(
            candidate.archive_sha256.as_deref(),
            Some(archive_sha256.as_str())
        );
        assert_eq!(candidate.artifact_status, "archive_verified");
        assert_eq!(candidate.installed_root, installed_root.to_string_lossy());
        assert_eq!(installed_roots, vec![installed_root.normalize()]);
        assert_eq!(candidate.archive_member_path.as_deref(), Some("pkg/mod.py"));
        assert_eq!(
            candidate.installed_path.as_deref(),
            Some("/venv/site-packages/pkg/mod.py")
        );
        assert_eq!(
            candidate.member_sha256.as_deref(),
            Some(member_sha256.as_str())
        );
        assert_eq!(
            candidate.installed_sha256.as_deref(),
            Some(member_sha256.as_str())
        );
        assert_eq!(candidate.installed_bytes_match, Some(true));
        assert_eq!(candidate.member_role.as_deref(), Some("runtime"));
        assert_eq!(candidate.member_status.as_deref(), Some("bytes_matched"));
        assert_eq!(reconstructed, Some((declared_environment, project_config)));
    }

    #[test]
    fn python_runtime_pinned_queries_use_indexes_on_populated_store_both_states() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        populate_runtime_plan_fixture(&conn);
        let plans = [
            (
                "python_runtime_scope_at_path",
                "python_runtime_environments_by_scope",
            ),
            (
                "python_runtime_unresolved_scopes",
                "python_runtime_environments_by_scope",
            ),
            (
                "python_runtime_import_candidates",
                "python_runtime_import_providers_by_import",
            ),
            (
                "python_runtime_artifacts_for_environment",
                "python_runtime_artifacts_by_environment",
            ),
            (
                "python_runtime_artifact_members",
                "python_runtime_artifact_members_by_acquisition_artifact",
            ),
            (
                "python_runtime_scope_frontiers",
                "python_runtime_frontiers_by_scope",
            ),
            (
                "python_runtime_unnamed_scope_frontiers",
                "python_runtime_frontiers_by_scope",
            ),
            (
                "python_runtime_environment_source_scope",
                "INTEGER PRIMARY KEY",
            ),
            (
                "python_runtime_declared_environment",
                "python_runtime_declared_environments_by_environment",
            ),
        ];
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, expected_index) in plans {
                let plan = explain_pin(&conn, &pinned(name));
                assert!(
                    plan.iter().any(|detail| detail.contains(expected_index)),
                    "{name} must seek {expected_index} {state}: {plan:#?}"
                );
                assert!(
                    !plan.iter().any(|detail| detail.contains("AUTOMATIC")),
                    "{name} must not need an automatic index {state}: {plan:#?}"
                );
                if name.starts_with("python_runtime_declared_") {
                    assert!(
                        !plan
                            .iter()
                            .any(|detail| detail.contains("SCAN python_runtime_declared_")),
                        "{name} must not scan declared-environment rows {state}: {plan:#?}"
                    );
                }
            }
        }
    }

    fn populate_runtime_plan_fixture_through_acquisition(conn: &Connection) {
        let workspace_id = "a".repeat(64);
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             VALUES(?1, 'python', 0, 1)",
            [&workspace_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO python_runtime_acquisitions(
               acquisition_id, workspace_id, lang, generation, revision, evidence_digest
             ) VALUES(1, ?1, 'python', 0, 1, zeroblob(32))",
            [&workspace_id],
        )
        .unwrap();
    }

    fn populate_runtime_plan_fixture(conn: &Connection) {
        populate_runtime_plan_fixture_through_acquisition(conn);
        for index in 0..48_i64 {
            let source_scope = if index == 6 {
                "src/pkg".to_owned()
            } else {
                format!("src/decoy-{index}")
            };
            conn.execute(
                "INSERT INTO python_runtime_environments(
                   acquisition_id, source_scope, scope_path, scope_depth, status
                 ) VALUES(1, ?1, ?1, 2, 'incomplete')",
                [&source_scope],
            )
            .unwrap();
            let environment_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO python_runtime_artifacts(
                   environment_id, acquisition_id, archive_path, installed_root, status
                 ) VALUES(?1, 1, ?2, '/site-packages', 'incomplete')",
                params![environment_id, format!("/archives/{index}.whl")],
            )
            .unwrap();
            let artifact_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO python_runtime_artifact_members(
                   artifact_id, environment_id, acquisition_id, archive_member_path,
                   member_role, status
                 ) VALUES(?1, ?2, 1, 'pkg/module.py', 'runtime', 'unresolved')",
                params![artifact_id, environment_id],
            )
            .unwrap();
            let member_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO python_runtime_import_providers(
                   acquisition_id, environment_id, artifact_id, member_id,
                   import_name, binding_status
                 ) VALUES(1, ?1, ?2, ?3, 'pkg.module', 'unresolved')",
                params![environment_id, artifact_id, member_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO python_runtime_scope_frontiers(
                   acquisition_id, environment_id, kind, root_path, import_name, message
                 ) VALUES(1, ?1, 'scan_limit', '/site-packages', 'pkg.module', 'fixture frontier')",
                [environment_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO python_runtime_scope_frontiers(
                   acquisition_id, environment_id, kind, root_path, message
                 ) VALUES(1, ?1, 'import_hook_semantics_unknown', '/site-packages', 'unnamed fixture frontier')",
                [environment_id],
            )
            .unwrap();
        }
        let environment_id: i64 = conn
            .query_row(
                "SELECT environment_id FROM python_runtime_environments
                 WHERE acquisition_id = 1 AND scope_path = 'src/pkg'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            environment_id, 7,
            "pinned query uses this fixture environment"
        );
        conn.execute(
            "INSERT INTO python_runtime_declared_environments(
               environment_id, acquisition_id, producer_version, resolver_version,
               interpreter_path, interpreter_sha256, interpreter_implementation,
               interpreter_python_version, interpreter_abi, interpreter_platform,
               isolation_mode, site_startup_mode, environment_mode, import_path_mode,
               finder_mode, editable_installs_mode, native_extensions_mode,
               entry_mode, entry_root_slot_id, entry_relative_path,
               working_directory_root_slot_id, working_directory,
               project_config_algorithm, project_config_coverage,
               project_config_canonicalization, project_config_digest,
               extras_jsonb, inputs_jsonb, roots_jsonb
             ) VALUES(
               ?1, 1, 'descriptor-1', 'resolver-1', '.venv/bin/python', ?2,
               'cpython', '3.12.4', 'cp312', 'linux-x86_64', 'isolated',
               'disabled', 'explicit_inputs', 'declared_roots_only',
               'standard_filesystem', 'disabled', 'enabled', 'module',
               'source:app', 'pkg/main.py', 'source:app', '.', 'sha-256',
               'resolver-affecting-config',
               'https://bifrost.brokk.ai/csmi/python/project-config/rfc8785-v1', ?3,
               jsonb('[\"test\"]'),
               jsonb(json_array(json_array(
                 'resolver:pyproject', 'resolver_configuration', 'pyproject.toml', ?4))),
               jsonb('[[\"source:app\",\"source\",\"src\",null]]')
             )",
            params![
                environment_id,
                "b".repeat(64),
                "e".repeat(64),
                "c".repeat(64)
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO python_runtime_environments(
               acquisition_id, source_scope, scope_path, scope_depth, status
             ) VALUES(1, '../unresolved', NULL, NULL, 'unresolved')",
            [],
        )
        .unwrap();
    }

    #[test]
    fn declared_arrays_decode_in_position_order() {
        let (roots, inputs, extras) = decode_declared_arrays(
            r#"["test","fast"]"#,
            &format!(
                r#"[["a","resolver_configuration","pyproject.toml","{0}"],["b","entry_configuration","e.json","{0}"]]"#,
                "c".repeat(64)
            ),
            r#"[["s","source","src",null],["t","installed_distribution","site",4294967295]]"#,
        )
        .unwrap();
        assert_eq!(extras, ["test", "fast"]);
        assert_eq!(
            inputs
                .iter()
                .map(|input| (input.ordinal, input.input_id.as_str()))
                .collect::<Vec<_>>(),
            [(0, "a"), (1, "b")]
        );
        assert_eq!(
            roots
                .iter()
                .map(|root| (root.ordinal, root.slot_id.as_str(), root.artifact_index))
                .collect::<Vec<_>>(),
            [(0, "s", None), (1, "t", Some(u32::MAX))]
        );
        let empty = decode_declared_arrays("[]", "[]", "[]").unwrap();
        assert!(empty.0.is_empty() && empty.1.is_empty() && empty.2.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: folding the declared child tables into JSONB dropped 12 SQL CHECKs and 2 unique indexes, so the reader must enforce them"
    )]
    fn corrupt_declared_arrays_fail_closed() {
        let sha = "c".repeat(64);
        let input = |id: &str, role: &str, path: &str, sha: &str| {
            format!(r#"["{id}","{role}","{path}","{sha}"]"#)
        };
        let good_input = input("a", "resolver_configuration", "p", &sha);
        let good_root = r#"["s","source","src",null]"#;
        let decode = |extras: &str, inputs: &str, roots: &str| {
            decode_declared_arrays(extras, &format!("[{inputs}]"), &format!("[{roots}]"))
        };
        decode("[]", &good_input, good_root).unwrap();
        let cases = [
            ("empty extra", decode(r#"[""]"#, "", "")),
            ("non-string extra", decode("[1]", "", "")),
            ("extras not an array", decode(r#""x""#, "", "")),
            ("malformed extras", decode("[", "", "")),
            (
                "oversized extra",
                decode(
                    &format!(r#"["{}"]"#, "x".repeat(MAX_CELL_BYTES + 1)),
                    "",
                    "",
                ),
            ),
            (
                "duplicate input id",
                decode("[]", &format!("{good_input},{good_input}"), ""),
            ),
            (
                "empty input id",
                decode("[]", &input("", "resolver_configuration", "p", &sha), ""),
            ),
            (
                "bad input role",
                decode("[]", &input("a", "bogus", "p", &sha), ""),
            ),
            (
                "empty input path",
                decode("[]", &input("a", "resolver_configuration", "", &sha), ""),
            ),
            (
                "short sha",
                decode("[]", &input("a", "resolver_configuration", "p", "abc"), ""),
            ),
            (
                "uppercase sha",
                decode(
                    "[]",
                    &input("a", "resolver_configuration", "p", &"C".repeat(64)),
                    "",
                ),
            ),
            (
                "non-hex sha",
                decode(
                    "[]",
                    &input("a", "resolver_configuration", "p", &"g".repeat(64)),
                    "",
                ),
            ),
            (
                "input arity 3",
                decode("[]", r#"["a","resolver_configuration","p"]"#, ""),
            ),
            (
                "input arity 5",
                decode(
                    "[]",
                    &format!(r#"["a","resolver_configuration","p","{sha}","x"]"#),
                    "",
                ),
            ),
            ("input not an array", decode("[]", r#""a""#, "")),
            (
                "duplicate semantic id",
                decode("[]", "", &format!("{good_root},{good_root}")),
            ),
            (
                "empty semantic id",
                decode("[]", "", r#"["","source","src",null]"#),
            ),
            (
                "bad root role",
                decode("[]", "", r#"["s","bogus","src",null]"#),
            ),
            (
                "empty root path",
                decode("[]", "", r#"["s","source","",null]"#),
            ),
            (
                "negative artifact index",
                decode("[]", "", r#"["s","source","src",-1]"#),
            ),
            (
                "oversized artifact index",
                decode("[]", "", r#"["s","source","src",4294967296]"#),
            ),
            (
                "fractional artifact index",
                decode("[]", "", r#"["s","source","src",1.5]"#),
            ),
            (
                "string artifact index",
                decode("[]", "", r#"["s","source","src","0"]"#),
            ),
            ("root arity 3", decode("[]", "", r#"["s","source","src"]"#)),
            ("roots not an array", decode("[]", "", "{}")),
        ];
        for (name, result) in cases {
            let error = result.expect_err(name);
            assert!(error.is_corrupt(), "{name} must be corrupt: {error}");
        }
        let too_many = format!("[{}]", vec!["\"x\""; MAX_PUBLICATION_ROWS].join(","));
        let error = decode_declared_arrays(&too_many, "[]", "[]").expect_err("combined bound");
        assert!(error.is_corrupt(), "{error}");
    }

    #[test]
    fn source_scope_ancestors_observe_path_components_and_keep_workspace_root() {
        let paths = python_runtime_scope_ancestors(Path::new("src/pkgish/module.py")).unwrap();
        let spellings = paths
            .into_iter()
            .map(|ancestor| ancestor.path)
            .collect::<Vec<_>>();
        assert_eq!(
            spellings,
            ["src/pkgish/module.py", "src/pkgish", "src", "."]
        );
        assert!(python_runtime_scope_ancestors(Path::new("../src")).is_err());
        assert!(python_runtime_scope_ancestors(Path::new(r"C:\src")).is_err());
        assert!(python_runtime_scope_ancestors(Path::new("C:/src")).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: persisted Python runtime member status and shape were read without the CHECK invariants"
    )]
    fn corrupt_member_status_and_shape_fail_closed_on_both_writer_and_reader() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let workspace_id = WorkspaceId("f".repeat(64));
        let snapshot =
            empty_python_snapshot(&store, &workspace_id, "python-runtime-member-shape-v1");
        let cancellation = CancellationToken::default();
        let environment =
            |status, role, installed_path: Option<&str>, matched| PythonRuntimeEnvironmentInput {
                source_scope: PathBuf::from("."),
                status: PythonRuntimeStatus::Incomplete,
                diagnostic: None,
                artifacts: vec![PythonRuntimeArtifactInput {
                    purl: None,
                    raw_version: None,
                    archive_sha256: None,
                    archive_path: PathBuf::from("/archives/example.whl"),
                    installed_root: PathBuf::from("/site-packages"),
                    status: PythonRuntimeStatus::Incomplete,
                    diagnostic: None,
                    members: vec![PythonRuntimeMemberInput {
                        archive_member_path: PathBuf::from("example.py"),
                        installed_path: installed_path.map(PathBuf::from),
                        member_sha256: Some("a".repeat(64)),
                        installed_sha256: installed_path.map(|_| "a".repeat(64)),
                        installed_bytes_match: matched,
                        role,
                        status,
                        diagnostic: None,
                    }],
                    providers: Vec::new(),
                }],
                frontiers: Vec::new(),
                declared_environment: None,
                project_config: None,
            };
        let publish = |environment| {
            store.publish_python_runtime_providers(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                None,
                [0x66; 32],
                vec![environment],
                &cancellation,
            )
        };

        // Writer: each shape the SQL CHECKs reject now fails as corrupt before SQL.
        for (label, invalid) in [
            (
                "bytes_matched member with a stub-only role",
                environment(
                    PythonRuntimeStatus::BytesMatched,
                    PythonRuntimeMemberRole::Stub,
                    Some("/site-packages/example.py"),
                    Some(true),
                ),
            ),
            (
                "stub_only member with a runtime-only role",
                environment(
                    PythonRuntimeStatus::StubOnly,
                    PythonRuntimeMemberRole::Runtime,
                    None,
                    None,
                ),
            ),
            (
                "a status outside the member vocabulary",
                environment(
                    PythonRuntimeStatus::Cancelled,
                    PythonRuntimeMemberRole::Runtime,
                    None,
                    None,
                ),
            ),
        ] {
            let error = publish(invalid).expect_err(label);
            assert!(error.is_corrupt(), "{label}: {error:?}");
        }

        // Reader: a valid published row, then corrupt status and shape under the CHECKs.
        let publication = publish(environment(
            PythonRuntimeStatus::BytesMatched,
            PythonRuntimeMemberRole::Runtime,
            Some("/site-packages/example.py"),
            Some(true),
        ))
        .expect("a well-formed bytes_matched member publishes");
        let read_members = || {
            store.with_python_runtime_acquisition(
                publication.acquisition_id,
                &publication.snapshot,
                |tx| {
                    let artifact_id: i64 = tx.query_row(
                        "SELECT artifact_id FROM python_runtime_artifacts WHERE acquisition_id = ?1",
                        [publication.acquisition_id.get()],
                        |row| row.get(0),
                    )?;
                    let mut statement = tx.prepare(PYTHON_RUNTIME_ARTIFACT_MEMBERS_SQL)?;
                    let rows = statement
                        .query_map(
                            rusqlite::params![publication.acquisition_id.get(), artifact_id],
                            PythonRuntimeArtifactMemberRow::from_row,
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(rows)
                },
            )
        };
        assert_eq!(read_members().unwrap().len(), 1);
        for damage in [
            "INSERT INTO python_runtime_artifact_members (artifact_id, environment_id, acquisition_id, archive_member_path, member_role, status) SELECT artifact_id, environment_id, acquisition_id, 'corrupt.py', 'bogus_role', 'unresolved' FROM python_runtime_artifact_members LIMIT 1",
            "UPDATE python_runtime_artifact_members SET status='bogus_status'",
            "UPDATE python_runtime_artifact_members SET installed_bytes_match=NULL",
            "UPDATE python_runtime_artifact_members SET status='stub_only'",
        ] {
            let rewrite = |sql: &str| {
                let conn = store.conn.lock().unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                conn.execute_batch(sql).unwrap();
                conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
                    .unwrap();
            };
            rewrite(damage);
            let error = read_members().unwrap_err();
            assert!(error.is_corrupt(), "{damage}: {error:?}");
            // Restore a valid row for the next damage.
            rewrite(
                "DELETE FROM python_runtime_artifact_members WHERE archive_member_path='corrupt.py'",
            );
            rewrite(
                "UPDATE python_runtime_artifact_members SET status='bytes_matched', member_role='runtime', installed_bytes_match=1",
            );
        }
    }

    #[test]
    fn empty_member_digest_is_rejected_as_malformed_evidence() {
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let workspace_id = WorkspaceId("e".repeat(64));
        let snapshot = empty_python_snapshot(
            &store,
            &workspace_id,
            "python-runtime-empty-member-digest-v1",
        );
        let cancellation = CancellationToken::default();
        let environment = |member_sha256| PythonRuntimeEnvironmentInput {
            source_scope: PathBuf::from("."),
            status: PythonRuntimeStatus::Incomplete,
            diagnostic: None,
            artifacts: vec![PythonRuntimeArtifactInput {
                purl: None,
                raw_version: None,
                archive_sha256: None,
                archive_path: PathBuf::from("/archives/example.whl"),
                installed_root: PathBuf::from("/site-packages"),
                status: PythonRuntimeStatus::Incomplete,
                diagnostic: None,
                members: vec![PythonRuntimeMemberInput {
                    archive_member_path: PathBuf::from("example.py"),
                    installed_path: None,
                    member_sha256,
                    installed_sha256: None,
                    installed_bytes_match: None,
                    role: PythonRuntimeMemberRole::Runtime,
                    status: PythonRuntimeStatus::Unresolved,
                    diagnostic: None,
                }],
                providers: Vec::new(),
            }],
            frontiers: Vec::new(),
            declared_environment: None,
            project_config: None,
        };

        let rejected = store.publish_python_runtime_providers(
            &snapshot,
            store
                .capture_workspace_projection_incarnation(&snapshot)
                .unwrap(),
            None,
            [0x55; 32],
            vec![environment(Some(String::new()))],
            &cancellation,
        );
        let error = rejected.expect_err("an empty supplied digest must fail publication");
        assert!(
            error
                .to_string()
                .contains("Python runtime SHA-256 must be 64 lowercase hexadecimal characters"),
            "empty supplied digest must fail at the digest validator, got {error:?}"
        );

        let publication = store
            .publish_python_runtime_providers(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                None,
                [0x55; 32],
                vec![environment(None)],
                &cancellation,
            )
            .expect("an unresolved member may omit its digest");
        let acquisition_id = publication.acquisition_id.get();
        let member: (Option<String>, String) = store
            .with_python_runtime_acquisition(
                publication.acquisition_id,
                &publication.snapshot,
                |tx| {
                    Ok(tx.query_row(
                        "SELECT member_sha256, status
                         FROM python_runtime_artifact_members
                         WHERE acquisition_id = ?1",
                        [acquisition_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?)
                },
            )
            .unwrap();
        assert_eq!(member, (None, "unresolved".to_owned()));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    use super::*;
    use crate::analyzer::store::WorkspaceId;
    #[doc(hidden)]
    pub fn empty_python_snapshot(
        store: &AnalyzerStore,
        workspace_id: &WorkspaceId,
        epoch: &str,
    ) -> WorkspaceSnapshotId {
        let generation = store
            .ensure_language_epoch_value("python", epoch)
            .expect("python generation");
        store
            .sync_workspace_snapshot_for_workspace(
                workspace_id,
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .expect("empty workspace revision")
    }
    #[doc(hidden)]
    pub fn declared_environment_fixture() -> (PythonDeclaredEnvironmentConfig, CsmiArtifactDigest) {
        (
            PythonDeclaredEnvironmentConfig {
                producer_version: "descriptor-1".to_owned(),
                resolver_version: "resolver-1".to_owned(),
                interpreter: PythonDeclaredInterpreter {
                    path: PathBuf::from(".venv/bin/python"),
                    sha256: "b".repeat(64),
                    implementation: "cpython".to_owned(),
                    python_version: "3.12.4".to_owned(),
                    abi: "cp312".to_owned(),
                    platform: "linux-x86_64".to_owned(),
                },
                launch: PythonDeclaredLaunchSemantics {
                    isolation: PythonDeclaredIsolationMode::Isolated,
                    site_startup: PythonDeclaredSiteStartupMode::Disabled,
                    environment: PythonDeclaredEnvironmentMode::ExplicitInputs,
                    import_path: PythonDeclaredImportPathMode::DeclaredRootsOnly,
                    finder: PythonDeclaredFinderMode::StandardFilesystem,
                    editable_installs: PythonDeclaredEditableInstallMode::Disabled,
                    native_extensions: PythonDeclaredNativeExtensionMode::Enabled,
                },
                entry_point: brokk_bifrost_core::analyzer::config::PythonDeclaredEntryPoint {
                    mode: PythonDeclaredEntryMode::Module,
                    root_slot_id: "source:app".to_owned(),
                    relative_path: PathBuf::from("pkg/main.py"),
                    working_directory_root_slot_id: "source:app".to_owned(),
                    working_directory: PathBuf::from("."),
                },
                extras: vec!["test".to_owned(), "fast".to_owned()],
                config_inputs: vec![
                    PythonDeclaredConfigInput {
                        ordinal: 0,
                        input_id: "resolver:pyproject".to_owned(),
                        role: PythonDeclaredConfigInputRole::ResolverConfiguration,
                        path: PathBuf::from("pyproject.toml"),
                        sha256: "c".repeat(64),
                    },
                    PythonDeclaredConfigInput {
                        ordinal: 1,
                        input_id: "entry:descriptor".to_owned(),
                        role: PythonDeclaredConfigInputRole::EntryConfiguration,
                        path: PathBuf::from(".bifrost/python-entry.json"),
                        sha256: "d".repeat(64),
                    },
                ],
                root_slots: vec![
                    PythonDeclaredRootSlot {
                        ordinal: 0,
                        slot_id: "source:app".to_owned(),
                        role: PythonDeclaredRootRole::Source,
                        path: PathBuf::from("src"),
                        artifact_index: None,
                    },
                    PythonDeclaredRootSlot {
                        ordinal: 1,
                        slot_id: "site:example".to_owned(),
                        role: PythonDeclaredRootRole::InstalledDistribution,
                        path: PathBuf::from(".venv/site-packages/example"),
                        artifact_index: Some(0),
                    },
                ],
            },
            CsmiArtifactDigest {
                algorithm: CsmiDigestAlgorithm::Sha256,
                coverage: PYTHON_DECLARED_PROJECT_CONFIG_COVERAGE.to_owned(),
                canonicalization: Some(
                    PYTHON_DECLARED_PROJECT_CONFIG_CANONICALIZATION_URI.to_owned(),
                ),
                value: "e".repeat(64),
            },
        )
    }
}
