//! Revision publication shared by source projections and retained configuration.

pub(super) const OPEN_PARTITION_DECISIONS_SQL: &str = "SELECT files.file_version_id, files.rel_path, files.blob_oid, files.projection_digest, files.file_present,
                    decisions.decision_digest, decisions.assignment_digest
             FROM workspace_file_versions AS files
             LEFT JOIN csharp_file_version_decisions AS decisions ON decisions.file_version_id = files.file_version_id
             WHERE files.workspace_id = ?1 AND files.lang = ?2 AND files.generation = ?3
               AND files.input_kind = ?4 AND files.valid_until IS NULL";

use git2::Oid;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::analyzer::semantic::source_admission::SourceAdmissionRefusal;
use crate::hash::{HashMap, HashSet};

use super::{AnalyzerStore, GenerationId, Result, StoreError, WorkspaceId, WorkspaceSnapshotId};

pub use brokk_bifrost_store_api::snapshot::{
    PinnedWorkspaceInputKind, PinnedWorkspaceInputRow, WorkspaceProjectionIncarnation,
    WorkspaceProjectionIncarnations,
};

/// Exact input bytes retained independently of source extraction or Cargo parsing.
#[derive(Clone)]
#[doc(hidden)]
pub struct WorkspaceConfigurationInput {
    #[doc(hidden)]
    pub relative_path: String,
    content_oid: Oid,
    #[doc(hidden)]
    pub source_bytes: Box<[u8]>,
    #[doc(hidden)]
    pub file_present: bool,
    // Request-only capture metadata; retain() persists local bytes separately.
    // The acquired input set stores typed facts/hashes, never external TOML.
    rust_cargo_external_reads:
        std::sync::Arc<[crate::analyzer::semantic_model::ExternalDiscoveryRead]>,
    rust_cargo_acquisition: Option<
        std::sync::Arc<brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
    >,
}

impl WorkspaceConfigurationInput {
    /// Whether a recorder may name this source or native metadata path in a
    /// File read for `language`. Metadata ownership does not make it source
    /// code, so source admission keeps its narrower language classification.
    #[doc(hidden)]
    pub fn may_record_file_read(
        language: crate::analyzer::Language,
        file: &crate::analyzer::ProjectFile,
    ) -> bool {
        brokk_bifrost_core::analyzer::common::workspace_language_for_file(file) == language
            || Self::is_native_input(language, file.rel_path())
    }

    /// Workspace-contained inputs shared by capture and selected-context guards.
    #[doc(hidden)]
    pub fn is_native_input(language: crate::analyzer::Language, path: &std::path::Path) -> bool {
        crate::analyzer::store::store_language_support_for_hook(
            language,
            "is_configuration_input_path",
        )
        .is_some_and(|support| support.is_configuration_input_path(path))
    }

    #[doc(hidden)]
    pub fn include_native_metadata_paths(
        project: &dyn crate::analyzer::Project,
        files: &std::collections::BTreeSet<crate::analyzer::ProjectFile>,
        language: crate::analyzer::Language,
        inputs: &mut std::collections::BTreeSet<crate::analyzer::ProjectFile>,
    ) -> std::io::Result<()> {
        use crate::analyzer::{Language, ProjectFile};
        use std::collections::BTreeSet;
        let root = project.root();
        // Metadata can be readable by path even when ignore rules omit it
        // from enumeration. Membership still belongs to the selected Project.
        if let Some(support) = crate::analyzer::store::store_language_support_for_hook(
            language,
            "include_native_metadata_paths",
        ) {
            support.include_native_metadata_paths(project, files, inputs)?;
        }
        if super::resolution_operation::nominal_rules::jvm_package_rules().admits(language) {
            // The toolchain selector is read explicitly even when .bifrost is
            // excluded from the project's ordinary source listing.
            let toolchains = ProjectFile::new(
                root,
                std::path::PathBuf::from(".bifrost/jvm-toolchains.json"),
            );
            if toolchains.abs_path().try_exists()? {
                inputs.insert(toolchains);
            }
        }
        if language == Language::Rust {
            let source_directories = metadata_ancestor_directories(files.iter().filter(|file| {
                file.rel_path()
                    .extension()
                    .is_some_and(|extension| extension == "rs")
            }));
            for directory in source_directories {
                let manifest = ProjectFile::new(root, directory.join("Cargo.toml"));
                if manifest.abs_path().try_exists()? {
                    inputs.insert(manifest);
                }
            }
            let crate_directories = inputs
                .iter()
                .filter(|file| {
                    file.rel_path()
                        .file_name()
                        .is_some_and(|name| name == "Cargo.toml")
                })
                .map(|file| {
                    file.rel_path()
                        .parent()
                        .expect("manifest parent")
                        .to_path_buf()
                })
                .collect::<Vec<_>>();
            for directory in crate_directories {
                for kind in brokk_bifrost_core::analyzer::project::RUST_TARGET_LAYOUT_DIRECTORIES {
                    let target_directory = root.join(&directory).join(kind);
                    let entries = match std::fs::read_dir(target_directory) {
                        Ok(entries) => entries,
                        // Cargo discovers no targets where the layout directory is
                        // absent or is an ordinary file.
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                            ) =>
                        {
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    for entry in entries {
                        let entry = entry?;
                        let main = ProjectFile::new(
                            root,
                            directory.join(kind).join(entry.file_name()).join("main.rs"),
                        );
                        if main.abs_path().is_file() {
                            inputs.insert(main);
                        }
                    }
                }
            }
            let directories = metadata_ancestor_directories(inputs.iter().filter(|file| {
                file.rel_path()
                    .file_name()
                    .is_some_and(|name| name == "Cargo.toml")
            }));
            for directory in directories {
                for name in ["Cargo.lock", ".cargo/config.toml", ".cargo/config"] {
                    let file = ProjectFile::new(root, directory.join(name));
                    if file.abs_path().try_exists()? {
                        inputs.insert(file);
                    }
                }
            }
        }
        if matches!(language, Language::JavaScript | Language::TypeScript) {
            let directories = metadata_ancestor_directories(inputs.iter().filter(|file| {
                file.rel_path()
                    .file_name()
                    .is_some_and(|name| name == "package.json")
            }));
            for directory in directories {
                for name in [
                    "package.json",
                    "package-lock.json",
                    "npm-shrinkwrap.json",
                    "pnpm-lock.yaml",
                    "yarn.lock",
                ] {
                    let file = ProjectFile::new(root, directory.join(name));
                    if file.abs_path().try_exists()? {
                        inputs.insert(file);
                    }
                }
            }
        }
        if language == Language::CSharp {
            // MSBuild imports the nearest Directory.Build.props/.targets and
            // Directory.Packages.props above a project whether or not ignore
            // rules list them, and each can change the project's items. Probe
            // them by path so membership records their bytes, or absence.
            let directories = metadata_ancestor_directories(inputs.iter().filter(|file| {
                file.rel_path()
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("csproj"))
            }));
            for directory in directories {
                for name in [
                    "Directory.Build.props",
                    "Directory.Build.targets",
                    "Directory.Packages.props",
                ] {
                    let file = ProjectFile::new(root, directory.join(name));
                    if file.abs_path().try_exists()? {
                        inputs.insert(file);
                    }
                }
            }
        }
        if language == Language::Go {
            // Go reads metadata beside its module/workspace manifests even
            // when ignore rules omit checksums or vendor metadata from listing.
            let mut roots = BTreeSet::from([std::path::PathBuf::new()]);
            for file in inputs.iter() {
                if matches!(
                    file.rel_path().file_name().and_then(|name| name.to_str()),
                    Some("go.mod" | "go.work")
                ) {
                    roots.insert(
                        file.rel_path()
                            .parent()
                            .expect("relative input parent")
                            .to_path_buf(),
                    );
                }
            }
            for relative_root in roots {
                for name in [
                    "go.mod",
                    "go.sum",
                    "go.work",
                    "go.work.sum",
                    "vendor/modules.txt",
                ] {
                    let file = ProjectFile::new(root, relative_root.join(name));
                    if file.abs_path().try_exists()? {
                        inputs.insert(file);
                    }
                }
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn new(relative_path: String, source_bytes: Box<[u8]>) -> Self {
        assert!(!relative_path.is_empty());
        assert!(
            std::path::Path::new(&relative_path)
                .components()
                .all(|component| { matches!(component, std::path::Component::Normal(_)) }),
            "configuration path must be workspace relative"
        );
        Self {
            content_oid: Oid::hash_object(git2::ObjectType::Blob, &source_bytes)
                .expect("hashing configuration input"),
            relative_path,
            source_bytes,
            file_present: true,
            rust_cargo_acquisition: None,
            rust_cargo_external_reads: Default::default(),
        }
    }

    #[doc(hidden)]
    pub fn absent(relative_path: String) -> Self {
        let mut input = Self::new(relative_path, Box::new([]));
        input.file_present = false;
        input
    }

    /// Attach one explicitly acquired input view to this capture. The chosen
    /// anchor is an existing local configuration input, not a synthetic file.
    #[doc(hidden)]
    pub fn attach_rust_cargo_acquisition(
        inputs: &mut [Self],
        view: brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView,
    ) {
        for input in inputs.iter_mut() {
            input.rust_cargo_acquisition = None;
        }
        if let Some(input) = inputs.first_mut() {
            input.rust_cargo_acquisition = Some(std::sync::Arc::new(view));
        }
    }

    /// Existing read keys are ephemeral admission receipts. They are never
    /// written by retain() or included in the persisted acquired input record.
    #[doc(hidden)]
    pub fn attach_rust_cargo_external_reads(
        inputs: &mut [Self],
        reads: Vec<crate::analyzer::semantic_model::ExternalDiscoveryRead>,
    ) {
        for input in inputs.iter_mut() {
            input.rust_cargo_external_reads = Default::default();
        }
        if let Some(input) = inputs.first_mut() {
            input.rust_cargo_external_reads = reads.into();
        }
    }
    #[doc(hidden)]
    pub fn rust_cargo_external_reads(
        inputs: &[Self],
    ) -> std::sync::Arc<[crate::analyzer::semantic_model::ExternalDiscoveryRead]> {
        inputs
            .iter()
            .find(|input| !input.rust_cargo_external_reads.is_empty())
            .map_or_else(Default::default, |input| {
                std::sync::Arc::clone(&input.rust_cargo_external_reads)
            })
    }

    #[doc(hidden)]
    pub fn rust_cargo_acquisition(
        inputs: &[Self],
    ) -> Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView> {
        let mut views = inputs
            .iter()
            .filter_map(|input| input.rust_cargo_acquisition.as_deref());
        let view = views.next()?;
        views.next().is_none().then_some(view)
    }

    #[doc(hidden)]
    pub fn relative_path(&self) -> &str {
        &self.relative_path
    }
    #[doc(hidden)]
    pub fn content_oid(&self) -> Oid {
        self.content_oid
    }
    #[doc(hidden)]
    pub fn source_bytes(&self) -> &[u8] {
        &self.source_bytes
    }

    pub(super) fn row(&self) -> WorkspaceInputRow<'_> {
        WorkspaceInputRow {
            relative_path: &self.relative_path,
            content_oid: self.content_oid(),
            projection_digest: None,
            csharp_decision: None,
            file_present: Some(self.file_present),
        }
    }

    pub(super) fn retain(&self, tx: &Transaction<'_>) -> Result<()> {
        let oid = self.content_oid.to_string();
        let affected_computed = collect_computed_rust_manifest_set_digests_for_blob(tx, &oid)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO workspace_input_sources(content_oid, source_bytes)
             VALUES(?1, ?2)",
            params![&oid, &self.source_bytes],
        )?;
        let equal: bool = tx.query_row(
            "SELECT source_bytes = ?2 FROM workspace_input_sources WHERE content_oid = ?1",
            params![&oid, &self.source_bytes],
            |row| row.get(0),
        )?;
        if !equal {
            return Err(StoreError::new(format!(
                "retained configuration bytes conflict for {} at {:?}",
                self.content_oid, self.relative_path,
            )));
        }
        if inserted == 1 && !affected_computed.is_empty() {
            recompute_rust_manifest_set_digests(tx, &affected_computed)?;
        }
        Ok(())
    }
}

/// Ancestors of selected inputs, including the workspace root.
#[doc(hidden)]
pub fn metadata_ancestor_directories<'a>(
    files: impl Iterator<Item = &'a crate::analyzer::ProjectFile>,
) -> std::collections::BTreeSet<std::path::PathBuf> {
    std::iter::once(std::path::PathBuf::new())
        .chain(files.flat_map(|file| {
            file.rel_path()
                .parent()
                .into_iter()
                .flat_map(std::path::Path::ancestors)
                .map(std::path::Path::to_path_buf)
        }))
        .collect()
}

/// Digest of one revision's complete configuration partition. Inputs must be
/// ordered by relative path, the order SQL `ORDER BY rel_path` also yields.
#[doc(hidden)]
pub fn configuration_digest<'a>(
    inputs: impl IntoIterator<Item = (&'a str, Oid, Option<bool>)>,
) -> crate::analyzer::semantic::ids::StableDigest {
    let mut digest = crate::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost-workspace-configuration:v1",
    );
    let mut previous: Option<&str> = None;
    for (relative_path, content_oid, present) in inputs {
        debug_assert!(
            previous.is_none_or(|previous| previous < relative_path),
            "configuration inputs ordered by unique path: {previous:?} then {relative_path:?}"
        );
        previous = Some(relative_path);
        digest.field(
            relative_path,
            match present {
                Some(true) => content_oid.as_bytes(),
                Some(false) => b"absent",
                None => b"unvalidated",
            },
        );
    }
    crate::analyzer::semantic::ids::StableDigest::from_array(digest.finish())
}

pub(super) const SELECTED_CONFIGURATION_BYTES_SQL: &str = "SELECT retained.source_bytes
     FROM workspace_file_versions AS versions
     JOIN workspace_input_sources AS retained ON retained.content_oid = versions.blob_oid
     WHERE versions.workspace_id = ?1 AND versions.lang = ?2
       AND versions.generation = ?3 AND versions.rel_path = ?4
       AND versions.input_kind = 'configuration'
       AND versions.valid_from <= ?5
       AND (versions.valid_until IS NULL OR ?5 < versions.valid_until)";

pub(super) const SELECTED_CARGO_MANIFESTS_SQL: &str =
    "SELECT versions.rel_path, retained.source_bytes
     FROM workspace_file_versions AS versions
     JOIN workspace_input_sources AS retained ON retained.content_oid = versions.blob_oid
     WHERE versions.workspace_id = ?1 AND versions.lang = ?2
       AND versions.generation = ?3 AND versions.input_kind = 'configuration'
       AND versions.valid_from <= ?4
       AND (versions.valid_until IS NULL OR ?4 < versions.valid_until)
       AND (versions.rel_path = 'Cargo.toml' OR versions.rel_path GLOB '*/Cargo.toml')";

// Layout membership is shared with the classifier rather than duplicated in SQL.
pub(super) const SELECTED_RUST_TARGET_ROOTS_SQL: &str = "SELECT rel_path
       FROM workspace_file_versions
       WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
         AND input_kind IN ('source', 'configuration') AND file_present = 1 AND valid_from <= ?4
         AND (valid_until IS NULL OR ?4 < valid_until)
         AND rel_path GLOB '*/main.rs'";

#[derive(Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum NativeConfigurationOverlayAuthority {
    Current,
    Mismatch(String),
    Cancelled,
}

impl super::AnalyzerStore {
    /// The canonical OwnModule identity already published with this file version.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_module_name(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<String>> {
        let conn = self.read_conn()?;
        Self::selected_module_name_with_conn(&conn, snapshot, relative_path)
    }

    /// Read a selected module without checking out another store connection.
    pub fn selected_module_name_with_conn(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<String>> {
        conn.query_row(
            "SELECT anchors.package_name FROM workspace_file_versions versions
             JOIN workspace_file_anchor_rows anchors USING(file_version_id)
             WHERE versions.workspace_id=?1 AND versions.lang=?2
               AND versions.generation=?3 AND versions.rel_path=?4
               AND versions.input_kind='source'
               AND versions.valid_from<=?5
               AND (versions.valid_until IS NULL OR ?5<versions.valid_until)
               AND anchors.anchor_kind='own_module' AND anchors.anchor_pop=0",
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                relative_path,
                snapshot.revision
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Preload target layout before a query holds a store reader.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_rust_target_roots(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<std::collections::HashSet<String>> {
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(SELECTED_RUST_TARGET_ROOTS_SQL)?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| row.get::<_, String>(0),
        )?;
        rows.filter(|row| {
            row.as_ref().map_or(true, |path| {
                brokk_bifrost_core::analyzer::project::is_rust_target_layout_main(
                    std::path::Path::new(path),
                )
            })
        })
        .collect::<rusqlite::Result<_>>()
        .map_err(StoreError::from)
    }

    /// Capture naming authority at publication, before any query holds a reader.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_cargo_manifests(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<crate::hash::HashMap<String, Vec<u8>>> {
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(SELECTED_CARGO_MANIFESTS_SQL)?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(StoreError::from)
    }

    /// Configuration-class inputs only; capture and overlay proofs use the same language hook.
    pub fn rust_configuration_inputs_on_connection(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(String, String, Vec<u8>)>> {
        let mut statement = conn.prepare_cached(
            "SELECT versions.rel_path, versions.blob_oid, retained.source_bytes
          FROM main.workspace_file_versions versions
          LEFT JOIN main.workspace_input_sources retained ON retained.content_oid=versions.blob_oid
          WHERE versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?2
          AND versions.input_kind='configuration' AND versions.file_present=1
          AND versions.valid_from<=?3 AND (versions.valid_until IS NULL OR ?3<versions.valid_until)
          ORDER BY versions.rel_path",
        )?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )?;
        let mut inputs = Vec::new();
        for row in rows {
            let (path, oid, bytes) = row?;
            if !WorkspaceConfigurationInput::is_native_input(
                crate::analyzer::Language::Rust,
                std::path::Path::new(&path),
            ) {
                continue;
            }
            let bytes = bytes.ok_or_else(|| {
                StoreError::corrupt(format!("configuration bytes missing: {path}"))
            })?;
            inputs.push((path, oid, bytes));
        }
        Ok(inputs)
    }

    /// Exact configuration bytes, including absence, selected by this revision.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_configuration_source(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        let conn = self.read_conn()?;
        Self::selected_configuration_source_with_conn(&conn, snapshot, relative_path)
    }

    /// Read retained configuration without checking out a second connection.
    pub fn selected_configuration_source_with_conn(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        conn.query_row(
            SELECTED_CONFIGURATION_BYTES_SQL,
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                relative_path,
                snapshot.revision
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Return the first native configuration overlay that cannot use the disk
    /// context selected by this exact workspace revision. Bytes live in SQL;
    /// this check retains only one input for the duration of the request.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn native_configuration_overlay_mismatch(
        &self,
        project: &dyn crate::analyzer::Project,
        snapshots: &super::WorkspaceSnapshots,
        storage_language: &str,
        language: crate::analyzer::Language,
        cancellation: &crate::CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority> {
        if cancellation.is_cancelled() {
            return Ok(NativeConfigurationOverlayAuthority::Cancelled);
        }
        let Some(overlays) = project.overlay_content() else {
            return Ok(NativeConfigurationOverlayAuthority::Current);
        };
        if !overlays.entries().iter().any(|(file, _)| {
            WorkspaceConfigurationInput::is_native_input(language, file.rel_path())
        }) {
            return Ok(if cancellation.is_cancelled() {
                NativeConfigurationOverlayAuthority::Cancelled
            } else {
                NativeConfigurationOverlayAuthority::Current
            });
        }
        let conn = self.read_conn()?;
        Self::native_configuration_overlay_mismatch_on_connection(
            &conn,
            project,
            snapshots,
            storage_language,
            language,
            cancellation,
        )
    }

    /// Check configuration bytes on the connection held by a selected operation.
    #[doc(hidden)]
    pub fn native_configuration_overlay_mismatch_on_connection(
        conn: &Connection,
        project: &dyn crate::analyzer::Project,
        snapshots: &super::WorkspaceSnapshots,
        storage_language: &str,
        language: crate::analyzer::Language,
        cancellation: &crate::CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority> {
        if cancellation.is_cancelled() {
            return Ok(NativeConfigurationOverlayAuthority::Cancelled);
        }
        let Some(overlays) = project.overlay_content() else {
            return Ok(NativeConfigurationOverlayAuthority::Current);
        };
        for (file, digest) in overlays.entries() {
            if cancellation.is_cancelled() {
                return Ok(NativeConfigurationOverlayAuthority::Cancelled);
            }
            if !WorkspaceConfigurationInput::is_native_input(language, file.rel_path()) {
                continue;
            }
            let path = crate::path_utils::rel_path_string(file);
            let Some(snapshot) = snapshots.get(storage_language) else {
                return Ok(NativeConfigurationOverlayAuthority::Mismatch(path));
            };
            let bytes: Option<Vec<u8>> = conn
                .query_row(
                    SELECTED_CONFIGURATION_BYTES_SQL,
                    params![
                        snapshot.workspace_id.as_str(),
                        storage_language,
                        snapshot.generation.get(),
                        path,
                        snapshot.revision
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            if cancellation.is_cancelled() {
                return Ok(NativeConfigurationOverlayAuthority::Cancelled);
            }
            if !bytes.is_some_and(|bytes| {
                crate::analyzer::canonical_hash::sha256_bytes(&bytes) == *digest
            }) {
                return Ok(NativeConfigurationOverlayAuthority::Mismatch(path));
            }
        }
        if cancellation.is_cancelled() {
            return Ok(NativeConfigurationOverlayAuthority::Cancelled);
        }
        Ok(NativeConfigurationOverlayAuthority::Current)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum WorkspaceInputKind {
    Source,
    Configuration,
}

impl WorkspaceInputKind {
    fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Configuration => "configuration",
        }
    }
}

pub(super) struct WorkspaceInputRow<'a> {
    pub relative_path: &'a str,
    pub content_oid: Oid,
    pub projection_digest: Option<&'a str>,
    pub csharp_decision: Option<super::csharp_compilation::FileVersionDecision>,
    pub file_present: Option<bool>,
}

/// A live source that source admission refused. It has no source row; this
/// row completes the revision's input domain with the refusal evidence, so a
/// reader can tell an explained exclusion from a missing or changed input.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct WorkspaceSourceRefusalRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub blob_oid: Oid,
    #[doc(hidden)]
    pub reason: SourceAdmissionRefusal,
}

impl WorkspaceSourceRefusalRow {
    /// The `workspace_source_refusals.reason` object.
    fn reason_json(&self) -> serde_json::Value {
        use crate::analyzer::semantic::source_admission::AdmissionDimension;
        use serde_json::json;
        match &self.reason {
            SourceAdmissionRefusal::Binary => json!({"code": "binary"}),
            SourceAdmissionRefusal::ProofRejected => json!({"code": "proof_rejected"}),
            SourceAdmissionRefusal::StructuralLine { limit, observed } => {
                json!({"code": "structural_line", "limit": limit, "observed": observed})
            }
            SourceAdmissionRefusal::Budget {
                dimension,
                limit,
                observed,
            } => {
                let dimension = match dimension {
                    AdmissionDimension::SourceBytes => "source_bytes",
                    AdmissionDimension::ExcludedNodes => "excluded_nodes",
                };
                json!({"code": "budget", "dimension": dimension, "limit": limit, "observed": observed})
            }
        }
    }
}

/// Refusal rows one publication closes and opens, applied at the revision
/// that also carries its file-version changes.
#[derive(Default)]
pub(super) struct WorkspaceRefusalChanges<'a> {
    closed_paths: Vec<String>,
    opened: Vec<&'a WorkspaceSourceRefusalRow>,
}

impl<'a> WorkspaceRefusalChanges<'a> {
    fn is_empty(&self) -> bool {
        self.closed_paths.is_empty() && self.opened.is_empty()
    }

    /// Replace every open refusal row of one storage language that the
    /// publisher owns; rows at `foreign_paths` belong to another publisher.
    pub(super) fn replacing(
        tx: &Transaction<'_>,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        rows: &'a [WorkspaceSourceRefusalRow],
        foreign_paths: &HashSet<String>,
    ) -> Result<Self> {
        let mut incoming = HashMap::default();
        for row in rows {
            assert!(
                incoming.insert(row.rel_path.as_str(), row).is_none(),
                "unique refused paths"
            );
            assert!(
                !foreign_paths.contains(&row.rel_path),
                "a publisher does not refuse a path it names as foreign: {}",
                row.rel_path
            );
        }
        let mut changes = Self::default();
        let mut statement = tx.prepare_cached(
            "SELECT rel_path, blob_oid, json(reason) FROM workspace_source_refusals
             WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND valid_until IS NULL",
        )?;
        let mut open = statement.query(params![workspace_id.as_str(), lang, generation.0])?;
        while let Some(row) = open.next()? {
            let path: String = row.get(0)?;
            if foreign_paths.contains(&path) {
                continue;
            }
            let (oid, reason): (String, String) = (row.get(1)?, row.get(2)?);
            let unchanged = incoming
                .get(path.as_str())
                .is_some_and(|new| refusal_matches(new, &oid, &reason));
            if unchanged {
                incoming.remove(path.as_str());
            } else {
                changes.closed_paths.push(path);
            }
        }
        changes.opened.extend(incoming.into_values());
        Ok(changes)
    }

    /// Replace the refusal row, if any, of one path in one storage language.
    pub(super) fn replacing_path(
        tx: &Transaction<'_>,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        rel_path: &str,
        refusal: Option<&'a WorkspaceSourceRefusalRow>,
    ) -> Result<Self> {
        if let Some(refusal) = refusal {
            assert_eq!(
                refusal.rel_path, rel_path,
                "a path replacement refuses that path"
            );
        }
        let open = tx
            .query_row(
                "SELECT blob_oid, json(reason) FROM workspace_source_refusals
                 WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
                   AND rel_path = ?4 AND valid_until IS NULL",
                params![workspace_id.as_str(), lang, generation.0, rel_path],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let unchanged = match (&open, refusal) {
            (None, None) => true,
            (Some((oid, reason)), Some(new)) => refusal_matches(new, oid, reason),
            _ => false,
        };
        let mut changes = Self::default();
        if !unchanged {
            if open.is_some() {
                changes.closed_paths.push(rel_path.to_owned());
            }
            changes.opened.extend(refusal);
        }
        Ok(changes)
    }
}

/// Admission is a function of the bytes and the process's admission policy,
/// which not every language folds into its epoch, so the reason is compared
/// as well as the blob.
fn refusal_matches(new: &WorkspaceSourceRefusalRow, oid: &str, reason: &str) -> bool {
    oid == new.blob_oid.to_string()
        && serde_json::from_str::<serde_json::Value>(reason)
            .expect("the schema checks refusal reasons are JSON")
            == new.reason_json()
}

/// A complete replacement of the rows one publisher owns in one input family;
/// omitted families remain selected.
///
/// Two publishers can share one family of one storage language: the
/// analyzer's ordinary workspace sync owns the files whose own storage
/// language this is, and a content-reading publisher (C++ publishes the C
/// reading of headers under `cpp:c`) owns the other files it mounts there.
/// Each names the paths the other owns in `foreign_paths`, and their open
/// rows are left as they are. Without that, each publisher closed the
/// other's rows and every warm start advanced the revision twice (#3763).
pub(super) struct WorkspaceInputPartition<'a> {
    pub kind: WorkspaceInputKind,
    pub rows: &'a [WorkspaceInputRow<'a>],
    pub foreign_paths: &'a HashSet<String>,
}

pub(super) type PublishedWorkspaceInputChanges = (
    WorkspaceSnapshotId,
    HashMap<(WorkspaceInputKind, String), i64>,
);

/// An open input version as the partition replacement compares it.
pub(super) struct OpenInput {
    pub id: i64,
    pub path: String,
    oid: Oid,
    digest: Option<String>,
    present: Option<bool>,
    decision: Option<super::csharp_compilation::FileVersionDecision>,
}

impl OpenInput {
    /// Whether `incoming` replaces this version with an identical input, so the
    /// version stays open. The one predicate of both the replacement and the
    /// pre-publication question of which inputs it will change.
    pub(super) fn matches(&self, incoming: Option<&WorkspaceInputRow<'_>>) -> bool {
        incoming.is_some_and(|new| {
            new.content_oid == self.oid
                && new.projection_digest == self.digest.as_deref()
                && new.csharp_decision == self.decision
                && new.file_present == self.present
        })
    }
}

pub(super) fn open_inputs(
    conn: &Connection,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    kind: WorkspaceInputKind,
) -> Result<Vec<OpenInput>> {
    let mut statement = conn.prepare_cached(OPEN_PARTITION_DECISIONS_SQL)?;
    let rows = statement.query_map(
        params![workspace_id.as_str(), lang, generation.0, kind.label()],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<bool>>(4)?,
                super::csharp_compilation::decode_file_decision(row, 5)?,
            ))
        },
    )?;
    rows.map(|row| {
        let (id, path, oid, digest, present, decision) = row?;
        Ok(OpenInput {
            id,
            path,
            oid: Oid::from_str(&oid)?,
            digest,
            present,
            decision,
        })
    })
    .collect()
}

/// Publish all supplied input families at one revision and return new row IDs.
/// The caller inserts source projection children before committing the same
/// transaction. Configuration-only changes never replace source rows.
#[allow(clippy::too_many_arguments)]
pub(super) fn replace_workspace_input_partitions(
    tx: &Transaction<'_>,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    partitions: &[WorkspaceInputPartition<'_>],
    refusals: &WorkspaceRefusalChanges<'_>,
    acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
) -> Result<PublishedWorkspaceInputChanges> {
    super::require_current_generation(tx, lang, generation)?;
    let head = tx
        .query_row(
            "SELECT revision FROM workspace_heads
             WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3",
            params![workspace_id.as_str(), lang, generation.0],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let mut closed_ids = Vec::new();
    let mut replacements = Vec::new();
    let mut kinds = crate::hash::HashSet::default();
    for partition in partitions {
        assert!(
            kinds.insert(partition.kind),
            "one replacement per input family"
        );
        let mut incoming = HashMap::default();
        for row in partition.rows {
            assert_eq!(
                row.projection_digest.is_some(),
                partition.kind == WorkspaceInputKind::Source,
                "only source inputs own projection digests"
            );
            assert!(
                incoming.insert(row.relative_path, row).is_none(),
                "unique input paths"
            );
            assert!(
                !partition.foreign_paths.contains(row.relative_path),
                "a publisher does not supply a row it names as foreign: {}",
                row.relative_path
            );
        }
        for open in open_inputs(tx, workspace_id, lang, generation, partition.kind)? {
            if partition.foreign_paths.contains(&open.path) {
                continue;
            }
            if open.matches(incoming.get(open.path.as_str()).copied()) {
                incoming.remove(open.path.as_str());
            } else {
                closed_ids.push(open.id);
            }
        }
        replacements.extend(incoming.into_values().map(|row| (partition.kind, row)));
    }
    publish_workspace_input_changes(
        tx,
        budget,
        workspace_id,
        lang,
        generation,
        head,
        &closed_ids,
        &replacements,
        refusals,
        acquired,
    )
}

fn workspace_projection_incarnation_on(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<WorkspaceProjectionIncarnation>> {
    // Active projections retain their first revision across edits. Candidate
    // rollback and recreation can leave gaps in revision numbering. Teardown
    // and stale generation reclamation remove the head.
    let head = conn
        .prepare_cached(
            "SELECT head.revision, (
                SELECT first.incarnation FROM workspace_revision_incarnations AS first
                WHERE first.workspace_id = head.workspace_id AND first.lang = head.lang
                  AND first.generation = head.generation
                ORDER BY first.revision LIMIT 1
             ) FROM workspace_heads AS head
             WHERE head.workspace_id = ?1 AND head.lang = ?2 AND head.generation = ?3
               AND EXISTS(
                   SELECT 1 FROM workspace_revision_incarnations AS requested
                   WHERE requested.workspace_id = ?1 AND requested.lang = ?2
                     AND requested.generation = ?3 AND requested.revision = ?4
               )",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision,
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
        )
        .optional()?;
    let Some((head_revision, incarnation)) = head else {
        return Ok(None);
    };
    let incarnation = incarnation.expect("a live workspace head has a first-revision incarnation");
    Ok((snapshot.revision <= head_revision)
        .then_some(WorkspaceProjectionIncarnation::from_persisted(incarnation)))
}

fn stale_workspace_projection(
    snapshot: &WorkspaceSnapshotId,
    captured: Option<WorkspaceProjectionIncarnation>,
    current: Option<WorkspaceProjectionIncarnation>,
) -> StoreError {
    StoreError::stale_generation(format!(
        "stale workspace projection at {}:{}:{}:{}: captured incarnation {:?}, current incarnation {:?}",
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.0,
        snapshot.revision,
        captured.map(WorkspaceProjectionIncarnation::get),
        current.map(WorkspaceProjectionIncarnation::get),
    ))
}

/// Capture before staging and carry the value into the publication transaction.
pub(super) fn capture_workspace_projection_incarnation(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<WorkspaceProjectionIncarnation> {
    workspace_projection_incarnation_on(conn, snapshot)?
        .ok_or_else(|| stale_workspace_projection(snapshot, None, None))
}

/// Check before writing any rows derived from an earlier staging operation.
#[doc(hidden)]
pub fn require_workspace_projection_incarnation(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    captured: WorkspaceProjectionIncarnation,
) -> Result<()> {
    let current = workspace_projection_incarnation_on(conn, snapshot)?;
    if current != Some(captured) {
        return Err(stale_workspace_projection(
            snapshot,
            Some(captured),
            current,
        ));
    }
    Ok(())
}

impl AnalyzerStore {
    /// Capture the live projection before staging rows for a later writer job.
    #[doc(hidden)]
    pub fn capture_workspace_projection_incarnation(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<WorkspaceProjectionIncarnation> {
        let conn = self.checkout_read_conn()?;
        capture_workspace_projection_incarnation(&conn, snapshot)
    }

    /// Capture all input delta bases in one read transaction before staging.
    #[doc(hidden)]
    pub fn capture_workspace_projection_incarnations(
        &self,
        snapshots: &super::WorkspaceSnapshots,
    ) -> Result<WorkspaceProjectionIncarnations> {
        let mut conn = self.checkout_read_conn()?;
        let tx = conn.transaction()?;
        let captured = snapshots
            .iter()
            .map(|(lang, snapshot)| {
                Ok((
                    lang.clone(),
                    capture_workspace_projection_incarnation(&tx, snapshot)?,
                ))
            })
            .collect::<Result<_>>()?;
        tx.commit()?;
        Ok(captured)
    }
}

/// Allocate the revision after `head` and make it the generation's head. This
/// is the one place a workspace revision is allocated. The caller closes and
/// opens the file versions that revision carries; a file version still open
/// stays valid across it.
pub(super) fn open_workspace_revision(
    tx: &Transaction<'_>,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    head: Option<i64>,
) -> Result<i64> {
    let revision = super::candidate_isolation::allocate_revision_and_record_pending(
        tx,
        workspace_id,
        lang,
        generation,
        head,
    )?;
    tx.execute(
        "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
         VALUES(?1, ?2, ?3, ?4)",
        params![workspace_id.as_str(), lang, generation.0, revision],
    )?;
    tx.execute(
        "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
         VALUES(?1, ?2, ?3, ?4)
         ON CONFLICT(workspace_id, lang, generation)
         DO UPDATE SET revision = excluded.revision",
        params![workspace_id.as_str(), lang, generation.0, revision],
    )?;
    Ok(revision)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn publish_workspace_input_changes(
    tx: &Transaction<'_>,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    head: Option<i64>,
    closed_ids: &[i64],
    replacements: &[(WorkspaceInputKind, &WorkspaceInputRow<'_>)],
    refusals: &WorkspaceRefusalChanges<'_>,
    acquired: Option<&brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView>,
) -> Result<PublishedWorkspaceInputChanges> {
    // A complete predecessor plus the explicitly published replacement decisions
    // proves completeness inductively. Unknown predecessors require one census;
    // no application counter or per-edit walk of an unchanged selected set.
    let predecessor_complete = head
        .map(|revision| {
            selected_set_complete(
                tx,
                &WorkspaceSnapshotId {
                    workspace_id: workspace_id.clone(),
                    lang: lang.to_owned(),
                    generation,
                    revision,
                },
            )
        })
        .transpose()?
        .unwrap_or(false);
    let replacements_complete = lang != "csharp"
        || replacements.iter().all(|(kind, row)| {
            *kind != WorkspaceInputKind::Source || row.csharp_decision.is_some()
        });
    // A source-only publication carries the prior snapshot's explicitly
    // recorded config input, validated again against the new local references.
    // This is an exact revision lookup inside admission, never a head guess.
    let carried = if acquired.is_none() && lang == "rust" {
        head.map(|revision| {
            super::rust_acquired_cargo_config::selected(
                tx,
                &WorkspaceSnapshotId {
                    workspace_id: workspace_id.clone(),
                    lang: lang.to_owned(),
                    generation,
                    revision,
                },
                &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
            )
        })
        .transpose()?
        .flatten()
    } else {
        None
    };
    let acquired = acquired.or(carried.as_ref());
    // What the previous revision's acquisition meant. Local input OIDs are not
    // part of it, so republishing an edit that keeps the meaning (a comment)
    // withdraws nothing.
    let previous_acquired_effect = if lang == "rust" {
        head.map(|revision| {
            super::rust_acquired_cargo_config::selected(
                tx,
                &WorkspaceSnapshotId {
                    workspace_id: workspace_id.clone(),
                    lang: lang.to_owned(),
                    generation,
                    revision,
                },
                &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
            )
        })
        .transpose()?
        .flatten()
        .map(|view| view.effective_digest())
    } else {
        None
    };
    // Non-Rust and test-only snapshots may have no Cargo acquisition. They
    // publish an explicit unknown view, never an evidence set without a view.
    let unknown =
        brokk_bifrost_rust::cargo_config::acquired::RustCargoAcquiredConfigView::default();
    let effective_acquired = acquired.unwrap_or(&unknown);
    let mut inserted = HashMap::default();
    let revision = match head {
        Some(revision)
            if closed_ids.is_empty()
                && replacements.is_empty()
                && refusals.is_empty()
                && super::dependency_file_evidence::disk_evidence_identity_matches(
                    tx,
                    &WorkspaceSnapshotId {
                        workspace_id: workspace_id.clone(),
                        lang: lang.to_owned(),
                        generation,
                        revision,
                    },
                    effective_acquired,
                )? =>
        {
            revision
        }
        _ => {
            let revision = open_workspace_revision(tx, workspace_id, lang, generation, head)?;
            if lang == "rust" {
                super::rust_placement_root_routes::revoke_from(
                    tx,
                    &WorkspaceSnapshotId {
                        workspace_id: workspace_id.clone(),
                        lang: lang.to_owned(),
                        generation,
                        revision,
                    },
                )?;
            }
            {
                let mut close = tx.prepare_cached(
                    "UPDATE workspace_file_versions SET valid_until = ?2
                 WHERE file_version_id = ?1 AND valid_until IS NULL",
                )?;
                for id in closed_ids {
                    assert_eq!(
                        close.execute(params![id, revision])?,
                        1,
                        "one open input version"
                    );
                }
            }
            {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO workspace_file_versions(
                   workspace_id, lang, generation, input_kind, rel_path, blob_oid,
                   projection_digest, valid_from, file_present
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?;
                for (kind, row) in replacements {
                    insert.execute(params![
                        workspace_id.as_str(),
                        lang,
                        generation.0,
                        kind.label(),
                        row.relative_path,
                        row.content_oid.to_string(),
                        row.projection_digest,
                        revision,
                        row.file_present,
                    ])?;
                    let file_version_id = tx.last_insert_rowid();
                    if let Some(decision) = row.csharp_decision {
                        assert!(
                            lang == "csharp" && *kind == WorkspaceInputKind::Source,
                            "only C# source file versions carry decisions"
                        );
                        tx.execute(
                            "INSERT INTO csharp_file_version_decisions(file_version_id, decision_digest, assignment_digest)
                             VALUES(?1, ?2, ?3)",
                            params![file_version_id, decision.decision_digest.as_slice(), decision.assignment_digest.as_slice()],
                        )?;
                    }
                    inserted.insert((*kind, row.relative_path.to_owned()), file_version_id);
                }
            }
            {
                let mut close = tx.prepare_cached(
                    "UPDATE workspace_source_refusals SET valid_until = ?5
                     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
                       AND rel_path = ?4 AND valid_until IS NULL",
                )?;
                for path in &refusals.closed_paths {
                    assert_eq!(
                        close.execute(params![
                            workspace_id.as_str(),
                            lang,
                            generation.0,
                            path,
                            revision
                        ])?,
                        1,
                        "one open refusal for {path}"
                    );
                }
                let mut insert = tx.prepare_cached(
                    "INSERT INTO workspace_source_refusals(
                       workspace_id, lang, generation, rel_path, blob_oid, reason, valid_from
                     ) VALUES(?1, ?2, ?3, ?4, ?5, jsonb(?6), ?7)",
                )?;
                for row in &refusals.opened {
                    insert.execute(params![
                        workspace_id.as_str(),
                        lang,
                        generation.0,
                        row.rel_path,
                        row.blob_oid.to_string(),
                        row.reason_json().to_string(),
                        revision,
                    ])?;
                }
            }
            revision
        }
    };
    let snapshot = WorkspaceSnapshotId {
        workspace_id: workspace_id.clone(),
        lang: lang.to_owned(),
        generation,
        revision,
    };
    if lang == "rust" {
        maintain_rust_manifest_set_on_publish(
            tx,
            &snapshot,
            head,
            closed_ids,
            replacements,
            &inserted,
        )?;
    }
    super::dependency_file_evidence::publish_with_acquired(tx, &snapshot, effective_acquired)?;
    if lang == "rust"
        && previous_acquired_effect
            != super::rust_acquired_cargo_config::selected(
                tx,
                &snapshot,
                &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
            )?
            .map(|view| view.effective_digest())
    {
        // An edit that changes what the acquisition means, external or local,
        // withdraws the certificate and all FK-cascaded feature projections
        // before rediscovery is admitted.
        let _cascade = super::sealed_families::CascadeDelete::new(tx);
        tx.prepare_cached(
            "DELETE FROM rust_package_route_publications
             WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3",
        )?
        .execute(params![workspace_id.as_str(), generation.get(), revision])?;
        tx.execute(
            "DELETE FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=?2",
            params![workspace_id.as_str(), generation.get()],
        )?;
    }
    super::csharp_compilation::publish(tx, &snapshot)?;
    if lang == super::csharp_compilation::STORAGE_LANGUAGE {
        let changed = closed_ids
            .iter()
            .copied()
            .chain(inserted.values().copied())
            .collect::<Vec<_>>();
        super::csharp_compilation::extent::publish(tx, &snapshot, head, &changed, budget)?;
    }
    if predecessor_complete && replacements_complete || selected_decisions_complete(tx, &snapshot)?
    {
        tx.execute("INSERT OR IGNORE INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,?4)",
            params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision])?;
    }
    Ok((snapshot, inserted))
}

/// The owner-issued selected-set certificate. Absence is Unknown, never an
/// optimistic empty set. Caller holds the publication or verification transaction.
pub(crate) fn selected_set_complete(
    conn: &rusqlite::Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<bool> {
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM workspace_selected_set_completeness WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)",
        params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision], |row|row.get(0))?)
}

/// A metadata-only revision preserves the selected source set. This owner
/// checks/republishes the same completeness fact before committing that revision.
pub(super) fn certify_unchanged_selected_set(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    previous: &WorkspaceSnapshotId,
) -> Result<()> {
    if selected_set_complete(tx, previous)? || selected_decisions_complete(tx, snapshot)? {
        tx.execute("INSERT OR IGNORE INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,?4)",params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision])?;
    }
    Ok(())
}

/// Durable Rust manifest-set digest state for a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum RetainedManifestSet {
    Recorded([u8; 32]),
    Unavailable,
}

fn is_rust_manifest_path(rel_path: &str) -> bool {
    rel_path == "Cargo.toml"
        || rel_path
            .rsplit_once('/')
            .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case("Cargo.toml"))
}

/// One-row warm reader for a Rust snapshot's retained manifest-set digest.
/// Missing or `never_computed` rows return `RetainedManifestSet::Unavailable`,
/// distinct from an empty manifest set's 32-byte digest (`Recorded`).
pub(in crate::analyzer::store) fn read_rust_snapshot_manifest_set_digest(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<RetainedManifestSet> {
    let digest: Option<Vec<u8>> = conn
        .prepare_cached(
            "SELECT manifest_set_digest
             FROM main.rust_snapshot_manifest_set_digests
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3
               AND state = 'computed'",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
            ],
            |row| row.get(0),
        )
        .optional()?;
    match digest {
        Some(bytes) => {
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                StoreError::new("rust_snapshot_manifest_set_digests digest must be 32 bytes")
            })?;
            Ok(RetainedManifestSet::Recorded(arr))
        }
        None => Ok(RetainedManifestSet::Unavailable),
    }
}

fn rust_manifest_set_state(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached(
            "SELECT state
             FROM main.rust_snapshot_manifest_set_digests
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
            ],
            |row| row.get(0),
        )
        .optional()?)
}

fn compute_rust_manifest_set_digest_from_manifest_versions(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<[u8; 32]> {
    let mut retained = crate::analyzer::canonical_hash::CanonicalHasher::new(
        b"rust-summary-retained-manifest-sources:v1",
    );
    let mut stmt = conn.prepare_cached(
        "SELECT mv.rel_path, source.content_oid IS NOT NULL
         FROM rust_workspace_manifest_versions AS mv
         LEFT JOIN workspace_input_sources AS source
           ON source.content_oid = mv.blob_oid
         WHERE mv.workspace_id = ?1 AND mv.lang = 'rust' AND mv.generation = ?2
           AND mv.valid_from <= ?3 AND (mv.valid_until IS NULL OR ?3 < mv.valid_until)
           AND COALESCE(mv.file_present, 1) = 1
         ORDER BY mv.rel_path",
    )?;
    let mut rows = stmt.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
    ])?;
    while let Some(row) = rows.next()? {
        retained.field("path", row.get::<_, String>(0)?.as_bytes());
        retained.field("retained", &[u8::from(row.get::<_, bool>(1)?)]);
    }
    Ok(retained.finish())
}

fn rebuild_rust_manifest_versions(
    tx: &Transaction<'_>,
    workspace_id: &WorkspaceId,
    generation: GenerationId,
) -> Result<()> {
    tx.prepare_cached(
        "DELETE FROM rust_workspace_manifest_versions
         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
    )?
    .execute(params![workspace_id.as_str(), generation.get()])?;
    tx.prepare_cached(
        "INSERT INTO rust_workspace_manifest_versions(
           file_version_id, workspace_id, lang, generation, input_kind, rel_path, blob_oid,
           valid_from, valid_until, file_present
         )
         SELECT file_version_id, workspace_id, lang, generation, input_kind, rel_path, blob_oid,
                valid_from, valid_until, file_present
         FROM workspace_file_versions
         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
           AND (rel_path = 'Cargo.toml' OR rel_path LIKE '%/Cargo.toml')",
    )?
    .execute(params![workspace_id.as_str(), generation.get()])?;
    Ok(())
}

fn copy_rust_manifest_set_digest_unchanged(
    tx: &Transaction<'_>,
    target: &WorkspaceSnapshotId,
    source: &WorkspaceSnapshotId,
) -> Result<bool> {
    let copied = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO rust_snapshot_manifest_set_digests(
               workspace_id, lang, generation, revision, state, manifest_set_digest
             )
             SELECT workspace_id, lang, generation, ?4, 'computed', manifest_set_digest
             FROM rust_snapshot_manifest_set_digests
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3
               AND state = 'computed'",
        )?
        .execute(params![
            source.workspace_id.as_str(),
            source.generation.get(),
            source.revision,
            target.revision,
        ])?;
    Ok(copied == 1)
}

/// Preserves the durable Rust manifest-set digest across a metadata-only revision
/// (such as `certify_rust_listing`) in O(1) without bumping `workspace_selection_epochs`.
pub(super) fn certify_unchanged_rust_manifest_set(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    previous: &WorkspaceSnapshotId,
) -> Result<()> {
    if copy_rust_manifest_set_digest_unchanged(tx, snapshot, previous)? {
        return Ok(());
    }
    rebuild_rust_manifest_versions(tx, &snapshot.workspace_id, snapshot.generation)?;
    let digest = compute_rust_manifest_set_digest_from_manifest_versions(tx, snapshot)?;
    tx.prepare_cached(
        "INSERT INTO rust_snapshot_manifest_set_digests(
           workspace_id, lang, generation, revision, state, manifest_set_digest
         ) VALUES(?1, 'rust', ?2, ?3, 'computed', ?4)
         ON CONFLICT(workspace_id, lang, generation, revision)
         DO UPDATE SET state = 'computed', manifest_set_digest = excluded.manifest_set_digest
         WHERE state = 'never_computed'",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
        digest.as_slice(),
    ])?;
    Ok(())
}

/// Idempotent writer-side head-revision seed for upgraded or invalidated stores.
/// Bounded to the given head revision; uses CAS on state and explicitly bumps
/// `workspace_selection_epochs` when seeding a pre-existing revision that had no row.
pub(in crate::analyzer::store) fn seed_rust_head_manifest_set_digest(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
) -> Result<[u8; 32]> {
    if let RetainedManifestSet::Recorded(digest) =
        read_rust_snapshot_manifest_set_digest(tx, snapshot)?
    {
        return Ok(digest);
    }
    let prior_state = rust_manifest_set_state(tx, snapshot)?;
    rebuild_rust_manifest_versions(tx, &snapshot.workspace_id, snapshot.generation)?;
    let digest = compute_rust_manifest_set_digest_from_manifest_versions(tx, snapshot)?;
    let changed = tx
        .prepare_cached(
            "INSERT INTO rust_snapshot_manifest_set_digests(
               workspace_id, lang, generation, revision, state, manifest_set_digest
             ) VALUES(?1, 'rust', ?2, ?3, 'computed', ?4)
             ON CONFLICT(workspace_id, lang, generation, revision)
             DO UPDATE SET state = 'computed', manifest_set_digest = excluded.manifest_set_digest
             WHERE state = 'never_computed'",
        )?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            digest.as_slice(),
        ])?;
    if prior_state.is_none() && changed > 0 {
        tx.prepare_cached(
            "INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
             VALUES(?1, 'rust', ?2, ?3, 1)
             ON CONFLICT(workspace_id, lang, generation, revision)
             DO UPDATE SET epoch = workspace_selection_epochs.epoch + 1",
        )?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
        ])?;
    }
    Ok(digest)
}

fn collect_computed_rust_manifest_set_digests_for_blob(
    tx: &Transaction<'_>,
    content_oid: &str,
) -> Result<Vec<(String, i64, i64)>> {
    let mut stmt = tx.prepare_cached(
        "SELECT DISTINCT d.workspace_id, d.generation, d.revision
         FROM rust_workspace_manifest_versions AS mv
         JOIN rust_snapshot_manifest_set_digests AS d
           ON d.workspace_id = mv.workspace_id
          AND d.lang = 'rust'
          AND d.generation = mv.generation
          AND d.revision >= mv.valid_from
          AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
         WHERE mv.blob_oid = ?1
           AND COALESCE(mv.file_present, 1) = 1
           AND d.state = 'computed'",
    )?;
    let rows = stmt
        .query_map(params![content_oid], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn recompute_rust_manifest_set_digests(
    tx: &Transaction<'_>,
    affected: &[(String, i64, i64)],
) -> Result<()> {
    let mut update = tx.prepare_cached(
        "UPDATE rust_snapshot_manifest_set_digests
         SET state = 'computed', manifest_set_digest = ?4
         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3
           AND state = 'never_computed'",
    )?;
    for (workspace_id, generation, revision) in affected {
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace_id.clone()),
            lang: "rust".to_owned(),
            generation: GenerationId(*generation),
            revision: *revision,
        };
        let digest = compute_rust_manifest_set_digest_from_manifest_versions(tx, &snapshot)?;
        update.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            digest.as_slice(),
        ])?;
    }
    Ok(())
}

fn maintain_rust_manifest_set_on_publish(
    tx: &Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    head: Option<i64>,
    closed_ids: &[i64],
    replacements: &[(WorkspaceInputKind, &WorkspaceInputRow<'_>)],
    inserted: &HashMap<(WorkspaceInputKind, String), i64>,
) -> Result<()> {
    if head == Some(snapshot.revision) {
        match rust_manifest_set_state(tx, snapshot)?.as_deref() {
            Some("computed") => return Ok(()),
            Some("never_computed") => {
                rebuild_rust_manifest_versions(tx, &snapshot.workspace_id, snapshot.generation)?;
                let digest = compute_rust_manifest_set_digest_from_manifest_versions(tx, snapshot)?;
                tx.prepare_cached(
                    "UPDATE rust_snapshot_manifest_set_digests
                     SET state = 'computed', manifest_set_digest = ?4
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3
                       AND state = 'never_computed'",
                )?
                .execute(params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision,
                    digest.as_slice(),
                ])?;
                return Ok(());
            }
            _ => {
                seed_rust_head_manifest_set_digest(tx, snapshot)?;
                return Ok(());
            }
        }
    }

    let mut any_closed_manifest = false;
    if !closed_ids.is_empty() {
        let mut check = tx.prepare_cached(
            "SELECT 1 FROM workspace_file_versions
             WHERE file_version_id = ?1
               AND (rel_path = 'Cargo.toml' OR rel_path LIKE '%/Cargo.toml')",
        )?;
        for &id in closed_ids {
            if check
                .query_row(params![id], |_| Ok(()))
                .optional()?
                .is_some()
            {
                any_closed_manifest = true;
                break;
            }
        }
    }
    let any_replacement_manifest = replacements
        .iter()
        .any(|(_, row)| is_rust_manifest_path(row.relative_path));

    if !any_closed_manifest && !any_replacement_manifest {
        if let Some(prev_rev) = head {
            let prev = WorkspaceSnapshotId {
                revision: prev_rev,
                ..snapshot.clone()
            };
            if copy_rust_manifest_set_digest_unchanged(tx, snapshot, &prev)? {
                return Ok(());
            }
            rebuild_rust_manifest_versions(tx, &snapshot.workspace_id, snapshot.generation)?;
        }
        let digest = compute_rust_manifest_set_digest_from_manifest_versions(tx, snapshot)?;
        tx.prepare_cached(
            "INSERT INTO rust_snapshot_manifest_set_digests(
               workspace_id, lang, generation, revision, state, manifest_set_digest
             ) VALUES(?1, 'rust', ?2, ?3, 'computed', ?4)
             ON CONFLICT(workspace_id, lang, generation, revision)
             DO UPDATE SET state = 'computed', manifest_set_digest = excluded.manifest_set_digest",
        )?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            digest.as_slice(),
        ])?;
        return Ok(());
    }

    let prev_computed = match head {
        Some(prev_rev) => {
            let prev = WorkspaceSnapshotId {
                revision: prev_rev,
                ..snapshot.clone()
            };
            rust_manifest_set_state(tx, &prev)?.as_deref() == Some("computed")
        }
        None => true,
    };

    if !prev_computed {
        rebuild_rust_manifest_versions(tx, &snapshot.workspace_id, snapshot.generation)?;
    } else {
        if any_closed_manifest {
            let mut close = tx.prepare_cached(
                "UPDATE rust_workspace_manifest_versions
                 SET valid_until = ?2
                 WHERE file_version_id = ?1 AND valid_until IS NULL",
            )?;
            for &id in closed_ids {
                close.execute(params![id, snapshot.revision])?;
            }
        }
        if any_replacement_manifest {
            let mut insert_mv = tx.prepare_cached(
                "INSERT INTO rust_workspace_manifest_versions(
                   file_version_id, workspace_id, lang, generation, input_kind, rel_path,
                   blob_oid, valid_from, file_present
                 ) VALUES(?1, ?2, 'rust', ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (kind, row) in replacements {
                if !is_rust_manifest_path(row.relative_path) {
                    continue;
                }
                let file_version_id = inserted[&(*kind, row.relative_path.to_owned())];
                insert_mv.execute(params![
                    file_version_id,
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    kind.label(),
                    row.relative_path,
                    row.content_oid.to_string(),
                    snapshot.revision,
                    row.file_present,
                ])?;
            }
        }
    }

    let digest = compute_rust_manifest_set_digest_from_manifest_versions(tx, snapshot)?;
    tx.prepare_cached(
        "INSERT INTO rust_snapshot_manifest_set_digests(
           workspace_id, lang, generation, revision, state, manifest_set_digest
         ) VALUES(?1, 'rust', ?2, ?3, 'computed', ?4)
         ON CONFLICT(workspace_id, lang, generation, revision)
         DO UPDATE SET state = 'computed', manifest_set_digest = excluded.manifest_set_digest",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
        digest.as_slice(),
    ])?;
    Ok(())
}

fn selected_decisions_complete(
    conn: &rusqlite::Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<bool> {
    if snapshot.lang != "csharp" {
        return Ok(true);
    }
    Ok(!conn.query_row("SELECT EXISTS(SELECT 1 FROM workspace_file_versions AS files LEFT JOIN csharp_file_version_decisions AS decisions ON decisions.file_version_id=files.file_version_id WHERE files.workspace_id=?1 AND files.lang=?2 AND files.generation=?3 AND files.input_kind='source' AND files.valid_from<=?4 AND (files.valid_until IS NULL OR ?4<files.valid_until) AND decisions.file_version_id IS NULL)",
        params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision], |row|row.get::<_,bool>(0))?)
}

/// Acquisition is part of selection identity, including external-only edits.
#[doc(hidden)]
pub fn bind_acquired_configuration_digest(
    configuration: crate::analyzer::semantic::ids::StableDigest,
    acquired: Option<[u8; 32]>,
) -> crate::analyzer::semantic::ids::StableDigest {
    let Some(acquired) = acquired else {
        return configuration;
    };
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost.captured-configuration-with-acquired-cargo.v1",
    );
    hash.field("configuration", configuration.as_bytes());
    hash.field("acquired-cargo-config", &acquired);
    crate::analyzer::semantic::ids::StableDigest::from_array(hash.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::csharp_compilation::FileVersionDecision;
    use crate::analyzer::store::{AnalyzerStore, WorkspaceFileRow};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#10774: the stored target-root filter omitted src/bin directory targets")]
    fn selected_target_roots_filter_the_listing() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE workspace_file_versions (
            workspace_id TEXT, lang TEXT, generation INTEGER, input_kind TEXT,
            valid_from INTEGER, valid_until INTEGER, rel_path TEXT, file_present INTEGER DEFAULT 1
        );",
        )
        .unwrap();
        for path in [
            "tests/check/main.rs",
            "nested/examples/demo/main.rs",
            "tests/nested/tests/check/main.rs",
            "benches/perf/main.rs",
            "src/bin/tool/main.rs",
            "nested/src/bin/tool/main.rs",
            "src/main.rs",
            "tests/check/helper.rs",
            "tests/check/nested/main.rs",
            "examples/main.rs",
        ] {
            conn.execute(
                "INSERT INTO workspace_file_versions (workspace_id,lang,generation,input_kind,valid_from,valid_until,rel_path) VALUES ('w','rust',1,'source',1,NULL,?1)",
                [path],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO workspace_file_versions (workspace_id,lang,generation,input_kind,valid_from,valid_until,rel_path) VALUES ('w','rust',1,'source',1,2,'tests/deleted/main.rs')", []).unwrap();
        conn.execute("INSERT INTO workspace_file_versions (workspace_id,lang,generation,input_kind,valid_from,valid_until,rel_path) VALUES ('w','rust',2,'source',1,NULL,'tests/future/main.rs')", []).unwrap();
        let mut stmt = conn.prepare(SELECTED_RUST_TARGET_ROOTS_SQL).unwrap();
        let paths = stmt
            .query_map(params!["w", "rust", 1, 2], |row| row.get::<_, String>(0))
            .unwrap()
            .filter(|row| {
                row.as_ref().map_or(true, |path| {
                    brokk_bifrost_core::analyzer::project::is_rust_target_layout_main(
                        std::path::Path::new(path),
                    )
                })
            })
            .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
            .unwrap();
        assert_eq!(
            paths,
            std::collections::BTreeSet::from([
                "tests/check/main.rs".to_string(),
                "nested/examples/demo/main.rs".to_string(),
                "tests/nested/tests/check/main.rs".to_string(),
                "benches/perf/main.rs".to_string(),
                "src/bin/tool/main.rs".to_string(),
                "nested/src/bin/tool/main.rs".to_string()
            ])
        );
    }

    #[hardwon(
        "#10596: a Cargo.toml left out of the listing was not captured, so crate naming fell back to directory names"
    )]
    #[test]
    fn rust_metadata_captures_an_unlisted_ancestor_manifest() {
        use crate::analyzer::{Language, ProjectFile};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("crates/app/src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\n",
        )
        .unwrap();
        std::fs::write(root.join("crates/app/src/lib.rs"), "").unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::TestProject::new(root.clone(), Language::Rust);
        // Ignore rules can drop manifests from the listing while their sources
        // stay listed; the listing here holds only the source.
        let files = std::collections::BTreeSet::from([ProjectFile::new(
            root.clone(),
            "crates/app/src/lib.rs",
        )]);
        let mut inputs = std::collections::BTreeSet::new();
        WorkspaceConfigurationInput::include_native_metadata_paths(
            &project,
            &files,
            Language::Rust,
            &mut inputs,
        )
        .unwrap();
        for manifest in ["Cargo.toml", "crates/app/Cargo.toml"] {
            assert!(
                inputs.contains(&ProjectFile::new(root.clone(), manifest)),
                "{manifest} missing from {inputs:?}"
            );
        }
    }

    #[test]
    fn rust_listing_certificate_is_bound_to_revision_and_derivation() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "listing-test")
            .unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let publish = |complete| {
            store
                .sync_workspace_inputs_with_rust_listing(
                    &workspace,
                    "rust",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    Some(super::super::RustListingInput::new(
                        super::super::rust_source_listing_derivation_identity(),
                        if complete {
                            vec![]
                        } else {
                            vec![("x.rs".to_string(), "test".to_string())]
                        },
                    )),
                )
                .unwrap()
        };
        let snapshot = publish(true);
        assert!(
            store
                .rust_source_listing_complete(
                    &snapshot,
                    super::super::rust_source_listing_derivation_identity()
                )
                .unwrap()
        );
        assert!(
            !store
                .rust_source_listing_complete(
                    &snapshot,
                    brokk_bifrost_rust::cargo_routes::rust_source_listing_derivation_identity_before_last_token()
                )
                .unwrap()
        );
        // A different listing opens a new revision; the first keeps its own.
        let failed = publish(false);
        assert_eq!(failed.revision, snapshot.revision + 1);
        assert!(
            store
                .rust_source_listing_complete(
                    &snapshot,
                    super::super::rust_source_listing_derivation_identity()
                )
                .unwrap()
        );
        assert!(
            !store
                .rust_source_listing_complete(
                    &failed,
                    super::super::rust_source_listing_derivation_identity()
                )
                .unwrap()
        );
    }

    #[hardwon("#10321: a listing-only change rewrote the certificate of an existing revision")]
    #[test]
    fn republishing_a_certificate_keeps_the_revision_only_when_identical() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "listing-test")
            .unwrap();
        let version = super::super::rust_source_listing_derivation_identity();
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(super::super::RustListingInput::new(
                    version,
                    vec![("x.rs".to_string(), "test".to_string())],
                )),
            )
            .unwrap();
        let failures = vec![("x.rs".to_string(), "test".to_string())];
        assert_eq!(
            store
                .publish_rust_source_listing(
                    &snapshot,
                    store
                        .capture_workspace_projection_incarnation(&snapshot)
                        .unwrap(),
                    super::super::RustListingInput::new(version, failures.clone()),
                    Default::default()
                )
                .unwrap(),
            snapshot,
            "an identical certificate stays at its revision"
        );
        let moved = store
            .publish_rust_source_listing(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                super::super::RustListingInput::new(version, Vec::new()),
                Default::default(),
            )
            .unwrap();
        assert_eq!(moved.revision, snapshot.revision + 1);
        assert_eq!(
            store
                .rust_source_listing_failures(&snapshot, version)
                .unwrap(),
            Some(failures),
            "the earlier revision keeps its certificate"
        );
        assert_eq!(
            store.rust_source_listing_failures(&moved, version).unwrap(),
            Some(Vec::new())
        );
    }

    #[test]
    fn a_bounded_tree_record_round_trips_and_certifies_by_tree_and_digest() {
        use super::super::{BoundedTreeRecord, RustListingInput};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "bounded-listing-test")
            .unwrap();
        let version = super::super::rust_source_listing_derivation_identity();
        let summary = vec![(String::new(), "omission: BoundedTree".to_string())];
        let overlaid = |tree: u8, paths: &[&str], present: &[&str], absent: &[&str]| {
            let own = |paths: &[&str]| {
                paths
                    .iter()
                    .map(|path| path.to_string())
                    .collect::<Vec<_>>()
            };
            let (materialized, present, absent) = (own(paths), own(present), own(absent));
            BoundedTreeRecord {
                tree: vec![tree; 20],
                digest: brokk_bifrost_core::analyzer::project::BoundedTreeOmission::digest_of(
                    &materialized,
                    &present,
                    &absent,
                ),
                materialized,
                overlay_present: present,
                overlay_absent: absent,
            }
        };
        let record = |tree: u8, paths: &[&str]| overlaid(tree, paths, &[], &[]);
        let input = |record: BoundedTreeRecord| RustListingInput {
            identity: version,
            failures: summary.clone(),
            bounded: Some(record),
        };
        let first = record(1, &["Cargo.toml", "src/lib.rs"]);
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("b".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(input(first.clone())),
            )
            .unwrap();
        // The certificate is not complete, keeps its summary row, and returns
        // the record, with the paths, as written.
        assert!(
            !store
                .rust_source_listing_complete(&snapshot, version)
                .unwrap()
        );
        assert_eq!(
            store
                .rust_source_listing_failures(&snapshot, version)
                .unwrap(),
            Some(summary.clone())
        );
        assert_eq!(
            store
                .rust_source_listing_bounded_record(&snapshot, version)
                .unwrap(),
            Some(first.clone())
        );
        // An exact-rows certificate has no record, and neither does a stale one.
        assert_eq!(
            store
                .rust_source_listing_bounded_record(
                    &snapshot,
                    brokk_bifrost_rust::cargo_routes::rust_source_listing_derivation_identity_before_last_token()
                )
                .unwrap(),
            None
        );
        // The same tree and digest stay at their revision; a different digest
        // or a different tree opens a new one and the old record stays readable.
        let same = store
            .publish_rust_source_listing(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                input(first.clone()),
                Default::default(),
            )
            .unwrap();
        assert_eq!(same, snapshot);
        let other_digest = record(1, &["Cargo.toml", "src/lib.rs", "src/ops.rs"]);
        let moved = store
            .publish_rust_source_listing(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                input(other_digest.clone()),
                Default::default(),
            )
            .unwrap();
        assert_eq!(moved.revision, snapshot.revision + 1);
        assert_eq!(
            store
                .rust_source_listing_bounded_record(&moved, version)
                .unwrap(),
            Some(other_digest)
        );
        assert_eq!(
            store
                .rust_source_listing_bounded_record(&snapshot, version)
                .unwrap(),
            Some(first.clone())
        );
        let other_tree = record(2, &["Cargo.toml", "src/lib.rs"]);
        let retreed = store
            .publish_rust_source_listing(
                &moved,
                store
                    .capture_workspace_projection_incarnation(&moved)
                    .unwrap(),
                input(other_tree),
                Default::default(),
            )
            .unwrap();
        assert_eq!(retreed.revision, moved.revision + 1);
        assert!(
            store
                .rust_listing_certificates_differ(&snapshot, &retreed)
                .unwrap()
        );
        // A working-tree record keeps its overlay roles apart from the
        // materialized paths.
        let worktree = overlaid(
            2,
            &["Cargo.toml", "src/new.rs"],
            &["src/new.rs"],
            &["src/old.rs"],
        );
        let with_overlay = store
            .publish_rust_source_listing(
                &retreed,
                store
                    .capture_workspace_projection_incarnation(&retreed)
                    .unwrap(),
                input(worktree.clone()),
                Default::default(),
            )
            .unwrap();
        assert_eq!(
            store
                .rust_source_listing_bounded_record(&with_overlay, version)
                .unwrap(),
            Some(worktree)
        );
    }

    #[test]
    fn a_bounded_listing_registration_ends_with_its_guard() {
        use brokk_bifrost_core::analyzer::project::{BoundedListingResolver, ListingUnknown};
        struct Fixed;
        impl BoundedListingResolver for Fixed {
            fn omitted_files(
                &self,
                _: &[&str],
            ) -> std::result::Result<Vec<String>, ListingUnknown> {
                Ok(vec!["fixed".to_string()])
            }
            fn dirs_with_omissions(
                &self,
                _: &[&str],
            ) -> std::result::Result<Vec<String>, ListingUnknown> {
                Ok(Vec::new())
            }
            fn changed_paths(
                &self,
                _: &dyn BoundedListingResolver,
            ) -> std::result::Result<Vec<String>, ListingUnknown> {
                Ok(Vec::new())
            }
        }
        let snapshot = |revision| WorkspaceSnapshotId {
            workspace_id: WorkspaceId("c".repeat(64)),
            lang: "rust".to_string(),
            generation: GenerationId(1),
            revision,
        };
        assert!(super::super::bounded_listing_resolver(&snapshot(7)).is_none());
        let first = super::super::register_bounded_listing_resolver(
            snapshot(7),
            std::sync::Arc::new(Fixed),
        );
        let found = super::super::bounded_listing_resolver(&snapshot(7)).expect("registered");
        assert_eq!(found.omitted_files(&[]).unwrap(), ["fixed"]);
        assert!(super::super::bounded_listing_resolver(&snapshot(8)).is_none());
        // A later registration replaces the entry, and the replaced guard
        // dropping must not remove the newer one.
        let second = super::super::register_bounded_listing_resolver(
            snapshot(7),
            std::sync::Arc::new(Fixed),
        );
        drop(first);
        assert!(super::super::bounded_listing_resolver(&snapshot(7)).is_some());
        drop(second);
        assert!(super::super::bounded_listing_resolver(&snapshot(7)).is_none());
    }

    #[hardwon(
        "#10321: a revision committed without a certificate gained one later, under readers' bindings"
    )]
    #[test]
    fn certifying_an_observable_revision_opens_a_new_one() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "listing-test")
            .unwrap();
        let version = super::super::rust_source_listing_derivation_identity();
        let observable = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .rust_source_listing_failures(&observable, version)
                .unwrap(),
            None
        );
        let certified = store
            .publish_rust_source_listing(
                &observable,
                store
                    .capture_workspace_projection_incarnation(&observable)
                    .unwrap(),
                super::super::RustListingInput::new(version, Vec::new()),
                Default::default(),
            )
            .unwrap();
        assert_eq!(certified.revision, observable.revision + 1);
        assert_eq!(
            store
                .rust_source_listing_failures(&observable, version)
                .unwrap(),
            None,
            "the revision readers could select still reads no certificate"
        );
        assert_eq!(
            store
                .rust_source_listing_failures(&certified, version)
                .unwrap(),
            Some(Vec::new())
        );
        assert!(
            store
                .rust_listing_certificates_differ(&observable, &certified)
                .unwrap()
        );
    }

    #[test]
    #[should_panic(expected = "is written once")]
    fn writing_a_different_certificate_at_one_revision_panics() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "listing-test")
            .unwrap();
        let version = super::super::rust_source_listing_derivation_identity();
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(super::super::RustListingInput::new(version, Vec::new())),
            )
            .unwrap();
        store
            .execute_selection_publication(move |conn| {
                let tx = conn.transaction()?;
                super::super::write_rust_listing_certificate(
                    &tx,
                    &snapshot,
                    &super::super::RustListingInput::new(
                        version,
                        vec![("x.rs".to_string(), "test".to_string())],
                    ),
                )
            })
            .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9755: selected_workspace_file_versions fills parse_variant from csharp_file_version_decisions, which classification treats as C#-only"
    )]
    fn only_csharp_source_file_versions_get_decision_rows() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let oid = |text: &str| Oid::hash_object(git2::ObjectType::Blob, text.as_bytes()).unwrap();
        for lang in ["rust", "csharp"] {
            let generation = store
                .ensure_language_epoch_value(lang, "decision-rows")
                .unwrap();
            let files =
                [("a", "fn a() {}"), ("b", "fn b() {}")].map(|(name, text)| WorkspaceFileRow {
                    rel_path: format!("src/{name}.{}", if lang == "rust" { "rs" } else { "cs" }),
                    blob_oid: oid(text),
                    decision: (lang == "csharp").then_some(FileVersionDecision {
                        decision_digest: [1; 32],
                        assignment_digest: [2; 32],
                    }),
                });
            store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    lang,
                    generation,
                    &files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                )
                .unwrap();
        }
        let conn = store.conn.lock().unwrap();
        let count = |lang: &str| -> i64 {
            conn.query_row(
                "SELECT count(*) FROM workspace_file_versions WHERE lang = ?1",
                [lang],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(count("rust"), 2);
        assert_eq!(count("csharp"), 2);
        let decisions: Vec<(String, String)> = conn
            .prepare(
                "SELECT versions.lang, versions.input_kind
                 FROM csharp_file_version_decisions AS decisions
                 JOIN workspace_file_versions AS versions USING(file_version_id)
                 ORDER BY versions.file_version_id",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        // The C# rows prove the writer ran; no Rust file version has a row.
        assert_eq!(
            decisions,
            vec![
                ("csharp".to_owned(), "source".to_owned()),
                ("csharp".to_owned(), "source".to_owned())
            ]
        );
    }

    #[test]
    fn selected_configuration_bytes_use_indexed_revision_path_lookup() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("java", "configuration-pin")
            .unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let inputs = (0..96)
            .map(|index| {
                WorkspaceConfigurationInput::new(
                    if index == 0 {
                        "gradle.properties".into()
                    } else {
                        format!("module{index}/gradle.properties")
                    },
                    format!("value={index}\n").into_bytes().into_boxed_slice(),
                )
            })
            .collect::<Vec<_>>();
        store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "java",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &inputs,
                &[],
                &[],
            )
            .unwrap();
        let conn = store.conn.lock().unwrap();
        let mut query =
            super::super::planner_statistics::pinned_plans::pinned("selected_configuration_bytes");
        query.params[2] = rusqlite::types::Value::Integer(generation.get());
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = super::super::planner_statistics::pinned_plans::explain_pin(&conn, &query);
            assert!(
                plan.iter().any(
                    |line| line.contains("idx_workspace_file_versions_snapshot_kind")
                        || line.contains("idx_workspace_file_versions_snapshot_path")
                ),
                "{state:?}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("SCAN versions")
                    || line.contains("SCAN retained")
                    || line.contains("AUTOMATIC")
                    || line.contains("TEMP B-TREE")),
                "{state:?}: {plan:?}"
            );
        }
    }
}

#[cfg(test)]
mod selected_set_certificate_tests {
    use super::super::{AnalyzerStore, WorkspaceFileRow};
    use super::*;

    #[test]
    fn randomized_publication_retraction_and_selection_equal_fresh() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let workspace = WorkspaceId::for_root(temp.path());
        let mut authored = std::collections::BTreeMap::new();
        let mut random = 0x13066_u64;
        for step in 0..160 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let path = format!("Source{}.cs", (random >> 32) % 7);
            if random & 3 == 0 {
                authored.remove(&path);
            } else {
                authored.insert(path, ((random >> 8) % 251 + 1) as u8);
            }
            let files = authored
                .iter()
                .map(|(path, byte)| WorkspaceFileRow {
                    rel_path: path.clone(),
                    blob_oid: Oid::hash_object(git2::ObjectType::Blob, &[*byte]).unwrap(),
                    decision: Some(super::super::csharp_compilation::FileVersionDecision {
                        decision_digest: [*byte; 32],
                        assignment_digest: [byte.wrapping_add(1); 32],
                    }),
                })
                .collect::<Vec<_>>();
            let publish = |store: &AnalyzerStore| {
                store
                    .sync_workspace_inputs_for_workspace(
                        &workspace,
                        "csharp",
                        GenerationId::BOOTSTRAP,
                        &files,
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                    )
                    .unwrap()
            };
            let snapshot = publish(&store);
            let fresh = AnalyzerStore::open_ephemeral().unwrap();
            let fresh_snapshot = publish(&fresh);
            let paths = authored.keys().cloned().collect::<Vec<_>>();
            let read = store.begin_update_projection_read().unwrap();
            assert!(
                read.selected_set_complete(&snapshot).unwrap(),
                "step {step}"
            );
            let projected = read.selected_variants(&snapshot, &paths).unwrap();
            assert_eq!(
                projected,
                store
                    .selected_parse_variants_for_paths(&snapshot, &paths)
                    .unwrap()
            );
            assert_eq!(
                projected,
                fresh
                    .selected_parse_variants_for_paths(&fresh_snapshot, &paths)
                    .unwrap(),
                "warm/fresh at step {step}"
            );
            drop(read);
            if step % 5 == 0 && !files.is_empty() {
                let selected = snapshot.clone();
                store.execute_selection_publication(move |conn| {
                    conn.execute("DELETE FROM csharp_file_version_decisions WHERE file_version_id=(SELECT file_version_id FROM workspace_file_versions WHERE workspace_id=?1 AND lang='csharp' AND generation=0 AND valid_until IS NULL LIMIT 1)",[selected.workspace_id.as_str()]).unwrap();
                });
                let read = store.begin_update_projection_read().unwrap();
                assert!(
                    !read.selected_set_complete(&snapshot).unwrap(),
                    "retraction is Unknown"
                );
                drop(read);
                let repaired = publish(&store);
                assert!(
                    store
                        .begin_update_projection_read()
                        .unwrap()
                        .selected_set_complete(&repaired)
                        .unwrap()
                );
            }
        }
    }
}

#[cfg(test)]
mod rust_manifest_set_tests {
    use super::*;
    use crate::analyzer::store::{
        AnalyzerStore, GenerationId, RustListingInput, WorkspaceFileRow, WorkspaceId,
        WorkspaceSnapshotId,
    };

    fn legacy_manifest_set_digest(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> [u8; 32] {
        let mut retained = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"rust-summary-retained-manifest-sources:v1",
        );
        let mut stmt = conn
            .prepare_cached(
                "SELECT files.rel_path, source.content_oid IS NOT NULL
                 FROM workspace_file_versions AS files
                 LEFT JOIN workspace_input_sources AS source
                   ON source.content_oid = files.blob_oid
                 WHERE files.workspace_id = ?1 AND files.lang = 'rust' AND files.generation = ?2
                   AND files.valid_from <= ?3 AND (files.valid_until IS NULL OR ?3 < files.valid_until)
                   AND COALESCE(files.file_present, 1) = 1
                   AND (files.rel_path = 'Cargo.toml' OR files.rel_path LIKE '%/Cargo.toml')
                 ORDER BY files.rel_path",
            )
            .unwrap();
        let mut rows = stmt
            .query(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
            ])
            .unwrap();
        while let Some(row) = rows.next().unwrap() {
            retained.field("path", row.get::<_, String>(0).unwrap().as_bytes());
            retained.field("retained", &[u8::from(row.get::<_, bool>(1).unwrap())]);
        }
        retained.finish()
    }

    fn selection_epoch(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> i64 {
        conn.query_row(
            "SELECT COALESCE(
               (SELECT epoch FROM workspace_selection_epochs
                WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3),
               0
             )",
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
            ],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn ws_id(seed: &str) -> WorkspaceId {
        WorkspaceId(format!(
            "{:064x}",
            Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes())
                .unwrap()
                .as_bytes()
                .iter()
                .fold(0u128, |acc, &b| acc
                    .wrapping_mul(257)
                    .wrapping_add(b as u128))
        ))
    }

    fn blob(content: &[u8]) -> Oid {
        Oid::hash_object(git2::ObjectType::Blob, content).unwrap()
    }

    fn cfg_input(rel_path: &str, bytes: &[u8]) -> WorkspaceConfigurationInput {
        WorkspaceConfigurationInput::new(rel_path.to_owned(), bytes.to_vec().into_boxed_slice())
    }

    fn sync_rust(
        store: &AnalyzerStore,
        workspace: &WorkspaceId,
        files: &[WorkspaceFileRow],
        configuration: &[WorkspaceConfigurationInput],
    ) -> WorkspaceSnapshotId {
        store
            .sync_workspace_inputs_for_workspace(
                workspace,
                "rust",
                GenerationId::BOOTSTRAP,
                files,
                &[],
                &[],
                &[],
                &[],
                &[],
                configuration,
                &[],
                &[],
            )
            .unwrap()
    }

    #[test]
    fn rust_manifest_set_digest_parity_and_empty_vs_unavailable() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("parity-and-empty");

        // 1. Empty manifest set: computed 32-byte digest, distinct from Unavailable.
        let src = WorkspaceFileRow {
            rel_path: "src/lib.rs".to_owned(),
            blob_oid: blob(b"pub fn a() {}"),
            decision: None,
        };
        let empty_snap = sync_rust(&store, &workspace, std::slice::from_ref(&src), &[]);
        let (empty_recorded, empty_legacy) = store.execute_selection_publication({
            let snap = empty_snap.clone();
            move |conn| {
                let rec = read_rust_snapshot_manifest_set_digest(conn, &snap).unwrap();
                let leg = legacy_manifest_set_digest(conn, &snap);
                (rec, leg)
            }
        });
        assert_eq!(empty_recorded, RetainedManifestSet::Recorded(empty_legacy));

        // Non-existent revision -> Unavailable (distinct from empty Recorded).
        let missing_snap = WorkspaceSnapshotId {
            revision: empty_snap.revision + 99,
            ..empty_snap.clone()
        };
        let missing_state = store.execute_selection_publication(move |conn| {
            read_rust_snapshot_manifest_set_digest(conn, &missing_snap).unwrap()
        });
        assert_eq!(missing_state, RetainedManifestSet::Unavailable);

        // 2. Non-empty with mixed retained + unretained manifests.
        let root_toml = cfg_input("Cargo.toml", b"[workspace]\nmembers = [\"a\"]\n");
        let unretained_manifest_row = WorkspaceFileRow {
            rel_path: "a/Cargo.toml".to_owned(),
            blob_oid: blob(b"[package]\nname = \"a\"\n"),
            decision: None,
        };
        let mixed_snap = sync_rust(
            &store,
            &workspace,
            &[src, unretained_manifest_row],
            &[root_toml],
        );
        let (mixed_recorded, mixed_legacy) = store.execute_selection_publication({
            let snap = mixed_snap.clone();
            move |conn| {
                let rec = read_rust_snapshot_manifest_set_digest(conn, &snap).unwrap();
                let leg = legacy_manifest_set_digest(conn, &snap);
                (rec, leg)
            }
        });
        assert_eq!(mixed_recorded, RetainedManifestSet::Recorded(mixed_legacy));
        assert_ne!(mixed_recorded, empty_recorded);
    }

    #[test]
    fn rust_manifest_set_no_change_copy_and_certify_listing_do_not_bump_epoch() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("no-change-copy");
        let root_toml = cfg_input("Cargo.toml", b"[package]\nname = \"demo\"\n");
        let src1 = WorkspaceFileRow {
            rel_path: "src/lib.rs".to_owned(),
            blob_oid: blob(b"pub fn v1() {}"),
            decision: None,
        };
        let snap1 = sync_rust(
            &store,
            &workspace,
            &[src1],
            std::slice::from_ref(&root_toml),
        );

        // Publish a .rs-only edit -> O(1) copy, digest identical, epoch = 0.
        let src2 = WorkspaceFileRow {
            rel_path: "src/lib.rs".to_owned(),
            blob_oid: blob(b"pub fn v2() {}"),
            decision: None,
        };
        let snap2 = sync_rust(&store, &workspace, &[src2], &[root_toml]);
        assert!(snap2.revision > snap1.revision);

        store.execute_selection_publication({
            let s1 = snap1.clone();
            let s2 = snap2.clone();
            move |conn| {
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s1).unwrap(),
                    read_rust_snapshot_manifest_set_digest(conn, &s2).unwrap()
                );
                assert_eq!(selection_epoch(conn, &s1), 0);
                assert_eq!(selection_epoch(conn, &s2), 0);
            }
        });

        // certify_rust_listing opens a metadata-only revision -> preserves computed, epoch = 0.
        let snap3 = store.execute_selection_publication({
            let s2 = snap2.clone();
            move |conn| {
                let tx = conn.unchecked_transaction().unwrap();
                let listing = RustListingInput::new([0u8; 32], Vec::new());
                let acquired = super::super::rust_acquired_cargo_config::selected(
                    &tx,
                    &s2,
                    &super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
                )
                .unwrap()
                .unwrap();
                let opened =
                    super::super::certify_rust_listing(&tx, &s2, &listing, &acquired).unwrap();
                tx.commit().unwrap();
                opened
            }
        });
        assert!(snap3.revision > snap2.revision);
        store.execute_selection_publication({
            let s2 = snap2.clone();
            let s3 = snap3.clone();
            move |conn| {
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s2).unwrap(),
                    read_rust_snapshot_manifest_set_digest(conn, &s3).unwrap()
                );
                assert_eq!(selection_epoch(conn, &s3), 0);
            }
        });
    }

    #[test]
    fn rust_manifest_set_same_revision_retain_toggle_bumps_epoch() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("retain-toggle");
        let manifest_bytes = b"[package]\nname = \"toggle\"\n";
        let manifest_row = WorkspaceFileRow {
            rel_path: "Cargo.toml".to_owned(),
            blob_oid: blob(manifest_bytes),
            decision: None,
        };
        let snap = sync_rust(&store, &workspace, &[manifest_row], &[]);

        let (before_digest, before_epoch) = store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                (
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    selection_epoch(conn, &s),
                )
            }
        });

        // Retain the exact same blob_oid without opening a new revision.
        store.execute_selection_publication(move |conn| {
            let tx = conn.unchecked_transaction().unwrap();
            cfg_input("Cargo.toml", manifest_bytes).retain(&tx).unwrap();
            tx.commit().unwrap();
        });

        let (after_digest, after_legacy, after_epoch) = store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                (
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    legacy_manifest_set_digest(conn, &s),
                    selection_epoch(conn, &s),
                )
            }
        });
        assert_eq!(after_digest, RetainedManifestSet::Recorded(after_legacy));
        assert_ne!(after_digest, before_digest);
        assert!(after_epoch > before_epoch);
    }

    #[test]
    fn rust_manifest_set_triggers_fail_closed_and_ignore_definition_inventory_state() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("fail-closed-triggers");
        let root_toml = cfg_input("Cargo.toml", b"[package]\nname = \"trig\"\n");
        let snap = sync_rust(&store, &workspace, &[], std::slice::from_ref(&root_toml));

        // 1. definition_inventory_state-only update MUST NOT invalidate or bump epoch.
        store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                let col = "definition_inventory_state";
                conn.execute(
                    &format!(
                        "UPDATE workspace_file_versions
                         SET {col} = 'known'
                         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2"
                    ),
                    params![s.workspace_id.as_str(), s.generation.get()],
                )
                .unwrap();
                assert!(matches!(
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    RetainedManifestSet::Recorded(_)
                ));
                assert_eq!(selection_epoch(conn, &s), 0);
            }
        });

        // 2. Direct SQL mutation of workspace_input_sources -> never_computed (Unavailable) + epoch bump.
        store.execute_selection_publication({
            let s = snap.clone();
            let oid = root_toml.content_oid().to_string();
            move |conn| {
                conn.execute(
                    "DELETE FROM workspace_input_sources WHERE content_oid = ?1",
                    params![oid],
                )
                .unwrap();
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    RetainedManifestSet::Unavailable
                );
                assert!(selection_epoch(conn, &s) > 0);
            }
        });

        // 3. Writer seed recovers cleanly and matches legacy digest; repeated seed is idempotent.
        store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                let tx = conn.unchecked_transaction().unwrap();
                let d1 = seed_rust_head_manifest_set_digest(&tx, &s).unwrap();
                let d2 = seed_rust_head_manifest_set_digest(&tx, &s).unwrap();
                tx.commit().unwrap();
                assert_eq!(d1, d2);
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    RetainedManifestSet::Recorded(legacy_manifest_set_digest(conn, &s))
                );
            }
        });

        // 4. Seeding a pre-existing revision with no row explicitly bumps workspace_selection_epochs.
        store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                conn.execute(
                    "DELETE FROM rust_snapshot_manifest_set_digests
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
                    params![s.workspace_id.as_str(), s.generation.get(), s.revision],
                )
                .unwrap();
                let epoch_before = selection_epoch(conn, &s);
                let tx = conn.unchecked_transaction().unwrap();
                seed_rust_head_manifest_set_digest(&tx, &s).unwrap();
                tx.commit().unwrap();
                assert!(selection_epoch(conn, &s) > epoch_before);
            }
        });
    }

    #[test]
    fn rust_manifest_set_gc_cascade_and_fk_index_plan() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("gc-cascade");
        let root_toml = cfg_input("Cargo.toml", b"[package]\nname = \"gc\"\n");
        let oid = root_toml.content_oid().to_string();
        let snap = sync_rust(&store, &workspace, &[], &[root_toml]);

        store.execute_selection_publication(move |conn| {
            let plan: Vec<String> = conn
                .prepare(
                    "EXPLAIN QUERY PLAN
                     SELECT 1 FROM rust_workspace_manifest_versions
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND valid_from = ?3",
                )
                .unwrap()
                .query_map(
                    params![snap.workspace_id.as_str(), snap.generation.get(), snap.revision],
                    |row| row.get(3),
                )
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(
                plan.iter()
                    .any(|line| line.contains("idx_rust_workspace_manifest_versions_fk")),
                "expected FK-leading index in plan: {plan:?}"
            );

            // Pin EXPLAIN QUERY PLAN of the wis_insert UPDATE across both planner statistics states:
            // must seek idx_rust_workspace_manifest_versions_blob and never SCAN rust_snapshot_manifest_set_digests.
            for with_stats in [false, true] {
                if with_stats {
                    conn.execute_batch("ANALYZE;").unwrap();
                }
                let wis_plan: Vec<String> = conn
                    .prepare(
                        "EXPLAIN QUERY PLAN
                         UPDATE rust_snapshot_manifest_set_digests
                         SET state = 'never_computed', manifest_set_digest = NULL
                         WHERE (workspace_id, lang, generation, revision) IN (
                           SELECT d.workspace_id, d.lang, d.generation, d.revision
                           FROM rust_workspace_manifest_versions AS mv INDEXED BY idx_rust_workspace_manifest_versions_blob
                           JOIN rust_snapshot_manifest_set_digests AS d
                             ON d.workspace_id = mv.workspace_id
                            AND d.lang = 'rust'
                            AND d.generation = mv.generation
                            AND d.revision >= mv.valid_from
                            AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
                           WHERE mv.blob_oid = ?1
                             AND COALESCE(mv.file_present, 1) = 1
                             AND d.state <> 'never_computed'
                         )",
                    )
                    .unwrap()
                    .query_map(params![oid], |row| row.get(3))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect();
                assert!(
                    wis_plan
                        .iter()
                        .any(|line| line.contains("idx_rust_workspace_manifest_versions_blob")),
                    "with_stats={with_stats}: expected blob index in wis plan: {wis_plan:?}"
                );
                assert!(
                    !wis_plan
                        .iter()
                        .any(|line| line.contains("SCAN rust_snapshot_manifest_set_digests")),
                    "with_stats={with_stats}: must not SCAN rust_snapshot_manifest_set_digests: {wis_plan:?}"
                );
            }

            // (a) Direct DELETE of rust_snapshot_manifest_set_digests while workspace_revisions
            //     still exists MUST bump workspace_selection_epochs.
            let epoch_before = selection_epoch(conn, &snap);
            conn.execute(
                "DELETE FROM rust_snapshot_manifest_set_digests
                 WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
                params![snap.workspace_id.as_str(), snap.generation.get(), snap.revision],
            )
            .unwrap();
            assert!(
                selection_epoch(conn, &snap) > epoch_before,
                "direct delete while revision exists must bump workspace_selection_epochs"
            );

            // Re-seed and clear workspace_selection_epochs for the revision, then cascade-delete
            // workspace_revisions: must NOT recreate an orphan workspace_selection_epochs row.
            {
                let tx = conn.unchecked_transaction().unwrap();
                seed_rust_head_manifest_set_digest(&tx, &snap).unwrap();
                tx.commit().unwrap();
            }
            conn.execute(
                "DELETE FROM workspace_selection_epochs
                 WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
                params![snap.workspace_id.as_str(), snap.generation.get(), snap.revision],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM workspace_heads
                 WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
                params![snap.workspace_id.as_str(), snap.generation.get()],
            )
            .unwrap();
            {
                let _cascade = super::super::sealed_families::CascadeDelete::new(conn);
                conn.execute(
                    "DELETE FROM workspace_revisions
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
                    params![snap.workspace_id.as_str(), snap.generation.get(), snap.revision],
                )
                .unwrap();
            }
            let mv_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM rust_workspace_manifest_versions WHERE workspace_id = ?1",
                    params![snap.workspace_id.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            let digest_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM rust_snapshot_manifest_set_digests WHERE workspace_id = ?1",
                    params![snap.workspace_id.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            let epoch_rows: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM workspace_selection_epochs
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
                    params![snap.workspace_id.as_str(), snap.generation.get(), snap.revision],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(mv_count, 0);
            assert_eq!(digest_count, 0);
            assert_eq!(
                epoch_rows, 0,
                "cascade delete of workspace_revisions must not recreate orphan workspace_selection_epochs row"
            );
        });
    }

    #[test]
    fn rust_manifest_set_retain_does_not_promote_already_never_computed_row() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("retain-no-promote");
        let manifest_bytes = b"[package]\nname = \"stale-mirror\"\n";
        let manifest_row = WorkspaceFileRow {
            rel_path: "Cargo.toml".to_owned(),
            blob_oid: blob(manifest_bytes),
            decision: None,
        };
        let snap = sync_rust(&store, &workspace, &[manifest_row], &[]);

        // Direct SQL edit on workspace_file_versions (simulating an old binary) marks
        // the digest `never_computed` while leaving `rust_workspace_manifest_versions` stale.
        let extra_oid = blob(b"[package]\nname = \"added-by-old-binary\"\n").to_string();
        store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                conn.execute(
                    "INSERT INTO workspace_file_versions(
                       workspace_id, lang, generation, input_kind, rel_path, blob_oid,
                       valid_from, file_present
                     ) VALUES(?1, 'rust', ?2, 'configuration', 'sub/Cargo.toml', ?3, ?4, 1)",
                    params![
                        s.workspace_id.as_str(),
                        s.generation.get(),
                        extra_oid,
                        s.revision
                    ],
                )
                .unwrap();
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    RetainedManifestSet::Unavailable
                );

                // Retaining a blob already in the stale mirror must NOT promote the
                // already-`never_computed` digest back to `computed`.
                let tx = conn.unchecked_transaction().unwrap();
                cfg_input("Cargo.toml", manifest_bytes).retain(&tx).unwrap();
                tx.commit().unwrap();
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    RetainedManifestSet::Unavailable
                );
            }
        });
    }

    #[test]
    fn rust_manifest_set_case_insensitive_nested_cargo_toml_matches_legacy() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("nested-lowercase-cargo");
        let nested_lowercase = WorkspaceFileRow {
            rel_path: "nested/cargo.toml".to_owned(),
            blob_oid: blob(b"[package]\nname = \"nested\"\n"),
            decision: None,
        };
        let snap = sync_rust(&store, &workspace, &[nested_lowercase], &[]);
        store.execute_selection_publication(move |conn| {
            let recorded = read_rust_snapshot_manifest_set_digest(conn, &snap).unwrap();
            let legacy = legacy_manifest_set_digest(conn, &snap);
            assert_eq!(recorded, RetainedManifestSet::Recorded(legacy));
        });
    }
}

#[cfg(test)]
pub(super) mod projection_incarnation_tests {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::analyzer::store) enum PublicationBoundary {
        Detached,
        Routes,
        SummaryStaged,
        SummaryInputs,
    }

    type PublicationHook = Option<(PublicationBoundary, Box<dyn FnOnce()>)>;
    thread_local! {
        static BEFORE_PUBLICATION: std::cell::RefCell<PublicationHook> = const {
            std::cell::RefCell::new(None)
        };
        static FAIL_ROUTE_PUBLICATION: std::cell::Cell<bool> = const {
            std::cell::Cell::new(false)
        };
    }

    pub(in crate::analyzer::store) fn check_route_publication_failure() -> Result<()> {
        if FAIL_ROUTE_PUBLICATION.with(|pending| pending.replace(false)) {
            return Err(StoreError::new(
                "injected failure before final Rust route publication",
            ));
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn before_crate_publication(boundary: PublicationBoundary) {
        let hook = BEFORE_PUBLICATION.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot
                .as_ref()
                .is_some_and(|(expected, _)| *expected == boundary)
            {
                slot.take().map(|(_, hook)| hook)
            } else {
                None
            }
        });
        if let Some(hook) = hook {
            hook();
        }
    }

    // Reproduce the ABA of a legacy revision allocator, without resetting
    // the store-wide incarnation sequence.
    pub(in crate::analyzer::store) fn delete_projection_for_aba(
        store: &AnalyzerStore,
        workspace_id: &WorkspaceId,
    ) -> usize {
        let removed = store.delete_workspace_projection(workspace_id).unwrap();
        let workspace_id = workspace_id.clone();
        store
            .conn
            .execute_fixture(move |conn| {
                conn.execute(
                    "DELETE FROM workspace_revision_high_water WHERE workspace_id=?1",
                    [workspace_id.as_str()],
                )
            })
            .unwrap();
        removed
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14727: recreated projections can start above revision one"
    )]
    fn incarnation_uses_the_first_live_revision_after_teardown() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let original = sync_recreated_rust_projection(&store, b"fn old() {}");
        let old = store
            .capture_workspace_projection_incarnation(&original)
            .unwrap();
        store
            .delete_workspace_projection(&original.workspace_id)
            .unwrap();
        let recreated = sync_recreated_rust_projection(&store, b"fn new() {}");
        assert!(recreated.revision > original.revision);
        assert!(
            store
                .capture_workspace_projection_incarnation(&original)
                .unwrap_err()
                .is_stale_generation()
        );
        let new = store
            .capture_workspace_projection_incarnation(&recreated)
            .unwrap();
        assert_ne!(old, new);
        let edited = sync_recreated_rust_projection(&store, b"fn edit() {}");
        assert_eq!(
            store
                .capture_workspace_projection_incarnation(&edited)
                .unwrap(),
            new
        );
    }

    fn sync_recreated_rust_projection(store: &AnalyzerStore, source: &[u8]) -> WorkspaceSnapshotId {
        let workspace = WorkspaceId("a".repeat(64));
        let generation = store
            .ensure_language_epoch_value("rust", "projection-aba")
            .unwrap();
        store
            .sync_workspace_snapshot_for_workspace(
                &workspace,
                "rust",
                generation,
                &[super::super::WorkspaceFileRow {
                    rel_path: "src/lib.rs".into(),
                    blob_oid: Oid::hash_object(git2::ObjectType::Blob, source).unwrap(),
                    decision: None,
                }],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap()
    }

    fn assert_replacement_head_is_unchanged(store: &AnalyzerStore, replacement: &[u8]) {
        let replacement = Oid::hash_object(git2::ObjectType::Blob, replacement)
            .unwrap()
            .to_string();
        store.conn.execute(move |conn| {
            let files = conn
                .prepare("SELECT rel_path, blob_oid FROM workspace_file_versions")
                .unwrap()
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(files, vec![("src/lib.rs".into(), replacement)]);
            let revisions: i64 = conn
                .query_row("SELECT count(*) FROM workspace_revisions", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(revisions, 1);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "41a884c3eea1: staged Rust omissions could certify a recreated projection"
    )]
    fn rust_listing_rejects_recreated_projection() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = sync_recreated_rust_projection(&store, b"fn old() {}");
        let incarnation = store
            .capture_workspace_projection_incarnation(&snapshot)
            .unwrap();
        let listing = super::super::RustListingInput::new(
            super::super::rust_source_listing_derivation_identity(),
            vec![("src/link.rs".into(), "symlink".into())],
        );
        delete_projection_for_aba(&store, &snapshot.workspace_id);
        let replacement = b"fn new() {}";
        assert_eq!(
            sync_recreated_rust_projection(&store, replacement),
            snapshot
        );

        let error = store
            .publish_rust_source_listing(&snapshot, incarnation, listing, Default::default())
            .expect_err("a staged listing cannot certify a replacement projection");
        assert!(error.is_stale_generation(), "{error:?}");
        assert_replacement_head_is_unchanged(&store, replacement);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "41a884c3eea1: staged input deltas could overwrite a recreated projection"
    )]
    fn incremental_inputs_reject_recreated_projection() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = sync_recreated_rust_projection(&store, b"fn old() {}");
        let bases = HashMap::from_iter([("rust".into(), snapshot.clone())]);
        let incarnations = store
            .capture_workspace_projection_incarnations(&bases)
            .unwrap();
        let generations = HashMap::from_iter([("rust".into(), snapshot.generation)]);
        let languages = ["rust".into()];
        let staged_oid = Oid::hash_object(git2::ObjectType::Blob, b"fn obsolete() {}").unwrap();
        let staged_config =
            WorkspaceConfigurationInput::new("Cargo.toml".into(), Box::from(&b"[workspace]"[..]));
        delete_projection_for_aba(&store, &snapshot.workspace_id);
        let replacement = b"fn new() {}";
        assert_eq!(
            sync_recreated_rust_projection(&store, replacement),
            snapshot
        );

        let source_error = store
            .replace_path_symbol_unit(
                &snapshot.workspace_id,
                &bases,
                &incarnations,
                &languages,
                &generations,
                "src/lib.rs",
                Some(("rust", staged_oid, None)),
                None,
                &[],
                &[],
                &[],
                &[],
                None,
                None,
            )
            .expect_err("a staged source delta cannot update a replacement projection");
        assert!(source_error.is_stale_generation(), "{source_error:?}");
        let config_error = store
            .replace_configuration_input(
                &snapshot.workspace_id,
                &bases,
                &incarnations,
                &languages,
                &generations,
                staged_config,
                None,
            )
            .expect_err("a staged configuration delta cannot update a replacement projection");
        assert!(config_error.is_stale_generation(), "{config_error:?}");
        assert_replacement_head_is_unchanged(&store, replacement);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14727: scoped Rust reconciliation could apply an obsolete path delta to a recreated projection"
    )]
    fn rust_scoped_reconciliation_rejects_recreated_projection() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let previous = sync_recreated_rust_projection(&store, b"fn original() {}");
        let incarnation = store
            .capture_workspace_projection_incarnation(&previous)
            .unwrap();
        let changed_paths = ["src/lib.rs".to_owned()];
        let updated = sync_recreated_rust_projection(&store, b"fn edited() {}");
        assert_eq!(updated.revision, previous.revision + 1);

        assert_eq!(delete_projection_for_aba(&store, &updated.workspace_id), 2);
        assert_eq!(
            sync_recreated_rust_projection(&store, b"fn replacement() {}"),
            previous
        );
        assert_eq!(
            sync_recreated_rust_projection(&store, b"fn replacement_edit() {}"),
            updated
        );

        let error = store
            .reconcile_rust_crates_after_changes_with_probe(
                &previous,
                &updated,
                incarnation,
                &changed_paths,
                None,
            )
            .expect_err("a staged path delta cannot reconcile a replacement projection");
        assert!(error.is_stale_generation(), "{error:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14727: detached crate rows could attach to a recreated projection"
    )]
    fn detached_crate_publication_rejects_recreated_projection() {
        assert_recreated_projection_rejects_staged_rust_publication(PublicationBoundary::Detached);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14727: package routes could certify a recreated projection"
    )]
    fn package_route_publication_rejects_recreated_projection() {
        assert_recreated_projection_rejects_staged_rust_publication(PublicationBoundary::Routes);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "b9c49184fcb4: a paused crate writer added an interval under a newer route receipt"
    )]
    fn paused_crate_cannot_change_newer_route_publication() {
        assert_paused_crate_publication(LaterReconcile::Complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "0b0d7a1d4f56: a late crate interval slipped past a newer pass's staged retirements"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "43a16f0617ff: a failed topology-set check committed retirements and its crate marker"
    )]
    fn stale_crate_writer_cannot_block_staged_route_publication() {
        assert_paused_crate_publication(LaterReconcile::Staged);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "43a16f0617ff: a failed topology-set check committed retirements and its crate marker"
    )]
    fn late_crate_interval_rolls_back_staged_route_publication() {
        assert_paused_crate_publication(LaterReconcile::StagedWithLateInterval);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "407049bd0e5a: an older crate writer mutated a newer revision whose reconciliation was partial"
    )]
    fn paused_crate_cannot_change_newer_partial_route_publication() {
        assert_paused_crate_publication(LaterReconcile::Partial);
    }

    enum LaterReconcile {
        Complete,
        Partial,
        Staged,
        StagedWithLateInterval,
    }

    fn competing_writer(store: &AnalyzerStore) -> AnalyzerStore {
        let path = store.readers.source.clone();
        AnalyzerStore::from_parts(
            crate::cache_db::open_unified_connection(&path).unwrap(),
            path,
            None,
            None,
            &Default::default(),
            store.retention_budget(),
        )
    }

    fn assert_paused_crate_publication(later: LaterReconcile) {
        use super::super::rust_crates::{
            derivation_identity, rust_package_route_publication_exists,
        };

        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("rust", "paused-crate")
            .unwrap();
        store
            .ensure_resolution_producer_epoch(
                "rust",
                brokk_bifrost_core::analyzer::model::Language::Rust,
            )
            .unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let sync =
            move |store: &AnalyzerStore, files: &[super::super::WorkspaceFileRow], failures| {
                store
                    .sync_workspace_inputs_with_rust_listing(
                        &workspace,
                        "rust",
                        generation,
                        files,
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        &[],
                        Some(super::super::RustListingInput::new(
                            super::super::rust_source_listing_derivation_identity(),
                            failures,
                        )),
                    )
                    .unwrap()
            };
        let inject_late_interval = matches!(later, LaterReconcile::StagedWithLateInterval);
        let pause_r3 = matches!(
            later,
            LaterReconcile::Staged | LaterReconcile::StagedWithLateInterval
        );
        let complete_r3 = matches!(later, LaterReconcile::Complete | LaterReconcile::Staged);
        let retired: Vec<_> = pause_r3
            .then(|| super::super::WorkspaceFileRow {
                rel_path: "retired.rs".into(),
                blob_oid: Oid::hash_object(git2::ObjectType::Blob, b"fn retired() {}").unwrap(),
                decision: None,
            })
            .into_iter()
            .collect();
        let r1 = sync(&store, &retired, Vec::new());
        let r1_revision = r1.revision;
        store.reconcile_rust_crates(&r1).unwrap();
        let r2 = sync(
            &store,
            &[super::super::WorkspaceFileRow {
                rel_path: "added.rs".into(),
                blob_oid: Oid::hash_object(git2::ObjectType::Blob, b"fn added() {}").unwrap(),
                decision: None,
            }],
            Vec::new(),
        );
        assert_eq!(r2.revision, r1.revision + 1);
        let writer = competing_writer(&store);
        let superseding_snapshot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let advanced = superseding_snapshot.clone();
        let r2_revision = r2.revision;
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                PublicationBoundary::Detached,
                Box::new(move || {
                    let omissions = if matches!(later, LaterReconcile::Partial) {
                        vec![("omitted".into(), "omission: SymlinkToDirectory".into())]
                    } else {
                        Vec::new()
                    };
                    let r3 = sync(&writer, &[], omissions);
                    assert_eq!(r3.revision, r2_revision + 1);
                    *advanced.lock().unwrap() = Some(r3);
                }),
            ));
        });

        let result = store.reconcile_rust_crates(&r2);
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "r2 never reached its staged unit publication: {result:?}"
        );
        assert!(result.unwrap_err().is_stale_generation());
        let r3 = superseding_snapshot
            .lock()
            .unwrap()
            .take()
            .expect("hook advanced head");
        if inject_late_interval {
            let writer = competing_writer(&store);
            BEFORE_PUBLICATION.with(|slot| {
                *slot.borrow_mut() = Some((
                    PublicationBoundary::Routes,
                    Box::new(move || {
                        writer.conn.execute_fixture(move |conn| {
                            assert_eq!(
                                conn.execute(
                                    "INSERT INTO rust_crate_versions(
                                        workspace_id,lang,generation,crate_key,valid_from,topology_id)
                                     SELECT workspace_id,lang,generation,zeroblob(32),?1,topology_id
                                     FROM rust_crate_versions WHERE valid_until IS NULL",
                                    [r2_revision],
                                ).unwrap(),
                                1
                            );
                        });
                    }),
                ));
            });
        }
        let result = store.reconcile_rust_crates(&r3);
        if inject_late_interval {
            let error = result.unwrap_err();
            assert!(error.is_stale_generation(), "{error:?}");
        } else {
            let report = result.unwrap();
            assert!(report.failed.is_empty(), "{report:?}");
        }
        store.conn.execute(move |conn| {
            let visible: i64 = conn
                .query_row(
                    "SELECT count(*) FROM rust_crate_versions
                 WHERE workspace_id=?1 AND generation=?2
                   AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)",
                    params![r3.workspace_id.as_str(), r3.generation.get(), r3.revision],
                    |row| row.get(0),
                )
                .unwrap();
            // Only the fixture bypass can leave the late interval. On that
            // failure the original interval must also remain open.
            assert_eq!(visible, 2 * i64::from(inject_late_interval));
            let marker: i64 = conn.query_row(
                "SELECT revision FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=?2",
                params![r3.workspace_id.as_str(), r3.generation.get()],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(
                marker,
                if inject_late_interval { r1_revision } else { r3.revision }
            );
            assert_eq!(
                rust_package_route_publication_exists(conn, &r3, &derivation_identity()).unwrap(),
                complete_r3,
            );
            if inject_late_interval {
                let receipt: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM rust_package_route_publications
                         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3)",
                        params![r3.workspace_id.as_str(), r3.generation.get(), r3.revision],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(!receipt, "the failed set check must leave no receipt");
            }
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "407049bd0e5a: staged package routes republished a retired Rust generation"
    )]
    fn package_route_publication_rejects_retired_generation() {
        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("rust", "old-routes")
            .unwrap();
        let snapshot = store.sync_workspace_inputs_for_workspace(
            &WorkspaceId("a".repeat(64)), "rust", generation, &[], &[], &[], &[], &[], &[],
            &[WorkspaceConfigurationInput::new(
                "Cargo.toml".into(),
                Box::from(&b"[package]\nname='old'\nversion='0.1.0'\n[lib]\npath='../outside.rs'\n"[..]),
            )],
            &[], &[],
        ).unwrap();
        let writer = std::sync::Arc::clone(&store);
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                PublicationBoundary::Routes,
                Box::new(move || {
                    assert_ne!(
                        writer
                            .ensure_language_epoch_value("rust", "new-routes")
                            .unwrap(),
                        generation
                    );
                }),
            ));
        });
        let result = store.reconcile_rust_crates(&snapshot);
        assert!(BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()));
        assert!(result.unwrap_err().is_stale_generation());
        store.conn.execute(|conn| {
            let remaining: i64 = conn
                .query_row(
                    "SELECT (SELECT count(*) FROM rust_package_route_versions) +
                        (SELECT count(*) FROM rust_package_route_publications) +
                        (SELECT count(*) FROM rust_crate_reconciliations)",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(remaining, 0);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "f27376b6d6fc: a staged retry could overwrite a newer publication at the same revision"
    )]
    fn same_revision_route_retry_rejects_superseded_attempt() {
        use super::super::rust_crates::derivation_identity;

        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("rust", "route-retry")
            .unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(super::super::RustListingInput::new(
                    super::super::rust_source_listing_derivation_identity(),
                    vec![("omitted".into(), "omission: SymlinkToDirectory".into())],
                )),
            )
            .unwrap();
        store.reconcile_rust_crates(&snapshot).unwrap();
        let attempt = |conn: &Connection| {
            conn.query_row(
                "SELECT route_publication_attempt FROM rust_crate_reconciliations",
                [],
                |row| row.get::<_, [u8; 16]>(0),
            )
            .unwrap()
        };
        let first = store.conn.execute(move |conn| attempt(conn));
        let writer = competing_writer(&store);
        let retry = snapshot.clone();
        let (committed, winning) = std::sync::mpsc::channel();
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                PublicationBoundary::Routes,
                Box::new(move || {
                    writer.reconcile_rust_crates(&retry).unwrap();
                    committed
                        .send(writer.conn.execute(move |conn| attempt(conn)))
                        .unwrap();
                }),
            ));
        });
        let result = store.reconcile_rust_crates(&snapshot);
        assert!(BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()));
        assert!(result.unwrap_err().is_stale_generation());
        let winner = winning.recv().unwrap();
        assert_ne!(first, winner);
        store.conn.execute(move |conn| {
            assert_eq!(attempt(conn), winner);
            let complete: bool = conn.query_row(
                "SELECT complete FROM rust_package_route_publications
                 WHERE workspace_id=?1 AND generation=?2 AND revision=?3 AND derivation_identity=?4",
                params![snapshot.workspace_id.as_str(), snapshot.generation.get(), snapshot.revision, derivation_identity()],
                |row| row.get(0),
            ).unwrap();
            assert!(!complete);
        });
    }

    fn detached_retry_snapshot(store: &AnalyzerStore) -> (WorkspaceSnapshotId, Oid) {
        let generation = store
            .ensure_language_epoch_value("rust", "detached-route-retry")
            .unwrap();
        store
            .ensure_resolution_producer_epoch(
                "rust",
                brokk_bifrost_core::analyzer::model::Language::Rust,
            )
            .unwrap();
        let oid = Oid::hash_object(git2::ObjectType::Blob, b"").unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[super::super::WorkspaceFileRow {
                    rel_path: "orphan.rs".into(),
                    blob_oid: oid,
                    decision: None,
                }],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(super::super::RustListingInput::new(
                    super::super::rust_source_listing_derivation_identity(),
                    Vec::new(),
                )),
            )
            .unwrap();
        (snapshot, oid)
    }

    fn seal_empty_rust_source(store: &AnalyzerStore, oid: Oid, generation: GenerationId) {
        store.conn.execute_fixture(move |conn| {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',?2)",
                params![oid.to_string(), generation.get()],
            )
            .unwrap();
            let blob = tx.last_insert_rowid();
            let version = super::super::source_facts::SOURCE_FACTS_VERSION;
            tx.execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                     stored_unit_count,range_count,signature_count,signature_metadata_count,
                     supertype_count,child_count,import_statement_count,type_identifier_count,
                     is_complete,source_facts_version)
                 VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,1,?2)",
                params![blob, version],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,
                     occurrence_count,declaration_count,declaration_unit_count,node_count,
                     role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,?2,0,1,0,0,0,0,0,10,0,'building')",
                params![blob, version],
            )
            .unwrap();
            // The topology can see a blob before it can publish a summary.
            // Supply the empty root's canonical Rust manifests and resolution
            // bundle so the winning reconcile can publish both.
            for sql in [
                "INSERT INTO source_occurrence_arenas VALUES(?1,jsonb('[[0,0,1,1,0]]'))",
                "INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles)
                 VALUES(?1,jsonb('[]'),jsonb('[]'),jsonb('[]'))",
                "INSERT INTO source_rust_module_manifests(
                    blob_id,facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance)
                 VALUES(?1,1,0,0,0,0)",
                "INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros)
                 VALUES(?1,0,'',1)",
                "INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,module_name)
                 VALUES(?1,0,0,'')",
                "INSERT INTO source_rust_item_manifests(
                    blob_id,facts_version,logical_rows,payload_bytes,macro_facts_version,
                    type_forms_version,macro_contexts_version)
                 VALUES(?1,2,4,0,1,1,1)",
                "INSERT INTO source_rust_item_syntax VALUES(?1,0,0)",
                "INSERT INTO source_rust_item_contexts(
                    blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance)
                 VALUES(?1,0,0,0,0,0,0)",
                "INSERT INTO source_rust_impl_census_files(
                    blob_id,census_version,impl_count,boundary_count,arguments_version)
                 VALUES(?1,1,0,0,1)",
                "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",
            ] {
                tx.execute(sql, [blob]).unwrap();
            }
            let cancellation = crate::CancellationToken::new();
            let resolution = super::super::PreparedResolutionBundle::new(
                brokk_bifrost_core::analyzer::model::Language::Rust,
                Default::default(),
                Default::default(),
                Vec::new(),
                Default::default(),
                Vec::new(),
                Default::default(),
                Vec::new(),
                &cancellation,
            )
            .unwrap();
            assert!(super::super::resolution::insert_prepared_bundle_tx(
                &tx,
                blob,
                "rust",
                &resolution,
                &cancellation
            ).unwrap());
            assert!(
                super::super::surface_relations::member_has_admitted_facts(&tx, blob).unwrap(),
                "the winning root must be admitted to Rust summary derivation"
            );
            tx.commit().unwrap();
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "08020fea8b17: a superseded same-revision pass replaced the winning topology and withdrew its receipt"
    )]
    fn superseded_same_revision_crate_preserves_winning_topology_and_receipt() {
        use super::super::rust_crates::derivation_identity;

        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let (snapshot, oid) = detached_retry_snapshot(&store);
        let generation = snapshot.generation;
        store.reconcile_rust_crates(&snapshot).unwrap();

        let publication = |conn: &Connection| {
            let topology = conn
                .query_row(
                    "SELECT topology_id FROM rust_crate_versions WHERE valid_until IS NULL",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
            let attempt = conn
                .query_row(
                    "SELECT route_publication_attempt FROM rust_crate_reconciliations",
                    [],
                    |row| row.get::<_, [u8; 16]>(0),
                )
                .unwrap();
            (topology, attempt)
        };
        let first = store.conn.execute(move |conn| publication(conn));
        let writer = competing_writer(&store);
        let retry = snapshot.clone();
        let (committed, winning) = std::sync::mpsc::channel();
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                PublicationBoundary::Detached,
                Box::new(move || {
                    // Seal the empty root at the same revision after the outer walk missed it.
                    seal_empty_rust_source(&writer, oid, generation);
                    let report = writer.reconcile_rust_crates(&retry).unwrap();
                    assert!(report.failed.is_empty(), "{report:?}");
                    committed
                        .send(writer.conn.execute(move |conn| publication(conn)))
                        .unwrap();
                }),
            ));
        });
        let result = store.reconcile_rust_crates(&snapshot);
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "reconcile failed before reaching detached publication: {result:?}"
        );
        assert!(result.unwrap_err().is_stale_generation());
        let winner = winning.recv().unwrap();
        assert_ne!(winner.0, first.0, "the root placement changed the topology");
        assert_ne!(winner.1, first.1, "the winning pass advanced the marker");
        store.conn.execute(move |conn| {
            assert_eq!(publication(conn), winner);
            let receipt: bool = conn
                .query_row(
                    "SELECT complete FROM rust_package_route_publications
                     WHERE workspace_id=?1 AND generation=?2 AND revision=?3 AND derivation_identity=?4",
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        snapshot.revision,
                        derivation_identity(),
                    ],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(receipt);
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e8d30f280593: a crate write committed at revision R after the workspace head advanced to R+1"
    )]
    fn crate_publication_rejects_advanced_workspace_head() {
        use super::super::rust_crates::{
            derivation_identity, rust_package_route_publication_exists,
        };

        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let (snapshot, oid) = detached_retry_snapshot(&store);
        store.reconcile_rust_crates(&snapshot).unwrap();

        let crate_versions = |conn: &Connection, snapshot: &WorkspaceSnapshotId| {
            conn.prepare(
                "SELECT topology_id, valid_until FROM rust_crate_versions
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND valid_from=?3
                 ORDER BY topology_id, valid_until",
            )
            .unwrap()
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision
                ],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let staged = snapshot.clone();
        let original_versions = store.conn.execute(move |conn| {
            assert!(
                rust_package_route_publication_exists(conn, &staged, &derivation_identity())
                    .unwrap()
            );
            crate_versions(conn, &staged)
        });
        assert_eq!(original_versions.len(), 1);

        // The newly available root makes a same-revision replay replace the
        // existing detached topology and withdraw its receipt if allowed to write.
        seal_empty_rust_source(&store, oid, snapshot.generation);
        let writer = std::sync::Arc::clone(&store);
        let staged = snapshot.clone();
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                PublicationBoundary::Detached,
                Box::new(move || {
                    let newer = writer
                        .sync_workspace_inputs_with_rust_listing(
                            &staged.workspace_id,
                            "rust",
                            staged.generation,
                            &[
                                super::super::WorkspaceFileRow {
                                    rel_path: "orphan.rs".into(),
                                    blob_oid: oid,
                                    decision: None,
                                },
                                super::super::WorkspaceFileRow {
                                    rel_path: "unrelated.rs".into(),
                                    blob_oid: Oid::hash_object(
                                        git2::ObjectType::Blob,
                                        b"fn unrelated() {}",
                                    )
                                    .unwrap(),
                                    decision: None,
                                },
                            ],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[],
                            &[],
                            Some(super::super::RustListingInput::new(
                                super::super::rust_source_listing_derivation_identity(),
                                Vec::new(),
                            )),
                        )
                        .unwrap();
                    assert_eq!(newer.revision, staged.revision + 1);
                }),
            ));
        });
        let result = store.reconcile_rust_crates(&snapshot);
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "reconcile failed before reaching detached publication: {result:?}"
        );
        assert!(result.unwrap_err().is_stale_generation());
        store.conn.execute(move |conn| {
            assert_eq!(
                crate_versions(conn, &snapshot),
                original_versions,
                "the stale pass must not open a crate version at the staged revision"
            );
            assert!(
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM rust_package_route_publications
                     WHERE workspace_id=?1 AND generation=?2 AND revision=?3 AND derivation_identity=?4)",
                    params![snapshot.workspace_id.as_str(), snapshot.generation.get(), snapshot.revision, derivation_identity()],
                    |row| row.get::<_, bool>(0),
                ).unwrap(),
                "the stale pass must preserve the staged revision's stored receipt"
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dbfa7a4b1a36: a stale same-revision Rust summary job rebound its old summary to the winning topology"
    )]
    fn superseded_rust_summary_cannot_replace_winning_publication() {
        assert_superseded_rust_summary_preserves_winner(PublicationBoundary::SummaryInputs);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dbfa7a4b1a36: a stale same-revision Rust summary job deleted the winning summary as unsettled"
    )]
    fn superseded_rust_summary_cannot_withdraw_winning_publication() {
        assert_superseded_rust_summary_preserves_winner(PublicationBoundary::SummaryStaged);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e9010c8c93ac: a summary job published after a same-revision pass withdrew its route receipt"
    )]
    fn superseded_rust_summary_cannot_publish_after_route_receipt_withdrawal() {
        use super::super::rust_crates::{derivation_identity, package_routes};
        use super::super::rust_unit_summaries::RustUnitSummaries;

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let writer = competing_writer(&store);
        let (snapshot, oid) = detached_retry_snapshot(&store);
        let generation = snapshot.generation;
        let report = store.reconcile_rust_crates(&snapshot).unwrap();
        assert!(report.failed.is_empty(), "{report:?}");

        let topology_and_marker = |conn: &Connection| {
            conn.query_row(
                "SELECT topology_id, route_publication_attempt
                 FROM rust_crate_versions JOIN rust_crate_reconciliations USING(workspace_id,generation)
                 WHERE valid_until IS NULL",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, [u8; 16]>(1)?)),
            )
            .unwrap()
        };
        let (old_topology, old_attempt) = store.conn.execute(move |conn| topology_and_marker(conn));
        let old_summary = store.conn.execute_fixture(|conn| {
            let summary = conn
                .query_row(
                    "SELECT summary_id FROM rust_resolution_unit_summary_versions",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
            // Retain the reusable payload, but force the paused job to write
            // a version instead of leaving its existing open version alone.
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE lang='rust'",
                [],
            )
            .unwrap();
            // A finished partial publication is sufficient to start a summary.
            assert_eq!(
                conn.execute("UPDATE rust_package_route_publications SET complete=0", [])
                    .unwrap(),
                1
            );
            summary
        });
        let retry = snapshot.clone();
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                PublicationBoundary::SummaryInputs,
                Box::new(move || {
                    seal_empty_rust_source(&writer, oid, generation);
                    FAIL_ROUTE_PUBLICATION.with(|pending| assert!(!pending.replace(true)));
                    let error = writer.reconcile_rust_crates(&retry).unwrap_err();
                    assert!(
                        error
                            .to_string()
                            .contains("injected failure before final Rust route publication"),
                        "{error}"
                    );
                }),
            ));
        });

        let incarnation = store
            .capture_workspace_projection_incarnation(&snapshot)
            .unwrap();
        let _publication = package_routes::current_publication_finished(
            &store.checkout_read_conn().unwrap(),
            &snapshot,
        )
        .unwrap()
        .expect("the partial receipt certifies a finished route attempt");
        let result = store.reconcile_unit_summaries_in_projection(
            &snapshot,
            incarnation,
            RustUnitSummaries,
            &crate::CancellationToken::default(),
        );
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "warm reconcile failed before materializing the old summary inputs: {result:?}"
        );
        store.conn.execute(move |conn| {
            let (new_topology, attempt) = topology_and_marker(conn);
            assert_ne!(new_topology, old_topology);
            assert_eq!(attempt, old_attempt);
            let receipt: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM rust_package_route_publications
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
                   AND derivation_identity=?4)",
                    params![
                        snapshot.workspace_id.as_str(),
                        generation.get(),
                        snapshot.revision,
                        derivation_identity()
                    ],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                receipt,
                "the aborted attempt preserves the old publication's receipt"
            );
            let wrong_binding: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_versions
                 WHERE summary_id=?1 AND topology_id=?2)",
                    params![old_summary, new_topology],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                !wrong_binding,
                "the old summary was bound to the replacement topology"
            );
        });
        let error = result.expect_err("the summary job with a withdrawn receipt must fail");
        assert!(error.is_stale_generation(), "{error:?}");
    }

    fn assert_superseded_rust_summary_preserves_winner(boundary: PublicationBoundary) {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let path = store.readers.source.clone();
        // A separate writer models a second process while the first owns its
        // summary staging tables. Both connections point at the same SQLite file.
        let writer = AnalyzerStore::from_parts(
            crate::cache_db::open_unified_connection(&path).unwrap(),
            path,
            None,
            None,
            &Default::default(),
            store.retention_budget(),
        );
        let (snapshot, oid) = detached_retry_snapshot(&store);
        let generation = snapshot.generation;
        let report = store.reconcile_rust_crates(&snapshot).unwrap();
        assert!(report.failed.is_empty(), "{report:?}");

        if boundary == PublicationBoundary::SummaryStaged {
            // Represent an older feature-discovery selector with the same
            // payload. The winner will recompute its selector and replace it,
            // stranding the loser's staged unit before it opens a write tx.
            store.conn.execute_fixture(|conn| {
                let tx = conn.transaction().unwrap();
                tx.execute_batch(
                    "PRAGMA defer_foreign_keys = ON;
                     UPDATE rust_feature_discoveries SET input_digest = zeroblob(32);
                     UPDATE rust_feature_projections SET input_digest = zeroblob(32);
                     UPDATE rust_feature_projection_packages SET input_digest = zeroblob(32);",
                )
                .unwrap();
                tx.commit().unwrap();
            });
        }
        let publication = |conn: &Connection| {
            let summary = conn
                .query_row(
                    "SELECT v.summary_id, b.summary_id, b.topology_id, b.manifest_file_version_id
                     FROM resolution_unit_summary_versions AS v
                     JOIN rust_resolution_unit_summary_versions AS b
                     USING(workspace_id,lang,generation,unit_key,valid_from,profile_digest)
                     WHERE v.valid_until IS NULL",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, Option<i64>>(3)?,
                        ))
                    },
                )
                .optional()
                .unwrap();
            let (attempt, feature, producer) = conn
                .query_row(
                    "SELECT route_publication_attempt, input_digest, derivation_identity
                     FROM rust_crate_reconciliations
                     JOIN rust_feature_discoveries USING(workspace_id,generation)",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, [u8; 16]>(0)?,
                            row.get::<_, [u8; 32]>(1)?,
                            row.get::<_, [u8; 32]>(2)?,
                        ))
                    },
                )
                .unwrap();
            (summary, attempt, feature, producer)
        };
        let first = store.conn.execute(move |conn| publication(conn));
        let old_summary = first.0.expect("the first attempt published a summary");
        if boundary == PublicationBoundary::SummaryInputs {
            // The preceding complete result would otherwise settle as carried
            // without materializing any unit inputs.
            store
                .conn
                .execute_fixture(|conn| {
                    conn.execute(
                        "DELETE FROM resolution_unit_summary_versions WHERE lang='rust'",
                        [],
                    )
                })
                .unwrap();
        }
        let retry = snapshot.clone();
        let (committed, winning) = std::sync::mpsc::channel();
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                boundary,
                Box::new(move || {
                    seal_empty_rust_source(&writer, oid, generation);
                    let report = writer.reconcile_rust_crates(&retry).unwrap();
                    assert!(report.failed.is_empty(), "{report:?}");
                    committed
                        .send(writer.conn.execute(move |conn| publication(conn)))
                        .unwrap();
                }),
            ));
        });

        let incarnation = store
            .capture_workspace_projection_incarnation(&snapshot)
            .unwrap();
        let result =
            store.reconcile_rust_crates_unless_current_with_probe(&snapshot, incarnation, None);
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "warm reconcile failed before reaching the summary hook: {result:?}"
        );
        let winner = winning.recv().unwrap();
        let winning_summary = winner.0.expect("the winning attempt published a summary");
        assert_ne!(
            winning_summary.0, old_summary.0,
            "the winning summary changed"
        );
        assert_ne!(
            winning_summary.2, old_summary.2,
            "the winning topology changed"
        );
        assert_ne!(winner.1, first.1, "the winning pass advanced the marker");
        assert_eq!(winner.3, first.3, "both attempts used the same derivation");
        if boundary == PublicationBoundary::SummaryStaged {
            assert_ne!(
                winner.2, first.2,
                "the winner replaced the feature selector"
            );
        }
        assert_eq!(store.conn.execute(move |conn| publication(conn)), winner);
        let error = result.expect_err("the stale summary job must fail");
        assert!(error.is_stale_generation(), "{error:?}");
    }

    fn assert_recreated_projection_rejects_staged_rust_publication(boundary: PublicationBoundary) {
        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("rust", "projection-aba")
            .unwrap();
        let workspace = super::super::WorkspaceId("a".repeat(64));
        let sync = move |store: &AnalyzerStore, replacement: bool| {
            let mut files = Vec::new();
            let mut configuration = Vec::new();
            match boundary {
                PublicationBoundary::SummaryStaged | PublicationBoundary::SummaryInputs => {
                    unreachable!("this fixture exercises topology publication")
                }
                PublicationBoundary::Detached => {
                    let contents = if replacement {
                        "fn new() {}"
                    } else {
                        "fn old() {}"
                    };
                    files.push(super::super::WorkspaceFileRow {
                        rel_path: "orphan.rs".into(),
                        blob_oid: Oid::hash_object(git2::ObjectType::Blob, contents.as_bytes())
                            .unwrap(),
                        decision: None,
                    });
                }
                PublicationBoundary::Routes => {
                    let name = if replacement {
                        "replacement"
                    } else {
                        "original"
                    };
                    let source = format!(
                        "[package]\nname = '{name}'\nversion = '0.1.0'\n[lib]\npath = 'missing.rs'\n"
                    );
                    configuration.push(super::super::WorkspaceConfigurationInput::new(
                        "Cargo.toml".into(),
                        source.into_bytes().into_boxed_slice(),
                    ));
                }
            }
            store
                .sync_workspace_inputs_for_workspace(
                    &workspace,
                    "rust",
                    generation,
                    &files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                )
                .unwrap()
        };
        let snapshot = sync(&store, false);
        let old = snapshot.clone();
        let writer = std::sync::Arc::clone(&store);
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((
                boundary,
                Box::new(move || {
                    assert_eq!(delete_projection_for_aba(&writer, &old.workspace_id), 1);
                    assert_eq!(sync(&writer, true), old);
                }),
            ));
        });
        let result = store.reconcile_rust_crates(&snapshot);
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "reconcile failed before reaching the staged publication: {result:?}"
        );
        let error = result.expect_err("obsolete Rust publication must fail");
        assert!(error.is_stale_generation(), "{error:?}");
        assert!(
            error.to_string().contains("captured incarnation"),
            "{error:?}"
        );
        store.conn.execute(|conn| {
            let rows: (i64, i64, i64, i64, i64) = conn
                .query_row(
                    "SELECT (SELECT count(*) FROM rust_crate_versions),
                        (SELECT count(*) FROM rust_crate_topologies),
                        (SELECT count(*) FROM rust_package_route_versions),
                        (SELECT count(*) FROM rust_crate_reconciliations),
                        (SELECT count(*) FROM rust_feature_discoveries)",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(rows, (0, 0, 0, 0, 0));
        });
    }
    // Older scheduler fixtures supply artificial units but need a real
    // projection, just as the production driver does.
    pub(in crate::analyzer::store) fn ensure_fixture_revision(
        store: &AnalyzerStore,
        snapshot: &WorkspaceSnapshotId,
    ) {
        let snapshot = snapshot.clone();
        store.conn.execute(move |conn| {
            let tx = conn.transaction().unwrap();
            let mut head: Option<i64> = tx.query_row(
                "SELECT revision FROM workspace_heads WHERE workspace_id=?1 AND lang=?2 AND generation=?3",
                params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0],
                |row| row.get(0),
            ).optional().unwrap();
            while head.unwrap_or(0) < snapshot.revision {
                head = Some(open_workspace_revision(
                    &tx, &snapshot.workspace_id, &snapshot.lang, snapshot.generation, head,
                ).unwrap());
            }
            tx.commit().unwrap();
        });
    }

    pub(in crate::analyzer::store) fn assert_stale_staged_unit_summary(
        store: &AnalyzerStore,
        snapshot: &WorkspaceSnapshotId,
        language: impl super::super::unit_summaries::UnitSummaryLanguage + Send + Clone + 'static,
    ) {
        use super::super::unit_summaries;
        ensure_fixture_revision(store, snapshot);
        let staged = {
            let snapshot = snapshot.clone();
            let language = language.clone();
            let guard = std::sync::Arc::new(
                store
                    .summary_pass_gate
                    .acquire(&crate::CancellationToken::default())
                    .unwrap()
                    .unwrap(),
            );
            store
                .execute_selection_publication(move |conn| -> Result<_> {
                    unit_summaries::initialize_staging(conn)?;
                    let incarnation = capture_workspace_projection_incarnation(conn, &snapshot)?;
                    unit_summaries::begin_staged_pass_fenced(
                        conn,
                        &snapshot,
                        unit_summaries::SummaryWriteFence::Projection(incarnation),
                        &language,
                        guard,
                    )
                })
                .unwrap()
        };
        assert_eq!(delete_projection_for_aba(store, &snapshot.workspace_id), 1);
        ensure_fixture_revision(store, snapshot);
        let snapshot = snapshot.clone();
        store.execute_selection_publication(move |conn| {
            let cancellation = crate::CancellationToken::default();
            let mut staged = staged;
            let error = unit_summaries::publish_unit(
                conn,
                &mut staged.context(&snapshot, &language, &cancellation),
                1,
            )
            .err()
            .expect("obsolete summary publication must fail");
            assert!(error.is_stale_generation(), "{error:?}");
            assert!(
                error.to_string().contains("captured incarnation"),
                "{error:?}"
            );
            unit_summaries::clear_pass(conn, &language).unwrap();
            let rows: (i64, i64) = conn
                .query_row(
                    "SELECT (SELECT count(*) FROM resolution_unit_summary_versions),
                        (SELECT count(*) FROM resolution_unit_summaries)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(rows, (0, 0));
        });
    }
}
