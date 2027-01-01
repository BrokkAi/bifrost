//! Revision publication shared by source projections and retained configuration.

pub(super) const OPEN_PARTITION_DECISIONS_SQL: &str = "SELECT files.file_version_id, files.rel_path, files.blob_oid, files.projection_digest, files.file_present,
                    files.decision_digest, files.assignment_digest
             FROM workspace_file_versions AS files
             WHERE files.workspace_id = ?1 AND files.lang = ?2 AND files.generation = ?3
               AND files.input_kind = ?4 AND files.valid_until IS NULL";

/// Source-admission refusals one storage language holds at a selected revision.
pub(super) const SOURCE_ADMISSION_REFUSALS_SQL: &str =
    "SELECT rel_path, blob_oid, json(reason) FROM workspace_source_refusals
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND valid_from <= ?4 AND (valid_until IS NULL OR ?4 < valid_until)
     ORDER BY rel_path";

/// Configuration inputs one opted-in storage language could neither capture
/// nor prove absent at a selected revision.
pub(crate) const SELECTED_UNAVAILABLE_CONFIGURATION_SQL: &str =
    "SELECT rel_path, cause FROM workspace_unavailable_configuration_inputs
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND valid_from <= ?4 AND (valid_until IS NULL OR ?4 < valid_until)
     ORDER BY rel_path";

/// The cause one configuration path is unavailable with at a selected
/// revision: a bounded predecessor seek on the primary key. Intervals for one
/// path do not overlap, so the latest interval starting at or before `?5`
/// alone decides; a closed one yields NULL. It reads one row however many
/// expired intervals the path has.
pub(crate) const SELECTED_UNAVAILABLE_CONFIGURATION_FOR_PATH_SQL: &str =
    "SELECT CASE WHEN valid_until IS NULL OR ?5 < valid_until THEN cause END
     FROM workspace_unavailable_configuration_inputs
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
       AND rel_path = ?4 AND valid_from <= ?5
     ORDER BY valid_from DESC
     LIMIT 1";

/// The open rows a publication replaces.
pub(crate) const OPEN_UNAVAILABLE_CONFIGURATION_SQL: &str =
    "SELECT rel_path, cause FROM workspace_unavailable_configuration_inputs
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND valid_until IS NULL";

pub(super) const SOURCE_ADMISSION_REFUSAL_FOR_PATH_SQL: &str = "SELECT blob_oid, json(reason) FROM workspace_source_refusals WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND rel_path = ?4 AND valid_from <= ?5 AND (valid_until IS NULL OR ?5 < valid_until)";

use git2::Oid;
use rusqlite::{Connection, OptionalExtension, ToSql, Transaction, params, params_from_iter};

use crate::analyzer::semantic::source_admission::SourceAdmissionRefusal;
use crate::hash::{HashMap, HashSet};

use super::{AnalyzerStore, GenerationId, Result, StoreError, WorkspaceId, WorkspaceSnapshotId};

pub use brokk_bifrost_store_api::snapshot::{
    PinnedWorkspaceInputKind, PinnedWorkspaceInputRow, WorkspaceProjectionIncarnation,
    WorkspaceProjectionIncarnations,
};

pub use brokk_bifrost_resolution::workspace_inputs::WorkspaceConfigurationInput;
pub use brokk_bifrost_resolution::workspace_inputs::{
    OptionalMetadata, admit_optional_metadata_rel, classify_optional_metadata_rel,
    lookup_optional_metadata_rel, metadata_project,
};
pub use brokk_bifrost_resolution::workspace_inputs::{
    SelectedConfigurationBoundedRead, SelectedConfigurationLookup, UnavailableConfigurationCause,
    UnavailableConfigurationInput, WorkspaceConfigurationCapture,
};
pub(super) trait WorkspaceConfigurationInputStorage {
    fn row(&self) -> WorkspaceInputRow<'_>;
    #[must_use = "hold the returned Rust write guard until after the transaction commits"]
    fn retain(
        &self,
        tx: &Transaction<'_>,
    ) -> Result<Option<super::writer::RustResolutionWriteGuard>>;
}
impl WorkspaceConfigurationInputStorage for WorkspaceConfigurationInput {
    fn row(&self) -> WorkspaceInputRow<'_> {
        WorkspaceInputRow {
            relative_path: &self.relative_path,
            content_oid: self.content_oid(),
            projection_digest: None,
            csharp_decision: None,
            file_present: Some(self.file_present),
        }
    }

    fn retain(
        &self,
        tx: &Transaction<'_>,
    ) -> Result<Option<super::writer::RustResolutionWriteGuard>> {
        retain_configuration_inputs(tx, &[self])
    }
}

/// Retain configuration blobs together while preserving fail-closed Rust digest states.
///
/// Statements follow the store's batched-insert shape: rows go out in the
/// fixed `row_batch` arities, bounded by the shared writer byte target, with
/// each prepared statement reused across chunks.
#[must_use = "hold the returned Rust write guard until after the transaction commits"]
pub(super) fn retain_configuration_inputs(
    tx: &Transaction<'_>,
    inputs: &[&WorkspaceConfigurationInput],
) -> Result<Option<super::writer::RustResolutionWriteGuard>> {
    use super::WRITER_JSON_ARRAY_BATCH_TARGET_BYTES as MAX_BYTES;
    use super::row_batch::ROWS_PER_STATEMENT;

    if inputs.is_empty() {
        return Ok(None);
    }
    let input_oids: Vec<String> = inputs.iter().map(|i| i.content_oid().to_string()).collect();
    let mut unique = Vec::new();
    let mut seen = HashSet::default();
    for (input, oid) in inputs.iter().zip(&input_oids) {
        if seen.insert(oid.as_str()) {
            unique.push((oid.as_str(), &*input.source_bytes));
        }
    }

    // One indexed lookup per chunk of OIDs; without Rust manifests it finds
    // nothing. It covers only blobs not yet retained, and the insert below
    // retains every one of them, so each collected snapshot needs one
    // recompute.
    let mut affected = HashSet::default();
    for chunk in unique.chunks(ROWS_PER_STATEMENT[0]) {
        collect_computed_rust_manifest_set_digests_for_blobs(tx, chunk, &mut affected)?;
    }

    let rust_write = if !affected.is_empty()
        && let Some(epochs) = super::writer::rust_resolution_epoch_for_connection(tx)
    {
        let ids: Vec<WorkspaceId> = affected
            .iter()
            .map(|(workspace_id, _, _)| WorkspaceId(workspace_id.clone()))
            .collect();
        Some(epochs.enter_workspaces(&ids))
    } else {
        None
    };

    let completed = super::row_batch::insert_typed_rows_iter_bounded(
        tx,
        "INSERT OR IGNORE INTO workspace_input_sources(content_oid, source_bytes) VALUES",
        "(?, ?)",
        MAX_BYTES,
        |(_, bytes): &(&str, &[u8])| bytes.len(),
        unique.iter().copied(),
        &crate::CancellationToken::new(),
    )?;
    assert!(completed, "an unshared cancellation token never fires");

    // Verify every input against the retained bytes in the same fixed
    // arities and byte bound. The ordinal is the input's batch index.
    let verify_sql = |rows: usize| {
        format!(
            "WITH requested(ordinal, content_oid, source_bytes) AS (VALUES {})
             SELECT requested.ordinal FROM requested
             JOIN workspace_input_sources AS s USING(content_oid)
             WHERE s.source_bytes != requested.source_bytes
             ORDER BY requested.ordinal LIMIT 1",
            vec!["(?, ?, ?)"; rows].join(", ")
        )
    };
    let ordinals: Vec<i64> = (0..inputs.len())
        .map(|i| i64::try_from(i).expect("batch index fits i64"))
        .collect();
    let verify = |range: std::ops::Range<usize>| -> Result<()> {
        let mut rest = range;
        for rows in ROWS_PER_STATEMENT {
            let mut statement = None;
            while rest.len() >= rows {
                let chunk = rest.start..rest.start + rows;
                rest.start = chunk.end;
                let statement = match statement.as_mut() {
                    Some(statement) => statement,
                    None => statement.insert(tx.prepare_cached(&verify_sql(rows))?),
                };
                let mut values: Vec<&dyn ToSql> = Vec::with_capacity(3 * rows);
                for index in chunk {
                    values.extend([
                        &ordinals[index] as &dyn ToSql,
                        &input_oids[index],
                        &inputs[index].source_bytes,
                    ]);
                }
                let mismatch: Option<usize> = statement
                    .query_row(params_from_iter(values), |row| row.get(0))
                    .optional()?;
                if let Some(index) = mismatch {
                    let input = inputs[index];
                    return Err(StoreError::new(format!(
                        "retained configuration bytes conflict for {} at {:?}",
                        input.content_oid(),
                        input.relative_path,
                    )));
                }
            }
        }
        Ok(())
    };
    // Same chunking rule as the batched insert: flush before a row would
    // exceed the byte target and at a full chunk; a larger input goes alone.
    let (mut start, mut bytes) = (0, 0usize);
    for (index, input) in inputs.iter().enumerate() {
        let len = input.source_bytes.len();
        if index > start && bytes.saturating_add(len) > MAX_BYTES {
            verify(start..index)?;
            (start, bytes) = (index, 0);
        }
        bytes = bytes.saturating_add(len);
        if index + 1 - start == ROWS_PER_STATEMENT[0] || bytes >= MAX_BYTES {
            verify(start..index + 1)?;
            (start, bytes) = (index + 1, 0);
        }
    }
    verify(start..inputs.len())?;

    recompute_rust_manifest_set_digests(tx, &affected.into_iter().collect::<Vec<_>>())?;
    Ok(rust_write)
}

/// Reserved provider-owned input, published from verified runtime evidence.
/// It is not a file in the customer's workspace. Runtime context/summary
/// selection verifies its producer's input/output chain separately.
pub const PYTHON_RUNTIME_SELECTION_CONFIGURATION_PATH: &str =
    ".bifrost/python-runtime-selection.json";

impl AnalyzerStore {
    /// Atomically adopt the pinned revisions as heads without changing their
    /// selected-set completeness. The caller holds the revisions' pin.
    pub fn publish_workspace_heads(
        &self,
        snapshots: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
    ) -> Result<
        std::result::Result<(), brokk_bifrost_store_api::snapshot::PublishWorkspaceHeadsRefusal>,
    > {
        use brokk_bifrost_store_api::snapshot::PublishWorkspaceHeadsRefusal;

        let mut entries: Vec<_> = snapshots.iter().collect();
        entries.sort_unstable_by_key(|(lang, _)| *lang);
        for (lang, snapshot) in &entries {
            super::candidate_isolation::require_unfrozen(&snapshot.workspace_id)?;
            if *lang != &snapshot.lang {
                return Ok(Err(PublishWorkspaceHeadsRefusal::InvalidSnapshot(
                    (*snapshot).clone(),
                )));
            }
        }
        let snapshots: Vec<_> = entries.into_iter().map(|(_, s)| s.clone()).collect();
        self.execute_selection_publication(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut complete = Vec::with_capacity(snapshots.len());
            for snapshot in &snapshots {
                let key = params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision];
                let head: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM workspace_heads WHERE workspace_id=?1 AND lang=?2 AND generation=?3)",
                    params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0], |row| row.get(0),
                )?;
                if head {
                    return Ok(Err(PublishWorkspaceHeadsRefusal::HeadAlreadyExists(snapshot.clone())));
                }
                let available: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM workspace_revisions WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4 AND retiring=0)",
                    key, |row| row.get(0),
                )?;
                if !available {
                    return Ok(Err(PublishWorkspaceHeadsRefusal::RevisionMissingOrRetiring(snapshot.clone())));
                }
                if super::current_generation_conn(&tx, &snapshot.lang)? != snapshot.generation {
                    return Ok(Err(PublishWorkspaceHeadsRefusal::StaleGeneration(snapshot.clone())));
                }
                complete.push(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM workspace_selected_set_completeness WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)",
                    key, |row| row.get::<_, bool>(0),
                )?);
            }
            for (snapshot, complete) in snapshots.iter().zip(complete) {
                let key = params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision];
                tx.execute("INSERT INTO workspace_heads(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,?4)", key)?;
                if complete {
                    tx.execute("INSERT INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,?4)", key)?;
                }
            }
            tx.commit()?;
            Ok(Ok(()))
        })
    }

    /// Reacquire membership and optional configuration before exact summary reuse.
    /// A stored revision alone does not certify the current provider's authority.
    ///
    /// Every configuration read is bounded by the language's capture limit, so
    /// a retained file swapped for a larger one is refused before it is
    /// allocated. A language that records unavailable configuration inputs
    /// also matches only when the same paths are unavailable for the same
    /// causes; other languages never read that relation.
    pub fn workspace_inputs_match_project(
        &self,
        project: &dyn crate::analyzer::Project,
        snapshot: &WorkspaceSnapshotId,
        language: crate::analyzer::Language,
    ) -> Result<bool> {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
            use std::collections::{BTreeMap, BTreeSet};
            let support = super::store_language_support(language);
            let captures_unavailable =
                support.is_some_and(|support| support.captures_unavailable_configuration_inputs());
            // A snapshot of a storage language that records no unavailable
            // inputs cannot certify a language that does.
            if captures_unavailable && !tracks_unavailable_configuration(&snapshot.lang) {
                return Ok(false);
            }
            use brokk_bifrost_resolution::workspace_inputs::{
                ConfigurationInputRead, read_configuration_snapshot,
            };
            let read_oid = |provider: &dyn crate::analyzer::Project,
                            file: &brokk_bifrost_core::analyzer::ProjectFile,
                            max|
             -> std::io::Result<Option<Oid>> {
                // Selected snapshots can differ from the physical bytes
                // used to verify non-Python generations.
                if language == crate::analyzer::Language::Python {
                    return Ok(read_configuration_snapshot(provider, file, max)?
                        .map(|snapshot| snapshot.oid()));
                }
                let bytes = match max {
                    Some(max) => provider.read_disk_bytes_limited(file, max)?,
                    None => Some(provider.read_disk_bytes(file)?),
                };
                bytes
                    .map(|bytes| Oid::hash_object(git2::ObjectType::Blob, &bytes))
                    .transpose()
                    .map_err(std::io::Error::other)
            };
            let files = project.authoritative_files()?;
            let mut configuration = files
                .iter()
                .filter(|file| {
                    WorkspaceConfigurationInput::is_native_input(language, file.rel_path())
                })
                .cloned()
                .collect::<BTreeSet<_>>();
            let mut current_unavailable = BTreeMap::<String, UnavailableConfigurationCause>::new();
            if captures_unavailable {
                // A path with no exact key is refused by capture, so no stored
                // snapshot can certify it. Reject it rather than drop it.
                let exact_key = brokk_bifrost_core::path_utils::exact_rel_path_key;
                if configuration
                    .iter()
                    .any(|file| exact_key(file.rel_path()).is_none())
                {
                    return Ok(false);
                }
                // The same discovery capture runs, so the same paths are
                // classified unavailable rather than failing the match.
                let exact_files = files
                    .iter()
                    .filter(|file| {
                        brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path())
                            .is_some()
                    })
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let mut discovered = BTreeMap::new();
                WorkspaceConfigurationInput::include_native_metadata_paths_capturing_unavailable(
                    project,
                    &exact_files,
                    language,
                    &mut configuration,
                    &mut discovered,
                )?;
                if configuration
                    .iter()
                    .chain(discovered.keys())
                    .any(|file| exact_key(file.rel_path()).is_none())
                {
                    return Ok(false);
                }
                current_unavailable =
                    UnavailableConfigurationCause::fold_by_key(discovered, |file| {
                        exact_key(file.rel_path()).expect("validated exact key")
                    });
            } else {
                WorkspaceConfigurationInput::include_native_metadata_paths(
                    project,
                    &files,
                    language,
                    &mut configuration,
                )?;
            }
            // `rel_path`, `blob_oid`, `file_present`, `input_kind`.
            type StoredRow = (String, String, Option<bool>, String);
            let read_rows = |conn: &Connection| -> Result<Vec<StoredRow>> {
                let mut statement = conn.prepare_cached(
                    "SELECT rel_path, blob_oid, file_present, input_kind
             FROM workspace_file_versions
             WHERE workspace_id=?1 AND lang=?2 AND generation=?3
               AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
                )?;
                let rows = statement.query_map(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.lang,
                        snapshot.generation.get(),
                        snapshot.revision
                    ],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Option<bool>>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            };
            // Both relations are read at one point, and the reader is returned
            // before any project callback, which may itself need one.
            let (stored_unavailable, stored_rows) = if captures_unavailable {
                let mut conn = self.revision_read(&super::WorkspaceSnapshots::from_iter([(
                    snapshot.lang.clone(),
                    snapshot.clone(),
                )]))?;
                conn.with_read_transaction(|conn| {
                    let unavailable = read_selected_unavailable_configuration(conn, snapshot)?
                        .into_iter()
                        .map(|input| (input.rel_path, input.cause))
                        .collect::<BTreeMap<_, _>>();
                    Ok((unavailable, read_rows(conn)?))
                })?
            } else {
                let conn = self.checkout_read_conn()?;
                (BTreeMap::new(), read_rows(&conn)?)
            };
            let mut retained_configuration = BTreeMap::new();
            let mut sources = BTreeSet::new();
            for (path, oid, present, kind) in stored_rows {
                if language == crate::analyzer::Language::Python
                    && kind == "configuration"
                    && path == PYTHON_RUNTIME_SELECTION_CONFIGURATION_PATH
                {
                    continue;
                }
                let coordinate = std::path::Path::new(&path);
                let provider = if kind == "source" {
                    project
                } else {
                    metadata_project(project, coordinate)
                };
                // A view that records a retained input as unavailable disagrees
                // with the row whatever the disk underneath still holds.
                if captures_unavailable
                    && kind == "configuration"
                    && provider
                        .selected_unavailable_configuration_cause(coordinate)?
                        .is_some()
                {
                    return Ok(false);
                }
                let (file, observed) = provider.lookup_literal(coordinate);
                if present == Some(false) {
                    if observed != WorkspacePathKind::Absent {
                        return Ok(false);
                    }
                } else {
                    let Some(file) = file.filter(|_| observed == WorkspacePathKind::File) else {
                        return Ok(false);
                    };
                    let current_oid = if kind == "source" {
                        Some(project.read_source_snapshot(&file)?.oid())
                    } else {
                        // A retained file must still be readable. No absence
                        // or unavailable cause can match a present row.
                        let max =
                            support.and_then(|s| s.configuration_input_max_bytes(file.rel_path()));
                        let current = read_oid(provider, &file, max);
                        if captures_unavailable {
                            current.unwrap_or(None)
                        } else {
                            current?
                        }
                    };
                    if current_oid.is_none_or(|current| current.to_string() != oid) {
                        return Ok(false);
                    }
                }
                if kind == "configuration" {
                    retained_configuration
                        .insert(std::path::PathBuf::from(&path), present != Some(false));
                } else if kind == "source" {
                    sources.insert(std::path::PathBuf::from(path));
                }
            }
            let current_sources = project
                .analyzable_files_from(&files, language)?
                .iter()
                .map(|file| file.rel_path().to_path_buf())
                .collect::<BTreeSet<_>>();
            if sources != current_sources {
                return Ok(false);
            }
            for file in &configuration {
                if retained_configuration.get(file.rel_path()) == Some(&true) {
                    continue;
                }
                // Not retained as present: new on disk, or unavailable when
                // captured. Only a language that records unavailable inputs
                // can match such a path, and only when it is still unavailable.
                if !captures_unavailable {
                    return Ok(false);
                }
                let provider = metadata_project(project, file.rel_path());
                // A selected view that records the path unavailable states the
                // cause itself; no read can recover it.
                let cause = if let Some(cause) =
                    provider.selected_unavailable_configuration_cause(file.rel_path())?
                {
                    cause
                } else {
                    match ConfigurationInputRead::classify(support, file, |max| {
                        read_oid(provider, file, max)
                    }) {
                        ConfigurationInputRead::Present(_) => return Ok(false),
                        ConfigurationInputRead::Oversized(_) => {
                            UnavailableConfigurationCause::Oversized
                        }
                        ConfigurationInputRead::Absent => {
                            if retained_configuration.get(file.rel_path()) == Some(&false) {
                                continue;
                            }
                            return Ok(false);
                        }
                        ConfigurationInputRead::Failed(cause, _) => cause,
                    }
                };
                let key = brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path())
                    .expect("validated exact key");
                current_unavailable
                    .entry(key)
                    .and_modify(|existing| *existing = existing.merge(cause))
                    .or_insert(cause);
            }
            if current_unavailable != stored_unavailable {
                return Ok(false);
            }
            // Optional-metadata lookups fold a selected-status error into
            // `Indeterminate`; recheck any matching `Indeterminate` path so a
            // store failure or sibling-snapshot conflict cannot match a stored
            // `Indeterminate` row.
            for (path, cause) in &current_unavailable {
                if *cause == UnavailableConfigurationCause::Indeterminate {
                    let rel = std::path::Path::new(path);
                    match metadata_project(project, rel)
                        .selected_unavailable_configuration_cause(rel)?
                    {
                        None | Some(UnavailableConfigurationCause::Indeterminate) => {}
                        Some(_) => return Ok(false),
                    }
                }
            }
            Ok(true)
        })
    }
}

/// Ancestors of selected inputs, including the workspace root.
#[doc(hidden)]
pub use brokk_bifrost_store_api::workspace_inputs::metadata_ancestor_directories;

/// Digest of one revision's complete configuration partition. Inputs must be
/// ordered by relative path, the order SQL `ORDER BY rel_path` also yields.
#[doc(hidden)]
pub use brokk_bifrost_store_api::workspace_inputs::configuration_digest;

pub(super) const SELECTED_CONFIGURATION_BYTES_SQL: &str =
    "SELECT versions.file_present, retained.source_bytes
     FROM workspace_file_versions AS versions
     LEFT JOIN workspace_input_sources AS retained ON retained.content_oid = versions.blob_oid
     WHERE versions.workspace_id = ?1 AND versions.lang = ?2
       AND versions.generation = ?3 AND versions.rel_path = ?4
       AND versions.input_kind = 'configuration'
       AND versions.valid_from <= ?5
       AND (versions.valid_until IS NULL OR ?5 < versions.valid_until)";

/// The selected configuration answer's byte length, without materializing the
/// retained BLOB. A bounded reader checks this before deciding to fetch it.
pub(super) const SELECTED_CONFIGURATION_LENGTH_SQL: &str =
    "SELECT versions.file_present, length(retained.source_bytes)
     FROM workspace_file_versions AS versions
     LEFT JOIN workspace_input_sources AS retained ON retained.content_oid = versions.blob_oid
     WHERE versions.workspace_id = ?1 AND versions.lang = ?2
       AND versions.generation = ?3 AND versions.rel_path = ?4
       AND versions.input_kind = 'configuration'
       AND versions.valid_from <= ?5
       AND (versions.valid_until IS NULL OR ?5 < versions.valid_until)";

pub(super) const SELECTED_CARGO_MANIFESTS_SQL: &str =
    "SELECT versions.rel_path, versions.file_present, retained.source_bytes
     FROM workspace_file_versions AS versions
     LEFT JOIN workspace_input_sources AS retained ON retained.content_oid = versions.blob_oid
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

pub use brokk_bifrost_core::analyzer::pinned_reads::NativeConfigurationOverlayAuthority;

impl super::AnalyzerStore {
    /// The canonical OwnModule identity already published with this file version.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_module_name(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<String>> {
        let conn = self.read_conn().inspect_err(|error| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })?;
        Self::selected_module_name_with_conn(
            &super::CountedConnection {
                conn: &conn,
                failures: &self.selected_failure_counter,
            },
            snapshot,
            relative_path,
        )
    }

    /// Read a bounded set of own-module anchors. `None` for the whole result
    /// requests point reads when a chunk exceeds its resource bound.
    // Receipts are recorded only when the anchors are consumed in a file capture.
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820 reviewed freeze exception (#18248): set-shaped prefetch variant of exempt `selected_module_name`; speculative collection records nothing and consumption-time receipts match the point path (equality-tested)"
    )]
    pub fn selected_module_names_set(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_paths: &[String],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<Vec<Option<String>>>> {
        const MAX_REQUESTS: usize = 128;
        const MAX_BYTES: usize = 4 * 1024 * 1024;
        if relative_paths.len() > MAX_REQUESTS || cancellation.is_cancelled() {
            return Ok(None);
        }
        let paths = serde_json::to_string(relative_paths).expect("paths serialize");
        if paths.len() > MAX_BYTES {
            return Ok(None);
        }
        let snapshots = [(snapshot.lang.clone(), snapshot.clone())]
            .into_iter()
            .collect();
        let generations = [(snapshot.lang.clone(), snapshot.generation)]
            .into_iter()
            .collect();
        let mut conn = self.read_conn_for_workspace(&snapshots)?;
        let tx = conn.transaction()?;
        super::require_generation_map(&tx, &generations, [snapshot.lang.as_str()])?;
        let mut answers = vec![None; relative_paths.len()];
        {
            let mut stmt = tx.prepare_cached(
                "SELECT CAST(requests.key AS INTEGER), anchors.package_name
                 FROM json_each(?1) requests
                 CROSS JOIN workspace_file_versions versions
                 JOIN workspace_file_anchor_rows anchors USING(file_version_id)
                 WHERE versions.workspace_id=?2 AND versions.lang=?3
                   AND versions.generation=?4 AND versions.rel_path=requests.value
                   AND versions.input_kind='source' AND versions.valid_from<=?5
                   AND (versions.valid_until IS NULL OR ?5<versions.valid_until)
                   AND anchors.anchor_kind='own_module' AND anchors.anchor_pop=0",
            )?;
            let mut rows = stmt.query(params![
                paths,
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                snapshot.revision
            ])?;
            let mut bytes = 0usize;
            let mut row_count = 0usize;
            while let Some(row) = rows.next()? {
                row_count += 1;
                if row_count > 16_384 {
                    return Ok(None);
                }
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let ordinal: usize = row.get(0)?;
                let name: String = row.get(1)?;
                bytes = bytes.saturating_add(name.len());
                if bytes > MAX_BYTES {
                    return Ok(None);
                }
                let answer = answers
                    .get_mut(ordinal)
                    .ok_or_else(|| StoreError::corrupt("anchor request ordinal out of range"))?;
                if answer.is_none() {
                    *answer = Some(name);
                }
            }
        }
        tx.commit()?;
        Ok(Some(answers))
    }

    /// Read a selected module without checking out another store connection.
    pub fn selected_module_name_with_conn(
        conn: &super::CountedConnection<'_>,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<String>> {
        Self::selected_module_name_with_conn_uncounted(conn, snapshot, relative_path).inspect_err(
            |error| {
                if !error.is_cancelled() {
                    conn.failures.bump();
                }
            },
        )
    }

    fn selected_module_name_with_conn_uncounted(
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
    pub fn selected_rust_target_roots(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<std::collections::HashSet<String>> {
        self.selected_rust_target_roots_uncounted(snapshot)
            .inspect_err(|error| {
                if !error.is_cancelled() {
                    self.selected_failure_counter.bump();
                }
            })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_rust_target_roots_uncounted(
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
    pub fn selected_cargo_manifests(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<crate::hash::HashMap<String, Vec<u8>>> {
        self.selected_cargo_manifests_uncounted(snapshot)
            .inspect_err(|error| {
                if !error.is_cancelled() {
                    self.selected_failure_counter.bump();
                }
            })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_cargo_manifests_uncounted(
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
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<bool>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )?;
        let mut manifests = crate::hash::HashMap::default();
        for row in rows {
            let (path, present, bytes) = row?;
            if present == Some(false) {
                continue;
            }
            let bytes = bytes.ok_or_else(|| {
                StoreError::corrupt(format!("configuration bytes missing: {path}"))
            })?;
            manifests.insert(path, bytes);
        }
        Ok(manifests)
    }

    /// Configuration-class inputs only; capture and overlay proofs use the same language hook.
    pub fn rust_configuration_inputs_on_connection(
        conn: &super::CountedConnection<'_>,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<Vec<(String, String, Vec<u8>)>> {
        Self::rust_configuration_inputs_on_connection_uncounted(conn, snapshot).inspect_err(
            |error| {
                if !error.is_cancelled() {
                    conn.failures.bump();
                }
            },
        )
    }

    fn rust_configuration_inputs_on_connection_uncounted(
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
        let conn = self.read_conn().inspect_err(|error| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })?;
        Self::selected_configuration_source_with_conn(
            &super::CountedConnection {
                conn: &conn,
                failures: &self.selected_failure_counter,
            },
            snapshot,
            relative_path,
        )
    }

    /// Read retained configuration without checking out a second connection.
    pub fn selected_configuration_source_with_conn(
        conn: &super::CountedConnection<'_>,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        Self::selected_configuration_source_with_conn_uncounted(conn, snapshot, relative_path)
            .inspect_err(|error| {
                if !error.is_cancelled() {
                    conn.failures.bump();
                }
            })
    }

    fn selected_configuration_source_with_conn_uncounted(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        let row = conn
            .query_row(
                SELECTED_CONFIGURATION_BYTES_SQL,
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.get(),
                    relative_path,
                    snapshot.revision
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<bool>>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                    ))
                },
            )
            .optional()
            .map_err(StoreError::from)?;
        match row {
            None | Some((Some(false), _)) => Ok(None),
            Some((_, Some(bytes))) => Ok(Some(bytes)),
            Some((_, None)) => Err(StoreError::corrupt(format!(
                "configuration bytes missing: {relative_path}"
            ))),
        }
    }

    /// The selected configuration answer's byte length without materializing
    /// the retained BLOB. `None` when the revision has no answer at the path.
    #[doc(hidden)]
    // #12820: this bounded read uses the supplied pinned snapshot at a facade
    // boundary that has no selected inventory or recorder.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_configuration_source_length(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        let conn = self.read_conn().inspect_err(|error| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })?;
        Self::selected_configuration_source_length_with_conn(
            &super::CountedConnection {
                conn: &conn,
                failures: &self.selected_failure_counter,
            },
            snapshot,
            relative_path,
        )
    }

    /// Bounded sibling of [`Self::selected_configuration_source_with_conn`].
    pub fn selected_configuration_source_length_with_conn(
        conn: &super::CountedConnection<'_>,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        Self::selected_configuration_source_length_with_conn_uncounted(
            conn,
            snapshot,
            relative_path,
        )
        .inspect_err(|error| {
            if !error.is_cancelled() {
                conn.failures.bump();
            }
        })
    }

    fn selected_configuration_source_length_with_conn_uncounted(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        let row = conn
            .query_row(
                SELECTED_CONFIGURATION_LENGTH_SQL,
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.get(),
                    relative_path,
                    snapshot.revision
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<bool>>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                    ))
                },
            )
            .optional()
            .map_err(StoreError::from)?;
        match row {
            None | Some((Some(false), _)) => Ok(None),
            Some((_, Some(length))) => u64::try_from(length)
                .map(Some)
                .map_err(|_| StoreError::corrupt("negative configuration length")),
            Some((_, None)) => Err(StoreError::corrupt(format!(
                "configuration bytes missing: {relative_path}"
            ))),
        }
    }

    /// One selected configuration read. A language that does not track
    /// unavailable inputs runs exactly the plain read on one connection. One
    /// that does pins the revision against collection; with
    /// `check_unavailable` it also runs the unavailable probe for that path
    /// and the plain read in one pinned transaction, so the two answers
    /// describe one revision and cost one checkout.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_configuration_read<T>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        check_unavailable: Option<&str>,
        read: impl Fn(&Connection) -> Result<T>,
    ) -> Result<std::result::Result<T, UnavailableConfigurationCause>> {
        let result = (|| {
            if !tracks_unavailable_configuration(&snapshot.lang) {
                let conn = self.read_conn()?;
                return read(&conn).map(Ok);
            }
            let mut conn = self.revision_read(&super::WorkspaceSnapshots::from_iter([(
                snapshot.lang.clone(),
                snapshot.clone(),
            )]))?;
            let Some(relative_path) = check_unavailable else {
                return read(&conn).map(Ok);
            };
            conn.with_read_transaction(|conn| {
                if let Some(cause) =
                    read_selected_unavailable_configuration_for_path(conn, snapshot, relative_path)?
                {
                    return Ok(Err(cause));
                }
                read(conn).map(Ok)
            })
        })();
        result.inspect_err(|error: &StoreError| {
            if !error.is_cancelled() {
                self.selected_failure_counter.bump();
            }
        })
    }

    /// [`Self::selected_configuration_read`] without an unavailable check.
    fn selected_configuration_revision_read<T>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        read: impl Fn(&Connection) -> Result<T>,
    ) -> Result<T> {
        self.selected_configuration_read(snapshot, None, read)
            .map(|read| {
                read.unwrap_or_else(|cause| {
                    unreachable!("no unavailable check was requested: {cause:?}")
                })
            })
    }

    /// [`Self::selected_configuration_source`] that first checks, in the same
    /// pinned read, whether the selected revision holds the path as unavailable.
    #[doc(hidden)]
    pub fn selected_configuration_source_or_unavailable(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<SelectedConfigurationLookup<Vec<u8>>> {
        self.selected_configuration_read(snapshot, Some(relative_path), |conn| {
            Self::selected_configuration_source_with_conn_uncounted(conn, snapshot, relative_path)
        })
        .map(|read| match read {
            Ok(bytes) => SelectedConfigurationLookup::Selected(bytes),
            Err(cause) => SelectedConfigurationLookup::Unavailable(cause),
        })
    }

    /// [`Self::selected_configuration_source_length`] with the same unavailable check.
    #[doc(hidden)]
    pub fn selected_configuration_source_length_or_unavailable(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<SelectedConfigurationLookup<u64>> {
        self.selected_configuration_read(snapshot, Some(relative_path), |conn| {
            Self::selected_configuration_source_length_with_conn_uncounted(
                conn,
                snapshot,
                relative_path,
            )
        })
        .map(|read| match read {
            Ok(length) => SelectedConfigurationLookup::Selected(length),
            Err(cause) => SelectedConfigurationLookup::Unavailable(cause),
        })
    }

    /// The selected bytes when they fit `max_bytes`, decided on the stored
    /// length before any BLOB is fetched, with the same unavailable check.
    #[doc(hidden)]
    pub fn selected_configuration_source_bounded_or_unavailable(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<SelectedConfigurationBoundedRead> {
        let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        self.selected_configuration_read(snapshot, Some(relative_path), |conn| {
            let Some(length) = Self::selected_configuration_source_length_with_conn_uncounted(
                conn,
                snapshot,
                relative_path,
            )?
            else {
                return Ok(SelectedConfigurationBoundedRead::Selected(None));
            };
            if length > max {
                return Ok(SelectedConfigurationBoundedRead::TooLarge(length));
            }
            Self::selected_configuration_source_with_conn_uncounted(conn, snapshot, relative_path)
                .map(SelectedConfigurationBoundedRead::Selected)
        })
        .map(|read| read.unwrap_or_else(SelectedConfigurationBoundedRead::Unavailable))
    }

    /// Load a complete unavailable map or decline it for point probing.
    #[doc(hidden)]
    pub fn selected_unavailable_configuration_map(
        &self,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<Option<HashMap<String, UnavailableConfigurationCause>>> {
        if !tracks_unavailable_configuration(&snapshot.lang) {
            return Ok(Some(HashMap::default()));
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "selected unavailable configuration map cancelled",
            ));
        }
        let result = (|| {
            let snapshots =
                super::WorkspaceSnapshots::from_iter([(snapshot.lang.clone(), snapshot.clone())]);
            let conn = self
                .cancellable_general_read_conn(cancellation)?
                .ok_or_else(|| {
                    StoreError::cancelled("waiting for a selected configuration reader")
                })?;
            let _pin = self.pin_revisions_on_reader(&snapshots, &conn)?;
            super::resolution::read_resolution_statement(&conn, cancellation, |conn| {
                let mut statement = conn.prepare_cached(SELECTED_UNAVAILABLE_CONFIGURATION_SQL)?;
                let mut rows = statement.query(params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    snapshot.revision
                ])?;
                let mut map = HashMap::default();
                let mut scanned = 0usize;
                while let Some(row) = rows.next()? {
                    if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(
                        Some(cancellation),
                        scanned,
                    ) {
                        return Ok(None);
                    }
                    scanned = scanned.saturating_add(1);
                    let (
                        rusqlite::types::ValueRef::Text(path),
                        rusqlite::types::ValueRef::Text(cause),
                    ) = (row.get_ref(0)?, row.get_ref(1)?)
                    else {
                        return Ok(Some(None));
                    };
                    let (Ok(path), Ok(cause)) =
                        (std::str::from_utf8(path), std::str::from_utf8(cause))
                    else {
                        return Ok(Some(None));
                    };
                    let Ok(cause) = decode_unavailable_cause(cause) else {
                        return Ok(Some(None));
                    };
                    if map.insert(path.to_owned(), cause).is_some() {
                        return Ok(Some(None));
                    }
                }
                Ok(Some(Some(map)))
            })?
            .ok_or_else(|| {
                StoreError::cancelled("selected unavailable configuration map scan cancelled")
            })
        })();
        match result {
            Err(error) if !error.is_cancelled() => Ok(None),
            other => other,
        }
    }

    /// [`Self::selected_configuration_source`] without the unavailable check,
    /// for a caller that already holds the snapshot's unavailable map.
    #[doc(hidden)]
    pub fn selected_configuration_source_for_revision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        self.selected_configuration_revision_read(snapshot, |conn| {
            Self::selected_configuration_source_with_conn_uncounted(conn, snapshot, relative_path)
        })
    }

    /// [`Self::selected_configuration_source_length`] without the unavailable
    /// check, for a caller that already holds the snapshot's unavailable map.
    #[doc(hidden)]
    pub fn selected_configuration_source_length_for_revision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
    ) -> Result<Option<u64>> {
        self.selected_configuration_revision_read(snapshot, |conn| {
            Self::selected_configuration_source_length_with_conn_uncounted(
                conn,
                snapshot,
                relative_path,
            )
        })
    }

    /// The selected bytes when they fit `max_bytes`, decided on the stored
    /// length before any BLOB is fetched, without the unavailable check.
    #[doc(hidden)]
    pub fn selected_configuration_source_bounded_for_revision(
        &self,
        snapshot: &WorkspaceSnapshotId,
        relative_path: &str,
        max_bytes: usize,
    ) -> Result<SelectedConfigurationBoundedRead> {
        let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        self.selected_configuration_revision_read(snapshot, |conn| {
            let Some(length) = Self::selected_configuration_source_length_with_conn_uncounted(
                conn,
                snapshot,
                relative_path,
            )?
            else {
                return Ok(SelectedConfigurationBoundedRead::Selected(None));
            };
            if length > max {
                return Ok(SelectedConfigurationBoundedRead::TooLarge(length));
            }
            Self::selected_configuration_source_with_conn_uncounted(conn, snapshot, relative_path)
                .map(SelectedConfigurationBoundedRead::Selected)
        })
    }

    /// The selected revision is authoritative. Only cancellation prevents reuse here.
    #[doc(hidden)]
    pub fn native_configuration_overlay_mismatch(
        &self,
        _project: &dyn crate::analyzer::Project,
        _snapshots: &super::WorkspaceSnapshots,
        _storage_language: &str,
        _language: crate::analyzer::Language,
        cancellation: &crate::CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority> {
        Ok(if cancellation.is_cancelled() {
            NativeConfigurationOverlayAuthority::Cancelled
        } else {
            NativeConfigurationOverlayAuthority::Current
        })
    }

    /// Apply the same cancellation check on a selected operation's connection.
    #[doc(hidden)]
    pub fn native_configuration_overlay_mismatch_on_connection(
        _conn: &Connection,
        _project: &dyn crate::analyzer::Project,
        _snapshots: &super::WorkspaceSnapshots,
        _storage_language: &str,
        _language: crate::analyzer::Language,
        cancellation: &crate::CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority> {
        Ok(if cancellation.is_cancelled() {
            NativeConfigurationOverlayAuthority::Cancelled
        } else {
            NativeConfigurationOverlayAuthority::Current
        })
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

pub use brokk_bifrost_store_api::workspace_inputs::WorkspaceSourceRefusalRow;

trait RefusalRowEncoding {
    fn reason_json(&self) -> serde_json::Value;
}

impl RefusalRowEncoding for WorkspaceSourceRefusalRow {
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
            let (oid, reason): (String, String) = (
                row.get(1)?,
                crate::analyzer::store::stored_json_column(row, 2)?,
            );
            let unchanged = match incoming.get(path.as_str()) {
                Some(new) => refusal_matches(new, &oid, &reason)?,
                None => false,
            };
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
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        crate::analyzer::store::stored_json_column::<_, String>(row, 1),
                    ))
                },
            )
            .optional()?;
        let open = match open {
            Some((oid, reason)) => Some((oid, reason?)),
            None => None,
        };
        let unchanged = match (&open, refusal) {
            (None, None) => true,
            (Some((oid, reason)), Some(new)) => refusal_matches(new, oid, reason)?,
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

/// Whether capture of this storage language records unavailable configuration
/// inputs. Every read, write, copy and verification of
/// `workspace_unavailable_configuration_inputs` is gated on it, so a language
/// that does not opt in runs no SQL against the relation.
fn storage_language_to_language(lang: &str) -> Option<brokk_bifrost_core::analyzer::Language> {
    use brokk_bifrost_core::analyzer::Language;
    match lang {
        "javascript:jsx" => Some(Language::JavaScript),
        "typescript:ts" | "typescript:tsx" => Some(Language::TypeScript),
        "cpp:c" => Some(Language::Cpp),
        _ => Language::from_config_label(lang),
    }
}

pub(crate) fn tracks_unavailable_configuration(lang: &str) -> bool {
    storage_language_to_language(lang)
        .and_then(super::store_language_support)
        .is_some_and(|support| support.captures_unavailable_configuration_inputs())
}

pub(crate) fn tracks_listing_omissions(lang: &str) -> bool {
    storage_language_to_language(lang)
        .and_then(super::store_language_support)
        .and_then(|support| support.configuration_listing_selector())
        .is_some()
}

/// The open intervals, kept apart from the revision read so SQLite uses the
/// partial open-row index. Without statistics the planner picks the primary
/// key, which also visits closed intervals.
pub(super) const OPEN_LISTING_OMISSIONS_SQL: &str =
    "SELECT rel_path, reason FROM workspace_configuration_listing_omissions
     INDEXED BY idx_workspace_configuration_listing_omissions_open
     WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND valid_until IS NULL
     ORDER BY rel_path, reason";

/// None selects the open intervals inside a writer transaction.
pub(super) fn listing_omissions(
    conn: &Connection,
    id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    revision: Option<i64>,
) -> Result<Vec<(String, String)>> {
    if !tracks_listing_omissions(lang) {
        return Ok(Vec::new());
    }
    let (mut stmt, mut rows);
    match revision {
        None => {
            stmt = conn.prepare_cached(OPEN_LISTING_OMISSIONS_SQL)?;
            rows = stmt.query(params![id.as_str(), lang, generation.0])?;
        }
        Some(revision) => {
            stmt = conn.prepare_cached(
                "SELECT rel_path, reason FROM workspace_configuration_listing_omissions
                 WHERE workspace_id=?1 AND lang=?2 AND generation=?3
                   AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)
                 ORDER BY rel_path, reason",
            )?;
            rows = stmt.query(params![id.as_str(), lang, generation.0, revision])?;
        }
    }
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let reason: String = row.get(1)?;
        if !brokk_bifrost_resolution::workspace_inputs::listing_omission_reason_is_known(&reason) {
            return Err(StoreError::corrupt(format!(
                "unknown listing omission reason {reason:?}"
            )));
        }
        result.push((row.get(0)?, reason));
    }
    Ok(result)
}

/// Unavailable-configuration rows one publication closes and opens, applied
/// at the revision that also carries its file-version changes.
#[derive(Default)]
pub(super) struct WorkspaceUnavailableConfigurationChanges<'a> {
    closed_omissions: Vec<(String, String)>,
    opened_omissions: Vec<&'a (String, String)>,
    closed_paths: Vec<String>,
    opened: Vec<&'a UnavailableConfigurationInput>,
}

impl<'a> WorkspaceUnavailableConfigurationChanges<'a> {
    fn is_empty(&self) -> bool {
        self.closed_paths.is_empty()
            && self.opened.is_empty()
            && self.closed_omissions.is_empty()
            && self.opened_omissions.is_empty()
    }

    /// Replace every open unavailable row of one storage language with
    /// `rows`: a withdrawn path or a changed cause closes, a new one opens.
    /// A language that does not opt in captures nothing and reads nothing.
    pub(super) fn replacing(
        tx: &Transaction<'_>,
        workspace_id: &WorkspaceId,
        lang: &str,
        generation: GenerationId,
        rows: &'a [UnavailableConfigurationInput],
        omissions: Option<&'a [(String, String)]>,
    ) -> Result<Self> {
        let mut changes = Self::default();
        if let Some(incoming) = omissions {
            assert!(incoming.windows(2).all(|pair| pair[0] < pair[1]));
            let open = listing_omissions(tx, workspace_id, lang, generation, None)?;
            changes.opened_omissions.extend(
                incoming
                    .iter()
                    .filter(|row| open.binary_search(row).is_err()),
            );
            changes.closed_omissions.extend(
                open.into_iter()
                    .filter(|row| incoming.binary_search(row).is_err()),
            );
        }
        if !tracks_unavailable_configuration(lang) {
            assert!(
                rows.is_empty(),
                "{lang} does not capture unavailable configuration inputs: {rows:?}"
            );
            return Ok(changes);
        }
        let mut incoming = HashMap::default();
        for row in rows {
            assert!(
                incoming.insert(row.rel_path.as_str(), row).is_none(),
                "unique unavailable configuration paths"
            );
        }

        let mut statement = tx.prepare_cached(OPEN_UNAVAILABLE_CONFIGURATION_SQL)?;
        let mut open = statement.query(params![workspace_id.as_str(), lang, generation.0])?;
        while let Some(row) = open.next()? {
            let path: String = row.get(0)?;
            let cause = decode_unavailable_cause(&row.get::<_, String>(1)?)?;
            match incoming.get(path.as_str()) {
                Some(new) if new.cause == cause => {
                    incoming.remove(path.as_str());
                }
                _ => changes.closed_paths.push(path),
            }
        }
        changes.opened.extend(incoming.into_values());
        Ok(changes)
    }
}

pub(crate) fn decode_unavailable_cause(text: &str) -> Result<UnavailableConfigurationCause> {
    UnavailableConfigurationCause::parse(text).ok_or_else(|| {
        StoreError::corrupt(format!("unknown unavailable configuration cause {text:?}"))
    })
}

/// The open rows of one storage language, in path order. The caller has
/// already checked that the language opts in.
pub(crate) fn read_open_unavailable_configuration(
    tx: &Transaction<'_>,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
) -> Result<Vec<UnavailableConfigurationInput>> {
    let mut statement = tx.prepare_cached(OPEN_UNAVAILABLE_CONFIGURATION_SQL)?;
    let mut rows = statement.query(params![workspace_id.as_str(), lang, generation.0])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(UnavailableConfigurationInput {
            rel_path: row.get(0)?,
            cause: decode_unavailable_cause(&row.get::<_, String>(1)?)?,
        });
    }
    result.sort();
    Ok(result)
}

pub(super) fn visit_selected_unavailable_configuration(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    mut visit: impl FnMut(String, UnavailableConfigurationCause),
) -> Result<()> {
    let mut statement = conn.prepare_cached(SELECTED_UNAVAILABLE_CONFIGURATION_SQL)?;
    let mut rows = statement.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.0,
        snapshot.revision
    ])?;
    while let Some(row) = rows.next()? {
        let path = row.get(0)?;
        let cause = decode_unavailable_cause(&row.get::<_, String>(1)?)?;
        visit(path, cause);
    }
    Ok(())
}

/// Read the unavailable configuration inputs selected at one snapshot, in
/// path order. A storage language that does not opt in holds none; callers
/// that serve every language check [`tracks_unavailable_configuration`] first.
pub(crate) fn read_selected_unavailable_configuration(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Vec<UnavailableConfigurationInput>> {
    let mut statement = conn.prepare_cached(SELECTED_UNAVAILABLE_CONFIGURATION_SQL)?;
    let mut rows = statement.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.lang,
        snapshot.generation.0,
        snapshot.revision
    ])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(UnavailableConfigurationInput {
            rel_path: row.get(0)?,
            cause: decode_unavailable_cause(&row.get::<_, String>(1)?)?,
        });
    }
    Ok(result)
}

/// The cause `rel_path` is unavailable with at one snapshot, by a point seek.
/// Callers that serve every language check [`tracks_unavailable_configuration`]
/// first.
pub(crate) fn read_selected_unavailable_configuration_for_path(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    rel_path: &str,
) -> Result<Option<UnavailableConfigurationCause>> {
    let mut statement = conn.prepare_cached(SELECTED_UNAVAILABLE_CONFIGURATION_FOR_PATH_SQL)?;
    let cause = statement
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                rel_path,
                snapshot.revision
            ],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    cause
        .map(|cause| decode_unavailable_cause(&cause))
        .transpose()
}

/// Admission is a function of the bytes and the process's admission policy,
/// which not every language folds into its epoch, so the reason is compared
/// as well as the blob.
fn refusal_matches(new: &WorkspaceSourceRefusalRow, oid: &str, reason: &str) -> Result<bool> {
    let reason = decode_refusal_reason(reason)?;
    Ok(oid == new.blob_oid.to_string() && reason == new.reason_json())
}

pub(super) fn decode_refusal_reason(reason: &str) -> Result<serde_json::Value> {
    let value: serde_json::Value =
        serde_json::from_str(reason).map_err(|error| StoreError::corrupt(error.to_string()))?;
    let number = |key| {
        value
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .is_some()
    };
    let valid = match value.get("code").and_then(serde_json::Value::as_str) {
        Some("binary" | "proof_rejected") => true,
        Some("structural_line") => number("limit") && number("observed"),
        Some("budget") => {
            number("limit")
                && number("observed")
                && matches!(
                    value.get("dimension").and_then(serde_json::Value::as_str),
                    Some("source_bytes" | "excluded_nodes")
                )
        }
        _ => false,
    };
    if !valid {
        return Err(StoreError::corrupt(format!(
            "invalid source refusal reason: {value}"
        )));
    }
    Ok(value)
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
    unavailable: &WorkspaceUnavailableConfigurationChanges<'_>,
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
        unavailable,
        acquired,
    )
}

pub(super) fn workspace_projection_incarnation_on(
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
    /// The `(rel_path, blob, reason JSON)` refusals recorded at each selected
    /// snapshot, in the order of `storage_languages` and then by path.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn persisted_source_admission_refusal_rows(
        &self,
        snapshots: &super::WorkspaceSnapshots,
        storage_languages: &[String],
    ) -> Result<Vec<(String, Oid, String)>> {
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(SOURCE_ADMISSION_REFUSALS_SQL)?;
        let mut refusals = Vec::new();
        for lang in storage_languages {
            let Some(snapshot) = snapshots.get(lang) else {
                continue;
            };
            let rows = statement.query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    lang,
                    snapshot.generation.get(),
                    snapshot.revision
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        crate::analyzer::store::stored_json_column::<_, String>(row, 2),
                    ))
                },
            )?;
            for row in rows {
                let (path, blob, reason) = row?;
                let reason = reason?;
                let blob = blob.parse::<Oid>().map_err(|error| {
                    StoreError::corrupt(format!(
                        "invalid persisted source-admission refusal blob OID {blob:?}: {error}"
                    ))
                })?;
                decode_refusal_reason(&reason)?;
                refusals.push((path, blob, reason));
            }
        }
        Ok(refusals)
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820 reviewed freeze exception (#21537): point-lookup variant of exempt `persisted_source_admission_refusal_rows`; records the same receipts as the set path (equality-tested)"
    )]
    pub fn persisted_source_admission_refusal_for_path(
        &self,
        snapshots: &super::WorkspaceSnapshots,
        lang: &str,
        rel_path: &str,
    ) -> Result<Option<(Oid, String)>> {
        let Some(snapshot) = snapshots.get(lang) else {
            return Ok(None);
        };
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(SOURCE_ADMISSION_REFUSAL_FOR_PATH_SQL)?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                lang,
                snapshot.generation.get(),
                rel_path,
                snapshot.revision
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    crate::analyzer::store::stored_json_column::<_, String>(row, 1),
                ))
            },
        )?;
        let mut found = None;
        for row in rows {
            let (blob, reason) = row?;
            let reason = reason?;
            let blob = blob.parse::<Oid>().map_err(|error| {
                StoreError::corrupt(format!(
                    "invalid persisted source-admission refusal blob OID {blob:?}: {error}"
                ))
            })?;
            decode_refusal_reason(&reason)?;
            if found.replace((blob, reason)).is_some() {
                return Err(StoreError::corrupt(
                    "duplicate active source-admission refusal row",
                ));
            }
        }
        Ok(found)
    }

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
    super::candidate_isolation::require_unfrozen(workspace_id)?;
    let revision = super::candidate_isolation::allocate_revision_and_record_pending(
        tx,
        workspace_id,
        lang,
        generation,
        head,
    )?;
    let insert_revision = || {
        tx.prepare_cached(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
         VALUES(?1, ?2, ?3, ?4)",
        )?
        .execute(params![workspace_id.as_str(), lang, generation.0, revision])
    };
    #[cfg(any(test, feature = "test-support"))]
    super::test_support::with_workspace_revision_prepare_audit_scope(insert_revision)?;
    #[cfg(not(any(test, feature = "test-support")))]
    insert_revision()?;
    let insert_head = || {
        tx.prepare_cached(
            "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
         VALUES(?1, ?2, ?3, ?4)
         ON CONFLICT(workspace_id, lang, generation)
         DO UPDATE SET revision = excluded.revision",
        )?
        .execute(params![workspace_id.as_str(), lang, generation.0, revision])
    };
    #[cfg(any(test, feature = "test-support"))]
    super::test_support::with_workspace_revision_prepare_audit_scope(insert_head)?;
    #[cfg(not(any(test, feature = "test-support")))]
    insert_head()?;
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
    unavailable: &WorkspaceUnavailableConfigurationChanges<'_>,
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
                && unavailable.is_empty()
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
            // The new revision exceeds every live revision. Placement
            // publications reference those revisions, so none can exist at
            // or after this newly allocated revision.
            super::versioned_relation::close_open_intervals_in_tx(
                tx,
                "workspace_file_versions",
                "file_version_id",
                closed_ids,
                revision,
            )?;
            {
                let mut insert_files = || -> Result<()> {
                    // File after blob: the candidate bit is set from the blob's
                    // stored words inside this statement. Only a JVM language
                    // carries it, so every other language inserts as before
                    // (#21856).
                    let (candidate_column, candidate_value) =
                        if super::recovered_words::stores_recovered_words(lang) {
                            (
                                ", recovered_words_candidate",
                                format!(
                                    ", {}",
                                    super::recovered_words::candidate_for_inserted_file_sql(
                                        6, 2, 3, 4, 10
                                    )
                                ),
                            )
                        } else {
                            ("", String::new())
                        };
                    let mut insert = tx.prepare_cached(&format!(
                        "INSERT INTO workspace_file_versions(
                   workspace_id, lang, generation, input_kind, rel_path, blob_oid,
                   projection_digest, valid_from, file_present, decision_digest, assignment_digest
                   {candidate_column}
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11{candidate_value})"
                    ))?;
                    for (kind, row) in replacements {
                        if row.csharp_decision.is_some() {
                            assert!(
                                lang == "csharp" && *kind == WorkspaceInputKind::Source,
                                "only C# source file versions carry decisions"
                            );
                        }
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
                            row.csharp_decision
                                .as_ref()
                                .map(|d| d.decision_digest.as_slice()),
                            row.csharp_decision
                                .as_ref()
                                .map(|d| d.assignment_digest.as_slice()),
                        ])?;
                        let file_version_id = tx.last_insert_rowid();
                        inserted.insert((*kind, row.relative_path.to_owned()), file_version_id);
                    }
                    Ok(())
                };
                #[cfg(any(test, feature = "test-support"))]
                super::test_support::with_workspace_file_version_prepare_audit_scope(
                    &mut insert_files,
                )?;
                #[cfg(not(any(test, feature = "test-support")))]
                insert_files()?;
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
            for (path, reason) in &unavailable.closed_omissions {
                assert_eq!(
                    tx.execute(
                        "UPDATE workspace_configuration_listing_omissions SET valid_until=?6
                         WHERE workspace_id=?1 AND lang=?2 AND generation=?3
                           AND rel_path=?4 AND reason=?5 AND valid_until IS NULL",
                        params![
                            workspace_id.as_str(),
                            lang,
                            generation.0,
                            path,
                            reason,
                            revision
                        ],
                    )?,
                    1
                );
            }
            for (path, reason) in &unavailable.opened_omissions {
                tx.execute(
                    "INSERT INTO workspace_configuration_listing_omissions
                     (workspace_id,lang,generation,rel_path,reason,valid_from)
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    params![
                        workspace_id.as_str(),
                        lang,
                        generation.0,
                        path,
                        reason,
                        revision
                    ],
                )?;
            }
            if !unavailable.closed_paths.is_empty() || !unavailable.opened.is_empty() {
                assert!(
                    tracks_unavailable_configuration(lang),
                    "{lang} does not capture unavailable configuration inputs"
                );
                let mut close = tx.prepare_cached(
                    "UPDATE workspace_unavailable_configuration_inputs SET valid_until = ?5
                     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
                       AND rel_path = ?4 AND valid_until IS NULL",
                )?;
                for path in &unavailable.closed_paths {
                    assert_eq!(
                        close.execute(params![
                            workspace_id.as_str(),
                            lang,
                            generation.0,
                            path,
                            revision
                        ])?,
                        1,
                        "one open unavailable configuration row for {path}"
                    );
                }
                let mut insert = tx.prepare_cached(
                    "INSERT INTO workspace_unavailable_configuration_inputs(
                       workspace_id, lang, generation, rel_path, cause, valid_from
                     ) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for row in &unavailable.opened {
                    insert.execute(params![
                        workspace_id.as_str(),
                        lang,
                        generation.0,
                        row.rel_path,
                        row.cause.as_str(),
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
    let candidate_owner = super::candidate_isolation::candidate_fence_on_writer(tx, workspace_id);
    if lang == "rust"
        && head.is_some()
        && candidate_owner.is_none()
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
    if lang == super::csharp_compilation::STORAGE_LANGUAGE {
        let changed = closed_ids
            .iter()
            .copied()
            .chain(inserted.values().copied())
            .collect::<Vec<_>>();
        if let Some(owner) = candidate_owner {
            let selected = snapshot.clone();
            let budget = budget.clone();
            super::candidate_isolation::stage_final_publication(owner, move |tx| {
                super::csharp_compilation::publish(tx, &selected)?;
                super::csharp_compilation::extent::publish(tx, &selected, head, &changed, &budget)
            });
        } else {
            super::csharp_compilation::publish(tx, &snapshot)?;
            super::csharp_compilation::extent::publish(tx, &snapshot, head, &changed, budget)?;
        }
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

/// Computed digests a retain may invalidate: only blobs not yet retained can be
/// inserted, so already-retained blobs never materialize revision history.
fn collect_computed_rust_manifest_set_digests_for_blobs(
    tx: &Transaction<'_>,
    blobs: &[(&str, &[u8])],
    affected: &mut HashSet<(String, i64, i64)>,
) -> Result<()> {
    let placeholders = vec!["?"; blobs.len()].join(", ");
    let sql = format!(
        "SELECT DISTINCT d.workspace_id, d.generation, d.revision
         FROM rust_workspace_manifest_versions AS mv
         JOIN rust_snapshot_manifest_set_digests AS d
           ON d.workspace_id = mv.workspace_id AND d.lang = 'rust'
          AND d.generation = mv.generation AND d.revision >= mv.valid_from
          AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
         WHERE mv.blob_oid IN ({placeholders})
           AND COALESCE(mv.file_present, 1) = 1 AND d.state = 'computed'
           AND NOT EXISTS(SELECT 1 FROM workspace_input_sources AS s WHERE s.content_oid = mv.blob_oid)"
    );
    let mut stmt = tx.prepare_cached(&sql)?;
    let mut rows = stmt.query(params_from_iter(blobs.iter().map(|(oid, _)| oid)))?;
    while let Some(row) = rows.next()? {
        affected.insert((row.get(0)?, row.get(1)?, row.get(2)?));
    }
    Ok(())
}

fn recompute_rust_manifest_set_digests(
    tx: &Transaction<'_>,
    affected: &[(String, i64, i64)],
) -> Result<()> {
    if affected.is_empty() {
        return Ok(());
    }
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
    Ok(!conn.query_row("SELECT EXISTS(SELECT 1 FROM workspace_file_versions AS files WHERE files.workspace_id=?1 AND files.lang=?2 AND files.generation=?3 AND files.input_kind='source' AND files.valid_from<=?4 AND (files.valid_until IS NULL OR ?4<files.valid_until) AND files.decision_digest IS NULL)",
        params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.get(), snapshot.revision], |row|row.get::<_,bool>(0))?)
}

/// Acquisition is part of selection identity, including external-only edits.
#[doc(hidden)]
pub use brokk_bifrost_store_api::workspace_inputs::{
    bind_acquired_configuration_digest, bind_unavailable_configuration_digest,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::csharp_compilation::FileVersionDecision;
    use crate::analyzer::store::{AnalyzerStore, WorkspaceFileRow};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#21537: unrelated corrupt refusal rows must not prevent exact selected path reads")]
    fn selected_source_refusal_point_lookup_is_isolated_and_equivalent() {
        use super::super::planner_statistics::pinned_plans::{explain_pin, pinned};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let snapshot = |revision| WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision,
        };
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            for (path, oid, from, until) in [
                (
                    "src/old.rs",
                    "1111111111111111111111111111111111111111",
                    1,
                    Some(2),
                ),
                (
                    "src/f1.rs",
                    "2222222222222222222222222222222222222222",
                    2,
                    None,
                ),
                (
                    "src/other.rs",
                    "3333333333333333333333333333333333333333",
                    2,
                    None,
                ),
            ] {
                conn.execute("INSERT INTO workspace_source_refusals(workspace_id,lang,generation,rel_path,blob_oid,reason,valid_from,valid_until) VALUES(?1,'rust',1,?2,?3,jsonb('{\"code\":\"binary\"}'),?4,?5)", params![workspace.as_str(),path,oid,from,until]).unwrap();
            }
            let query = pinned("selected_source_admission_refusal_for_path");
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                let plan = explain_pin(&conn, &query);
                assert!(
                    plan.iter().any(|step| step.starts_with("SEARCH")
                        && step.contains("workspace_source_refusals")
                        && step
                            .contains("workspace_id=? AND lang=? AND generation=? AND rel_path=?")),
                    "{state:?}: {plan:?}"
                );
                assert!(
                    plan.iter()
                        .all(|step| !step.starts_with("SCAN") && !step.contains("AUTOMATIC")),
                    "{state:?}: {plan:?}"
                );
            }
        }
        let selected = |revision| {
            super::super::WorkspaceSnapshots::from_iter([("rust".to_string(), snapshot(revision))])
        };
        let point = |selection: &super::super::WorkspaceSnapshots, path| {
            store.persisted_source_admission_refusal_for_path(selection, "rust", path)
        };
        let set = |selection: &super::super::WorkspaceSnapshots, path: &str| {
            store
                .persisted_source_admission_refusal_rows(selection, &["rust".to_string()])
                .map(|rows| {
                    rows.into_iter()
                        .find(|(p, _, _)| p == path)
                        .map(|(_, oid, reason)| (oid, reason))
                })
        };
        for (revision, path) in [
            (1, "src/old.rs"),
            (2, "src/old.rs"),
            (1, "src/f1.rs"),
            (2, "src/f1.rs"),
            (2, "missing.rs"),
        ] {
            assert_eq!(
                point(&selected(revision), path).unwrap(),
                set(&selected(revision), path).unwrap()
            );
        }
        let detached = super::super::WorkspaceSnapshots::default();
        assert_eq!(point(&detached, "src/f1.rs").unwrap(), None);
        assert_eq!(set(&detached, "src/f1.rs").unwrap(), None);
        {
            let conn = store.conn.lock().unwrap();
            conn.execute("UPDATE workspace_source_refusals SET reason=jsonb('{\"code\":\"invalid\"}') WHERE rel_path='src/other.rs'", []).unwrap();
        }
        assert!(point(&selected(2), "src/f1.rs").unwrap().is_some());
        assert!(set(&selected(2), "src/f1.rs").unwrap_err().is_corrupt());
        assert!(
            point(&selected(2), "src/other.rs")
                .unwrap_err()
                .is_corrupt()
        );
        assert!(set(&selected(2), "src/other.rs").unwrap_err().is_corrupt());
    }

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
            fn any_omitted_configuration_file(
                &self,
                keep: &dyn Fn(
                    &str,
                    brokk_bifrost_core::analyzer::project::BoundedConfigurationEntry,
                ) -> bool,
                _: &dyn Fn(&str) -> bool,
                _: &brokk_bifrost_core::CancellationToken,
            ) -> std::result::Result<
                bool,
                brokk_bifrost_core::analyzer::project::ConfigurationListingError,
            > {
                Ok(keep("fixed", brokk_bifrost_core::analyzer::project::BoundedConfigurationEntry::UnmaterializedFile))
            }
            fn any_omitted_named_entry(
                &self,
                _: &[&str],
                _: &[&str],
                _: &brokk_bifrost_core::CancellationToken,
            ) -> std::result::Result<
                bool,
                brokk_bifrost_core::analyzer::project::ConfigurationListingError,
            > {
                Err(ListingUnknown {
                    reason: "test resolver has no named-entry census".into(),
                }
                .into())
            }
            fn dirs_with_omitted_direct_files(
                &self,
                _: &[&str],
                _: &dyn Fn(&str) -> bool,
                _: &brokk_bifrost_core::CancellationToken,
            ) -> std::result::Result<
                Vec<String>,
                brokk_bifrost_core::analyzer::project::ConfigurationListingError,
            > {
                Err(ListingUnknown {
                    reason: "test resolver has no direct-entry census".into(),
                }
                .into())
            }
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
                 FROM workspace_file_versions AS versions
                 WHERE versions.decision_digest IS NOT NULL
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
                    let key = params![selected.workspace_id.as_str(), selected.lang, selected.generation.0, selected.revision];
                    let certificate = || conn.query_row("SELECT EXISTS(SELECT 1 FROM workspace_selected_set_completeness WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4)", key, |row| row.get::<_, bool>(0)).unwrap();
                    assert!(certificate());
                    let target = "file_version_id=(SELECT file_version_id FROM workspace_file_versions WHERE workspace_id=?1 AND lang='csharp' AND generation=0 AND valid_until IS NULL LIMIT 1)";
                    conn.execute(&format!("UPDATE workspace_file_versions SET decision_digest=zeroblob(32), assignment_digest=zeroblob(32) WHERE {target}"), [selected.workspace_id.as_str()]).unwrap();
                    assert!(!certificate(), "digest change must invalidate the certificate");
                    conn.execute("INSERT INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,?4)", key).unwrap();
                    conn.execute(&format!("UPDATE workspace_file_versions SET decision_digest=NULL, assignment_digest=NULL WHERE {target}"), [selected.workspace_id.as_str()]).unwrap();
                    assert!(!certificate(), "digest retraction must invalidate the certificate");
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

        let s1_epoch = store.execute_selection_publication({
            let s1 = snap1.clone();
            move |conn| selection_epoch(conn, &s1)
        });
        assert_eq!(s1_epoch, 2); // Source and configuration inserts.

        // Publish a .rs-only edit with an O(1) manifest-set copy.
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
                assert_eq!(selection_epoch(conn, &s1), s1_epoch);
                // One close and one replacement insert; the manifest copy adds zero.
                assert_eq!(selection_epoch(conn, &s2), 2);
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
            let s1 = snap1.clone();
            let s2 = snap2.clone();
            let s3 = snap3.clone();
            move |conn| {
                assert_eq!(
                    read_rust_snapshot_manifest_set_digest(conn, &s2).unwrap(),
                    read_rust_snapshot_manifest_set_digest(conn, &s3).unwrap()
                );
                assert_eq!(selection_epoch(conn, &s1), s1_epoch);
                assert_eq!(selection_epoch(conn, &s2), 2);
                assert_eq!(selection_epoch(conn, &s3), 0);
            }
        });
    }

    #[test]
    fn batched_configuration_retention_uses_constant_statements() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{Arc, Mutex};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            let mut _rust_guards = Vec::new();
            let tx = conn.unchecked_transaction().unwrap();
            let inputs: Vec<_> = (0..250)
                .map(|i| cfg_input(&format!("{i}.toml"), format!("content-{i}").as_bytes()))
                .collect();
            let seen = Arc::new(Mutex::new(Vec::<String>::new()));
            let captured = Arc::clone(&seen);
            let _listener = attach_listener(
                &tx,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                        captured.lock().unwrap().push(sql.to_owned());
                    }
                }),
            );
            _rust_guards.push(retain_configuration_inputs(&tx, &[]).unwrap());
            assert!(seen.lock().unwrap().is_empty());
            _rust_guards.push(
                retain_configuration_inputs(&tx, &inputs.iter().collect::<Vec<_>>()).unwrap(),
            );
            let statements = std::mem::take(&mut *seen.lock().unwrap());
            let direct: Vec<_> = statements.iter().filter(|s| !s.starts_with("--")).collect();
            // Fixed-arity batches, not one statement per input: 4 lookups of at
            // most 64 OIDs, then 64/8/1-row insert and verify statements.
            assert!(direct.len() <= inputs.len() / 8, "{direct:?}");
            assert_eq!(
                direct
                    .iter()
                    .filter(|s| s.contains("rust_workspace_manifest_versions"))
                    .count(),
                inputs.len().div_ceil(64),
                "batched Rust digest lookups, not one per blob: {direct:?}"
            );
            drop(_listener);
            tx.rollback().unwrap();
        });
    }

    #[test]
    fn batched_configuration_retention_bounds_statement_payload() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{Arc, Mutex};

        const MIB: usize = 1 << 20;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            let mut _rust_guards = Vec::new();
            let tx = conn.unchecked_transaction().unwrap();
            // 3 MiB + 3 MiB exceed the 4 MiB budget; the 5 MiB input exceeds it
            // alone; the two small inputs share one chunk.
            let inputs: Vec<_> = [
                (3 * MIB, b'a'),
                (3 * MIB, b'b'),
                (5 * MIB, b'c'),
                (1, b'd'),
                (1, b'e'),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (len, byte))| cfg_input(&format!("{i}.toml"), &vec![byte; len]))
            .collect();
            let seen = Arc::new(Mutex::new(Vec::<String>::new()));
            let captured = Arc::clone(&seen);
            let listener = attach_listener(
                &tx,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                        captured.lock().unwrap().push(sql.to_owned());
                    }
                }),
            );
            _rust_guards.push(
                retain_configuration_inputs(&tx, &inputs.iter().collect::<Vec<_>>()).unwrap(),
            );
            drop(listener);
            let statements = std::mem::take(&mut *seen.lock().unwrap());
            let count = |prefix: &str| statements.iter().filter(|s| s.starts_with(prefix)).count();
            // [3 MiB] [3 MiB] [5 MiB] alone, then the two small rows as 1-row statements.
            assert_eq!(
                count("INSERT OR IGNORE INTO workspace_input_sources"),
                5,
                "{statements:?}"
            );
            assert_eq!(count("WITH requested"), 5, "{statements:?}");
            let stored: i64 = tx
                .query_row("SELECT count(*) FROM workspace_input_sources", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(stored, 5);
            tx.rollback().unwrap();
        });
    }

    #[test]
    fn batched_configuration_retention_edges() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.execute_selection_publication(|conn| {
            let mut _rust_guards = Vec::new();
            let tx = conn.unchecked_transaction().unwrap();
            _rust_guards.push(retain_configuration_inputs(&tx, &[]).unwrap());
            let inputs: Vec<_> = (0..405)
                .map(|i| cfg_input(&format!("{i}.toml"), format!("content-{i}").as_bytes()))
                .collect();
            let mut refs: Vec<_> = inputs.iter().collect();
            refs.push(&inputs[0]);
            _rust_guards.push(retain_configuration_inputs(&tx, &refs).unwrap());
            _rust_guards.push(retain_configuration_inputs(&tx, &refs).unwrap());
            let count: i64 = tx
                .query_row("SELECT count(*) FROM workspace_input_sources", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(count, 405);
            let mut bad = cfg_input("bad.toml", b"content-0");
            bad.source_bytes = b"conflict".to_vec().into_boxed_slice();
            let err = retain_configuration_inputs(&tx, &[&inputs[0], &bad])
                .err()
                .unwrap();
            assert!(err.to_string().contains("bad.toml"));
            tx.rollback().unwrap();
        });
    }

    #[test]
    fn batched_rust_manifest_retention_matches_individual() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws_id("batch-retain");
        let a = cfg_input("Cargo.toml", b"first manifest");
        let b = cfg_input("sub/Cargo.toml", b"second manifest");
        let rows = [
            WorkspaceFileRow {
                rel_path: a.relative_path.clone(),
                blob_oid: a.content_oid(),
                decision: None,
            },
            WorkspaceFileRow {
                rel_path: b.relative_path.clone(),
                blob_oid: b.content_oid(),
                decision: None,
            },
        ];
        // Both manifests absent: each retain fires the invalidating insert
        // trigger on the same computed digest.
        let snap = sync_rust(&store, &workspace, &rows, &[]);
        store.execute_selection_publication(move |conn| {
            let mut _rust_guards = Vec::new();
            let tx = conn.unchecked_transaction().unwrap();
            assert!(matches!(
                read_rust_snapshot_manifest_set_digest(&tx, &snap).unwrap(),
                RetainedManifestSet::Recorded(_)
            ));
            tx.execute_batch("SAVEPOINT compare").unwrap();
            _rust_guards.push(a.retain(&tx).unwrap());
            _rust_guards.push(b.retain(&tx).unwrap());
            let individual = read_rust_snapshot_manifest_set_digest(&tx, &snap).unwrap();
            tx.execute_batch("ROLLBACK TO compare; RELEASE compare")
                .unwrap();
            _rust_guards.push(retain_configuration_inputs(&tx, &[&a, &b]).unwrap());
            let batched = read_rust_snapshot_manifest_set_digest(&tx, &snap).unwrap();
            assert_eq!(individual, batched);
            assert_eq!(
                batched,
                RetainedManifestSet::Recorded(legacy_manifest_set_digest(&tx, &snap))
            );
            tx.rollback().unwrap();
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: retaining a sibling's manifest must invalidate only affected Rust workspace epochs"
    )]
    fn cross_workspace_manifest_retention_advances_only_affected_rust_epoch() {
        for retaining_language in ["rust", "python"] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let a = ws_id("retained-manifest-a");
            let b = ws_id("retained-manifest-b");
            let c = ws_id("retained-manifest-c");
            let bytes = b"[package]\nname='retained-a'\n";
            let row = |contents: &[u8]| WorkspaceFileRow {
                rel_path: "Cargo.toml".into(),
                blob_oid: blob(contents),
                decision: None,
            };
            let snapshot_a = sync_rust(&store, &a, &[row(bytes)], &[]);
            let _snapshot_c =
                sync_rust(&store, &c, &[row(b"[package]\nname='unrelated-c'\n")], &[]);
            let before_digest = store.execute_selection_publication({
                let snapshot = snapshot_a.clone();
                move |conn| read_rust_snapshot_manifest_set_digest(conn, &snapshot).unwrap()
            });
            assert!(matches!(before_digest, RetainedManifestSet::Recorded(_)));
            let a_before = store.rust_resolution_write_epoch_for_workspace(&a).unwrap();
            let c_before = store.rust_resolution_write_epoch_for_workspace(&c).unwrap();
            let input = cfg_input("retained.toml", bytes);
            store
                .sync_workspace_inputs_for_workspace(
                    &b,
                    retaining_language,
                    GenerationId::BOOTSTRAP,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    std::slice::from_ref(&input),
                    &[],
                    &[],
                )
                .unwrap();
            let after_digest = store.execute_selection_publication({
                let snapshot = snapshot_a.clone();
                move |conn| read_rust_snapshot_manifest_set_digest(conn, &snapshot).unwrap()
            });
            assert_ne!(before_digest, after_digest, "{retaining_language}");
            let a_after = store.rust_resolution_write_epoch_for_workspace(&a).unwrap();
            assert!(
                a_after > a_before,
                "{retaining_language}: {a_before} -> {a_after}"
            );
            assert_eq!(
                store.rust_resolution_write_epoch_for_workspace(&c),
                Some(c_before),
                "{retaining_language}"
            );
            store
                .sync_workspace_inputs_for_workspace(
                    &b,
                    "python",
                    GenerationId::BOOTSTRAP,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[input],
                    &[],
                    &[],
                )
                .unwrap();
            assert_eq!(
                store.rust_resolution_write_epoch_for_workspace(&a),
                Some(a_after),
                "repeat: {retaining_language}"
            );
            assert_eq!(
                store.rust_resolution_write_epoch_for_workspace(&c),
                Some(c_before),
                "repeat: {retaining_language}"
            );
        }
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
            let mut _rust_guards = Vec::new();
            let tx = conn.unchecked_transaction().unwrap();
            _rust_guards.push(cfg_input("Cargo.toml", manifest_bytes).retain(&tx).unwrap());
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
        let before_epoch = store.execute_selection_publication({
            let s = snap.clone();
            move |conn| selection_epoch(conn, &s)
        });
        assert_eq!(before_epoch, 1);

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
                assert_eq!(selection_epoch(conn, &s), before_epoch);
            }
        });

        // 1b. So is the name tools' candidate bit (#21856): marking a version is
        // not a change of what it selects, whichever writer sets it.
        store.execute_selection_publication({
            let s = snap.clone();
            move |conn| {
                conn.execute(
                    "UPDATE workspace_file_versions
                     SET recovered_words_candidate = 1
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
                    params![s.workspace_id.as_str(), s.generation.get()],
                )
                .unwrap();
                assert!(matches!(
                    read_rust_snapshot_manifest_set_digest(conn, &s).unwrap(),
                    RetainedManifestSet::Recorded(_)
                ));
                assert_eq!(selection_epoch(conn, &s), before_epoch);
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
                assert!(selection_epoch(conn, &s) > before_epoch);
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
                let mut _rust_guards = Vec::new();
                let tx = conn.unchecked_transaction().unwrap();
                _rust_guards.push(
                    retain_configuration_inputs(
                        &tx,
                        &[
                            &cfg_input("Cargo.toml", manifest_bytes),
                            &cfg_input("other.toml", b"new"),
                        ],
                    )
                    .unwrap(),
                );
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

    pub(in crate::analyzer::store) fn arm_publication_hook(
        boundary: PublicationBoundary,
        hook: impl FnOnce() + 'static,
    ) {
        BEFORE_PUBLICATION.with(|slot| {
            assert!(
                slot.borrow_mut()
                    .replace((boundary, Box::new(hook)))
                    .is_none()
            )
        });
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

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: M4b review round 2: adopting an old generation published an undiscoverable head"
    )]
    fn publish_heads_refuses_stale_seed_generation() {
        use brokk_bifrost_store_api::snapshot::{
            PublishWorkspaceHeadsRefusal, SeedWorkspaceEpochs, SeedWorkspaceOutcome,
        };

        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .initialize_candidate_build_epochs(
                &[("rust".into(), "projection-aba".into())],
                "seed-resolution",
                None,
            )
            .unwrap();
        let source = sync_recreated_rust_projection(&store, b"pub fn present() {}");
        let source = [(source.lang.clone(), source)].into_iter().collect();
        let destination = WorkspaceId("b".repeat(64));
        let outcome = store
            .seed_workspace(
                &source,
                &destination,
                &[SeedWorkspaceEpochs {
                    lang: "rust".into(),
                    analysis: "projection-aba".into(),
                    resolution: "seed-resolution".into(),
                    semantic_ir: None,
                }],
            )
            .unwrap();
        let SeedWorkspaceOutcome::Seeded {
            snapshots,
            pin: _pin,
        } = outcome
        else {
            panic!("seed refused: {outcome:?}");
        };
        let snapshot = snapshots["rust"].clone();
        let generation = store
            .ensure_language_epoch_value("rust", "projection-next")
            .unwrap();
        assert_ne!(generation, snapshot.generation);
        assert_eq!(
            store.publish_workspace_heads(&snapshots).unwrap(),
            Err(PublishWorkspaceHeadsRefusal::StaleGeneration(snapshot))
        );
        let conn = store.conn.lock().unwrap();
        let heads: i64 = conn
            .query_row(
                "SELECT count(*) FROM workspace_heads WHERE workspace_id=?1",
                [destination.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(heads, 0);
    }

    #[test]
    fn publish_heads_preserves_completeness_and_refuses_atomically() {
        use brokk_bifrost_store_api::snapshot::{PublishWorkspaceHeadsRefusal, WorkspaceSnapshots};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = sync_recreated_rust_projection(&store, b"pub fn present() {}");
        let key = snapshot.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute("DELETE FROM workspace_heads WHERE workspace_id=?1 AND lang=?2 AND generation=?3", params![key.workspace_id.as_str(), key.lang, key.generation.0])?;
            conn.execute("INSERT OR IGNORE INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES (?1,?2,?3,?4)", params![key.workspace_id.as_str(), key.lang, key.generation.0, key.revision])?;
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        let mut snapshots = WorkspaceSnapshots::default();
        snapshots.insert(snapshot.lang.clone(), snapshot.clone());
        let mut missing = snapshot.clone();
        missing.lang = "zz-missing".into();
        snapshots.insert(missing.lang.clone(), missing.clone());
        assert_eq!(
            store.publish_workspace_heads(&snapshots).unwrap(),
            Err(PublishWorkspaceHeadsRefusal::RevisionMissingOrRetiring(
                missing.clone()
            ))
        );
        assert_eq!(
            store
                .workspace_snapshots_for_langs(
                    &snapshot.workspace_id,
                    std::slice::from_ref(&snapshot.lang),
                    &[(snapshot.lang.clone(), snapshot.generation)]
                        .into_iter()
                        .collect()
                )
                .unwrap()
                .len(),
            0
        );
        snapshots.remove(&missing.lang);
        assert_eq!(store.publish_workspace_heads(&snapshots).unwrap(), Ok(()));
        assert_eq!(
            store.publish_workspace_heads(&snapshots).unwrap(),
            Err(PublishWorkspaceHeadsRefusal::HeadAlreadyExists(
                snapshot.clone()
            ))
        );
        let key = snapshot.clone();
        store
            .conn
            .execute_fixture(move |conn| {
                assert!(selected_set_complete(conn, &key).unwrap());
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
    }

    #[test]
    fn publish_heads_refuses_retiring_and_does_not_invent_completeness() {
        use brokk_bifrost_store_api::snapshot::{PublishWorkspaceHeadsRefusal, WorkspaceSnapshots};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = sync_recreated_rust_projection(&store, b"pub fn present() {}");
        {
            let conn = store.conn.lock().unwrap();
            let key = params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision
            ];
            conn.execute("DELETE FROM workspace_heads WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4", key).unwrap();
            conn.execute("UPDATE workspace_revisions SET retiring=1 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4", key).unwrap();
        }
        let snapshots = WorkspaceSnapshots::from_iter([(snapshot.lang.clone(), snapshot.clone())]);
        assert_eq!(
            store.publish_workspace_heads(&snapshots).unwrap(),
            Err(PublishWorkspaceHeadsRefusal::RevisionMissingOrRetiring(
                snapshot.clone()
            ))
        );
        {
            let conn = store.conn.lock().unwrap();
            conn.execute("UPDATE workspace_revisions SET retiring=0 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4", params![snapshot.workspace_id.as_str(), snapshot.lang, snapshot.generation.0, snapshot.revision]).unwrap();
            assert!(!selected_set_complete(&conn, &snapshot).unwrap());
        }
        assert_eq!(store.publish_workspace_heads(&snapshots).unwrap(), Ok(()));
        let conn = store.conn.lock().unwrap();
        assert!(!selected_set_complete(&conn, &snapshot).unwrap());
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
                &crate::CancellationToken::default(),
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

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: fixture publication inspection"
    )]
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
        let late_summary = if inject_late_interval {
            // Publish a real detached summary in another workspace, so the
            // late writer can attach it without inventing its sealed rows.
            let oid = Oid::hash_object(git2::ObjectType::Blob, b"").unwrap();
            seal_empty_rust_source(&store, oid, generation);
            let other = store
                .sync_workspace_inputs_with_rust_listing(
                    &WorkspaceId("b".repeat(64)),
                    "rust",
                    generation,
                    &[super::super::WorkspaceFileRow {
                        rel_path: "late.rs".into(),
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
            let seeded = store.reconcile_rust_crates(&other).unwrap();
            assert!(seeded.failed.is_empty(), "{seeded:?}");
            Some(
                store
                    .read_conn()
                    .unwrap()
                    .query_row(
                        "SELECT version.unit_key,version.summary_id
                 FROM resolution_unit_summary_versions version
                 JOIN rust_resolution_unit_summary_versions attachment
                   USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                 WHERE version.workspace_id=?1 AND version.valid_until IS NULL",
                        [other.workspace_id.as_str()],
                        |row| Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?)),
                    )
                    .unwrap(),
            )
        } else {
            None
        };
        let retired: Vec<_> = pause_r3
            .then(|| super::super::WorkspaceFileRow {
                rel_path: "retired.rs".into(),
                blob_oid: Oid::hash_object(
                    git2::ObjectType::Blob,
                    if inject_late_interval {
                        &b""[..]
                    } else {
                        &b"fn retired() {}"[..]
                    },
                )
                .unwrap(),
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
            let (late_key, late_summary) = late_summary.unwrap();
            let late_workspace = r3.workspace_id.as_str().to_owned();
            let late_revision = r3.revision;
            BEFORE_PUBLICATION.with(|slot| {
                *slot.borrow_mut() = Some((
                    PublicationBoundary::Routes,
                    Box::new(move || {
                        writer.conn.execute_fixture(move |conn| {
                            // The route fence now reads summary-side state: a
                            // legacy-only interval no longer changes its set.
                            conn.execute("INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',?2,?3,?4,1)", params![late_workspace,generation.get(),late_key,late_revision]).unwrap();
                            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,?3,?4,?5)", params![late_workspace,generation.get(),late_key,late_revision,late_summary]).unwrap();
                            conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,?3,?4,?5)", params![late_workspace,generation.get(),late_key,late_revision,late_summary]).unwrap();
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
                    "SELECT count(*) FROM resolution_unit_summary_versions
                 WHERE lang='rust' AND workspace_id=?1 AND generation=?2
                   AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)",
                    params![r3.workspace_id.as_str(), r3.generation.get(), r3.revision],
                    |row| row.get(0),
                )
                .unwrap();
            // The failed set check retains the original summary and the
            // competing writer's newly attached summary.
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
            let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(crate::analyzer::Language::Rust);
            let version = identity.facts_version;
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
                     role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state,structural_format_identity)
                 VALUES(?1,?2,0,1,0,0,0,0,0,10,0,'building',?3)",
                params![blob, version, identity.witness.as_ref().map(|w| w.as_slice())],
            )
            .unwrap();
            // The topology can see a blob before it can publish a summary.
            // Supply the empty root's canonical Rust manifests and resolution
            // bundle so the winning reconcile can publish both.
            for sql in [
                "INSERT INTO source_occurrence_arenas VALUES(?1,jsonb('[[0,0,1,1,0]]'))",
                "INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles)
                 VALUES(?1,jsonb('[]'),jsonb('[]'),jsonb('[]'))",
                "INSERT INTO source_rust_manifests(
                    blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,
                    item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,
                    macro_contexts_version,census_version,impl_count,boundary_count,arguments_version)
                 VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)",
                "INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros)
                 VALUES(?1,0,'',1)",
                "INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,module_name)
                 VALUES(?1,0,0,'')",
                "INSERT INTO source_rust_item_syntax VALUES(?1,0,0)",
                "INSERT INTO source_rust_item_contexts(
                    blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance)
                 VALUES(?1,0,0,0,0,0,0)",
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
                &mut Default::default(), &cancellation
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
                    "SELECT summary_id FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL",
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
                "SELECT summary_id, valid_until FROM resolution_unit_summary_versions
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND valid_from=?3
                 ORDER BY summary_id, valid_until",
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
        // This race deliberately starts before the old blob has Rust facts;
        // production must not certify that incomplete roster. Mark the test
        // fixture certified solely to reach the later competing-writer fence.
        store.conn.execute_fixture(|conn| {
            conn.execute(
                "UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=1",
                [],
            )
            .unwrap();
        });

        let summary_and_marker = |conn: &Connection| {
            conn.query_row(
                "SELECT summary_id, route_publication_attempt
                 FROM resolution_unit_summary_versions JOIN rust_crate_reconciliations USING(workspace_id,generation)
                 WHERE lang='rust' AND valid_until IS NULL",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, [u8; 16]>(1)?)),
            )
            .unwrap()
        };
        let (old_publication, old_attempt) =
            store.conn.execute(move |conn| summary_and_marker(conn));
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
            let (new_publication, attempt) = summary_and_marker(conn);
            assert_ne!(new_publication, old_publication);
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
                 WHERE summary_id=?1)",
                    [old_summary],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                !wrong_binding,
                "the old summary was rebound after the competing publication"
            );
        });
        let error = result.expect_err("the summary job with a withdrawn receipt must fail");
        assert!(error.is_stale_generation(), "{error:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19394: a carried summary can leave complete after staging but before publication"
    )]
    fn carried_summary_rebuilt_before_publication_is_not_attached() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (source, oid) = detached_retry_snapshot(&store);
        seal_empty_rust_source(&store, oid, source.generation);
        let report = store.reconcile_rust_crates(&source).unwrap();
        assert!(report.failed.is_empty(), "{report:?}");
        let summary: i64 = store.conn.execute(|conn| conn.query_row(
            "SELECT summary_id FROM rust_content_frontiers WHERE summary_id IS NOT NULL AND publication_context IS NOT NULL", [], |row| row.get(0)
        ).expect("source must publish an attested summary"));
        let target = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("b".repeat(64)),
                "rust",
                source.generation,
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
        let writer = competing_writer(&store);
        BEFORE_PUBLICATION.with(|slot| {
            *slot.borrow_mut() = Some((PublicationBoundary::SummaryInputs, Box::new(move || {
                writer.conn.execute_fixture(move |conn| {
                    assert_eq!(conn.execute("UPDATE resolution_unit_summaries SET publication_state='building',output_digest=NULL WHERE summary_id=?1 AND publication_state='complete'", [summary]).unwrap(), 1);
                });
            })));
        });
        let result = store.reconcile_rust_crates(&target);
        assert!(
            BEFORE_PUBLICATION.with(|slot| slot.borrow_mut().take().is_none()),
            "the publication boundary must run: {result:?}"
        );
        let error = result.expect_err("the carried candidate must be rechecked");
        assert!(error.is_stale_resolution(), "{error:?}");
        assert!(
            error
                .to_string()
                .contains("carried Rust summary changed before publication"),
            "the transaction recheck must refuse the building summary: {error:?}"
        );
        store.conn.execute(move |conn| {
            let attached: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_versions WHERE workspace_id=?1 AND summary_id=?2)", params![target.workspace_id.as_str(), summary], |row| row.get(0)).unwrap();
            assert!(!attached, "the building summary must not attach to the target");
        });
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
        // This race deliberately starts before the old blob has Rust facts;
        // production must not certify that incomplete roster. Mark the test
        // fixture certified solely to reach the later competing-writer fence.
        store.conn.execute_fixture(|conn| {
            conn.execute(
                "UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=1",
                [],
            )
            .unwrap();
        });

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
                    "SELECT v.summary_id, b.summary_id, b.manifest_file_version_id
                     FROM resolution_unit_summary_versions AS v
                     JOIN rust_resolution_unit_summary_versions AS b
                     USING(workspace_id,lang,generation,unit_key,valid_from,profile_digest)
                     WHERE v.valid_until IS NULL",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<i64>>(2)?,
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
        let result = store.reconcile_rust_crates_unless_current_with_probe(
            &snapshot,
            incarnation,
            None,
            &crate::CancellationToken::default(),
        );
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
                    "SELECT (SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='rust'),
                        (SELECT count(*) FROM rust_resolution_unit_summary_versions),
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

#[cfg(test)]
mod unavailable_configuration_tests {
    use super::*;
    use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
    use crate::analyzer::store::{
        AnalyzerStore, GenerationId, WorkspaceFileRow, WorkspaceId, WorkspaceSnapshotId,
    };
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_test_macros::hardwon;

    struct OptIn;
    impl StoreLanguageSupport for OptIn {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            true
        }
    }

    fn ws(seed: &str) -> WorkspaceId {
        WorkspaceId(format!(
            "{:0>64}",
            seed.bytes().map(|b| format!("{b:02x}")).collect::<String>()
        ))
    }

    fn file(path: &str, text: &str) -> WorkspaceFileRow {
        WorkspaceFileRow {
            rel_path: path.to_owned(),
            blob_oid: Oid::hash_object(git2::ObjectType::Blob, text.as_bytes()).unwrap(),
            decision: None,
        }
    }

    fn gap(path: &str, cause: UnavailableConfigurationCause) -> UnavailableConfigurationInput {
        UnavailableConfigurationInput {
            rel_path: path.to_owned(),
            cause,
        }
    }

    fn sync(
        store: &AnalyzerStore,
        workspace: &WorkspaceId,
        lang: &str,
        files: &[WorkspaceFileRow],
        configuration: &[WorkspaceConfigurationInput],
        unavailable: &[UnavailableConfigurationInput],
    ) -> WorkspaceSnapshotId {
        store
            .sync_workspace_inputs_with_unavailable_configuration(
                workspace,
                lang,
                GenerationId::BOOTSTRAP,
                files,
                &[],
                &[],
                &[],
                &[],
                &[],
                configuration,
                unavailable,
                &[],
                &[],
                &[],
                None,
            )
            .unwrap()
    }

    fn selected(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId) -> Vec<(String, String)> {
        let snapshot = snapshot.clone();
        store.execute_selection_publication(move |conn| {
            read_selected_unavailable_configuration(conn, &snapshot)
                .unwrap()
                .into_iter()
                .map(|gap| (gap.rel_path, gap.cause.as_str().to_owned()))
                .collect()
        })
    }

    #[test]
    #[hardwon(
        "#22308: oversized configuration rows must survive publication and close on recovery"
    )]
    fn oversized_configuration_rows_follow_recovery() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let path = store
            .execute_selection_publication(|conn| std::path::PathBuf::from(conn.path().unwrap()));
        let workspace = ws("oversized-lifecycle");
        let files = [file("pkg/a.py", "x = 1\n")];
        let oversized = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[gap(
                "pkg/pyproject.toml",
                UnavailableConfigurationCause::Oversized,
            )],
        );
        assert_eq!(
            selected(&store, &oversized),
            [("pkg/pyproject.toml".to_owned(), "oversized".to_owned())]
        );
        let reopened = AnalyzerStore::open_persistent(&path).unwrap();
        assert_eq!(
            selected(&reopened, &oversized),
            [("pkg/pyproject.toml".to_owned(), "oversized".to_owned())]
        );
        drop(reopened);
        let valid = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[WorkspaceConfigurationInput::new(
                "pkg/pyproject.toml".into(),
                b"[project]".to_vec().into_boxed_slice(),
            )],
            &[],
        );
        assert!(selected(&store, &valid).is_empty());
        assert_eq!(selected(&store, &oversized).len(), 1);
        let absent = sync(&store, &workspace, "python", &files, &[], &[]);
        assert!(selected(&store, &absent).is_empty());
    }

    #[test]
    #[hardwon("#21881: refused and non-regular manifests were published as absent")]
    fn unavailable_rows_open_replace_close_and_stay_pinned_to_their_revision() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-lifecycle");
        let files = [file("healthy/a.py", "x = 1\n"), file("pkg/b.py", "y = 2\n")];

        let absent = sync(&store, &workspace, "python", &files, &[], &[]);
        assert!(selected(&store, &absent).is_empty());

        let refused = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[gap(
                "pkg/pyproject.toml",
                UnavailableConfigurationCause::Refused,
            )],
        );
        assert!(
            refused.revision > absent.revision,
            "a new gap opens a revision"
        );
        assert_eq!(
            selected(&store, &refused),
            [("pkg/pyproject.toml".to_owned(), "refused".to_owned())]
        );

        // The identical publication keeps the head.
        let again = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[gap(
                "pkg/pyproject.toml",
                UnavailableConfigurationCause::Refused,
            )],
        );
        assert_eq!(again.revision, refused.revision);

        // A different cause replaces the row.
        let changed = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[gap(
                "pkg/pyproject.toml",
                UnavailableConfigurationCause::Indeterminate,
            )],
        );
        assert!(changed.revision > refused.revision);
        assert_eq!(
            selected(&store, &changed),
            [("pkg/pyproject.toml".to_owned(), "indeterminate".to_owned())]
        );

        // The path becomes a valid manifest: the row closes.
        let valid_manifest = WorkspaceConfigurationInput::new(
            "pkg/pyproject.toml".to_owned(),
            b"[project]\nname = \"pkg\"\n".to_vec().into_boxed_slice(),
        );
        let valid = sync(&store, &workspace, "python", &files, &[valid_manifest], &[]);
        assert!(selected(&store, &valid).is_empty());

        // It disappears again: still absent, not unavailable.
        let gone = sync(&store, &workspace, "python", &files, &[], &[]);
        assert!(selected(&store, &gone).is_empty());

        // Earlier revisions keep their own answer.
        assert_eq!(selected(&store, &refused).len(), 1);
        assert_eq!(selected(&store, &changed).len(), 1);
        assert_eq!(selected(&store, &absent).len(), 0);
    }

    #[test]
    #[hardwon("#21881: a head with no unavailable rows was reused after a manifest became refused")]
    fn a_newly_unavailable_path_never_reuses_a_head_published_without_it() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-fence");
        let files = [file("pkg/b.py", "y = 2\n")];
        // A database written before the relation existed has this shape: a
        // head, identical files, and no unavailable rows.
        let before = sync(&store, &workspace, "python", &files, &[], &[]);
        let after = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[gap(
                "pkg/setup.py",
                UnavailableConfigurationCause::NonRegular,
            )],
        );
        assert!(after.revision > before.revision, "{before:?} {after:?}");
        assert_eq!(selected(&store, &after).len(), 1);
    }

    #[test]
    fn an_unrecognized_stored_cause_is_corruption_not_a_panic() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-corrupt");
        let snapshot = sync(
            &store,
            &workspace,
            "python",
            &[file("a.py", "x = 1\n")],
            &[],
            &[gap(
                "pyproject.toml",
                UnavailableConfigurationCause::Refused,
            )],
        );
        store.execute_selection_publication(move |conn| {
            conn.execute(
                "UPDATE workspace_unavailable_configuration_inputs SET cause = 'bogus'",
                [],
            )
            .unwrap();
            let error = read_selected_unavailable_configuration(conn, &snapshot).unwrap_err();
            assert!(error.to_string().contains("bogus"), "{error:?}");
        });
    }

    #[test]
    #[hardwon("#21881: a pinned path probe read every unavailable row of the snapshot")]
    fn the_path_probe_answers_one_path_and_only_for_an_opted_in_language() {
        use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;

        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-path-probe");
        let files = [file("pkg1/a.py", "x = 1\n")];
        let python = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[
                gap(
                    "pkg1/pyproject.toml",
                    UnavailableConfigurationCause::Refused,
                ),
                gap("pkg2/setup.py", UnavailableConfigurationCause::NonRegular),
            ],
        );
        let token = brokk_bifrost_core::cancellation::CancellationToken::default();
        let probe = |snapshot: &WorkspaceSnapshotId, path: &str| {
            store
                .selected_unavailable_configuration_input_at_path(snapshot, path, &token)
                .unwrap()
        };
        assert_eq!(
            probe(&python, "pkg1/pyproject.toml"),
            Some(UnavailableConfigurationCause::Refused)
        );
        assert_eq!(
            probe(&python, "pkg2/setup.py"),
            Some(UnavailableConfigurationCause::NonRegular)
        );
        assert_eq!(probe(&python, "pkg1/setup.py"), None, "only the named path");
        assert_eq!(probe(&python, "pkg3/pyproject.toml"), None);

        // A language that does not opt in answers none without reading the
        // relation, even if a row for it were present.
        let rust = sync(
            &store,
            &workspace,
            "rust",
            &[file("src/lib.rs", "")],
            &[],
            &[],
        );
        let planted = rust.clone();
        store.execute_selection_publication(move |conn| {
            conn.execute(
                "INSERT INTO workspace_unavailable_configuration_inputs(
                     workspace_id, lang, generation, rel_path, cause, valid_from)
                 VALUES(?1, ?2, ?3, 'pkg1/pyproject.toml', 'refused', ?4)",
                rusqlite::params![
                    planted.workspace_id.as_str(),
                    planted.lang,
                    planted.generation.0,
                    planted.revision
                ],
            )
            .unwrap();
        });
        assert_eq!(probe(&rust, "pkg1/pyproject.toml"), None);
    }

    #[test]
    #[hardwon("#21881: languages that do not opt in must not touch the unavailable-input relation")]
    fn a_language_without_the_opt_in_issues_no_unavailable_input_sql() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{Arc, Mutex};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-rust-zero-sql");
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&seen);
        let _listener = store.conn.execute_fixture(move |conn| {
            attach_listener(
                conn,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                        captured.lock().unwrap().push(sql.to_owned());
                    }
                }),
            )
        });
        let files = [file("src/lib.rs", "pub fn a() {}")];
        let first = sync(&store, &workspace, "rust", &files, &[], &[]);
        // Second publication takes the head-reuse path; third changes a file.
        let second = sync(&store, &workspace, "rust", &files, &[], &[]);
        let third = sync(
            &store,
            &workspace,
            "rust",
            &[file("src/lib.rs", "pub fn b() {}")],
            &[],
            &[],
        );
        assert_eq!(first.revision, second.revision);
        assert!(third.revision > second.revision);
        let statements = seen.lock().unwrap();
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("workspace_file_versions")),
            "the publication path ran: {statements:?}"
        );
        let touching: Vec<_> = statements
            .iter()
            .filter(|sql| sql.contains("workspace_unavailable_configuration_inputs"))
            .collect();
        assert!(touching.is_empty(), "{touching:?}");
    }

    #[test]
    #[hardwon(
        "#21881: a borrowed pinned read answered an unavailable configuration path as absent"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: the test drives the borrowed pinned-read surface with the raw connection"
    )]
    fn the_borrowed_pinned_unavailable_probe_is_a_point_read_and_free_for_other_languages() {
        use brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads;
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{Arc, Mutex};

        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-pinned-borrowed");
        let python = sync(
            &store,
            &workspace,
            "python",
            &[file("pkg/a.py", "x = 1\n")],
            &[],
            &[gap(
                "pkg/pyproject.toml",
                UnavailableConfigurationCause::Refused,
            )],
        );
        let rust = sync(
            &store,
            &workspace,
            "rust",
            &[file("src/lib.rs", "")],
            &[],
            &[],
        );
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&seen);
        let reader = store.read_conn().unwrap();
        let _listener = attach_listener(
            &reader,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                    captured.lock().unwrap().push(sql.to_owned());
                }
            }),
        );
        let reads: &dyn PinnedSelectionReads = &reader;
        let failures = store.selected_failure_counter.current();
        assert!(
            reads
                .selected_configuration_unavailable(python.as_pinned_ref(), "pkg/pyproject.toml")
                .unwrap()
        );
        assert!(
            !reads
                .selected_configuration_unavailable(python.as_pinned_ref(), "other/pyproject.toml")
                .unwrap()
        );
        let after_python = seen.lock().unwrap().len();
        assert!(
            !reads
                .selected_configuration_unavailable(rust.as_pinned_ref(), "pkg/pyproject.toml")
                .unwrap()
        );
        let statements = seen.lock().unwrap();
        assert!(
            statements[..after_python]
                .iter()
                .any(|sql| sql.contains("rel_path = ?4")
                    && sql.contains("workspace_unavailable_configuration_inputs")),
            "the opted-in probe is the point lookup: {statements:?}"
        );
        assert!(
            statements[after_python..].is_empty(),
            "a language without the opt-in issues no statement: {:?}",
            &statements[after_python..]
        );
        assert_eq!(store.selected_failure_counter.current(), failures);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: dialect config gaps use the language capture gate"
    )]
    fn unavailable_configuration_tracks_js_ts_dialect_keys() {
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
        }
        use brokk_bifrost_core::analyzer::Language;
        let _js = neutral_fixture::demand_installer_fixture(Language::JavaScript, &OptIn);
        let _ts = neutral_fixture::demand_installer_fixture(Language::TypeScript, &OptIn);
        for (key, language) in [
            ("javascript", Language::JavaScript),
            ("javascript:jsx", Language::JavaScript),
            ("typescript", Language::TypeScript),
            ("typescript:ts", Language::TypeScript),
            ("typescript:tsx", Language::TypeScript),
        ] {
            assert_eq!(storage_language_to_language(key), Some(language));
            assert!(tracks_unavailable_configuration(key), "{key}");
        }
        for key in ["rust", "cpp", "cpp:c", "javascript:unknown"] {
            assert!(!tracks_unavailable_configuration(key), "{key}");
        }
    }

    /// The SQL one closure runs on this thread.
    pub(super) fn statements_of(_store: &AnalyzerStore, run: impl FnOnce()) -> Vec<String> {
        use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
        use std::sync::{Arc, Mutex};
        struct Seen(Mutex<Vec<String>>);
        impl StatementObserver for Seen {
            fn statement(&self, sql: &str) {
                self.0.lock().unwrap().push(sql.to_owned());
            }
        }
        let seen = Arc::new(Seen(Mutex::new(Vec::new())));
        let guard = observe_statements(seen.clone());
        run();
        drop(guard);
        std::mem::take(&mut *seen.0.lock().unwrap())
    }

    fn touching_unavailable(statements: &[String]) -> usize {
        statements
            .iter()
            .filter(|sql| sql.contains("workspace_unavailable_configuration_inputs"))
            .count()
    }

    #[test]
    fn the_unavailable_map_is_one_read_per_snapshot_and_immutable_per_revision() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-map");
        let files = [file("pkg/a.py", "x = 1\n")];
        let first = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[
                gap("a/pyproject.toml", UnavailableConfigurationCause::Refused),
                gap("b/setup.py", UnavailableConfigurationCause::Oversized),
            ],
        );
        let second = sync(
            &store,
            &workspace,
            "python",
            &files,
            &[],
            &[
                gap("b/setup.py", UnavailableConfigurationCause::NonRegular),
                gap(
                    "c/pyproject.toml",
                    UnavailableConfigurationCause::Indeterminate,
                ),
            ],
        );
        assert!(second.revision > first.revision, "{first:?} {second:?}");
        let sorted = |snapshot: &WorkspaceSnapshotId| {
            let mut rows = store
                .selected_unavailable_configuration_map(
                    snapshot,
                    &brokk_bifrost_core::CancellationToken::new(),
                )
                .unwrap()
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>();
            rows.sort();
            rows
        };

        let mut first_map = Vec::new();
        let statements = statements_of(&store, || first_map = sorted(&first));
        assert_eq!(touching_unavailable(&statements), 1, "{statements:?}");
        assert_eq!(
            first_map,
            vec![
                (
                    "a/pyproject.toml".to_owned(),
                    UnavailableConfigurationCause::Refused
                ),
                (
                    "b/setup.py".to_owned(),
                    UnavailableConfigurationCause::Oversized
                ),
            ]
        );
        // The later revision's rows do not alter the earlier revision's answer.
        assert_eq!(
            sorted(&second),
            vec![
                (
                    "b/setup.py".to_owned(),
                    UnavailableConfigurationCause::NonRegular
                ),
                (
                    "c/pyproject.toml".to_owned(),
                    UnavailableConfigurationCause::Indeterminate
                ),
            ]
        );
        assert_eq!(sorted(&first), first_map);
    }

    #[test]
    fn a_language_without_the_opt_in_reads_no_unavailable_map() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-map-rust");
        let rust = sync(
            &store,
            &workspace,
            "rust",
            &[file("src/lib.rs", "")],
            &[],
            &[],
        );
        let mut map = None;
        let statements = statements_of(&store, || {
            map = Some(
                store
                    .selected_unavailable_configuration_map(
                        &rust,
                        &brokk_bifrost_core::CancellationToken::new(),
                    )
                    .unwrap()
                    .unwrap(),
            );
        });
        assert!(map.unwrap().is_empty());
        assert!(
            statements.is_empty(),
            "no SQL and no checkout: {statements:?}"
        );
    }

    #[test]
    fn revision_reads_answer_bounds_without_touching_the_unavailable_relation() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-revision-reads");
        let body = b"[project]\nname = \"pkg\"\n".to_vec();
        let snapshot = sync(
            &store,
            &workspace,
            "python",
            &[file("pkg/a.py", "x = 1\n")],
            &[WorkspaceConfigurationInput::new(
                "pyproject.toml".to_owned(),
                body.clone().into_boxed_slice(),
            )],
            &[gap(
                "bad/pyproject.toml",
                UnavailableConfigurationCause::Refused,
            )],
        );
        let len = u64::try_from(body.len()).unwrap();
        let statements = statements_of(&store, || {
            assert_eq!(
                store
                    .selected_configuration_source_bounded_for_revision(
                        &snapshot,
                        "pyproject.toml",
                        body.len() - 1
                    )
                    .unwrap(),
                SelectedConfigurationBoundedRead::TooLarge(len)
            );
            assert_eq!(
                store
                    .selected_configuration_source_bounded_for_revision(
                        &snapshot,
                        "pyproject.toml",
                        body.len()
                    )
                    .unwrap(),
                SelectedConfigurationBoundedRead::Selected(Some(body.clone()))
            );
            assert_eq!(
                store
                    .selected_configuration_source_bounded_for_revision(
                        &snapshot,
                        "other/pyproject.toml",
                        1 << 20
                    )
                    .unwrap(),
                SelectedConfigurationBoundedRead::Selected(None)
            );
            assert_eq!(
                store
                    .selected_configuration_source_for_revision(&snapshot, "pyproject.toml")
                    .unwrap(),
                Some(body.clone())
            );
            assert_eq!(
                store
                    .selected_configuration_source_length_for_revision(&snapshot, "pyproject.toml")
                    .unwrap(),
                Some(len)
            );
            assert_eq!(
                store
                    .selected_configuration_source_length_for_revision(
                        &snapshot,
                        "bad/pyproject.toml"
                    )
                    .unwrap(),
                None,
                "the plain reader does not consult the unavailable relation"
            );
        });
        assert!(!statements.is_empty());
        assert_eq!(touching_unavailable(&statements), 0, "{statements:?}");
    }

    #[test]
    fn an_undecodable_cause_stays_in_the_map_as_raw_text_without_failing_the_load() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("unavailable-map-corrupt");
        let snapshot = sync(
            &store,
            &workspace,
            "python",
            &[file("a.py", "x = 1\n")],
            &[],
            &[gap(
                "ok/pyproject.toml",
                UnavailableConfigurationCause::Refused,
            )],
        );
        let planted = snapshot.clone();
        store.execute_selection_publication(move |conn| {
            conn.execute(
                "INSERT INTO workspace_unavailable_configuration_inputs(
                     workspace_id, lang, generation, rel_path, cause, valid_from)
                 VALUES(?1, ?2, ?3, 'far/pyproject.toml', 'bogus', ?4)",
                rusqlite::params![
                    planted.workspace_id.as_str(),
                    planted.lang,
                    planted.generation.0,
                    planted.revision
                ],
            )
            .unwrap();
        });
        let map = store
            .selected_unavailable_configuration_map(
                &snapshot,
                &brokk_bifrost_core::CancellationToken::new(),
            )
            .unwrap();
        assert!(map.is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: malformed unavailable rows decline the whole snapshot map"
    )]
    fn malformed_unavailable_rows_decline_the_map() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        for (path, cause) in [
            ("'bad/pyproject.toml'", "'bogus'"),
            ("'bad/pyproject.toml'", "CAST(x'80' AS TEXT)"),
            ("CAST(x'80' AS TEXT)", "'refused'"),
        ] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let snapshot = sync(
                &store,
                &ws("bad-map"),
                "python",
                &[file("a.py", "")],
                &[],
                &[],
            );
            let planted = snapshot.clone();
            let sql = format!(
                "INSERT INTO workspace_unavailable_configuration_inputs \
                (workspace_id,lang,generation,rel_path,cause,valid_from) \
                VALUES(?1,?2,?3,{path},{cause},?4)"
            );
            store.execute_selection_publication(move |conn| {
                conn.execute(
                    &sql,
                    rusqlite::params![
                        planted.workspace_id.as_str(),
                        planted.lang,
                        planted.generation.0,
                        planted.revision
                    ],
                )
                .unwrap();
            });
            let before = store.selected_failure_counter.current();
            assert!(
                store
                    .selected_unavailable_configuration_map(
                        &snapshot,
                        &brokk_bifrost_core::CancellationToken::new(),
                    )
                    .unwrap()
                    .is_none()
            );
            assert_eq!(store.selected_failure_counter.current(), before);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: overlapping unavailable rows decline the whole snapshot map"
    )]
    fn duplicate_unavailable_paths_decline_the_map() {
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = ws("duplicate-map");
        let gaps = [gap(
            "bad/pyproject.toml",
            UnavailableConfigurationCause::Refused,
        )];
        let first = sync(
            &store,
            &workspace,
            "python",
            &[file("a.py", "old")],
            &[],
            &gaps,
        );
        let snapshot = sync(
            &store,
            &workspace,
            "python",
            &[file("a.py", "new")],
            &[],
            &gaps,
        );
        assert!(snapshot.revision > first.revision);
        let planted = snapshot.clone();
        store.execute_selection_publication(move |conn| {
            conn.execute(
                "INSERT INTO workspace_unavailable_configuration_inputs \
                 (workspace_id,lang,generation,rel_path,cause,valid_from,valid_until) \
                 VALUES(?1,?2,?3,'bad/pyproject.toml','refused',?4,?4+1)",
                rusqlite::params![
                    planted.workspace_id.as_str(),
                    planted.lang,
                    planted.generation.0,
                    planted.revision
                ],
            )
            .unwrap();
        });
        let failures = store.selected_failure_counter.current();
        assert!(
            store
                .selected_unavailable_configuration_map(
                    &snapshot,
                    &brokk_bifrost_core::CancellationToken::new(),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(store.selected_failure_counter.current(), failures);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable map checkout respects cancellation when readers are saturated"
    )]
    fn unavailable_map_saturated_reader_cancels() {
        use std::time::Duration;
        let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let snapshot = sync(
            &store,
            &ws("saturated-map"),
            "python",
            &[file("a.py", "")],
            &[],
            &[],
        );
        let (release, holder) = store.saturate_readers_for_test();
        let worker = std::sync::Arc::clone(&store);
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _rules = neutral_fixture::demand_installer_fixture(Language::Python, &OptIn);
            let token =
                brokk_bifrost_core::CancellationToken::new().with_timeout(Duration::from_secs(2));
            tx.send(worker.selected_unavailable_configuration_map(&snapshot, &token))
                .unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(10));
        release.send(()).unwrap();
        holder.join().unwrap();
        thread.join().unwrap();
        assert!(
            result
                .expect("reader wait did not cancel")
                .unwrap_err()
                .is_cancelled()
        );
    }
}

#[cfg(test)]
mod bounded_match_tests {
    use super::*;
    use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
    use crate::analyzer::store::{
        AnalyzerStore, GenerationId, WorkspaceFileRow, WorkspaceId, WorkspaceSnapshotId,
    };
    use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus as Status;
    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_core::analyzer::{Language, ProjectFile};

    const CAP: usize = 8;

    /// One configuration file, `cfg.toml`, read within eight bytes.
    struct Gated {
        records_unavailable: bool,
    }
    impl StoreLanguageSupport for Gated {
        fn captures_unavailable_configuration_inputs(&self) -> bool {
            self.records_unavailable
        }
        fn is_configuration_input_path(&self, path: &std::path::Path) -> bool {
            path.file_name() == Some(std::ffi::OsStr::new("cfg.toml"))
        }
        fn configuration_input_max_bytes(&self, _: &std::path::Path) -> Option<usize> {
            Some(CAP)
        }
    }

    struct Fixture {
        _rules: neutral_fixture::NeutralRulesFixture,
        _dir: tempfile::TempDir,
        store: AnalyzerStore,
        project: TestProject,
        language: Language,
        snapshot: WorkspaceSnapshotId,
    }

    impl Fixture {
        /// Persist `source` and either `retained` configuration bytes or the
        /// `unavailable` cause for `cfg.toml`, then leave `disk` on disk.
        fn new(
            language: Language,
            records_unavailable: bool,
            retained: Option<&[u8]>,
            unavailable: Option<UnavailableConfigurationCause>,
            disk: &[u8],
        ) -> Self {
            let support: &'static Gated = Box::leak(Box::new(Gated {
                records_unavailable,
            }));
            let rules = neutral_fixture::demand_installer_fixture(language, support);
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let (name, lang) = match language {
                Language::Python => ("a.py", "python"),
                _ => ("A.java", "java"),
            };
            std::fs::write(root.join(name), "x\n").unwrap();
            std::fs::write(root.join("cfg.toml"), disk).unwrap();
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let workspace = WorkspaceId(format!("{:0>64}", "b0"));
            let files = [WorkspaceFileRow {
                rel_path: name.to_owned(),
                blob_oid: Oid::hash_object(git2::ObjectType::Blob, b"x\n").unwrap(),
                decision: None,
            }];
            let configuration = retained
                .map(|bytes| WorkspaceConfigurationInput::new("cfg.toml".into(), bytes.into()))
                .into_iter()
                .collect::<Vec<_>>();
            let unavailable = unavailable
                .map(|cause| UnavailableConfigurationInput {
                    rel_path: "cfg.toml".to_owned(),
                    cause,
                })
                .into_iter()
                .collect::<Vec<_>>();
            let snapshot = store
                .sync_workspace_inputs_with_unavailable_configuration(
                    &workspace,
                    lang,
                    GenerationId::BOOTSTRAP,
                    &files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &unavailable,
                    &[],
                    &[],
                    &[],
                    None,
                )
                .unwrap();
            Self {
                _rules: rules,
                _dir: dir,
                store,
                project: TestProject::new(root, language),
                language,
                snapshot,
            }
        }

        fn matches(&self) -> bool {
            self.store
                .workspace_inputs_match_project(&self.project, &self.snapshot, self.language)
                .unwrap()
        }

        fn set_disk(&self, bytes: &[u8]) {
            std::fs::write(self.project.root().join("cfg.toml"), bytes).unwrap();
        }
    }

    const LANGUAGES: [Language; 2] = [Language::Python, Language::Java];
    const WITHIN: &[u8] = b"within";
    const OVER: &[u8] = b"over the cap";

    #[test]
    fn a_retained_input_matches_until_it_grows_past_the_limit() {
        for records_unavailable in [false, true] {
            for language in LANGUAGES {
                let fixture =
                    Fixture::new(language, records_unavailable, Some(WITHIN), None, WITHIN);
                assert!(fixture.matches(), "{language:?} {records_unavailable}");
                fixture.set_disk(OVER);
                assert!(!fixture.matches(), "{language:?} {records_unavailable}");
            }
        }
    }

    #[test]
    fn an_unchanged_unavailable_input_matches() {
        for language in LANGUAGES {
            let fixture = Fixture::new(
                language,
                true,
                None,
                Some(UnavailableConfigurationCause::Oversized),
                OVER,
            );
            assert!(fixture.matches(), "{language:?}");
        }
    }

    #[test]
    fn an_unavailable_input_that_changed_state_does_not_match() {
        for language in LANGUAGES {
            let oversized = || {
                Fixture::new(
                    language,
                    true,
                    None,
                    Some(UnavailableConfigurationCause::Oversized),
                    OVER,
                )
            };
            // Recovered to a readable file within the limit.
            let recovered = oversized();
            recovered.set_disk(WITHIN);
            assert!(!recovered.matches(), "recovered {language:?}");
            // Deleted.
            let deleted = oversized();
            std::fs::remove_file(deleted.project.root().join("cfg.toml")).unwrap();
            assert!(!deleted.matches(), "deleted {language:?}");
            // Unavailable for another cause than the stored one.
            let other = Fixture::new(
                language,
                true,
                None,
                Some(UnavailableConfigurationCause::Refused),
                OVER,
            );
            assert!(!other.matches(), "cause {language:?}");
        }
    }

    #[test]
    fn a_language_that_does_not_record_unavailable_inputs_never_matches_one() {
        for language in LANGUAGES {
            let fixture = Fixture::new(language, false, None, None, OVER);
            assert!(!fixture.matches(), "{language:?}");
        }
    }

    type StatusOf<'a> =
        dyn Fn(&std::path::Path) -> std::io::Result<Option<Status>> + Send + Sync + 'a;

    /// The fixture's project, with the selected status of each coordinate
    /// stated by the test, and a check run before every literal lookup.
    struct View<'a> {
        inner: &'a TestProject,
        status: Box<StatusOf<'a>>,
        on_lookup: Box<dyn Fn() + Send + Sync + 'a>,
    }

    impl<'a> View<'a> {
        fn new(
            inner: &'a TestProject,
            status: impl Fn(&std::path::Path) -> std::io::Result<Option<Status>> + Send + Sync + 'a,
        ) -> Self {
            Self {
                inner,
                status: Box::new(status),
                on_lookup: Box::new(|| {}),
            }
        }

        /// `cfg.toml` recorded unavailable, as a pinned revision view does.
        fn unavailable(inner: &'a TestProject, cause: UnavailableConfigurationCause) -> Self {
            Self::new(inner, move |path| {
                Ok(
                    (path == std::path::Path::new("cfg.toml"))
                        .then_some(Status::Unavailable(cause)),
                )
            })
        }
    }

    impl Project for View<'_> {
        fn root(&self) -> &std::path::Path {
            self.inner.root()
        }
        fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, rel_path: &std::path::Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(rel_path)
        }
        fn lookup_literal(
            &self,
            rel_path: &std::path::Path,
        ) -> (Option<ProjectFile>, WorkspacePathKind) {
            (self.on_lookup)();
            self.inner.lookup_literal(rel_path)
        }
        fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
            self.inner.read_source(file)
        }
        fn read_disk_bytes(&self, file: &ProjectFile) -> std::io::Result<Vec<u8>> {
            self.inner.read_disk_bytes(file)
        }
        fn read_disk_bytes_limited(
            &self,
            file: &ProjectFile,
            max_bytes: usize,
        ) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.read_disk_bytes_limited(file, max_bytes)
        }
        fn selected_configuration_coordinate_status(
            &self,
            path: &std::path::Path,
        ) -> std::io::Result<Option<Status>> {
            (self.status)(path)
        }
    }

    fn matches_view(fixture: &Fixture, view: &dyn Project) -> bool {
        fixture
            .store
            .workspace_inputs_match_project(view, &fixture.snapshot, fixture.language)
            .unwrap()
    }

    #[test]
    fn a_selected_unavailable_cause_is_compared_without_reading_the_file() {
        for language in LANGUAGES {
            for stored in UnavailableConfigurationCause::ALL {
                // The file on disk is readable and within the limit, so only the
                // view's statement of the cause can match the stored row.
                let fixture = Fixture::new(language, true, None, Some(stored), WITHIN);
                for current in UnavailableConfigurationCause::ALL {
                    let view = View::unavailable(&fixture.project, current);
                    assert_eq!(
                        matches_view(&fixture, &view),
                        stored == current,
                        "{language:?} {stored:?} {current:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_retained_input_the_view_calls_unavailable_does_not_match() {
        for language in LANGUAGES {
            let fixture = Fixture::new(language, true, Some(WITHIN), None, WITHIN);
            assert!(fixture.matches(), "{language:?}");
            let view =
                View::unavailable(&fixture.project, UnavailableConfigurationCause::Oversized);
            assert!(!matches_view(&fixture, &view), "{language:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_listed_configuration_path_without_an_exact_key_does_not_match() {
        for language in LANGUAGES {
            let fixture = Fixture::new(language, true, Some(WITHIN), None, WITHIN);
            assert!(fixture.matches(), "{language:?}");
            let directory = fixture.project.root().join("legacy\\name");
            std::fs::create_dir(&directory).unwrap();
            std::fs::write(directory.join("cfg.toml"), WITHIN).unwrap();
            assert!(!fixture.matches(), "{language:?}");
            let view =
                View::unavailable(&fixture.project, UnavailableConfigurationCause::Oversized);
            assert!(!matches_view(&fixture, &view), "{language:?}");
        }
    }

    #[test]
    fn stored_inputs_are_read_in_one_transaction_and_released_before_callbacks() {
        use super::unavailable_configuration_tests::statements_of;
        for records_unavailable in [false, true] {
            let fixture = Fixture::new(
                Language::Java,
                records_unavailable,
                Some(WITHIN),
                None,
                WITHIN,
            );
            let lookups = std::sync::atomic::AtomicUsize::new(0);
            let readers = &fixture.store.readers;
            let mut view = View::new(&fixture.project, |_| {
                assert!(!readers.held_by_current_thread());
                Ok(None)
            });
            view.on_lookup = Box::new(|| {
                assert!(!readers.held_by_current_thread());
                lookups.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            });
            let statements = statements_of(&fixture.store, || {
                assert!(matches_view(&fixture, &view));
            });
            assert!(lookups.load(std::sync::atomic::Ordering::Relaxed) > 0);
            let position = |needle: &str| statements.iter().position(|sql| sql.contains(needle));
            let rows = position("SELECT rel_path, blob_oid, file_present, input_kind").unwrap();
            let unavailable = position("workspace_unavailable_configuration_inputs");
            if !records_unavailable {
                assert_eq!(unavailable, None, "{statements:?}");
                continue;
            }
            let unavailable = unavailable.unwrap();
            let begin = statements[..unavailable]
                .iter()
                .rposition(|sql| sql.starts_with("BEGIN"))
                .expect("a transaction opens before the unavailable read");
            let end = begin
                + statements[begin..]
                    .iter()
                    .position(|sql| sql.starts_with("COMMIT") || sql.starts_with("ROLLBACK"))
                    .expect("the transaction closes");
            assert!(unavailable < rows && rows < end, "{statements:?}");
        }
    }

    #[test]
    fn a_failing_selected_status_never_matches_as_absence() {
        let fixture = Fixture::new(Language::Java, true, Some(WITHIN), None, WITHIN);
        let toolchains = std::path::Path::new(".bifrost/jvm-toolchains.json");
        assert!(fixture.matches());
        let failures = std::sync::atomic::AtomicUsize::new(0);
        let view = View::new(&fixture.project, |path| {
            if path == toolchains {
                failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(std::io::Error::other("injected"));
            }
            Ok(None)
        });
        assert_eq!(
            view.lookup_literal(toolchains),
            (None, WorkspacePathKind::Absent)
        );
        let result = fixture.store.workspace_inputs_match_project(
            &view,
            &fixture.snapshot,
            fixture.language,
        );
        assert!(!matches!(result, Ok(true)), "{result:?}");
        assert!(failures.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }
}
