//! Connection-local selection of complete persisted resolution interiors.
//!
//! This module owns only the exact mount inventory. Fact-family readers and
//! transient replacement lowering are later Milestone 5 tranches.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use git2::Oid;
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, params, params_from_iter};

use brokk_bifrost_core::analyzer::canonical_hash::{
    CanonicalHasher, lower_hex_string, parse_lower_sha256,
};

use crate::CancellationToken;
use crate::analyzer::resolution::{
    BindingFragmentId, MountRebaser, SelectedContextPathToken, SelectedResolutionFragmentDigest,
    SelectedResolutionMountOrdinal, language_has_jvm_semantics, selected_resolution_fragment_id,
};

use crate::hash::{HashMap, HashSet};

type PythonReceiverRows = super::selected_read_memo::RequestReadCache<(i64, u32), Vec<(u32, u32)>>;
type SelectedUnitReadMemo = super::selected_read_memo::ExactReadMemo<
    (
        u8,
        Vec<(
            SelectedResolutionMountOrdinal,
            crate::analyzer::resolution::ResolutionLocalKey,
        )>,
    ),
    Vec<(
        SelectedResolutionMountOrdinal,
        crate::analyzer::resolution::ResolutionLocalKey,
        super::HydratedCandidateRow,
    )>,
>;
type SelectedLexicalReadMemo = super::selected_read_memo::ExactReadMemo<
    String,
    Vec<(
        SelectedResolutionMountOrdinal,
        crate::analyzer::resolution::ResolutionLocalKey,
        super::selected_definition::SelectedDeclarationDefinition,
    )>,
>;
type ClosedReasonReadMemo =
    super::selected_read_memo::ExactReadMemo<((u64, u64), String), Vec<usize>>;

pub(crate) use super::resolution::ResolutionManifestCounts;
use super::resolution::{
    RESOLUTION_MANIFEST_COUNT_COLUMNS, resolution_bundle_epoch, with_resolution_progress_handler,
};

use super::rust_unit_summaries::{
    RustSelectedUnitsPublication, route_questions::RustMembershipAnswers,
    rust_selected_units_known, rust_selected_units_known_for_path,
};

use super::{
    AnalyzerStore, GenerationId, PathSymbolRow, ReaderGuard, Result, StoreError,
    WorkspaceAnchorRow, WorkspaceFileRow, WorkspaceId, WorkspacePackageEdgeRow,
    WorkspacePackageFileRow, WorkspaceSnapshotId, WorkspaceSnapshots,
    ensure_revisioned_workspace_views, selected_workspace_file_projection_digest,
};

use crate::analyzer::Language;

pub(super) const SELECTED_RESOLUTION_INPUT_SCHEMA_SQL: &str = r#"
CREATE TEMP TABLE IF NOT EXISTS selected_resolution_context(
  singleton    INTEGER NOT NULL PRIMARY KEY CHECK(singleton = 0),
  workspace_id TEXT NOT NULL
) WITHOUT ROWID, STRICT;

CREATE TEMP TABLE IF NOT EXISTS selected_resolution_languages(
  storage_language                  TEXT NOT NULL PRIMARY KEY,
  semantic_language                 TEXT NOT NULL,
  expected_producer_epoch           TEXT NOT NULL,
  expected_base_mount_count         INTEGER NOT NULL DEFAULT 0 CHECK(expected_base_mount_count >= 0),
  masked_base_mount_count           INTEGER NOT NULL DEFAULT 0 CHECK(masked_base_mount_count >= 0),
  expected_unmasked_mount_count     INTEGER NOT NULL DEFAULT 0 CHECK(expected_unmasked_mount_count >= 0)
) WITHOUT ROWID, STRICT;

CREATE TEMP TABLE IF NOT EXISTS selected_resolution_overlay_masks(
  storage_language                     TEXT NOT NULL,
  persisted_relative_path              TEXT NOT NULL CHECK(length(persisted_relative_path) > 0),
  intent                               TEXT NOT NULL CHECK(intent IN ('replacement', 'removal')),
  masked_file_version_id               INTEGER,
  masked_blob_oid                      TEXT,
  masked_projection_digest             BLOB,
  expected_transient_replacement_count INTEGER NOT NULL DEFAULT 0
    CHECK(expected_transient_replacement_count IN (0, 1)),
  PRIMARY KEY(storage_language, persisted_relative_path),
  CHECK((masked_file_version_id IS NULL) = (masked_blob_oid IS NULL)),
  CHECK((masked_file_version_id IS NULL) = (masked_projection_digest IS NULL)),
  CHECK(masked_projection_digest IS NULL OR
        (typeof(masked_projection_digest) = 'blob' AND length(masked_projection_digest) = 32))
) WITHOUT ROWID, STRICT;

CREATE TEMP TABLE IF NOT EXISTS selected_resolution_content_mounts(
  storage_language         TEXT NOT NULL,
  generation               INTEGER NOT NULL CHECK(generation >= 0),
  persisted_relative_path  TEXT NOT NULL CHECK(length(persisted_relative_path) > 0),
  blob_oid                 TEXT NOT NULL,
  parse_variant           BLOB NOT NULL DEFAULT x'',
  publication_digest      BLOB NOT NULL CHECK(length(publication_digest)=32),
  projection_digest       BLOB NOT NULL
    CHECK(typeof(projection_digest) = 'blob' AND length(projection_digest) = 32),
  overlay_authority_kind INTEGER NOT NULL DEFAULT 0 CHECK(overlay_authority_kind IN (0,1,2)),
  overlay_authority_digest BLOB,
  CHECK((overlay_authority_kind=0 AND overlay_authority_digest IS NULL) OR
        (overlay_authority_kind<>0 AND typeof(overlay_authority_digest)='blob' AND length(overlay_authority_digest)=32)),
  PRIMARY KEY(storage_language, persisted_relative_path)
) WITHOUT ROWID, STRICT;

"#;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SELECTED_STATIC_SQL_CAPACITIES: std::cell::Cell<[usize; 17]> = const {
        std::cell::Cell::new([0; 17])
    };
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn note_selected_static_sql_capacity(index: usize, capacity: usize) {
    SELECTED_STATIC_SQL_CAPACITIES.with(|values| {
        let mut capacities = values.get();
        assert_eq!(capacities[index], 0, "static SQL initializes once");
        capacities[index] = capacity;
        values.set(capacities);
    });
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn selected_static_sql_capacities() -> [(&'static str, usize); 17] {
    let capacities = SELECTED_STATIC_SQL_CAPACITIES.with(std::cell::Cell::get);
    let names = [
        "temp_schema",
        "mount_status_initial",
        "mount_status_continuation",
        "content_mount_status",
        "mount_record_columns",
        "stage_schema",
        "stage_validate_admission",
        "stage_admission_validation_sql",
        "stage_admission_validation_body",
        "stage_rows_schema",
        "stage_reverse_candidates",
        "stage_candidate_unconditional",
        "stage_candidate_branches",
        "stage_root_terminal_candidates",
        "stage_effective_gap_remains",
        "stage_frontier_completion",
        "stage_capsule_closed_reasons",
    ];
    std::array::from_fn(|index| (names[index], capacities[index]))
}

#[doc(hidden)]
pub fn selected_resolution_temp_schema_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let count_columns = RESOLUTION_MANIFEST_COUNT_COLUMNS
            .iter()
            .map(|column| format!("  {column} INTEGER NOT NULL CHECK({column} >= 0)"))
            .collect::<Vec<_>>()
            .join(",\n");
        let sql = format!(
            "{SELECTED_RESOLUTION_INPUT_SCHEMA_SQL}
             {stage_schema}
             CREATE TEMP TABLE IF NOT EXISTS selected_resolution_mounts(
               mount_ordinal       INTEGER NOT NULL PRIMARY KEY CHECK(mount_ordinal >= 0),
               fragment_id         BLOB NOT NULL UNIQUE
                 CHECK(typeof(fragment_id) = 'blob' AND length(fragment_id) = 32),
               workspace_id        TEXT NOT NULL,
               revision            INTEGER NOT NULL CHECK(revision > 0),
               generation          INTEGER NOT NULL CHECK(generation >= 0),
               file_version_id     INTEGER UNIQUE,
               storage_language    TEXT NOT NULL,
               semantic_language   TEXT NOT NULL,
               persisted_relative_path TEXT NOT NULL,
               blob_id             INTEGER NOT NULL,
               blob_oid            TEXT NOT NULL,
               projection_digest   BLOB NOT NULL
                 CHECK(typeof(projection_digest) = 'blob' AND length(projection_digest) = 32),
               interior_digest     BLOB NOT NULL
                 CHECK(typeof(interior_digest) = 'blob' AND length(interior_digest) = 32),
               producer_epoch      TEXT NOT NULL,
               logical_rows        INTEGER NOT NULL CHECK(logical_rows >= 1),
               payload_bytes       INTEGER NOT NULL CHECK(payload_bytes >= 0),
             {count_columns},
               UNIQUE(storage_language, persisted_relative_path)
             ) WITHOUT ROWID, STRICT;
             CREATE INDEX IF NOT EXISTS temp.selected_resolution_mounts_blob_ordinal
               ON selected_resolution_mounts(blob_id, mount_ordinal);
             {go_placements}
             CREATE TEMP TABLE IF NOT EXISTS selected_resolution_scope_mounts(
               mount_ordinal INTEGER NOT NULL PRIMARY KEY CHECK(mount_ordinal >= 0)
             ) WITHOUT ROWID, STRICT;
             {module_placements_schema}
             {rust_source_scopes}",
            stage_schema = super::resolution_stage::schema_sql(),
            rust_source_scopes = super::rust_crates::derivation::source_declaration_scopes_schema_sql(),
            module_placements_schema = super::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_SCHEMA_SQL,
            go_placements = super::resolution_operation::go_context::GO_TRANSIENT_PLACEMENTS_SQL,
        );
        #[cfg(any(test, feature = "test-support"))]
        note_selected_static_sql_capacity(0, sql.capacity());
        sql
    })
}

// One declaration owns the guard names in installation, cleanup and test support.
macro_rules! selected_mount_guards {
    ($($name:ident => $event:literal),+;) => {
        const SELECTED_MOUNT_GUARDS_SQL: &str = concat!($(
            "CREATE TEMP TRIGGER ", stringify!($name), " BEFORE ", $event,
            " ON temp.selected_resolution_mounts BEGIN SELECT RAISE(ABORT, '",
            "selected resolution mounts are immutable while retained",
            "'); END;",
        )+);
        #[cfg(any(test, feature = "test-support"))]
        const DROP_SELECTED_MOUNT_GUARDS_SQL: &str = concat!($(
            "DROP TRIGGER IF EXISTS temp.", stringify!($name), ";",
        )+);
    };
}

selected_mount_guards! {
    selected_resolution_mounts_no_insert => "INSERT",
    selected_resolution_mounts_no_update => "UPDATE",
    selected_resolution_mounts_no_delete => "DELETE";
}

#[doc(hidden)]
pub use super::CLEAR_SELECTED_RESOLUTION_TEMP_SQL;

// Inventory construction has no operation memo yet. These two paths route
// cleanup through the selected-summary owner before a reader is retained.
fn schedule_preoperation_selection_cleanup(conn: &mut ReaderGuard<'_>) {
    super::selected_summary_write(
        super::SelectedSummaryWriteTarget::OnCheckin(conn),
        super::SelectedSummaryWrite::ClearSelection,
        None,
        false,
    )
    .expect("scheduling selected cleanup cannot fail");
}

fn clear_preoperation_selection(conn: &Connection) -> Result<()> {
    super::selected_summary_write(
        super::SelectedSummaryWriteTarget::Now(conn),
        super::SelectedSummaryWrite::ClearSelection,
        None,
        false,
    )
}

/// Tests that deliberately replace selected mount rows must remove their guards.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn drop_selected_mount_guards_for_test(conn: &Connection) -> Result<()> {
    conn.execute_batch(DROP_SELECTED_MOUNT_GUARDS_SQL)?;
    Ok(())
}

/// The mounts a request may bind into, restored to the whole selection.
///
/// Every membership read that turns a name into a set of blobs joins
/// `temp.selected_resolution_scope_mounts`, so the scope is not an optional
/// predicate a reader can forget: it is the only route from a name to a mount.
/// The default content is the whole selection, which is what a reverse request
/// and every non-Rust request need. A forward Rust request narrows it to its
/// own crate's dependency closure for the length of that request and this
/// statement puts it back.
pub(super) const RESET_SELECTED_RESOLUTION_SCOPE_SQL: &str = r#"
DELETE FROM temp.selected_resolution_scope_mounts;
INSERT INTO temp.selected_resolution_scope_mounts(mount_ordinal)
SELECT mount_ordinal FROM temp.selected_resolution_mounts;
"#;

pub(super) const SELECTED_MOUNT_PAGE_ROWS: usize = 256;

/// One index seek of the selection's path key. The temp table declares
/// `UNIQUE(storage_language, persisted_relative_path)`, so at most one row
/// matches and SQLite reads it through that index.
const SELECTED_MOUNT_ORDINAL_BY_PATH_SQL: &str = r#"
SELECT mounts.mount_ordinal
FROM temp.selected_resolution_mounts AS mounts
WHERE mounts.storage_language = ?1 AND mounts.persisted_relative_path = ?2
"#;

#[doc(hidden)]
pub const SELECTED_LANGUAGE_AUTHORITY_SQL: &str = r#"
SELECT languages.storage_language, languages.semantic_language,
       languages.expected_producer_epoch,
       selected.workspace_id, selected.generation, selected.revision,
       revisions.revision, COALESCE(epochs.generation, 0), active.producer_epoch
FROM temp.selected_resolution_languages AS languages
LEFT JOIN temp.selected_workspace_revisions AS selected
  ON selected.lang = languages.storage_language
LEFT JOIN main.workspace_revisions AS revisions
  ON revisions.workspace_id = selected.workspace_id
 AND revisions.lang = selected.lang
 AND revisions.generation = selected.generation
 AND revisions.revision = selected.revision
LEFT JOIN main.analysis_epochs AS epochs
  ON epochs.lang = languages.storage_language
LEFT JOIN main.resolution_producer_epochs AS active
  ON active.lang = languages.storage_language
ORDER BY languages.storage_language
"#;

#[doc(hidden)]
pub const SELECTED_MASK_PAGE_INITIAL_SQL: &str = r#"
SELECT masks.persisted_relative_path, masks.intent
FROM temp.selected_resolution_overlay_masks AS masks
WHERE masks.storage_language = ?1
ORDER BY masks.persisted_relative_path
LIMIT 256
"#;

#[doc(hidden)]
pub const SELECTED_MASK_PAGE_CONTINUATION_SQL: &str = r#"
SELECT masks.persisted_relative_path, masks.intent
FROM temp.selected_resolution_overlay_masks AS masks
WHERE masks.storage_language = ?1 AND masks.persisted_relative_path > ?2
ORDER BY masks.persisted_relative_path
LIMIT 256
"#;

#[doc(hidden)]
pub const SELECTED_MASK_BASE_SQL: &str = r#"
SELECT files.file_version_id, files.blob_oid, files.projection_digest
FROM temp.selected_workspace_file_versions AS files
WHERE files.lang = ?1 AND files.rel_path = ?2
ORDER BY files.valid_from
LIMIT 2
"#;

fn selected_mount_status_counts() -> String {
    RESOLUTION_MANIFEST_COUNT_COLUMNS
        .iter()
        .map(|column| format!("interiors.{column}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn selected_mount_status_joins(mount_alias: &str, language_column: &str) -> String {
    format!(
        "LEFT JOIN main.blobs AS blobs\n\
           ON blobs.blob_oid = {mount_alias}.blob_oid\n\
          AND blobs.lang = {mount_alias}.{language_column}\n\
          AND blobs.parse_variant = {mount_alias}.parse_variant\n\
         LEFT JOIN main.blob_meta AS meta\n\
           ON meta.blob_id = blobs.id\n\
          AND meta.lang = blobs.lang\n\
          AND EXISTS (\n\
            SELECT 1 FROM main.source_fact_readiness AS visibility\n\
            WHERE visibility.blob_id = blobs.id AND visibility.available = 1\n\
          )\n\
         LEFT JOIN main.resolution_fragment_interiors AS interiors\n\
           ON interiors.blob_id = blobs.id"
    )
}

#[doc(hidden)]
pub fn selected_mount_status_sql(continuation: bool) -> &'static str {
    static INITIAL_SQL: OnceLock<String> = OnceLock::new();
    static CONTINUATION_SQL: OnceLock<String> = OnceLock::new();
    let cell = if continuation {
        &CONTINUATION_SQL
    } else {
        &INITIAL_SQL
    };
    cell.get_or_init(|| {
        let counts = selected_mount_status_counts();
        let status_joins = selected_mount_status_joins("files", "lang");
        let sql = format!(
            "SELECT files.workspace_id, files.revision, files.file_version_id,
                    files.valid_from, files.lang, files.generation, files.rel_path, files.blob_oid,
                    files.projection_digest, blobs.id, blobs.generation,
                    meta.is_complete,
                    interiors.lang, interiors.semantic_language,
                    interiors.producer_epoch, interiors.interior_digest,
                    interiors.publication_state, interiors.logical_rows,
                    interiors.payload_bytes, {counts}
             FROM temp.selected_resolution_languages AS languages
             CROSS JOIN temp.selected_workspace_file_versions AS files
               ON files.lang = languages.storage_language
             LEFT JOIN temp.selected_resolution_overlay_masks AS masks
               ON masks.storage_language = files.lang
              AND masks.persisted_relative_path = files.rel_path
             {status_joins}
             WHERE languages.storage_language = ?1
               AND masks.storage_language IS NULL
               {continuation_predicate}
             ORDER BY files.rel_path, files.valid_from
             LIMIT {SELECTED_MOUNT_PAGE_ROWS}",
            continuation_predicate = if continuation {
                "AND (files.rel_path, files.valid_from) > (?2, ?3)"
            } else {
                ""
            },
        );
        #[cfg(any(test, feature = "test-support"))]
        note_selected_static_sql_capacity(if continuation { 2 } else { 1 }, sql.capacity());
        sql
    })
}

#[doc(hidden)]
pub fn selected_content_mount_status_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let counts = selected_mount_status_counts();
        let status_joins = selected_mount_status_joins("requests", "storage_language");
        let sql = format!(
            "SELECT requests.storage_language, requests.generation,
                    requests.persisted_relative_path, requests.blob_oid,
                    requests.projection_digest, blobs.id, blobs.generation,
                    meta.is_complete,
                    interiors.lang, interiors.semantic_language,
                    interiors.producer_epoch, interiors.interior_digest,
                    interiors.publication_state, interiors.logical_rows,
                    interiors.payload_bytes, {counts}
             FROM temp.selected_resolution_content_mounts AS requests
             {status_joins}
             ORDER BY requests.storage_language, requests.persisted_relative_path"
        );
        #[cfg(any(test, feature = "test-support"))]
        note_selected_static_sql_capacity(3, sql.capacity());
        sql
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionLanguage {
    #[doc(hidden)]
    pub storage_language: String,
    semantic_language: Language,
    expected_producer_epoch: &'static str,
}

impl SelectedResolutionLanguage {
    #[doc(hidden)]
    pub fn new(storage_language: impl Into<String>, semantic_language: Language) -> Self {
        let storage_language = storage_language.into();
        assert!(
            !storage_language.is_empty(),
            "selected resolution storage language must not be empty"
        );
        assert_ne!(
            semantic_language,
            Language::None,
            "selected resolution semantic language must be analyzable"
        );
        Self {
            storage_language,
            semantic_language,
            expected_producer_epoch: resolution_bundle_epoch(semantic_language),
        }
    }

    #[doc(hidden)]
    pub fn with_epoch(
        storage_language: impl Into<String>,
        semantic_language: Language,
        expected_producer_epoch: &'static str,
    ) -> Self {
        let mut language = Self::new(storage_language, semantic_language);
        language.expected_producer_epoch = expected_producer_epoch;
        language
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub const fn semantic_language(&self) -> Language {
        self.semantic_language
    }
}

/// A persisted resolution interior mounted for an exact content OID while a
/// selected overlay replaces the workspace revision's path. The projection
/// digest is derived from structured workspace rows at construction time;
/// callers cannot supply an opaque digest or fragment identity.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionContentMountRequest {
    #[doc(hidden)]
    pub publication: super::resolution_publication::ResolutionContentWitness,
    storage_language: String,
    generation: GenerationId,
    file: WorkspaceFileRow,
    projection_digest: [u8; 32],
    #[doc(hidden)]
    pub overlay_authority: Option<SelectedResolutionOverlayAuthority>,
}

impl SelectedResolutionContentMountRequest {
    #[doc(hidden)]
    pub fn publication(&self) -> &super::resolution_publication::ResolutionContentWitness {
        &self.publication
    }

    fn publication_digest(&self) -> [u8; 32] {
        let witness = &self.publication;
        let owner = witness.owner();
        let mut hash = CanonicalHasher::new(b"bifrost-content-mount-publication:v1");
        hash.field("workspace", owner.workspace_id.as_str().as_bytes());
        hash.field("language", owner.lang.as_bytes());
        hash.field("generation", &owner.generation.get().to_be_bytes());
        hash.field("revision", &owner.revision.to_be_bytes());
        hash.field("blob_id", &witness.blob_id().to_be_bytes());
        hash.field("blob_oid", witness.blob_oid().as_bytes());
        if witness.key.variant != super::ParseVariant::Empty {
            hash.field("parse_variant", witness.key.variant.as_bytes());
        }
        hash.field("manifest", &witness.manifest_digest());
        hash.field("producer", witness.producer_epoch().as_bytes());
        hash.field("logical_rows", &witness.logical_rows().to_be_bytes());
        hash.field("payload_bytes", &witness.payload_bytes().to_be_bytes());
        let super::resolution_publication::ResolutionContentInput::Parsed {
            semantic_language, ..
        } = witness.input()
        else {
            unreachable!("ordinary content constructor accepts only parsed witnesses")
        };
        for (index, count) in witness.manifest_counts().values().iter().enumerate() {
            super::resolution::hash_manifest_count(
                &mut hash,
                "count",
                *semantic_language,
                index,
                *count,
            );
        }
        hash.field(
            "semantic_language",
            semantic_language.config_label().as_bytes(),
        );
        hash.finish()
    }

    fn validate_publication(
        &self,
        conn: &Connection,
        owner: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Option<StagedSelection>> {
        use super::resolution_publication::{
            ResolutionContentInput, ResolutionContentPublicationOutcome,
        };

        if cancellation.is_cancelled() {
            return Ok(Some(StagedSelection::Cancelled));
        }
        let witness = &self.publication;
        if witness.owner() != owner {
            return Ok(Some(StagedSelection::Stale(
                SelectedResolutionStale::WorkspaceRevision {
                    storage_language: self.storage_language.clone(),
                },
            )));
        }
        if let Some(outcome) = super::resolution_publication::validate_owner_conn(
            conn,
            owner,
            witness.producer_epoch(),
        )? {
            return Ok(Some(match outcome {
                ResolutionContentPublicationOutcome::Cancelled => StagedSelection::Cancelled,
                ResolutionContentPublicationOutcome::Stale(stale) => StagedSelection::Stale(stale),
                ResolutionContentPublicationOutcome::Unavailable(unavailable) => {
                    StagedSelection::Unavailable(unavailable)
                }
                ResolutionContentPublicationOutcome::Ready(_) => {
                    unreachable!("owner validation does not publish content")
                }
            }));
        }
        let columns = RESOLUTION_MANIFEST_COUNT_COLUMNS
            .iter()
            .map(|column| format!("manifest.{column}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql=format!("SELECT manifest.interior_digest,manifest.producer_epoch,manifest.logical_rows,
            manifest.payload_bytes,manifest.semantic_language,{columns}
            FROM blobs AS blob JOIN resolution_fragment_interiors AS manifest ON manifest.blob_id=blob.id
            JOIN blob_meta AS meta ON meta.blob_id=blob.id AND meta.is_complete=1
            JOIN source_fact_readiness AS source ON source.blob_id=blob.id AND source.available=1
            JOIN workspace_resolution_content_roots AS root ON root.blob_id=blob.id
            WHERE blob.id=?1 AND blob.blob_oid=?2 AND blob.lang=?3 AND blob.generation=?4 AND blob.parse_variant=?7
            AND manifest.lang=?3 AND manifest.publication_state='complete'
            AND root.workspace_id=?5 AND root.lang=?3 AND root.generation=?4 AND root.revision=?6");
        let actual = conn
            .prepare_cached(&sql)?
            .query_row(
                params![
                    witness.blob_id(),
                    witness.blob_oid().to_string(),
                    owner.lang,
                    owner.generation.get(),
                    owner.workspace_id.as_str(),
                    owner.revision,
                    witness.key.variant
                ],
                |row| {
                    let digest: Vec<u8> = row.get(0)?;
                    let producer: String = row.get(1)?;
                    let logical: u64 = row.get(2)?;
                    let payload: u64 = row.get(3)?;
                    let semantic: String = row.get(4)?;
                    let mut counts = [0; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()];
                    for (index, count) in counts.iter_mut().enumerate() {
                        *count = row.get::<_, u64>(index + 5)?;
                    }
                    Ok((digest, producer, logical, payload, semantic, counts))
                },
            )
            .optional()?;
        if cancellation.is_cancelled() {
            return Ok(Some(StagedSelection::Cancelled));
        }
        if actual.is_none() {
            let (blob_exists, state, parsed_ready):(bool,Option<String>,bool)=conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM blobs WHERE id=?1),
                    (SELECT publication_state FROM resolution_fragment_interiors WHERE blob_id=?1),
                    EXISTS(SELECT 1 FROM blob_meta AS meta JOIN source_fact_readiness AS source ON source.blob_id=meta.blob_id
                        WHERE meta.blob_id=?1 AND meta.is_complete=1 AND source.available=1)",
                [witness.blob_id()], |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
            let unavailable = if !blob_exists {
                Some(SelectedResolutionUnavailable::MissingBlob {
                    storage_language: self.storage_language.clone(),
                    persisted_relative_path: self.file.rel_path.clone(),
                })
            } else if state.is_none() {
                Some(SelectedResolutionUnavailable::MissingInterior {
                    storage_language: self.storage_language.clone(),
                    persisted_relative_path: self.file.rel_path.clone(),
                })
            } else if state.as_deref() != Some("complete") {
                Some(SelectedResolutionUnavailable::IncompleteInterior {
                    storage_language: self.storage_language.clone(),
                    persisted_relative_path: self.file.rel_path.clone(),
                })
            } else if !parsed_ready {
                Some(SelectedResolutionUnavailable::IncompleteParsedBlob {
                    storage_language: self.storage_language.clone(),
                    persisted_relative_path: self.file.rel_path.clone(),
                })
            } else {
                None
            };
            if let Some(unavailable) = unavailable {
                return Ok(Some(StagedSelection::Unavailable(unavailable)));
            }
        }
        let ResolutionContentInput::Parsed {
            semantic_language, ..
        } = witness.input()
        else {
            unreachable!()
        };
        if actual.is_some_and(|(digest, producer, logical, payload, semantic, counts)| {
            digest.as_slice() == witness.manifest_digest()
                && producer == witness.producer_epoch()
                && logical == witness.logical_rows()
                && payload == witness.payload_bytes()
                && semantic == semantic_language.config_label()
                && counts.as_slice() == witness.manifest_counts().values()
        }) {
            Ok(None)
        } else {
            Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                    storage_language: self.storage_language.clone(),
                    persisted_relative_path: self.file.rel_path.clone(),
                },
            )))
        }
    }

    fn overlay_authority_columns(&self) -> (i64, Option<&[u8; 32]>) {
        match &self.overlay_authority {
            None => (0, None),
            Some(SelectedResolutionOverlayAuthority::LiveOverlay { content_digest }) => {
                (1, Some(content_digest))
            }
            Some(SelectedResolutionOverlayAuthority::Counterfactual {
                base_content_digest,
            }) => (2, Some(base_content_digest)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new(
        publication: super::resolution_publication::ResolutionContentWitness,
        file: WorkspaceFileRow,
        path_symbols: Vec<PathSymbolRow>,
        package_files: Vec<WorkspacePackageFileRow>,
        package_edges: Vec<WorkspacePackageEdgeRow>,
        anchors: Vec<WorkspaceAnchorRow>,
    ) -> Self {
        use super::resolution_publication::ResolutionContentInput;
        let ResolutionContentInput::Parsed {
            key,
            semantic_language,
        } = publication.input()
        else {
            panic!("ordinary content mounts require published parsed content");
        };
        assert_eq!(
            key.oid, file.blob_oid,
            "parsed publication input has the mounted source OID"
        );
        assert_eq!(
            publication.blob_oid(),
            file.blob_oid,
            "published blob owns the mounted source OID"
        );
        assert!(
            publication.producer_epoch() == resolution_bundle_epoch(*semantic_language)
                || (*semantic_language == Language::CSharp
                    && publication.producer_epoch()
                        == super::resolution::csharp_trial_bundle_epoch()),
            "parsed publication has a current code-owned semantic producer"
        );
        let storage_language = publication.owner().lang.clone();
        let generation = publication.owner().generation;
        assert!(
            !storage_language.is_empty(),
            "a content mount needs a storage language"
        );
        assert!(
            !file.rel_path.is_empty(),
            "a content mount needs a persisted relative path"
        );
        let mut path_symbol_keys = BTreeSet::new();
        for row in &path_symbols {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount path-symbol row belongs to a foreign path"
            );
            assert_eq!(
                row.blob_oid, file.blob_oid,
                "content mount path-symbol OID does not match the file OID"
            );
            assert!(
                path_symbol_keys.insert((row.exact_fqn.as_str(), row.kind)),
                "content mount path-symbol natural key repeats"
            );
        }
        let mut package_file_keys = BTreeSet::new();
        for row in &package_files {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount package-file row belongs to a foreign path"
            );
            assert!(
                package_file_keys.insert(row.package_name.as_str()),
                "content mount package-file natural key repeats"
            );
        }
        let mut edge_keys = BTreeSet::new();
        for row in &package_edges {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount package-edge row belongs to a foreign path"
            );
            assert_ne!(
                row.parent_package_name, row.child_package_name,
                "content mount package edge cannot be self-referential"
            );
            assert!(
                edge_keys.insert((
                    row.parent_package_name.as_str(),
                    row.child_package_name.as_str(),
                )),
                "content mount package-edge natural key repeats"
            );
        }
        let mut anchor_keys = BTreeSet::new();
        for row in &anchors {
            assert_eq!(
                row.rel_path, file.rel_path,
                "content mount anchor row belongs to a foreign path"
            );
            assert!(
                anchor_keys.insert(row.anchor),
                "content mount anchor natural key repeats"
            );
        }
        let projection_digest = selected_workspace_file_projection_digest(
            &file,
            &path_symbols,
            &package_files,
            &package_edges,
            &anchors,
        );
        Self {
            publication,
            storage_language,
            generation,
            file,
            projection_digest,
            overlay_authority: None,
        }
    }

    #[doc(hidden)]
    pub fn with_live_overlay_content_digest(self, content_digest: [u8; 32]) -> Self {
        self.with_overlay_authority(SelectedResolutionOverlayAuthority::LiveOverlay {
            content_digest,
        })
    }

    #[doc(hidden)]
    pub fn with_counterfactual_base_content_digest(self, base_content_digest: [u8; 32]) -> Self {
        self.with_overlay_authority(SelectedResolutionOverlayAuthority::Counterfactual {
            base_content_digest,
        })
    }

    fn with_overlay_authority(mut self, authority: SelectedResolutionOverlayAuthority) -> Self {
        assert!(
            self.overlay_authority.replace(authority).is_none(),
            "a content mount cannot have two overlay authorities"
        );
        self
    }

    pub(crate) fn storage_language(&self) -> &str {
        &self.storage_language
    }

    pub(crate) const fn generation(&self) -> GenerationId {
        self.generation
    }

    #[doc(hidden)]
    pub fn persisted_relative_path(&self) -> &str {
        &self.file.rel_path
    }

    #[doc(hidden)]
    pub const fn blob_oid(&self) -> Oid {
        self.file.blob_oid
    }

    pub(crate) const fn projection_digest(&self) -> [u8; 32] {
        self.projection_digest
    }

    #[doc(hidden)]
    pub fn overlay_authority(&self) -> Option<&SelectedResolutionOverlayAuthority> {
        self.overlay_authority.as_ref()
    }

    /// Use the persisted mount when a validated Rust editor buffer supplies
    /// the same source that the selected revision already publishes.
    fn matches_published_rust_source(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        use super::resolution_publication::ResolutionContentInput;
        if !matches!(
            self.overlay_authority(),
            Some(SelectedResolutionOverlayAuthority::LiveOverlay { .. })
        ) || self.publication.owner() != snapshot
            || !matches!(&self.publication.input, ResolutionContentInput::Parsed { key, semantic_language: Language::Rust } if key.variant.as_bytes().is_empty())
        {
            return Ok(false);
        }
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        let matched: bool = conn
            .prepare_cached(
                "SELECT EXISTS(
                SELECT 1 FROM main.workspace_file_versions
                WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                  AND input_kind='source' AND rel_path=?3 AND blob_oid=?4
                  AND valid_from<=?5 AND (valid_until IS NULL OR ?5<valid_until)
            )",
            )?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    self.persisted_relative_path(),
                    self.blob_oid().to_string(),
                    snapshot.revision
                ],
                |row| row.get(0),
            )?;
        Ok(matched
            && self
                .validate_publication(conn, snapshot, cancellation)?
                .is_none())
    }
}

// Native resolution observes more than the materialized Rust unit selection:
// fragments, mounts and lazy publications still require a database-wide witness.
// Do not substitute the narrower workspace-selection epoch here (#13416).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MainPublicationStamp {
    main_data_version: i64,
    main_schema_version: i64,
    temp_schema_version: i64,
}

fn main_publication_stamp(conn: &Connection) -> Result<MainPublicationStamp> {
    Ok(MainPublicationStamp {
        main_data_version: conn
            .prepare_cached("PRAGMA main.data_version")?
            .query_row([], |row| row.get(0))?,
        main_schema_version: conn
            .prepare_cached(super::MAIN_SCHEMA_VERSION_SQL)?
            .query_row([], |row| row.get(0))?,
        temp_schema_version: conn
            .prepare_cached(super::TEMP_SCHEMA_VERSION_SQL)?
            .query_row([], |row| row.get(0))?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionMaskedBase {
    file_version_id: i64,
    blob_oid: Oid,
    projection_digest: [u8; 32],
}

impl SelectedResolutionMaskedBase {
    pub(crate) const fn file_version_id(&self) -> i64 {
        self.file_version_id
    }

    pub(crate) const fn blob_oid(&self) -> Oid {
        self.blob_oid
    }

    pub(crate) const fn projection_digest(&self) -> [u8; 32] {
        self.projection_digest
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionOverlayMaskState {
    storage_language: String,
    #[doc(hidden)]
    pub persisted_relative_path: String,
    intent: SelectedResolutionOverlayIntent,
    #[doc(hidden)]
    pub masked_base: Option<SelectedResolutionMaskedBase>,
    expected_transient_replacement_count: u32,
}

impl SelectedResolutionOverlayMaskState {
    pub(crate) fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub fn persisted_relative_path(&self) -> &str {
        &self.persisted_relative_path
    }

    #[doc(hidden)]
    pub const fn masked_base(&self) -> Option<&SelectedResolutionMaskedBase> {
        self.masked_base.as_ref()
    }

    pub(crate) const fn intent(&self) -> SelectedResolutionOverlayIntent {
        self.intent
    }

    pub(crate) const fn expected_transient_replacement_count(&self) -> u32 {
        self.expected_transient_replacement_count
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionLanguageState {
    storage_language: String,
    semantic_language: Language,
    workspace_id: String,
    #[doc(hidden)]
    pub generation: i64,
    #[doc(hidden)]
    pub revision: i64,
    #[doc(hidden)]
    pub expected_base_mount_count: usize,
    #[doc(hidden)]
    pub masked_base_mount_count: usize,
    #[doc(hidden)]
    pub expected_unmasked_mount_count: usize,
}

impl SelectedResolutionLanguageState {
    pub(crate) fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub const fn semantic_language(&self) -> Language {
        self.semantic_language
    }

    /// The exact workspace snapshot this language is selected at.
    #[doc(hidden)]
    pub fn snapshot_id(&self) -> super::WorkspaceSnapshotId {
        super::WorkspaceSnapshotId {
            workspace_id: super::WorkspaceId(self.workspace_id.clone()),
            lang: self.storage_language.clone(),
            generation: super::GenerationId::from_persisted(self.generation),
            revision: self.revision,
        }
    }

    pub(crate) fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    #[doc(hidden)]
    pub const fn generation(&self) -> i64 {
        self.generation
    }

    #[doc(hidden)]
    pub const fn revision(&self) -> i64 {
        self.revision
    }

    #[doc(hidden)]
    pub const fn expected_base_mount_count(&self) -> usize {
        self.expected_base_mount_count
    }

    #[doc(hidden)]
    pub const fn masked_base_mount_count(&self) -> usize {
        self.masked_base_mount_count
    }

    #[doc(hidden)]
    pub const fn expected_unmasked_mount_count(&self) -> usize {
        self.expected_unmasked_mount_count
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedResolutionMountRecord {
    #[doc(hidden)]
    pub ordinal: SelectedResolutionMountOrdinal,
    /// The mount's content key: what its `BindingFragmentId` used to be.
    ///
    /// A `BindingFragmentId` is the mount ordinal now, which is a property of
    /// this selection rather than of the blob, so the value the selection
    /// fingerprint hashes and the interior cache keys on lives here.
    pub(crate) fragment_digest: SelectedResolutionFragmentDigest,
    workspace_id: String,
    revision: i64,
    #[doc(hidden)]
    pub generation: i64,
    #[doc(hidden)]
    pub file_version_id: Option<i64>,
    #[doc(hidden)]
    pub storage_language: String,
    #[doc(hidden)]
    pub semantic_language: Language,
    #[doc(hidden)]
    pub persisted_relative_path: String,
    #[doc(hidden)]
    pub blob_id: i64,
    #[doc(hidden)]
    pub blob_oid: Oid,
    projection_digest: [u8; 32],
    #[doc(hidden)]
    pub interior_digest: [u8; 32],
    producer_epoch: String,
    #[doc(hidden)]
    pub manifest_counts: ResolutionManifestCounts,
    logical_rows: u64,
    payload_bytes: u64,
    // Request metadata for this blob, never persisted with the mount. Staged
    // records have not read presence yet; unknown must still query binders.
    closure_members_present: Option<bool>,
}

/// Request-owned memo. Only explicit ordinal/path reads add records; warm
/// operation construction leaves it empty and reader checkin never owns it.
#[derive(Default)]
#[doc(hidden)]
pub struct RequestedResolutionMountRows {
    paths: RefCell<HashMap<(String, String), Option<SelectedResolutionMountOrdinal>>>,
    records: RefCell<
        HashMap<SelectedResolutionMountOrdinal, std::sync::Arc<SelectedResolutionMountRecord>>,
    >,
}

fn selected_mount_record_columns() -> &'static str {
    static COLUMNS: OnceLock<String> = OnceLock::new();
    COLUMNS.get_or_init(|| {
        let sql = format!("mount_ordinal,fragment_id,workspace_id,revision,generation,file_version_id,storage_language,semantic_language,persisted_relative_path,blob_id,blob_oid,projection_digest,interior_digest,producer_epoch,logical_rows,payload_bytes,{},EXISTS(SELECT 1 FROM main.resolution_closure_members member WHERE member.blob_id=temp.selected_resolution_mounts.blob_id)", RESOLUTION_MANIFEST_COUNT_COLUMNS.join(","));
        #[cfg(any(test, feature = "test-support"))]
        note_selected_static_sql_capacity(4, sql.capacity());
        sql
    })
}

pub(in crate::analyzer::store) fn decode_selected_mount_record(
    row: &rusqlite::Row<'_>,
) -> Result<SelectedResolutionMountRecord> {
    let mut counts = [0_u64; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()];
    for (index, count) in counts.iter_mut().enumerate() {
        *count = nonnegative_u64(row.get(16 + index)?, "selected manifest count")?;
    }
    let semantic_label: String = row.get(7)?;
    let semantic_language = Language::from_config_label(&semantic_label).ok_or_else(|| {
        StoreError::corrupt(format!("unknown selected language {semantic_label:?}"))
    })?;
    validate_selected_mount_counts(semantic_language, &counts)?;
    Ok(SelectedResolutionMountRecord {
        ordinal: SelectedResolutionMountOrdinal::new(
            u32::try_from(row.get::<_, i64>(0)?)
                .map_err(|_| StoreError::corrupt("selected mount ordinal exceeds u32"))?,
        ),
        fragment_digest: SelectedResolutionFragmentDigest::new(parse_digest_blob(
            row.get(1)?,
            "selected fragment digest",
        )?),
        workspace_id: row.get(2)?,
        revision: row.get(3)?,
        generation: row.get(4)?,
        file_version_id: row.get(5)?,
        storage_language: row.get(6)?,
        semantic_language,
        persisted_relative_path: row.get(8)?,
        blob_id: row.get(9)?,
        blob_oid: parse_oid(&row.get::<_, String>(10)?, "selected blob OID")?,
        projection_digest: parse_digest_blob(row.get(11)?, "selected projection digest")?,
        interior_digest: parse_digest_blob(row.get(12)?, "selected interior digest")?,
        producer_epoch: row.get(13)?,
        logical_rows: nonnegative_u64(row.get(14)?, "selected logical rows")?,
        payload_bytes: nonnegative_u64(row.get(15)?, "selected payload bytes")?,
        manifest_counts: ResolutionManifestCounts::from_array(counts),
        closure_members_present: Some(row.get(16 + RESOLUTION_MANIFEST_COUNT_COLUMNS.len())?),
    })
}

fn validate_selected_mount_counts(
    language: Language,
    counts: &[u64; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()],
) -> Result<()> {
    for (index, count) in counts.iter().enumerate() {
        if !super::resolution::resolution_count_applies(language, index) && *count != 0 {
            return Err(StoreError::corrupt(
                "inapplicable resolution family has a nonzero count",
            ));
        }
    }
    Ok(())
}

impl RequestedResolutionMountRows {
    pub(crate) fn known_record(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Option<std::sync::Arc<SelectedResolutionMountRecord>> {
        self.records.borrow().get(&ordinal).cloned()
    }

    /// Populate only the current query's explicitly nominated mount rows in
    /// one read. The request-owned memo is shared with ordinary point readers.
    pub(crate) fn prefetch_ordinals(
        &self,
        conn: &Connection,
        ordinals: &[SelectedResolutionMountOrdinal],
    ) -> Result<()> {
        let mut missing = ordinals
            .iter()
            .copied()
            .filter(|ordinal| !self.records.borrow().contains_key(ordinal))
            .collect::<Vec<_>>();
        missing.sort_unstable();
        missing.dedup();
        if missing.is_empty() {
            return Ok(());
        }
        let sql = format!(
            "SELECT {} FROM temp.selected_resolution_mounts WHERE mount_ordinal IN (SELECT value FROM json_each(?1))",
            selected_mount_record_columns()
        );
        let keys = super::resolution::json_array(missing.iter().map(|ordinal| ordinal.get()));
        let mut statement = conn.prepare_cached(&sql)?;
        let mut rows = statement.query([keys])?;
        while let Some(row) = rows.next()? {
            let record = std::sync::Arc::new(decode_selected_mount_record(row)?);
            self.records.borrow_mut().insert(record.ordinal(), record);
        }
        Ok(())
    }

    pub(crate) fn by_ordinal(
        &self,
        conn: &Connection,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<Option<std::sync::Arc<SelectedResolutionMountRecord>>> {
        if let Some(record) = self.records.borrow().get(&ordinal) {
            return Ok(Some(record.clone()));
        }
        let mut statement =
            conn.prepare_cached(super::selected_read::queries::common::MOUNT_BY_ORDINAL_SQL)?;
        let mut rows = statement.query([i64::from(ordinal.get())])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let record = std::sync::Arc::new(decode_selected_mount_record(row)?);
        assert_eq!(
            record.ordinal(),
            ordinal,
            "requested ordinal returns its own row"
        );
        self.records.borrow_mut().insert(ordinal, record.clone());
        Ok(Some(record))
    }

    pub(crate) fn by_path(
        &self,
        conn: &Connection,
        language: &str,
        path: &str,
    ) -> Result<Option<std::sync::Arc<SelectedResolutionMountRecord>>> {
        let key = (language.to_owned(), path.to_owned());
        if let Some(record) = self.paths.borrow().get(&key) {
            return Ok(record.map(|ordinal| {
                self.records
                    .borrow()
                    .get(&ordinal)
                    .expect("memoized path has its mount record")
                    .clone()
            }));
        }
        let mut statement =
            conn.prepare_cached(super::selected_read::queries::common::STORAGE_MOUNT_BY_PATH_SQL)?;
        let mut rows = statement.query(params![language, path])?;
        let Some(row) = rows.next()? else {
            self.paths.borrow_mut().insert(key, None);
            return Ok(None);
        };
        let record = std::sync::Arc::new(decode_selected_mount_record(row)?);
        self.records
            .borrow_mut()
            .insert(record.ordinal(), record.clone());
        self.paths.borrow_mut().insert(key, Some(record.ordinal()));
        Ok(Some(record))
    }
}

impl SelectedResolutionMountRecord {
    #[doc(hidden)]
    pub const fn ordinal(&self) -> SelectedResolutionMountOrdinal {
        self.ordinal
    }

    /// The mount's runtime fragment, which is its ordinal.
    #[doc(hidden)]
    pub fn fragment_id(&self) -> BindingFragmentId {
        BindingFragmentId::at_ordinal(self.ordinal.get())
    }

    /// The mount's content key, which keys the interior cache and the
    /// selection fingerprint.
    #[doc(hidden)]
    pub const fn fragment_digest(&self) -> SelectedResolutionFragmentDigest {
        self.fragment_digest
    }

    pub(crate) fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub(crate) const fn revision(&self) -> i64 {
        self.revision
    }

    #[doc(hidden)]
    pub const fn generation(&self) -> i64 {
        self.generation
    }

    #[doc(hidden)]
    pub const fn file_version_id(&self) -> Option<i64> {
        self.file_version_id
    }

    #[doc(hidden)]
    pub fn storage_language(&self) -> &str {
        &self.storage_language
    }

    #[doc(hidden)]
    pub const fn semantic_language(&self) -> Language {
        self.semantic_language
    }

    #[doc(hidden)]
    pub fn persisted_relative_path(&self) -> &str {
        &self.persisted_relative_path
    }

    #[doc(hidden)]
    pub const fn blob_id(&self) -> i64 {
        self.blob_id
    }

    pub(crate) fn may_have_closure_members(&self) -> bool {
        self.closure_members_present != Some(false)
    }

    #[doc(hidden)]
    pub const fn blob_oid(&self) -> Oid {
        self.blob_oid
    }

    pub(crate) const fn projection_digest(&self) -> [u8; 32] {
        self.projection_digest
    }

    #[doc(hidden)]
    pub const fn interior_digest(&self) -> [u8; 32] {
        self.interior_digest
    }

    pub(crate) fn producer_epoch(&self) -> &str {
        &self.producer_epoch
    }

    #[doc(hidden)]
    pub const fn manifest_counts(&self) -> &ResolutionManifestCounts {
        &self.manifest_counts
    }

    pub(crate) const fn logical_rows(&self) -> u64 {
        self.logical_rows
    }

    pub(crate) const fn payload_bytes(&self) -> u64 {
        self.payload_bytes
    }
}

pub use brokk_bifrost_store_api::selection::{
    MissingDefinitionReason, SelectedResolutionFallbackReason, SelectedResolutionOverlayAuthority,
    SelectedResolutionOverlayIntent, SelectedResolutionOverlayMask,
    SelectedResolutionRevalidationOutcome, SelectedResolutionStale, SelectedResolutionUnavailable,
};

/// Result of re-reading the exact selection after Main's data version moved.
///
/// `Ready` carries the current mount-inventory fingerprint, which callers
/// compare against the identity their operation was opened with. Drift that
/// leaves this fingerprint unchanged is an unrelated publication, not a stale
/// selection (#15515).
pub(super) enum CurrentSelectionFingerprint {
    Ready([u8; 32]),
    Stale(SelectedResolutionStale),
    Cancelled,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FORCE_SELECTION_FINGERPRINT_MISMATCH_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Simulate the exact selection moving, so the rejected-restore rollback and
/// latch contract stays covered when a data-version advance is not the cause.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_force_selection_fingerprint_mismatch_for_test(force: bool) {
    FORCE_SELECTION_FINGERPRINT_MISMATCH_FOR_TEST.with(|slot| slot.set(force));
}

#[doc(hidden)]
pub enum SelectedResolutionMountInventoryOutcome<'store> {
    Ready(Box<SelectedResolutionMountInventory<'store>>),
    Unavailable(SelectedResolutionUnavailable),
    Cancelled,
    Stale(SelectedResolutionStale),
}

/// Transaction visibility is separate from a typed domain outcome. A rollback
/// does not subtract SQLite's attempted writes from the freshness stamp.
#[doc(hidden)]
pub enum SelectedResolutionTempTransaction<T> {
    Commit(T),
    Rollback(T),
}

/// One value for the set of mounts a request may bind into.
///
/// The empty list is the whole selection, which is what the relation holds
/// until a forward Rust request narrows it and what it holds again afterwards.
/// A narrowed scope is the transitive dependency closure of its crate keys over
/// this selection, so the keys plus the selection identify the mounts exactly;
/// the selection's own fingerprint is the other half and travels beside this
/// one in `candidate_coverage_fingerprint`.
fn scope_identity_of(crate_keys: &[[u8; 32]]) -> [u8; 32] {
    let mut digest = CanonicalHasher::new(b"bifrost-selected-request-scope:v1");
    digest.sequence("crates", crate_keys, |digest, key| digest.value(key));
    digest.finish()
}

fn next_stage_request_identity() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        value.checked_add(1)
    })
    .expect("selected stage request identity space exhausted")
}

/// Source-content evidence for one overlay or stage host, kept in replay recipes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedContentComparison {
    pub path: Option<String>,
    pub main_oid: Option<String>,
    pub selected_oid: Option<String>,
    pub removed: bool,
}

impl SelectedContentComparison {
    fn recorded_sql_input(&self) -> (Option<&str>, Option<&str>, bool) {
        (
            self.path.as_deref(),
            self.selected_oid.as_deref().filter(|_| self.unchanged()),
            self.removed,
        )
    }

    pub fn unchanged(&self) -> bool {
        !self.removed
            && self.path.is_some()
            && self.main_oid.as_ref().is_some_and(|oid| {
                self.selected_oid.as_ref() == Some(oid) && Oid::from_str(oid).is_ok()
            })
    }
}

const REPLAY_ADMISSION_MEMO_ENTRY_CAP: usize = 256;
const REPLAY_ADMISSION_MEMO_BYTE_CAP: usize = 4 * 1024 * 1024;

type ReplayAdmissionInput = (Option<String>, Option<String>, bool);
type ReplayAdmissionKey = Vec<ReplayAdmissionInput>;

// The read snapshot pins Main. The other orthogonal primitive epochs fence
// TEMP DDL, savepoint rollbacks, accounted transactions, stage pauses,
// captured overlay inputs, and row mutations (including mutations that leave
// stage_content_epoch unchanged).
#[derive(Clone, Copy, PartialEq, Eq)]
struct ReplayAdmissionFence {
    temp_ddl_epoch: u64,
    temp_rollback_epoch: u64,
    temp_tx_commits: u64,
    stage_pause_epoch: u64,
    overlay_input_epoch: u64,
    binding_transaction_epoch: u64,
    read_snapshot_epoch: u64,
    staged_read_epoch: (u64, u64),
    total_changes: u64,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ReplayAdmissionMemoStats {
    fills: usize,
    hits: usize,
    bypasses: usize,
    refusals: usize,
}

struct ReplayAdmissionMemo {
    fence: Option<ReplayAdmissionFence>,
    empty_recorded: Option<std::rc::Rc<Vec<SelectedContentComparison>>>,
    recorded: HashMap<ReplayAdmissionKey, std::rc::Rc<Vec<SelectedContentComparison>>>,
    entry_cap: usize,
    byte_cap: usize,
    used_bytes: usize,
}

impl Default for ReplayAdmissionMemo {
    fn default() -> Self {
        Self {
            fence: None,
            empty_recorded: None,
            recorded: HashMap::default(),
            entry_cap: REPLAY_ADMISSION_MEMO_ENTRY_CAP,
            byte_cap: REPLAY_ADMISSION_MEMO_BYTE_CAP,
            used_bytes: 0,
        }
    }
}

impl ReplayAdmissionMemo {
    fn clear(&mut self) {
        self.fence = None;
        self.empty_recorded = None;
        self.recorded = HashMap::default();
        self.used_bytes = 0;
    }

    fn admit(
        &mut self,
        key: Option<&ReplayAdmissionKey>,
        rows: &Vec<SelectedContentComparison>,
    ) -> bool {
        // Charge allocated vector capacity plus each live string allocation.
        let mut bytes = rows
            .capacity()
            .saturating_mul(size_of::<SelectedContentComparison>());
        for row in rows {
            for field in [&row.path, &row.main_oid, &row.selected_oid]
                .into_iter()
                .flatten()
            {
                bytes = bytes.saturating_add(field.capacity());
            }
        }
        if let Some(key) = key {
            bytes = bytes.saturating_add(
                key.capacity()
                    .saturating_mul(size_of::<ReplayAdmissionInput>()),
            );
            for (path, oid, _) in key {
                for field in [path, oid].into_iter().flatten() {
                    bytes = bytes.saturating_add(field.capacity());
                }
            }
        }
        let entries = self.recorded.len() + usize::from(self.empty_recorded.is_some());
        if entries >= self.entry_cap || bytes > self.byte_cap - self.used_bytes {
            return false;
        }
        self.used_bytes += bytes;
        true
    }
}

#[derive(Clone)]
struct DeclaredRustRouteRecipe {
    routing: [u8; 32],
    selection: [u8; 32],
    scope: [u8; 32],
    stage: (u64, u64),
    configuration_content: Vec<SelectedContentComparison>,
}

#[doc(hidden)]
pub struct SelectedResolutionMountInventory<'store> {
    store_identity: usize,
    #[doc(hidden)]
    conn: ReaderGuard<'store>,
    pub(in crate::analyzer::store) retained_macro_frontier:
        RefCell<Option<Box<super::resolution_operation::RetainedMacroFrontier>>>,
    pub(in crate::analyzer::store) macro_reader_checkin: Cell<MacroReaderCheckin>,
    #[doc(hidden)]
    pub retained: Option<RetainedResolutionSelection>,
    requested_mounts: RequestedResolutionMountRows,
    enumerated_mounts: OnceCell<Vec<SelectedResolutionMountRecord>>,
    requested_languages: OnceCell<Vec<SelectedResolutionLanguageState>>,
    requested_masks: OnceCell<Vec<SelectedResolutionOverlayMaskState>>,
    rust_overlay_delta: OnceCell<
        Option<Arc<super::rust_crates::declaration_placements::RustOverlayPlacementDelta>>,
    >,
    #[doc(hidden)]
    pub mount_rebaser: RefCell<MountRebaser>,
    retention_authorized: Cell<bool>,
    stage_request_used: Cell<bool>,
    stage_request_identity: u64,
    /// Valid only while the same derivation-read transaction remains bound.
    derivation_binding: RefCell<Option<super::reader_binding::ReaderBinding>>,
    rust_membership_memo: RefCell<Option<RustMembershipMemo>>,
    /// The opening request's cancellation. Reader binding revalidates the
    /// selection after unrelated Main commits, and that reread must stop
    /// when the request does.
    cancellation: CancellationToken,
    /// Construction proof is request-local and never participates in retained entry identity.
    declared_rust_route_recipe: RefCell<Option<DeclaredRustRouteRecipe>>,
    project_overlay_oids: RefCell<Vec<(String, Option<String>)>>,
    replay_admission_memo: RefCell<ReplayAdmissionMemo>,
    #[cfg(test)]
    replay_admission_stats: RefCell<ReplayAdmissionMemoStats>,
    context_token_counter: Cell<u32>,
    stage_content_epoch: Cell<u64>,
    /// Capability-gated count of stage content commits performed under a
    /// `MacroFrontierStagingCap` (macro/include/capsule staging and restore).
    stage_macro_frontier_commits: Cell<u64>,
    /// Capability-gated count of stage content commits performed under a
    /// `DeriveHelperClosureCap` (`close_derive_helper_reasons`).
    stage_derive_helper_commits: Cell<u64>,
    /// Monotonic count of stage retractions (`rollback_since`, `clear_facts`,
    /// and uncommitted or unwinding staging/closure capability drops).
    stage_retraction_epoch: Cell<u64>,
    /// Version of arbitrary owned TEMP row writes. Staged read memos must
    /// distinguish them from publication commits and private request buffers.
    stage_direct_write_epoch: Cell<u64>,
    /// Successful direct writes confined to the scope relation.
    stage_scope_writes: Cell<u64>,
    /// Successful direct writes confined to reverse gap-candidate scratch rows.
    stage_gap_candidate_writes: Cell<u64>,
    /// Monotonic count of every committed accounted TEMP transaction.
    temp_tx_commits: Cell<u64>,
    /// Capability-gated subset of `temp_tx_commits` performed under a
    /// `MacroFrontierStagingCap`.
    macro_frontier_tx_commits: Cell<u64>,
    /// Capability-gated subset of `temp_tx_commits` performed under a
    /// `DeriveHelperClosureCap`.
    derive_helper_tx_commits: Cell<u64>,
    /// Capability-gated subset of `temp_tx_commits` performed by
    /// `with_context_publication_transaction`.
    context_publication_tx_commits: Cell<u64>,
    /// Monotonic count of TEMP savepoint rollbacks (explicit rollback, error,
    /// failed commit, or unwind in `SavepointRollback::drop`).
    temp_rollback_epoch: Cell<u64>,
    /// Monotonic count of `capture_project_overlay_oids` updates.
    overlay_input_epoch: Cell<u64>,
    /// Which mounts the request may currently bind into, as a value.
    ///
    /// Written by the scope relation's two writers and read by
    /// [`Self::scope_identity`]; see that method for why it is kept at all.
    scope_identity: Cell<[u8; 32]>,
    /// What this request has already asked the store about shared names.
    ///
    /// The inventory is built for one request and dropped with it (the
    /// retained half is the selection it carries, not this), so the table is
    /// bounded by the names one request meets, like the macro-walk memo.
    #[doc(hidden)]
    pub shared_names: super::resolution::SharedNameTable,
    /// The current crate stage's placement and membership answers; `None`
    /// outside a crate stage. See `rust_crate_access::CrateAccessMemo`.
    crate_access: RefCell<Option<super::resolution_operation::rust_crate_access::CrateAccessMemo>>,
    /// The current crate stage's checked publications; `None` outside a crate
    /// stage. See `resolution_authority::AuthorityValidations`.
    #[doc(hidden)]
    pub authority_validations: RefCell<Option<super::resolution_authority::AuthorityValidations>>,
    /// Published authority and identity answers touched by this one operation.
    #[doc(hidden)]
    pub authority_request_memo: RefCell<super::resolution_authority::AuthorityRequestMemo>,
    /// Published site rows touched by this one operation.
    site_row_memo: RefCell<super::resolution_lexical::SiteRowMemo>,
    /// Exact selected parser-unit projections for this one operation. The
    /// mount table is fixed after preparation; refusal only causes a reread.
    pub(super) selected_unit_read_memo: RefCell<SelectedUnitReadMemo>,
    /// The key includes the namespace classifier's module decisions, which
    /// may depend on the current stage. Persisted declaration rows are fixed.
    pub(super) selected_lexical_read_memo: RefCell<SelectedLexicalReadMemo>,
    /// Per-blob Rust import cfg and route-choice index. Sealed rows are fixed
    /// for this request; refusal or eviction rebuilds with the same builder.
    pub(super) rust_import_provenance:
        super::resolution_operation::rust_crate_access::SelectedRustImportProvenance,
    /// Raw forward candidate rows only. The source repeats all admission,
    /// visitor, cancellation and budget work on hits. The persisted SQL does
    /// not read stage rows, so stage writes do not invalidate its raw result.
    pub(super) forward_candidate_rows: RefCell<
        super::selected_read_memo::ExactReadMemo<
            super::resolution_lexical::ForwardCandidateReadKey,
            Vec<Vec<super::resolution_lexical::OfferedCandidateRow>>,
        >,
    >,
    /// Exact closed-reason pages at one stage read epoch. Every stage writer
    /// advances that epoch, including direct writes that later return errors.
    pub(super) closed_reason_reads: RefCell<ClosedReasonReadMemo>,
    // Durable recipes owned by this selected request, never pooled. Only found
    // recipes are kept; see read_stored_lookup_recipes.
    pub(super) identity_recipe_memo: RefCell<
        super::selected_read_memo::RequestReadCache<
            i64,
            crate::analyzer::resolution::ResolutionLookupSemanticRecipe,
        >,
    >,
    pub(super) python_receiver_rows: RefCell<PythonReceiverRows>,
    pub(super) python_unit_metadata:
        RefCell<super::selected_read_memo::RequestReadCache<i64, (Vec<u8>, String)>>,
    /// Complete header-read answers demanded by this query, never retained
    /// with the pooled selection. Mount rows do not change while this owner
    /// lives; scope writers invalidate this memo before changing its scope.
    path_endpoint_header_memo: RefCell<
        super::selected_read_memo::ExactReadMemo<
            super::resolution_lexical::PathEndpointHeaderReadKey,
            Vec<SelectedResolutionMountOrdinal>,
        >,
    >,
    /// One successful inventory query at an exact read stamp. This request
    /// may finish several point operations after private TEMP schema setup;
    /// the same unchanged stamp need not reread every mount for each finish.
    inventory_revalidation_memo: Cell<Option<SelectedResolutionReadStamp>>,
    /// Enabled only while a ReadySelectedResolution owns this inventory.
    /// One entry, replaced at the existing scope/stage read-memo boundary.
    operation_change_stamp: Option<Cell<Option<OperationChangeStamp>>>,
    /// Family occupancy is bounded by the fixed stage schema, never by hosts.
    /// Only the current scope/epochs are retained for this request.
    stage_family_occupancy: RefCell<StageFamilyOccupancyMemo>,
    /// Context tokens committed by this operation, whose rows live in its temp database.
    published_context_tokens: RefCell<HashSet<i64>>,
    /// The derive-helper gaps this operation has already decided; see
    /// `resolution_operation::rust_derive_helpers`.
    derive_helper_decisions:
        RefCell<super::resolution_operation::rust_derive_helpers::DeriveHelperDecisions>,
    /// Whether a crate stage holds a read transaction on this reader; see
    /// [`SelectedResolutionMountInventory::begin_stage_read`].
    stage_read: Cell<bool>,
    /// Between `pause_stage_read` and `resume_stage_read`: the stage committed
    /// on purpose, so autocommit then is not a rolled-back transaction.
    stage_paused: Cell<bool>,
    /// Monotonic count of `pause_stage_read` and `resume_stage_read` transitions
    /// while a stage read is active.
    stage_pause_epoch: Cell<u64>,
    /// True once an enclosing crate-stage read transaction was actually lost
    /// (rolled back by SQLite during an interrupted TEMP write or failed to
    /// COMMIT), distinct from an isolated TEMP savepoint rollback outside a
    /// stage transaction.
    stage_transaction_lost: Cell<bool>,
    gap_details_stage_stamp: Cell<Option<SelectedResolutionReadStamp>>,
    selected_rows_generation: Arc<AtomicU64>,
    binding_transaction_epoch: Cell<u64>,
    read_snapshot_epoch: Cell<u64>,
    /// The one full schema validation this inventory still stands behind: see
    /// [`SchemaLoan`]. Cleared around every DDL or non-DDL boundary fence.
    schema_loan: Cell<Option<SchemaLoan>>,
    /// Content-compared TEMP schema loan for scope-independent selected reads.
    /// Cleared around every TEMP DDL, arbitrary temp write, generic temp
    /// transaction, savepoint rollback, error, or unwind, never relying on
    /// `temp.schema_version` alone.
    selection_schema_loan: Cell<Option<SelectionSchemaLoan>>,
    /// Monotonic counter advanced on entry/exit of TEMP DDL / arbitrary schema
    /// mutation fences (`with_schema_mutation`, `initialize_accounted_temp_schema`,
    /// generic `with_owned_temp_write`, generic `with_owned_temp_transaction`,
    /// and unexpected schema changes or panics inside non-DDL boundaries).
    temp_ddl_epoch: Cell<u64>,
    /// Subset of `temp_ddl_epoch` accounted solely by successful lazy creation
    /// of the closed `FIXED_OPTIONAL_TEMP_FAMILIES` (`generic_formals` and
    /// `generic_formal_defaults`), whose absent and empty states answer alike.
    fixed_optional_ddl_epochs: Cell<u64>,
    /// Nesting depth of open TEMP DDL / arbitrary schema mutation fences.
    temp_ddl_depth: Cell<u32>,
    /// Nesting depth of open non-DDL transaction or scratch/stage DML fences
    /// (`begin/end/pause/resume_stage_read`, scope/gap-candidate writes, and
    /// pure-DML capability transactions).
    non_ddl_boundary_depth: Cell<u32>,
    /// Whether this request has ensured the optional generic-formals stage
    /// family exists on its connection.
    generic_formals_schema_ready: Cell<bool>,
    generic_formal_defaults_schema_ready: Cell<bool>,
    reverse_candidate_keys_schema_ready: Cell<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) enum MacroReaderCheckin {
    Keep,
    Clear,
    Close,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SELECTION_READ_COUNT: Cell<usize> = const { Cell::new(0) };
    static SELECTION_OPEN_COUNTS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    static FORCE_MACRO_READER_CLOSE_FOR_TEST: Cell<bool> = const { Cell::new(false) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selection_read_count_for_test() -> usize {
    SELECTION_READ_COUNT.with(Cell::take)
}

#[cfg(any(test, feature = "test-support"))]
/// Fresh selections and retained selections adopted on this thread.
#[doc(hidden)]
pub fn take_selection_open_counts_for_test() -> (usize, usize) {
    SELECTION_OPEN_COUNTS.with(Cell::take)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_force_macro_reader_close_for_test(force: bool) {
    FORCE_MACRO_READER_CLOSE_FOR_TEST.with(|value| value.set(force));
}

impl SelectedResolutionMountInventory<'_> {
    pub(in crate::analyzer::store) fn raise_macro_reader_checkin(
        &self,
        disposition: MacroReaderCheckin,
    ) {
        self.macro_reader_checkin
            .set(self.macro_reader_checkin.get().max(disposition));
    }
}

struct RustMembershipMemo {
    snapshot: WorkspaceSnapshotId,
    fence: ReplayAdmissionFence,
    selected_rows_generation: u64,
    answers: RustMembershipAnswers,
}

#[derive(Clone, Copy)]
struct OperationChangeStamp {
    scope: [u8; 32],
    stage: (u64, u64),
    stamp: MainPublicationStamp,
}

#[derive(Default)]
struct StageFamilyOccupancyMemo {
    key: Option<([u8; 32], (u64, u64))>,
    families: HashMap<super::resolution_stage::StageFamily, StageFamilyOccupancy>,
}

#[derive(Clone, Copy)]
struct StageFamilyOccupancy {
    global: bool,
    scoped: bool,
}

/// Freshness of the retained reader, excluding its private buffers and owned schema setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct SelectedResolutionReadStamp {
    #[doc(hidden)]
    pub main_data_version: i64,
    #[doc(hidden)]
    pub main_schema_version: i64,
    #[doc(hidden)]
    pub temp_schema_version: i64,
    #[doc(hidden)]
    pub unowned_changes: u64,
    /// The retained selection saw an owned TEMP transaction or a stage roll
    /// back. Its stamp was taken with this false, so every currency check
    /// (reuse, revalidation, binding) fails once it is set.
    #[doc(hidden)]
    pub rolled_back: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct RetainedResolutionSelectionKey {
    #[doc(hidden)]
    pub workspace_id: String,
    #[doc(hidden)]
    pub snapshots: WorkspaceSnapshots,
    #[doc(hidden)]
    pub languages: Vec<SelectedResolutionLanguage>,
    #[doc(hidden)]
    pub overlay_masks: Vec<SelectedResolutionOverlayMask>,
    #[doc(hidden)]
    pub content_mounts: Vec<SelectedResolutionContentMountRequest>,
}

// Routing is deliberately separate from authority. The exact comparison below
// reads only selection input rows, never the unrelated mount inventory.
pub(crate) const SELECTED_INPUT_EQUALS_SQL: &str = r#"
WITH requested(kind,a,b,c,d,e,f,g,h) AS (
 SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]'),
 json_extract(value,'$[2]'),json_extract(value,'$[3]'),json_extract(value,'$[4]'),
 json_extract(value,'$[5]'),json_extract(value,'$[6]'),json_extract(value,'$[7]'),
 json_extract(value,'$[8]') FROM json_each(?1)
), actual(kind,a,b,c,d,e,f,g,h) AS (
 SELECT 0,workspace_id,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM temp.selected_resolution_context
 UNION ALL SELECT 1,lang,workspace_id,generation,revision,NULL,NULL,NULL,NULL FROM temp.selected_workspace_revisions
 UNION ALL SELECT 2,storage_language,semantic_language,NULL,NULL,NULL,NULL,NULL,NULL FROM temp.selected_resolution_languages
 UNION ALL SELECT 3,storage_language,persisted_relative_path,intent,NULL,NULL,NULL,NULL,NULL FROM temp.selected_resolution_overlay_masks
 UNION ALL SELECT 4,storage_language,generation,persisted_relative_path,blob_oid,lower(hex(projection_digest)),overlay_authority_kind,
 CASE WHEN overlay_authority_digest IS NULL THEN NULL ELSE lower(hex(overlay_authority_digest)) END,lower(hex(publication_digest)) FROM temp.selected_resolution_content_mounts
)
SELECT NOT EXISTS(SELECT * FROM requested EXCEPT SELECT * FROM actual)
 AND NOT EXISTS(SELECT * FROM actual EXCEPT SELECT * FROM requested)
"#;

impl RetainedResolutionSelectionKey {
    fn relational_rows(&self) -> String {
        use serde_json::json;
        let mut rows = vec![json!([
            0,
            self.workspace_id,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        ])];
        let snapshots = self.snapshots.iter().collect::<BTreeMap<_, _>>();
        for (language, snapshot) in snapshots {
            rows.push(json!([
                1,
                language,
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                null,
                null,
                null,
                null
            ]));
        }
        for language in &self.languages {
            rows.push(json!([
                2,
                language.storage_language,
                language.semantic_language.config_label(),
                null,
                null,
                null,
                null,
                null,
                null
            ]));
        }
        for mask in &self.overlay_masks {
            rows.push(json!([
                3,
                mask.storage_language(),
                mask.persisted_relative_path(),
                mask.intent().as_str(),
                null,
                null,
                null,
                null,
                null
            ]));
        }
        for mount in &self.content_mounts {
            let (kind, digest) = mount.overlay_authority_columns();
            rows.push(json!([
                4,
                mount.storage_language,
                mount.generation.get(),
                mount.file.rel_path,
                mount.file.blob_oid.to_string(),
                lower_hex_string(&mount.projection_digest),
                kind,
                digest.map(lower_hex_string),
                lower_hex_string(&mount.publication_digest())
            ]));
        }
        serde_json::to_string(&rows).expect("selection scalar rows serialize")
    }

    #[doc(hidden)]
    pub fn routing_digest(&self) -> [u8; 32] {
        let mut hash = CanonicalHasher::new(b"bifrost-selected-input-routing:v1");
        hash.field("rows", self.relational_rows().as_bytes());
        hash.finish()
    }

    #[doc(hidden)]
    pub fn equals_selected_rows(&self, conn: &Connection) -> Result<bool> {
        Ok(conn
            .prepare_cached(SELECTED_INPUT_EQUALS_SQL)?
            .query_row([self.relational_rows()], |row| row.get(0))?)
    }
}

/// Complete selected state retained with the SQLite reader whose TEMP mount
/// tables hold the corresponding relational selection.
///
/// The value moves out while an operation owns the reader and moves back before
/// checkin. This avoids cloning a workspace-sized mount inventory and keeps the
/// cache inseparable from the connection-local tables used by bounded reads.
#[doc(hidden)]
pub struct RetainedResolutionSelection {
    #[doc(hidden)]
    pub routing_digest: [u8; 32],
    // Boxed for the same reason as `interior_certificates`: `SelectedReader`
    // carries this by value and has a compile-time size cap.
    ready: Box<RetainedSelectedMetadata>,
    stamp: SelectedResolutionReadStamp,
    /// The Rust selection epoch the staged unit tables were filled under.
    rust_selection_epoch: i64,
    owned_change_baseline: u64,
    #[doc(hidden)]
    pub committed_request_changes: Cell<u64>,
    committed_schema_changes: Cell<i64>,
    /// Set when an owned TEMP transaction rolled back, or a stage transaction
    /// was lost (SQLite rolled it back after an interrupted TEMP write, or its
    /// COMMIT failed). The TEMP writes and DDL it held are gone, some of them
    /// already accounted, and the counts cannot see lost rows, so a
    /// rolled-back transaction prevents retention: the current stamp carries
    /// this flag, and the selection is never current again.
    rolled_back: Cell<bool>,
    // Keep pooled readers small when moved by value; this is fixed-size metadata.
    pub(super) interior_certificates: Box<SelectedInteriorCertificates>,
}

pub(super) struct SelectedInteriorCertificates {
    // Main data_version excludes same-connection commits on the writer fallback.
    main_is_readonly: bool,
    // Distinct predicates: typed also requires source_fact_readiness.available.
    // Raw TEMP schema versions witness DDL that can remove the mount guards.
    pub(super) lexical: Cell<Option<MainPublicationStamp>>,
    pub(super) typed: Cell<Option<MainPublicationStamp>>,
}

impl RetainedResolutionSelection {
    pub(super) fn cleared_reader_is_at_baseline(
        &self,
        conn: &Connection,
        changes_before_clear: u64,
        schema_before_clear: i64,
    ) -> Result<bool> {
        self.committed_request_changes.set(
            self.committed_request_changes.get() + conn.total_changes() - changes_before_clear,
        );
        let schema_after: i64 =
            conn.query_row("PRAGMA temp.schema_version", [], |row| row.get(0))?;
        self.committed_schema_changes
            .set(self.committed_schema_changes.get() + schema_after - schema_before_clear);
        // Only accounted TEMP DDL says whether this connection's schema is still
        // the one the store built. A main commit since the selection opened is
        // why many selections clear, and unowned row changes are what the clear
        // removes; the emptiness check below proves that for the stage tables.
        let current = self.current_stamp(conn)?;
        // A rolled-back selection is never at its baseline: its counts cannot
        // see what the lost transaction dropped.
        if current.rolled_back
            || !conn.is_autocommit()
            || !super::resolution_operation::macro_temp_within_cap(conn)?
            || current.temp_schema_version != self.stamp.temp_schema_version
        {
            return Ok(false);
        }
        let mut tables = conn.prepare("SELECT name FROM temp.sqlite_schema WHERE type='table' AND (name LIKE 'selected_resolution_stage_%' OR name LIKE 'selected_resolution_admission%' OR name IN ('selected_resolution_contexts', 'selected_resolution_context_paths'))")?;
        let names = tables
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for name in names {
            assert!(
                name.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            );
            let present: bool = conn
                .prepare_cached(&format!("SELECT EXISTS(SELECT 1 FROM temp.{name})"))?
                .query_row([], |row| row.get(0))?;
            if present {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(super) fn matches_key(&self, key: &RetainedResolutionSelectionKey) -> bool {
        self.routing_digest == key.routing_digest()
    }

    pub(super) fn same_key_as(&self, other: &Self) -> bool {
        self.routing_digest == other.routing_digest
    }

    fn current_stamp(&self, conn: &Connection) -> Result<SelectedResolutionReadStamp> {
        Ok(self.stamp_from_workspace(conn, main_publication_stamp(conn)?))
    }

    fn stamp_from_workspace(
        &self,
        conn: &Connection,
        stamp: MainPublicationStamp,
    ) -> SelectedResolutionReadStamp {
        let mut stamp = selected_read_stamp(
            conn,
            self.owned_change_baseline,
            self.committed_request_changes.get(),
            stamp,
        );
        stamp.temp_schema_version -= self.committed_schema_changes.get();
        stamp.rolled_back = self.rolled_back.get();
        stamp
    }

    #[doc(hidden)]
    pub fn is_current(&self, conn: &Connection) -> Result<bool> {
        Ok(self.current_stamp(conn)? == self.stamp)
    }

    /// Keep a selection that only Main commits moved. A commit that leaves the
    /// selected mounts unchanged, such as a persisted class-set summary or a lazy
    /// macro capsule, need not rebuild this reader's TEMP selection: as staging
    /// does on the same drift (#12171), compare the exact selected inventory in
    /// one read snapshot and adopt that snapshot's stamp. The mount fingerprint
    /// does not cover the Rust unit tables staging filled, so the Rust selection
    /// epoch must not have moved either. TEMP DDL, unowned TEMP writes, a
    /// rollback and a Main schema change still restage.
    fn rebaseline_main_drift(
        &mut self,
        conn: &mut Connection,
        snapshots: &WorkspaceSnapshots,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let current = self.current_stamp(conn)?;
        if current.rolled_back
            || current.main_schema_version != self.stamp.main_schema_version
            || current.temp_schema_version != self.stamp.temp_schema_version
            || current.unowned_changes != self.stamp.unowned_changes
        {
            return Ok(false);
        }
        let tx = conn.transaction()?;
        let rust_epoch = super::rust_selection_epoch(&tx, snapshots)?;
        let inventory = read_selected_inventory(&tx, cancellation)?;
        let stamp = self.current_stamp(&tx)?;
        tx.commit()?;
        match inventory {
            StagedSelection::Ready(inventory)
                if rust_epoch == self.rust_selection_epoch
                    && inventory.fingerprint == self.ready.fingerprint =>
            {
                self.stamp = stamp;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// One full schema-content validation, and the exact read state it was made in.
///
/// A TEMP schema can change inside a pinned transaction without moving any
/// epoch, and `schema_version` cannot say so (#10199), so a currency check
/// compares schema content. Content cannot change unobserved while this
/// inventory is the only code touching its connection's schema, and every
/// schema or transaction mutation the inventory runs is fenced by
/// [`SchemaMutation`], which discards the loan and keeps its boundary depth
/// nonzero across the mutation while advancing the owning orthogonal event
/// primitive (`temp_ddl_epoch`, `temp_rollback_epoch`, `temp_tx_commits`,
/// `stage_pause_epoch`, `binding_transaction_epoch`, or `staged_read_epoch`).
/// A loan is therefore usable only in the schema-stable interval it was
/// validated in, and is never stored in a receipt; a receipt keeps only its
/// [`ReaderBinding`].
#[derive(Clone, Copy)]
struct SchemaLoan {
    lease: super::schema_lease::SchemaLease,
    temp_ddl_epoch: u64,
    temp_rollback_epoch: u64,
    temp_tx_commits: u64,
    stage_pause_epoch: u64,
    reader_request: u64,
    transaction_epoch: u64,
    read_snapshot_epoch: u64,
    scope: [u8; 32],
    stage: (u64, u64),
}

/// Content-compared TEMP schema proof valid across pure-read transaction
/// boundaries and scope/gap-candidate/context-publication DML writes,
/// invalidated by every TEMP DDL, savepoint rollback, non-context accounted
/// transaction, overlay capture, arbitrary temp write, or error/unwind fence.
/// Key for scope-independent selected reads and derivation receipts.
pub(crate) type SelectionStableReadEpoch = (
    u64,
    u64,
    (u64, u64, u64, u64),
    [u8; 32],
    super::schema_lease::SchemaLease,
    SelectedResolutionReadStamp,
);

#[derive(Clone, Copy)]
struct SelectionSchemaLoan {
    capture: super::schema_lease::FullTempSchemaCapture,
    temp_ddl_epoch: u64,
    temp_rollback_epoch: u64,
    main_schema_version: i64,
    temp_schema_version: i64,
}

/// Accounted TEMP transaction classification. Private to `resolution_selection`
/// so external callers must present a live capability token to credit a
/// capability-specific counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountedTempTxKind {
    Generic,
    MacroFrontier,
    DeriveHelper,
    ContextPublication,
}

/// Snapshot of orthogonal request-local mutation primitives owned by
/// [`SelectedResolutionMountInventory`]. Consumers derive their memo fences
/// purely from these primitives plus connection-level ground truth.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectionMutationPrimitives {
    pub(crate) stage_read: bool,
    pub(crate) stage_paused: bool,
    pub(crate) stage_transaction_lost: bool,
    pub(crate) read_snapshot_epoch: u64,
    pub(crate) stage_pause_epoch: u64,
    pub(crate) temp_ddl_epoch: u64,
    pub(crate) fixed_optional_ddl_epochs: u64,
    pub(crate) temp_ddl_depth: u32,
    pub(crate) non_ddl_boundary_depth: u32,
    pub(crate) temp_rollback_epoch: u64,
    pub(crate) temp_tx_commits: u64,
    pub(crate) macro_frontier_tx_commits: u64,
    pub(crate) derive_helper_tx_commits: u64,
    pub(crate) context_publication_tx_commits: u64,
    pub(crate) stage_content_epoch: u64,
    pub(crate) stage_macro_frontier_commits: u64,
    pub(crate) stage_derive_helper_commits: u64,
    pub(crate) stage_retraction_epoch: u64,
    pub(crate) stage_direct_write_epoch: u64,
    pub(crate) stage_scope_writes: u64,
    pub(crate) stage_gap_candidate_writes: u64,
    pub(crate) overlay_input_epoch: u64,
    pub(crate) binding_transaction_epoch: u64,
}

/// Non-forgeable capability authorizing macro-frontier staging transactions
/// and stage-content commits on one specific inventory.
///
/// Unrelated writes executed while this token is alive do not hold it and
/// therefore never credit `macro_frontier_tx_commits` or
/// `stage_macro_frontier_commits`. Dropping without [`Self::commit_clean`] or
/// while unwinding advances `stage_retraction_epoch`.
pub(super) struct MacroFrontierStagingCap<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    committed: bool,
}

impl<'a, 'store> MacroFrontierStagingCap<'a, 'store> {
    pub(super) fn inventory(&self) -> &'a SelectedResolutionMountInventory<'store> {
        self.inventory
    }

    pub(super) fn commit_clean(&mut self) {
        self.committed = true;
    }
}

impl Drop for MacroFrontierStagingCap<'_, '_> {
    fn drop(&mut self) {
        if !self.committed || std::thread::panicking() {
            self.inventory.note_stage_retraction();
        }
    }
}

/// Non-forgeable capability authorizing derive-helper closure transactions and
/// stage-content commits on one specific inventory.
///
/// Unrelated writes executed while this token is alive do not hold it and
/// therefore never credit `derive_helper_tx_commits` or
/// `stage_derive_helper_commits`. Dropping without [`Self::commit_clean`] or
/// while unwinding advances `stage_retraction_epoch`.
pub(super) struct DeriveHelperClosureCap<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    committed: bool,
}

impl<'a, 'store> DeriveHelperClosureCap<'a, 'store> {
    pub(super) fn inventory(&self) -> &'a SelectedResolutionMountInventory<'store> {
        self.inventory
    }

    pub(super) fn commit_clean(&mut self) {
        self.committed = true;
    }
}

impl Drop for DeriveHelperClosureCap<'_, '_> {
    fn drop(&mut self) {
        if !self.committed || std::thread::panicking() {
            self.inventory.note_stage_retraction();
        }
    }
}

/// The owner's fence around anything that can change the connection's schema.
/// While one is live no loan is granted, and a loan granted earlier is gone.
/// Dropping it, on return or unwind, ends the interval again, so the next
/// check validates the resulting schema in full.
pub(super) struct SchemaMutation<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    may_mutate_schema: bool,
}

impl Drop for SchemaMutation<'_, '_> {
    fn drop(&mut self) {
        self.inventory.end_schema_mutation(self.may_mutate_schema);
    }
}

/// A derivation demand's read transaction, when it does not borrow a crate stage.
pub struct DerivationReadLease<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
}

impl Drop for DerivationReadLease<'_, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn drop(&mut self) {
        if let Err(error) = self.inventory.end_stage_read() {
            eprintln!("analyzer store could not end a derivation read: {error}");
            self.inventory.advance_read_snapshot_epoch();
            if let Err(error) = self.inventory.connection().execute_batch("ROLLBACK") {
                eprintln!("analyzer store could not roll back a derivation read: {error}");
            }
        }
        assert!(
            std::thread::panicking() || self.inventory.connection().is_autocommit(),
            "a derivation left its reader inside a transaction"
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static DERIVATION_BINDING_COMPUTES: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn take_derivation_binding_computes_for_test() -> usize {
    DERIVATION_BINDING_COMPUTES.with(|count| count.replace(0))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static DERIVATION_BINDING_FAULT: Cell<bool> = const { Cell::new(false) };
}

/// Make the next `derivation_reader_binding` on this thread fail with a store
/// error, as a SQLite failure establishing the reader binding would.
#[cfg(any(test, feature = "test-support"))]
pub fn inject_derivation_binding_failure_for_test() {
    DERIVATION_BINDING_FAULT.with(|fault| fault.set(true));
}

impl<'store> SelectedResolutionMountInventory<'store> {
    pub(super) fn begin_macro_frontier_staging(&self) -> MacroFrontierStagingCap<'_, 'store> {
        MacroFrontierStagingCap {
            inventory: self,
            committed: false,
        }
    }

    pub(super) fn begin_derive_helper_closure(&self) -> DeriveHelperClosureCap<'_, 'store> {
        DeriveHelperClosureCap {
            inventory: self,
            committed: false,
        }
    }
}

impl SelectedResolutionMountInventory<'_> {
    /// Read Rust membership against the same snapshot as the selected routes.
    pub fn rust_selected_units_known(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<RustSelectedUnitsPublication> {
        self.read_rust_membership(snapshot, |conn, memo| match memo {
            Some(memo) => memo.publication(conn, snapshot),
            None => rust_selected_units_known(conn, snapshot),
        })
    }

    pub fn rust_selected_units_known_for_path(
        &self,
        snapshot: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<RustSelectedUnitsPublication> {
        self.read_rust_membership(snapshot, |conn, memo| match memo {
            Some(memo) => memo.publication_for_path(conn, snapshot, path),
            None => rust_selected_units_known_for_path(conn, snapshot, path),
        })
    }

    pub fn rust_source_listing_complete(
        &self,
        snapshot: &WorkspaceSnapshotId,
        identity: [u8; 32],
    ) -> Result<bool> {
        self.read_rust_membership(snapshot, |conn, memo| match memo {
            Some(memo) => memo.listing_complete(conn, snapshot, identity),
            None => {
                AnalyzerStore::rust_source_listing_complete_on_connection(conn, snapshot, identity)
            }
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_rust_membership<T>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        read: impl FnOnce(&Connection, Option<&mut RustMembershipAnswers>) -> Result<T>,
    ) -> Result<T> {
        self.observe_lost_read_snapshot();
        let conn = self.connection();
        // The derivation kinds cover these reads with RecomputeOnCurrency.
        // Direct callers still owe any raw SQL events to their active capture.
        if brokk_bifrost_core::attribution::captures_unattributed_statements() {
            return read(conn, None);
        }
        let mut slot = self.rust_membership_memo.borrow_mut();
        // An inventory alone does not pin Main. A paused stage can publish
        // through the writer, a writable main connection can commit without
        // advancing read_snapshot_epoch, and an interrupted TEMP write can end
        // the read.
        if !self.stage_read.get()
            || self.stage_paused.get()
            || self.stage_transaction_lost.get()
            || conn.is_autocommit()
            || self.in_schema_or_boundary_fence()
            || !self.retained().interior_certificates.main_is_readonly
            || self.cancellation.is_cancelled()
        {
            *slot = None;
            return read(conn, None);
        }
        let current_fence = || ReplayAdmissionFence {
            temp_ddl_epoch: self.temp_ddl_epoch.get(),
            temp_rollback_epoch: self.temp_rollback_epoch.get(),
            temp_tx_commits: self.temp_tx_commits.get(),
            stage_pause_epoch: self.stage_pause_epoch.get(),
            overlay_input_epoch: self.overlay_input_epoch.get(),
            binding_transaction_epoch: self.binding_transaction_epoch.get(),
            read_snapshot_epoch: self.read_snapshot_epoch.get(),
            staged_read_epoch: self.staged_read_epoch(),
            total_changes: conn.total_changes(),
        };
        let fence = current_fence();
        let selected_rows_generation = self.selected_rows_generation.load(Ordering::Relaxed);
        if slot.as_ref().is_none_or(|memo| {
            memo.snapshot != *snapshot
                || memo.fence != fence
                || memo.selected_rows_generation != selected_rows_generation
        }) {
            *slot = Some(RustMembershipMemo {
                snapshot: snapshot.clone(),
                fence,
                selected_rows_generation,
                answers: RustMembershipAnswers::default(),
            });
        }
        let result = read(conn, slot.as_mut().map(|memo| &mut memo.answers));
        drop(slot);
        self.observe_lost_read_snapshot();
        let post_pinned = self.stage_read.get()
            && !self.stage_paused.get()
            && !self.stage_transaction_lost.get()
            && !conn.is_autocommit()
            && !self.in_schema_or_boundary_fence()
            && self.retained().interior_certificates.main_is_readonly
            && !self.cancellation.is_cancelled()
            && current_fence() == fence
            && self.selected_rows_generation.load(Ordering::Relaxed) == selected_rows_generation;
        if result.is_err() || !post_pinned {
            self.rust_membership_memo.borrow_mut().take();
        }
        result
    }

    /// The units in the workspace-dependency closure of `roots`, in key order.
    ///
    /// A reference written in a crate of `roots` binds only into this closure
    /// (`with_rust_forward_crate_scope`), so these are the units whose summary
    /// rows a forward resolution from `roots` can read. One statement, however
    /// many roots: the closure rows are already filled with the selection.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_unit_closure_keys(&self, roots: &[[u8; 32]]) -> Result<Vec<[u8; 32]>> {
        let roots = serde_json::to_string(
            &roots
                .iter()
                .map(|key| super::resolution_lexical::hex_digest(*key))
                .collect::<Vec<_>>(),
        )
        .expect("unit key strings are JSON serializable");
        let mut statement = self.connection().prepare_cached(
            "SELECT DISTINCT unit_key FROM temp.selected_rust_unit_closure
             WHERE root_unit_key IN (SELECT unhex(value) FROM json_each(?1))
             ORDER BY unit_key",
        )?;
        statement
            .query_map([&roots], |row| row.get::<_, Vec<u8>>(0))?
            .map(|row| Ok(row?.try_into().expect("unit-key schema constraint")))
            .collect()
    }
    /// Borrow an active crate-stage snapshot, or hold one for this demand.
    pub fn derivation_read(&self) -> Result<Option<DerivationReadLease<'_, '_>>> {
        if self.stage_read.get() {
            return Ok(None);
        }
        self.begin_stage_read()?;
        Ok(Some(DerivationReadLease { inventory: self }))
    }

    pub(super) fn stage_read_active(&self) -> bool {
        self.stage_read.get()
    }

    /// Check transaction continuity, then the schema lease. The schema check
    /// runs one or two PRAGMAs and reads the TEMP schema rows (#10199): schema
    /// versions alone cannot prove the schema unchanged, because a TEMP write
    /// savepoint rolled back after the lease restores an earlier schema at an
    /// equal version. Its statements run under the classifier guard, so they
    /// are not attributed to the capture frame.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn derivation_read_still_bound(
        &self,
        binding: &super::reader_binding::ReaderBinding,
    ) -> bool {
        self.observe_lost_read_snapshot();
        self.stage_read.get()
            && !self.connection().is_autocommit()
            && binding.matches_read_state(
                self.stage_request_identity,
                self.binding_transaction_epoch.get(),
                self.read_snapshot_epoch.get(),
                self.scope_identity(),
                self.staged_read_epoch(),
            )
            && self.schema_still_bound(binding)
    }

    /// The binding's schema is the connection's schema now. A full content
    /// scan validates it once per schema-stable interval and grants a
    /// [`SchemaLoan`]; later checks in the same interval compare the binding's
    /// lease with the loan's. Anything else (a fresh binding, another reader,
    /// a mutation in progress) takes the full scan.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn schema_still_bound(&self, binding: &super::reader_binding::ReaderBinding) -> bool {
        let Some(lease) = binding.schema_lease() else {
            return false;
        };
        if let Some(loan) = self.schema_loan.get()
            && loan.lease == *lease
            && self.schema_loan_is_current(&loan)
        {
            return true;
        }
        if !binding.matches_schema(self.connection(), self.conn.cache_budget) {
            return false;
        }
        if !self.in_schema_or_boundary_fence() {
            self.schema_loan.set(Some(SchemaLoan {
                lease: *lease,
                temp_ddl_epoch: self.temp_ddl_epoch.get(),
                temp_rollback_epoch: self.temp_rollback_epoch.get(),
                temp_tx_commits: self.temp_tx_commits.get(),
                stage_pause_epoch: self.stage_pause_epoch.get(),
                reader_request: self.stage_request_identity,
                transaction_epoch: self.binding_transaction_epoch.get(),
                read_snapshot_epoch: self.read_snapshot_epoch.get(),
                scope: self.scope_identity(),
                stage: self.staged_read_epoch(),
            }));
        }
        true
    }

    fn in_schema_or_boundary_fence(&self) -> bool {
        self.temp_ddl_depth.get() != 0 || self.non_ddl_boundary_depth.get() != 0
    }

    fn schema_loan_is_current(&self, loan: &SchemaLoan) -> bool {
        !self.in_schema_or_boundary_fence()
            && loan.temp_ddl_epoch == self.temp_ddl_epoch.get()
            && loan.temp_rollback_epoch == self.temp_rollback_epoch.get()
            && loan.temp_tx_commits == self.temp_tx_commits.get()
            && loan.stage_pause_epoch == self.stage_pause_epoch.get()
            && loan.reader_request == self.stage_request_identity
            && loan.transaction_epoch == self.binding_transaction_epoch.get()
            && loan.read_snapshot_epoch == self.read_snapshot_epoch.get()
            && loan.scope == self.scope_identity()
            && loan.stage == self.staged_read_epoch()
    }

    #[cfg(test)]
    pub(crate) fn mutation_primitives(&self) -> SelectionMutationPrimitives {
        SelectionMutationPrimitives {
            stage_read: self.stage_read.get(),
            stage_paused: self.stage_paused.get(),
            stage_transaction_lost: self.stage_transaction_lost.get(),
            read_snapshot_epoch: self.read_snapshot_epoch.get(),
            stage_pause_epoch: self.stage_pause_epoch.get(),
            temp_ddl_epoch: self.temp_ddl_epoch.get(),
            fixed_optional_ddl_epochs: self.fixed_optional_ddl_epochs.get(),
            temp_ddl_depth: self.temp_ddl_depth.get(),
            non_ddl_boundary_depth: self.non_ddl_boundary_depth.get(),
            temp_rollback_epoch: self.temp_rollback_epoch.get(),
            temp_tx_commits: self.temp_tx_commits.get(),
            macro_frontier_tx_commits: self.macro_frontier_tx_commits.get(),
            derive_helper_tx_commits: self.derive_helper_tx_commits.get(),
            context_publication_tx_commits: self.context_publication_tx_commits.get(),
            stage_content_epoch: self.stage_content_epoch.get(),
            stage_macro_frontier_commits: self.stage_macro_frontier_commits.get(),
            stage_derive_helper_commits: self.stage_derive_helper_commits.get(),
            stage_retraction_epoch: self.stage_retraction_epoch.get(),
            stage_direct_write_epoch: self.stage_direct_write_epoch.get(),
            stage_scope_writes: self.stage_scope_writes.get(),
            stage_gap_candidate_writes: self.stage_gap_candidate_writes.get(),
            overlay_input_epoch: self.overlay_input_epoch.get(),
            binding_transaction_epoch: self.binding_transaction_epoch.get(),
        }
    }

    /// Fence a schema mutation. Hold the result across the whole mutation,
    /// including any statement prepared before it.
    pub(super) fn begin_schema_mutation(&self) -> SchemaMutation<'_, '_> {
        self.begin_schema_mutation_inner(true)
    }

    /// Fence a pure transaction boundary or scratch/stage DML write that still
    /// invalidates `schema_loan` for `derivation_read_still_bound`, while
    /// preserving the content-compared `selection_schema_loan` unless an error,
    /// rollback, panic, or unexpected schema change occurs.
    fn begin_non_ddl_boundary(&self) -> SchemaMutation<'_, '_> {
        self.begin_schema_mutation_inner(false)
    }

    fn begin_schema_mutation_inner(&self, may_mutate_schema: bool) -> SchemaMutation<'_, '_> {
        self.schema_loan.set(None);
        if may_mutate_schema {
            self.temp_ddl_depth.set(self.temp_ddl_depth.get() + 1);
            self.advance_temp_ddl_epoch();
        } else {
            self.non_ddl_boundary_depth
                .set(self.non_ddl_boundary_depth.get() + 1);
        }
        SchemaMutation {
            inventory: self,
            may_mutate_schema,
        }
    }

    fn end_schema_mutation(&self, may_mutate_schema: bool) {
        self.schema_loan.set(None);
        if may_mutate_schema {
            self.temp_ddl_depth.set(self.temp_ddl_depth.get() - 1);
            self.advance_temp_ddl_epoch();
        } else {
            self.non_ddl_boundary_depth
                .set(self.non_ddl_boundary_depth.get() - 1);
            if std::thread::panicking() {
                self.advance_temp_ddl_epoch();
            }
        }
    }

    fn advance_temp_ddl_epoch(&self) {
        self.schema_loan.set(None);
        self.selection_schema_loan.set(None);
        self.temp_ddl_epoch.set(
            self.temp_ddl_epoch
                .get()
                .checked_add(1)
                .expect("temp ddl epoch exhausted"),
        );
    }

    fn advance_temp_rollback_epoch(&self) {
        self.schema_loan.set(None);
        self.selection_schema_loan.set(None);
        self.temp_rollback_epoch.set(
            self.temp_rollback_epoch
                .get()
                .checked_add(1)
                .expect("temp rollback epoch exhausted"),
        );
    }

    fn advance_stage_pause_epoch(&self) {
        self.schema_loan.set(None);
        self.stage_pause_epoch.set(
            self.stage_pause_epoch
                .get()
                .checked_add(1)
                .expect("stage pause epoch exhausted"),
        );
    }

    fn advance_overlay_input_epoch(&self) {
        self.overlay_input_epoch.set(
            self.overlay_input_epoch
                .get()
                .checked_add(1)
                .expect("overlay input epoch exhausted"),
        );
    }

    pub(super) fn note_stage_retraction(&self) {
        self.stage_retraction_epoch.set(
            self.stage_retraction_epoch
                .get()
                .checked_add(1)
                .expect("stage retraction epoch exhausted"),
        );
    }

    /// Run `write` with schema-mutation access to the connection, for the few
    /// callers that create a TEMP table outside the accounted writers.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn with_schema_mutation<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let _mutation = self.begin_schema_mutation();
        write(self.connection())
    }

    /// Overlay buffers need not have parsed mounts yet (configuration and new
    /// source files). Capture every pinned OID as an input; the one comparison
    /// inventory below applies each consumer's path classifier.
    pub fn capture_project_overlay_oids(
        &self,
        project: &dyn crate::analyzer::Project,
    ) -> Result<()> {
        let pinned = project.capture_source_overlays().map_err(|error| {
            StoreError::new(format!("capture overlay content identities: {error}"))
        })?;
        let mut inputs = Vec::new();
        if let Some(content) = pinned.content() {
            for (file, _) in content.entries() {
                inputs.push((
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path()),
                    pinned
                        .source_snapshot(file)
                        .map(|source| source.oid().to_string()),
                ));
            }
        }
        *self.project_overlay_oids.borrow_mut() = inputs;
        *self.derivation_binding.borrow_mut() = None;
        *self.declared_rust_route_recipe.borrow_mut() = None;
        self.advance_binding_transaction_epoch();
        self.advance_overlay_input_epoch();
        Ok(())
    }

    fn configuration_content_comparisons(
        &self,
        recorded: &[SelectedContentComparison],
    ) -> Result<Vec<SelectedContentComparison>> {
        self.selected_content_comparisons(recorded, |path| {
            super::workspace_inputs::WorkspaceConfigurationInput::is_native_input(
                Language::Rust,
                path,
            )
        })
    }

    /// Capture the exact compared source OIDs, including identical overlays.
    pub fn stamp_declared_rust_route_recipe(&self) {
        let routing = self.routing_digest();
        let selection = self.fingerprint();
        let scope = self.scope_identity();
        let stage = self.staged_read_epoch();
        let mut slot = self.declared_rust_route_recipe.borrow_mut();
        let recorded = slot
            .as_ref()
            .filter(|previous| {
                previous.routing == routing
                    && previous.selection == selection
                    && previous.scope == scope
                    && previous.stage == stage
            })
            .map_or(&[][..], |previous| {
                previous.configuration_content.as_slice()
            });
        let Ok(configuration_content) = self.configuration_content_comparisons(recorded) else {
            // Keep any earlier proof: replay still revalidates it and fails closed.
            return;
        };
        if configuration_content
            .iter()
            .all(SelectedContentComparison::unchanged)
        {
            *slot = Some(DeclaredRustRouteRecipe {
                routing,
                selection,
                scope,
                stage,
                configuration_content,
            });
        }
    }

    /// Compare selected source content with Main, independent of producer kind.
    /// Capsule admission OIDs describe generated content; their host mount is
    /// the source whose identity matters here. Unknown hosts fail closed.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_content_comparisons(
        &self,
        recorded: &[SelectedContentComparison],
        relevant: impl Fn(&std::path::Path) -> bool,
    ) -> Result<Vec<SelectedContentComparison>> {
        self.observe_lost_read_snapshot();
        let matches = |row: &SelectedContentComparison| {
            row.path
                .as_ref()
                .is_none_or(|path| relevant(std::path::Path::new(path)))
        };
        if !self.stage_read.get()
            || self.stage_paused.get()
            || self.connection().is_autocommit()
            || self.in_schema_or_boundary_fence()
            || !self.retained().interior_certificates.main_is_readonly
        {
            #[cfg(test)]
            {
                self.replay_admission_stats.borrow_mut().bypasses += 1;
            }
            let mut rows = self.read_selected_content_comparisons(recorded)?;
            rows.retain(matches);
            return Ok(rows);
        }

        let current_fence = || ReplayAdmissionFence {
            temp_ddl_epoch: self.temp_ddl_epoch.get(),
            temp_rollback_epoch: self.temp_rollback_epoch.get(),
            temp_tx_commits: self.temp_tx_commits.get(),
            stage_pause_epoch: self.stage_pause_epoch.get(),
            overlay_input_epoch: self.overlay_input_epoch.get(),
            binding_transaction_epoch: self.binding_transaction_epoch.get(),
            read_snapshot_epoch: self.read_snapshot_epoch.get(),
            staged_read_epoch: self.staged_read_epoch(),
            total_changes: self.connection().total_changes(),
        };
        let fence = current_fence();
        let key = (!recorded.is_empty()).then(|| {
            let mut key: ReplayAdmissionKey = recorded
                .iter()
                .map(|input| {
                    let (path, oid, removed) = input.recorded_sql_input();
                    (path.map(str::to_owned), oid.map(str::to_owned), removed)
                })
                .collect();
            key.sort_unstable();
            key.dedup();
            key
        });
        let cached = {
            let mut memo = self.replay_admission_memo.borrow_mut();
            if memo.fence != Some(fence) {
                memo.clear();
                memo.fence = Some(fence);
            }
            match &key {
                Some(key) => memo.recorded.get(key).map(std::rc::Rc::clone),
                None => memo.empty_recorded.as_ref().map(std::rc::Rc::clone),
            }
        };
        if let Some(rows) = cached {
            #[cfg(test)]
            {
                self.replay_admission_stats.borrow_mut().hits += 1;
            }
            return Ok(rows.iter().filter(|row| matches(row)).cloned().collect());
        }

        #[cfg(test)]
        {
            self.replay_admission_stats.borrow_mut().fills += 1;
        }
        let mut rows = self.read_selected_content_comparisons(recorded)?;
        self.observe_lost_read_snapshot();
        let post_pinned = self.stage_read.get()
            && !self.stage_paused.get()
            && !self.connection().is_autocommit()
            && !self.in_schema_or_boundary_fence()
            && current_fence() == fence;
        if post_pinned {
            let mut memo = self.replay_admission_memo.borrow_mut();
            let already_present = match &key {
                Some(key) => memo.recorded.contains_key(key),
                None => memo.empty_recorded.is_some(),
            };
            if memo.fence == Some(fence) && !already_present {
                if memo.admit(key.as_ref(), &rows) {
                    let shared = std::rc::Rc::new(rows);
                    let returned = std::rc::Rc::clone(&shared);
                    match key {
                        Some(key) => {
                            memo.recorded.insert(key, shared);
                        }
                        None => memo.empty_recorded = Some(shared),
                    }
                    drop(memo);
                    return Ok(returned
                        .iter()
                        .filter(|row| matches(row))
                        .cloned()
                        .collect());
                }
                #[cfg(test)]
                {
                    self.replay_admission_stats.borrow_mut().refusals += 1;
                }
            }
        }
        rows.retain(matches);
        Ok(rows)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_selected_content_comparisons(
        &self,
        recorded: &[SelectedContentComparison],
    ) -> Result<Vec<SelectedContentComparison>> {
        // A replay-admission identity probe. The Main receipt records the
        // underlying facts; these OIDs only decide whether it may be replayed.
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        let mut sql = String::from(
            "WITH inputs(path,selected_oid,removed) AS (
             SELECT masks.persisted_relative_path, content.blob_oid, masks.intent='removal'
             FROM temp.selected_resolution_overlay_masks masks
             LEFT JOIN temp.selected_resolution_content_mounts content
               ON content.storage_language=masks.storage_language AND content.persisted_relative_path=masks.persisted_relative_path
             WHERE masks.storage_language='rust'
             UNION SELECT persisted_relative_path,blob_oid,0 FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'"
        );
        brokk_bifrost_core::profile_count!("probe.replay_admission", 1);
        let has_stage: bool = self.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_temp_schema WHERE name='selected_resolution_stage_producers' AND type='table')", [], |row| row.get(0))?;
        if has_stage {
            sql.push_str(" UNION SELECT mounts.persisted_relative_path,mounts.blob_oid,0 FROM temp.selected_resolution_stage_producers producers LEFT JOIN temp.selected_resolution_mounts mounts ON mounts.mount_ordinal=producers.host_ordinal WHERE mounts.storage_language='rust' OR mounts.mount_ordinal IS NULL");
        }
        sql.push_str(
            " UNION SELECT value->>0,value->>1,value->>2 FROM json_each(?1)
             ) SELECT inputs.path,base.blob_oid,inputs.selected_oid,inputs.removed
             FROM inputs
             LEFT JOIN temp.selected_workspace_revisions selected ON selected.lang='rust'
             LEFT JOIN main.workspace_file_versions base
               ON base.workspace_id=selected.workspace_id AND base.lang=selected.lang
              AND base.generation=selected.generation AND base.rel_path=inputs.path
              AND (base.input_kind='source' OR base.file_present=1)
              AND base.valid_from<=selected.revision
              AND (base.valid_until IS NULL OR selected.revision<base.valid_until)
             ORDER BY inputs.path,base.blob_oid,inputs.selected_oid,inputs.removed",
        );
        let overlays = self.project_overlay_oids.borrow();
        let mut inputs = overlays
            .iter()
            .map(|(path, oid)| (Some(path.as_str()), oid.as_deref(), false))
            .collect::<Vec<_>>();
        // Validate the union, even when a producer header disappears without a
        // content-epoch change. Recorded OIDs are compared with Main again;
        // an unknown or previously invalid OID never acquires authority here.
        inputs.extend(
            recorded
                .iter()
                .map(SelectedContentComparison::recorded_sql_input),
        );
        let parameters = serde_json::to_string(&inputs).expect("overlay OID parameters serialize");
        let mut statement = self.connection().prepare_cached(&sql)?;
        let rows = statement.query_map([parameters], |row| {
            Ok(SelectedContentComparison {
                path: row.get(0)?,
                main_oid: row.get(1)?,
                selected_oid: row.get(2)?,
                removed: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Re-evaluated on capture and replay; classification belongs to Rust.
    pub fn proves_configuration_only_selection(&self) -> Result<bool> {
        if super::store_language_support(Language::Rust).is_none() {
            return Ok(false);
        }
        Ok(self
            .configuration_content_comparisons(&[])?
            .iter()
            .all(SelectedContentComparison::unchanged))
    }

    pub fn proves_configuration_route_recipe(
        &self,
        binding: &super::reader_binding::ReaderBinding,
    ) -> bool {
        let mut slot = self.declared_rust_route_recipe.borrow_mut();
        let Some(recipe) = slot.as_mut() else {
            return false;
        };
        if !binding.matches_configuration_route_recipe(
            recipe.routing,
            recipe.selection,
            recipe.scope,
            recipe.stage,
        ) || self.routing_digest() != recipe.routing
            || self.fingerprint() != recipe.selection
            || self.scope_identity() != recipe.scope
            || self.staged_read_epoch() != recipe.stage
            || !self.derivation_read_still_bound(binding)
        {
            return false;
        }
        let Ok(current) = self.configuration_content_comparisons(&recipe.configuration_content)
        else {
            return false;
        };
        if !current.iter().all(SelectedContentComparison::unchanged) {
            return false;
        }
        recipe.configuration_content = current;
        true
    }

    pub fn proves_declared_rust_route_recipe(
        &self,
        binding: &super::reader_binding::ReaderBinding,
    ) -> bool {
        self.declared_rust_route_recipe
            .borrow()
            .as_ref()
            .is_some_and(|recipe| {
                binding.matches_declared_route_recipe(
                    recipe.routing,
                    recipe.selection,
                    recipe.scope,
                    recipe.stage,
                ) && self.routing_digest() == recipe.routing
                    && self.fingerprint() == recipe.selection
                    && self.scope_identity() == recipe.scope
                    && self.staged_read_epoch() == recipe.stage
                    && self.derivation_read_still_bound(binding)
            })
    }

    /// Reuse setup only within one continuously live derivation-read lease.
    /// A pause, lost transaction, or stage mutation invalidates the memo.
    pub fn derivation_reader_binding(&self) -> Result<super::reader_binding::ReaderBinding> {
        #[cfg(any(test, feature = "test-support"))]
        if DERIVATION_BINDING_FAULT.with(|fault| fault.replace(false)) {
            return Err(StoreError::new("injected reader binding failure"));
        }
        let mut memo = self.derivation_binding.borrow_mut();
        if let Some(binding) = memo.as_ref()
            && self.derivation_read_still_bound(binding)
        {
            return Ok(binding.clone());
        }
        *memo = None;
        self.rust_membership_memo.borrow_mut().take();
        #[cfg(any(test, feature = "test-support"))]
        DERIVATION_BINDING_COMPUTES.with(|count| count.set(count.get() + 1));
        let binding = self.reader_binding()?;
        if self.derivation_read_still_bound(&binding) {
            *memo = Some(binding.clone());
        }
        Ok(binding)
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn semantic_site_memo_counts_for_test(&self) -> (usize, usize) {
        self.authority_request_memo
            .borrow()
            .semantic_site_memo_counts_for_test()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reference_spelling_memo_counts_for_test(&self) -> (usize, usize) {
        self.authority_request_memo
            .borrow()
            .reference_spelling_memo_counts_for_test()
    }

    /// The Rust selection epoch this operation's unit tables were filled under.
    pub(super) fn retained_rust_selection_epoch(&self) -> i64 {
        self.retained().rust_selection_epoch
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn retained_rust_selection_epoch_for_test(&self) -> i64 {
        self.retained_rust_selection_epoch()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn forward_candidate_row_memo_counts_for_test(&self) -> (usize, usize) {
        self.forward_candidate_rows.borrow().bounded_counts()
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn closed_reason_memo_counts_for_test(&self) -> (usize, usize) {
        self.closed_reason_reads.borrow().bounded_counts()
    }
    #[doc(hidden)]
    pub fn retained(&self) -> &RetainedResolutionSelection {
        self.retained
            .as_ref()
            .expect("selected inventory retains its complete selection until drop")
    }

    pub(crate) fn module_definition_providers(
        &self,
    ) -> &[super::language_support::ModuleDefinitionProvider] {
        &self.retained().ready.module_definition_providers
    }

    pub(crate) fn namespace_definition_providers(
        &self,
    ) -> &[(
        String,
        Language,
        super::language_support::NamespaceDefinitionProvider,
    )] {
        &self.retained().ready.namespace_definition_providers
    }

    pub(crate) fn has_conditional_type_seeds(&self) -> bool {
        self.retained().ready.has_conditional_type_seeds
    }

    pub(crate) fn has_registered_member_semantics(&self) -> bool {
        self.retained().ready.has_registered_member_semantics
    }

    pub(crate) fn has_go_semantics(&self) -> bool {
        self.retained().ready.has_go_semantics
    }

    pub(crate) fn has_java_semantics(&self) -> bool {
        self.retained().ready.has_java_semantics
    }

    pub(crate) fn has_jvm_semantics(&self) -> bool {
        self.retained().ready.has_jvm_semantics
    }

    /// Whether any selected language has a fixed universe table to consult.
    pub(crate) fn has_universe_semantics(&self) -> bool {
        self.retained().ready.has_universe_semantics
    }

    /// Whether this selection contains any Rust overlay mask or Rust content
    /// mount (e.g., an added overlay `.rs` file). Clean selections without Rust
    /// overlays skip overlay placement checks entirely.
    pub(crate) fn has_rust_overlay_inputs(&self) -> bool {
        self.retained().ready.has_rust_overlay_inputs
    }

    /// Request-local Rust overlay placement delta built strictly from this
    /// selection's immutable `temp.selected_resolution_overlay_masks` and
    /// `temp.selected_resolution_mounts`. Executes zero SQL when the selection
    /// has no Rust overlay inputs.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn rust_overlay_placement_delta(
        &self,
    ) -> Result<Option<&super::rust_crates::declaration_placements::RustOverlayPlacementDelta>>
    {
        if !self.has_rust_overlay_inputs() {
            return Ok(None);
        }
        if self.rust_overlay_delta.get().is_none() {
            let delta = super::rust_crates::declaration_placements::build_rust_overlay_delta_from_selection(
                self.connection(),
            )?;
            let _ = self.rust_overlay_delta.set(delta);
        }
        Ok(self.rust_overlay_delta.get().and_then(|opt| opt.as_deref()))
    }

    #[doc(hidden)]
    pub fn workspace_id(&self) -> &str {
        &self.retained().ready.workspace_id
    }

    pub(crate) fn workspace_digest(&self) -> Result<[u8; 32]> {
        parse_digest_text(self.workspace_id(), "workspace identity")
    }

    /// Canonical selected-input identity used by dependency-complete caches.
    /// The retained selection separately checks its exact TEMP rows and
    /// freshness stamp before an operation can use this digest.
    pub(crate) fn routing_digest(&self) -> [u8; 32] {
        self.retained().routing_digest
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn languages(&self) -> Result<&[SelectedResolutionLanguageState]> {
        if self.requested_languages.get().is_none() {
            let mut statement = self.connection().prepare_cached("SELECT l.storage_language,l.semantic_language,r.workspace_id,r.generation,r.revision,l.expected_base_mount_count,l.masked_base_mount_count,l.expected_unmasked_mount_count FROM temp.selected_resolution_languages l JOIN temp.selected_workspace_revisions r ON r.lang=l.storage_language ORDER BY l.storage_language")?;
            let mut rows = statement.query([])?;
            let mut result = Vec::new();
            while let Some(row) = rows.next()? {
                let label: String = row.get(1)?;
                result.push(SelectedResolutionLanguageState {
                    storage_language: row.get(0)?,
                    semantic_language: Language::from_config_label(&label).ok_or_else(|| {
                        StoreError::corrupt(format!("unknown selected language {label:?}"))
                    })?,
                    workspace_id: row.get(2)?,
                    generation: row.get(3)?,
                    revision: row.get(4)?,
                    expected_base_mount_count: row.get(5)?,
                    masked_base_mount_count: row.get(6)?,
                    expected_unmasked_mount_count: row.get(7)?,
                });
            }
            assert!(self.requested_languages.set(result).is_ok());
        }
        Ok(self
            .requested_languages
            .get()
            .expect("requested language rows initialized"))
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn overlay_masks(&self) -> Result<&[SelectedResolutionOverlayMaskState]> {
        if self.requested_masks.get().is_none() {
            let mut statement = self.connection().prepare_cached("SELECT storage_language,persisted_relative_path,intent,masked_file_version_id,masked_blob_oid,masked_projection_digest,expected_transient_replacement_count FROM temp.selected_resolution_overlay_masks ORDER BY storage_language,persisted_relative_path")?;
            let mut rows = statement.query([])?;
            let mut result = Vec::new();
            while let Some(row) = rows.next()? {
                let intent: String = row.get(2)?;
                let masked_base = row
                    .get::<_, Option<i64>>(3)?
                    .map(|file_version_id| -> Result<_> {
                        Ok(SelectedResolutionMaskedBase {
                            file_version_id,
                            blob_oid: parse_oid(&row.get::<_, String>(4)?, "masked blob OID")?,
                            projection_digest: parse_digest_blob(
                                row.get(5)?,
                                "masked projection digest",
                            )?,
                        })
                    })
                    .transpose()?;
                result.push(SelectedResolutionOverlayMaskState {
                    storage_language: row.get(0)?,
                    persisted_relative_path: row.get(1)?,
                    intent: match intent.as_str() {
                        "replacement" => SelectedResolutionOverlayIntent::Replacement,
                        "removal" => SelectedResolutionOverlayIntent::Removal,
                        _ => {
                            return Err(StoreError::corrupt(format!(
                                "unknown selected intent {intent:?}"
                            )));
                        }
                    },
                    masked_base,
                    expected_transient_replacement_count: row.get(6)?,
                });
            }
            assert!(self.requested_masks.set(result).is_ok());
        }
        Ok(self
            .requested_masks
            .get()
            .expect("requested mask rows initialized"))
    }

    #[doc(hidden)]
    pub fn persisted_mount_count(&self) -> usize {
        self.retained().ready.persisted_mount_count
    }

    /// Explicit full-inventory consumers own this enumeration for their query.
    /// Keyed point readers must use ordinal/path APIs instead.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn mounts(&self) -> Result<&[SelectedResolutionMountRecord]> {
        if self.enumerated_mounts.get().is_none() {
            let sql = format!(
                "SELECT {} FROM temp.selected_resolution_mounts ORDER BY mount_ordinal",
                selected_mount_record_columns()
            );
            let mut statement = self.connection().prepare_cached(&sql)?;
            let mut rows = statement.query([])?;
            let mut result = Vec::new();
            while let Some(row) = rows.next()? {
                result.push(decode_selected_mount_record(row)?);
            }
            assert!(self.enumerated_mounts.set(result).is_ok());
        }
        Ok(self
            .enumerated_mounts
            .get()
            .expect("explicit mount enumeration initialized"))
    }

    #[doc(hidden)]
    pub fn requested_mount_rows(&self) -> &RequestedResolutionMountRows {
        &self.requested_mounts
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn persisted_mount_record(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<Option<std::sync::Arc<SelectedResolutionMountRecord>>> {
        if ordinal.get() as usize >= self.persisted_mount_count() {
            return Ok(None);
        }
        self.requested_mounts.by_ordinal(self.connection(), ordinal)
    }

    #[doc(hidden)]
    pub fn mount_record_by_ordinal(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
    ) -> Result<std::sync::Arc<SelectedResolutionMountRecord>> {
        Ok(self
            .persisted_mount_record(ordinal)?
            .expect("validated persisted ordinal has a selected row"))
    }

    /// Put the request scope back to the whole selection.
    ///
    /// A forward Rust request narrows `temp.selected_resolution_scope_mounts`
    /// to its crate's dependency closure while it runs; every other request
    /// binds into the whole selection, and so does the next one after a
    /// narrowed request finishes, whether it finished by returning or by
    /// unwinding. `ForwardCrateScope`'s `Drop` is the caller.
    #[doc(hidden)]
    pub fn reset_scope_mounts(&self) -> Result<()> {
        self.advance_binding_transaction_epoch();
        self.with_owned_scope_write(|conn| {
            conn.execute_batch(RESET_SELECTED_RESOLUTION_SCOPE_SQL)?;
            Ok(())
        })?;
        self.scope_identity.set(scope_identity_of(&[]));
        Ok(())
    }

    /// Record which crates the request scope has just been narrowed to.
    ///
    /// `narrow_forward_scope_to_crates` is the caller and the only one: the
    /// scope relation has exactly two writers, that one and
    /// [`Self::reset_scope_mounts`].
    pub(super) fn note_scope_narrowed(&self, crate_keys: &[[u8; 32]]) {
        self.advance_binding_transaction_epoch();
        self.scope_identity.set(scope_identity_of(crate_keys));
    }

    /// Which mounts the request may currently bind into, as a value.
    ///
    /// The scope itself lives only in `temp.selected_resolution_scope_mounts`
    /// and in no Rust value, which is deliberate: it is the one relation every
    /// membership read joins, so no reader can forget it. A read that has to
    /// say *which* scope answered it -- the seed-key profile is the only one --
    /// cannot ask that table without issuing SQL of its own, so the two writers
    /// keep the answer here instead.
    pub fn scope_identity(&self) -> [u8; 32] {
        self.scope_identity.get()
    }

    /// The reader still has the full workspace scope and no staged content.
    #[doc(hidden)]
    pub fn has_unstaged_workspace_scope(&self) -> bool {
        self.stage_content_epoch.get() == 0
            && self.stage_direct_write_epoch.get() == self.stage_scope_writes.get()
            && self.scope_identity() == scope_identity_of(&[])
    }

    /// True when no arbitrary direct temp write has touched selected unit or
    /// placement tables (only scope narrowing and reverse gap-candidate scratch
    /// writes have run).
    fn has_untampered_published_rust_selection(&self) -> bool {
        self.stage_direct_write_epoch.get()
            == self.stage_scope_writes.get() + self.stage_gap_candidate_writes.get()
    }

    pub(super) fn mint_context_token(
        &self,
    ) -> crate::analyzer::resolution::SelectedContextPathToken {
        // A positive SQLite INTEGER carries a bounded request id and a local
        // sequence. This keeps tokens reproducible within a request while
        // preventing an old reader's token from naming a new request's rows.
        let request = i64::try_from(self.stage_request_identity)
            .expect("selected stage request identity exceeds context token space");
        assert!(
            request < (1_i64 << 31),
            "selected stage request identity exceeds context token space"
        );
        let next = self
            .context_token_counter
            .get()
            .checked_add(1)
            .expect("selected context token counter exhausted");
        self.context_token_counter.set(next);
        crate::analyzer::resolution::SelectedContextPathToken::new(
            (request << 32) | i64::from(next),
        )
    }

    /// The parts of a reference-seed read's identity that belong to the
    /// selection rather than to the reference.
    pub(crate) fn seed_read_authority(&self) -> crate::analyzer::resolution::SeedReadAuthority {
        crate::analyzer::resolution::SeedReadAuthority {
            request: self.stage_request_identity,
            content_epoch: self.stage_content_epoch.get(),
            scope: self.scope_identity(),
        }
    }

    /// Run one write this request owns against the selection's own temp tables
    /// and account the rows it changed.
    ///
    /// The retained selection survives a request only when the connection's
    /// change counter is exactly where the selection left it: `current_stamp`
    /// subtracts the baseline and the committed request changes, and a nonzero
    /// remainder says somebody else wrote, so `Drop` discards the selection and
    /// clears the temp tables. A row a request writes and restores itself is
    /// not that, and it has to be added to the committed total or every later
    /// request on the same inventory pays a cold open: 329 statements instead
    /// of 3 on the 256-mount point fixture, measured when the forward crate
    /// scope reached the production point route.
    #[doc(hidden)]
    pub fn with_owned_temp_write<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        self.with_owned_temp_write_inner(write, true)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn with_owned_temp_write_inner<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<T>,
        may_mutate_schema: bool,
    ) -> Result<T> {
        // The closure can write any selected TEMP relation, including Rust
        // summary rows used by the point-gap read. Fence even a failed write.
        let _mutation = self.begin_schema_mutation_inner(may_mutate_schema);
        self.advance_binding_transaction_epoch();
        // This escape hatch may write the scope relation directly.
        *self.path_endpoint_header_memo.borrow_mut() = Default::default();
        self.inventory_revalidation_memo.set(None);
        // Invalidate even if an arbitrary writer returns an error after a
        // partial write.
        self.stage_direct_write_epoch.set(
            self.stage_direct_write_epoch
                .get()
                .checked_add(1)
                .expect("selected direct stage write epoch exhausted"),
        );
        let before = self.connection().total_changes();
        let value = match write(self.connection()) {
            Ok(value) => value,
            Err(error) => {
                self.advance_temp_ddl_epoch();
                self.observe_lost_read_snapshot();
                return Err(error);
            }
        };
        self.observe_lost_read_snapshot();
        let changed = self
            .connection()
            .total_changes()
            .checked_sub(before)
            .expect("a temp write cannot lower the connection's change counter");
        self.account_committed_request_changes(changed);
        Ok(value)
    }

    /// Scope writes still fence all direct-write memos. Only a successful
    /// write to that relation can be excluded from the staged-content check.
    pub(super) fn with_owned_scope_write<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let value = self.with_owned_temp_write_inner(write, false)?;
        self.stage_scope_writes
            .set(self.stage_scope_writes.get() + 1);
        Ok(value)
    }

    /// Reverse gap-candidate scratch writes touch only
    /// `temp.selected_rust_gap_candidate_sites`, never selected unit summaries
    /// or placements, while still fencing direct-write memos.
    pub(super) fn with_owned_gap_candidate_write<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let value = self.with_owned_temp_write_inner(write, false)?;
        self.stage_gap_candidate_writes
            .set(self.stage_gap_candidate_writes.get() + 1);
        Ok(value)
    }

    // Private request-buffer writers account only their own successful writes.
    pub(super) fn account_committed_request_changes(&self, changed: u64) {
        let committed = &self.retained().committed_request_changes;
        committed.set(
            committed
                .get()
                .checked_add(changed)
                .expect("committed request changes fit u64"),
        );
    }

    pub(super) fn account_committed_schema_changes(&self, changed: i64) {
        if changed != 0 {
            self.advance_temp_ddl_epoch();
        }
        let committed = &self.retained().committed_schema_changes;
        committed.set(committed.get() + changed);
    }

    pub(super) fn mark_stage_used(&self) {
        self.stage_request_used.set(true);
    }

    pub(super) fn mark_rolled_back(&self) {
        self.retained().rolled_back.set(true);
    }

    pub(super) fn stage_transaction_lost(&self) -> bool {
        self.stage_transaction_lost.get()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn mark_stage_transaction_lost_for_test(&self) {
        self.stage_transaction_lost.set(true);
        self.retained().rolled_back.set(true);
    }

    pub(super) fn macro_stage_is_pristine(&self) -> bool {
        !self.stage_request_used.get() && self.stage_has_no_content()
    }

    pub(super) fn note_restored_macro_stage(&self, cap: &MacroFrontierStagingCap<'_, '_>) {
        assert!(std::ptr::eq(cap.inventory(), self));
        self.mark_stage_used();
        self.note_stage_content_commit_kind(AccountedTempTxKind::MacroFrontier);
    }

    /// No committed content, including arbitrary direct writes that failed
    /// after inserting rows. Private request buffers do not publish content.
    fn stage_has_no_content(&self) -> bool {
        self.staged_read_epoch() == (0, 0)
    }

    /// Scoped readers must prove absence in the same scope as their SQL.
    pub(super) fn stage_family_is_empty(
        &self,
        family: super::resolution_stage::StageFamily,
    ) -> Result<bool> {
        Ok(!self.stage_family_occupancy(family)?.scoped)
    }

    /// A scoped inner-join read is empty when any mandatory family is empty.
    /// Optional joins and union arms do not belong in this list.
    pub(super) fn stage_read_is_empty(
        &self,
        required: &[super::resolution_stage::StageFamily],
    ) -> Result<bool> {
        assert!(
            !required.is_empty(),
            "a stage read names its mandatory families"
        );
        for &family in required {
            if self.stage_family_is_empty(family)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Proof readers retain rows outside scope and require global absence.
    pub(super) fn stage_family_is_globally_empty(
        &self,
        family: super::resolution_stage::StageFamily,
    ) -> Result<bool> {
        Ok(!self.stage_family_occupancy(family)?.global)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn stage_family_occupancy(
        &self,
        family: super::resolution_stage::StageFamily,
    ) -> Result<StageFamilyOccupancy> {
        if self.stage_has_no_content() {
            return Ok(StageFamilyOccupancy {
                global: false,
                scoped: false,
            });
        }
        let key = (self.scope_identity(), self.staged_read_epoch());
        let mut memo = self.stage_family_occupancy.borrow_mut();
        if memo.key != Some(key) {
            memo.families.clear();
            memo.key = Some(key);
        }
        if let Some(occupancy) = memo.families.get(&family) {
            return Ok(*occupancy);
        }
        // One existence probe per demanded family and epoch, shared by every
        // reader. Both answers come from the same TEMP snapshot. Do not scan
        // or retain the host inventory in Rust.
        let occupancy = self
            .connection()
            .prepare_cached(family.occupancy_sql())?
            .query_row([], |row| {
                Ok(StageFamilyOccupancy {
                    global: row.get(0)?,
                    scoped: row.get(1)?,
                })
            })?;
        memo.families.insert(family, occupancy);
        Ok(occupancy)
    }

    #[doc(hidden)]
    pub fn note_stage_content_commit(&self) {
        self.note_stage_content_commit_kind(AccountedTempTxKind::Generic);
    }

    pub(super) fn note_stage_content_commit_for_macro_frontier(
        &self,
        cap: &MacroFrontierStagingCap<'_, '_>,
    ) {
        assert!(std::ptr::eq(cap.inventory(), self));
        self.note_stage_content_commit_kind(AccountedTempTxKind::MacroFrontier);
    }

    pub(super) fn note_stage_content_commit_for_derive_helper(
        &self,
        cap: &DeriveHelperClosureCap<'_, '_>,
    ) {
        assert!(std::ptr::eq(cap.inventory(), self));
        self.note_stage_content_commit_kind(AccountedTempTxKind::DeriveHelper);
    }

    fn note_stage_content_commit_kind(&self, kind: AccountedTempTxKind) {
        self.advance_binding_transaction_epoch();
        self.stage_content_epoch.set(
            self.stage_content_epoch
                .get()
                .checked_add(1)
                .expect("selected stage content epoch exhausted"),
        );
        match kind {
            AccountedTempTxKind::MacroFrontier => {
                self.stage_macro_frontier_commits.set(
                    self.stage_macro_frontier_commits
                        .get()
                        .checked_add(1)
                        .expect("selected macro frontier stage commit count exhausted"),
                );
            }
            AccountedTempTxKind::DeriveHelper => {
                self.stage_derive_helper_commits.set(
                    self.stage_derive_helper_commits
                        .get()
                        .checked_add(1)
                        .expect("selected derive helper stage commit count exhausted"),
                );
            }
            AccountedTempTxKind::Generic | AccountedTempTxKind::ContextPublication => {}
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn stage_content_epoch_for_test(&self) -> u64 {
        self.stage_content_epoch.get()
    }

    pub fn staged_read_epoch(&self) -> (u64, u64) {
        (
            self.stage_content_epoch.get(),
            self.stage_direct_write_epoch.get(),
        )
    }

    /// Raw candidate coverage belongs to this request and exact committed stage.
    #[doc(hidden)]
    pub fn candidate_coverage_fingerprint(&self) -> [u8; 32] {
        let mut digest = CanonicalHasher::new(b"bifrost-selected-stage-coverage:v1");
        digest.field("selection", &self.fingerprint());
        digest.field("request", &self.stage_request_identity.to_be_bytes());
        digest.field(
            "content-epoch",
            &self.stage_content_epoch.get().to_be_bytes(),
        );
        digest.finish()
    }

    /// Account only committed private rows. A typed cancellation or stale
    /// outcome can roll back without being disguised as a store error.
    #[doc(hidden)]
    pub fn with_owned_temp_transaction<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<SelectedResolutionTempTransaction<T>>,
    ) -> Result<T> {
        self.with_accounted_temp_transaction(write, true, AccountedTempTxKind::Generic)
    }

    /// Capability-gated macro-frontier staging transaction (restore or stage
    /// admission under a live [`MacroFrontierStagingCap`]).
    pub(super) fn with_macro_frontier_temp_transaction<T>(
        &self,
        cap: &MacroFrontierStagingCap<'_, '_>,
        write: impl FnOnce(&Connection) -> Result<SelectedResolutionTempTransaction<T>>,
    ) -> Result<T> {
        assert!(std::ptr::eq(cap.inventory(), self));
        self.with_accounted_temp_transaction(write, false, AccountedTempTxKind::MacroFrontier)
    }

    /// Capability-gated derive-helper closure transaction under a live
    /// [`DeriveHelperClosureCap`].
    pub(super) fn with_derive_helper_temp_transaction<T>(
        &self,
        cap: &DeriveHelperClosureCap<'_, '_>,
        write: impl FnOnce(&Connection) -> Result<SelectedResolutionTempTransaction<T>>,
    ) -> Result<T> {
        assert!(std::ptr::eq(cap.inventory(), self));
        self.with_accounted_temp_transaction(write, false, AccountedTempTxKind::DeriveHelper)
    }

    /// Context publication writes request-private paths in an accounted transaction.
    ///
    /// Context publication only inserts into pre-existing request-private context
    /// tables (`temp.selected_resolution_contexts` and
    /// `temp.selected_resolution_context_paths`), so a clean commit preserves
    /// `selection_schema_loan`; any rollback, error, unwind, or unexpected schema
    /// change still invalidates `selection_schema_loan`.
    pub(super) fn with_context_publication_transaction<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<SelectedResolutionTempTransaction<T>>,
    ) -> Result<T> {
        self.with_accounted_temp_transaction(write, false, AccountedTempTxKind::ContextPublication)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn with_accounted_temp_transaction<T>(
        &self,
        write: impl FnOnce(&Connection) -> Result<SelectedResolutionTempTransaction<T>>,
        may_mutate_schema: bool,
        kind: AccountedTempTxKind,
    ) -> Result<T> {
        let temp_ddl_before = self.temp_ddl_epoch.get();
        let fixed_ddl_before = self.fixed_optional_ddl_epochs.get();
        let _mutation = self.begin_schema_mutation_inner(may_mutate_schema);
        let before = self.connection().total_changes();
        // Declared before the savepoint, so it drops after the savepoint's
        // own rollback, including on unwind.
        let mut rollback_guard = SavepointRollback {
            selection: self,
            committed_before: self.retained().committed_schema_changes.get(),
            committed: false,
            lost: false,
        };
        let transaction = TempWrite::begin(self.connection())?;
        let outcome = match write(self.connection()) {
            Ok(outcome) => outcome,
            Err(error) => {
                rollback_guard.lost = self.connection().is_autocommit();
                let rollback = transaction.rollback();
                // A failed rollback leaves writes the counts did not expect.
                rollback_guard.lost |= rollback.is_err();
                self.observe_lost_read_snapshot();
                rollback?;
                return Err(error);
            }
        };
        match outcome {
            SelectedResolutionTempTransaction::Commit(value) => {
                let commit = transaction.commit();
                self.observe_lost_read_snapshot();
                rollback_guard.lost = commit.is_err();
                let schema_changed = self.retained().committed_schema_changes.get()
                    != rollback_guard.committed_before;
                if commit.is_err() || schema_changed {
                    self.advance_temp_ddl_epoch();
                    // When a non-DDL capability transaction commits cleanly and
                    // every DDL epoch inside the savepoint came strictly from
                    // the closed fixed-optional family initializers, credit the
                    // commit-time epoch too so consumers fencing on uncredited
                    // DDL do not mistake lazy generic-table creation during
                    // capsule staging for an unrelated schema mutation.
                    let only_fixed_optional_ddl = commit.is_ok()
                        && !may_mutate_schema
                        && self.temp_ddl_epoch.get().wrapping_sub(temp_ddl_before)
                            == self
                                .fixed_optional_ddl_epochs
                                .get()
                                .wrapping_sub(fixed_ddl_before)
                                + 1;
                    if only_fixed_optional_ddl {
                        self.fixed_optional_ddl_epochs.set(
                            self.fixed_optional_ddl_epochs
                                .get()
                                .checked_add(1)
                                .expect("fixed optional ddl epoch count exhausted"),
                        );
                    }
                }
                commit?;
                rollback_guard.committed = true;
                self.temp_tx_commits.set(
                    self.temp_tx_commits
                        .get()
                        .checked_add(1)
                        .expect("temp transaction commit count exhausted"),
                );
                match kind {
                    AccountedTempTxKind::Generic => {}
                    AccountedTempTxKind::MacroFrontier => {
                        self.macro_frontier_tx_commits.set(
                            self.macro_frontier_tx_commits
                                .get()
                                .checked_add(1)
                                .expect("macro frontier transaction commit count exhausted"),
                        );
                    }
                    AccountedTempTxKind::DeriveHelper => {
                        self.derive_helper_tx_commits.set(
                            self.derive_helper_tx_commits
                                .get()
                                .checked_add(1)
                                .expect("derive helper transaction commit count exhausted"),
                        );
                    }
                    AccountedTempTxKind::ContextPublication => {
                        self.context_publication_tx_commits.set(
                            self.context_publication_tx_commits
                                .get()
                                .checked_add(1)
                                .expect("context publication transaction commit count exhausted"),
                        );
                    }
                }
                let changed = self
                    .connection()
                    .total_changes()
                    .checked_sub(before)
                    .expect("a transaction cannot lower total changes");
                self.account_committed_request_changes(changed);
                Ok(value)
            }
            SelectedResolutionTempTransaction::Rollback(value) => {
                // Interrupted DML may already have rolled the SQLite transaction
                // back. rollback() honors that state and otherwise rolls back;
                // unlike Drop, it reports an actual cleanup failure.
                rollback_guard.lost = self.connection().is_autocommit();
                let rollback = transaction.rollback();
                rollback_guard.lost |= rollback.is_err();
                self.observe_lost_read_snapshot();
                rollback?;
                Ok(value)
            }
        }
    }

    /// How many mounts the current request may bind into.
    ///
    /// Test-only: production reads ask this question in SQL through the join,
    /// one mount at a time. The pin that a panicking forward request leaves the
    /// whole selection in scope has nothing else to look at, because the scope
    /// lives in a temp table and in no Rust value.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn scope_mount_count(&self) -> Result<usize> {
        let count: i64 = self.connection().query_row(
            "SELECT COUNT(*) FROM temp.selected_resolution_scope_mounts",
            [],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).expect("a scope mount count fits usize"))
    }

    /// The persisted mount ordinal for one selected path, sought through the
    /// temp table's `UNIQUE(storage_language, persisted_relative_path)`.
    ///
    /// The selection indexes this key already, so the answer is one index seek
    /// rather than a walk of the mount table.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn mount_ordinal_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<SelectedResolutionMountOrdinal>> {
        let ordinal = self
            .connection()
            .prepare_cached(SELECTED_MOUNT_ORDINAL_BY_PATH_SQL)?
            .query_row(params![storage_language, persisted_relative_path], |row| {
                row.get::<_, i64>(0)
            })
            .optional()?;
        ordinal
            .map(|ordinal| {
                u32::try_from(ordinal)
                    .map(SelectedResolutionMountOrdinal::new)
                    .map_err(|_| StoreError::corrupt("selected mount ordinal exceeds u32"))
            })
            .transpose()
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn mount_record_for_path(
        &self,
        storage_language: &str,
        persisted_relative_path: &str,
    ) -> Result<Option<std::sync::Arc<SelectedResolutionMountRecord>>> {
        self.requested_mounts
            .by_path(self.connection(), storage_language, persisted_relative_path)
    }

    pub(crate) fn mount_record_for_fragment(
        &self,
        fragment: BindingFragmentId,
    ) -> Result<Option<std::sync::Arc<SelectedResolutionMountRecord>>> {
        self.persisted_mount_record(SelectedResolutionMountOrdinal::new(fragment.ordinal()))
    }

    #[doc(hidden)]
    pub const fn mount_rebaser(&self) -> &RefCell<MountRebaser> {
        &self.mount_rebaser
    }

    pub(crate) fn mount_ordinal_for_fragment(
        &self,
        fragment: BindingFragmentId,
    ) -> Option<SelectedResolutionMountOrdinal> {
        self.mount_rebaser
            .borrow()
            .mount_for_fragment(fragment)
            .map(|mount| mount.ordinal())
    }

    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn pooled_reader_serial_for_test(&self) -> Option<u64> {
        self.conn.pooled_reader_serial_for_test()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn idle_reader_serials_for_test(&self) -> Vec<u64> {
        self.conn.idle_reader_serials_for_test()
    }

    pub(crate) fn selected_read_epoch(&self) -> (u64, u64, [u8; 32], (u64, u64)) {
        (
            self.binding_transaction_epoch.get(),
            self.read_snapshot_epoch.get(),
            self.scope_identity(),
            self.staged_read_epoch(),
        )
    }

    /// Epoch for scope-independent selected reads whose SQL never consults
    /// `temp.selected_resolution_scope_mounts`,
    /// `temp.selected_rust_reverse_gap_sites`,
    /// `temp.selected_resolution_contexts`, or
    /// `temp.selected_resolution_context_paths`.
    ///
    /// Includes the monotonic `ddl_mutation_epoch` (advanced unconditionally by
    /// every schema/DDL/arbitrary-write/generic-transaction/rollback/error
    /// fence), the exact content-compared TEMP schema capture
    /// (`SchemaLease::capture_with_full_temp`, never relying on
    /// `temp.schema_version` alone), stage content commits, non-scratch direct
    /// temp writes, unowned temp writes, and live `main` commits
    /// (`current_stamp` whenever autocommit so mid-request `main` publication
    /// commits invalidate immediately).
    ///
    /// Returns `Ok(None)` (refusing selection-stable answer and receipt memo
    /// replay/admission) while inside a mutation fence, while a stage is
    /// deliberately paused, after a rollback/lost transaction, or when any
    /// non-DDL-fenced TEMP table carries a trigger or any TEMP table/view
    /// shadows a `main` table/view.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(crate) fn selection_stable_read_epoch(&self) -> Result<Option<SelectionStableReadEpoch>> {
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        self.observe_lost_read_snapshot();
        if self.in_schema_or_boundary_fence()
            || self.stage_paused.get()
            || self.stage_transaction_lost.get()
        {
            return Ok(None);
        }
        let stamp = if self.stage_read.get() && !self.connection().is_autocommit() {
            self.read_change_stamp()?
        } else {
            self.retained().current_stamp(self.connection())?
        };
        if stamp.rolled_back {
            return Ok(None);
        }
        let capture = self.current_selection_schema_capture(&stamp)?;
        if !capture.selection_memo_safe() {
            return Ok(None);
        }
        Ok(Some((
            self.stage_content_epoch.get(),
            self.stage_direct_write_epoch.get().saturating_sub(
                self.stage_scope_writes.get() + self.stage_gap_candidate_writes.get(),
            ),
            (
                self.temp_ddl_epoch.get(),
                self.temp_rollback_epoch.get(),
                self.overlay_input_epoch.get(),
                self.temp_tx_commits
                    .get()
                    .saturating_sub(self.context_publication_tx_commits.get()),
            ),
            capture.full_temp_digest,
            capture.lease,
            stamp,
        )))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn current_selection_schema_capture(
        &self,
        stamp: &SelectedResolutionReadStamp,
    ) -> Result<super::schema_lease::FullTempSchemaCapture> {
        if !self.in_schema_or_boundary_fence()
            && !stamp.rolled_back
            && let Some(loan) = self.selection_schema_loan.get()
            && loan.temp_ddl_epoch == self.temp_ddl_epoch.get()
            && loan.temp_rollback_epoch == self.temp_rollback_epoch.get()
            && loan.main_schema_version == stamp.main_schema_version
            && loan.temp_schema_version == stamp.temp_schema_version
        {
            return Ok(loan.capture);
        }
        let capture = super::schema_lease::SchemaLease::capture_with_full_temp(
            self.connection(),
            self.conn.cache_budget,
        )?;
        if !self.in_schema_or_boundary_fence() && !stamp.rolled_back {
            self.selection_schema_loan.set(Some(SelectionSchemaLoan {
                capture,
                temp_ddl_epoch: self.temp_ddl_epoch.get(),
                temp_rollback_epoch: self.temp_rollback_epoch.get(),
                main_schema_version: stamp.main_schema_version,
                temp_schema_version: stamp.temp_schema_version,
            }));
        }
        Ok(capture)
    }

    pub(crate) fn selected_read_cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    pub(crate) fn selected_read_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    pub(crate) fn selected_read_request_identity(&self) -> u64 {
        self.stage_request_identity
    }

    pub fn store_identity(&self) -> usize {
        self.store_identity
    }

    #[doc(hidden)]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.retained
            .as_ref()
            .expect("selected inventory retains its complete selection until drop")
            .ready
            .fingerprint
    }

    #[doc(hidden)]
    pub fn expected_transient_replacement_count(&self) -> usize {
        self.retained
            .as_ref()
            .expect("selected inventory retains its complete selection until drop")
            .ready
            .expected_transient_replacement_count
    }

    #[doc(hidden)]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[doc(hidden)]
    pub fn ensure_generic_formals_schema(&self, connection: &Connection) -> Result<()> {
        if self.generic_formals_schema_ready.get() {
            return Ok(());
        }
        // Schema bookkeeping: whether the table exists decides only whether
        // its fixed DDL runs, and every reader answers alike whether it is
        // absent or present and empty, so no frame attributes this probe.
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name=?1)",
            ["selected_resolution_stage_generic_formals"],
            |row| row.get(0),
        )?;
        if !exists {
            self.initialize_fixed_optional_temp_schema(
                connection,
                "generic_formals",
                super::resolution_stage::generic_formals_schema_sql(),
            )?;
        }
        self.generic_formals_schema_ready.set(true);
        Ok(())
    }

    #[doc(hidden)]
    pub fn ensure_generic_formal_defaults_schema(&self, connection: &Connection) -> Result<()> {
        if self.generic_formal_defaults_schema_ready.get() {
            return Ok(());
        }
        // Schema bookkeeping: whether the table exists decides only whether
        // its fixed DDL runs, and every reader answers alike whether it is
        // absent or present and empty, so no frame attributes this probe.
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name=?1)",
            ["selected_resolution_stage_generic_formal_defaults"],
            |row| row.get(0),
        )?;
        if !exists {
            self.initialize_fixed_optional_temp_schema(
                connection,
                "generic_formal_defaults",
                super::resolution_stage::generic_formal_defaults_schema_sql(),
            )?;
        }
        self.generic_formal_defaults_schema_ready.set(true);
        Ok(())
    }

    /// A rolled-back savepoint may have dropped a table created inside it, so
    /// the next ensure probes the schema again instead of trusting a flag.
    fn forget_temp_schema_readiness(&self) {
        self.generic_formals_schema_ready.set(false);
        self.generic_formal_defaults_schema_ready.set(false);
        self.reverse_candidate_keys_schema_ready.set(false);
    }

    /// The reverse reader's keys are private buffers, not selected authority.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn ensure_reverse_candidate_keys_schema(&self) -> Result<()> {
        if !self.reverse_candidate_keys_schema_ready.get() {
            self.initialize_owned_temp_schema(
                self.connection(),
                super::resolution_operation::REVERSE_CANDIDATE_KEYS_DDL,
            )?;
            self.reverse_candidate_keys_schema_ready.set(true);
        }
        Ok(())
    }

    /// Account only the fixed, owned CREATE TABLE/INDEX batches above.
    /// These schemas do not change selected authority. Read both witnesses on
    /// this same connection around the batch so earlier unowned schema changes
    /// remain visible, as do all main-database and unowned row changes. A failed
    /// batch is not accounted and conservatively invalidates retention.
    fn initialize_owned_temp_schema(&self, connection: &Connection, sql: &str) -> Result<()> {
        self.initialize_accounted_temp_schema(connection, sql)
    }

    const FIXED_OPTIONAL_TEMP_FAMILIES: &'static [&'static str] =
        &["generic_formals", "generic_formal_defaults"];

    fn initialize_fixed_optional_temp_schema(
        &self,
        connection: &Connection,
        family: &str,
        sql: &str,
    ) -> Result<()> {
        assert!(Self::FIXED_OPTIONAL_TEMP_FAMILIES.contains(&family));
        assert!(
            sql == super::resolution_stage::generic_formals_schema_sql()
                || sql == super::resolution_stage::generic_formal_defaults_schema_sql()
        );
        self.initialize_accounted_temp_schema(connection, sql)?;
        self.fixed_optional_ddl_epochs.set(
            self.fixed_optional_ddl_epochs
                .get()
                .checked_add(2)
                .expect("fixed optional ddl epoch count exhausted"),
        );
        Ok(())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn initialize_accounted_temp_schema(&self, connection: &Connection, sql: &str) -> Result<()> {
        assert!(std::ptr::eq(connection, self.connection()));
        let _mutation = self.begin_schema_mutation();
        let fixed = sql == super::resolution_stage::generic_formals_schema_sql()
            || sql == super::resolution_stage::generic_formal_defaults_schema_sql();
        // Every reader ensures these fixed families before it selects from them;
        // to a row read, absent and present-but-empty give the same answer, so
        // their creation is not a change of selected authority. A read of
        // temp.sqlite_schema could tell them apart, and the classifier refuses
        // one.
        let _classifier = fixed.then(brokk_bifrost_core::attribution::classifier_statements);
        let schema_version = || -> Result<i64> {
            Ok(connection
                .prepare_cached("PRAGMA temp.schema_version")?
                .query_row([], |row| row.get(0))?)
        };
        // Even a partially failed DDL batch must not leave a cached witness.
        self.clear_operation_memos();
        let before = schema_version()?;
        connection.execute_batch(sql)?;
        let changes = schema_version()? - before;
        let committed = &self.retained().committed_schema_changes;
        committed.set(committed.get() + changes);
        Ok(())
    }

    /// Where this request's lowerings get a shared name's id.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn shared_names(&self) -> super::resolution::StoreSharedNames<'_> {
        self.shared_names.interner(self.connection())
    }

    /// This request's shared-name answers, for a reader that holds the table
    /// and the connection for the same lifetime.
    #[doc(hidden)]
    pub fn shared_name_table(&self) -> &super::resolution::SharedNameTable {
        &self.shared_names
    }

    #[doc(hidden)]
    pub fn authority_validations(
        &self,
    ) -> &RefCell<Option<super::resolution_authority::AuthorityValidations>> {
        &self.authority_validations
    }

    pub(super) fn authority_validation_memo_stats(&self) -> (u64, usize) {
        self.authority_validations.borrow().as_ref().map_or(
            (0, 0),
            super::resolution_authority::AuthorityValidations::memo_stats,
        )
    }

    #[doc(hidden)]
    pub fn authority_request_memo(
        &self,
    ) -> &RefCell<super::resolution_authority::AuthorityRequestMemo> {
        &self.authority_request_memo
    }

    /// A borrowed Rust operation may outlive one file's call-target window.
    pub fn clear_site_row_memo_for_file_window(&self) {
        *self.site_row_memo.borrow_mut() = Default::default();
    }

    pub(super) fn site_row_memo_epoch(&self) -> Option<u64> {
        self.stage_read
            .get()
            .then(|| self.binding_transaction_epoch.get())
    }

    pub(super) fn site_row_memo(&self) -> &RefCell<super::resolution_lexical::SiteRowMemo> {
        &self.site_row_memo
    }

    /// Exact ordered answer for the one-bound-parameter Rust point-gap read.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn rust_point_gap_details(
        &self,
        rel_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        use super::resolution_operation::rust_crate_context::GAP_DETAILS;

        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }
        let epoch = self.site_row_memo_epoch();
        self.site_row_memo.borrow_mut().enter(epoch);
        // `data_version` does not see a commit on this same connection. The
        // ephemeral writer fallback therefore executes GAP_DETAILS directly.
        let reuse = epoch.is_some() && self.connection().is_readonly(rusqlite::MAIN_DB)?;
        let stamp = if reuse {
            if self.gap_details_stage_stamp.get().is_none() {
                // BEGIN DEFERRED alone does not pin a WAL snapshot. Establish
                // one before reading the same normalized stamp as reader_binding.
                let _: i64 = self.connection().query_row(
                    "SELECT count(*) FROM main.sqlite_schema",
                    [],
                    |row| row.get(0),
                )?;
                self.gap_details_stage_stamp
                    .set(Some(self.retained().current_stamp(self.connection())?));
            }
            self.gap_details_stage_stamp.get()
        } else {
            None
        };
        let key = stamp.map(|stamp| super::resolution_lexical::GapDetailsReadKey {
            selection: self.fingerprint(),
            stamp,
            selected_rows_generation: self.selected_rows_generation.load(Ordering::Relaxed),
            rel_path: rel_path.to_owned(),
        });
        if let Some(key) = &key {
            self.site_row_memo.borrow_mut().retain_gap_details_for(key);
        }
        if let Some(answer) = key
            .as_ref()
            .and_then(|key| self.site_row_memo.borrow().gap_details(key).cloned())
        {
            // SQLite's callback is absent on a hit; observers still need the read.
            // The hit carries this connection's tag, whose answer the memo cached.
            brokk_bifrost_core::attribution::statement_started(
                GAP_DETAILS,
                brokk_bifrost_core::cache_db::sql_profile::connection_tag(self.connection())
                    .unwrap_or(brokk_bifrost_core::attribution::ConnectionTag::NONE),
            );
            return Ok(answer);
        }
        let mut statement = self.connection().prepare_cached(GAP_DETAILS)?;
        assert_eq!(
            statement.parameter_count(),
            1,
            "GAP_DETAILS memo key must cover every binding"
        );
        let mut cursor = statement.query([rel_path])?;
        let mut answer = Vec::new();
        while let Some(row) = cursor.next()? {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            answer.push(row.get::<_, String>(0)?);
        }
        if !cancellation.is_cancelled()
            && let Some(key) = key
        {
            self.site_row_memo
                .borrow_mut()
                .insert_gap_details(key, answer.clone());
        }
        Ok(answer)
    }

    pub(super) fn derive_helper_decisions(
        &self,
    ) -> &RefCell<super::resolution_operation::rust_derive_helpers::DeriveHelperDecisions> {
        &self.derive_helper_decisions
    }

    pub(super) fn has_published_context(&self, context: SelectedContextPathToken) -> bool {
        self.published_context_tokens
            .borrow()
            .contains(&context.get())
    }

    pub(super) fn record_published_context(&self, context: SelectedContextPathToken) {
        assert!(
            self.published_context_tokens
                .borrow_mut()
                .insert(context.get()),
            "one operation publishes each context token once"
        );
    }

    pub(super) fn retain_published_context_tokens_at_most(&self, watermark: i64) {
        if watermark == 0 {
            self.published_context_tokens.borrow_mut().clear();
        } else {
            self.published_context_tokens
                .borrow_mut()
                .retain(|&token| token <= watermark);
        }
    }

    /// Hold one read transaction on this reader for a crate stage.
    ///
    /// Without it every autocommit statement opens and closes its own WAL
    /// read transaction, and the shared-memory locking that costs was 16% of
    /// the whole tract graph's busy samples. The stage's temp writes are
    /// savepoints ([`TempWrite`]), so they nest inside it and lock only the
    /// temp database. The reader writes nothing to main: see
    /// [`Self::end_stage_read`].
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn begin_stage_read(&self) -> Result<()> {
        let _mutation = self.begin_non_ddl_boundary();
        self.advance_binding_transaction_epoch();
        self.gap_details_stage_stamp.set(None);
        assert!(!self.stage_read.get(), "crate stages do not nest");
        assert!(
            self.connection().is_autocommit(),
            "a crate stage starts outside any transaction"
        );
        self.connection().execute_batch("BEGIN DEFERRED")?;
        self.advance_read_snapshot_epoch();
        self.stage_read.set(true);
        self.clear_operation_change_stamp();
        Ok(())
    }

    /// End the stage's read transaction, before the reader can return to its
    /// pool. An interrupted temp write rolls the whole transaction back, so
    /// COMMIT runs only when one is still open.
    pub(super) fn end_stage_read(&self) -> Result<()> {
        let _mutation = self.begin_non_ddl_boundary();
        self.advance_binding_transaction_epoch();
        self.gap_details_stage_stamp.set(None);
        assert!(self.stage_read.get(), "no crate stage holds a read");
        self.stage_read.set(false);
        self.stage_paused.set(false);
        self.advance_read_snapshot_epoch();
        self.clear_operation_change_stamp();
        self.commit_stage_read_or_mark_lost()
    }

    /// Let this request's own publication be seen. A capsule is published
    /// through the store's writer in the middle of a stage and admitted from
    /// this reader right after, so the stage's snapshot ends before the
    /// publication and a new one starts after it
    /// ([`Self::resume_stage_read`]). Outside a stage this does nothing.
    #[doc(hidden)]
    pub fn pause_stage_read(&self) -> Result<()> {
        if self.stage_read.get() {
            let _mutation = self.begin_non_ddl_boundary();
            self.advance_binding_transaction_epoch();
            self.advance_stage_pause_epoch();
            self.gap_details_stage_stamp.set(None);
            self.clear_operation_change_stamp();
            self.commit_stage_read_or_mark_lost()?;
            self.stage_paused.set(true);
            self.advance_read_snapshot_epoch();
        }
        Ok(())
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn resume_stage_read(&self) -> Result<()> {
        if self.stage_read.get() {
            let _mutation = self.begin_non_ddl_boundary();
            self.advance_binding_transaction_epoch();
            self.advance_stage_pause_epoch();
            self.gap_details_stage_stamp.set(None);
            assert!(self.connection().is_autocommit());
            self.clear_operation_change_stamp();
            self.connection().execute_batch("BEGIN DEFERRED")?;
            self.stage_paused.set(false);
            self.advance_read_snapshot_epoch();
        }
        Ok(())
    }

    /// A stage whose COMMIT fails is rolled back by its caller, losing its
    /// TEMP writes, so the retained selection is marked rolled back first.
    fn commit_stage_read_or_mark_lost(&self) -> Result<()> {
        let committed = self.commit_stage_read();
        if committed.is_err() {
            self.stage_transaction_lost.set(true);
            self.retained().rolled_back.set(true);
            self.advance_temp_ddl_epoch();
            self.forget_temp_schema_readiness();
        }
        committed
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn commit_stage_read(&self) -> Result<()> {
        let conn = self.connection();
        assert_no_statement_in_progress(conn);
        assert_no_main_write(conn);
        if !conn.is_autocommit() {
            conn.execute_batch("COMMIT")?;
        }
        Ok(())
    }

    pub(super) fn crate_access_memo(
        &self,
    ) -> &RefCell<Option<super::resolution_operation::rust_crate_access::CrateAccessMemo>> {
        &self.crate_access
    }

    pub(super) fn path_endpoint_header_memo(
        &self,
    ) -> &RefCell<
        super::selected_read_memo::ExactReadMemo<
            super::resolution_lexical::PathEndpointHeaderReadKey,
            Vec<SelectedResolutionMountOrdinal>,
        >,
    > {
        &self.path_endpoint_header_memo
    }

    // Only SQLite-enforced read-only main connections may reuse a certificate:
    // data_version does not witness commits made by the same connection.
    pub(super) fn interior_validation_stamp(&self) -> Result<Option<MainPublicationStamp>> {
        if self.retained().interior_certificates.main_is_readonly {
            self.operation_workspace_stamp().map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn begin_operation_reads(&mut self) {
        assert!(self.operation_change_stamp.is_none());
        self.operation_change_stamp = Some(Cell::new(None));
    }

    fn clear_operation_change_stamp(&self) {
        self.clear_operation_memos();
    }

    fn clear_operation_memos(&self) {
        self.rust_membership_memo.borrow_mut().take();
        self.replay_admission_memo.borrow_mut().clear();
        *self.stage_family_occupancy.borrow_mut() = Default::default();
        if let Some(memo) = &self.operation_change_stamp {
            memo.set(None);
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn operation_workspace_stamp(&self) -> Result<MainPublicationStamp> {
        let Some(memo) = &self.operation_change_stamp else {
            return main_publication_stamp(self.connection());
        };
        let scope = self.scope_identity();
        let stage = self.staged_read_epoch();
        if let Some(cached) = memo.get()
            && cached.scope == scope
            && cached.stage == stage
        {
            return Ok(cached.stamp);
        }
        // Selected main facts and mounts are immutable for this operation.
        // Arbitrary TEMP writes advance the direct epoch before writing, even
        // on failure; publication commits advance the content epoch before
        // another selected read. Private buffers are excluded from authority.
        let stamp = main_publication_stamp(self.connection())?;
        memo.set(Some(OperationChangeStamp {
            scope,
            stage,
            stamp,
        }));
        Ok(stamp)
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn read_change_stamp(&self) -> Result<SelectedResolutionReadStamp> {
        // Keep the connection's unowned-write accounting fresh even on a
        // pragma memo hit. Successful private buffer writes cancel exactly.
        Ok(self
            .retained()
            .stamp_from_workspace(self.connection(), self.operation_workspace_stamp()?))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn observe_lost_read_snapshot(&self) {
        if self.stage_read.get() && self.connection().is_autocommit() {
            self.advance_read_snapshot_epoch();
            // Unless the stage is paused on purpose, SQLite rolled the whole
            // stage transaction back (an interrupted TEMP write), dropping
            // every TEMP write of the stage.
            if !self.stage_paused.get() {
                self.stage_transaction_lost.set(true);
                self.retained().rolled_back.set(true);
                self.advance_temp_ddl_epoch();
                self.forget_temp_schema_readiness();
            }
        }
    }

    fn advance_read_snapshot_epoch(&self) {
        self.rust_membership_memo.borrow_mut().take();
        self.read_snapshot_epoch.set(
            self.read_snapshot_epoch
                .get()
                .checked_add(1)
                .expect("reader snapshot epoch exhausted"),
        );
    }

    fn advance_binding_transaction_epoch(&self) {
        self.rust_membership_memo.borrow_mut().take();
        self.binding_transaction_epoch.set(
            self.binding_transaction_epoch
                .get()
                .checked_add(1)
                .expect("reader binding transaction epoch exhausted"),
        );
    }

    /// A lease from this inventory's live, pooled, main-read-only stage snapshot.
    /// Catalog, attached-database and model inputs require separate currency proofs.
    pub fn reader_binding(&self) -> Result<super::reader_binding::ReaderBinding> {
        use super::reader_binding::ReaderBindingAuthority;
        self.bind_reader_snapshot(|stamp, has_overlay_inputs| {
            // A capsule can commit before this read snapshot was established.
            // Full fact readers still require the complete inventory check.
            let baseline = self.retained().stamp;
            let current = if stamp == baseline {
                true
            } else if !stamp.rolled_back
                && stamp.temp_schema_version == baseline.temp_schema_version
                && stamp.unowned_changes == baseline.unowned_changes
            {
                match self.revalidate(&self.cancellation)? {
                    SelectedResolutionRevalidationOutcome::Current => true,
                    SelectedResolutionRevalidationOutcome::Stale(_) => false,
                    SelectedResolutionRevalidationOutcome::Cancelled => {
                        return Err(StoreError::cancelled(
                            "reader binding revalidation was cancelled",
                        ));
                    }
                }
            } else {
                false
            };
            if !current {
                return Ok(None);
            }
            // A captured editor buffer may match the publication byte for byte.
            // TEMP overlay rows still require a different reader authority.
            let overlay_free = !has_overlay_inputs
                && (self.project_overlay_oids.borrow().is_empty()
                    || self
                        .selected_content_comparisons(&[], |_| true)?
                        .iter()
                        .all(SelectedContentComparison::unchanged));
            let main_only = overlay_free && self.has_unstaged_workspace_scope();
            let published_rust_summary = main_only
                || (overlay_free
                    && self.has_untampered_published_rust_selection()
                    && !stamp.rolled_back
                    && stamp.main_schema_version == baseline.main_schema_version
                    && stamp.temp_schema_version == baseline.temp_schema_version
                    && stamp.unowned_changes == baseline.unowned_changes
                    && self.rust_placement_epoch_is_current()?);
            Ok(Some(ReaderBindingAuthority::Full {
                main_only,
                configuration_only: self.proves_configuration_only_selection()?,
                published_rust_summary,
            }))
        })
    }

    /// Coverage reads the selected placement view and its published owners. It
    /// borrows the live Rust read snapshot, but never consults capsule facts.
    #[doc(hidden)]
    pub fn rust_topology_coverage_binding(&self) -> Result<super::reader_binding::ReaderBinding> {
        use super::reader_binding::ReaderBindingAuthority;
        self.bind_reader_snapshot(|stamp, has_overlay_inputs| {
            if self.cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "Rust topology coverage was cancelled",
                ));
            }
            let baseline = self.retained().stamp;
            if stamp.rolled_back
                || stamp.main_schema_version != baseline.main_schema_version
                || stamp.temp_schema_version != baseline.temp_schema_version
                || stamp.unowned_changes != baseline.unowned_changes
                || !self.rust_placement_epoch_is_current()?
            {
                return Ok(None);
            }
            Ok(Some(ReaderBindingAuthority::RustTopologyCoverage {
                reusable: !has_overlay_inputs && self.project_overlay_oids.borrow().is_empty(),
            }))
        })
    }

    /// Check the publication inputs of the staged Rust unit selection in the
    /// same read transaction that will consume its placements.
    #[expect(
        clippy::disallowed_methods,
        reason = "#14961: selection currency proof"
    )]
    fn rust_placement_epoch_is_current(&self) -> Result<bool> {
        let epoch: i64 = self.connection().prepare_cached(
            "SELECT coalesce((
                SELECT epoch.epoch
                FROM temp.selected_workspace_revisions AS selected
                JOIN main.workspace_selection_epochs AS epoch USING (workspace_id, lang, generation, revision)
                WHERE selected.lang = 'rust'
            ), 0)"
        )?.query_row([], |row| row.get(0))?;
        Ok(epoch == self.retained().rust_selection_epoch)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn bind_reader_snapshot(
        &self,
        prove: impl FnOnce(
            SelectedResolutionReadStamp,
            bool,
        ) -> Result<Option<super::reader_binding::ReaderBindingAuthority>>,
    ) -> Result<super::reader_binding::ReaderBinding> {
        use super::reader_binding::ReaderBinding;
        self.observe_lost_read_snapshot();
        if !self.stage_read.get()
            || self.connection().is_autocommit()
            || !self.connection().is_readonly(rusqlite::MAIN_DB)?
        {
            return Ok(ReaderBinding::unestablished());
        }
        // BEGIN DEFERRED alone does not establish a WAL snapshot.
        let _: i64 =
            self.connection()
                .query_row("SELECT count(*) FROM main.sqlite_schema", [], |row| {
                    row.get(0)
                })?;
        let stamp = self.retained().current_stamp(self.connection())?;
        let temp_ddl_epoch_before = self.temp_ddl_epoch.get();
        let temp_rollback_epoch_before = self.temp_rollback_epoch.get();
        let temp_tx_commits_before = self.temp_tx_commits.get();
        let stage_pause_epoch_before = self.stage_pause_epoch.get();
        let binding_transaction_epoch_before = self.binding_transaction_epoch.get();
        let staged_read_epoch_before = self.staged_read_epoch();
        let capture = super::schema_lease::SchemaLease::capture_with_full_temp(
            self.connection(),
            self.conn.cache_budget,
        )?;
        let schema = capture.lease;
        if stamp != self.retained().stamp {
            self.advance_read_snapshot_epoch();
        }
        let has_overlay_inputs: bool =
            self.connection()
                .query_row(OVERLAY_INPUTS_PRESENT_SQL, [], |row| row.get(0))?;
        let Some(authority) = prove(stamp, has_overlay_inputs)? else {
            return Ok(ReaderBinding::unestablished());
        };
        let binding = ReaderBinding::from_lease(
            self.stage_request_identity,
            self.binding_transaction_epoch.get(),
            self.read_snapshot_epoch.get(),
            self.retained().routing_digest,
            self.fingerprint(),
            stamp,
            schema,
            self.connection().total_changes(),
            self.scope_identity(),
            self.staged_read_epoch(),
            authority,
        );
        if !self.in_schema_or_boundary_fence()
            && self.temp_ddl_epoch.get() == temp_ddl_epoch_before
            && self.temp_rollback_epoch.get() == temp_rollback_epoch_before
            && self.temp_tx_commits.get() == temp_tx_commits_before
            && self.stage_pause_epoch.get() == stage_pause_epoch_before
            && self.binding_transaction_epoch.get() == binding_transaction_epoch_before
            && self.staged_read_epoch() == staged_read_epoch_before
            && !self.connection().is_autocommit()
        {
            self.schema_loan.set(Some(SchemaLoan {
                lease: schema,
                temp_ddl_epoch: temp_ddl_epoch_before,
                temp_rollback_epoch: temp_rollback_epoch_before,
                temp_tx_commits: temp_tx_commits_before,
                stage_pause_epoch: stage_pause_epoch_before,
                reader_request: self.stage_request_identity,
                transaction_epoch: binding_transaction_epoch_before,
                read_snapshot_epoch: self.read_snapshot_epoch.get(),
                scope: self.scope_identity(),
                stage: staged_read_epoch_before,
            }));
        }
        if !self.in_schema_or_boundary_fence()
            && self.temp_ddl_epoch.get() == temp_ddl_epoch_before
            && self.temp_rollback_epoch.get() == temp_rollback_epoch_before
            && self.binding_transaction_epoch.get() == binding_transaction_epoch_before
            && self.staged_read_epoch() == staged_read_epoch_before
            && !stamp.rolled_back
        {
            self.selection_schema_loan.set(Some(SelectionSchemaLoan {
                capture,
                temp_ddl_epoch: temp_ddl_epoch_before,
                temp_rollback_epoch: temp_rollback_epoch_before,
                main_schema_version: stamp.main_schema_version,
                temp_schema_version: stamp.temp_schema_version,
            }));
        }
        Ok(binding)
    }

    /// SQLite's data_version changes after a commit from another connection.
    /// It cannot witness writes by this connection or commits while a reader
    /// holds an old snapshot, so only an autocommit, read-only main database
    /// may lend this stamp to an operation-local publication memo.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn publication_data_version(&self) -> Result<Option<i64>> {
        publication_data_version_on(self.connection())
    }

    /// The exact selected mount inventory, re-read after Main drifted.
    ///
    /// A data-version bump can come from an opportunistic collection or from
    /// the operation's own immutable-capsule publication, neither of which
    /// moves the selection. Only a changed selection invalidates a staged or
    /// restored operation (#15515).
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (selection currency probe); must not produce answers"
    )]
    pub(super) fn current_selection_fingerprint(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<CurrentSelectionFingerprint> {
        let staged = super::resolution::with_resolution_read_progress_handler(
            self.connection(),
            cancellation,
            |conn| {
                let tx = conn.unchecked_transaction()?;
                let staged = read_selected_inventory(&tx, cancellation)?;
                tx.rollback()?;
                Ok(staged)
            },
        )?;
        Ok(match staged {
            StagedSelection::Ready(ready) => {
                #[cfg(any(test, feature = "test-support"))]
                let fingerprint = {
                    let mut fingerprint = ready.fingerprint;
                    if FORCE_SELECTION_FINGERPRINT_MISMATCH_FOR_TEST.with(|slot| slot.get()) {
                        fingerprint[0] ^= 0xff;
                    }
                    fingerprint
                };
                #[cfg(not(any(test, feature = "test-support")))]
                let fingerprint = ready.fingerprint;
                CurrentSelectionFingerprint::Ready(fingerprint)
            }
            StagedSelection::Stale(reason) => CurrentSelectionFingerprint::Stale(reason),
            StagedSelection::Cancelled => CurrentSelectionFingerprint::Cancelled,
            StagedSelection::Unavailable(_) => {
                CurrentSelectionFingerprint::Stale(SelectedResolutionStale::MountInventoryChanged)
            }
        })
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn revalidate(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionRevalidationOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionRevalidationOutcome::Cancelled);
        }
        self.retention_authorized.set(false);
        // Finish is an external freshness boundary, not an interior memo hit.
        self.clear_operation_change_stamp();
        let current = self.retained().current_stamp(self.connection())?;
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionRevalidationOutcome::Cancelled);
        }
        if current == self.retained().stamp {
            self.retention_authorized.set(true);
            return Ok(SelectedResolutionRevalidationOutcome::Current);
        }

        if self.stage_request_used.get() {
            match super::resolution_stage::validate_admissions(self.connection(), cancellation)? {
                SelectedResolutionRevalidationOutcome::Current => {}
                outcome => return Ok(outcome),
            }
        }

        if self.inventory_revalidation_memo.get() == Some(current) {
            // Stage admissions above still belong to this finish. Only the
            // unchanged mount-inventory read is reused. Do not authorize
            // cross-request reader retention against the original stamp.
            return Ok(SelectedResolutionRevalidationOutcome::Current);
        }

        // Drift is exceptional. Re-read only after the constant-size stamp
        // changed so typed authority failures remain visible to callers.
        let expected_fingerprint = self.fingerprint();
        let result = super::resolution::with_resolution_read_progress_handler(
            self.connection(),
            cancellation,
            |conn| read_selected_inventory(conn, cancellation),
        );
        let staged = match result {
            Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                return Ok(SelectedResolutionRevalidationOutcome::Cancelled);
            }
            Err(error) => return Err(error),
            Ok(staged) => staged,
        };
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionRevalidationOutcome::Cancelled);
        }
        match staged {
            StagedSelection::Ready(staged) if staged.fingerprint == expected_fingerprint => {
                self.inventory_revalidation_memo.set(Some(current));
                Ok(SelectedResolutionRevalidationOutcome::Current)
            }
            StagedSelection::Ready(_) | StagedSelection::Unavailable(_) => {
                Ok(SelectedResolutionRevalidationOutcome::Stale(
                    SelectedResolutionStale::MountInventoryChanged,
                ))
            }
            StagedSelection::Cancelled => Ok(SelectedResolutionRevalidationOutcome::Cancelled),
            StagedSelection::Stale(reason) => {
                Ok(SelectedResolutionRevalidationOutcome::Stale(reason))
            }
        }
    }
}

pub(super) fn publication_data_version_on(conn: &Connection) -> Result<Option<i64>> {
    if !conn.is_autocommit() || !conn.is_readonly(rusqlite::MAIN_DB)? {
        return Ok(None);
    }
    Ok(Some(
        conn.prepare_cached("PRAGMA main.data_version")?
            .query_row([], |row| row.get(0))?,
    ))
}

impl Drop for SelectedResolutionMountInventory<'_> {
    fn drop(&mut self) {
        // Handback probes and TEMP cleanup happen after the selected answer has
        // been computed. They cannot be inputs to a pending statement family.
        let _handback = brokk_bifrost_core::attribution::capture_frame_active()
            .then(brokk_bifrost_core::attribution::classifier_statements);
        #[cfg(any(test, feature = "test-support"))]
        if FORCE_MACRO_READER_CLOSE_FOR_TEST.with(|value| value.get()) {
            self.raise_macro_reader_checkin(MacroReaderCheckin::Close);
        }
        let macro_frontier = self.retained_macro_frontier.get_mut().take();
        if self.stage_request_used.get()
            && let Err(error) = self.with_owned_temp_write(|connection| {
                connection.execute_batch(super::resolution_stage::CLEAR_REQUEST_SQL)?;
                Ok(())
            })
        {
            eprintln!("failed to clear selected resolution stage request rows: {error}");
            self.conn.discard_before_checkin();
            return;
        }
        let retained = self
            .retained
            .take()
            .expect("selected inventory returns its retained selection exactly once");
        let current = if self.retention_authorized.get() {
            Ok(retained.stamp)
        } else {
            retained.current_stamp(&self.conn)
        };
        // Portable fronts belong to the physical reader's region, independently
        // of its current selection. Full keys prevent reuse by another authority.
        if let Some(frontier) = macro_frontier {
            self.conn.put_macro_frontier(frontier);
        }
        match current {
            Ok(current)
                if current == retained.stamp
                    && self.macro_reader_checkin.get() != MacroReaderCheckin::Clear =>
            {
                self.conn.put_retained_resolution_selection(retained);
            }
            Ok(_) | Err(_) => {
                super::selected_summary_write(
                    super::SelectedSummaryWriteTarget::OnCheckin(&mut self.conn),
                    super::SelectedSummaryWrite::ClearSelection,
                    Some(&self.selected_rows_generation),
                    self.operation_change_stamp.is_some(),
                )
                .expect("scheduling selected cleanup cannot fail");
                if self.macro_reader_checkin.get() == MacroReaderCheckin::Clear {
                    self.conn.verify_selection_clear_on_checkin(retained);
                }
            }
        }
        if self.macro_reader_checkin.get() == MacroReaderCheckin::Close {
            #[cfg(any(test, feature = "test-support"))]
            super::resolution_operation::note_macro_reader_discard_for_test();
            self.conn.discard_before_checkin();
        }
    }
}

/// A write to this reader's temp tables.
///
/// It is a SAVEPOINT, so it nests inside a crate stage's read transaction
/// and, outside one, starts and commits its own transaction as BEGIN and
/// COMMIT did. An interrupted INSERT, UPDATE or DELETE rolls back the whole
/// enclosing transaction, so a rollback that finds the connection in
/// autocommit has nothing left to undo.
struct TempWrite<'c> {
    conn: &'c Connection,
    open: bool,
}

/// Settles, unless its savepoint commits, what the savepoint's rollback
/// undid. A deliberate rollback (the transaction still open) drops the TEMP
/// writes and DDL made inside it, so the schema accounting returns to its
/// value before the savepoint and the TEMP readiness flags are forgotten;
/// the selection is then exactly as it was. A lost transaction (SQLite
/// already rolled the whole transaction back, the commit failed, or the
/// write unwound) can also have dropped writes accounted before the
/// savepoint, which no count can see, so a lost transaction prevents
/// retention: the retained selection is marked rolled back.
struct SavepointRollback<'s, 'store> {
    selection: &'s SelectedResolutionMountInventory<'store>,
    committed_before: i64,
    committed: bool,
    lost: bool,
}

impl Drop for SavepointRollback<'_, '_> {
    fn drop(&mut self) {
        if !self.committed {
            let retained = self.selection.retained();
            retained.committed_schema_changes.set(self.committed_before);
            self.selection.forget_temp_schema_readiness();
            self.selection.advance_temp_rollback_epoch();
            if self.lost || std::thread::panicking() {
                retained.rolled_back.set(true);
            }
        }
    }
}

const TEMP_WRITE_SAVEPOINT: &str = "selected_temp_write";
/// Overlay masks or content mounts: a binding with either never proves main.
pub(super) const OVERLAY_INPUTS_PRESENT_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks \
     UNION ALL SELECT 1 FROM temp.selected_resolution_content_mounts)";
pub(super) const TEMP_WRITE_BEGIN_SQL: &str = "SAVEPOINT selected_temp_write";
pub(super) const TEMP_WRITE_COMMIT_SQL: &str = "RELEASE selected_temp_write";

impl<'c> TempWrite<'c> {
    fn begin(conn: &'c Connection) -> Result<Self> {
        conn.execute_batch(TEMP_WRITE_BEGIN_SQL)?;
        Ok(Self { conn, open: true })
    }

    fn commit(mut self) -> Result<()> {
        self.open = false;
        if self.conn.is_autocommit() {
            return Err(StoreError::new(
                "a temp write's transaction was rolled back before it committed",
            ));
        }
        self.conn.execute_batch(TEMP_WRITE_COMMIT_SQL)?;
        Ok(())
    }

    fn rollback(mut self) -> Result<()> {
        self.open = false;
        self.undo()
    }

    fn undo(&self) -> Result<()> {
        if self.conn.is_autocommit() {
            return Ok(());
        }
        self.conn.execute_batch(&format!(
            "ROLLBACK TO {TEMP_WRITE_SAVEPOINT}; RELEASE {TEMP_WRITE_SAVEPOINT}"
        ))?;
        Ok(())
    }
}

impl Drop for TempWrite<'_> {
    fn drop(&mut self) {
        if self.open
            && let Err(error) = self.undo()
        {
            eprintln!("analyzer store could not roll back a temp write: {error}");
        }
    }
}

/// A read transaction ends only when no statement on the connection is still
/// stepping: a stage's snapshot must not end under a cursor that is reading it.
fn assert_no_statement_in_progress(conn: &Connection) {
    // SAFETY: `handle` is this open connection's database. sqlite3_next_stmt,
    // sqlite3_stmt_busy and sqlite3_sql only read the connection's own
    // statement list and statement text, and nothing here outlives the call.
    unsafe {
        let db = conn.handle();
        let mut statement = rusqlite::ffi::sqlite3_next_stmt(db, std::ptr::null_mut());
        while !statement.is_null() {
            if rusqlite::ffi::sqlite3_stmt_busy(statement) != 0 {
                let sql = std::ffi::CStr::from_ptr(rusqlite::ffi::sqlite3_sql(statement));
                panic!(
                    "a stage read transaction ends while a statement is stepping: {}",
                    sql.to_string_lossy()
                );
            }
            statement = rusqlite::ffi::sqlite3_next_stmt(db, statement);
        }
    }
}

/// A selected reader writes only its temp tables. A crate stage holds its
/// read transaction on the reader, so a main-database write there would be
/// committed with the stage instead of on its own.
fn assert_no_main_write(conn: &Connection) {
    // SAFETY: `handle` is this open connection's database and the schema name
    // is a NUL-terminated literal; sqlite3_txn_state only reads state.
    let state = unsafe { rusqlite::ffi::sqlite3_txn_state(conn.handle(), c"main".as_ptr()) };
    assert_ne!(
        state,
        rusqlite::ffi::SQLITE_TXN_WRITE,
        "a selected reader wrote the main database"
    );
}

fn read_change_stamp(
    conn: &Connection,
    owned_change_baseline: u64,
    committed_request_changes: u64,
) -> Result<SelectedResolutionReadStamp> {
    Ok(selected_read_stamp(
        conn,
        owned_change_baseline,
        committed_request_changes,
        main_publication_stamp(conn)?,
    ))
}

fn selected_read_stamp(
    conn: &Connection,
    owned_change_baseline: u64,
    committed_request_changes: u64,
    stamp: MainPublicationStamp,
) -> SelectedResolutionReadStamp {
    let MainPublicationStamp {
        main_data_version,
        main_schema_version,
        temp_schema_version,
    } = stamp;
    let unowned_changes = conn
        .total_changes()
        .checked_sub(owned_change_baseline)
        .and_then(|changes| changes.checked_sub(committed_request_changes))
        .expect("owned selection changes are a subset of connection total changes");
    SelectedResolutionReadStamp {
        main_data_version,
        main_schema_version,
        temp_schema_version,
        unowned_changes,
        rolled_back: false,
    }
}

/// Bounded language authority metadata; the workspace identity has validated
/// fixed digest width. Variable selection inputs and all mount rows stay in TEMP.
struct RetainedSelectedMetadata {
    // Bounded by the registered language inventory, independent of mount count.
    module_definition_providers: Vec<super::language_support::ModuleDefinitionProvider>,
    namespace_definition_providers: Vec<(
        String,
        Language,
        super::language_support::NamespaceDefinitionProvider,
    )>,
    has_conditional_type_seeds: bool,
    // A fixed selection property, so endpoint admission need not query language
    // rows on every newly borrowed Rust-only operation.
    has_registered_member_semantics: bool,
    has_go_semantics: bool,
    // Likewise for the Java lexical hierarchy replay: a selection without Java
    // semantics never prepares one, so Rust-only points pay no read for it.
    has_java_semantics: bool,
    // The shared JVM hierarchy replay is available to Java, Kotlin, and Scala
    // selections while keeping Rust-only point work out of that path.
    has_jvm_semantics: bool,
    // A selection whose languages have no universe table never reads a
    // reference spelling for one.
    has_universe_semantics: bool,
    // Fixed selection property: Rust overlay placement checks only apply when
    // the selection contains at least one Rust overlay mask or content mount.
    has_rust_overlay_inputs: bool,
    // The generation bumped by the connection's selected-summary triggers.
    // Retained reuse keeps this Arc together with the connection-local
    // function, rather than replacing the function and expiring cached plans.
    selected_rows_generation: Arc<AtomicU64>,
    workspace_id: String,
    fingerprint: [u8; 32],
    persisted_mount_count: usize,
    expected_transient_replacement_count: usize,
}

impl RetainedSelectedMetadata {
    fn from_staged(
        staged: &StagedReadySelection,
        selected_rows_generation: Arc<AtomicU64>,
    ) -> Self {
        Self {
            module_definition_providers: staged
                .languages
                .iter()
                .filter_map(|language| {
                    super::store_language_support(language.semantic_language())?
                        .module_definition_provider()
                })
                .collect(),
            namespace_definition_providers: staged
                .languages
                .iter()
                .filter_map(|language| {
                    let provider = super::store_language_support(language.semantic_language())?
                        .namespace_definition_provider()?;
                    Some((
                        language.storage_language().to_owned(),
                        language.semantic_language(),
                        provider,
                    ))
                })
                .collect(),
            has_conditional_type_seeds: staged.languages.iter().any(|language| {
                super::store_language_support(language.semantic_language())
                    .is_some_and(|support| support.has_conditional_type_seeds())
            }),
            has_registered_member_semantics: staged.languages.iter().any(|language| {
                super::language_support::qualified_member_registrations()
                    .iter()
                    .any(|entry| entry.language == language.semantic_language())
            }),
            has_go_semantics: staged
                .languages
                .iter()
                .any(|language| language.semantic_language() == Language::Go),
            has_java_semantics: staged
                .languages
                .iter()
                .any(|language| language.semantic_language() == Language::Java),
            has_jvm_semantics: staged
                .languages
                .iter()
                .any(|language| language_has_jvm_semantics(language.semantic_language())),
            has_universe_semantics: staged.languages.iter().any(|language| {
                crate::analyzer::resolution::universe_has_table(language.semantic_language())
            }),
            has_rust_overlay_inputs: staged
                .overlay_masks
                .iter()
                .any(|mask| mask.storage_language == "rust")
                || staged.mounts.iter().any(|mount| {
                    mount.storage_language == "rust" && mount.file_version_id.is_none()
                }),
            selected_rows_generation,
            workspace_id: staged.workspace_id.clone(),
            fingerprint: staged.fingerprint,
            persisted_mount_count: staged.mounts.len(),
            expected_transient_replacement_count: staged.expected_transient_replacement_count,
        }
    }
}

#[doc(hidden)]
pub struct StagedReadySelection {
    #[doc(hidden)]
    pub workspace_id: String,
    #[doc(hidden)]
    pub languages: Vec<SelectedResolutionLanguageState>,
    #[doc(hidden)]
    pub overlay_masks: Vec<SelectedResolutionOverlayMaskState>,
    #[doc(hidden)]
    pub mounts: Vec<SelectedResolutionMountRecord>,
    #[doc(hidden)]
    pub fingerprint: [u8; 32],
    #[doc(hidden)]
    pub expected_transient_replacement_count: usize,
}

enum StagedSelection {
    Ready(Box<StagedReadySelection>),
    Unavailable(SelectedResolutionUnavailable),
    Cancelled,
    Stale(SelectedResolutionStale),
}

impl AnalyzerStore {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn open_selected_resolution_mount_inventory(
        &self,
        workspace_id: &WorkspaceId,
        snapshots: &WorkspaceSnapshots,
        languages: &[SelectedResolutionLanguage],
        overlay_masks: &[SelectedResolutionOverlayMask],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionMountInventoryOutcome<'_>> {
        self.open_selected_resolution_mount_inventory_with_content_mounts(
            workspace_id,
            snapshots,
            languages,
            overlay_masks,
            &[],
            cancellation,
        )
    }

    #[doc(hidden)]
    pub fn open_selected_resolution_mount_inventory_with_content_mounts(
        &self,
        workspace_id: &WorkspaceId,
        snapshots: &WorkspaceSnapshots,
        languages: &[SelectedResolutionLanguage],
        overlay_masks: &[SelectedResolutionOverlayMask],
        content_mounts: &[SelectedResolutionContentMountRequest],
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionMountInventoryOutcome<'_>> {
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
        }
        let Some(validated) = validate_selection_input(
            workspace_id,
            snapshots,
            languages,
            overlay_masks,
            content_mounts,
            cancellation,
        )?
        else {
            return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
        };
        self.open_selected_operation_mount_inventory(validated, cancellation)
    }

    // Both route replay and operation admission normalize the validated mounts
    // and masks that are redundant with the pinned Rust source publication.
    pub(super) fn open_selected_operation_mount_inventory(
        &self,
        mut validated: RetainedResolutionSelectionKey,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionMountInventoryOutcome<'_>> {
        if let Some(rust_snapshot) = validated.snapshots.get("rust")
            && !self.rust_head_manifest_set_seed_already_checked(rust_snapshot)
        {
            let needs_seed = {
                let Some(conn) =
                    self.cancellable_read_conn_for_resolution(&validated, cancellation)?
                else {
                    return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                };
                Self::rust_head_manifest_set_needs_seed(&conn, rust_snapshot)?
            };
            if needs_seed {
                self.seed_rust_head_manifest_set_if_head(rust_snapshot)?;
            }
            self.mark_rust_head_manifest_set_seed_checked(rust_snapshot);
        }
        let rust_overlays = validated.content_mounts.iter().filter(|mount| {
            mount.storage_language() == "rust"
                && matches!(
                    mount.overlay_authority(),
                    Some(SelectedResolutionOverlayAuthority::LiveOverlay { .. })
                )
                && validated
                    .overlay_masks
                    .binary_search_by_key(&("rust", mount.persisted_relative_path()), |mask| {
                        (mask.storage_language(), mask.persisted_relative_path())
                    })
                    .is_ok_and(|index| {
                        validated.overlay_masks[index].intent()
                            == SelectedResolutionOverlayIntent::Replacement
                    })
        });
        if let Some(snapshot) = validated.snapshots.get("rust")
            && rust_overlays.clone().next().is_some()
        {
            let Some(conn) = self.cancellable_read_conn_for_resolution(&validated, cancellation)?
            else {
                return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
            };
            let mut published_paths = HashSet::default();
            for mount in rust_overlays {
                if cancellation.is_cancelled() {
                    return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                }
                if mount.matches_published_rust_source(&conn, snapshot, cancellation)? {
                    published_paths.insert(mount.persisted_relative_path().to_owned());
                }
            }
            if !published_paths.is_empty() {
                let keep = |language: &str, path: &str| {
                    language != "rust" || !published_paths.contains(path)
                };
                validated
                    .overlay_masks
                    .retain(|mask| keep(mask.storage_language(), mask.persisted_relative_path()));
                validated.content_mounts.retain(|mount| {
                    keep(mount.storage_language(), mount.persisted_relative_path())
                });
            }
        }
        self.open_validated_selected_resolution_mount_inventory(validated, cancellation)
    }

    fn open_validated_selected_resolution_mount_inventory(
        &self,
        validated: RetainedResolutionSelectionKey,
        cancellation: &CancellationToken,
    ) -> Result<SelectedResolutionMountInventoryOutcome<'_>> {
        let RetainedResolutionSelectionKey {
            workspace_id,
            snapshots: selected_snapshots,
            languages,
            overlay_masks,
            content_mounts,
        } = &validated;
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
        }
        if let Some(language) = languages
            .iter()
            .find(|language| !selected_snapshots.contains_key(language.storage_language()))
        {
            return Ok(SelectedResolutionMountInventoryOutcome::Unavailable(
                SelectedResolutionUnavailable::MissingWorkspaceSnapshot {
                    storage_language: language.storage_language.clone(),
                },
            ));
        }
        let Some(mut conn) = self.cancellable_read_conn_for_resolution(&validated, cancellation)?
        else {
            return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
        };
        // These indexed query shapes have parameter-independent access-path
        // laws. Keep plans and planner policy for the retained pooled reader;
        // a general checkout restores its prior policy. Writer fallback stays
        // scoped and restores even on cancellation/unwind.
        conn.retain_resolution_query_plans()?;

        let admitted = with_resolution_progress_handler(&mut conn, cancellation, |conn| {
            for request in content_mounts {
                let owner = selected_snapshots
                    .get(request.storage_language())
                    .expect("selected language snapshot checked above");
                if let Some(outcome) = request.validate_publication(conn, owner, cancellation)? {
                    return Ok(Some(outcome));
                }
            }
            Ok(None)
        });
        // Admission only reads main authority; preserve any existing reader TEMP
        // state on failure, including writer fallback readers without a pool.
        match admitted {
            Ok(None) => {}
            Ok(Some(outcome)) => {
                return Ok(match outcome {
                    StagedSelection::Cancelled => {
                        SelectedResolutionMountInventoryOutcome::Cancelled
                    }
                    StagedSelection::Stale(stale) => {
                        SelectedResolutionMountInventoryOutcome::Stale(stale)
                    }
                    StagedSelection::Unavailable(unavailable) => {
                        SelectedResolutionMountInventoryOutcome::Unavailable(unavailable)
                    }
                    StagedSelection::Ready(_) => {
                        unreachable!("witness validation does not construct an inventory")
                    }
                });
            }
            Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
            }
            Err(error) => {
                return Err(error);
            }
        }

        if let Some(mut retained) = conn.take_retained_resolution_selection()
            && retained.routing_digest == validated.routing_digest()
        {
            let current = with_resolution_progress_handler(&mut conn, cancellation, |conn| {
                if !validated.equals_selected_rows(conn)? {
                    return Ok(false);
                }
                if retained.is_current(conn)? {
                    return Ok(true);
                }
                retained.rebaseline_main_drift(conn, selected_snapshots, cancellation)
            });
            match current {
                Ok(true) => {
                    #[cfg(any(test, feature = "test-support"))]
                    SELECTION_OPEN_COUNTS.with(|cell| {
                        let (fresh, reused) = cell.get();
                        cell.set((fresh, reused + 1));
                    });
                    let selected_rows_generation =
                        Arc::clone(&retained.ready.selected_rows_generation);
                    let mount_rebaser = MountRebaser::for_persisted_mount_count(
                        retained.ready.persisted_mount_count,
                    );
                    return Ok(SelectedResolutionMountInventoryOutcome::Ready(Box::new(
                        SelectedResolutionMountInventory {
                            store_identity: self as *const _ as usize,
                            retained: Some(retained),
                            requested_mounts: RequestedResolutionMountRows::default(),
                            enumerated_mounts: OnceCell::new(),
                            requested_languages: OnceCell::new(),
                            requested_masks: OnceCell::new(),
                            rust_overlay_delta: OnceCell::new(),
                            mount_rebaser: RefCell::new(mount_rebaser),
                            retention_authorized: Cell::new(false),
                            stage_request_used: Cell::new(false),
                            stage_request_identity: next_stage_request_identity(),
                            derivation_binding: RefCell::new(None),
                            rust_membership_memo: RefCell::new(None),
                            cancellation: cancellation.clone(),
                            declared_rust_route_recipe: RefCell::new(None),
                            project_overlay_oids: RefCell::new(Vec::new()),
                            replay_admission_memo: RefCell::default(),
                            #[cfg(test)]
                            replay_admission_stats: RefCell::default(),
                            context_token_counter: Cell::new(0),
                            stage_content_epoch: Cell::new(0),
                            stage_macro_frontier_commits: Cell::new(0),
                            stage_derive_helper_commits: Cell::new(0),
                            stage_retraction_epoch: Cell::new(0),
                            stage_direct_write_epoch: Cell::new(0),
                            stage_scope_writes: Cell::new(0),
                            stage_gap_candidate_writes: Cell::new(0),
                            temp_tx_commits: Cell::new(0),
                            macro_frontier_tx_commits: Cell::new(0),
                            derive_helper_tx_commits: Cell::new(0),
                            context_publication_tx_commits: Cell::new(0),
                            temp_rollback_epoch: Cell::new(0),
                            overlay_input_epoch: Cell::new(0),
                            scope_identity: Cell::new(scope_identity_of(&[])),
                            crate_access: RefCell::default(),
                            authority_validations: RefCell::default(),
                            authority_request_memo: RefCell::default(),
                            site_row_memo: RefCell::default(),
                            selected_unit_read_memo: RefCell::default(),
                            selected_lexical_read_memo: RefCell::default(),
                            rust_import_provenance:
                                super::resolution_operation::rust_crate_access::SelectedRustImportProvenance::new(
                                    self.retention_budget(),
                                ),
                            forward_candidate_rows: RefCell::default(),
                            closed_reason_reads: RefCell::default(),
                            identity_recipe_memo: RefCell::default(),
                            python_receiver_rows: RefCell::default(),
                            python_unit_metadata: RefCell::default(),
                            path_endpoint_header_memo: RefCell::default(),
                            inventory_revalidation_memo: Cell::new(None),
                            operation_change_stamp: None,
                            stage_family_occupancy: RefCell::default(),
                            published_context_tokens: RefCell::default(),
                            derive_helper_decisions: RefCell::default(),
                            stage_read: Cell::new(false),
                            stage_paused: Cell::new(false),
                            stage_pause_epoch: Cell::new(0),
                            stage_transaction_lost: Cell::new(false),
                            gap_details_stage_stamp: Cell::new(None),
                            selected_rows_generation,
                            binding_transaction_epoch: Cell::new(0),
                            read_snapshot_epoch: Cell::new(0),
                            schema_loan: Cell::new(None),
                            selection_schema_loan: Cell::new(None),
                            temp_ddl_epoch: Cell::new(0),
                            fixed_optional_ddl_epochs: Cell::new(0),
                            temp_ddl_depth: Cell::new(0),
                            non_ddl_boundary_depth: Cell::new(0),
                            generic_formals_schema_ready: Cell::new(false),
                            generic_formal_defaults_schema_ready: Cell::new(false),
                            reverse_candidate_keys_schema_ready: Cell::new(false),
                            shared_names: super::resolution::SharedNameTable::new(
                                self.resolution_shared_name_cache().clone(),
                            ),
                            retained_macro_frontier: RefCell::new(conn.take_macro_frontier()),
                            macro_reader_checkin: Cell::new(MacroReaderCheckin::Keep),
                            conn,
                        },
                    )));
                }
                Ok(false) => {}
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                }
                Err(error) => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Err(error);
                }
            }
        }

        conn.discard_before_checkin();
        conn.forget_applied_workspace_selection();
        if let Err(error) = ensure_revisioned_workspace_views(&conn) {
            schedule_preoperation_selection_cleanup(&mut conn);
            return Err(error);
        }
        let selected_rows_generation = super::register_selected_summary_generation(&conn)?;
        if let Err(error) = conn.execute_batch(selected_resolution_temp_schema_sql()) {
            schedule_preoperation_selection_cleanup(&mut conn);
            return Err(error.into());
        }
        if let Err(error) = clear_preoperation_selection(&conn) {
            schedule_preoperation_selection_cleanup(&mut conn);
            return Err(error);
        }
        // Main's change stamp is only a cheap drift probe. Lazy macro capsule
        // publication also advances it without changing selected mounts. On
        // drift, compare the exact selected inventory in one read transaction;
        // only a changed selection needs another staging attempt (#12171).
        let mut remaining_attempts = SELECTED_INVENTORY_ACQUISITION_ATTEMPTS;
        let (staged, verified_stamp) = loop {
            remaining_attempts -= 1;
            let selection_start_stamp = match read_change_stamp(&conn, conn.total_changes(), 0) {
                Ok(stamp) => stamp,
                Err(error) => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Err(error);
                }
            };

            let result = with_resolution_progress_handler(&mut conn, cancellation, |conn| {
                let tx = conn.transaction()?;
                if !insert_selection_input(
                    &tx,
                    workspace_id,
                    selected_snapshots,
                    languages,
                    overlay_masks,
                    content_mounts,
                    cancellation,
                )? {
                    tx.rollback()?;
                    return Ok((StagedSelection::Cancelled, 0));
                }
                // The Rust unit tables just filled from this snapshot; its scoped
                // epoch witnesses them when a later reuse sees only Main drift.
                let rust_epoch = super::rust_selection_epoch(&tx, selected_snapshots)?;
                let staged = read_selected_inventory(&tx, cancellation)?;
                if let StagedSelection::Ready(ready) = &staged
                    && !persist_selected_inventory(
                        &tx,
                        ready,
                        cancellation,
                        self.retention_budget(),
                    )?
                {
                    tx.rollback()?;
                    return Ok((StagedSelection::Cancelled, 0));
                }
                tx.commit()?;
                Ok((staged, rust_epoch))
            });

            let (staged, rust_epoch) = match result {
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                }
                Err(error) => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Err(error);
                }
                Ok(staged) => staged,
            };
            if cancellation.is_cancelled() {
                schedule_preoperation_selection_cleanup(&mut conn);
                return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
            }
            if !matches!(staged, StagedSelection::Ready(_)) {
                break (staged, None);
            }
            debug_assert!(
                conn.is_autocommit(),
                "selected mount inventory must not pin a main-database read transaction"
            );
            #[cfg(test)]
            AFTER_INVENTORY_STAGING.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook();
                }
            });
            let owned_change_baseline = conn.total_changes();
            let stamp = match read_change_stamp(&conn, owned_change_baseline, 0) {
                Ok(stamp) => stamp,
                Err(error) => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Err(error);
                }
            };
            if stamp.main_data_version == selection_start_stamp.main_data_version
                && stamp.main_schema_version == selection_start_stamp.main_schema_version
            {
                break (staged, Some((stamp, owned_change_baseline, rust_epoch)));
            }
            let expected_fingerprint = match &staged {
                StagedSelection::Ready(ready) => ready.fingerprint,
                _ => unreachable!("only a ready selection reaches freshness verification"),
            };
            let verified = with_resolution_progress_handler(&mut conn, cancellation, |conn| {
                let tx = conn.transaction()?;
                let current = read_selected_inventory(&tx, cancellation)?;
                // This stamp belongs to the same Main snapshot as the exact
                // inventory comparison. A later commit remains visible to
                // ordinary reader binding and finish revalidation.
                let stamp = read_change_stamp(&tx, owned_change_baseline, 0)?;
                tx.commit()?;
                Ok((current, stamp))
            });
            let (current, stamp) = match verified {
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                }
                Err(error) => {
                    schedule_preoperation_selection_cleanup(&mut conn);
                    return Err(error);
                }
                Ok(verified) => verified,
            };
            match current {
                StagedSelection::Ready(current) if current.fingerprint == expected_fingerprint => {
                    break (staged, Some((stamp, owned_change_baseline, rust_epoch)));
                }
                StagedSelection::Ready(_) => {}
                other => break (other, None),
            }
            if remaining_attempts == 0 {
                schedule_preoperation_selection_cleanup(&mut conn);
                return Ok(SelectedResolutionMountInventoryOutcome::Stale(
                    SelectedResolutionStale::MountInventoryChanged,
                ));
            }
            if let Err(error) = clear_preoperation_selection(&conn) {
                schedule_preoperation_selection_cleanup(&mut conn);
                return Err(error);
            }
        };
        match staged {
            StagedSelection::Ready(staged) => {
                let (stamp, owned_change_baseline, rust_selection_epoch) =
                    verified_stamp.expect("a ready selection carries its verified change stamp");
                let retained = RetainedResolutionSelection {
                    routing_digest: validated.routing_digest(),
                    ready: Box::new(RetainedSelectedMetadata::from_staged(
                        &staged,
                        Arc::clone(&selected_rows_generation),
                    )),
                    stamp,
                    rust_selection_epoch,
                    owned_change_baseline,
                    committed_request_changes: Cell::new(0),
                    committed_schema_changes: Cell::new(0),
                    rolled_back: Cell::new(false),
                    interior_certificates: Box::new(SelectedInteriorCertificates {
                        main_is_readonly: conn.is_readonly(rusqlite::MAIN_DB)?,
                        lexical: Cell::new(None),
                        typed: Cell::new(None),
                    }),
                };
                let mount_rebaser =
                    MountRebaser::for_persisted_mount_count(retained.ready.persisted_mount_count);
                conn.retain_before_checkin();
                #[cfg(any(test, feature = "test-support"))]
                SELECTION_OPEN_COUNTS.with(|cell| {
                    let (fresh, reused) = cell.get();
                    cell.set((fresh + 1, reused));
                });
                Ok(SelectedResolutionMountInventoryOutcome::Ready(Box::new(
                    SelectedResolutionMountInventory {
                        store_identity: self as *const _ as usize,
                        retained: Some(retained),
                        requested_mounts: RequestedResolutionMountRows::default(),
                        enumerated_mounts: OnceCell::new(),
                        requested_languages: OnceCell::new(),
                        requested_masks: OnceCell::new(),
                        rust_overlay_delta: OnceCell::new(),
                        mount_rebaser: RefCell::new(mount_rebaser),
                        retention_authorized: Cell::new(false),
                        stage_request_used: Cell::new(false),
                        stage_request_identity: next_stage_request_identity(),
                        derivation_binding: RefCell::new(None),
                        rust_membership_memo: RefCell::new(None),
                        cancellation: cancellation.clone(),
                        declared_rust_route_recipe: RefCell::new(None),
                        project_overlay_oids: RefCell::new(Vec::new()),
                        replay_admission_memo: RefCell::default(),
                        #[cfg(test)]
                        replay_admission_stats: RefCell::default(),
                        context_token_counter: Cell::new(0),
                        stage_content_epoch: Cell::new(0),
                        stage_macro_frontier_commits: Cell::new(0),
                        stage_derive_helper_commits: Cell::new(0),
                        stage_retraction_epoch: Cell::new(0),
                        stage_direct_write_epoch: Cell::new(0),
                        stage_scope_writes: Cell::new(0),
                        stage_gap_candidate_writes: Cell::new(0),
                        temp_tx_commits: Cell::new(0),
                        macro_frontier_tx_commits: Cell::new(0),
                        derive_helper_tx_commits: Cell::new(0),
                        context_publication_tx_commits: Cell::new(0),
                        temp_rollback_epoch: Cell::new(0),
                        overlay_input_epoch: Cell::new(0),
                        scope_identity: Cell::new(scope_identity_of(&[])),
                        crate_access: RefCell::default(),
                        authority_validations: RefCell::default(),
                        authority_request_memo: RefCell::default(),
                        site_row_memo: RefCell::default(),
                        selected_unit_read_memo: RefCell::default(),
                        selected_lexical_read_memo: RefCell::default(),
                        rust_import_provenance:
                            super::resolution_operation::rust_crate_access::SelectedRustImportProvenance::new(
                                self.retention_budget(),
                            ),
                        forward_candidate_rows: RefCell::default(),
                        closed_reason_reads: RefCell::default(),
                        identity_recipe_memo: RefCell::default(),
                        python_receiver_rows: RefCell::default(),
                        python_unit_metadata: RefCell::default(),
                        path_endpoint_header_memo: RefCell::default(),
                        inventory_revalidation_memo: Cell::new(None),
                        operation_change_stamp: None,
                        stage_family_occupancy: RefCell::default(),
                        published_context_tokens: RefCell::default(),
                        derive_helper_decisions: RefCell::default(),
                        stage_read: Cell::new(false),
                        stage_paused: Cell::new(false),
                        stage_pause_epoch: Cell::new(0),
                        stage_transaction_lost: Cell::new(false),
                        gap_details_stage_stamp: Cell::new(None),
                        selected_rows_generation,
                        binding_transaction_epoch: Cell::new(0),
                        read_snapshot_epoch: Cell::new(0),
                        schema_loan: Cell::new(None),
                        selection_schema_loan: Cell::new(None),
                        temp_ddl_epoch: Cell::new(0),
                        fixed_optional_ddl_epochs: Cell::new(0),
                        temp_ddl_depth: Cell::new(0),
                        non_ddl_boundary_depth: Cell::new(0),
                        generic_formals_schema_ready: Cell::new(false),
                        generic_formal_defaults_schema_ready: Cell::new(false),
                        reverse_candidate_keys_schema_ready: Cell::new(false),
                        shared_names: super::resolution::SharedNameTable::new(
                            self.resolution_shared_name_cache().clone(),
                        ),
                        retained_macro_frontier: RefCell::new(conn.take_macro_frontier()),
                        macro_reader_checkin: Cell::new(MacroReaderCheckin::Keep),
                        conn,
                    },
                )))
            }
            StagedSelection::Unavailable(reason) => {
                schedule_preoperation_selection_cleanup(&mut conn);
                Ok(SelectedResolutionMountInventoryOutcome::Unavailable(reason))
            }
            StagedSelection::Cancelled => {
                schedule_preoperation_selection_cleanup(&mut conn);
                Ok(SelectedResolutionMountInventoryOutcome::Cancelled)
            }
            StagedSelection::Stale(reason) => {
                schedule_preoperation_selection_cleanup(&mut conn);
                Ok(SelectedResolutionMountInventoryOutcome::Stale(reason))
            }
        }
    }
}

/// How many times selection staging may restart after the exact selected
/// inventory changes before the request reports `MountInventoryChanged`.
const SELECTED_INVENTORY_ACQUISITION_ATTEMPTS: usize = 3;

#[cfg(test)]
thread_local! {
    static AFTER_INVENTORY_STAGING: RefCell<Option<Box<dyn FnMut()>>> = RefCell::new(None);
}

type ValidatedSelectionInput = RetainedResolutionSelectionKey;

#[doc(hidden)]
pub fn validate_selection_input(
    selected_workspace_id: &WorkspaceId,
    snapshots: &WorkspaceSnapshots,
    languages: &[SelectedResolutionLanguage],
    overlay_masks: &[SelectedResolutionOverlayMask],
    content_mounts: &[SelectedResolutionContentMountRequest],
    cancellation: &CancellationToken,
) -> Result<Option<ValidatedSelectionInput>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let mut ordered_languages = BTreeMap::new();
    for language in languages {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let entry = ordered_languages
            .entry(language.storage_language.clone())
            .or_insert_with(|| (0_usize, language.clone()));
        entry.0 += 1;
    }
    if let Some((storage_language, _)) = ordered_languages
        .iter()
        .find(|(_, (occurrences, _))| *occurrences > 1)
    {
        return Err(StoreError::new(format!(
            "duplicate selected resolution language {storage_language:?}"
        )));
    }
    let mut languages = Vec::with_capacity(ordered_languages.len());
    for (_, (_, language)) in ordered_languages {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        languages.push(language);
    }
    let requested = languages
        .iter()
        .map(|language| language.storage_language.as_str())
        .collect::<HashSet<_>>();

    let mut selected_snapshots = HashMap::default();
    let workspace_id = selected_workspace_id.as_str();
    for (key, snapshot) in snapshots {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if key != &snapshot.lang {
            return Err(StoreError::new(format!(
                "workspace snapshot key {key:?} carries language {:?}",
                snapshot.lang
            )));
        }
        if workspace_id != snapshot.workspace_id.as_str() {
            return Err(StoreError::new(
                "selected resolution snapshots belong to a different workspace",
            ));
        }
    }
    for language in &languages {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(snapshot) = snapshots.get(&language.storage_language) else {
            continue;
        };
        if snapshot.lang != language.storage_language {
            return Err(StoreError::new(format!(
                "selected snapshot key {:?} carries language {:?}",
                language.storage_language, snapshot.lang
            )));
        }
        selected_snapshots.insert(language.storage_language.clone(), snapshot.clone());
    }

    let mut ordered_masks = BTreeMap::new();
    for mask in overlay_masks {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if !requested.contains(mask.storage_language()) {
            return Err(StoreError::new(format!(
                "selected resolution mask names unrequested language {:?}",
                mask.storage_language()
            )));
        }
        let key = (
            mask.storage_language().to_owned(),
            mask.persisted_relative_path().to_owned(),
        );
        let entry = ordered_masks
            .entry(key)
            .or_insert_with(|| (0_usize, mask.clone()));
        entry.0 += 1;
    }
    if let Some(((storage_language, persisted_relative_path), _)) = ordered_masks
        .iter()
        .find(|(_, (occurrences, _))| *occurrences > 1)
    {
        return Err(StoreError::new(format!(
            "duplicate selected resolution mask {storage_language}/{persisted_relative_path}"
        )));
    }
    let mut overlay_masks = Vec::with_capacity(ordered_masks.len());
    for (_, (_, mask)) in ordered_masks {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        overlay_masks.push(mask);
    }

    let mut ordered_content_mounts = BTreeMap::new();
    for content_mount in content_mounts {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if !requested.contains(content_mount.storage_language()) {
            return Err(StoreError::new(format!(
                "selected resolution content mount names unrequested language {:?}",
                content_mount.storage_language()
            )));
        }
        let key = (
            content_mount.storage_language().to_owned(),
            content_mount.persisted_relative_path().to_owned(),
        );
        if ordered_content_mounts
            .insert(key.clone(), content_mount.clone())
            .is_some()
        {
            return Err(StoreError::new(format!(
                "duplicate selected resolution content mount {}/{}",
                key.0, key.1
            )));
        }
    }
    let content_mounts = ordered_content_mounts.into_values().collect();
    Ok(Some(RetainedResolutionSelectionKey {
        workspace_id: workspace_id.to_owned(),
        snapshots: selected_snapshots,
        languages,
        overlay_masks,
        content_mounts,
    }))
}

#[doc(hidden)]
pub fn insert_selection_input(
    tx: &Transaction<'_>,
    workspace_id: &str,
    snapshots: &WorkspaceSnapshots,
    languages: &[SelectedResolutionLanguage],
    overlay_masks: &[SelectedResolutionOverlayMask],
    content_mounts: &[SelectedResolutionContentMountRequest],
    cancellation: &CancellationToken,
) -> Result<bool> {
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    debug_assert_eq!(
        tx.query_row(
            "SELECT count(*) FROM temp.selected_rust_container_placements",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0,
        "selection inputs must be installed before materializing module placements"
    );
    debug_assert_eq!(
        tx.query_row(
            "SELECT count(*) FROM temp.selected_rust_unit_summaries",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0,
        "selection revisions must precede materializing Rust units"
    );
    tx.execute(
        "INSERT INTO temp.selected_resolution_context(singleton, workspace_id) VALUES(0, ?1)",
        [workspace_id],
    )?;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO temp.selected_workspace_revisions(
               workspace_id, lang, generation, revision
             ) VALUES(?1, ?2, ?3, ?4)",
        )?;
        for snapshot in snapshots.values() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            insert.execute(params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision,
            ])?;
        }
    }
    super::fill_selected_rust_units(tx)?;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO temp.selected_resolution_languages(
               storage_language, semantic_language, expected_producer_epoch
             ) VALUES(?1, ?2, ?3)",
        )?;
        for language in languages {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            insert.execute(params![
                language.storage_language,
                language.semantic_language.config_label(),
                language.expected_producer_epoch,
            ])?;
        }
    }
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO temp.selected_resolution_overlay_masks(
               storage_language, persisted_relative_path, intent
             ) VALUES(?1, ?2, ?3)",
        )?;
        for mask in overlay_masks {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            insert.execute(params![
                mask.storage_language(),
                mask.persisted_relative_path(),
                mask.intent().as_str(),
            ])?;
        }
    }
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO temp.selected_resolution_content_mounts(
               storage_language, generation, persisted_relative_path,
               blob_oid, projection_digest, overlay_authority_kind, overlay_authority_digest, publication_digest, parse_variant
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for content_mount in content_mounts {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            insert.execute(params![
                content_mount.storage_language(),
                content_mount.generation().get(),
                content_mount.persisted_relative_path(),
                content_mount.blob_oid().to_string(),
                content_mount.projection_digest().as_slice(),
                content_mount.overlay_authority_columns().0,
                content_mount
                    .overlay_authority_columns()
                    .1
                    .map(|digest| digest.as_slice()),
                content_mount.publication_digest().as_slice(),
                content_mount.publication().key.variant,
            ])?;
        }
    }
    Ok(true)
}

#[derive(Clone)]
struct SelectedLanguageAuthority {
    storage_language: String,
    semantic_language: Language,
    expected_producer_epoch: String,
    workspace_id: String,
    generation: i64,
    revision: i64,
}

fn read_selected_inventory(
    conn: &Connection,
    cancellation: &CancellationToken,
) -> Result<StagedSelection> {
    #[cfg(any(test, feature = "test-support"))]
    SELECTION_READ_COUNT.with(|count| count.set(count.get() + 1));
    let workspace_id = conn.query_row(
        "SELECT workspace_id FROM temp.selected_resolution_context WHERE singleton = 0",
        [],
        |row| row.get::<_, String>(0),
    )?;
    let authorities = match read_selected_language_authorities(conn, cancellation)? {
        StagedAuthorities::Ready(authorities) => authorities,
        StagedAuthorities::Unavailable(reason) => {
            return Ok(StagedSelection::Unavailable(reason));
        }
        StagedAuthorities::Cancelled => return Ok(StagedSelection::Cancelled),
        StagedAuthorities::Stale(reason) => return Ok(StagedSelection::Stale(reason)),
    };
    let overlay_masks = read_selected_mask_states(conn, &authorities, cancellation)?;
    if cancellation.is_cancelled() {
        return Ok(StagedSelection::Cancelled);
    }
    let mut mounts = Vec::new();
    let mut language_states = Vec::with_capacity(authorities.len());
    for authority in &authorities {
        let before = mounts.len();
        if let Some(non_ready) =
            read_selected_language_mounts(conn, authority, cancellation, &mut mounts)?
        {
            return Ok(non_ready);
        }
        let unmasked = mounts.len() - before;
        let masked = overlay_masks
            .iter()
            .filter(|mask| {
                mask.storage_language == authority.storage_language && mask.masked_base.is_some()
            })
            .count();
        language_states.push(SelectedResolutionLanguageState {
            storage_language: authority.storage_language.clone(),
            semantic_language: authority.semantic_language,
            workspace_id: authority.workspace_id.clone(),
            generation: authority.generation,
            revision: authority.revision,
            expected_base_mount_count: unmasked
                .checked_add(masked)
                .ok_or_else(|| StoreError::new("selected resolution base mount count overflow"))?,
            masked_base_mount_count: masked,
            expected_unmasked_mount_count: unmasked,
        });
    }
    if let Some(non_ready) = read_selected_content_mounts(
        conn,
        &authorities,
        &overlay_masks,
        cancellation,
        &mut mounts,
    )? {
        return Ok(non_ready);
    }
    let mut fragments = HashSet::default();
    // These ordinals cover only validated persisted mounts. They are
    // operation-local provenance, excluded from fragment identity, and leave
    // transient replacements free to append densely in the composite-source
    // tranche without renumbering this inventory.
    for (index, mount) in mounts.iter_mut().enumerate() {
        if cancellation.is_cancelled() {
            return Ok(StagedSelection::Cancelled);
        }
        let ordinal = u32::try_from(index)
            .map_err(|_| StoreError::new("selected resolution mount ordinal exceeds u32"))?;
        mount.ordinal = SelectedResolutionMountOrdinal::new(ordinal);
        if !fragments.insert(mount.fragment_digest) {
            return Err(StoreError::new(format!(
                "selected resolution fragment id repeats at {}/{}",
                mount.storage_language, mount.persisted_relative_path
            )));
        }
    }
    let Some(fingerprint) = selection_fingerprint(
        &workspace_id,
        &language_states,
        &overlay_masks,
        &mounts,
        cancellation,
    ) else {
        return Ok(StagedSelection::Cancelled);
    };
    let mut expected_transient_replacement_count = 0_usize;
    let mut content_mount_paths = HashSet::default();
    for mount in &mounts {
        if cancellation.is_cancelled() {
            return Ok(StagedSelection::Cancelled);
        }
        if mount.file_version_id().is_none() {
            content_mount_paths.insert((mount.storage_language(), mount.persisted_relative_path()));
        }
    }
    for mask in &overlay_masks {
        if cancellation.is_cancelled() {
            return Ok(StagedSelection::Cancelled);
        }
        let content_mount_replaces_path = content_mount_paths
            .contains(&(mask.storage_language(), mask.persisted_relative_path()));
        if !content_mount_replaces_path {
            expected_transient_replacement_count = expected_transient_replacement_count
                .checked_add(mask.expected_transient_replacement_count as usize)
                .ok_or_else(|| StoreError::new("selected overlay replacement count overflow"))?;
        }
    }
    if cancellation.is_cancelled() {
        return Ok(StagedSelection::Cancelled);
    }
    Ok(StagedSelection::Ready(Box::new(StagedReadySelection {
        workspace_id,
        languages: language_states,
        overlay_masks,
        mounts,
        fingerprint,
        expected_transient_replacement_count,
    })))
}

enum StagedAuthorities {
    Ready(Vec<SelectedLanguageAuthority>),
    Unavailable(SelectedResolutionUnavailable),
    Cancelled,
    Stale(SelectedResolutionStale),
}

fn read_selected_language_authorities(
    conn: &Connection,
    cancellation: &CancellationToken,
) -> Result<StagedAuthorities> {
    let mut statement = conn.prepare_cached(SELECTED_LANGUAGE_AUTHORITY_SQL)?;
    let mut rows = statement.query([])?;
    let mut authorities = Vec::new();
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(StagedAuthorities::Cancelled);
        }
        let storage_language: String = row.get(0)?;
        let semantic_text: String = row.get(1)?;
        let expected_producer_epoch: String = row.get(2)?;
        let Some(workspace_id) = row.get::<_, Option<String>>(3)? else {
            return Ok(StagedAuthorities::Unavailable(
                SelectedResolutionUnavailable::MissingWorkspaceSnapshot { storage_language },
            ));
        };
        let generation: i64 = row
            .get::<_, Option<i64>>(4)?
            .expect("selected workspace generation accompanies workspace id");
        let revision: i64 = row
            .get::<_, Option<i64>>(5)?
            .expect("selected workspace revision accompanies workspace id");
        if row.get::<_, Option<i64>>(6)?.is_none() {
            return Ok(StagedAuthorities::Stale(
                SelectedResolutionStale::WorkspaceRevision { storage_language },
            ));
        }
        if row.get::<_, i64>(7)? != generation {
            return Ok(StagedAuthorities::Stale(
                SelectedResolutionStale::AnalysisGeneration { storage_language },
            ));
        }
        let active_epoch = row.get::<_, Option<String>>(8)?;
        if active_epoch.is_none() {
            return Ok(StagedAuthorities::Unavailable(
                SelectedResolutionUnavailable::MissingProducerEpoch { storage_language },
            ));
        }
        if active_epoch.as_deref() != Some(&expected_producer_epoch) {
            return Ok(StagedAuthorities::Stale(
                SelectedResolutionStale::ProducerEpoch { storage_language },
            ));
        }
        let semantic_language = Language::from_config_label(&semantic_text).ok_or_else(|| {
            StoreError::new(format!(
                "invalid selected semantic language {semantic_text:?} for {storage_language}"
            ))
        })?;
        let code_owned = resolution_bundle_epoch(semantic_language) == expected_producer_epoch
            || (semantic_language == Language::CSharp
                && super::resolution::csharp_trial_bundle_epoch() == expected_producer_epoch);
        if semantic_language.config_label() != semantic_text || !code_owned {
            return Err(StoreError::new(format!(
                "selected language authority is not code-owned for {storage_language}"
            )));
        }
        authorities.push(SelectedLanguageAuthority {
            storage_language,
            semantic_language,
            expected_producer_epoch,
            workspace_id,
            generation,
            revision,
        });
    }
    Ok(StagedAuthorities::Ready(authorities))
}

fn read_selected_mask_states(
    conn: &Connection,
    authorities: &[SelectedLanguageAuthority],
    cancellation: &CancellationToken,
) -> Result<Vec<SelectedResolutionOverlayMaskState>> {
    let mut states = Vec::new();
    for authority in authorities {
        let mut cursor: Option<String> = None;
        loop {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let mut page_statement = conn.prepare_cached(if cursor.is_some() {
                SELECTED_MASK_PAGE_CONTINUATION_SQL
            } else {
                SELECTED_MASK_PAGE_INITIAL_SQL
            })?;
            let mut page_rows = match &cursor {
                Some(path) => page_statement.query(params![authority.storage_language, path])?,
                None => page_statement.query([&authority.storage_language])?,
            };
            let mut page = Vec::new();
            while let Some(row) = page_rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(Vec::new());
                }
                page.push((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
            }
            let page_len = page.len();
            for (persisted_relative_path, intent_text) in page {
                if cancellation.is_cancelled() {
                    return Ok(Vec::new());
                }
                let intent =
                    SelectedResolutionOverlayIntent::from_label(&intent_text).ok_or_else(|| {
                        StoreError::new(format!("invalid selected overlay intent {intent_text:?}"))
                    })?;
                let mut base_statement = conn.prepare_cached(SELECTED_MASK_BASE_SQL)?;
                let mut base_rows = base_statement
                    .query(params![authority.storage_language, persisted_relative_path])?;
                let masked_base = if let Some(row) = base_rows.next()? {
                    let base = SelectedResolutionMaskedBase {
                        file_version_id: row.get(0)?,
                        blob_oid: parse_oid(&row.get::<_, String>(1)?, "masked base blob OID")?,
                        projection_digest: parse_digest_text(
                            &row.get::<_, String>(2)?,
                            "masked base projection digest",
                        )?,
                    };
                    if base_rows.next()?.is_some() {
                        return Err(StoreError::new(format!(
                            "selected revision contains overlapping file versions for masked path \
                             {}/{persisted_relative_path}",
                            authority.storage_language
                        )));
                    }
                    Some(base)
                } else {
                    None
                };
                cursor = Some(persisted_relative_path.clone());
                states.push(SelectedResolutionOverlayMaskState {
                    storage_language: authority.storage_language.clone(),
                    persisted_relative_path,
                    intent,
                    expected_transient_replacement_count: intent
                        .expected_transient_replacement_count(),
                    masked_base,
                });
            }
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            if page_len < SELECTED_MOUNT_PAGE_ROWS {
                break;
            }
        }
    }
    Ok(states)
}

fn read_selected_language_mounts(
    conn: &Connection,
    authority: &SelectedLanguageAuthority,
    cancellation: &CancellationToken,
    mounts: &mut Vec<SelectedResolutionMountRecord>,
) -> Result<Option<StagedSelection>> {
    let mut previous_path: Option<String> = None;
    let mut cursor: Option<(String, i64)> = None;
    loop {
        if cancellation.is_cancelled() {
            return Ok(Some(StagedSelection::Cancelled));
        }
        let mut statement = conn.prepare_cached(selected_mount_status_sql(cursor.is_some()))?;
        let mut rows = match &cursor {
            Some((path, valid_from)) => {
                statement.query(params![authority.storage_language, path, valid_from])?
            }
            None => statement.query([&authority.storage_language])?,
        };
        let mut page_rows = 0_usize;
        let mut page_cursor = None;
        while let Some(row) = rows.next()? {
            page_rows += 1;
            if cancellation.is_cancelled() {
                return Ok(Some(StagedSelection::Cancelled));
            }
            let workspace_id: String = row.get(0)?;
            let revision: i64 = row.get(1)?;
            let file_version_id: i64 = row.get(2)?;
            let valid_from: i64 = row.get(3)?;
            let storage_language: String = row.get(4)?;
            let generation: i64 = row.get(5)?;
            let persisted_relative_path: String = row.get(6)?;
            let blob_oid_text: String = row.get(7)?;
            let projection_text: String = row.get(8)?;
            page_cursor = Some((persisted_relative_path.clone(), valid_from));
            if previous_path.as_deref() == Some(&persisted_relative_path) {
                return Err(StoreError::new(format!(
                    "selected revision contains overlapping file versions for \
                 {storage_language}/{persisted_relative_path}"
                )));
            }
            previous_path = Some(persisted_relative_path.clone());
            let Some(blob_id) = row.get::<_, Option<i64>>(9)? else {
                return Ok(Some(StagedSelection::Unavailable(
                    SelectedResolutionUnavailable::MissingBlob {
                        storage_language,
                        persisted_relative_path,
                    },
                )));
            };
            if row.get::<_, Option<i64>>(10)? != Some(generation) {
                return Ok(Some(StagedSelection::Unavailable(
                    SelectedResolutionUnavailable::BlobGenerationMismatch {
                        storage_language,
                        persisted_relative_path,
                    },
                )));
            }
            if row.get::<_, Option<i64>>(11)? != Some(1) {
                return Ok(Some(StagedSelection::Unavailable(
                    SelectedResolutionUnavailable::IncompleteParsedBlob {
                        storage_language,
                        persisted_relative_path,
                    },
                )));
            }
            let Some(interior_language) = row.get::<_, Option<String>>(12)? else {
                return Ok(Some(StagedSelection::Unavailable(
                    SelectedResolutionUnavailable::MissingInterior {
                        storage_language,
                        persisted_relative_path,
                    },
                )));
            };
            let semantic_text: String = row.get(13)?;
            let producer_epoch: String = row.get(14)?;
            let interior_digest = parse_digest_blob(row.get(15)?, "interior digest")?;
            let publication_state: String = row.get(16)?;
            if publication_state != "complete" {
                return Ok(Some(StagedSelection::Unavailable(
                    SelectedResolutionUnavailable::IncompleteInterior {
                        storage_language,
                        persisted_relative_path,
                    },
                )));
            }
            if interior_language != storage_language {
                return Err(StoreError::new(format!(
                    "resolution interior storage language {:?} disagrees with blob language \
                     {storage_language:?} at {persisted_relative_path}",
                    interior_language
                )));
            }
            if semantic_text != authority.semantic_language.config_label()
                || producer_epoch != authority.expected_producer_epoch
            {
                return Ok(Some(StagedSelection::Unavailable(
                    SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                        storage_language,
                        persisted_relative_path,
                    },
                )));
            }
            if workspace_id != authority.workspace_id
                || revision != authority.revision
                || generation != authority.generation
            {
                return Err(StoreError::new(format!(
                    "selected workspace view disagrees with authority for {}",
                    authority.storage_language
                )));
            }
            let logical_rows = nonnegative_u64(row.get(17)?, "resolution logical rows")?;
            let payload_bytes = nonnegative_u64(row.get(18)?, "resolution payload bytes")?;
            let mut counts = [0_u64; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()];
            for (index, count) in counts.iter_mut().enumerate() {
                *count = nonnegative_u64(row.get(19 + index)?, "resolution manifest count")?;
            }
            validate_selected_mount_counts(authority.semantic_language, &counts)?;
            let workspace_digest = parse_digest_text(&workspace_id, "workspace identity")?;
            let projection_digest = parse_digest_text(&projection_text, "projection digest")?;
            let blob_oid = parse_oid(&blob_oid_text, "selected blob OID")?;
            let fragment_digest = selected_resolution_fragment_id(
                workspace_digest,
                &storage_language,
                &persisted_relative_path,
                projection_digest,
                interior_digest,
            );
            mounts.push(SelectedResolutionMountRecord {
                ordinal: SelectedResolutionMountOrdinal::new(0),
                fragment_digest,
                workspace_id,
                revision,
                generation,
                file_version_id: Some(file_version_id),
                storage_language,
                semantic_language: authority.semantic_language,
                persisted_relative_path,
                blob_id,
                blob_oid,
                projection_digest,
                interior_digest,
                producer_epoch,
                manifest_counts: ResolutionManifestCounts::from_array(counts),
                logical_rows,
                payload_bytes,
                closure_members_present: None,
            });
        }
        if cancellation.is_cancelled() {
            return Ok(Some(StagedSelection::Cancelled));
        }
        if page_rows < SELECTED_MOUNT_PAGE_ROWS {
            break;
        }
        cursor = page_cursor;
    }
    if cancellation.is_cancelled() {
        Ok(Some(StagedSelection::Cancelled))
    } else {
        Ok(None)
    }
}

fn read_selected_content_mounts(
    conn: &Connection,
    authorities: &[SelectedLanguageAuthority],
    overlay_masks: &[SelectedResolutionOverlayMaskState],
    cancellation: &CancellationToken,
    mounts: &mut Vec<SelectedResolutionMountRecord>,
) -> Result<Option<StagedSelection>> {
    let mut mounted_paths = HashSet::default();
    for mount in mounts.iter() {
        if cancellation.is_cancelled() {
            return Ok(Some(StagedSelection::Cancelled));
        }
        mounted_paths.insert((
            mount.storage_language().to_owned(),
            mount.persisted_relative_path().to_owned(),
        ));
    }
    let masks_by_key = overlay_masks
        .iter()
        .map(|mask| {
            (
                (
                    mask.storage_language.as_str(),
                    mask.persisted_relative_path.as_str(),
                ),
                mask,
            )
        })
        .collect::<HashMap<_, _>>();
    let mut statement = conn.prepare_cached(selected_content_mount_status_sql())?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(Some(StagedSelection::Cancelled));
        }
        let storage_language: String = row.get(0)?;
        let generation: i64 = row.get(1)?;
        let persisted_relative_path: String = row.get(2)?;
        let blob_oid_text: String = row.get(3)?;
        let projection_digest = parse_digest_blob(row.get(4)?, "content mount projection digest")?;
        let Some(authority) = authorities
            .iter()
            .find(|authority| authority.storage_language == storage_language)
        else {
            return Err(StoreError::new(format!(
                "content mount names unselected storage language {storage_language:?}"
            )));
        };
        let Some(mask) =
            masks_by_key.get(&(storage_language.as_str(), persisted_relative_path.as_str()))
        else {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::MissingTransientOverlayInput {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        };
        if mask.intent != SelectedResolutionOverlayIntent::Replacement {
            return Err(StoreError::new(format!(
                "content mount requires a replacement mask at {storage_language}/{persisted_relative_path}"
            )));
        }
        if generation != authority.generation {
            return Ok(Some(StagedSelection::Stale(
                SelectedResolutionStale::AnalysisGeneration { storage_language },
            )));
        }
        let Some(blob_id) = row.get::<_, Option<i64>>(5)? else {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::MissingBlob {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        };
        if row.get::<_, Option<i64>>(6)? != Some(generation) {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::BlobGenerationMismatch {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        }
        if row.get::<_, Option<i64>>(7)? != Some(1) {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::IncompleteParsedBlob {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        }
        let Some(interior_language) = row.get::<_, Option<String>>(8)? else {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::MissingInterior {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        };
        let semantic_text: String = row.get(9)?;
        let producer_epoch: String = row.get(10)?;
        let interior_digest = parse_digest_blob(row.get(11)?, "content mount interior digest")?;
        let publication_state: String = row.get(12)?;
        if publication_state != "complete" {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::IncompleteInterior {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        }
        if interior_language != storage_language
            || semantic_text != authority.semantic_language.config_label()
            || producer_epoch != authority.expected_producer_epoch
        {
            return Ok(Some(StagedSelection::Unavailable(
                SelectedResolutionUnavailable::InteriorOwnershipMismatch {
                    storage_language,
                    persisted_relative_path,
                },
            )));
        }
        if !mounted_paths.insert((storage_language.clone(), persisted_relative_path.clone())) {
            return Err(StoreError::new(format!(
                "content mount path remains in the unmasked selected inventory at {storage_language}/{persisted_relative_path}"
            )));
        }
        let logical_rows = nonnegative_u64(row.get(13)?, "resolution logical rows")?;
        let payload_bytes = nonnegative_u64(row.get(14)?, "resolution payload bytes")?;
        let mut counts = [0_u64; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()];
        for (index, count) in counts.iter_mut().enumerate() {
            *count = nonnegative_u64(row.get(15 + index)?, "resolution manifest count")?;
        }
        validate_selected_mount_counts(authority.semantic_language, &counts)?;
        let workspace_digest = parse_digest_text(&authority.workspace_id, "workspace identity")?;
        let blob_oid = parse_oid(&blob_oid_text, "content mount blob OID")?;
        let fragment_digest = selected_resolution_fragment_id(
            workspace_digest,
            &storage_language,
            &persisted_relative_path,
            projection_digest,
            interior_digest,
        );
        mounts.push(SelectedResolutionMountRecord {
            ordinal: SelectedResolutionMountOrdinal::new(0),
            fragment_digest,
            workspace_id: authority.workspace_id.clone(),
            revision: authority.revision,
            generation,
            file_version_id: None,
            storage_language,
            semantic_language: authority.semantic_language,
            persisted_relative_path,
            blob_id,
            blob_oid,
            projection_digest,
            interior_digest,
            producer_epoch,
            manifest_counts: ResolutionManifestCounts::from_array(counts),
            logical_rows,
            payload_bytes,
            closure_members_present: None,
        });
    }
    if cancellation.is_cancelled() {
        Ok(Some(StagedSelection::Cancelled))
    } else {
        Ok(None)
    }
}

#[doc(hidden)]
pub fn persist_selected_inventory(
    tx: &Transaction<'_>,
    staged: &StagedReadySelection,
    cancellation: &CancellationToken,
    budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<bool> {
    debug_assert_eq!(
        tx.query_row(
            "SELECT count(*) FROM temp.selected_rust_container_placements",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0,
        "selected mounts must be installed before materializing module placements"
    );
    {
        let mut update = tx.prepare_cached(
            "UPDATE temp.selected_resolution_languages
             SET expected_base_mount_count = ?2,
                 masked_base_mount_count = ?3,
                 expected_unmasked_mount_count = ?4
             WHERE storage_language = ?1",
        )?;
        for language in &staged.languages {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            update.execute(params![
                language.storage_language,
                usize_to_i64(language.expected_base_mount_count)?,
                usize_to_i64(language.masked_base_mount_count)?,
                usize_to_i64(language.expected_unmasked_mount_count)?,
            ])?;
        }
    }
    {
        let mut update = tx.prepare_cached(
            "UPDATE temp.selected_resolution_overlay_masks
             SET masked_file_version_id = ?3,
                 masked_blob_oid = ?4,
                 masked_projection_digest = ?5,
                 expected_transient_replacement_count = ?6
             WHERE storage_language = ?1 AND persisted_relative_path = ?2",
        )?;
        for mask in &staged.overlay_masks {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            update.execute(params![
                mask.storage_language,
                mask.persisted_relative_path,
                mask.masked_base.as_ref().map(|base| base.file_version_id),
                mask.masked_base
                    .as_ref()
                    .map(|base| base.blob_oid.to_string()),
                mask.masked_base
                    .as_ref()
                    .map(|base| base.projection_digest.as_slice()),
                i64::from(mask.expected_transient_replacement_count),
            ])?;
        }
    }
    let count_columns = RESOLUTION_MANIFEST_COUNT_COLUMNS.join(", ");
    const FIXED_MOUNT_COLUMN_COUNT: usize = 16;
    let mount_column_count = FIXED_MOUNT_COLUMN_COUNT + RESOLUTION_MANIFEST_COUNT_COLUMNS.len();
    let placeholders = (1..=mount_column_count)
        .map(|index| format!("?{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let insert_sql = format!(
        "INSERT INTO temp.selected_resolution_mounts(
           mount_ordinal, fragment_id, workspace_id, revision, generation,
           file_version_id, storage_language, semantic_language,
           persisted_relative_path, blob_id, blob_oid, projection_digest,
           interior_digest, producer_epoch, logical_rows, payload_bytes,
           {count_columns}
         ) VALUES({placeholders})"
    );
    let mut insert = tx.prepare_cached(&insert_sql)?;
    for mount in &staged.mounts {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let mut values = Vec::with_capacity(mount_column_count);
        values.extend([
            Value::Integer(i64::from(mount.ordinal.get())),
            Value::Blob(mount.fragment_digest.as_bytes().to_vec()),
            Value::Text(mount.workspace_id.clone()),
            Value::Integer(mount.revision),
            Value::Integer(mount.generation),
            match mount.file_version_id {
                Some(file_version_id) => Value::Integer(file_version_id),
                None => Value::Null,
            },
            Value::Text(mount.storage_language.clone()),
            Value::Text(mount.semantic_language.config_label().to_owned()),
            Value::Text(mount.persisted_relative_path.clone()),
            Value::Integer(mount.blob_id),
            Value::Text(mount.blob_oid.to_string()),
            Value::Blob(mount.projection_digest.to_vec()),
            Value::Blob(mount.interior_digest.to_vec()),
            Value::Text(mount.producer_epoch.clone()),
            Value::Integer(u64_to_i64(mount.logical_rows, "resolution logical rows")?),
            Value::Integer(u64_to_i64(mount.payload_bytes, "resolution payload bytes")?),
        ]);
        for &count in mount.manifest_counts.values() {
            values.push(Value::Integer(u64_to_i64(
                count,
                "resolution manifest count",
            )?));
        }
        assert_eq!(
            values.len(),
            mount_column_count,
            "selected mount values must match their dynamic manifest columns"
        );
        insert.execute(params_from_iter(values))?;
    }
    tx.execute_batch(RESET_SELECTED_RESOLUTION_SCOPE_SQL)?;
    // Selection completion: revisions, overlay masks, and every persisted or
    // content mount are installed. Consumers only change request/stage rows;
    // changed inputs acquire a new selection, and retained reuse validates its
    // TEMP input rows and main-store change stamp before serving them.
    tx.execute_batch(
        super::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL,
    )?;
    if staged
        .languages
        .iter()
        .any(|language| language.storage_language == "csharp")
        && !super::csharp_compilation::extent::stage(tx, cancellation, budget)?
    {
        return Ok(false);
    }
    tx.execute_batch(SELECTED_MOUNT_GUARDS_SQL)?;
    Ok(!cancellation.is_cancelled())
}

fn selection_fingerprint(
    workspace_id: &str,
    languages: &[SelectedResolutionLanguageState],
    masks: &[SelectedResolutionOverlayMaskState],
    mounts: &[SelectedResolutionMountRecord],
    cancellation: &CancellationToken,
) -> Option<[u8; 32]> {
    let mut hasher = CanonicalHasher::new(b"bifrost-selected-resolution-inventory:v1");
    hasher.field("workspace_id", workspace_id.as_bytes());
    hasher.field(
        "language_count",
        &usize_as_u64(languages.len()).to_be_bytes(),
    );
    for language in languages {
        if cancellation.is_cancelled() {
            return None;
        }
        hasher.field("storage_language", language.storage_language.as_bytes());
        hasher.field(
            "semantic_language",
            language.semantic_language.config_label().as_bytes(),
        );
        hasher.field("workspace_id", language.workspace_id.as_bytes());
        hasher.field("generation", &language.generation.to_be_bytes());
        hasher.field("revision", &language.revision.to_be_bytes());
        hasher.field(
            "expected_base_mount_count",
            &usize_as_u64(language.expected_base_mount_count).to_be_bytes(),
        );
        hasher.field(
            "masked_base_mount_count",
            &usize_as_u64(language.masked_base_mount_count).to_be_bytes(),
        );
        hasher.field(
            "expected_unmasked_mount_count",
            &usize_as_u64(language.expected_unmasked_mount_count).to_be_bytes(),
        );
    }
    hasher.field(
        "overlay_mask_count",
        &usize_as_u64(masks.len()).to_be_bytes(),
    );
    for mask in masks {
        if cancellation.is_cancelled() {
            return None;
        }
        hasher.field("storage_language", mask.storage_language.as_bytes());
        hasher.field("relative_path", mask.persisted_relative_path.as_bytes());
        hasher.field("intent", mask.intent.as_str().as_bytes());
        if let Some(base) = &mask.masked_base {
            hasher.field(
                "masked_file_version_id",
                &base.file_version_id.to_be_bytes(),
            );
            hasher.field("masked_blob_oid", base.blob_oid.as_bytes());
            hasher.field("masked_projection_digest", &base.projection_digest);
        }
        hasher.field(
            "expected_transient_replacement_count",
            &mask.expected_transient_replacement_count.to_be_bytes(),
        );
    }
    hasher.field("mount_count", &usize_as_u64(mounts.len()).to_be_bytes());
    for mount in mounts {
        if cancellation.is_cancelled() {
            return None;
        }
        // Placement ordinals are selection-local aliases. The content digest
        // and placement fields below already identify this mount completely.
        hasher.field("fragment_id", &mount.fragment_digest.as_bytes());
        hasher.field("workspace_id", mount.workspace_id.as_bytes());
        hasher.field("revision", &mount.revision.to_be_bytes());
        hasher.field("generation", &mount.generation.to_be_bytes());
        match mount.file_version_id {
            Some(file_version_id) => {
                hasher.field("file_version_id", &file_version_id.to_be_bytes())
            }
            None => hasher.field("content_mount_origin", b"cached_blob"),
        };
        hasher.field("storage_language", mount.storage_language.as_bytes());
        hasher.field(
            "semantic_language",
            mount.semantic_language.config_label().as_bytes(),
        );
        hasher.field("relative_path", mount.persisted_relative_path.as_bytes());
        hasher.field("blob_id", &mount.blob_id.to_be_bytes());
        hasher.field("blob_oid", mount.blob_oid.as_bytes());
        hasher.field("projection_digest", &mount.projection_digest);
        hasher.field("interior_digest", &mount.interior_digest);
        hasher.field("producer_epoch", mount.producer_epoch.as_bytes());
        for (index, &count) in mount.manifest_counts.values().iter().enumerate() {
            super::resolution::hash_manifest_count(
                &mut hasher,
                "manifest_count",
                mount.semantic_language,
                index,
                count,
            );
        }
        hasher.field("logical_rows", &mount.logical_rows.to_be_bytes());
        hasher.field("payload_bytes", &mount.payload_bytes.to_be_bytes());
    }
    if cancellation.is_cancelled() {
        None
    } else {
        Some(hasher.finish())
    }
}

fn parse_digest_text(value: &str, label: &str) -> Result<[u8; 32]> {
    parse_lower_sha256(value)
        .ok_or_else(|| StoreError::new(format!("invalid lower-hex {label}: {value:?}")))
}

fn parse_digest_blob(value: Vec<u8>, label: &str) -> Result<[u8; 32]> {
    value.try_into().map_err(|value: Vec<u8>| {
        StoreError::new(format!("invalid {label} length {}", value.len()))
    })
}

fn parse_oid(value: &str, label: &str) -> Result<Oid> {
    Oid::from_str(value).map_err(|error| StoreError::new(format!("invalid {label}: {error}")))
}

fn nonnegative_u64(value: i64, label: &str) -> Result<u64> {
    u64::try_from(value).map_err(|_| StoreError::new(format!("negative {label}: {value}")))
}

fn usize_to_i64(value: usize) -> Result<i64> {
    crate::analyzer::store::sqlite_integer(value)
        .ok_or_else(|| StoreError::new("selected resolution count exceeds SQLite integer"))
}

fn u64_to_i64(value: u64, label: &str) -> Result<i64> {
    crate::analyzer::store::sqlite_integer(value)
        .ok_or_else(|| StoreError::new(format!("{label} exceeds SQLite integer")))
}

fn usize_as_u64(value: usize) -> u64 {
    u64::try_from(value).expect("usize fits u64 on supported targets")
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests {

    use super::*;

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    #[cfg(test)]
    fn open_replay_admission_selection<'store>(
        store: &'store AnalyzerStore,
        workspace: &WorkspaceId,
        snapshots: &WorkspaceSnapshots,
    ) -> Box<SelectedResolutionMountInventory<'store>> {
        match store
            .open_selected_resolution_mount_inventory(
                workspace,
                snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &CancellationToken::new(),
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            _ => panic!("published fixture must open a selected inventory"),
        }
    }

    #[cfg(test)]
    fn assert_replay_admission_stats(
        selection: &SelectedResolutionMountInventory<'_>,
        fills: usize,
        hits: usize,
        bypasses: usize,
        refusals: usize,
    ) {
        assert_eq!(
            *selection.replay_admission_stats.borrow(),
            ReplayAdmissionMemoStats {
                fills,
                hits,
                bypasses,
                refusals
            },
        );
    }

    #[test]
    #[hardwon("#13329: replay callers classify the same comparison rows with different predicates")]
    fn replay_admission_empty_key_filters_the_ordered_sql_rows_per_caller() {
        use brokk_bifrost_core::analyzer::project::{OverlayProject, TestProject};

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        let root = tempfile::tempdir().unwrap();
        let project = OverlayProject::new(Arc::new(TestProject::new(root.path(), Language::Rust)));
        for path in ["z.rs", "Cargo.toml", "a.rs"] {
            assert!(project.set(root.path().join(path), path.to_owned()));
        }
        selection.capture_project_overlay_oids(&project).unwrap();
        assert!(selection.retained().interior_certificates.main_is_readonly);
        selection.begin_stage_read().unwrap();

        let is_config = |path: &std::path::Path| path == std::path::Path::new("Cargo.toml");
        let is_rust_source =
            |path: &std::path::Path| path.extension().is_some_and(|ext| ext == "rs");
        let sql = selection.read_selected_content_comparisons(&[]).unwrap();
        assert_eq!(
            sql.iter()
                .map(|row| row.path.as_deref())
                .collect::<Vec<_>>(),
            [Some("Cargo.toml"), Some("a.rs"), Some("z.rs")],
        );
        assert_eq!(
            selection
                .selected_content_comparisons(&[], is_config)
                .unwrap(),
            sql[..1]
        );
        assert_eq!(
            selection
                .selected_content_comparisons(&[], is_rust_source)
                .unwrap(),
            sql[1..]
        );
        assert_eq!(
            selection
                .selected_content_comparisons(&[], |_| true)
                .unwrap(),
            sql
        );
        assert_replay_admission_stats(&selection, 1, 2, 0, 0);

        let before = selection.binding_transaction_epoch.get();
        assert!(project.clear(&root.path().join("Cargo.toml")));
        selection.capture_project_overlay_oids(&project).unwrap();
        assert_ne!(selection.binding_transaction_epoch.get(), before);
        assert_eq!(
            selection
                .selected_content_comparisons(&[], |_| true)
                .unwrap(),
            sql[1..]
        );
        assert_replay_admission_stats(&selection, 2, 2, 0, 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon(
        "#13329: SQL UNION canonicalizes repeated replay inputs and projects invalid OIDs to NULL"
    )]
    fn replay_admission_recorded_key_matches_sql_union() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        selection.begin_stage_read().unwrap();
        let valid = SelectedContentComparison {
            path: Some("a.rs".into()),
            main_oid: Some("1".repeat(40)),
            selected_oid: Some("1".repeat(40)),
            removed: false,
        };
        let other = SelectedContentComparison {
            path: Some("z.rs".into()),
            ..valid.clone()
        };
        let initial = [valid.clone(), other.clone()];
        let sql = selection
            .read_selected_content_comparisons(&initial)
            .unwrap();
        assert_eq!(
            selection
                .selected_content_comparisons(&initial, |_| true)
                .unwrap(),
            sql
        );
        assert_eq!(
            selection
                .selected_content_comparisons(
                    &[other.clone(), valid.clone(), other.clone()],
                    |_| true
                )
                .unwrap(),
            sql,
        );
        assert_replay_admission_stats(&selection, 1, 1, 0, 0);

        let removed = SelectedContentComparison {
            removed: true,
            ..valid.clone()
        };
        let mismatched = SelectedContentComparison {
            main_oid: Some("2".repeat(40)),
            ..valid.clone()
        };
        let invalid = SelectedContentComparison {
            main_oid: Some("invalid".into()),
            selected_oid: Some("invalid".into()),
            ..valid
        };
        for changed in [removed, mismatched, invalid] {
            let recorded = [changed, other.clone()];
            let expected = selection
                .read_selected_content_comparisons(&recorded)
                .unwrap();
            assert_ne!(expected, sql);
            assert!(expected[0].selected_oid.is_none());
            assert_eq!(
                selection
                    .selected_content_comparisons(&recorded, |_| true)
                    .unwrap(),
                expected
            );
        }
        // The mismatched and non-OID inputs both project to the same SQL NULL.
        assert_replay_admission_stats(&selection, 3, 2, 0, 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon("#13329: producer headers can appear or disappear without advancing staged content")]
    fn replay_admission_fences_header_only_transactions_and_rollbacks() {
        use super::super::resolution_stage::{SelectedResolutionStage, StageTransitionGuard};

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        selection.begin_stage_read().unwrap();
        let probe = || {
            selection
                .selected_content_comparisons(&[], |_| false)
                .unwrap()
        };
        let insert = |connection: &Connection| -> Result<()> {
            // No mount matches this ordinal. SQL must keep the unknown host
            // even when the caller rejects every path.
            connection.execute(
                "INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) VALUES(999,zeroblob(32),zeroblob(32))",
                [],
            )?;
            Ok(())
        };
        let epoch = selection.stage_content_epoch.get();
        assert!(probe().is_empty());
        selection
            .with_owned_temp_transaction(|connection| {
                insert(connection)?;
                Ok(SelectedResolutionTempTransaction::Commit(()))
            })
            .unwrap();
        assert_eq!(selection.stage_content_epoch.get(), epoch);
        let unknown_host = SelectedContentComparison {
            path: None,
            main_oid: None,
            selected_oid: None,
            removed: false,
        };
        assert_eq!(probe(), std::slice::from_ref(&unknown_host));
        SelectedResolutionStage::new(&selection)
            .clear_facts()
            .unwrap();
        assert_eq!(selection.stage_content_epoch.get(), epoch);
        assert!(probe().is_empty());
        assert_replay_admission_stats(&selection, 3, 0, 0, 0);

        let terminal_stale = OnceCell::new();
        let transition = StageTransitionGuard::begin(&selection, &terminal_stale).unwrap();
        selection.with_owned_temp_write(insert).unwrap();
        assert_eq!(probe(), std::slice::from_ref(&unknown_host));
        drop(transition);
        assert!(terminal_stale.get().is_none());
        assert!(probe().is_empty());

        selection
            .with_owned_temp_transaction(|connection| {
                // A read inside a savepoint must not hit or seed the pinned memo.
                insert(connection)?;
                assert_eq!(probe(), [unknown_host]);
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        assert!(probe().is_empty());
        assert_replay_admission_stats(&selection, 6, 0, 1, 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon("#13329: direct TEMP DML bypasses the owned schema and staged-content epochs")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#13329: fixture TEMP writes and snapshot control"
    )]
    fn replay_admission_fences_owned_and_direct_temp_writes() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        selection.begin_stage_read().unwrap();
        let probe = || {
            selection
                .selected_content_comparisons(&[], |_| true)
                .unwrap()
        };
        assert!(probe().is_empty());
        selection.with_owned_temp_write(|connection| {
            connection.execute(
                "INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','a.rs','removal')", [],
            )?;
            connection.execute(
                "INSERT INTO temp.selected_resolution_content_mounts(storage_language,generation,persisted_relative_path,blob_oid,publication_digest,projection_digest) VALUES('rust',0,'z.rs',?1,zeroblob(32),zeroblob(32))",
                ["1".repeat(40)],
            )?;
            Ok(())
        }).unwrap();
        let removed = SelectedContentComparison {
            path: Some("a.rs".into()),
            main_oid: None,
            selected_oid: None,
            removed: true,
        };
        let mounted = SelectedContentComparison {
            path: Some("z.rs".into()),
            main_oid: None,
            selected_oid: Some("1".repeat(40)),
            removed: false,
        };
        assert_eq!(probe(), [removed, mounted.clone()]);
        let fence = selection.replay_admission_memo.borrow().fence.unwrap();
        selection.connection().execute(
            "DELETE FROM temp.selected_resolution_overlay_masks WHERE persisted_relative_path='a.rs'", [],
        ).unwrap();
        assert_eq!(probe(), [mounted]);
        let next = selection.replay_admission_memo.borrow().fence.unwrap();
        assert_eq!(fence.temp_ddl_epoch, next.temp_ddl_epoch);
        assert_eq!(fence.temp_rollback_epoch, next.temp_rollback_epoch);
        assert_eq!(fence.temp_tx_commits, next.temp_tx_commits);
        assert_eq!(fence.stage_pause_epoch, next.stage_pause_epoch);
        assert_eq!(fence.overlay_input_epoch, next.overlay_input_epoch);
        assert_eq!(fence.staged_read_epoch, next.staged_read_epoch);
        assert_ne!(fence.total_changes, next.total_changes);
        assert_replay_admission_stats(&selection, 3, 0, 0, 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon("#13329: pausing or losing the stage transaction invalidates Main OID comparisons")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#13329: fixture writes and snapshot control"
    )]
    fn replay_admission_bypasses_unpinned_reads_and_refills_after_resume() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let (store, _, rust_snapshots) =
            qualifier_completion_gap_fixture_in_language(store, Language::Rust);
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        let rust = &rust_snapshots["rust"];
        // The Rust fixture has a real Main file version but no Rust unit
        // manifests. Pin its revision for the comparison SQL directly.
        selection.with_owned_temp_write(|connection| {
            connection.execute(
                "INSERT INTO temp.selected_workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',?2,?3)",
                params![rust.workspace_id.0, rust.generation.0, rust.revision],
            )?;
            Ok(())
        }).unwrap();
        let old_oid = "0000000000000000000000000000000000000001";
        let new_oid = "2".repeat(40);
        let recorded = [SelectedContentComparison {
            path: Some("fixture.rust".into()),
            main_oid: Some(old_oid.into()),
            selected_oid: Some(old_oid.into()),
            removed: false,
        }];
        let probe = || {
            selection
                .selected_content_comparisons(&recorded, |_| true)
                .unwrap()
        };
        assert_eq!(probe(), recorded);
        assert_eq!(probe(), recorded);
        assert!(selection.replay_admission_memo.borrow().fence.is_none());
        assert_replay_admission_stats(&selection, 0, 0, 2, 0);

        selection.begin_stage_read().unwrap();
        assert_eq!(probe(), recorded);
        selection.pause_stage_read().unwrap();
        store.conn.execute_fixture({
            let new_oid = new_oid.clone();
            move |conn| {
                assert_eq!(conn.execute(
                    "UPDATE main.workspace_file_versions SET blob_oid=?1 WHERE lang='rust' AND rel_path='fixture.rust'",
                    [new_oid],
                ).unwrap(), 1);
            }
        });
        let expected = [SelectedContentComparison {
            main_oid: Some(new_oid),
            ..recorded[0].clone()
        }];
        assert_eq!(probe(), expected);
        assert_eq!(probe(), expected);
        assert!(selection.replay_admission_memo.borrow().fence.is_none());
        selection.resume_stage_read().unwrap();
        assert_eq!(probe(), expected);
        assert_eq!(probe(), expected);
        assert_replay_admission_stats(&selection, 2, 1, 4, 0);

        selection.connection().execute_batch("ROLLBACK").unwrap();
        let snapshot = selection.read_snapshot_epoch.get();
        assert_eq!(probe(), expected);
        assert!(selection.stage_transaction_lost());
        assert_ne!(selection.read_snapshot_epoch.get(), snapshot);
        assert_replay_admission_stats(&selection, 2, 1, 5, 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon("#13329: writable Main never has authority to reuse a replay comparison")]
    fn replay_admission_bypasses_a_writable_main_connection() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        // Substitute only the test pool's connection opener. The selection
        // reads SQLite's actual Main access mode when it installs its certificate.
        let reader = store
            .read_conn_with_acquisition(
                &store.active_readers,
                brokk_bifrost_core::cache_db::open_unified_connection,
                || store.active_readers.acquire(),
            )
            .unwrap();
        assert!(!reader.is_readonly(rusqlite::MAIN_DB).unwrap());
        drop(reader);
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        assert!(!selection.retained().interior_certificates.main_is_readonly);
        selection.begin_stage_read().unwrap();
        for _ in 0..2 {
            assert!(
                selection
                    .selected_content_comparisons(&[], |_| true)
                    .unwrap()
                    .is_empty()
            );
        }
        assert_replay_admission_stats(&selection, 0, 0, 2, 0);
        assert!(selection.replay_admission_memo.borrow().fence.is_none());
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon("#13329: refusing cached rows at either cap leaves the same SQL answer")]
    fn replay_admission_refusal_preserves_rows_and_shares_the_entry_budget() {
        use brokk_bifrost_core::analyzer::project::{OverlayProject, TestProject};

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        let root = tempfile::tempdir().unwrap();
        let project = OverlayProject::new(Arc::new(TestProject::new(root.path(), Language::Rust)));
        assert!(project.set(root.path().join("a.rs"), "fn main() {}".into()));
        selection.capture_project_overlay_oids(&project).unwrap();
        selection.begin_stage_read().unwrap();
        {
            let mut memo = selection.replay_admission_memo.borrow_mut();
            memo.byte_cap = 1;
            memo.entry_cap = 1;
        }
        let sql = selection.read_selected_content_comparisons(&[]).unwrap();
        assert_eq!(sql.len(), 1);
        for _ in 0..2 {
            assert_eq!(
                selection
                    .selected_content_comparisons(&[], |_| true)
                    .unwrap(),
                sql
            );
        }
        assert_replay_admission_stats(&selection, 2, 0, 0, 2);
        assert_eq!(selection.replay_admission_memo.borrow().used_bytes, 0);
        selection.replay_admission_memo.borrow_mut().byte_cap = REPLAY_ADMISSION_MEMO_BYTE_CAP;
        assert_eq!(
            selection
                .selected_content_comparisons(&[], |_| true)
                .unwrap(),
            sql
        );

        let recorded = [SelectedContentComparison {
            path: Some("other.rs".into()),
            main_oid: None,
            selected_oid: None,
            removed: true,
        }];
        let expected = selection
            .read_selected_content_comparisons(&recorded)
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                selection
                    .selected_content_comparisons(&recorded, |_| true)
                    .unwrap(),
                expected
            );
        }
        assert_eq!(
            selection
                .selected_content_comparisons(&[], |_| true)
                .unwrap(),
            sql
        );
        assert_replay_admission_stats(&selection, 5, 1, 0, 4);
        selection.end_stage_read().unwrap();
        assert_eq!(selection.replay_admission_memo.borrow().used_bytes, 0);
    }

    #[test]
    fn selected_mount_digest_omits_inapplicable_count_columns() {
        // A family that does not apply to a language contributes no count
        // field to its selected-mount digest (#9195, #8870, #9546).
        for language in [Language::Go, Language::Kotlin] {
            assert_selected_mount_digest_omits_inapplicable_count_columns(language);
        }
    }

    #[test]
    fn populated_old_java_epoch_is_stale_without_context_backfill() {
        let (store, _workspace, snapshots) = qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Java,
        );
        store.conn.execute_fixture(|conn| {
            conn.execute(
                "UPDATE resolution_fragment_interiors SET producer_epoch = 'resolution-bundle-java-v60' WHERE semantic_language = 'java'",
                [],
            ).unwrap();
        });
        let owner = snapshots.get("java").unwrap();
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(
            Oid::from_str("0000000000000000000000000000000000000001").unwrap(),
            "java",
        );
        let input = super::super::resolution_publication::ResolutionContentInput::Parsed {
            key: key.clone(),
            semantic_language: Language::Java,
        };
        let outcome = store
            .admit_cached_selected_content(
                owner,
                "fixture.java",
                &key,
                &input,
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            super::super::resolution_publication::ResolutionContentPublicationOutcome::Stale(
                SelectedResolutionStale::ProducerEpoch { .. }
            )
        ));
        store.conn.execute_fixture(|conn| {
            let count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM resolution_reference_execution_contexts",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "old rows are never backfilled");
        });
    }

    #[cfg(test)]
    fn assert_selected_mount_digest_omits_inapplicable_count_columns(language: Language) {
        let storage_language = language.config_label();
        let fixture_path = format!("fixture.{storage_language}");
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            language,
        );
        let cancellation = CancellationToken::new();
        let owner = snapshots.get(storage_language).unwrap();
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(
            Oid::from_str("0000000000000000000000000000000000000001").unwrap(),
            storage_language,
        );
        let input = super::super::resolution_publication::ResolutionContentInput::Parsed {
            key: key.clone(),
            semantic_language: language,
        };
        let super::super::resolution_publication::ResolutionContentPublicationOutcome::Ready(
            receipt,
        ) = store
            .admit_cached_selected_content(owner, &fixture_path, &key, &input, &cancellation)
            .unwrap()
        else {
            panic!("existing {language:?} interior must admit as selected content");
        };
        let witness = receipt.witness().clone();
        let content = SelectedResolutionContentMountRequest {
            publication: witness.clone(),
            storage_language: storage_language.to_owned(),
            generation: owner.generation,
            file: WorkspaceFileRow {
                rel_path: fixture_path,
                blob_oid: key.oid,
                decision: None,
            },
            projection_digest: [0; 32],
            overlay_authority: None,
        };
        let mut old_content = CanonicalHasher::new(b"bifrost-content-mount-publication:v1");
        old_content.field("workspace", owner.workspace_id.as_str().as_bytes());
        old_content.field("language", owner.lang.as_bytes());
        old_content.field("generation", &owner.generation.get().to_be_bytes());
        old_content.field("revision", &owner.revision.to_be_bytes());
        old_content.field("blob_id", &witness.blob_id().to_be_bytes());
        old_content.field("blob_oid", witness.blob_oid().as_bytes());
        old_content.field("manifest", &witness.manifest_digest());
        old_content.field("producer", witness.producer_epoch().as_bytes());
        old_content.field("logical_rows", &witness.logical_rows().to_be_bytes());
        old_content.field("payload_bytes", &witness.payload_bytes().to_be_bytes());
        for (index, count) in witness.manifest_counts().values().iter().enumerate() {
            if super::super::resolution::resolution_count_is_encoded(language, index, *count) {
                old_content.field("count", &count.to_be_bytes());
            }
        }
        old_content.field("semantic_language", storage_language.as_bytes());
        assert_eq!(content.publication_digest(), old_content.finish());
        let languages = [SelectedResolutionLanguage::new(storage_language, language)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published {language:?} fixture must open a selected inventory");
        };
        let mounts = selection.mounts().unwrap();
        assert_eq!(mounts.len(), 1);
        let mount = &mounts[0];
        let actual = selection_fingerprint("old-mount", &[], &[], mounts, &cancellation).unwrap();

        // The prior encoder's exact framing for a one-mount inventory. The
        // new SQL count is present but contributes no field for this language.
        let mut old = CanonicalHasher::new(b"bifrost-selected-resolution-inventory:v1");
        old.field("workspace_id", b"old-mount");
        old.field("language_count", &0_u64.to_be_bytes());
        old.field("overlay_mask_count", &0_u64.to_be_bytes());
        old.field("mount_count", &1_u64.to_be_bytes());
        old.field("fragment_id", &mount.fragment_digest.as_bytes());
        old.field("workspace_id", mount.workspace_id.as_bytes());
        old.field("revision", &mount.revision.to_be_bytes());
        old.field("generation", &mount.generation.to_be_bytes());
        match mount.file_version_id {
            Some(version) => old.field("file_version_id", &version.to_be_bytes()),
            None => old.field("content_mount_origin", b"cached_blob"),
        }
        old.field("storage_language", mount.storage_language.as_bytes());
        old.field(
            "semantic_language",
            mount.semantic_language.config_label().as_bytes(),
        );
        old.field("relative_path", mount.persisted_relative_path.as_bytes());
        old.field("blob_id", &mount.blob_id.to_be_bytes());
        old.field("blob_oid", mount.blob_oid.as_bytes());
        old.field("projection_digest", &mount.projection_digest);
        old.field("interior_digest", &mount.interior_digest);
        old.field("producer_epoch", mount.producer_epoch.as_bytes());
        for (index, count) in mount.manifest_counts.values().iter().enumerate() {
            if super::super::resolution::resolution_count_is_encoded(language, index, *count) {
                old.field("manifest_count", &count.to_be_bytes());
            }
        }
        old.field("logical_rows", &mount.logical_rows.to_be_bytes());
        old.field("payload_bytes", &mount.payload_bytes.to_be_bytes());
        assert_eq!(actual, old.finish());
    }

    // A real published store mount with one catalog-backed qualifier. Key 1
    // represents the gap-reason suffix retained only in a completion, with no
    // active resolution_gap_reasons row, as in #6597.
    #[cfg(test)]
    pub(crate) fn qualifier_completion_gap_fixture()
    -> (AnalyzerStore, WorkspaceId, WorkspaceSnapshots) {
        qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap())
    }

    #[cfg(test)]
    fn qualifier_completion_gap_fixture_in(
        store: AnalyzerStore,
    ) -> (AnalyzerStore, WorkspaceId, WorkspaceSnapshots) {
        qualifier_completion_gap_fixture_in_language(store, Language::Go)
    }

    #[cfg(test)]
    pub(crate) fn qualifier_completion_gap_fixture_in_language(
        store: AnalyzerStore,
        language: Language,
    ) -> (AnalyzerStore, WorkspaceId, WorkspaceSnapshots) {
        use super::super::resolution::{
            PreparedResolutionBundle, PreparedResolutionBundleRows, PreparedResolutionRow,
            PreparedResolutionValue, insert_prepared_bundle_tx,
        };
        let storage_language = language.config_label();
        let fixture_path = format!("fixture.{storage_language}");
        let generation = store
            .ensure_language_epoch_value(storage_language, "6597-test")
            .unwrap();
        store
            .ensure_resolution_producer_epoch(storage_language, language)
            .unwrap();
        let oid = Oid::from_str("0000000000000000000000000000000000000001").unwrap();
        store
            .register_blobs(
                &[brokk_bifrost_core::gitblob::BlobKey::unvaried(
                    oid,
                    storage_language,
                )],
                generation,
            )
            .unwrap();
        let mut rows = PreparedResolutionBundleRows::default();
        rows.semantic_catalog.push(PreparedResolutionRow::new(vec![
            0_i64.into(),
            [1_u8; 32].into(),
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
            PreparedResolutionValue::Null,
        ]));
        let mut gap_rows =
            super::super::resolution_prepare::resolution_rows::PreparedGapRows::default();
        gap_rows.reasons.push(
            super::super::resolution_prepare::resolution_rows::PreparedGapReasonRow {
                reason: 2,
                site: 0,
                origin: 0,
            },
        );
        let bundle = PreparedResolutionBundle::new(
            language,
            rows,
            Default::default(),
            Vec::new(),
            Default::default(),
            Vec::new(),
            gap_rows,
            Vec::new(),
            &CancellationToken::new(),
        )
        .unwrap();
        let workspace_id = WorkspaceId("a".repeat(64));
        let writer_workspace = workspace_id.0.clone();
        store.conn.execute(move |conn| {
            let tx = conn.transaction().unwrap();
            let blob_id = tx.query_row("SELECT id FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=x''", params![oid.to_string(), storage_language], |row| row.get::<_, i64>(0)).unwrap();
            tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(?1,?2,0,'',0,0,0,0,0,0,0,0,1)", params![blob_id,storage_language]).unwrap();
            assert!(insert_prepared_bundle_tx(&tx, blob_id, storage_language, &bundle, &CancellationToken::new()).unwrap());
            tx.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,1)", params![writer_workspace, storage_language, generation.0]).unwrap();
            tx.execute("INSERT INTO workspace_heads(workspace_id,lang,generation,revision) VALUES(?1,?2,?3,1)", params![writer_workspace, storage_language, generation.0]).unwrap();
            tx.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,?2,?3,?4,?5,?6,1)", params![writer_workspace, storage_language, generation.0, fixture_path, oid.to_string(), "b".repeat(64)]).unwrap();
            tx.commit().unwrap();
        });
        let snapshots = WorkspaceSnapshots::from_iter([(
            storage_language.to_owned(),
            super::super::WorkspaceSnapshotId {
                workspace_id: workspace_id.clone(),
                lang: storage_language.to_owned(),
                generation,
                revision: 1,
            },
        )]);
        (store, workspace_id, snapshots)
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn stage_family_occupancy_tracks_scope_epochs_and_transaction_boundaries() {
        use super::super::resolution_stage::StageFamily;

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(mut selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published fixture must open a selected inventory");
        };
        selection.begin_operation_reads();
        let family = StageFamily::TypeFrontiers;
        assert!(selection.stage_family_is_empty(family).unwrap());
        assert!(selection.stage_family_is_globally_empty(family).unwrap());

        // Force the SQL path, then prove repeated absence uses its one entry.
        selection.note_stage_content_commit();
        assert!(selection.stage_family_is_empty(family).unwrap());
        assert_eq!(selection.stage_family_occupancy.borrow().families.len(), 1);
        assert!(selection.stage_family_is_globally_empty(family).unwrap());
        assert_eq!(selection.stage_family_occupancy.borrow().families.len(), 1);

        let host: u32 = selection
            .connection()
            .query_row(
                "SELECT mount_ordinal FROM temp.selected_resolution_scope_mounts LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // The write errors after inserting content. Its direct epoch must
        // invalidate the empty answer despite the failed accounting closure.
        let failed: Result<()> = selection.with_owned_temp_write(|connection| {
            connection.execute(
                "INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) VALUES(?1,zeroblob(32),zeroblob(32))", [host],
            )?;
            connection.execute(
                "INSERT INTO temp.selected_resolution_stage_type_frontiers(host_ordinal,producer_id,sequence,slot_key,role) VALUES(?1,last_insert_rowid(),0,0,0)", [host],
            )?;
            Err(StoreError::new("failure after stage content write"))
        });
        assert!(failed.is_err());
        assert!(!selection.stage_family_is_empty(family).unwrap());
        assert!(!selection.stage_family_is_globally_empty(family).unwrap());

        selection
            .with_owned_temp_write(|connection| {
                connection.execute("DELETE FROM temp.selected_resolution_scope_mounts", [])?;
                Ok(())
            })
            .unwrap();
        selection.note_scope_narrowed(&[[1; 32]]);
        assert!(selection.stage_family_is_empty(family).unwrap());
        assert!(!selection.stage_family_is_globally_empty(family).unwrap());
        selection.reset_scope_mounts().unwrap();
        assert!(!selection.stage_family_is_empty(family).unwrap());

        // Owned TEMP DDL and transaction boundaries clear the same inventory
        // as the stamp memo, even when neither staged read epoch moved.
        let epochs = selection.staged_read_epoch();
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "CREATE TEMP TABLE occupancy_ddl_probe(value)",
            )
            .unwrap();
        assert_eq!(selection.staged_read_epoch(), epochs);
        assert!(
            selection
                .stage_family_occupancy
                .borrow()
                .families
                .is_empty()
        );
        assert!(!selection.stage_family_is_empty(family).unwrap());
        selection.begin_stage_read().unwrap();
        assert!(
            selection
                .stage_family_occupancy
                .borrow()
                .families
                .is_empty()
        );
        assert!(!selection.stage_family_is_empty(family).unwrap());
        selection.pause_stage_read().unwrap();
        assert!(
            selection
                .stage_family_occupancy
                .borrow()
                .families
                .is_empty()
        );
        selection.resume_stage_read().unwrap();
        assert!(!selection.stage_family_is_empty(family).unwrap());
        selection.end_stage_read().unwrap();
        assert!(
            selection
                .stage_family_occupancy
                .borrow()
                .families
                .is_empty()
        );

        selection
            .with_owned_temp_write(|connection| {
                connection.execute("DELETE FROM temp.selected_resolution_stage_producers", [])?;
                Ok(())
            })
            .unwrap();
        assert!(selection.stage_family_is_globally_empty(family).unwrap());
        // Exercise the content epoch independently of the direct epoch.
        selection.with_owned_temp_transaction(|connection| {
            connection.execute(
                "INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) VALUES(?1,zeroblob(32),zeroblob(32))", [host],
            )?;
            connection.execute(
                "INSERT INTO temp.selected_resolution_stage_type_frontiers(host_ordinal,producer_id,sequence,slot_key,role) VALUES(?1,last_insert_rowid(),0,0,0)", [host],
            )?;
            Ok(SelectedResolutionTempTransaction::Commit(()))
        }).unwrap();
        selection.note_stage_content_commit();
        assert!(!selection.stage_family_is_empty(family).unwrap());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_point_gap_details_reuses_only_complete_stage_epoch_answers() {
        use super::super::resolution_operation::rust_crate_context::GAP_DETAILS;
        use super::super::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        use brokk_bifrost_core::attribution::{AttributionFrame, enter_frame};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Counts gap-detail reads reported to the frame, whether SQLite ran
        /// them or a memo hit replayed them. `prepare_cached` trims the text
        /// SQLite reports; the replay passes the constant itself.
        struct Observer(AtomicUsize);
        impl AttributionFrame for Observer {
            fn mark_unattributed(
                &self,
                sql: &str,
                _: Option<&'static str>,
                _: brokk_bifrost_core::attribution::ConnectionTag,
            ) {
                if sql.trim() == GAP_DETAILS.trim() {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(mut selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must open a selected inventory");
        };
        selection.begin_operation_reads();
        let count_gap_sql = |statements: Vec<String>| {
            statements
                .iter()
                .filter(|sql| sql.contains("WITH RECURSIVE graph(workspace_id, generation"))
                .count()
        };

        begin_production_selected_sql_trace_on_connection(selection.connection());
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(
            count_gap_sql(cost.statements),
            2,
            "outside stage reads never reuse"
        );
        assert!(
            !selection
                .site_row_memo
                .borrow()
                .has_gap_details_for_path("file.rs")
        );

        selection.begin_stage_read().unwrap();
        let observer = Arc::new(Observer(AtomicUsize::new(0)));
        let _guard = enter_frame(observer.clone());
        begin_production_selected_sql_trace_on_connection(selection.connection());
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(count_gap_sql(cost.statements), 1, "second answer uses memo");
        assert_eq!(
            observer.0.load(Ordering::Relaxed),
            2,
            "the miss and the hit replay each report the read"
        );

        selection.end_stage_read().unwrap();
        selection.begin_stage_read().unwrap();
        begin_production_selected_sql_trace_on_connection(selection.connection());
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(
            count_gap_sql(cost.statements),
            0,
            "answer survives a new stage read"
        );
        assert_eq!(
            observer.0.load(Ordering::Relaxed),
            3,
            "cross-stage hit replays attribution"
        );

        selection
            .with_owned_temp_write(|connection| {
                super::super::selected_summary_write(
                    super::super::SelectedSummaryWriteTarget::Now(connection),
                    super::super::SelectedSummaryWrite::InsertGapFixture,
                    Some(&selection.selected_rows_generation),
                    true,
                )
            })
            .unwrap();
        begin_production_selected_sql_trace_on_connection(selection.connection());
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(
            count_gap_sql(cost.statements),
            1,
            "selected summary change fences memo"
        );

        // A caller holding the generic TEMP connection can bypass the owner
        // wrapper. The TEMP trigger still fences the retained answer.
        selection
            .with_owned_temp_write(|connection| {
                let table = ["selected_rust", "unit_summaries"].join("_");
                connection.execute_batch(&format!("DELETE FROM temp.{table}"))?;
                Ok(())
            })
            .unwrap();
        begin_production_selected_sql_trace_on_connection(selection.connection());
        assert!(
            selection
                .rust_point_gap_details("file.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(
            count_gap_sql(cost.statements),
            1,
            "raw TEMP write fences memo"
        );

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        begin_production_selected_sql_trace_on_connection(selection.connection());
        assert!(
            selection
                .rust_point_gap_details("cancelled.rs", &cancelled)
                .unwrap()
                .is_empty()
        );
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(count_gap_sql(cost.statements), 0);
        assert!(
            !selection
                .site_row_memo
                .borrow()
                .has_gap_details_for_path("cancelled.rs")
        );

        // Cancel after SQLite starts executing, rather than before the read.
        // The empty result must never be installed as an answer for retry.
        unsafe extern "C" fn cancel_during_sql(context: *mut std::ffi::c_void) -> i32 {
            // SAFETY: the token outlives this callback and is used on this thread.
            unsafe { &*context.cast::<CancellationToken>() }.cancel();
            0
        }
        let mid_read = CancellationToken::new();
        // SAFETY: the callback is removed before `mid_read` is dropped.
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(
                selection.connection().handle(),
                1,
                Some(cancel_during_sql),
                (&mid_read as *const CancellationToken).cast_mut().cast(),
            );
        }
        assert!(
            selection
                .rust_point_gap_details("mid-read.rs", &mid_read)
                .unwrap()
                .is_empty()
        );
        // SAFETY: unregisters the callback before its token can be dropped.
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(
                selection.connection().handle(),
                0,
                None,
                std::ptr::null_mut(),
            );
        }
        assert!(mid_read.is_cancelled());
        assert!(
            !selection
                .site_row_memo
                .borrow()
                .has_gap_details_for_path("mid-read.rs")
        );
        assert!(
            selection
                .rust_point_gap_details("mid-read.rs", &cancellation)
                .unwrap()
                .is_empty()
        );
        assert!(
            selection
                .site_row_memo
                .borrow()
                .has_gap_details_for_path("mid-read.rs")
        );
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_point_gap_details_misses_after_external_main_commit() {
        use super::super::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| {
            conn.execute_batch("CREATE TABLE main.gap_memo_publication_probe(value INTEGER)")
                .unwrap();
        });
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture_in(store);
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(mut selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must open a selected inventory");
        };
        selection.begin_operation_reads();
        selection.begin_stage_read().unwrap();
        assert!(
            selection
                .connection()
                .is_readonly(rusqlite::MAIN_DB)
                .unwrap()
        );
        selection
            .rust_point_gap_details("file.rs", &cancellation)
            .unwrap();
        selection.end_stage_read().unwrap();
        store.conn.execute(|conn| {
            conn.execute("INSERT INTO main.gap_memo_publication_probe VALUES(1)", [])
                .unwrap();
        });
        selection.begin_stage_read().unwrap();
        begin_production_selected_sql_trace_on_connection(selection.connection());
        selection
            .rust_point_gap_details("file.rs", &cancellation)
            .unwrap();
        let cost = finish_production_selected_sql_trace_on_connection(selection.connection());
        assert_eq!(
            cost.statements
                .iter()
                .filter(|sql| sql.contains("WITH RECURSIVE graph(workspace_id, generation"))
                .count(),
            1
        );
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[hardwon("#12171: macro capsule commits between acquisition and binding refused Main routes")]
    fn reader_binding_revalidates_unrelated_main_publications() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must open a selected inventory");
        };
        // The commit lands after the inventory was certified and before its
        // derivation lease establishes a Main snapshot.
        store.advance_data_version_for_test();
        selection.begin_stage_read().unwrap();
        assert!(selection.reader_binding().unwrap().proves_main_selection());
        selection.end_stage_read().unwrap();

        // Exact revalidation must still reject a real authority change.
        store
            .ensure_language_epoch_value("go", "12171-next-generation")
            .unwrap();
        selection.begin_stage_read().unwrap();
        assert!(!selection.reader_binding().unwrap().proves_main_selection());
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn reader_binding_tracks_reader_stage_and_transaction_lifetime() {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision;

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let open = || {
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("fixture must have a selected inventory")
            };
            selection
        };
        let first = open();
        let second = open();
        first.begin_stage_read().unwrap();
        second.begin_stage_read().unwrap();
        let a = first.reader_binding().unwrap();
        let b = second.reader_binding().unwrap();
        assert!(a.is_established() && b.is_established());
        assert_eq!(
            first.read_change_stamp().unwrap().main_data_version,
            second.read_change_stamp().unwrap().main_data_version
        );
        assert_ne!(a, b);

        first.pause_stage_read().unwrap();
        assert!(!first.reader_binding().unwrap().is_established());
        first.resume_stage_read().unwrap();
        assert_ne!(a, first.reader_binding().unwrap());
        first.note_stage_content_commit();
        assert_ne!(a, first.reader_binding().unwrap());
        first.reset_scope_mounts().unwrap();
        assert_ne!(a, first.reader_binding().unwrap());
        first.end_stage_read().unwrap();
        second.end_stage_read().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15384: a request inventory can outlive its SQL snapshot and cannot suppress raw attribution"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "test-only fixture and SQLite counters"
    )]
    fn rust_membership_memo_tracks_the_bound_transaction() {
        use super::super::rust_unit_summaries::{
            route_questions::rust_membership_sql_runs, rust_unit_summary_derivation_identity,
        };
        use brokk_bifrost_core::attribution::{
            AttributionFrame, ConnectionTag, CoverageClass, StatementObserver, enter_frame,
            enter_scope, observe_statements,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision;

        #[derive(Default)]
        struct Observer(AtomicU64);
        impl AttributionFrame for Observer {
            fn mark_unattributed(&self, sql: &str, _: Option<&'static str>, _: ConnectionTag) {
                if sql.contains("FROM rust_crate_versions cv LEFT JOIN") {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        impl StatementObserver for Observer {
            fn statement(&self, sql: &str) {
                if sql.contains("SELECT complete FROM rust_source_listing_certificates") {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.db");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let generation = store
            .ensure_language_epoch_value("rust", "15384-test")
            .unwrap();
        store
            .ensure_resolution_producer_epoch("rust", Language::Rust)
            .unwrap();
        let snapshots = WorkspaceSnapshots::from_iter([(
            "rust".into(),
            WorkspaceSnapshotId {
                workspace_id: workspace.clone(),
                lang: "rust".into(),
                generation,
                revision: 1,
            },
        )]);
        let snapshot = &snapshots["rust"];
        let unit = [7u8; 32];
        let writer = crate::cache_db::open_unified_connection(&db).unwrap();
        for table in ["workspace_revisions", "workspace_heads"] {
            writer.execute(
                &format!("INSERT INTO {table}(workspace_id,lang,generation,revision) VALUES (?1,'rust',?2,1)"),
                params![workspace.0, generation.0],
            ).unwrap();
        }
        let listing_identity = [9u8; 32];
        writer
            .execute(
                "INSERT INTO rust_source_listing_certificates
             (workspace_id,lang,generation,revision,derivation_identity,complete)
             VALUES (?1,'rust',?2,?3,?4,1)",
                params![
                    workspace.0,
                    snapshot.generation.0,
                    snapshot.revision,
                    listing_identity
                ],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO rust_crate_topologies
             (topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,edition,
              prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state,
              broad_complete,broad_partial_scope,workspace_root_dir)
             SELECT 1, zeroblob(32), ?1, epoch,
                    'lib','fixture','2021','std',jsonb('[]'),1,zeroblob(32),'complete',
                    1,'manifest','src'
             FROM analysis_epochs WHERE lang='rust'",
                [unit],
            )
            .unwrap();
        writer.execute(
            "INSERT INTO rust_crate_versions(workspace_id,lang,generation,crate_key,valid_from,topology_id)
             VALUES (?1,'rust',?2,?3,?4,1)",
            params![workspace.0, snapshot.generation.0, unit, snapshot.revision],
        ).unwrap();
        writer.execute(
            "INSERT INTO resolution_unit_summaries
             (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,
              complete,output_digest,publication_state)
             SELECT 1,'rust','rust_crate',?1,zeroblob(32),producer_epoch,?2,1,zeroblob(32),'complete'
             FROM resolution_producer_epochs WHERE lang='rust'",
            params![unit, rust_unit_summary_derivation_identity()],
        ).unwrap();
        writer.execute(
            "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
             VALUES (?1,'rust',?2,?3,?4,1)",
            params![workspace.0, snapshot.generation.0, unit, snapshot.revision],
        ).unwrap();
        writer
            .execute(
                "INSERT INTO rust_resolution_unit_summary_versions
             (workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id)
             VALUES (?1,'rust',?2,?3,?4,1,1)",
                params![workspace.0, snapshot.generation.0, unit, snapshot.revision],
            )
            .unwrap();
        writer.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts
             (summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete)
             VALUES (1,'lib','fixture','2021','std',jsonb('[]'),1,0,1)",
            [],
        ).unwrap();

        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let outcome = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap();
        let selection = match outcome {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("published fixture unavailable: {reason:?}");
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                panic!("published fixture stale: {reason:?}");
            }
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("fixture cancelled"),
        };
        let conn = selection.connection();
        let runs = || rust_membership_sql_runs(conn);
        let ask = |path| {
            selection
                .rust_selected_units_known_for_path(snapshot, path)
                .unwrap()
        };
        let paths: Vec<_> = (0..24)
            .map(|i| format!("{}/f{i}.rs", if i % 2 == 0 { "src" } else { "unrelated" }))
            .collect();
        let check_paths = |partial| {
            let before = runs();
            let expected: Vec<_> = paths
                .iter()
                .map(|path| rust_selected_units_known_for_path(conn, snapshot, path).unwrap())
                .collect();
            for (i, expected) in expected.iter().enumerate() {
                assert_eq!(
                    *expected,
                    RustSelectedUnitsPublication::Published {
                        partial: if partial && i % 2 == 0 {
                            vec![unit]
                        } else {
                            Vec::new()
                        },
                    }
                );
            }
            let uncached = runs();
            let count = i32::try_from(paths.len()).unwrap();
            assert_eq!(
                uncached,
                (before.0 + count, before.1 + count * i32::from(partial))
            );
            let actual: Vec<_> = paths.iter().map(|path| ask(path)).collect();
            assert_eq!(actual, expected);
            assert_eq!(runs(), (uncached.0 + 1, uncached.1 + i32::from(partial)));
        };

        let before = runs();
        ask(&paths[0]);
        ask(&paths[1]);
        assert_eq!(
            runs(),
            (before.0 + 2, before.1),
            "autocommit must read twice"
        );
        assert!(selection.rust_membership_memo.borrow().is_none());

        selection.begin_stage_read().unwrap();
        assert!(
            selection
                .derivation_reader_binding()
                .unwrap()
                .is_established()
        );
        check_paths(false);
        assert_eq!(
            selection.rust_selected_units_known(snapshot).unwrap(),
            RustSelectedUnitsPublication::Published {
                partial: Vec::new()
            },
        );

        let observer = Arc::new(Observer::default());
        {
            let _frame = enter_frame(observer.clone());
            let before = runs();
            ask(&paths[0]);
            ask(&paths[1]);
            assert_eq!(runs().0, before.0 + 2);
            assert_eq!(observer.0.load(Ordering::Relaxed), 2);
            let _scope = enter_scope("rust_path_units_known", CoverageClass::RecomputeOnCurrency);
            ask(&paths[2]);
            assert_eq!(runs().0, before.0 + 2, "covered read can use the memo");
        }

        let listing_observer = Arc::new(Observer::default());
        let _listing_observer = observe_statements(listing_observer.clone());
        let listing = |identity| {
            selection
                .rust_source_listing_complete(snapshot, identity)
                .unwrap()
        };
        assert!(listing(listing_identity));
        assert!(listing(listing_identity));
        assert_eq!(listing_observer.0.load(Ordering::Relaxed), 1);
        assert!(!listing([8; 32]));
        assert_eq!(listing_observer.0.load(Ordering::Relaxed), 2);

        selection.pause_stage_read().unwrap();
        writer.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET broad_complete=0 WHERE summary_id=1",
            [],
        ).unwrap();
        let before = runs();
        assert_eq!(
            ask(&paths[0]),
            RustSelectedUnitsPublication::Published {
                partial: vec![unit]
            }
        );
        assert_eq!(
            ask(&paths[1]),
            RustSelectedUnitsPublication::Published {
                partial: Vec::new()
            }
        );
        assert_eq!(runs(), (before.0 + 2, before.1 + 2));
        assert!(selection.rust_membership_memo.borrow().is_none());

        selection.resume_stage_read().unwrap();
        check_paths(true);
        assert!(listing(listing_identity));
        assert_eq!(listing_observer.0.load(Ordering::Relaxed), 3);
        selection.note_stage_content_commit();
        check_paths(true);

        let mut other = snapshot.clone();
        other.revision += 1;
        assert!(selection.rust_selected_units_known(&other).is_err());
        assert!(selection.rust_membership_memo.borrow().is_none());
        check_paths(true);
        selection.end_stage_read().unwrap();
        assert!(selection.rust_membership_memo.borrow().is_none());
    }

    #[test]
    fn derivation_binding_reuse_requires_continuous_read() {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory")
        };
        selection.begin_stage_read().unwrap();
        let _ = take_derivation_binding_computes_for_test();
        let first = selection.derivation_reader_binding().unwrap();
        assert!(first.is_established());
        assert_eq!(take_derivation_binding_computes_for_test(), 1);
        assert_eq!(first, selection.derivation_reader_binding().unwrap());
        assert_eq!(take_derivation_binding_computes_for_test(), 0);
        selection.pause_stage_read().unwrap();
        assert!(
            !selection
                .derivation_reader_binding()
                .unwrap()
                .is_established()
        );
        selection.resume_stage_read().unwrap();
        let resumed = selection.derivation_reader_binding().unwrap();
        assert!(resumed.is_established());
        assert_ne!(first, resumed);
        selection.end_stage_read().unwrap();
    }

    /// One selected operation with a stage read open, for binding-currency
    /// tests that run TEMP DDL inside its transaction.
    fn open_binding_currency_selection<'store>(
        store: &'store AnalyzerStore,
        workspace: &WorkspaceId,
        snapshots: &WorkspaceSnapshots,
    ) -> Box<SelectedResolutionMountInventory<'store>> {
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                workspace,
                snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory")
        };
        selection.begin_stage_read().unwrap();
        selection
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10199: TEMP DDL inside a selected transaction left a derivation binding current"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_temp_view_redefined_in_the_operation_ends_binding_currency() {
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let connection = selection.connection();
        selection
            .initialize_owned_temp_schema(
                connection,
                "CREATE TEMP VIEW currency_probe AS SELECT 1 AS x",
            )
            .unwrap();
        let _ = take_derivation_binding_computes_for_test();
        let bound = selection.derivation_reader_binding().unwrap();
        assert!(bound.is_established());
        assert!(selection.derivation_read_still_bound(&bound));
        let read: i64 = connection
            .query_row("SELECT x FROM currency_probe", [], |row| row.get(0))
            .unwrap();
        assert_eq!(read, 1);
        // A compute that read through a TEMP view, then the view changes inside
        // the same transaction: neither epoch moves, the schema did.
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch(
                    "DROP VIEW temp.currency_probe; CREATE TEMP VIEW currency_probe AS SELECT 2 AS x",
                )?)
            })
            .unwrap();
        assert!(!selection.derivation_read_still_bound(&bound));
        // The binding memo recomputes and the new binding,
        // taken after the DDL, never equals the one the compute ran under.
        let rebound = selection.derivation_reader_binding().unwrap();
        assert_eq!(take_derivation_binding_computes_for_test(), 2);
        assert!(!rebound.is_established() || rebound != bound);
        selection.end_stage_read().unwrap();
    }

    fn temp_schema_version(connection: &Connection) -> i64 {
        connection
            .pragma_query_value(Some("temp"), "schema_version", |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn checks_in_a_schema_stable_interval_share_one_full_scan() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let _ = super::super::schema_lease::take_schema_scans_for_test();
        let bound = selection.derivation_reader_binding().unwrap();
        let establishing = super::super::schema_lease::take_schema_scans_for_test();
        assert!(establishing > 0, "the first validation scans");
        for _ in 0..50 {
            assert!(selection.derivation_read_still_bound(&bound));
            assert_eq!(selection.derivation_reader_binding().unwrap(), bound);
        }
        assert_eq!(
            super::super::schema_lease::take_schema_scans_for_test(),
            0,
            "nested checks borrow the owner's validation"
        );
        // A fresh, unestablished binding never borrows it.
        assert!(!selection.derivation_read_still_bound(
            &super::super::reader_binding::ReaderBinding::unestablished()
        ));
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn a_mutation_in_progress_grants_no_loan_and_ends_the_interval() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let bound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&bound));
        let _ = super::super::schema_lease::take_schema_scans_for_test();
        selection
            .with_schema_mutation(|_| {
                assert!(selection.derivation_read_still_bound(&bound));
                assert!(selection.derivation_read_still_bound(&bound));
                Ok(())
            })
            .unwrap();
        assert!(
            super::super::schema_lease::take_schema_scans_for_test() >= 2,
            "inside a mutation every check scans"
        );
        assert!(selection.derivation_read_still_bound(&bound));
        assert!(
            super::super::schema_lease::take_schema_scans_for_test() > 0,
            "resuming after a mutation validates in full"
        );
        assert!(selection.derivation_read_still_bound(&bound));
        assert_eq!(super::super::schema_lease::take_schema_scans_for_test(), 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn ddl_prepared_before_the_interval_and_run_inside_it_ends_currency() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let connection = selection.connection();
        let mut prepared = connection
            .prepare_cached("CREATE TEMP VIEW cached_probe AS SELECT 1 AS x")
            .unwrap();
        let bound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&bound));
        selection
            .with_schema_mutation(|_| Ok(prepared.execute([])?))
            .unwrap();
        assert!(!selection.derivation_read_still_bound(&bound));
        drop(prepared);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_rolled_back_savepoint_redone_to_an_equal_temp_version_ends_currency() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "SAVEPOINT probe; CREATE TEMP VIEW probe_view AS SELECT 1 AS x",
            )
            .unwrap();
        let bound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&bound));
        let version = temp_schema_version(selection.connection());
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "ROLLBACK TO probe; CREATE TEMP VIEW probe_view AS SELECT 2 AS x",
            )
            .unwrap();
        assert_eq!(
            temp_schema_version(selection.connection()),
            version,
            "the counter alone cannot tell the two schemas apart"
        );
        assert!(!selection.derivation_read_still_bound(&bound));
        selection
            .with_schema_mutation(|connection| Ok(connection.execute_batch("RELEASE probe")?))
            .unwrap();
        selection.end_stage_read().unwrap();
    }

    #[derive(Default)]
    struct CountingSelectionServices {
        captures: std::sync::atomic::AtomicUsize,
        replays: std::sync::atomic::AtomicUsize,
        derivation_demands: std::sync::atomic::AtomicUsize,
    }

    impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal
        for CountingSelectionServices
    {
        fn refuse_read_reuse(&self) {}
    }

    impl super::super::selected_read::SelectedReadRecording for CountingSelectionServices {
        fn capture(
            &self,
            work: &mut dyn FnMut() -> Result<()>,
        ) -> (Result<()>, Arc<dyn std::any::Any + Send + Sync>) {
            self.captures
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (work(), Arc::new(()))
        }
        fn replay(&self, _receipt: &(dyn std::any::Any + Send + Sync)) {
            self.replays
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn reusable(&self, _receipt: &(dyn std::any::Any + Send + Sync)) -> bool {
            true
        }
        fn receipt_bytes(&self, _receipt: &(dyn std::any::Any + Send + Sync)) -> usize {
            64
        }
        fn failed(&self, _error: &StoreError, _cancelled: bool) {}
        fn matches_frame(
            &self,
            _owner: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            _revision: &dyn std::any::Any,
            _authority: &dyn std::any::Any,
            _inventory: &SelectedResolutionMountInventory<'_>,
        ) -> bool {
            true
        }
    }

    impl super::super::resolution_operation::SelectedAnalyzerServices for CountingSelectionServices {
        fn selected_read_recorder(
            &self,
        ) -> Option<super::super::selected_read::SelectedReadRecorder<'_>> {
            Some(super::super::selected_read::SelectedReadRecorder::new(self))
        }
        fn record_selected_dependency(
            &self,
            _dependency: &super::super::selected_read::SelectedDependency,
        ) -> Result<()> {
            Ok(())
        }
        fn record_selected_derivation(
            &self,
            _inventory: &SelectedResolutionMountInventory<'_>,
            _kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            _question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
        ) {
            self.derivation_demands
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn declarations_named(
            &self,
            _file: &crate::analyzer::ProjectFile,
            _name: &str,
        ) -> Vec<crate::analyzer::CodeUnit> {
            Vec::new()
        }
        fn verified_declaration(
            &self,
            _expected: &crate::analyzer::CodeUnit,
        ) -> Option<crate::analyzer::CodeUnit> {
            None
        }
        fn external_inventory_providers(
            &self,
            _models: &super::super::active_models::ResolvedActiveSemanticModels,
        ) -> Vec<String> {
            Vec::new()
        }
        fn active_models(
            &self,
        ) -> Option<Arc<super::super::active_models::ResolvedActiveSemanticModels>> {
            None
        }
        fn model_authority(
            &self,
        ) -> Option<Arc<dyn super::super::resolution_operation::SelectedModelAuthority + Send + Sync>>
        {
            None
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selection_stable_read_epoch_moves_and_invalidates_memo_on_equal_temp_schema_version_savepoint_rollback()
     {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let services = CountingSelectionServices::default();
        let cache = std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            cache,
        );
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "SAVEPOINT probe_stable; CREATE TEMP TABLE probe_table_a(x INTEGER)",
            )
            .unwrap();
        let epoch_before = selection
            .selection_stable_read_epoch()
            .unwrap()
            .expect("selection-stable epoch must be active before mutation");
        let version_before = temp_schema_version(selection.connection());
        let first = read.mount_by_path(Language::Go, "missing.go").unwrap();
        assert!(first.is_none());
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 0);
        // Repeat read and scope-reset must reuse the selection-stable memo.
        let second = read.mount_by_path(Language::Go, "missing.go").unwrap();
        assert!(second.is_none());
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 1);
        selection.reset_scope_mounts().unwrap();
        let after_scope = read.mount_by_path(Language::Go, "missing.go").unwrap();
        assert!(after_scope.is_none());
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 2);
        // Clean context publication (pure DML) preserves selection_schema_loan,
        // while a rolled-back context publication discards it.
        selection
            .with_context_publication_transaction(|_| {
                Ok(SelectedResolutionTempTransaction::Commit(()))
            })
            .unwrap();
        assert!(
            selection.selection_schema_loan.get().is_some(),
            "committed context publication must preserve selection_schema_loan"
        );
        let after_context_commit = read.mount_by_path(Language::Go, "missing.go").unwrap();
        assert!(after_context_commit.is_none());
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 3);
        selection
            .with_context_publication_transaction(|_| {
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        assert!(
            selection.selection_schema_loan.get().is_none(),
            "rolled-back context publication must discard selection_schema_loan"
        );

        // Roll back the savepoint and create a DIFFERENT TEMP table so
        // temp.schema_version lands on the exact same counter value.
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "ROLLBACK TO probe_stable; CREATE TEMP TABLE probe_table_b(y TEXT)",
            )
            .unwrap();
        assert_eq!(
            temp_schema_version(selection.connection()),
            version_before,
            "the counter alone cannot distinguish the two TEMP schemas"
        );
        let epoch_after = selection
            .selection_stable_read_epoch()
            .unwrap()
            .expect("selection-stable epoch must be active after replacement");
        assert_ne!(
            epoch_after, epoch_before,
            "selection_stable_read_epoch must move when TEMP schema content changes at equal temp.schema_version"
        );
        assert_ne!(
            epoch_after.3, epoch_before.3,
            "content-compared full_temp_digest must itself move at equal temp.schema_version"
        );
        assert_ne!(
            epoch_after.4, epoch_before.4,
            "content-compared SchemaLease must itself move at equal temp.schema_version"
        );
        let third = read.mount_by_path(Language::Go, "missing.go").unwrap();
        assert!(third.is_none());
        assert_eq!(
            services.captures.load(SeqCst),
            2,
            "memo must miss and re-execute SQL rather than replaying across a TEMP schema content change"
        );
        assert_eq!(services.replays.load(SeqCst), 3);
        selection
            .with_schema_mutation(
                |connection| Ok(connection.execute_batch("RELEASE probe_stable")?),
            )
            .unwrap();
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selection_stable_memo_does_not_replay_across_fenced_savepoint_dml_rollback() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.begin_operation_reads();
        let services = CountingSelectionServices::default();
        let warm_cache =
            std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let warm_read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            warm_cache,
        );
        let fresh_read = || {
            super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            )
        };
        assert!(
            warm_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_some()
        );
        selection
            .with_schema_mutation(drop_selected_mount_guards_for_test)
            .unwrap();
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch("SAVEPOINT outer_probe; SAVEPOINT inner_probe")?)
            })
            .unwrap();
        selection
            .with_owned_temp_write(|connection| {
                connection.execute(
                    "DELETE FROM temp.selected_resolution_mounts
                     WHERE storage_language = 'go' AND persisted_relative_path = 'fixture.go'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            warm_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_none(),
            "deleted mount is absent before rollback"
        );
        let version_before = temp_schema_version(selection.connection());
        let changes_before = selection.connection().total_changes();
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch("ROLLBACK TO inner_probe; RELEASE inner_probe")?)
            })
            .unwrap();
        assert_eq!(temp_schema_version(selection.connection()), version_before);
        assert_eq!(selection.connection().total_changes(), changes_before);
        let warm_after_rollback = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
        let fresh_after_rollback = fresh_read()
            .mount_by_path(Language::Go, "fixture.go")
            .unwrap();
        assert!(fresh_after_rollback.is_some());
        assert_eq!(
            warm_after_rollback, fresh_after_rollback,
            "warm selection-stable memo must not replay stale None after fenced ROLLBACK TO"
        );

        // Repeat with a fenced batch that rolls back and then fails on a later statement.
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch("SAVEPOINT inner_probe_err")?)
            })
            .unwrap();
        selection
            .with_owned_temp_write(|connection| {
                connection.execute(
                    "DELETE FROM temp.selected_resolution_mounts
                     WHERE storage_language = 'go' AND persisted_relative_path = 'fixture.go'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            warm_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_none()
        );
        let err = selection.with_schema_mutation(|connection| {
            Ok(connection.execute_batch(
                "ROLLBACK TO inner_probe_err; SELECT * FROM nonexistent_table_for_probe",
            )?)
        });
        assert!(err.is_err());
        let warm_after_err = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
        let fresh_after_err = fresh_read()
            .mount_by_path(Language::Go, "fixture.go")
            .unwrap();
        assert!(fresh_after_err.is_some());
        assert_eq!(
            warm_after_err, fresh_after_err,
            "warm selection-stable memo must not replay stale None after failing fenced ROLLBACK TO"
        );
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch("RELEASE inner_probe_err; RELEASE outer_probe")?)
            })
            .unwrap();
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn selection_stable_memo_does_not_replay_across_generic_owned_temp_transaction_commit() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.begin_operation_reads();
        let services = CountingSelectionServices::default();
        let warm_cache =
            std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let warm_read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            warm_cache,
        );
        let fresh_read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
        );
        selection
            .with_schema_mutation(drop_selected_mount_guards_for_test)
            .unwrap();
        assert!(
            warm_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_some()
        );
        selection
            .with_owned_temp_transaction(|connection| {
                connection.execute(
                    "DELETE FROM temp.selected_resolution_mounts
                     WHERE storage_language = 'go' AND persisted_relative_path = 'fixture.go'",
                    [],
                )?;
                Ok(SelectedResolutionTempTransaction::Commit(()))
            })
            .unwrap();
        let warm_after = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
        let fresh_after = fresh_read
            .mount_by_path(Language::Go, "fixture.go")
            .unwrap();
        assert!(fresh_after.is_none());
        assert_eq!(
            warm_after, fresh_after,
            "generic with_owned_temp_transaction commit must invalidate selection-stable memos"
        );
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn selection_stable_memo_does_not_replay_when_scratch_trigger_mutates_selected_rows() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.begin_operation_reads();
        let services = CountingSelectionServices::default();
        let warm_cache =
            std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let warm_read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            warm_cache,
        );
        let fresh_read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
        );
        selection
            .with_schema_mutation(|connection| {
                drop_selected_mount_guards_for_test(connection)?;
                connection.execute_batch(
                    "CREATE TEMP TRIGGER probe_scope_mutates_mounts
                     AFTER INSERT ON selected_resolution_scope_mounts
                     BEGIN
                       DELETE FROM selected_resolution_mounts
                       WHERE mount_ordinal = NEW.mount_ordinal;
                     END;",
                )?;
                Ok(())
            })
            .unwrap();
        assert!(
            warm_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_some()
        );
        selection.reset_scope_mounts().unwrap();
        let warm_after = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
        let fresh_after = fresh_read
            .mount_by_path(Language::Go, "fixture.go")
            .unwrap();
        assert!(fresh_after.is_none());
        assert_eq!(
            warm_after, fresh_after,
            "scratch-table trigger side-effects must prevent stale selection-stable memo replay"
        );
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn selection_stable_memo_disables_caching_when_temp_view_shadows_main_table() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        assert!(
            selection.selection_stable_read_epoch().unwrap().is_some(),
            "normal selection must be eligible for selection-stable memoization"
        );
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch(
                    "CREATE TEMP VIEW source_rust_module_scopes AS
                     SELECT s.* FROM main.source_rust_module_scopes AS s
                     JOIN temp.selected_resolution_mounts AS m ON m.blob_id = s.blob_id
                     JOIN temp.selected_resolution_scope_mounts AS sc
                       ON sc.mount_ordinal = m.mount_ordinal",
                )?)
            })
            .unwrap();
        assert!(
            selection.selection_stable_read_epoch().unwrap().is_none(),
            "TEMP view shadowing a main table must disable selection-stable memo caching"
        );
        selection
            .with_schema_mutation(|connection| {
                Ok(connection.execute_batch("DROP VIEW temp.source_rust_module_scopes")?)
            })
            .unwrap();
        assert!(
            selection.selection_stable_read_epoch().unwrap().is_some(),
            "dropping the TEMP shadow restores selection-stable memo eligibility"
        );
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn bind_reader_snapshot_populates_exact_content_compared_schema_loans_and_respects_nested_guards()
     {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "SAVEPOINT bind_probe; CREATE TEMP VIEW bind_probe_view AS SELECT 1 AS x",
            )
            .unwrap();
        let expected_capture = super::super::schema_lease::SchemaLease::capture_with_full_temp(
            selection.connection(),
            selection.conn.cache_budget,
        )
        .unwrap();
        let bound = selection.derivation_reader_binding().unwrap();
        assert_eq!(bound.schema_lease(), Some(&expected_capture.lease));
        assert_eq!(
            selection.schema_loan.get().map(|loan| loan.lease),
            Some(expected_capture.lease)
        );
        assert_eq!(
            selection
                .selection_schema_loan
                .get()
                .map(|loan| loan.capture),
            Some(expected_capture)
        );
        // First continuity check after binding borrows the populated schema_loan
        // with zero additional full schema scans.
        let _ = super::super::schema_lease::take_schema_scans_for_test();
        assert!(selection.derivation_read_still_bound(&bound));
        assert_eq!(
            super::super::schema_lease::take_schema_scans_for_test(),
            0,
            "first continuity check after bind_reader_snapshot must take zero scans"
        );
        // Replacing a non-fixed TEMP view at equal raw temp.schema_version
        // through a fence must end binding continuity.
        let version_before = temp_schema_version(selection.connection());
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "ROLLBACK TO bind_probe; CREATE TEMP VIEW bind_probe_view AS SELECT 2 AS x",
            )
            .unwrap();
        assert_eq!(temp_schema_version(selection.connection()), version_before);
        assert!(!selection.derivation_read_still_bound(&bound));

        // Under two nested schema-mutation guards, neither loan is granted
        // until both drop.
        let rebound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&rebound));
        selection
            .with_schema_mutation(|_| {
                assert!(selection.schema_loan.get().is_none());
                assert!(selection.selection_schema_loan.get().is_none());
                selection.with_schema_mutation(|_| {
                    assert!(selection.derivation_read_still_bound(&rebound));
                    assert!(selection.selection_stable_read_epoch().unwrap().is_none());
                    assert!(selection.schema_loan.get().is_none());
                    assert!(selection.selection_schema_loan.get().is_none());
                    Ok(())
                })?;
                // Outer guard still active: still no loan granted.
                assert!(selection.derivation_read_still_bound(&rebound));
                assert!(selection.selection_stable_read_epoch().unwrap().is_none());
                assert!(selection.schema_loan.get().is_none());
                assert!(selection.selection_schema_loan.get().is_none());
                Ok(())
            })
            .unwrap();
        // After both guards drop, checks succeed and re-populate loans.
        assert!(selection.derivation_read_still_bound(&rebound));
        assert!(selection.schema_loan.get().is_some());
        assert!(selection.selection_stable_read_epoch().unwrap().is_some());
        assert!(selection.selection_schema_loan.get().is_some());
        selection
            .with_schema_mutation(|connection| Ok(connection.execute_batch("RELEASE bind_probe")?))
            .unwrap();
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn capture_project_overlay_oids_advances_selection_stable_read_epoch_and_retires_memo() {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let services = CountingSelectionServices::default();
        let cache = std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            cache,
        );
        let epoch_before = selection
            .selection_stable_read_epoch()
            .unwrap()
            .expect("selection-stable epoch active before overlay capture");
        let first = read.mount_by_path(Language::Go, "fixture.go").unwrap();
        assert!(first.is_some());
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 0);

        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        selection.capture_project_overlay_oids(&project).unwrap();
        let epoch_after = selection
            .selection_stable_read_epoch()
            .unwrap()
            .expect("selection-stable epoch active after overlay capture");
        assert_ne!(
            epoch_after, epoch_before,
            "capture_project_overlay_oids must advance selection_stable_read_epoch when clearing derivation_binding"
        );
        let second = read.mount_by_path(Language::Go, "fixture.go").unwrap();
        assert!(second.is_some());
        assert_eq!(
            services.captures.load(SeqCst),
            2,
            "warm selection-stable memo must miss rather than replay a receipt captured before capture_project_overlay_oids"
        );
        assert_eq!(services.replays.load(SeqCst), 0);
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn derivation_receipts_memo_misses_after_mid_request_main_publication_commit() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let (store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_persistent(&db_path).unwrap());
        store.conn.execute(|conn| {
            let tx = conn.transaction().unwrap();
            {
                let _scope = super::super::sealed_families::Scope::new(
                    &tx,
                    super::super::sealed_families::Owner::UnitSummary,
                );
                tx.execute(
                    "INSERT INTO resolution_unit_summaries(
                        summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
                        derivation_identity, complete, output_digest, publication_state
                    ) VALUES (1, 'rust', 'rust_crate', zeroblob(32), zeroblob(32), 'ep1',
                              zeroblob(32), 1, zeroblob(32), 'complete')",
                    [],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO resolution_unit_summary_dependencies(
                        summary_id, dependency_ordinal, dependency_unit_key,
                        consumed_interface_digest, boundary
                    ) VALUES (1, 0, zeroblob(32), zeroblob(32), 'external')",
                    [],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO resolution_unit_summary_dependency_names(
                        summary_id, role, name, dependency_ordinal
                    ) VALUES (1, 'normal', 'dep_a', 0)",
                    [],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        });
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("store must open selected inventory");
        };
        let services = CountingSelectionServices::default();
        let cache = std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            cache,
        );
        let dep_a = super::super::selected_read::queries::rust::RustSummaryDependencyKey {
            summary_id: 1,
            owner_unit_key: [0u8; 32],
            name: "dep_a".into(),
        };
        let dep_b = super::super::selected_read::queries::rust::RustSummaryDependencyKey {
            summary_id: 1,
            owner_unit_key: [0u8; 32],
            name: "dep_b".into(),
        };

        let epoch_before = selection.selection_stable_read_epoch().unwrap();
        let ans_a1 = read
            .selection::<super::super::selected_read::queries::rust::RustSummaryDependencyBoundary>(
                &dep_a,
            )
            .unwrap();
        assert_eq!(ans_a1.as_deref(), Some("external"));
        assert_eq!(services.derivation_demands.load(SeqCst), 1);
        // A different dependency name on the same owner_unit_key misses the
        // query memo but hits derivation_receipts without re-demanding.
        let ans_b1 = read
            .selection::<super::super::selected_read::queries::rust::RustSummaryDependencyBoundary>(
                &dep_b,
            )
            .unwrap();
        assert_eq!(ans_b1, None);
        assert_eq!(services.derivation_demands.load(SeqCst), 1);

        // Mid-request withdrawal/republish committed on a separate writer
        // connection advances main.data_version.
        store.conn.execute(|conn| {
            let tx = conn.transaction().unwrap();
            {
                let _scope = super::super::sealed_families::Scope::new(
                    &tx,
                    super::super::sealed_families::Owner::UnitSummary,
                );
                tx.execute(
                    "UPDATE resolution_unit_summary_dependencies
                     SET boundary = 'workspace'
                     WHERE summary_id = 1 AND dependency_ordinal = 0",
                    [],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        });

        let epoch_after = selection.selection_stable_read_epoch().unwrap();
        assert_ne!(
            epoch_after, epoch_before,
            "mid-request main publication commit must move selection_stable_read_epoch"
        );
        let ans_a2 = read
            .selection::<super::super::selected_read::queries::rust::RustSummaryDependencyBoundary>(
                &dep_a,
            )
            .unwrap();
        assert_eq!(
            ans_a2.as_deref(),
            Some("workspace"),
            "updated publication must be observed after mid-request main commit"
        );
        assert_eq!(
            services.derivation_demands.load(SeqCst),
            2,
            "derivation_receipts memo must miss after mid-request main publication commit"
        );
    }

    #[test]
    fn a_transaction_boundary_ends_a_loan() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let bound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&bound));
        selection.pause_stage_read().unwrap();
        assert!(!selection.derivation_read_still_bound(&bound));
        selection.resume_stage_read().unwrap();
        assert!(!selection.derivation_read_still_bound(&bound));
        let rebound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&rebound));
        selection.reset_scope_mounts().unwrap();
        assert!(!selection.derivation_read_still_bound(&rebound));
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "#12820: test harness")]
    fn orthogonal_mutation_primitives_track_each_event_independently() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);

        let p0 = selection.mutation_primitives();
        assert_eq!(p0.stage_pause_epoch, 0);
        assert_eq!(p0.temp_ddl_epoch, 0);
        assert_eq!(p0.temp_ddl_depth, 0);
        assert_eq!(p0.non_ddl_boundary_depth, 0);
        assert_eq!(p0.temp_rollback_epoch, 0);
        assert_eq!(p0.temp_tx_commits, 0);
        assert_eq!(p0.macro_frontier_tx_commits, 0);
        assert_eq!(p0.derive_helper_tx_commits, 0);
        assert_eq!(p0.context_publication_tx_commits, 0);
        assert_eq!(p0.stage_content_epoch, 0);
        assert_eq!(p0.stage_macro_frontier_commits, 0);
        assert_eq!(p0.stage_derive_helper_commits, 0);
        assert_eq!(p0.stage_retraction_epoch, 0);
        assert_eq!(p0.overlay_input_epoch, 0);

        // 1. Stage pause/resume outside a stage read is a no-op; inside advances stage_pause_epoch only.
        selection.pause_stage_read().unwrap();
        selection.resume_stage_read().unwrap();
        assert_eq!(selection.mutation_primitives().stage_pause_epoch, 0);
        selection.begin_stage_read().unwrap();
        selection.pause_stage_read().unwrap();
        let p_pause = selection.mutation_primitives();
        assert_eq!(p_pause.stage_pause_epoch, 1);
        assert_eq!(p_pause.temp_ddl_epoch, 0);
        assert_eq!(p_pause.temp_rollback_epoch, 0);
        selection.resume_stage_read().unwrap();
        assert_eq!(selection.mutation_primitives().stage_pause_epoch, 2);

        // 2. Capture overlay inputs advances overlay_input_epoch without bumping temp_ddl_epoch.
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        selection.capture_project_overlay_oids(&project).unwrap();
        let p_overlay = selection.mutation_primitives();
        assert_eq!(p_overlay.overlay_input_epoch, 1);
        assert_eq!(p_overlay.temp_ddl_epoch, 0);

        // 3. Direct owned scope and gap-candidate writes leave temp_ddl_epoch untouched.
        selection.reset_scope_mounts().unwrap();
        selection
            .with_owned_gap_candidate_write(|_| Ok(()))
            .unwrap();
        let p_direct = selection.mutation_primitives();
        assert_eq!(p_direct.stage_direct_write_epoch, 2);
        assert_eq!(p_direct.stage_scope_writes, 1);
        assert_eq!(p_direct.stage_gap_candidate_writes, 1);
        assert_eq!(p_direct.temp_ddl_epoch, 0);

        // 4. Context publication credits temp_tx_commits and context_publication_tx_commits only.
        selection
            .with_context_publication_transaction(|_| {
                Ok(SelectedResolutionTempTransaction::Commit(()))
            })
            .unwrap();
        let p_ctx = selection.mutation_primitives();
        assert_eq!(p_ctx.temp_tx_commits, 1);
        assert_eq!(p_ctx.context_publication_tx_commits, 1);
        assert_eq!(p_ctx.macro_frontier_tx_commits, 0);
        assert_eq!(p_ctx.derive_helper_tx_commits, 0);
        assert_eq!(p_ctx.temp_ddl_epoch, 0);
        assert_eq!(p_ctx.temp_rollback_epoch, 0);

        // 5. Savepoint rollback advances temp_rollback_epoch strictly in SavepointRollback::drop.
        selection
            .with_context_publication_transaction(|_| {
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        let p_rb = selection.mutation_primitives();
        assert_eq!(p_rb.temp_rollback_epoch, 1);
        assert_eq!(p_rb.temp_tx_commits, 1);
        assert_eq!(p_rb.temp_ddl_epoch, 0);

        // 6. Lazy fixed optional schema creation advances both temp_ddl_epoch and
        // fixed_optional_ddl_epochs equally, both standalone (+2) and inside a
        // cleanly committed macro-frontier savepoint (+3, incl. commit-time
        // DDL epoch); arbitrary with_schema_mutation advances temp_ddl_epoch only.
        selection
            .ensure_generic_formals_schema(selection.connection())
            .unwrap();
        let p_fixed = selection.mutation_primitives();
        assert_eq!(p_fixed.temp_ddl_epoch, 2);
        assert_eq!(p_fixed.fixed_optional_ddl_epochs, 2);
        {
            let mut macro_cap = selection.begin_macro_frontier_staging();
            selection
                .with_macro_frontier_temp_transaction(&macro_cap, |conn| {
                    selection.ensure_generic_formal_defaults_schema(conn)?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            macro_cap.commit_clean();
        }
        let p_fixed_tx = selection.mutation_primitives();
        assert_eq!(p_fixed_tx.temp_ddl_epoch, 5);
        assert_eq!(p_fixed_tx.fixed_optional_ddl_epochs, 5);
        selection
            .with_schema_mutation(|_| {
                assert_eq!(selection.mutation_primitives().temp_ddl_depth, 1);
                Ok(())
            })
            .unwrap();
        let p_ddl = selection.mutation_primitives();
        assert_eq!(p_ddl.temp_ddl_epoch, 7);
        assert_eq!(p_ddl.fixed_optional_ddl_epochs, 5);
        assert_eq!(p_ddl.temp_ddl_depth, 0);

        // 7. Stage clear advances stage_retraction_epoch and generic temp_tx_commits.
        super::super::resolution_stage::SelectedResolutionStage::new(&selection)
            .clear_facts()
            .unwrap();
        let p_clear = selection.mutation_primitives();
        assert_eq!(p_clear.stage_retraction_epoch, 1);
        assert_eq!(p_clear.temp_tx_commits, 3);
        assert_eq!(p_clear.macro_frontier_tx_commits, 1);
        assert_eq!(p_clear.derive_helper_tx_commits, 0);
        assert_eq!(p_clear.context_publication_tx_commits, 1);

        selection.end_stage_read().unwrap();
    }

    #[test]
    fn capability_tokens_do_not_mask_unrelated_writes_or_cross_nesting_and_fail_closed_on_abort_or_unwind()
     {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);

        // Open a DeriveHelperClosureCap; while it is live, execute:
        //  - an unrelated with_owned_temp_transaction (generic)
        //  - an unrelated note_stage_content_commit (generic)
        //  - a cross-nested MacroFrontierStagingCap transaction & commit
        //  - an authorized DeriveHelper transaction & commit
        let mut derive_cap = selection.begin_derive_helper_closure();
        selection
            .with_owned_temp_transaction(|_| Ok(SelectedResolutionTempTransaction::Commit(())))
            .unwrap();
        selection.note_stage_content_commit();
        {
            let mut macro_cap = selection.begin_macro_frontier_staging();
            selection
                .with_macro_frontier_temp_transaction(&macro_cap, |_| {
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            selection.note_restored_macro_stage(&macro_cap);
            macro_cap.commit_clean();
        }
        selection
            .with_derive_helper_temp_transaction(&derive_cap, |_| {
                Ok(SelectedResolutionTempTransaction::Commit(()))
            })
            .unwrap();
        selection.note_stage_content_commit_for_derive_helper(&derive_cap);
        derive_cap.commit_clean();
        drop(derive_cap);

        let p = selection.mutation_primitives();
        // Total = 3 commits: 1 generic + 1 macro frontier + 1 derive helper.
        assert_eq!(p.temp_tx_commits, 3);
        assert_eq!(p.macro_frontier_tx_commits, 1);
        assert_eq!(p.derive_helper_tx_commits, 1);
        assert_eq!(p.context_publication_tx_commits, 0);
        // Unrelated generic tx was NOT masked by the live DeriveHelperClosureCap.
        assert_ne!(
            p.temp_tx_commits,
            p.macro_frontier_tx_commits + p.derive_helper_tx_commits
        );
        // Total stage commits = 3: 1 generic + 1 macro frontier + 1 derive helper.
        assert_eq!(p.stage_content_epoch, 3);
        assert_eq!(p.stage_macro_frontier_commits, 1);
        assert_eq!(p.stage_derive_helper_commits, 1);
        assert_ne!(
            p.stage_content_epoch,
            p.stage_macro_frontier_commits + p.stage_derive_helper_commits
        );
        // Clean commits did not advance stage_retraction_epoch.
        assert_eq!(p.stage_retraction_epoch, 0);

        // Uncommitted drop of either capability token advances stage_retraction_epoch.
        {
            let _uncommitted_macro = selection.begin_macro_frontier_staging();
        }
        assert_eq!(selection.mutation_primitives().stage_retraction_epoch, 1);
        {
            let _uncommitted_derive = selection.begin_derive_helper_closure();
        }
        assert_eq!(selection.mutation_primitives().stage_retraction_epoch, 2);

        // Panic unwind even after commit_clean() still advances stage_retraction_epoch.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut cap = selection.begin_derive_helper_closure();
            cap.commit_clean();
            panic!("forced unwind after commit_clean");
        }));
        assert!(unwound.is_err());
        assert_eq!(selection.mutation_primitives().stage_retraction_epoch, 3);
    }

    #[test]
    #[hardwon("#15500: selection-stable memo reused cached rows inside open capability savepoints")]
    fn selection_stable_memo_refuses_hit_inside_open_capability_savepoints() {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let services = CountingSelectionServices::default();
        let cache = std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            cache,
        );

        // Warm the selection-stable memo before opening any capability savepoint.
        assert!(
            read.mount_by_path(Language::Go, "missing.go")
                .unwrap()
                .is_none()
        );
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 0);
        assert!(
            read.mount_by_path(Language::Go, "missing.go")
                .unwrap()
                .is_none()
        );
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 1);

        // Counterexample 1a: inside an open macro-frontier or derive-helper
        // savepoint, selection_stable_read_epoch() must return Ok(None) and
        // SelectedReadCache must refuse any cached hit (matching master's
        // with_owned_temp_transaction fence).
        {
            let mut macro_cap = selection.begin_macro_frontier_staging();
            selection
                .with_macro_frontier_temp_transaction(&macro_cap, |_| {
                    assert!(
                        selection.selection_stable_read_epoch().unwrap().is_none(),
                        "selection_stable_read_epoch must refuse reuse inside an open macro-frontier savepoint"
                    );
                    assert!(read.mount_by_path(Language::Go, "missing.go").unwrap().is_none());
                    assert_eq!(
                        services.replays.load(SeqCst),
                        1,
                        "SelectedReadCache must not replay a cached hit inside an open macro-frontier savepoint"
                    );
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            macro_cap.commit_clean();
        }
        {
            let mut derive_cap = selection.begin_derive_helper_closure();
            selection
                .with_derive_helper_temp_transaction(&derive_cap, |_| {
                    assert!(
                        selection.selection_stable_read_epoch().unwrap().is_none(),
                        "selection_stable_read_epoch must refuse reuse inside an open derive-helper savepoint"
                    );
                    assert!(read.mount_by_path(Language::Go, "missing.go").unwrap().is_none());
                    assert_eq!(
                        services.replays.load(SeqCst),
                        1,
                        "SelectedReadCache must not replay a cached hit inside an open derive-helper savepoint"
                    );
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            derive_cap.commit_clean();
        }
    }

    #[test]
    #[hardwon(
        "#15500: selection_schema_loan populated inside open capability savepoint masked scratch trigger after ROLLBACK TO"
    )]
    fn selection_schema_loan_not_poisoned_by_rollback_and_scratch_trigger_inside_capability_savepoint()
     {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let services = CountingSelectionServices::default();
        let cache = std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default());
        let read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            cache,
        );

        // Counterexample 1b: inside an open macro-frontier savepoint, a nested
        // SAVEPOINT bumps temp.schema_version to V+1, a probe tries to capture
        // selection_schema_loan at V+1 while clean, then ROLLBACK TO reverts
        // temp.schema_version to V and CREATE TEMP TRIGGER brings it back to
        // V+1 (equal to the would-be loan!). After commit, the live scratch
        // trigger MUST be observed rather than masked by a poisoned loan.
        selection.selection_schema_loan.set(None);
        let loan_in_savepoint = {
            let mut macro_cap = selection.begin_macro_frontier_staging();
            let populated = selection
                .with_macro_frontier_temp_transaction(&macro_cap, |conn| {
                    conn.execute_batch(
                        "SAVEPOINT sp_poison; CREATE TEMP TABLE _sp_bump(x INTEGER);",
                    )?;
                    let bumped_version = temp_schema_version(conn);
                    let _ = selection.selection_stable_read_epoch()?;
                    let populated = selection.selection_schema_loan.get().is_some();
                    conn.execute_batch(
                        "ROLLBACK TO sp_poison; RELEASE sp_poison; \
                         CREATE TEMP TRIGGER _sp_scratch_trigger \
                         AFTER INSERT ON temp.selected_resolution_contexts \
                         BEGIN SELECT 1; END;",
                    )?;
                    assert_eq!(
                        temp_schema_version(conn),
                        bumped_version,
                        "rollback + trigger must land on the exact same temp.schema_version"
                    );
                    Ok(SelectedResolutionTempTransaction::Commit(populated))
                })
                .unwrap();
            macro_cap.commit_clean();
            populated
        };
        assert!(
            selection.selection_stable_read_epoch().unwrap().is_none(),
            "live scratch trigger created after nested ROLLBACK TO must disable selection-stable memo reuse"
        );
        assert!(
            read.mount_by_path(Language::Go, "missing.go")
                .unwrap()
                .is_none()
        );
        assert!(
            read.mount_by_path(Language::Go, "missing.go")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            services.replays.load(SeqCst),
            0,
            "SelectedReadCache must not replay stale rows when a scratch trigger exists"
        );
        assert!(
            !loan_in_savepoint,
            "selection_schema_loan must never be populated inside an open capability savepoint"
        );
    }

    #[test]
    #[hardwon(
        "#15500: bind_reader_snapshot stamped pre-prove schema loans onto post-prove binding and staged-read epochs"
    )]
    fn bind_reader_snapshot_refuses_schema_loans_when_prove_advances_binding_or_stage_epoch() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.schema_loan.set(None);
        selection.selection_schema_loan.set(None);

        // Counterexample 2: `prove()` advances binding_transaction_epoch and
        // staged_read_epoch via with_owned_gap_candidate_write (without
        // touching temp_ddl_epoch, temp_rollback_epoch, temp_tx_commits, or
        // stage_pause_epoch) and installs a scratch trigger mid-prove.
        // bind_reader_snapshot must NOT store either schema_loan or
        // selection_schema_loan with the pre-prove schema/capture stamped onto
        // the post-prove epochs.
        let binding = selection
            .bind_reader_snapshot(|_, _| {
                selection.with_owned_gap_candidate_write(|conn| {
                    conn.execute_batch(
                        "CREATE TEMP TRIGGER _prove_scratch_trigger \
                         AFTER INSERT ON temp.selected_resolution_contexts \
                         BEGIN SELECT 1; END;",
                    )?;
                    Ok(())
                })?;
                Ok(Some(
                    super::super::reader_binding::ReaderBindingAuthority::Full {
                        main_only: false,
                        configuration_only: false,
                        published_rust_summary: false,
                    },
                ))
            })
            .unwrap();

        assert!(
            selection.schema_loan.get().is_none(),
            "bind_reader_snapshot must not cache schema_loan when prove() advanced binding_transaction_epoch or staged_read_epoch"
        );
        assert!(
            selection.selection_schema_loan.get().is_none(),
            "bind_reader_snapshot must not cache selection_schema_loan when prove() advanced binding_transaction_epoch or staged_read_epoch"
        );
        assert!(
            !selection.schema_still_bound(&binding),
            "post-prove scratch trigger must fail schema_still_bound instead of hitting a stale pre-prove loan"
        );
        assert!(
            selection.selection_stable_read_epoch().unwrap().is_none(),
            "post-prove scratch trigger must disable selection_stable_read_epoch instead of hitting a stale pre-prove capture"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_lazily_created_fixed_temp_table_keeps_the_binding_current() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let connection = selection.connection();
        let exists = |name: &str| -> bool {
            connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name=?1)",
                    [name],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert!(!exists("selected_resolution_stage_generic_formals"));
        let bound = selection.derivation_reader_binding().unwrap();
        assert!(selection.derivation_read_still_bound(&bound));
        selection
            .initialize_owned_temp_schema(
                connection,
                crate::analyzer::store::resolution_stage::generic_formals_schema_sql(),
            )
            .unwrap();
        assert!(exists("selected_resolution_stage_generic_formals"));
        assert!(selection.derivation_read_still_bound(&bound));
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9755: a rolled-back TEMP write kept a vanished fixed table ready and its schema change accounted, offsetting the read stamp"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_rolled_back_temp_write_forgets_fixed_table_readiness() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let connection = selection.connection();
        let exists = || -> bool {
            connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name=?1)",
                    ["selected_resolution_stage_generic_formals"],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert!(!exists());
        assert!(selection.retained().is_current(connection).unwrap());
        selection
            .with_owned_temp_transaction(|connection| {
                selection.ensure_generic_formals_schema(connection)?;
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        assert!(!exists(), "the rollback dropped the table");
        // A deliberate rollback leaves the selection exactly as it was.
        assert!(selection.retained().is_current(connection).unwrap());
        // A write that unwinds is rolled back by the savepoint's drop and
        // forgets readiness the same way.
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            selection.with_owned_temp_transaction(
                |connection| -> Result<SelectedResolutionTempTransaction<()>> {
                    selection.ensure_generic_formals_schema(connection)?;
                    panic!("write unwinds");
                },
            )
        }));
        assert!(unwound.is_err());
        assert!(!exists(), "the unwind rolled the table back");
        // An unwind may have lost more than the savepoint: no retention.
        assert!(!selection.retained().is_current(connection).unwrap());
        selection.ensure_generic_formals_schema(connection).unwrap();
        assert!(exists(), "the next ensure probes again and recreates it");
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9755: a rolled-back stage transaction left its fixed batch in the schema accounting, so matching unowned DDL could make the stamp current"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_lost_stage_transaction_is_never_current() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let connection = selection.connection();
        // A deliberate pause commits the stage: a binding taken while paused
        // observes autocommit without marking the selection rolled back.
        selection.pause_stage_read().unwrap();
        let _ = selection.reader_binding().unwrap();
        selection.resume_stage_read().unwrap();
        assert!(selection.retained().is_current(connection).unwrap());
        let accounted = selection.retained().committed_schema_changes.get();
        selection.ensure_generic_formals_schema(connection).unwrap();
        let batch = selection.retained().committed_schema_changes.get() - accounted;
        assert!(batch > 0);
        assert!(selection.retained().is_current(connection).unwrap());
        // SQLite rolls the whole stage transaction back, as an interrupted
        // TEMP write does: the accounted batch is gone with every other
        // TEMP write of the stage.
        connection.execute_batch("ROLLBACK").unwrap();
        selection.observe_lost_read_snapshot();
        assert!(!selection.retained().is_current(connection).unwrap());
        // Unowned TEMP DDL exactly as large as the dropped batch, which
        // would cancel an offset in the stamp, does not make it current.
        for ordinal in 0..batch {
            connection
                .execute_batch(&format!("CREATE TEMP TABLE unowned_{ordinal}(value)"))
                .unwrap();
        }
        assert!(!selection.retained().is_current(connection).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10199: a rolled-back accounted fixed batch plus unlisted DDL at the same version kept a binding current"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_rolled_back_fixed_batch_then_unlisted_ddl_ends_binding_currency() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        let connection = selection.connection();
        let temp_version = || -> i64 {
            connection
                .pragma_query_value(Some("temp"), "schema_version", |row| row.get(0))
                .unwrap()
        };
        let bound = selection.derivation_reader_binding().unwrap();
        let leased_version = temp_version();
        selection
            .with_schema_mutation(|c| Ok(c.execute_batch("SAVEPOINT fixed_batch")?))
            .unwrap();
        selection
            .initialize_owned_temp_schema(
                connection,
                crate::analyzer::store::resolution_stage::generic_formals_schema_sql(),
            )
            .unwrap();
        let post_batch = temp_version();
        assert!(post_batch > leased_version);
        selection
            .with_schema_mutation(|c| {
                Ok(c.execute_batch("ROLLBACK TO fixed_batch; RELEASE fixed_batch")?)
            })
            .unwrap();
        assert_eq!(temp_version(), leased_version);
        assert!(selection.derivation_read_still_bound(&bound));
        let mut ordinal = 0;
        while temp_version() < post_batch {
            selection
                .with_schema_mutation(|c| {
                    Ok(c.execute_batch(&format!("CREATE TEMP TABLE unlisted_{ordinal}(value)"))?)
                })
                .unwrap();
            ordinal += 1;
        }
        assert_eq!(temp_version(), post_batch);
        assert!(!selection.derivation_read_still_bound(&bound));
        selection.end_stage_read().unwrap();
    }

    #[cfg(test)]
    fn with_open_stage(
        f: impl FnOnce(
            &SelectedResolutionMountInventory<'_>,
            &super::super::reader_binding::ReaderBinding,
        ),
    ) {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("fixture must have a selected inventory")
        };
        selection.begin_stage_read().unwrap();
        let main = selection.reader_binding().unwrap();
        assert!(main.proves_main_selection());
        // The builder's own scope and stage writes keep the witness snapshot.
        selection.note_scope_narrowed(&[[1; 32]]);
        selection.note_stage_content_commit();
        f(&selection, &main);
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn fresh_inventories_replay_context_sequence_without_reusing_tokens() {
        let mut sequences = Vec::new();
        for _ in 0..2 {
            let mut tokens = Vec::new();
            with_open_stage(|selection, _| {
                assert_eq!(selection.context_token_counter.get(), 0);
                tokens.push(selection.mint_context_token().0);
                tokens.push(selection.mint_context_token().0);
                selection.note_scope_narrowed(&[[3; 32]]);
                tokens.push(selection.mint_context_token().0);
                assert_eq!(selection.context_token_counter.get(), 3);
            });
            sequences.push(tokens);
        }
        assert_eq!(
            sequences[0]
                .iter()
                .map(|token| token & 0xffff_ffff)
                .collect::<Vec<_>>(),
            sequences[1]
                .iter()
                .map(|token| token & 0xffff_ffff)
                .collect::<Vec<_>>()
        );
        assert_ne!(sequences[0], sequences[1]);
    }

    /// Readers of a fixed-schema optional family answer alike when it is absent
    /// or present and empty. Every reader of these two families ensures the schema before
    /// it selects (resolution_stage/typed.rs), so the readers below answer an
    /// owner the same either way.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn generic_formal_readers_answer_alike_whether_the_family_was_absent_or_empty() {
        use crate::analyzer::resolution::{SemanticId, TypedFactPageVisitor, TypedFactRequest};
        let table_exists = |selection: &SelectedResolutionMountInventory<'_>, name: &str| -> bool {
            selection
                .connection()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='table' AND name=?1)",
                    [name],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let read = |selection: &SelectedResolutionMountInventory<'_>| {
            let owner = [SemanticId::for_test("generic-formal-owner")];
            let cancellation = CancellationToken::new();
            let mut formals = 0usize;
            let mut sink = |page: &[_]| {
                formals += page.len();
                Ok(true)
            };
            let formal_outcome =
                super::super::resolution_stage::typed::visit_generic_formal_pages_for_owners(
                    selection,
                    TypedFactRequest::new(&owner),
                    &cancellation,
                    &mut TypedFactPageVisitor::new(&mut sink),
                )
                .unwrap();
            let mut defaults = 0usize;
            let mut sink = |page: &[_]| {
                defaults += page.len();
                Ok(true)
            };
            let default_outcome =
                super::super::resolution_stage::typed::visit_generic_formal_default_pages_for_owners(
                    selection,
                    TypedFactRequest::new(&owner),
                    &cancellation,
                    &mut TypedFactPageVisitor::new(&mut sink),
                )
                .unwrap();
            format!("{formal_outcome:?} {formals} {default_outcome:?} {defaults}")
        };
        let families = [
            "selected_resolution_stage_generic_formals",
            "selected_resolution_stage_generic_formal_defaults",
        ];
        let mut absent = None;
        with_open_stage(|selection, _| {
            assert!(families.iter().all(|name| !table_exists(selection, name)));
            absent = Some(read(selection));
        });
        let mut empty = None;
        with_open_stage(|selection, _| {
            selection
                .ensure_generic_formals_schema(selection.connection())
                .unwrap();
            selection
                .ensure_generic_formal_defaults_schema(selection.connection())
                .unwrap();
            assert!(families.iter().all(|name| table_exists(selection, name)));
            empty = Some(read(selection));
        });
        assert_eq!(absent, empty);
    }

    #[test]
    #[hardwon("#12171: concurrent macro capsule commits exhausted mount acquisition retries")]
    fn inventory_acquisition_ignores_unrelated_main_publications() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let store = Arc::new(store);
        let calls = std::rc::Rc::new(Cell::new(0));
        let hook_store = Arc::clone(&store);
        let hook_calls = std::rc::Rc::clone(&calls);
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                AFTER_INVENTORY_STAGING.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _reset = ResetHook;
        AFTER_INVENTORY_STAGING.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                hook_calls.set(hook_calls.get() + 1);
                // A separate writer commits on every attempt, just as lazy
                // capsule publication does, without changing selected mounts.
                hook_store.advance_data_version_for_test();
            }));
        });
        let cancellation = CancellationToken::new();
        let outcome = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("go", Language::Go)],
                &[],
                &cancellation,
            )
            .unwrap();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = outcome else {
            panic!("unrelated Main commits must not make selected mounts stale");
        };
        assert_eq!(calls.get(), 1);
        assert!(matches!(
            selection.revalidate(&cancellation).unwrap(),
            SelectedResolutionRevalidationOutcome::Current
        ));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn operation_stamp_follows_stage_epochs_and_failed_temp_writes() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionMountInventoryOutcome::Ready(mut selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published fixture must open a selected inventory");
        };
        assert!(selection.operation_change_stamp.is_none());
        selection.begin_operation_reads();
        let initial = selection.operation_workspace_stamp().unwrap();
        assert_eq!(selection.operation_workspace_stamp().unwrap(), initial);
        assert!(
            selection
                .operation_change_stamp
                .as_ref()
                .unwrap()
                .get()
                .is_some()
        );

        // A writer publication becomes visible at the content-commit epoch.
        store.conn.execute(|conn| {
            conn.execute_batch("CREATE TABLE selected_stamp_publication_probe(value INTEGER)")
                .unwrap();
        });
        selection.note_stage_content_commit();
        let published = selection.operation_workspace_stamp().unwrap();
        assert_ne!(published.main_data_version, initial.main_data_version);
        assert_eq!(
            selection
                .operation_change_stamp
                .as_ref()
                .unwrap()
                .get()
                .unwrap()
                .stage,
            selection.staged_read_epoch()
        );

        // DDL can succeed before a later statement fails. The direct-write
        // epoch moves before the closure runs, so its old witness cannot hit.
        let failed: Result<()> = selection.with_owned_temp_write(|conn| {
            conn.execute_batch(
                "CREATE TEMP TABLE stamp_failure_probe(value); SELECT * FROM absent_stamp_table",
            )?;
            Ok(())
        });
        assert!(failed.is_err());
        let after_failure = selection.operation_workspace_stamp().unwrap();
        assert_ne!(
            after_failure.temp_schema_version,
            published.temp_schema_version
        );

        // Private schema initialization uses accounting rather than the
        // direct-write epoch, but the raw TEMP schema witness must refresh.
        let stage = selection.staged_read_epoch();
        selection
            .initialize_owned_temp_schema(
                selection.connection(),
                "CREATE TEMP TABLE stamp_owned_probe(value)",
            )
            .unwrap();
        assert_eq!(selection.staged_read_epoch(), stage);
        let after_schema = selection.operation_workspace_stamp().unwrap();
        assert_ne!(
            after_schema.temp_schema_version,
            after_failure.temp_schema_version
        );

        // Rolled-back private writes still count as attempted writes. The
        // pragma memo must not freeze this independent, in-memory witness.
        let before_rollback = selection.read_change_stamp().unwrap();
        selection
            .with_owned_temp_transaction(|conn| {
                conn.execute("INSERT INTO stamp_owned_probe VALUES(1)", [])?;
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        assert_eq!(
            selection.read_change_stamp().unwrap().unowned_changes,
            before_rollback.unowned_changes + 1
        );

        // Finishing an operation always checks external commits afresh.
        store.conn.execute(|conn| {
            conn.execute("INSERT INTO selected_stamp_publication_probe VALUES(1)", [])
                .unwrap();
        });
        assert!(matches!(
            selection.revalidate(&cancellation).unwrap(),
            SelectedResolutionRevalidationOutcome::Current
        ));
        assert!(
            selection
                .operation_change_stamp
                .as_ref()
                .unwrap()
                .get()
                .is_none()
        );
        assert_ne!(
            selection
                .operation_workspace_stamp()
                .unwrap()
                .main_data_version,
            after_schema.main_data_version
        );
    }

    /// A token that cancels itself as soon as its holder starts to wait for
    /// the writer, so the wait it observes is the one being tested.
    #[cfg(test)]
    fn cancelled_on_reader_pool_wait() -> CancellationToken {
        let token = CancellationToken::new();
        let canceller = token.clone();
        token.with_phase_sink(move |phase| {
            assert_eq!(phase, super::super::READER_POOL_WAIT_PHASE);
            canceller.cancel();
        })
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#11275: a cancelled request kept waiting for a pooled reader")]
    fn pooled_reader_wait_observes_cancellation() {
        // Descends from #6018's writer-only wait test; now exercises the pooled reader pool.
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 1;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        std::thread::scope(|scope| {
            let (held, wait_until_held) = std::sync::mpsc::channel();
            let (release, wait_for_release) = std::sync::mpsc::channel::<()>();
            let store = &store;
            let holder = scope.spawn(move || {
                let readers: Vec<_> = (0..store.active_readers.capacity)
                    .map(|_| store.active_read_conn().unwrap())
                    .collect();
                held.send(()).unwrap();
                wait_for_release.recv().unwrap();
                drop(readers);
            });
            wait_until_held.recv().unwrap();
            let cancellation = cancelled_on_reader_pool_wait();
            let outcome = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                    &cancellation,
                )
                .unwrap();
            // Release before asserting so a failed assertion cannot strand the holder.
            release.send(()).unwrap();
            holder.join().unwrap();
            assert!(matches!(
                outcome,
                SelectedResolutionMountInventoryOutcome::Cancelled
            ));
            assert!(cancellation.is_cancelled() && cancellation.phase().is_none());
        });
    }

    #[test]
    #[hardwon("#14842: Rust overlay admission ignored cancellation while waiting for a reader")]
    fn rust_overlay_admission_observes_reader_pool_cancellation() {
        use super::super::resolution_publication::{
            ResolutionContentInput, ResolutionContentPublicationOutcome,
        };

        let (mut store, workspace, snapshots) = qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Rust,
        );
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO source_fact_manifests(
                     blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
                     declaration_unit_count, node_count, role_count, occurrence_role_count,
                     logical_rows, payload_bytes, publication_state)
                 SELECT id,1,0,0,0,0,0,0,0,1,0,'building' FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_module_manifests
                 SELECT 0,id,1,0,0,0 FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_module_scopes
                 SELECT id,0,NULL,NULL,'',1,NULL FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_module_inventory
                 SELECT id,0,0,NULL,'' FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_item_manifests
                 SELECT id,2,4,0,1,1,1 FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_item_syntax
                 SELECT id,0,0 FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_item_contexts
                 SELECT id,0,0,NULL,NULL,0,0,0,0,NULL FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_impl_census_files
                 SELECT id,1,0,0,1 FROM blobs WHERE lang='rust';
                 UPDATE source_fact_manifests SET publication_state='complete';",
            )
            .unwrap();
        });
        store.readers.capacity = 1;
        store.active_readers.capacity = 1;
        let path = "fixture.rust";
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(
            Oid::from_str("0000000000000000000000000000000000000001").unwrap(),
            "rust",
        );
        let input = ResolutionContentInput::Parsed {
            key: key.clone(),
            semantic_language: Language::Rust,
        };
        let setup = CancellationToken::new();
        let ResolutionContentPublicationOutcome::Ready(receipt) = store
            .admit_cached_selected_content(&snapshots["rust"], path, &key, &input, &setup)
            .unwrap()
        else {
            panic!("Rust overlay fixture needs a published source witness");
        };
        let mount = SelectedResolutionContentMountRequest::new(
            receipt.witness().clone(),
            WorkspaceFileRow {
                rel_path: path.to_owned(),
                blob_oid: key.oid,
                decision: None,
            },
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .with_live_overlay_content_digest([1; 32]);
        let validated = validate_selection_input(
            &workspace,
            &snapshots,
            &[SelectedResolutionLanguage::new("rust", Language::Rust)],
            &[SelectedResolutionOverlayMask::replacement("rust", path)],
            &[mount],
            &setup,
        )
        .unwrap()
        .unwrap();
        let general_reader = store.checkout_read_conn().unwrap();
        let selected_reader = store.active_read_conn().unwrap();
        let cancellation = cancelled_on_reader_pool_wait();
        std::thread::scope(|scope| {
            let (finished, result) = std::sync::mpsc::channel();
            let store = &store;
            let worker_token = &cancellation;
            let worker = scope.spawn(move || {
                let outcome =
                    store.open_selected_operation_mount_inventory(validated, worker_token);
                finished
                    .send(outcome.map(|outcome| {
                        matches!(outcome, SelectedResolutionMountInventoryOutcome::Cancelled)
                    }))
                    .unwrap();
            });
            let outcome = result.recv_timeout(std::time::Duration::from_secs(5));
            // On a regression, unblock the checkout before the scoped join.
            drop((general_reader, selected_reader));
            worker.join().unwrap();
            assert!(
                outcome
                    .expect("overlay admission waited for a reader")
                    .unwrap()
            );
            assert!(cancellation.is_cancelled() && cancellation.phase().is_none());
        });
    }

    #[doc(hidden)]
    pub fn explain_plan(conn: &Connection, sql: &str, parameters: Vec<Value>) -> Vec<String> {
        crate::analyzer::store::planner_statistics::pinned_plans::plan_rows_for_sql(
            conn,
            sql,
            &parameters,
        )
        .unwrap()
    }

    #[doc(hidden)]
    pub fn required_plan_step(plan: &[String], label: &str, needles: &[&str]) -> usize {
        plan.iter()
            .position(|detail| needles.iter().all(|needle| detail.contains(needle)))
            .unwrap_or_else(|| panic!("{label} needs {needles:?}: {plan:#?}"))
    }

    #[doc(hidden)]
    pub fn assert_plan_order(plan: &[String], label: &str, steps: &[(&str, &[&str])]) {
        let mut previous = None;
        for (step_label, needles) in steps {
            let position = required_plan_step(plan, label, needles);
            if let Some((previous_label, previous_position)) = previous {
                assert!(
                    previous_position < position,
                    "{label} must drive {previous_label} before {step_label}: {plan:#?}"
                );
            }
            previous = Some((step_label, position));
        }
    }

    #[doc(hidden)]
    pub fn assert_plan_has_no_hazards(plan: &[String], label: &str, scan_aliases: &[&str]) {
        for hazard in ["AUTOMATIC", "MATERIALIZE", "CO-ROUTINE", "USE TEMP B-TREE"] {
            assert!(
                plan.iter().all(|detail| !detail.contains(hazard)),
                "{label} must not use {hazard}: {plan:#?}"
            );
        }
        for alias in scan_aliases {
            let scan = format!("SCAN {alias}");
            assert!(
                plan.iter().all(|detail| !detail.contains(&scan)),
                "{label} must seek {alias}, not scan it: {plan:#?}"
            );
        }
    }

    #[doc(hidden)]
    pub fn assert_workspace_snapshot_path_seek(plan: &[String], position: usize, label: &str) {
        let detail = &plan[position];
        assert!(
            detail.contains("idx_workspace_file_versions_snapshot_path")
                || detail.contains("idx_workspace_file_versions_snapshot_kind")
                || detail.contains("sqlite_autoindex_workspace_file_versions_1"),
            "{label} must use the snapshot-path index or its exact UNIQUE prefix: {plan:#?}"
        );
    }
}
