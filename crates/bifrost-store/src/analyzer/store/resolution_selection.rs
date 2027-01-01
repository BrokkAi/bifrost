//! Connection-local selection of complete persisted resolution interiors.
//!
//! This module owns only the exact mount inventory. Fact-family readers and
//! transient replacement lowering are later Milestone 5 tranches.

use brokk_bifrost_core::analyzer::carried_context::{
    SelectedAdmissionCounter, record_selected_admission_work,
};

#[cfg(test)]
use super::WorkspaceFileRow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use git2::Oid;
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, params, params_from_iter};

use brokk_bifrost_core::retention_budget::{Accounted, BudgetRegion, SharedAllocation};
use brokk_bifrost_rust::cargo_config::acquired::{
    RustCargoConfigRead, SharedRustCargoConfigReads, charged_rust_cargo_config_reads,
};

use brokk_bifrost_core::analyzer::canonical_hash::{
    CanonicalHasher, lower_hex_string, parse_lower_sha256,
};

use crate::CancellationToken;
use crate::analyzer::resolution::{
    BindingFragmentId, MountRebaser, SelectedContextPathToken, SelectedResolutionFragmentDigest,
    SelectedResolutionMountOrdinal, language_has_jvm_semantics, selected_resolution_fragment_id,
};

use crate::hash::{HashMap, HashSet};

type PythonModuleSites = super::selected_read_memo::RequestReadCache<
    i64,
    Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId>,
>;
type PythonReceiverRows = super::selected_read_memo::RequestReadCache<
    (i64, u32),
    std::rc::Rc<super::python_member_rows::PythonReceiverFacts>,
>;
type PythonMemberRoleRows = super::selected_read_memo::RequestReadCache<
    (i64, u32),
    Option<std::rc::Rc<super::python_member_rows::PythonMemberRoleInputs>>,
>;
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
    AnalyzerStore, ReaderGuard, Result, StoreError, WorkspaceId, WorkspaceSnapshotId,
    WorkspaceSnapshots, ensure_revisioned_workspace_views,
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

pub use brokk_bifrost_resolution::operation::selection::{
    SelectedResolutionContentMountRequest, SelectedResolutionLanguage,
};
trait ContentMountStoreExt {
    fn validate_publication(
        &self,
        conn: &Connection,
        owner: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Option<StagedSelection>>;
    fn overlay_authority_columns(&self) -> (i64, Option<&[u8; 32]>);
    fn matches_published_rust_source(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<bool>;
}
impl ContentMountStoreExt for SelectedResolutionContentMountRequest {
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
        let witness = self.publication();
        if witness.owner() != owner {
            return Ok(Some(StagedSelection::Stale(
                SelectedResolutionStale::WorkspaceRevision {
                    storage_language: self.storage_language().to_owned(),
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
                    storage_language: self.storage_language().to_owned(),
                    persisted_relative_path: self.file().rel_path.clone(),
                })
            } else if state.is_none() {
                Some(SelectedResolutionUnavailable::MissingInterior {
                    storage_language: self.storage_language().to_owned(),
                    persisted_relative_path: self.file().rel_path.clone(),
                })
            } else if state.as_deref() != Some("complete") {
                Some(SelectedResolutionUnavailable::IncompleteInterior {
                    storage_language: self.storage_language().to_owned(),
                    persisted_relative_path: self.file().rel_path.clone(),
                })
            } else if !parsed_ready {
                Some(SelectedResolutionUnavailable::IncompleteParsedBlob {
                    storage_language: self.storage_language().to_owned(),
                    persisted_relative_path: self.file().rel_path.clone(),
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
                    storage_language: self.storage_language().to_owned(),
                    persisted_relative_path: self.file().rel_path.clone(),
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
        ) || self.publication().owner() != snapshot
            || !matches!(&self.publication().input, ResolutionContentInput::Parsed { key, semantic_language: Language::Rust } if key.variant.as_bytes().is_empty())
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
    MissingDefinitionReason, SelectedContentComparison, SelectedResolutionFallbackReason,
    SelectedResolutionLanguageState, SelectedResolutionOverlayAuthority,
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

fn recorded_sql_input(
    comparison: &SelectedContentComparison,
) -> (Option<&str>, Option<&str>, bool) {
    (
        comparison.path.as_deref(),
        comparison
            .selected_oid
            .as_deref()
            .filter(|_| comparison.unchanged()),
        comparison.removed,
    )
}

const REPLAY_ADMISSION_MEMO_ENTRY_CAP: usize = 256;
const REPLAY_ADMISSION_MEMO_BYTE_CAP: usize = 4 * 1024 * 1024;

type ReplayAdmissionInput = (Option<String>, Option<String>, bool);
type ReplayAdmissionKey = Vec<ReplayAdmissionInput>;

// The read snapshot pins Main. The other orthogonal primitive epochs fence
// TEMP DDL, savepoint rollbacks, accounted transactions, stage pauses, and row
// mutations (including mutations that leave stage_content_epoch unchanged).
#[derive(Clone, Copy, PartialEq, Eq)]
struct ReplayAdmissionFence {
    temp_ddl_epoch: u64,
    temp_rollback_epoch: u64,
    temp_tx_commits: u64,
    stage_pause_epoch: u64,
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

struct RustConfigReadsEntry {
    operation: OperationLocalMemoEpoch,
    snapshot_epochs: (u64, u64),
    set: i64,
    region: BudgetRegion<i64, SharedAllocation<Accounted<Vec<RustCargoConfigRead>>>>,
    reads: Weak<Accounted<Vec<RustCargoConfigRead>>>,
}

#[doc(hidden)]
pub struct SelectedResolutionMountInventory<'store> {
    store_identity: usize,
    pub(super) textual_hazards: OnceCell<
        BudgetRegion<
            i64,
            SharedAllocation<Accounted<super::resolution_operation::TextualHazardIndex>>,
        >,
    >,
    rust_reason_coordinates:
        RefCell<super::resolution_operation::rust_reason_identity::BlobCoordinates>,
    #[doc(hidden)]
    pub(super) conn: ReaderGuard<'store>,
    pub(in crate::analyzer::store) retained_macro_frontier:
        RefCell<Option<Box<super::resolution_operation::RetainedMacroFrontier>>>,
    /// Per-selection cache of body-only macro publication surface equality for
    /// transient `(base_blob_id, new_blob_id)` pairs. Keyed by immutable blob
    /// IDs within this open snapshot so repeated macro invocations in one
    /// overlaid file do not rehydrate either blob.
    pub(in crate::analyzer::store) macro_surface_equality: RefCell<HashMap<(i64, i64), bool>>,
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
    /// Language-owned configuration preparation, valid only in one continuous
    /// derivation-read fence. The owner accounts its request-local backing.
    rust_configuration_preparation:
        RefCell<Option<(super::reader_binding::ReaderBinding, Box<dyn std::any::Any>)>>,
    rust_membership_memo: RefCell<Option<RustMembershipMemo>>,
    rust_config_reads: RefCell<Option<RustConfigReadsEntry>>,
    /// The opening request's cancellation. Reader binding revalidates the
    /// selection after unrelated Main commits, and that reread must stop
    /// when the request does.
    cancellation: CancellationToken,
    /// Construction proof is request-local and never participates in retained entry identity.
    declared_rust_route_recipe: RefCell<Option<DeclaredRustRouteRecipe>>,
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
            std::rc::Rc<Vec<Vec<super::resolution_lexical::OfferedCandidateRow>>>,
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
    /// Python structural mutation scans that only this operation may read.
    pub(super) python_operation_mutations:
        super::resolution_operation::python_members::operations::PythonMutationMemo,
    pub(super) python_receiver_rows: RefCell<PythonReceiverRows>,
    pub(super) python_member_role_rows: RefCell<PythonMemberRoleRows>,
    pub(super) python_module_sites: RefCell<PythonModuleSites>,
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
    published_context_invalidation_epoch: Cell<u64>,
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
    /// Lazily attached per-connection authorizer observer auditing
    /// context-publication actions and non-DDL capability savepoints without
    /// installing any authorizer on connections that never publish or stage
    /// guarded savepoints (#15495).
    authorizer: OnceCell<Arc<super::connection_authorizer::InventoryAuthorizerObserver>>,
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

/// The SQL form of `RustMacroUseForm::of_inner_attributes` (#15837), the one
/// definition of whether a module file's root makes it a `macro_use` module.
/// `{blob}` is a SQL expression for the file's `blobs.id`. The result is the
/// `RustMacroUseForm` code: 2 for `#![macro_use]`, 1 for a `cfg_attr` whose
/// top-level arguments carry `macro_use` or a nested `cfg_attr`, else 0.
pub(super) const RUST_ROOT_MACRO_USE_FORM_SQL: &str = "COALESCE((SELECT MAX(CASE WHEN root_attribute.name = 'macro_use' THEN 2 WHEN root_attribute.name = 'cfg_attr' AND EXISTS (SELECT 1 FROM json_each(root_attribute.arguments) AS argument WHERE argument.value IN ('macro_use', 'cfg_attr')) THEN 1 ELSE 0 END) FROM source_rust_inner_attributes AS root_attribute WHERE root_attribute.blob_id = {blob}), 0)";

/// `RUST_ROOT_MACRO_USE_FORM_SQL` for the blob-id expression `blob`.
pub(super) fn root_macro_use_form_sql(blob: &str) -> String {
    RUST_ROOT_MACRO_USE_FORM_SQL.replace("{blob}", blob)
}

/// Expand every `@root_macro_use_form(<blob expression>)` marker of a SQL
/// template with `root_macro_use_form_sql`. The expression has no parentheses.
pub(super) fn expand_root_macro_use_form(template: &str) -> String {
    const MARKER: &str = "@root_macro_use_form(";
    let mut expanded = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find(MARKER) {
        expanded.push_str(&rest[..start]);
        let after = &rest[start + MARKER.len()..];
        let end = after
            .find(')')
            .expect("a root_macro_use_form marker is closed");
        expanded.push_str(&root_macro_use_form_sql(&after[..end]));
        rest = &after[end + 1..];
    }
    expanded.push_str(rest);
    expanded
}

#[cfg(test)]
mod root_macro_use_form_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::rust_facts::{
        RustInnerAttributeSourceFact, RustMacroUseForm,
    };

    /// The Rust classifier and its SQL form are the two readings of one
    /// predicate; they must agree on every shape of root inner attribute.
    #[test]
    fn sql_form_agrees_with_the_rust_classifier() {
        let attribute = |name: &str, arguments: &[&str]| RustInnerAttributeSourceFact {
            name: name.to_string(),
            arguments: arguments.iter().map(ToString::to_string).collect(),
        };
        let cases = [
            vec![],
            vec![attribute("macro_use", &[])],
            vec![attribute("no_std", &[])],
            vec![attribute("cfg_attr", &["docsrs", "feature", "\"x\""])],
            vec![attribute("cfg_attr", &["unix", "macro_use"])],
            vec![attribute("cfg_attr", &["a", "cfg_attr"])],
            vec![
                attribute("cfg_attr", &["a", "macro_use"]),
                attribute("macro_use", &[]),
            ],
            vec![
                attribute("no_std", &[]),
                attribute("cfg_attr", &["a", "macro_use"]),
            ],
        ];
        let conn = rusqlite::Connection::open_in_memory().expect("memory database");
        conn.execute_batch(
            "CREATE TABLE source_rust_inner_attributes(blob_id INTEGER NOT NULL, ordinal INTEGER NOT NULL, name TEXT NOT NULL, arguments TEXT NOT NULL, PRIMARY KEY(blob_id, ordinal))",
        )
        .expect("schema");
        for (blob, attributes) in cases.iter().enumerate() {
            for (ordinal, attribute) in attributes.iter().enumerate() {
                conn.execute(
                    "INSERT INTO source_rust_inner_attributes VALUES(?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        blob as i64,
                        ordinal as i64,
                        attribute.name,
                        serde_json::to_string(&attribute.arguments).expect("arguments")
                    ],
                )
                .expect("insert");
            }
        }
        let sql = format!("SELECT {}", root_macro_use_form_sql("?1"));
        for (blob, attributes) in cases.iter().enumerate() {
            let code: i64 = conn
                .query_row(&sql, [blob as i64], |row| row.get(0))
                .expect("form");
            assert_eq!(
                RustMacroUseForm::from_code(code),
                Some(RustMacroUseForm::of_inner_attributes(attributes)),
                "{attributes:?}"
            );
        }
    }
}

pub(super) const PYTHON_UNKNOWN_NAME_READS_SQL: &str = "SELECT mounts.persisted_relative_path,site.start_byte,site.end_byte,op.name_kind,
                (SELECT json_group_array(spelling) FROM python_member_operation_names names WHERE names.operation=op.id)
         FROM temp.selected_resolution_mounts mounts
         JOIN resolution_unit_summary_members member ON member.summary_id=?1
          AND member.rel_path=mounts.persisted_relative_path
         JOIN temp.selected_unit_member_paths selected_member
          ON selected_member.summary_id=member.summary_id
         AND selected_member.member_ordinal=member.member_ordinal
         AND selected_member.mount_blob_id=mounts.blob_id
         JOIN python_member_operations op ON op.blob_id=mounts.blob_id AND op.effect=0 AND op.name_kind<>0
         JOIN python_member_sites site ON site.blob_id=op.blob_id AND site.site=op.site
         WHERE mounts.storage_language='python'
         ORDER BY mounts.persisted_relative_path,op.site";
pub(super) fn rust_fact_blob_published_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let admitted = super::rust_fact_format_admission_sql("keys.blob_id", "?2", "?3");
        format!("SELECT EXISTS(SELECT 1 FROM rust_published_fact_blobs keys WHERE keys.blob_oid=?1 AND keys.lang='rust' AND keys.parse_variant=x'' AND keys.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=keys.lang),0) AND {admitted})")
    })
}
pub(super) fn rust_inner_attributes_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| {
        let admitted = super::rust_fact_format_admission_sql("keys.blob_id", "?2", "?3");
        format!("SELECT attributes.name, attributes.arguments FROM rust_published_fact_blobs keys LEFT JOIN source_rust_inner_attributes attributes ON attributes.blob_id=keys.blob_id WHERE keys.blob_oid=?1 AND keys.lang='rust' AND keys.parse_variant=x'' AND keys.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=keys.lang),0) AND {admitted} ORDER BY attributes.ordinal")
    })
}
pub(super) const SELECTED_RUST_UNIT_CLOSURE_SQL: &str =
    "SELECT unit_key FROM temp.selected_rust_unit_closure WHERE root_unit_key=?1 ORDER BY unit_key";

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: relocated existing unmigrated reads; preserve read attribution in this interface-only slice"
)]
impl SelectedResolutionMountInventory<'_> {
    pub fn python_unknown_name_reads(
        &self,
        summary_id: i64,
    ) -> super::Result<Vec<brokk_bifrost_store_api::python_unit_summaries::PythonUnknownNameRead>>
    {
        let mut query = self
            .connection()
            .prepare_cached(PYTHON_UNKNOWN_NAME_READS_SQL)?;
        let rows = query
            .query_map([summary_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, usize>(1)?,
                    row.get::<_, usize>(2)?,
                    row.get::<_, u8>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(
                |(persisted_relative_path, start_byte, end_byte, name_kind, names)| {
                    Ok(
                        brokk_bifrost_store_api::python_unit_summaries::PythonUnknownNameRead {
                            persisted_relative_path,
                            start_byte,
                            end_byte,
                            name_kind,
                            names: serde_json::from_str(&names).map_err(|error| {
                                super::StoreError::corrupt(format!(
                                    "invalid dynamic member names: {error}"
                                ))
                            })?,
                        },
                    )
                },
            )
            .collect()
    }
    pub fn rust_fact_blob_published(&self, oid: Oid) -> super::Result<bool> {
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            Language::Rust,
        );
        Ok(self
            .connection()
            .prepare_cached(rust_fact_blob_published_sql())?
            .query_row(
                params![
                    oid.to_string(),
                    identity.facts_version,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| row.get(0),
            )?)
    }
    /// The root occurrence's syntax bit comes from tree-sitter's whole file.
    /// Missing publication or missing syntax evidence is unavailable, not clean.
    pub fn rust_root_has_parse_error(&self, oid: Oid) -> super::Result<Option<bool>> {
        static SQL: OnceLock<String> = OnceLock::new();
        let sql = SQL.get_or_init(|| {
            let admitted = super::rust_fact_format_admission_sql("published.blob_id", "?2", "?3");
            format!("SELECT syntax.has_error FROM blobs AS blob JOIN source_rust_module_manifests AS root ON root.blob_id=blob.id JOIN source_rust_item_syntax AS syntax ON syntax.blob_id=root.blob_id AND syntax.occurrence_id=root.root_occurrence_id WHERE blob.blob_oid=?1 AND blob.lang='rust' AND blob.parse_variant=x'' AND EXISTS(SELECT 1 FROM rust_published_fact_blobs published WHERE published.blob_id=blob.id AND published.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=published.lang),0) AND {admitted})")
        });
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            Language::Rust,
        );
        self.connection()
            .query_row(
                sql,
                params![
                    oid.to_string(),
                    identity.facts_version,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(super::StoreError::from)
    }
    pub fn rust_inner_attributes(&self, oid: Oid) -> super::Result<Vec<(String, String)>> {
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            Language::Rust,
        );
        let mut statement = self
            .connection()
            .prepare_cached(rust_inner_attributes_sql())?;
        let mut rows = statement.query(params![
            oid.to_string(),
            identity.facts_version,
            identity.witness.as_ref().map(|w| w.as_slice())
        ])?;
        let Some(row) = rows.next()? else {
            return Err(super::StoreError::missing_required_source_facts(format!(
                "Rust inner attributes publication unavailable for {oid}"
            )));
        };
        let mut attributes = Vec::new();
        if let Some(name) = row.get::<_, Option<String>>(0)? {
            attributes.push((name, row.get(1)?));
        }
        while let Some(row) = rows.next()? {
            attributes.push((row.get(0)?, row.get(1)?));
        }
        Ok(attributes)
    }
    pub fn read_rust_usage_facts(
        &self,
        key: &brokk_bifrost_core::gitblob::BlobKey,
    ) -> super::Result<brokk_bifrost_core::analyzer::rust_facts::RustUsageFacts> {
        let _snapshot = self.source_fact_read_lease()?;
        super::read_rust_usage_facts(self.connection(), key)
    }
    pub fn selected_rust_unit_closure(
        &self,
        root_unit_key: &[u8; 32],
    ) -> super::Result<Vec<[u8; 32]>> {
        let rows = self
            .connection()
            .prepare_cached(SELECTED_RUST_UNIT_CLOSURE_SQL)?
            .query_map([root_unit_key.as_slice()], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|row| {
                row.try_into()
                    .map_err(|_| super::StoreError::corrupt("invalid selected unit digest width"))
            })
            .collect()
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct OperationLocalMemoEpoch {
    pub(super) stage_request_identity: u64,
    pub(super) temp_ddl_epoch: u64,
    pub(super) temp_rollback_epoch: u64,
    pub(super) stage_retraction_epoch: u64,
    pub(super) stage_pause_epoch: u64,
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
                language.storage_language(),
                language.semantic_language().config_label(),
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
                mount.storage_language(),
                mount.generation().get(),
                mount.file().rel_path,
                mount.file().blob_oid.to_string(),
                lower_hex_string(&mount.projection_digest()),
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
    /// Python structural mutation scans that later operations may read too.
    pub(super) python_mutation_memo:
        Box<super::resolution_operation::python_members::operations::PythonMutationMemo>,
}

/// What a scan of the selected mounts and main rows read, for a later
/// operation of the same reader.
///
/// The mount table is the only TEMP table such a scan may read. Its guards
/// abort every write, so changing a row takes TEMP DDL, and every TEMP DDL
/// moves the connection's own TEMP schema version. This holds whatever an
/// operation between the scan and its reuse did; that operation's own epochs
/// are gone by then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RetainedReadWitness {
    publication: MainPublicationStamp,
    full_temp_digest: [u8; 32],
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
    /// rollback and a Main schema change still restage. A cancelled inventory
    /// read reports cancellation; it is not evidence that the selection moved.
    fn rebaseline_main_drift(
        &mut self,
        conn: &mut Connection,
        snapshots: &WorkspaceSnapshots,
        cancellation: &CancellationToken,
    ) -> Result<MainDriftRebaseline> {
        let current = self.current_stamp(conn)?;
        if current.rolled_back
            || current.main_schema_version != self.stamp.main_schema_version
            || current.temp_schema_version != self.stamp.temp_schema_version
            || current.unowned_changes != self.stamp.unowned_changes
        {
            return Ok(MainDriftRebaseline::NotCurrent);
        }
        let tx = conn.transaction()?;
        let rust_epoch = super::rust_selection_epoch(&tx, snapshots)?;
        #[cfg(test)]
        BEFORE_MAIN_DRIFT_INVENTORY.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
        let inventory = read_selected_inventory(&tx, cancellation)?;
        match inventory {
            StagedSelection::Ready(inventory)
                if rust_epoch == self.rust_selection_epoch
                    && inventory.fingerprint == self.ready.fingerprint =>
            {
                let stamp = self.current_stamp(&tx)?;
                tx.commit()?;
                self.stamp = stamp;
                Ok(MainDriftRebaseline::Rebased)
            }
            StagedSelection::Cancelled => {
                tx.commit()?;
                Ok(MainDriftRebaseline::Cancelled)
            }
            StagedSelection::Ready(_)
            | StagedSelection::Unavailable(_)
            | StagedSelection::Stale(_) => {
                tx.commit()?;
                Ok(MainDriftRebaseline::NotCurrent)
            }
        }
    }
}

/// How a retained selection fared against Main-only drift.
enum MainDriftRebaseline {
    Rebased,
    NotCurrent,
    Cancelled,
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

pub(super) const RUST_CLOSURE_SCOPE_MOUNTS: &str =
    "INSERT INTO temp.selected_resolution_scope_mounts(mount_ordinal)
 SELECT * FROM (
SELECT DISTINCT mount.mount_ordinal
 FROM selected_rust_unit_closure AS closure
 CROSS JOIN selected_rust_unit_members AS member ON member.summary_id=closure.summary_id
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.storage_language='rust' AND mount.persisted_relative_path=member.rel_path
 WHERE closure.root_unit_key IN (SELECT unhex(value) FROM json_each(?1))
) WHERE true ON CONFLICT DO NOTHING";

const RUST_UNPLACEABLE_SCOPE_MOUNTS: &str =
    "INSERT INTO temp.selected_resolution_scope_mounts(mount_ordinal)
 SELECT * FROM (
SELECT mount_ordinal FROM temp.selected_resolution_mounts
 WHERE storage_language <> 'rust' OR file_version_id IS NULL
) WHERE true ON CONFLICT DO NOTHING";

/// Content-compared TEMP schema proof valid across pure-read transaction
/// boundaries and scope/gap-candidate/context-publication DML writes,
/// invalidated by every TEMP DDL, savepoint rollback, non-context accounted
/// transaction, arbitrary temp write, or error/unwind fence.
/// Key for scope-independent selected reads and derivation receipts.
pub(crate) type SelectionStableReadEpoch = (
    u64,
    u64,
    (u64, u64, u64),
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

pub(super) struct SourceFactReadLease<'a, 'store> {
    inventory: &'a SelectedResolutionMountInventory<'store>,
    _stage: Option<DerivationReadLease<'a, 'store>>,
    restore_pause: bool,
}

impl Drop for SourceFactReadLease<'_, '_> {
    fn drop(&mut self) {
        if self.restore_pause
            && let Err(error) = self.inventory.pause_stage_read()
        {
            eprintln!("analyzer store could not restore the paused source read: {error}");
        }
    }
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
            Some(memo) => memo.publication_in_pinned_read(conn, snapshot),
            None => rust_selected_units_known(conn, snapshot),
        })
    }

    pub fn rust_selected_units_known_for_path(
        &self,
        snapshot: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<RustSelectedUnitsPublication> {
        self.read_rust_membership(snapshot, |conn, memo| match memo {
            Some(memo) => memo.publication_for_path_in_pinned_read(conn, snapshot, path),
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
    pub(super) fn read_rust_membership<T>(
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
        debug_assert!(slot.as_ref().is_some_and(|memo| memo.fence == fence
            && memo.snapshot == *snapshot
            && memo.selected_rows_generation == selected_rows_generation));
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

    /// Borrow the current transaction, or use the inventory's fenced stage
    /// boundary while a source admission and its child reads are in progress.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: transaction-state check for a fenced source read"
    )]
    pub(super) fn source_fact_read_lease(&self) -> Result<SourceFactReadLease<'_, '_>> {
        let mut restore_pause = false;
        let stage = if self.connection().is_autocommit() {
            if self.stage_read.get() && self.stage_paused.get() {
                self.resume_stage_read()?;
                restore_pause = true;
                None
            } else if self.stage_read.get() {
                return Err(StoreError::new(
                    "selected source read lost its stage transaction",
                ));
            } else {
                self.derivation_read()?
            }
        } else {
            None
        };
        Ok(SourceFactReadLease {
            inventory: self,
            _stage: stage,
            restore_pause,
        })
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
            && super::reader_binding::minter().matches_read_state(
                binding,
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
        let Some(lease) = super::reader_binding::minter().schema_lease(binding) else {
            return false;
        };
        if let Some(loan) = self.schema_loan.get()
            && loan.lease == *lease
            && self.schema_loan_is_current(&loan)
        {
            return true;
        }
        if !super::reader_binding::binding_matches_schema(
            binding,
            self.connection(),
            self.conn.cache_budget,
        ) {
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
            binding_transaction_epoch: self.binding_transaction_epoch.get(),
        }
    }

    /// One selected mount set on this reader. A normalization performed
    /// inside an arbitrary mutation fence must start fresh on every access.
    /// Normalization holds the mutable borrow through its JSON walk and SQL
    /// row decoding; neither path re-enters this accessor or a mutation fence.
    pub(super) fn rust_reason_coordinates(
        &self,
    ) -> &RefCell<super::resolution_operation::rust_reason_identity::BlobCoordinates> {
        if self.temp_ddl_depth.get() != 0 {
            *self.rust_reason_coordinates.borrow_mut() = Default::default();
        }
        &self.rust_reason_coordinates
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
            *self.rust_reason_coordinates.borrow_mut() = Default::default();
            if let Some(observer) = self.authorizer.get() {
                observer.enter_accounted_ddl();
            }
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
        if may_mutate_schema {
            *self.rust_reason_coordinates.borrow_mut() = Default::default();
        }
        self.schema_loan.set(None);
        if may_mutate_schema {
            self.temp_ddl_depth.set(self.temp_ddl_depth.get() - 1);
            if let Some(observer) = self.authorizer.get() {
                observer.exit_accounted_ddl();
            }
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
                    let (path, oid, removed) = recorded_sql_input(input);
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
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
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
        // Validate the union, even when a producer header disappears without a
        // content-epoch change. Recorded OIDs are compared with Main again;
        // an unknown or previously invalid OID never acquires authority here.
        let inputs = recorded.iter().map(recorded_sql_input).collect::<Vec<_>>();
        let parameters = serde_json::to_string(&inputs).expect("recorded OID parameters serialize");
        let mut statement = self.connection().prepare_cached(&sql)?;
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        let mut rows = statement.query([parameters])?;
        let mut comparisons = Vec::new();
        while let Some(row) = rows.next()? {
            brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
                brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::ComparisonRows,
                1,
            );
            comparisons.push(SelectedContentComparison {
                path: row.get(0)?,
                main_oid: row.get(1)?,
                selected_oid: row.get(2)?,
                removed: row.get(3)?,
            });
        }
        Ok(comparisons)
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
        if !super::reader_binding::minter().matches_configuration_route_recipe(
            binding,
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
                super::reader_binding::minter().matches_declared_route_recipe(
                    binding,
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
        self.rust_configuration_preparation.borrow_mut().take();
        self.rust_membership_memo.borrow_mut().take();
        self.rust_config_reads.borrow_mut().take();
        #[cfg(any(test, feature = "test-support"))]
        DERIVATION_BINDING_COMPUTES.with(|count| count.set(count.get() + 1));
        let binding = self.reader_binding()?;
        if self.derivation_read_still_bound(&binding) {
            *memo = Some(binding.clone());
        }
        Ok(binding)
    }

    /// Borrow Rust's configuration preparation only under the current read
    /// fence. No partially initialized value may be installed by the caller.
    fn with_rust_configuration_preparation<T: 'static, R>(
        &self,
        expected: &super::reader_binding::ReaderBinding,
        f: impl FnOnce(&mut Option<T>) -> R,
    ) -> Result<R> {
        let binding = self.derivation_reader_binding()?;
        if &binding != expected || !self.derivation_read_still_bound(&binding) {
            return Err(StoreError::new("Rust configuration read fence unavailable"));
        }
        let mut slot = self.rust_configuration_preparation.borrow_mut();
        if slot.as_ref().is_none_or(|(old, _)| old != &binding) {
            *slot = Some((binding, Box::new(None::<T>)));
        }
        let value = slot
            .as_mut()
            .and_then(|(_, value)| value.downcast_mut::<Option<T>>())
            .expect("one Rust configuration preparation type per fence");
        Ok(f(value))
    }

    /// Erased adapter over the same fence-bound preparation slot.
    #[doc(hidden)]
    pub fn with_rust_configuration_preparation_slot(
        &self,
        init: fn() -> Box<dyn std::any::Any>,
        visit: &mut dyn FnMut(&mut dyn std::any::Any),
    ) -> Result<()> {
        let binding = self.derivation_reader_binding()?;
        let mut value = self
            .with_rust_configuration_preparation::<Box<dyn std::any::Any>, _>(&binding, |slot| {
                slot.take()
            })?
            .unwrap_or_else(init);
        // Acquisitions and callbacks can end the read or re-enter this slot.
        // Never hold its RefCell borrow while evaluating them.
        visit(value.as_mut());
        if !self.derivation_read_still_bound(&binding) {
            return Err(StoreError::new("Rust configuration read fence changed"));
        }
        self.with_rust_configuration_preparation::<Box<dyn std::any::Any>, _>(&binding, |slot| {
            // A nested visit may have installed a newer preparation.
            if slot.is_none() {
                *slot = Some(value);
            }
        })?;
        if !self.derivation_read_still_bound(&binding) {
            return Err(StoreError::new("Rust configuration read fence changed"));
        }
        Ok(())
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
                result.push(SelectedResolutionLanguageState::new(
                    row.get(0)?,
                    Language::from_config_label(&label).ok_or_else(|| {
                        StoreError::corrupt(format!("unknown selected language {label:?}"))
                    })?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ));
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
        brokk_bifrost_core::profile_count!("selected.inventory.scope_resets", 1);
        record_selected_admission_work(SelectedAdmissionCounter::ScopeResets, 1);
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
        // This public escape hatch may change any selected authority relation.
        brokk_bifrost_core::profile_count!("selected.inventory.generic_temp_writes", 1);
        record_selected_admission_work(SelectedAdmissionCounter::GenericTempWrites, 1);
        if self.inventory_revalidation_memo.take().is_some() {
            brokk_bifrost_core::profile_count!("selected.inventory.certificate_invalidations", 1);
            record_selected_admission_work(SelectedAdmissionCounter::CertificateInvalidations, 1);
        }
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
        *self.path_endpoint_header_memo.borrow_mut() = Default::default();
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

    /// Change only the binding scope, never selected mounts, masks, content or
    /// language authority. All binding/stage/schema fences still advance before
    /// any statement can fail. A successful scope ABA cannot revive a receipt.
    pub(super) fn narrow_scope_mounts(&self, crate_keys: &[[u8; 32]]) -> Result<()> {
        assert!(
            !crate_keys.is_empty(),
            "narrowing requires a selected crate"
        );
        brokk_bifrost_core::profile_count!("selected.inventory.scope_narrows", 1);
        record_selected_admission_work(SelectedAdmissionCounter::ScopeNarrows, 1);
        self.with_owned_scope_write(|conn| {
            let keys = serde_json::to_string(
                &crate_keys
                    .iter()
                    .map(|key| super::resolution_lexical::hex_digest(*key))
                    .collect::<Vec<_>>(),
            )
            .expect("crate key strings are JSON serializable");
            conn.execute("DELETE FROM temp.selected_resolution_scope_mounts", [])?;
            conn.prepare_cached(RUST_CLOSURE_SCOPE_MOUNTS)?
                .execute([&keys])?;
            conn.prepare_cached(RUST_UNPLACEABLE_SCOPE_MOUNTS)?
                .execute([])?;
            Ok(())
        })?;
        self.note_scope_narrowed(crate_keys);
        Ok(())
    }

    /// Scope writes still fence all direct-write memos without invalidating the
    /// inventory revalidation certificate. Only a successful write to that
    /// relation can be excluded from the staged-content check.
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

    /// No stage use or content, and no direct temp write other than reverse
    /// gap-candidate scratch rows. Those rows live in
    /// `temp.selected_rust_reverse_gap_sites`, which a macro front neither
    /// reads, captures nor restores, so they cannot make a front non-pristine.
    /// Every other direct write (including scope writes) still does.
    pub(super) fn macro_stage_is_pristine(&self) -> bool {
        !self.stage_request_used.get()
            && self.stage_content_epoch.get() == 0
            && self.stage_direct_write_epoch.get() == self.stage_gap_candidate_writes.get()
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
    /// `temp.selected_resolution_context_paths`). A scoped SQLite authorizer
    /// observer audits every prepared statement and compiled trigger body inside
    /// the savepoint with zero extra SQL statements or decoded rows (#15495).
    /// A clean commit preserves `selection_schema_loan` and credits
    /// `context_publication_tx_commits` and `committed_request_changes`; any
    /// trigger invocation, non-context write, DDL, rollback, error, unwind, or
    /// fence invalidates `selection_schema_loan`, advances `temp_ddl_epoch`,
    /// clears `operation_change_stamp`, withholds the
    /// `context_publication_tx_commits` credit, and leaves row changes
    /// unaccounted so trigger side-effects cannot hide behind
    /// `account_committed_request_changes`.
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
    fn ensure_authorizer(
        &self,
    ) -> Result<&Arc<super::connection_authorizer::InventoryAuthorizerObserver>> {
        if let Some(observer) = self.authorizer.get() {
            return Ok(observer);
        }
        let observer = super::connection_authorizer::ensure_inventory_observer(self.connection())?;
        observer.sync_accounted_ddl_depth(self.temp_ddl_depth.get() as usize);
        let _ = self.authorizer.set(observer);
        Ok(self.authorizer.get().expect("authorizer just initialized"))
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
        let is_context_pub = kind == AccountedTempTxKind::ContextPublication;
        let is_guarded_capability = !may_mutate_schema && !is_context_pub;
        let pre_fenced = is_context_pub
            && (self.in_schema_or_boundary_fence()
                || self.stage_paused.get()
                || self.stage_transaction_lost.get()
                || self.retained().rolled_back.get()
                || self
                    .selection_schema_loan
                    .get()
                    .is_some_and(|loan| !loan.capture.selection_memo_safe()));
        // Lazily attach the per-connection observer only when this connection
        // actually performs a context publication or a guarded non-DDL
        // capability savepoint (#15495). Connections that never publish or
        // stage guarded savepoints install no authorizer at all.
        let observer = if is_context_pub || is_guarded_capability {
            Some(self.ensure_authorizer()?)
        } else {
            None
        };
        let _observer_mode = match observer {
            Some(observer) if is_context_pub => Some(observer.enter_context_publication()),
            Some(observer) if is_guarded_capability => Some(observer.enter_capability_savepoint()),
            _ => None,
        };
        let temp_ddl_before = self.temp_ddl_epoch.get();
        let temp_rollback_before = self.temp_rollback_epoch.get();
        let temp_tx_commits_before = self.temp_tx_commits.get();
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
        // For ContextPublication and non-DDL capability savepoints, collect
        // every distinct SQL string executed inside `write` so even cached or
        // pre-prepared statements (which SQLite executes without re-preparing
        // unless the schema changed) are dry-run audited against the live
        // schema before commit, without expiring cached statements or
        // retaining any cross-call SQL cache (#15495).
        let audited_sqls = (is_context_pub || is_guarded_capability)
            .then(|| Arc::new(std::sync::Mutex::new(Vec::<String>::new())));
        let saw_unnamed_stmt = (is_context_pub || is_guarded_capability)
            .then(|| Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let outcome = {
            let _stmt_listener = if let (Some(observer), Some(collected), Some(unnamed)) =
                (observer, &audited_sqls, &saw_unnamed_stmt)
            {
                let observer = Arc::clone(observer);
                let collected = Arc::clone(collected);
                let unnamed = Arc::clone(unnamed);
                Some(
                    brokk_bifrost_core::cache_db::sql_profile::attach_statement_listener(
                        self.connection(),
                        Arc::new(move |event| {
                            if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement {
                                sql,
                                ..
                            } = event
                            {
                                // Accounted fixed-optional DDL inside a capability
                                // savepoint runs inside `begin_schema_mutation()`.
                                if is_guarded_capability && observer.in_accounted_ddl() {
                                    return;
                                }
                                match sql {
                                    Some(sql) => {
                                        let mut list = collected
                                            .lock()
                                            .expect("guarded savepoint statement list poisoned");
                                        if !list.iter().any(|existing| existing == sql) {
                                            list.push(sql.to_owned());
                                        }
                                    }
                                    None => {
                                        unnamed.store(true, Ordering::Relaxed);
                                    }
                                }
                            }
                        }),
                    ),
                )
            } else {
                None
            };
            write(self.connection())
        };
        let outcome = match outcome {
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
                let mut reaudit_failed = saw_unnamed_stmt
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Relaxed));
                if let (Some(observer), Some(collected)) = (observer, &audited_sqls) {
                    let pending = std::mem::take(
                        &mut *collected
                            .lock()
                            .expect("guarded savepoint statement list poisoned"),
                    );
                    if is_context_pub
                        && !reaudit_failed
                        && !observer.saw_untrusted_context_action()
                        && !pending.is_empty()
                    {
                        let _reaudit_mode = observer.enter_context_reaudit();
                        for sql in pending {
                            let calls_before = observer.context_authorizer_calls();
                            match self.connection().prepare(&sql) {
                                Ok(_stmt) => {
                                    if observer.context_authorizer_calls() == calls_before {
                                        // Comment-only or empty SQL (such as a trigger
                                        // trace line) cannot be certified as a safe
                                        // statement; fail closed.
                                        reaudit_failed = true;
                                        break;
                                    }
                                }
                                Err(_) => {
                                    reaudit_failed = true;
                                    break;
                                }
                            }
                            if observer.saw_untrusted_context_action() {
                                break;
                            }
                        }
                    } else if is_guarded_capability
                        && !reaudit_failed
                        && !observer.saw_unaccounted_capability_ddl()
                        && !pending.is_empty()
                    {
                        let _reaudit_mode = observer.enter_capability_reaudit();
                        for sql in pending {
                            let calls_before = observer.capability_authorizer_calls();
                            match self.connection().prepare(&sql) {
                                Ok(_stmt) => {
                                    if observer.capability_authorizer_calls() == calls_before {
                                        reaudit_failed = true;
                                        break;
                                    }
                                }
                                Err(_) => {
                                    reaudit_failed = true;
                                    break;
                                }
                            }
                            if observer.saw_unaccounted_capability_ddl() {
                                break;
                            }
                        }
                    }
                }
                let schema_changed = self.retained().committed_schema_changes.get()
                    != rollback_guard.committed_before;
                let commit = transaction.commit();
                self.observe_lost_read_snapshot();
                rollback_guard.lost = commit.is_err();
                let unaccounted_temp_ddl = is_guarded_capability
                    && (reaudit_failed
                        || observer.is_some_and(|obs| obs.saw_unaccounted_capability_ddl()));
                let context_publication_trusted = if is_context_pub {
                    !pre_fenced
                        && !reaudit_failed
                        && !observer.is_some_and(|obs| obs.saw_untrusted_context_action())
                        && !schema_changed
                        && self.temp_ddl_epoch.get() == temp_ddl_before
                        && self.temp_rollback_epoch.get() == temp_rollback_before
                        && self.temp_tx_commits.get() == temp_tx_commits_before
                        && commit.is_ok()
                        && !self.stage_transaction_lost.get()
                        && !self.retained().rolled_back.get()
                } else {
                    true
                };
                if commit.is_err()
                    || schema_changed
                    || unaccounted_temp_ddl
                    || !context_publication_trusted
                {
                    self.advance_temp_ddl_epoch();
                    if unaccounted_temp_ddl || !context_publication_trusted {
                        self.clear_operation_change_stamp();
                    }
                    // When a non-DDL capability transaction commits cleanly and
                    // every DDL epoch inside the savepoint came strictly from
                    // the closed fixed-optional family initializers, credit the
                    // commit-time epoch too so consumers fencing on uncredited
                    // DDL do not mistake lazy generic-table creation during
                    // capsule staging for an unrelated schema mutation.
                    let only_fixed_optional_ddl = commit.is_ok()
                        && !may_mutate_schema
                        && !unaccounted_temp_ddl
                        && kind != AccountedTempTxKind::ContextPublication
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
                        if context_publication_trusted {
                            self.context_publication_tx_commits.set(
                                self.context_publication_tx_commits
                                    .get()
                                    .checked_add(1)
                                    .expect(
                                        "context publication transaction commit count exhausted",
                                    ),
                            );
                        }
                    }
                }
                if context_publication_trusted {
                    let changed = self
                        .connection()
                        .total_changes()
                        .checked_sub(before)
                        .expect("a transaction cannot lower total changes");
                    self.account_committed_request_changes(changed);
                }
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

    pub(crate) fn pooled_reader_serial(&self) -> u64 {
        self.conn.pooled_reader_serial()
    }

    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn pooled_reader_serial_for_test(&self) -> Option<u64> {
        self.conn.pooled_reader_serial_for_test()
    }

    /// Stage content epoch excluding authorized `DeriveHelperClosureCap` commits.
    pub(super) fn non_derive_helper_content_epoch(&self) -> u64 {
        self.stage_content_epoch
            .get()
            .saturating_sub(self.stage_derive_helper_commits.get())
    }

    /// Canonical digest of this inventory's captured project overlay OIDs.
    /// Unsaved-buffer overlay capture is deleted, so the set is always empty;
    /// the digest remains part of the Rust request-memo identity.
    pub(super) fn overlay_oids_digest(&self) -> [u8; 32] {
        let mut hash = CanonicalHasher::new(b"bifrost-selected-overlay-oids:v1");
        hash.field("count", &0u64.to_be_bytes());
        hash.finish()
    }

    /// Returns `Ok(None)` when this inventory's TEMP state is clean for a
    /// request-scoped modeled-import memo (composed purely from orthogonal
    /// mutation primitives plus connection-level ground truth), or
    /// `Ok(Some(reason))` identifying why admission/reuse must fail closed.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn clean_macro_request_scope_reject_reason(&self) -> Result<Option<&'static str>> {
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        self.observe_lost_read_snapshot();
        if self.stage_paused.get() {
            return Ok(Some("stage_paused"));
        }
        if self.stage_read.get() {
            return Ok(Some("stage_read_active"));
        }
        if self.stage_transaction_lost.get() {
            return Ok(Some("stage_transaction_lost"));
        }
        if self.stage_pause_epoch.get() != 0 {
            return Ok(Some("stage_paused_previously"));
        }
        if self.temp_ddl_epoch.get() != self.fixed_optional_ddl_epochs.get()
            || self.temp_ddl_depth.get() != 0
            || self.non_ddl_boundary_depth.get() != 0
        {
            return Ok(Some("temp_ddl_or_boundary"));
        }
        if self.temp_rollback_epoch.get() != 0 {
            return Ok(Some("temp_savepoint_rollback"));
        }
        if self.stage_retraction_epoch.get() != 0 {
            return Ok(Some("stage_retraction"));
        }
        // Clean `publish_context_paths` commits (`with_context_publication_transaction`,
        // private to `analyzer::store` and writing only freshly minted request-private
        // rows in `selected_resolution_contexts` / `selected_resolution_context_paths`)
        // are allowed when no rollback, DDL, or scratch-table trigger occurred.
        if self.temp_tx_commits.get()
            != self.macro_frontier_tx_commits.get()
                + self.derive_helper_tx_commits.get()
                + self.context_publication_tx_commits.get()
        {
            return Ok(Some("external_temp_transaction"));
        }
        if self.stage_content_epoch.get()
            != self.stage_macro_frontier_commits.get() + self.stage_derive_helper_commits.get()
        {
            return Ok(Some("external_stage_content_commit"));
        }
        if self.stage_direct_write_epoch.get() != self.stage_scope_writes.get() {
            return Ok(Some("direct_temp_write"));
        }
        if self.scope_identity() != scope_identity_of(&[]) {
            return Ok(Some("narrowed_scope"));
        }
        let stamp = self.retained().current_stamp(self.connection())?;
        if stamp.rolled_back {
            return Ok(Some("rolled_back"));
        }
        let baseline = self.retained().stamp;
        if stamp.main_data_version != baseline.main_data_version {
            return Ok(Some("main_publication_changed"));
        }
        if stamp.main_schema_version != baseline.main_schema_version {
            return Ok(Some("main_schema_changed"));
        }
        if stamp.unowned_changes != baseline.unowned_changes {
            return Ok(Some("unowned_temp_write"));
        }
        if stamp.temp_schema_version != baseline.temp_schema_version {
            return Ok(Some("temp_schema_changed"));
        }
        let capture = self.current_selection_schema_capture(&stamp)?;
        if !capture.selection_memo_safe() {
            return Ok(Some("unsafe_temp_schema"));
        }
        Ok(None)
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
                self.temp_tx_commits
                    .get()
                    .saturating_sub(self.context_publication_tx_commits.get()),
            ),
            capture.full_temp_digest,
            capture.lease,
            stamp,
        )))
    }

    /// The witness a scan must run under, and be read under, to serve more than
    /// one operation of this reader. `None` for an operation that staged rows,
    /// whose epochs name nothing outside it, and for a connection that can
    /// write main, whose own commits `data_version` does not count.
    pub(super) fn retained_read_witness(&self) -> Result<Option<RetainedReadWitness>> {
        if self.staged_read_epoch() != (0, 0)
            || !self.retained().interior_certificates.main_is_readonly
        {
            return Ok(None);
        }
        let Some((_, _, _, full_temp_digest, _, stamp)) = self.selection_stable_read_epoch()?
        else {
            return Ok(None);
        };
        Ok(Some(RetainedReadWitness {
            publication: MainPublicationStamp {
                main_data_version: stamp.main_data_version,
                main_schema_version: stamp.main_schema_version,
                // The stamp leaves out accounted DDL; a scan's reuse must not.
                temp_schema_version: stamp.temp_schema_version
                    + self.retained().committed_schema_changes.get(),
            },
            full_temp_digest,
        }))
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
        let capture =
            super::schema_lease::capture_with_full_temp(self.connection(), self.conn.cache_budget)?;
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

    /// Pure in-memory epoch snapshot (zero SQLite statements) identifying this
    /// open selected operation and its local TEMP/overlay mutation state for
    /// same-operation fast-path memo lookups. Returns `None` while inside an
    /// open schema/boundary fence or when the stage transaction is paused/lost.
    pub(super) fn operation_local_memo_epoch(&self) -> Option<OperationLocalMemoEpoch> {
        if self.in_schema_or_boundary_fence()
            || self.stage_paused.get()
            || self.stage_transaction_lost.get()
        {
            return None;
        }
        Some(OperationLocalMemoEpoch {
            stage_request_identity: self.stage_request_identity,
            temp_ddl_epoch: self.temp_ddl_epoch.get(),
            temp_rollback_epoch: self.temp_rollback_epoch.get(),
            stage_retraction_epoch: self.stage_retraction_epoch.get(),
            stage_pause_epoch: self.stage_pause_epoch.get(),
        })
    }

    /// Share acquired read rows only under an already-active selected read.
    /// No binding is opened or revalidated for an unfenced caller.
    pub(super) fn shared_rust_config_reads(
        &self,
        set: i64,
        load: impl FnOnce() -> Result<Vec<RustCargoConfigRead>>,
    ) -> Result<Option<SharedRustCargoConfigReads>> {
        self.observe_lost_read_snapshot();
        // Raw captures must observe the underlying SQL even when a cached
        // answer exists. Scoped derivations cover it with RecomputeOnCurrency.
        if brokk_bifrost_core::attribution::captures_unattributed_statements() {
            return Ok(None);
        }
        let Some(operation) = self.operation_local_memo_epoch().filter(|_| {
            self.stage_read_active()
                && !self.is_autocommit()
                && self.retained().interior_certificates.main_is_readonly
                && !self.cancellation.is_cancelled()
        }) else {
            self.rust_config_reads.borrow_mut().take();
            return Ok(None);
        };
        let snapshot_epochs = self.read_snapshot_epochs();
        {
            let slot = self.rust_config_reads.borrow();
            if let Some(entry) = slot.as_ref().filter(|entry| {
                entry.operation == operation
                    && entry.snapshot_epochs == snapshot_epochs
                    && entry.set == set
            }) {
                if let Some(resident) = entry.region.get(&set) {
                    return Ok(Some(resident.arc().clone()));
                }
                // A configuration can outlive eviction or refused admission.
                // Reuse its allocation and offer it to the region again.
                if let Some(reads) = entry.reads.upgrade() {
                    drop(
                        entry
                            .region
                            .insert(set, SharedAllocation::new(reads.clone())),
                    );
                    return Ok(Some(reads));
                }
            }
        }
        self.rust_config_reads.borrow_mut().take();
        let reads = charged_rust_cargo_config_reads(self.retention_budget(), load()?);
        // A successful read normally cannot end the transaction, but do not
        // retain its result if SQLite lost it while executing the statement.
        if !self.is_autocommit()
            && self.operation_local_memo_epoch() == Some(operation)
            && self.read_snapshot_epochs() == snapshot_epochs
            && !self.cancellation.is_cancelled()
        {
            let region = self
                .retention_budget()
                .region("store.rust-config-reads", Some(1));
            drop(region.insert(set, SharedAllocation::new(reads.clone())));
            *self.rust_config_reads.borrow_mut() = Some(RustConfigReadsEntry {
                operation,
                snapshot_epochs,
                set,
                region,
                reads: Arc::downgrade(&reads),
            });
        }
        Ok(Some(reads))
    }

    #[cfg(test)]
    pub(super) fn rust_config_reads_for_test(&self) -> Option<SharedRustCargoConfigReads> {
        self.rust_config_reads
            .borrow()
            .as_ref()
            .and_then(|entry| entry.reads.upgrade())
    }

    #[cfg(test)]
    pub(super) fn rust_config_reads_resident_for_test(&self) -> bool {
        self.rust_config_reads
            .borrow()
            .as_ref()
            .is_some_and(|entry| entry.region.get(&entry.set).is_some())
    }

    pub(super) fn read_snapshot_epochs(&self) -> (u64, u64) {
        (
            self.binding_transaction_epoch.get(),
            self.read_snapshot_epoch.get(),
        )
    }

    pub(super) fn is_autocommit(&self) -> bool {
        self.conn.is_autocommit()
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

    /// The pinned reader. Outside the store, production code reads through the
    /// typed methods on this inventory; only tests may reach the connection.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[cfg(not(any(test, feature = "test-support")))]
    pub(crate) fn connection(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn counted_connection(&self) -> super::CountedConnection<'_> {
        super::CountedConnection {
            conn: &self.conn,
            failures: self.conn.selected_failure_counter,
        }
    }

    /// Whether the pinned reader holds no open read transaction.
    #[doc(hidden)]
    pub fn reader_is_autocommit(&self) -> bool {
        self.conn.is_autocommit()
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

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn published_context_token_count(&self) -> usize {
        self.published_context_tokens.borrow().len()
    }

    pub(super) fn record_published_context(&self, context: SelectedContextPathToken) {
        assert!(
            self.published_context_tokens
                .borrow_mut()
                .insert(context.get()),
            "one operation publishes each context token once"
        );
    }

    pub(super) fn published_context_invalidation_epoch(&self) -> u64 {
        self.published_context_invalidation_epoch.get()
    }

    pub(super) fn retain_published_context_tokens_at_most(&self, watermark: i64) {
        let mut tokens = self.published_context_tokens.borrow_mut();
        let before = tokens.len();
        if watermark == 0 {
            tokens.clear();
        } else {
            tokens.retain(|&token| token <= watermark);
        }
        if tokens.len() != before {
            self.published_context_invalidation_epoch.set(
                self.published_context_invalidation_epoch
                    .get()
                    .wrapping_add(1),
            );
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

    pub(super) fn retention_budget(
        &self,
    ) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        &self.conn.cache_budget.owner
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
        *self.rust_reason_coordinates.get_mut() = Default::default();
        assert!(self.operation_change_stamp.is_none());
        self.operation_change_stamp = Some(Cell::new(None));
    }

    fn clear_operation_change_stamp(&self) {
        self.clear_operation_memos();
    }

    fn clear_operation_memos(&self) {
        self.rust_configuration_preparation.borrow_mut().take();
        self.rust_membership_memo.borrow_mut().take();
        self.rust_config_reads.borrow_mut().take();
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
        self.rust_config_reads.borrow_mut().take();
        self.read_snapshot_epoch.set(
            self.read_snapshot_epoch
                .get()
                .checked_add(1)
                .expect("reader snapshot epoch exhausted"),
        );
    }

    fn advance_binding_transaction_epoch(&self) {
        self.rust_membership_memo.borrow_mut().take();
        self.rust_config_reads.borrow_mut().take();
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
            // TEMP overlay rows still require a different reader authority.
            let overlay_free = !has_overlay_inputs;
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
                reusable: !has_overlay_inputs,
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
        let capture =
            super::schema_lease::capture_with_full_temp(self.connection(), self.conn.cache_budget)?;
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
        let binding = super::reader_binding::minter().from_lease(
            self.stage_request_identity,
            self.binding_transaction_epoch.get(),
            self.read_snapshot_epoch.get(),
            self.retained().routing_digest,
            self.fingerprint(),
            stamp.main_data_version,
            stamp.unowned_changes,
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

    pub(super) fn baseline_main_data_version(&self) -> i64 {
        self.retained().stamp.main_data_version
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
            brokk_bifrost_core::profile_count!("selected.inventory.original_stamp_hits", 1);
            record_selected_admission_work(SelectedAdmissionCounter::OriginalStampHits, 1);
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
            brokk_bifrost_core::profile_count!("selected.inventory.certified_stamp_hits", 1);
            record_selected_admission_work(SelectedAdmissionCounter::CertifiedStampHits, 1);
            // Stage admissions above still belong to this finish. Only the
            // unchanged mount-inventory read is reused. Do not authorize
            // cross-request reader retention against the original stamp.
            return Ok(SelectedResolutionRevalidationOutcome::Current);
        }

        // Drift is exceptional. Re-read only after the constant-size stamp
        // changed so typed authority failures remain visible to callers.
        let expected_fingerprint = self.fingerprint();
        brokk_bifrost_core::profile_count!("selected.inventory.full_revalidations", 1);
        record_selected_admission_work(SelectedAdmissionCounter::FullRevalidations, 1);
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
                if self
                    .current_selection_schema_capture(&current)?
                    .selection_memo_safe()
                {
                    self.inventory_revalidation_memo.set(Some(current));
                }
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
        struct PoolReturnReset<'a>(
            &'a OnceCell<Arc<super::connection_authorizer::InventoryAuthorizerObserver>>,
        );
        impl Drop for PoolReturnReset<'_> {
            fn drop(&mut self) {
                if let Some(observer) = self.0.get() {
                    observer.reset_for_pool_return();
                }
            }
        }
        let _pool_return_reset = PoolReturnReset(&self.authorizer);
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

        enum RetainedLookupOutcome {
            Current,
            RebaselineOk,
            SelectedRowMismatch,
            RebaselineNotCurrent,
            Cancelled,
        }
        let emit_lookup_reason = |reason: &'static str| {
            #[cfg(test)]
            LOOKUP_REASONS.with(|reasons| reasons.borrow_mut().push(reason));
            if crate::profiling::enabled() {
                crate::profiling::note_with(|| format!("rust_selection.lookup reason={reason}"));
            }
        };

        let reusable = match conn.take_retained_resolution_selection() {
            None => Err("retained_absent"),
            Some(retained) if retained.routing_digest != validated.routing_digest() => {
                Err("routing_digest_mismatch")
            }
            Some(mut retained) => {
                let outcome = with_resolution_progress_handler(&mut conn, cancellation, |conn| {
                    if !validated.equals_selected_rows(conn)? {
                        return Ok(RetainedLookupOutcome::SelectedRowMismatch);
                    }
                    if retained.is_current(conn)? {
                        return Ok(RetainedLookupOutcome::Current);
                    }
                    Ok(
                        match retained.rebaseline_main_drift(
                            conn,
                            selected_snapshots,
                            cancellation,
                        )? {
                            MainDriftRebaseline::Rebased => RetainedLookupOutcome::RebaselineOk,
                            MainDriftRebaseline::NotCurrent => {
                                RetainedLookupOutcome::RebaselineNotCurrent
                            }
                            MainDriftRebaseline::Cancelled => RetainedLookupOutcome::Cancelled,
                        },
                    )
                });
                match outcome {
                    Ok(RetainedLookupOutcome::Cancelled) => {
                        schedule_preoperation_selection_cleanup(&mut conn);
                        emit_lookup_reason("cancelled");
                        return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                    }
                    Ok(RetainedLookupOutcome::Current) => Ok((retained, None)),
                    Ok(RetainedLookupOutcome::RebaselineOk) => {
                        Ok((retained, Some("rebaseline_ok")))
                    }
                    Ok(RetainedLookupOutcome::SelectedRowMismatch) => Err("selected_row_mismatch"),
                    Ok(RetainedLookupOutcome::RebaselineNotCurrent) => {
                        Err("rebaseline_not_current")
                    }
                    Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                        schedule_preoperation_selection_cleanup(&mut conn);
                        emit_lookup_reason("cancelled");
                        return Ok(SelectedResolutionMountInventoryOutcome::Cancelled);
                    }
                    Err(error) => {
                        schedule_preoperation_selection_cleanup(&mut conn);
                        emit_lookup_reason("error");
                        return Err(error);
                    }
                }
            }
        };
        match reusable {
            Ok((retained, hit_reason)) => {
                if let Some(reason) = hit_reason {
                    emit_lookup_reason(reason);
                }
                #[cfg(any(test, feature = "test-support"))]
                SELECTION_OPEN_COUNTS.with(|cell| {
                    let (fresh, reused) = cell.get();
                    cell.set((fresh, reused + 1));
                });
                let selected_rows_generation = Arc::clone(&retained.ready.selected_rows_generation);
                let mount_rebaser =
                    MountRebaser::for_persisted_mount_count(retained.ready.persisted_mount_count);
                let authorizer = OnceCell::new();
                if let Some(existing) =
                    super::connection_authorizer::existing_inventory_observer(&conn)
                {
                    let _ = authorizer.set(existing);
                }
                return Ok(SelectedResolutionMountInventoryOutcome::Ready(Box::new(
                        SelectedResolutionMountInventory {
                            textual_hazards: OnceCell::new(),
                            rust_reason_coordinates: RefCell::default(),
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
                            rust_config_reads: RefCell::new(None),
                            rust_configuration_preparation: RefCell::new(None),
                            rust_membership_memo: RefCell::new(None),
                            cancellation: cancellation.clone(),
                            declared_rust_route_recipe: RefCell::new(None),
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
                            python_operation_mutations: Default::default(),
                            python_receiver_rows: RefCell::default(),
                            python_member_role_rows: RefCell::default(),
                            python_module_sites: RefCell::default(),
                            python_unit_metadata: RefCell::default(),
                            path_endpoint_header_memo: RefCell::default(),
                            inventory_revalidation_memo: Cell::new(None),
                            operation_change_stamp: None,
                            stage_family_occupancy: RefCell::default(),
                            published_context_tokens: RefCell::default(),
                            published_context_invalidation_epoch: Cell::new(0),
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
                            authorizer,
                            generic_formals_schema_ready: Cell::new(false),
                            generic_formal_defaults_schema_ready: Cell::new(false),
                            reverse_candidate_keys_schema_ready: Cell::new(false),
                            shared_names: super::resolution::SharedNameTable::new(
                                self.resolution_shared_name_cache().clone(),
                            ),
                            retained_macro_frontier: RefCell::new(conn.take_macro_frontier()),
                            macro_surface_equality: RefCell::new(HashMap::default()),
                            macro_reader_checkin: Cell::new(MacroReaderCheckin::Keep),
                            conn,
                        },
                    )));
            }
            Err(miss_reason) => {
                emit_lookup_reason(miss_reason);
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
            if stamp.main_schema_version == selection_start_stamp.main_schema_version {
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
                    let current_rust_epoch = super::rust_selection_epoch(&tx, selected_snapshots)?;
                    tx.commit()?;
                    Ok((current, stamp, current_rust_epoch))
                });
                let (current, stamp, current_rust_epoch) = match verified {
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
                    StagedSelection::Ready(current)
                        if stamp.main_schema_version
                            == selection_start_stamp.main_schema_version
                            && current.fingerprint == expected_fingerprint
                            && current_rust_epoch == rust_epoch =>
                    {
                        break (staged, Some((stamp, owned_change_baseline, rust_epoch)));
                    }
                    StagedSelection::Ready(_) => {}
                    other => break (other, None),
                }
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
                    python_mutation_memo: Box::default(),
                };
                let mount_rebaser =
                    MountRebaser::for_persisted_mount_count(retained.ready.persisted_mount_count);
                conn.retain_before_checkin();
                #[cfg(any(test, feature = "test-support"))]
                SELECTION_OPEN_COUNTS.with(|cell| {
                    let (fresh, reused) = cell.get();
                    cell.set((fresh + 1, reused));
                });
                let authorizer = OnceCell::new();
                if let Some(existing) =
                    super::connection_authorizer::existing_inventory_observer(&conn)
                {
                    let _ = authorizer.set(existing);
                }
                Ok(SelectedResolutionMountInventoryOutcome::Ready(Box::new(
                    SelectedResolutionMountInventory {
                        textual_hazards: OnceCell::new(),
                        rust_reason_coordinates: RefCell::default(),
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
                        rust_config_reads: RefCell::new(None),
                        rust_configuration_preparation: RefCell::new(None),
                        rust_membership_memo: RefCell::new(None),
                        cancellation: cancellation.clone(),
                        declared_rust_route_recipe: RefCell::new(None),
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
                        python_operation_mutations: Default::default(),
                        python_receiver_rows: RefCell::default(),
                        python_member_role_rows: RefCell::default(),
                            python_module_sites: RefCell::default(),
                        python_unit_metadata: RefCell::default(),
                        path_endpoint_header_memo: RefCell::default(),
                        inventory_revalidation_memo: Cell::new(None),
                        operation_change_stamp: None,
                        stage_family_occupancy: RefCell::default(),
                        published_context_tokens: RefCell::default(),
                        published_context_invalidation_epoch: Cell::new(0),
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
                        authorizer,
                        generic_formals_schema_ready: Cell::new(false),
                        generic_formal_defaults_schema_ready: Cell::new(false),
                        reverse_candidate_keys_schema_ready: Cell::new(false),
                        shared_names: super::resolution::SharedNameTable::new(
                            self.resolution_shared_name_cache().clone(),
                        ),
                        retained_macro_frontier: RefCell::new(conn.take_macro_frontier()),
                        macro_surface_equality: RefCell::new(HashMap::default()),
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
    static BEFORE_MAIN_DRIFT_INVENTORY: RefCell<Option<Box<dyn FnMut()>>> = RefCell::new(None);
    static LOOKUP_REASONS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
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
                language.storage_language(),
                snapshot.lang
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
    if snapshots.values().any(|snapshot| snapshot.lang == "rust") {
        super::fill_selected_rust_units(tx)?;
    }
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
                language.storage_language(),
                language.semantic_language().config_label(),
                language.expected_producer_epoch(),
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
        language_states.push(SelectedResolutionLanguageState::new(
            authority.storage_language.clone(),
            authority.semantic_language,
            authority.workspace_id.clone(),
            authority.generation,
            authority.revision,
            unmasked
                .checked_add(masked)
                .ok_or_else(|| StoreError::new("selected resolution base mount count overflow"))?,
            masked,
            unmasked,
        ));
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
                language.storage_language(),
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
        .any(|language| language.storage_language() == "csharp")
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
        hasher.field("storage_language", language.storage_language().as_bytes());
        hasher.field(
            "semantic_language",
            language.semantic_language().config_label().as_bytes(),
        );
        hasher.field("workspace_id", language.workspace_id().as_bytes());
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
        hasher.field("projection_digest", &mount.projection_digest());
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
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("fixture unavailable: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                panic!("fixture stale: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("fixture cancelled"),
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

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test-only statement profiling on the fixture connection; it records no answer read"
    )]
    #[test]
    fn rust_overlay_delta_is_lazy_and_selection_local() {
        use brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (store, workspace, snapshots) = qualifier_completion_gap_fixture_in_language(
            AnalyzerStore::open_ephemeral().unwrap(),
            Language::Rust,
        );
        let rust = &snapshots["rust"];
        let ws = workspace.0.clone();
        let generation = rust.generation.0;
        let revision = rust.revision;
        store.conn.execute_fixture(move |conn| {
            let blob_id: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,0,0,0,0,0,0,0,1,0,'building')", [blob_id]).unwrap();
            conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)", [blob_id] ).unwrap();
            conn.execute("INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros) VALUES(?1,0,'',1)", [blob_id]).unwrap();
            conn.execute("INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,module_name) VALUES(?1,0,0,'')", [blob_id]).unwrap();
            conn.execute("INSERT INTO source_rust_item_syntax(blob_id,occurrence_id,has_error) VALUES(?1,0,0)", [blob_id]).unwrap();
            conn.execute("INSERT INTO source_rust_item_contexts(blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance) VALUES(?1,0,0,0,0,0,0)", [blob_id]).unwrap();
            conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob_id]).unwrap();
            conn.execute(
                "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES(?1,?2,?3,?4)",
                params![ws, generation, revision, super::super::rust_crates::derivation_identity().as_slice()],
            ).unwrap();
        });
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let open = |masks: &[SelectedResolutionOverlayMask]| match store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                masks,
                &CancellationToken::new(),
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("unavailable {reason:?}, masks={masks:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                panic!("stale {reason:?}, masks={masks:?}")
            }
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("cancelled"),
        };
        let clean = open(&[]);
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let observed = std::sync::Arc::clone(&count);
        let _guard = subscribe_test_statements(
            clean.connection(),
            std::sync::Arc::new(move |_| {
                observed.fetch_add(1, Ordering::Relaxed);
            }),
        );
        assert!(clean.rust_overlay_placement_delta().unwrap().is_none());
        assert_eq!(count.load(Ordering::Relaxed), 0);
        assert!(clean.rust_overlay_delta.get().is_none());
        drop(_guard);
        drop(clean);

        let first = open(&[SelectedResolutionOverlayMask::removal(
            "rust",
            "fixture.rust",
        )]);
        let first_count = std::sync::Arc::new(AtomicUsize::new(0));
        let observed = std::sync::Arc::clone(&first_count);
        let guard = subscribe_test_statements(
            first.connection(),
            std::sync::Arc::new(move |_| {
                observed.fetch_add(1, Ordering::Relaxed);
            }),
        );
        let delta = first
            .rust_overlay_placement_delta()
            .unwrap()
            .expect("selected removal delta");
        let fill_count = first_count.load(Ordering::Relaxed);
        assert!(fill_count > 0);
        let again = first
            .rust_overlay_placement_delta()
            .unwrap()
            .expect("cached delta");
        assert!(std::ptr::eq(delta, again));
        assert_eq!(first_count.load(Ordering::Relaxed), fill_count);
        assert!(first.rust_overlay_delta.get().is_some());
        drop(guard);
        drop(first);
        let second = open(&[]);
        assert!(second.rust_overlay_delta.get().is_none());
        assert!(second.rust_overlay_placement_delta().unwrap().is_none());
        assert!(second.rust_overlay_delta.get().is_none());
    }

    #[test]
    #[hardwon("#13329: replay callers classify the same comparison rows with different predicates")]
    fn replay_admission_empty_key_filters_the_ordered_sql_rows_per_caller() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        selection
            .with_owned_temp_write(|connection| {
                connection.execute_batch(
                    "INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent)
                     VALUES('rust','a.rs','removal'),('rust','z.rs','removal'),('rust','Cargo.toml','removal')",
                )?;
                Ok(())
            })
            .unwrap();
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

        selection
            .with_owned_temp_write(|connection| {
                connection.execute(
                    "DELETE FROM temp.selected_resolution_overlay_masks WHERE persisted_relative_path='Cargo.toml'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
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
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
        selection.begin_stage_read().unwrap();
        selection
            .with_owned_temp_write(|connection| {
                connection.execute(
                    "INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','a.rs','removal')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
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
    fn selected_read_memo_identity_tracks_reader_rebinding_and_retry() {
        use brokk_bifrost_resolution::inventory::SelectedMountInventory;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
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
                panic!("fixture has selected inventory");
            };
            selection
        };
        let selection = open();
        selection.begin_stage_read().unwrap();
        let before = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("pinned reader");
        assert_eq!(
            before,
            selection
                .selected_read_memo_identity()
                .unwrap()
                .expect("pinned reader")
        );
        selection.advance_binding_transaction_epoch();
        let rebound = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("pinned reader");
        assert_ne!(before, rebound);
        assert!(before.same_reader_snapshot(rebound));
        selection.advance_read_snapshot_epoch();
        let snapshot = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("pinned reader");
        assert_ne!(rebound, snapshot);
        assert!(!rebound.same_reader_snapshot(snapshot));
        selection.note_scope_narrowed(&[[1; 32]]);
        let scoped = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("pinned reader");
        assert_ne!(snapshot, scoped);
        assert!(snapshot.same_reader_snapshot(scoped));
        selection.note_stage_content_commit();
        let content = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("pinned reader");
        assert_ne!(scoped, content);
        selection
            .stage_direct_write_epoch
            .set(selection.stage_direct_write_epoch.get() + 1);
        let written = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("pinned reader");
        assert_ne!(content, written);
        selection.end_stage_read().unwrap();
        drop(selection);
        let retry = open();
        retry.begin_stage_read().unwrap();
        assert_ne!(
            before,
            retry
                .selected_read_memo_identity()
                .unwrap()
                .expect("fresh pinned reader"),
            "a pooled/reopened reader has a distinct owner-minted authority"
        );
        retry.end_stage_read().unwrap();
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: deliberate rollback exercises reader continuity, not an answer read"
    )]
    fn owner_memo_identity_pins_current_publication_and_observes_rollback() {
        use brokk_bifrost_resolution::inventory::SelectedMountInventory;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let cancellation = CancellationToken::new();
        let open = || {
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
                panic!("fixture has selected inventory");
            };
            selection
        };
        let selection = open();
        store.advance_data_version_for_test();
        selection.begin_stage_read().unwrap();
        let pinned = selection
            .selected_read_memo_identity()
            .unwrap()
            .expect("unrelated publication leaves selected authority current");
        assert_eq!(
            Some(pinned),
            selection.selected_read_memo_identity().unwrap()
        );
        assert!(matches!(
            selection.revalidate(&cancellation).unwrap(),
            SelectedResolutionRevalidationOutcome::Current
        ));
        selection.connection().execute_batch("ROLLBACK").unwrap();
        // Do NOT call observe_lost_read_snapshot first: mint/hit validation
        // itself must notice the real SQLite continuity loss.
        assert!(selection.selected_read_memo_identity().unwrap().is_none());
        selection.end_stage_read().unwrap();
        drop(selection);
        let retry = open();
        retry.begin_stage_read().unwrap();
        let rebound = retry
            .selected_read_memo_identity()
            .unwrap()
            .expect("fresh acquisition pins the same selected authority");
        assert_ne!(
            pinned, rebound,
            "pooled reader reacquisition cannot reuse the old entry"
        );
        retry.end_stage_read().unwrap();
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
        let content = SelectedResolutionContentMountRequest::new(
            witness.clone(),
            WorkspaceFileRow {
                rel_path: fixture_path,
                blob_oid: key.oid,
                decision: None,
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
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
        old.field("projection_digest", &mount.projection_digest());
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
        qualifier_completion_gap_fixture_with_source(store, language, false)
    }

    /// Add a complete Python source publication for readers that require it.
    #[cfg(test)]
    pub(crate) fn qualifier_completion_gap_fixture_with_source(
        store: AnalyzerStore,
        language: Language,
        python_source: bool,
    ) -> (AnalyzerStore, WorkspaceId, WorkspaceSnapshots) {
        qualifier_completion_gap_fixture_with_source_identity(store, language, python_source, None)
    }

    #[cfg(test)]
    fn qualifier_completion_gap_fixture_with_source_identity(
        store: AnalyzerStore,
        language: Language,
        python_source: bool,
        rust_identity: Option<
            brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
        >,
    ) -> (AnalyzerStore, WorkspaceId, WorkspaceSnapshots) {
        assert!(!python_source || language == Language::Python);
        assert!(rust_identity.is_none() || language == Language::Rust);
        let source_identity = python_source.then(|| {
            brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(language)
        });
        let metadata_identity = source_identity.or(rust_identity);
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
            tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,python_source_version) VALUES(?1,?2,0,'',0,0,0,0,0,0,0,0,1,?3,?4)", params![blob_id,storage_language,metadata_identity.map(|identity| identity.facts_version),python_source.then_some(1)]).unwrap();
            if let Some(identity) = source_identity {
                let _owner = super::super::sealed_families::Scope::new(
                    &tx, super::super::sealed_families::Owner::SourceFacts,
                );
                tx.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,0,0,0,0,0,0,0,1,0,'building')", params![blob_id,identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())]).unwrap();
                tx.execute("INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles,role_coverage) VALUES(?1,jsonb('[]'),jsonb('[]'),jsonb('[]'),jsonb('[]'))", [blob_id]).unwrap();
                tx.execute("INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)", [blob_id]).unwrap();
                tx.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob_id]).unwrap();
            }
            assert!(insert_prepared_bundle_tx(&tx, blob_id, storage_language, &bundle, &mut Default::default(), &CancellationToken::new()).unwrap());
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
    #[hardwon("#16766: selected Rust reads admitted foreign structural witnesses")]
    #[hardwon(
        "#16766: module walk admission used different snapshots and called retired publications corrupt"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: the selected module-walk reader is not yet migrated to SelectedRead"
    )]
    fn rust_selected_reads_require_current_source_format() {
        use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;
        let identity = structural_format_identity(Language::Rust);
        for case in ["current", "foreign", "malformed"] {
            let foreign = case == "foreign";
            let actual = if foreign {
                let tag = brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::TOKENIZED_MARKER;
                let global = if identity.witness.is_some() {
                    identity.facts_version - tag
                } else {
                    identity.facts_version
                };
                let witness = if identity.witness == Some([0x5a; 32]) {
                    [0x5b; 32]
                } else {
                    [0x5a; 32]
                };
                brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::new(
                    global,
                    Some(witness),
                )
            } else {
                identity
            };
            let (store, workspace, snapshots) =
                qualifier_completion_gap_fixture_with_source_identity(
                    AnalyzerStore::open_ephemeral().unwrap(),
                    Language::Rust,
                    false,
                    Some(actual),
                );
            let witness = actual.witness.map(|w| w.to_vec());
            store.conn.execute_fixture(move |conn| {
                let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
                conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,0,0,0,0,0,0,0,1,0,'building')", params![blob, actual.facts_version, witness]).unwrap();
                conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)", [blob] ).unwrap();
                conn.execute("INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros) VALUES(?1,0,'',1)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,module_name) VALUES(?1,0,0,'')", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_syntax(blob_id,occurrence_id,has_error) VALUES(?1,0,0)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_contexts(blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance) VALUES(?1,0,0,0,0,0,0)", [blob]).unwrap();
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
            });
            if case == "malformed" {
                store.conn.execute_fixture(|conn| {
                    conn.execute_batch("DROP TRIGGER source_fact_manifests_declared_fields_are_immutable; UPDATE source_fact_manifests SET structural_format_identity=x'01';").unwrap();
                });
            }
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                    &[],
                    &CancellationToken::new(),
                )
                .unwrap()
            else {
                panic!("fixture must produce selected inventory")
            };
            let oid = Oid::from_str("0000000000000000000000000000000000000001").unwrap();
            assert_eq!(
                selection.rust_fact_blob_published(oid).unwrap(),
                case == "current"
            );
            assert_eq!(
                selection.rust_root_has_parse_error(oid).unwrap(),
                (case == "current").then_some(false)
            );
            let attributes = selection.rust_inner_attributes(oid);
            if case == "current" {
                assert!(attributes.unwrap().is_empty());
            } else {
                assert!(attributes.unwrap_err().is_missing_required_source_facts());
            }
            let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust");
            assert!(selection.connection().is_autocommit());
            let walk = super::super::read_rust_module_walk_facts_with_progress(
                selection.connection(),
                &key,
                &mut |_| {
                    assert!(!selection.connection().is_autocommit());
                    Ok(())
                },
            );
            assert!(selection.connection().is_autocommit());
            match case {
                "current" => {
                    assert!(walk.is_ok());
                    let transaction = selection.connection().unchecked_transaction().unwrap();
                    assert!(
                        super::super::read_rust_module_walk_facts_with_progress(
                            &transaction,
                            &key,
                            &mut |_| {
                                assert!(!transaction.is_autocommit());
                                Ok(())
                            },
                        )
                        .is_ok()
                    );
                    assert!(!transaction.is_autocommit());
                    transaction.commit().unwrap();
                    selection.begin_stage_read().unwrap();
                    selection.pause_stage_read().unwrap();
                    {
                        let _lease = selection.source_fact_read_lease().unwrap();
                        assert!(!selection.connection().is_autocommit());
                    }
                    assert!(selection.connection().is_autocommit());
                    assert!(selection.stage_paused.get());
                    selection.resume_stage_read().unwrap();
                    selection.end_stage_read().unwrap();
                    // A later epoch rotation retires the sealed publication;
                    // it is unavailable, not corrupt.
                    let key = key.clone();
                    let error = store.conn.execute_fixture(move |conn| {
                        conn.execute(
                            "UPDATE analysis_epochs SET generation = generation + 1 WHERE lang = 'rust'",
                            [],
                        )
                        .unwrap();
                        super::super::read_rust_module_walk_facts_with_progress(
                            conn,
                            &key,
                            &mut |_| Ok(()),
                        )
                        .expect_err("a retired publication must not be read")
                    });
                    assert!(error.is_missing_required_source_facts(), "{error}");
                }
                "foreign" => {
                    let error = walk.expect_err("foreign module walk must be unavailable");
                    assert!(error.is_missing_required_source_facts(), "{error}");
                }
                "malformed" => {
                    let error = walk.expect_err("malformed format must be corrupt");
                    assert!(error.is_corrupt(), "{error}");
                }
                _ => unreachable!(),
            }
        }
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
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: harmless Main drift made every private scope reset rescan all mounts"
    )]
    fn scope_reset_after_main_drift_rejects_old_bindings() {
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
            panic!("fixture must open a selected inventory")
        };
        let meter =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::RustProducerMeter::new());
        let _meter = meter.install();
        store.advance_data_version_for_test();
        assert!(matches!(
            selection.revalidate(&cancellation).unwrap(),
            SelectedResolutionRevalidationOutcome::Current
        ));
        selection.begin_stage_read().unwrap();
        let original_scope = selection.scope_identity();
        let original = selection.reader_binding().unwrap();
        assert!(original.proves_main_selection());
        assert!(selection.derivation_read_still_bound(&original));
        for _ in 0..3 {
            selection.narrow_scope_mounts(&[[1; 32]]).unwrap();
            assert_ne!(selection.scope_identity(), original_scope);
            assert!(!selection.derivation_read_still_bound(&original));
            selection.reset_scope_mounts().unwrap();
            assert_eq!(selection.scope_identity(), original_scope);
            assert!(!selection.derivation_read_still_bound(&original));
            assert_ne!(selection.reader_binding().unwrap(), original);
            assert!(matches!(
                selection.revalidate(&cancellation).unwrap(),
                SelectedResolutionRevalidationOutcome::Current
            ));
        }
        let scoped = meter.admission_performed();
        assert_eq!(scoped.full_revalidations, 1);
        assert_eq!(scoped.certificate_invalidations, 0);
        assert_eq!(scoped.scope_narrows, 3);
        assert_eq!(scoped.scope_resets, 3);
        selection
            .with_owned_temp_write(|conn| {
                conn.execute_batch(RESET_SELECTED_RESOLUTION_SCOPE_SQL)?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            selection.revalidate(&cancellation).unwrap(),
            SelectedResolutionRevalidationOutcome::Current
        ));
        selection.end_stage_read().unwrap();
        let admitted = meter.admission_performed();
        assert_eq!(admitted.full_revalidations, 2);
        assert_eq!(admitted.certificate_invalidations, 1);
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
        "#15384+#11698: request inventory roster reuse cannot outlive its snapshot or suppress raw attribution"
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
                if sql.contains("FROM temp.selected_rust_roster_bindings binding") {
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
             (workspace_id,lang,generation,unit_key,valid_from,summary_id)
             VALUES (?1,'rust',?2,?3,?4,1)",
                params![workspace.0, snapshot.generation.0, unit, snapshot.revision],
            )
            .unwrap();
        writer.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts
             (summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete,broad_partial_scope,workspace_root_dir)
             VALUES (1,'lib','fixture','2021','std',jsonb('[]'),1,0,1,'manifest','src')",
            [],
        ).unwrap();
        for roster in ["cargo", "detached"] {
            writer
                .execute(
                    "INSERT INTO rust_unit_manifest_binding_receipts
                     (workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete)
                     VALUES (?1,'rust',?2,?3,?4,?5,1)",
                    params![
                        workspace.0,
                        snapshot.generation.0,
                        snapshot.revision,
                        roster,
                        rust_unit_summary_derivation_identity().as_slice()
                    ],
                )
                .unwrap();
        }
        writer
            .execute(
                "INSERT INTO rust_unit_manifest_bindings
                 (workspace_id,lang,generation,unit_key,valid_from,eligible)
                 VALUES (?1,'rust',?2,?3,?4,1)",
                params![workspace.0, snapshot.generation.0, unit, snapshot.revision],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO rust_summary_coordinate_families VALUES (1,'placement_impl',?1)",
                [
                    crate::analyzer::store::surface_relations::surface_list_digest("rust")
                        .as_slice(),
                ],
            )
            .unwrap();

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
                        discovery_complete: true,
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

        let roster_runs = super::super::rust_roster_state_runs;
        let ask_operation = |operation| match operation {
            0 => {
                selection.rust_selected_units_known(snapshot).unwrap();
            }
            1 => {
                selection.rust_unit_availability(snapshot, &unit).unwrap();
            }
            2 => {
                selection
                    .rust_file_unit_availability(snapshot, "src/f0.rs")
                    .unwrap();
            }
            3 => {
                selection
                    .rust_file_unit_availability_all(snapshot, "src/f0.rs")
                    .unwrap();
            }
            4 => {
                assert!(
                    selection
                        .rust_unit_inputs(snapshot, &[8; 32])
                        .unwrap()
                        .is_none()
                );
            }
            5 => {
                selection
                    .rust_name_unit_availability(snapshot, "fixture")
                    .unwrap();
            }
            _ => unreachable!(),
        };
        let all_six = || {
            for operation in 0..6 {
                ask_operation(operation);
            }
        };
        let before_roster = roster_runs();
        all_six();
        assert!(
            roster_runs() >= before_roster + 3,
            "autocommit reads the roster for operations requiring it"
        );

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
        for operation in 0..6 {
            *selection.rust_membership_memo.borrow_mut() = None;
            let before_roster = roster_runs();
            ask_operation(operation);
            assert_eq!(
                roster_runs(),
                before_roster + 1,
                "operation {operation} enters the pinned roster memo"
            );
        }
        *selection.rust_membership_memo.borrow_mut() = None;
        let before_roster = roster_runs();
        all_six();
        all_six();
        assert_eq!(
            roster_runs(),
            before_roster + 1,
            "all six share one verified roster in the pinned read"
        );
        *selection.rust_membership_memo.borrow_mut() = None;
        check_paths(false);
        assert_eq!(
            selection.rust_selected_units_known(snapshot).unwrap(),
            RustSelectedUnitsPublication::Published {
                discovery_complete: true,
                partial: Vec::new()
            },
        );

        let observer = Arc::new(Observer::default());
        {
            let _frame = enter_frame(observer.clone());
            let before_roster = roster_runs();
            all_six();
            assert!(
                roster_runs() >= before_roster + 3,
                "unattributed capture reads live"
            );
            observer.0.store(0, Ordering::Relaxed);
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
        let before_roster = roster_runs();
        all_six();
        assert!(
            roster_runs() >= before_roster + 3,
            "paused read observes the writer commit"
        );
        let before = runs();
        assert_eq!(
            ask(&paths[0]),
            RustSelectedUnitsPublication::Published {
                discovery_complete: true,
                partial: vec![unit]
            }
        );
        assert_eq!(
            ask(&paths[1]),
            RustSelectedUnitsPublication::Published {
                discovery_complete: true,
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
        struct ResetIdentity;
        impl Drop for ResetIdentity {
            fn drop(&mut self) {
                super::super::rust_crates::set_derivation_identity(None);
            }
        }
        let _reset_identity = ResetIdentity;
        let before_roster = roster_runs();
        super::super::rust_crates::set_derivation_identity(Some([0x91; 32]));
        assert!(matches!(
            selection.rust_selected_units_known(snapshot).unwrap(),
            RustSelectedUnitsPublication::Unpublished(_)
        ));
        assert_eq!(
            roster_runs(),
            before_roster + 1,
            "identity override requires a fresh roster check"
        );
        super::super::rust_crates::set_derivation_identity(None);
        assert!(matches!(
            selection.rust_selected_units_known(snapshot).unwrap(),
            RustSelectedUnitsPublication::Published { .. }
        ));
        assert_eq!(roster_runs(), before_roster + 2);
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
        // Even if an obsolete slot survives a late cleanup, a new binding
        // cannot observe its value.
        *selection.rust_configuration_preparation.borrow_mut() = Some((
            super::super::reader_binding::ReaderBinding::unestablished(),
            Box::new(Some(7usize)),
        ));
        assert_eq!(
            selection
                .with_rust_configuration_preparation(&first, |value: &mut Option<usize>| *value)
                .unwrap(),
            None
        );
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

    #[test]
    fn rust_configuration_slot_read_loss_refuses_outer_result_and_preserves_new_fence() {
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
            panic!("fixture must have a selected inventory");
        };
        selection.begin_stage_read().unwrap();
        let first = selection.derivation_reader_binding().unwrap();
        let mut outer_result = None;
        let answer = selection
            .with_rust_configuration_preparation_slot(|| Box::new(1usize), &mut |erased| {
                *erased.downcast_mut::<usize>().unwrap() = 99;
                selection.pause_stage_read().unwrap();
                selection.resume_stage_read().unwrap();
                let new_binding = selection.derivation_reader_binding().unwrap();
                assert_ne!(first, new_binding);
                selection
                    .with_rust_configuration_preparation_slot(|| Box::new(2usize), &mut |nested| {
                        *nested.downcast_mut::<usize>().unwrap() = 42
                    })
                    .unwrap();
                outer_result = Some(99usize);
            })
            .map(|()| outer_result);
        assert!(
            answer.is_err(),
            "an outer result from the invalidated fence must not be used"
        );
        let mut current = None;
        selection
            .with_rust_configuration_preparation_slot(|| Box::new(3usize), &mut |erased| {
                current = Some(*erased.downcast_mut::<usize>().unwrap())
            })
            .unwrap();
        assert_eq!(current, Some(42), "the new-fence nested value wins");
        selection.end_stage_read().unwrap();
    }

    #[test]
    fn rust_configuration_slot_nested_visit_keeps_inner_preparation() {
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
            panic!("fixture must have a selected inventory");
        };
        selection.begin_stage_read().unwrap();
        selection
            .with_rust_configuration_preparation_slot(|| Box::new(1usize), &mut |_| {
                selection
                    .with_rust_configuration_preparation_slot(|| Box::new(2usize), &mut |nested| {
                        *nested.downcast_mut::<usize>().unwrap() = 42
                    })
                    .unwrap();
            })
            .unwrap();
        let mut current = None;
        selection
            .with_rust_configuration_preparation_slot(|| Box::new(3usize), &mut |erased| {
                current = Some(*erased.downcast_mut::<usize>().unwrap())
            })
            .unwrap();
        assert_eq!(current, Some(42));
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
            _inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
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
            _inventory: &dyn brokk_bifrost_resolution::inventory::SelectedMountInventory,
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
        ) -> std::result::Result<
            Vec<String>,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        > {
            Ok(Vec::new())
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
    #[expect(
        clippy::disallowed_methods,
        reason = "#16325: test exercises mutation fences and their raw connection"
    )]
    fn rust_reason_coordinates_follow_mount_mutation_and_rollback() {
        use super::super::resolution_operation::rust_reason_identity::normalize_blob_for_identity;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.begin_operation_reads();
        let conn = selection.connection();
        let blob: i64 = conn.query_row("SELECT blob_id FROM temp.selected_resolution_mounts WHERE persisted_relative_path='fixture.go'", [], |r| r.get(0)).unwrap();
        let coordinate = || {
            normalize_blob_for_identity(conn, selection.rust_reason_coordinates(), blob, None)
                .unwrap()
                .to_json()
        };
        assert!(coordinate()["paths"].to_string().contains("fixture.go"));
        selection
            .with_schema_mutation(drop_selected_mount_guards_for_test)
            .unwrap();
        selection
            .with_schema_mutation(|c| Ok(c.execute_batch("SAVEPOINT coordinates_probe")?))
            .unwrap();
        selection.with_owned_temp_write(|c| { c.execute("DELETE FROM temp.selected_resolution_mounts WHERE persisted_relative_path='fixture.go'", [])?; Ok(()) }).unwrap();
        assert!(!coordinate()["paths"].to_string().contains("fixture.go"));
        selection
            .with_schema_mutation(|c| {
                Ok(c.execute_batch("ROLLBACK TO coordinates_probe; RELEASE coordinates_probe")?)
            })
            .unwrap();
        assert!(coordinate()["paths"].to_string().contains("fixture.go"));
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
    #[brokk_bifrost_test_macros::hardwon(
        "#15495: with_context_publication_transaction must not conceal scratch-table trigger or in-tx DDL side-effects"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn context_publication_transaction_gates_scratch_trigger_and_ddl_side_effects() {
        // Case A: pre-existing TEMP trigger on selected_resolution_contexts
        // installed via with_schema_mutation mutates selected_resolution_mounts
        // during with_context_publication_transaction, then is dropped.
        // The transaction must NOT preserve selection_schema_loan, must NOT
        // credit context_publication_tx_commits, and must NOT absorb the
        // trigger's row changes into committed_request_changes.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            let fresh_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());

            selection
                .with_schema_mutation(|connection| {
                    drop_selected_mount_guards_for_test(connection)?;
                    connection.execute_batch(
                        "CREATE TEMP TRIGGER probe_ctx_mutates_mounts
                         AFTER INSERT ON selected_resolution_contexts
                         BEGIN
                           DELETE FROM selected_resolution_mounts;
                         END;",
                    )?;
                    Ok(())
                })
                .unwrap();

            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();

            let prims = selection.mutation_primitives();
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case A: context publication with scratch trigger must not preserve selection_schema_loan"
            );
            assert_eq!(
                prims.context_publication_tx_commits, 0,
                "Case A: untrusted context publication must not credit context_publication_tx_commits"
            );
            assert_eq!(prims.temp_tx_commits, 1);
            assert!(
                selection.read_change_stamp().unwrap().unowned_changes > 0,
                "Case A: untrusted context publication must not absorb trigger row changes into committed_request_changes"
            );
            assert!(
                !selection
                    .retained()
                    .is_current(selection.connection())
                    .unwrap(),
                "Case A: poisoned retained selection must not report is_current"
            );

            // Even after dropping the trigger, stale memos must not replay.
            selection
                .with_schema_mutation(|connection| {
                    connection.execute_batch("DROP TRIGGER temp.probe_ctx_mutates_mounts")?;
                    Ok(())
                })
                .unwrap();
            let warm_after = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
            let fresh_after = fresh_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap();
            assert!(fresh_after.is_none());
            assert_eq!(
                warm_after, fresh_after,
                "Case A: stale selection-stable memo must not replay after trigger-mutated context publication"
            );
            selection.end_stage_read().unwrap();
        }

        // Case B: out-of-band TEMP trigger on selected_resolution_context_paths
        // installed WITHOUT with_schema_mutation while begin_operation_reads()
        // and selection_schema_loan are both warm.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            let fresh_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());

            // Bypass with_schema_mutation so temp_ddl_epoch and the cached
            // operation_change_stamp remain unchanged while temp.schema_version moves.
            drop_selected_mount_guards_for_test(selection.connection()).unwrap();
            selection
                .connection()
                .execute_batch(
                    "CREATE TEMP TRIGGER probe_ctx_paths_mutates_mounts
                     AFTER INSERT ON selected_resolution_context_paths
                     BEGIN
                       DELETE FROM selected_resolution_mounts;
                     END;",
                )
                .unwrap();

            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_context_paths(
                             context_id, host_ordinal, path, start_node, end_node, body
                         ) VALUES(?1, 0, 0, 1, 1, jsonb('[]'))",
                        [context_id],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();

            let prims = selection.mutation_primitives();
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case B: out-of-band scratch trigger must invalidate selection_schema_loan"
            );
            assert_eq!(
                prims.context_publication_tx_commits, 0,
                "Case B: out-of-band scratch trigger must block context_publication_tx_commits credit"
            );
            assert!(
                selection.read_change_stamp().unwrap().unowned_changes > 0,
                "Case B: out-of-band scratch trigger row changes must stay unowned"
            );
            assert!(
                !selection
                    .retained()
                    .is_current(selection.connection())
                    .unwrap(),
                "Case B: poisoned retained selection must not report is_current"
            );
            let warm_after = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
            let fresh_after = fresh_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap();
            assert!(fresh_after.is_none());
            assert_eq!(
                warm_after, fresh_after,
                "Case B: warm read must not replay stale memo after out-of-band trigger mutation"
            );
            selection.end_stage_read().unwrap();
        }

        // Case C: in-transaction CREATE TEMP TRIGGER + INSERT + DROP TRIGGER
        // inside with_context_publication_transaction while selection_schema_loan
        // and operation_change_stamp are warm and clean before entry.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            let fresh_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());

            let ddl_before = selection.mutation_primitives().temp_ddl_epoch;
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    drop_selected_mount_guards_for_test(connection)?;
                    connection.execute_batch(
                        "CREATE TEMP TRIGGER probe_in_tx_ctx_mutates_mounts
                         AFTER INSERT ON selected_resolution_contexts
                         BEGIN
                           DELETE FROM selected_resolution_mounts;
                         END;",
                    )?;
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection.execute_batch("DROP TRIGGER temp.probe_in_tx_ctx_mutates_mounts")?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();

            let prims = selection.mutation_primitives();
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case C: in-transaction DDL must invalidate selection_schema_loan"
            );
            assert!(
                prims.temp_ddl_epoch > ddl_before,
                "Case C: in-transaction DDL must advance temp_ddl_epoch"
            );
            assert_eq!(
                prims.context_publication_tx_commits, 0,
                "Case C: in-transaction DDL must block context_publication_tx_commits credit"
            );
            assert!(
                selection.read_change_stamp().unwrap().unowned_changes > 0,
                "Case C: in-transaction trigger row changes must stay unowned"
            );
            assert!(
                !selection
                    .retained()
                    .is_current(selection.connection())
                    .unwrap(),
                "Case C: poisoned retained selection must not report is_current"
            );
            let warm_after = warm_read.mount_by_path(Language::Go, "fixture.go").unwrap();
            let fresh_after = fresh_read
                .mount_by_path(Language::Go, "fixture.go")
                .unwrap();
            assert!(fresh_after.is_none());
            assert_eq!(
                warm_after, fresh_after,
                "Case C: warm read must not replay stale memo after in-tx create/fire/drop trigger"
            );
            selection.end_stage_read().unwrap();
        }

        // Case D: warm selection_schema_loan + begin_operation_reads() followed
        // by raw unaccounted TEMP DDL (CREATE TEMP TRIGGER) committed inside a
        // macro-frontier capability savepoint must invalidate the warm loan and
        // operation_change_stamp so subsequent reads see the active scratch
        // trigger and refuse to seed or replay selection-stable memos.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            let fresh_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());
            {
                let mut macro_cap = selection.begin_macro_frontier_staging();
                selection
                    .with_macro_frontier_temp_transaction(&macro_cap, |connection| {
                        drop_selected_mount_guards_for_test(connection)?;
                        connection.execute_batch(
                            "CREATE TEMP TRIGGER probe_cap_scope_mutates_mounts
                             AFTER INSERT ON selected_resolution_scope_mounts
                             BEGIN
                               DELETE FROM selected_resolution_mounts;
                             END;",
                        )?;
                        Ok(SelectedResolutionTempTransaction::Commit(()))
                    })
                    .unwrap();
                macro_cap.commit_clean();
            }
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case D: raw TEMP DDL inside capability savepoint must invalidate warm selection_schema_loan"
            );
            assert!(
                selection.selection_stable_read_epoch().unwrap().is_none(),
                "Case D: scratch trigger committed in capability savepoint must disable selection-stable memos"
            );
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
                "Case D: warm read must not seed or replay memo while capability-created scratch trigger is active"
            );
            selection.end_stage_read().unwrap();
        }

        // Case E: cold selection_schema_loan (None) with warm operation_change_stamp
        // followed by raw unaccounted TEMP DDL committed inside a macro-frontier
        // capability savepoint must still advance temp_ddl_epoch and clear
        // operation_change_stamp so subsequent reads see the active scratch
        // trigger and refuse to seed or replay selection-stable memos (#15709).
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let _ = selection.read_change_stamp().unwrap();
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case E setup: selection_schema_loan must be cold"
            );
            assert!(
                selection
                    .operation_change_stamp
                    .as_ref()
                    .is_some_and(|memo| memo.get().is_some()),
                "Case E setup: operation_change_stamp must be warm"
            );
            let ddl_before = selection.mutation_primitives().temp_ddl_epoch;
            {
                let mut macro_cap = selection.begin_macro_frontier_staging();
                selection
                    .with_macro_frontier_temp_transaction(&macro_cap, |connection| {
                        drop_selected_mount_guards_for_test(connection)?;
                        connection.execute_batch(
                            "CREATE TEMP TRIGGER probe_cold_cap_scope_mutates_mounts
                             AFTER INSERT ON selected_resolution_scope_mounts
                             BEGIN
                               DELETE FROM selected_resolution_mounts;
                             END;",
                        )?;
                        Ok(SelectedResolutionTempTransaction::Commit(()))
                    })
                    .unwrap();
                macro_cap.commit_clean();
            }
            assert!(
                selection.mutation_primitives().temp_ddl_epoch > ddl_before,
                "Case E: raw TEMP DDL inside cold capability savepoint must advance temp_ddl_epoch"
            );
            assert!(
                selection
                    .operation_change_stamp
                    .as_ref()
                    .is_some_and(|memo| memo.get().is_none()),
                "Case E: raw TEMP DDL inside cold capability savepoint must clear operation_change_stamp"
            );
            assert!(
                selection.selection_stable_read_epoch().unwrap().is_none(),
                "Case E: scratch trigger committed in cold capability savepoint must disable selection-stable memos"
            );
            selection.end_stage_read().unwrap();
        }

        // Case F: TEMP DDL on an unrelated scratch table executed through the
        // production schema-mutation boundary (`with_schema_mutation`, statically
        // enforced by `schema_mutation_boundary_tests`) before entering
        // `with_context_publication_transaction` while `selection_schema_loan` is
        // warm invalidates `selection_schema_loan` and prevents subsequent
        // selection-stable reads from replaying stale memos even after a clean
        // context publication.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());

            selection
                .with_schema_mutation(|connection| {
                    connection.execute_batch(
                        "CREATE TEMP TRIGGER probe_accounted_scope_trigger
                         AFTER INSERT ON selected_resolution_scope_mounts
                         BEGIN
                           SELECT 1;
                         END;",
                    )?;
                    Ok(())
                })
                .unwrap();

            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case F: with_schema_mutation must invalidate selection_schema_loan"
            );

            // Even after a clean context publication that never touches
            // selected_resolution_scope_mounts, selection-stable memos stay disabled.
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();

            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case F: clean context publication must not restore an invalidated selection_schema_loan"
            );
            assert!(
                selection.selection_stable_read_epoch().unwrap().is_none(),
                "Case F: scratch trigger on selected_resolution_scope_mounts must disable selection-stable memos"
            );
            selection.end_stage_read().unwrap();
        }

        // Case G: on a trigger-free connection (including when the observer is
        // already installed from an earlier clean publication so MODE_IDLE skips
        // inspection), a non-context write statement prepared and cached BEFORE
        // entering with_context_publication_transaction and reused inside the
        // publication closure must still be audited by the dry-run re-audit and
        // rejected as untrusted (cannot conceal scratch/mount writes behind
        // context_publication_tx_commits or account_committed_request_changes).
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            // Warm the observer via an initial clean publication so the second
            // publication exercises the warm-observer reuse path (no install expiry).
            let warm_ctx = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [warm_ctx],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                1
            );
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());

            // Pre-prepare and cache a non-context write in MODE_IDLE on a
            // trigger-free connection with an already-installed observer.
            const CACHED_SCOPE_WRITE: &str = "INSERT OR IGNORE INTO temp.selected_resolution_scope_mounts(mount_ordinal) VALUES(?1)";
            {
                let _stmt = selection
                    .connection()
                    .prepare_cached(CACHED_SCOPE_WRITE)
                    .unwrap();
            }

            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection
                        .prepare_cached(CACHED_SCOPE_WRITE)?
                        .execute([999_999_i64])?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();

            let prims = selection.mutation_primitives();
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case G: reused pre-prepared non-context write must invalidate selection_schema_loan"
            );
            assert_eq!(
                prims.context_publication_tx_commits, 1,
                "Case G: reused pre-prepared non-context write must block additional context_publication_tx_commits credit"
            );
            assert!(
                selection.read_change_stamp().unwrap().unowned_changes > 0,
                "Case G: reused pre-prepared non-context write must stay unowned"
            );
            selection.end_stage_read().unwrap();
        }

        // Case H: a TEMP DDL statement prepared in MODE_IDLE BEFORE entering a
        // MacroFrontier capability savepoint (even when the observer was already
        // installed so no install-time expiration fires) and executed inside the
        // savepoint must still be caught at use time by dry-run re-audit,
        // advance temp_ddl_epoch, invalidate selection_schema_loan, and prevent
        // stale memo replay.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            // Warm the observer via a clean capability savepoint so pre_prepared_ddl
            // is prepared while the observer is already installed in MODE_IDLE.
            {
                let mut warm_cap = selection.begin_macro_frontier_staging();
                selection
                    .with_macro_frontier_temp_transaction(&warm_cap, |_connection| {
                        Ok(SelectedResolutionTempTransaction::Commit(()))
                    })
                    .unwrap();
                warm_cap.commit_clean();
            }
            let services = CountingSelectionServices::default();
            let warm_read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                warm_read
                    .mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());

            let mut pre_prepared_ddl = selection
                .connection()
                .prepare(
                    "CREATE TEMP TRIGGER probe_preprepared_cap_trigger
                     AFTER INSERT ON selected_resolution_scope_mounts
                     BEGIN
                       SELECT 1;
                     END;",
                )
                .unwrap();
            let _ = selection.read_change_stamp().unwrap();

            let ddl_before = selection.mutation_primitives().temp_ddl_epoch;
            {
                let mut macro_cap = selection.begin_macro_frontier_staging();
                selection
                    .with_macro_frontier_temp_transaction(&macro_cap, |_connection| {
                        pre_prepared_ddl.execute([])?;
                        Ok(SelectedResolutionTempTransaction::Commit(()))
                    })
                    .unwrap();
                macro_cap.commit_clean();
            }
            drop(pre_prepared_ddl);

            assert!(
                selection.mutation_primitives().temp_ddl_epoch > ddl_before,
                "Case H: pre-prepared TEMP DDL executed in capability savepoint must advance temp_ddl_epoch"
            );
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case H: pre-prepared TEMP DDL executed in capability savepoint must invalidate selection_schema_loan"
            );
            assert!(
                selection.selection_stable_read_epoch().unwrap().is_none(),
                "Case H: pre-prepared TEMP trigger executed in capability savepoint must disable selection-stable memos"
            );
            selection.end_stage_read().unwrap();
        }

        // Case I: dry-run re-audit of unverified SQL must deny disallowed
        // prepare-time PRAGMAs (such as `busy_timeout`) so re-auditing a
        // 100 -> 200 -> 100 sequence never reapplies 200 to the connection.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let original_timeout: i64 = selection
                .connection()
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                .unwrap();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute_batch(
                        "PRAGMA busy_timeout = 100;
                         PRAGMA busy_timeout = 200;
                         PRAGMA busy_timeout = 100;",
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            let timeout_after: i64 = selection
                .connection()
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                .unwrap();
            assert_eq!(
                timeout_after, 100,
                "Case I: dry-run SQL re-audit must not reapply PRAGMA busy_timeout = 200"
            );
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                0,
                "Case I: mutating PRAGMA inside context publication must remain untrusted"
            );
            selection
                .connection()
                .execute_batch(&format!("PRAGMA busy_timeout = {original_timeout};"))
                .unwrap();
            selection.end_stage_read().unwrap();
        }

        // Case J: a callback that rolls back to the wrapper's savepoint and
        // then returns Commit discarded its context rows, while SQLite's
        // change count still includes them; the publication must not be
        // credited and must not preserve selection_schema_loan.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                read.mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            assert!(selection.selection_schema_loan.get().is_some());
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection.execute_batch(&format!("ROLLBACK TO {TEMP_WRITE_SAVEPOINT}"))?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            let rows: i64 = selection
                .connection()
                .query_row(
                    "SELECT count(*) FROM temp.selected_resolution_contexts WHERE context_id = ?1",
                    [context_id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(rows, 0, "Case J: the callback's rollback discarded the row");
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                0,
                "Case J: a publication that rolled back inside its callback must not be credited"
            );
            assert!(
                selection.selection_schema_loan.get().is_none(),
                "Case J: a publication that rolled back inside its callback must drop selection_schema_loan"
            );
            selection.end_stage_read().unwrap();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15495: clean context publication reuses warm selection_schema_loan with zero full scans"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn context_publication_transaction_clean_fast_path_preserves_loan_and_reuses_memo() {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.begin_operation_reads();
        let services = CountingSelectionServices::default();
        let read = super::super::selected_read::SelectedRead::with_inventory(
            &selection,
            Some(&services),
            Some(&services),
            std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
        );
        assert!(
            read.mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_some()
        );
        assert_eq!(services.captures.load(SeqCst), 1);
        assert!(selection.selection_schema_loan.get().is_some());

        // Read-only introspection PRAGMAs that take a table-name argument must
        // not advance out_of_band_ddl_epoch or forfeit clean publication trust.
        {
            let mut stmt = selection
                .connection()
                .prepare("PRAGMA temp.table_info(selected_resolution_contexts)")
                .unwrap();
            let cols = stmt.query_map([], |row| row.get::<_, String>(1)).unwrap();
            assert!(cols.count() > 0);
        }

        let _ = super::super::schema_lease::take_schema_scans_for_test();
        struct SchemaSqlObserver(std::sync::Mutex<Vec<String>>);
        impl brokk_bifrost_core::attribution::StatementObserver for SchemaSqlObserver {
            fn statement(&self, sql: &str) {
                self.0.lock().unwrap().push(sql.to_string());
            }
        }
        let observer = std::sync::Arc::new(SchemaSqlObserver(std::sync::Mutex::new(Vec::new())));
        let context_id = selection.mint_context_token().get();
        {
            let _obs = brokk_bifrost_core::attribution::observe_statements(observer.clone());
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_context_paths(
                             context_id, host_ordinal, path, start_node, end_node, body
                         ) VALUES(?1, 0, 0, 1, 1, jsonb('[]'))",
                        [context_id],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
        }
        let observed = observer.0.lock().unwrap();
        let main_version_queries = observed
            .iter()
            .filter(|sql| sql.contains("main.schema_version"))
            .count();
        let temp_version_queries = observed
            .iter()
            .filter(|sql| sql.contains("temp.schema_version"))
            .count();
        let schema_table_queries = observed
            .iter()
            .filter(|sql| sql.contains("sqlite_schema"))
            .count();
        assert_eq!(
            main_version_queries, 0,
            "clean context publication must execute zero main.schema_version pragmas: {observed:?}"
        );
        assert_eq!(
            schema_table_queries, 0,
            "clean context publication must execute zero sqlite_schema scans: {observed:?}"
        );
        assert_eq!(
            temp_version_queries, 0,
            "clean context publication must execute zero temp.schema_version pragmas: {observed:?}"
        );
        assert_eq!(
            observed.len(),
            4,
            "clean context publication must execute zero extra SQL statements beyond SAVEPOINT/INSERT/INSERT/RELEASE: {observed:?}"
        );

        assert_eq!(
            super::super::schema_lease::take_schema_scans_for_test(),
            0,
            "clean context publication with warm selection_schema_loan must take zero full schema scans"
        );
        assert!(selection.selection_schema_loan.get().is_some());
        let prims = selection.mutation_primitives();
        assert_eq!(prims.temp_tx_commits, 1);
        assert_eq!(prims.context_publication_tx_commits, 1);
        assert_eq!(prims.temp_ddl_epoch, 0);
        assert_eq!(selection.read_change_stamp().unwrap().unowned_changes, 0);
        assert!(
            selection
                .retained()
                .is_current(selection.connection())
                .unwrap()
        );
        assert!(
            read.mount_by_path(Language::Go, "fixture.go")
                .unwrap()
                .is_some()
        );
        assert_eq!(services.captures.load(SeqCst), 1);
        assert_eq!(services.replays.load(SeqCst), 1);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15495: RAII observer mode guard restores observe-only mode after error or panic so later statements and PRAGMAs are never denied"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn observer_mode_restores_to_observe_only_after_error_and_panic() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
        selection.begin_operation_reads();
        assert!(
            selection.authorizer.get().is_none(),
            "fresh inventory must not eagerly attach an authorizer before any guarded transaction"
        );

        // 1. Error inside with_context_publication_transaction restores MODE_IDLE.
        let err: Result<()> = selection.with_context_publication_transaction(|_connection| {
            Err(StoreError::new("synthetic context publication error"))
        });
        assert!(err.is_err());
        let observer = selection
            .authorizer
            .get()
            .expect("first context publication attaches observer");
        assert!(
            observer.is_observe_only(),
            "error inside context publication must restore observe-only mode"
        );
        selection
            .connection()
            .execute_batch("PRAGMA busy_timeout = 150;")
            .expect("PRAGMA busy_timeout must not be denied after context publication error");

        // 2. Panic inside with_context_publication_transaction restores MODE_IDLE.
        let panic_ctx = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = selection.with_context_publication_transaction::<()>(|_connection| {
                panic!("synthetic context publication panic");
            });
        }));
        assert!(panic_ctx.is_err());
        assert!(
            observer.is_observe_only(),
            "panic inside context publication must restore observe-only mode"
        );
        selection
            .connection()
            .execute_batch("PRAGMA busy_timeout = 175;")
            .expect("PRAGMA busy_timeout must not be denied after context publication panic");

        // 3. Panic while in denying MODE_CONTEXT_REAUDIT restores MODE_IDLE.
        let panic_reaudit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = observer.enter_context_reaudit();
            assert!(!observer.is_observe_only());
            assert!(
                selection
                    .connection()
                    .prepare("PRAGMA busy_timeout = 999;")
                    .is_err(),
                "MODE_CONTEXT_REAUDIT must actively deny disallowed prepare-time PRAGMAs"
            );
            panic!("synthetic panic inside MODE_CONTEXT_REAUDIT");
        }));
        assert!(panic_reaudit.is_err());
        assert!(
            observer.is_observe_only(),
            "panic inside MODE_CONTEXT_REAUDIT must restore observe-only mode"
        );
        selection
            .connection()
            .execute_batch("PRAGMA busy_timeout = 125;")
            .expect("PRAGMA busy_timeout must not be denied after MODE_CONTEXT_REAUDIT panic");

        // 4. Panic while in denying MODE_CAPABILITY_REAUDIT restores MODE_IDLE.
        let panic_cap_reaudit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = observer.enter_capability_reaudit();
            assert!(!observer.is_observe_only());
            assert!(
                selection
                    .connection()
                    .prepare("CREATE TEMP TABLE _deny_cap_probe(x INTEGER);")
                    .is_err(),
                "MODE_CAPABILITY_REAUDIT must actively deny disallowed DDL"
            );
            panic!("synthetic panic inside MODE_CAPABILITY_REAUDIT");
        }));
        assert!(panic_cap_reaudit.is_err());
        assert!(
            observer.is_observe_only(),
            "panic inside MODE_CAPABILITY_REAUDIT must restore observe-only mode"
        );

        // 5. Panic inside MacroFrontier capability savepoint restores MODE_IDLE.
        let panic_cap = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let macro_cap = selection.begin_macro_frontier_staging();
            let _ =
                selection.with_macro_frontier_temp_transaction::<()>(&macro_cap, |_connection| {
                    panic!("synthetic capability savepoint panic");
                });
        }));
        assert!(panic_cap.is_err());
        assert!(
            observer.is_observe_only(),
            "panic inside capability savepoint must restore observe-only mode"
        );
        let timeout: i64 = selection
            .connection()
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(timeout, 125);
        selection.end_stage_read().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15495: pooled reader connection carries no leftover observer mode or verdict state across inventory checkin and unrelated readers"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn pooled_connection_carries_no_leftover_observer_mode_or_verdict_state() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        // Force a dirty/untrusted context publication on the pooled reader, then
        // drop the inventory so the physical connection returns to the pool.
        let first_tag = {
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let tag =
                brokk_bifrost_core::cache_db::sql_profile::connection_tag(selection.connection())
                    .expect("pooled reader has connection tag");
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection.execute_batch("PRAGMA busy_timeout = 140;")?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                0
            );
            assert!(
                selection
                    .authorizer
                    .get()
                    .expect("observer attached")
                    .saw_untrusted_context_action()
            );
            selection.end_stage_read().unwrap();
            tag
        };

        // 1. An unrelated reader checking out from the active reader pool
        //    reuses the exact physical connection, sees observe-only mode, and
        //    can run normal PRAGMAs and TEMP operations without denial.
        {
            let reader = store.active_read_conn().unwrap();
            let reader_tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(&reader);
            assert_eq!(
                reader_tag,
                Some(first_tag),
                "active reader pool must reuse the returned physical connection"
            );
            reader
                .execute_batch(
                    "PRAGMA busy_timeout = 160;
                     CREATE TEMP TABLE IF NOT EXISTS _pool_reuse_probe(x INTEGER);
                     INSERT INTO temp._pool_reuse_probe(x) VALUES(1);
                     DROP TABLE temp._pool_reuse_probe;",
                )
                .expect("unrelated pooled reader must not be denied by leftover observer mode");
        }

        // 2. A fresh inventory on the same pooled connection starts clean with
        //    no leftover mode or verdict flags, and clean context publication
        //    commits as trusted.
        {
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            assert_eq!(
                brokk_bifrost_core::cache_db::sql_profile::connection_tag(selection.connection()),
                Some(first_tag)
            );
            let observer = selection
                .authorizer
                .get()
                .expect("reused connection retains its previously attached observer");
            assert!(observer.is_observe_only());
            assert!(!observer.saw_untrusted_context_action());
            assert!(!observer.saw_unaccounted_capability_ddl());
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            let prims = selection.mutation_primitives();
            assert_eq!(
                prims.context_publication_tx_commits, 1,
                "fresh inventory on reused pooled connection must trust clean context publication"
            );
            assert_eq!(selection.read_change_stamp().unwrap().unowned_changes, 0);
            selection.end_stage_read().unwrap();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15495: non-publishing connections install no authorizer, first publication audits pre-prepared statements, and with_schema_mutation does not expire cached statements"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn lazy_observer_install_skips_non_publishing_connections_and_audits_first_publication() {
        // 1. A connection that performs reads and `with_schema_mutation` without
        //    ever entering a context publication or guarded capability savepoint
        //    installs NO authorizer at all.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let services = CountingSelectionServices::default();
            let read = super::super::selected_read::SelectedRead::with_inventory(
                &selection,
                Some(&services),
                Some(&services),
                std::rc::Rc::new(super::super::selected_read::SelectedReadCache::default()),
            );
            assert!(
                read.mount_by_path(Language::Go, "fixture.go")
                    .unwrap()
                    .is_some()
            );
            selection
                .with_schema_mutation(|connection| {
                    connection
                        .execute_batch("CREATE TEMP TABLE IF NOT EXISTS _lazy_probe(x INTEGER);")?;
                    Ok(())
                })
                .unwrap();
            assert!(
                !super::super::connection_authorizer::has_inventory_observer(
                    selection.connection()
                ),
                "non-publishing connection must not install an inventory authorizer"
            );
            assert!(selection.authorizer.get().is_none());

            // Pre-prepare a disallowed non-context write BEFORE the connection's
            // very first context publication, then execute it inside that first
            // publication: the lazy install must fully audit it.
            const CACHED_SCOPE_WRITE: &str = "INSERT OR IGNORE INTO temp.selected_resolution_scope_mounts(mount_ordinal) VALUES(?1)";
            {
                let _stmt = selection
                    .connection()
                    .prepare_cached(CACHED_SCOPE_WRITE)
                    .unwrap();
            }
            assert!(
                !super::super::connection_authorizer::has_inventory_observer(
                    selection.connection()
                ),
                "preparing statements in idle mode must not install an observer"
            );

            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    connection
                        .prepare_cached(CACHED_SCOPE_WRITE)?
                        .execute([888_888_i64])?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();

            assert!(
                super::super::connection_authorizer::has_inventory_observer(selection.connection()),
                "first context publication must lazily attach the observer"
            );
            assert!(
                selection
                    .authorizer
                    .get()
                    .expect("observer attached")
                    .is_observe_only(),
                "observer must return to MODE_IDLE after first publication"
            );
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                0,
                "first publication on a connection must fully audit pre-prepared statements"
            );
            assert!(selection.read_change_stamp().unwrap().unowned_changes > 0);
            selection.end_stage_read().unwrap();
        }

        // 2. Even after an observer IS attached, repeated `with_schema_mutation`
        //    running an idempotent `CREATE TEMP TABLE IF NOT EXISTS` (as in
        //    `rust_reverse_rows`) must NOT expire cached prepared statements.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.execute(
                        "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)",
                        [context_id],
                    )?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert!(super::super::connection_authorizer::has_inventory_observer(
                selection.connection()
            ));
            // Create the table once, then warm a cached SELECT statement.
            selection
                .with_schema_mutation(|connection| {
                    connection.execute_batch(
                        "CREATE TEMP TABLE IF NOT EXISTS _idempotent_gap_probe(x INTEGER);",
                    )?;
                    Ok(())
                })
                .unwrap();
            const CACHED_SELECT: &str = "SELECT count(*) FROM temp.selected_resolution_contexts";
            let reprepares_before = {
                let mut stmt = selection
                    .connection()
                    .prepare_cached(CACHED_SELECT)
                    .unwrap();
                let _: i64 = stmt.query_row([], |row| row.get(0)).unwrap();
                stmt.get_status(rusqlite::StatementStatus::RePrepare)
            };
            // Run idempotent `with_schema_mutation` again (no schema change).
            selection
                .with_schema_mutation(|connection| {
                    connection.execute_batch(
                        "CREATE TEMP TABLE IF NOT EXISTS _idempotent_gap_probe(x INTEGER);",
                    )?;
                    Ok(())
                })
                .unwrap();
            let reprepares_after = {
                let mut stmt = selection
                    .connection()
                    .prepare_cached(CACHED_SELECT)
                    .unwrap();
                let _: i64 = stmt.query_row([], |row| row.get(0)).unwrap();
                stmt.get_status(rusqlite::StatementStatus::RePrepare)
            };
            assert_eq!(
                reprepares_after, reprepares_before,
                "idempotent with_schema_mutation must not expire cached prepared statements"
            );
            selection.end_stage_read().unwrap();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15495: cached context-publication statement catches triggers created out of band or inside a guarded savepoint without end_schema_mutation expiry"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn cached_context_publication_statement_catches_trigger_created_out_of_band_and_in_capability_savepoint()
     {
        const INSERT_CTX: &str =
            "INSERT INTO temp.selected_resolution_contexts(context_id) VALUES(?1)";

        // 1. Cache INSERT_CTX via an initial clean publication (attaching the
        //    observer), create a trigger on `selected_resolution_contexts` out
        //    of band (bypassing with_schema_mutation), then run a second
        //    publication reusing the cached statement: SQLite's SQLITE_SCHEMA
        //    re-prepare + dry-run re-audit must catch the trigger.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let ctx1 = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.prepare_cached(INSERT_CTX)?.execute([ctx1])?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                1
            );
            let (runs_before, reprepares_before) = {
                let stmt = selection.connection().prepare_cached(INSERT_CTX).unwrap();
                (
                    stmt.get_status(rusqlite::StatementStatus::Run),
                    stmt.get_status(rusqlite::StatementStatus::RePrepare),
                )
            };
            assert!(
                runs_before > 0,
                "the initial publication ran the cached statement"
            );

            // Create trigger out of band while in MODE_IDLE.
            selection
                .connection()
                .execute_batch(
                    "CREATE TEMP TRIGGER probe_cached_oob_ctx_trigger
                     AFTER INSERT ON selected_resolution_contexts
                     BEGIN
                       INSERT OR IGNORE INTO selected_resolution_scope_mounts(mount_ordinal)
                       VALUES(777777);
                     END;",
                )
                .unwrap();

            let ctx2 = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    let mut stmt = connection.prepare_cached(INSERT_CTX)?;
                    assert_eq!(stmt.get_status(rusqlite::StatementStatus::Run), runs_before);
                    stmt.execute([ctx2])?;
                    assert!(
                        stmt.get_status(rusqlite::StatementStatus::RePrepare) > reprepares_before
                    );
                    assert!(
                        selection
                            .authorizer
                            .get()
                            .unwrap()
                            .saw_untrusted_context_action()
                    );
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                1,
                "out-of-band trigger on target table must be caught when reusing cached INSERT_CTX"
            );
            assert!(
                selection.read_change_stamp().unwrap().unowned_changes > 0,
                "trigger-induced side effect must remain unowned"
            );
            selection.end_stage_read().unwrap();
        }

        // 2. Same scenario with the trigger created inside a guarded capability
        //    savepoint (`with_macro_frontier_temp_transaction`): both the
        //    capability savepoint and the subsequent publication reusing the
        //    cached statement must catch it.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let ctx1 = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.prepare_cached(INSERT_CTX)?.execute([ctx1])?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                1
            );
            let (runs_before, reprepares_before) = {
                let stmt = selection.connection().prepare_cached(INSERT_CTX).unwrap();
                (
                    stmt.get_status(rusqlite::StatementStatus::Run),
                    stmt.get_status(rusqlite::StatementStatus::RePrepare),
                )
            };
            assert!(
                runs_before > 0,
                "the initial publication ran the cached statement"
            );

            let ddl_before = selection.mutation_primitives().temp_ddl_epoch;
            {
                let mut macro_cap = selection.begin_macro_frontier_staging();
                selection
                    .with_macro_frontier_temp_transaction(&macro_cap, |connection| {
                        connection.execute_batch(
                            "CREATE TEMP TRIGGER probe_cached_cap_ctx_trigger
                             AFTER INSERT ON selected_resolution_contexts
                             BEGIN
                               INSERT OR IGNORE INTO selected_resolution_scope_mounts(mount_ordinal)
                               VALUES(777778);
                             END;",
                        )?;
                        Ok(SelectedResolutionTempTransaction::Commit(()))
                    })
                    .unwrap();
                macro_cap.commit_clean();
            }
            assert!(
                selection.mutation_primitives().temp_ddl_epoch > ddl_before,
                "guarded capability savepoint must catch trigger creation"
            );

            let ctx2 = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    let mut stmt = connection.prepare_cached(INSERT_CTX)?;
                    assert_eq!(stmt.get_status(rusqlite::StatementStatus::Run), runs_before);
                    stmt.execute([ctx2])?;
                    assert!(
                        stmt.get_status(rusqlite::StatementStatus::RePrepare) > reprepares_before
                    );
                    assert!(
                        selection
                            .authorizer
                            .get()
                            .unwrap()
                            .saw_untrusted_context_action()
                    );
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                1,
                "subsequent publication reusing cached INSERT_CTX must catch trigger created in guarded savepoint"
            );
            assert!(selection.read_change_stamp().unwrap().unowned_changes > 0);
            selection.end_stage_read().unwrap();
        }

        // A cached statement can also be re-prepared and executed in idle mode
        // after the trigger is created. Its next execution needs the dry-run
        // audit: there is no further schema change to trigger a re-prepare.
        {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let mut selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection.begin_operation_reads();
            let ctx1 = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    connection.prepare_cached(INSERT_CTX)?.execute([ctx1])?;
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            selection
                .connection()
                .execute_batch(
                    "CREATE TEMP TRIGGER probe_cached_idle_ctx_trigger
                     AFTER INSERT ON selected_resolution_contexts
                     BEGIN
                       INSERT OR IGNORE INTO selected_resolution_scope_mounts(mount_ordinal)
                       VALUES(777779);
                     END;",
                )
                .unwrap();
            let idle_context = selection.mint_context_token().get();
            let (runs_before, reprepares_before) = {
                let mut stmt = selection.connection().prepare_cached(INSERT_CTX).unwrap();
                let previous_reprepares = stmt.get_status(rusqlite::StatementStatus::RePrepare);
                stmt.execute([idle_context]).unwrap();
                let reprepares = stmt.get_status(rusqlite::StatementStatus::RePrepare);
                assert!(reprepares > previous_reprepares);
                (stmt.get_status(rusqlite::StatementStatus::Run), reprepares)
            };
            let context_id = selection.mint_context_token().get();
            selection
                .with_context_publication_transaction(|connection| {
                    let mut stmt = connection.prepare_cached(INSERT_CTX)?;
                    assert_eq!(stmt.get_status(rusqlite::StatementStatus::Run), runs_before);
                    stmt.execute([context_id])?;
                    assert_eq!(
                        stmt.get_status(rusqlite::StatementStatus::RePrepare),
                        reprepares_before
                    );
                    assert!(
                        !selection
                            .authorizer
                            .get()
                            .unwrap()
                            .saw_untrusted_context_action()
                    );
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert!(
                selection
                    .authorizer
                    .get()
                    .unwrap()
                    .saw_untrusted_context_action()
            );
            assert_eq!(
                selection
                    .mutation_primitives()
                    .context_publication_tx_commits,
                1
            );
            selection.end_stage_read().unwrap();
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: scratch-table trigger on selected_resolution_scope_mounts bypassed inventory_revalidation_memo"
    )]
    fn inventory_revalidation_memo_does_not_replay_when_scratch_trigger_mutates_selected_rows() {
        for narrow in [false, true] {
            let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
            let cancellation = CancellationToken::new();
            let selection = open_binding_currency_selection(&store, &workspace, &snapshots);
            selection
                .with_schema_mutation(|connection| {
                    connection.execute_batch(
                        "CREATE TEMP TRIGGER probe_scope_mutates_languages
                         AFTER DELETE ON selected_resolution_scope_mounts
                         BEGIN
                           DELETE FROM selected_resolution_languages;
                         END;",
                    )?;
                    Ok(())
                })
                .unwrap();
            store.advance_data_version_for_test();
            assert!(matches!(
                selection.revalidate(&cancellation).unwrap(),
                SelectedResolutionRevalidationOutcome::Current
            ));
            if narrow {
                selection.narrow_scope_mounts(&[[1; 32]]).unwrap();
            } else {
                selection.reset_scope_mounts().unwrap();
            }
            let outcome = selection.revalidate(&cancellation).unwrap();
            assert!(
                matches!(
                    outcome,
                    SelectedResolutionRevalidationOutcome::Stale(
                        SelectedResolutionStale::MountInventoryChanged
                    )
                ),
                "narrow={narrow}: scratch-table trigger mutating selected_resolution_languages must not replay stale inventory_revalidation_memo, got {outcome:?}"
            );
        }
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
        let expected_capture = super::super::schema_lease::capture_with_full_temp(
            selection.connection(),
            selection.conn.cache_budget,
        )
        .unwrap();
        let bound = selection.derivation_reader_binding().unwrap();
        assert_eq!(
            super::super::reader_binding::minter().schema_lease(&bound),
            Some(&expected_capture.lease)
        );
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

        // 2. Direct owned scope and gap-candidate writes leave temp_ddl_epoch untouched.
        selection.reset_scope_mounts().unwrap();
        selection
            .with_owned_gap_candidate_write(|_| Ok(()))
            .unwrap();
        let p_direct = selection.mutation_primitives();
        assert_eq!(p_direct.stage_direct_write_epoch, 2);
        assert_eq!(p_direct.stage_scope_writes, 1);
        assert_eq!(p_direct.stage_gap_candidate_writes, 1);
        assert_eq!(p_direct.temp_ddl_epoch, 0);

        // 3. Context publication credits temp_tx_commits and context_publication_tx_commits only.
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

        // 4. Savepoint rollback advances temp_rollback_epoch strictly in SavepointRollback::drop.
        selection
            .with_context_publication_transaction(|_| {
                Ok(SelectedResolutionTempTransaction::Rollback(()))
            })
            .unwrap();
        let p_rb = selection.mutation_primitives();
        assert_eq!(p_rb.temp_rollback_epoch, 1);
        assert_eq!(p_rb.temp_tx_commits, 1);
        assert_eq!(p_rb.temp_ddl_epoch, 0);

        // 5. Lazy fixed optional schema creation advances both temp_ddl_epoch and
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

        // 6. Stage clear advances stage_retraction_epoch and generic temp_tx_commits.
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
    fn request_memo_clean_scope_rejects_schema_mutation_savepoint_rollback_pause_context_tx_raw_dml_and_triggers()
     {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();

        // 1. Pristine selection is clean; with_schema_mutation permanently rejects.
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                None
            );
            selection.with_schema_mutation(|_| Ok(())).unwrap();
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("temp_ddl_or_boundary")
            );
        }

        // 2. Standalone with_owned_temp_transaction (commit and rollback) rejects.
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            selection
                .with_owned_temp_transaction(|_| Ok(SelectedResolutionTempTransaction::Commit(())))
                .unwrap();
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("temp_ddl_or_boundary")
            );
        }

        // 3. Context publication: clean Commit preserves clean scope (only writes
        // request-private context tables, guarded against triggers by
        // `FullTempSchemaCapture.has_scratch_trigger`), while Rollback or a trigger
        // on `selected_resolution_contexts` rejects.
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            selection
                .with_context_publication_transaction(|_| {
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                None
            );
        }
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            selection
                .with_context_publication_transaction(|_| {
                    Ok(SelectedResolutionTempTransaction::Rollback(()))
                })
                .unwrap();
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("temp_savepoint_rollback")
            );
        }
        {
            let (ctx_store, ctx_workspace, ctx_snapshots) = qualifier_completion_gap_fixture();
            let selection =
                open_replay_admission_selection(&ctx_store, &ctx_workspace, &ctx_snapshots);
            selection
                .connection()
                .execute_batch(
                    "CREATE TEMP TRIGGER t_ctx_side_effect AFTER INSERT ON selected_resolution_contexts BEGIN DELETE FROM selected_resolution_stage_paths; END;",
                )
                .unwrap();
            selection
                .with_context_publication_transaction(|_| {
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            assert!(
                matches!(
                    selection.clean_macro_request_scope_reject_reason().unwrap(),
                    Some("temp_schema_changed" | "unsafe_temp_schema")
                ),
                "trigger on selected_resolution_contexts must reject clean macro request scope"
            );
        }

        // 4. Finding A2 Variant 2a: direct inventory.connection() DML rejects via unowned_changes.
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                None
            );
            selection
                .connection()
                .execute(
                    "INSERT INTO temp.selected_resolution_overlay_masks(storage_language,persisted_relative_path,intent) VALUES('rust','raw.rs','removal')",
                    [],
                )
                .unwrap();
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("unowned_temp_write")
            );
        }

        // 5. Finding A2 Variant 2b: scratch-table TEMP trigger followed by balanced scope write rejects
        // (and even a subsequent selection on the same connection still sees `unsafe_temp_schema`).
        {
            let (trigger_store, trigger_workspace, trigger_snapshots) =
                qualifier_completion_gap_fixture();
            let selection = open_replay_admission_selection(
                &trigger_store,
                &trigger_workspace,
                &trigger_snapshots,
            );
            selection
                .connection()
                .execute_batch(
                    "CREATE TEMP TRIGGER t_scope_side_effect AFTER INSERT ON selected_resolution_scope_mounts BEGIN DELETE FROM selected_resolution_stage_paths; END;",
                )
                .unwrap();
            selection.reset_scope_mounts().unwrap();
            assert!(
                matches!(
                    selection.clean_macro_request_scope_reject_reason().unwrap(),
                    Some("temp_schema_changed" | "unsafe_temp_schema")
                ),
                "scratch-table trigger must reject clean macro request scope"
            );
            drop(selection);
            let reopened = open_replay_admission_selection(
                &trigger_store,
                &trigger_workspace,
                &trigger_snapshots,
            );
            assert_eq!(
                reopened.clean_macro_request_scope_reject_reason().unwrap(),
                Some("unsafe_temp_schema"),
                "reopened selection on connection carrying a scratch-table trigger must stay rejected"
            );
        }

        // 6. Finding B1: unrelated with_owned_temp_transaction or note_stage_content_commit
        // inside an open DeriveHelperClosureCap cannot be masked by commit_clean().
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            let mut derive_cap = selection.begin_derive_helper_closure();
            selection.note_stage_content_commit();
            derive_cap.commit_clean();
            drop(derive_cap);
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("external_stage_content_commit")
            );
        }
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            let mut derive_cap = selection.begin_derive_helper_closure();
            selection
                .with_owned_temp_transaction(|_| Ok(SelectedResolutionTempTransaction::Commit(())))
                .unwrap();
            derive_cap.commit_clean();
            drop(derive_cap);
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("temp_ddl_or_boundary")
            );
        }

        // 7. Savepoint rollback inside authorized DeriveHelperClosureCap still fails closed.
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            let mut derive_cap = selection.begin_derive_helper_closure();
            selection
                .with_derive_helper_temp_transaction(&derive_cap, |_| {
                    Ok(SelectedResolutionTempTransaction::Commit(()))
                })
                .unwrap();
            selection.note_stage_content_commit_for_derive_helper(&derive_cap);
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                None,
                "authorized derive-helper commit must keep scope clean"
            );
            selection
                .with_derive_helper_temp_transaction(&derive_cap, |_| {
                    Ok(SelectedResolutionTempTransaction::Rollback(()))
                })
                .unwrap();
            derive_cap.commit_clean();
            drop(derive_cap);
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("temp_savepoint_rollback")
            );
        }

        // 8. Stage pause/resume permanently rejects clean scope.
        {
            let selection = open_replay_admission_selection(&store, &workspace, &snapshots);
            selection.begin_stage_read().unwrap();
            selection.pause_stage_read().unwrap();
            selection.resume_stage_read().unwrap();
            selection.end_stage_read().unwrap();
            assert_eq!(
                selection.clean_macro_request_scope_reject_reason().unwrap(),
                Some("stage_paused_previously")
            );
        }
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

    #[cfg(test)]
    #[expect(
        clippy::disallowed_methods,
        reason = "fixture inspection of staging and freshness witnesses, not an answer read"
    )]
    fn inventory_staging_drift_case(schema_drift: bool, persistent: bool) {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.db");
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            Language::Rust,
        );
        let (baseline_store, workspace, snapshots) =
            qualifier_completion_gap_fixture_with_source_identity(
                AnalyzerStore::open_persistent(&db).unwrap(),
                Language::Rust,
                false,
                Some(identity),
            );
        let witness = identity.witness.map(|w| w.to_vec());
        baseline_store.conn.execute_fixture(move |conn| {
            let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,0,0,0,0,0,0,0,1,0,'building')", params![blob, identity.facts_version, witness]).unwrap();
            conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros) VALUES(?1,0,'',1)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_inventory(blob_id,ordinal,parent_scope_ordinal,module_name) VALUES(?1,0,0,'')", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_syntax(blob_id,occurrence_id,has_error) VALUES(?1,0,0)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_contexts(blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance) VALUES(?1,0,0,0,0,0,0)", [blob]).unwrap();
            conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
        });
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let cancellation = CancellationToken::new();
        let mut baseline = match baseline_store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("baseline unavailable: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => {
                panic!("baseline stale: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("baseline cancelled"),
        };
        let fingerprint = baseline.fingerprint();
        let initial_epoch = baseline.retained_rust_selection_epoch_for_test();
        let initial_schema: i64 = baseline
            .connection()
            .query_row("PRAGMA main.schema_version", [], |r| r.get(0))
            .unwrap();
        baseline.conn.discard_before_checkin();
        drop(baseline);
        let store = Arc::new(baseline_store);
        let hook_store = Arc::clone(&store);
        let calls = std::rc::Rc::new(Cell::new(0));
        let hook_calls = std::rc::Rc::clone(&calls);
        let snapshot = snapshots["rust"].clone();
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                AFTER_INVENTORY_STAGING.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _reset = ResetHook;
        AFTER_INVENTORY_STAGING.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let n = hook_calls.get() + 1;
                hook_calls.set(n);
                if persistent || n == 1 {
                    let snapshot = snapshot.clone();
                    hook_store.conn.execute_fixture(move |writer| {
                        if schema_drift {
                            writer.execute_batch(&format!("CREATE TABLE unrelated_21231_schema_probe_{n}(v INTEGER)")).unwrap();
                        } else {
                            let unit = [u8::try_from(n).unwrap(); 32];
                            writer.execute(
                                "INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES(?1,'rust',?2,?3,?4,1)",
                                params![snapshot.workspace_id.0, snapshot.generation.0, unit, snapshot.revision],
                            ).unwrap();
                        }
                    });
                }
            }));
        });
        let outcome = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap();
        if persistent {
            assert_eq!(calls.get(), SELECTED_INVENTORY_ACQUISITION_ATTEMPTS);
            assert!(matches!(
                outcome,
                SelectedResolutionMountInventoryOutcome::Stale(
                    SelectedResolutionStale::MountInventoryChanged
                )
            ));
        } else {
            assert_eq!(calls.get(), 2);
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = outcome else {
                panic!("one drift must retry and return ready");
            };
            assert_eq!(selection.fingerprint(), fingerprint);
            let current_epoch =
                super::super::rust_selection_epoch(selection.connection(), &snapshots).unwrap();
            assert_eq!(
                selection.retained_rust_selection_epoch_for_test(),
                current_epoch
            );
            let current_schema: i64 = selection
                .connection()
                .query_row("PRAGMA main.schema_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                selection.retained().stamp.main_schema_version,
                current_schema
            );
            if schema_drift {
                assert_eq!(current_epoch, initial_epoch);
                assert!(current_schema > initial_schema);
            } else {
                assert!(current_epoch > initial_epoch);
                assert_eq!(current_schema, initial_schema);
                let staged: i64 = selection
                    .connection()
                    .query_row(
                        "SELECT count(*) FROM temp.selected_rust_roster_bindings",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(staged, 1);
            }
        }
    }

    #[test]
    #[hardwon("#21231: Rust input changes during staging must retry even when mounts match")]
    fn inventory_staging_retries_rust_epoch_drift() {
        inventory_staging_drift_case(false, false);
        inventory_staging_drift_case(false, true);
    }

    #[test]
    #[hardwon(
        "#21231: schema changes during staging must retry even when mounts and Rust epoch match"
    )]
    fn inventory_staging_retries_schema_drift() {
        inventory_staging_drift_case(true, false);
        inventory_staging_drift_case(true, true);
    }

    #[test]
    #[hardwon("#12171: concurrent macro capsule commits exhausted mount acquisition retries")]
    fn inventory_acquisition_ignores_unrelated_main_publications() {
        let (store, workspace, snapshots) = qualifier_completion_gap_fixture();
        // Pre-create the probe so the hook causes data drift without schema drift.
        store.advance_data_version_for_test();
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

    #[test]
    #[hardwon("#19175: parallel same-key scans repeatedly reinstalled selections")]
    fn concurrent_same_key_readers_reuse_second_wave() {
        const W: usize = 8;
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = W;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let barrier = std::sync::Barrier::new(W + 1);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..W)
                .map(|_| {
                    let (store, workspace, snapshots, languages, barrier) =
                        (&store, &workspace, &snapshots, &languages, &barrier);
                    scope.spawn(move || {
                        let cancellation = CancellationToken::new();
                        let open =
                            || match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                store.open_selected_resolution_mount_inventory(
                                    workspace,
                                    snapshots,
                                    languages,
                                    &[],
                                    &cancellation,
                                )
                            })) {
                                Ok(Ok(SelectedResolutionMountInventoryOutcome::Ready(
                                    selection,
                                ))) => (Some(selection), None),
                                Ok(Ok(SelectedResolutionMountInventoryOutcome::Unavailable(_))) => {
                                    (None, Some("selection unavailable".to_owned()))
                                }
                                Ok(Ok(SelectedResolutionMountInventoryOutcome::Cancelled)) => {
                                    (None, Some("selection cancelled".to_owned()))
                                }
                                Ok(Ok(SelectedResolutionMountInventoryOutcome::Stale(_))) => {
                                    (None, Some("selection stale".to_owned()))
                                }
                                Ok(Err(error)) => {
                                    (None, Some(format!("checkout error: {error:?}")))
                                }
                                Err(panic) => (None, Some(format!("checkout panicked: {panic:?}"))),
                            };
                        take_selection_open_counts_for_test();
                        let (first, first_error) = open();
                        let first_counts = take_selection_open_counts_for_test();
                        barrier.wait();
                        let first_drop =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(first)))
                                .err()
                                .map(|panic| format!("first drop panicked: {panic:?}"));
                        barrier.wait();
                        barrier.wait();
                        let (second, second_error) = open();
                        let second_counts = take_selection_open_counts_for_test();
                        barrier.wait();
                        let second_drop =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(second)))
                                .err()
                                .map(|panic| format!("second drop panicked: {panic:?}"));
                        (
                            first_counts,
                            second_counts,
                            [first_error, first_drop, second_error, second_drop],
                        )
                    })
                })
                .collect();
            barrier.wait();
            barrier.wait();
            let before = store.workspace_selection_counts_for_test();
            barrier.wait();
            barrier.wait();
            let after = store.workspace_selection_counts_for_test();
            let counts: Vec<_> = handles
                .into_iter()
                .map(|h| h.join().expect("reader test worker panicked"))
                .collect();
            for (_, _, errors) in &counts {
                assert!(
                    errors.iter().all(Option::is_none),
                    "reader worker errors: {errors:?}"
                );
            }
            assert_eq!(after, before);
            assert!(counts.iter().map(|c| c.0.0).sum::<usize>() <= W);
            assert_eq!(counts.iter().map(|c| c.1.0).sum::<usize>(), 0);
            assert_eq!(counts.iter().map(|c| c.1.1).sum::<usize>(), W);
        });
    }

    #[test]
    fn full_reader_pool_preserves_new_selection_key() {
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 4;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
        let open = |masks: &[SelectedResolutionOverlayMask]| {
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    masks,
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("fixture needs selection")
            };
            selection
        };
        let same: Vec<_> = (0..4).map(|_| open(&[])).collect();
        let serials: Vec<_> = same
            .iter()
            .map(|reader| reader.pooled_reader_serial())
            .collect();
        let mask = SelectedResolutionOverlayMask::removal("go", "different.go");
        let different = open(std::slice::from_ref(&mask));
        let different_serial = different.pooled_reader_serial();
        for reader in same {
            drop(reader);
        }
        assert_eq!(store.idle_resolution_reader_serials_for_test(), serials);
        drop(different);
        let idle = store.idle_resolution_reader_serials_for_test();
        assert_eq!(idle.len(), 4);
        assert_eq!(&idle[..3], &serials[1..]);
        assert_eq!(idle[3], different_serial);
        take_selection_open_counts_for_test();
        let reused = open(std::slice::from_ref(&mask));
        assert_eq!(reused.pooled_reader_serial(), different_serial);
        assert_eq!(take_selection_open_counts_for_test(), (0, 1));
    }

    #[test]
    fn selected_reader_key_eviction_and_copy_limit() {
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 33;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
        let open = |masks: &[SelectedResolutionOverlayMask]| {
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    masks,
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("fixture needs selection")
            };
            selection
        };
        let readers: Vec<_> = (0..33).map(|_| open(&[])).collect();
        let serials: Vec<_> = readers.iter().map(|r| r.pooled_reader_serial()).collect();
        for reader in readers {
            drop(reader);
        }
        let idle = store.idle_resolution_reader_serials_for_test();
        assert_eq!(idle.len(), 32);
        assert_eq!(idle, serials[1..]);
        let mask_b = SelectedResolutionOverlayMask::removal("go", "b.go");
        let mask_c = SelectedResolutionOverlayMask::removal("go", "c.go");
        drop(open(std::slice::from_ref(&mask_b)));
        drop(open(std::slice::from_ref(&mask_c)));
        take_selection_open_counts_for_test();
        drop(open(std::slice::from_ref(&mask_b)));
        drop(open(std::slice::from_ref(&mask_c)));
        assert_eq!(take_selection_open_counts_for_test(), (0, 2));
        drop(open(&[]));
        assert_eq!(take_selection_open_counts_for_test(), (1, 0));
    }

    #[test]
    fn oversized_selected_duplicate_is_closed() {
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 2;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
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
                panic!("fixture needs selection")
            };
            selection
        };
        let first = open();
        let second = open();
        let first_serial = first.pooled_reader_serial();
        drop(first);
        drop(second);
        let (_, reader) = store.active_readers.acquire_retained_for_test();
        let reader = reader.unwrap();
        reader.conn.execute_batch("CREATE TEMP TABLE oversized_copy(payload BLOB); INSERT INTO oversized_copy VALUES(zeroblob(17000000));").unwrap();
        assert!(!super::super::resolution_operation::macro_temp_within_cap(&reader.conn).unwrap());
        store.active_readers.checkin(reader);
        assert_eq!(
            store.idle_resolution_reader_serials_for_test(),
            vec![first_serial]
        );
    }

    #[test]
    fn selected_duplicate_revalidates_and_does_not_pin_wal() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("selected.db");
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_persistent(&path).unwrap());
        store.active_readers.capacity = 2;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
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
                panic!("fixture needs selection")
            };
            selection
        };
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer
            .execute_batch("CREATE TABLE duplicate_drift_probe(x)")
            .unwrap();
        let first = open();
        let second = open();
        let second_serial = second.pooled_reader_serial();
        drop(first);
        drop(second);
        assert_eq!(store.idle_resolution_reader_serials_for_test().len(), 2);
        writer
            .execute_batch("INSERT INTO duplicate_drift_probe VALUES (1)")
            .unwrap();
        let checkpoint: (i64, i64, i64) = writer
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap();
        assert_eq!(checkpoint, (0, 0, 0));
        take_selection_open_counts_for_test();
        let selected = open();
        assert_eq!(selected.pooled_reader_serial(), second_serial);
        assert_eq!(take_selection_open_counts_for_test(), (0, 1));
        drop(selected);
        let (_, reader) = store.active_readers.acquire_retained_for_test();
        let reader = reader.unwrap();
        assert_eq!(reader.serial, second_serial);
        reader
            .conn
            .execute_batch("CREATE TEMP TABLE duplicate_tamper_probe(x)")
            .unwrap();
        store.active_readers.checkin(reader);
        let selected = open();
        assert_eq!(take_selection_open_counts_for_test(), (1, 0));
        assert_eq!(selected.pooled_reader_serial(), second_serial);
    }

    #[test]
    #[hardwon(
        "#20972: rebaseline_main_drift turned a cooperatively cancelled inventory read into a restage"
    )]
    fn main_drift_rebaseline_keeps_cooperative_cancellation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("selected.db");
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_persistent(&path).unwrap());
        store.active_readers.capacity = 1;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let open = |cancellation: &CancellationToken| {
            store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                    cancellation,
                )
                .unwrap()
        };
        let SelectedResolutionMountInventoryOutcome::Ready(first) = open(&CancellationToken::new())
        else {
            panic!("fixture needs selection")
        };
        let serial = first.pooled_reader_serial();
        drop(first);
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "CREATE TABLE rebaseline_20972_probe(x); INSERT INTO rebaseline_20972_probe VALUES (1);",
            )
            .unwrap();
        // Schema drift restages; this data-only drift must reach the rebaseline.
        let SelectedResolutionMountInventoryOutcome::Ready(rebased) =
            open(&CancellationToken::new())
        else {
            panic!("fixture needs selection")
        };
        drop(rebased);
        writer
            .execute_batch("INSERT INTO rebaseline_20972_probe VALUES (2)")
            .unwrap();

        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                BEFORE_MAIN_DRIFT_INVENTORY.with(|hook| *hook.borrow_mut() = None);
                LOOKUP_REASONS.with(|reasons| reasons.borrow_mut().clear());
            }
        }
        let reset = ResetHook;
        let cancellation = CancellationToken::new();
        let hook_cancellation = cancellation.clone();
        BEFORE_MAIN_DRIFT_INVENTORY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || hook_cancellation.cancel()));
        });
        LOOKUP_REASONS.with(|reasons| reasons.borrow_mut().clear());
        take_selection_read_count_for_test();
        let outcome = open(&cancellation);
        assert!(
            matches!(outcome, SelectedResolutionMountInventoryOutcome::Cancelled),
            "cancelled rebaseline must report cancellation"
        );
        drop(outcome);
        // The rebaseline read ran, observed cancellation in Rust and did not
        // fall through to discard and restage.
        assert_eq!(take_selection_read_count_for_test(), 1);
        assert_eq!(
            LOOKUP_REASONS.with(|reasons| reasons.take()),
            vec!["cancelled"]
        );
        assert_eq!(
            store.idle_resolution_reader_serials_for_test(),
            vec![serial]
        );
        drop(reset);
        // The scheduled cleanup leaves the pooled reader usable.
        assert!(matches!(
            open(&CancellationToken::new()),
            SelectedResolutionMountInventoryOutcome::Ready(_)
        ));
    }

    #[test]
    fn selected_duplicate_general_checkout_restores_qpsg() {
        use rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG;
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 2;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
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
                panic!("fixture needs selection")
            };
            selection
        };
        let first = open();
        let second = open();
        let serial = first.pooled_reader_serial();
        drop(first);
        drop(second);
        let previous = store.active_readers.state.lock().unwrap().idle[0]
            .query_planner_stability_before_resolution
            .unwrap();
        let general = store.active_read_conn().unwrap();
        assert_eq!(general.pooled_reader_serial(), serial);
        assert_eq!(
            general.db_config(SQLITE_DBCONFIG_ENABLE_QPSG).unwrap(),
            previous
        );
    }

    #[test]
    #[hardwon("#8728: general checkouts dirtied retained resolution selections")]
    fn general_checkout_protects_retained_resolution_readers() {
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 2;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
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
                panic!("fixture needs a selection")
            };
            selection
        };
        take_selection_open_counts_for_test();
        drop(open());
        assert_eq!(take_selection_open_counts_for_test(), (1, 0));
        let retained_serial = store.active_readers.state.lock().unwrap().idle[0].serial;

        // Below capacity the general checkout opens a second reader.
        let general = store.active_read_conn().unwrap();
        assert_eq!(
            store.active_readers.state.lock().unwrap().idle[0].serial,
            retained_serial
        );
        drop(general);
        drop(open());
        assert_eq!(take_selection_open_counts_for_test(), (0, 1));

        // The retained reader was returned most recently; prefer the other one.
        let general = store.active_read_conn().unwrap();
        let state = store.active_readers.state.lock().unwrap();
        assert_eq!(state.idle.len(), 1);
        assert_eq!(state.idle[0].serial, retained_serial);
        drop(state);
        drop(general);

        // At capacity with only a retained idle reader, a general checkout
        // must still succeed. A charged slot models the other busy reader.
        store.active_readers.charge_concurrency_slot();
        // Remove the unretained idle reader while keeping the permit charged.
        {
            let mut state = store.active_readers.state.lock().unwrap();
            state
                .idle
                .retain(|reader| reader.resolution_selection.is_some());
        }
        let general = store.active_read_conn().unwrap();
        general.execute_batch("CREATE TEMP TABLE checkout_8728_probe(x); INSERT INTO checkout_8728_probe VALUES (1);").unwrap();
        drop(general);
        store.active_readers.release_concurrency_permit();
        drop(open());
        assert_eq!(take_selection_open_counts_for_test(), (1, 0));
    }

    #[test]
    #[hardwon("#8728: SQL tracing attached to a different retained selection")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test observes raw selected-connection SQL tracing; the connection is the subject"
    )]
    fn selected_sql_trace_follows_older_retained_selection() {
        use super::super::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace, finish_production_selected_sql_trace,
        };
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        // Leave room for a third reader so a general checkout cannot happen
        // to select the older retained connection at capacity.
        store.active_readers.capacity = 3;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
        let open = |masks: &[SelectedResolutionOverlayMask]| {
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    masks,
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("fixture needs a selection")
            };
            selection
        };
        drop(open(&[]));
        let mask = SelectedResolutionOverlayMask::removal("go", "other.go");
        drop(open(std::slice::from_ref(&mask)));
        assert_eq!(
            store
                .active_readers
                .state
                .lock()
                .unwrap()
                .idle
                .iter()
                .filter(|reader| reader.resolution_selection.is_some())
                .count(),
            2
        );
        let _trace_scope = begin_production_selected_sql_trace(&store);
        let older = open(&[]);
        older
            .connection()
            .query_row("SELECT 8728 AS older_selection_probe", [], |_| Ok(()))
            .unwrap();
        let cost = finish_production_selected_sql_trace(&store);
        assert!(
            cost.statements
                .iter()
                .any(|sql| sql.contains("older_selection_probe")),
            "older selection SQL missing: {:?}",
            cost.statements
        );
        drop(older);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _trace_scope = begin_production_selected_sql_trace(&store);
            let _selection = open(&[]);
            panic!("exercise trace cleanup");
        }));
        assert!(unwind.is_err());
        let _trace_scope = begin_production_selected_sql_trace(&store);
        let selection = open(&[]);
        selection
            .connection()
            .execute_batch("SELECT 1 AS after_unwind_probe")
            .unwrap();
        let cost = finish_production_selected_sql_trace(&store);
        assert!(
            cost.statements
                .iter()
                .any(|sql| sql.contains("after_unwind_probe"))
        );
    }

    #[test]
    #[hardwon("#8728: a returned selected connection leaked unrelated SQL into its trace")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test observes raw selected-connection SQL tracing; the connection is the subject"
    )]
    fn selected_sql_trace_stops_at_reader_checkin() {
        use super::super::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace, finish_production_selected_sql_trace,
        };
        let (mut store, workspace, snapshots) =
            qualifier_completion_gap_fixture_in(AnalyzerStore::open_ephemeral().unwrap());
        store.active_readers.capacity = 1;
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
        let _trace_scope = begin_production_selected_sql_trace(&store);
        let SelectedResolutionMountInventoryOutcome::Ready(selected) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture needs a selection")
        };
        let tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(selected.connection());
        selected
            .connection()
            .execute_batch("SELECT 8728 AS selected_checkout_probe")
            .unwrap();
        drop(selected);
        let general = store.active_read_conn().unwrap();
        assert_eq!(
            tag,
            brokk_bifrost_core::cache_db::sql_profile::connection_tag(&general)
        );
        general
            .execute_batch("SELECT 8728 AS unrelated_general_probe")
            .unwrap();
        drop(general);
        let cost = finish_production_selected_sql_trace(&store);
        assert!(
            cost.statements
                .iter()
                .any(|sql| sql.contains("selected_checkout_probe")),
            "{:?}",
            cost.statements
        );
        assert!(
            !cost
                .statements
                .iter()
                .any(|sql| sql.contains("unrelated_general_probe")),
            "{:?}",
            cost.statements
        );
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
                 INSERT INTO source_rust_manifests(
                   blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,
                   item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,
                   macro_contexts_version,census_version,impl_count,boundary_count,arguments_version)
                 SELECT id,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1 FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_module_scopes
                 SELECT id,0,NULL,NULL,'',1,NULL FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_module_inventory
                 SELECT id,0,0,NULL,'' FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_item_syntax
                 SELECT id,0,0 FROM blobs WHERE lang='rust';
                 INSERT INTO source_rust_item_contexts
                 SELECT id,0,0,NULL,NULL,0,0,0,0,NULL FROM blobs WHERE lang='rust';
                 UPDATE source_fact_manifests SET publication_state='complete';",
            )
            .unwrap();
        });
        std::sync::Arc::get_mut(&mut store.readers)
            .expect("test store reader pool is unshared before setup")
            .capacity = 1;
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

pub use brokk_bifrost_resolution::operation::open::SelectedMountInventoryOpenOutcome;
