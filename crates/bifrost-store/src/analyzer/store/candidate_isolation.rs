//! Store-level candidate isolation and crash recovery for `update_to_revision`.
//!
//! Revisions opened while a [`PendingCandidateFenceGuard`] is armed are
//! recorded atomically in `pending_candidate_revisions` inside the same
//! `IMMEDIATE` transaction that allocates the first candidate revision for
//! each `(workspace_id, lang, generation)`. On refusal, cancellation, error,
//! panic, or crash-reopen once the process's OS owner lock is released, every
//! candidate row is rolled back in one `IMMEDIATE` transaction while
//! `workspace_revision_high_water` stays at or above the discarded revisions
//! so revision numbers are never reused.

use brokk_bifrost_core::cache_db::HeldFileLock;
use std::collections::{BTreeMap, HashMap};
use std::fs::{OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::sealed_families::{CascadeDelete, Owner, Scope};
use super::{AnalyzerStore, GenerationId, Result, StoreError, WorkspaceId, WorkspaceSnapshots};

static FROZEN_PROJECTIONS: LazyLock<Mutex<HashMap<WorkspaceId, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub struct FrozenProjectionGuard {
    workspace_id: WorkspaceId,
}

impl brokk_bifrost_store_api::traits::FrozenProjectionGuard for FrozenProjectionGuard {}

impl Drop for FrozenProjectionGuard {
    fn drop(&mut self) {
        let mut frozen = FROZEN_PROJECTIONS
            .lock()
            .expect("frozen projections poisoned");
        let count = frozen
            .get_mut(&self.workspace_id)
            .expect("projection is frozen");
        *count -= 1;
        if *count == 0 {
            frozen.remove(&self.workspace_id);
        }
    }
}

pub(super) fn require_unfrozen(workspace_id: &WorkspaceId) -> Result<()> {
    if FROZEN_PROJECTIONS
        .lock()
        .expect("frozen projections poisoned")
        .contains_key(workspace_id)
    {
        return Err(StoreError::read_only_workspace());
    }
    Ok(())
}

impl AnalyzerStore {
    pub fn freeze_workspace_projection(&self, workspace_id: &WorkspaceId) -> FrozenProjectionGuard {
        *FROZEN_PROJECTIONS
            .lock()
            .expect("frozen projections poisoned")
            .entry(workspace_id.clone())
            .or_default() += 1;
        FrozenProjectionGuard {
            workspace_id: workspace_id.clone(),
        }
    }
}

/// Every table in the cache schema carrying a `valid_until` interval column,
/// paired with whether the table has a `lang` column (`true`) or is Rust-only
/// without `lang` (`false`).
///
/// The schema-to-code integration test enforces that every table with a
/// `valid_until` column in `sqlite_master` appears here.
pub(crate) const VALID_UNTIL_TABLES: &[(&str, bool)] = &[
    ("csharp_compilation_members", true),
    ("csharp_compilation_using_coverage", true),
    ("csharp_global_using_extent", true),
    ("go_context_publications", true),
    ("resolution_unit_summary_versions", true),
    ("rust_package_route_input_versions", false),
    ("rust_package_route_versions", false),
    ("rust_placement_root_route_selections", true),
    ("rust_unit_manifest_bindings", true),
    ("rust_workspace_claimed_paths", false),
    ("rust_workspace_manifest_versions", true),
    ("workspace_file_versions", true),
    ("workspace_source_refusals", true),
    ("workspace_configuration_listing_omissions", true),
    ("workspace_unavailable_configuration_inputs", true),
];

/// Every table in the cache schema with a foreign key referencing
/// `workspace_revisions`, paired with whether that foreign key uses
/// `ON DELETE CASCADE`.
///
/// `workspace_heads` is restored explicitly before deleting
/// `workspace_revisions`; every other table cascades automatically when its
/// candidate `workspace_revisions` rows are deleted.
#[cfg(test)]
pub(crate) const WORKSPACE_REVISIONS_FK_TABLES: &[(&str, bool)] = &[
    ("csharp_compilation_members", true),
    ("csharp_compilation_selections", true),
    ("csharp_compilation_using_coverage", true),
    ("csharp_global_using_extent", true),
    ("dependency_evidence_selections", true),
    ("go_context_publications", true),
    ("jvm_context_revisions", true),
    ("python_runtime_acquisitions", true),
    ("rust_package_route_active_attempts", true),
    ("rust_package_route_publications", true),
    ("rust_placement_root_route_publications", true),
    ("rust_snapshot_manifest_set_digests", true),
    ("rust_source_listing_certificates", true),
    ("rust_unit_manifest_binding_receipts", true),
    ("rust_unit_manifest_bindings", true),
    ("rust_workspace_manifest_versions", true),
    ("workspace_file_versions", true),
    ("workspace_heads", false),
    ("workspace_resolution_content_roots", true),
    ("workspace_revision_incarnations", true),
    ("workspace_selected_set_completeness", true),
    ("workspace_source_refusals", true),
    ("workspace_configuration_listing_omissions", true),
    ("workspace_unavailable_configuration_inputs", true),
];

/// Tables holding a non-cascading foreign key to `workspace_file_versions`
/// that must be deleted for candidate revisions before `workspace_revisions`
/// (and thus `workspace_file_versions`) are deleted.
#[cfg(test)]
pub(crate) const NON_CASCADE_FILE_VERSION_FK_TABLES: &[&str] = &[
    "rust_package_route_input_versions",
    "rust_package_route_versions",
    "rust_resolution_unit_summary_versions",
];

#[derive(Clone, Debug)]
struct ActiveCandidateFence {
    fence_id: String,
    owner_lock_name: String,
    published: Arc<WorkspaceSnapshots>,
    // A removed delegate can leave a durable head. Capture it before any
    // candidate opens a revision so returning languages use the same CAS.
    uninstalled_heads: Arc<WorkspaceSnapshots>,
    rollback_only: bool,
}

type FinalPublication = Box<dyn FnOnce(&Transaction<'_>) -> Result<()> + Send>;

static FINAL_PUBLICATIONS: LazyLock<Mutex<HashMap<String, Vec<FinalPublication>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn rust_final_publication_owner(
    tx: &Transaction<'_>,
    snapshot: &super::WorkspaceSnapshotId,
) -> Result<Option<String>> {
    let active = ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .get(&(conn_key(tx), snapshot.workspace_id.clone()))
        .cloned();
    let Some(active) = active else {
        return Ok(None);
    };
    let owned: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_candidate_revisions
         WHERE workspace_id=?1 AND lang=?2 AND generation=?3
           AND min_candidate_revision<=?4 AND fence_id=?5)",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            active.fence_id
        ],
        |row| row.get(0),
    )?;
    if !owned || active.rollback_only {
        return Err(StoreError::stale_generation(
            "Rust context update needs an owned candidate revision",
        ));
    }
    Ok(Some(active.fence_id))
}

pub(super) fn candidate_fence_on_writer(
    conn: &Connection,
    workspace: &WorkspaceId,
) -> Option<String> {
    ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .get(&(conn_key(conn), workspace.clone()))
        .filter(|owner| !owner.rollback_only)
        .map(|owner| owner.fence_id.clone())
}

pub(super) fn stage_final_publication(
    owner: String,
    publish: impl FnOnce(&Transaction<'_>) -> Result<()> + Send + 'static,
) {
    FINAL_PUBLICATIONS
        .lock()
        .expect("candidate publications poisoned")
        .entry(owner)
        .or_default()
        .push(Box::new(publish));
}

type CandidatePreparation = Box<dyn FnOnce() -> Result<()> + Send>;
type PostPublication = Box<dyn FnOnce() + Send + Sync>;

#[derive(Default)]
struct CandidateWork {
    prepare: Vec<CandidatePreparation>,
    finish: Vec<PostPublication>,
}

static CANDIDATE_WORK: LazyLock<Mutex<HashMap<String, CandidateWork>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static NEXT_FENCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Active candidate fences keyed by `(sqlite3_handle_addr, workspace_id)`.
static ACTIVE_CANDIDATE_FENCES: LazyLock<
    Mutex<HashMap<(usize, WorkspaceId), ActiveCandidateFence>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Poll interval for waiting out an in-process candidate fence.
const CANDIDATE_FENCE_POLL: Duration = Duration::from_millis(25);

pub(super) fn current_candidate_read_owner() -> Option<Arc<CandidateReadOwner>> {
    brokk_bifrost_core::analyzer::carried_context::candidate_publication()
}

pub(super) fn conn_key(conn: &Connection) -> usize {
    // SAFETY: `Connection::handle` returns the underlying heap-allocated
    // `sqlite3*` pointer; we only use its address as an opaque identity key
    // while the connection is alive and never dereference it.
    unsafe { conn.handle() as usize }
}

pub(super) fn may_have_local_candidate(workspace: &WorkspaceId) -> bool {
    ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .keys()
        .any(|(_, candidate_workspace)| candidate_workspace == workspace)
}

pub(super) fn candidate_registered(conn: &Connection, workspace: &WorkspaceId) -> bool {
    ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .contains_key(&(conn_key(conn), workspace.clone()))
}

pub(super) fn writer_owns_candidate_revision(
    conn: &Connection,
    snapshot: &super::WorkspaceSnapshotId,
) -> Result<bool> {
    let active = ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .get(&(conn_key(conn), snapshot.workspace_id.clone()))
        .cloned();
    let Some(active) = active.filter(|active| !active.rollback_only) else {
        return Ok(false);
    };
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_candidate_revisions
         WHERE workspace_id=?1 AND lang=?2 AND generation=?3
           AND min_candidate_revision<=?4 AND fence_id=?5)",
        params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            active.fence_id
        ],
        |row| row.get(0),
    )
    .map_err(Into::into)
}

pub(super) fn writer_has_active_candidate(conn: &Connection) -> bool {
    let handle = conn_key(conn);
    ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .keys()
        .any(|(key, _)| *key == handle)
}

/// Whether another (unowned or rollback-only) active candidate fence holds
/// this writer connection. Semantic IR rows are content-addressed by blob
/// and safe to publish before `commit()` by the caller that owns the sole
/// live candidate fence on this connection.
pub(super) fn writer_has_unowned_active_candidate(conn: &Connection) -> bool {
    let handle = conn_key(conn);
    let owner = current_candidate_read_owner();
    ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .iter()
        .any(|((key, workspace), active)| {
            *key == handle
                && !owner.as_ref().is_some_and(|owner| {
                    !active.rollback_only
                        && owner.workspace == *workspace
                        && owner.fence_id == active.fence_id
                })
        })
}

pub(super) fn preparation_blocks_shared_repair(conn: &Connection) -> Result<bool> {
    if writer_has_active_candidate(conn) {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_candidate_revisions)",
        [],
        |row| row.get(0),
    )
    .map_err(Into::into)
}

fn next_fence_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = NEXT_FENCE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

fn owner_lock_file_name(fence_id: &str, persistent: bool) -> String {
    if persistent {
        format!("bifrost-candidate-fence-{fence_id}.lock")
    } else {
        format!("ephemeral-candidate-fence-{fence_id}.lock")
    }
}

/// Allocate the next monotonically increasing revision for
/// `(workspace_id, lang, generation)` using `workspace_revision_high_water`,
/// and — if a candidate fence is currently armed on this writer connection for
/// `workspace_id` — atomically record the pending fence metadata in the same
/// transaction before any candidate row is written.
pub(super) fn allocate_revision_and_record_pending(
    tx: &Transaction<'_>,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    head: Option<i64>,
) -> Result<i64> {
    let stored_high_water: i64 = tx.query_row(
        "SELECT COALESCE(
                (SELECT high_water FROM workspace_revision_high_water
                  WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3),
                0
             )",
        params![workspace_id.as_str(), lang, generation.0],
        |row| row.get(0),
    )?;
    let max_live_revision: i64 = tx.query_row(
        "SELECT COALESCE(MAX(revision), 0) FROM workspace_revisions
              WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3",
        params![workspace_id.as_str(), lang, generation.0],
        |row| row.get(0),
    )?;
    let revision = stored_high_water
        .max(max_live_revision)
        .max(head.unwrap_or(0))
        .checked_add(1)
        .ok_or_else(|| StoreError::new("workspace revision overflow"))?;

    tx.execute(
        "INSERT INTO workspace_revision_high_water(workspace_id, lang, generation, high_water)
         VALUES(?1, ?2, ?3, ?4)
         ON CONFLICT(workspace_id, lang, generation)
         DO UPDATE SET high_water = MAX(workspace_revision_high_water.high_water, excluded.high_water)",
        params![workspace_id.as_str(), lang, generation.0, revision],
    )
    ?;

    let active = ACTIVE_CANDIDATE_FENCES
        .lock()
        .expect("active candidate fences poisoned")
        .get(&(conn_key(tx), workspace_id.clone()))
        .cloned();
    let owner = active.as_ref().map(|active| &active.fence_id);
    let foreign_pending: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_candidate_revisions
         WHERE workspace_id=?1 AND (?2 IS NULL OR fence_id<>?2))",
        params![workspace_id.as_str(), owner],
        |row| row.get(0),
    )?;
    if foreign_pending {
        return Err(StoreError::stale_generation(
            "workspace has a pending candidate on another writer",
        ));
    }
    if let Some(active) = active {
        if !current_candidate_read_owner().is_some_and(|owner| {
            owner.workspace == *workspace_id && owner.fence_id == active.fence_id
        }) {
            return Err(StoreError::stale_generation(
                "publication does not own the active workspace candidate",
            ));
        }
        if active.rollback_only {
            return Err(StoreError::stale_generation(
                "workspace candidate must be discarded",
            ));
        }
        record_pending_revision_in_tx(tx, &active, workspace_id, lang, generation, head, revision)?;
    }

    Ok(revision)
}

fn validate_candidate_heads(
    tx: &Transaction<'_>,
    workspace: &WorkspaceId,
    owner: &str,
    published: &WorkspaceSnapshots,
) -> Result<()> {
    let invalid: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pending_candidate_revisions p
            WHERE p.workspace_id=?1 AND (p.fence_id<>?2 OR NOT EXISTS (
                SELECT 1 FROM workspace_heads h
                WHERE h.workspace_id=p.workspace_id AND h.lang=p.lang
                  AND h.generation=p.generation
                  AND h.revision=(
                      SELECT MAX(r.revision) FROM workspace_revisions r
                      WHERE r.workspace_id=p.workspace_id AND r.lang=p.lang
                        AND r.generation=p.generation
                        AND r.revision>=p.min_candidate_revision
                  )
                  AND COALESCE((SELECT generation FROM analysis_epochs WHERE lang=p.lang),0)=p.generation
            ))
        )",
        params![workspace.as_str(), owner],
        |row| row.get(0),
    )?;
    if invalid {
        return Err(StoreError::stale_generation(
            "pending workspace candidate lost its physical heads",
        ));
    }
    for snapshot in published.values() {
        super::require_current_generation(tx, &snapshot.lang, snapshot.generation)?;
        let still_based_on_pin: bool = tx.query_row(
            "SELECT EXISTS(
               SELECT 1 FROM workspace_heads h
               LEFT JOIN pending_candidate_revisions p
                 ON p.workspace_id=h.workspace_id AND p.lang=h.lang AND p.generation=h.generation
               WHERE h.workspace_id=?1 AND h.lang=?2 AND h.generation=?3
                 AND ((p.fence_id IS NULL AND h.revision=?4)
                      OR (p.fence_id=?5 AND p.predecessor_revision=?4))
             )",
            params![
                workspace.as_str(),
                snapshot.lang,
                snapshot.generation.0,
                snapshot.revision,
                owner
            ],
            |row| row.get(0),
        )?;
        if !still_based_on_pin {
            let predecessor_readable: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM workspace_revisions
                 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4
                   AND retiring=0)",
                params![
                    workspace.as_str(),
                    snapshot.lang,
                    snapshot.generation.0,
                    snapshot.revision
                ],
                |row| row.get(0),
            )?;
            if !predecessor_readable {
                return Err(StoreError::revision_retired(
                    "workspace candidate predecessor retired",
                ));
            }
            return Err(StoreError::stale_generation(
                "workspace candidate predecessor moved",
            ));
        }
    }
    Ok(())
}

fn record_pending_revision_in_tx(
    tx: &Transaction<'_>,
    active: &ActiveCandidateFence,
    workspace_id: &WorkspaceId,
    lang: &str,
    generation: GenerationId,
    head: Option<i64>,
    first_candidate_revision: i64,
) -> Result<()> {
    validate_candidate_heads(tx, workspace_id, &active.fence_id, &active.published)?;
    let existing_fence: Option<String> = tx
        .query_row(
            "SELECT fence_id FROM pending_candidate_revisions
              WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3",
            params![workspace_id.as_str(), lang, generation.0],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(existing_fence) = existing_fence {
        if existing_fence == active.fence_id {
            return Ok(());
        }
        return Err(StoreError::new(format!(
            "pending candidate fence conflict for workspace {} lang {lang} generation {}: owned by {existing_fence}, not {}",
            workspace_id.as_str(),
            generation.0,
            active.fence_id
        )));
    }

    super::require_current_generation(tx, lang, generation)?;
    let physical_head: Option<i64> = tx
        .query_row(
            "SELECT revision FROM workspace_heads
             WHERE workspace_id=?1 AND lang=?2 AND generation=?3",
            params![workspace_id.as_str(), lang, generation.0],
            |row| row.get(0),
        )
        .optional()?;
    let expected = active
        .published
        .get(lang)
        .or_else(|| active.uninstalled_heads.get(lang));
    if physical_head != head
        || head != expected.map(|snapshot| snapshot.revision)
        || expected.is_some_and(|snapshot| snapshot.generation != generation)
    {
        return Err(StoreError::stale_generation(format!(
            "candidate predecessor moved for workspace {} language {lang}",
            workspace_id.as_str()
        )));
    }

    let (prev_rust_rev, prev_rust_deriv, prev_route_attempt) = if lang == "rust" {
        tx.query_row(
            "SELECT marker.revision, marker.derivation_identity,
                CASE WHEN NOT EXISTS(
                    SELECT 1 FROM rust_package_route_active_attempts active
                    WHERE active.workspace_id=marker.workspace_id AND active.generation=marker.generation
                      AND active.revision=marker.revision
                ) THEN marker.route_publication_attempt END
             FROM rust_crate_reconciliations marker
             WHERE marker.workspace_id=?1 AND marker.generation=?2",
            params![workspace_id.as_str(), generation.0],
            |row| {
                Ok((Some(row.get::<_, i64>(0)?), Some(row.get::<_, Vec<u8>>(1)?),
                    row.get::<_, Option<[u8; 16]>>(2)?))
            },
        )
        .optional()?
        .unwrap_or_default()
    } else {
        (None, None, None)
    };

    tx.execute(
        "INSERT INTO pending_candidate_revisions(
            fence_id,
            workspace_id,
            lang,
            generation,
            predecessor_revision,
            min_candidate_revision,
            predecessor_rust_reconciled_revision,
            predecessor_rust_reconciled_derivation,
            owner_lock_name,
            predecessor_rust_route_publication_attempt
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            active.fence_id,
            workspace_id.as_str(),
            lang,
            generation.0,
            head,
            first_candidate_revision,
            prev_rust_rev,
            prev_rust_deriv,
            active.owner_lock_name,
            prev_route_attempt,
        ],
    )?;

    if lang == "rust" && prev_rust_rev.is_some() {
        tx.execute(
            "INSERT INTO pending_candidate_rust_feature_discoveries(
                workspace_id, lang, generation, input_digest, publication_revision
             )
             SELECT workspace_id, 'rust', generation, input_digest, publication_revision
             FROM rust_feature_discoveries
             WHERE workspace_id = ?1 AND generation = ?2",
            params![workspace_id.as_str(), generation.0],
        )?;
        tx.execute(
            "INSERT INTO pending_candidate_rust_feature_projections(
                workspace_id, lang, generation, input_digest, unit_key,
                projection_digest, complete, reason, manifest_path, configuration_directory
             )
             SELECT workspace_id, 'rust', generation, input_digest, unit_key,
                    projection_digest, complete, reason, manifest_path, configuration_directory
             FROM rust_feature_projections
             WHERE workspace_id = ?1 AND generation = ?2",
            params![workspace_id.as_str(), generation.0],
        )?;
        tx.execute(
            "INSERT INTO pending_candidate_rust_feature_projection_packages(
                workspace_id, lang, generation, input_digest, unit_key,
                manifest_path, features, complete
             )
             SELECT workspace_id, 'rust', generation, input_digest, unit_key,
                    manifest_path, features, complete
             FROM rust_feature_projection_packages
             WHERE workspace_id = ?1 AND generation = ?2",
            params![workspace_id.as_str(), generation.0],
        )?;
    }

    Ok(())
}

struct PendingRollbackRow {
    workspace_id: String,
    lang: String,
    generation: i64,
    predecessor_revision: Option<i64>,
    predecessor_rust_reconciled_revision: Option<i64>,
    predecessor_rust_reconciled_derivation: Option<Vec<u8>>,
    predecessor_route_attempt: Option<[u8; 16]>,
}

struct RustReconciliationRestore<'a> {
    previous_revision: Option<i64>,
    previous_derivation: Option<&'a [u8]>,
    previous_route_attempt: Option<[u8; 16]>,
    restore_feature_backup: bool,
}

#[allow(clippy::too_many_arguments)]
fn rollback_language_to_predecessor_in_tx(
    tx: &Transaction<'_>,
    workspace_id: &str,
    lang: &str,
    generation: i64,
    predecessor_revision: Option<i64>,
    restore_rust_reconciliation: Option<RustReconciliationRestore<'_>>,
) -> Result<()> {
    let r = predecessor_revision.unwrap_or(0);

    // 0. Preserve existing selected-set completeness certificates for revisions
    //    <= `r`. Restoring `workspace_heads` to `prev` fires the
    //    `selected_set_completeness_workspace_heads_update` trigger, which
    //    deletes the certificate for `NEW.revision` (`prev`); we restore these
    //    exact rows at the end of this same IMMEDIATE transaction once every
    //    candidate row is removed and predecessor intervals are reopened.
    let preserved_completeness_revisions: Vec<i64> = if r > 0 {
        let mut stmt = tx.prepare(
            "SELECT revision FROM workspace_selected_set_completeness
              WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision <= ?4
              ORDER BY revision",
        )?;
        let iter = stmt.query_map(params![workspace_id, lang, generation, r], |row| row.get(0))?;
        let mut out = Vec::new();
        for rev in iter {
            out.push(rev?);
        }
        out
    } else {
        Vec::new()
    };

    // 1. Delete non-cascading tables referencing `workspace_file_versions`
    //    before deleting `workspace_revisions`.
    tx.execute(
        "DELETE FROM resolution_unit_summary_versions
          WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND valid_from > ?4",
        params![workspace_id, lang, generation, r],
    )?;

    // 2. Rust intervals without a revision FK and per-generation Rust
    //    reconciliation/feature projection state.
    if lang == "rust" {
        // These intervals deliberately have no FK to their starting revision:
        // that revision may retire while later revisions still select them.
        // Remove candidate intervals before reopening predecessor intervals.
        {
            let _scope = Scope::new(tx, Owner::UnitSummary);
            tx.execute(
                "DELETE FROM rust_placement_root_route_selections
                  WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND valid_from > ?4",
                params![workspace_id, lang, generation, r],
            )?;
        }
        {
            let _topology_scope = Scope::new(tx, Owner::CrateTopology);
            tx.execute(
                "DELETE FROM rust_package_route_input_versions
                  WHERE workspace_id = ?1 AND generation = ?2 AND valid_from > ?3",
                params![workspace_id, generation, r],
            )?;
            tx.execute(
                "DELETE FROM rust_package_route_versions
                  WHERE workspace_id = ?1 AND generation = ?2 AND valid_from > ?3",
                params![workspace_id, generation, r],
            )?;
            tx.execute(
                "DELETE FROM rust_workspace_claimed_paths
                  WHERE workspace_id = ?1 AND generation = ?2 AND valid_from > ?3",
                params![workspace_id, generation, r],
            )?;
        }

        if let Some(RustReconciliationRestore {
            previous_revision: prev_rev,
            previous_derivation: prev_deriv,
            previous_route_attempt,
            restore_feature_backup,
        }) = restore_rust_reconciliation
        {
            {
                let _topology_scope = Scope::new(tx, Owner::CrateTopology);
                tx.execute(
                    "DELETE FROM rust_feature_projection_packages
                      WHERE workspace_id = ?1 AND generation = ?2",
                    params![workspace_id, generation],
                )?;
                tx.execute(
                    "DELETE FROM rust_feature_projections
                      WHERE workspace_id = ?1 AND generation = ?2",
                    params![workspace_id, generation],
                )?;
                tx.execute(
                    "DELETE FROM rust_feature_discoveries
                      WHERE workspace_id = ?1 AND generation = ?2",
                    params![workspace_id, generation],
                )?;
            }

            match (prev_rev, prev_deriv) {
                (Some(prev_rev), Some(prev_deriv)) => {
                    tx.execute(
                        "INSERT INTO rust_crate_reconciliations(
                            workspace_id, generation, revision, derivation_identity, route_publication_attempt
                         ) VALUES(?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(workspace_id, generation) DO UPDATE
                         SET revision = excluded.revision,
                             derivation_identity = excluded.derivation_identity,
                             route_publication_attempt = excluded.route_publication_attempt",
                        params![workspace_id, generation, prev_rev, prev_deriv, previous_route_attempt],
                    )?;
                    if restore_feature_backup {
                        let _topology_scope = Scope::new(tx, Owner::CrateTopology);
                        tx.execute(
                            "INSERT INTO rust_feature_discoveries(
                                workspace_id, generation, input_digest, publication_revision
                             )
                             SELECT workspace_id, generation, input_digest, publication_revision
                             FROM pending_candidate_rust_feature_discoveries
                             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
                            params![workspace_id, generation],
                        )?;
                        tx.execute(
                            "INSERT INTO rust_feature_projections(
                                workspace_id, generation, input_digest, unit_key,
                                projection_digest, complete, reason, manifest_path,
                                configuration_directory
                             )
                             SELECT workspace_id, generation, input_digest, unit_key,
                                    projection_digest, complete, reason, manifest_path,
                                    configuration_directory
                             FROM pending_candidate_rust_feature_projections
                             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
                            params![workspace_id, generation],
                        )?;
                        tx.execute(
                            "INSERT INTO rust_feature_projection_packages(
                                workspace_id, generation, input_digest, unit_key,
                                manifest_path, features, complete
                             )
                             SELECT workspace_id, generation, input_digest, unit_key,
                                    manifest_path, features, complete
                             FROM pending_candidate_rust_feature_projection_packages
                             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
                            params![workspace_id, generation],
                        )?;
                    }
                }
                _ => {
                    let _cascade = CascadeDelete::new(tx);
                    tx.execute(
                        "DELETE FROM rust_crate_reconciliations
                          WHERE workspace_id = ?1 AND generation = ?2",
                        params![workspace_id, generation],
                    )?;
                }
            }
        } else {
            // Direct discard without a pending backup: trim reconciliation and
            // feature discoveries strictly above `r`.
            {
                let _topology_scope = Scope::new(tx, Owner::CrateTopology);
                tx.execute(
                    "DELETE FROM rust_feature_discoveries
                      WHERE workspace_id = ?1 AND generation = ?2 AND publication_revision > ?3",
                    params![workspace_id, generation, r],
                )?;
            }
            if let Some(prev) = predecessor_revision {
                tx.execute(
                    "UPDATE rust_crate_reconciliations SET revision = ?3, route_publication_attempt = NULL
                      WHERE workspace_id = ?1 AND generation = ?2 AND revision > ?3",
                    params![workspace_id, generation, prev],
                )?;
            } else {
                let _cascade = CascadeDelete::new(tx);
                tx.execute(
                    "DELETE FROM rust_crate_reconciliations
                      WHERE workspace_id = ?1 AND generation = ?2",
                    params![workspace_id, generation],
                )?;
            }
        }
    }

    // 3. Delete per-revision selection epochs above `r`.
    // workspace_revision_high_water is durable across candidate_isolation and
    // delete_workspace_projection;
    // open_workspace_revision allocates above it, so deleted revision keys cannot recur.
    // workspace_seed::census and workspace_seed::destination_occupied make seed_workspace
    // reject destinations with a high-water row. pin_revisions refuses missing or retiring
    // revisions, and cache_gc_reclaim rescans leases before reclamation. The epoch column
    // has CHECK(epoch > 0), keeping an absent epoch (0) distinct from a present one (>= 1).
    tx.execute(
        "DELETE FROM workspace_selection_epochs
          WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision > ?4",
        params![workspace_id, lang, generation, r],
    )?;

    // 4. Restore `workspace_heads` before deleting `workspace_revisions` (its
    //    FK to `workspace_revisions` does not cascade).
    if let Some(prev) = predecessor_revision {
        tx.execute(
            "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(workspace_id, lang, generation)
             DO UPDATE SET revision = excluded.revision",
            params![workspace_id, lang, generation, prev],
        )?;
    } else {
        tx.execute(
            "DELETE FROM workspace_heads
              WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3",
            params![workspace_id, lang, generation],
        )?;
    }

    // 5. Delete candidate `workspace_revisions` rows; ON DELETE CASCADE removes
    //    every child row opened at revision > `r` across the cascade tables.
    {
        let _cascade = CascadeDelete::new(tx);
        tx.execute(
            "DELETE FROM workspace_revisions
              WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision > ?4",
            params![workspace_id, lang, generation, r],
        )?;
    }

    // 6. Reopen intervals closed by the candidate (`valid_until > r`) AFTER
    //    deleting the candidate's replacement rows so partial unique indexes
    //    (`WHERE valid_until IS NULL`) never collide.
    for &(table, has_lang) in VALID_UNTIL_TABLES {
        // Only a language that opts in ever holds rows here, so no other
        // language runs a statement against the relation.
        if table == "workspace_configuration_listing_omissions"
            && !super::workspace_inputs::tracks_listing_omissions(lang)
        {
            continue;
        }
        if table == "workspace_unavailable_configuration_inputs"
            && !super::workspace_inputs::tracks_unavailable_configuration(lang)
        {
            continue;
        }
        if table == "rust_placement_root_route_selections" {
            let _scope = Scope::new(tx, Owner::UnitSummary);
            tx.execute(
                "UPDATE rust_placement_root_route_selections SET valid_until = NULL
                  WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3
                    AND valid_until > ?4 AND valid_from < valid_until",
                params![workspace_id, lang, generation, r],
            )?;
        } else if has_lang {
            let sql = format!(
                "UPDATE {table} SET valid_until = NULL
                  WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND valid_until > ?4"
            );
            tx.execute(&sql, params![workspace_id, lang, generation, r])?;
        } else if lang == "rust" {
            let _topology_scope = Scope::new(tx, Owner::CrateTopology);
            let sql = format!(
                "UPDATE {table} SET valid_until = NULL
                  WHERE workspace_id = ?1 AND generation = ?2 AND valid_until > ?3"
            );
            tx.execute(&sql, params![workspace_id, generation, r])?;
        }
    }

    // 7. Restore predecessor selected-set completeness certificates cleared by
    //    the `workspace_heads` update trigger in step 4.
    for rev in preserved_completeness_revisions {
        tx.execute(
            "INSERT OR IGNORE INTO workspace_selected_set_completeness(
                workspace_id, lang, generation, revision
             ) VALUES(?1, ?2, ?3, ?4)",
            params![workspace_id, lang, generation, rev],
        )?;
    }

    Ok(())
}

fn rollback_pending_fence_in_tx(
    tx: &Transaction<'_>,
    fence_id: &str,
    expected_generations: Option<&HashMap<String, GenerationId>>,
) -> Result<()> {
    let rows: Vec<PendingRollbackRow> = {
        let mut stmt = tx.prepare(
            "SELECT workspace_id, lang, generation, predecessor_revision,
                        predecessor_rust_reconciled_revision,
                        predecessor_rust_reconciled_derivation,
                        predecessor_rust_route_publication_attempt
                 FROM pending_candidate_revisions
                 WHERE fence_id = ?1
                 ORDER BY workspace_id, lang, generation",
        )?;
        let iter = stmt.query_map([fence_id], |row| {
            Ok(PendingRollbackRow {
                workspace_id: row.get(0)?,
                lang: row.get(1)?,
                generation: row.get(2)?,
                predecessor_revision: row.get(3)?,
                predecessor_rust_reconciled_revision: row.get(4)?,
                predecessor_rust_reconciled_derivation: row.get(5)?,
                predecessor_route_attempt: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in iter {
            out.push(row?);
        }
        out
    };

    if let Some(expected) = expected_generations {
        for row in &rows {
            if let Some(&pub_gen) = expected.get(&row.lang)
                && pub_gen.0 != row.generation
            {
                debug_assert_eq!(
                    row.generation, pub_gen.0,
                    "candidate fence generation mismatch for {} {}",
                    row.workspace_id, row.lang
                );
                return Err(StoreError::new(format!(
                    "candidate fence generation mismatch for workspace {} lang {}: candidate generation {}, published generation {}",
                    row.workspace_id, row.lang, row.generation, pub_gen.0
                )));
            }
        }
    }

    for row in &rows {
        let rust_restore = if row.lang == "rust" {
            Some(RustReconciliationRestore {
                previous_revision: row.predecessor_rust_reconciled_revision,
                previous_derivation: row.predecessor_rust_reconciled_derivation.as_deref(),
                previous_route_attempt: row.predecessor_route_attempt,
                restore_feature_backup: true,
            })
        } else {
            None
        };
        rollback_language_to_predecessor_in_tx(
            tx,
            &row.workspace_id,
            &row.lang,
            row.generation,
            row.predecessor_revision,
            rust_restore,
        )?;
    }

    tx.execute(
        "DELETE FROM pending_candidate_revisions WHERE fence_id = ?1",
        [fence_id],
    )?;

    Ok(())
}

/// Synchronize `workspace_revision_high_water` from any higher live revisions
/// written by an older binary, and roll back any abandoned pending candidate
/// fence whose OS owner lock is no longer held.
pub(super) fn recover_pending_candidates_on_open(
    conn: &mut Connection,
    db_path: &Path,
) -> Result<()> {
    let needs_high_water_sync: bool = conn.query_row(
        "SELECT EXISTS(
                SELECT 1 FROM (
                    SELECT workspace_id, lang, generation, MAX(revision) AS max_rev
                    FROM workspace_revisions
                    GROUP BY workspace_id, lang, generation
                ) AS r
                LEFT JOIN workspace_revision_high_water AS hw
                  USING(workspace_id, lang, generation)
                WHERE hw.high_water IS NULL OR r.max_rev > hw.high_water
             )",
        [],
        |row| row.get(0),
    )?;

    if needs_high_water_sync {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO workspace_revision_high_water(workspace_id, lang, generation, high_water)
             SELECT workspace_id, lang, generation, MAX(revision)
             FROM workspace_revisions
             GROUP BY workspace_id, lang, generation
             ON CONFLICT(workspace_id, lang, generation)
             DO UPDATE SET high_water = MAX(workspace_revision_high_water.high_water, excluded.high_water)",
            [],
        )
        ?;
        tx.commit()?;
    }

    let pending_fences: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT fence_id, owner_lock_name
                 FROM pending_candidate_revisions
                 ORDER BY fence_id",
        )?;
        let iter = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        out
    };

    if pending_fences.is_empty() {
        return Ok(());
    }

    let Some(db_dir) = db_path.parent() else {
        return Err(StoreError::new(format!(
            "cannot resolve lock directory for cache database {}",
            db_path.display()
        )));
    };

    for (fence_id, owner_lock_name) in pending_fences {
        let lock_path = db_dir.join(&owner_lock_name);
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|error| {
                StoreError::new(format!(
                    "failed to open pending fence lock {}: {error}",
                    lock_path.display()
                ))
            })?;
        match lock_file.try_lock() {
            Ok(()) => {
                let lock_file = HeldFileLock::new(lock_file, lock_path.clone());
                // Owner process is gone; roll back the abandoned candidate
                // atomically in one IMMEDIATE transaction.
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                rollback_pending_fence_in_tx(&tx, &fence_id, None)?;
                tx.commit()?;
                drop(lock_file);
                let _ = std::fs::remove_file(&lock_path);
            }
            Err(TryLockError::WouldBlock) => {
                // Another live process still owns this fence; leave it alone.
            }
            Err(TryLockError::Error(error)) => {
                return Err(StoreError::new(format!(
                    "failed to probe pending fence lock {}: {error}",
                    lock_path.display()
                )));
            }
        }
    }

    Ok(())
}

/// RAII guard bracketing a candidate build for one workspace.
///
/// Any revision opened on the store for `workspace_id` while this guard is
/// live is durably recorded in `pending_candidate_revisions`. Call
/// [`Self::commit`] when publishing the candidate, or [`Self::discard`] to
/// observe any rollback failure explicitly; dropping the guard without
/// committing rolls back the candidate automatically.
#[doc(hidden)]
pub struct PendingCandidateFenceGuard {
    store: Arc<AnalyzerStore>,
    conn_key: usize,
    workspace_id: WorkspaceId,
    fence_id: String,
    published: Arc<WorkspaceSnapshots>,
    published_generations: HashMap<String, GenerationId>,
    lock_file: Option<HeldFileLock>,
    lock_path: Option<PathBuf>,
    disarmed: bool,
    post_publication: Vec<PostPublication>,
    rollback_only: bool,
}

pub(super) struct CandidateReadOwner {
    pub(super) workspace: WorkspaceId,
    pub(super) fence_id: String,
}

impl PendingCandidateFenceGuard {
    /// Bind the pending selection to candidate-owned reads on this operation.
    #[doc(hidden)]
    pub fn enter_read_scope(
        &self,
    ) -> brokk_bifrost_core::analyzer::carried_context::CarriedContextGuard {
        assert!(!self.disarmed && !self.rollback_only);
        brokk_bifrost_core::analyzer::carried_context::push_candidate_publication(Arc::new(
            CandidateReadOwner {
                workspace: self.workspace_id.clone(),
                fence_id: self.fence_id.clone(),
            },
        ))
    }

    /// Disarm the guard and clear its durable pending record in one
    /// `IMMEDIATE` transaction as the candidate is published.
    pub fn commit(&mut self) -> Result<()> {
        let store = Arc::clone(&self.store);
        let _rust_write = store.enter_rust_resolution_write_for_workspace(&self.workspace_id);
        assert!(!self.disarmed && !self.rollback_only);
        require_unfrozen(&self.workspace_id)?;
        self.mark_rollback_only();
        if CANDIDATE_WORK
            .lock()
            .expect("candidate work poisoned")
            .get(&self.fence_id)
            .is_some_and(|work| !work.prepare.is_empty())
        {
            return Err(StoreError::new("candidate context has not been prepared"));
        }
        let fence_id = self.fence_id.clone();
        let finish = FINAL_PUBLICATIONS
            .lock()
            .expect("candidate publications poisoned")
            .remove(&fence_id);
        let workspace = self.workspace_id.clone();
        let published = Arc::clone(&self.published);
        let result = self.store.conn.execute(move |conn| -> Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            validate_candidate_heads(&tx, &workspace, &fence_id, &published)?;
            for finish in finish.into_iter().flatten() {
                finish(&tx)?;
            }
            tx.execute(
                "DELETE FROM pending_candidate_revisions WHERE fence_id = ?1",
                [&fence_id],
            )?;
            tx.commit()?;
            Ok(())
        });
        result?;
        let accepted = CANDIDATE_WORK
            .lock()
            .expect("candidate work poisoned")
            .remove(&self.fence_id);
        self.finish();
        if let Some(work) = accepted {
            self.post_publication = work.finish;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn finish_installed_publication(&mut self) {
        assert!(self.disarmed);
        for finish in std::mem::take(&mut self.post_publication) {
            finish();
        }
    }

    /// Roll back every revision opened under this guard in one `IMMEDIATE`
    /// transaction and return any failure to the caller.
    pub fn discard(&mut self) -> Result<()> {
        let store = Arc::clone(&self.store);
        let _rust_write = store.enter_rust_resolution_write_for_workspace(&self.workspace_id);
        assert!(!self.disarmed);
        self.mark_rollback_only();
        let rejected_work = CANDIDATE_WORK
            .lock()
            .expect("candidate work poisoned")
            .remove(&self.fence_id);
        let rejected_final = FINAL_PUBLICATIONS
            .lock()
            .expect("candidate publications poisoned")
            .remove(&self.fence_id);
        drop((rejected_work, rejected_final));
        self.discard_inner()?;
        self.finish();
        self.store
            .clear_rust_head_manifest_set_seed_checked_for_workspace(&self.workspace_id);
        Ok(())
    }

    fn mark_rollback_only(&mut self) {
        self.rollback_only = true;
        let mut active = ACTIVE_CANDIDATE_FENCES
            .lock()
            .expect("active candidate fences poisoned");
        let owner = active
            .get_mut(&(self.conn_key, self.workspace_id.clone()))
            .expect("armed guard has an active owner");
        assert_eq!(owner.fence_id, self.fence_id);
        owner.rollback_only = true;
    }

    fn finish(&mut self) {
        self.disarmed = true;
        self.unregister_active();
        self.release_lock();
    }

    fn unregister_active(&self) {
        CANDIDATE_WORK
            .lock()
            .expect("candidate work poisoned")
            .remove(&self.fence_id);
        FINAL_PUBLICATIONS
            .lock()
            .expect("candidate publications poisoned")
            .remove(&self.fence_id);
        let mut active = ACTIVE_CANDIDATE_FENCES
            .lock()
            .expect("active candidate fences poisoned");
        let key = (self.conn_key, self.workspace_id.clone());
        if active
            .get(&key)
            .is_some_and(|owner| owner.fence_id == self.fence_id)
        {
            active.remove(&key);
        }
    }

    fn release_lock(&mut self) {
        let _ = self.lock_file.take();
        if let Some(lock_path) = self.lock_path.take() {
            let _ = std::fs::remove_file(lock_path);
        }
    }

    fn discard_inner(&mut self) -> Result<()> {
        let fence_id = self.fence_id.clone();
        let expected_generations = self.published_generations.clone();
        self.store.conn.execute(move |conn| -> Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            rollback_pending_fence_in_tx(&tx, &fence_id, Some(&expected_generations))?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Test-only helper that simulates an abrupt process crash without
    /// unwinding: unregisters the in-memory active fence and drops the OS
    /// owner lock file handle while leaving `pending_candidate_revisions` and
    /// the lock file path on disk for crash recovery on reopen.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn simulate_crash_without_unwind(mut self) -> Option<PathBuf> {
        self.disarmed = true;
        self.unregister_active();
        let _ = self.lock_file.take();
        self.lock_path.take()
    }

    /// Test-only helper returning the lock file path for a persistent fence.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn lock_path(&self) -> Option<&Path> {
        self.lock_path.as_deref()
    }
}

impl Drop for PendingCandidateFenceGuard {
    fn drop(&mut self) {
        if !self.disarmed
            && let Err(error) = self.discard()
        {
            eprintln!("candidate rollback remains pending: {error}");
            self.unregister_active();
            // Leave the owner file on disk so reopening can recover the marker.
        }
    }
}

impl AnalyzerStore {
    /// Whether any in-process candidate fence currently owns this store's
    /// writer connection. This is a non-blocking in-memory observation.
    #[doc(hidden)]
    pub fn writer_has_active_candidate_fence(&self) -> bool {
        let handle = self.conn.conn_key();
        ACTIVE_CANDIDATE_FENCES
            .lock()
            .expect("active candidate fences poisoned")
            .keys()
            .any(|(key, _)| *key == handle)
    }

    /// Wait until no in-process candidate fence owns this store's writer
    /// connection, or until `cancellation` fires. The writer connection
    /// identity is captured once; the loop then observes the in-memory fence
    /// registry, holding no writer job, build lock or connection across a poll
    /// sleep. Returns false when the cancellation fired first.
    #[doc(hidden)]
    pub fn wait_for_active_candidate_fence(
        &self,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> bool {
        let handle = self.conn.conn_key();
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            let active = ACTIVE_CANDIDATE_FENCES
                .lock()
                .expect("active candidate fences poisoned")
                .keys()
                .any(|(key, _)| *key == handle);
            if !active {
                return true;
            }
            std::thread::sleep(CANDIDATE_FENCE_POLL);
        }
    }

    pub fn building_candidate_fence_id(&self, workspace: &WorkspaceId) -> Option<String> {
        if !may_have_local_candidate(workspace) {
            return None;
        }
        let owner = current_candidate_read_owner()?;
        if owner.workspace != *workspace {
            return None;
        }
        let handle = self.conn.conn_key();
        ACTIVE_CANDIDATE_FENCES
            .lock()
            .expect("active candidate fences poisoned")
            .get(&(handle, workspace.clone()))
            .filter(|active| !active.rollback_only && active.fence_id == owner.fence_id)
            .map(|owner| owner.fence_id.clone())
    }

    /// Check the carried candidate without waiting for the fence registry.
    pub fn try_building_candidate_fence_id(&self, workspace: &WorkspaceId) -> Option<String> {
        let owner = current_candidate_read_owner()?;
        if owner.workspace != *workspace {
            return None;
        }
        let active = ACTIVE_CANDIDATE_FENCES.try_lock().ok()?;
        active
            .get(&(self.conn.conn_key(), workspace.clone()))
            .filter(|active| !active.rollback_only && active.fence_id == owner.fence_id)
            .map(|active| active.fence_id.clone())
    }

    pub fn candidate_context_is_reversible(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
    ) -> Result<bool> {
        if !may_have_local_candidate(&snapshot.workspace_id) {
            return Ok(true);
        }
        let snapshot = snapshot.clone();
        self.conn.execute(move |conn| {
            if !candidate_registered(conn, &snapshot.workspace_id) {
                return Ok(true);
            }
            writer_owns_candidate_revision(conn, &snapshot)
        })
    }

    #[doc(hidden)]
    pub fn prepare_candidate_context(
        &self,
        workspace: &WorkspaceId,
        work: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        if let Some(fence) = self.building_candidate_fence_id(workspace) {
            CANDIDATE_WORK
                .lock()
                .expect("candidate work poisoned")
                .entry(fence)
                .or_default()
                .prepare
                .push(Box::new(work));
            Ok(())
        } else {
            work()
        }
    }

    #[doc(hidden)]
    pub fn run_candidate_context_preparations(&self, workspace: &WorkspaceId) -> Result<()> {
        if let Some(fence) = self.building_candidate_fence_id(workspace) {
            let tasks = CANDIDATE_WORK
                .lock()
                .expect("candidate work poisoned")
                .get_mut(&fence)
                .map(|work| std::mem::take(&mut work.prepare))
                .unwrap_or_default();
            for task in tasks {
                task()?;
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn after_candidate_commit(
        &self,
        workspace: &WorkspaceId,
        work: impl FnOnce() + Send + Sync + 'static,
    ) {
        if let Some(fence) = self.building_candidate_fence_id(workspace) {
            CANDIDATE_WORK
                .lock()
                .expect("candidate work poisoned")
                .entry(fence)
                .or_default()
                .finish
                .push(Box::new(work));
        } else {
            work();
        }
    }

    /// Arm a crash-safe candidate fence for `workspace_id`.
    #[doc(hidden)]
    pub fn begin_pending_candidate_fence(
        self: &Arc<Self>,
        workspace_id: &WorkspaceId,
        published: &WorkspaceSnapshots,
    ) -> Result<PendingCandidateFenceGuard> {
        let fence_id = next_fence_id();
        let persistent_dir = self.conn.persistent_dir();
        let owner_lock_name = owner_lock_file_name(&fence_id, persistent_dir.is_some());

        let (lock_file, lock_path) = if let Some(dir) = persistent_dir {
            let path = dir.join(&owner_lock_name);
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|error| {
                    StoreError::new(format!(
                        "failed to create candidate fence lock {}: {error}",
                        path.display()
                    ))
                })?;
            let lock = match file.try_lock() {
                Ok(()) => HeldFileLock::new(file, path.clone()),
                Err(error) => {
                    return Err(StoreError::new(format!(
                        "failed to lock candidate fence {}: {error}",
                        path.display()
                    )));
                }
            };
            (Some(lock), Some(path))
        } else {
            (None, None)
        };

        let published_generations: HashMap<String, GenerationId> = published
            .iter()
            .map(|(lang, snap)| (lang.clone(), snap.generation))
            .collect();
        let published = Arc::new(published.clone());
        // Register on the writer so no global epoch mutation can start
        // before the fence check and finish after the fence is armed.
        let registered = self.conn.execute({
            let workspace_id = workspace_id.clone();
            let fence_id = fence_id.clone();
            let published = Arc::clone(&published);
            move |conn| {
                let handle_key = conn_key(conn);
                let mut uninstalled_heads =
                    super::current_public_workspace_heads(conn, &workspace_id)?;
                uninstalled_heads.retain(|lang, _| !published.contains_key(lang));
                let mut active = ACTIVE_CANDIDATE_FENCES
                    .lock()
                    .expect("active candidate fences poisoned");
                let key = (handle_key, workspace_id.clone());
                if active.contains_key(&key) {
                    return Err(StoreError::new(format!(
                        "a candidate fence is already active for workspace {}",
                        workspace_id.as_str()
                    )));
                }
                active.insert(
                    key,
                    ActiveCandidateFence {
                        fence_id,
                        owner_lock_name,
                        published,
                        uninstalled_heads: Arc::new(uninstalled_heads),
                        rollback_only: false,
                    },
                );
                Ok(handle_key)
            }
        });
        let handle_key = match registered {
            Ok(handle_key) => handle_key,
            Err(error) => {
                drop(lock_file);
                if let Some(path) = lock_path {
                    let _ = std::fs::remove_file(path);
                }
                return Err(error);
            }
        };

        Ok(PendingCandidateFenceGuard {
            store: Arc::clone(self),
            conn_key: handle_key,
            workspace_id: workspace_id.clone(),
            fence_id,
            published,
            published_generations,
            lock_file,
            lock_path,
            disarmed: false,
            post_publication: Vec::new(),
            rollback_only: false,
        })
    }

    /// Discard every candidate revision opened past `published` for
    /// `workspace_id` in one `IMMEDIATE` transaction.
    ///
    /// A language whose head moved to a different generation than `published`
    /// discards nothing and returns an error.
    #[doc(hidden)]
    pub fn discard_candidate_revisions(
        &self,
        workspace_id: &WorkspaceId,
        published: &WorkspaceSnapshots,
    ) -> Result<()> {
        let _rust_write = self.enter_rust_resolution_write_for_workspace(workspace_id);
        let workspace_id_str = workspace_id.as_str().to_owned();
        let published_by_lang: BTreeMap<String, (GenerationId, i64)> = published
            .iter()
            .map(|(lang, snap)| (lang.clone(), (snap.generation, snap.revision)))
            .collect();
        let result = self.conn.execute(move |conn| -> Result<()> {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                ?;
            let heads: Vec<(String, i64, i64)> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT lang, generation, revision FROM workspace_heads
                          WHERE workspace_id = ?1
                          ORDER BY lang, generation",
                    )
                    ?;
                let iter = stmt
                    .query_map([&workspace_id_str], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    ?;
                let mut out = Vec::new();
                for row in iter {
                    out.push(row?);
                }
                out
            };

            let mut to_rollback: Vec<(String, i64, Option<i64>)> = Vec::new();
            for (lang, generation, head_rev) in heads {
                match published_by_lang.get(&lang) {
                    Some(&(pub_gen, pub_rev)) => {
                        if generation != pub_gen.0 {
                            debug_assert_eq!(
                                generation, pub_gen.0,
                                "discard_candidate_revisions generation mismatch for {workspace_id_str} {lang}"
                            );
                            return Err(StoreError::new(format!(
                                "candidate generation mismatch for workspace {workspace_id_str} lang {lang}: head generation {generation}, published generation {}",
                                pub_gen.0
                            )));
                        }
                        if head_rev > pub_rev {
                            to_rollback.push((lang, generation, Some(pub_rev)));
                        }
                    }
                    None => {
                        to_rollback.push((lang, generation, None));
                    }
                }
            }

            for (lang, generation, predecessor) in to_rollback {
                rollback_language_to_predecessor_in_tx(
                    &tx,
                    &workspace_id_str,
                    &lang,
                    generation,
                    predecessor,
                    None,
                )?;
            }

            tx.commit()?;
            Ok(())
        });
        self.clear_rust_head_manifest_set_seed_checked_for_workspace(workspace_id);
        result
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#19654: inherited fence descriptors prevented recovery")]
    fn inherited_fence_descriptor_does_not_block_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let workspace = WorkspaceId("a".repeat(64));
        let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);
        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());
        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let inherited = guard
            .lock_file
            .as_ref()
            .unwrap()
            .file()
            .try_clone()
            .unwrap();
        let _scope = guard.enter_read_scope();
        write_rust_candidate_revision(&store, &workspace, pred.revision);
        let path = guard.simulate_crash_without_unwind().unwrap();
        drop(store);
        let reopened = AnalyzerStore::open_persistent(&db).unwrap();
        let count: i64 = reopened.conn.execute(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM pending_candidate_revisions",
                [],
                |row| row.get(0),
            )
            .unwrap()
        });
        assert_eq!(count, 0);
        assert!(!path.exists());
        drop(inherited);
    }
    use super::*;
    use crate::analyzer::store::WorkspaceSnapshotId;
    use crate::analyzer::store::workspace_inputs::open_workspace_revision;
    use std::collections::BTreeSet;

    /// Logical dump of every revision/workspace-scoped non-content-addressed
    /// table for `workspace_id`, excluding `workspace_revision_high_water`
    /// (which intentionally advances monotonically and is never rolled back)
    /// and `pending_candidate_*` (checked separately to be empty).
    fn logical_dump_workspace_tables(conn: &Connection) -> BTreeMap<String, Vec<String>> {
        let mut tables: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master
                      WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                      ORDER BY name",
                )
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        tables.retain(|name| {
            name != "workspace_revision_high_water"
                && name != "selected_publication_sequences"
                && !name.starts_with("pending_candidate_")
                && name != "schema_migrations"
                && name != "cache_meta"
        });

        let mut dump = BTreeMap::new();
        for table in tables {
            let cols: Vec<String> = {
                let mut stmt = conn
                    .prepare(&format!("PRAGMA table_info(\"{table}\")"))
                    .unwrap();
                stmt.query_map([], |row| row.get::<_, String>(1))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect()
            };
            if cols.is_empty() {
                continue;
            }
            let select_exprs: Vec<String> =
                cols.iter().map(|c| format!("quote(\"{c}\")")).collect();
            let order_by: Vec<String> = cols.iter().map(|c| format!("\"{c}\"")).collect();
            let sql = format!(
                "SELECT {} FROM \"{table}\" ORDER BY {}",
                select_exprs.join(" || ',' || "),
                order_by.join(", ")
            );
            let mut stmt = conn.prepare(&sql).unwrap();
            let rows: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            if !rows.is_empty() {
                dump.insert(table, rows);
            }
        }
        dump
    }

    fn seed_rust_predecessor(
        store: &AnalyzerStore,
        workspace: &WorkspaceId,
    ) -> WorkspaceSnapshotId {
        let ws = workspace.clone();
        let revision = store
            .conn
            .execute_fixture(move |conn| -> Result<i64> {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    ?;
                let rev = open_workspace_revision(&tx, &ws, "rust", GenerationId::BOOTSTRAP, None)?;
                let deriv = [7u8; 32];
                let digest = [9u8; 32];
                let unit_key = [11u8; 32];
                let proj_digest = [13u8; 32];
                tx.execute(
                    "INSERT INTO rust_crate_reconciliations(workspace_id, generation, revision, derivation_identity)
                     VALUES(?1, 0, ?2, ?3)",
                    params![ws.as_str(), rev, deriv.as_slice()],
                )
                ?;
                tx.execute(
                    "INSERT INTO rust_feature_discoveries(workspace_id, generation, input_digest, publication_revision)
                     VALUES(?1, 0, ?2, ?3)",
                    params![ws.as_str(), digest.as_slice(), rev],
                )
                ?;
                tx.execute(
                    "INSERT INTO rust_feature_projections(
                        workspace_id, generation, input_digest, unit_key,
                        projection_digest, complete, reason, manifest_path, configuration_directory
                     ) VALUES(?1, 0, ?2, ?3, ?4, 1, NULL, 'Cargo.toml', '')",
                    params![
                        ws.as_str(),
                        digest.as_slice(),
                        unit_key.as_slice(),
                        proj_digest.as_slice()
                    ],
                )
                ?;
                tx.execute(
                    "INSERT INTO rust_feature_projection_packages(
                        workspace_id, generation, input_digest, unit_key,
                        manifest_path, features, complete
                     ) VALUES(?1, 0, ?2, ?3, 'Cargo.toml', jsonb('[\"default\"]'), 1)",
                    params![ws.as_str(), digest.as_slice(), unit_key.as_slice()],
                )
                ?;
                tx.execute(
                    "INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
                     VALUES(?1, 'rust', 0, ?2, 1)",
                    params![ws.as_str(), rev],
                )
                ?;
                tx.commit()?;
                Ok(rev)
            })
            .unwrap();
        WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "rust".to_owned(),
            generation: GenerationId::BOOTSTRAP,
            revision,
        }
    }

    fn write_rust_candidate_revision(
        store: &AnalyzerStore,
        workspace: &WorkspaceId,
        head: i64,
    ) -> i64 {
        let ws = workspace.clone();
        store
            .conn
            .execute_fixture(move |conn| -> Result<i64> {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    ?;
                let rev =
                    open_workspace_revision(&tx, &ws, "rust", GenerationId::BOOTSTRAP, Some(head))?;
                // Simulate a candidate rewriting reconciliation & feature projections.
                let new_deriv = [7u8; 32];
                let new_digest = [99u8; 32];
                tx.execute(
                    "DELETE FROM rust_feature_projection_packages WHERE workspace_id = ?1 AND generation = 0",
                    [ws.as_str()],
                )
                ?;
                tx.execute(
                    "DELETE FROM rust_feature_projections WHERE workspace_id = ?1 AND generation = 0",
                    [ws.as_str()],
                )
                ?;
                tx.execute(
                    "DELETE FROM rust_feature_discoveries WHERE workspace_id = ?1 AND generation = 0",
                    [ws.as_str()],
                )
                ?;
                tx.execute(
                    "UPDATE rust_crate_reconciliations SET revision = ?2, derivation_identity = ?3
                      WHERE workspace_id = ?1 AND generation = 0",
                    params![ws.as_str(), rev, new_deriv.as_slice()],
                )
                ?;
                tx.execute(
                    "INSERT INTO rust_feature_discoveries(workspace_id, generation, input_digest, publication_revision)
                     VALUES(?1, 0, ?2, ?3)",
                    params![ws.as_str(), new_digest.as_slice(), rev],
                )
                ?;
                tx.execute(
                    "INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
                     VALUES(?1, 'rust', 0, ?2, 2)",
                    params![ws.as_str(), rev],
                )
                ?;
                tx.commit()?;
                Ok(rev)
            })
            .unwrap()
    }

    fn seed_root_route_intervals(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId) {
        let snapshot = snapshot.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute("INSERT INTO blobs(blob_oid,lang) VALUES(printf('%040x',987654),'rust')", []).unwrap();
            let blob = conn.last_insert_rowid();
            conn.execute("INSERT INTO resolution_unit_summaries(lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES('rust','rust_crate',zeroblob(32),zeroblob(32),'interval-test',zeroblob(32),1,zeroblob(32),'complete')", []).unwrap();
            let summary = conn.last_insert_rowid();
            for path in ["src/lib.rs", "src/new.rs"] {
                conn.execute("INSERT INTO rust_placement_root_route_seals VALUES(?1,?2,?3,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0)", params![summary,path,blob]).unwrap();
            }
            conn.execute("INSERT INTO rust_placement_root_route_selections VALUES(?1,'rust',0,zeroblob(32),'src/lib.rs',?2,NULL,?3,?4,zeroblob(32))", params![snapshot.workspace_id.as_str(),snapshot.revision,summary,blob]).unwrap();
            // A prior same-revision replacement left an empty version. Rollback
            // must preserve it as empty rather than reopening it.
            conn.execute("INSERT INTO rust_placement_root_route_selections SELECT workspace_id,lang,generation,unit_key,rel_path,valid_from,valid_from,summary_id,blob_id,product_digest FROM rust_placement_root_route_selections WHERE workspace_id=?1 AND rel_path='src/lib.rs' AND valid_until IS NULL", [snapshot.workspace_id.as_str()]).unwrap();
            conn.execute("INSERT INTO rust_placement_root_route_publications SELECT ?1,'rust',0,?2,incarnation,zeroblob(32),zeroblob(32),1 FROM workspace_revision_incarnations WHERE workspace_id=?1 AND lang='rust' AND generation=0 AND revision=?2", params![snapshot.workspace_id.as_str(),snapshot.revision]).unwrap();
        });
    }

    fn write_root_route_candidate(store: &AnalyzerStore, workspace: &WorkspaceId, revision: i64) {
        let workspace = workspace.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute("UPDATE rust_placement_root_route_selections SET valid_until=?2 WHERE workspace_id=?1 AND rel_path='src/lib.rs' AND valid_until IS NULL", params![workspace.as_str(),revision]).unwrap();
            conn.execute("INSERT INTO rust_placement_root_route_selections SELECT workspace_id,lang,generation,unit_key,rel_path,?2,NULL,summary_id,blob_id,product_digest FROM rust_placement_root_route_selections WHERE workspace_id=?1 AND rel_path='src/lib.rs' AND valid_until=?2", params![workspace.as_str(),revision]).unwrap();
            conn.execute("INSERT INTO rust_placement_root_route_selections SELECT workspace_id,lang,generation,unit_key,'src/new.rs',?2,NULL,summary_id,blob_id,product_digest FROM rust_placement_root_route_selections WHERE workspace_id=?1 AND rel_path='src/lib.rs' AND valid_from=?2", params![workspace.as_str(),revision]).unwrap();
            conn.execute("INSERT INTO rust_placement_root_route_selections SELECT workspace_id,lang,generation,unit_key,rel_path,valid_from,valid_from,summary_id,blob_id,product_digest FROM rust_placement_root_route_selections WHERE workspace_id=?1 AND rel_path='src/lib.rs' AND valid_from=?2 AND valid_until IS NULL", params![workspace.as_str(),revision]).unwrap();
            conn.execute("INSERT INTO rust_placement_root_route_publications SELECT ?1,'rust',0,?2,incarnation,zeroblob(32),zeroblob(32),2 FROM workspace_revision_incarnations WHERE workspace_id=?1 AND lang='rust' AND generation=0 AND revision=?2", params![workspace.as_str(),revision]).unwrap();
        });
    }

    #[test]
    fn frozen_projection_refuses_revision_and_releases_after_last_guard() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = WorkspaceId::for_session();
        let first = store.freeze_workspace_projection(&workspace);
        let second = store.freeze_workspace_projection(&workspace);
        drop(first);
        let attempted = workspace.clone();
        let error = store.conn.execute_fixture(move |conn| {
            let tx = conn.transaction().unwrap();
            open_workspace_revision(&tx, &attempted, "rust", GenerationId::BOOTSTRAP, None)
                .unwrap_err()
        });
        assert_eq!(
            error.kind(),
            brokk_bifrost_core::analyzer::store_error::StoreErrorKind::ReadOnlyWorkspace
        );
        drop(second);
        let attempted = workspace.clone();
        store.conn.execute_fixture(move |conn| {
            let tx = conn.transaction().unwrap();
            open_workspace_revision(&tx, &attempted, "rust", GenerationId::BOOTSTRAP, None)
                .unwrap();
        });
    }

    #[test]
    fn schema_to_code_discard_inventory_is_exhaustive() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();

        let tables: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master
                      WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                      ORDER BY name",
                )
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };

        let mut actual_valid_until: BTreeMap<String, bool> = BTreeMap::new();
        let mut actual_wr_fk: BTreeMap<String, bool> = BTreeMap::new();
        let mut actual_non_cascade_wfv_fk: BTreeSet<String> = BTreeSet::new();

        for table in &tables {
            let cols: BTreeSet<String> = {
                let mut stmt = conn
                    .prepare(&format!("PRAGMA table_info(\"{table}\")"))
                    .unwrap();
                stmt.query_map([], |row| row.get::<_, String>(1))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect()
            };
            if cols.contains("valid_until") {
                actual_valid_until.insert(table.clone(), cols.contains("lang"));
            }

            let mut fk_stmt = conn
                .prepare(&format!("PRAGMA foreign_key_list(\"{table}\")"))
                .unwrap();
            let fks: Vec<(String, String)> = fk_stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(2)?, row.get::<_, String>(6)?))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            for (target, on_delete) in fks {
                if target == "workspace_revisions" {
                    actual_wr_fk.insert(table.clone(), on_delete.eq_ignore_ascii_case("CASCADE"));
                }
                if target == "workspace_file_versions" && !on_delete.eq_ignore_ascii_case("CASCADE")
                {
                    actual_non_cascade_wfv_fk.insert(table.clone());
                }
            }
        }

        let expected_valid_until: BTreeMap<String, bool> = VALID_UNTIL_TABLES
            .iter()
            .map(|&(name, has_lang)| (name.to_owned(), has_lang))
            .collect();
        assert_eq!(
            actual_valid_until, expected_valid_until,
            "VALID_UNTIL_TABLES must match every table in sqlite_master with a valid_until column"
        );

        let expected_wr_fk: BTreeMap<String, bool> = WORKSPACE_REVISIONS_FK_TABLES
            .iter()
            .map(|&(name, cascade)| (name.to_owned(), cascade))
            .collect();
        assert_eq!(
            actual_wr_fk, expected_wr_fk,
            "WORKSPACE_REVISIONS_FK_TABLES must match every table with an FK to workspace_revisions"
        );

        let expected_non_cascade_wfv: BTreeSet<String> = NON_CASCADE_FILE_VERSION_FK_TABLES
            .iter()
            .map(|&name| name.to_owned())
            .collect();
        assert_eq!(
            actual_non_cascade_wfv_fk, expected_non_cascade_wfv,
            "NON_CASCADE_FILE_VERSION_FK_TABLES must match every table with a non-cascading FK to workspace_file_versions"
        );
    }

    #[test]
    fn crash_recovery_a_killed_fence_is_discarded_on_open_and_high_water_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("a".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);
        seed_root_route_intervals(&store, &pred);
        let pre_dump = store
            .conn
            .execute(|conn| logical_dump_workspace_tables(conn));

        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());

        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let cand_rev = write_rust_candidate_revision(&store, &workspace, pred.revision);
        write_root_route_candidate(&store, &workspace, cand_rev);
        assert_eq!(cand_rev, pred.revision + 1);

        // Simulate abrupt process crash without unwinding.
        let lock_path = guard.simulate_crash_without_unwind().unwrap();
        assert!(lock_path.exists());
        drop(store);

        // Reopen: abandoned pending fence must be rolled back completely,
        // high-water preserved, and the next revision strictly fresh.
        let reopened = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let ws = workspace.clone();
        let (post_dump, pending_count, high_water, fk_violations) =
            reopened.conn.execute(move |conn| {
                let dump = logical_dump_workspace_tables(conn);
                let pending: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM pending_candidate_revisions",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let hw: i64 = conn
                    .query_row(
                        "SELECT high_water FROM workspace_revision_high_water
                          WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                        [ws.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                let fk: i64 = conn
                    .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                (dump, pending, hw, fk)
            });
        assert_eq!(post_dump, pre_dump);
        assert_eq!(pending_count, 0);
        assert_eq!(high_water, cand_rev);
        assert_eq!(fk_violations, 0);
        assert!(!lock_path.exists());

        let ws = workspace.clone();
        let next_rev = reopened
            .conn
            .execute(move |conn| -> Result<i64> {
                let tx = conn.transaction()?;
                let rev = open_workspace_revision(
                    &tx,
                    &ws,
                    "rust",
                    GenerationId::BOOTSTRAP,
                    Some(pred.revision),
                )?;
                tx.commit()?;
                Ok(rev)
            })
            .unwrap();
        assert_eq!(next_rev, cand_rev + 1);
    }

    #[test]
    fn crash_recovery_b_older_writer_publication_survives_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("b".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);
        // Simulate an older binary writing revision 5 directly (no pending
        // candidate row, no high-water update).
        let ws = workspace.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                 VALUES(?1, 'rust', 0, 5)",
                [ws.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE workspace_heads SET revision = 5
                  WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                [ws.as_str()],
            )
            .unwrap();
        });
        drop(store);

        let reopened = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let (head, hw) = reopened.conn.execute(move |conn| {
            let head: i64 = conn
                .query_row(
                    "SELECT revision FROM workspace_heads
                      WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                    [workspace.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            let hw: i64 = conn
                .query_row(
                    "SELECT high_water FROM workspace_revision_high_water
                      WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                    [workspace.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            (head, hw)
        });
        assert!(head > pred.revision);
        assert_eq!(head, 5);
        assert_eq!(hw, 5);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: public current selection must hide a pending candidate revision"
    )]
    fn public_current_selection_hides_pending_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AnalyzerStore::open_persistent(&dir.path().join("cache.db")).unwrap());
        let workspace = WorkspaceId("f".repeat(64));
        let predecessor = seed_rust_predecessor(&store, &workspace);
        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), predecessor.clone());

        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let revision = write_rust_candidate_revision(&store, &workspace, predecessor.revision);
        drop(_candidate_writes);
        assert_ne!(revision, predecessor.revision);
        let selected = store
            .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
            .unwrap();
        assert_eq!(selected.get("rust"), Some(&predecessor));
        let candidate = [(
            "rust".to_owned(),
            super::super::WorkspaceSnapshotId {
                revision,
                ..predecessor
            },
        )]
        .into_iter()
        .collect();
        assert!(
            store
                .pin_revisions(&candidate)
                .unwrap_err()
                .is_revision_retired()
        );
        let _candidate_pin = {
            let _candidate_scope = guard.enter_read_scope();
            store.pin_revisions(&candidate).unwrap()
        };
        assert!(
            store
                .pin_revisions(&candidate)
                .unwrap_err()
                .is_revision_retired()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: a Busy commit and discard retain ownership until rollback succeeds"
    )]
    fn busy_candidate_resolution_retains_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let store = Arc::new(AnalyzerStore::open_persistent(&path).unwrap());
        let workspace = WorkspaceId("e".repeat(64));
        let predecessor = seed_rust_predecessor(&store, &workspace);
        let published = [("rust".to_owned(), predecessor.clone())]
            .into_iter()
            .collect();
        let mut guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let owner_path = guard.lock_path().unwrap().to_path_buf();
        write_rust_candidate_revision(&store, &workspace, predecessor.revision);
        store
            .conn
            .execute(|conn| conn.busy_timeout(std::time::Duration::ZERO))
            .unwrap();

        let final_hook = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observe = Arc::clone(&final_hook);
        stage_final_publication(guard.fence_id.clone(), move |_| {
            observe.store(true, Ordering::Release);
            Ok(())
        });
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(guard.commit().unwrap_err().is_busy());
        assert!(guard.discard().unwrap_err().is_busy());
        assert!(owner_path.exists());
        assert_eq!(
            store
                .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
                .unwrap()
                .get("rust"),
            Some(&predecessor),
        );
        writer.execute_batch("ROLLBACK").unwrap();
        guard.discard().unwrap();
        assert!(!owner_path.exists());
        assert!(!final_hook.load(Ordering::Acquire));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: a failed final transaction cannot expose a Rust reconciliation switch"
    )]
    fn late_context_refusal_rolls_back_final_switch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let store = Arc::new(AnalyzerStore::open_persistent(&path).unwrap());
        let workspace = WorkspaceId("a".repeat(64));
        let predecessor = seed_rust_predecessor(&store, &workspace);
        let published = [("rust".to_owned(), predecessor.clone())]
            .into_iter()
            .collect();
        let mut fence = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate = fence.enter_read_scope();
        let owned_workspace = workspace.clone();
        let old = predecessor.revision;
        let next = store
            .conn
            .execute_fixture(move |conn| -> Result<i64> {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let revision = open_workspace_revision(
                    &tx,
                    &owned_workspace,
                    "rust",
                    GenerationId::BOOTSTRAP,
                    Some(old),
                )?;
                tx.commit()?;
                Ok(revision)
            })
            .unwrap();

        let reader = Connection::open(&path).unwrap();
        let selected_reconcile = || {
            reader.query_row(
            "SELECT revision FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=0",
            [workspace.as_str()], |row| row.get::<_, i64>(0)
        ).unwrap()
        };
        assert_eq!(selected_reconcile(), old);
        let owned_workspace = workspace.clone();
        stage_final_publication(fence.fence_id.clone(), move |tx| {
            tx.execute(
                "UPDATE rust_crate_reconciliations SET revision=?2 WHERE workspace_id=?1 AND generation=0",
                params![owned_workspace.as_str(), next],
            )?;
            Err(StoreError::new(
                "injected failure after reconciliation switch",
            ))
        });
        let error = fence.commit().unwrap_err();
        assert!(error.to_string().contains("injected failure"));
        assert_eq!(selected_reconcile(), old);
        assert_eq!(
            store
                .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
                .unwrap()
                .get("rust"),
            Some(&predecessor)
        );
        fence.discard().unwrap();
        assert_eq!(selected_reconcile(), old);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: fenced producer epoch checks cannot rotate global rows or withdraw derived products"
    )]
    fn candidate_producer_checks_preserve_global_authority() {
        use super::super::test_adapters::fixtures::insert_complete_python_blob;
        use brokk_bifrost_core::analyzer::Language;

        let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("python", "source")
            .unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let snapshot = store
            .sync_workspace_snapshot_for_workspace(
                &workspace,
                "python",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        insert_complete_python_blob(
            &store,
            "1111111111111111111111111111111111111111",
            generation.get(),
        );
        let ensure_resolution =
            || store.ensure_resolution_producer_epoch("python", Language::Python);
        let ensure_ir = || store.ensure_semantic_ir_producer_epoch("python", "expected-ir");
        assert!(ensure_resolution().unwrap());
        assert!(ensure_ir().unwrap());
        let selected = snapshot.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO surface_sets(blob_id,generation,source_facts_version,producer_epoch,publication_witness,list_digest,fingerprint)
                 SELECT b.id,b.generation,1,e.producer_epoch,1,zeroblob(32),zeroblob(32)
                 FROM blobs b JOIN resolution_producer_epochs e USING(lang)",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summaries(lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state,output_digest)
                 SELECT lang,'python_environment',zeroblob(32),zeroblob(32),producer_epoch,zeroblob(32),1,'complete',zeroblob(32)
                 FROM resolution_producer_epochs WHERE lang='python'",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
                 VALUES(?1,'python',?2,zeroblob(32),?3,?4)",
                params![selected.workspace_id.as_str(), selected.generation.get(), selected.revision, conn.last_insert_rowid()],
            ).unwrap();
        });
        let published = [("python".to_owned(), snapshot)].into_iter().collect();
        let mut fence = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let scope = fence.enter_read_scope();
        assert!(!ensure_resolution().unwrap());
        assert!(!ensure_ir().unwrap());

        for rival in [Some("rival"), None] {
            store.conn.execute_fixture(move |conn| {
                if let Some(rival) = rival {
                    conn.execute("UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='python'", [rival]).unwrap();
                    conn.execute("UPDATE semantic_ir_producer_epochs SET producer_epoch=?1 WHERE lang='python'", [rival]).unwrap();
                } else {
                    conn.execute("DELETE FROM resolution_producer_epochs WHERE lang='python'", []).unwrap();
                    conn.execute("DELETE FROM semantic_ir_producer_epochs WHERE lang='python'", []).unwrap();
                }
            });
            let resolution = ensure_resolution();
            let ir = ensure_ir();
            let state = store.conn.execute_fixture(|conn| conn.query_row(
                "SELECT (SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='python'),
                        (SELECT producer_epoch FROM semantic_ir_producer_epochs WHERE lang='python'),
                        (SELECT count(*) FROM surface_sets),
                        (SELECT count(*) FROM resolution_unit_summary_versions)",
                [],
                |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?)),
            ).unwrap());
            assert_eq!(
                state,
                (rival.map(str::to_owned), rival.map(str::to_owned), 1, 1)
            );
            assert!(resolution.unwrap_err().is_incompatible_epoch());
            assert!(ir.unwrap_err().is_incompatible_epoch());
        }
        drop(scope);
        fence.discard().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: a fenced build initializes virgin epochs and never rotates an existing language"
    )]
    fn virgin_candidate_epochs_are_insert_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("cache.db")).unwrap();
        let python = [("python".to_owned(), "source-1".to_owned())];
        let initial = store
            .initialize_candidate_build_epochs(&python, "resolution-1", Some("ir-1"))
            .unwrap();
        assert_eq!(
            store
                .require_matching_build_epochs(&python, "resolution-1", Some("ir-1"))
                .unwrap(),
            initial
        );
        let mixed = [("go".to_owned(), "source-1".to_owned()), python[0].clone()];
        assert!(
            store
                .initialize_candidate_build_epochs(&mixed, "resolution-2", Some("ir-1"))
                .unwrap_err()
                .is_incompatible_epoch()
        );
        // Go's insert precedes the mismatching Python row, so all its tentative
        // epoch rows must roll back together.
        assert!(
            store
                .require_matching_build_epochs(&mixed[..1], "resolution-2", Some("ir-1"))
                .unwrap_err()
                .is_incompatible_epoch()
        );
        assert_eq!(
            store
                .require_matching_build_epochs(&python, "resolution-1", Some("ir-1"))
                .unwrap(),
            initial
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: opening a candidate refuses a moved physical predecessor"
    )]
    fn pending_candidate_does_not_adopt_moved_predecessor() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(AnalyzerStore::open_persistent(&dir.path().join("cache.db")).unwrap());
        let workspace = WorkspaceId("b".repeat(64));
        let predecessor = seed_rust_predecessor(&store, &workspace);
        let moved = write_rust_candidate_revision(&store, &workspace, predecessor.revision);
        let published = [("rust".to_owned(), predecessor)].into_iter().collect();
        let mut guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let error = store
            .conn
            .execute_fixture(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                open_workspace_revision(
                    &tx,
                    &workspace,
                    "rust",
                    GenerationId::BOOTSTRAP,
                    Some(moved),
                )
            })
            .unwrap_err();
        assert!(error.is_stale_generation(), "{error}");
        guard.discard().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14696: a returning language uses its captured durable predecessor and rolls back to it"
    )]
    fn returning_language_uses_captured_predecessor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let store = Arc::new(AnalyzerStore::open_persistent(&path).unwrap());
        let workspace = WorkspaceId("b".repeat(64));
        let predecessor = seed_rust_predecessor(&store, &workspace);
        let advance = |store: &AnalyzerStore, generation, head| {
            let workspace = workspace.clone();
            store.conn.execute_fixture(move |conn| -> Result<i64> {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let revision = open_workspace_revision(&tx, &workspace, "rust", generation, head)?;
                tx.commit()?;
                Ok(revision)
            })
        };
        let mut fence = store
            .begin_pending_candidate_fence(&workspace, &WorkspaceSnapshots::default())
            .unwrap();
        let _candidate = fence.enter_read_scope();
        let next = advance(&store, GenerationId::BOOTSTRAP, Some(predecessor.revision)).unwrap();
        drop(_candidate);
        assert!(next > predecessor.revision);
        let reader = Connection::open(&path).unwrap();
        let pending: Option<i64> = reader.query_row(
            "SELECT predecessor_revision FROM pending_candidate_revisions WHERE workspace_id=?1 AND lang='rust'",
            [workspace.as_str()], |row| row.get(0),
        ).unwrap();
        assert_eq!(pending, Some(predecessor.revision));
        fence.discard().unwrap();
        assert_eq!(
            store
                .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
                .unwrap()
                .get("rust"),
            Some(&predecessor)
        );

        // Use a separate SQLite connection. AnalyzerStore handles opened
        // on the same path share the process-local writer.
        let mut rival = Connection::open(&path).unwrap();
        let mut advance_rival = |generation, head| {
            let tx = rival
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let revision =
                open_workspace_revision(&tx, &workspace, "rust", generation, head).unwrap();
            tx.commit().unwrap();
            revision
        };
        let mut fence = store
            .begin_pending_candidate_fence(&workspace, &WorkspaceSnapshots::default())
            .unwrap();
        let moved = advance_rival(GenerationId::BOOTSTRAP, Some(predecessor.revision));
        let _candidate = fence.enter_read_scope();
        let error = advance(&store, GenerationId::BOOTSTRAP, Some(moved)).unwrap_err();
        drop(_candidate);
        assert!(error.is_stale_generation(), "{error}");
        fence.discard().unwrap();
        assert_eq!(
            store
                .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
                .unwrap()["rust"]
                .revision,
            moved
        );
        let epochs = store
            .ensure_language_epoch_values(&[("rust".into(), "new-source-epoch".into())])
            .unwrap();
        let generation = epochs["rust"];
        assert_ne!(generation, GenerationId::BOOTSTRAP);
        let mut fence = store
            .begin_pending_candidate_fence(&workspace, &WorkspaceSnapshots::default())
            .unwrap();
        // The old generation still has a physical head. It cannot become the
        // predecessor of the new generation's first candidate.
        let old_head: i64 = reader.query_row(
            "SELECT revision FROM workspace_heads WHERE workspace_id=?1 AND lang='rust' AND generation=0",
            [workspace.as_str()], |row| row.get(0),
        ).unwrap();
        assert_eq!(old_head, moved);
        let _candidate = fence.enter_read_scope();
        advance(&store, generation, None).unwrap();
        drop(_candidate);
        fence.discard().unwrap();
        assert!(
            store
                .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
                .unwrap()
                .is_empty()
        );

        let mut fence = store
            .begin_pending_candidate_fence(&workspace, &WorkspaceSnapshots::default())
            .unwrap();
        let created = advance_rival(generation, None);
        let _candidate = fence.enter_read_scope();
        let error = advance(&store, generation, Some(created)).unwrap_err();
        drop(_candidate);
        assert!(error.is_stale_generation(), "{error}");
        fence.discard().unwrap();
    }

    #[test]
    fn crash_recovery_c_refused_candidate_leaves_no_pending_record() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("c".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);
        seed_root_route_intervals(&store, &pred);
        let pre_dump = store
            .conn
            .execute(|conn| logical_dump_workspace_tables(conn));

        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());

        let mut guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let lock_path = guard.lock_path().unwrap().to_path_buf();
        let cand_rev = write_rust_candidate_revision(&store, &workspace, pred.revision);
        write_root_route_candidate(&store, &workspace, cand_rev);
        assert_eq!(cand_rev, pred.revision + 1);
        guard.discard().unwrap();

        let (post_dump, pending_count, hw) = store.conn.execute(move |conn| {
            let dump = logical_dump_workspace_tables(conn);
            let pending: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pending_candidate_revisions",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let hw: i64 = conn
                .query_row(
                    "SELECT high_water FROM workspace_revision_high_water
                      WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                    [workspace.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            (dump, pending, hw)
        });
        assert_eq!(post_dump, pre_dump);
        assert_eq!(pending_count, 0);
        assert_eq!(hw, cand_rev);
        assert!(!lock_path.exists());
    }

    #[test]
    fn crash_recovery_d_crash_after_publish_commit_leaves_no_record_and_open_discards_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("d".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);

        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());

        let mut guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let cand_rev = write_rust_candidate_revision(&store, &workspace, pred.revision);
        guard.commit().unwrap();
        let committed_dump = store
            .conn
            .execute(|conn| logical_dump_workspace_tables(conn));
        drop(store);

        let reopened = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let (reopened_dump, pending_count, head) = reopened.conn.execute(move |conn| {
            let dump = logical_dump_workspace_tables(conn);
            let pending: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pending_candidate_revisions",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let head: i64 = conn
                .query_row(
                    "SELECT revision FROM workspace_heads
                      WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                    [workspace.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            (dump, pending, head)
        });
        assert_eq!(reopened_dump, committed_dump);
        assert_eq!(pending_count, 0);
        assert_eq!(head, cand_rev);
    }

    #[test]
    fn crash_recovery_e_older_writer_row_above_high_water_advances_mark_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("e".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let _pred = seed_rust_predecessor(&store, &workspace);
        // Older binary inserts revision 9 without updating high_water (which is 1).
        let ws = workspace.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                 VALUES(?1, 'rust', 0, 9)",
                [ws.as_str()],
            )
            .unwrap();
        });
        drop(store);

        let reopened = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let ws = workspace.clone();
        let (hw, next_rev) = reopened
            .conn
            .execute(move |conn| -> Result<(i64, i64)> {
                let hw: i64 = conn.query_row(
                    "SELECT high_water FROM workspace_revision_high_water
                          WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                    [ws.as_str()],
                    |r| r.get(0),
                )?;
                let tx = conn.transaction()?;
                let next =
                    open_workspace_revision(&tx, &ws, "rust", GenerationId::BOOTSTRAP, Some(1))?;
                tx.commit()?;
                Ok((hw, next))
            })
            .unwrap();
        assert_eq!(hw, 9);
        assert_eq!(next_rev, 10);
    }

    #[test]
    fn crash_recovery_f_open_while_live_fence_holds_owner_lock_discards_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("f".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);
        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());

        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();
        let cand_rev = write_rust_candidate_revision(&store, &workspace, pred.revision);
        let lock_path = guard.lock_path().unwrap().to_path_buf();

        // Hold an independent OS file lock on the fence's lock file, then
        // simulate another process opening the store while the owner lock is
        // still held.
        let held_lock = {
            let lp = guard.simulate_crash_without_unwind().unwrap();
            assert_eq!(lp, lock_path);
            let f = OpenOptions::new().read(true).write(true).open(&lp).unwrap();
            f.try_lock().unwrap();
            f
        };
        drop(store);

        // Open a fresh persistent store while `held_lock` is live: recovery
        // must see `WouldBlock` and leave the pending candidate untouched.
        let other = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let (pending_count, head) = other.conn.execute({
            let ws = workspace.clone();
            move |conn| {
                let pending: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM pending_candidate_revisions",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let head: i64 = conn
                    .query_row(
                        "SELECT revision FROM workspace_heads
                          WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                        [ws.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                (pending, head)
            }
        });
        assert_eq!(pending_count, 1);
        assert_eq!(head, cand_rev);

        // Once the live owner releases the lock and a store opens, recovery
        // rolls back cleanly.
        drop(other);
        drop(held_lock);
        let after_release = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let (pending_after, head_after) = after_release.conn.execute(move |conn| {
            let pending: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pending_candidate_revisions",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let head: i64 = conn
                .query_row(
                    "SELECT revision FROM workspace_heads
                      WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0",
                    [workspace.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            (pending, head)
        });
        assert_eq!(pending_after, 0);
        assert_eq!(head_after, pred.revision);
    }

    #[test]
    fn discard_candidate_rolls_back_rust_manifest_versions_and_keeps_base_digest_consistent() {
        use super::super::workspace_inputs::WorkspaceConfigurationInput;

        let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let workspace = WorkspaceId("a".repeat(64));
        let base_toml = WorkspaceConfigurationInput::new(
            "Cargo.toml".to_owned(),
            b"[package]\nname = \"base\"\n".to_vec().into_boxed_slice(),
        );
        let base_snap = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "rust",
                GenerationId::BOOTSTRAP,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[base_toml],
                &[],
                &[],
            )
            .unwrap();
        let base_digest = store
            .read_rust_snapshot_manifest_set_digest_for_test(&base_snap)
            .unwrap()
            .expect("base revision must have a computed manifest-set digest");

        // Open a candidate fence and publish a candidate revision that edits Cargo.toml
        // and adds a nested member manifest.
        let mut pred_snapshots = WorkspaceSnapshots::default();
        pred_snapshots.insert("rust".to_owned(), base_snap.clone());
        let guard = store
            .begin_pending_candidate_fence(&workspace, &pred_snapshots)
            .unwrap();
        let _candidate_writes = guard.enter_read_scope();

        let cand_root = WorkspaceConfigurationInput::new(
            "Cargo.toml".to_owned(),
            b"[workspace]\nmembers = [\"sub\"]\n"
                .to_vec()
                .into_boxed_slice(),
        );
        let cand_sub = WorkspaceConfigurationInput::new(
            "sub/Cargo.toml".to_owned(),
            b"[package]\nname = \"sub\"\n".to_vec().into_boxed_slice(),
        );
        let cand_snap = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "rust",
                GenerationId::BOOTSTRAP,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[cand_root, cand_sub],
                &[],
                &[],
            )
            .unwrap();
        assert!(cand_snap.revision > base_snap.revision);
        let cand_digest = store
            .read_rust_snapshot_manifest_set_digest_for_test(&cand_snap)
            .unwrap()
            .expect("candidate revision must have a computed manifest-set digest");
        assert_ne!(cand_digest, base_digest);

        // Drop the uncommitted candidate guard -> discards candidate revision and rolls back
        // rust_workspace_manifest_versions + rust_snapshot_manifest_set_digests.
        drop(guard);

        let (open_manifests, cand_digest_after) = store.conn.execute({
            let ws = workspace.clone();
            let cand = cand_snap.clone();
            move |conn| {
                let open_paths: Vec<String> = conn
                    .prepare(
                        "SELECT rel_path FROM rust_workspace_manifest_versions
                         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0
                           AND valid_until IS NULL
                         ORDER BY rel_path",
                    )
                    .unwrap()
                    .query_map([ws.as_str()], |r| r.get(0))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect();
                let cand_row =
                    super::super::workspace_inputs::read_rust_snapshot_manifest_set_digest(
                        conn, &cand,
                    )
                    .unwrap();
                (open_paths, cand_row)
            }
        });
        assert_eq!(open_manifests, vec!["Cargo.toml".to_owned()]);
        assert_eq!(
            cand_digest_after,
            super::super::workspace_inputs::RetainedManifestSet::Unavailable
        );

        // Next selection on the base revision either still holds base_digest or reseeds
        // cleanly to the exact base_digest.
        let selected = store
            .workspace_snapshots_for_current_languages(&workspace, &["rust".to_owned()])
            .unwrap();
        let head = selected.get("rust").expect("rust head after discard");
        assert_eq!(head.revision, base_snap.revision);
        assert_eq!(
            store
                .read_rust_snapshot_manifest_set_digest_for_test(head)
                .unwrap(),
            Some(base_digest)
        );
    }
}
