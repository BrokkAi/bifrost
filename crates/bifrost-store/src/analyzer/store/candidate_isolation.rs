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

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::sealed_families::{CascadeDelete, Owner, Scope};
use super::{AnalyzerStore, GenerationId, Result, StoreError, WorkspaceId, WorkspaceSnapshots};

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
    ("rust_crate_versions", true),
    ("rust_package_route_input_versions", false),
    ("rust_package_route_versions", false),
    ("rust_unit_manifest_bindings", true),
    ("rust_workspace_claimed_paths", false),
    ("rust_workspace_manifest_versions", true),
    ("workspace_file_versions", true),
    ("workspace_source_refusals", true),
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
];

/// Tables holding a non-cascading foreign key to `workspace_file_versions`
/// that must be deleted for candidate revisions before `workspace_revisions`
/// (and thus `workspace_file_versions`) are deleted.
#[cfg(test)]
pub(crate) const NON_CASCADE_FILE_VERSION_FK_TABLES: &[&str] = &[
    "rust_crate_versions",
    "rust_package_route_input_versions",
    "rust_package_route_versions",
    "rust_resolution_unit_summary_versions",
];

#[derive(Clone, Debug)]
struct ActiveCandidateFence {
    fence_id: String,
    owner_lock_name: String,
}

static NEXT_FENCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Active candidate fences keyed by `(sqlite3_handle_addr, workspace_id)`.
static ACTIVE_CANDIDATE_FENCES: LazyLock<
    Mutex<HashMap<(usize, WorkspaceId), ActiveCandidateFence>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn conn_key(conn: &Connection) -> usize {
    // SAFETY: `Connection::handle` returns the underlying heap-allocated
    // `sqlite3*` pointer; we only use its address as an opaque identity key
    // while the connection is alive and never dereference it.
    unsafe { conn.handle() as usize }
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
    if let Some(active) = active {
        record_pending_revision_in_tx(tx, &active, workspace_id, lang, generation, head, revision)?;
    }

    Ok(revision)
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
    tx.execute(
        "DELETE FROM rust_crate_versions
          WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND valid_from > ?4",
        params![workspace_id, lang, generation, r],
    )?;

    // 2. Rust-only tables without a `lang` column and per-generation Rust
    //    reconciliation/feature projection state.
    if lang == "rust" {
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
        if has_lang {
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
    published_generations: HashMap<String, GenerationId>,
    lock_file: Option<File>,
    lock_path: Option<PathBuf>,
    disarmed: bool,
}

impl PendingCandidateFenceGuard {
    /// Disarm the guard and clear its durable pending record in one
    /// `IMMEDIATE` transaction as the candidate is published.
    pub fn commit(mut self) -> Result<()> {
        self.disarmed = true;
        self.unregister_active();
        let fence_id = self.fence_id.clone();
        let result = self.store.conn.execute(move |conn| -> Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM pending_candidate_revisions WHERE fence_id = ?1",
                [&fence_id],
            )?;
            tx.commit()?;
            Ok(())
        });
        self.release_lock();
        result
    }

    /// Roll back every revision opened under this guard in one `IMMEDIATE`
    /// transaction and return any failure to the caller.
    pub fn discard(mut self) -> Result<()> {
        self.disarmed = true;
        self.discard_inner()
    }

    fn unregister_active(&self) {
        ACTIVE_CANDIDATE_FENCES
            .lock()
            .expect("active candidate fences poisoned")
            .remove(&(self.conn_key, self.workspace_id.clone()));
    }

    fn release_lock(&mut self) {
        let _ = self.lock_file.take();
        if let Some(lock_path) = self.lock_path.take() {
            let _ = std::fs::remove_file(lock_path);
        }
    }

    fn discard_inner(&mut self) -> Result<()> {
        self.unregister_active();
        let fence_id = self.fence_id.clone();
        let expected_generations = self.published_generations.clone();
        let result = self.store.conn.execute(move |conn| -> Result<()> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            rollback_pending_fence_in_tx(&tx, &fence_id, Some(&expected_generations))?;
            tx.commit()?;
            Ok(())
        });
        self.release_lock();
        self.store
            .clear_rust_head_manifest_set_seed_checked_for_workspace(&self.workspace_id);
        result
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
        if !self.disarmed {
            self.disarmed = true;
            let _ = self.discard_inner();
        }
    }
}

impl AnalyzerStore {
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
            file.try_lock().map_err(|error| {
                StoreError::new(format!(
                    "failed to lock candidate fence {}: {error}",
                    path.display()
                ))
            })?;
            (Some(file), Some(path))
        } else {
            (None, None)
        };

        let published_generations: HashMap<String, GenerationId> = published
            .iter()
            .map(|(lang, snap)| (lang.clone(), snap.generation))
            .collect();
        let handle_key = self.conn.execute(|conn| conn_key(conn));
        {
            let mut active = ACTIVE_CANDIDATE_FENCES
                .lock()
                .expect("active candidate fences poisoned");
            let key = (handle_key, workspace_id.clone());
            if active.contains_key(&key) {
                drop(active);
                drop(lock_file);
                if let Some(path) = lock_path {
                    let _ = std::fs::remove_file(path);
                }
                return Err(StoreError::new(format!(
                    "a candidate fence is already active for workspace {}",
                    workspace_id.as_str()
                )));
            }
            active.insert(
                key,
                ActiveCandidateFence {
                    fence_id: fence_id.clone(),
                    owner_lock_name,
                },
            );
        }

        Ok(PendingCandidateFenceGuard {
            store: Arc::clone(self),
            conn_key: handle_key,
            workspace_id: workspace_id.clone(),
            fence_id,
            published_generations,
            lock_file,
            lock_path,
            disarmed: false,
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
        let pre_dump = store
            .conn
            .execute(|conn| logical_dump_workspace_tables(conn));

        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());

        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let cand_rev = write_rust_candidate_revision(&store, &workspace, pred.revision);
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
    fn crash_recovery_c_refused_candidate_leaves_no_pending_record() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.db");
        let workspace = WorkspaceId("c".repeat(64));

        let store = Arc::new(AnalyzerStore::open_persistent(&db_path).unwrap());
        let pred = seed_rust_predecessor(&store, &workspace);
        let pre_dump = store
            .conn
            .execute(|conn| logical_dump_workspace_tables(conn));

        let mut published = WorkspaceSnapshots::default();
        published.insert("rust".to_owned(), pred.clone());

        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
        let lock_path = guard.lock_path().unwrap().to_path_buf();
        let cand_rev = write_rust_candidate_revision(&store, &workspace, pred.revision);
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

        let guard = store
            .begin_pending_candidate_fence(&workspace, &published)
            .unwrap();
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
