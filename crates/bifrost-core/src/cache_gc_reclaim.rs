//! Reclaiming closed summary versions and retired revisions (issue #13570).
//!
//! The cache keeps every derived summary and workspace revision it publishes.
//! Re-deriving a workspace closes the old summary versions (`valid_until`) but
//! used to leave them, and the rows they own, in the database. This module
//! reclaims them in bounded, resumable steps, without a reader losing the rows
//! it reads.
//!
//! A run has five stages, including an abandoned-workspace drain before retirement. The build lock is held through stage 0 and for each
//! batch of the later stages, and released between batches, so a build or a
//! request that needs it never waits for the whole reclaim.
//!
//! 0. Mark. One transaction marks `workspace_revisions.retiring = 1` on every
//!    live revision that is neither a head nor named by a lease, and commits.
//!    Only then does the collector read the leases again, clears the mark on
//!    any marked revision a lease now names, and retires the rest
//!    (`retiring = 2`) in the same transaction, before anything is pruned. A
//!    retired revision is never cleared. The order is the
//!    protocol of `cache_leases`: a reader that saw `retiring = 0` leased
//!    before the commit, so the rescan lists it; a reader that read after the
//!    commit sees 1 and refuses.
//! 1. Fence and drain selection sets with no non-retired selection, then
//!    reclaim exact revision payload through the same leaf-first payload walk. Only retiring=2 roots, after the lease rescan,
//!    participate. Interval-anchor branches and incarnation witnesses stay.
//! 2. Prune closed interval rows that no live revision selects. Exact payload
//!    must go first: otherwise a closed Maven POM can cascade an entire old
//!    project and its source membership from a single file-version deletion.
//! 3. Drain fully retired, headless, unfenced workspace projections in bounded
//!    windows. Then delete retired parents with no surviving interval anchor and
//!    their old selection epochs. Then tombstone unbound summary headers in
//!    one transaction, replacing their digests with per-id reclaiming digests.
//! 4. Reclaim header payload using the same walk, then delete the headers.
//!    Reclaiming state survives interruption, so the next collection resumes.
//!
//! Row budget. A batch stops after a statement reaches [`ROW_BUDGET`] changed
//! rows, including foreign-key actions and triggers. Statements use smaller
//! direct-row limits so their trigger work is checked during the batch. The
//! final statement can overshoot the budget by its indirect changes. On the
//! 500-workspace corpus (`s500-git`) the worst batch took about 0.5 s at 10,000 rows and 2.46 s at
//! 50,000; one unbounded cascade of a large crate header held the lock for 16 s.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::{Connection, OptionalExtension, params_from_iter, types::Value};
use sha2::{Digest, Sha256};

use super::roots::{ForeignKey, foreign_keys, materialize_header_roots, quote};
use super::{
    AnalyzerCacheBuildLock, Collection, DELETE_UNBOUND_SUMMARIES_SQL, ForceGcError,
    ForegroundStoreWork, GcClaim, GcLease, analyzer_cache_registry_key,
};

/// Rows one batch may change before it commits and releases the build lock.
pub(super) const ROW_BUDGET: usize = 10_000;

/// Direct rows one statement may delete from an interval table. A closed
/// interval row owns cascade children that the statement does not count, so
/// the batch loop re-reads the connection's change counter after each one.
const INTERVAL_STEP_ROWS: usize = 256;

/// Revision anchors one statement may delete after payload reclamation.
/// Each still owns its single immutable incarnation witness.
const REVISION_STEP_ROWS: usize = 16;

// One window per lock acquisition bounds both the candidate walk and probes.
const READER_SET_WINDOW_ROWS: usize = 1024;

const READER_SET_WINDOW_END_SQL: &str = "SELECT max(reader_set_id) FROM (
    SELECT reader_set_id FROM rust_frontier_reader_sets
    WHERE reader_set_id >= ?1 AND reader_set_id <= ?2 ORDER BY reader_set_id LIMIT ?3
)";

const RETIRE_ORPHAN_READER_SETS_SQL: &str =
    "UPDATE rust_frontier_reader_sets SET key_set_digest = NULL
    WHERE reader_set_id IN (
        SELECT s.reader_set_id FROM (
            SELECT reader_set_id, key_set_digest FROM rust_frontier_reader_sets
            WHERE reader_set_id >= ?1 AND reader_set_id <= ?2 ORDER BY reader_set_id LIMIT ?3
        ) s
        WHERE s.key_set_digest IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM rust_frontier_readers_v2 r
                          WHERE r.reader_set_id = s.reader_set_id)
        ORDER BY s.reader_set_id LIMIT ?4
    ) RETURNING reader_set_id";

const FIRST_RETIRED_READER_SET_SQL: &str = "SELECT reader_set_id
    FROM rust_frontier_reader_sets INDEXED BY idx_rust_frontier_reader_sets_retired
    WHERE key_set_digest IS NULL ORDER BY reader_set_id LIMIT 1";

const RETIRED_READER_FOOTPRINT_CHUNK_SQL: &str =
    "SELECT family,module_any,module_path,name_any,name
    FROM rust_frontier_footprints_v3 WHERE reader_set_id = ?1 LIMIT ?2";

const DELETE_RETIRED_READER_FOOTPRINT_SQL: &str = "DELETE FROM rust_frontier_footprints_v3
    WHERE reader_set_id=?1 AND family=?2 AND module_any=?3 AND module_path=?4
      AND name_any=?5 AND name=?6";

const DELETE_RETIRED_READER_SETS_SQL: &str = "DELETE FROM rust_frontier_reader_sets
    WHERE reader_set_id = ?1 AND key_set_digest IS NULL
      AND NOT EXISTS (SELECT 1 FROM rust_frontier_footprints_v3 f
                      WHERE f.reader_set_id = ?1)";
/// Direct payload rows one statement may change before checking trigger work.
/// Shared by header and revision descendants: both have trigger amplification.
/// A full-budget statement overshot to 18,311 changes and held the build lock
/// for 2.33 s in the bifrost-service acceptance run (#13570).
const PAYLOAD_STEP_ROWS: usize = 1_000;

/// Interval-versioned tables whose closed rows are pruned, in the order they
/// are pruned. Rows a `NO ACTION` foreign key still references are spared
/// (`spares`), so a file version a surviving crate row names stays; the two
/// summary tables go first so their references are gone by then.
pub(super) const PRUNED_INTERVAL_TABLES: [&str; 12] = [
    "resolution_unit_summary_versions",
    "rust_placement_root_route_selections",
    "rust_unit_manifest_bindings",
    "rust_workspace_manifest_versions",
    "workspace_file_versions",
    "workspace_source_refusals",
    "workspace_configuration_listing_omissions",
    "workspace_unavailable_configuration_inputs",
    "go_context_publications",
    "csharp_compilation_members",
    "csharp_compilation_using_coverage",
    "csharp_global_using_extent",
];

// These Rust-only relations omit the language column.
const PRUNED_RUST_INTERVAL_TABLES: [&str; 3] = [
    "rust_package_route_input_versions",
    "rust_package_route_versions",
    "rust_workspace_claimed_paths",
];

/// Reads at an interval's immutable origin are logical foreign keys to the
/// rows selected there, even when the SQL schema cannot express an interval
/// containment FK. Declare the dependency here, not as a language branch in
/// pruning. Ordinary interval anchors that only address their own payload do
/// not retain unrelated history. Go header/overlay reuse reads admitted/refused source versions
/// at the context origin; Rust topology inputs already have explicit FKs.
const ORIGIN_READS: [(&str, &str); 2] = [
    ("go_context_publications", "workspace_file_versions"),
    ("go_context_publications", "workspace_source_refusals"),
];

fn selected_by_live_revision(alias: &str, language: &str, upper_bound: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_revisions AS live
        WHERE live.retiring <> 2
          AND live.workspace_id = {alias}.workspace_id
          AND live.lang = {language} AND live.generation = {alias}.generation
          AND live.revision >= {alias}.valid_from
          AND {upper_bound})"
    )
}

/// Retain dependencies selected at every live owner's origin. Keeping the
/// file-version row also keeps its decision/source/blob payload through the
/// existing cascade walk and blob-root materialization.
fn referenced_by_live_origin(table: &str, alias: &str) -> String {
    ORIGIN_READS
        .iter()
        .filter(|(_, dependency)| *dependency == table)
        .map(|(owner, _)| {
            let live = selected_by_live_revision(
                "origin_owner",
                "origin_owner.lang",
                "(origin_owner.valid_until IS NULL OR live.revision < origin_owner.valid_until)",
            );
            format!(
                " AND NOT EXISTS (SELECT 1 FROM {} AS origin_owner
                WHERE +origin_owner.workspace_id = +{alias}.workspace_id
                  AND +origin_owner.workspace_id IS NOT NULL
                  AND origin_owner.lang = {alias}.lang
                  AND origin_owner.generation = {alias}.generation
                  AND origin_owner.valid_from >= {alias}.valid_from
                  AND origin_owner.valid_from < {alias}.valid_until
                  AND (origin_owner.valid_until IS NULL OR {live}))",
                quote(owner)
            )
        })
        .collect()
}

/// Versioned tables that are not pruned on their own: they have `valid_from`
/// but are cascade-owned by a pruned table, whose delete takes their rows.
#[cfg(test)]
pub(super) const EXEMPT_INTERVAL_TABLES: [&str; 1] = ["rust_resolution_unit_summary_versions"];

const HEADERS: [Header; 1] = [Header {
    table: "resolution_unit_summaries",
    key: "summary_id",
    unbound: DELETE_UNBOUND_SUMMARIES_SQL,
    digest: "summary_digest",
    sealed: "output_digest",
}];

/// Trigger-owned selection -> set relationships are declared here because
/// foreign_key_list cannot expose trigger DELETE ownership. The former GC
/// triggers are removed by migration 0563; the schema guard requires any new
/// selection-GC-style trigger to be declared before its lifecycle can expand.
const SELECTION_SETS: [SelectionSet; 2] = [
    SelectionSet {
        selection: "csharp_compilation_selections",
        table: "csharp_compilation_sets",
        trigger: "csharp_compilation_selection",
        // Preserve the prior policy: the newest never-selected derivation can
        // be reused while its workspace/generation context exists. Teardown,
        // supersession (including a new derivation) or retired ownership reclaims it.
        eligible: "(NOT EXISTS (SELECT 1 FROM workspace_revisions AS context
                     WHERE context.workspace_id = csharp_compilation_sets.workspace_id
                       AND context.lang = csharp_compilation_sets.lang
                       AND context.generation = csharp_compilation_sets.generation)
          OR EXISTS (SELECT 1 FROM csharp_compilation_selections AS selected WHERE selected.set_id = csharp_compilation_sets.set_id)
          OR EXISTS (SELECT 1 FROM csharp_compilation_sets AS newer
                     WHERE newer.workspace_id = csharp_compilation_sets.workspace_id
                       AND newer.lang = csharp_compilation_sets.lang
                       AND newer.generation = csharp_compilation_sets.generation
                       AND newer.set_id > csharp_compilation_sets.set_id
                       -- Only a reusable newer set supersedes; this term also
                       -- lets the probe seek csharp_compilation_sets_reusable.
                       AND newer.reclaiming = 0))",
    },
    SelectionSet {
        selection: "dependency_evidence_selections",
        table: "dependency_evidence_sets",
        trigger: "dependency_selection",
        // Scoped and acquired sets keep their owner until it releases them.
        // The acquired-input handoff below checks for all retained derived sets.
        eligible: "ownership_kind = 'selection_owned'",
    },
];

#[derive(Clone, Copy)]
struct SelectionSet {
    selection: &'static str,
    table: &'static str,
    #[cfg_attr(not(test), expect(dead_code, reason = "schema trigger coverage guard"))]
    trigger: &'static str,
    eligible: &'static str,
}

#[derive(Clone, Copy)]
struct Header {
    table: &'static str,
    key: &'static str,
    /// The collector's `DELETE` that removes an unbound header; its predicate
    /// is what "no version row names this header" means.
    unbound: &'static str,
    /// The unique digest column a tombstone replaces.
    digest: &'static str,
    /// The column that is NULL unless the header is `complete`.
    sealed: &'static str,
}

/// The schema-driven payload walk takes the root identity and selection.
/// Interval anchor edges are omitted from a revision owner's FK graph.
struct PayloadOwner<'a> {
    table: &'a str,
    root_index: Option<String>,
    predicate: String,
}

impl Header {
    fn payload_owner(self) -> PayloadOwner<'static> {
        PayloadOwner {
            table: self.table,
            root_index: None,
            predicate: "publication_state = 'reclaiming'".to_owned(),
        }
    }
}

/// One statement a batch runs repeatedly until it deletes fewer rows than it
/// was allowed. `sql` takes the row limit as `?1`.
pub(super) struct Step {
    consume_identity: bool,
    table: String,
    sql: String,
    chunk: usize,
    /// A self-referential table may expose another layer after any nonempty
    /// delete, even if fewer leaves fit than the limit.
    owned_remaining: Option<String>,
}

/// A stopped reclaim carries the work its earlier transactions committed.
#[derive(Debug)]
pub(super) struct ReclaimFailure {
    pub(super) cause: ForceGcError,
    pub(super) changed: usize,
    /// Only a data-version mismatch is retryable within a forced collection.
    pub(super) stale_worklist: bool,
}

impl From<ForceGcError> for ReclaimFailure {
    fn from(cause: ForceGcError) -> Self {
        Self {
            cause,
            changed: 0,
            stale_worklist: false,
        }
    }
}

impl From<rusqlite::Error> for ReclaimFailure {
    fn from(cause: rusqlite::Error) -> Self {
        ForceGcError::from(cause).into()
    }
}

/// Run one reclaim. Returns the rows it changes. `max_batches` stops it early
/// (only tests pass anything but `usize::MAX`): the headers it left in
/// `reclaiming` are finished by the next call.
pub(super) fn reclaim(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    row_budget: usize,
    max_batches: usize,
) -> Result<usize, ReclaimFailure> {
    let mut changed = 0;
    let result = (|| {
        let mut batches_left = max_batches;
        mark_retiring_revisions(conn, db_path, access)?;
        mark_selection_sets(conn, db_path, access)?;
        let sets = selection_set_steps(conn)?;
        changed += run_batches(conn, db_path, access, &sets, row_budget, &mut batches_left)?;
        if batches_left == 0 {
            return Ok(changed);
        }
        // Derived selections are gone now, so any inputs they no longer hold
        // can join the same bounded payload walk in this collection.
        if let Some(handoff) = handoff_unreferenced_cargo_inputs(conn)? {
            let transferred = run_batches(
                conn,
                db_path,
                access,
                &[handoff],
                row_budget,
                &mut batches_left,
            )?;
            changed += transferred;
            if transferred > 0 && batches_left > 0 {
                let sets = selection_set_steps(conn)?;
                changed +=
                    run_batches(conn, db_path, access, &sets, row_budget, &mut batches_left)?;
            }
        }
        if batches_left == 0 {
            return Ok(changed);
        }
        // Do not construct a schema walk when no retired revision exists.
        let retired: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspace_revisions INDEXED BY workspace_revisions_retired WHERE retiring = 2)",
            [], |row| row.get(0),
        )?;
        if retired {
            let (keys, owner) = revision_payload_owner(conn)?;
            changed += run_materialized_owner(
                conn,
                db_path,
                access,
                &keys,
                &owner,
                row_budget,
                &mut batches_left,
            )?;
        }
        if batches_left == 0 {
            return Ok(changed);
        }
        let prune = interval_prune_steps(conn)?;
        changed += run_batches(conn, db_path, access, &prune, row_budget, &mut batches_left)?;
        if batches_left == 0 {
            return Ok(changed);
        }
        changed +=
            drain_abandoned_workspaces(conn, db_path, access, row_budget, &mut batches_left)?;
        if batches_left == 0 {
            return Ok(changed);
        }
        let retire = retire_revision_steps(conn)?;
        changed += run_batches(
            conn,
            db_path,
            access,
            &retire,
            row_budget,
            &mut batches_left,
        )?;
        if batches_left == 0 {
            return Ok(changed);
        }
        unbind_headers(conn, db_path, access)?;
        // Nothing to reclaim is the common case: skip reading the schema for the
        // ownership walk and taking the lock for a pass over empty tables.
        let reclaiming: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM resolution_unit_summaries WHERE publication_state = 'reclaiming')",
        [],
        |row| row.get(0),
    )?;
        if reclaiming {
            changed += run_materialized_header_children(
                conn,
                db_path,
                access,
                row_budget,
                &mut batches_left,
            )?;
            if batches_left == 0 {
                return Ok(changed);
            }
            let headers = header_delete_steps(conn)?;
            changed += run_batches(
                conn,
                db_path,
                access,
                &headers,
                row_budget,
                &mut batches_left,
            )?;
        }
        if batches_left == 0 {
            return Ok(changed);
        }
        // Drain sets retired earlier when any exist. Retirement can spend the
        // whole batch budget, so draining only afterwards may starve them.
        // The pre-drain touches only NULL-digest sets, which publishers cannot
        // reuse, and is independent of this pass's retirement. Header reclaim
        // may have orphaned more sets; retire them before bounded footprint
        // draining, and the second drain finishes them when budget remains.
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM rust_frontier_reader_sets WHERE key_set_digest IS NULL)",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            changed +=
                drain_retired_reader_sets(conn, db_path, access, row_budget, &mut batches_left)?;
        }
        if batches_left == 0 {
            return Ok(changed);
        }
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM rust_frontier_reader_sets)",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            changed +=
                retire_orphan_reader_sets(conn, db_path, access, row_budget, &mut batches_left)?;
            if batches_left == 0 {
                return Ok(changed);
            }
            changed +=
                drain_retired_reader_sets(conn, db_path, access, row_budget, &mut batches_left)?;
        }
        Ok(changed)
    })();
    result.map_err(|mut failure: ReclaimFailure| {
        failure.changed += changed;
        failure
    })
}

/// Bind each write reservation to the collection admitted by the core GC.
#[derive(Clone, Copy)]
pub(super) struct ReclaimAccess {
    collection: Collection,
    lease: Option<GcLease>,
    #[cfg(any(test, feature = "test-support"))]
    build_lock_held: bool,
}

impl ReclaimAccess {
    pub(super) fn claimed(claim: &GcClaim) -> Self {
        Self {
            collection: claim.collection,
            lease: Some(claim.lease()),
            #[cfg(any(test, feature = "test-support"))]
            build_lock_held: false,
        }
    }

    fn acquire(self, db_path: &Path) -> Result<Option<AnalyzerCacheBuildLock>, ForceGcError> {
        #[cfg(any(test, feature = "test-support"))]
        if self.build_lock_held {
            return Ok(None);
        }
        let lock = super::acquire_build_lock_recorded(self.collection, db_path, |holder| {
            super::GcCoreStop::ReclaimBuildLockBusy { holder }
        })?;
        lock.map(Some).ok_or(ForceGcError::Busy)
    }

    fn write<'a>(
        self,
        conn: &'a mut Connection,
        db_path: &Path,
    ) -> Result<rusqlite::Transaction<'a>, ForceGcError> {
        let tx = if self.collection == Collection::Opportunistic {
            let work = ForegroundStoreWork::for_store(analyzer_cache_registry_key(db_path)?);
            let tx = match super::try_background_write_checked(conn)? {
                Ok(tx) => tx,
                Err(busy) => {
                    super::record_core_stop(super::GcCoreStop::ReclaimSqliteBusy { busy });
                    return Err(ForceGcError::Busy);
                }
            };
            if work.active() {
                super::record_core_stop(super::GcCoreStop::ReclaimForegroundActive);
                return Err(ForceGcError::Busy);
            }
            tx
        } else {
            conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?
        };
        if let Some(lease) = self.lease {
            let check = super::check_gc_claim(&tx, db_path, lease)?;
            if !check.matches() {
                super::record_core_stop(super::GcCoreStop::ReclaimClaimMismatch {
                    expected: check.expected,
                    actual: check.actual,
                });
                return Err(ForceGcError::Busy);
            }
        }
        Ok(tx)
    }
}

#[cfg(test)]
impl From<Collection> for ReclaimAccess {
    fn from(collection: Collection) -> Self {
        Self {
            collection,
            lease: None,
            build_lock_held: false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Runs after the mark transaction commits and before the collector reads
    /// the leases again: the instant the ordering argument is about.
    static AFTER_BATCH_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static AFTER_MARK_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` once, after the mark commits and before the rescan, on this thread.
#[cfg(any(test, feature = "test-support"))]
pub fn after_mark_commit_for_test(hook: impl FnOnce() + 'static) {
    AFTER_MARK_COMMIT.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(any(test, feature = "test-support"))]
pub fn after_batch_commit_for_test(hook: impl FnOnce() + 'static) {
    AFTER_BATCH_COMMIT.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

/// Stage 0, under the build lock for its whole length: mark, commit, rescan the
/// leases, clear the mark of every leased revision.
fn mark_retiring_revisions(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
) -> Result<(), ForceGcError> {
    let _lock = access.acquire(db_path)?;
    let abandoned = crate::cache_leases::abandoned_session_heads(db_path)?;
    let before = crate::cache_leases::live_leases(db_path)?;
    let tx = access.write(conn, db_path)?;
    fill_leased(&tx, &before)?;
    for marker in &abandoned {
        tx.execute(
            "DELETE FROM workspace_heads WHERE workspace_id = ?1",
            [marker.workspace_id()],
        )?;
    }
    tx.execute(
        "UPDATE workspace_revisions SET retiring = 1
         WHERE retiring = 0
           AND NOT EXISTS (SELECT 1 FROM workspace_heads AS heads
                           WHERE heads.workspace_id = workspace_revisions.workspace_id
                             AND heads.lang = workspace_revisions.lang
                             AND heads.generation = workspace_revisions.generation
                             AND heads.revision = workspace_revisions.revision)
           AND NOT EXISTS (SELECT 1 FROM pending_candidate_revisions AS pending
                           WHERE pending.workspace_id = workspace_revisions.workspace_id
                             AND pending.lang = workspace_revisions.lang
                             AND pending.generation = workspace_revisions.generation
                             AND workspace_revisions.revision >= COALESCE(
                               pending.predecessor_revision, pending.min_candidate_revision))
           AND NOT EXISTS (SELECT 1 FROM temp.gc_leased AS leased
                           WHERE leased.workspace_id = workspace_revisions.workspace_id
                             AND leased.lang = workspace_revisions.lang
                             AND leased.generation = workspace_revisions.generation
                             AND leased.revision = workspace_revisions.revision)",
        [],
    )?;
    tx.commit()?;
    #[cfg(any(test, feature = "test-support"))]
    AFTER_MARK_COMMIT.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
    // After the commit above, never before: see the module comment.
    let after = crate::cache_leases::live_leases(db_path)?;
    let tx = access.write(conn, db_path)?;
    fill_leased(&tx, &after)?;
    // Only a mark whose rescan is still pending (1) can be cleared: a reader
    // may hold that revision by the lease protocol, and nothing was pruned for
    // it yet. A retired revision (2) may already have lost the closed rows only
    // it selected, so a lease taken now (a stale reader that is about to read
    // `retiring` and refuse) never brings it back. A 1 left by a collection
    // that stopped before this point is rescanned here like this run's own.
    tx.execute(
        "UPDATE workspace_revisions SET retiring = 0
         WHERE retiring = 1
           AND EXISTS (SELECT 1 FROM temp.gc_leased AS leased
                       WHERE leased.workspace_id = workspace_revisions.workspace_id
                         AND leased.lang = workspace_revisions.lang
                         AND leased.generation = workspace_revisions.generation
                         AND leased.revision = workspace_revisions.revision)",
        [],
    )?;
    tx.execute(
        "UPDATE workspace_revisions SET retiring = 2 WHERE retiring = 1",
        [],
    )?;
    tx.commit()?;
    for marker in abandoned {
        marker.remove()?;
    }
    Ok(())
}

pub(super) fn fill_leased(
    tx: &rusqlite::Transaction<'_>,
    leases: &[crate::cache_leases::RevisionKey],
) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS gc_leased(
           workspace_id TEXT NOT NULL, lang TEXT NOT NULL,
           generation INTEGER NOT NULL, revision INTEGER NOT NULL,
           PRIMARY KEY(workspace_id, lang, generation, revision)) WITHOUT ROWID;
         DELETE FROM temp.gc_leased;",
    )?;
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO temp.gc_leased(workspace_id, lang, generation, revision)
         VALUES(?1, ?2, ?3, ?4)",
    )?;
    for lease in leases {
        insert.execute(rusqlite::params![
            lease.workspace_id,
            lease.lang,
            lease.generation,
            lease.revision
        ])?;
    }
    Ok(())
}

/// Run `steps` in batches that stop after reaching `row_budget` changed rows.
/// Each batch is one immediate transaction under the build lock, committed and released
/// before the next. `batches_left` is shared across calls and stops the run
/// when it reaches 0. The final statement can overshoot via triggers or cascades.
pub(super) fn run_batches(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    steps: &[Step],
    row_budget: usize,
    batches_left: &mut usize,
) -> Result<usize, ReclaimFailure> {
    run_batches_at_version(conn, db_path, access, steps, row_budget, batches_left, None)
}

struct PayloadSnapshot<'a> {
    version: i64,
    identities: &'a BTreeMap<String, GcIdentity>,
}

fn run_batches_at_version(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    steps: &[Step],
    row_budget: usize,
    batches_left: &mut usize,
    snapshot: Option<PayloadSnapshot<'_>>,
) -> Result<usize, ReclaimFailure> {
    let mut total = 0;
    let mut index = 0;
    let result = (|| {
        while index < steps.len() && *batches_left > 0 {
            let _lock = access.acquire(db_path)?;
            let tx = access.write(conn, db_path)?;
            if let Some(snapshot) = &snapshot
                && !check_data_version(&tx, snapshot.version)?
            {
                super::record_core_stop(super::GcCoreStop::ReclaimStaleWorklist {
                    expected: snapshot.version,
                });
                return Err(ReclaimFailure {
                    cause: ForceGcError::Busy,
                    changed: 0,
                    stale_worklist: true,
                });
            }
            let mut spent = 0usize;
            let mut temp_before = if snapshot.is_some() {
                tx.query_row(
                    "SELECT changes FROM temp.gc_header_temp_changes",
                    [],
                    |row| row.get::<_, u64>(0),
                )?
            } else {
                0
            };
            while index < steps.len() && spent < row_budget {
                let step = &steps[index];
                let limit = step.chunk.min(row_budget - spent);
                let counted = tx.total_changes();
                let scalar_identity = if step.consume_identity {
                    let identity = &snapshot
                        .as_ref()
                        .expect("materialized identity sets")
                        .identities[&step.table];
                    (identity.columns.len() == 1).then_some(identity)
                } else {
                    None
                };
                let deleted = if let Some(identity) = scalar_identity {
                    let sql = format!("{} RETURNING {}", step.sql, quote(&identity.columns[0]));
                    Some(gc_rows(&tx, &sql, &[Value::Integer(limit as i64)], 1)?)
                } else {
                    None
                };
                let direct = if let Some(rows) = &deleted {
                    rows.len()
                } else {
                    tx.execute(&step.sql, [limit as i64])?
                };
                let temp_after = if snapshot.is_some() {
                    tx.query_row(
                        "SELECT changes FROM temp.gc_header_temp_changes",
                        [],
                        |row| row.get::<_, u64>(0),
                    )?
                } else {
                    0
                };
                // Trigger-side identity deletion and its accounting update are
                // TEMP writes, not payload work. FK actions and other trigger
                // writes to main remain included in the budget.
                let changed = tx.total_changes() - counted;
                let temp_changed = temp_after - temp_before;
                temp_before = temp_after;
                assert!(
                    changed >= temp_changed,
                    "TEMP work cannot exceed total changes"
                );
                spent += (changed - temp_changed) as usize;
                if let (Some(identity), Some(rows)) = (scalar_identity, deleted.as_ref()) {
                    gc_remove_identities(&tx, identity, rows)?;
                }
                if let Some(owned_remaining) = &step.owned_remaining {
                    if direct != 0 {
                        continue;
                    }
                    if tx.query_row(owned_remaining, [], |row| row.get::<_, bool>(0))? {
                        return Err(ForceGcError::Failed(format!(
                            "cache GC cannot drain self-referential payload in {}: no deletable leaves",
                            step.table
                        )).into());
                    }
                }
                if direct < limit {
                    index += 1;
                }
            }
            tx.commit()?;
            total += spent;
            *batches_left -= 1;
            drop(_lock);
            #[cfg(any(test, feature = "test-support"))]
            AFTER_BATCH_COMMIT.with(|slot| {
                let hook = slot.borrow_mut().take();
                if let Some(hook) = hook {
                    hook();
                }
            });
        }
        Ok(total)
    })();
    result.map_err(|mut failure: ReclaimFailure| {
        failure.changed += total;
        failure
    })
}

/// Walk at most one bounded candidate window under each build lock. A full
/// retirement chunk advances only to the last retired ID, leaving later
/// candidates in that window for the next acquisition. Newly orphaned earlier
/// sets and sets published beyond the initial maximum wait until the next
/// collection.
fn retire_orphan_reader_sets(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    row_budget: usize,
    batches_left: &mut usize,
) -> Result<usize, ReclaimFailure> {
    assert!(row_budget > 0);
    let mut total = 0;
    let result = (|| {
        let upper: Option<i64> = conn.query_row(
            "SELECT max(reader_set_id) FROM rust_frontier_reader_sets",
            [],
            |row| row.get(0),
        )?;
        let Some(upper) = upper else {
            return Ok(total);
        };
        let mut start = i64::MIN;
        while *batches_left > 0 {
            let lock = access.acquire(db_path)?;
            let tx = access.write(conn, db_path)?;
            let end: Option<i64> = tx.query_row(
                READER_SET_WINDOW_END_SQL,
                rusqlite::params![start, upper, READER_SET_WINDOW_ROWS as i64],
                |row| row.get(0),
            )?;
            let Some(end) = end else {
                tx.commit()?;
                break;
            };
            let limit = READER_SET_WINDOW_ROWS.min(row_budget);
            let counted = tx.total_changes();
            let retired: Vec<i64> = tx
                .prepare(RETIRE_ORPHAN_READER_SETS_SQL)?
                .query_map(
                    rusqlite::params![start, upper, READER_SET_WINDOW_ROWS as i64, limit as i64],
                    |row| row.get(0),
                )?
                .collect::<rusqlite::Result<_>>()?;
            let spent = (tx.total_changes() - counted) as usize;
            let last = if retired.len() == limit {
                *retired
                    .iter()
                    .max()
                    .expect("a full retirement has a last ID")
            } else {
                end
            };
            tx.commit()?;
            total += spent;
            *batches_left -= 1;
            drop(lock);
            #[cfg(any(test, feature = "test-support"))]
            AFTER_BATCH_COMMIT.with(|slot| {
                let hook = slot.borrow_mut().take();
                if let Some(hook) = hook {
                    hook();
                }
            });
            let Some(next) = last.checked_add(1) else {
                break;
            };
            if next > upper {
                break;
            }
            start = next;
        }
        Ok(total)
    })();
    result.map_err(|mut failure: ReclaimFailure| {
        failure.changed += total;
        failure
    })
}

/// Work on one retired set at a time, so even empty sets cost one indexed seek
/// and one delete instead of an unbounded search for the next footprint.
fn drain_retired_reader_sets(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    row_budget: usize,
    batches_left: &mut usize,
) -> Result<usize, ReclaimFailure> {
    assert!(row_budget > 0);
    let mut total = 0;
    let result = (|| {
        while *batches_left > 0 {
            let lock = access.acquire(db_path)?;
            let tx = access.write(conn, db_path)?;
            let mut spent = 0;
            let mut finished = false;
            while spent < row_budget {
                let set: Option<i64> = tx
                    .query_row(FIRST_RETIRED_READER_SET_SQL, [], |row| row.get(0))
                    .optional()?;
                let Some(set) = set else {
                    finished = true;
                    break;
                };
                let limit = PAYLOAD_STEP_ROWS.min(row_budget - spent);
                let counted = tx.total_changes();
                // Materialize only one bounded chunk. A row-value IN delete
                // can scan the entire set after SQLite statistics refresh.
                let footprints: Vec<(String, i64, String, i64, String)> = tx
                    .prepare(RETIRED_READER_FOOTPRINT_CHUNK_SQL)?
                    .query_map(rusqlite::params![set, limit as i64], |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                let mut delete = tx.prepare_cached(DELETE_RETIRED_READER_FOOTPRINT_SQL)?;
                for (family, module_any, module_path, name_any, name) in &footprints {
                    let deleted = delete.execute(rusqlite::params![
                        set,
                        family,
                        module_any,
                        module_path,
                        name_any,
                        name
                    ])?;
                    assert_eq!(deleted, 1, "selected retired footprint must exist");
                }
                drop(delete);
                spent += (tx.total_changes() - counted) as usize;
                if footprints.len() < limit {
                    let counted = tx.total_changes();
                    let removed = tx.execute(DELETE_RETIRED_READER_SETS_SQL, [set])?;
                    assert_eq!(
                        removed, 1,
                        "retired reader set must be empty and unreferenced"
                    );
                    spent += (tx.total_changes() - counted) as usize;
                }
            }
            tx.commit()?;
            total += spent;
            *batches_left -= 1;
            drop(lock);
            #[cfg(any(test, feature = "test-support"))]
            AFTER_BATCH_COMMIT.with(|slot| {
                let hook = slot.borrow_mut().take();
                if let Some(hook) = hook {
                    hook();
                }
            });
            if finished {
                break;
            }
        }
        Ok(total)
    })();
    result.map_err(|mut failure: ReclaimFailure| {
        failure.changed += total;
        failure
    })
}

/// `verb` is `DELETE FROM "t"` or `UPDATE "t" SET ...`; the statement changes
/// at most `?1` rows of `table` that satisfy `predicate`, found by primary key
/// (or rowid) so a `WITHOUT ROWID` table needs no special handling by callers.
fn limited_statement(
    conn: &Connection,
    verb: &str,
    table: &str,
    predicate: &str,
) -> rusqlite::Result<String> {
    let quoted = quote(table);
    let rowid_table: bool = conn.query_row(
        "SELECT wr = 0 FROM pragma_table_list WHERE schema = 'main' AND name = ?1",
        [table],
        |row| row.get(0),
    )?;
    if rowid_table {
        return Ok(format!(
            "{verb} WHERE rowid IN (SELECT rowid FROM {quoted} WHERE {predicate} LIMIT ?1)"
        ));
    }
    let mut keys: Vec<(i64, String)> = conn
        .prepare("SELECT pk, name FROM pragma_table_info(?1) WHERE pk > 0")?
        .query_map([table], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    keys.sort();
    let columns = keys
        .iter()
        .map(|(_, name)| quote(name))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "{verb} WHERE ({columns}) IN (SELECT {columns} FROM {quoted} WHERE {predicate} LIMIT ?1)"
    ))
}

// Keep this mapping paired with 0563's GC-only expression indexes. Ordinary
// reader/FK equalities must not match these leading keys. Unary + preserves the
// stored value (including text workspace IDs); it is not a numeric conversion.
const GC_SEEK_COLUMNS: &[(&str, &str)] = &[
    ("go_context_publications", "workspace_id"),
    (
        "resolution_unit_summary_consumed_units",
        "consumed_summary_id",
    ),
    ("csharp_project_references", "target_compilation_id"),
    ("jvm_context_gaps", "input_file_version_id"),
    ("jvm_projects", "pom_file_version_id"),
    ("jvm_source_root_files", "source_file_version_id"),
    (
        "rust_resolution_unit_summary_versions",
        "manifest_file_version_id",
    ),
    ("rust_resolution_unit_summary_versions", "summary_id"),
    ("workspace_file_versions", "workspace_id"),
    ("workspace_source_refusals", "workspace_id"),
    ("workspace_configuration_listing_omissions", "workspace_id"),
    ("workspace_unavailable_configuration_inputs", "workspace_id"),
    ("csharp_compilation_members", "workspace_id"),
    ("csharp_compilation_using_coverage", "workspace_id"),
    ("csharp_global_using_extent", "workspace_id"),
];

fn gc_column(table: &str, alias: &str, column: &str) -> String {
    let qualified = if alias.is_empty() {
        quote(column)
    } else {
        format!("{alias}.{}", quote(column))
    };
    if GC_SEEK_COLUMNS.contains(&(table, column)) {
        format!("+{qualified}")
    } else {
        qualified
    }
}

fn gc_equalities(key: &ForeignKey, child_alias: &str, parent_alias: &str) -> String {
    key.columns
        .iter()
        .map(|(from, to)| {
            let left = gc_column(&key.child, child_alias, from);
            let right = format!("{parent_alias}.{}", quote(to));
            if GC_SEEK_COLUMNS.contains(&(key.child.as_str(), from.as_str())) {
                // Both sides must have expression affinity. Leaving the parent's
                // TEXT/INTEGER column affinity in place disables the expression
                // seek in a correlated guard. FK values already have matching
                // stored types; unary + changes neither value.
                // Explicitly imply the nullable raw-column partial predicate too.
                format!(
                    "{left} = +{right} AND {child_alias}.{} IS NOT NULL",
                    quote(from)
                )
            } else {
                format!("{left} = {right}")
            }
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

// SQLite cannot drive a multi-column IN solely from an expression index.
// An equivalent leading scalar IN exposes that seek; the full tuple keeps
// composite FK identity exact. Parent predicates stay identical in both.
fn gc_membership(key: &ForeignKey, source: &str, predicate: &str) -> String {
    let from = key
        .columns
        .iter()
        .map(|(from, _)| gc_column(&key.child, "", from))
        .collect::<Vec<_>>();
    let to = key
        .columns
        .iter()
        .map(|(from, to)| {
            let column = quote(to);
            if GC_SEEK_COLUMNS.contains(&(key.child.as_str(), from.as_str())) {
                format!("+{column}")
            } else {
                column
            }
        })
        .collect::<Vec<_>>();
    let mut membership = format!(
        "({}) IN (SELECT {} FROM {source} WHERE {predicate})",
        from.join(", "),
        to.join(", ")
    );
    for (index, (column, _)) in key.columns.iter().enumerate() {
        // A tuple containing NULL cannot satisfy IN; make that explicit for
        // partial indexes with more than one nullable FK column.
        membership.push_str(&format!(" AND {} IS NOT NULL", quote(column)));
        if GC_SEEK_COLUMNS.contains(&(key.child.as_str(), column.as_str())) {
            membership.push_str(&format!(" AND {} IS NOT NULL", from[index]));
            if key.columns.len() > 1 {
                membership.push_str(&format!(
                    " AND {} IN (SELECT {} FROM {source} WHERE {predicate})",
                    from[index], to[index]
                ));
            }
        }
    }
    membership
}

/// Every physical delete is guarded in its own statement, not by a prior
/// eligibility observation. Newly eligible owners can appear between batches;
/// leaving any remaining cascade/SET NULL referrer makes them wait for a later
/// walk instead of letting a parent deletion bypass the payload row budget.
fn limited_delete(
    conn: &Connection,
    keys: &[ForeignKey],
    table: &str,
    predicate: &str,
) -> rusqlite::Result<String> {
    limited_delete_owned(conn, keys, table, predicate, None)
}

fn limited_delete_owned(
    conn: &Connection,
    keys: &[ForeignKey],
    table: &str,
    predicate: &str,
    identity: Option<&GcIdentity>,
) -> rusqlite::Result<String> {
    let parent = quote(table);
    let mut guarded = predicate.to_owned();
    for key in keys.iter().filter(|key| {
        key.parent == table && key.child != table
        && matches!(key.action.as_str(), "CASCADE" | "SET NULL")
        // Approved identity exception: one scalar witness, never inventory.
        && !(table == "workspace_revisions" && key.child == "workspace_revision_incarnations")
    }) {
        let equal = gc_equalities(key, "payload", &parent);
        guarded.push_str(&format!(
            " AND NOT EXISTS (SELECT 1 FROM {} AS payload WHERE {equal})",
            quote(&key.child)
        ));
    }
    if let Some(identity) = identity {
        // Drive from the remaining TEMP identities and seek each main row by its
        // full key. Nested tuple IN can misread a reordered secondary index and
        // silently omit keys sharing an index prefix.
        let columns = identity
            .columns
            .iter()
            .map(|col| quote(col))
            .collect::<Vec<_>>()
            .join(", ");
        if guarded == "1" {
            // The TEMP delete trigger consumes identities even when another
            // trigger or an FK action deletes their main rows. With no live
            // guards, the bounded worklist itself is the candidate list.
            return Ok(format!(
                "DELETE FROM {parent} WHERE ({columns}) IN (SELECT {} FROM temp.{} LIMIT ?1)",
                identity.temp_columns(),
                quote(&identity.temp)
            ));
        }
        let selected = identity.source_columns(&parent);
        let matches = identity.matches(&parent, "gc_ids");
        Ok(format!(
            "DELETE FROM {parent} WHERE ({columns}) IN (SELECT {selected} FROM temp.{} AS gc_ids CROSS JOIN main.{parent} WHERE {matches} AND ({guarded}) LIMIT ?1)",
            quote(&identity.temp)
        ))
    } else {
        limited_statement(conn, &format!("DELETE FROM {parent}"), table, &guarded)
    }
}

/// For each pruned interval table: delete closed rows that no unmarked
/// revision selects, sparing rows a `NO ACTION` foreign key still references.
fn interval_prune_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    let keys = foreign_keys(conn)?;
    let mut steps = Vec::new();
    for table in PRUNED_RUST_INTERVAL_TABLES
        .into_iter()
        .chain(PRUNED_INTERVAL_TABLES)
    {
        let quoted = quote(table);
        let language = if PRUNED_RUST_INTERVAL_TABLES.contains(&table) {
            "'rust'".to_owned()
        } else {
            format!("{quoted}.lang")
        };
        let live = selected_by_live_revision(
            &quoted,
            &language,
            &format!("live.revision < {quoted}.valid_until"),
        );
        let predicate = format!(
            "valid_until IS NOT NULL AND NOT {live}{}{}",
            referenced_by_live_origin(table, &quoted),
            referenced_by_no_action(&keys, table, &quoted)
        );
        // A closed interval can own a whole inventory. Drain every cascade
        // branch using the same walk as headers/revisions before its root.
        // A same-revision replacement can newly close [R,R) between batches.
        // The shared delete guard leaves its payload/parent for the next pass
        // if this walk has already passed one of its child tables.
        let owner = PayloadOwner {
            table,
            root_index: None,
            predicate,
        };
        if table == "workspace_file_versions" {
            // Manifest bindings have an independent validity interval. Only
            // their own pruning step may drain them. The file delete still
            // checks all references, including this foreign key.
            let owned_keys = keys
                .iter()
                .filter(|key| key.child != "rust_unit_manifest_bindings" || key.parent != table)
                .cloned()
                .collect::<Vec<_>>();
            steps.extend(payload_child_steps(conn, &owned_keys, &owner)?);
        } else {
            steps.extend(payload_child_steps(conn, &keys, &owner)?);
        }
        steps.push(Step {
            consume_identity: false,
            table: table.to_owned(),
            sql: limited_delete(conn, &keys, table, &owner.predicate)?,
            chunk: INTERVAL_STEP_ROWS,
            owned_remaining: None,
        });
    }
    Ok(steps)
}

/// `AND NOT EXISTS` clauses for every `NO ACTION` or `RESTRICT` foreign key
/// that references `parent` (aliased `alias` in the enclosing statement).
fn referenced_by_no_action(keys: &[ForeignKey], parent: &str, alias: &str) -> String {
    keys.iter()
        .filter(|key| {
            key.parent == parent && matches!(key.action.as_str(), "NO ACTION" | "RESTRICT")
        })
        .map(|key| {
            let equal = gc_equalities(key, "referrer", alias);
            format!(
                " AND NOT EXISTS (SELECT 1 FROM {} AS referrer WHERE {equal})",
                quote(&key.child)
            )
        })
        .collect()
}

/// Protect stale blobs while other lifetimes still retain their payload.
pub fn stale_blob_reference_guards(conn: &Connection) -> rusqlite::Result<String> {
    let mut keys = foreign_keys(conn)?;
    // The stale C# blob path explicitly withdraws this publication first.
    keys.retain(|key| key.child != "csharp_using_publications");
    Ok(format!(
        "{}{}",
        referenced_by_no_action(&keys, "blobs", "blobs"),
        super::RUST_SELECTED_SUMMARY_MEMBER_GUARD
    ))
}

/// This is the only transition into reclaiming. The eligibility probe and
/// mark share one write transaction under the existing build lock; a writer
/// cannot publish a live selection between them.
pub(super) fn mark_selection_sets(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
) -> Result<(), ForceGcError> {
    let _lock = access.acquire(db_path)?;
    let tx = access.write(conn, db_path)?;
    for set in SELECTION_SETS {
        tx.execute(&format!("UPDATE {table} SET reclaiming = 1 WHERE reclaiming = 0
             AND {eligible}
             AND NOT EXISTS (SELECT 1 FROM {selection} AS selected
                 JOIN workspace_revisions AS revision
                   ON revision.workspace_id = selected.workspace_id AND revision.lang = selected.lang
                  AND revision.generation = selected.generation AND revision.revision = selected.revision
                 WHERE selected.set_id = {table}.set_id AND revision.retiring <> 2)",
             table=set.table, selection=set.selection, eligible=set.eligible), [])?;
    }
    tx.commit()?;
    Ok(())
}

fn handoff_unreferenced_cargo_inputs(conn: &Connection) -> rusqlite::Result<Option<Step>> {
    use super::{RUST_ACQUIRED_CARGO_CONFIG_FAMILY, RUST_CARGO_BOUND_EVIDENCE_FAMILY};

    const LEGACY_FAMILY: &str = "bifrost.acquired-cargo-config.v1";
    const TABLE: &str = "dependency_evidence_sets";
    // A live scoped overlay also has a bound digest. Keep every non-reclaiming
    // derived referrer, regardless of its ownership. Mark with the handoff so
    // a publisher between batches can only recreate a fresh acquired set.
    let predicate = format!(
        "ownership_kind = 'separately_owned' AND reclaiming = 0 AND lang = 'rust'
         AND (input_digest LIKE '{RUST_ACQUIRED_CARGO_CONFIG_FAMILY}:%'
              OR input_digest LIKE '{LEGACY_FAMILY}:%')
         AND NOT EXISTS (
             SELECT 1 FROM {TABLE} AS derived
             WHERE derived.workspace_id = {TABLE}.workspace_id
               AND derived.lang = {TABLE}.lang
               AND derived.generation = {TABLE}.generation
               AND derived.reclaiming = 0
               AND derived.input_digest LIKE '{RUST_CARGO_BOUND_EVIDENCE_FAMILY}:%:'
                   || substr({TABLE}.input_digest, instr({TABLE}.input_digest, ':') + 1)
         )"
    );
    // An empty handoff should not spend a batch or take the build lock.
    // Re-evaluate the predicate under the lock in the UPDATE.
    if !conn.query_row(
        &format!("SELECT EXISTS (SELECT 1 FROM {TABLE} WHERE {predicate})"),
        [],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    Ok(Some(Step {
        consume_identity: false,
        table: TABLE.to_owned(),
        sql: limited_statement(
            conn,
            "UPDATE dependency_evidence_sets SET ownership_kind = 'selection_owned', reclaiming = 1",
            TABLE,
            &predicate,
        )?,
        chunk: PAYLOAD_STEP_ROWS,
        owned_remaining: None,
    }))
}

pub(super) fn selection_set_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    let all_keys = foreign_keys(conn)?;
    let mut keys = all_keys.clone();
    // Keep the selection until the payload is gone. The old trigger edge was
    // invisible to the FK graph; both DELETE and UPDATE GC triggers are gone.
    keys.retain(|key| {
        !SELECTION_SETS
            .iter()
            .any(|set| key.parent == set.table && key.child == set.selection)
    });
    let mut steps = Vec::new();
    for set in SELECTION_SETS {
        if !conn.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE reclaiming = 1)",
                quote(set.table)
            ),
            [],
            |row| row.get::<_, bool>(0),
        )? {
            continue;
        }
        let index = format!("{}_reclaiming", set.table);
        let owner = PayloadOwner {
            table: set.table,
            root_index: Some(index.clone()),
            predicate: "reclaiming = 1".to_owned(),
        };
        steps.extend(payload_child_steps(conn, &keys, &owner)?);
        for (table, predicate) in [
            (
                set.selection,
                format!(
                    "set_id IN (SELECT set_id FROM {} INDEXED BY {} WHERE reclaiming = 1)",
                    quote(set.table),
                    quote(&index)
                ),
            ),
            (
                set.table,
                format!(
                    "set_id IN (SELECT set_id FROM {} INDEXED BY {} WHERE reclaiming = 1)",
                    quote(set.table),
                    quote(&index)
                ),
            ),
        ] {
            steps.push(Step {
                consume_identity: false,
                table: table.to_owned(),
                sql: limited_delete(conn, &all_keys, table, &predicate)?,
                // Same trigger-amplification bound as header/revision payload;
                // selection/set deletes never get a separate larger allowance.
                chunk: PAYLOAD_STEP_ROWS,
                owned_remaining: None,
            });
        }
    }
    Ok(steps)
}

/// Reclaim exact payload before interval pruning can cascade it. The root
/// predicate is only retiring=2, established by the completed lease rescan.
fn revision_payload_owner(
    conn: &Connection,
) -> rusqlite::Result<(Vec<ForeignKey>, PayloadOwner<'static>)> {
    let mut keys = foreign_keys(conn)?;
    // The interval row and everything it owns remain live through its own
    // interval selection. Only exact-revision cascade branches are reclaimed.
    // Coordinator: an incarnation is identity metadata of the anchor, not
    // payload. Its #10979 no_direct_delete trigger keeps it until parent
    // deletion; it roots no content and is exactly one scalar row per revision.
    keys.retain(|key| {
        !(key.parent == "workspace_revisions"
            && (key.columns.iter().any(|(from, _)| from == "valid_from")
                || key.child == "workspace_revision_incarnations"))
    });
    let owner = PayloadOwner {
        table: "workspace_revisions",
        // Captured statistics can otherwise prefer scanning all live anchors
        // over a newly added, not-yet-analyzed partial index on every batch.
        root_index: Some("workspace_revisions_retired".to_owned()),
        predicate: "retiring = 2".to_owned(),
    };
    Ok((keys, owner))
}

#[cfg(test)]
fn revision_payload_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    let (keys, owner) = revision_payload_owner(conn)?;
    payload_child_steps(conn, &keys, &owner)
}

// Roots are ordered before the file versions they can reference. Descendants
// are discovered and drained in reverse foreign-key order by the payload walk.
// Tables without a language column belong to the Rust slice, except the
// unversioned import graph which belongs to the whole workspace.
const ABANDONED_ROOTS: &[(&str, &str)] = &[
    ("rust_placement_root_route_selections", "slice"),
    ("resolution_unit_summary_versions", "slice"),
    ("go_context_publications", "slice"),
    ("csharp_global_using_extent", "slice"),
    ("csharp_compilation_using_coverage", "slice"),
    ("csharp_compilation_members", "slice"),
    ("rust_package_route_input_versions", "rust"),
    ("rust_package_route_versions", "rust"),
    ("rust_workspace_claimed_paths", "rust"),
    ("rust_unit_manifest_bindings", "slice"),
    ("rust_workspace_manifest_versions", "slice"),
    ("rust_content_frontiers", "rust"),
    ("rust_crate_reconciliations", "rust"),
    ("go_context_selections", "slice"),
    ("dependency_evidence_sets", "slice"),
    ("workspace_import_graphs", "workspace"),
    ("workspace_source_refusals", "slice"),
    ("workspace_configuration_listing_omissions", "slice"),
    ("workspace_unavailable_configuration_inputs", "slice"),
    ("workspace_file_versions", "slice"),
];

const ABANDONED_UPPER_SQL: &str = "SELECT workspace_id,lang,generation,revision FROM workspace_revisions INDEXED BY workspace_revisions_retired WHERE retiring=2 ORDER BY workspace_id DESC,lang DESC,generation DESC,revision DESC LIMIT 1";
const ABANDONED_WINDOW_SQL: &str = "SELECT workspace_id,lang,generation,revision FROM workspace_revisions INDEXED BY workspace_revisions_retired
    WHERE retiring=2 AND (workspace_id,lang,generation,revision) > (?1,?2,?3,?4)
      AND (workspace_id,lang,generation,revision) <= (?5,?6,?7,?8)
    ORDER BY workspace_id,lang,generation,revision LIMIT 1024";

// Keep candidate discovery bounded even when most retired slices are held by
// a live head or candidate. The temporary window is connection-local; every
// delete still rechecks retirement and liveness under the build lock.
fn drain_abandoned_workspaces(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    row_budget: usize,
    batches_left: &mut usize,
) -> Result<usize, ReclaimFailure> {
    let upper: Option<(String, String, i64, i64)> = conn
        .query_row(ABANDONED_UPPER_SQL, [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    let Some(upper) = upper else {
        return Ok(0);
    };
    let steps = abandoned_workspace_steps(conn)?;
    let mut cursor = (String::new(), String::new(), -1_i64, -1_i64);
    let mut total = 0;
    let result = (|| -> Result<(), ReclaimFailure> {
        while *batches_left > 0 {
            let rows: Vec<(String, String, i64, i64)> = conn
                .prepare(ABANDONED_WINDOW_SQL)?
                .query_map(
                    rusqlite::params![
                        cursor.0, cursor.1, cursor.2, cursor.3, upper.0, upper.1, upper.2, upper.3
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?
                .collect::<rusqlite::Result<_>>()?;
            let Some(last) = rows.last().cloned() else {
                break;
            };
            conn.execute("DELETE FROM temp.gc_abandoned_candidates", [])?;
            {
                let mut insert =
                    conn.prepare("INSERT INTO temp.gc_abandoned_candidates VALUES(?1,?2,?3,?4)")?;
                for (workspace, lang, generation, revision) in rows {
                    insert.execute(rusqlite::params![workspace, lang, generation, revision])?;
                }
            }
            let changed = run_batches(conn, db_path, access, &steps, row_budget, batches_left)?;
            total += changed;
            // An empty candidate window is not an interrupted payload batch.
            // Continue past protected slices even when tests allow one batch.
            if changed == 0 {
                *batches_left += 1;
            }
            cursor = last;
        }
        Ok(())
    })();
    result.map_err(|mut failure| {
        failure.changed += total;
        failure
    })?;
    Ok(total)
}

fn abandoned_workspace_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS gc_abandoned_candidates(workspace_id TEXT NOT NULL, lang TEXT NOT NULL, generation INTEGER NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY(workspace_id,lang,generation,revision)) WITHOUT ROWID")?;
    let keys = foreign_keys(conn)?;
    let mut steps = Vec::new();
    for &(table, scope) in ABANDONED_ROOTS {
        let (columns, projection, matching, language) = match scope {
            "slice" => (
                "workspace_id, lang, generation",
                "r.workspace_id, r.lang, r.generation",
                " AND live.lang = r.lang AND live.generation = r.generation",
                "",
            ),
            "rust" => (
                "workspace_id, generation",
                "r.workspace_id, r.generation",
                " AND live.lang = r.lang AND live.generation = r.generation",
                " AND r.lang = 'rust'",
            ),
            "workspace" => ("workspace_id", "r.workspace_id", "", ""),
            _ => unreachable!(),
        };
        let active = |table: &str, index: &str, retiring: &str| {
            format!(
                "NOT EXISTS (SELECT 1 FROM {table} AS live {index} WHERE live.workspace_id = r.workspace_id {matching} {retiring})"
            )
        };
        let predicate = format!(
            "({columns}) IN (SELECT {projection} FROM temp.gc_abandoned_candidates AS c CROSS JOIN workspace_revisions AS r INDEXED BY workspace_revisions_retired WHERE r.retiring = 2 AND r.workspace_id=c.workspace_id AND r.lang=c.lang AND r.generation=c.generation AND r.revision=c.revision {language} AND {} AND {} AND {}){}",
            active(
                "workspace_revisions",
                "INDEXED BY workspace_revisions_observable",
                "AND live.retiring <> 2"
            ),
            active("workspace_heads", "", ""),
            active("pending_candidate_revisions", "", ""),
            // Separately owned sets (scoped overlay evidence, acquired Cargo
            // configuration) live until their owner releases them; a scoped
            // guard holds no revision lease. The acquired-input handoff
            // reclaims an unreferenced acquired set once the abandoned
            // workspace's selection-owned sets are gone.
            if table == "dependency_evidence_sets" {
                " AND reclaiming = 0 AND ownership_kind = 'selection_owned'"
            } else {
                ""
            },
        );
        let owner = PayloadOwner {
            table,
            root_index: None,
            predicate,
        };
        if table == "workspace_file_versions" {
            // A binding has its own slice and interval. Drain it only from its
            // own guarded root, never through its manifest file reference.
            let owned_keys = keys
                .iter()
                .filter(|key| key.child != "rust_unit_manifest_bindings" || key.parent != table)
                .cloned()
                .collect::<Vec<_>>();
            steps.extend(payload_child_steps(conn, &owned_keys, &owner)?);
        } else {
            steps.extend(payload_child_steps(conn, &keys, &owner)?);
        }
        steps.push(Step {
            consume_identity: false,
            table: table.to_owned(),
            sql: limited_delete(
                conn,
                &keys,
                table,
                &format!(
                    "{}{}",
                    owner.predicate,
                    referenced_by_no_action(&keys, table, &quote(table))
                ),
            )?,
            chunk: PAYLOAD_STEP_ROWS,
            owned_remaining: None,
        });
    }
    Ok(steps)
}

/// Retire parents only after exact payload and closed intervals are gone.
/// An anchored parent retains its single immutable identity witness, no payload.
fn retire_revision_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    let keys = foreign_keys(conn)?;
    // A table whose `valid_from` references a revision keeps that revision
    // while one of its rows survives; exact-revision payload is reclaimed first.
    let mut keep = String::new();
    for key in keys
        .iter()
        .filter(|key| key.parent == "workspace_revisions")
    {
        let starts_here = key.columns.iter().any(|(from, _)| from == "valid_from");
        if starts_here || matches!(key.action.as_str(), "NO ACTION" | "RESTRICT") {
            let equal = gc_equalities(key, "referrer", "workspace_revisions");
            keep.push_str(&format!(
                " AND NOT EXISTS (SELECT 1 FROM {} AS referrer WHERE {equal})",
                quote(&key.child)
            ));
        }
    }
    // A live projection's witness is its earliest revision
    // (`workspace_projection_incarnation_on` orders the slice by revision).
    // Retiring that revision's payload must not delete the parent while the
    // slice still has a head, or the witness would move to a later revision
    // and a live projection would look recreated (#19846). The payload and
    // closed interval rows are still reclaimed by the earlier stages.
    keep.push_str(
        " AND NOT (EXISTS (SELECT 1 FROM workspace_heads AS headed
                           WHERE headed.workspace_id = workspace_revisions.workspace_id
                             AND headed.lang = workspace_revisions.lang
                             AND headed.generation = workspace_revisions.generation)
                   AND NOT EXISTS (SELECT 1 FROM workspace_revisions AS earlier
                                   WHERE earlier.workspace_id = workspace_revisions.workspace_id
                                     AND earlier.lang = workspace_revisions.lang
                                     AND earlier.generation = workspace_revisions.generation
                                     AND earlier.revision < workspace_revisions.revision))",
    );
    // Keep the last anchor of a slice while an entirely headless workspace
    // still has fenced or undrained projections. A workspace with any live
    // revision or head retains the old retirement behavior.
    let mut outstanding = String::new();
    for &(table, scope) in ABANDONED_ROOTS {
        let scope_guard = match scope {
            "slice" => {
                " AND owned.lang = workspace_revisions.lang AND owned.generation = workspace_revisions.generation"
            }
            "rust" => {
                " AND workspace_revisions.lang = 'rust' AND owned.generation = workspace_revisions.generation"
            }
            "workspace" => "",
            _ => unreachable!(),
        };
        let reusable = if table == "dependency_evidence_sets" {
            " AND owned.reclaiming = 0 AND owned.ownership_kind = 'selection_owned'"
        } else {
            ""
        };
        outstanding.push_str(&format!(
            " OR EXISTS (SELECT 1 FROM {} AS owned WHERE owned.workspace_id = workspace_revisions.workspace_id{scope_guard}{reusable})",
            quote(table)
        ));
    }
    keep.push_str(&format!(
        " AND (EXISTS (SELECT 1 FROM workspace_heads h WHERE h.workspace_id = workspace_revisions.workspace_id)
          OR EXISTS (SELECT 1 FROM workspace_revisions live INDEXED BY workspace_revisions_observable
                     WHERE live.workspace_id = workspace_revisions.workspace_id AND live.retiring <> 2)
          OR EXISTS (SELECT 1 FROM workspace_revisions later INDEXED BY workspace_revisions_retired
                     WHERE later.workspace_id = workspace_revisions.workspace_id
                       AND later.lang = workspace_revisions.lang AND later.generation = workspace_revisions.generation
                       AND later.revision > workspace_revisions.revision AND later.retiring = 2)
          OR NOT (EXISTS (SELECT 1 FROM pending_candidate_revisions p WHERE p.workspace_id = workspace_revisions.workspace_id){outstanding}))"
    ));
    Ok(vec![
        Step {
            consume_identity: false,
            table: "workspace_revisions".to_owned(),
            sql: limited_delete(
                conn,
                &keys,
                "workspace_revisions",
                &format!("retiring = 2{keep}"),
            )?,
            chunk: REVISION_STEP_ROWS,
            owned_remaining: None,
        },
        Step {
            consume_identity: false,
            table: "workspace_selection_epochs".to_owned(),
            // workspace_revision_high_water is durable across candidate_isolation and
            // delete_workspace_projection;
            // open_workspace_revision allocates above it, so deleted revision keys cannot recur.
            // workspace_seed::census and workspace_seed::destination_occupied make seed_workspace
            // reject destinations with a high-water row. pin_revisions refuses missing or retiring
            // revisions, and cache_gc_reclaim rescans leases before reclamation. The epoch column
            // has CHECK(epoch > 0), keeping an absent epoch (0) distinct from a present one (>= 1).
            // Epochs deliberately have no revision FK. Summary-version pruning
            // can create them, so clean them after interval and revision deletion.
            sql: limited_delete(
                conn,
                &keys,
                "workspace_selection_epochs",
                "NOT EXISTS (SELECT 1 FROM workspace_revisions AS live
                         WHERE live.workspace_id = workspace_selection_epochs.workspace_id
                           AND live.lang = workspace_selection_epochs.lang
                           AND live.generation = workspace_selection_epochs.generation
                           AND live.revision = workspace_selection_epochs.revision
                           AND live.retiring = 0)",
            )?,
            chunk: PAYLOAD_STEP_ROWS,
            owned_remaining: None,
        },
    ])
}

/// Header marking, one transaction under the build lock: move every header that no
/// version row and no root names to `reclaiming`. It changes one row per
/// header and deletes nothing. The root scan must share the transaction with
/// the tombstones, or a root a writer adds in between would be missed.
fn unbind_headers(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
) -> Result<(), ForceGcError> {
    let _lock = access.acquire(db_path)?;
    let tx = access.write(conn, db_path)?;
    materialize_header_roots(&tx)?;
    for header in HEADERS {
        tombstone_unbound_header(&tx, header)?;
    }
    tx.commit()?;
    Ok(())
}

fn tombstone_unbound_header(conn: &Connection, header: Header) -> rusqlite::Result<()> {
    let Header {
        table,
        key,
        unbound,
        digest,
        sealed,
    } = header;
    let predicate = unbound
        .strip_prefix(&format!("DELETE FROM {table}"))
        .expect("header deletion SQL names its header");
    let ids: Vec<i64> = conn
        .prepare(&format!(
            "SELECT {key} FROM {table} {predicate}
             AND publication_state <> 'reclaiming'
             AND NOT EXISTS (SELECT 1 FROM temp.gc_roots AS root
                             WHERE root.kind = '{table}' AND root.row_id = {table}.{key})"
        ))?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut tombstone = conn.prepare(&format!(
        "UPDATE {table} SET publication_state = 'reclaiming', {sealed} = NULL, {digest} = ?2
         WHERE {key} = ?1"
    ))?;
    for id in ids {
        let digest = Sha256::digest(format!("reclaiming:{id}").as_bytes());
        tombstone.execute(rusqlite::params![id, digest.as_slice()])?;
    }
    Ok(())
}

/// A TEMP identity set is valid only while no other connection has committed.
/// Check under the same write reservation that protects its next use. This also
/// detects deleted rowids reused by a publisher while the build lock was free.
fn check_data_version(conn: &Connection, expected: i64) -> rusqlite::Result<bool> {
    let current: i64 = conn.query_row("PRAGMA main.data_version", [], |row| row.get(0))?;
    Ok(current == expected)
}

struct GcIdentity {
    table: String,
    temp: String,
    columns: Vec<String>,
    affinities: Vec<&'static str>,
}

impl GcIdentity {
    fn source_columns(&self, alias: &str) -> String {
        self.columns
            .iter()
            .map(|column| format!("{alias}.{}", quote(column)))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn temp_columns(&self) -> String {
        (0..self.columns.len())
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn matches(&self, source: &str, ids: &str) -> String {
        self.columns
            .iter()
            .enumerate()
            .map(|(i, column)| format!("{source}.{} = {ids}.c{i}", quote(column)))
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    fn membership(&self) -> String {
        if self.columns.len() == 1 {
            return format!(
                "({}) IN (SELECT {} FROM temp.{})",
                quote(&self.columns[0]),
                self.temp_columns(),
                quote(&self.temp)
            );
        }
        let table = quote(&self.table);
        let matches = self.matches(&table, "gc_ids");
        format!(
            "EXISTS (SELECT 1 FROM temp.{} AS gc_ids WHERE {matches})",
            quote(&self.temp)
        )
    }
}

fn gc_identity(conn: &Connection, table: &str, number: usize) -> rusqlite::Result<GcIdentity> {
    let rowid: bool = conn.query_row(
        "SELECT wr = 0 FROM pragma_table_list WHERE schema = 'main' AND name = ?1",
        [table],
        |row| row.get(0),
    )?;
    let (columns, affinities) = if rowid {
        (vec!["rowid".to_owned()], vec!["INTEGER"])
    } else {
        let mut statement =
            conn.prepare("SELECT name, type FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")?;
        let pairs = statement
            .query_map([table], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert!(
            !pairs.is_empty(),
            "WITHOUT ROWID table {table} must have a primary key"
        );
        pairs
            .into_iter()
            .map(|(name, declared)| (name, sqlite_affinity(&declared)))
            .unzip()
    };
    Ok(GcIdentity {
        table: table.to_owned(),
        temp: format!("gc_header_owned_{number}"),
        columns,
        affinities,
    })
}

fn sqlite_affinity(declared: &str) -> &'static str {
    let declared = declared.to_ascii_uppercase();
    if declared.contains("INT") {
        "INTEGER"
    } else if declared.contains("CHAR") || declared.contains("CLOB") || declared.contains("TEXT") {
        "TEXT"
    } else if declared.contains("BLOB") || declared.is_empty() {
        "BLOB"
    } else if declared.contains("REAL") || declared.contains("FLOA") || declared.contains("DOUB") {
        "REAL"
    } else {
        "NUMERIC"
    }
}

fn gc_rows(
    conn: &Connection,
    sql: &str,
    params: &[Value],
    count: usize,
) -> rusqlite::Result<Vec<Vec<Value>>> {
    let mut statement = conn.prepare(sql)?;
    statement
        .query_map(params_from_iter(params.iter()), |row| {
            (0..count)
                .map(|i| row.get(i))
                .collect::<rusqlite::Result<Vec<Value>>>()
        })?
        .collect()
}

fn gc_root_sql(root: &GcIdentity, owner: &PayloadOwner<'_>) -> String {
    let index = owner
        .root_index
        .as_ref()
        .map(|index| format!(" INDEXED BY {}", quote(index)))
        .unwrap_or_default();
    format!(
        "INSERT OR IGNORE INTO temp.{} SELECT {} FROM main.{} AS root{index} WHERE {}",
        quote(&root.temp),
        root.source_columns("root"),
        quote(owner.table),
        owner.predicate
    )
}

fn gc_edge_sql(child: &GcIdentity, parent: &GcIdentity, key: &ForeignKey) -> String {
    let parent_match = parent.matches("parent", "ids");
    // CROSS JOIN fixes the driver: one indexed parent and child seek per
    // materialized parent, rather than a scan of the live child table.
    format!(
        "INSERT OR IGNORE INTO temp.{} SELECT {} FROM temp.{} AS ids CROSS JOIN main.{} AS parent CROSS JOIN main.{} AS child WHERE {parent_match} AND {}",
        quote(&child.temp),
        child.source_columns("child"),
        quote(&parent.temp),
        quote(&parent.table),
        quote(&child.table),
        gc_equalities(key, "child", "parent")
    )
}

fn gc_remove_identities(
    conn: &Connection,
    identity: &GcIdentity,
    rows: &[Vec<Value>],
) -> rusqlite::Result<()> {
    let predicate = (0..identity.columns.len())
        .map(|i| format!("c{i} = ?"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let sql = format!(
        "DELETE FROM temp.{} WHERE {predicate}",
        quote(&identity.temp)
    );
    let mut delete = conn.prepare(&sql)?;
    for row in rows {
        delete.execute(params_from_iter(row.iter()))?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static DISCOVERY_PROGRESS_FOR_TEST: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        std::cell::RefCell::new(None);
    static AFTER_OWNER_MATERIALIZED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        std::cell::RefCell::new(None);
}

// Collection owns its connection (Collection::open); no other subsystem
// installs a progress handler on it. The handler is scoped to discovery and
// removed before the snapshot transaction commits or rolls back.
struct DiscoveryProgress<'a> {
    conn: &'a Connection,
    installed: bool,
}

impl<'a> DiscoveryProgress<'a> {
    fn install(
        conn: &'a Connection,
        foreground: Arc<ForegroundStoreWork>,
        cancelled: Arc<AtomicBool>,
    ) -> rusqlite::Result<Self> {
        conn.progress_handler(
            10_000,
            Some(move || {
                #[cfg(test)]
                DISCOVERY_PROGRESS_FOR_TEST.with(|slot| {
                    if let Some(hook) = slot.borrow_mut().as_mut() {
                        hook();
                    }
                });
                if foreground.active() {
                    cancelled.store(true, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            }),
        )?;
        Ok(Self {
            conn,
            installed: true,
        })
    }

    fn clear(mut self) -> rusqlite::Result<()> {
        self.conn.progress_handler(0, None::<fn() -> bool>)?;
        self.installed = false;
        Ok(())
    }
}

impl Drop for DiscoveryProgress<'_> {
    fn drop(&mut self) {
        if self.installed {
            self.conn
                .progress_handler(0, None::<fn() -> bool>)
                .expect("cache GC must clear the discovery progress handler");
        }
    }
}

fn execute_discovery(
    conn: &Connection,
    sql: &str,
    cancelled: &AtomicBool,
) -> Result<(), ForceGcError> {
    conn.execute(sql, []).map(|_| ()).map_err(|error| {
        if cancelled.load(Ordering::Relaxed)
            && error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted)
        {
            super::record_core_stop(super::GcCoreStop::ReclaimDiscoveryInterrupted);
            ForceGcError::Busy
        } else {
            error.into()
        }
    })
}

/// Snapshot the roots and walk every cascade edge, parent first. Discovery
/// holds a WAL read snapshot and writes only TEMP tables: it never holds the
/// build lock or a main-database write reservation. An external main commit
/// invalidates the snapshot before the first or any later mutation batch.
fn materialize_header_owner(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
) -> Result<(BTreeMap<String, GcIdentity>, i64), ForceGcError> {
    let reachable = cascade_owned_tables(keys, owner.table);
    let order: Vec<_> = delete_order(keys, owner, &reachable)
        .into_iter()
        .rev()
        .collect();
    let mut identities = BTreeMap::new();
    for (i, table) in std::iter::once(owner.table)
        .chain(order.iter().map(String::as_str))
        .enumerate()
    {
        identities.insert(table.to_owned(), gc_identity(conn, table, i)?);
    }
    // A commit between this read and snapshot acquisition is conservative: the
    // version mismatch will discard this pass before it changes main rows.
    let version: i64 = conn.query_row("PRAGMA main.data_version", [], |row| row.get(0))?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
    // Establish the main WAL snapshot before creating/populating TEMP tables.
    tx.query_row("SELECT count(*) FROM main.sqlite_schema", [], |_| Ok(()))?;
    for identity in identities.values() {
        let columns = identity
            .affinities
            .iter()
            .enumerate()
            .map(|(i, affinity)| format!("c{i} {affinity} NOT NULL"))
            .collect::<Vec<_>>()
            .join(", ");
        tx.execute_batch(&format!(
            "DROP TABLE IF EXISTS temp.{temp};
            CREATE TEMP TABLE {temp} ({columns}, PRIMARY KEY({keys})) WITHOUT ROWID;",
            temp = quote(&identity.temp),
            keys = identity.temp_columns()
        ))?;
    }
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS gc_header_temp_changes(changes INTEGER NOT NULL);
         DELETE FROM temp.gc_header_temp_changes;
         INSERT INTO temp.gc_header_temp_changes VALUES (0);",
    )?;
    let foreground = if access.collection == Collection::Opportunistic {
        Some(ForegroundStoreWork::for_store(analyzer_cache_registry_key(
            db_path,
        )?))
    } else {
        None
    };
    if foreground.as_ref().is_some_and(|work| work.active()) {
        super::record_core_stop(super::GcCoreStop::ReclaimForegroundActive);
        return Err(ForceGcError::Busy);
    }
    {
        let cancelled = Arc::new(AtomicBool::new(false));
        let progress = foreground
            .as_ref()
            .map(|work| DiscoveryProgress::install(&tx, Arc::clone(work), Arc::clone(&cancelled)))
            .transpose()?;
        execute_discovery(
            &tx,
            &gc_root_sql(&identities[owner.table], owner),
            &cancelled,
        )?;
        for table in &order {
            let child = &identities[table];
            for key in keys.iter().filter(|key| {
                key.action == "CASCADE"
                    && key.child == *table
                    && key.parent != *table
                    && identities.contains_key(&key.parent)
            }) {
                let parent = &identities[&key.parent];
                if foreground.as_ref().is_some_and(|work| work.active()) {
                    return Err(ForceGcError::Busy);
                }
                execute_discovery(&tx, &gc_edge_sql(child, parent, key), &cancelled)?;
            }
        }
        if let Some(progress) = progress {
            progress.clear()?;
        }
    }
    // TEMP triggers see deletes issued directly, by another trigger, or by an
    // FK action on this connection. Their updates roll back with the main row.
    // Keep their names distinct from tables so cleanup removes triggers first.
    for identity in identities
        .values()
        .filter(|identity| identity.columns.len() > 1)
    {
        if foreground.as_ref().is_some_and(|work| work.active()) {
            super::record_core_stop(super::GcCoreStop::ReclaimForegroundActive);
            return Err(ForceGcError::Busy);
        }
        let trigger = identity
            .temp
            .replace("gc_header_owned_", "gc_header_consume_");
        let matches = identity
            .columns
            .iter()
            .enumerate()
            .map(|(i, column)| format!("c{i} = OLD.{}", quote(column)))
            .collect::<Vec<_>>()
            .join(" AND ");
        tx.execute_batch(&format!(
            "DROP TRIGGER IF EXISTS temp.{trigger};
             CREATE TEMP TRIGGER {trigger} AFTER DELETE ON main.{table} BEGIN
               DELETE FROM {temp} WHERE {matches};
               UPDATE gc_header_temp_changes SET changes = changes + 1 + changes();
             END;",
            trigger = quote(&trigger),
            table = quote(&identity.table),
            temp = quote(&identity.temp)
        ))?;
    }
    tx.commit()?;
    Ok((identities, version))
}

fn materialized_header_steps(
    conn: &Connection,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
    identities: &BTreeMap<String, GcIdentity>,
) -> rusqlite::Result<Vec<Step>> {
    let owned: BTreeMap<String, String> = identities
        .iter()
        .filter(|(name, _)| name.as_str() != owner.table)
        .map(|(name, id)| (name.clone(), id.membership()))
        .collect();
    payload_steps_for_owned(
        conn,
        keys,
        owner,
        &owned,
        &identities[owner.table].membership(),
        Some(identities),
    )
}

/// Remove connection-local worklists and their triggers after each owner pass.
fn clear_materialized_owner(conn: &Connection) -> rusqlite::Result<()> {
    let triggers: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_temp_schema WHERE type = 'trigger' AND name GLOB 'gc_header_consume_[0-9]*'")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in triggers {
        conn.execute_batch(&format!("DROP TRIGGER temp.{}", quote(&name)))?;
    }
    let names: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_temp_schema WHERE type = 'table' AND name GLOB 'gc_header_owned_[0-9]*'")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for name in names {
        conn.execute_batch(&format!("DROP TABLE temp.{}", quote(&name)))?;
    }
    conn.execute_batch("DROP TABLE IF EXISTS temp.gc_header_temp_changes")?;
    Ok(())
}

fn run_materialized_owner(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
    row_budget: usize,
    batches_left: &mut usize,
) -> Result<usize, ReclaimFailure> {
    let mut total = 0;
    let mut retried_without_progress = false;
    loop {
        let result = (|| {
            let (identities, version) =
                materialize_header_owner(conn, db_path, access, keys, owner)?;
            let steps = materialized_header_steps(conn, keys, owner, &identities)?;
            #[cfg(test)]
            AFTER_OWNER_MATERIALIZED.with(|slot| {
                if let Some(hook) = slot.borrow_mut().as_mut() {
                    hook();
                }
            });
            run_batches_at_version(
                conn,
                db_path,
                access,
                &steps,
                row_budget,
                batches_left,
                Some(PayloadSnapshot {
                    version,
                    identities: &identities,
                }),
            )
        })();
        // Discard the previous pass on success, interruption, and before retry.
        // TEMP writes are excluded from payload change counts.
        let cleanup = clear_materialized_owner(conn);
        match result {
            Ok(changed) => {
                total += changed;
                cleanup.map_err(|cause| ReclaimFailure {
                    cause: cause.into(),
                    changed: total,
                    stale_worklist: false,
                })?;
                return Ok(total);
            }
            Err(mut failure) => {
                total += failure.changed;
                if failure.stale_worklist && matches!(access.collection, Collection::Forced(_)) {
                    // Do not retry a failed cleanup: the next pass must begin
                    // with an empty worklist, and committed changes still count.
                    cleanup.map_err(|cause| ReclaimFailure {
                        cause: cause.into(),
                        changed: total,
                        stale_worklist: false,
                    })?;
                    if *batches_left == 0 {
                        return Ok(total);
                    }
                    // Keep one retry after a zero-progress invalidation. A
                    // later invalidation that committed payload resets the
                    // allowance; without this bound, sustained writers can
                    // make forced GC rediscover forever without progress.
                    if failure.changed == 0 && retried_without_progress {
                        failure.changed = total;
                        return Err(failure);
                    }
                    retried_without_progress = failure.changed == 0;
                    continue;
                }
                failure.changed = total;
                return Err(failure);
            }
        }
    }
}

fn run_materialized_header_children(
    conn: &mut Connection,
    db_path: &Path,
    access: ReclaimAccess,
    row_budget: usize,
    batches_left: &mut usize,
) -> Result<usize, ReclaimFailure> {
    let keys = foreign_keys(conn)?;
    let mut total = 0;
    let result = (|| {
        for header in HEADERS {
            if *batches_left == 0 {
                break;
            }
            let exists: bool = conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM {} WHERE publication_state = 'reclaiming')",
                    quote(header.table)
                ),
                [],
                |row| row.get(0),
            )?;
            if exists {
                total += run_materialized_owner(
                    conn,
                    db_path,
                    access,
                    &keys,
                    &header.payload_owner(),
                    row_budget,
                    batches_left,
                )?;
            }
        }
        Ok(total)
    })();
    result.map_err(|mut failure: ReclaimFailure| {
        failure.changed += total;
        failure
    })
}

/// Drain marked headers when the caller already holds the build lock.
#[cfg(any(test, feature = "test-support"))]
pub fn reclaim_marked_headers_for_test(
    conn: &mut Connection,
    db_path: &Path,
) -> Result<(), String> {
    let access = ReclaimAccess {
        collection: Collection::Forced(crate::cache_db::BUSY_TIMEOUT),
        lease: None,
        build_lock_held: true,
    };
    let mut batches = usize::MAX;
    run_materialized_header_children(conn, db_path, access, 10_000, &mut batches)
        .map_err(|error| format!("{error:?}"))?;
    let steps = header_delete_steps(conn).map_err(|error| error.to_string())?;
    run_batches(conn, db_path, access, &steps, 10_000, &mut batches)
        .map_err(|error| format!("{error:?}"))?;
    Ok(())
}

/// The statements header reclamation runs for each root: null the `ON DELETE SET NULL`
/// references that rows other than the header's owned rows hold into the header
/// or its owned tables, then delete the owned tables leaves first,
/// including leaves within a self-referencing table.
///
/// The SET NULL updates run first and in `PAYLOAD_STEP_ROWS` batches, so
/// the final header delete does no foreign key action work. A referrer row the
/// owned deletes remove anyway is skipped (`AND NOT <owned predicate>`). A self
/// reference of the header table (a live header naming a reclaiming one) is
/// handled like any other referrer, because the header table has no owned
/// predicate.
#[cfg(test)]
fn header_child_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    let keys = foreign_keys(conn)?;
    let mut steps = Vec::new();
    for header in HEADERS {
        steps.extend(payload_child_steps(conn, &keys, &header.payload_owner())?);
    }
    Ok(steps)
}

fn payload_child_steps(
    conn: &Connection,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
) -> rusqlite::Result<Vec<Step>> {
    let owned = owned_tables(keys, owner);
    payload_steps_for_owned(conn, keys, owner, &owned, &owner.predicate, None)
}

fn payload_steps_for_owned(
    conn: &Connection,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
    owned: &BTreeMap<String, String>,
    root_predicate: &str,
    identities: Option<&BTreeMap<String, GcIdentity>>,
) -> rusqlite::Result<Vec<Step>> {
    let mut steps = Vec::new();
    let mut parents = owned.clone();
    parents.insert(owner.table.to_owned(), root_predicate.to_owned());
    for key in keys.iter().filter(|k| k.action == "SET NULL") {
        let Some(parent_predicate) = parents.get(&key.parent) else {
            continue;
        };
        let nulls = key
            .columns
            .iter()
            .map(|(column, _)| format!("{} = NULL", quote(column)))
            .collect::<Vec<_>>()
            .join(", ");
        // Rows the owned deletes remove anyway are left alone. Rows of an
        // owned table that are not owned (a live summary's consumed units
        // naming a reclaiming summary) are the referrers to null.
        let unowned = owned
            .get(&key.child)
            .map(|predicate| format!(" AND NOT {predicate}"))
            .unwrap_or_default();
        steps.push(Step {
            consume_identity: false,
            table: key.child.clone(),
            sql: limited_statement(
                conn,
                &format!("UPDATE {} SET {nulls}", quote(&key.child)),
                &key.child,
                &format!(
                    "{}{}",
                    gc_membership(key, &quote(&key.parent), parent_predicate),
                    unowned
                ),
            )?,
            chunk: PAYLOAD_STEP_ROWS,
            owned_remaining: None,
        });
    }
    let mut deletes = bounded_payload_deletes(conn, keys, owner, owned, identities)?;
    for step in &mut deletes {
        step.consume_identity = identities.is_some();
    }
    steps.extend(deletes);
    Ok(steps)
}

/// Leaves first, with the same statement limits and cascade guards for
/// foreground and collector walks.
fn bounded_payload_deletes(
    conn: &Connection,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
    owned: &BTreeMap<String, String>,
    identities: Option<&BTreeMap<String, GcIdentity>>,
) -> rusqlite::Result<Vec<Step>> {
    let names = owned.keys().cloned().collect();
    delete_order(keys, owner, &names)
        .into_iter()
        .map(|table| {
            let composite = identities.is_some_and(|ids| ids[&table].columns.len() > 1);
            let mut predicate = if composite {
                "1".to_owned()
            } else {
                format!("({})", owned[&table])
            };
            let self_keys: Vec<_> = keys
                .iter()
                .filter(|key| key.child == table && key.parent == table)
                .collect();
            let owned_remaining = if self_keys.is_empty() {
                None
            } else {
                let parent = quote(&table);
                let same_row = primary_key_columns(conn, &table)?
                    .iter()
                    .map(|column| {
                        let column = quote(column);
                        format!("child.{column} = {parent}.{column}")
                    })
                    .collect::<Vec<_>>()
                    .join(" AND ");
                for key in self_keys {
                    let reference = gc_equalities(key, "child", &parent);
                    predicate.push_str(&format!(
                        " AND NOT EXISTS (SELECT 1 FROM {parent} AS child
                                         WHERE {reference} AND NOT ({same_row}))"
                    ));
                }
                Some(format!(
                    "SELECT EXISTS(SELECT 1 FROM {parent} WHERE {})",
                    owned[&table]
                ))
            };
            Ok(Step {
                consume_identity: false,
                sql: limited_delete_owned(
                    conn,
                    keys,
                    &table,
                    &predicate,
                    identities.filter(|_| composite).map(|ids| &ids[&table]),
                )?,
                table,
                chunk: PAYLOAD_STEP_ROWS,
                owned_remaining,
            })
        })
        .collect()
}

fn primary_key_columns(conn: &Connection, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt =
        conn.prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0 ORDER BY pk")?;
    let columns = stmt
        .query_map([table], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert!(
        !columns.is_empty(),
        "self-referencing table {table} must have a primary key"
    );
    Ok(columns)
}

fn cascade_owned_tables(keys: &[ForeignKey], root: &str) -> BTreeSet<String> {
    let mut reachable = BTreeSet::from([root.to_owned()]);
    let mut queue = VecDeque::from([root.to_owned()]);
    while let Some(parent) = queue.pop_front() {
        for key in keys {
            if key.parent == parent
                && key.action == "CASCADE"
                && reachable.insert(key.child.clone())
            {
                queue.push_back(key.child.clone());
            }
        }
    }
    reachable.remove(root);
    reachable
}

/// Every table a selected root owns through `ON DELETE CASCADE` edges, with a
/// predicate selecting rows reached by any of those paths. One path is not
/// enough: a nullable composite FK can miss rows another FK owns, leaving a
/// later parent deletion to cascade those children outside their own batches.
fn owned_tables(keys: &[ForeignKey], owner: &PayloadOwner<'_>) -> BTreeMap<String, String> {
    let reachable = cascade_owned_tables(keys, owner.table);
    let mut predicates = BTreeMap::from([(owner.table.to_owned(), owner.predicate.to_owned())]);
    // Build parent predicates before child predicates, then delete in the
    // opposite order. The deletion predicate handles self references.
    for table in delete_order(keys, owner, &reachable).into_iter().rev() {
        let mut paths = Vec::new();
        for key in keys {
            if key.child != table || key.parent == table || key.action != "CASCADE" {
                continue;
            }
            let Some(parent) = predicates.get(&key.parent) else {
                continue;
            };
            let mut source = quote(&key.parent);
            if key.parent == owner.table
                && let Some(index) = &owner.root_index
            {
                source.push_str(&format!(" INDEXED BY {}", quote(index)));
            }
            paths.push(gc_membership(key, &source, parent));
        }
        assert!(
            !paths.is_empty(),
            "owned table {table} must have a cascade path"
        );
        predicates.insert(table, format!("({})", paths.join(" OR ")));
    }
    predicates.remove(owner.table);
    predicates
}

/// The owned tables ordered so every table comes before the tables it
/// references, by any foreign key. The deletion predicate handles self references.
fn delete_order(
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
    owned: &BTreeSet<String>,
) -> Vec<String> {
    let nodes: BTreeSet<&str> = owned.iter().map(String::as_str).collect();
    let mut referencing: BTreeMap<&str, usize> = nodes.iter().map(|node| (*node, 0)).collect();
    let mut edges: Vec<(&str, &str)> = Vec::new();
    for key in keys {
        if key.child != key.parent
            && nodes.contains(key.child.as_str())
            && nodes.contains(key.parent.as_str())
        {
            edges.push((key.child.as_str(), key.parent.as_str()));
            *referencing.get_mut(key.parent.as_str()).expect("owned") += 1;
        }
    }
    let mut ready: VecDeque<&str> = referencing
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(node, _)| *node)
        .collect();
    let mut order = Vec::with_capacity(nodes.len());
    while let Some(node) = ready.pop_front() {
        order.push(node.to_owned());
        for (child, parent) in &edges {
            if *child == node {
                let count = referencing.get_mut(parent).expect("owned");
                *count -= 1;
                if *count == 0 {
                    ready.push_back(parent);
                }
            }
        }
    }
    assert_eq!(
        order.len(),
        nodes.len(),
        "the tables {} owns through foreign keys form a cycle",
        owner.table
    );
    order
}

/// Header roots use the same limited/guarded statements and between-statement
/// budget checks as their payload. A newly attached referrer defers the root.
fn header_delete_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
    let keys = foreign_keys(conn)?;
    HEADERS
        .iter()
        .map(|header| {
            Ok(Step {
                consume_identity: false,
                table: header.table.to_owned(),
                sql: limited_delete(
                    conn,
                    &keys,
                    header.table,
                    "publication_state = 'reclaiming'",
                )?,
                chunk: PAYLOAD_STEP_ROWS,
                owned_remaining: None,
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "cache_gc_reclaim_tests.rs"]
mod tests;
