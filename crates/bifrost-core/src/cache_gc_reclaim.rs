//! Reclaiming closed summary versions and retired revisions (issue #13570).
//!
//! The cache keeps every derived summary and workspace revision it publishes.
//! Re-deriving a workspace closes the old summary versions (`valid_until`) but
//! used to leave them, and the rows they own, in the database. This module
//! reclaims them in bounded, resumable steps, without a reader losing the rows
//! it reads.
//!
//! A run has five stages. The build lock is held through stage 0 and for each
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
//! 3. Delete retired parents with no surviving interval anchor and their old
//!    selection epochs. Then tombstone unbound summary/topology headers in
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

use rusqlite::Connection;
use sha2::{Digest, Sha256};

use super::roots::{ForeignKey, foreign_keys, materialize_header_roots, quote};
use super::{
    AnalyzerCacheBuildLock, Collection, DELETE_UNBOUND_SUMMARIES_SQL,
    DELETE_UNBOUND_TOPOLOGIES_SQL, ForceGcError, ForegroundStoreWork, GcClaim, GcLease,
    analyzer_cache_registry_key, gc_claim_matches,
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

/// Direct payload rows one statement may change before checking trigger work.
/// Shared by header and revision descendants: both have trigger amplification.
/// A full-budget statement overshot to 18,311 changes and held the build lock
/// for 2.33 s in the bifrost-service acceptance run (#13570).
const PAYLOAD_STEP_ROWS: usize = 1_000;

/// Extra retired-referrer changes allowed in one query-time replacement.
pub const QUERY_STALE_REFERRER_ROWS: usize = PAYLOAD_STEP_ROWS;

/// Interval-versioned tables whose closed rows are pruned, in the order they
/// are pruned. Rows a `NO ACTION` foreign key still references are spared
/// (`spares`), so a file version a surviving crate row names stays; the two
/// summary tables go first so their references are gone by then.
pub(super) const PRUNED_INTERVAL_TABLES: [&str; 10] = [
    "resolution_unit_summary_versions",
    "rust_crate_versions",
    "rust_unit_manifest_bindings",
    "rust_workspace_manifest_versions",
    "workspace_file_versions",
    "workspace_source_refusals",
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

const RUST_TOPOLOGY_HEADER: Header = Header {
    table: "rust_crate_topologies",
    key: "topology_id",
    unbound: DELETE_UNBOUND_TOPOLOGIES_SQL,
    digest: "topology_digest",
    sealed: "export_surface_digest",
};

const HEADERS: [Header; 2] = [
    Header {
        table: "resolution_unit_summaries",
        key: "summary_id",
        unbound: DELETE_UNBOUND_SUMMARIES_SQL,
        digest: "summary_digest",
        sealed: "output_digest",
    },
    RUST_TOPOLOGY_HEADER,
];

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
}

impl From<ForceGcError> for ReclaimFailure {
    fn from(cause: ForceGcError) -> Self {
        Self { cause, changed: 0 }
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
        // Drain only the legacy footprint leaves in bounded batches. Live-owner
        // v3 metadata headers remain until replacement or expiry.
        if conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM rust_frontier_footprints)",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            let step = Step {
                table: "rust_frontier_footprints".into(),
                sql: r#"DELETE FROM "rust_frontier_footprints"
                        WHERE ("reader_id", "ordinal", "family") IN (
                            SELECT "reader_id", "ordinal", "family"
                            FROM "rust_frontier_footprints" LIMIT ?1
                        )"#
                .into(),
                chunk: PAYLOAD_STEP_ROWS,
                owned_remaining: None,
            };
            changed += run_batches(
                conn,
                db_path,
                access,
                &[step],
                row_budget,
                &mut batches_left,
            )?;
            if batches_left == 0 {
                return Ok(changed);
            }
        }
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
        let payload = revision_payload_steps(conn)?;
        changed += run_batches(
            conn,
            db_path,
            access,
            &payload,
            row_budget,
            &mut batches_left,
        )?;
        if batches_left == 0 {
            return Ok(changed);
        }
        let prune = interval_prune_steps(conn)?;
        changed += run_batches(conn, db_path, access, &prune, row_budget, &mut batches_left)?;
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
        "SELECT EXISTS(SELECT 1 FROM resolution_unit_summaries WHERE publication_state = 'reclaiming')
             OR EXISTS(SELECT 1 FROM rust_crate_topologies WHERE publication_state = 'reclaiming')",
        [],
        |row| row.get(0),
    )?;
        if !reclaiming {
            return Ok(changed);
        }
        let children = header_child_steps(conn)?;
        changed += run_batches(
            conn,
            db_path,
            access,
            &children,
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
}

impl ReclaimAccess {
    pub(super) fn claimed(claim: &GcClaim) -> Self {
        Self {
            collection: claim.collection,
            lease: Some(claim.lease()),
        }
    }

    fn acquire(self, db_path: &Path) -> Result<AnalyzerCacheBuildLock, ForceGcError> {
        self.collection
            .acquire_build_lock(db_path)?
            .ok_or(ForceGcError::Busy)
    }

    fn write<'a>(
        self,
        conn: &'a mut Connection,
        db_path: &Path,
    ) -> Result<rusqlite::Transaction<'a>, ForceGcError> {
        let tx = if self.collection == Collection::Opportunistic {
            let work = ForegroundStoreWork::for_store(analyzer_cache_registry_key(db_path)?);
            let tx = super::try_background_write(conn)?.ok_or(ForceGcError::Busy)?;
            if work.active() {
                return Err(ForceGcError::Busy);
            }
            tx
        } else {
            conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?
        };
        if let Some(lease) = self.lease
            && !gc_claim_matches(&tx, db_path, lease)?
        {
            return Err(ForceGcError::Busy);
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
    let before = crate::cache_leases::live_leases(db_path)?;
    let tx = access.write(conn, db_path)?;
    fill_leased(&tx, &before)?;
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
    let mut total = 0;
    let mut index = 0;
    let result = (|| {
        while index < steps.len() && *batches_left > 0 {
            let _lock = access.acquire(db_path)?;
            let tx = access.write(conn, db_path)?;
            let mut spent = 0usize;
            while index < steps.len() && spent < row_budget {
                let step = &steps[index];
                let limit = step.chunk.min(row_budget - spent);
                let counted = tx.total_changes();
                let direct = tx.execute(&step.sql, [limit as i64])?;
                spent += (tx.total_changes() - counted) as usize;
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
    ("rust_crate_versions", "manifest_file_version_id"),
    ("csharp_project_references", "target_compilation_id"),
    ("jvm_context_gaps", "input_file_version_id"),
    ("jvm_projects", "pom_file_version_id"),
    ("jvm_source_root_files", "source_file_version_id"),
    ("rust_crate_binding_owners", "parent_owner_id"),
    (
        "rust_resolution_unit_summary_versions",
        "manifest_file_version_id",
    ),
    ("rust_resolution_unit_summary_versions", "summary_id"),
    ("workspace_file_versions", "workspace_id"),
    ("workspace_source_refusals", "workspace_id"),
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
    limited_statement(conn, &format!("DELETE FROM {parent}"), table, &guarded)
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
    Ok(referenced_by_no_action(&keys, "blobs", "blobs"))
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
fn revision_payload_steps(conn: &Connection) -> rusqlite::Result<Vec<Step>> {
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
    // PAYLOAD_STEP_ROWS is the header trigger-amplification bound too; a
    // revision cannot bypass it by owning one arbitrarily large JVM context.
    payload_child_steps(conn, &keys, &owner)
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
    Ok(vec![
        Step {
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
            table: "workspace_selection_epochs".to_owned(),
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

/// Retire unbound topology identities during Rust epoch rotation. Epoch text
/// may recur while their payload is waiting for the collector. The caller
/// already withdrew Rust version rows in this transaction.
pub fn tombstone_unbound_rust_topologies(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    materialize_header_roots(tx)?;
    tombstone_unbound_header(tx, RUST_TOPOLOGY_HEADER)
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

/// Drain only the retired payload that prevents replacement of this stale blob.
/// The publisher owns the write transaction and its build exclusion.
pub fn drain_retired_blob_referrers(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
    mut remaining: usize,
) -> Result<(), crate::analyzer::store_error::StoreError> {
    use crate::analyzer::store_error::StoreError;

    let keys = foreign_keys(tx)?;
    let owner = RUST_TOPOLOGY_HEADER.payload_owner();
    let topology_children = cascade_owned_tables(&keys, owner.table);
    let mut roots = BTreeMap::<&str, Vec<String>>::new();
    for key in &keys {
        let primary =
            key.parent == "blobs" && matches!(key.action.as_str(), "NO ACTION" | "RESTRICT");
        let topology_interior =
            key.parent == "resolution_fragment_interiors" && topology_children.contains(&key.child);
        let membership = if primary {
            gc_membership(key, "blobs", &format!("id = {blob_id}"))
        } else if topology_interior {
            // Rust topology rows also reference the blob's interior. Check
            // them before deleting the blob, which would cascade into them.
            gc_membership(
                key,
                "resolution_fragment_interiors",
                &format!("blob_id = {blob_id}"),
            )
        } else {
            continue;
        };
        if tx.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE {membership})",
                quote(&key.child)
            ),
            [],
            |row| row.get::<_, bool>(0),
        )? {
            roots.entry(&key.child).or_default().push(membership);
        }
    }
    if roots.is_empty() {
        return Ok(());
    }
    let blocked = |table: &str| {
        StoreError::corrupt(format!(
            "cannot replace stale Rust blob {blob_id}: a live or unsupported FK referrer remains in {table}"
        ))
    };
    // Start with the exact FK probe, then seek the owning topology using its
    // primary key. Do not materialize the payload of all reclaiming topologies.
    let belongs_to_retired_topology = |table: &str| {
        let (source, key) = if table == "rust_crate_binding_alternatives" {
            (
                "rust_crate_binding_owners AS binding
                 JOIN rust_crate_topologies AS topology USING (topology_id)",
                "binding.owner_id = rust_crate_binding_alternatives.owner_id".to_owned(),
            )
        } else {
            (
                "rust_crate_topologies AS topology",
                format!("topology.topology_id = {}.topology_id", quote(table)),
            )
        };
        format!(
            "EXISTS (SELECT 1 FROM {source} WHERE {key}
                       AND topology.publication_state = 'reclaiming')"
        )
    };
    let mut targets = BTreeMap::<String, String>::new();
    for (table, predicates) in roots {
        let membership = format!("({})", predicates.join(" OR "));
        if !topology_children.contains(table) {
            return Err(blocked(table));
        }
        let retired_rows = belongs_to_retired_topology(table);
        if tx.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE {membership} AND NOT ({retired_rows}))",
                quote(table)
            ),
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(blocked(table));
        }
        let root = PayloadOwner {
            table,
            root_index: None,
            predicate: membership,
        };
        // Include FK-dependent children of matching rows, never the full
        // topology payload. The cross-root order drains children first.
        for (table, predicate) in owned_tables(&keys, &root)
            .into_iter()
            .chain([(table.to_owned(), root.predicate)])
        {
            targets
                .entry(table)
                .and_modify(|all| *all = format!("({all}) OR ({predicate})"))
                .or_insert(predicate);
        }
    }

    let budget_exhausted = || {
        StoreError::resource_bound(format!(
            "stale Rust blob {blob_id} exceeds the retired-referrer budget; collect the analyzer cache"
        ))
    };
    let spend = |table: &str, sql: &str, chunk: usize, remaining: &mut usize| {
        while *remaining > 0 {
            let limit = chunk.min(*remaining);
            let changed = tx.execute(sql, [limit]).map_err(|error| {
                if error.sqlite_error().is_some_and(|sqlite| {
                    sqlite.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
                }) {
                    blocked(table).context(error)
                } else {
                    StoreError::from(error)
                }
            })?;
            *remaining -= changed;
            if changed < limit {
                break;
            }
        }
        Ok::<_, StoreError>(())
    };
    if let Some(matching) = targets.get("rust_crate_binding_owners") {
        // A retained local scope can reference a parent scope in the target
        // set. Detach only that pointer and only within a retired topology.
        let references = format!(
            "+parent_owner_id IN (SELECT +owner_id FROM rust_crate_binding_owners WHERE {matching})
             AND parent_owner_id IS NOT NULL AND +parent_owner_id IS NOT NULL"
        );
        let retired = belongs_to_retired_topology("rust_crate_binding_owners");
        if tx.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM rust_crate_binding_owners WHERE {references} AND NOT ({retired}))"),
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(blocked("rust_crate_binding_owners"));
        }
        let clear_parent = limited_statement(
            tx,
            "UPDATE rust_crate_binding_owners SET parent_owner_id = NULL",
            "rust_crate_binding_owners",
            &format!("{references} AND ({retired})"),
        )?;
        spend(
            "rust_crate_binding_owners",
            &clear_parent,
            PAYLOAD_STEP_ROWS,
            &mut remaining,
        )?;
        if remaining == 0
            && tx.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM rust_crate_binding_owners WHERE {references})"
                ),
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(budget_exhausted());
        }
    }

    let guarded_targets = targets
        .iter()
        .map(|(table, predicate)| {
            let blockers = referenced_by_no_action(&keys, table, &quote(table));
            (table.clone(), format!("({predicate}){blockers}"))
        })
        .collect();
    for step in bounded_payload_deletes(tx, &keys, &owner, &guarded_targets)? {
        let predicate = &targets[&step.table];
        // A blocker means a row belongs to some other lifetime. The bounded
        // walk never edits that row. Refuse and let the publisher roll back.
        spend(&step.table, &step.sql, step.chunk, &mut remaining)?;
        if tx.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE {predicate})",
                quote(&step.table)
            ),
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(if remaining == 0 {
                budget_exhausted()
            } else {
                blocked(&step.table)
            });
        }
    }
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
    let mut steps = Vec::new();
    let owned = owned_tables(keys, owner);
    let mut parents = owned.clone();
    parents.insert(owner.table.to_owned(), owner.predicate.to_owned());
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
    steps.extend(bounded_payload_deletes(conn, keys, owner, &owned)?);
    Ok(steps)
}

/// Leaves first, with the same statement limits and cascade guards for
/// foreground and collector walks.
fn bounded_payload_deletes(
    conn: &Connection,
    keys: &[ForeignKey],
    owner: &PayloadOwner<'_>,
    owned: &BTreeMap<String, String>,
) -> rusqlite::Result<Vec<Step>> {
    let names = owned.keys().cloned().collect();
    delete_order(keys, owner, &names)
        .into_iter()
        .map(|table| {
            let mut predicate = format!("({})", owned[&table]);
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
                sql: limited_delete(conn, keys, &table, &predicate)?,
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
