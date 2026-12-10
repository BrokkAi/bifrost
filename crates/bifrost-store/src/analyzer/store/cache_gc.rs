use super::resolution_selection::publication_data_version_on;
use super::writer::MaintenanceDecline;
use super::{
    AnalyzerStore, BlobKey, Result as StoreResult, StoreError, delete_stale_generation_blob,
    reclaim_stale_generation_projections,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::cache_blob_cost::{BACKGROUND_BLOB_ROW_LIMIT, background_blob_rows};
use brokk_bifrost_core::cache_gc::{
    AnalyzerCacheBuildLock, BuildLockHolderRecord, ForceGcError, ForegroundStoreWork, GcAttempt,
    GcBlobDeferrals, GcCompletion, GcLease, GcOutcome, analyzer_cache_registry_key,
    build_lock_holder_record, check_gc_claim, force_gc_with_store_sweep, gc_claim_matches,
    maybe_gc_with_store_sweep, planner_statistics_enabled, refresh_planner_statistics_if_stale,
    try_background_write_checked,
};
use git2::Repository;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::path::Path;

/// Which background GC step asked for a write reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum BackgroundGcStep {
    /// Deleting one admitted stale-generation blob.
    DeleteStaleBlob,
    /// Retiring superseded JVM external provider publications.
    ReclaimJvmExternalPublications,
    /// Retiring superseded stale-generation projections.
    ReclaimStaleProjections,
    /// Refreshing the query planner's statistics after a pass.
    RefreshPlannerStatistics,
}

/// Why one background GC write reservation was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum BackgroundGcDecline {
    /// Foreground store work was registered before the job was submitted.
    ForegroundBeforeSubmit,
    /// Foreground store work was registered when the actor reached the job,
    /// before it took the build lock.
    ForegroundInActorBeforeLock,
    /// Foreground store work was registered inside the write reservation.
    ForegroundInActorAfterTransaction,
    /// The analyzer cache build lock was held, with the record its holder
    /// marks current, if any.
    BuildLockBusy {
        holder: Option<BuildLockHolderRecord>,
    },
    /// SQLite refused the immediate transaction with a busy or locked code.
    SqliteBusy {
        code: rusqlite::ErrorCode,
        extended_code: Option<i32>,
    },
    /// Another collection replaced this pass's claim.
    ClaimMismatch { expected: i64, actual: i64 },
}

/// Why the store's background stale-generation sweep yielded its claim.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum BackgroundGcYield {
    /// One of the sweep's write reservations was refused.
    WriteDeclined {
        step: BackgroundGcStep,
        decline: BackgroundGcDecline,
    },
    /// The database changed between a stale blob's estimate and its delete.
    DataVersionChanged {
        estimated: i64,
        observed: Option<i64>,
    },
    /// The database changed after a deferred blob's estimate, so its cost may
    /// no longer hold.
    DeferredAdmissionChanged {
        deferred: i64,
        observed: Option<i64>,
    },
}

#[cfg(test)]
thread_local! {
    static AFTER_STALE_BLOB_ESTIMATE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static AFTER_STALE_BLOB_DELETE: std::cell::RefCell<Option<Box<dyn FnOnce() + Send>>> =
        const { std::cell::RefCell::new(None) };
}

pub use brokk_bifrost_core::cache_gc::force_gc as force_gc_for_path;

pub fn maybe_gc_for_analyzer(
    store: &AnalyzerStore,
    repo: &Repository,
    workspace_root: &Path,
) -> Result<GcOutcome, String> {
    maybe_gc_for_analyzer_with_cleanup_cancel(store, repo, workspace_root, None)
        .map_err(|error| error.to_string())
}

pub(super) fn maybe_gc_for_analyzer_with_cleanup_cancel(
    store: &AnalyzerStore,
    repo: &Repository,
    workspace_root: &std::path::Path,
    cleanup_cancel: Option<&CancellationToken>,
) -> Result<GcOutcome, ForceGcError> {
    let Some(db_path) = store.db_path() else {
        return Ok(GcOutcome::skipped(0));
    };
    store.clear_background_gc_decline();
    let work = ForegroundStoreWork::for_store(analyzer_cache_registry_key(db_path)?);
    let previous_statistics = work.planner_statistics_epoch();
    let mut stale_deferrals = GcBlobDeferrals::default();
    let outcome = maybe_gc_with_store_sweep(
        db_path,
        repo,
        workspace_root,
        cleanup_cancel,
        |attempt, lease| {
            let sweep =
                store.reclaim_background_stale_generations(db_path, lease, &mut stale_deferrals);
            stale_deferrals.report("stale");
            let (reclaimed, completion) = sweep?;
            // A retry repeats a refresh that an earlier pass yielded before, or
            // that an interrupted process never reached, after its deletions.
            if completion == GcCompletion::Complete
                && (reclaimed > 0 || attempt == GcAttempt::Retry)
                && planner_statistics_enabled()
            {
                let evidence = match store.background_gc_write(db_path, lease, |tx| {
                    refresh_planner_statistics_if_stale(tx).map_err(StoreError::new)
                })? {
                    Ok(evidence) => evidence,
                    Err(decline) => {
                        // The expired claim carries this work through a retry,
                        // including when all stale blobs were already deleted.
                        store.record_background_gc_decline(BackgroundGcYield::WriteDeclined {
                            step: BackgroundGcStep::RefreshPlannerStatistics,
                            decline,
                        });
                        return Ok(GcCompletion::Yielded);
                    }
                };
                if evidence.is_some() {
                    // Other handles sharing this writer compare its statistics
                    // epoch, which the actor advances on its next reload.
                    work.planner_statistics_refreshed();
                    store.recycle_readers_for_new_statistics();
                }
            }
            Ok(completion)
        },
    );
    if (work.planner_statistics_epoch() != previous_statistics
        || outcome
            .as_ref()
            .is_ok_and(|outcome| outcome.analyzer_dropped > 0))
        && planner_statistics_enabled()
    {
        store.recycle_readers_for_new_statistics();
    }
    outcome.map(|mut outcome| {
        outcome.deferred.add(stale_deferrals.costs);
        if outcome.ran {
            store.record_background_gc(outcome);
        }
        outcome
    })
}

pub fn force_gc_for_analyzer(
    store: &AnalyzerStore,
    repo: &Repository,
    workspace_root: &std::path::Path,
) -> Result<GcOutcome, ForceGcError> {
    let Some(db_path) = store.db_path() else {
        return Ok(GcOutcome::skipped(0));
    };
    let work = ForegroundStoreWork::for_store(analyzer_cache_registry_key(db_path)?);
    let previous_statistics = work.planner_statistics_epoch();
    let mut refreshed_stale = false;
    let outcome = force_gc_with_store_sweep(db_path, repo, workspace_root, |_, lease| {
        // Keep the claim through both sweeps. Stale reclamation also needs to
        // exclude builds while it removes versions.
        let _build_lock =
            AnalyzerCacheBuildLock::acquire(db_path, "reclaiming stale analyzer generations")?;
        let Some(refreshed) = store.reclaim_forced_stale_generations(db_path, lease)? else {
            return Ok(GcCompletion::Yielded);
        };
        if refreshed {
            work.planner_statistics_refreshed();
            store.recycle_readers_for_new_statistics();
        }
        refreshed_stale = refreshed;
        Ok(GcCompletion::Complete)
    });
    if work.planner_statistics_epoch() != previous_statistics {
        if !refreshed_stale {
            store.recycle_readers_for_new_statistics();
        }
    } else if !refreshed_stale
        && outcome
            .as_ref()
            .is_ok_and(|outcome| outcome.analyzer_dropped > 0)
        && planner_statistics_enabled()
    {
        store
            .reload_planner_statistics()
            .map_err(|error| error.to_string())?;
    }
    outcome
}

impl AnalyzerStore {
    fn reclaim_forced_stale_generations(
        &self,
        db_path: &std::path::Path,
        lease: GcLease,
    ) -> Result<Option<bool>, ForceGcError> {
        let db_path = db_path.to_path_buf();
        self.conn.execute(move |conn| {
            let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(tx) => tx,
                Err(error)
                    if matches!(
                        error.sqlite_error_code(),
                        Some(
                            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                        )
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            };
            if !gc_claim_matches(&tx, &db_path, lease)? {
                return Ok(None);
            }
            let providers = reclaim_jvm_external_publications_conn(&tx)?;
            let reclaimed = super::reclaim_stale_generations_tx(&tx, i64::MAX as usize)?;
            let refreshed = (providers > 0 || reclaimed > 0)
                && planner_statistics_enabled()
                && refresh_planner_statistics_if_stale(&tx)
                    .map_err(StoreError::new)?
                    .is_some();
            tx.commit()?;
            Ok(Some(refreshed))
        })
    }

    fn record_background_gc(&self, outcome: GcOutcome) {
        let mut report = self
            .last_background_gc
            .lock()
            .expect("cache GC report mutex poisoned");
        if report
            .as_ref()
            .is_none_or(|previous| outcome.claimed_after(previous))
        {
            *report = Some(outcome);
        }
    }

    /// Last background GC pass that ran on this open store.
    pub fn last_background_gc(&self) -> Option<GcOutcome> {
        *self
            .last_background_gc
            .lock()
            .expect("cache GC report mutex poisoned")
    }

    fn record_background_gc_decline(&self, decline: BackgroundGcYield) {
        *self
            .last_background_gc_decline
            .lock()
            .expect("cache GC decline mutex poisoned") = Some(decline);
    }

    fn clear_background_gc_decline(&self) {
        *self
            .last_background_gc_decline
            .lock()
            .expect("cache GC decline mutex poisoned") = None;
    }

    /// Why the last background stale-generation sweep on this open store
    /// yielded its claim, for a diagnostic caller or a test to print. Cleared
    /// when a sweep starts.
    #[doc(hidden)]
    pub fn last_background_gc_decline(&self) -> Option<BackgroundGcYield> {
        self.last_background_gc_decline
            .lock()
            .expect("cache GC decline mutex poisoned")
            .clone()
    }

    fn reclaim_background_stale_generations(
        &self,
        db_path: &std::path::Path,
        lease: GcLease,
        deferrals: &mut GcBlobDeferrals,
    ) -> Result<(usize, GcCompletion), ForceGcError> {
        self.clear_background_gc_decline();
        // Snapshot and cost against a dedicated WAL reader. Keep this same
        // connection for the post-reservation version check.
        let mut reader =
            crate::cache_db::open_readonly_connection(db_path).map_err(StoreError::new)?;
        let candidates = {
            let mut statement = reader.prepare(
                "SELECT blob.blob_oid, blob.lang, blob.parse_variant, blob.generation
                 FROM blobs AS blob
                 LEFT JOIN analysis_epochs AS epoch ON epoch.lang = blob.lang
                 WHERE blob.generation <> COALESCE(epoch.generation, 0)
                 ORDER BY blob.id",
            )?;
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        // The reader is retained across writer reservations, so its schema and
        // guarded estimate can be prepared once for the candidate loop.
        let guards = brokk_bifrost_core::cache_gc::stale_blob_reference_guards(&reader)?;
        let estimate_sql = format!(
            "SELECT blobs.id,
                    EXISTS (SELECT 1 FROM csharp_using_publications WHERE blob_id = blobs.id)
             FROM blobs
             LEFT JOIN analysis_epochs AS epoch ON epoch.lang = blobs.lang
             WHERE blobs.blob_oid = ?1 AND blobs.lang = ?2 AND blobs.parse_variant = ?3
               AND blobs.generation = ?4
               AND blobs.generation <> COALESCE(epoch.generation, 0){guards}",
        );
        let mut reclaimed = 0usize;
        let mut first_deferred_version = None;
        for (oid, lang, variant, generation) in candidates {
            let oid = git2::Oid::from_str(&oid)
                .map_err(|error| StoreError::corrupt(error.to_string()))?;
            let key = BlobKey { oid, lang, variant };
            let version = publication_data_version_on(&reader)?
                .expect("stale GC cost uses an autocommit read-only connection");
            let Some((blob_id, rows)) =
                estimate_stale_blob(&reader, &estimate_sql, &key, generation)?
            else {
                continue;
            };
            #[cfg(test)]
            AFTER_STALE_BLOB_ESTIMATE.with(|hook| {
                let hook = hook.borrow_mut().take();
                if let Some(after_estimate) = hook {
                    after_estimate();
                }
            });
            if !deferrals.admit(&reader, blob_id, rows)? {
                first_deferred_version.get_or_insert(version);
                continue;
            }
            // An unknown cascade still removes at least the blob row.
            let rows = rows.unwrap_or(1);
            #[cfg(test)]
            let after_delete = AFTER_STALE_BLOB_DELETE.with(|hook| hook.borrow_mut().take());
            let (unchanged, observed_version, returned_reader) =
                match self.background_gc_write(db_path, lease, move |tx| {
                    // This read connection observes commits from the actor
                    // as well as every other writer connection.
                    let observed = publication_data_version_on(&reader)?;
                    let unchanged = observed == Some(version);
                    if unchanged {
                        delete_stale_generation_blob(tx, &key)?;
                    }
                    #[cfg(test)]
                    if unchanged && let Some(after_delete) = after_delete {
                        after_delete();
                    }
                    Ok((unchanged, observed, reader))
                })? {
                    Ok(values) => values,
                    Err(decline) => {
                        self.record_background_gc_decline(BackgroundGcYield::WriteDeclined {
                            step: BackgroundGcStep::DeleteStaleBlob,
                            decline,
                        });
                        return Ok((reclaimed, GcCompletion::Yielded));
                    }
                };
            if !unchanged {
                self.record_background_gc_decline(BackgroundGcYield::DataVersionChanged {
                    estimated: version,
                    observed: observed_version,
                });
                return Ok((reclaimed, GcCompletion::Yielded));
            }
            reader = returned_reader;
            reclaimed = reclaimed.saturating_add(rows);
        }

        // Retire projection and provider rows once at the existing cadence.
        // In particular, an oversized blob does not keep its obsolete versions.
        let rows = match self.background_gc_write(db_path, lease, |tx| {
            reclaim_jvm_external_publications_conn(tx)
        })? {
            Ok(rows) => rows,
            Err(decline) => {
                self.record_background_gc_decline(BackgroundGcYield::WriteDeclined {
                    step: BackgroundGcStep::ReclaimJvmExternalPublications,
                    decline,
                });
                return Ok((reclaimed, GcCompletion::Yielded));
            }
        };
        reclaimed = reclaimed.saturating_add(rows);
        let projections = match self.background_gc_write(db_path, lease, |tx| {
            reclaim_stale_generation_projections(tx, i64::MAX as usize)
        })? {
            Ok(projections) => projections,
            Err(decline) => {
                self.record_background_gc_decline(BackgroundGcYield::WriteDeclined {
                    step: BackgroundGcStep::ReclaimStaleProjections,
                    decline,
                });
                return Ok((reclaimed, GcCompletion::Yielded));
            }
        };
        reclaimed = reclaimed.saturating_add(projections);
        // This reader sees both our actor's commits and other writers.
        // Either can remove work charged by an earlier deferred estimate.
        let completion = match first_deferred_version {
            Some(version) => {
                let observed = publication_data_version_on(&reader)?;
                if observed == Some(version) {
                    GcCompletion::Complete
                } else {
                    self.record_background_gc_decline(
                        BackgroundGcYield::DeferredAdmissionChanged {
                            deferred: version,
                            observed,
                        },
                    );
                    GcCompletion::Yielded
                }
            }
            None => GcCompletion::Complete,
        };
        Ok((reclaimed, completion))
    }

    fn background_gc_write<T, F>(
        &self,
        db_path: &std::path::Path,
        lease: GcLease,
        job: F,
    ) -> Result<std::result::Result<T, BackgroundGcDecline>, ForceGcError>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> StoreResult<T> + Send + 'static,
    {
        let db_path = db_path.to_path_buf();
        let outcome =
            self.conn
                .execute_maintenance(move |conn, foreground| -> Result<_, ForceGcError> {
                    // Taking the build lock on the GC caller before submitting an
                    // actor job would allow an inversion with foreground work.
                    let Some(_lock) = AnalyzerCacheBuildLock::try_acquire(
                        &db_path,
                        "reclaiming stale analyzer generations",
                    )
                    .map_err(StoreError::new)?
                    else {
                        // Read the holder record while the refusal is fresh: a
                        // forked child that duplicated this descriptor closes it
                        // at exec, which can be before the caller records it.
                        return Ok(Err(BackgroundGcDecline::BuildLockBusy {
                            holder: build_lock_holder_record(&db_path),
                        }));
                    };
                    let tx = match try_background_write_checked(conn)? {
                        Ok(tx) => tx,
                        Err(busy) => {
                            return Ok(Err(BackgroundGcDecline::SqliteBusy {
                                code: busy.code,
                                extended_code: busy.extended_code,
                            }));
                        }
                    };
                    if foreground.active() {
                        return Ok(Err(BackgroundGcDecline::ForegroundInActorAfterTransaction));
                    }
                    let claim = check_gc_claim(&tx, &db_path, lease)?;
                    if !claim.matches() {
                        return Ok(Err(BackgroundGcDecline::ClaimMismatch {
                            expected: claim.expected,
                            actual: claim.actual,
                        }));
                    }
                    let result = job(&tx)?;
                    tx.commit()?;
                    Ok(Ok(result))
                });
        match outcome {
            Ok(outcome) => outcome,
            Err(MaintenanceDecline::ForegroundBeforeSubmit) => {
                Ok(Err(BackgroundGcDecline::ForegroundBeforeSubmit))
            }
            Err(MaintenanceDecline::ForegroundInActor) => {
                Ok(Err(BackgroundGcDecline::ForegroundInActorBeforeLock))
            }
        }
    }

    /// Bound projection identities independently of which binary runs collection.
    pub fn reclaim_jvm_external_publications(&self) -> super::Result<usize> {
        self.conn
            .execute(|conn| reclaim_jvm_external_publications_conn(conn))
    }
}

fn estimate_stale_blob(
    reader: &Connection,
    sql: &str,
    key: &BlobKey,
    generation: i64,
) -> StoreResult<Option<(i64, Option<usize>)>> {
    let candidate = reader
        .prepare_cached(sql)?
        .query_row(
            (key.oid.to_string(), &key.lang, key.variant, generation),
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()?;
    let Some((id, csharp_coverage)) = candidate else {
        return Ok(None);
    };
    let rows = background_blob_rows(reader, id, key, generation)?;
    // Removing a C# mark can recompute coverage outside this blob. That fanout
    // is outside the typed cascade estimate, so the blob's own rows are only a
    // lower bound. One past the limit still defers it as oversized; otherwise
    // its cost is unknown and admission collects it in its own transaction.
    let rows = if csharp_coverage {
        rows.filter(|rows| *rows > BACKGROUND_BLOB_ROW_LIMIT)
    } else {
        rows
    };
    Ok(Some((id, rows)))
}

fn reclaim_jvm_external_publications_conn(conn: &Connection) -> StoreResult<usize> {
    // Deleting a provider publication cascades to its inventory rows.
    let _cascade = super::sealed_families::CascadeDelete::new(conn);
    // Keep the current identity and one previous identity during an upgrade
    // handoff. With three or more binaries sharing a cache, a reader may
    // republish an evicted identity: this costs time but is never unsound.
    Ok(conn.execute(
        "DELETE FROM jvm_external_provider_publications WHERE publication_sequence IN (
                    SELECT publication_sequence FROM (
                        SELECT publication_sequence, row_number() OVER (
                            PARTITION BY semantic_sha256 ORDER BY publication_sequence DESC
                        ) AS publication_rank FROM jvm_external_provider_publications
                    ) WHERE publication_rank > 2
                )",
        [],
    )?)
}

#[cfg(test)]
/// Both diagnostic records, for a failing collection assertion to print: what
/// the store's stale-generation sweep recorded, and what the core driver
/// recorded on this thread.
fn gc_diagnostics(store: &AnalyzerStore) -> String {
    format!(
        "store-side decline: {:?}; core-side stop: {:?}",
        store.last_background_gc_decline(),
        brokk_bifrost_core::cache_gc::last_core_gc_stop(),
    )
}

#[cfg(test)]
mod tests {
    fn lease_at(db: &std::path::Path, until: i64) -> GcLease {
        let reader = crate::cache_db::open_readonly_connection(db).unwrap();
        GcLease::for_test(&reader, until)
    }

    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::mpsc::sync_channel;
    use std::time::{Duration, Instant};

    #[test]
    #[hardwon("#14669: stale-generation GC made queued writers wait for every blob cascade")]
    fn stale_generation_collection_yields_after_one_atomic_blob() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES
                   (1, printf('%040x', 1), 'rust'),
                   (2, printf('%040x', 2), 'rust');
                 INSERT INTO rust_identifier_occurrences VALUES
                   (1, 'rust', 'one', 1), (2, 'rust', 'two', 1);",
            )
            .unwrap();
        });
        let work = ForegroundStoreWork::for_store(analyzer_cache_registry_key(&db).unwrap());
        let reader = Connection::open(&db).unwrap();
        let count = |conn: &Connection| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM blobs),
                        (SELECT count(*) FROM rust_identifier_occurrences)",
                [],
                |row| Ok((row.get::<_, usize>(0)?, row.get::<_, usize>(1)?)),
            )
            .unwrap()
        };
        let (deleted, in_transaction) = sync_channel(1);
        let (release_delete, continue_delete) = sync_channel(1);
        let (foreground_ran, foreground_result) = sync_channel(1);
        let (release_foreground, continue_foreground) = sync_channel(1);
        let timeout = Duration::from_secs(30);

        std::thread::scope(|scope| {
            let collector = scope.spawn(|| {
                AFTER_STALE_BLOB_DELETE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        deleted.send(()).unwrap();
                        continue_delete.recv_timeout(timeout).unwrap();
                    }));
                });
                store
                    .reclaim_background_stale_generations(
                        &db,
                        lease_at(&db, 0),
                        &mut GcBlobDeferrals::default(),
                    )
                    .unwrap()
            });
            in_transaction.recv_timeout(timeout).unwrap();
            assert_eq!(count(&reader), (2, 2));

            let foreground = scope.spawn(|| {
                store.conn.execute(move |conn| {
                    foreground_ran.send(count(conn)).unwrap();
                    continue_foreground.recv_timeout(timeout).unwrap();
                });
            });
            let deadline = Instant::now() + timeout;
            while !work.active() {
                assert!(
                    Instant::now() < deadline,
                    "foreground did not enter the writer queue"
                );
                std::thread::yield_now();
            }
            release_delete.send(()).unwrap();
            assert_eq!(foreground_result.recv_timeout(timeout).unwrap(), (1, 1));
            assert_eq!(
                collector.join().unwrap(),
                (2, GcCompletion::Yielded),
                "{}",
                gc_diagnostics(&store)
            );
            release_foreground.send(()).unwrap();
            foreground.join().unwrap();
        });
        assert_eq!(
            store.last_background_gc_decline(),
            Some(BackgroundGcYield::WriteDeclined {
                step: BackgroundGcStep::DeleteStaleBlob,
                decline: BackgroundGcDecline::ForegroundBeforeSubmit,
            })
        );
        assert_eq!(
            store
                .reclaim_background_stale_generations(
                    &db,
                    lease_at(&db, 0),
                    &mut GcBlobDeferrals::default()
                )
                .unwrap(),
            (2, GcCompletion::Complete),
            "{}",
            gc_diagnostics(&store)
        );
        assert_eq!(count(&reader), (0, 0));
    }

    #[test]
    #[hardwon("#14669: a concurrent prune invalidated the only deferred stale estimate")]
    fn stale_generation_collection_retries_deferred_estimates_after_a_writer_commit() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
                 ) INSERT INTO rust_identifier_occurrences
                   SELECT 1, 'rust', printf('old-%d', id), 1 FROM ids;",
            )
            .unwrap();
        });
        let other_writer = crate::cache_db::open_unified_connection(&db).unwrap();
        AFTER_STALE_BLOB_ESTIMATE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                other_writer
                    .execute(
                        "DELETE FROM rust_identifier_occurrences WHERE blob_id = 1",
                        [],
                    )
                    .unwrap();
            }));
        });
        let mut deferrals = GcBlobDeferrals::default();
        assert_eq!(
            store
                .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
                .unwrap(),
            (0, GcCompletion::Yielded),
            "{}",
            gc_diagnostics(&store)
        );
        assert_eq!(deferrals.oversized, 1);
        assert_eq!(
            store
                .reclaim_background_stale_generations(
                    &db,
                    lease_at(&db, 0),
                    &mut GcBlobDeferrals::default()
                )
                .unwrap(),
            (1, GcCompletion::Complete),
            "{}",
            gc_diagnostics(&store)
        );
    }

    #[test]
    #[hardwon("#14669: admitting a stale blob from a read estimate must reject intervening writes")]
    fn stale_generation_collection_discards_an_estimate_after_a_writer_commit() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = std::sync::Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');",
            )
            .unwrap();
        });
        let writer = std::sync::Arc::clone(&store);
        AFTER_STALE_BLOB_ESTIMATE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                writer.conn.execute_fixture(|conn| {
                    conn.execute(
                        "INSERT INTO rust_identifier_occurrences VALUES (1, 'rust', 'changed', 1)",
                        [],
                    )
                    .unwrap();
                });
            }));
        });

        let mut deferrals = GcBlobDeferrals::default();
        assert_eq!(
            store
                .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
                .unwrap(),
            (0, GcCompletion::Yielded),
            "{}",
            gc_diagnostics(&store)
        );
        assert!(matches!(
            store.last_background_gc_decline(),
            Some(BackgroundGcYield::DataVersionChanged { .. })
        ));
        let reader = store.checkout_read_conn().unwrap();
        assert_eq!(
            reader
                .query_row(
                    "SELECT count(*) FROM rust_identifier_occurrences",
                    [],
                    |row| row.get::<_, usize>(0)
                )
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
                .unwrap(),
            (2, GcCompletion::Complete),
            "{}",
            gc_diagnostics(&store)
        );
        assert_eq!(store.last_background_gc_decline(), None);
    }

    #[test]
    #[hardwon("#14669: a busy forced stale reservation lost its retryable classification")]
    fn forced_stale_write_yields_when_another_writer_owns_sqlite() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.busy_timeout(Duration::ZERO).unwrap();
        });
        let mut other = crate::cache_db::open_unified_connection(&db).unwrap();
        let reservation = other
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(
            store
                .reclaim_forced_stale_generations(&db, lease_at(&db, 0))
                .unwrap(),
            None
        );
        reservation.rollback().unwrap();
        assert_eq!(
            store
                .reclaim_forced_stale_generations(&db, lease_at(&db, 0))
                .unwrap(),
            Some(false)
        );
    }

    #[test]
    #[hardwon("#14669: a stale collector continued after another collector took its lease")]
    fn stale_generation_collection_stops_under_a_replaced_lease() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let previous_lease = lease_at(&db, 100);
        let replacement_lease = 200;
        store.conn.execute_fixture(move |conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');",
            )
            .unwrap();
            conn.execute(
                "UPDATE cache_state SET gc_claim_until = ?1 WHERE id = 1",
                [replacement_lease],
            )
            .unwrap();
        });
        let mut deferrals = GcBlobDeferrals::default();
        // The read connection is opened after the other collector's claim,
        // so its data_version alone cannot identify the takeover.
        assert_eq!(
            store
                .reclaim_background_stale_generations(&db, previous_lease, &mut deferrals)
                .unwrap(),
            (0, GcCompletion::Yielded),
            "{}",
            gc_diagnostics(&store)
        );
        assert_eq!(
            store.last_background_gc_decline(),
            Some(BackgroundGcYield::WriteDeclined {
                step: BackgroundGcStep::DeleteStaleBlob,
                decline: BackgroundGcDecline::ClaimMismatch {
                    expected: 100,
                    actual: replacement_lease,
                },
            })
        );
        assert_eq!(
            store
                .reclaim_forced_stale_generations(&db, previous_lease)
                .unwrap(),
            None
        );
        store.conn.execute(move |conn| {
            assert!(
                gc_claim_matches(conn, &db, GcLease::for_test(conn, replacement_lease)).unwrap()
            );
            assert!(
                conn.query_row("SELECT EXISTS(SELECT 1 FROM blobs)", [], |row| {
                    row.get::<_, bool>(0)
                })
                .unwrap()
            );
        });
    }

    #[test]
    #[hardwon("#14669: a stale blob with unmeasured unit summary facts was never collected")]
    fn stale_generation_collection_reclaims_unmeasured_summary_members() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 INSERT INTO resolution_unit_summaries(
                   summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
                   derivation_identity, complete, publication_state
                 ) VALUES(1, 'rust', 'rust_crate', zeroblob(32), zeroblob(32), 'fixture',
                          zeroblob(32), 0, 'building');
                 INSERT INTO resolution_unit_summary_members(
                   summary_id, member_ordinal, blob_id, rel_path, source_role
                 ) VALUES(1, 0, 1, 'member.rs', 'source');",
            )
            .unwrap();
        });
        // The building summary leaves the blob's cascade cost unknown. It is
        // collected in its own transaction rather than retained, as the
        // unbounded collector collected it.
        let mut deferrals = GcBlobDeferrals::default();
        let (reclaimed, completion) = store
            .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
            .unwrap();
        assert_eq!(deferrals, GcBlobDeferrals::default());
        assert_eq!(
            completion,
            GcCompletion::Complete,
            "{}",
            gc_diagnostics(&store)
        );
        assert!(reclaimed > 0);
        store.conn.execute(|conn| {
            assert_eq!(
                conn.query_row(
                    "SELECT (SELECT count(*) FROM blobs),
                            (SELECT count(*) FROM resolution_unit_summary_members)",
                    [],
                    |row| Ok((row.get::<_, usize>(0)?, row.get::<_, usize>(1)?)),
                )
                .unwrap(),
                (0, 0),
            );
        });
    }

    #[test]
    #[hardwon("#14669: stale blob admission ignored definition-inventory delete and update fanout")]
    fn stale_generation_collection_defers_large_definition_inventory() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 INSERT INTO blob_meta(
                   blob_id, lang, contains_tests, content_package, stored_unit_count, range_count,
                   signature_count, signature_metadata_count, supertype_count, child_count,
                   import_statement_count, type_identifier_count, is_complete
                 ) VALUES(1, 'rust', 0, '', 1, 0, 0, 0, 0, 0, 0, 0, 1);
                 INSERT INTO code_units(
                   blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
                   synthetic, is_type_alias, in_declarations, in_definition_lookup
                 ) VALUES(1, 'rust', 1, 0, 'probe', 'probe', '', 0, 0, 1, 1);
                 INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'rust', 0, 1);
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 800
                 )
                 INSERT INTO workspace_file_versions(
                   file_version_id, workspace_id, lang, generation, rel_path, blob_oid,
                   projection_digest, valid_from
                 )
                 SELECT id, printf('%064x', 1), 'rust', 0, printf('src/%d.rs', id),
                        printf('%040x', 1), printf('%064x', 1), 1 FROM ids;",
            )
            .unwrap();
            let name = super::super::DefinitionNameRow {
                blob_id: 1,
                unit_key: 1,
                exact_fqn: "probe".into(),
                normalized_fqn: "probe".into(),
            };
            for file_version in 1..=800 {
                super::super::replace_workspace_file_definition_inventory(
                    &tx,
                    file_version,
                    std::slice::from_ref(&name),
                    super::super::DefinitionInventoryState::ProjectionComplete,
                )
                .unwrap();
            }
            tx.commit().unwrap();
        });

        let mut deferrals = GcBlobDeferrals::default();
        let (_, completion) = store
            .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
            .unwrap();
        assert_eq!(
            completion,
            GcCompletion::Yielded,
            "{}",
            gc_diagnostics(&store)
        );
        assert!(matches!(
            store.last_background_gc_decline(),
            Some(BackgroundGcYield::DeferredAdmissionChanged { .. })
        ));
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (1, 1_603));
        let reader = store.checkout_read_conn().unwrap();
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM blobs", [], |row| row
                    .get::<_, usize>(0))
                .unwrap(),
            1
        );
        drop(reader);
        let mut retry_deferrals = GcBlobDeferrals::default();
        let (reclaimed, completion) = store
            .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut retry_deferrals)
            .unwrap();
        assert!(reclaimed > 0);
        assert_eq!(
            completion,
            GcCompletion::Complete,
            "{}",
            gc_diagnostics(&store)
        );
        assert_eq!(retry_deferrals, GcBlobDeferrals::default());
    }

    #[test]
    #[hardwon("#14669: stale inventory withdrawal walked revision history for an admitted blob")]
    fn stale_generation_collection_charges_definition_inventory_revision_probes() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 801
                 ) INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                   SELECT printf('%064x', 1), 'rust', 0, id FROM ids;
                 INSERT INTO workspace_file_versions(
                   file_version_id, workspace_id, lang, generation, rel_path, blob_oid,
                   projection_digest, valid_from
                 ) VALUES(1, printf('%064x', 1), 'rust', 0, 'spanning.rs',
                          printf('%040x', 1), printf('%064x', 1), 1);
                 INSERT INTO workspace_selected_set_completeness
                 SELECT workspace_id, lang, generation, revision FROM workspace_revisions;",
            )
            .unwrap();
            super::super::replace_workspace_file_definition_inventory(
                &tx,
                1,
                &[],
                super::super::DefinitionInventoryState::ProjectionComplete,
            )
            .unwrap();
            tx.commit().unwrap();
        });
        let mut deferrals = GcBlobDeferrals::default();
        store
            .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
            .unwrap();
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (1, 1_602));
    }

    #[test]
    #[hardwon("#14669: Python native bindings were omitted from stale blob admission")]
    fn stale_generation_collection_defers_large_python_binding_rows() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('python', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'python');
                 INSERT INTO python_binding_source VALUES(1, 1, 0, 0);
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 799
                 ) INSERT INTO resolution_binding_scopes SELECT 1, id, NULL FROM ids;
                 INSERT INTO python_binding_predicates
                 SELECT blob_id, scope, 0, NULL FROM resolution_binding_scopes;
                 INSERT INTO python_package_path_extensions VALUES (1, 0, 'extra');",
            )
            .unwrap();
        });
        let mut deferrals = GcBlobDeferrals::default();
        assert_eq!(
            store
                .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
                .unwrap(),
            (0, GcCompletion::Complete),
            "{}",
            gc_diagnostics(&store)
        );
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (1, 1_601));
        let reader = store.checkout_read_conn().unwrap();
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM blobs", [], |row| row
                    .get::<_, usize>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    #[hardwon("#14669: a C# coverage marker hid a known oversized cascade from stale admission")]
    fn stale_generation_collection_defers_oversized_csharp_coverage_blobs() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('csharp', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'csharp');
                 INSERT INTO csharp_using_publications VALUES(1, 'active');
                 INSERT INTO resolution_fragment_interiors(
                     blob_id, lang, semantic_language, producer_epoch, interior_digest,
                     expected_semantic_site_count, logical_rows, payload_bytes, publication_state
                 ) VALUES (1, 'csharp', 'csharp', 'gc-test', zeroblob(32), 0, 1700, 0, 'complete');",
            )
            .unwrap();
        });
        let mut deferrals = GcBlobDeferrals::default();
        store
            .reclaim_background_stale_generations(&db, lease_at(&db, 0), &mut deferrals)
            .unwrap();
        assert_eq!(deferrals.oversized, 1, "{deferrals:?}");
        assert!(deferrals.estimated_rows > 1_600, "{deferrals:?}");
        let reader = store.checkout_read_conn().unwrap();
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM blobs", [], |row| row
                    .get::<_, usize>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    #[hardwon("#14669: a quiet repeat pass must still report previously deferred versions")]
    fn complete_passes_report_deferred_active_and_stale_versions_again() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
        let db = root.join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang, generation,
                                   cascade_logical_rows, cascade_payload_bytes) VALUES
                   (1, printf('%040x', 1), 'rust', 1, 1601, 21001),
                   (2, printf('%040x', 2), 'rust', 0, NULL, NULL);
                 INSERT INTO code_units(
                   blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
                   synthetic, is_type_alias, in_declarations, in_definition_lookup
                 ) VALUES(2, 'rust', 1, 0, 'probe', 'probe', '', 0, 0, 1, 1);
                 INSERT INTO blob_meta(
                   blob_id, lang, contains_tests, content_package, stored_unit_count, range_count,
                   signature_count, signature_metadata_count, supertype_count, child_count,
                   import_statement_count, type_identifier_count, is_complete
                 ) VALUES(2, 'rust', 0, '', 1, 0, 0, 0, 0, 0, 0, 0, 1);
                 INSERT INTO semantic_ir_publications(
                   blob_id, lang, producer_epoch, content_digest, source_bytes, outcome,
                   procedure_count, logical_rows, payload_bytes, go_predeclared_builtins,
                   texts, declaration_segments, locators, publication_state
                 ) VALUES(2, 'rust', 'fixture', zeroblob(32), 0, 0, 0, 1601, 42002, jsonb('[]'),
                          jsonb('[]'), jsonb('[]'), jsonb('[]'), 'complete');
                 INSERT INTO blob_payload_costs VALUES(2, 44000);
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
                 ) INSERT INTO rust_identifier_occurrences
                   SELECT 1, 'rust', printf('old-%d', id), 1 FROM ids;",
            )
            .unwrap();
        });
        assert_eq!(store.last_background_gc(), None);
        let mut first = None;
        for _ in 0..2 {
            // Schedule a pass without changing the blob rows or reachability.
            store.conn.execute_fixture(|conn| {
                conn.execute("UPDATE cache_state SET gc_claim_until = 1 WHERE id = 1", [])
                    .unwrap();
            });
            let report = maybe_gc_for_analyzer(&store, &repo, &root).unwrap();
            assert!(
                report.ran && report.completed,
                "{report:?}; {}",
                gc_diagnostics(&store)
            );
            assert_eq!(report.total_blobs_after, 2);
            assert_eq!(report.deferred.versions, 2);
            assert_eq!(report.deferred.logical_rows, 3_205);
            assert_eq!(report.deferred.estimated_bytes, 65_001);
            assert_eq!(store.last_background_gc(), Some(report));
            first.get_or_insert(report);
        }
        let latest = store.last_background_gc().unwrap();
        // An earlier worker can resume after a successful claim retry.
        store.record_background_gc(first.unwrap());
        assert_eq!(store.last_background_gc(), Some(latest));
    }

    #[test]
    #[hardwon("#14669: forcing collection on a network promisor skipped local stale generations")]
    fn forced_collection_uses_local_stale_cleanup_in_network_promisor_clones() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
        repo.remote("origin", "https://example.invalid/repo.git")
            .unwrap();
        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", true)
            .unwrap();
        let db = root.join("promisor.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO analysis_epochs VALUES('rust', 'current', 1);
                 INSERT INTO blobs(id, blob_oid, lang, generation) VALUES
                   (1, printf('%040x', 1), 'rust', 1),
                   (2, printf('%040x', 2), 'rust', 0);",
            )
            .unwrap();
        });
        let outcome = force_gc_for_analyzer(&store, &repo, &root).unwrap();
        assert!(!outcome.ran, "Git reachability must stay local");
        assert_eq!(outcome.total_blobs_after, 1);
        store.conn.execute(|conn| {
            let generation = conn
                .query_row("SELECT generation FROM blobs", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap();
            assert_eq!(generation, 1);
        });
    }

    #[test]
    #[hardwon("#14669: yielding stale GC could lose planner repair after its final blob commit")]
    fn collection_retries_statistics_when_no_more_rows_need_reclamation() {
        if !planner_statistics_enabled() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
        let db = temp.path().join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'rust', 0, 1);
                 INSERT INTO workspace_heads VALUES(printf('%064x', 1), 'rust', 0, 1);
                 INSERT INTO workspace_resolution_content_roots VALUES(printf('%064x', 1), 'rust', 0, 1, 1);
                 UPDATE cache_state SET gc_claim_until = 1, blobs_at_last_gc = 1 WHERE id = 1;",
            ).unwrap();
        });
        assert_eq!(store.planner_statistics_rows().unwrap(), 0);
        let outcome = maybe_gc_for_analyzer(&store, &repo, &root).unwrap();
        assert!(outcome.ran, "{outcome:?}; {}", gc_diagnostics(&store));
        assert_eq!(outcome.analyzer_dropped, 0);
        assert!(store.planner_statistics_rows().unwrap() > 0);

        store.clear_planner_statistics().unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute("UPDATE cache_state SET gc_claim_until = 1 WHERE id = 1", [])
                .unwrap();
        });
        drop(store.checkout_read_conn().unwrap());
        assert!(store.readers.idle_len() > 0);
        let outcome = force_gc_for_analyzer(&store, &repo, &root).unwrap();
        assert!(outcome.completed, "{outcome:?}; {}", gc_diagnostics(&store));
        assert_eq!(outcome.analyzer_dropped, 0);
        assert_eq!(store.readers.idle_len(), 0);
        assert!(store.planner_statistics_rows().unwrap() > 0);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    #[hardwon(
        "#19846: GC reclaimed a live projection's first revision and flipped the projection witness"
    )]
    fn collection_keeps_the_first_revision_witness_of_a_headed_projection() {
        use crate::analyzer::store::{WorkspaceId, require_workspace_projection_incarnation};
        use brokk_bifrost_store_api::workspace_inputs::WorkspaceFileRow;
        use rusqlite::params;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
        let store = AnalyzerStore::open_persistent(&root.join("cache.sqlite")).unwrap();
        let workspace = WorkspaceId("d".repeat(64));
        let generation = store
            .ensure_language_epoch_value("rust", "gc-witness")
            .unwrap();
        let sync = |bytes: &[u8]| {
            store
                .sync_workspace_snapshot_for_workspace(
                    &workspace,
                    "rust",
                    generation,
                    &[WorkspaceFileRow {
                        rel_path: "src/lib.rs".into(),
                        blob_oid: git2::Oid::hash_object(git2::ObjectType::Blob, bytes).unwrap(),
                        decision: None,
                    }],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                )
                .unwrap()
        };
        let first = sync(b"fn old() {}");
        let second = sync(b"fn new() {}");
        assert_eq!(second.revision, first.revision + 1);
        let incarnation = store
            .capture_workspace_projection_incarnation(&second)
            .unwrap();

        let outcome = force_gc_for_analyzer(&store, &repo, &root).unwrap();
        assert!(outcome.completed, "{outcome:?}");

        let conn = store.read_conn().unwrap();
        let revisions: Vec<i64> = conn
            .prepare(
                "SELECT revision FROM workspace_revisions
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                 ORDER BY revision",
            )
            .unwrap()
            .query_map(params![workspace.as_str(), generation.0], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            revisions,
            vec![first.revision, second.revision],
            "the headed slice keeps its earliest revision as the witness"
        );
        let first_witness: i64 = conn
            .query_row(
                "SELECT incarnation FROM workspace_revision_incarnations
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3",
                params![workspace.as_str(), generation.0, first.revision],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(first_witness, incarnation.get());
        let payload_rows: i64 = conn
            .query_row(
                "SELECT count(*) FROM workspace_file_versions
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND valid_from=?3",
                params![workspace.as_str(), generation.0, first.revision],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            payload_rows, 0,
            "the first revision's payload is still reclaimed"
        );
        require_workspace_projection_incarnation(&conn, &second, incarnation)
            .expect("the live projection keeps its witness");
        drop(conn);

        store.delete_workspace_projection(&workspace).unwrap();
        let outcome = force_gc_for_analyzer(&store, &repo, &root).unwrap();
        assert!(outcome.completed, "{outcome:?}");
        assert!(
            store
                .capture_workspace_projection_incarnation(&second)
                .unwrap_err()
                .is_stale_generation()
        );
        let recreated = sync(b"fn recreated() {}");
        assert_ne!(
            store
                .capture_workspace_projection_incarnation(&recreated)
                .unwrap(),
            incarnation
        );
    }
}

#[cfg(test)]
mod closed_version_reclaim_tests {
    use super::*;
    use brokk_bifrost_core::cache_gc::{
        after_batch_commit_for_test, force_gc, maybe_gc, set_tuning_for_test,
    };
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::Connection;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;

    fn count(conn: &Connection, table: &str) -> usize {
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    fn interleave_builder_after_summary_withdrawal(
        db: PathBuf,
        builder: Rc<RefCell<Option<AnalyzerCacheBuildLock>>>,
    ) {
        after_batch_commit_for_test(move || {
            let conn = Connection::open(&db).unwrap();
            if count(&conn, "resolution_unit_summary_versions") != 0 {
                interleave_builder_after_summary_withdrawal(db, builder);
            } else {
                *builder.borrow_mut() =
                    Some(AnalyzerCacheBuildLock::acquire(&db, "interleaved test builder").unwrap());
            }
        });
    }

    #[test]
    #[hardwon(
        "#13570: stale generation cleanup cascaded an unbound summary after bounded GC yielded"
    )]
    fn cache_gc_leaves_unbound_headers_for_the_next_bounded_pass() {
        const PAYLOAD: usize = 12_000;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.db");
        let repo = Repository::init(dir.path()).unwrap();
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES('1111111111111111111111111111111111111111', 'rust', 0);
             INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0, 1), ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0, 2);
             INSERT INTO workspace_heads VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0, 2);
             INSERT INTO resolution_unit_summaries(lang, unit_kind, unit_key, summary_digest,
                 producer_epoch, derivation_identity, complete, output_digest, publication_state)
             VALUES('rust', 'rust_crate', zeroblob(32), randomblob(32), 'fixture',
                 zeroblob(32), 1, randomblob(32), 'complete');
             INSERT INTO resolution_unit_summary_versions(workspace_id, lang, generation,
                 unit_key, valid_from, valid_until, summary_id)
             VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0, zeroblob(32), 1, 2, 1);",
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?1)
             INSERT INTO resolution_unit_summary_consumed_units(summary_id, consumed_unit_key,
                 consumed_interface_digest, read_endpoint, read_reexport_hop, read_module_hop,
                 read_absence, read_closure_bindings, read_trait_endpoint)
             SELECT 1, randomblob(32), randomblob(32), 1, 0, 0, 0, 0, 0 FROM ids",
            [PAYLOAD],
        )
        .unwrap();

        let _tuning = set_tuning_for_test(0, 0);
        let builder = Rc::new(RefCell::new(None));
        interleave_builder_after_summary_withdrawal(db.clone(), Rc::clone(&builder));
        let outcome = maybe_gc(&db, &repo, dir.path()).unwrap();
        assert!(
            outcome.ran && outcome.analyzer_dropped > 0,
            "{outcome:?}; {}",
            gc_diagnostics(&store)
        );
        assert_eq!(count(&conn, "resolution_unit_summary_versions"), 0);
        let state: String = conn
            .query_row(
                "SELECT publication_state FROM resolution_unit_summaries",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "complete", "GC must yield before the tombstone");
        drop(
            builder
                .borrow_mut()
                .take()
                .expect("builder acquired the released lock"),
        );

        {
            let _lock =
                AnalyzerCacheBuildLock::acquire(&db, "test stale generation cleanup").unwrap();
            store.reclaim_stale_generations(10_000).unwrap();
            assert_eq!(count(&conn, "resolution_unit_summaries"), 1);
            assert_eq!(
                count(&conn, "resolution_unit_summary_consumed_units"),
                PAYLOAD
            );
        }

        force_gc(&db, &repo, dir.path()).unwrap();
        assert_eq!(count(&conn, "resolution_unit_summaries"), 0);
        assert_eq!(count(&conn, "resolution_unit_summary_consumed_units"), 0);
    }
}
