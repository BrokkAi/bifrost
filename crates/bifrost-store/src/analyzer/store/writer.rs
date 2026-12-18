use std::any::Any;
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Condvar, LazyLock, LockResult, Mutex, MutexGuard, RwLock, Weak};
use std::thread::JoinHandle;

use brokk_bifrost_core::cache_gc::{ForegroundStoreWork, analyzer_cache_registry_key};
use rusqlite::Connection;

use super::{
    BlobKey, GenerationId, PersistBatchTargets, PreparedParsedBlobRows, PreparedWriteCounters,
    StoreError, WorkspaceId, reader_source_path,
};

const WRITER_QUEUE_CAPACITY: usize = 64;

/// How the writer actor thread spends its life.
///
/// One actor owns the write connection for a cache path, so a saturated writer
/// and an under-fed writer look identical from the caller's side: both show up
/// as a slow `execute`. These separate the two, which is the difference between
/// "tune SQLite" and "the writer is waiting for the parse pool".
///
/// Process-global, and deliberately so: a caller wants "what did the writer do
/// while my phase ran", which it gets from the difference of two [`snapshot`]s.
/// Two consequences follow. Concurrent phases against one cache share these
/// counters, so their differences overlap rather than partition. And only
/// [`StoreWriter::Persistent`] has an actor at all, so an ephemeral store
/// reports zero busy time -- absence of a writer, not an idle one.
#[doc(hidden)]
pub mod attribution {
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(crate) static BUSY_NANOS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static IDLE_NANOS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static JOBS: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn record_idle(elapsed: std::time::Duration) {
        record_elapsed(&IDLE_NANOS, elapsed);
    }

    /// Writer work that is not a caller's job, such as the checkpoint the
    /// actor runs when its queue goes quiet. It counts as busy time but not as a
    /// job.
    pub(crate) fn record_busy(elapsed: std::time::Duration) {
        record_elapsed(&BUSY_NANOS, elapsed);
    }

    pub(crate) fn record_job(elapsed: std::time::Duration) {
        record_elapsed(&BUSY_NANOS, elapsed);
        JOBS.fetch_add(1, Ordering::Relaxed);
    }

    fn record_elapsed(counter: &AtomicU64, elapsed: std::time::Duration) {
        counter.fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
    }

    pub use brokk_bifrost_store_api::writer_attribution::WriterAttribution;

    #[doc(hidden)]
    pub fn snapshot() -> WriterAttribution {
        WriterAttribution {
            busy_nanos: BUSY_NANOS.load(Ordering::Relaxed),
            idle_nanos: IDLE_NANOS.load(Ordering::Relaxed),
            jobs: JOBS.load(Ordering::Relaxed),
        }
    }
}

type WriterJob = Box<dyn FnOnce(&mut Connection) + Send + 'static>;
type WriterSlot = Arc<Mutex<Weak<PersistentWriter>>>;

enum WriterMessage {
    Execute(WriterJob),
    Repair(Box<RepairRequest>),
}

struct RepairRequest {
    prepared: PreparedParsedBlobRows,
    counters: PreparedWriteCounters,
    reply: SyncSender<Result<(), StoreError>>,
}

struct RepairGroup {
    prepared: PreparedParsedBlobRows,
    replies: Vec<SyncSender<Result<(), StoreError>>>,
    conflict: Option<StoreError>,
}

static PERSISTENT_WRITERS: LazyLock<Mutex<HashMap<PathBuf, WriterSlot>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
#[cfg(any(test, feature = "test-support"))]
static NEXT_WRITER_ID: AtomicUsize = AtomicUsize::new(1);

thread_local! {
    static ON_ANALYZER_WRITER_THREAD: Cell<bool> = const { Cell::new(false) };
    /// The actor connection's WAL, as its last commit left it: the frame count
    /// SQLite reported, and whether frames were committed since the actor last
    /// checkpointed. Only the actor thread commits on its connection, so the
    /// WAL hook and the actor loop both run here.
    static ACTOR_WAL: Cell<ActorWal> = const { Cell::new(ActorWal { frames: 0, unchecked: false }) };
}

/// A commit on the actor connection checkpoints inline once the WAL holds this
/// many frames (512 MiB at the cache's 32 KiB pages). Below it, consecutive
/// bulk commits share one checkpoint, which writes each page they all touched
/// once instead of once per 2,000-frame interval (#21437).
const ACTOR_INLINE_CHECKPOINT_FRAMES: i32 = 16_384;

/// The actor checkpoints once its queue has stayed empty for
/// [`ACTOR_QUIET_BEFORE_CHECKPOINT`] and the WAL holds at least this many
/// frames: the connection's ordinary `wal_autocheckpoint`. Readers that start
/// after a burst of writes then find the WAL backfilled and read the database
/// file directly, and small incremental writes checkpoint no more often than
/// SQLite's default hook would.
const ACTOR_IDLE_CHECKPOINT_FRAMES: i32 = 2_000;

/// How long the queue must stay empty before the actor checkpoints. A cold
/// build's producers leave the queue empty between batches all the time;
/// checkpointing at every such gap gives back almost all of the coalescing
/// (measured on bifrost-service: 5.26 GB written against 5.31 GB with the
/// default hook and 4.75 GB with no idle checkpoint at all).
const ACTOR_QUIET_BEFORE_CHECKPOINT: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Clone, Copy)]
struct ActorWal {
    frames: i32,
    unchecked: bool,
}

/// Replaces the connection's `wal_autocheckpoint` hook, which would checkpoint
/// every commit past 2,000 frames.
fn actor_wal_hook(wal: &rusqlite::hooks::Wal, frames: std::ffi::c_int) -> rusqlite::Result<()> {
    let mut state = ActorWal {
        frames,
        unchecked: true,
    };
    if frames >= ACTOR_INLINE_CHECKPOINT_FRAMES {
        // The commit has already happened. Like SQLite's own hook, a failed
        // checkpoint must not turn it into a reported error; the next commit
        // or idle drain tries again.
        // As in the quiet checkpoint, a reader's older snapshot can stop it
        // short; it then stays due, so the quiet interval retries it.
        match wal.checkpoint_v2(rusqlite::hooks::CheckpointMode::PASSIVE) {
            Ok((log_frames, backfilled_frames)) => state.unchecked = backfilled_frames < log_frames,
            Err(error) => crate::profiling::note_with(|| {
                format!("store.writer inline WAL checkpoint failed: {error}")
            }),
        }
    }
    ACTOR_WAL.with(|wal| wal.set(state));
    Ok(())
}

fn actor_wal_checkpoint_due() -> bool {
    let state = ACTOR_WAL.with(Cell::get);
    state.unchecked && state.frames >= ACTOR_IDLE_CHECKPOINT_FRAMES
}

/// Checkpoint the WAL a burst of commits left behind, without waiting for
/// readers. A reader that still holds an older snapshot keeps the frames after
/// it unbackfilled; the checkpoint stays due, so the next quiet interval
/// retries them once that reader moves on.
fn checkpoint_quiet_actor_wal(conn: &Connection) {
    let state = ACTOR_WAL.with(Cell::get);
    let started = std::time::Instant::now();
    let checkpoint = conn.query_row("PRAGMA main.wal_checkpoint(PASSIVE)", [], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    });
    attribution::record_busy(started.elapsed());
    match checkpoint {
        // While another connection checkpoints, SQLite answers busy with both
        // frame counts at -1. Nothing says how far that one gets, so the
        // checkpoint stays due.
        Ok((busy, log_frames, backfilled_frames)) => ACTOR_WAL.with(|wal| {
            wal.set(ActorWal {
                unchecked: busy != 0 || backfilled_frames < log_frames,
                ..state
            })
        }),
        Err(error) => crate::profiling::note_with(|| {
            format!("store.writer idle WAL checkpoint failed: {error}")
        }),
    }
}

/// The writable side of one analyzer store.
///
/// Persistent stores share a process-local actor for their canonical cache
/// path. Ephemeral stores retain a local mutex because their backing database
/// is unique.
#[doc(hidden)]
pub enum StoreWriter {
    Local(Box<LocalWriter>),
    Persistent(Arc<PersistentWriter>),
}

/// Odd while this writer can publish, even when its connection is idle.
#[derive(Default)]
struct WriteEpochState {
    value: AtomicU64,
    changed: Condvar,
    mutex: Mutex<u64>,
    #[cfg(any(test, feature = "test-support"))]
    readiness_writer_entries: AtomicUsize,
}

thread_local! {
    static HELD_RUST_EPOCHS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
    static WRITE_EPOCH_STACK: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct PublicationWriteEpoch<'a>(&'a WriteEpochState);

pub(super) struct WriteEpoch<'a>(&'a AtomicU64);

impl<'a> WriteEpoch<'a> {
    pub(super) fn begin(epoch: &'a AtomicU64) -> Self {
        let previous = epoch.fetch_add(1, Ordering::AcqRel);
        assert_eq!(previous % 2, 0, "store writer must be exclusive");
        Self(epoch)
    }
}

impl Drop for WriteEpoch<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Release);
    }
}

impl<'a> PublicationWriteEpoch<'a> {
    fn begin(epoch: &'a WriteEpochState) -> Self {
        let previous = epoch.value.fetch_add(1, Ordering::AcqRel);
        assert_eq!(previous % 2, 0, "store writer must be exclusive");
        WRITE_EPOCH_STACK.with(|stack| stack.borrow_mut().push(epoch as *const _ as usize));
        Self(epoch)
    }
}

impl Drop for PublicationWriteEpoch<'_> {
    fn drop(&mut self) {
        WRITE_EPOCH_STACK.with(|stack| {
            let mut stack = stack.borrow_mut();
            let position = stack
                .iter()
                .rposition(|epoch| *epoch == self.0 as *const _ as usize)
                .expect("writer epoch must be owned by this thread");
            stack.remove(position);
        });
        let mut generation = self.0.mutex.lock().expect("writer epoch poisoned");
        self.0.value.fetch_add(1, Ordering::Release);
        *generation = generation.wrapping_add(1);
        self.0.changed.notify_all();
    }
}

impl WriteEpochState {
    fn notify_rust_change(&self) {
        let mut generation = self.mutex.lock().expect("writer epoch poisoned");
        *generation = generation.wrapping_add(1);
        self.changed.notify_all();
    }

    fn wait_idle(
        self: &Arc<Self>,
        epochs: &RustResolutionEpochs,
        workspace: &WorkspaceId,
        expected: u64,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> bool {
        if WRITE_EPOCH_STACK.with(|stack| stack.borrow().contains(&(Arc::as_ptr(self) as usize))) {
            return false;
        }
        let state = Arc::clone(self);
        let _wake = cancellation.register_cancel_wake(move || state.notify_rust_change());
        loop {
            if cancellation.is_cancelled() {
                return false;
            }
            // Never hold the wait mutex while reading the workspace map: Rust
            // writers acquire the map before notifying this condition. The
            // generation bridges the unlocked predicate read without a lost wake.
            let observed = *self.mutex.lock().expect("writer epoch poisoned");
            if epochs.current_for_workspace(workspace) != Some(expected) {
                return false;
            }
            let guard = self.mutex.lock().expect("writer epoch poisoned");
            if *guard != observed {
                drop(guard);
                continue;
            }
            if cancellation.cancellation_observed() {
                drop(guard);
                continue;
            }
            if self.value.load(Ordering::Acquire).is_multiple_of(2) {
                drop(guard);
                return true;
            }
            if let Some(duration) = cancellation.remaining_stopping_time() {
                drop(
                    self.changed
                        .wait_timeout(guard, duration)
                        .expect("writer epoch poisoned"),
                );
            } else {
                drop(self.changed.wait(guard).expect("writer epoch poisoned"));
            }
        }
    }
}

/// Shared by every handle for a writer. The high bits count overlapping Rust
/// writers; the low bits advance after the last overlapping writer exits.
#[derive(Default)]
pub(super) struct RustResolutionEpoch(AtomicU64);

pub(super) struct OwnedRustResolutionWrite(Arc<RustResolutionEpoch>);

#[derive(Default)]
pub(super) struct RustResolutionEpochs {
    any: Arc<RustResolutionEpoch>,
    global: Arc<RustResolutionEpoch>,
    workspaces: RwLock<HashMap<WorkspaceId, Arc<RustResolutionEpoch>>>,
    wait_state: Weak<WriteEpochState>,
}

pub(super) struct RustResolutionWriteGuard(Vec<OwnedRustResolutionWrite>, Weak<WriteEpochState>);

impl Drop for RustResolutionWriteGuard {
    fn drop(&mut self) {
        HELD_RUST_EPOCHS.with(|held| {
            let mut held = held.borrow_mut();
            for guard in &self.0 {
                let id = Arc::as_ptr(&guard.0) as usize;
                let index = held
                    .iter()
                    .rposition(|entry| *entry == id)
                    .expect("Rust guard belongs to this thread");
                held.remove(index);
            }
        });
        self.0.clear();
        if let Some(state) = self.1.upgrade() {
            state.notify_rust_change();
        }
    }
}

pub(super) const RUST_BLOB_HAS_CARRIED_CONSUMERS_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM blobs AS blob CROSS JOIN resolution_unit_summary_members AS members
 INDEXED BY resolution_unit_summary_members_blob ON members.blob_id=blob.id
 WHERE blob.blob_oid=?1 AND blob.lang='rust'
) OR EXISTS(
 SELECT 1 FROM blobs AS blob CROSS JOIN rust_placement_root_route_seals AS seals
 INDEXED BY rust_placement_root_route_seals_blob ON seals.blob_id=blob.id
 WHERE blob.blob_oid=?1 AND blob.lang='rust'
)";
pub(super) const RUST_BLOB_WORKSPACES_SQL: &str =
    "SELECT DISTINCT workspace_id FROM workspace_file_versions WHERE lang='rust' AND blob_oid=?1";
pub(super) const RUST_BLOB_EXISTS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM blobs WHERE blob_oid=?1 AND lang='rust')";

pub(super) enum UnreferencedRustBlobGuard {
    Global,
    AnyOnly,
}

pub(super) fn rust_blob_has_carried_consumers(
    conn: &Connection,
    oid: &str,
) -> rusqlite::Result<bool> {
    // Both consumer tables reference blobs by id with ON DELETE CASCADE. If
    // no Rust variant exists, there can be no carried consumers to inspect.
    let exists: bool = conn
        .prepare_cached(RUST_BLOB_EXISTS_SQL)?
        .query_row([oid], |row| row.get(0))?;
    if !exists {
        return Ok(false);
    }
    conn.prepare_cached(RUST_BLOB_HAS_CARRIED_CONSUMERS_SQL)?
        .query_row([oid], |row| row.get(0))
}

pub(super) fn rust_blob_mounted_workspaces(
    conn: &Connection,
    oid: &str,
) -> rusqlite::Result<Vec<WorkspaceId>> {
    let mut statement = conn.prepare_cached(RUST_BLOB_WORKSPACES_SQL)?;
    let rows = statement.query_map([oid], |row| Ok(WorkspaceId(row.get(0)?)))?;
    rows.collect()
}

pub(super) fn enter_rust_blob_write_guard(
    conn: &Connection,
    epochs: &RustResolutionEpochs,
    oids: &[String],
    extra_owner: Option<&WorkspaceId>,
    unreferenced: UnreferencedRustBlobGuard,
) -> rusqlite::Result<RustResolutionWriteGuard> {
    let unique = oids.iter().collect::<std::collections::HashSet<_>>();
    let mut ids = extra_owner.cloned().into_iter().collect::<Vec<_>>();
    for oid in unique {
        if rust_blob_has_carried_consumers(conn, oid)? {
            return Ok(epochs.enter_global());
        }
        ids.extend(rust_blob_mounted_workspaces(conn, oid)?);
    }
    if ids.is_empty() {
        Ok(match unreferenced {
            UnreferencedRustBlobGuard::Global => epochs.enter_global(),
            UnreferencedRustBlobGuard::AnyOnly => epochs.enter_any_only(),
        })
    } else {
        Ok(epochs.enter_workspaces(&ids))
    }
}

impl RustResolutionEpochs {
    fn with_wait_state(state: &Arc<WriteEpochState>) -> Self {
        Self {
            wait_state: Arc::downgrade(state),
            ..Self::default()
        }
    }
    fn guard(&self, guards: Vec<OwnedRustResolutionWrite>) -> RustResolutionWriteGuard {
        HELD_RUST_EPOCHS.with(|held| {
            held.borrow_mut()
                .extend(guards.iter().map(|guard| Arc::as_ptr(&guard.0) as usize))
        });
        if let Some(state) = self.wait_state.upgrade() {
            state.notify_rust_change();
        }
        RustResolutionWriteGuard(guards, self.wait_state.clone())
    }
    pub(super) fn current(&self) -> Option<u64> {
        self.any.current()
    }
    pub(super) fn enter(&self) -> RustResolutionWriteGuard {
        self.enter_global()
    }
    pub(super) fn enter_any_only(&self) -> RustResolutionWriteGuard {
        self.guard(vec![self.any.enter_owned()])
    }
    pub(super) fn enter_global(&self) -> RustResolutionWriteGuard {
        self.guard(vec![self.any.enter_owned(), self.global.enter_owned()])
    }
    pub(super) fn enter_workspace(&self, id: &WorkspaceId) -> RustResolutionWriteGuard {
        self.enter_workspaces(std::slice::from_ref(id))
    }
    pub(super) fn enter_workspaces(&self, ids: &[WorkspaceId]) -> RustResolutionWriteGuard {
        let mut ids = ids.to_vec();
        ids.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        ids.dedup();
        if ids.is_empty() || ids.len() > 256 {
            return self.enter_global();
        }
        let any = self.any.enter_owned();
        let read = self
            .workspaces
            .read()
            .expect("Rust workspace epochs poisoned");
        if ids.iter().all(|id| read.contains_key(id)) {
            let mut guards = vec![any];
            guards.extend(ids.iter().map(|id| read[id].enter_owned()));
            drop(read);
            return self.guard(guards);
        }
        drop(read);
        let mut map = self
            .workspaces
            .write()
            .expect("Rust workspace epochs poisoned");
        let missing = ids.iter().filter(|id| !map.contains_key(*id)).count();
        if map.len() + missing > 256 {
            let global = self.global.enter_owned();
            map.retain(|_, ep| ep.is_active());
            drop(global);
        }
        let missing = ids.iter().filter(|id| !map.contains_key(*id)).count();
        if map.len() + missing > 256 {
            let global = self.global.enter_owned();
            drop(map);
            return self.guard(vec![any, global]);
        }
        let mut guards = vec![any];
        for id in ids {
            let epoch = map.entry(id).or_default();
            guards.push(epoch.enter_owned());
        }
        drop(map);
        self.guard(guards)
    }
    pub(super) fn current_for_workspace(&self, id: &WorkspaceId) -> Option<u64> {
        let global = self.global.current()?;
        let map = self
            .workspaces
            .read()
            .expect("Rust workspace epochs poisoned");
        let local = match map.get(id) {
            Some(epoch) => epoch.current()?,
            None => 0,
        };
        drop(map);
        (self.global.current() == Some(global)).then_some((global << 32) | local)
    }
    pub(super) fn try_current_for_workspace(&self, id: &WorkspaceId) -> Option<u64> {
        let global = self.global.current()?;
        let map = self.workspaces.try_read().ok()?;
        let local = match map.get(id) {
            Some(epoch) => epoch.current()?,
            None => 0,
        };
        drop(map);
        (self.global.current() == Some(global)).then_some((global << 32) | local)
    }
}

static RUST_RESOLUTION_EPOCHS: LazyLock<Mutex<HashMap<usize, Weak<RustResolutionEpochs>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn register_rust_resolution_epoch(conn_key: usize, epoch: &Arc<RustResolutionEpochs>) {
    let mut epochs = RUST_RESOLUTION_EPOCHS
        .lock()
        .expect("Rust epoch registry poisoned");
    epochs.retain(|_, epoch| epoch.strong_count() > 0);
    epochs.insert(conn_key, Arc::downgrade(epoch));
}

pub(super) fn rust_resolution_epoch_for_connection(
    conn: &Connection,
) -> Option<Arc<RustResolutionEpochs>> {
    RUST_RESOLUTION_EPOCHS
        .lock()
        .expect("Rust epoch registry poisoned")
        .get(&super::candidate_isolation::conn_key(conn))
        .and_then(Weak::upgrade)
}

impl super::AnalyzerStore {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_rust_resolution_guard_for_test<T>(
        &self,
        workspace: &WorkspaceId,
        action: impl FnOnce() -> T,
    ) -> T {
        let _guard = self.conn.rust_resolution_epoch().enter_workspace(workspace);
        action()
    }

    /// Wait for this workspace's Rust publication guards, independent of other languages.
    #[doc(hidden)]
    pub fn wait_for_rust_resolution_idle(
        &self,
        workspace: &WorkspaceId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<u64> {
        let epochs = self.conn.rust_resolution_epoch();
        let global_id = Arc::as_ptr(&epochs.global) as usize;
        let local_id = epochs
            .workspaces
            .read()
            .expect("Rust workspace epochs poisoned")
            .get(workspace)
            .map(|epoch| Arc::as_ptr(epoch) as usize);
        assert!(
            !HELD_RUST_EPOCHS.with(|held| {
                let held = held.borrow();
                held.contains(&global_id) || local_id.is_some_and(|id| held.contains(&id))
            }),
            "Rust readiness proof cannot hold a Rust guard on this thread"
        );
        // This is a per-thread assertion. A guard held by another thread of the
        // flight is bounded by the caller's cancellation or deadline.
        let state = Arc::clone(self.conn.write_epoch_state());
        // A Rust guard holder may be waiting for this actor. Never block the
        // actor on that guard, even when the current job is unrelated to Rust.
        if WRITE_EPOCH_STACK.with(|stack| stack.borrow().contains(&(Arc::as_ptr(&state) as usize)))
        {
            return None;
        }
        let wake_state = Arc::clone(&state);
        let _wake = cancellation.register_cancel_wake(move || wake_state.notify_rust_change());
        let started = std::time::Instant::now();
        let mut next_note = std::time::Duration::from_secs(5);
        loop {
            if cancellation.is_cancelled() {
                return None;
            }
            let observed = *state.mutex.lock().expect("writer epoch poisoned");
            if let Some(epoch) = epochs.current_for_workspace(workspace) {
                return Some(epoch);
            }
            let elapsed = started.elapsed();
            if elapsed >= next_note {
                let global = epochs.global.0.load(Ordering::Acquire) >> 32;
                let local = epochs
                    .workspaces
                    .read()
                    .expect("Rust workspace epochs poisoned")
                    .get(workspace)
                    .map_or(0, |epoch| epoch.0.load(Ordering::Acquire) >> 32);
                crate::profiling::note_with(|| {
                    format!(
                        "Rust readiness waiting for workspace {workspace:?}, active guards {}, elapsed {elapsed:?}",
                        global + local
                    )
                });
                next_note = elapsed + std::time::Duration::from_secs(30);
            }
            let guard = state.mutex.lock().expect("writer epoch poisoned");
            if *guard != observed || cancellation.cancellation_observed() {
                continue;
            }
            let timeout = next_note.saturating_sub(elapsed);
            let timeout = cancellation
                .remaining_stopping_time()
                .map_or(timeout, |remaining| remaining.min(timeout));
            drop(
                state
                    .changed
                    .wait_timeout(guard, timeout)
                    .expect("writer epoch poisoned"),
            );
        }
    }
}

impl RustResolutionEpoch {
    const ACTIVE: u64 = 1 << 32;

    fn enter_owned(self: &Arc<Self>) -> OwnedRustResolutionWrite {
        let previous = self.0.fetch_add(Self::ACTIVE, Ordering::AcqRel);
        assert!(previous >> 32 < u32::MAX as u64, "too many Rust writers");
        OwnedRustResolutionWrite(Arc::clone(self))
    }

    fn is_active(&self) -> bool {
        self.0.load(Ordering::Acquire) >> 32 != 0
    }

    fn current(&self) -> Option<u64> {
        let value = self.0.load(Ordering::Acquire);
        (value >> 32 == 0).then_some(value & u32::MAX as u64)
    }
}

impl Drop for OwnedRustResolutionWrite {
    fn drop(&mut self) {
        self.0
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                let active = value >> 32;
                assert!(active > 0, "Rust writer count underflow");
                if active == 1 {
                    let sequence = (value & u32::MAX as u64)
                        .checked_add(2)
                        .filter(|sequence| *sequence <= u32::MAX as u64)
                        .expect("Rust writer sequence exhausted");
                    Some(sequence)
                } else {
                    Some(value - RustResolutionEpoch::ACTIVE)
                }
            })
            .expect("Rust writer epoch update");
    }
}

#[derive(Default)]
pub(super) struct ReconciledResolutionEpochs(Mutex<HashMap<String, &'static str>>);

impl ReconciledResolutionEpochs {
    pub(super) fn is_resolution_epoch_reconciled(
        &self,
        language: &str,
        epoch: &'static str,
    ) -> bool {
        self.0
            .lock()
            .expect("resolution epoch tracker poisoned")
            .get(language)
            .copied()
            == Some(epoch)
    }

    pub(super) fn mark_resolution_epoch_reconciled(&self, language: String, epoch: &'static str) {
        self.0
            .lock()
            .expect("resolution epoch tracker poisoned")
            .insert(language, epoch);
    }

    fn clear_reconciled_resolution_epochs(&self) {
        self.0
            .lock()
            .expect("resolution epoch tracker poisoned")
            .clear();
    }
}

#[doc(hidden)]
pub struct LocalWriter {
    reconciled_resolution_epochs: Arc<ReconciledResolutionEpochs>,
    conn_key: usize,
    conn: Mutex<Connection>,
    epoch: Arc<WriteEpochState>,
    withdrawal_epoch: Arc<AtomicU64>,
    rust_resolution_epoch: Arc<RustResolutionEpochs>,
}

impl LocalWriter {
    pub fn lock(&self) -> LockResult<LocalWriterGuard<'_>> {
        let guard = self.lock_for_execute()?;
        self.reconciled_resolution_epochs
            .clear_reconciled_resolution_epochs();
        Ok(guard)
    }

    fn lock_for_execute(&self) -> LockResult<LocalWriterGuard<'_>> {
        let wrap = |conn| LocalWriterGuard {
            _epoch: PublicationWriteEpoch::begin(&self.epoch),
            conn,
        };
        self.conn
            .lock()
            .map(wrap)
            .map_err(|poisoned| std::sync::PoisonError::new(wrap(poisoned.into_inner())))
    }
}

#[doc(hidden)]
pub struct LocalWriterGuard<'a> {
    // Finish the publication interval before releasing the write lock.
    _epoch: PublicationWriteEpoch<'a>,
    conn: MutexGuard<'a, Connection>,
}

impl std::ops::Deref for LocalWriterGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl std::ops::DerefMut for LocalWriterGuard<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

fn writer_registry_slot(key: &Path) -> Arc<Mutex<Weak<PersistentWriter>>> {
    let mut writers = PERSISTENT_WRITERS
        .lock()
        .expect("persistent analyzer writer registry poisoned");
    Arc::clone(
        writers
            .entry(key.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(Weak::new()))),
    )
}

/// Why the writer actor did not run a maintenance job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MaintenanceDecline {
    /// Foreground store work was registered before the job was submitted.
    ForegroundBeforeSubmit,
    /// Foreground store work was registered when the actor reached the job.
    ForegroundInActor,
}

impl StoreWriter {
    pub(super) fn local(conn: Connection) -> Self {
        super::sealed_families::install(&conn);
        let conn_key = super::candidate_isolation::conn_key(&conn);
        let epoch = Arc::new(WriteEpochState::default());
        let rust_resolution_epoch = Arc::new(RustResolutionEpochs::with_wait_state(&epoch));
        register_rust_resolution_epoch(conn_key, &rust_resolution_epoch);
        Self::Local(Box::new(LocalWriter {
            reconciled_resolution_epochs: Arc::default(),
            conn_key,
            conn: Mutex::new(conn),
            epoch,
            withdrawal_epoch: Arc::new(AtomicU64::new(0)),
            rust_resolution_epoch,
        }))
    }

    pub(super) fn enter_rust_resolution_write(&self) -> RustResolutionWriteGuard {
        match self {
            Self::Local(writer) => writer.rust_resolution_epoch.enter(),
            Self::Persistent(writer) => writer.rust_resolution_epoch.enter(),
        }
    }

    pub(super) fn rust_resolution_epoch(&self) -> Arc<RustResolutionEpochs> {
        match self {
            Self::Local(writer) => Arc::clone(&writer.rust_resolution_epoch),
            Self::Persistent(writer) => Arc::clone(&writer.rust_resolution_epoch),
        }
    }

    pub(super) fn rust_resolution_write_epoch(&self) -> Option<u64> {
        match self {
            Self::Local(writer) => writer.rust_resolution_epoch.current(),
            Self::Persistent(writer) => writer.rust_resolution_epoch.current(),
        }
    }

    pub(super) fn conn_key(&self) -> usize {
        match self {
            Self::Local(writer) => writer.conn_key,
            Self::Persistent(writer) => writer.conn_key,
        }
    }

    pub(super) fn reconciled_resolution_epochs(&self) -> Arc<ReconciledResolutionEpochs> {
        match self {
            Self::Local(writer) => Arc::clone(&writer.reconciled_resolution_epochs),
            Self::Persistent(writer) => Arc::clone(&writer.reconciled_resolution_epochs),
        }
    }

    pub(super) fn withdrawal_epoch(&self) -> Arc<AtomicU64> {
        match self {
            Self::Local(writer) => Arc::clone(&writer.withdrawal_epoch),
            Self::Persistent(writer) => Arc::clone(&writer.withdrawal_epoch),
        }
    }

    /// TEMP summary worksets live on the writer connection across actor jobs.
    /// Every handle sharing that connection must hold the same pass lease.
    pub(super) fn summary_pass_gate(&self) -> Arc<super::unit_summaries::SummaryPassGate> {
        match self {
            Self::Local(_) => Arc::default(),
            Self::Persistent(writer) => Arc::clone(&writer.summary_pass_gate),
        }
    }

    pub(super) fn persistent(db_path: &Path) -> Result<(Self, PathBuf), StoreError> {
        let prepared = prepare_writer_cache_path(db_path)?;
        let registry_key = analyzer_cache_registry_key(&prepared).map_err(StoreError::new)?;
        let slot = writer_registry_slot(&registry_key);

        // Opening and migrating SQLite belongs under the per-path slot. The
        // global registry lock is already released, so unrelated repositories
        // can initialize their writers concurrently.
        let registered = slot
            .lock()
            .expect("persistent analyzer writer slot poisoned");
        if let Some(writer) = registered.upgrade() {
            let reader_source = writer.reader_source.clone();
            return Ok((Self::Persistent(writer), reader_source));
        }

        let (mut conn, initial_data_version) =
            crate::cache_db::open_unified_connection_with_initial_data_version(db_path)
                .map_err(StoreError::new)?;
        let reader_source = reader_source_path(&conn).unwrap_or_else(|| registry_key.clone());
        let opened_key = analyzer_cache_registry_key(&reader_source).map_err(StoreError::new)?;
        // Opening can create a directory below a symlinked ancestor. Move to
        // the slot for the resulting path before registering a writer.
        let opened_slot;
        let mut registered = if opened_key == registry_key {
            registered
        } else {
            drop(registered);
            opened_slot = writer_registry_slot(&opened_key);
            let registered = opened_slot
                .lock()
                .expect("persistent analyzer writer slot poisoned");
            if let Some(writer) = registered.upgrade() {
                let reader_source = writer.reader_source.clone();
                return Ok((Self::Persistent(writer), reader_source));
            }
            registered
        };
        // Rust unit-summary publication uses the same visibility and digest
        // functions as the topology workers and the ephemeral writer.
        super::rust_unit_summaries::register_digest_functions(&conn)?;
        super::rust_crates::register_point_export_functions(&conn)?;
        super::sealed_families::install(&conn);
        super::candidate_isolation::recover_pending_candidates_on_open(&mut conn, &reader_source)?;
        let repaired_statistics = {
            let _scope = crate::profiling::scope("cache_db.repair_planner_statistics");
            repair_planner_statistics_on_open(&conn)
        };
        let initial_statistics = super::planner_statistics::LoadedPlannerStatistics::observe(
            &conn,
            initial_data_version,
        )
        .unwrap_or_else(|error| {
            crate::profiling::note_with(|| {
                format!("store.planner_statistics could not capture loaded statistics: {error}")
            });
            super::planner_statistics::LoadedPlannerStatistics::unknown(initial_data_version)
        });
        #[cfg_attr(not(any(test, feature = "test-support")), expect(unused_mut))]
        let mut writer =
            PersistentWriter::spawn(opened_key, reader_source.clone(), conn, initial_statistics)?;
        #[cfg(any(test, feature = "test-support"))]
        {
            writer.repaired_planner_statistics_on_open = repaired_statistics;
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = repaired_statistics;
        let writer = Arc::new(writer);
        *registered = Arc::downgrade(&writer);
        Ok((Self::Persistent(writer), reader_source))
    }

    pub(super) fn persistent_dir(&self) -> Option<PathBuf> {
        match self {
            Self::Local(_) => None,
            Self::Persistent(writer) => writer.reader_source.parent().map(Path::to_path_buf),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn readiness_writer_entries_for_test(&self) -> usize {
        self.write_epoch_state()
            .readiness_writer_entries
            .load(Ordering::Relaxed)
    }

    pub(crate) fn write_epoch(&self) -> u64 {
        self.write_epoch_state().value.load(Ordering::Acquire)
    }

    pub(super) fn wait_for_idle_writer(
        &self,
        workspace: &WorkspaceId,
        expected: u64,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> bool {
        self.write_epoch_state().wait_idle(
            &self.rust_resolution_epoch(),
            workspace,
            expected,
            cancellation,
        )
    }

    /// Retire memo stamps when a publication witness is replaced. Advancing by
    /// two preserves the writer's odd/even state even during a write.
    pub(super) fn retire_write_epoch(&self) {
        self.write_epoch_state()
            .value
            .fetch_add(2, Ordering::AcqRel);
    }

    fn write_epoch_state(&self) -> &Arc<WriteEpochState> {
        match self {
            Self::Local(writer) => &writer.epoch,
            Self::Persistent(writer) => &writer.write_epoch,
        }
    }

    pub(super) fn planner_statistics_epoch(&self) -> u64 {
        match self {
            Self::Persistent(writer) => {
                writer
                    .planner_statistics
                    .lock()
                    .expect("planner statistics witness poisoned")
                    .epoch
            }
            Self::Local(_) => 0,
        }
    }

    pub(super) fn execute_with_planner_statistics<T, F>(&self, job: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(
                &mut Connection,
                Option<&mut super::planner_statistics::LoadedPlannerStatistics>,
            ) -> T
            + Send
            + 'static,
    {
        let snapshot = match self {
            Self::Persistent(writer) => Some(Arc::clone(&writer.planner_statistics)),
            Self::Local(_) => None,
        };
        self.execute(move |conn| {
            let Some(snapshot) = snapshot else {
                return job(conn, None);
            };
            // The actor serializes changes to the witness. Hold the mutex
            // only while copying its value so a handle can open during SQL.
            let mut loaded = *snapshot
                .lock()
                .expect("planner statistics witness poisoned");
            let result = job(conn, Some(&mut loaded));
            *snapshot
                .lock()
                .expect("planner statistics witness poisoned") = loaded;
            result
        })
    }

    #[doc(hidden)]
    pub fn execute<T, F>(&self, job: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> T + Send + 'static,
    {
        // A certifying Rust forward build must publish nothing to main while
        // it builds; its observer forbids store writes.
        assert!(
            !brokk_bifrost_core::attribution::store_writes_forbidden(),
            "a certifying forward build may not dispatch store writes"
        );
        match self {
            Self::Local(conn) => {
                #[cfg(any(test, feature = "test-support"))]
                conn.epoch
                    .readiness_writer_entries
                    .fetch_add(1, Ordering::Relaxed);
                let mut conn = conn
                    .lock_for_execute()
                    .expect("analyzer store mutex poisoned");
                let outcome =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&mut conn)));
                drop(conn);
                super::sealed_families::check();
                outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            }
            Self::Persistent(writer) => writer.execute(job),
        }
    }

    pub(super) fn execute_maintenance<T, F>(
        &self,
        job: F,
    ) -> std::result::Result<T, MaintenanceDecline>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &ForegroundStoreWork) -> T + Send + 'static,
    {
        let Self::Persistent(writer) = self else {
            unreachable!("background collection requires a persistent store");
        };
        let foreground = Arc::clone(&writer.foreground);
        if foreground.active() {
            return Err(MaintenanceDecline::ForegroundBeforeSubmit);
        }
        writer.submit(move |conn| {
            if foreground.active() {
                return Err(MaintenanceDecline::ForegroundInActor);
            }
            Ok(job(conn, &foreground))
        })
    }

    /// Write fixture rows in tests only. The scope ends before the job returns.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn execute_fixture<T, F>(&self, job: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> T + Send + 'static,
    {
        let epochs = self.reconciled_resolution_epochs();
        self.execute(move |conn| {
            epochs.clear_reconciled_resolution_epochs();
            super::sealed_families::fixture_rows(conn, job)
        })
    }

    pub(super) fn repair_prepared_blob_rows(
        &self,
        prepared: PreparedParsedBlobRows,
        counters: PreparedWriteCounters,
    ) -> Result<(), StoreError> {
        match self {
            Self::Local(conn) => {
                let mut conn = conn
                    .lock_for_execute()
                    .expect("analyzer store mutex poisoned");
                persist_one_repair(&mut conn, prepared, counters)
            }
            Self::Persistent(writer) => writer.repair_prepared_blob_rows(prepared, counters),
        }
    }

    /// Local-connection access for the test-only in-memory reader store and
    /// existing ephemeral-store SQL tests. Persistent callers must use
    /// `execute`.
    #[doc(hidden)]
    pub fn lock(&self) -> LockResult<LocalWriterGuard<'_>> {
        match self {
            Self::Local(conn) => conn.lock(),
            Self::Persistent(_) => {
                panic!("persistent analyzer connections are owned by the writer actor")
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn identity(&self) -> usize {
        match self {
            Self::Local(conn) => std::ptr::from_ref(conn) as usize,
            Self::Persistent(writer) => writer.test_id,
        }
    }

    /// Whether opening this store's writer repaired its planner statistics.
    /// A reused writer reports the open that spawned it.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn repaired_planner_statistics_on_open(&self) -> bool {
        match self {
            Self::Local(_) => false,
            Self::Persistent(writer) => writer.repaired_planner_statistics_on_open,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn repair_submissions(&self) -> usize {
        match self {
            Self::Local(_) => 0,
            Self::Persistent(writer) => writer.repair_submissions.load(Ordering::SeqCst),
        }
    }

    #[cfg(test)]
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn execute_submissions(&self) -> usize {
        match self {
            Self::Local(_) => 0,
            Self::Persistent(writer) => writer.execute_submissions.load(Ordering::SeqCst),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn repair_transactions(&self) -> usize {
        match self {
            Self::Local(_) => 0,
            Self::Persistent(writer) => writer.repair_transactions.load(Ordering::SeqCst),
        }
    }
}

/// Repair the planner statistics of a persistent store as it is opened, and
/// log what that did (issue #3031).
///
/// This is the one place in the store that runs exactly once per process per
/// cache path: `StoreWriter::persistent` opens the writable connection under
/// the per-path registry slot, so every later `AnalyzerStore::open_persistent`
/// for the same path reuses this writer and repairs nothing. The two nearby
/// alternatives are both the wrong granularity.
/// `cache_db::configure_connection_after_busy_timeout` runs for every writable
/// connection, including the one each collection opens, and
/// `open_readonly_temp_connection` runs for every pooled reader -- which is
/// read-only and could not run `ANALYZE` at all.
///
/// A failed repair leaves the store exactly as it was, which is a store that
/// serves queries with default-guess plans, so the open continues: refusing to
/// open a repository because an optional maintenance refresh lost a race for
/// the write lock would be worse than the cliff it was trying to fix. The
/// evidence goes through the same profiling channel as the build and
/// collection hooks (`BIFROST_TIMING=1`), success and failure alike.
///
/// Returns whether this open repaired the statistics.
fn repair_planner_statistics_on_open(conn: &Connection) -> bool {
    match brokk_bifrost_core::cache_gc::repair_planner_statistics_on_open(conn) {
        Ok(None) => false,
        Ok(Some(evidence)) => {
            crate::profiling::note_with(|| {
                format!(
                    "store.planner_statistics repaired on open: {:.1} ms, {} sqlite_stat1 rows, tables {:?}",
                    evidence.elapsed.as_secs_f64() * 1000.0,
                    evidence.stat1_rows,
                    evidence.analyzed_tables
                )
            });
            true
        }
        Err(error) => {
            crate::profiling::note_with(|| {
                format!("store.planner_statistics repair on open failed: {error}")
            });
            false
        }
    }
}

#[doc(hidden)]
pub struct PersistentWriter {
    reconciled_resolution_epochs: Arc<ReconciledResolutionEpochs>,
    conn_key: usize,
    withdrawal_epoch: Arc<AtomicU64>,
    write_epoch: Arc<WriteEpochState>,
    rust_resolution_epoch: Arc<RustResolutionEpochs>,
    summary_pass_gate: Arc<super::unit_summaries::SummaryPassGate>,
    registry_key: PathBuf,
    reader_source: PathBuf,
    foreground: Arc<ForegroundStoreWork>,
    planner_statistics: Arc<Mutex<super::planner_statistics::LoadedPlannerStatistics>>,
    sender: Mutex<Option<SyncSender<WriterMessage>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Test-only observation of the actor entering and leaving its receive
    /// wait. A test that needs to measure an idle interval waits for the
    /// actor to reach the wait instead of assuming it got there while the
    /// test slept.
    #[cfg(test)]
    idle_wait: Arc<IdleWaitSignal>,
    #[cfg(any(test, feature = "test-support"))]
    execute_submissions: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    repair_submissions: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    repair_transactions: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    test_id: usize,
    /// Whether opening this writer's connection repaired the store's planner
    /// statistics. Tests read the store's own value: a process-wide count
    /// moves with every other test that opens a store concurrently (#14755).
    #[cfg(any(test, feature = "test-support"))]
    repaired_planner_statistics_on_open: bool,
}

#[cfg(test)]
#[derive(Default)]
struct IdleWaitSignal {
    state: Mutex<IdleWaitState>,
    changed: std::sync::Condvar,
}

#[cfg(test)]
#[derive(Default)]
struct IdleWaitState {
    completed_jobs: u64,
    waiting: bool,
}

#[cfg(test)]
impl IdleWaitSignal {
    fn enter_wait(&self) {
        let mut state = self.state.lock().expect("idle wait signal poisoned");
        state.waiting = true;
        self.changed.notify_all();
    }

    fn leave_wait(&self) {
        self.state
            .lock()
            .expect("idle wait signal poisoned")
            .waiting = false;
    }

    fn record_completed_job(&self) {
        let mut state = self.state.lock().expect("idle wait signal poisoned");
        state.completed_jobs += 1;
        self.changed.notify_all();
    }

    fn wait_for_completed_jobs_to_wait(&self, completed_jobs: u64) {
        let mut state = self.state.lock().expect("idle wait signal poisoned");
        while state.completed_jobs < completed_jobs || !state.waiting {
            state = self.changed.wait(state).expect("idle wait signal poisoned");
        }
    }
}

impl PersistentWriter {
    fn spawn(
        registry_key: PathBuf,
        reader_source: PathBuf,
        mut conn: Connection,
        initial_statistics: super::planner_statistics::LoadedPlannerStatistics,
    ) -> Result<Self, StoreError> {
        let conn_key = super::candidate_isolation::conn_key(&conn);
        let (sender, receiver) = sync_channel::<WriterMessage>(WRITER_QUEUE_CAPACITY);
        let thread_path = registry_key.clone();
        let foreground = ForegroundStoreWork::for_store(registry_key.clone());
        let thread_foreground = Arc::clone(&foreground);
        let planner_statistics = Arc::new(Mutex::new(initial_statistics));
        let thread_planner_statistics = Arc::clone(&planner_statistics);
        let write_epoch = Arc::new(WriteEpochState::default());
        let repair_write_epoch = Arc::clone(&write_epoch);
        #[cfg(test)]
        let idle_wait = Arc::new(IdleWaitSignal::default());
        #[cfg(test)]
        let thread_idle_wait = Arc::clone(&idle_wait);
        #[cfg(any(test, feature = "test-support"))]
        let repair_transactions = Arc::new(AtomicUsize::new(0));
        #[cfg(any(test, feature = "test-support"))]
        let thread_repair_transactions = Arc::clone(&repair_transactions);
        let thread = std::thread::Builder::new()
            .name("bifrost-analyzer-writer".to_string())
            .spawn(move || {
                ON_ANALYZER_WRITER_THREAD.with(|active| active.set(true));
                conn.wal_hook(Some(actor_wal_hook));
                let mut pending = VecDeque::new();
                let mut loaded_statistics_epoch = 0;
                loop {
                    let queued = match pending.pop_front() {
                        Some(message) => Ok(message),
                        None => receiver.try_recv(),
                    };
                    let message = match queued {
                        Ok(message) => message,
                        Err(TryRecvError::Disconnected) => break,
                        Err(TryRecvError::Empty) => {
                            if actor_wal_checkpoint_due() {
                                let quiet = std::time::Instant::now();
                                let received = receiver.recv_timeout(ACTOR_QUIET_BEFORE_CHECKPOINT);
                                attribution::record_idle(quiet.elapsed());
                                match received {
                                    Ok(message) => {
                                        pending.push_back(message);
                                        continue;
                                    }
                                    Err(RecvTimeoutError::Disconnected) => break,
                                    // Back to the top: a checkpoint a reader cut
                                    // short stays due and waits another interval.
                                    Err(RecvTimeoutError::Timeout) => {
                                        checkpoint_quiet_actor_wal(&conn);
                                        continue;
                                    }
                                }
                            }
                            let idle = std::time::Instant::now();
                            #[cfg(test)]
                            thread_idle_wait.enter_wait();
                            let received = receiver.recv();
                            #[cfg(test)]
                            thread_idle_wait.leave_wait();
                            attribution::record_idle(idle.elapsed());
                            match received {
                                Ok(message) => message,
                                Err(_) => break,
                            }
                        }
                    };
                    let busy = std::time::Instant::now();
                    let statistics_epoch = thread_foreground.planner_statistics_epoch();
                    if loaded_statistics_epoch != statistics_epoch {
                        match super::planner_statistics::reload_writer_planner_statistics(
                            &mut conn,
                            &thread_planner_statistics,
                        ) {
                            Ok(()) => loaded_statistics_epoch = statistics_epoch,
                            Err(error) => crate::profiling::note_with(|| {
                                format!("store.planner_statistics writer reload failed: {error}")
                            }),
                        }
                    }
                    match message {
                        WriterMessage::Execute(job) => job(&mut conn),
                        WriterMessage::Repair(first) => {
                            let mut batch = RepairBatch::new(first);
                            loop {
                                match receiver.try_recv() {
                                    Ok(WriterMessage::Repair(request)) => {
                                        if let Err(request) = batch.try_push(request) {
                                            pending.push_back(WriterMessage::Repair(request));
                                            break;
                                        }
                                    }
                                    Ok(message @ WriterMessage::Execute(_)) => {
                                        pending.push_back(message);
                                        break;
                                    }
                                    Err(TryRecvError::Empty) => break,
                                    Err(TryRecvError::Disconnected) => break,
                                }
                            }
                            let transactions = batch.persist(&mut conn, &repair_write_epoch);
                            #[cfg(any(test, feature = "test-support"))]
                            thread_repair_transactions.fetch_add(transactions, Ordering::SeqCst);
                            #[cfg(not(any(test, feature = "test-support")))]
                            let _ = transactions;
                        }
                    }
                    attribution::record_job(busy.elapsed());
                    #[cfg(test)]
                    thread_idle_wait.record_completed_job();
                }
                match brokk_bifrost_core::cache_db::checkpoint_wal_for_close(&conn) {
                    // A reader that still holds a snapshot defers truncation;
                    // the next checkpoint truncates the WAL. That is a normal
                    // outcome, not a diagnostic, so it must not reach stderr,
                    // which CLI hosts reserve for their own failure line.
                    Ok(
                        brokk_bifrost_core::cache_db::CloseCheckpoint::Complete
                        | brokk_bifrost_core::cache_db::CloseCheckpoint::Deferred { .. },
                    ) => {}
                    Err(error) => {
                        panic!("persistent analyzer writer close checkpoint failed: {error}");
                    }
                }
                ON_ANALYZER_WRITER_THREAD.with(|active| active.set(false));
            })
            .map_err(|error| {
                StoreError::new(format!(
                    "starting analyzer writer for {}: {error}",
                    thread_path.display()
                ))
            })?;
        let rust_resolution_epoch = Arc::new(RustResolutionEpochs::with_wait_state(&write_epoch));
        register_rust_resolution_epoch(conn_key, &rust_resolution_epoch);
        Ok(Self {
            reconciled_resolution_epochs: Arc::default(),
            conn_key,
            withdrawal_epoch: Arc::new(AtomicU64::new(0)),
            write_epoch,
            rust_resolution_epoch,
            summary_pass_gate: Arc::new(super::unit_summaries::SummaryPassGate::persistent(
                &reader_source,
            )),
            foreground,
            registry_key,
            reader_source,
            planner_statistics,
            sender: Mutex::new(Some(sender)),
            thread: Mutex::new(Some(thread)),
            #[cfg(test)]
            idle_wait,
            #[cfg(any(test, feature = "test-support"))]
            execute_submissions: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            repair_submissions: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            repair_transactions,
            #[cfg(any(test, feature = "test-support"))]
            test_id: NEXT_WRITER_ID.fetch_add(1, Ordering::SeqCst),
            #[cfg(any(test, feature = "test-support"))]
            repaired_planner_statistics_on_open: false,
        })
    }

    fn execute<T, F>(&self, job: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> T + Send + 'static,
    {
        #[cfg(any(test, feature = "test-support"))]
        self.write_epoch
            .readiness_writer_entries
            .fetch_add(1, Ordering::Relaxed);
        let _foreground = self.foreground.register();
        self.submit(job)
    }

    fn submit<T, F>(&self, job: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> T + Send + 'static,
    {
        ON_ANALYZER_WRITER_THREAD.with(|active| {
            assert!(
                !active.get(),
                "analyzer writer jobs must not synchronously submit another writer job"
            );
        });
        let (reply_tx, reply_rx) = sync_channel::<Result<T, Box<dyn Any + Send>>>(1);
        let candidate = super::candidate_isolation::current_candidate_read_owner();
        let write_epoch = Arc::clone(&self.write_epoch);
        let envelope: WriterJob = Box::new(move |conn| {
            let outcome = {
                let _candidate = candidate
                    .map(brokk_bifrost_core::analyzer::carried_context::push_candidate_publication);
                let _write = PublicationWriteEpoch::begin(&write_epoch);
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(conn)))
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                super::sealed_families::check();
                outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            }));
            if reply_tx.send(outcome).is_err() {
                eprintln!("persistent analyzer writer execute caller dropped its reply channel");
            }
        });
        let sender = self
            .sender
            .lock()
            .expect("persistent analyzer writer sender poisoned")
            .as_ref()
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "persistent analyzer writer is closed for {}",
                    self.registry_key.display()
                )
            });
        #[cfg(any(test, feature = "test-support"))]
        self.execute_submissions.fetch_add(1, Ordering::SeqCst);
        sender
            .send(WriterMessage::Execute(envelope))
            .unwrap_or_else(|_| {
                panic!(
                    "persistent analyzer writer disconnected for {}",
                    self.registry_key.display()
                )
            });
        match reply_rx.recv() {
            Ok(Ok(value)) => value,
            Ok(Err(payload)) => std::panic::resume_unwind(payload),
            Err(_) => panic!(
                "persistent analyzer writer dropped a reply for {}",
                self.registry_key.display()
            ),
        }
    }

    fn repair_prepared_blob_rows(
        &self,
        prepared: PreparedParsedBlobRows,
        counters: PreparedWriteCounters,
    ) -> Result<(), StoreError> {
        let _foreground = self.foreground.register();
        let (reply, result) = sync_channel(1);
        let sender = self
            .sender
            .lock()
            .expect("persistent analyzer writer sender poisoned")
            .as_ref()
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "persistent analyzer writer is closed for {}",
                    self.registry_key.display()
                )
            });
        sender
            .send(WriterMessage::Repair(Box::new(RepairRequest {
                prepared,
                counters,
                reply,
            })))
            .unwrap_or_else(|_| {
                panic!(
                    "persistent analyzer writer disconnected for {}",
                    self.registry_key.display()
                )
            });
        #[cfg(any(test, feature = "test-support"))]
        self.repair_submissions.fetch_add(1, Ordering::SeqCst);
        result.recv().unwrap_or_else(|_| {
            panic!(
                "persistent analyzer writer dropped a repair reply for {}",
                self.registry_key.display()
            )
        })
    }
}

struct RepairBatch {
    groups: Vec<RepairGroup>,
    by_key: HashMap<(BlobKey, GenerationId), usize>,
    generations_by_blob: HashMap<BlobKey, GenerationId>,
    accepted_requests: usize,
    fragments: usize,
    rows: usize,
    bytes: usize,
    counters: PreparedWriteCounters,
}

impl RepairBatch {
    fn new(first: Box<RepairRequest>) -> Self {
        let first = *first;
        let fragments = first.prepared.fragment_count();
        let rows = first.prepared.mutation_logical_rows();
        let bytes = first.prepared.mutation_payload_bytes();
        let key = repair_key(&first.prepared);
        let blob_key = key.0.clone();
        let mut by_key = HashMap::new();
        by_key.insert(key.clone(), 0);
        let mut generations_by_blob = HashMap::new();
        let mut fragment_generations = Vec::with_capacity(first.prepared.fragment_count());
        first
            .prepared
            .append_fragment_generations(&mut fragment_generations);
        for (blob_key, generation) in fragment_generations {
            let previous = generations_by_blob.insert(blob_key, generation);
            assert!(
                previous.is_none_or(|previous| previous == generation),
                "one prepared envelope must use one generation per physical blob key"
            );
        }
        debug_assert_eq!(generations_by_blob.get(&blob_key), Some(&key.1));
        Self {
            groups: vec![RepairGroup {
                prepared: first.prepared,
                replies: vec![first.reply],
                conflict: None,
            }],
            by_key,
            generations_by_blob,
            accepted_requests: 1,
            fragments,
            rows,
            bytes,
            counters: first.counters,
        }
    }

    fn try_push(&mut self, request: Box<RepairRequest>) -> Result<(), Box<RepairRequest>> {
        let limits = PersistBatchTargets::PRODUCTION;
        if self.accepted_requests >= limits.max_blobs {
            return Err(request);
        }
        let key = repair_key(&request.prepared);
        let mut fragment_generations = Vec::with_capacity(request.prepared.fragment_count());
        request
            .prepared
            .append_fragment_generations(&mut fragment_generations);
        for (blob_key, generation) in &fragment_generations {
            if self
                .generations_by_blob
                .get(blob_key)
                .is_some_and(|current| current != generation)
            {
                return Err(request);
            }
        }
        if let Some(&group) = self.by_key.get(&key) {
            let group = &mut self.groups[group];
            if group.conflict.is_some() {
                group.replies.push(request.reply);
                self.accepted_requests = self.accepted_requests.saturating_add(1);
                return Ok(());
            }
            let Some((added_fragments, added_rows, added_bytes)) = group
                .prepared
                .compatible_persistence_envelope_addition_cost(&request.prepared)
            else {
                group.conflict = Some(StoreError::new(format!(
                    "conflicting prepared repair envelopes for {:?}",
                    key
                )));
                group.replies.push(request.reply);
                self.accepted_requests = self.accepted_requests.saturating_add(1);
                return Ok(());
            };
            if added_fragments > 0
                && (self.fragments.saturating_add(added_fragments) > limits.max_blobs
                    || self.rows.saturating_add(added_rows) > limits.max_rows
                    || self.bytes.saturating_add(added_bytes) > limits.max_payload_bytes)
            {
                return Err(request);
            }
            let RepairRequest {
                prepared,
                counters: _,
                reply,
            } = *request;
            let merged = group
                .prepared
                .merge_compatible_persistence_envelope(prepared);
            debug_assert_eq!(merged, (added_fragments, added_rows, added_bytes));
            self.fragments = self.fragments.saturating_add(added_fragments);
            self.rows = self.rows.saturating_add(added_rows);
            self.bytes = self.bytes.saturating_add(added_bytes);
            for (blob_key, generation) in fragment_generations {
                self.generations_by_blob
                    .entry(blob_key)
                    .or_insert(generation);
            }
            group.replies.push(reply);
            self.accepted_requests = self.accepted_requests.saturating_add(1);
            return Ok(());
        }

        let fragments = request.prepared.fragment_count();
        let rows = request.prepared.mutation_logical_rows();
        let bytes = request.prepared.mutation_payload_bytes();
        if self.fragments.saturating_add(fragments) > limits.max_blobs
            || self.rows.saturating_add(rows) > limits.max_rows
            || self.bytes.saturating_add(bytes) > limits.max_payload_bytes
        {
            return Err(request);
        }

        let group = self.groups.len();
        self.by_key.insert(key.clone(), group);
        for (blob_key, generation) in fragment_generations {
            self.generations_by_blob.insert(blob_key, generation);
        }
        self.groups.push(RepairGroup {
            prepared: request.prepared,
            replies: vec![request.reply],
            conflict: None,
        });
        self.fragments = self.fragments.saturating_add(fragments);
        self.accepted_requests = self.accepted_requests.saturating_add(1);
        self.rows = self.rows.saturating_add(rows);
        self.bytes = self.bytes.saturating_add(bytes);
        Ok(())
    }

    fn persist(self, conn: &mut Connection, write_epoch: &WriteEpochState) -> usize {
        let mut prepared = Vec::with_capacity(self.groups.len());
        let mut grouped_replies = Vec::with_capacity(self.groups.len());
        for group in self.groups {
            if let Some(error) = group.conflict {
                for reply in group.replies {
                    send_repair_reply(reply, Err(error.clone()));
                }
            } else {
                prepared.push(group.prepared);
                grouped_replies.push(group.replies);
            }
        }
        if prepared.is_empty() {
            return 0;
        }
        let (outcomes, stats) = {
            let _write = PublicationWriteEpoch::begin(write_epoch);
            super::source_publication::repair_prepared_blobs_on_connection(
                conn,
                prepared,
                self.counters,
                crate::CancellationToken::default(),
                PersistBatchTargets::PRODUCTION,
            )
        };
        assert_eq!(
            outcomes.len(),
            grouped_replies.len(),
            "each repair representative must retain its reply group"
        );
        for (outcome, replies) in outcomes.into_iter().zip(grouped_replies) {
            let result = outcome.error.map_or(Ok(()), Err);
            for reply in replies {
                send_repair_reply(reply, result.clone());
            }
        }
        stats.transactions
    }
}

fn send_repair_reply(reply: SyncSender<Result<(), StoreError>>, result: Result<(), StoreError>) {
    if let Err(error) = reply.send(result) {
        eprintln!(
            "persistent analyzer writer repair caller dropped its reply channel: {:?}",
            error.0
        );
    }
}

fn persist_one_repair(
    conn: &mut Connection,
    prepared: PreparedParsedBlobRows,
    counters: PreparedWriteCounters,
) -> Result<(), StoreError> {
    let (mut outcomes, _) = super::source_publication::repair_prepared_blobs_on_connection(
        conn,
        vec![prepared],
        counters,
        crate::CancellationToken::default(),
        PersistBatchTargets::PRODUCTION,
    );
    outcomes
        .pop()
        .expect("one prepared repair has one outcome")
        .error
        .map_or(Ok(()), Err)
}

fn repair_key(prepared: &PreparedParsedBlobRows) -> (BlobKey, GenerationId) {
    (prepared.key.clone(), prepared.generation)
}

impl Drop for PersistentWriter {
    fn drop(&mut self) {
        self.sender
            .get_mut()
            .expect("persistent analyzer writer sender poisoned")
            .take();
        if let Some(thread) = self
            .thread
            .get_mut()
            .expect("persistent analyzer writer thread lock poisoned")
            .take()
        {
            thread.join().unwrap_or_else(|payload| {
                std::panic::resume_unwind(payload);
            });
        }
    }
}

fn prepare_writer_cache_path(db_path: &Path) -> Result<PathBuf, StoreError> {
    let absolute = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| StoreError::new(format!("reading current directory: {error}")))?
            .join(db_path)
    };
    if absolute.file_name().is_none() {
        return Err(StoreError::new(format!(
            "analyzer cache path has no file name: {}",
            absolute.display()
        )));
    }
    // Prepare the directory before resolving the key, just as a cold open does.
    // Lexically collapsing a missing suffix can cross a symlink and select a
    // different database (missing/../link/../cache.db is one such path).
    // Reuse the unified opener's preflight, guarded layout preparation and
    // actionable permission errors before considering even a warm registry hit.
    crate::cache_db::prepare_unified_cache_path(&absolute).map_err(StoreError::new)
}

#[cfg(test)]
mod tests {
    #[test]
    fn independent_writer_guards_can_drop_out_of_order() {
        let first = super::WriteEpochState::default();
        let second = super::WriteEpochState::default();
        let first_guard = super::PublicationWriteEpoch::begin(&first);
        let second_guard = super::PublicationWriteEpoch::begin(&second);
        drop(first_guard);
        drop(second_guard);
    }
    use std::sync::mpsc::{TryRecvError, sync_channel};

    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::Connection;

    use super::StoreWriter;

    #[test]
    fn rust_resolution_epoch_is_shared_and_overlapping_writes_stay_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite");
        let (first, _) = StoreWriter::persistent(&path).unwrap();
        let (second, _) = StoreWriter::persistent(&path).unwrap();
        assert_eq!(first.rust_resolution_write_epoch(), Some(0));
        let one = first.enter_rust_resolution_write();
        assert_eq!(second.rust_resolution_write_epoch(), None);
        let two = second.enter_rust_resolution_write();
        drop(one);
        assert_eq!(first.rust_resolution_write_epoch(), None);
        drop(two);
        assert_eq!(first.rust_resolution_write_epoch(), Some(2));
        assert_eq!(second.rust_resolution_write_epoch(), Some(2));
        drop(second.enter_rust_resolution_write());
        assert_eq!(first.rust_resolution_write_epoch(), Some(4));
    }

    #[test]
    #[hardwon(
        "#3737: workspace-scoped Rust write epochs must isolate sibling workspaces while honoring global mutations and bounded pruning"
    )]
    fn rust_workspace_epochs_isolate_and_prune_safely() {
        let epochs = super::RustResolutionEpochs::default();
        let a = super::WorkspaceId("a".into());
        let b = super::WorkspaceId("b".into());
        {
            let _locked = epochs.workspaces.write().unwrap();
            assert_eq!(epochs.try_current_for_workspace(&a), None);
        }
        let before_a = epochs.current_for_workspace(&a);
        let before_b = epochs.current_for_workspace(&b);
        let any = epochs.current();
        drop(epochs.enter_workspace(&b));
        assert_ne!(epochs.current(), any);
        assert_eq!(epochs.current_for_workspace(&a), before_a);
        assert_ne!(epochs.current_for_workspace(&b), before_b);
        let a_epoch = epochs.current_for_workspace(&a);
        let b_epoch = epochs.current_for_workspace(&b);
        let global = epochs.enter_global();
        assert_eq!(epochs.current_for_workspace(&a), None);
        assert_eq!(epochs.current_for_workspace(&b), None);
        drop(global);
        assert_ne!(epochs.current_for_workspace(&a), a_epoch);
        assert_ne!(epochs.current_for_workspace(&b), b_epoch);
        let mut index = 0;
        while epochs.workspaces.read().unwrap().len() < 256 {
            drop(epochs.enter_workspace(&super::WorkspaceId(format!("idle-{index}"))));
            index += 1;
        }
        let before = epochs.current_for_workspace(&a);
        drop(epochs.enter_workspace(&super::WorkspaceId("new".into())));
        assert_ne!(epochs.current_for_workspace(&a), before);
        assert!(epochs.workspaces.read().unwrap().len() <= 256);
        let active = (0..256)
            .map(|index| epochs.enter_workspace(&super::WorkspaceId(format!("active-{index}"))))
            .collect::<Vec<_>>();
        let overflow = epochs.enter_workspace(&super::WorkspaceId("overflow".into()));
        assert_eq!(epochs.current_for_workspace(&a), None);
        assert_eq!(epochs.workspaces.read().unwrap().len(), 256);
        drop(overflow);
        drop(active);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#14669: creating a cache below a symlink gave GC and the writer different registry keys"
    )]
    fn cold_alias_store_uses_the_opened_path_for_writer_and_gc() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let path = real.join("new-cache").join("cache.sqlite");
        let (super::StoreWriter::Persistent(first), _) =
            StoreWriter::persistent(&alias.join("new-cache").join("cache.sqlite")).unwrap()
        else {
            panic!("expected a persistent writer");
        };
        let (super::StoreWriter::Persistent(second), _) = StoreWriter::persistent(&path).unwrap()
        else {
            panic!("expected a persistent writer");
        };
        let work = super::ForegroundStoreWork::for_store(
            super::analyzer_cache_registry_key(&path).unwrap(),
        );
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        assert!(std::sync::Arc::ptr_eq(&first.foreground, &work));
    }

    #[cfg(test)]
    #[test]
    fn persistent_stores_for_one_path_share_one_actor() {
        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("cache.db");
        let (first, _) = StoreWriter::persistent(&db).unwrap();
        let (second, _) = StoreWriter::persistent(&db).unwrap();
        assert_eq!(first.identity(), second.identity());

        let (entered_tx, entered_rx) = sync_channel(1);
        let (release_tx, release_rx) = sync_channel(1);
        let blocker = std::thread::spawn(move || {
            first.execute(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
        });
        entered_rx.recv().unwrap();

        let (completed_tx, completed_rx) = sync_channel(1);
        let follower = std::thread::spawn(move || {
            second.execute(move |_| completed_tx.send(()).unwrap());
        });
        assert_eq!(completed_rx.try_recv(), Err(TryRecvError::Empty));
        release_tx.send(()).unwrap();
        completed_rx.recv().unwrap();
        blocker.join().unwrap();
        follower.join().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: permitted aliases share the writer and forbidden symlinks reject warm and cold"
    )]
    fn persistent_database_aliases_share_the_writer_and_pass_gate() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("cache.db");
        let (first, _) = StoreWriter::persistent(&path).unwrap();
        let (spelled, _) =
            StoreWriter::persistent(&temp.path().join(".").join("cache.db")).unwrap();
        assert_eq!(first.identity(), spelled.identity());
        assert!(std::sync::Arc::ptr_eq(
            &first.summary_pass_gate(),
            &spelled.summary_pass_gate()
        ));
        #[cfg(unix)]
        {
            let real_directory = temp.path().join("real-directory");
            std::fs::create_dir(&real_directory).unwrap();
            let linked_directory = temp.path().join("linked-directory");
            std::os::unix::fs::symlink(&real_directory, &linked_directory).unwrap();
            let (created, _) =
                StoreWriter::persistent(&linked_directory.join("missing/nested/cache.db")).unwrap();
            let (reopened, _) =
                StoreWriter::persistent(&real_directory.join("missing/nested/cache.db")).unwrap();
            assert_eq!(created.identity(), reopened.identity());
            assert!(std::sync::Arc::ptr_eq(
                &created.summary_pass_gate(),
                &reopened.summary_pass_gate()
            ));
            let alias = temp.path().join("alias.db");
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            // A database-file symlink is forbidden on both warm and cold opens.
            let warm = StoreWriter::persistent(&alias)
                .err()
                .expect("warm symlink rejection");
            assert!(
                warm.to_string().contains("cache database symlink"),
                "{warm}"
            );
            drop(spelled);
            drop(first);
            let cold = StoreWriter::persistent(&alias)
                .err()
                .expect("cold symlink rejection");
            assert_eq!(warm.to_string(), cold.to_string());
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: missing ancestors must not collapse parent components across unresolved symlinks"
    )]
    fn persistent_database_missing_ancestor_preserves_symlink_parent_resolution() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        std::fs::create_dir_all(base.join("other/sub")).unwrap();
        std::os::unix::fs::symlink(base.join("other/sub"), base.join("link")).unwrap();
        let (first, _) = StoreWriter::persistent(&base.join("cache.db")).unwrap();
        first.execute(|conn| {
            conn.execute_batch(
                "CREATE TABLE path_probe(value TEXT); INSERT INTO path_probe VALUES ('base')",
            )
            .unwrap();
        });
        let alias = base.join("missing/../link/../cache.db");
        let (resolved, reader_source) = StoreWriter::persistent(&alias).unwrap();
        assert_ne!(
            first.identity(),
            resolved.identity(),
            "distinct physical databases"
        );
        assert_eq!(
            reader_source,
            base.join("other/cache.db").canonicalize().unwrap()
        );
        resolved.execute(|conn| {
            conn.execute_batch(
                "CREATE TABLE path_probe(value TEXT); INSERT INTO path_probe VALUES ('other')",
            )
            .unwrap();
        });
        let (other, _) = StoreWriter::persistent(&base.join("other/cache.db")).unwrap();
        assert_eq!(resolved.identity(), other.identity());
        assert_eq!(
            first.execute(|conn| conn
                .query_row("SELECT value FROM path_probe", [], |row| row
                    .get::<_, String>(0))
                .unwrap()),
            "base"
        );
        assert_eq!(
            other.execute(|conn| conn
                .query_row("SELECT value FROM path_probe", [], |row| row
                    .get::<_, String>(0))
                .unwrap()),
            "other"
        );
        drop(resolved);
        drop(other);
        let (_, cold_source) = StoreWriter::persistent(&alias).unwrap();
        assert_eq!(
            reader_source, cold_source,
            "warm and cold opens resolve identically"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: writer registry preparation must preserve actionable cache permission errors"
    )]
    fn persistent_writer_preserves_cache_permission_diagnostics() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let db = workspace
            .join(".bifrost/cache")
            .join(crate::cache_db::cache_db_file_name());
        std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o555)).unwrap();
        let probe = workspace.join("permission-probe");
        if std::fs::File::create(&probe).is_ok() {
            std::fs::remove_file(probe).unwrap();
            std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!("skipping injected write denial: this process bypasses mode bits");
            return;
        }
        let expected = crate::cache_db::open_unified_connection(&db).expect_err("core denial");
        let actual = StoreWriter::persistent(&db)
            .err()
            .expect("writer denial")
            .to_string();
        std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            expected.contains("elevated filesystem permissions"),
            "{expected}"
        );
        assert_eq!(actual, expected);
        assert!(
            !workspace.join(".bifrost").exists(),
            "no partial cache tree"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: a failed warm validation must not close a raw descriptor and release SQLite locks"
    )]
    fn persistent_writer_failed_validation_keeps_sqlite_lock() {
        const CHILD_PATH: &str = "BIFROST_M5_WRITER_LOCK_PROBE";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let conn = rusqlite::Connection::open(path).unwrap();
            conn.busy_timeout(std::time::Duration::ZERO).unwrap();
            let error = conn
                .execute_batch("BEGIN IMMEDIATE")
                .expect_err("parent SQLite connection must retain its reserved lock");
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("workspace/.bifrost/cache");
        let db = directory.join(crate::cache_db::cache_db_file_name());
        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        writer
            .execute_fixture(|conn| {
                conn.execute_batch("PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE")
            })
            .unwrap();
        let probe = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "analyzer::store::writer::tests::persistent_writer_failed_validation_keeps_sqlite_lock", "--nocapture"])
                .env(CHILD_PATH, &db)
                .output().unwrap()
        };
        let before = probe();
        assert!(
            before.status.success(),
            "lock must be held before validation: {before:?}"
        );
        std::fs::write(directory.join(".gitignore"), "invalid ignore content\n").unwrap();
        let error = StoreWriter::persistent(&db)
            .err()
            .expect("invalid cache layout must reject");
        assert!(error.to_string().contains("ignore"), "{error}");
        let after = probe();
        writer
            .execute_fixture(|conn| conn.execute_batch("ROLLBACK"))
            .unwrap();
        assert!(
            after.status.success(),
            "failed validation must preserve the live SQLite lock: {after:?}"
        );
    }

    #[cfg(test)]
    #[test]
    fn different_cache_paths_have_independent_actors() {
        let temp = tempfile::TempDir::new().unwrap();
        let (first, _) = StoreWriter::persistent(&temp.path().join("a.db")).unwrap();
        let (second, _) = StoreWriter::persistent(&temp.path().join("b.db")).unwrap();
        assert_ne!(first.identity(), second.identity());

        let (entered_tx, entered_rx) = sync_channel(1);
        let (release_tx, release_rx) = sync_channel(1);
        let blocker = std::thread::spawn(move || {
            first.execute(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
        });
        entered_rx.recv().unwrap();

        let (completed_tx, completed_rx) = sync_channel(1);
        second.execute(move |_| completed_tx.send(()).unwrap());
        completed_rx.recv().unwrap();
        release_tx.send(()).unwrap();
        blocker.join().unwrap();
    }

    #[cfg(test)]
    #[test]
    fn panicking_caller_does_not_kill_shared_actor() {
        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("cache.db");
        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            writer.execute::<(), _>(|_| panic!("injected writer job panic"));
        }));
        assert!(panic.is_err());
        assert_eq!(writer.execute(|_| 42), 42);
    }

    #[cfg(test)]
    #[test]
    fn dropping_the_last_handle_stops_the_actor_before_reopen() {
        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("cache.db");
        let first_id = {
            let (writer, _) = StoreWriter::persistent(&db).unwrap();
            writer.execute(|conn| {
                conn.execute(
                    "INSERT INTO blobs(blob_oid, lang, generation)
                     VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0)",
                    [],
                )
                .unwrap();
            });
            writer.identity()
        };
        let wal_len = match std::fs::metadata(brokk_bifrost_core::cache_db::store_file_with_suffix(
            &db, "-wal",
        )) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => panic!("read checkpointed WAL metadata: {error}"),
        };
        assert_eq!(wal_len, 0);

        let (reopened, _) = StoreWriter::persistent(&db).unwrap();
        assert_ne!(first_id, reopened.identity());
        assert_eq!(reopened.execute(|_| 42), 42);
    }

    #[cfg(test)]
    #[test]
    fn active_reader_survives_writer_close_and_later_close_truncates() {
        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("busy-close.db");
        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        writer.execute(|conn| {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation)
                 VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0)",
                [],
            )
            .unwrap();
            brokk_bifrost_core::cache_db::checkpoint_wal_for_close(conn).unwrap();
        });
        let reader = brokk_bifrost_core::cache_db::open_readonly_connection(&db).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        writer.execute(|conn| {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation)
                 VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'rust', 0)",
                [],
            )
            .unwrap();
        });

        drop(writer);
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1,
            "the external reader keeps its snapshot across writer shutdown"
        );
        reader.execute_batch("ROLLBACK").unwrap();
        let (reopened, _) = StoreWriter::persistent(&db).unwrap();
        assert_eq!(
            reopened.execute(|conn| conn
                .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap()),
            2,
            "both committed writes survive the deferred checkpoint"
        );
        reopened.execute(|conn| {
            assert_eq!(
                brokk_bifrost_core::cache_db::checkpoint_wal_for_close(conn).unwrap(),
                brokk_bifrost_core::cache_db::CloseCheckpoint::Complete
            );
        });
        assert_eq!(
            std::fs::metadata(brokk_bifrost_core::cache_db::store_file_with_suffix(
                &db, "-wal"
            ))
            .unwrap()
            .len(),
            0
        );
    }

    #[cfg(test)]
    #[test]
    fn bulk_commits_defer_the_checkpoint_until_the_actor_is_quiet() {
        // `mxFrame` and `nBackfill` from the WAL index header (SQLite's
        // `WalIndexHdr` and `WalCkptInfo`), in native byte order. Read only
        // ahead of the lock bytes at offset 120, which Windows locks
        // mandatorily.
        fn wal_index(db: &std::path::Path) -> (u32, u32) {
            use std::io::Read;
            let mut header = [0u8; 100];
            std::fs::File::open(brokk_bifrost_core::cache_db::store_file_with_suffix(
                db, "-shm",
            ))
            .unwrap()
            .read_exact(&mut header)
            .unwrap();
            let word = |at: usize| u32::from_ne_bytes(header[at..at + 4].try_into().unwrap());
            (word(16), word(96))
        }

        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("bulk-wal.db");
        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        // A reader whose snapshot predates the burst keeps every burst frame
        // out of the database file until it finishes.
        let reader = brokk_bifrost_core::cache_db::open_readonly_connection(&db).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        reader
            .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
            .unwrap();
        let rows = super::ACTOR_IDLE_CHECKPOINT_FRAMES + 500;
        let committed = {
            let db = db.clone();
            writer.execute(move |conn| {
                conn.execute_batch("CREATE TABLE wal_burst(payload BLOB)")
                    .unwrap();
                conn.execute(
                    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                     INSERT INTO wal_burst SELECT zeroblob(30000) FROM n",
                    [rows],
                )
                .unwrap();
                wal_index(&db)
            })
        };
        let (frames, backfilled) = committed;
        assert!(
            frames >= super::ACTOR_IDLE_CHECKPOINT_FRAMES as u32
                && frames < super::ACTOR_INLINE_CHECKPOINT_FRAMES as u32,
            "the burst lands between the two thresholds: {frames} frames"
        );
        assert_eq!(
            backfilled, 0,
            "a commit below the inline threshold leaves its frames for the quiet checkpoint"
        );

        // The quiet checkpoint runs, but cannot pass the reader's snapshot.
        std::thread::sleep(2 * super::ACTOR_QUIET_BEFORE_CHECKPOINT);
        let (_, pinned) = wal_index(&db);
        assert!(
            pinned < frames,
            "the reader pins the burst: {pinned} of {frames}"
        );

        // Once the reader finishes, a later quiet interval retries, and a new
        // reader finds the WAL backfilled without another commit.
        reader.execute_batch("ROLLBACK").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let backfilled_after = loop {
            let (frames_after, backfilled_after) = wal_index(&db);
            assert_eq!(frames_after, frames, "nothing else committed");
            if backfilled_after == frames || std::time::Instant::now() > deadline {
                break backfilled_after;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        assert_eq!(
            backfilled_after, frames,
            "the quiet actor backfilled the whole WAL once the reader finished"
        );
    }

    #[cfg(test)]
    #[test]
    fn persistent_store_open_repairs_missing_planner_statistics() {
        let _guard = brokk_bifrost_core::cache_gc::planner_statistics_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("statistics.db");
        {
            let conn = crate::cache_db::open_unified_connection(&db).unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation)
                 VALUES('3333333333333333333333333333333333333333', 'rust', 0)",
                [],
            )
            .unwrap();
            conn.execute_batch("DROP TABLE IF EXISTS sqlite_stat1;")
                .unwrap();
        }

        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        assert!(writer.execute(|conn| {
            brokk_bifrost_core::cache_gc::planner_statistics_row_count(conn).unwrap() > 0
        }));
    }

    #[test]
    #[hardwon("#14669: a core GC refresh must reach the writer even when store GC yields")]
    fn persistent_writer_reloads_statistics_before_its_next_job() {
        use brokk_bifrost_core::cache_gc::{
            GcCompletion, maybe_gc_with_store_sweep, planner_statistics_enabled,
            planner_statistics_test_lock, set_tuning_for_test,
        };
        let _statistics = planner_statistics_test_lock().lock().unwrap();
        let _tuning = set_tuning_for_test(0, 0);
        if !planner_statistics_enabled() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
        let db = temp.path().join("statistics.db");
        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        writer.execute_fixture(|conn| {
            conn.execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES
                   (1, printf('%040x', 1), 'rust'), (2, printf('%040x', 2), 'rust');
                 INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'rust', 0, 1);
                 INSERT INTO workspace_heads VALUES(printf('%064x', 1), 'rust', 0, 1);
                 INSERT INTO workspace_resolution_content_roots
                   VALUES(printf('%064x', 1), 'rust', 0, 1, 2);
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 100
                 ) INSERT INTO code_units(
                   blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
                   synthetic, is_type_alias, in_declarations, in_definition_lookup
                 ) SELECT 2, 'rust', id, 0, 'same', printf('probe-%d', id), printf('%d', id),
                          0, 0, 1, 1 FROM ids;
                 PRAGMA analysis_limit = 1000;
                 ANALYZE code_units;
                 UPDATE sqlite_stat1 SET stat = '100 1 1 1' WHERE idx = 'idx_code_units_lang_short_name';
                 UPDATE sqlite_stat1 SET stat = '100 100 100 100'
                   WHERE idx = 'idx_code_units_lang_identifier';
                 ANALYZE sqlite_schema;",
            )
            .unwrap();
        });
        let plan = |conn: &mut Connection| {
            conn.prepare_cached(
                "EXPLAIN QUERY PLAN SELECT content_qualifier FROM code_units
                 WHERE lang = 'rust' AND short_name = 'same' AND identifier = 'probe-1'",
            )
            .unwrap()
            .query_row([], |row| row.get::<_, String>(3))
            .unwrap()
        };
        let initial = writer.execute(plan);
        assert!(
            initial.contains("USING INDEX idx_code_units_lang_short_name"),
            "setup pins the short-name plan before collection: {initial}"
        );
        let result =
            maybe_gc_with_store_sweep(&db, &repo, &root, None, |_, _| Ok(GcCompletion::Yielded))
                .unwrap();
        assert_eq!(result.analyzer_dropped, 1);
        let refreshed = writer.execute(plan);
        assert!(
            refreshed.contains("USING INDEX idx_code_units_lang_identifier"),
            "the writer must choose the more selective identifier after ANALYZE: {refreshed}"
        );
    }

    #[test]
    #[hardwon(
        "#14669: the writer's statistics reload took the SQLite writer lock and stalled its queue"
    )]
    fn writer_statistics_reload_does_not_wait_for_another_writer() {
        let temp = tempfile::TempDir::new().unwrap();
        let db = temp.path().join("reload.db");
        let (writer, _) = StoreWriter::persistent(&db).unwrap();
        writer.execute(|_| ());
        let other = Connection::open(&db).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        brokk_bifrost_core::cache_gc::ForegroundStoreWork::for_store(
            brokk_bifrost_core::cache_gc::analyzer_cache_registry_key(&db).unwrap(),
        )
        .planner_statistics_refreshed();
        // The writer connection waits up to its 120-second busy timeout for a
        // lock. A reload that needed one would hold this read job that long.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let value: i64 =
                writer.execute(|conn| conn.query_row("SELECT 1", [], |row| row.get(0)).unwrap());
            sender.send(value).unwrap();
        });
        let value = receiver.recv_timeout(std::time::Duration::from_secs(60));
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(value, Ok(1));
    }

    /// Writer attribution separates time the actor spent running jobs from
    /// time it spent waiting for one. The counters are process-global and
    /// other tests run writers concurrently, so only lower bounds hold.
    ///
    /// The actor's idle clock starts only after it replies to a job and
    /// records it, so a client-side sleep can begin before the measured idle
    /// interval. Wait for the actor to enter its receive wait before sleeping,
    /// so a late-scheduled actor cannot shorten the interval below `WAIT`.
    #[test]
    #[hardwon("#15136: a client-side sleep could begin before the writer actor's idle clock")]
    fn writer_attribution_counts_busy_jobs_and_idle_waits() {
        const JOB: std::time::Duration = std::time::Duration::from_millis(40);
        const WAIT: std::time::Duration = std::time::Duration::from_millis(60);
        let temp = tempfile::TempDir::new().unwrap();
        let (writer, _) = StoreWriter::persistent(&temp.path().join("attribution.db")).unwrap();
        let StoreWriter::Persistent(actor) = &writer else {
            panic!("a persisted store must use the writer actor");
        };
        writer.execute(|_| ());

        let before = super::attribution::snapshot();
        writer.execute(move |_| std::thread::sleep(JOB));
        actor.idle_wait.wait_for_completed_jobs_to_wait(2);
        std::thread::sleep(WAIT);
        writer.execute(move |_| std::thread::sleep(JOB));
        // The actor records a job's busy time after replying, so a third job
        // orders the second job's accounting before the snapshot.
        writer.execute(|_| ());
        let delta = super::attribution::snapshot().since(before);

        assert!(delta.jobs >= 2, "jobs: {}", delta.jobs);
        assert!(
            u128::from(delta.busy_nanos) >= (2 * JOB).as_nanos(),
            "busy: {} ns",
            delta.busy_nanos
        );
        assert!(
            u128::from(delta.idle_nanos) >= WAIT.as_nanos(),
            "idle: {} ns",
            delta.idle_nanos
        );
    }
}
