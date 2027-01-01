//! Opportunistic GC driver for analyzer rows in the Bifrost cache DB.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
#[cfg(any(test, feature = "test-support"))]
use std::sync::{MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::gitblob::{BlobKey, ParseVariant};
use git2::{Oid, Repository};
use growable_bloom_filter::GrowableBloom;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use crate::analyzer::store_error::StoreError;
use crate::cache_blob_cost::{
    BACKGROUND_BLOB_ROW_LIMIT, PARSED_BLOB_HEADER_ROWS_SQL, background_blob_rows,
    rust_placement_root_route_cascade_payload_bytes_sql,
    rust_placement_root_route_cascade_rows_sql,
};
use crate::path_normalization::NormalizePath;
use crate::{CancellationToken, cache_db, gitblob};

#[path = "cache_gc_reclaim.rs"]
mod reclaim;
#[path = "cache_gc_roots.rs"]
mod roots;

pub use reclaim::stale_blob_reference_guards;

#[cfg(any(test, feature = "test-support"))]
pub use reclaim::{
    after_batch_commit_for_test, after_mark_commit_for_test, reclaim_marked_headers_for_test,
};

#[cfg(any(test, feature = "test-support"))]
pub use roots::{GcRootPhaseForTest, gc_root_phases_for_test, gc_root_setup_sql_for_test};

#[cfg(any(test, feature = "test-support"))]
pub fn gc_delete_sql_for_test() -> &'static str {
    DELETE_ANALYZER_CANDIDATE_SQL
}

pub use crate::cache_db::{VERSION_STORE_GRACE_SECS, sweep_disused_version_stores};

/// git-gc.auto-style blob growth threshold.
pub const GC_AUTO_BLOB_THRESHOLD: i64 = 5000;
/// Time-based fallback sweep interval, used only when the registry has grown.
pub const GC_MIN_INTERVAL_SECS: i64 = 6 * 3600;
const GC_CLAIM_TTL_SECS: i64 = 3600;
static GC_CLAIM_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Persisted digest namespaces shared by Cargo evidence publication and GC.
pub const RUST_ACQUIRED_CARGO_CONFIG_FAMILY: &str = "bifrost.acquired-cargo-config.v2";
pub const RUST_CARGO_BOUND_EVIDENCE_FAMILY: &str = "bifrost.cargo-config-bound.v1";

/// The bounded collector uses this statement's unbound predicate when it
/// tombstones headers. Execute the DELETE only in fixtures and plan probes:
/// its cascades would delete the entire payload outside the GC budget.
pub const DELETE_UNBOUND_SUMMARIES_SQL: &str = "DELETE FROM resolution_unit_summaries
     WHERE publication_state <> 'reclaiming'
       AND NOT EXISTS (SELECT 1 FROM resolution_unit_summary_versions AS versions
                       WHERE versions.summary_id = resolution_unit_summaries.summary_id)
       AND NOT EXISTS (SELECT 1 FROM rust_package_route_unit_inputs AS inputs
                       WHERE inputs.summary_id = resolution_unit_summaries.summary_id)";

// A retained product can use a carried replacement blob while its summary's
// member still names the original blob. Deleting that member cascades summary
// facts without deleting the carried product or revoking its certificate.
// Keep the original until all selections of its summary have been pruned.
macro_rules! rust_selected_summary_member_guard {
    () => {
        " AND NOT EXISTS (
           SELECT 1 FROM resolution_unit_summary_members AS member
             INDEXED BY resolution_unit_summary_members_blob
           CROSS JOIN rust_placement_root_route_selections AS selection
             INDEXED BY rust_placement_root_route_selections_product
             ON selection.summary_id=member.summary_id
           WHERE member.blob_id=blobs.id)
         AND NOT EXISTS (
           SELECT 1 FROM resolution_unit_summary_members AS member
             INDEXED BY resolution_unit_summary_members_blob
           CROSS JOIN rust_package_route_unit_inputs AS input
             INDEXED BY rust_route_unit_summary ON input.summary_id=member.summary_id
           WHERE member.blob_id=blobs.id)"
    };
}

const RUST_SELECTED_SUMMARY_MEMBER_GUARD: &str = rust_selected_summary_member_guard!();

const DELETE_ANALYZER_CANDIDATE_SQL: &str = concat!("DELETE FROM blobs
     WHERE blob_oid = ?1 AND lang = ?2 AND generation = ?3 AND parse_variant = ?4
       AND NOT EXISTS (
         SELECT 1
         FROM workspace_file_versions AS versions
           INDEXED BY idx_workspace_file_versions_blob_root
         WHERE versions.input_kind = 'source' AND versions.blob_oid = ?1
           AND blobs.parse_variant = COALESCE(versions.decision_digest, x'')
           AND versions.lang = ?2
           AND versions.generation = ?3
       )
       AND NOT EXISTS (
         SELECT 1 FROM workspace_resolution_content_roots AS roots
         WHERE roots.blob_id = blobs.id
       )
       AND NOT EXISTS (SELECT 1 FROM temp.gc_roots roots WHERE roots.kind='blobs' AND roots.row_id = blobs.id)",
    rust_selected_summary_member_guard!()
);

// Deterministic test rendezvous after the real candidate snapshot and before
// its deletion transaction. The hook belongs only to its collector test thread.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static RESOLUTION_ROOT_HOOK_ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static AFTER_RESOLUTION_ROOT_WRITE_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static AFTER_RESOLUTION_ROOT_CANDIDATE_SNAPSHOT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    #[cfg(test)]
    static AFTER_BACKGROUND_BLOB_DELETE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    #[cfg(test)]
    static AFTER_RUST_ROOT_SWEEP_PROBE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Scoped rendezvous for testing publication between the real GC snapshot and deletion.
#[cfg(any(test, feature = "test-support"))]
pub struct ResolutionRootSnapshotGuard(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl Drop for ResolutionRootSnapshotGuard {
    fn drop(&mut self) {
        AFTER_RESOLUTION_ROOT_CANDIDATE_SNAPSHOT.with(|hook| {
            hook.borrow_mut().take();
        });
        AFTER_RESOLUTION_ROOT_WRITE_LOCK.with(|hook| {
            hook.borrow_mut().take();
        });
        RESOLUTION_ROOT_HOOK_ACTIVE.with(|active| active.set(false));
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn after_resolution_candidate_snapshot_for_test(
    publish: impl FnOnce() + 'static,
) -> ResolutionRootSnapshotGuard {
    RESOLUTION_ROOT_HOOK_ACTIVE.with(|active| {
        assert!(
            !active.replace(true),
            "nested resolution root snapshot hook"
        );
    });
    AFTER_RESOLUTION_ROOT_CANDIDATE_SNAPSHOT
        .with(|hook| *hook.borrow_mut() = Some(Box::new(publish)));
    ResolutionRootSnapshotGuard(std::marker::PhantomData)
}

/// Rendezvous after the real collector has acquired its immediate write lock.
#[cfg(any(test, feature = "test-support"))]
pub fn after_resolution_write_lock_for_test(
    publish: impl FnOnce() + 'static,
) -> ResolutionRootSnapshotGuard {
    RESOLUTION_ROOT_HOOK_ACTIVE
        .with(|active| assert!(!active.replace(true), "nested resolution root hook"));
    AFTER_RESOLUTION_ROOT_WRITE_LOCK.with(|hook| *hook.borrow_mut() = Some(Box::new(publish)));
    ResolutionRootSnapshotGuard(std::marker::PhantomData)
}

#[cfg(test)]
#[path = "cache_gc_resolution_roots_tests.rs"]
mod resolution_roots_tests;

static AUTO_BLOB_THRESHOLD: AtomicI64 = AtomicI64::new(GC_AUTO_BLOB_THRESHOLD);
static MIN_INTERVAL_SECS: AtomicI64 = AtomicI64::new(GC_MIN_INTERVAL_SECS);

/// Serializes complete analyzer-cache reconciliation with garbage collection.
///
/// A build publishes blob facts before it publishes the workspace projection
/// that retains them. Collection must therefore hold this same lock: SQLite
/// transaction boundaries alone cannot distinguish that publication window
/// from an unreachable blob left by a completed build.
///
/// The holder also writes a [`BuildLockHolder`] record beside the lock, so a
/// process that waits can say who it is waiting for (issue #13147).
/// Explicit unlocks are needed because a forked child can retain duplicate
/// descriptors until exec, keeping their open file descriptions alive.
#[doc(hidden)]
pub struct AnalyzerCacheBuildLock {
    /// The holder mark file, open with the exclusive lock that makes this
    /// process's record current, or `None` when the record could not be
    /// written and marked.
    ///
    /// The mark is unlocked before the build lock, withdrawing the record
    /// before a waiter can acquire the build lock.
    _holder_mark: Option<File>,
    _file: File,
    db_path: PathBuf,
}

fn unlock_file(file: &File, path: &Path) {
    if let Err(error) = file.unlock() {
        eprintln!("bifrost: could not unlock {}: {error}", path.display());
    }
}

impl Drop for AnalyzerCacheBuildLock {
    fn drop(&mut self) {
        if let Some(mark) = &self._holder_mark {
            unlock_file(mark, &build_lock_holder_mark_path(&self.db_path));
        }
        unlock_file(
            &self._file,
            &analyzer_sidecar_path(&self.db_path, crate::cache_db::INITIAL_BUILD_LOCK_SUFFIX),
        );
    }
}

/// How long the wait below sleeps between attempts on a held lock.
const BUILD_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);
/// A wait at least this long is reported to `BIFROST_TIMING`, whether or not
/// it ends in the lock being taken. Below it the wait is ordinary
/// serialization between a build and a collection and says nothing.
const BUILD_LOCK_REPORT_THRESHOLD: Duration = Duration::from_millis(100);
/// When a waiter first tells the person running it that it is waiting. A
/// display choice, not a limit on work: below it the wait is the ordinary
/// serialization between a build and a collection, and above it a silent
/// process starts to look hung.
const BUILD_LOCK_FIRST_NOTICE: Duration = Duration::from_secs(2);
/// How often a waiter repeats that notice. A display choice, not a limit on
/// work: often enough that a long wait never looks hung, and rarely enough
/// that a half-hour wait prints about thirty lines.
const BUILD_LOCK_NOTICE_INTERVAL: Duration = Duration::from_secs(60);
/// How often a waiter rereads the holder record, so that its request phase
/// names a new holder when the lock passes between other processes. A display
/// choice, not a limit on work; the phase is published again only when the
/// holder it names changes.
const BUILD_LOCK_HOLDER_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// How often a holder tries to mark its record, and how long it pauses between
/// tries. A waiter's probe refuses a try for microseconds, so a few tries 5 ms
/// apart get past one; the bound keeps a holder whose record cannot be written
/// or marked (a sidecar another user owns) from losing more than about 15 ms
/// before it gives up and builds without one.
const BUILD_LOCK_HOLDER_MARK_ATTEMPTS: u32 = 4;
const BUILD_LOCK_HOLDER_MARK_RETRY: Duration = Duration::from_millis(5);

/// Who holds the build lock, as the holder recorded it when it took the lock.
///
/// Display only. The OS file lock alone decides who holds the lock: nothing
/// reads this record to break a lock, skip a wait, or decide anything else.
///
/// Two files carry it, beside the lock file. The record file holds the JSON
/// and is never locked, so any process can read it; it cannot live in the lock
/// file, because on Windows the lock covers the whole lock file and another
/// process cannot read it. The mark file makes the record current: the holder
/// keeps an exclusive lock on it while it holds the build lock, and a reader
/// shows the record only when a shared probe of the mark is refused. Shared
/// probes never refuse each other, so only a live holder's mark can refuse
/// one. The OS drops the mark when the holder exits or crashes, and a holder
/// running an older Bifrost never takes it, so a record left behind by a
/// process that no longer holds the build lock reads as an unknown holder
/// instead of naming that process, whose pid may since belong to another one.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct BuildLockHolder {
    pid: u32,
    /// Pids repeat across containers and hosts that share one cache, so the
    /// pid alone does not name a process.
    host: String,
    purpose: String,
    started_unix_ms: u64,
    bifrost_version: String,
}

impl BuildLockHolder {
    fn this_process(purpose: &str) -> Self {
        Self {
            pid: std::process::id(),
            host: host_name(),
            purpose: purpose.to_string(),
            started_unix_ms: unix_millis_now(),
            bifrost_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Write this process's record and mark it current, returning the mark
    /// file that holds the mark.
    ///
    /// The record is complete before the mark is taken, so a marked record is
    /// whole. Never waits on another process: a waiter's shared probe refuses
    /// the mark for an instant, so a refused try is retried a few times,
    /// briefly, and a blocking lock instead would stall the build behind a
    /// probing process that stopped mid-probe. When the tries run out, the
    /// only cost is that waiters report an unknown holder.
    fn record(db_path: &Path, purpose: &str) -> std::io::Result<File> {
        let record = serde_json::to_vec(&Self::this_process(purpose))
            .expect("a build lock holder record serializes");
        write_analyzer_sidecar(&build_lock_holder_path(db_path), &record)?;
        // Opened for reading when it exists: the mark is never written, and a
        // lock needs only read access, so a holder running as another user than
        // the one who created the mark can still take it.
        let mark_path = build_lock_holder_mark_path(db_path);
        let mark = match File::open(&mark_path) {
            Ok(mark) => mark,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&mark_path)?,
            Err(error) => return Err(error),
        };
        let mut attempt = 1;
        loop {
            match mark.try_lock() {
                Ok(()) => return Ok(mark),
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
                Err(std::fs::TryLockError::WouldBlock)
                    if attempt == BUILD_LOCK_HOLDER_MARK_ATTEMPTS =>
                {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    attempt += 1;
                    std::thread::sleep(BUILD_LOCK_HOLDER_MARK_RETRY);
                }
            }
        }
    }

    /// The record the current holder wrote, or `None` when no live holder
    /// marks one current (an older holder, one that is still writing its
    /// record, or one that exited) or it cannot be read.
    fn read(db_path: &Path) -> Option<Self> {
        let mark = File::open(build_lock_holder_mark_path(db_path)).ok()?;
        match mark.try_lock_shared() {
            // Only a holder's exclusive mark refuses a shared probe.
            Err(std::fs::TryLockError::WouldBlock) => {}
            Ok(()) => {
                unlock_file(&mark, &build_lock_holder_mark_path(db_path));
                return None;
            }
            Err(std::fs::TryLockError::Error(_)) => return None,
        }
        let bytes = std::fs::read(build_lock_holder_path(db_path)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

/// What the build lock's holder record says, for a diagnostic caller.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct BuildLockHolderRecord {
    pub pid: u32,
    pub host: String,
    pub purpose: String,
    pub started_unix_ms: u64,
    pub bifrost_version: String,
}

/// The record a live holder marks current for `db_path`, or `None` when no
/// holder marks one current, the record cannot be read, or the holder predates
/// the record. Display only: the OS file lock alone decides who holds the lock.
#[doc(hidden)]
pub fn build_lock_holder_record(db_path: &Path) -> Option<BuildLockHolderRecord> {
    BuildLockHolder::read(db_path).map(|holder| BuildLockHolderRecord {
        pid: holder.pid,
        host: holder.host,
        purpose: holder.purpose,
        started_unix_ms: holder.started_unix_ms,
        bifrost_version: holder.bifrost_version,
    })
}

/// Take the build lock for a collection, recording who the holder record names
/// when it is refused.
fn acquire_build_lock_recorded(
    collection: Collection,
    db_path: &Path,
    stop: impl FnOnce(Option<BuildLockHolderRecord>) -> GcCoreStop,
) -> Result<Option<AnalyzerCacheBuildLock>, String> {
    let lock = collection.acquire_build_lock(db_path)?;
    if lock.is_none() {
        record_core_stop(stop(build_lock_holder_record(db_path)));
    }
    Ok(lock)
}

/// The one description of a wait for the build lock. The stderr notices, the
/// request phase (which MCP progress notifications and budget errors read) and
/// the cancellation error all use it, so every surface names the same holder.
///
/// It gives start times, not durations: a host shows the phase when it reads
/// it, which can be long after it was entered, and a duration would then be
/// out of date. It changes only when the holder does. Surfaces that render a
/// line themselves (stderr, the cancellation error) add how long the wait has
/// lasted.
fn describe_build_lock_wait(
    lock_path: &Path,
    db_path: &Path,
    waiting_since_unix_ms: u64,
) -> String {
    let holder = match BuildLockHolder::read(db_path) {
        Some(holder) => format!(
            "pid {} on {} has held it since {} ({}, Bifrost {})",
            holder.pid,
            holder.host,
            display_utc_time_of_day(holder.started_unix_ms),
            holder.purpose,
            holder.bifrost_version
        ),
        None => "holder unknown".to_string(),
    };
    format!(
        "waiting for the analyzer cache build lock at {} since {}: {holder}",
        lock_path.display(),
        display_utc_time_of_day(waiting_since_unix_ms)
    )
}

/// The UTC time of day of a Unix time in milliseconds, as `12:03:04Z`. A wait
/// for the build lock, and the hold it waits on, last minutes, not days.
fn display_utc_time_of_day(unix_ms: u64) -> String {
    let seconds = unix_ms / 1000 % 86_400;
    format!(
        "{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Whole seconds as `42s`, `5m02s` or `1h03m00s`.
fn display_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match (seconds / 3600, seconds / 60 % 60, seconds % 60) {
        (0, 0, second) => format!("{second}s"),
        (0, minute, second) => format!("{minute}m{second:02}s"),
        (hour, minute, second) => format!("{hour}h{minute:02}m{second:02}s"),
    }
}

pub(crate) fn unix_millis_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(unix)]
pub(crate) fn host_name() -> String {
    let mut buffer = [0u8; 256];
    // SAFETY: the pointer and length describe `buffer`, which gethostname
    // writes at most `buffer.len()` bytes into.
    let status = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
    if status != 0 {
        return "an unknown host".to_string();
    }
    let end = buffer
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..end]).into_owned()
}

#[cfg(not(unix))]
pub(crate) fn host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "an unknown host".to_string())
}

#[cfg(test)]
thread_local! {
    static BEFORE_FILE_LOCK_RETRY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Acquire a file lease without parking past a request's cancellation.
/// `None` reports cancellation; only actual lock failures are errors. The caller
/// supplies the wait description, including any operation-specific holder data.
#[doc(hidden)]
pub fn acquire_file_lock_cancellable(
    file: File,
    lock_path: &Path,
    lock_name: &str,
    cancellation: Option<&crate::CancellationToken>,
    describe_wait: impl Fn() -> String,
) -> Result<Option<File>, String> {
    let mut wait = FileLockWait::new();
    let result = poll_file_lock(
        file,
        lock_path,
        lock_name,
        cancellation,
        describe_wait,
        &mut wait,
    )?;
    if result.is_some() {
        wait.report_acquired(lock_path, lock_name);
    }
    Ok(result)
}

struct FileLockWait {
    started: std::time::Instant,
    phase: Option<(crate::cancellation::PhaseGuard, String)>,
    next_holder_check: Duration,
    next_notice: Duration,
    noticed: bool,
    contended: bool,
}

impl FileLockWait {
    fn new() -> Self {
        Self {
            started: std::time::Instant::now(),
            phase: None,
            next_holder_check: Duration::ZERO,
            next_notice: BUILD_LOCK_FIRST_NOTICE,
            noticed: false,
            contended: false,
        }
    }

    fn report_acquired(&self, lock_path: &Path, lock_name: &str) {
        if self.noticed {
            eprintln!(
                "bifrost: took the {lock_name} at {} after waiting {}",
                lock_path.display(),
                display_duration(self.started.elapsed())
            );
        }
    }
}

fn poll_file_lock(
    file: File,
    lock_path: &Path,
    lock_name: &str,
    cancellation: Option<&crate::CancellationToken>,
    describe_wait: impl Fn() -> String,
    wait: &mut FileLockWait,
) -> Result<Option<File>, String> {
    loop {
        #[cfg(test)]
        if wait.contended {
            let retry = BEFORE_FILE_LOCK_RETRY.with(|hook| hook.borrow_mut().take());
            if let Some(retry) = retry {
                retry();
            }
        }
        match file.try_lock() {
            Ok(()) => {
                // The request can be cancelled after our last check and before
                // this successful syscall. Free initial acquisitions still let
                // callers perform their established cancelled-pass cleanup.
                if wait.contended
                    && cancellation.is_some_and(crate::CancellationToken::is_cancelled)
                {
                    unlock_file(&file, lock_path);
                    return Ok(None);
                }
                return Ok(Some(file));
            }
            Err(std::fs::TryLockError::WouldBlock) => wait.contended = true,
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(format!(
                    "failed to acquire {lock_name} {}: {error}",
                    lock_path.display()
                ));
            }
        }
        let waited = wait.started.elapsed();
        if let Some(cancellation) = cancellation {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if waited >= wait.next_holder_check {
                let description = describe_wait();
                match &mut wait.phase {
                    Some((_, current)) if *current == description => {}
                    Some((guard, current)) => {
                        guard.update(description.clone());
                        *current = description;
                    }
                    None => {
                        wait.phase =
                            Some((cancellation.enter_phase(description.clone()), description));
                    }
                }
                wait.next_holder_check = waited + BUILD_LOCK_HOLDER_CHECK_INTERVAL;
            }
        }
        if waited >= wait.next_notice {
            eprintln!(
                "bifrost: {}; this process has waited {}",
                describe_wait(),
                display_duration(waited)
            );
            wait.noticed = true;
            wait.next_notice = waited + BUILD_LOCK_NOTICE_INTERVAL;
        }
        std::thread::sleep(BUILD_LOCK_POLL_INTERVAL);
        // Once we have waited, cancellation wins even when the holder releases
        // during our sleep. A free initial acquisition preserves caller cleanup.
        if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
            return Ok(None);
        }
    }
}

/// The path used both to share an analyzer writer and to coordinate with GC.
#[doc(hidden)]
pub fn analyzer_cache_registry_key(db_path: &Path) -> Result<PathBuf, String> {
    let absolute = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("reading current directory: {error}"))?
            .join(db_path)
    };
    let Some(file_name) = absolute.file_name() else {
        return Err(format!(
            "analyzer cache path has no file name: {}",
            absolute.display()
        ));
    };
    Ok(absolute
        .parent()
        .and_then(|parent| parent.canonicalize().ok())
        .map(|parent| parent.join(file_name))
        .unwrap_or(absolute))
}

/// An in-process signal shared by build-lock callers, writer submissions, and GC.
#[doc(hidden)]
pub struct ForegroundStoreWork {
    active: AtomicUsize,
    planner_statistics_epoch: AtomicUsize,
}

impl ForegroundStoreWork {
    #[doc(hidden)]
    pub fn for_store(registry_key: PathBuf) -> Arc<Self> {
        static STORES: LazyLock<Mutex<HashMap<PathBuf, Weak<ForegroundStoreWork>>>> =
            LazyLock::new(|| Mutex::new(HashMap::new()));
        let mut stores = STORES.lock().expect("foreground store registry poisoned");
        if let Some(work) = stores.get(&registry_key).and_then(Weak::upgrade) {
            return work;
        }
        stores.retain(|_, work| work.strong_count() != 0);
        let work = Arc::new(Self {
            active: AtomicUsize::new(0),
            planner_statistics_epoch: AtomicUsize::new(0),
        });
        stores.insert(registry_key, Arc::downgrade(&work));
        work
    }

    #[doc(hidden)]
    pub fn register(&self) -> ForegroundStoreGuard<'_> {
        self.active.fetch_add(1, Ordering::SeqCst);
        ForegroundStoreGuard(self)
    }

    #[doc(hidden)]
    pub fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst) != 0
    }

    /// Tell the store's writer and handles that on-disk statistics changed.
    #[doc(hidden)]
    pub fn planner_statistics_refreshed(&self) {
        self.planner_statistics_epoch
            .fetch_add(1, Ordering::Release);
    }

    #[doc(hidden)]
    pub fn planner_statistics_epoch(&self) -> usize {
        self.planner_statistics_epoch.load(Ordering::Acquire)
    }
}

#[doc(hidden)]
pub struct ForegroundStoreGuard<'a>(&'a ForegroundStoreWork);

impl Drop for ForegroundStoreGuard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl AnalyzerCacheBuildLock {
    /// Take the lock, waiting for as long as the current holder needs.
    ///
    /// For a caller with no deadline of its own: a CLI or batch build, or a
    /// forced collection. A caller inside a budgeted request must use
    /// [`Self::acquire_cancellable`] instead, or its wait outlives the budget
    /// and is reported as the budget rather than as the lock (issue #3170).
    ///
    /// `purpose` says what this process will do while it holds the lock, for
    /// the processes that wait for it, such as "building the analyzer for
    /// /src/app".
    pub fn acquire(db_path: &Path, purpose: &str) -> Result<Self, String> {
        Self::wait_for_lock(db_path, purpose, None).map_err(|error| error.to_string())
    }

    /// Take the lock, giving up when the caller's request is cancelled.
    ///
    /// The error names the lock, its path, its holder, and how long this
    /// caller waited, so a recurrence is reported as contention on a named lock
    /// instead of as an unattributed timeout. The wait also publishes itself as
    /// the request's phase for as long as it lasts (see
    /// [`CancellationToken::enter_phase`](crate::CancellationToken::enter_phase)).
    pub fn acquire_cancellable(
        db_path: &Path,
        purpose: &str,
        cancellation: &crate::CancellationToken,
    ) -> Result<Self, String> {
        Self::acquire_cancellable_typed(db_path, purpose, cancellation)
            .map_err(|error| error.to_string())
    }

    /// Like [`Self::acquire_cancellable`], preserving cancellation for analyzer callers.
    #[doc(hidden)]
    pub fn acquire_cancellable_typed(
        db_path: &Path,
        purpose: &str,
        cancellation: &crate::CancellationToken,
    ) -> Result<Self, StoreError> {
        Self::wait_for_lock(db_path, purpose, Some(cancellation))
    }

    /// Poll for the lock instead of parking in the kernel on it.
    ///
    /// `std::fs::File::lock` takes no deadline and cannot be interrupted, so a
    /// thread that enters it is unreachable until the holder is done: an MCP
    /// request whose budget expired mid-wait returned a budget error while its
    /// analyzer thread stayed parked. Polling is what makes the wait
    /// answerable to the caller's own cancellation.
    ///
    /// The same loop tells the person running this process that it waits, and
    /// for whom, on stderr and in the request phase. A wait that said nothing
    /// for half an hour read as a hang and was killed (issue #13147).
    fn wait_for_lock(
        db_path: &Path,
        purpose: &str,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<Self, StoreError> {
        let work = ForegroundStoreWork::for_store(
            analyzer_cache_registry_key(db_path).map_err(StoreError::new)?,
        );
        let _foreground = work.register();
        let mut wait = FileLockWait::new();
        let started = wait.started;
        let waiting_since = unix_millis_now();
        loop {
            let (file, lock_path) = open_build_lock_file(db_path).map_err(StoreError::new)?;
            #[cfg(test)]
            run_after_build_lock_open();
            let outcome = poll_file_lock(
                file,
                &lock_path,
                "analyzer cache build lock",
                cancellation,
                || describe_build_lock_wait(&lock_path, db_path, waiting_since),
                &mut wait,
            )
            .map_err(StoreError::new)?;
            if let Some(file) = outcome {
                let unlinked = cache_db::held_lock_file_was_unlinked(&file, &lock_path);
                if matches!(unlinked, Ok(false)) {
                    wait.report_acquired(&lock_path, "analyzer cache build lock");
                    report_build_lock_wait(&lock_path, started.elapsed());
                    return Ok(Self::holding(file, db_path, purpose));
                }
                unlock_file(&file, &lock_path);
                unlinked.map_err(StoreError::new)?;
                if !cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                    continue;
                }
            }
            report_build_lock_wait(&lock_path, started.elapsed());
            return Err(StoreError::cancelled(format!(
                "{}; this request was cancelled after waiting {}",
                describe_build_lock_wait(&lock_path, db_path, waiting_since),
                display_duration(started.elapsed())
            )));
        }
    }

    /// Take the lock only if it is free right now.
    ///
    /// `None` means a builder or another collector holds it. Opportunistic
    /// collection uses this: it runs behind interactive work, so waiting for
    /// the lock would put the collection in front of the next request that
    /// needs it, which is the convoy the claim above exists to avoid.
    pub fn try_acquire(db_path: &Path, purpose: &str) -> Result<Option<Self>, String> {
        loop {
            let (file, lock_path) = open_build_lock_file(db_path)?;
            #[cfg(test)]
            run_after_build_lock_open();
            match file.try_lock() {
                Ok(()) => {
                    let unlinked = cache_db::held_lock_file_was_unlinked(&file, &lock_path);
                    if !matches!(unlinked, Ok(false)) {
                        unlock_file(&file, &lock_path);
                        unlinked?;
                        continue;
                    }
                    return Ok(Some(Self::holding(file, db_path, purpose)));
                }
                Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(format!(
                        "failed to acquire workspace analyzer build lock {}: {error}",
                        lock_path.display()
                    ));
                }
            }
        }
    }

    /// Record this process as the holder of the lock `file` now holds.
    ///
    /// Best effort: the record is display only, so a record that cannot be
    /// written or marked (a sidecar another user owns, say) leaves waiters
    /// reporting an unknown holder and must not stop a build or collection that
    /// holds the lock.
    fn holding(file: File, db_path: &Path, purpose: &str) -> Self {
        let holder_mark = match BuildLockHolder::record(db_path, purpose) {
            Ok(mark) => Some(mark),
            Err(error) => {
                eprintln!(
                    "bifrost: could not record this process as the analyzer cache build lock \
                     holder in {}; processes that wait for the lock will report an unknown \
                     holder: {error}",
                    build_lock_holder_path(db_path).display()
                );
                None
            }
        };
        Self {
            _holder_mark: holder_mark,
            _file: file,
            db_path: db_path.to_path_buf(),
        }
    }
}

/// The file the build lock's holder records itself in, beside the lock file.
pub(crate) fn build_lock_holder_path(db_path: &Path) -> PathBuf {
    analyzer_sidecar_path(db_path, BUILD_LOCK_HOLDER_SUFFIX)
}

/// The file whose exclusive lock marks the holder record current.
pub(crate) fn build_lock_holder_mark_path(db_path: &Path) -> PathBuf {
    analyzer_sidecar_path(db_path, BUILD_LOCK_HOLDER_MARK_SUFFIX)
}

/// Appended to the store's file name to name [`build_lock_holder_path`].
pub(crate) const BUILD_LOCK_HOLDER_SUFFIX: &str = ".initial-build.holder";
/// Appended to the store's file name to name [`build_lock_holder_mark_path`].
pub(crate) const BUILD_LOCK_HOLDER_MARK_SUFFIX: &str = ".initial-build.holder.lock";
/// A collection finished, but its lease release could not get the SQLite writer.
const GC_CLAIM_RELEASE_PREFIX: &str = ".gc-claim-release-";
static GC_CLAIM_RELEASE_SCHEMA: LazyLock<String> = LazyLock::new(|| {
    let digest: String = cache_db::CURRENT_SCHEMA_OBJECTS_SHA256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{}:{digest}\n", cache_db::cache_db_schema_version())
});

/// Leave a wait for the build lock in the timing log, so a wait that ends is
/// as visible as one that does not.
fn report_build_lock_wait(lock_path: &Path, waited: Duration) {
    if waited < BUILD_LOCK_REPORT_THRESHOLD {
        return;
    }
    crate::profiling::note_with(|| {
        format!(
            "cache_gc.build_lock_wait waited {waited:?} for {}",
            lock_path.display()
        )
    });
}

#[cfg(test)]
thread_local! {
    static AFTER_BUILD_LOCK_OPEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_after_build_lock_open() {
    let hook = AFTER_BUILD_LOCK_OPEN.with(|hook| hook.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// Open the sidecar file the build lock is taken on, reporting its path.
///
/// Keep the established sidecar name so processes running older Bifrost builds
/// coordinate on the same OS lock during an upgrade.
fn open_build_lock_file(db_path: &Path) -> Result<(File, PathBuf), String> {
    let lock_path = analyzer_sidecar_path(db_path, crate::cache_db::INITIAL_BUILD_LOCK_SUFFIX);
    crate::cache_db::reject_lock_file_aliases(&lock_path, "workspace analyzer build lock")?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|error| {
            format!(
                "failed to open workspace analyzer build lock {}: {error}",
                lock_path.display()
            )
        })?;
    Ok((file, lock_path))
}

fn write_analyzer_sidecar(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Replace the file atomically. A planted link cannot redirect a write,
    // and a reader cannot see an incomplete record.
    let mut staged = tempfile::Builder::new();
    staged
        .prefix(path.file_name().expect("cache sidecar file name"))
        .suffix(".tmp");
    // Other users of the shared cache may read the record.
    #[cfg(unix)]
    staged.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
    let mut staged = staged.tempfile_in(path.parent().expect("cache directory"))?;
    staged.write_all(bytes)?;
    staged.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub(crate) fn analyzer_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut path = OsString::from(db_path.as_os_str());
    path.push(suffix);
    PathBuf::from(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcOutcome {
    pub ran: bool,
    /// True when the sweep finished without yielding.
    pub completed: bool,
    pub analyzer_dropped: usize,
    pub total_blobs_after: i64,
    pub version_stores_removed: usize,
    pub deferred: GcDeferredVersions,
    claim_sequence: u64,
}

/// Blob versions deferred during one sweep and their recorded storage costs.
/// Legacy stores without aggregate costs use the available publication records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcDeferredVersions {
    pub versions: usize,
    pub logical_rows: u64,
    /// Payload only, excluding SQLite index, page and WAL overhead.
    pub estimated_bytes: u64,
}

impl GcDeferredVersions {
    #[doc(hidden)]
    pub fn add(&mut self, other: Self) {
        self.versions = self.versions.saturating_add(other.versions);
        self.logical_rows = self.logical_rows.saturating_add(other.logical_rows);
        self.estimated_bytes = self.estimated_bytes.saturating_add(other.estimated_bytes);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct GcBlobDeferrals {
    pub oversized: usize,
    /// Sum of estimates or lower bounds for oversized blobs.
    pub estimated_rows: usize,
    pub costs: GcDeferredVersions,
}

impl GcBlobDeferrals {
    /// Defer only a blob whose known cascade exceeds the limit; #14675 drains
    /// those in bounded steps. A blob whose cost is unknown, or whose delete
    /// makes SQLite's foreign-key check visit a language-wide range because
    /// no blob-scoped index exists, is still collected in its own transaction.
    /// That is the per-blob work the unbounded collector did, so automatic
    /// collection never retains a version the unbounded collector deleted.
    #[doc(hidden)]
    pub fn admit(
        &mut self,
        conn: &Connection,
        blob_id: i64,
        rows: Option<usize>,
    ) -> rusqlite::Result<bool> {
        let admitted = match rows {
            Some(rows) if rows > BACKGROUND_BLOB_ROW_LIMIT => {
                self.oversized += 1;
                self.estimated_rows = self.estimated_rows.saturating_add(rows);
                false
            }
            Some(_) | None => true,
        };
        if !admitted {
            self.record_cost(conn, blob_id)?;
        }
        Ok(admitted)
    }

    fn record_cost(&mut self, conn: &Connection, blob_id: i64) -> rusqlite::Result<()> {
        static SQL: LazyLock<String> = LazyLock::new(|| {
            let placement_rows = rust_placement_root_route_cascade_rows_sql("blob.id");
            let placement_bytes = rust_placement_root_route_cascade_payload_bytes_sql("blob.id");
            format!(
                "SELECT COALESCE(blob.cascade_logical_rows, 1 + {PARSED_BLOB_HEADER_ROWS_SQL}
                            + COALESCE(source.logical_rows, 0)
                            + COALESCE(fragment.logical_rows, 0)
                            + COALESCE(ir.logical_rows, 0)
                            + (SELECT COUNT(*) FROM module_member_mutation_facts WHERE blob_id = blob.id)) + {placement_rows},
                        COALESCE(blob.cascade_payload_bytes, parsed.payload_bytes,
                            COALESCE(source.payload_bytes, 0)
                            + COALESCE(fragment.payload_bytes, 0)
                            + COALESCE(ir.payload_bytes, 0)
                            + COALESCE((SELECT SUM(payload_bytes) FROM module_member_mutation_facts WHERE blob_id = blob.id), 0)) + {placement_bytes}
                 FROM blobs AS blob
                 LEFT JOIN blob_meta AS meta ON meta.blob_id = blob.id
                 LEFT JOIN blob_payload_costs AS parsed ON parsed.blob_id = blob.id
                 LEFT JOIN source_fact_manifests AS source
                   ON source.blob_id = blob.id AND source.publication_state = 'complete'
                 LEFT JOIN resolution_fragment_interiors AS fragment
                   ON fragment.blob_id = blob.id AND fragment.publication_state = 'complete'
                 LEFT JOIN semantic_ir_publications AS ir
                   ON ir.blob_id = blob.id AND ir.publication_state = 'complete'
                 WHERE blob.id = ?1"
            )
        });
        let costs = conn
            .prepare_cached(&SQL)?
            .query_row([blob_id], |row| {
                Ok(GcDeferredVersions {
                    versions: 1,
                    logical_rows: row.get(0)?,
                    estimated_bytes: row.get(1)?,
                })
            })
            .optional()?;
        // A writer can remove the candidate between its estimate and this
        // read. Keep the observation count even when its costs have gone.
        self.costs.add(costs.unwrap_or(GcDeferredVersions {
            versions: 1,
            ..GcDeferredVersions::default()
        }));
        Ok(())
    }

    #[doc(hidden)]
    pub fn report(self, phase: &str) {
        if self != Self::default() {
            crate::profiling::note_with(|| {
                format!("cache_gc {phase} background blob deferrals: {self:?}")
            });
        }
    }
}

impl GcOutcome {
    pub fn skipped(total_blobs_after: i64) -> Self {
        Self {
            ran: false,
            completed: false,
            analyzer_dropped: 0,
            total_blobs_after,
            version_stores_removed: 0,
            deferred: GcDeferredVersions::default(),
            claim_sequence: 0,
        }
    }

    /// A later claim can finish reporting before an earlier worker resumes.
    #[doc(hidden)]
    pub fn claimed_after(&self, previous: &Self) -> bool {
        self.claim_sequence > previous.claim_sequence
    }
}

#[derive(Debug)]
struct GcClaim {
    db_path: std::path::PathBuf,
    collection: Collection,
    attempt: GcAttempt,
    lease_until: i64,
    schema_cookie: i64,
    sequence: u64,
}

impl GcClaim {
    fn lease(&self) -> GcLease {
        GcLease {
            until: self.lease_until,
            schema_cookie: self.schema_cookie,
        }
    }
}

/// A lease and the main schema cookie checked when it was taken.
#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub struct GcLease {
    until: i64,
    schema_cookie: i64,
}

impl GcLease {
    fn recertify(self, conn: &Connection, path: &Path) -> Result<Self, ForceGcError> {
        let cookie = collection_schema_cookie(conn)?;
        let version: i64 = conn.query_row("PRAGMA main.user_version", [], |row| row.get(0))?;
        if cookie != self.schema_cookie || version != cache_db::cache_db_schema_version() {
            cache_db::validate_collection_schema(conn, path)?;
        }
        Ok(Self {
            schema_cookie: cookie,
            ..self
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test(conn: &Connection, until: i64) -> Self {
        Self {
            until,
            schema_cookie: collection_schema_cookie(conn).unwrap(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GcAttempt {
    Initial,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GcCompletion {
    Complete,
    Yielded,
}

/// Collect against a unified cache DB. `db_path` is all collection needs from
/// the analyzer store: the registry tables it sweeps are reached through that
/// path rather than through a store handle.
///
/// `workspace_root` is the root of the workspace whose build scheduled this
/// collection. Its files are live by definition, and the Git status scans that
/// seed the live set cannot see files under Git-ignored directories (issue
/// #1963: a workspace rooted inside an ignored subtree), so the sweep retains
/// that workspace's ignored file blobs explicitly.
pub fn maybe_gc(
    db_path: &Path,
    repo: &Repository,
    workspace_root: &Path,
) -> Result<GcOutcome, String> {
    maybe_gc_with_store_sweep(db_path, repo, workspace_root, None, |_, _| {
        Ok(GcCompletion::Complete)
    })
    .map_err(|error| error.to_string())
}

/// Keep the same collection claim and cadence across the store's stale sweep.
#[doc(hidden)]
pub fn maybe_gc_with_store_sweep(
    db_path: &Path,
    repo: &Repository,
    workspace_root: &Path,
    cleanup_cancel: Option<&CancellationToken>,
    sweep_store: impl FnOnce(GcAttempt, GcLease) -> Result<GcCompletion, ForceGcError>,
) -> Result<GcOutcome, ForceGcError> {
    // A deliberately cross-repository cache cannot be collected from the
    // reachability graph of whichever repository happens to open it first.
    // Evaluation and fleet operators that provide such a cache can disable
    // opportunistic collection while retaining the explicit force-GC API.
    let _core_stop_scope = OpportunisticStopScope::begin();
    if !automatic_gc_enabled(std::env::var_os("BIFROST_CACHE_GC").as_deref()) {
        let conn = Collection::Opportunistic.open(db_path)?;
        record_core_stop(GcCoreStop::AutomaticGcDisabled);
        return Ok(GcOutcome::skipped(total_blob_count_conn(&conn)?));
    }
    let (outcome, deferrals) = run_gc(
        db_path,
        repo,
        workspace_root,
        Collection::Opportunistic,
        cleanup_cancel,
        sweep_store,
    )?;
    deferrals.report("active");
    Ok(outcome)
}

pub fn force_gc(
    db_path: &Path,
    repo: &Repository,
    workspace_root: &Path,
) -> Result<GcOutcome, ForceGcError> {
    force_gc_with_store_sweep(db_path, repo, workspace_root, |_, _| {
        Ok(GcCompletion::Complete)
    })
}

/// Forced collection can wait for the store to become available.
#[derive(Debug)]
pub enum ForceGcError {
    /// The wait budget was exhausted. Callers may retry the collection.
    Busy,
    /// Collection refused to mutate a schema this engine did not recognize.
    UnrecognizedStoreSchema {
        path: PathBuf,
        version: i64,
    },
    Failed(String),
}

impl std::fmt::Display for ForceGcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => {
                f.write_str("cache GC is busy; retry after the current store work finishes")
            }
            Self::UnrecognizedStoreSchema { path, version } => write!(
                f,
                "cache GC refused unrecognized store schema at {} (SQLite user_version {version})",
                path.display()
            ),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ForceGcError {}

impl From<String> for ForceGcError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// Keep the forced collection claim through the store's stale sweep.
#[doc(hidden)]
pub fn force_gc_with_store_sweep(
    db_path: &Path,
    repo: &Repository,
    workspace_root: &Path,
    sweep_store: impl FnOnce(GcAttempt, GcLease) -> Result<GcCompletion, ForceGcError>,
) -> Result<GcOutcome, ForceGcError> {
    run_gc(
        db_path,
        repo,
        workspace_root,
        Collection::Forced(cache_db::BUSY_TIMEOUT),
        None,
        sweep_store,
    )
    .map(|(outcome, _)| outcome)
}

/// Whether this collection may wait for the other users of the store.
///
/// Opportunistic collection is scheduled behind a build and nobody is waiting
/// for its result, so it must never make a request wait: it takes the build
/// lock only if it is free, its connections carry a short busy timeout, and a
/// store another process is writing is left for the next cadence. A forced
/// collection has an explicit caller waiting for the outcome, so it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Collection {
    Opportunistic,
    Forced(Duration),
}

impl Collection {
    fn open(self, db_path: &Path) -> Result<Connection, ForceGcError> {
        let timeout = match self {
            Self::Opportunistic => cache_db::COLLECTION_BUSY_TIMEOUT,
            Self::Forced(_) => cache_db::BUSY_TIMEOUT,
        };
        cache_db::open_collection_connection(db_path, timeout)
    }

    fn acquire_build_lock(self, db_path: &Path) -> Result<Option<AnalyzerCacheBuildLock>, String> {
        match self {
            Self::Opportunistic => {
                AnalyzerCacheBuildLock::try_acquire(db_path, "collecting the analyzer cache")
            }
            Self::Forced(_) => {
                AnalyzerCacheBuildLock::acquire(db_path, "collecting the analyzer cache").map(Some)
            }
        }
    }
}

impl From<rusqlite::Error> for ForceGcError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                note_sqlite_busy(&error);
                Self::Busy
            }
            _ => Self::Failed(format!("cache GC SQLite error: {error}")),
        }
    }
}

impl From<crate::analyzer::store_error::StoreError> for ForceGcError {
    fn from(error: crate::analyzer::store_error::StoreError) -> Self {
        Self::Failed(format!("analyzer stale-generation GC failed: {error}"))
    }
}

fn run_gc(
    db_path: &Path,
    repo: &Repository,
    workspace_root: &Path,
    collection: Collection,
    cleanup_cancel: Option<&CancellationToken>,
    sweep_store: impl FnOnce(GcAttempt, GcLease) -> Result<GcCompletion, ForceGcError>,
) -> Result<(GcOutcome, GcBlobDeferrals), ForceGcError> {
    let skipped = |conn: &Connection| -> Result<_, ForceGcError> {
        Ok((
            GcOutcome::skipped(total_blob_count_conn(conn)?),
            GcBlobDeferrals::default(),
        ))
    };
    let mut conn = collection.open(db_path)?;
    let claim = match collection {
        Collection::Opportunistic => match claim_gc(&mut conn, db_path, collection) {
            Ok(Some(claim)) => claim,
            Ok(None) | Err(ForceGcError::Busy) => {
                record_unattributed_busy(GcBusyPhase::Claim);
                return skipped(&conn);
            }
            Err(error) => return Err(error),
        },
        Collection::Forced(wait) => wait_for_gc_claim(&mut conn, db_path, collection, wait)?,
    };
    let sweep = match gitblob::has_network_promisor_remote(repo) {
        Ok(true) if matches!(collection, Collection::Forced(_)) => {
            eprintln!(
                "Bifrost cache GC skipped Git reachability: repository uses a network-backed promisor remote"
            );
            force_sweep_without_git(&mut conn, &claim, sweep_store)
        }
        Ok(true) => {
            release_gc_claim(&claim, &mut conn, 0, cleanup_cancel)?;
            eprintln!("Bifrost cache GC skipped: repository uses a network-backed promisor remote");
            record_core_stop(GcCoreStop::NetworkPromisorRemote);
            return skipped(&conn);
        }
        Ok(false) => sweep_with_claim(&mut conn, &claim, repo, workspace_root, sweep_store),
        Err(error) => Err(ForceGcError::Failed(format!(
            "cache GC could not inspect Git remotes: {error}"
        ))),
    };
    match sweep {
        Ok((outcome, deferrals, yielded)) => {
            if yielded {
                record_unattributed_busy(GcBusyPhase::Sweep);
                release_gc_claim(
                    &claim,
                    &mut conn,
                    cache_db::now_unix_seconds(),
                    cleanup_cancel,
                )?;
                if matches!(collection, Collection::Forced(_)) {
                    return Err(ForceGcError::Busy);
                }
            } else if matches!(collection, Collection::Forced(_)) {
                // A successful force can be the last connection. Let SQLite
                // checkpoint the truncated database on that last close.
                conn.set_db_config(
                    rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                    false,
                )?;
            }
            Ok((outcome, deferrals))
        }
        Err(ForceGcError::Busy) => {
            record_unattributed_busy(GcBusyPhase::Sweep);
            let next_claim = if claim.attempt == GcAttempt::Retry {
                cache_db::now_unix_seconds()
            } else {
                0
            };
            release_gc_claim(&claim, &mut conn, next_claim, cleanup_cancel)?;
            match collection {
                Collection::Opportunistic => skipped(&conn),
                Collection::Forced(_) => Err(ForceGcError::Busy),
            }
        }
        Err(error @ ForceGcError::UnrecognizedStoreSchema { .. }) => Err(error),
        Err(error @ ForceGcError::Failed(_)) => {
            match release_gc_claim(&claim, &mut conn, 0, cleanup_cancel) {
                Ok(()) => Err(error),
                Err(release @ ForceGcError::UnrecognizedStoreSchema { .. }) => Err(release),
                Err(release) => {
                    Err(format!("{error}; releasing GC claim also failed: {release}").into())
                }
            }
        }
    }
}

fn force_sweep_without_git(
    conn: &mut Connection,
    claim: &GcClaim,
    sweep_store: impl FnOnce(GcAttempt, GcLease) -> Result<GcCompletion, ForceGcError>,
) -> Result<(GcOutcome, GcBlobDeferrals, bool), ForceGcError> {
    // Stale generations can be collected from SQLite without a Git walk.
    if sweep_store(claim.attempt, claim.lease())? == GcCompletion::Yielded {
        return Err(ForceGcError::Busy);
    }
    let tx = active_maintenance_write(conn, claim, None)?;
    prune_dead_rust_root_authorities(&tx)?;
    cache_db::drain_free_pages(&tx)?;
    let total = sqlite_blob_count(&tx)?;
    // Keep the old cadence for the Git sweep that did not run.
    clear_gc_claim_timestamp(&tx)?;
    tx.commit()?;
    Ok((GcOutcome::skipped(total), GcBlobDeferrals::default(), false))
}

fn automatic_gc_enabled(value: Option<&OsStr>) -> bool {
    !matches!(
        value.and_then(OsStr::to_str),
        Some("0" | "off" | "disabled")
    )
}

/// How many rows `ANALYZE` may sample per index when refreshing the query
/// planner's statistics.
///
/// SQLite chooses how to run each query -- which index to use, which table to
/// read first -- from statistics it keeps in a table named `sqlite_stat1`.
/// `ANALYZE` is what fills that table in. `PRAGMA analysis_limit = N` caps the
/// per-index sample at about N rows instead of walking every index end to end.
///
/// Keep `ANALYZE` work bounded for stores larger than the tested corpora
/// (#3016).
pub const PLANNER_ANALYSIS_LIMIT: i64 = 1000;

/// Keep the blob count within [4/5, 5/4] of its recorded cardinality before
/// relying on SQLite's per-table ten-fold rule. Blob-keyed fact tables hold
/// most rows and grow roughly in proportion to the blob count.
///
/// The 645-pin populated-store sensitivity run (#6458) found these numbers
/// of changed plans / lost properties: low 10x 70/24; low 2x 30/7;
/// low 1.25x 22/4; low 1.1x 14/1; high 1.25x 8/1; uniform x0.5 74/23.
/// Every flag at <=1.25x was a driver swap between tiny indexed tables,
/// with no new scan, automatic index, or temporary B-tree. This is evidence
/// for the tolerance, not a guarantee that every table follows blob growth.
/// Use i128 products when comparing SQLite's i64 counts without overflow.
const PLANNER_BLOB_COUNT_TOLERANCE: (i128, i128) = (4, 5);

/// Operator switch for the planner-statistics hooks, alongside
/// `BIFROST_CACHE_GC`. Setting it to `0`, `off`, or `disabled` stops both the
/// post-build and the post-GC refresh, which is how a statistics-free plan is
/// reproduced.
pub const STORE_STATISTICS_ENV: &str = "BIFROST_STORE_STATISTICS";

/// What one planner-statistics refresh did, for the caller to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannerStatisticsRefresh {
    pub elapsed: std::time::Duration,
    pub stat1_rows: i64,
    pub analyzed_tables: Vec<String>,
}

/// Whether the planner-statistics hooks may run. See [`STORE_STATISTICS_ENV`].
pub fn planner_statistics_enabled() -> bool {
    statistics_enabled(std::env::var_os(STORE_STATISTICS_ENV).as_deref())
}

/// Serialize tests that change or observe the process-wide planner-statistics
/// switch. The production code intentionally reads the environment directly;
/// tests that temporarily set it must keep other tests from observing the
/// temporary value.
#[cfg(any(test, feature = "test-support"))]
pub fn planner_statistics_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn statistics_enabled(value: Option<&OsStr>) -> bool {
    !matches!(
        value.and_then(OsStr::to_str),
        Some("0" | "off" | "disabled")
    )
}

/// Recompute the query planner's statistics for this cache database.
///
/// Reports how long `ANALYZE` took and how many `sqlite_stat1` rows the
/// database carries afterwards, so the caller logs evidence rather than the
/// bare fact that it ran.
pub fn refresh_planner_statistics(conn: &Connection) -> Result<PlannerStatisticsRefresh, String> {
    refresh_planner_statistics_sqlite(conn).map_err(planner_sqlite_error)
}

fn planner_sqlite_error(error: rusqlite::Error) -> String {
    format!("planner statistics SQLite error: {error}")
}

fn refresh_planner_statistics_sqlite(
    conn: &Connection,
) -> rusqlite::Result<PlannerStatisticsRefresh> {
    let started = std::time::Instant::now();
    let analyzed_tables = planner_statistics_tables(conn)?;
    conn.pragma_update(None, "analysis_limit", PLANNER_ANALYSIS_LIMIT)?;
    conn.execute_batch("ANALYZE main;")?;
    // ANALYZE can change the chosen plan for every cached statement. Do not
    // let this connection reuse statements prepared against the old stats.
    conn.flush_prepared_statement_cache();
    let elapsed = started.elapsed();
    Ok(PlannerStatisticsRefresh {
        elapsed,
        stat1_rows: planner_statistics_row_count_sqlite(conn)?,
        analyzed_tables,
    })
}

/// How many `sqlite_stat1` rows the database carries, or zero when `ANALYZE`
/// has never run: the table does not exist until it does.
pub fn planner_statistics_row_count(conn: &Connection) -> Result<i64, String> {
    planner_statistics_row_count_sqlite(conn).map_err(planner_sqlite_error)
}

fn planner_statistics_row_count_sqlite(conn: &Connection) -> rusqlite::Result<i64> {
    let has_table: i64 = conn.query_row(
        "SELECT EXISTS(
               SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'sqlite_stat1'
             )",
        [],
        |row| row.get(0),
    )?;
    if has_table == 0 {
        return Ok(0);
    }
    conn.query_row("SELECT count(*) FROM sqlite_stat1", [], |row| row.get(0))
}

/// Ordinary main-schema tables that ANALYZE can consider. Virtual tables have
/// no root page; their ordinary shadow tables are included, as in SQLite.
fn planner_statistics_tables(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    conn.prepare(
        "SELECT name FROM main.sqlite_schema
         WHERE type = 'table' AND rootpage > 0
           AND substr(name, 1, 7) != 'sqlite_' COLLATE NOCASE
         ORDER BY name",
    )
    .and_then(|mut statement| statement.query_map([], |row| row.get(0))?.collect())
}

// SQLite's first-leaf estimate repeatedly reports these WITHOUT ROWID tables
// on an unchanged store. Their measured readers remain efficient across
// substantial stat1 changes. Topology or configuration can change the gap
// counts while blob counts hold steady. These tables refresh at index build,
// at the full-refresh blob bound, or when a current index lacks statistics.
// A production reader inventory keeps new SQL sites visible for plan review.
const RETAIN_TARGETED_STATISTICS: &[&str] = &["resolution_unit_summary_gaps"];

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn tables_retaining_targeted_statistics() -> &'static [&'static str] {
    RETAIN_TARGETED_STATISTICS
}

fn can_retain_targeted_statistics(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    if !RETAIN_TARGETED_STATISTICS.contains(&table) {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(
           SELECT 1 FROM pragma_table_list(?1)
           WHERE schema='main' AND type='table' AND wr=1
         ) AND NOT EXISTS(
           SELECT 1 FROM pragma_index_list(?1, 'main') AS indexes
           WHERE NOT EXISTS(
             SELECT 1 FROM main.sqlite_stat1 AS stats
             WHERE stats.tbl=?1
               AND stats.idx=CASE indexes.origin WHEN 'pk' THEN ?1 ELSE indexes.name END
               AND CAST(stats.stat AS INTEGER)>0
           )
         )",
        [table],
        |row| row.get(0),
    )
}

/// Refresh all tables when the recorded blob count is absent or the current
/// count falls outside [0.8x, 1.25x] of it. Within that tolerance, refresh only
/// non-empty tables SQLite reports as missing statistics or changed ten-fold.
/// The dry run covers new tables, empty-to-populated tables and outliers that
/// do not follow blob growth. A sensitive outlier needs targeted ANALYZE.
///
/// The bundled SQLite's report-only optimize still takes a write transaction
/// when checking multiple tables. Build callers hold AnalyzerCacheBuildLock;
/// GC callers hold their collection or build lock. Open repair may call this
/// without either lock only after its read-only check finds a populated store
/// with no statistics, so an analyzed store's open never takes a write transaction.
///
/// Keep complete prior statistics for the measured WITHOUT ROWID exceptions
/// when SQLite re-reports them. A full refresh and missing-index repair still
/// apply to those tables.
pub fn refresh_planner_statistics_if_stale(
    conn: &Connection,
) -> Result<Option<PlannerStatisticsRefresh>, String> {
    refresh_planner_statistics_with_retention_report(conn).map(|(refresh, _)| refresh)
}

/// Also report whether the targeted pass retained existing on-disk statistics.
/// A long-lived store can then refresh the statistics loaded by its connections.
#[doc(hidden)]
pub fn refresh_planner_statistics_with_retention_report(
    conn: &Connection,
) -> Result<(Option<PlannerStatisticsRefresh>, bool), String> {
    refresh_stale_planner_statistics_sqlite(conn).map_err(planner_sqlite_error)
}

fn refresh_stale_planner_statistics_sqlite(
    conn: &Connection,
) -> rusqlite::Result<(Option<PlannerStatisticsRefresh>, bool)> {
    let started = Instant::now();
    match planner_statistics_work(conn)? {
        PlannerStatisticsWork::Full => {
            refresh_planner_statistics_sqlite(conn).map(|refresh| (Some(refresh), false))
        }
        PlannerStatisticsWork::Tables { tables, retained } => {
            let mut analyzed = Vec::new();
            for table in tables {
                if analyze_nonempty_table(conn, &table)? {
                    analyzed.push(table);
                }
            }
            Ok((
                record_targeted_planner_statistics(conn, started, analyzed)?,
                retained,
            ))
        }
    }
}

enum PlannerStatisticsWork {
    Full,
    /// The reported tables to analyze. `retained` says whether SQLite also
    /// reported a table whose complete prior statistics are kept instead.
    Tables {
        tables: Vec<String>,
        retained: bool,
    },
}

fn planner_statistics_work(conn: &Connection) -> rusqlite::Result<PlannerStatisticsWork> {
    if planner_statistics_row_count_sqlite(conn)? == 0 {
        return Ok(PlannerStatisticsWork::Full);
    }
    let recorded: i64 = conn.query_row(
        "SELECT COALESCE(
               (SELECT CAST(substr(stat, 1, instr(stat || ' ', ' ') - 1) AS INTEGER)
                FROM sqlite_stat1
                WHERE tbl = 'blobs' AND idx IS NOT NULL
                LIMIT 1),
               0
             )",
        [],
        |row| row.get(0),
    )?;
    let current = i128::from(sqlite_blob_count(conn)?);
    let recorded = i128::from(recorded);
    let (lower, upper) = PLANNER_BLOB_COUNT_TOLERANCE;
    if recorded == 0 || current * upper < recorded * lower || current * lower > recorded * upper {
        return Ok(PlannerStatisticsWork::Full);
    }
    conn.pragma_update(None, "analysis_limit", PLANNER_ANALYSIS_LIMIT)?;
    let reported: Vec<String> = conn
        .prepare("PRAGMA main.optimize(0x10013)")
        .and_then(|mut statement| statement.query_map([], |row| row.get(0))?.collect())?;
    let all_tables = planner_statistics_tables(conn)?;
    let mut tables = Vec::new();
    let mut retained = false;
    for sql in reported {
        let table = all_tables
            .iter()
            .find(|table| sql == analyze_table_sql(table));
        assert!(
            table.is_some(),
            "SQLite optimize reported an unknown statement: {sql:?}"
        );
        let table = table.expect("matched SQLite ANALYZE statement");
        if can_retain_targeted_statistics(conn, table)? {
            retained = true;
        } else {
            tables.push(table.clone());
        }
    }
    Ok(PlannerStatisticsWork::Tables { tables, retained })
}

fn analyze_table_sql(table: &str) -> String {
    format!(
        "ANALYZE \"main\".{}",
        cache_db::quote_sqlite_identifier(table)
    )
}

fn analyze_nonempty_table(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    let nonempty: bool = conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM main.{})",
            cache_db::quote_sqlite_identifier(table)
        ),
        [],
        |row| row.get(0),
    )?;
    if nonempty {
        conn.execute_batch(&analyze_table_sql(table))?;
    }
    Ok(nonempty)
}

fn record_targeted_planner_statistics(
    conn: &Connection,
    started: Instant,
    analyzed_tables: Vec<String>,
) -> rusqlite::Result<Option<PlannerStatisticsRefresh>> {
    if analyzed_tables.is_empty() {
        return Ok(None);
    }
    conn.flush_prepared_statement_cache();
    Ok(Some(PlannerStatisticsRefresh {
        elapsed: started.elapsed(),
        stat1_rows: planner_statistics_row_count_sqlite(conn)?,
        analyzed_tables,
    }))
}

/// Give a built store the statistics it should already have, at open time.
///
/// A store that holds blobs but no statistics is not a slow path, it is a
/// latency cliff: on `laravel/framework` one `most_relevant_files` call took
/// 405 s with `sqlite_stat1` emptied and 3.3 s after one `ANALYZE` of the same
/// file, a factor of 125 (issue #3016's corpus report, finding F3). The build
/// and collection hooks keep a store this build produced current, so the
/// remaining ways into that state are a store built by a binary older than
/// those hooks and a store built while `BIFROST_STORE_STATISTICS=off` was set.
/// Both are repaired here, once, when the database is opened.
///
/// Runs nothing on an empty database or when sqlite_stat1 has any rows.
/// This read-only preflight covers never-analyzed stores left by older binaries
/// or builds with BIFROST_STORE_STATISTICS=off. Index-level missing-statistics
/// checks are unsuitable: WITHOUT ROWID primary keys use the table name in
/// stat1, and empty partial indexes never get a stat row. Build hooks cover
/// ten-fold growth and tables added by migrations. Ephemeral stores do not
/// call this hook. An analyzed store never takes a write transaction here.
///
/// `ANALYZE` takes a write transaction, and opening a store deliberately takes
/// no build lock, so this can meet another process mid-build. The connection's
/// 120-second busy timeout is what handles that: the repair waits for the
/// builder's current write transaction, and if the whole timeout expires it
/// reports the SQLite error, the caller leaves the store without statistics,
/// and the next open (or that builder's own post-build hook) does the work.
pub fn repair_planner_statistics_on_open(
    conn: &Connection,
) -> Result<Option<PlannerStatisticsRefresh>, String> {
    if !planner_statistics_enabled() {
        return Ok(None);
    }
    if total_blob_count_conn(conn)? == 0 {
        return Ok(None);
    }
    if planner_statistics_row_count(conn)? > 0 {
        return Ok(None);
    }
    refresh_planner_statistics_if_stale(conn)
}

/// Planner statistics captured from real corpus stores, one workspace build
/// per supported language (issue #3016, 2026-09-04). The file's own header
/// records which stores it came from and how the rows were merged.
///
/// The fixture lives in this crate, not in the analyzer store, because the
/// pinned query plans it has to reproduce are spread across this crate's
/// `cache_db` schema tests, the analyzer store's own tests, and the
/// `suite_persistence` integration suite. One copy is the only way all three
/// plan against the same cardinalities.
#[cfg(any(test, feature = "test-support"))]
const REPRESENTATIVE_SQLITE_STAT1: &str = include_str!("testdata/representative_sqlite_stat1.tsv");

/// The two query-planner states every `EXPLAIN QUERY PLAN` pin in this
/// repository must hold in.
///
/// A plan proved only against a database that has never run `ANALYZE` proves
/// nothing about a repository that has been built, because the build hook
/// leaves statistics behind. `Representative` installs the captured
/// statistics, so the second run plans with cardinalities production has.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannerStatisticsState {
    Absent,
    Representative,
}

#[cfg(any(test, feature = "test-support"))]
impl PlannerStatisticsState {
    /// Both states, in the order a pin should run them.
    pub const BOTH: [Self; 2] = [Self::Absent, Self::Representative];

    /// Put `conn` into this state.
    ///
    /// `Absent` asserts the state it names instead of assuming it, so a pin
    /// cannot quietly run its statistics-free half against a database that
    /// already carries statistics.
    pub fn install(self, conn: &Connection) {
        match self {
            Self::Absent => assert_eq!(
                planner_statistics_row_count(conn).expect("sqlite_stat1 row count"),
                0,
                "the statistics-free half of a plan pin needs a database that has never \
                 run ANALYZE"
            ),
            Self::Representative => with_representative_statistics(conn),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Display for PlannerStatisticsState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Absent => "with no planner statistics",
            Self::Representative => "with representative planner statistics",
        })
    }
}

/// Make `conn`'s query planner read the captured corpus statistics.
///
/// `ANALYZE` on the database creates the `sqlite_stat1` table (empty, when the
/// database holds no rows: `ANALYZE` writes no row for an empty table); the
/// captured rows replace its contents; `ANALYZE sqlite_schema` reloads the
/// planner's cached view of the table without recomputing anything. What the
/// planner reads is `sqlite_stat1`, never the rows themselves, so this
/// reproduces a real store's planning inputs without its data.
///
/// Rows naming a table or index this database does not have are skipped: the
/// capture came from the analyzer store, and the same helper serves the
/// semantic-pack catalog, whose schema shares none of it.
#[cfg(any(test, feature = "test-support"))]
pub fn with_representative_statistics(conn: &Connection) {
    conn.execute_batch("ANALYZE;")
        .expect("ANALYZE creates sqlite_stat1");
    conn.execute("DELETE FROM sqlite_stat1", [])
        .expect("clear sqlite_stat1");
    let mut insert = conn
        .prepare("INSERT INTO sqlite_stat1(tbl, idx, stat) VALUES(?1, ?2, ?3)")
        .expect("prepare sqlite_stat1 insert");
    for line in REPRESENTATIVE_SQLITE_STAT1.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('\t');
        let (Some(tbl), Some(idx), Some(stat)) = (fields.next(), fields.next(), fields.next())
        else {
            panic!("captured statistics line is not tab-separated: {line}");
        };
        let idx = if idx.is_empty() { None } else { Some(idx) };
        let known: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = ?1)",
                [idx.unwrap_or(tbl)],
                |row| row.get(0),
            )
            .expect("schema membership");
        if known == 0 {
            continue;
        }
        insert
            .execute(rusqlite::params![tbl, idx, stat])
            .expect("insert captured statistics");
    }
    drop(insert);
    conn.execute_batch("ANALYZE sqlite_schema;")
        .expect("reload planner statistics");
}

fn sweep_with_claim(
    conn: &mut Connection,
    claim: &GcClaim,
    repo: &Repository,
    workspace_root: &Path,
    sweep_store: impl FnOnce(GcAttempt, GcLease) -> Result<GcCompletion, ForceGcError>,
) -> Result<(GcOutcome, GcBlobDeferrals, bool), ForceGcError> {
    conn.pragma_update(None, "temp_store", "FILE")?;
    conn.execute_batch(
        "CREATE TEMP TABLE gc_analyzer_candidates(
           blob_oid TEXT NOT NULL,
           lang TEXT NOT NULL,
           parse_variant BLOB NOT NULL,
           generation INTEGER NOT NULL,
           PRIMARY KEY(blob_oid, lang, parse_variant, generation)
         ) WITHOUT ROWID;",
    )?;

    // The Git reachability walk reads the repository, not the store, and it is
    // the longest part of a collection. It runs before the build lock is
    // taken, so a request that needs the lock never queues behind it.
    // Ruby signature heads published after the walk below are not in its
    // bloom, so only heads that exist before it are candidates.
    let signature_head_floor: i64 = conn.query_row(
        "SELECT COALESCE(MAX(signature_file_id), 0) FROM ruby_signature_files",
        [],
        |row| row.get(0),
    )?;
    let live = live_bloom(repo, workspace_root)?;
    let reclaimed = match reclaim::reclaim(
        conn,
        &claim.db_path,
        reclaim::ReclaimAccess::claimed(claim),
        reclaim::ROW_BUDGET,
        usize::MAX,
    ) {
        Ok(changed) => changed,
        Err(reclaim::ReclaimFailure {
            cause: ForceGcError::Busy,
            changed,
            stale_worklist,
        }) if changed > 0 => {
            record_reclaim_busy(changed, stale_worklist);
            return interrupted_reclaim(conn, claim, changed);
        }
        Err(reclaim::ReclaimFailure {
            cause: ForceGcError::Busy,
            changed,
            stale_worklist,
        }) => {
            record_reclaim_busy(changed, stale_worklist);
            return Err(ForceGcError::Busy);
        }
        Err(failure) => return Err(failure.cause),
    };

    // From here to the candidate and root snapshot, and again during each
    // deletion. Explicitly forced collection holds both locks throughout.
    //
    // A builder commits a blob's facts before it publishes the workspace
    // projection that retains them, and holds this lock across both. The lock
    // is therefore what makes "this blob has no root" a question with an
    // answer: under it, no build is mid-reconciliation, so every committed
    // blob either belongs to a published projection or belongs to none.
    //
    // That is also why the Git walk above may run outside it. A builder that
    // published after the walk but before this point is covered by the
    // `workspace_file_versions` roots read below, inside the deletion
    // transaction; a blob committed after the candidate snapshot is not a
    // candidate at all. What the lock must cover is the pair -- the snapshot
    // and the roots read -- not the walk that seeds them.
    //
    // The vacuum, the planner-statistics refresh, the accounting update and
    // the version-store sweep all run after it is released: none of them can
    // reclaim a row, so none of them needs to exclude a builder.
    let foreground = match claim.collection {
        Collection::Opportunistic => Some(ForegroundStoreWork::for_store(
            analyzer_cache_registry_key(&claim.db_path)?,
        )),
        Collection::Forced(_) => None,
    };
    if foreground.as_ref().is_some_and(|work| work.active()) {
        record_core_stop(GcCoreStop::ForegroundActiveBeforeBuildLock);
        return interrupted_reclaim(conn, claim, reclaimed);
    }
    let Some(build_lock) =
        acquire_build_lock_recorded(claim.collection, &claim.db_path, |holder| {
            GcCoreStop::BuildLockBusy { holder }
        })?
    else {
        return interrupted_reclaim(conn, claim, reclaimed);
    };

    conn.execute_batch(
        "INSERT INTO gc_analyzer_candidates(blob_oid, lang, parse_variant, generation)
         SELECT blobs.blob_oid, blobs.lang, blobs.parse_variant, blobs.generation
         FROM blobs
         LEFT JOIN analysis_epochs AS epochs ON epochs.lang = blobs.lang
         WHERE blobs.generation = COALESCE(epochs.generation, 0);",
    )?;

    #[cfg(any(test, feature = "test-support"))]
    AFTER_RESOLUTION_ROOT_CANDIDATE_SNAPSHOT.with(|hook| {
        let publish = hook.borrow_mut().take();
        if let Some(publish) = publish {
            publish();
        }
    });
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if foreground.as_ref().is_some_and(|work| work.active()) {
        drop(tx);
        record_core_stop(GcCoreStop::ForegroundActiveAfterCandidateSnapshot);
        return interrupted_reclaim(conn, claim, reclaimed);
    }
    let claim_check = check_gc_claim(&tx, &claim.db_path, claim.lease())?;
    if !claim_check.matches() {
        drop(tx);
        record_core_stop(GcCoreStop::ClaimMismatch {
            expected: claim_check.expected,
            actual: claim_check.actual,
        });
        return interrupted_reclaim(conn, claim, reclaimed);
    }
    #[cfg(any(test, feature = "test-support"))]
    AFTER_RESOLUTION_ROOT_WRITE_LOCK.with(|hook| {
        let publish = hook.borrow_mut().take();
        if let Some(publish) = publish {
            publish();
        }
    });
    // Retained versions pin exact identities in the deletion SQL. Their OIDs
    // must not enter the Git bloom and retain another language or variant.
    let dead_analyzer = {
        let mut stmt = tx.prepare(
            "SELECT blob_oid, lang, generation, parse_variant FROM gc_analyzer_candidates
             ORDER BY blob_oid, lang, parse_variant, generation",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, ParseVariant>(3)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|(oid, _, _, variant)| *variant != ParseVariant::Empty || !live.contains(oid))
            .map(|(oid, lang, generation, variant)| {
                let oid =
                    Oid::from_str(&oid).map_err(|error| ForceGcError::from(error.to_string()))?;
                Ok((BlobKey { oid, lang, variant }, generation))
            })
            .collect::<Result<Vec<_>, ForceGcError>>()?
            .into_iter()
            .collect::<Vec<_>>()
    };
    roots::materialize(&tx)?;
    let mut analyzer_dropped = reclaimed;
    let mut blob_deferrals = GcBlobDeferrals::default();
    if foreground.is_none() {
        for (key, generation) in &dead_analyzer {
            analyzer_dropped += delete_analyzer_candidate(&tx, key, *generation)?;
        }
    }
    analyzer_dropped += delete_unreachable_ruby_signature_files(&tx, &live, signature_head_floor)?;
    let root_version = data_version(&tx)?;
    tx.commit()?;
    drop(build_lock);
    let mut yielded = false;
    if let Some(foreground) = foreground.as_deref() {
        for (key, generation) in &dead_analyzer {
            match collect_background_blob(
                conn,
                claim,
                foreground,
                root_version,
                key,
                *generation,
                &mut blob_deferrals,
            ) {
                Ok(dropped) => analyzer_dropped += dropped,
                Err(ForceGcError::Busy) => {
                    yielded = true;
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if yielded {
            if last_core_gc_stop().is_none() {
                record_core_stop(GcCoreStop::BackgroundBlobsBusy);
            }
        } else if foreground.active() {
            yielded = true;
            record_core_stop(GcCoreStop::ForegroundActiveAfterBackgroundBlobs);
        }
    }
    if !yielded {
        // Preserve the old vacuum boundary. Stale-generation transactions
        // free pages for a later collection, after this pass has vacuumed.
        yielded = match maintain_active_sweep(conn, claim, foreground.as_deref(), analyzer_dropped)
        {
            Ok(()) => false,
            Err(ForceGcError::Busy) => true,
            Err(error) => return Err(error),
        };
        if yielded {
            if last_core_gc_stop().is_none() {
                record_core_stop(GcCoreStop::ActiveSweepBusy);
            }
        } else if foreground.as_ref().is_some_and(|work| work.active()) {
            yielded = true;
            record_core_stop(GcCoreStop::ForegroundActiveAfterActiveSweep);
        }
    }
    if !yielded {
        // Active statistics maintenance can create the SQLite statistics tables.
        // Certify the new cookie once before admitting stale blob chunks.
        let lease = claim.lease().recertify(conn, &claim.db_path)?;
        yielded = sweep_store(claim.attempt, lease)? == GcCompletion::Yielded;
        if yielded {
            record_core_stop(GcCoreStop::StoreSweepYielded);
        } else if foreground.as_ref().is_some_and(|work| work.active()) {
            yielded = true;
            record_core_stop(GcCoreStop::ForegroundActiveAfterStoreSweep);
        }
        if !yielded && matches!(claim.collection, Collection::Forced(_)) {
            let tx = active_maintenance_write(conn, claim, None)?;
            cache_db::drain_free_pages(&tx)?;
            tx.commit()?;
        }
    }
    // A later blob can cascade shared class-set rows that made an earlier
    // candidate too expensive. Recheck deferrals after our own deletes or
    // commits from another connection, which includes the stale sweep.
    if !yielded && blob_deferrals.oversized > 0 {
        // Keep the short circuit: a pass that dropped rows never reads the
        // data version here.
        let data_version_changed = if analyzer_dropped > 0 {
            None
        } else {
            Some(data_version(conn)? != root_version)
        };
        yielded = analyzer_dropped > 0 || data_version_changed == Some(true);
        if yielded {
            record_core_stop(GcCoreStop::DeferredBlobRecheck {
                analyzer_dropped,
                data_version_changed,
            });
        }
    }

    // Keep the claim through version-store removal. Completion must be the
    // final fallible step: failure cleanup can still release a live claim,
    // but a completed claim's timestamp may already belong to a new sweep.
    let version_stores_removed = if yielded {
        0
    } else {
        let cache_dir = claim
            .db_path
            .parent()
            .expect("a cache DB path has a parent directory");
        sweep_disused_version_stores(cache_dir)?.len()
    };
    let total_blobs_after = if yielded {
        sqlite_blob_count(conn)?
    } else {
        match record_completed_collection(conn, claim) {
            Ok(total) => total,
            Err(ForceGcError::Busy) => {
                yielded = true;
                sqlite_blob_count(conn)?
            }
            Err(error) => return Err(error),
        }
    };
    Ok((
        GcOutcome {
            ran: true,
            completed: !yielded,
            analyzer_dropped,
            total_blobs_after,
            version_stores_removed,
            deferred: blob_deferrals.costs,
            claim_sequence: claim.sequence,
        },
        blob_deferrals,
        yielded,
    ))
}

fn interrupted_reclaim(
    conn: &Connection,
    claim: &GcClaim,
    changed: usize,
) -> Result<(GcOutcome, GcBlobDeferrals, bool), ForceGcError> {
    if changed == 0 {
        return Err(ForceGcError::Busy);
    }
    Ok((
        GcOutcome {
            ran: true,
            completed: false,
            analyzer_dropped: changed,
            total_blobs_after: sqlite_blob_count(conn)?,
            version_stores_removed: 0,
            deferred: GcDeferredVersions::default(),
            claim_sequence: claim.sequence,
        },
        GcBlobDeferrals::default(),
        true,
    ))
}

fn collection_schema_cookie(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("PRAGMA main.schema_version", [], |row| row.get(0))
}

/// What one claim check read, so a caller can name a mismatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct GcClaimCheck {
    /// The timestamp this lease requires.
    pub expected: i64,
    /// The timestamp `cache_state` currently holds.
    pub actual: i64,
}

impl GcClaimCheck {
    #[doc(hidden)]
    pub fn matches(&self) -> bool {
        self.expected == self.actual
    }
}

/// Verify ownership inside the SQLite write reservation and report both
/// timestamps. ANALYZE can change the cookie by creating statistics tables, so
/// recertify the shape before refusing a changed cookie.
#[doc(hidden)]
pub fn check_gc_claim(
    conn: &Connection,
    path: &Path,
    lease: GcLease,
) -> Result<GcClaimCheck, ForceGcError> {
    lease.recertify(conn, path)?;
    Ok(GcClaimCheck {
        expected: lease.until,
        actual: gc_claim_timestamp(conn)?,
    })
}

/// Verify ownership inside the SQLite write reservation.
#[doc(hidden)]
pub fn gc_claim_matches(
    conn: &Connection,
    path: &Path,
    lease: GcLease,
) -> Result<bool, ForceGcError> {
    check_gc_claim(conn, path, lease).map(|check| check.matches())
}

fn data_version(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("PRAGMA main.data_version", [], |row| row.get(0))
}

/// The SQLite result codes that refused an opportunistic write reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SqliteBusyCodes {
    pub code: rusqlite::ErrorCode,
    pub extended_code: Option<i32>,
}

/// The busy or locked codes of `error`, or `None` for any other failure.
fn sqlite_busy_codes(error: &rusqlite::Error) -> Option<SqliteBusyCodes> {
    let code = error.sqlite_error_code()?;
    if !matches!(
        code,
        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
    ) {
        return None;
    }
    Some(SqliteBusyCodes {
        code,
        extended_code: error.sqlite_extended_error_code(),
    })
}

/// Try an opportunistic write admission without holding up the writer's queue,
/// and report the SQLite codes when the reservation was refused.
#[doc(hidden)]
pub fn try_background_write_checked(
    conn: &mut Connection,
) -> rusqlite::Result<std::result::Result<rusqlite::Transaction<'_>, SqliteBusyCodes>> {
    let timeout = conn.pragma_query_value(None, "busy_timeout", |row| row.get::<_, u64>(0))?;
    conn.busy_timeout(Duration::ZERO)?;
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate);
    conn.busy_timeout(Duration::from_millis(timeout))?;
    match tx {
        Ok(tx) => Ok(Ok(tx)),
        Err(error) => match sqlite_busy_codes(&error) {
            Some(busy) => Ok(Err(busy)),
            None => Err(error),
        },
    }
}

/// Why the last opportunistic collection on this thread stopped short of a
/// complete pass. Diagnostic only: it names the branch that declined and the
/// values that branch had already read, and it changes nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GcCoreStop {
    /// `BIFROST_CACHE_GC` disabled automatic collection.
    AutomaticGcDisabled,
    /// The pass skipped or yielded as busy at a site that records no more
    /// specific stop. `busy` holds the codes of the last SQLite busy error
    /// this pass converted, if any.
    UnattributedBusy {
        phase: GcBusyPhase,
        busy: Option<SqliteBusyCodes>,
    },
    /// Another collection's claim is still live.
    ClaimHeld { claim_until: i64, now: i64 },
    /// Nothing made collection due.
    ClaimNotDue,
    /// The claim transaction could not take the SQLite write lock.
    ClaimSqliteBusy { busy: SqliteBusyCodes },
    /// The repository uses a network-backed promisor remote.
    NetworkPromisorRemote,
    /// Version-store reclamation refused to continue.
    ReclaimBusy {
        changed: usize,
        stale_worklist: bool,
        /// The specific stop reclamation recorded before it refused, such as
        /// a busy build lock with its holder, or `None` if it recorded none.
        cause: Option<Box<GcCoreStop>>,
    },
    /// Reclamation's snapshot no longer matches the database.
    ReclaimStaleWorklist { expected: i64 },
    /// Reclamation could not take the analyzer cache build lock.
    ReclaimBuildLockBusy {
        holder: Option<BuildLockHolderRecord>,
    },
    /// Reclamation's write reservation was refused by SQLite.
    ReclaimSqliteBusy { busy: SqliteBusyCodes },
    /// Foreground store work was active during reclamation.
    ReclaimForegroundActive,
    /// Reclamation's write reservation found another collection's claim.
    ReclaimClaimMismatch { expected: i64, actual: i64 },
    /// Reclamation's discovery query was interrupted by foreground work.
    ReclaimDiscoveryInterrupted,
    /// Foreground store work was active before the build lock was taken.
    ForegroundActiveBeforeBuildLock,
    /// The analyzer cache build lock was held by someone.
    BuildLockBusy {
        holder: Option<BuildLockHolderRecord>,
    },
    /// Foreground store work was active after the candidate snapshot.
    ForegroundActiveAfterCandidateSnapshot,
    /// Another collection replaced this claim after the candidate snapshot.
    ClaimMismatch { expected: i64, actual: i64 },
    /// Foreground store work was active before a background blob was costed.
    BackgroundBlobForegroundActive,
    /// The database changed between the root snapshot and a background blob.
    BackgroundBlobDataVersionChanged { expected: i64, observed: i64 },
    /// The build lock was held while a background blob was collected.
    BackgroundBlobBuildLockBusy {
        holder: Option<BuildLockHolderRecord>,
    },
    /// SQLite refused the write reservation for a background blob.
    BackgroundBlobSqliteBusy { busy: SqliteBusyCodes },
    /// Another collection replaced this claim while a background blob was
    /// being collected.
    BackgroundBlobClaimMismatch { expected: i64, actual: i64 },
    /// Foreground store work became active inside a background blob's
    /// write reservation.
    BackgroundBlobForegroundActiveInTransaction,
    /// Foreground store work became active after the background blobs.
    ForegroundActiveAfterBackgroundBlobs,
    /// Foreground store work was active before an active-sweep reservation.
    ActiveMaintenanceForegroundActive,
    /// Foreground store work became active inside an active-sweep reservation.
    ActiveMaintenanceForegroundActiveInTransaction,
    /// SQLite refused an active-sweep write reservation.
    ActiveMaintenanceSqliteBusy { busy: SqliteBusyCodes },
    /// Another collection replaced this claim inside an active-sweep
    /// write reservation.
    ActiveMaintenanceClaimMismatch { expected: i64, actual: i64 },
    /// Foreground store work became active after the active sweep.
    ForegroundActiveAfterActiveSweep,
    /// A background blob refused as busy without recording a more specific
    /// stop, such as SQLite contention on a statement after its reservation.
    BackgroundBlobsBusy,
    /// The active sweep refused as busy without recording a more specific
    /// stop, such as SQLite contention on a statement after its reservation.
    ActiveSweepBusy,
    /// Foreground store work became active after the store's stale sweep
    /// completed.
    ForegroundActiveAfterStoreSweep,
    /// The store's stale-generation sweep yielded. The store records which of
    /// its steps declined and why.
    StoreSweepYielded,
    /// A deferred oversized blob may have changed cost.
    DeferredBlobRecheck {
        analyzer_dropped: usize,
        /// `None` when the pass dropped rows and never read the data version.
        data_version_changed: Option<bool>,
    },
    /// SQLite refused the reservation that records a completed collection.
    RecordCompletedCollectionSqliteBusy { busy: SqliteBusyCodes },
    /// Another collection replaced this claim before it could be recorded.
    RecordCompletedCollectionClaimMismatch { expected: i64, actual: i64 },
}

thread_local! {
    static LAST_CORE_STOP: std::cell::RefCell<Option<GcCoreStop>> =
        const { std::cell::RefCell::new(None) };
    static RECORDING_CORE_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LAST_SQLITE_BUSY: std::cell::Cell<Option<SqliteBusyCodes>> =
        const { std::cell::Cell::new(None) };
}

/// Where a busy refusal without a specific recorded stop ended the pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GcBusyPhase {
    /// Taking the collection claim.
    Claim,
    /// Anywhere in the sweep after the claim.
    Sweep,
}

fn note_sqlite_busy(error: &rusqlite::Error) {
    if RECORDING_CORE_STOP.with(std::cell::Cell::get) {
        LAST_SQLITE_BUSY.with(|last| last.set(sqlite_busy_codes(error)));
    }
}

/// The catch-all where a busy refusal ends an opportunistic pass: keep any
/// specific stop already recorded, otherwise record that the pass was busy.
fn record_unattributed_busy(phase: GcBusyPhase) {
    if last_core_gc_stop().is_some() {
        return;
    }
    let busy = LAST_SQLITE_BUSY.with(std::cell::Cell::get);
    record_core_stop(GcCoreStop::UnattributedBusy { phase, busy });
}

/// Records stops only inside an opportunistic collection. Forced collection
/// shares the claim and reclamation code, and must not replace the stop of
/// the last opportunistic pass that [`last_core_gc_stop`] reports.
struct OpportunisticStopScope;

impl OpportunisticStopScope {
    fn begin() -> Self {
        LAST_CORE_STOP.with(|slot| *slot.borrow_mut() = None);
        LAST_SQLITE_BUSY.with(|last| last.set(None));
        RECORDING_CORE_STOP.with(|recording| recording.set(true));
        Self
    }
}

impl Drop for OpportunisticStopScope {
    fn drop(&mut self) {
        RECORDING_CORE_STOP.with(|recording| recording.set(false));
    }
}

pub(super) fn record_core_stop(stop: GcCoreStop) {
    if RECORDING_CORE_STOP.with(std::cell::Cell::get) {
        LAST_CORE_STOP.with(|slot| *slot.borrow_mut() = Some(stop));
    }
}

/// Wrap the specific stop reclamation recorded, so its holder or SQLite codes
/// survive the summary of how much reclamation changed before it refused.
fn record_reclaim_busy(changed: usize, stale_worklist: bool) {
    if !RECORDING_CORE_STOP.with(std::cell::Cell::get) {
        return;
    }
    LAST_CORE_STOP.with(|slot| {
        let mut slot = slot.borrow_mut();
        let cause = slot.take().map(Box::new);
        *slot = Some(GcCoreStop::ReclaimBusy {
            changed,
            stale_worklist,
            cause,
        });
    });
}

/// Why the last opportunistic collection on this thread stopped short of a
/// complete pass, for a test or a diagnostic caller to print. Cleared when
/// [`maybe_gc_with_store_sweep`] starts.
#[doc(hidden)]
pub fn last_core_gc_stop() -> Option<GcCoreStop> {
    LAST_CORE_STOP.with(|slot| slot.borrow().clone())
}

fn collect_background_blob(
    conn: &mut Connection,
    claim: &GcClaim,
    foreground: &ForegroundStoreWork,
    root_version: i64,
    key: &BlobKey,
    generation: i64,
    deferrals: &mut GcBlobDeferrals,
) -> Result<usize, ForceGcError> {
    if foreground.active() {
        record_core_stop(GcCoreStop::BackgroundBlobForegroundActive);
        return Err(ForceGcError::Busy);
    }
    let observed_version = data_version(conn)?;
    if observed_version != root_version {
        record_core_stop(GcCoreStop::BackgroundBlobDataVersionChanged {
            expected: root_version,
            observed: observed_version,
        });
        return Err(ForceGcError::Busy);
    }
    // Cost and preliminary liveness need no writer reservation. Recheck the
    // same connection's database version after entering the write transaction.
    let Some(blob_id) = analyzer_candidate_id(conn, key, generation)? else {
        return Ok(0);
    };
    let rows = background_blob_rows(conn, blob_id, key, generation)?;
    if !deferrals.admit(conn, blob_id, rows)? {
        return Ok(0);
    }
    let Some(_build_lock) =
        acquire_build_lock_recorded(claim.collection, &claim.db_path, |holder| {
            GcCoreStop::BackgroundBlobBuildLockBusy { holder }
        })?
    else {
        return Err(ForceGcError::Busy);
    };
    let tx = match try_background_write_checked(conn)? {
        Ok(tx) => tx,
        Err(busy) => {
            record_core_stop(GcCoreStop::BackgroundBlobSqliteBusy { busy });
            return Err(ForceGcError::Busy);
        }
    };
    // An external commit can create a root that is absent from the snapshot.
    // The collector's own blob deletions can only remove roots.
    if foreground.active() {
        record_core_stop(GcCoreStop::BackgroundBlobForegroundActiveInTransaction);
        return Err(ForceGcError::Busy);
    }
    let observed_version = data_version(&tx)?;
    if observed_version != root_version {
        record_core_stop(GcCoreStop::BackgroundBlobDataVersionChanged {
            expected: root_version,
            observed: observed_version,
        });
        return Err(ForceGcError::Busy);
    }
    let claim_check = check_gc_claim(&tx, &claim.db_path, claim.lease())?;
    if !claim_check.matches() {
        record_core_stop(GcCoreStop::BackgroundBlobClaimMismatch {
            expected: claim_check.expected,
            actual: claim_check.actual,
        });
        return Err(ForceGcError::Busy);
    }
    let dropped = delete_analyzer_candidate(&tx, key, generation)?;
    #[cfg(test)]
    AFTER_BACKGROUND_BLOB_DELETE.with(|hook| {
        let hook = hook.borrow_mut().take();
        if let Some(after_delete) = hook {
            after_delete();
        }
    });
    tx.commit()?;
    Ok(dropped)
}

/// Ruby workspace signature heads (#12967) are keyed by content OID alone,
/// not by a `blobs` row, so they leave with their blob's liveness: a head no
/// live blob names is deleted with its rows. A bloom false positive only
/// retains a head, and a head above `floor` was published after the liveness
/// walk, so it waits for the next collection. Readers treat a missing head
/// as unknown facts, and the collection epoch tells a reader that checked
/// its heads earlier that one may be gone.
fn delete_unreachable_ruby_signature_files(
    tx: &rusqlite::Transaction<'_>,
    live: &GrowableBloom,
    floor: i64,
) -> Result<usize, ForceGcError> {
    let dead = {
        let mut heads = tx.prepare(
            "SELECT signature_file_id, content_oid FROM ruby_signature_files
             WHERE signature_file_id <= ?1",
        )?;
        heads
            .query_map([floor], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|(_, oid)| !live.contains(oid))
            .map(|(head, _)| head)
            .collect::<Vec<_>>()
    };
    let mut delete = tx.prepare("DELETE FROM ruby_signature_files WHERE signature_file_id = ?1")?;
    let mut dropped = 0;
    for head in dead {
        dropped += delete.execute([head])?;
    }
    if dropped > 0 {
        tx.execute(
            "UPDATE ruby_signature_collection_epoch SET epoch = epoch + 1 WHERE id = 1",
            [],
        )?;
    }
    Ok(dropped)
}

// A selection is rooted by a certificate in its revision interval, not by a
// publication with the product's digest. A product can be shared across
// revisions and workspaces, each with a different whole-roster digest.
const DEAD_RUST_ROOT_SELECTION: &str = "NOT EXISTS (
     SELECT 1 FROM rust_placement_root_route_publications publication
     LEFT JOIN workspace_revision_incarnations incarnation
       USING(workspace_id,lang,generation,revision)
     WHERE publication.workspace_id=rust_placement_root_route_selections.workspace_id
       AND publication.lang=rust_placement_root_route_selections.lang
       AND publication.generation=rust_placement_root_route_selections.generation
       AND publication.revision>=rust_placement_root_route_selections.valid_from
       AND (rust_placement_root_route_selections.valid_until IS NULL
            OR publication.revision<rust_placement_root_route_selections.valid_until)
       AND publication.incarnation=COALESCE(incarnation.incarnation,0))";

const DEAD_RUST_ROOT_AUTHORITY: &str = "NOT EXISTS (
     SELECT 1 FROM rust_placement_root_route_selections selection
       INDEXED BY rust_placement_root_route_selections_product
     WHERE selection.summary_id=rust_placement_root_route_seals.summary_id
       AND selection.rel_path=rust_placement_root_route_seals.rel_path
       AND selection.blob_id=rust_placement_root_route_seals.blob_id
       AND selection.product_digest=rust_placement_root_route_seals.authority_digest)";

// Both deletes must run under the same SQLite write reservation as their
// liveness checks. A publisher commits the product, selection and certificate
// atomically; a concurrent publication cannot slip between these statements.
pub(crate) fn prune_dead_rust_root_authorities(conn: &Connection) -> rusqlite::Result<usize> {
    let selections = conn.execute(
        &format!(
            "DELETE FROM rust_placement_root_route_selections WHERE {DEAD_RUST_ROOT_SELECTION}"
        ),
        [],
    )?;
    let seals = conn.execute(
        &format!("DELETE FROM rust_placement_root_route_seals WHERE {DEAD_RUST_ROOT_AUTHORITY}"),
        [],
    )?;
    Ok(selections + seals)
}

/// Candidate heads one reclamation statement inspects. A head can cascade
/// hundreds of child rows and hundreds of MiB, so the batch is bounded by the
/// logical rows and payload bytes it deletes, not by a parent-row count.
const SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT: i64 = 256;

/// Payload bytes one reclamation batch deletes. The collection's existing row
/// budget (10,000 logical rows) bounds the same batch independently; always
/// admitting one head keeps an oversized blob making progress.
const SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET: i64 = 16 * 1024 * 1024;

fn has_old_epoch_semantic_ir(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
           SELECT 1 FROM semantic_ir_publications AS publications
           JOIN semantic_ir_producer_epochs AS epochs ON epochs.lang = publications.lang
           WHERE publications.producer_epoch <> epochs.producer_epoch)",
        [],
        |row| row.get(0),
    )
}

/// Reclaim semantic IR heads written under a superseded producer epoch.
///
/// The active epoch is per storage language. A language with no
/// `semantic_ir_producer_epochs` row is left alone: this process cannot say
/// which epoch is current for it. Each reclamation batch runs under the
/// analyzer cache build lock, so it is serialized with an ensure publication,
/// and decrements the blob's payload cost by the deleted head's bytes.
fn reclaim_old_epoch_semantic_ir(
    conn: &mut Connection,
    claim: &GcClaim,
    foreground: Option<&ForegroundStoreWork>,
) -> Result<usize, ForceGcError> {
    if !has_old_epoch_semantic_ir(conn)? {
        return Ok(0);
    }
    let mut total = 0usize;
    // Monotonic PK cursor: a batch never re-scans the live active-epoch prefix
    // it already walked, so each writer transaction reads at most
    // `SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT` semantic IR rows.
    let mut after_blob_id = i64::MIN;
    loop {
        // Yield before taking the next batch's build lock: an opportunistic
        // collection must never sit in front of a foreground writer.
        if foreground.is_some_and(ForegroundStoreWork::active) {
            return Err(ForceGcError::Busy);
        }
        let Some(_build_lock) =
            acquire_build_lock_recorded(claim.collection, &claim.db_path, |holder| {
                GcCoreStop::BuildLockBusy { holder }
            })?
        else {
            return Err(ForceGcError::Busy);
        };
        let tx = active_maintenance_write(conn, claim, foreground)?;
        let (deleted, next_cursor, has_more) = reclaim_old_epoch_semantic_ir_batch(
            &tx,
            after_blob_id,
            SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT,
            reclaim::ROW_BUDGET,
            SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
        )?;
        tx.commit()?;
        total = total.saturating_add(deleted);
        after_blob_id = next_cursor;
        if !has_more {
            break;
        }
    }
    Ok(total)
}

/// Delete one bounded prefix of superseded IR heads past `after_blob_id`. The
/// head owns procedures, candidate-macro rows and footprint coverage by
/// cascading foreign keys, so one delete per blob replaces the whole product.
///
/// The window is at most `candidate_limit` rows in `blob_id` order and never
/// starts again from the table's beginning while a live active-epoch prefix
/// sits ahead of stale heads. A stale head that would exceed `row_budget` or
/// `payload_budget` is left un-deleted and `next_cursor` stops before it, so the
/// next batch starts exactly at that blob. The first stale head in a batch is
/// always admitted so an oversized blob makes progress.
///
/// Returns `(deleted_heads, next_cursor, has_more)`.
fn reclaim_old_epoch_semantic_ir_batch(
    tx: &rusqlite::Transaction<'_>,
    after_blob_id: i64,
    candidate_limit: i64,
    row_budget: usize,
    payload_budget: i64,
) -> rusqlite::Result<(usize, i64, bool)> {
    let window = {
        let mut statement = tx.prepare(
            "SELECT publications.blob_id, publications.producer_epoch,
                    epochs.producer_epoch, publications.logical_rows,
                    publications.payload_bytes
             FROM semantic_ir_publications AS publications
             LEFT JOIN semantic_ir_producer_epochs AS epochs
               ON epochs.lang = publications.lang
             WHERE publications.blob_id > ?1
             ORDER BY publications.blob_id
             LIMIT ?2",
        )?;
        statement
            .query_map(rusqlite::params![after_blob_id, candidate_limit], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if window.is_empty() {
        return Ok((0, after_blob_id, false));
    }
    let mut candidates = Vec::new();
    let mut next_cursor = after_blob_id;
    let mut stopped_for_budget = false;
    let mut logical_rows = 0usize;
    let mut payload_bytes = 0i64;
    for (blob_id, producer_epoch, active_epoch, row_rows, row_bytes) in &window {
        let stale = active_epoch
            .as_deref()
            .is_some_and(|active| active != producer_epoch);
        if !stale {
            next_cursor = *blob_id;
            continue;
        }
        let rows_after = logical_rows.saturating_add((*row_rows).max(1) as usize);
        let bytes_after = payload_bytes.saturating_add(*row_bytes);
        // Always admit the first stale head of this batch so an oversized
        // blob makes progress, but stop before a later one that would exceed
        // a budget: the next batch must start at this un-deleted blob.
        if !candidates.is_empty() && (rows_after > row_budget || bytes_after > payload_budget) {
            stopped_for_budget = true;
            break;
        }
        logical_rows = rows_after;
        payload_bytes = bytes_after;
        candidates.push((*blob_id, *row_bytes));
        next_cursor = *blob_id;
    }
    {
        let mut delete =
            tx.prepare_cached("DELETE FROM semantic_ir_publications WHERE blob_id = ?1")?;
        let mut cost = tx.prepare_cached(
            "UPDATE blob_payload_costs
             SET payload_bytes = MAX(0, payload_bytes - ?2)
             WHERE blob_id = ?1",
        )?;
        let mut cascade = tx.prepare_cached(
            "UPDATE blobs
             SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL
             WHERE id = ?1",
        )?;
        for (blob_id, row_bytes) in &candidates {
            delete.execute([blob_id])?;
            cost.execute(rusqlite::params![blob_id, row_bytes])?;
            cascade.execute([blob_id])?;
        }
    }
    let has_more = stopped_for_budget || window.len() == candidate_limit as usize;
    Ok((candidates.len(), next_cursor, has_more))
}

// Preserve dependent C# and Rust accounting until its owners withdraw it.
const OLD_RESOLUTION_ELIGIBLE: &str = "
    FROM resolution_fragment_interiors AS interiors
    JOIN resolution_producer_epochs AS epochs ON epochs.lang=interiors.lang
    WHERE interiors.producer_epoch<>epochs.producer_epoch
      AND NOT EXISTS(SELECT 1 FROM csharp_using_publications p WHERE p.blob_id=interiors.blob_id)
      AND NOT EXISTS(SELECT 1 FROM csharp_global_using_extent e WHERE e.blob_id=interiors.blob_id)
      AND NOT EXISTS(SELECT 1 FROM rust_placement_root_route_seals s WHERE s.blob_id=interiors.blob_id)
      AND NOT EXISTS(SELECT 1 FROM resolution_unit_summary_members m
        JOIN resolution_unit_summary_versions v ON v.summary_id=m.summary_id
        WHERE m.blob_id=interiors.blob_id)
      AND NOT EXISTS(SELECT 1 FROM resolution_unit_summary_members m
        JOIN rust_placement_root_route_selections s ON s.summary_id=m.summary_id
        WHERE m.blob_id=interiors.blob_id)
      AND NOT EXISTS(SELECT 1 FROM resolution_unit_summary_members m
        JOIN rust_package_route_unit_inputs i ON i.summary_id=m.summary_id
        WHERE m.blob_id=interiors.blob_id)";

const RESOLUTION_RECLAIM_SCAN_LIMIT: i64 = 1024;

// No epoch index is maintained for resolution interiors: bounded PK windows
// yield to foreground work and take no build lock until a stale head is found.
fn find_next_old_epoch_resolution(
    conn: &Connection,
    mut from: i64,
    scan_limit: i64,
    foreground: Option<&ForegroundStoreWork>,
) -> Result<Option<i64>, ForceGcError> {
    assert!(scan_limit > 0);
    let sql = format!(
        "WITH window AS MATERIALIZED (SELECT blob_id FROM resolution_fragment_interiors WHERE blob_id>=?1 ORDER BY blob_id LIMIT ?2) SELECT MIN(CASE WHEN EXISTS(SELECT 1 {OLD_RESOLUTION_ELIGIBLE} AND interiors.blob_id=window.blob_id) THEN window.blob_id END),MAX(window.blob_id),COUNT(*) FROM window"
    );
    loop {
        if foreground.is_some_and(ForegroundStoreWork::active) {
            return Err(ForceGcError::Busy);
        }
        let (first, last, count): (Option<i64>, Option<i64>, i64) = conn
            .prepare_cached(&sql)?
            .query_row(rusqlite::params![from, scan_limit], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        if let Some(first) = first {
            return Ok(Some(first));
        }
        if count < scan_limit {
            return Ok(None);
        }
        let Some(next) = last.and_then(|id| id.checked_add(1)) else {
            return Ok(None);
        };
        from = next;
    }
}

fn reclaim_old_epoch_resolution(
    conn: &mut Connection,
    claim: &GcClaim,
    foreground: Option<&ForegroundStoreWork>,
) -> Result<usize, ForceGcError> {
    let mut total = 0usize;
    let mut from = i64::MIN;
    while let Some(first) =
        find_next_old_epoch_resolution(conn, from, RESOLUTION_RECLAIM_SCAN_LIMIT, foreground)?
    {
        if foreground.is_some_and(ForegroundStoreWork::active) {
            return Err(ForceGcError::Busy);
        }
        let Some(_build_lock) =
            acquire_build_lock_recorded(claim.collection, &claim.db_path, |holder| {
                GcCoreStop::BuildLockBusy { holder }
            })?
        else {
            return Err(ForceGcError::Busy);
        };
        let tx = active_maintenance_write(conn, claim, foreground)?;
        let (deleted, next, more) = reclaim_old_epoch_resolution_batch(
            &tx,
            first,
            SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT,
            reclaim::ROW_BUDGET,
            SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
        )?;
        tx.commit()?;
        total = total.saturating_add(deleted);
        if !more {
            break;
        }
        let Some(next) = next.checked_add(1) else {
            break;
        };
        from = next;
    }
    Ok(total)
}

/// Physical payload attributable to a sealed resolution interior. Visibility
/// projected from canonical source is already charged to the source rows.
#[doc(hidden)]
pub const EFFECTIVE_RESOLUTION_PAYLOAD_BYTES_SQL: &str = "SELECT COALESCE((
 SELECT MAX(0, interior.payload_bytes - CASE
   WHEN meta.declaration_visibility_version IS NOT NULL THEN
     COALESCE((SELECT SUM(length(CAST(property.visibility AS BLOB)))
       FROM resolution_semantic_sites AS site
       JOIN source_native_declaration_bridges AS native
         ON native.blob_id = site.blob_id AND native.source_site = site.source_site
       JOIN source_declaration_visibilities AS property
         ON property.blob_id = native.blob_id AND property.declaration_id = native.declaration_id
       JOIN source_declaration_visibility_readiness AS readiness
         ON readiness.blob_id = site.blob_id AND readiness.available = 1
       WHERE site.blob_id = interior.blob_id AND site.semantic_role = 'definition'), 0)
   ELSE 0 END)
 FROM resolution_fragment_interiors AS interior
 LEFT JOIN blob_meta AS meta ON meta.blob_id = interior.blob_id
 WHERE interior.blob_id = ?1 AND interior.publication_state = 'complete'
), 0)";

#[doc(hidden)]
pub fn effective_resolution_payload_bytes_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
) -> rusqlite::Result<i64> {
    tx.prepare_cached(EFFECTIVE_RESOLUTION_PAYLOAD_BYTES_SQL)?
        .query_row([blob_id], |row| row.get(0))
}

fn reclaim_old_epoch_resolution_batch(
    tx: &rusqlite::Transaction<'_>,
    from: i64,
    candidate_limit: i64,
    row_budget: usize,
    byte_budget: i64,
) -> rusqlite::Result<(usize, i64, bool)> {
    let rows = {
        let sql = format!(
            "WITH window AS MATERIALIZED (SELECT blob_id,semantic_language,logical_rows,payload_bytes FROM resolution_fragment_interiors WHERE blob_id>=?1 ORDER BY blob_id LIMIT ?2) SELECT window.blob_id,window.semantic_language,window.logical_rows,window.payload_bytes,EXISTS(SELECT 1 {OLD_RESOLUTION_ELIGIBLE} AND interiors.blob_id=window.blob_id) FROM window ORDER BY window.blob_id"
        );
        let mut statement = tx.prepare(&sql)?;
        statement
            .query_map(rusqlite::params![from, candidate_limit], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut cursor = from;
    let mut deleted = 0usize;
    let mut logical = 0usize;
    let mut bytes = 0i64;
    let mut stopped = false;
    let mut surface = tx.prepare_cached("DELETE FROM surface_sets WHERE blob_id=?1")?;
    let mut python = if rows
        .iter()
        .any(|(_, language, _, _, eligible)| *eligible && language == "python")
    {
        [
            "DELETE FROM python_binding_source WHERE blob_id=?1",
            "DELETE FROM python_import_module_operands WHERE blob_id=?1",
            "DELETE FROM python_package_path_extensions WHERE blob_id=?1",
            "DELETE FROM resolution_binding_observations WHERE blob_id=?1",
            "DELETE FROM resolution_binding_directives WHERE blob_id=?1",
            "DELETE FROM resolution_binding_scopes WHERE blob_id=?1",
        ]
        .into_iter()
        .map(|sql| tx.prepare_cached(sql))
        .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let mut interior =
        tx.prepare_cached("DELETE FROM resolution_fragment_interiors WHERE blob_id=?1")?;
    let mut cost = tx.prepare_cached(
        "UPDATE blob_payload_costs SET payload_bytes=MAX(0,payload_bytes-?2) WHERE blob_id=?1",
    )?;
    let mut cascade = tx.prepare_cached(
        "UPDATE blobs SET cascade_logical_rows=NULL,cascade_payload_bytes=NULL WHERE id=?1",
    )?;
    for (blob, language, row_count, payload, eligible) in &rows {
        if !eligible {
            cursor = *blob;
            continue;
        }
        let next_rows = logical.saturating_add((*row_count).max(1) as usize);
        let next_bytes = bytes.saturating_add(*payload);
        if deleted > 0 && (next_rows > row_budget || next_bytes > byte_budget) {
            stopped = true;
            break;
        }
        let effective_payload = effective_resolution_payload_bytes_tx(tx, *blob)?;
        surface.execute([blob])?;
        if language == "python" {
            for statement in &mut python {
                statement.execute([blob])?;
            }
        }
        interior.execute([blob])?;
        cost.execute(rusqlite::params![blob, effective_payload])?;
        cascade.execute([blob])?;
        cursor = *blob;
        logical = next_rows;
        bytes = next_bytes;
        deleted += 1;
    }
    Ok((
        deleted,
        cursor,
        stopped || rows.len() == candidate_limit as usize,
    ))
}

/// Sweep unreferenced placement products, return freed pages and refresh planner
/// statistics. Each mutation takes its own claim-checked write reservation.
fn maintain_active_sweep(
    conn: &mut Connection,
    claim: &GcClaim,
    foreground: Option<&ForegroundStoreWork>,
    analyzer_dropped: usize,
) -> Result<(), ForceGcError> {
    let analyzer_dropped =
        analyzer_dropped.saturating_add(reclaim_old_epoch_semantic_ir(conn, claim, foreground)?);
    if conn
        .prepare(&format!(
            "SELECT 1 FROM rust_placement_root_route_selections WHERE {DEAD_RUST_ROOT_SELECTION}
             UNION ALL SELECT 1 FROM rust_placement_root_route_seals WHERE {DEAD_RUST_ROOT_AUTHORITY} LIMIT 1"
        ))?
        .exists([])?
    {
        #[cfg(test)]
        AFTER_RUST_ROOT_SWEEP_PROBE.with(|hook| {
            if let Some(publish) = hook.borrow_mut().take() {
                publish();
            }
        });
        let tx = active_maintenance_write(conn, claim, foreground)?;
        prune_dead_rust_root_authorities(&tx)?;
        tx.commit()?;
    }
    let analyzer_dropped =
        analyzer_dropped.saturating_add(reclaim_old_epoch_resolution(conn, claim, foreground)?);
    let free: i64 = conn.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
    if free > 0 {
        let tx = active_maintenance_write(conn, claim, foreground)?;
        match claim.collection {
            Collection::Forced(_) => cache_db::drain_free_pages(&tx)?,
            Collection::Opportunistic => {
                // At the store's 32-KiB page size, return at most 1 MiB per
                // collection. A retry can inherit pages from many stale commits.
                let mut vacuum = tx.prepare("PRAGMA incremental_vacuum(32)")?;
                let mut pages = vacuum.query([])?;
                while pages.next()?.is_some() {}
            }
        }
        tx.commit()?;
    }

    if (analyzer_dropped == 0 && claim.attempt != GcAttempt::Retry) || !planner_statistics_enabled()
    {
        return Ok(());
    }
    let started = Instant::now();
    let statistics_work = ForegroundStoreWork::for_store(claim.db_path.clone());
    let tx = active_maintenance_write(conn, claim, foreground)?;
    let evidence = match planner_statistics_work(&tx)? {
        PlannerStatisticsWork::Full => {
            let evidence = refresh_planner_statistics_sqlite(&tx)?;
            tx.commit()?;
            statistics_work.planner_statistics_refreshed();
            Some(evidence)
        }
        PlannerStatisticsWork::Tables { tables, .. } => {
            // Report-only optimize has its own reservation. Release it, then
            // give foreground writers a turn between the selected tables.
            tx.commit()?;
            let mut analyzed = Vec::new();
            for table in tables {
                let tx = active_maintenance_write(conn, claim, foreground)?;
                let changed = analyze_nonempty_table(&tx, &table)?;
                tx.commit()?;
                if changed {
                    statistics_work.planner_statistics_refreshed();
                    analyzed.push(table);
                }
            }
            record_targeted_planner_statistics(conn, started, analyzed)?
        }
    };
    if let Some(evidence) = &evidence {
        crate::profiling::note_with(|| {
            format!(
                "cache_gc.planner_statistics refreshed after dropping {analyzer_dropped} rows: \
                 {:.1} ms, {} sqlite_stat1 rows, tables {:?}",
                evidence.elapsed.as_secs_f64() * 1000.0,
                evidence.stat1_rows,
                evidence.analyzed_tables
            )
        });
    }
    Ok(())
}

fn active_maintenance_write<'a>(
    conn: &'a mut Connection,
    claim: &GcClaim,
    foreground: Option<&ForegroundStoreWork>,
) -> Result<rusqlite::Transaction<'a>, ForceGcError> {
    if foreground.is_some_and(ForegroundStoreWork::active) {
        record_core_stop(GcCoreStop::ActiveMaintenanceForegroundActive);
        return Err(ForceGcError::Busy);
    }
    let tx = match claim.collection {
        Collection::Forced(_) => conn.transaction_with_behavior(TransactionBehavior::Immediate)?,
        Collection::Opportunistic => match try_background_write_checked(conn)? {
            Ok(tx) => tx,
            Err(busy) => {
                record_core_stop(GcCoreStop::ActiveMaintenanceSqliteBusy { busy });
                return Err(ForceGcError::Busy);
            }
        },
    };
    if foreground.is_some_and(ForegroundStoreWork::active) {
        record_core_stop(GcCoreStop::ActiveMaintenanceForegroundActiveInTransaction);
        return Err(ForceGcError::Busy);
    }
    let claim_check = check_gc_claim(&tx, &claim.db_path, claim.lease())?;
    if !claim_check.matches() {
        record_core_stop(GcCoreStop::ActiveMaintenanceClaimMismatch {
            expected: claim_check.expected,
            actual: claim_check.actual,
        });
        return Err(ForceGcError::Busy);
    }
    Ok(tx)
}

fn record_completed_collection(
    conn: &mut Connection,
    claim: &GcClaim,
) -> Result<i64, ForceGcError> {
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(error) => {
            if let Some(busy) = sqlite_busy_codes(&error) {
                record_core_stop(GcCoreStop::RecordCompletedCollectionSqliteBusy { busy });
            }
            return Err(error.into());
        }
    };
    let claim_check = check_gc_claim(&tx, &claim.db_path, claim.lease())?;
    if !claim_check.matches() {
        record_core_stop(GcCoreStop::RecordCompletedCollectionClaimMismatch {
            expected: claim_check.expected,
            actual: claim_check.actual,
        });
        return Err(ForceGcError::Busy);
    }
    let total = sqlite_blob_count(&tx)?;
    tx.execute(
        "UPDATE cache_state
         SET last_gc_at = ?1, blobs_at_last_gc = ?2, gc_claim_until = 0
         WHERE id = 1",
        (cache_db::now_unix_seconds(), total),
    )?;
    tx.commit()?;
    Ok(total)
}

/// Exercise the production deletion path on an ephemeral test connection.
#[cfg(any(test, feature = "test-support"))]
pub fn collect_candidates_for_test(
    conn: &mut Connection,
    keep: impl Fn(&str) -> bool,
) -> Result<usize, String> {
    let mut collect = || -> Result<usize, ForceGcError> {
        let candidates = {
            let mut stmt = conn.prepare(
                "SELECT blob_oid, blobs.lang, blobs.generation, parse_variant
                FROM blobs LEFT JOIN analysis_epochs e ON e.lang=blobs.lang
                WHERE blobs.generation=COALESCE(e.generation,0)",
            )?;
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, ParseVariant>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut dead = Vec::new();
        for (oid, lang, generation, variant) in candidates {
            if variant != ParseVariant::Empty || !keep(&oid) {
                let oid = Oid::from_str(&oid).map_err(|e| ForceGcError::from(e.to_string()))?;
                dead.push((BlobKey { oid, lang, variant }, generation));
            }
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let dropped = delete_analyzer_candidates(&tx, &dead)?;
        tx.commit()?;
        Ok(dropped)
    };
    collect().map_err(|error| match error {
        ForceGcError::Busy => "cache GC SQLite database is busy".to_string(),
        error => error.to_string(),
    })
}

#[cfg(any(test, feature = "test-support"))]
fn delete_analyzer_candidates(
    tx: &rusqlite::Transaction<'_>,
    candidates: &[(BlobKey, i64)],
) -> Result<usize, ForceGcError> {
    roots::materialize(tx)?;
    let mut dropped = 0usize;
    for (key, generation) in candidates {
        dropped += delete_analyzer_candidate(tx, key, *generation)?;
    }
    Ok(dropped)
}

fn analyzer_candidate_id(
    conn: &Connection,
    key: &BlobKey,
    generation: i64,
) -> rusqlite::Result<Option<i64>> {
    static SELECT_ID: LazyLock<String> = LazyLock::new(|| {
        let predicate = DELETE_ANALYZER_CANDIDATE_SQL
            .strip_prefix("DELETE FROM blobs")
            .expect("analyzer deletion names blobs");
        format!("SELECT id FROM blobs {predicate}")
    });
    conn.prepare_cached(&SELECT_ID)?
        .query_row(
            (key.oid.to_string(), &key.lang, generation, key.variant),
            |row| row.get(0),
        )
        .optional()
}

fn delete_analyzer_candidate(
    tx: &rusqlite::Transaction<'_>,
    key: &BlobKey,
    generation: i64,
) -> Result<usize, ForceGcError> {
    let oid = key.oid.to_string();
    let params = (&oid, &key.lang, generation, key.variant);
    if key.lang == "csharp"
        && let Some(id) = analyzer_candidate_id(tx, key, generation)?
    {
        tx.prepare_cached("DELETE FROM csharp_source_condition_symbols WHERE blob_id = ?1")?
            .execute([id])?;
        tx.prepare_cached("DELETE FROM csharp_undecided_chains WHERE blob_id = ?1")?
            .execute([id])?;
    }
    let deleted = tx
        .prepare_cached(DELETE_ANALYZER_CANDIDATE_SQL)?
        .execute(params)?;
    if deleted > 0 {
        // The predicate spares mounted blobs, so no file version should lose
        // its blob here. The inventory hook proves it in this transaction.
        crate::definition_inventory::withdraw_definition_inventory_for_deleted_blob_tx(
            tx,
            &oid,
            &key.lang,
            generation,
            key.variant,
        )?;
    }
    Ok(deleted)
}

fn live_bloom(repo: &Repository, workspace_root: &Path) -> Result<GrowableBloom, String> {
    let mut live = gitblob::reachable_bloom(repo)?;
    for root in gitblob::worktree_roots(repo)? {
        let working_tree = gitblob::existing_working_tree_oids(&root)
            .map_err(|error| format!("cache GC could not establish worktree liveness: {error}"))?;
        for oid in working_tree {
            live.insert(oid);
        }
    }
    for oid in ignored_workspace_file_oids(repo, workspace_root)? {
        live.insert(oid);
    }
    Ok(live)
}

/// Blob OIDs of the scheduling workspace's files that Git ignore rules hide
/// from the status-based working-tree scans above (issue #1963: a workspace
/// rooted inside a Git-ignored subtree, such as an extracted archive under
/// `target/`). The workspace enumeration already walks such a root, so its
/// listing is the authority on which files back an active analysis. Tracked
/// and untracked-but-not-ignored files are already live via the worktree
/// scans, so only ignored files are hashed here.
fn ignored_workspace_file_oids(
    repo: &Repository,
    workspace_root: &Path,
) -> Result<std::collections::HashSet<String>, String> {
    let workdir = repo
        .workdir()
        .ok_or_else(|| "repository has no working directory".to_string())?
        .canonicalize()
        .map_err(|err| format!("canonicalizing git workdir: {err}"))?
        .normalize();
    let files = crate::analyzer::project::collect_workspace_files(workspace_root)
        .map_err(|err| format!("walking workspace {}: {err}", workspace_root.display()))?;
    // Stat and hash beneath the one scheduling root the listing used, so a
    // link swapped after listing cannot make this pass read outside it.
    let checkout = crate::contained_read::ContainedRoot::open(workspace_root)
        .map_err(|err| format!("opening workspace {}: {err}", workspace_root.display()))?;
    let mut out = std::collections::HashSet::new();
    for file in files {
        let abs = file.abs_path();
        let ignored = match abs.strip_prefix(&workdir) {
            Ok(rel) => repo.is_path_ignored(rel).unwrap_or(false),
            // An unmappable ignore key must not drop a possibly live object:
            // keep the conservative decision and hash the file.
            Err(_) => true,
        };
        if !ignored {
            continue;
        }
        // The analyzer identifies a working file by hashing its raw bytes
        // (`Liveness::oids_for_files`), so the retained identity must be the
        // same raw-byte hash. This pass is best-effort: a refusal, a missing
        // or unstable file, a non-regular file and a live store are skips,
        // unlike the destructive tracked/untracked pass, whose errors abort.
        if let Ok(Some(resolution)) = crate::gitblob::hash_working_file(&checkout, file.rel_path())
        {
            out.insert(resolution.oid.to_string());
        }
    }
    Ok(out)
}

fn wait_for_gc_claim(
    conn: &mut Connection,
    db_path: &Path,
    collection: Collection,
    wait: Duration,
) -> Result<GcClaim, ForceGcError> {
    let db_path = analyzer_cache_registry_key(db_path)?;
    let deadline = Instant::now() + wait;
    conn.busy_timeout(Duration::ZERO)
        .map_err(|error| error.to_string())?;
    let result = loop {
        // Read without a writer reservation while another collector owns
        // the lease. claim_gc rechecks under the reservation before taking it.
        let candidate = gc_claim_timestamp(conn)
            .map_err(ForceGcError::from)
            .and_then(|lease| {
                if lease > cache_db::now_unix_seconds()
                    && read_gc_claim_release(&db_path, lease).is_none()
                {
                    Ok(None)
                } else {
                    claim_gc(conn, &db_path, collection)
                }
            });
        match candidate {
            Ok(Some(claim)) => break Ok(claim),
            Ok(None) | Err(ForceGcError::Busy) => {}
            Err(error) => break Err(error),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break Err(ForceGcError::Busy);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    };
    conn.busy_timeout(cache_db::BUSY_TIMEOUT)
        .map_err(|error| error.to_string())?;
    result
}

fn gc_claim_timestamp(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT gc_claim_until FROM cache_state WHERE id = 1",
        [],
        |row| row.get(0),
    )
}

fn clear_gc_claim_timestamp(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute("UPDATE cache_state SET gc_claim_until = 0 WHERE id = 1", [])?;
    Ok(())
}

fn claim_gc(
    conn: &mut Connection,
    db_path: &Path,
    collection: Collection,
) -> Result<Option<GcClaim>, ForceGcError> {
    let now = cache_db::now_unix_seconds();
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(error) => {
            if let Some(busy) = sqlite_busy_codes(&error) {
                record_core_stop(GcCoreStop::ClaimSqliteBusy { busy });
            }
            return Err(error.into());
        }
    };
    let claim_until = gc_claim_timestamp(&tx)?;
    let db_path = analyzer_cache_registry_key(db_path)?;
    let recovered = (claim_until > 0)
        .then(|| read_gc_claim_release(&db_path, claim_until))
        .flatten();
    if claim_until > now && recovered.is_none() {
        tx.commit()?;
        record_core_stop(GcCoreStop::ClaimHeld { claim_until, now });
        return Ok(None);
    }
    let attempt = match recovered {
        Some(attempt) => attempt,
        None if claim_until == 0 => GcAttempt::Initial,
        None => GcAttempt::Retry,
    };
    if collection == Collection::Opportunistic
        && attempt == GcAttempt::Initial
        && !gc_due_tx(&tx, &db_path, sqlite_blob_count(&tx)?, now)?
    {
        if recovered.is_some() {
            cache_db::validate_collection_schema(&tx, &db_path)?;
            clear_gc_claim_timestamp(&tx)?;
        }
        tx.commit()?;
        if recovered.is_some() {
            remove_gc_claim_release(&db_path, claim_until);
        }
        record_core_stop(GcCoreStop::ClaimNotDue);
        return Ok(None);
    }
    cache_db::validate_collection_schema(&tx, &db_path)?;
    let mut lease_until = now + GC_CLAIM_TTL_SECS;
    // A marker may outlive its SQLite lease or be unreadable to this user.
    // Its pathname still reserves that timestamp against same-second reuse.
    while lease_until > now {
        match std::fs::symlink_metadata(gc_claim_release_path(&db_path, lease_until)) {
            Ok(_) => lease_until -= 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(format!("checking cache GC lease marker: {error}").into()),
        }
    }
    if lease_until <= now {
        return Err("no unmarked cache GC lease timestamp remains"
            .to_owned()
            .into());
    }
    tx.execute(
        "UPDATE cache_state SET gc_claim_until = ?1 WHERE id = 1",
        [lease_until],
    )?;
    let sequence = GC_CLAIM_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let schema_cookie = collection_schema_cookie(&tx)?;
    tx.commit()?;
    if claim_until > 0 {
        remove_gc_claim_release(&db_path, claim_until);
    }
    Ok(Some(GcClaim {
        db_path,
        collection,
        attempt,
        lease_until,
        schema_cookie,
        sequence,
    }))
}

/// Collection is due when a closed summary or crate version is selected by no
/// head and no leased revision, or when an interrupted reclaim left a header in
/// `reclaiming`. Those versions own the headers that hold nearly all reclaimable
/// rows (on `s500-git`, all but about 100 of the 1.6 M rows one re-derivation
/// left). Legacy Rust frontier footprint leaves also make collection due until
/// they have drained. The other interval tables reclaim
/// prunes (file versions, refusals, Go and C# publications) are pruned whenever
/// collection runs for any reason, but do not make it due by themselves.
///
/// The common store has no closed version, no header mid-reclaim and no
/// legacy footprints. The version and header checks use partial indexes, and only when a closed
/// version exists are the leases read to ask whether some revision still
/// selects it.
fn reclaimable_versions_tx(
    tx: &rusqlite::Transaction<'_>,
    db_path: &Path,
) -> Result<bool, ForceGcError> {
    let (reclaiming, closed): (bool, bool) = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM resolution_unit_summaries
                         INDEXED BY resolution_unit_summaries_reclaiming
                       WHERE publication_state = 'reclaiming'),
                EXISTS(SELECT 1 FROM resolution_unit_summary_versions
                         INDEXED BY resolution_unit_summary_versions_closed
                       WHERE valid_until IS NOT NULL)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if reclaiming {
        return Ok(true);
    }
    if !closed {
        return Ok(false);
    }
    reclaim::fill_leased(tx, &crate::cache_leases::live_leases(db_path)?)?;
    let unselected = |table: &str| {
        let table_index = format!("{table}_closed");
        format!(
            "EXISTS(SELECT 1 FROM {table} AS v INDEXED BY {table_index}
               WHERE v.valid_until IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM workspace_heads AS h
                                 WHERE h.workspace_id = v.workspace_id AND h.lang = v.lang
                                   AND h.generation = v.generation
                                   AND h.revision >= v.valid_from AND h.revision < v.valid_until)
                 AND NOT EXISTS (SELECT 1 FROM temp.gc_leased AS l
                                 WHERE l.workspace_id = v.workspace_id AND l.lang = v.lang
                                   AND l.generation = v.generation
                                   AND l.revision >= v.valid_from AND l.revision < v.valid_until)
                 AND NOT EXISTS (SELECT 1 FROM pending_candidate_revisions AS p
                                 JOIN workspace_revisions AS r
                                   ON r.workspace_id = p.workspace_id
                                  AND r.lang = p.lang
                                  AND r.generation = p.generation
                                  AND r.retiring <> 2
                                  AND r.revision >= COALESCE(
                                    p.predecessor_revision, p.min_candidate_revision)
                                 WHERE p.workspace_id = v.workspace_id AND p.lang = v.lang
                                   AND p.generation = v.generation
                                   AND r.revision >= v.valid_from AND r.revision < v.valid_until))"
        )
    };
    let sql = format!("SELECT {}", unselected("resolution_unit_summary_versions"));
    Ok(tx.query_row(&sql, [], |row| row.get(0))?)
}

/// The blob-growth rule first, because it reads one row; the reclaimable-version
/// rule only when growth does not already make collection due.
fn gc_due_tx(
    tx: &rusqlite::Transaction<'_>,
    db_path: &Path,
    current_total: i64,
    now: i64,
) -> Result<bool, ForceGcError> {
    let (last_gc_at, blobs_at_last_gc): (i64, i64) = tx.query_row(
        "SELECT last_gc_at, blobs_at_last_gc FROM cache_state WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let growth = current_total - blobs_at_last_gc;
    if growth > 0
        && (growth > AUTO_BLOB_THRESHOLD.load(Ordering::Relaxed)
            || now.saturating_sub(last_gc_at) >= MIN_INTERVAL_SECS.load(Ordering::Relaxed))
    {
        return Ok(true);
    }
    reclaimable_versions_tx(tx, db_path)
}

fn release_gc_claim(
    claim: &GcClaim,
    conn: &mut Connection,
    next_claim: i64,
    cleanup_cancel: Option<&CancellationToken>,
) -> Result<(), ForceGcError> {
    // No build lock or writer reservation remains held. Give the current
    // writer a chance to finish, but keep each SQLite attempt short so close
    // can stop waiting without cancelling uncontended collection or cleanup.
    let deadline = Instant::now() + cache_db::BUSY_TIMEOUT;
    conn.busy_timeout(Duration::from_millis(50))
        .map_err(|error| format!("configuring cache GC claim release: {error}"))?;
    loop {
        if claim.lease_until <= cache_db::now_unix_seconds() {
            return Ok(());
        }
        let result = (|| -> Result<(), ForceGcError> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if gc_claim_matches(&tx, &claim.db_path, claim.lease())? {
                tx.execute(
                    "UPDATE cache_state SET gc_claim_until = ?1 WHERE id = 1",
                    [next_claim],
                )?;
            }
            tx.commit()?;
            Ok(())
        })();
        match result {
            Err(ForceGcError::Busy) => {
                if cleanup_cancel.is_some_and(CancellationToken::is_cancelled)
                    || Instant::now() >= deadline
                {
                    if !gc_claim_matches(conn, &claim.db_path, claim.lease())? {
                        return Ok(());
                    }
                    return write_gc_claim_release(claim, next_claim).map_err(|error| {
                        format!(
                            "releasing cache GC claim while SQLite is busy: {error} (lease remains at {})",
                            claim.lease_until
                        )
                        .into()
                    });
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            other => return other,
        }
    }
}

fn gc_claim_release_path(db_path: &Path, lease: i64) -> PathBuf {
    analyzer_sidecar_path(db_path, &format!("{GC_CLAIM_RELEASE_PREFIX}{lease}"))
}

/// The marker can confirm that this schema's holder relinquished the exact
/// lease. Claim admission still validates the actual schema under its write
/// reservation before acting on the marker.
fn read_gc_claim_release(db_path: &Path, lease: i64) -> Option<GcAttempt> {
    let path = gc_claim_release_path(db_path, lease);
    let result = crate::host_input::open_regular_file_without_symlinks(&path).and_then(|file| {
        let mut marker = String::new();
        // Read one extra byte so trailing data invalidates the marker.
        file.take((GC_CLAIM_RELEASE_SCHEMA.len() + "retry\n".len() + 1) as u64)
            .read_to_string(&mut marker)?;
        match marker.strip_prefix(GC_CLAIM_RELEASE_SCHEMA.as_str()) {
            Some("clear\n") => Ok(GcAttempt::Initial),
            Some("retry\n") => Ok(GcAttempt::Retry),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unrecognized schema identity or disposition",
            )),
        }
    });
    match result {
        Ok(attempt) => Some(attempt),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            crate::profiling::note_with(|| {
                format!(
                    "cache_gc ignoring release marker {}: {error}",
                    path.display()
                )
            });
            None
        }
    }
}

fn remove_gc_claim_release(db_path: &Path, lease: i64) {
    let path = gc_claim_release_path(db_path, lease);
    if let Err(error) = std::fs::remove_file(&path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        crate::profiling::note_with(|| {
            format!(
                "cache_gc could not retire release marker {}: {error}",
                path.display()
            )
        });
    }
}

pub(crate) fn remove_gc_claim_release_markers(store: &Path) -> std::io::Result<()> {
    let stem = analyzer_sidecar_path(store, GC_CLAIM_RELEASE_PREFIX);
    let prefix = stem
        .file_name()
        .expect("cache marker prefix")
        .as_encoded_bytes();
    for entry in std::fs::read_dir(store.parent().expect("cache directory"))? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .strip_prefix(prefix)
            .is_some_and(|suffix| !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit))
        {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn write_gc_claim_release(claim: &GcClaim, next_claim: i64) -> Result<(), String> {
    let path = gc_claim_release_path(&claim.db_path, claim.lease_until);
    let disposition = if next_claim == 0 {
        "clear\n"
    } else {
        "retry\n"
    };
    if claim.lease_until <= cache_db::now_unix_seconds() {
        return Ok(());
    }
    let marker = format!("{}{disposition}", GC_CLAIM_RELEASE_SCHEMA.as_str());
    write_analyzer_sidecar(&path, marker.as_bytes())
        .map_err(|error| format!("recording GC claim release {}: {error}", path.display()))
}

#[cfg(any(test, feature = "test-support"))]
fn total_blob_count(db_path: &Path) -> Result<i64, String> {
    let conn = cache_db::open_unified_connection(db_path)?;
    total_blob_count_conn(&conn)
}

fn total_blob_count_conn(conn: &Connection) -> Result<i64, String> {
    sqlite_blob_count(conn).map_err(|err| format!("cache GC SQLite error: {err}"))
}

fn sqlite_blob_count(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
}

#[cfg(any(test, feature = "test-support"))]
pub struct GcTuningGuard {
    previous_threshold: i64,
    previous_interval: i64,
    _lock: MutexGuard<'static, ()>,
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GcTuningGuard {
    fn drop(&mut self) {
        AUTO_BLOB_THRESHOLD.store(self.previous_threshold, Ordering::Relaxed);
        MIN_INTERVAL_SECS.store(self.previous_interval, Ordering::Relaxed);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_tuning_for_test(auto_threshold: i64, min_interval_secs: i64) -> GcTuningGuard {
    let lock = gc_tuning_lock()
        .lock()
        .expect("GC tuning test mutex poisoned");
    let previous_threshold = AUTO_BLOB_THRESHOLD.swap(auto_threshold, Ordering::Relaxed);
    let previous_interval = MIN_INTERVAL_SECS.swap(min_interval_secs, Ordering::Relaxed);
    GcTuningGuard {
        previous_threshold,
        previous_interval,
        _lock: lock,
    }
}

#[cfg(any(test, feature = "test-support"))]
fn gc_tuning_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_accounting_for_test(
    db_path: &Path,
    last_gc_at: i64,
    blobs_at_last_gc: i64,
) -> Result<(), String> {
    let mut conn = cache_db::open_unified_connection(db_path)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| format!("cache GC SQLite error: {err}"))?;
    tx.execute(
        "UPDATE cache_state
         SET last_gc_at = ?1, blobs_at_last_gc = ?2, gc_claim_until = 0
         WHERE id = 1",
        (last_gc_at, blobs_at_last_gc),
    )
    .map_err(|err| format!("cache GC SQLite error: {err}"))?;
    tx.commit()
        .map_err(|err| format!("cache GC SQLite error: {err}"))?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub fn gc_accounting_for_test(db_path: &Path) -> rusqlite::Result<(i64, i64)> {
    let conn = Connection::open(db_path)?;
    conn.query_row(
        "SELECT last_gc_at, blobs_at_last_gc FROM cache_state WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

#[cfg(any(test, feature = "test-support"))]
pub fn total_blob_count_for_test(db_path: &Path) -> Result<i64, String> {
    total_blob_count(db_path)
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::{Connection, OptionalExtension};

    use super::*;

    #[test]
    fn busy_without_a_specific_stop_records_an_unattributed_reason() {
        let busy = || {
            ForceGcError::from(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                None,
            ))
        };
        let _scope = OpportunisticStopScope::begin();
        assert!(matches!(busy(), ForceGcError::Busy));
        record_unattributed_busy(GcBusyPhase::Sweep);
        assert_eq!(
            last_core_gc_stop(),
            Some(GcCoreStop::UnattributedBusy {
                phase: GcBusyPhase::Sweep,
                busy: Some(SqliteBusyCodes {
                    code: rusqlite::ErrorCode::DatabaseBusy,
                    extended_code: Some(rusqlite::ffi::SQLITE_BUSY),
                }),
            })
        );
        // A specific stop recorded first is kept.
        let _scope = OpportunisticStopScope::begin();
        record_core_stop(GcCoreStop::ClaimNotDue);
        record_unattributed_busy(GcBusyPhase::Claim);
        assert_eq!(last_core_gc_stop(), Some(GcCoreStop::ClaimNotDue));
    }

    #[test]
    #[hardwon(
        "#18214: a forked child's inherited build-lock fd kept the flock after the guard dropped"
    )]
    fn inherited_descriptors_do_not_keep_build_lock_or_holder_mark() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.sqlite");
        let guard = AnalyzerCacheBuildLock::acquire(&db, "original").unwrap();
        let inherited_lock = guard._file.try_clone().unwrap();
        let inherited_mark = guard._holder_mark.as_ref().unwrap().try_clone().unwrap();
        drop(guard);
        assert!(BuildLockHolder::read(&db).is_none());
        let next = AnalyzerCacheBuildLock::try_acquire(&db, "next").unwrap();
        assert!(next.is_some(), "inherited descriptor kept the build lock");
        drop((inherited_lock, inherited_mark, next));
    }

    #[test]
    fn resolution_reclamation_classifies_non_cascading_foreign_keys() {
        use std::collections::HashSet;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../migrations/cache/current-schema.sql"))
            .unwrap();
        let tables = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type='table'")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let mut edges = Vec::new();
        for table in tables {
            let quoted = table.replace('"', "\"\"");
            let mut stmt = conn
                .prepare(&format!("PRAGMA foreign_key_list(\"{quoted}\")"))
                .unwrap();
            for row in stmt
                .query_map([], |r| Ok((r.get::<_, String>(2)?, r.get::<_, String>(6)?)))
                .unwrap()
            {
                let (parent, deletion) = row.unwrap();
                edges.push((table.clone(), parent, deletion));
            }
        }
        let closure = |root: &str| {
            let mut result = HashSet::from([root.to_owned()]);
            loop {
                let before = result.len();
                for (child, parent, deletion) in &edges {
                    if deletion == "CASCADE" && result.contains(parent) {
                        result.insert(child.clone());
                    }
                }
                if result.len() == before {
                    break;
                }
            }
            result
        };
        let resolution = closure("resolution_fragment_interiors");
        let python = closure("python_binding_source");
        let external = edges
            .iter()
            .filter(|(child, parent, deletion)| {
                resolution.contains(parent)
                    && deletion != "CASCADE"
                    && !resolution.contains(child)
                    && !python.contains(child)
            })
            .map(|(child, parent, _)| (child.as_str(), parent.as_str()))
            .collect::<HashSet<_>>();
        assert_eq!(
            external,
            HashSet::from([("csharp_global_using_extent", "resolution_root_imports")])
        );
        let dual_owned = edges
            .iter()
            .filter(|(child, parent, deletion)| {
                resolution.contains(child)
                    && !resolution.contains(parent)
                    && parent != "blobs"
                    && deletion == "CASCADE"
            })
            .map(|(child, _, _)| child.as_str())
            .collect::<HashSet<_>>();
        assert_eq!(dual_owned, HashSet::from(["resolution_binding_slots"]));
    }

    #[test]
    #[hardwon("#3737: a workspace blob root must not retain superseded resolution interiors")]
    fn old_resolution_reclaims_python_native_rows_on_current_schema() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../migrations/cache/current-schema.sql"))
            .unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;
            INSERT INTO blobs(id,blob_oid,lang,generation,cascade_logical_rows,cascade_payload_bytes) VALUES(1,'1111111111111111111111111111111111111111','python',0,50,50);
            INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(printf('%064x',1),'python',0,1);
            INSERT INTO workspace_resolution_content_roots(workspace_id,lang,generation,revision,blob_id) VALUES(printf('%064x',1),'python',0,1,1);
            INSERT INTO resolution_producer_epochs VALUES('python','active');
            INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,logical_rows,payload_bytes,publication_state,expected_semantic_site_count) VALUES(1,'python','python','old',zeroblob(32),2,30,'building',0);
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(1,'python',0,'',0,0,0,0,0,0,0,0,0);
            INSERT INTO blob_payload_costs VALUES(1,100);
            INSERT INTO python_binding_source(blob_id,format,export_curated,export_wildcard) VALUES(1,1,0,0);
            INSERT INTO resolution_binding_scopes(blob_id,scope,parent_scope) VALUES(1,0,NULL);
            UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=1;").unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_resolution_batch(&tx, 0, 256, 10000, 16000000).unwrap(),
            (1, 1, false)
        );
        tx.commit().unwrap();
        for table in [
            "python_binding_source",
            "resolution_binding_scopes",
            "resolution_fragment_interiors",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            70
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM blobs WHERE id=1", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM workspace_resolution_content_roots WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert!(conn.query_row("SELECT cascade_logical_rows IS NULL AND cascade_payload_bytes IS NULL FROM blobs WHERE id=1", [], |r| r.get::<_, bool>(0)).unwrap());
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
    }

    #[test]
    #[hardwon("#3737: stale interiors must not silently truncate complete Rust topologies")]
    fn old_resolution_preserves_route_pinned_summary_until_input_is_removed() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../migrations/cache/current-schema.sql"))
            .unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;
            INSERT INTO blobs(id,blob_oid,lang,generation,cascade_logical_rows,cascade_payload_bytes) VALUES(1,'1111111111111111111111111111111111111111','rust',0,50,50);
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,0);
            INSERT INTO blob_payload_costs VALUES(1,100);
            INSERT INTO resolution_producer_epochs VALUES('rust','active');
            INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,logical_rows,payload_bytes,publication_state,expected_semantic_site_count) VALUES(1,'rust','rust','old',zeroblob(32),2,30,'building',0);
            UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=1;
            INSERT INTO workspace_revisions VALUES(printf('%064x',1),'rust',0,1,0);
            INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,file_present) VALUES(1,printf('%064x',1),'rust',0,'Cargo.toml',printf('%040x',1),'configuration',1,1);
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'old',zeroblob(32),1,zeroblob(32),'complete');
            INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,1,'lib.rs','declared');
            INSERT INTO rust_package_route_input_versions(input_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,derivation_identity,valid_from,input_digest) VALUES(1,printf('%064x',1),0,'Cargo.toml',1,zeroblob(32),1,zeroblob(32));
            INSERT INTO rust_package_route_unit_inputs(input_set_id,workspace_id,generation,unit_key,configuration_digest,summary_id) VALUES(1,printf('%064x',1),0,zeroblob(32),zeroblob(32),1);").unwrap();

        assert_eq!(
            find_next_old_epoch_resolution(&conn, 0, 256, None).unwrap(),
            None
        );
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_resolution_batch(&tx, 0, 256, 10000, 16000000)
                .unwrap()
                .0,
            0
        );
        tx.commit().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );

        conn.execute(
            "DELETE FROM rust_package_route_unit_inputs WHERE summary_id=1",
            [],
        )
        .unwrap();
        assert_eq!(
            find_next_old_epoch_resolution(&conn, 0, 256, None).unwrap(),
            Some(1)
        );
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_resolution_batch(&tx, 1, 256, 10000, 16000000)
                .unwrap()
                .0,
            1
        );
        tx.commit().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            70
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
    }

    #[test]
    #[hardwon("#3737: reclaiming resolution must not subtract source-backed projected visibility")]
    fn old_resolution_batches_obey_budgets_and_preserve_pinned_and_current() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER PRIMARY KEY,cascade_logical_rows INTEGER,cascade_payload_bytes INTEGER);
          CREATE TABLE blob_payload_costs(blob_id INTEGER PRIMARY KEY,payload_bytes INTEGER);
          CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY,lang TEXT,semantic_language TEXT,producer_epoch TEXT,logical_rows INTEGER,payload_bytes INTEGER,publication_state TEXT DEFAULT 'complete');
          CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY,declaration_visibility_version INTEGER);
          CREATE TABLE resolution_semantic_sites(blob_id INTEGER,source_site INTEGER,semantic_role TEXT);
          CREATE TABLE source_native_declaration_bridges(blob_id INTEGER,source_site INTEGER,declaration_id INTEGER);
          CREATE TABLE source_declaration_visibilities(blob_id INTEGER,declaration_id INTEGER,visibility TEXT);
          CREATE TABLE source_declaration_visibility_readiness(blob_id INTEGER,available INTEGER);
          CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY,producer_epoch TEXT);
          CREATE TABLE workspace_resolution_content_roots(blob_id INTEGER);
          CREATE TABLE csharp_using_publications(blob_id INTEGER);
          CREATE TABLE csharp_global_using_extent(blob_id INTEGER);
          CREATE TABLE rust_placement_root_route_seals(blob_id INTEGER);
          CREATE TABLE resolution_unit_summary_members(blob_id INTEGER,summary_id INTEGER);
          CREATE TABLE resolution_unit_summary_versions(summary_id INTEGER);
          CREATE TABLE rust_placement_root_route_selections(summary_id INTEGER);
          CREATE TABLE rust_package_route_unit_inputs(summary_id INTEGER);
          CREATE TABLE surface_sets(blob_id INTEGER);
          INSERT INTO blobs VALUES(1,9,9),(2,9,9),(3,9,9),(4,9,9),(5,9,9);
          INSERT INTO blob_payload_costs VALUES(1,100),(2,100),(3,100),(4,100),(5,100);
          INSERT INTO resolution_producer_epochs VALUES('java','new');
          INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,logical_rows,payload_bytes) VALUES(1,'java','java','old',6000,40),(2,'java','java','old',6000,30),(3,'java','java','new',1,20),(4,'go','go','old',1,20),(5,'java','java','old',1,20);
          INSERT INTO blob_meta VALUES(1,1);
          INSERT INTO resolution_semantic_sites VALUES(1,5,'definition');
          INSERT INTO source_native_declaration_bridges VALUES(1,5,7);
          INSERT INTO source_declaration_visibilities VALUES(1,7,'public');
          INSERT INTO source_declaration_visibility_readiness VALUES(1,1);
          INSERT INTO rust_placement_root_route_seals VALUES(5);").unwrap();
        let work =
            ForegroundStoreWork::for_store(std::env::temp_dir().join("d2-resolution-locator-busy"));
        let guard = work.register();
        assert!(matches!(
            find_next_old_epoch_resolution(
                &Connection::open_in_memory().unwrap(),
                i64::MIN,
                2,
                Some(&work)
            ),
            Err(ForceGcError::Busy)
        ));
        drop(guard);
        assert_eq!(
            find_next_old_epoch_resolution(&conn, i64::MIN, 2, None).unwrap(),
            Some(1)
        );
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_resolution_batch(&tx, 0, 256, 10000, 16000000).unwrap(),
            (1, 1, true)
        );
        assert_eq!(
            reclaim_old_epoch_resolution_batch(&tx, 2, 256, 10000, 16000000).unwrap(),
            (1, 5, false)
        );
        tx.commit().unwrap();
        assert_eq!(
            find_next_old_epoch_resolution(&conn, i64::MIN, 2, None).unwrap(),
            None
        );
        assert_eq!(
            conn.query_row(
                "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            66
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            3
        );
        assert!(conn.query_row("SELECT cascade_logical_rows IS NULL AND cascade_payload_bytes IS NULL FROM blobs WHERE id=1", [], |r| r.get::<_, bool>(0)).unwrap());
        conn.execute_batch("INSERT INTO blobs VALUES(6,1,1),(7,1,1),(8,1,1),(9,1,1); INSERT INTO blob_payload_costs VALUES(6,20000000),(7,20000000),(8,30000000),(9,100); INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,logical_rows,payload_bytes) VALUES(6,'java','java','old',1,10000000),(7,'java','java','old',1,10000000),(8,'java','java','old',1,20000000),(9,'java','java','old',1,1);").unwrap();
        assert_eq!(
            find_next_old_epoch_resolution(&conn, i64::MIN, 2, None).unwrap(),
            Some(6),
            "active, no-epoch and pinned heads span multiple windows"
        );
        let tx = conn.transaction().unwrap();
        for (after, expected) in [
            (5, (1, 6, true)),
            (6, (1, 7, true)),
            (7, (1, 8, true)),
            (8, (1, 9, false)),
        ] {
            assert_eq!(
                reclaim_old_epoch_resolution_batch(&tx, after + 1, 256, 10000, 16000000).unwrap(),
                expected
            );
        }
        tx.commit().unwrap();
        conn.execute_batch("INSERT INTO blobs VALUES(10,1,1); INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,logical_rows,payload_bytes) VALUES(10,'java','java','old',1,1); INSERT INTO csharp_using_publications VALUES(10);").unwrap();
        assert!(
            find_next_old_epoch_resolution(&conn, i64::MIN, 2, None)
                .unwrap()
                .is_none(),
            "an unwithdrawn publication must stay pinned"
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors WHERE blob_id=10",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,logical_rows,payload_bytes) VALUES(?1,'java','java','old',1,1)",
            [i64::MIN],
        )
        .unwrap();
        assert_eq!(
            find_next_old_epoch_resolution(&conn, i64::MIN, 2, None).unwrap(),
            Some(i64::MIN)
        );
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_resolution_batch(&tx, i64::MIN, 256, 10000, 16000000)
                .unwrap()
                .0,
            1
        );
        tx.commit().unwrap();
    }

    #[test]
    fn cache_gc_reclaims_old_epoch_semantic_ir_and_updates_blob_accounting() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(
               id INTEGER PRIMARY KEY,
               cascade_logical_rows INTEGER,
               cascade_payload_bytes INTEGER);
             CREATE TABLE blob_payload_costs(
               blob_id INTEGER PRIMARY KEY,
               payload_bytes INTEGER NOT NULL);
             CREATE TABLE semantic_ir_publications(
               blob_id INTEGER PRIMARY KEY,
               lang TEXT NOT NULL,
               producer_epoch TEXT NOT NULL,
               logical_rows INTEGER NOT NULL,
               payload_bytes INTEGER NOT NULL);
             CREATE TABLE semantic_ir_producer_epochs(
               lang TEXT PRIMARY KEY,
               producer_epoch TEXT NOT NULL);
             INSERT INTO blobs VALUES(1,5,50),(2,7,70),(3,9,90),(4,11,110),
                                     (5,13,130),(6,15,150);
             INSERT INTO blob_payload_costs VALUES(1,100),(2,200),(3,300),(4,50),(5,10),(6,20);
             INSERT INTO semantic_ir_publications VALUES(1,'rust','old',6000,40);
             INSERT INTO semantic_ir_publications VALUES(2,'rust','active',1,0);
             -- go has no active epoch row, so its heads are left alone.
             INSERT INTO semantic_ir_publications VALUES(3,'go','stale',1,150);
             INSERT INTO semantic_ir_publications VALUES(4,'cpp','stale',1,25);
             -- The cost is clamped at zero rather than going negative.
             INSERT INTO semantic_ir_publications VALUES(5,'rust','old',6000,500);
             -- One oversized head is admitted alone so it makes progress.
             INSERT INTO semantic_ir_publications VALUES(6,'rust','old',1,20000000);
             INSERT INTO semantic_ir_producer_epochs VALUES('rust','active');",
        )
        .unwrap();
        // The logical-row budget stops before the second 6,000-row head; the
        // cursor parks immediately before that un-deleted stale blob.
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                i64::MIN,
                SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (1, 4, true)
        );
        tx.commit().unwrap();
        // The payload budget stops before the oversized head.
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                4,
                SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (1, 5, true)
        );
        tx.commit().unwrap();
        // The oversized head is admitted alone, and then the reclaim is done.
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                5,
                SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (1, 6, false)
        );
        tx.commit().unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                6,
                SEMANTIC_IR_RECLAIM_CANDIDATE_LIMIT,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (0, 6, false)
        );
        tx.commit().unwrap();

        let publications: Vec<i64> = conn
            .prepare("SELECT blob_id FROM semantic_ir_publications ORDER BY blob_id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(publications, [2, 3, 4]);
        let costs: Vec<(i64, i64)> = conn
            .prepare("SELECT blob_id, payload_bytes FROM blob_payload_costs ORDER BY blob_id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            costs,
            [(1, 60), (2, 200), (3, 300), (4, 50), (5, 0), (6, 0)]
        );
        let cascades: Vec<(i64, Option<i64>, Option<i64>)> = conn
            .prepare(
                "SELECT id, cascade_logical_rows, cascade_payload_bytes
                 FROM blobs ORDER BY id",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            cascades,
            [
                (1, None, None),
                (2, Some(7), Some(70)),
                (3, Some(9), Some(90)),
                (4, Some(11), Some(110)),
                (5, None, None),
                (6, None, None),
            ]
        );

        // With a one-row candidate limit the cursor still advances through
        // the remaining live or epoch-less heads instead of rescanning from
        // the start; none of them is stale, so nothing is deleted.
        for (after, expected_cursor) in [(1, 2), (2, 3), (3, 4)] {
            let tx = conn.transaction().unwrap();
            assert_eq!(
                reclaim_old_epoch_semantic_ir_batch(
                    &tx,
                    after,
                    1,
                    reclaim::ROW_BUDGET,
                    SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
                )
                .unwrap(),
                (0, expected_cursor, true)
            );
            tx.commit().unwrap();
        }
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                4,
                1,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (0, 4, false)
        );
        tx.commit().unwrap();
    }

    #[test]
    fn planner_statistics_bounds_blob_drift_and_refreshes_stale_tables() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(blob_oid TEXT PRIMARY KEY);
             CREATE TABLE \"quoted\"\"table\"(value TEXT UNIQUE);
             WITH RECURSIVE inputs(n) AS (
               VALUES(1) UNION ALL SELECT n + 1 FROM inputs WHERE n < 100
             ) INSERT INTO blobs SELECT printf('%040d', n) FROM inputs;",
        )
        .unwrap();
        let evidence = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert_eq!(evidence.analyzed_tables, ["blobs", "quoted\"table"]);
        assert_eq!(
            evidence.stat1_rows,
            planner_statistics_row_count(&conn).unwrap()
        );
        assert_eq!(
            conn.pragma_query_value(None, "analysis_limit", |row| row.get::<_, i64>(0))
                .unwrap(),
            PLANNER_ANALYSIS_LIMIT
        );
        assert!(
            refresh_planner_statistics_if_stale(&conn)
                .unwrap()
                .is_none()
        );
        conn.execute("INSERT INTO blobs VALUES('one more file')", [])
            .unwrap();
        assert!(
            refresh_planner_statistics_if_stale(&conn)
                .unwrap()
                .is_none()
        );

        conn.execute("INSERT INTO \"quoted\"\"table\" VALUES('first row')", [])
            .unwrap();
        let evidence = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert_eq!(evidence.analyzed_tables, ["quoted\"table"]);
        // Exactly 1.25x is still inside the tolerance and takes the dry run.
        conn.execute_batch(
            "WITH RECURSIVE inputs(n) AS (
               VALUES(101) UNION ALL SELECT n + 1 FROM inputs WHERE n < 124
             ) INSERT INTO blobs SELECT printf('%040d', n) FROM inputs;",
        )
        .unwrap();
        assert_eq!(total_blob_count_conn(&conn).unwrap(), 125);
        assert!(
            refresh_planner_statistics_if_stale(&conn)
                .unwrap()
                .is_none()
        );
        conn.execute("INSERT INTO blobs VALUES('beyond tolerance')", [])
            .unwrap();
        let evidence = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert_eq!(evidence.analyzed_tables, ["blobs", "quoted\"table"]);

        // 100/126 falls below 0.8, so shrinking also refreshes every table.
        conn.execute("DELETE FROM blobs WHERE rowid > 100", [])
            .unwrap();
        let evidence = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert_eq!(evidence.analyzed_tables, ["blobs", "quoted\"table"]);
        conn.execute("DELETE FROM blobs WHERE rowid > 80", [])
            .unwrap();
        assert!(
            refresh_planner_statistics_if_stale(&conn)
                .unwrap()
                .is_none()
        );
        conn.execute("DELETE FROM blobs WHERE rowid = 80", [])
            .unwrap();
        let evidence = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert_eq!(evidence.analyzed_tables, ["blobs", "quoted\"table"]);

        // A ten-fold outlier still gets targeted analysis without blob drift.
        conn.execute_batch(
            "WITH RECURSIVE inputs(n) AS (
               VALUES(1) UNION ALL SELECT n + 1 FROM inputs WHERE n < 20
             ) INSERT INTO \"quoted\"\"table\" SELECT printf('%040d', n) FROM inputs;",
        )
        .unwrap();
        let evidence = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert_eq!(evidence.analyzed_tables, ["quoted\"table"]);
        assert!(
            refresh_planner_statistics_if_stale(&conn)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn cache_gc_semantic_ir_reclaim_cursor_advances_past_a_live_prefix() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(
               id INTEGER PRIMARY KEY,
               cascade_logical_rows INTEGER,
               cascade_payload_bytes INTEGER);
             CREATE TABLE blob_payload_costs(
               blob_id INTEGER PRIMARY KEY,
               payload_bytes INTEGER NOT NULL);
             CREATE TABLE semantic_ir_publications(
               blob_id INTEGER PRIMARY KEY,
               lang TEXT NOT NULL,
               producer_epoch TEXT NOT NULL,
               logical_rows INTEGER NOT NULL,
               payload_bytes INTEGER NOT NULL);
             CREATE TABLE semantic_ir_producer_epochs(
               lang TEXT PRIMARY KEY,
               producer_epoch TEXT NOT NULL);
             INSERT INTO blobs VALUES(1,1,1),(2,2,2),(3,3,3),(4,4,4);
             INSERT INTO blob_payload_costs VALUES(1,10),(2,20),(3,30),(4,70);
             INSERT INTO semantic_ir_publications VALUES(1,'rust','active',1,1);
             INSERT INTO semantic_ir_publications VALUES(2,'rust','active',1,1);
             INSERT INTO semantic_ir_publications VALUES(3,'rust','active',1,1);
             INSERT INTO semantic_ir_publications VALUES(4,'rust','old',1,20);
             INSERT INTO semantic_ir_producer_epochs VALUES('rust','active');",
        )
        .unwrap();
        // A live prefix longer than the candidate limit: each batch scans at
        // most two rows and advances the cursor instead of re-reading blobs
        // 1 and 2.
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                i64::MIN,
                2,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (0, 2, true)
        );
        tx.commit().unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                2,
                2,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (1, 4, true)
        );
        tx.commit().unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(
            reclaim_old_epoch_semantic_ir_batch(
                &tx,
                4,
                2,
                reclaim::ROW_BUDGET,
                SEMANTIC_IR_RECLAIM_PAYLOAD_BUDGET,
            )
            .unwrap(),
            (0, 4, false)
        );
        tx.commit().unwrap();
        let publications: Vec<i64> = conn
            .prepare("SELECT blob_id FROM semantic_ir_publications ORDER BY blob_id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(publications, [1, 2, 3]);
        let cost: i64 = conn
            .query_row(
                "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id = 4",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cost, 50);
    }

    #[test]
    fn planner_statistics_ignore_attached_staging_database() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(blob_oid TEXT PRIMARY KEY);
             INSERT INTO blobs VALUES ('one');
             ATTACH DATABASE ':memory:' AS rust_summary_staging;
             CREATE TABLE rust_summary_staging.stage(id INTEGER PRIMARY KEY, value TEXT);
             CREATE INDEX rust_summary_staging.stage_value ON stage(value);
             WITH RECURSIVE inputs(n) AS (
               VALUES(1) UNION ALL SELECT n + 1 FROM inputs WHERE n < 100
             ) INSERT INTO rust_summary_staging.stage SELECT n, printf('%d', n) FROM inputs;",
        )
        .unwrap();
        refresh_planner_statistics(&conn).unwrap();
        let reported: Vec<String> = conn
            .prepare("PRAGMA optimize(0x10013)")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            reported
                .iter()
                .any(|sql| sql.contains("rust_summary_staging")),
            "{reported:?}"
        );
        refresh_planner_statistics_if_stale(&conn).unwrap();
        let staging_stats: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_summary_staging.sqlite_schema WHERE name='sqlite_stat1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(staging_stats, 0, "main refresh must not analyze staging");
    }

    #[test]
    #[hardwon("fea49716e9a2: reopening a store re-analyzed unchanged WITHOUT ROWID tables")]
    fn planner_statistics_skip_repeated_analysis_and_keep_both_refresh_paths() {
        use crate::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::Arc;

        let directory = tempfile::tempdir().unwrap();
        let db = directory.path().join("statistics.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=4096;
             CREATE TABLE blobs(blob_oid TEXT PRIMARY KEY);
             WITH RECURSIVE inputs(n) AS (
               VALUES(1) UNION ALL SELECT n + 1 FROM inputs WHERE n < 100
             ) INSERT INTO blobs SELECT printf('%040d', n) FROM inputs;",
        )
        .unwrap();
        for table in RETAIN_TARGETED_STATISTICS {
            conn.execute_batch(&format!(
                "CREATE TABLE {table}(id INTEGER PRIMARY KEY, value BLOB) WITHOUT ROWID;
                 CREATE INDEX {table}_value ON {table}(value);
                 WITH RECURSIVE inputs(n) AS (
                   VALUES(1) UNION ALL SELECT n + 1 FROM inputs WHERE n < 4000
                 ) INSERT INTO {table}
                   SELECT n, zeroblob(CASE WHEN n <= 8 THEN 900 ELSE 0 END) FROM inputs;"
            ))
            .unwrap();
        }
        conn.execute_batch("ANALYZE;").unwrap();
        drop(conn);

        let conn = Connection::open(db).unwrap();
        // The wide rows on the first leaf make its fanout unrepresentative.
        // Check that the exact initial statistics really get reported again.
        let reports: Vec<String> = conn
            .prepare("PRAGMA optimize(0x10013)")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for table in RETAIN_TARGETED_STATISTICS {
            assert!(
                reports.contains(&format!("ANALYZE \"main\".\"{table}\"")),
                "{reports:?}"
            );
        }
        let statements = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&statements);
        let _listener = attach_listener(
            &conn,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.starts_with("ANALYZE")
                {
                    recorded
                        .lock()
                        .unwrap()
                        .push(sql.trim_end_matches(';').to_owned());
                }
            }),
        );
        let take_analyzes = || std::mem::take(&mut *statements.lock().unwrap());
        assert!(
            refresh_planner_statistics_if_stale(&conn)
                .unwrap()
                .is_none()
        );
        assert!(take_analyzes().is_empty());

        let table = "resolution_unit_summary_gaps";
        for missing_index in [Some("resolution_unit_summary_gaps_value"), None] {
            conn.execute(
                "DELETE FROM main.sqlite_stat1 WHERE tbl=?1 AND (?2 IS NULL OR idx=?2)",
                rusqlite::params![table, missing_index],
            )
            .unwrap();
            conn.execute_batch("ANALYZE sqlite_schema;").unwrap();
            assert_eq!(take_analyzes(), ["ANALYZE sqlite_schema"]);

            let refresh = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
            assert_eq!(refresh.analyzed_tables, [table]);
            assert_eq!(take_analyzes(), [format!("ANALYZE \"main\".\"{table}\"")]);
        }

        conn.execute_batch(
            "INSERT INTO blobs SELECT printf('%040d', id)
             FROM resolution_unit_summary_gaps WHERE id BETWEEN 101 AND 126;",
        )
        .unwrap();
        let refresh = refresh_planner_statistics_if_stale(&conn).unwrap().unwrap();
        assert!(
            RETAIN_TARGETED_STATISTICS.iter().all(|table| refresh
                .analyzed_tables
                .iter()
                .any(|analyzed| analyzed == table)),
            "{refresh:?}"
        );
        assert_eq!(take_analyzes(), ["ANALYZE main"]);
    }

    #[test]
    fn open_statistics_repair_skips_empty_tables_without_a_write_transaction() {
        let _guard = planner_statistics_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("statistics.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE blobs(blob_oid TEXT PRIMARY KEY);
             INSERT INTO blobs VALUES('first file');
             CREATE TABLE empty(value TEXT PRIMARY KEY) WITHOUT ROWID;
             ANALYZE;",
        )
        .unwrap();
        // Prove the path executed on a populated store with an unanalyzed
        // index. The held writer makes any attempted write transaction fail.
        assert_eq!(total_blob_count_conn(&conn).unwrap(), 1);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM pragma_index_list('empty')",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE tbl = 'empty'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let writer = Connection::open(&db).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.busy_timeout(Duration::from_millis(20)).unwrap();
        assert!(repair_planner_statistics_on_open(&conn).unwrap().is_none());
        writer.execute_batch("ROLLBACK").unwrap();

        // Growth is deliberately left to build/GC, not repaired on open.
        conn.execute_batch(
            "WITH RECURSIVE inputs(n) AS (
               VALUES(1) UNION ALL SELECT n + 1 FROM inputs WHERE n < 100
             ) INSERT INTO blobs SELECT printf('%040d', n) FROM inputs;",
        )
        .unwrap();
        assert!(repair_planner_statistics_on_open(&conn).unwrap().is_none());
        conn.execute("INSERT INTO empty VALUES('now nonempty')", [])
            .unwrap();
        assert!(repair_planner_statistics_on_open(&conn).unwrap().is_none());

        // A store with sqlite_stat1 cleared is repaired exactly once.
        conn.execute_batch(
            "DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4; ANALYZE sqlite_schema;",
        )
        .unwrap();
        assert!(repair_planner_statistics_on_open(&conn).unwrap().is_some());
        assert!(repair_planner_statistics_on_open(&conn).unwrap().is_none());
    }

    #[test]
    fn open_statistics_repair_respects_the_operator_switch() {
        let _guard = planner_statistics_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(blob_oid TEXT PRIMARY KEY); INSERT INTO blobs VALUES('file');",
        )
        .unwrap();
        let previous = std::env::var_os(STORE_STATISTICS_ENV);
        unsafe { std::env::set_var(STORE_STATISTICS_ENV, "off") };
        let result = repair_planner_statistics_on_open(&conn);
        let rows = planner_statistics_row_count(&conn);
        unsafe {
            match previous {
                Some(value) => std::env::set_var(STORE_STATISTICS_ENV, value),
                None => std::env::remove_var(STORE_STATISTICS_ENV),
            }
        }
        assert!(result.unwrap().is_none());
        assert_eq!(rows.unwrap(), 0);
        assert!(repair_planner_statistics_on_open(&conn).unwrap().is_some());
    }

    /// Issue #1963: a workspace rooted inside a Git-ignored subtree. The
    /// status-based working-tree scans cannot see its files, so the sweep must
    /// retain their blobs through the workspace listing instead of collecting
    /// them as unreachable.
    #[test]
    #[hardwon(
        "30cdc92034b0: garbage collection reclaimed blobs still owned by an explicitly selected ignored workspace"
    )]
    fn gc_keeps_analyzer_rows_for_ignored_workspace_files() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        std::fs::write(repo_root.join(".gitignore"), "/target/\n").unwrap();
        gitblob::test_repo::commit_all(&repo, "ignore build output");

        let workspace_root = repo_root.join("target/extracted");
        std::fs::create_dir_all(&workspace_root).unwrap();
        let source = "package main\n\nfunc main() {}\n";
        std::fs::write(workspace_root.join("main.go"), source).unwrap();
        let live_oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
            .unwrap()
            .to_string();
        let dead_oid = "2222222222222222222222222222222222222222";

        let db_path = gitblob::cache_db_path(&repo_root);
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('go', 'a', 1)",
                [],
            )
            .unwrap();
            for oid in [live_oid.as_str(), dead_oid] {
                conn.execute(
                    "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 1)",
                    [oid],
                )
                .unwrap();
            }
        }

        // Reachable bytes retain the empty parse, but not an unreferenced
        // configured parse of those same bytes.
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation, parse_variant) VALUES(?1, 'go', 1, ?2)",
                rusqlite::params![live_oid, ParseVariant::Digest([1; 32])],
            ).unwrap();
        }
        let outcome = force_gc(&db_path, &repo, &workspace_root).unwrap();
        assert!(outcome.ran);
        assert_eq!(outcome.analyzer_dropped, 2);

        let conn = Connection::open(&db_path).unwrap();
        let remaining: Vec<String> = conn
            .prepare("SELECT blob_oid FROM blobs ORDER BY blob_oid")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(remaining, vec![live_oid]);
    }

    /// Issue #13703. POSIX advisory locks belong to the process, and closing
    /// any descriptor on a file releases all of the process's locks on it. A
    /// collection that opened and closed the live `-shm` (hashing every
    /// untracked worktree file) silently dropped the long-lived connection's
    /// wal-index lock. A second process then believed it was the last
    /// connection, so it recovered the WAL and unlinked `-wal` and `-shm` on
    /// exit, and the first process kept writing to a deleted WAL.
    ///
    /// The parent opens the store, runs a collection, lets a child process
    /// write and exit, writes again, and a fresh connection must read it all.
    fn parent_writes_survive_a_child_writer_after_collection(
        test_name: &str,
        store_path: impl FnOnce(&Path, &Path) -> PathBuf,
    ) {
        const CHILD_DB: &str = "BIFROST_13703_CHILD_DB";
        let insert_blob = |conn: &Connection, oid: &str| {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 1)",
                [oid],
            )
            .unwrap();
        };
        if let Some(db_path) = std::env::var_os(CHILD_DB) {
            let conn = cache_db::open_unified_connection(Path::new(&db_path)).unwrap();
            insert_blob(&conn, "3333333333333333333333333333333333333333");
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        let outside = tempfile::tempdir().unwrap();
        let db_path = store_path(&repo_root, outside.path());
        let parent = cache_db::open_unified_connection(&db_path).unwrap();
        parent
            .execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('go', 'a', 1)",
                [],
            )
            .unwrap();
        insert_blob(&parent, "1111111111111111111111111111111111111111");
        force_gc(&db_path, &repo, &repo_root).unwrap();

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(CHILD_DB, &db_path)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child writer failed: {output:?}"
        );

        insert_blob(&parent, "4444444444444444444444444444444444444444");
        let fresh = Connection::open(&db_path).unwrap();
        let report: Vec<String> = fresh
            .prepare("PRAGMA integrity_check")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(report, vec!["ok".to_string()]);
        let blobs: Vec<String> = fresh
            .prepare("SELECT blob_oid FROM blobs WHERE blob_oid IN (?1, ?2) ORDER BY blob_oid")
            .unwrap()
            .query_map(
                [
                    "3333333333333333333333333333333333333333",
                    "4444444444444444444444444444444444444444",
                ],
                |row| row.get(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            blobs.len(),
            2,
            "the child's and the parent's later writes are visible: {blobs:?}"
        );
    }

    #[test]
    #[hardwon(
        "#13703: a child writer's exit left the parent's next write unreadable to fresh connections"
    )]
    fn collection_keeps_the_parents_wal_locks_across_a_child_writer() {
        // A store directly in the worktree is untracked and not ignored, so
        // the working-tree liveness scan reaches it and its sidecars.
        parent_writes_survive_a_child_writer_after_collection(
            "cache_gc::tests::collection_keeps_the_parents_wal_locks_across_a_child_writer",
            |root, _| root.join("cache.db"),
        );
    }

    #[test]
    #[hardwon(
        "#13703: a child writer's exit left the parent's next write unreadable to fresh connections"
    )]
    fn collection_keeps_the_parents_wal_locks_at_the_default_store_location() {
        parent_writes_survive_a_child_writer_after_collection(
            "cache_gc::tests::collection_keeps_the_parents_wal_locks_at_the_default_store_location",
            |root, _| gitblob::cache_db_path(root),
        );
    }

    /// Control for the two tests above: a store outside the worktree was never
    /// reachable by the liveness scan, so this passes with or without the fix.
    #[test]
    fn collection_keeps_the_parents_wal_locks_for_a_store_outside_the_worktree() {
        parent_writes_survive_a_child_writer_after_collection(
            "cache_gc::tests::collection_keeps_the_parents_wal_locks_for_a_store_outside_the_worktree",
            |_, outside| outside.join("cache.db"),
        );
    }

    /// One blob row and an analysis epoch: the smallest store a collection has
    /// a reason to sweep.
    fn store_with_one_collectable_blob(repo_root: &Path) -> PathBuf {
        let db_path = gitblob::cache_db_path(repo_root);
        let conn = cache_db::open_unified_connection(&db_path).unwrap();
        conn.execute(
            "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('go', 'a', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES('2222222222222222222222222222222222222222', 'go', 1)",
            [],
        )
        .unwrap();
        db_path
    }

    fn root_route_fixture(conn: &Connection) {
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust');
             INSERT INTO resolution_unit_summaries(
               summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
               derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',
                    zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES
               (printf('%064x',1),'rust',0,3),
               (printf('%064x',2),'rust',0,1),
               (printf('%064x',4),'rust',0,2),
               (printf('%064x',5),'rust',0,1);
             INSERT INTO rust_placement_root_route_publications
             SELECT workspace_id,lang,generation,revision,
                    incarnation + (workspace_id=printf('%064x',5)),
                    zeroblob(32),CAST(printf('%032d',9) AS BLOB),1
             FROM workspace_revision_incarnations
             WHERE workspace_id IN (printf('%064x',1),printf('%064x',2),printf('%064x',5));
             INSERT INTO rust_placement_root_route_seals
             VALUES(1,'src/lib.rs',1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,128),
                   (1,'src/lib.rs',1,CAST(printf('%032d',1) AS BLOB),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,128),
                   (1,'src/lib.rs',1,CAST(printf('%032d',2) AS BLOB),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,128);
             INSERT INTO rust_placement_root_route_selections
                 (workspace_id,lang,generation,unit_key,rel_path,valid_from,valid_until,summary_id,blob_id,product_digest)
             VALUES(printf('%064x',1),'rust',0,zeroblob(32),'src/lib.rs',1,4,1,1,zeroblob(32)),
                   (printf('%064x',2),'rust',0,zeroblob(32),'src/lib.rs',1,NULL,1,1,zeroblob(32)),
                   (printf('%064x',3),'rust',0,zeroblob(32),'src/lib.rs',1,NULL,1,1,zeroblob(32)),
                   (printf('%064x',5),'rust',0,zeroblob(32),'src/lib.rs',1,NULL,1,1,CAST(printf('%032d',2) AS BLOB));
             INSERT INTO rust_placement_root_route_witnesses
                 (summary_id,rel_path,blob_id,product_digest,consulted_unit_key,state)
             VALUES(1,'src/lib.rs',1,zeroblob(32),zeroblob(32),'absent'),
                   (1,'src/lib.rs',1,CAST(printf('%032d',1) AS BLOB),zeroblob(32),'absent'),
                   (1,'src/lib.rs',1,CAST(printf('%032d',2) AS BLOB),zeroblob(32),'absent');",
        )
        .unwrap();
    }

    fn publish_root_route_during_sweep(db: &Path) {
        let mut conn = cache_db::open_unified_connection(db).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO rust_placement_root_route_selections
                 (workspace_id,lang,generation,unit_key,rel_path,valid_from,summary_id,blob_id,product_digest)
             VALUES(printf('%064x',4),'rust',0,zeroblob(32),'src/lib.rs',2,1,1,CAST(printf('%032d',1) AS BLOB));
             INSERT INTO rust_placement_root_route_publications
             SELECT workspace_id,lang,generation,revision,incarnation,zeroblob(32),CAST(printf('%032d',9) AS BLOB),1
             FROM workspace_revision_incarnations WHERE workspace_id=printf('%064x',4);",
        )
        .unwrap();
        tx.commit().unwrap();
    }

    fn route_lifecycle_counts(conn: &Connection) -> (i64, i64, i64, i64) {
        conn.query_row(
            "SELECT (SELECT count(*) FROM rust_placement_root_route_publications),
                    (SELECT count(*) FROM rust_placement_root_route_selections),
                    (SELECT count(*) FROM rust_placement_root_route_seals),
                    (SELECT count(*) FROM rust_placement_root_route_witnesses)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    }

    #[test]
    #[hardwon(
        "#17076: GC must retain products selected by revision intervals, not publication digests"
    )]
    fn root_route_sweep_preserves_concurrent_and_shared_selections_until_last_root() {
        // Exercise both the Git sweep's active maintenance and the forced
        // no-Git path. Publish a formerly unselected product after the former's
        // read probe (or inside the latter's pre-maintenance callback).
        for active in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let db = temp.path().join("cache.db");
            let conn = cache_db::open_unified_connection(&db).unwrap();
            root_route_fixture(&conn);
            let mut gc = Collection::Forced(cache_db::BUSY_TIMEOUT)
                .open(&db)
                .unwrap();
            let sweep = |gc: &mut Connection, publish: bool| {
                let mut claim = claim_gc(gc, &db, Collection::Forced(cache_db::BUSY_TIMEOUT))
                    .unwrap()
                    .unwrap();
                if active {
                    claim.collection = Collection::Opportunistic;
                    if publish {
                        let writer_db = db.clone();
                        AFTER_RUST_ROOT_SWEEP_PROBE.with(|hook| {
                            *hook.borrow_mut() = Some(Box::new(move || {
                                publish_root_route_during_sweep(&writer_db)
                            }));
                        });
                    }
                    maintain_active_sweep(gc, &claim, None, 0).unwrap();
                    release_gc_claim(&claim, gc, 0, None).unwrap();
                } else {
                    force_sweep_without_git(gc, &claim, |_, _| {
                        if publish {
                            publish_root_route_during_sweep(&db);
                        }
                        Ok(GcCompletion::Complete)
                    })
                    .unwrap();
                }
            };

            sweep(&mut gc, true);
            assert_eq!(
                route_lifecycle_counts(&conn),
                (4, 3, 2, 2),
                "active={active}"
            );
            // Revision 1 of workspace 1 is already absent; its interval still
            // covers retained revision 3, and its product is shared with 2.
            conn.execute(
                "DELETE FROM workspace_revisions WHERE workspace_id=printf('%064x',1)",
                [],
            )
            .unwrap();
            sweep(&mut gc, false);
            assert_eq!(
                route_lifecycle_counts(&conn),
                (3, 2, 2, 2),
                "active={active}"
            );
            conn.execute(
                "DELETE FROM workspace_revisions WHERE workspace_id=printf('%064x',2)",
                [],
            )
            .unwrap();
            sweep(&mut gc, false);
            assert_eq!(
                route_lifecycle_counts(&conn),
                (2, 1, 1, 1),
                "active={active}"
            );
            conn.execute(
                "DELETE FROM workspace_revisions WHERE workspace_id=printf('%064x',4)",
                [],
            )
            .unwrap();
            sweep(&mut gc, false);
            assert_eq!(
                route_lifecycle_counts(&conn),
                (1, 0, 0, 0),
                "active={active}"
            );
        }
    }

    #[test]
    #[hardwon("#17076: a carried product must retain its summary's original member blob")]
    fn selected_root_route_keeps_original_summary_member_blob() {
        let mut conn = Connection::open_in_memory().unwrap();
        cache_db::configure_connection(&mut conn).unwrap();
        cache_db::migrate(&mut conn).unwrap();
        root_route_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(2,printf('%040x',2),'rust');
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,0,2,'src/lib.rs','source');",
        )
        .unwrap();
        let original = BlobKey {
            oid: Oid::from_str("0000000000000000000000000000000000000002").unwrap(),
            lang: "rust".into(),
            variant: ParseVariant::Empty,
        };
        let stale_guards = stale_blob_reference_guards(&conn).unwrap();
        let stale_eligible = |conn: &Connection| {
            conn.query_row(
                &format!("SELECT count(*) FROM blobs WHERE id=2 {stale_guards}"),
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        roots::materialize(&conn).unwrap();
        assert_eq!(analyzer_candidate_id(&conn, &original, 0).unwrap(), None);
        assert_eq!(stale_eligible(&conn), 0);
        let tx = conn.transaction().unwrap();
        assert_eq!(delete_analyzer_candidate(&tx, &original, 0).unwrap(), 0);
        tx.commit().unwrap();
        assert_eq!(route_lifecycle_counts(&conn).0, 3);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_members",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );

        conn.execute("DELETE FROM rust_placement_root_route_selections", [])
            .unwrap();
        roots::materialize(&conn).unwrap();
        assert_eq!(analyzer_candidate_id(&conn, &original, 0).unwrap(), Some(2));
        assert_eq!(stale_eligible(&conn), 1);
        let tx = conn.transaction().unwrap();
        assert_eq!(delete_analyzer_candidate(&tx, &original, 0).unwrap(), 1);
        tx.commit().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_members",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    fn gc_claim_until(db_path: &Path) -> i64 {
        Connection::open(db_path)
            .unwrap()
            .query_row(
                "SELECT gc_claim_until FROM cache_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    #[hardwon("#14669: background blob GC held the build lock across the active blob sweep")]
    fn background_collection_releases_the_build_lock_after_one_atomic_blob() {
        use std::sync::mpsc::sync_channel;

        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        std::fs::write(root.join("sample.rs"), "fn sample() {}").unwrap();
        gitblob::test_repo::commit_all(&repo, "sample");
        let db = gitblob::cache_db_path(&root);
        let reader = cache_db::open_unified_connection(&db).unwrap();
        reader
            .execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES
               (1, printf('%040x', 1), 'rust'),
               (2, printf('%040x', 2), 'rust'),
               (3, printf('%040x', 3), 'rust'),
               (4, printf('%040x', 4), 'rust'),
               (5, printf('%040x', 5), 'rust');
             INSERT INTO rust_identifier_occurrences VALUES
               (1, 'rust', 'one', 1), (2, 'rust', 'two', 1);
             INSERT INTO resolution_fragment_interiors(
                 blob_id, lang, semantic_language, producer_epoch, interior_digest,
                 expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES (4, 'rust', 'rust', 'gc-test', zeroblob(32), 0, 1, 0, 'building');
             INSERT INTO policy_units(
                unit_id, policy_semantic_hash, family, partition_kind, seed_rel_path, seed_blob_oid,
                seed_blob_id, lang, configuration_fingerprint, active_model_set_hash, engine_epoch,
                completion, budget_mode, product_kind, read_set_digest, published_at
             ) VALUES(1, printf('%064x', 1), 'match', 'seed', 'policy.rs', printf('%040x', 5),
                      5, 'rust', printf('%064x', 1), printf('%064x', 1), printf('%064x', 1),
                      'complete', 'exhaustive', 'rows', zeroblob(32), 0);
             WITH RECURSIVE ids(id) AS (
               VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
             ) INSERT INTO policy_unit_snapshots SELECT 1, CAST(printf('%032x', id) AS BLOB), 1 FROM ids;
             WITH RECURSIVE ids(id) AS (
               VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
             ) INSERT INTO rust_exports(blob_id, lang, ordinal, source_path)
               SELECT 3, 'rust', id, printf('large-%d', id) FROM ids;",
            )
            .unwrap();
        let work = ForegroundStoreWork::for_store(analyzer_cache_registry_key(&db).unwrap());
        let count_small = || {
            reader
                .query_row(
                    "SELECT (SELECT count(*) FROM blobs WHERE id < 3),
                        (SELECT count(*) FROM rust_identifier_occurrences WHERE blob_id < 3)",
                    [],
                    |row| Ok((row.get::<_, usize>(0)?, row.get::<_, usize>(1)?)),
                )
                .unwrap()
        };
        let (deleted, in_transaction) = sync_channel(1);
        let (release_delete, continue_delete) = sync_channel(1);
        let (locked, has_lock) = sync_channel(1);
        let (release_foreground, continue_foreground) = sync_channel(1);
        let timeout = Duration::from_secs(30);

        std::thread::scope(|scope| {
            let collection_db = db.clone();
            let collection_root = root.clone();
            let collector = scope.spawn(move || {
                AFTER_BACKGROUND_BLOB_DELETE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        deleted.send(()).unwrap();
                        continue_delete.recv_timeout(timeout).unwrap();
                    }));
                });
                let repo = Repository::open(&collection_root).unwrap();
                let result = run_gc(
                    &collection_db,
                    &repo,
                    &collection_root,
                    Collection::Opportunistic,
                    None,
                    |_, _| Ok(GcCompletion::Complete),
                )
                .unwrap();
                assert!(
                    result.0.ran,
                    "fresh collection with registered growth was skipped"
                );
                result
            });
            in_transaction.recv_timeout(timeout).unwrap();
            assert_eq!(count_small(), (2, 2));

            let foreground_db = db.clone();
            let foreground = scope.spawn(move || {
                let _lock =
                    AnalyzerCacheBuildLock::acquire(&foreground_db, "foreground test").unwrap();
                locked.send(()).unwrap();
                continue_foreground.recv_timeout(timeout).unwrap();
            });
            let deadline = std::time::Instant::now() + timeout;
            while !work.active() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "foreground did not reach the wait"
                );
                std::thread::yield_now();
            }
            release_delete.send(()).unwrap();
            has_lock.recv_timeout(timeout).unwrap();
            assert_eq!(count_small(), (1, 1));
            assert_eq!(collector.join().unwrap().0.analyzer_dropped, 1);
            release_foreground.send(()).unwrap();
            foreground.join().unwrap();
        });

        let (outcome, deferrals) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |_, _| Ok(GcCompletion::Complete),
        )
        .unwrap();
        // Blob 4's building fragment leaves its cost unknown. It is still
        // collected, in its own transaction, as the unbounded collector did.
        assert_eq!(outcome.analyzer_dropped, 2);
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (2, 3_203));
        assert_eq!(count_small(), (0, 0));
        let unknown_cost_blob: bool = reader
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blobs WHERE id = 4)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!unknown_cost_blob);
    }

    #[test]
    #[hardwon(
        "#14669: a partial stale sweep can reduce blob count below the next ordinary GC trigger"
    )]
    fn collection_retries_an_expired_claim_without_blob_growth() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute("UPDATE analysis_epochs SET generation = 2", [])
            .unwrap();
        let (outcome, _) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |attempt, _| {
                assert_eq!(attempt, GcAttempt::Initial);
                writer.execute("DELETE FROM blobs", []).unwrap();
                Ok(GcCompletion::Yielded)
            },
        )
        .unwrap();
        assert!(outcome.ran);
        assert_eq!(outcome.total_blobs_after, 0);
        assert_ne!(gc_claim_until(&db), 0);
        let (retry, _) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |attempt, _| {
                assert_eq!(attempt, GcAttempt::Retry);
                Ok(GcCompletion::Complete)
            },
        )
        .unwrap();
        assert!(retry.ran);
        assert_eq!(gc_claim_until(&db), 0);
    }

    #[test]
    #[hardwon("#14669: a shared ClassSet cascade can make a deferred blob cheap enough to collect")]
    fn active_collection_retries_a_blob_made_cheap_by_a_shared_cascade() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = gitblob::cache_db_path(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES
                   (1, printf('%040x', 1), 'rust'), (2, printf('%040x', 2), 'rust');
                 INSERT INTO class_set_procedure_surfaces(
                   surface_id, surface_digest, procedure_lineage, owner_rel_path, owner_blob_id,
                   lang, artifact_public_identity, artifact_content_identity, schema_version,
                   local_structure_digest, behavior_read_digest, carrier_semantics_digest,
                   direct_calls_digest, call_count, binding_count, entered_count,
                   lexical_child_count, read_count, completion, published_at,
                   exact_behavior_digest, exact_provenance_digest
                 ) VALUES(1, zeroblob(32), zeroblob(32), 'owner.rs', 2, 'rust', zeroblob(32),
                          zeroblob(32), 1, zeroblob(32), zeroblob(32), zeroblob(32),
                          zeroblob(32), 0, 0, 0, 0, 0, 'complete', 0, zeroblob(32), zeroblob(32));
                 INSERT INTO class_set_summaries(
                   summary_id, lookup_digest, procedure_lineage, owner_rel_path, owner_blob_id,
                   lang, artifact_public_identity, artifact_content_identity, schema_version,
                   semantics_digest, context_digest, behavior_read_digest, dependency_digest,
                   carrier_digest, field_slots_digest, entry_fact_ordinal, fact_count,
                   exit_count, reached_count, dependency_count, read_count, charge_count,
                   completion, budget_mode, output_digest, content_digest, published_at,
                   root_surface_digest, direct_calls_digest
                 ) VALUES(1, zeroblob(32), zeroblob(32), 'owner.rs', 1, 'rust',
                          zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                          zeroblob(32), zeroblob(32), zeroblob(32), zeroblob(32),
                          0, 100, 2, 1, 0, 700, 1, 'complete', 'exhaustive',
                          zeroblob(32), zeroblob(32), 0, zeroblob(32), zeroblob(32));
                 WITH RECURSIVE ids(id) AS (
                   VALUES(0) UNION ALL SELECT id + 1 FROM ids WHERE id < 99
                 ) INSERT INTO class_set_summary_facts
                   SELECT 1, id, 'zero', 'none', NULL, NULL, NULL, 0 FROM ids;
                 UPDATE class_set_summaries SET exits_jsonb=jsonb('[[0,\"normal\",98,1],[1,\"normal\",99,1]]'), reached_jsonb=jsonb('[[0,0,99,1]]');
                 UPDATE class_set_summaries SET exits_jsonb_bytes=length(exits_jsonb), reached_jsonb_bytes=length(reached_jsonb);
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 700
                 ) INSERT INTO class_set_summary_reads(summary_id, read_ordinal, key_digest, kind, digest)
                   SELECT 1, id, CAST(printf('%032x', id) AS BLOB), 'models', zeroblob(32) FROM ids;
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1300
                 ) INSERT INTO rust_exports(blob_id, lang, ordinal, source_path)
                   SELECT 1, 'rust', id, printf('old-%d', id) FROM ids;",
            )
            .unwrap();
        let collect = |expected_attempt| {
            run_gc(
                &db,
                &repo,
                &root,
                Collection::Opportunistic,
                None,
                |attempt, _| {
                    assert_eq!(attempt, expected_attempt);
                    Ok(GcCompletion::Complete)
                },
            )
            .unwrap()
        };
        let (first, deferrals) = collect(GcAttempt::Initial);
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (1, 2_106));
        assert_eq!(first.analyzer_dropped, 1);
        assert_eq!(first.total_blobs_after, 1);
        assert_ne!(gc_claim_until(&db), 0);
        let (retry, deferrals) = collect(GcAttempt::Retry);
        assert_eq!(deferrals, GcBlobDeferrals::default());
        assert_eq!(retry.analyzer_dropped, 1);
        assert_eq!(retry.total_blobs_after, 0);
        assert_eq!(gc_claim_until(&db), 0);
    }

    #[test]
    #[hardwon("#14669: reverse child-edge FK probes repeatedly traversed a blob's edges")]
    fn background_collection_defers_repeated_child_edge_probes() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = gitblob::cache_db_path(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 40
                 ) INSERT INTO code_units(
                   blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
                   synthetic, is_type_alias, in_declarations, in_definition_lookup
                 ) SELECT 1, 'rust', id, 0, printf('unit%d', id), printf('unit%d', id), '',
                          0, 0, 1, 1 FROM ids;
                 INSERT INTO unit_children(blob_id, lang, parent_key, child_key, ordinal)
                   SELECT 1, 'rust', unit_key, unit_key + 1, 0
                   FROM code_units WHERE blob_id = 1 AND unit_key < 40;
                 INSERT INTO blob_meta(
                   blob_id, lang, contains_tests, content_package, stored_unit_count, range_count,
                   signature_count, signature_metadata_count, supertype_count, child_count,
                   import_statement_count, type_identifier_count, is_complete
                 ) VALUES(1, 'rust', 0, '', 40, 0, 0, 0, 0, 39, 0, 0, 1);",
            )
            .unwrap();
        let (outcome, deferrals) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |_, _| Ok(GcCompletion::Complete),
        )
        .unwrap();
        assert!(outcome.ran);
        assert_eq!(outcome.analyzer_dropped, 0);
        assert_eq!(outcome.total_blobs_after, 1);
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (1, 3_201));
        assert_eq!(gc_claim_until(&db), 0);
    }

    #[test]
    #[hardwon(
        "#14669: deferring language-wide FK probes left every small blob of a populated language uncollected"
    )]
    fn background_collection_reclaims_blobs_behind_language_wide_ranges() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = gitblob::cache_db_path(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        // Blob 1 is unrooted and small. Rooted blob 2 fills the Rust ranges of
        // the tables whose blob foreign keys have no blob-scoped index, so
        // deleting blob 1 makes SQLite's check visit those language ranges.
        writer
            .execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES
                   (1, printf('%040x', 1), 'rust'), (2, printf('%040x', 2), 'rust');
                 INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'rust', 0, 1);
                 INSERT INTO workspace_heads VALUES(printf('%064x', 1), 'rust', 0, 1);
                 INSERT INTO workspace_resolution_content_roots
                   VALUES(printf('%064x', 1), 'rust', 0, 1, 2);
                 INSERT INTO reference_identifiers VALUES(1, 'rust', 'candidate');
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
                 ) INSERT INTO reference_identifiers
                   SELECT 2, 'rust', printf('rooted-%d', id) FROM ids;
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
                 ) INSERT INTO code_units(
                   blob_id, lang, unit_key, kind, short_name, identifier, content_qualifier,
                   synthetic, is_type_alias, in_declarations, in_definition_lookup
                 ) SELECT 2, 'rust', id, 0, 'owned', printf('rooted-%d', id), '',
                          0, 0, 1, 1 FROM ids;",
            )
            .unwrap();
        let (outcome, deferrals) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |_, _| Ok(GcCompletion::Complete),
        )
        .unwrap();
        assert!(outcome.completed);
        assert_eq!(outcome.analyzer_dropped, 1);
        assert_eq!(outcome.deferred, GcDeferredVersions::default());
        assert_eq!(deferrals, GcBlobDeferrals::default());
        let remaining: Vec<i64> = writer
            .prepare("SELECT id FROM blobs ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(remaining, [2]);
    }

    #[test]
    #[hardwon("#14669: upgraded stores can repeatedly probe Rust exports and import targets")]
    fn background_collection_defers_repeated_rust_import_probes() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = gitblob::cache_db_path(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES(1, printf('%040x', 1), 'rust');
                 INSERT INTO blob_meta(
                   blob_id, lang, contains_tests, content_package, stored_unit_count, range_count,
                   signature_count, signature_metadata_count, supertype_count, child_count,
                   import_statement_count, type_identifier_count, is_complete
                 ) VALUES(1, 'rust', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1);
                 INSERT INTO source_fact_manifests(
                   blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
                   declaration_unit_count, node_count, role_count, occurrence_role_count,
                   logical_rows, payload_bytes, publication_state, import_count, import_segment_count,
                   rust_import_context_count
                 ) VALUES(1, 1, 41, 0, 0, 0, 0, 0, 0, 124, 0, 'building', 41, 41, 41);
                 WITH RECURSIVE ids(id) AS (
                   VALUES(0) UNION ALL SELECT id + 1 FROM ids WHERE id < 40
                 ) INSERT INTO source_imports(
                   blob_id, import_id, statement, is_wildcard, is_global,
                   declaration_occurrence_id, declaration_start_byte, declaration_end_byte
                 ) SELECT 1, id, 'use module::*', 1, 0, id, id, id + 1 FROM ids;
                 INSERT INTO source_import_segments(blob_id, import_id, ordinal, segment)
                   SELECT 1, import_id, 0, 'module' FROM source_imports;
                 INSERT INTO rust_exports(blob_id, lang, ordinal, source_import_id, is_glob)
                   SELECT 1, 'rust', import_id, import_id, NULL FROM source_imports;
                 INSERT INTO source_rust_import_contexts(
                   blob_id, declaration_occurrence_id, declaration_start_byte,
                   declaration_end_byte, owner_module, visibility, cfg_condition
                 ) SELECT 1, import_id, import_id, import_id + 1, '', 'private', 'always'
                   FROM source_imports;
                 INSERT INTO rust_import_targets(
                   blob_id, lang, ordinal, source_import_id, source_context_occurrence_id,
                   module_path, is_glob, cfg_condition, is_extern_crate, is_macro_use, leading_absolute
                 ) SELECT 1, 'rust', import_id, import_id, import_id, 'module',
                          NULL, NULL, NULL, NULL, NULL FROM source_imports;
                 UPDATE source_fact_manifests SET publication_state = 'complete' WHERE blob_id = 1;",
            )
            .unwrap();
        let (outcome, deferrals) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |_, _| Ok(GcCompletion::Complete),
        )
        .unwrap();
        assert!(outcome.completed);
        assert_eq!(outcome.analyzer_dropped, 0);
        assert_eq!(deferrals.oversized, 1);
        assert_eq!(deferrals.estimated_rows, 5_251);
    }

    #[test]
    #[hardwon(
        "#14669: forced GC reported success without sweeping while background GC held a lease"
    )]
    fn forced_collection_reports_a_busy_lease_then_processes_background_deferrals() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = gitblob::cache_db_path(&root);
        let mut background = cache_db::open_unified_connection(&db).unwrap();
        background
            .execute_batch(
                "INSERT INTO blobs(id, blob_oid, lang) VALUES (1, printf('%040x', 1), 'rust');
                 WITH RECURSIVE ids(id) AS (
                   VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 1600
                 ) INSERT INTO rust_identifier_occurrences
                   SELECT 1, 'rust', printf('old-%d', id), 1 FROM ids;",
            )
            .unwrap();
        let (initial, deferrals) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |_, _| Ok(GcCompletion::Complete),
        )
        .unwrap();
        assert_eq!(initial.total_blobs_after, 1);
        assert_eq!(deferrals.oversized, 1);

        background
            .execute("UPDATE cache_state SET gc_claim_until = 1 WHERE id = 1", [])
            .unwrap();
        let claim = claim_gc(&mut background, &db, Collection::Opportunistic)
            .unwrap()
            .unwrap();
        let force = run_gc(
            &db,
            &repo,
            &root,
            Collection::Forced(Duration::from_millis(100)),
            None,
            |_, _| panic!("the sweep must not run while a competing claim owns the store"),
        );
        assert!(matches!(force, Err(ForceGcError::Busy)), "{force:?}");
        assert_eq!(gc_claim_until(&db), claim.lease_until);
        assert_eq!(total_blob_count(&db).unwrap(), 1);

        release_gc_claim(&claim, &mut background, 0, None).unwrap();
        let outcome = force_gc(&db, &repo, &root).unwrap();
        assert!(outcome.ran);
        assert_eq!(outcome.analyzer_dropped, 1);
        assert_eq!(outcome.total_blobs_after, 0);
    }

    #[test]
    #[hardwon("#14669: version-store cleanup could fail after the GC lease was already cleared")]
    fn collection_does_not_record_completion_when_version_store_cleanup_fails() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let reader = cache_db::open_unified_connection(&db).unwrap();
        reader
            .execute("UPDATE cache_state SET last_gc_at = 1 WHERE id = 1", [])
            .unwrap();
        let broken_store = db.with_file_name(cache_db::cache_db_file_name_for_version(1));
        std::fs::create_dir(&broken_store).unwrap();
        let result = force_gc(&db, &repo, &root);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("cache DB cleanup SQLite error")
        );
        let (last_gc_at, lease): (i64, i64) = reader
            .query_row(
                "SELECT last_gc_at, gc_claim_until FROM cache_state WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((last_gc_at, lease), (1, 0));
    }

    #[test]
    #[hardwon(
        "#14669: core-only GC retries skipped stale planner statistics after the last deletion"
    )]
    fn core_collection_repairs_statistics_on_a_retry_with_no_new_deletions() {
        let _statistics = planner_statistics_test_lock().lock().unwrap();
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        if !planner_statistics_enabled() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute_batch(
                "UPDATE analysis_epochs SET generation = 2;
             ANALYZE blobs;
             UPDATE sqlite_stat1 SET stat = '1000 1' WHERE tbl = 'blobs';
             UPDATE cache_state SET gc_claim_until = 1, blobs_at_last_gc = 1 WHERE id = 1;",
            )
            .unwrap();
        let result = with_cache_gc_env(None, || maybe_gc(&db, &repo, &root)).unwrap();
        assert!(result.ran);
        assert_eq!(result.analyzer_dropped, 0);
        let stat: String = writer
            .query_row(
                "SELECT stat FROM sqlite_stat1 WHERE tbl = 'blobs' AND idx IS NOT NULL LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stat.split_whitespace().next(), Some("1"));
        assert_eq!(gc_claim_until(&db), 0);
    }

    #[test]
    #[hardwon("#14669: a busy lease cleanup could keep workspace close waiting")]
    fn claim_cleanup_leaves_a_retry_for_the_next_opener_after_close() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let mut collector = Collection::Opportunistic.open(&db).unwrap();
        let claim = claim_gc(&mut collector, &db, Collection::Opportunistic)
            .unwrap()
            .unwrap();
        let mut writer = cache_db::open_unified_connection(&db).unwrap();
        let held = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let cleanup_cancel = CancellationToken::new();
        cleanup_cancel.cancel();
        release_gc_claim(
            &claim,
            &mut collector,
            cache_db::now_unix_seconds(),
            Some(&cleanup_cancel),
        )
        .unwrap();
        assert_eq!(gc_claim_until(&db), claim.lease_until);
        drop(collector);
        held.commit().unwrap();
        drop(writer);

        // A copy-on-write fork can carry both the SQLite lease and the
        // release marker. The same recovery and exclusive admission apply.
        let fork_dir = tempfile::tempdir().unwrap();
        let fork = fork_dir.path().join(db.file_name().unwrap());
        std::fs::copy(&db, &fork).unwrap();
        std::fs::copy(
            gc_claim_release_path(&db, claim.lease_until),
            gc_claim_release_path(&fork, claim.lease_until),
        )
        .unwrap();
        let mut fork_owner = Collection::Opportunistic.open(&fork).unwrap();
        let fork_claim = claim_gc(&mut fork_owner, &fork, Collection::Opportunistic)
            .unwrap()
            .unwrap();
        assert_eq!(fork_claim.attempt, GcAttempt::Retry);
        assert_ne!(fork_claim.lease_until, claim.lease_until);
        let mut fork_contender = Collection::Forced(Duration::ZERO).open(&fork).unwrap();
        assert!(
            claim_gc(
                &mut fork_contender,
                &fork,
                Collection::Forced(Duration::ZERO)
            )
            .unwrap()
            .is_none(),
            "the copied marker cannot release the fork's new live lease"
        );
        release_gc_claim(&fork_claim, &mut fork_owner, 0, None).unwrap();

        // The next opener finds the watchdog timestamp still in SQLite and
        // admits the retry by the exact lease's completed-owner marker.
        let outcome = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |attempt, _| {
                assert_eq!(attempt, GcAttempt::Retry);
                assert_ne!(gc_claim_until(&db), claim.lease_until);
                Ok(GcCompletion::Complete)
            },
        )
        .unwrap();
        assert!(outcome.0.ran);
        assert_eq!(gc_claim_until(&db), 0);
    }

    #[test]
    #[hardwon("#14925: a delayed release marker could act on a lease after a schema change")]
    fn collection_ignores_release_markers_from_another_schema() {
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let forced = Collection::Forced(Duration::ZERO);
        let mut conn = forced.open(&db).unwrap();
        let claim = claim_gc(&mut conn, &db, forced).unwrap().unwrap();
        let marker = gc_claim_release_path(&db, claim.lease_until);
        let version = cache_db::cache_db_schema_version();
        let previous = version - 1;
        let mut upgrader = Connection::open(&db).unwrap();
        upgrader
            .pragma_update(None, "user_version", previous)
            .unwrap();
        let upgrade = upgrader
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        upgrade
            .pragma_update(None, "user_version", version)
            .unwrap();

        // Simulate the old engine's close fallback. Its WAL read sees the
        // prior version while a migration owns the reservation. The marker
        // is published after that migration commits, with the prior identity.
        let visible_version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(visible_version, previous);
        let (_, digest) = GC_CLAIM_RELEASE_SCHEMA.split_once(':').unwrap();
        let delayed_marker = format!("{visible_version}:{digest}retry\n");
        upgrade.commit().unwrap();
        write_analyzer_sidecar(&marker, delayed_marker.as_bytes()).unwrap();
        assert!(claim_gc(&mut conn, &db, forced).unwrap().is_none());
        assert_eq!(gc_claim_until(&db), claim.lease_until);

        // Different schema shapes can also share a user_version.
        let different_shape = format!("{version}:{}\nretry\n", "00".repeat(32));
        write_analyzer_sidecar(&marker, different_shape.as_bytes()).unwrap();
        assert!(claim_gc(&mut conn, &db, forced).unwrap().is_none());
        assert_eq!(gc_claim_until(&db), claim.lease_until);

        write_gc_claim_release(&claim, 1).unwrap();
        let before = collection_schema_cookie(&upgrader).unwrap();
        upgrader.execute_batch("ANALYZE blobs;").unwrap();
        assert_ne!(collection_schema_cookie(&upgrader).unwrap(), before);
        let retry = claim_gc(&mut conn, &db, forced).unwrap().unwrap();
        assert_eq!(retry.attempt, GcAttempt::Retry);
        assert_ne!(retry.lease_until, claim.lease_until);
    }

    #[test]
    #[hardwon("#14669: an unusable release marker must not block expired-lease recovery")]
    fn invalid_release_marker_leaves_the_sqlite_lease_authoritative() {
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let mut owner = Collection::Forced(Duration::ZERO).open(&db).unwrap();
        let claim = claim_gc(&mut owner, &db, Collection::Forced(Duration::ZERO))
            .unwrap()
            .unwrap();
        std::fs::write(
            gc_claim_release_path(&claim.db_path, claim.lease_until),
            "invalid",
        )
        .unwrap();
        let mut contender = Collection::Forced(Duration::ZERO).open(&db).unwrap();
        assert!(
            claim_gc(&mut contender, &db, Collection::Forced(Duration::ZERO))
                .unwrap()
                .is_none()
        );
        owner
            .execute("UPDATE cache_state SET gc_claim_until = 1 WHERE id = 1", [])
            .unwrap();
        std::fs::write(gc_claim_release_path(&claim.db_path, 1), "invalid").unwrap();
        let next = claim_gc(&mut contender, &db, Collection::Forced(Duration::ZERO))
            .unwrap()
            .unwrap();
        assert_eq!(next.attempt, GcAttempt::Retry);
        assert_ne!(next.lease_until, claim.lease_until);
    }

    #[test]
    #[hardwon("#14766: startup GC kept its lease after a resident watcher write made it busy")]
    fn startup_collection_releases_its_claim_after_a_watcher_write() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let mut watcher = cache_db::open_unified_connection(&db).unwrap();
        let (claimed, wait_for_claim) = std::sync::mpsc::sync_channel(0);
        let (writing, wait_for_watch) = std::sync::mpsc::sync_channel(0);
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        let timeout = Duration::from_secs(30);
        std::thread::scope(|scope| {
            let db = db.clone();
            let root = root.clone();
            scope.spawn(move || {
                AFTER_RESOLUTION_ROOT_CANDIDATE_SNAPSHOT.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        claimed.send(()).unwrap();
                        wait_for_watch.recv_timeout(timeout).unwrap();
                    }));
                });
                let repo = Repository::open(&root).unwrap();
                finished
                    .send(run_gc(
                        &db,
                        &repo,
                        &root,
                        Collection::Opportunistic,
                        None,
                        |_, _| panic!("a busy root snapshot must stop before the stale sweep"),
                    ))
                    .unwrap();
            });
            wait_for_claim.recv_timeout(timeout).unwrap();
            let tx = watcher
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            tx.execute(
                "INSERT INTO blobs(blob_oid, lang) VALUES(printf('%040x', 2), 'rust')",
                [],
            )
            .unwrap();
            writing.send(()).unwrap();
            // Outlast the sweep's 3-second reservation attempt and the old
            // cleanup's separate 3-second attempt. The watcher can commit
            // normally while the collector waits outside its build lock.
            let while_locked = result.recv_timeout(Duration::from_secs(7));
            tx.commit().unwrap();
            assert!(matches!(
                while_locked,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ));
            let (stopped, _) = result.recv_timeout(timeout).unwrap().unwrap();
            assert!(
                !stopped.ran,
                "watcher contention must be reported as a skip"
            );
        });
        assert_eq!(gc_claim_until(&db), 0);
        assert!(
            run_gc(
                &db,
                &repo,
                &root,
                Collection::Opportunistic,
                None,
                |_, _| { Ok(GcCompletion::Complete) }
            )
            .unwrap()
            .0
            .ran
        );
    }

    #[test]
    #[hardwon("#14766: a yielded collection left its claim active behind a foreground write")]
    fn yielded_collection_expires_its_claim_after_the_competing_write() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let mut writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute("UPDATE analysis_epochs SET generation = 2", [])
            .unwrap();
        let (admitted, wait_for_sweep) = std::sync::mpsc::sync_channel(0);
        let (held, wait_for_writer) = std::sync::mpsc::sync_channel(0);
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        let timeout = Duration::from_secs(30);
        std::thread::scope(|scope| {
            let db = db.clone();
            let root = root.clone();
            scope.spawn(move || {
                let repo = Repository::open(&root).unwrap();
                let outcome = run_gc(
                    &db,
                    &repo,
                    &root,
                    Collection::Opportunistic,
                    None,
                    |_, _| {
                        admitted.send(()).unwrap();
                        wait_for_writer.recv_timeout(timeout).unwrap();
                        Ok(GcCompletion::Yielded)
                    },
                );
                finished.send(outcome).unwrap();
            });
            wait_for_sweep.recv_timeout(timeout).unwrap();
            let tx = writer
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            tx.execute("DELETE FROM blobs", []).unwrap();
            held.send(()).unwrap();
            let while_locked = result.recv_timeout(Duration::from_millis(100));
            tx.commit().unwrap();
            assert!(matches!(
                while_locked,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ));
            assert!(result.recv_timeout(timeout).unwrap().unwrap().0.ran);
        });
        assert!((1..=cache_db::now_unix_seconds()).contains(&gc_claim_until(&db)));
        let (retry, _) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |attempt, _| {
                assert_eq!(attempt, GcAttempt::Retry);
                Ok(GcCompletion::Complete)
            },
        )
        .unwrap();
        assert!(retry.ran);
        assert_eq!(gc_claim_until(&db), 0);
    }

    #[test]
    #[hardwon("#14669: vacuum after the stale sweep combined all freed pages in a new writer hold")]
    fn collection_leaves_stale_sweep_pages_and_bounds_retry_vacuum() {
        let _tuning = set_tuning_for_test(0, GC_MIN_INTERVAL_SECS);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .execute_batch(
                "UPDATE analysis_epochs SET generation = 2;
             INSERT INTO rust_identifier_occurrences
             SELECT id, lang, printf('%4194304s', 'wide identifier'), 1 FROM blobs;",
            )
            .unwrap();

        let (outcome, _) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |_, _| {
                writer.execute("DELETE FROM blobs", []).unwrap();
                Ok(GcCompletion::Yielded)
            },
        )
        .unwrap();
        assert_eq!(outcome.total_blobs_after, 0);
        assert_ne!(gc_claim_until(&db), 0);
        let free_pages = || {
            writer
                .pragma_query_value(None, "freelist_count", |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let page_count = || {
            writer
                .pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let before = page_count();
        assert!(free_pages() > 32);

        let (retry, _) = run_gc(
            &db,
            &repo,
            &root,
            Collection::Opportunistic,
            None,
            |attempt, _| {
                assert_eq!(attempt, GcAttempt::Retry);
                Ok(GcCompletion::Complete)
            },
        )
        .unwrap();
        assert!(retry.ran);
        assert_eq!(gc_claim_until(&db), 0);
        // ANALYZE can use freelist pages without reducing the database size.
        let after = page_count();
        assert!(
            (1..=32).contains(&(before - after)),
            "vacuum changed database size from {before} to {after} pages"
        );
        assert!(free_pages() > 0);
        force_gc(&db, &repo, &root).unwrap();
        assert_eq!(free_pages(), 0);
    }

    #[test]
    #[hardwon("#14669: a competing writer made active statistics maintenance lose its busy status")]
    fn active_maintenance_classifies_statistics_contention_as_busy() {
        let _statistics = planner_statistics_test_lock().lock().unwrap();
        if !planner_statistics_enabled() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let mut writer = cache_db::open_unified_connection(&db).unwrap();
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut gc = Collection::Opportunistic.open(&db).unwrap();
        let claim = GcClaim {
            db_path: db,
            collection: Collection::Opportunistic,
            attempt: GcAttempt::Initial,
            lease_until: 0,
            schema_cookie: -1,
            sequence: 0,
        };
        assert!(matches!(
            maintain_active_sweep(&mut gc, &claim, None, 1),
            Err(ForceGcError::Busy)
        ));
        tx.rollback().unwrap();
    }

    #[test]
    #[hardwon("#14669: active statistics maintenance could continue under a replaced lease")]
    fn active_maintenance_refuses_a_replaced_lease() {
        let _statistics = planner_statistics_test_lock().lock().unwrap();
        if !planner_statistics_enabled() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let mut gc = Collection::Opportunistic.open(&db).unwrap();
        let claim = GcClaim {
            db_path: db,
            collection: Collection::Opportunistic,
            attempt: GcAttempt::Retry,
            lease_until: 100,
            schema_cookie: -1,
            sequence: 0,
        };
        gc.execute(
            "UPDATE cache_state SET gc_claim_until = 200 WHERE id = 1",
            [],
        )
        .unwrap();
        assert!(matches!(
            maintain_active_sweep(&mut gc, &claim, None, 0),
            Err(ForceGcError::Busy)
        ));
        assert_eq!(planner_statistics_row_count(&gc).unwrap(), 0);
        assert!(gc_claim_matches(&gc, &claim.db_path, GcLease::for_test(&gc, 200)).unwrap());
    }

    #[test]
    #[hardwon("#14669: a foreground write between GC chunks can publish new blob roots")]
    fn background_collection_discards_roots_after_an_external_commit() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = store_with_one_collectable_blob(temp.path());
        let claim = GcClaim {
            db_path: db_path.clone(),
            collection: Collection::Opportunistic,
            attempt: GcAttempt::Initial,
            lease_until: 0,
            schema_cookie: -1,
            sequence: 0,
        };
        let mut conn = claim.collection.open(&db_path).unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        roots::materialize(&tx).unwrap();
        let version = data_version(&tx).unwrap();
        tx.commit().unwrap();

        let publisher = cache_db::open_unified_connection(&db_path).unwrap();
        publisher
            .execute_batch(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'go', 1, 1);
                 INSERT INTO workspace_resolution_content_roots
                 SELECT printf('%064x', 1), 'go', 1, 1, id FROM blobs;",
            )
            .unwrap();

        let foreground =
            ForegroundStoreWork::for_store(analyzer_cache_registry_key(&db_path).unwrap());
        let key = BlobKey {
            oid: Oid::from_str("2222222222222222222222222222222222222222").unwrap(),
            lang: "go".into(),
            variant: ParseVariant::Empty,
        };
        assert!(matches!(
            collect_background_blob(
                &mut conn,
                &claim,
                &foreground,
                version,
                &key,
                1,
                &mut GcBlobDeferrals::default(),
            ),
            Err(ForceGcError::Busy)
        ));
        assert_eq!(total_blob_count_conn(&conn).unwrap(), 1);
    }

    #[test]
    #[hardwon(
        "#14669: active C# blob deletion examined retained file versions selecting another variant"
    )]
    fn background_collection_charges_retained_file_version_probes() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = gitblob::cache_db_path(temp.path());
        let mut conn = cache_db::open_unified_connection(&db_path).unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(id, blob_oid, lang, parse_variant) VALUES
                (1, printf('%040x', 1), 'csharp', zeroblob(32)),
                (2, printf('%040x', 1), 'csharp', CAST(printf('%032x', 1) AS BLOB));
             INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'csharp', 0, 1);
             WITH RECURSIVE ids(id) AS (
               VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 800
             )
             INSERT INTO workspace_file_versions(
                file_version_id, workspace_id, lang, generation, rel_path,
                blob_oid, projection_digest, valid_from, decision_digest, assignment_digest
             )
             SELECT id, printf('%064x', 1), 'csharp', 0, printf('src/%d.cs', id),
                    printf('%040x', 1), printf('%064x', 1), 1,
                    CAST(printf('%032x', 1) AS BLOB), zeroblob(32) FROM ids;",
        )
        .unwrap();
        roots::materialize(&conn).unwrap();
        let root_version = data_version(&conn).unwrap();
        let claim = GcClaim {
            db_path: db_path.clone(),
            collection: Collection::Opportunistic,
            attempt: GcAttempt::Initial,
            lease_until: 0,
            schema_cookie: -1,
            sequence: 0,
        };
        let foreground =
            ForegroundStoreWork::for_store(analyzer_cache_registry_key(&db_path).unwrap());
        let key = BlobKey {
            oid: Oid::from_str("0000000000000000000000000000000000000001").unwrap(),
            lang: "csharp".into(),
            variant: ParseVariant::Digest([0; 32]),
        };
        assert_eq!(analyzer_candidate_id(&conn, &key, 0).unwrap(), Some(1));
        // Another collection is holding the build lock. Deferring this
        // oversized blob needs neither the lock nor the SQLite reservation.
        let _build = AnalyzerCacheBuildLock::try_acquire(&db_path, "test oversized deferral")
            .unwrap()
            .unwrap();
        let mut deferrals = GcBlobDeferrals::default();
        assert_eq!(
            collect_background_blob(
                &mut conn,
                &claim,
                &foreground,
                root_version,
                &key,
                0,
                &mut deferrals
            )
            .unwrap(),
            0
        );
        assert_eq!((deferrals.oversized, deferrals.estimated_rows), (1, 2_401));
    }

    #[test]
    #[hardwon("b6f8948cd3e0: a failed worktree status omitted live blobs from cache GC")]
    fn gc_retains_candidates_when_worktree_liveness_fails() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        std::fs::write(root.join(".gitattributes"), "live.txt filter=gc-repro\n").unwrap();
        let working = b"uncommitted source that only the working tree retains\n";
        // Equal sizes require Git to read and filter the modified bytes,
        // rather than declaring the file dirty from metadata alone.
        std::fs::write(root.join("live.txt"), vec![b'x'; working.len()]).unwrap();
        gitblob::test_repo::commit_all(&repo, "committed source");
        std::fs::write(root.join("live.txt"), working).unwrap();
        let live_oid = git2::Oid::hash_object(git2::ObjectType::Blob, working)
            .unwrap()
            .to_string();
        let db_path = store_with_one_collectable_blob(&root);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 1)",
            [&live_oid],
        )
        .unwrap();
        let before = gc_accounting_for_test(&db_path).unwrap();

        // A status-only configuration value that `git status` rejects, and
        // that no other Git command or libgit2 reads on this path, supplies a
        // deterministic failure of the liveness scan without replacing the
        // executable or changing process env. (A failing required clean filter
        // no longer works: the hardened status neutralizes every filter
        // driver, #15006.)
        let mut config = repo.config().unwrap();
        config
            .set_str("status.renameLimit", "not-a-number")
            .unwrap();
        let error = force_gc(&db_path, &repo, &root).unwrap_err();
        assert!(error.to_string().contains("git status failed"), "{error}");
        assert_eq!(total_blob_count(&db_path).unwrap(), 2);
        assert_eq!(gc_accounting_for_test(&db_path).unwrap(), before);
        assert_eq!(gc_claim_until(&db_path), 0);

        config.remove("status.renameLimit").unwrap();
        let outcome = force_gc(&db_path, &repo, &root).unwrap();
        assert!(outcome.ran, "{outcome:?}");
        assert_eq!(total_blob_count(&db_path).unwrap(), 1);
        let remaining: String = conn
            .query_row("SELECT blob_oid FROM blobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining, live_oid);
    }

    #[test]
    #[hardwon("#14925: opening a current-version store for GC could silently recreate it")]
    fn collection_preserves_an_unrecognized_current_version_store() {
        let _tuning = set_tuning_for_test(0, 0);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = store_with_one_collectable_blob(&root);
        let conn = Connection::open(&db).unwrap();
        let lease = cache_db::now_unix_seconds() + GC_CLAIM_TTL_SECS;
        conn.execute("UPDATE cache_state SET gc_claim_until = ?1", [lease])
            .unwrap();
        let forced = Collection::Forced(Duration::ZERO);
        let mut waiting = forced.open(&db).unwrap();

        // The existing collector can release its lease after a different
        // schema has appeared, while this connection remains open.
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE sqliteCacheAudit(message TEXT NOT NULL);
             INSERT INTO sqliteCacheAudit VALUES ('belongs to another build');
             UPDATE cache_state SET gc_claim_until = 0;
             COMMIT;",
        )
        .unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let result = wait_for_gc_claim(&mut waiting, &db, forced, Duration::ZERO);
        assert!(
            matches!(
                result,
                Err(ForceGcError::UnrecognizedStoreSchema { version: actual, .. }) if actual == version
            ),
            "{result:?}"
        );
        for mode in [None, Some("off")] {
            let result = with_cache_gc_env(mode, || {
                maybe_gc_with_store_sweep(&db, &repo, &root, None, |_, _| {
                    panic!("GC cannot reserve a lease for an unrecognized schema")
                })
            });
            assert!(
                matches!(
                    result,
                    Err(ForceGcError::UnrecognizedStoreSchema { version: actual, .. })
                        if actual == version
                ),
                "{result:?}"
            );
        }
        let result = force_gc(&db, &repo, &root);
        assert!(
            matches!(
                result,
                Err(ForceGcError::UnrecognizedStoreSchema { version: actual, .. }) if actual == version
            ),
            "{result:?}"
        );

        assert_eq!(total_blob_count_conn(&conn).unwrap(), 1);
        assert_eq!(gc_claim_until(&db), 0);
        let marker: String = conn
            .query_row("SELECT message FROM sqliteCacheAudit", [], |row| row.get(0))
            .unwrap();
        assert_eq!(marker, "belongs to another build");
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14925: a schema refusal panicked on a non-UTF-8 store path")]
    fn collection_reports_the_filesystem_path_on_schema_refusal() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().unwrap();
        let db = temp
            .path()
            .canonicalize()
            .unwrap()
            .join(OsStr::from_bytes(b"cache-\xff.db"));
        match std::fs::File::create(&db) {
            Ok(_) => {}
            // APFS refuses non-UTF-8 names with EILSEQ, so SQLite cannot
            // create the store this test needs (#10379, #15158). The
            // schema-refusal assertion still runs on filesystems that can
            // hold the name.
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => return,
            Err(error) => panic!("non-UTF-8 store path: {error:?}"),
        }
        drop(Connection::open(&db).unwrap());

        let result = Collection::Opportunistic.open(&db);
        assert!(
            matches!(
                &result,
                Err(ForceGcError::UnrecognizedStoreSchema { path, .. }) if path == &db
            ),
            "{result:?}"
        );
    }

    #[test]
    #[hardwon("#14925: a writable GC probe could recover a foreign rollback journal")]
    fn collection_does_not_recover_a_hot_rollback_journal() {
        const CHILD_DB: &str = "BIFROST_TEST_GC_HOT_JOURNAL";
        if let Some(path) = std::env::var_os(CHILD_DB) {
            let conn = Connection::open(Path::new(&path)).unwrap();
            conn.execute_batch(
                "PRAGMA cache_size = 1;
                 PRAGMA synchronous = FULL;
                 BEGIN IMMEDIATE;
                 UPDATE other_store SET value = zeroblob(8193);",
            )
            .unwrap();
            // Simulate owner death without SQLite rolling back on close.
            std::process::exit(0);
        }

        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("foreign.sqlite");
        let writer = Connection::open(&db).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE other_store(value BLOB);
                 WITH RECURSIVE ids(id) AS (
                     VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 32
                 ) INSERT INTO other_store SELECT zeroblob(8192) FROM ids;",
            )
            .unwrap();
        drop(writer);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cache_gc::tests::collection_does_not_recover_a_hot_rollback_journal",
            ])
            .env(CHILD_DB, &db)
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let journal = analyzer_sidecar_path(&db, "-journal");
        let journal_before = std::fs::read(&journal).unwrap();
        // SQLite marks a flushed rollback-journal header with this magic.
        assert!(journal_before.starts_with(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]));
        let db_before = std::fs::read(&db).unwrap();

        assert!(Collection::Opportunistic.open(&db).is_err());

        assert_eq!(std::fs::read(&journal).unwrap(), journal_before);
        assert_eq!(std::fs::read(&db).unwrap(), db_before);
    }

    #[test]
    #[hardwon("#14925: schema hashing ignored whitespace inside SQL literals")]
    fn collection_refuses_changed_whitespace_in_a_trigger_literal() {
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let writer = Connection::open(&db).unwrap();
        let trigger_name = "workspace_selection_epochs_resolution_unit_summary_versions_delete";
        let ddl: String = writer
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = ?1",
                [trigger_name],
                |row| row.get(0),
            )
            .unwrap();
        assert!(ddl.contains("'rust'"));
        writer
            .execute_batch(&format!(
                "DROP TRIGGER {trigger_name}; {};",
                ddl.replace("'rust'", "'rust '")
            ))
            .unwrap();

        assert!(matches!(
            Collection::Opportunistic.open(&db),
            Err(ForceGcError::UnrecognizedStoreSchema { .. })
        ));
    }

    #[test]
    #[hardwon("#14925: removing SQL token boundaries hid a change to a rowid alias")]
    fn collection_refuses_a_changed_integer_primary_key_declaration() {
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let writer = Connection::open(&db).unwrap();
        let mut owned_objects = writer
            .prepare(
                "SELECT sql FROM sqlite_schema
                 WHERE tbl_name = 'csharp_compilations' AND sql IS NOT NULL
                 ORDER BY type <> 'table', type, name",
            )
            .unwrap();
        let definitions = owned_objects
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        drop(owned_objects);
        let (table, dependents) = definitions.split_first().unwrap();
        assert!(table.contains("compilation_id INTEGER PRIMARY KEY"));
        writer.pragma_update(None, "foreign_keys", "OFF").unwrap();
        writer
            .execute_batch(&format!(
                "DROP TABLE csharp_compilations; {};",
                table.replace(
                    "compilation_id INTEGER PRIMARY KEY",
                    "compilation_id INT EGER PRIMARY KEY"
                )
            ))
            .unwrap();
        for sql in dependents {
            writer.execute_batch(sql).unwrap();
        }
        drop(writer);

        assert!(matches!(
            Collection::Opportunistic.open(&db),
            Err(ForceGcError::UnrecognizedStoreSchema { .. })
        ));
    }

    #[test]
    #[hardwon("#14925: a refused GC probe could checkpoint the existing WAL when closing")]
    fn collection_refusal_preserves_an_unrecognized_stores_wal() {
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let writer = cache_db::open_unified_connection(&db).unwrap();
        writer
            .set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            )
            .unwrap();
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        writer
            .execute_batch("CREATE TABLE sqliteCacheAudit(value INTEGER);")
            .unwrap();
        drop(writer);
        let wal = analyzer_sidecar_path(&db, "-wal");
        let wal_bytes = std::fs::metadata(&wal).unwrap().len();
        assert!(wal_bytes > 0);

        let refused = Collection::Opportunistic.open(&db);
        assert!(matches!(
            refused,
            Err(ForceGcError::UnrecognizedStoreSchema { .. })
        ));
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), wal_bytes);
    }

    #[test]
    #[hardwon("#14925: store changes could preserve a live lease held by the old engine")]
    fn collection_stops_when_schema_changes_after_the_lease() {
        for bump_version in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let db = store_with_one_collectable_blob(temp.path());
            let forced = Collection::Forced(Duration::ZERO);
            let mut gc = forced.open(&db).unwrap();
            let claim = claim_gc(&mut gc, &db, forced).unwrap().unwrap();

            let upgraded = Connection::open(&db).unwrap();
            let ddl = if bump_version {
                format!(
                    "PRAGMA user_version = {};",
                    cache_db::cache_db_schema_version() + 1
                )
            } else {
                // A real main-schema object can shadow SQLite's table-valued
                // PRAGMA and report the cookie from before the schema change.
                format!(
                    "CREATE VIEW pragma_schema_version AS SELECT {} AS schema_version;",
                    claim.schema_cookie
                )
            };
            upgraded.execute_batch(&ddl).unwrap();
            assert_eq!(gc_claim_until(&db), claim.lease_until);
            assert!(matches!(
                active_maintenance_write(&mut gc, &claim, None),
                Err(ForceGcError::UnrecognizedStoreSchema { .. })
            ));
            assert!(matches!(
                record_completed_collection(&mut gc, &claim),
                Err(ForceGcError::UnrecognizedStoreSchema { .. })
            ));
            assert!(matches!(
                release_gc_claim(&claim, &mut gc, 0, None),
                Err(ForceGcError::UnrecognizedStoreSchema { .. })
            ));
            assert_eq!(gc_claim_until(&db), claim.lease_until);
            assert_eq!(total_blob_count_conn(&upgraded).unwrap(), 1);
        }
    }

    #[test]
    #[hardwon("#14925: planner-statistics creation must not invalidate a recognized GC lease")]
    fn collection_recertifies_a_schema_cookie_changed_by_analyze() {
        let temp = tempfile::tempdir().unwrap();
        let db = store_with_one_collectable_blob(temp.path());
        let forced = Collection::Forced(Duration::ZERO);
        let mut gc = forced.open(&db).unwrap();
        let claim = claim_gc(&mut gc, &db, forced).unwrap().unwrap();
        let writer = Connection::open(&db).unwrap();
        writer.execute_batch("ANALYZE blobs;").unwrap();
        assert_ne!(
            collection_schema_cookie(&writer).unwrap(),
            claim.schema_cookie
        );
        active_maintenance_write(&mut gc, &claim, None)
            .unwrap()
            .commit()
            .unwrap();
        release_gc_claim(&claim, &mut gc, 0, None).unwrap();
        assert_eq!(gc_claim_until(&db), 0);
    }

    /// Issue #3170: opportunistic collection yields to a builder rather than
    /// queueing in front of the requests waiting on the same lock.
    #[test]
    #[hardwon(
        "#3170: opportunistic collection blocked interactive analysis behind a held build lock"
    )]
    fn opportunistic_gc_skips_while_a_builder_holds_the_lock() {
        let _tuning = set_tuning_for_test(GC_AUTO_BLOB_THRESHOLD, 0);
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        let db_path = store_with_one_collectable_blob(&repo_root);

        let build_lock = AnalyzerCacheBuildLock::acquire(&db_path, "a test holder").unwrap();
        let started = std::time::Instant::now();
        let outcome = maybe_gc(&db_path, &repo, &repo_root).unwrap();
        let elapsed = started.elapsed();
        drop(build_lock);

        assert!(
            !outcome.ran,
            "a collection must not sweep a store a builder is still publishing into: {outcome:?}"
        );
        assert_eq!(
            outcome.total_blobs_after, 1,
            "a skipped collection retains every candidate"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "the collection waited {elapsed:?} for a lock it must not wait for"
        );
        assert_eq!(
            gc_claim_until(&db_path),
            0,
            "the next eligible collection must not wait out a stale claim"
        );
    }

    /// Issue #3170: the live session's writer is what a collection meets in
    /// practice -- an index warm queued after the previous tool call. The
    /// store's 120-second busy timeout is twice the MCP request budget, so an
    /// opportunistic collection that inherited it would outlast the request it
    /// is blocking. It uses its own short timeout and skips instead.
    #[test]
    #[hardwon(
        "#3170: opportunistic collection waited behind the live session writer beyond the request budget"
    )]
    fn opportunistic_gc_skips_a_store_another_writer_holds() {
        let _tuning = set_tuning_for_test(GC_AUTO_BLOB_THRESHOLD, 0);
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        let db_path = store_with_one_collectable_blob(&repo_root);

        let mut writer = cache_db::open_unified_connection(&db_path).unwrap();
        let held = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let started = std::time::Instant::now();
        let outcome = maybe_gc(&db_path, &repo, &repo_root).unwrap();
        let elapsed = started.elapsed();
        held.rollback().unwrap();

        assert!(
            !outcome.ran,
            "a collection must yield the write lock to the live session: {outcome:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(60),
            "the collection waited {elapsed:?}, which is the store's writer timeout rather than \
             the collection's own"
        );
    }

    /// A persisted build commits blob facts before its workspace projection.
    /// Collection may claim work during that interval, but it must not inspect
    /// candidates until the build publishes the projection and releases the
    /// shared lock.
    #[test]
    #[hardwon("#3136: collection observed a partial analyzer projection during reconciliation")]
    fn gc_waits_for_complete_analyzer_cache_reconciliation() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let _repo = gitblob::test_repo::init_repo(&repo_root);
        let db_path = gitblob::cache_db_path(&repo_root);
        let unpublished_oid = "2222222222222222222222222222222222222222";
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('go', 'a', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 1)",
                [unpublished_oid],
            )
            .unwrap();
        }

        let build_lock = AnalyzerCacheBuildLock::acquire(&db_path, "a test holder").unwrap();
        let gc_root = repo_root.clone();
        let gc_db = db_path.clone();
        let gc = std::thread::spawn(move || {
            let repo = Repository::open(&gc_root).unwrap();
            force_gc(&gc_db, &repo, &gc_root)
        });

        let conn = Connection::open(&db_path).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let claim_until: i64 = conn
                .query_row(
                    "SELECT gc_claim_until FROM cache_state WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if claim_until > 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "collection never claimed the deterministic build-overlap fixture"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blobs WHERE blob_oid = ?1",
                [unpublished_oid],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "collection must not inspect facts from an incomplete build"
        );
        assert!(
            gc_claim_until(&db_path) > unix_now(),
            "the claim must still be in force while its collector waits for the lock"
        );

        // An opportunistic collector meets the first claim and yields at
        // once, without queueing on the build lock behind it.
        let second_root = repo_root.clone();
        let second_db = db_path.clone();
        let second = std::thread::spawn(move || {
            let repo = Repository::open(&second_root).unwrap();
            maybe_gc(&second_db, &repo, &second_root)
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !second.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "a second collector queued behind a claimed collection"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let second = second.join().unwrap().unwrap();
        assert!(!second.ran, "{second:?}");
        assert_eq!(second.total_blobs_after, 1);

        // The claim is taken before the Git walk and the lock after it, so
        // hold the lock long enough that a collector which skips instead of
        // waiting has finished. A slow host can only make this pass falsely.
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(
            !gc.is_finished(),
            "a forced collection returned while a builder held the lock"
        );

        drop(build_lock);
        let outcome = gc.join().unwrap().unwrap();
        assert!(outcome.ran, "{outcome:?}");
        assert_eq!(outcome.analyzer_dropped, 1);
    }

    #[test]
    #[hardwon(
        "#14219: cancellation after the final check must release a successfully acquired contended lease"
    )]
    fn cancelled_contended_file_lock_rechecks_after_successful_try() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lease.lock");
        let held = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        held.lock().unwrap();
        let waiting = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let cancellation = crate::CancellationToken::new()
            .with_deadline(std::time::Instant::now() + Duration::from_secs(10));
        let token = cancellation.clone();
        let retried = std::rc::Rc::new(std::cell::Cell::new(false));
        let observed = retried.clone();
        BEFORE_FILE_LOCK_RETRY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                // The polling sleep's cancellation check has already passed.
                // Force cancellation and unlock immediately before try_lock.
                observed.set(true);
                token.cancel();
                drop(held);
            }));
        });
        let outcome = acquire_file_lock_cancellable(
            waiting,
            &path,
            "test file lease",
            Some(&cancellation),
            || "waiting for the controlled file lease".into(),
        );
        BEFORE_FILE_LOCK_RETRY.with(|hook| hook.borrow_mut().take());
        assert!(
            retried.get(),
            "the successful retry window must be exercised"
        );
        assert!(
            outcome.unwrap().is_none(),
            "a contended cancelled acquisition is not admitted"
        );
        assert_eq!(cancellation.phase(), None);
        let next = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        next.try_lock()
            .expect("the cancelled acquired file must be released");
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14407: symlinked build locks must fail instead of retrying forever")]
    fn build_lock_rejects_symlink_for_all_acquisition_methods() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.db");
        let target = temp.path().join("target.lock");
        std::fs::write(&target, b"").unwrap();
        let path = analyzer_sidecar_path(&db, crate::cache_db::INITIAL_BUILD_LOCK_SUFFIX);
        symlink(&target, &path).unwrap();
        for method in 0..3 {
            let db = db.clone();
            let (sender, receiver) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let result = match method {
                    0 => AnalyzerCacheBuildLock::acquire(&db, "test").map(|_| ()),
                    1 => AnalyzerCacheBuildLock::acquire_cancellable(
                        &db,
                        "test",
                        &crate::CancellationToken::new(),
                    )
                    .map(|_| ()),
                    _ => AnalyzerCacheBuildLock::try_acquire(&db, "test").map(|_| ()),
                };
                sender.send(result).unwrap();
            });
            let error = receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("symlinked build lock acquisition must not spin")
                .expect_err("symlinked build lock must be rejected");
            assert!(error.contains("symlink"), "{error}");
            assert!(error.contains(path.to_str().unwrap()), "{error}");
            thread.join().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14407: PR #17637 build lock waiters must reopen a retired inode")]
    fn build_lock_waiter_reopens_retired_inode() {
        for renamed in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let db = temp.path().join("cache.db");
            let held = AnalyzerCacheBuildLock::acquire(&db, "old holder").unwrap();
            let path = analyzer_sidecar_path(&db, crate::cache_db::INITIAL_BUILD_LOCK_SUFFIX);
            let (opened_tx, opened_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let waiter_db = db.clone();
            let token = crate::CancellationToken::new();
            let waiter_token = token.clone();
            let waiter = std::thread::spawn(move || {
                AFTER_BUILD_LOCK_OPEN.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        opened_tx.send(()).unwrap();
                        resume_rx.recv().unwrap();
                    }))
                });
                let lock = AnalyzerCacheBuildLock::acquire_cancellable(
                    &waiter_db,
                    "waiter",
                    &waiter_token,
                )
                .unwrap();
                done_tx.send(()).unwrap();
                drop(lock);
            });
            opened_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            if renamed {
                std::fs::rename(&path, temp.path().join(".nfs-retired")).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
            }
            let new_holder = AnalyzerCacheBuildLock::acquire(&db, "new holder").unwrap();
            drop(held);
            resume_tx.send(()).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while token.phase().is_none() {
                assert!(
                    done_rx.try_recv().is_err(),
                    "waiter acquired the unlinked inode"
                );
                assert!(
                    std::time::Instant::now() < deadline,
                    "waiter did not contend on the new lock"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(done_rx.try_recv().is_err());
            drop(new_holder);
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            waiter.join().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14407: PR #17637 opportunistic build locks must reopen a retired inode")]
    fn try_build_lock_reopens_retired_inode() {
        for renamed in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let db = temp.path().join("cache.db");
            let path = analyzer_sidecar_path(&db, crate::cache_db::INITIAL_BUILD_LOCK_SUFFIX);
            let held = std::rc::Rc::new(std::cell::RefCell::new(None));
            let hook_held = held.clone();
            let hook_db = db.clone();
            AFTER_BUILD_LOCK_OPEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if renamed {
                        std::fs::rename(&path, path.with_extension("nfs-retired")).unwrap();
                    } else {
                        std::fs::remove_file(path).unwrap();
                    }
                    *hook_held.borrow_mut() =
                        Some(AnalyzerCacheBuildLock::acquire(&hook_db, "new holder").unwrap());
                }))
            });
            assert!(
                AnalyzerCacheBuildLock::try_acquire(&db, "try waiter")
                    .unwrap()
                    .is_none()
            );
            drop(held);
            assert!(
                AnalyzerCacheBuildLock::try_acquire(&db, "next")
                    .unwrap()
                    .is_some()
            );
        }
    }

    /// A budgeted caller waits for a held build lock until the holder releases
    /// it, publishing the wait as its phase, and gives up with an error naming
    /// the lock when its request is cancelled.
    #[test]
    fn cancellable_build_lock_waits_for_the_holder_and_yields_to_cancellation() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("cache.db");
        let lock_path = format!("{}.initial-build.lock", db_path.display());

        let wait_for_phase = |token: &crate::CancellationToken| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if token.phase().is_some_and(|phase| {
                    phase.starts_with("waiting for the analyzer cache build lock")
                }) {
                    return;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the waiter never published its wait for the build lock"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };

        let held = AnalyzerCacheBuildLock::acquire(&db_path, "a test holder").unwrap();
        let token = crate::CancellationToken::new();
        let waiter = {
            let db_path = db_path.clone();
            let token = token.clone();
            std::thread::spawn(move || {
                AnalyzerCacheBuildLock::acquire_cancellable(&db_path, "a test waiter", &token)
                    .map(|_| ())
            })
        };
        wait_for_phase(&token);
        assert!(!waiter.is_finished(), "the waiter took a held lock");
        drop(held);
        waiter.join().unwrap().unwrap();
        assert_eq!(
            token.phase(),
            None,
            "the wait's phase must end with the wait"
        );

        let held = AnalyzerCacheBuildLock::acquire(&db_path, "a test holder").unwrap();
        let token = crate::CancellationToken::new();
        let waiter = {
            let db_path = db_path.clone();
            let token = token.clone();
            std::thread::spawn(move || {
                AnalyzerCacheBuildLock::acquire_cancellable(&db_path, "a test waiter", &token)
                    .map(|_| ())
            })
        };
        wait_for_phase(&token);
        token.cancel();
        let error = waiter.join().unwrap().unwrap_err();
        drop(held);
        assert!(error.contains(&lock_path), "{error}");
        assert!(error.contains("cancelled"), "{error}");
    }

    /// A waiter names the process that holds the build lock and what it is
    /// doing, in its phase and in its cancellation error; a released lock, or
    /// another waiter's probe, names nobody.
    #[test]
    #[hardwon("#13147: processes waiting for the shared cache build lock never said who held it")]
    fn a_build_lock_waiter_names_the_holder() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("cache.db");
        let lock_path = temp.path().join("cache.db.initial-build.lock");
        let holder_path = build_lock_holder_path(&db_path);
        let purpose = "building the analyzer for /worktrees/first";
        let holder = format!("pid {} on {}", std::process::id(), host_name());

        let held = AnalyzerCacheBuildLock::acquire(&db_path, purpose).unwrap();
        let token = crate::CancellationToken::new();
        let waiter = {
            let db_path = db_path.clone();
            let token = token.clone();
            std::thread::spawn(move || {
                AnalyzerCacheBuildLock::acquire_cancellable(
                    &db_path,
                    "building the analyzer for /worktrees/second",
                    &token,
                )
                .map(|_| ())
            })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !token
            .phase()
            .is_some_and(|phase| phase.contains(&holder) && phase.contains(purpose))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the waiter's phase never named the holder: {:?}",
                token.phase()
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        token.cancel();
        let error = waiter.join().unwrap().unwrap_err();
        assert!(error.contains(&holder), "{error}");
        assert!(error.contains(purpose), "{error}");

        // The released holder's record is still in the file, as a crashed
        // holder's would be, but nobody marks it current any more.
        drop(held);
        assert!(!std::fs::read(&holder_path).unwrap().is_empty());
        let after_release = describe_build_lock_wait(&lock_path, &db_path, 0);
        assert!(
            after_release.contains("holder unknown"),
            "a released lock must not name its last holder: {after_release}"
        );

        // Another waiter probing the mark at the same moment is not a holder.
        let probe = File::open(build_lock_holder_mark_path(&db_path)).unwrap();
        probe.try_lock_shared().unwrap();
        let while_probed = describe_build_lock_wait(&lock_path, &db_path, 0);
        assert!(
            while_probed.contains("holder unknown"),
            "another waiter's probe must not make a stale record current: {while_probed}"
        );
        drop(probe);

        // A symbolic link planted at the record's path is replaced, not
        // written through.
        #[cfg(unix)]
        {
            let victim = temp.path().join("victim");
            std::fs::write(&victim, b"keep").unwrap();
            std::fs::remove_file(&holder_path).unwrap();
            std::os::unix::fs::symlink(&victim, &holder_path).unwrap();
            let held = AnalyzerCacheBuildLock::acquire(&db_path, purpose).unwrap();
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
            assert!(
                !std::fs::symlink_metadata(&holder_path)
                    .unwrap()
                    .is_symlink()
            );
            drop(held);
        }

        // A record that cannot be written does not keep the lock from being
        // taken; it only leaves the holder unknown.
        std::fs::remove_file(&holder_path).unwrap();
        std::fs::create_dir(&holder_path).unwrap();
        let held = AnalyzerCacheBuildLock::acquire(&db_path, purpose)
            .expect("an unwritable holder record must not refuse the lock");
        let unrecorded = describe_build_lock_wait(&lock_path, &db_path, 0);
        assert!(unrecorded.contains("holder unknown"), "{unrecorded}");
        drop(held);
    }

    /// Set or clear `BIFROST_CACHE_GC` for `run`, then restore it. Callers hold
    /// the GC tuning guard, which serializes every core test that reaches
    /// `maybe_gc`.
    fn with_cache_gc_env<T>(value: Option<&str>, run: impl FnOnce() -> T) -> T {
        let previous = std::env::var_os("BIFROST_CACHE_GC");
        unsafe {
            match value {
                Some(value) => std::env::set_var("BIFROST_CACHE_GC", value),
                None => std::env::remove_var("BIFROST_CACHE_GC"),
            }
        }
        let result = run();
        unsafe {
            match previous {
                Some(previous) => std::env::set_var("BIFROST_CACHE_GC", previous),
                None => std::env::remove_var("BIFROST_CACHE_GC"),
            }
        }
        result
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// When opportunistic collection runs, over the operator switch, the
    /// tuning, and the accounting left by the previous collection. Every row
    /// starts from a fresh store holding `blobs` collectable rows.
    #[test]
    fn opportunistic_gc_runs_only_when_enabled_and_due() {
        let now = unix_now();
        struct Row {
            case: &'static str,
            cache_gc: Option<&'static str>,
            threshold: i64,
            interval: i64,
            blobs: i64,
            last_gc_at: i64,
            blobs_at_last_gc: i64,
            runs: bool,
        }
        let rows = [
            Row {
                case: "enabled by default and due",
                cache_gc: None,
                threshold: 0,
                interval: 0,
                blobs: 1,
                last_gc_at: now,
                blobs_at_last_gc: 0,
                runs: true,
            },
            Row {
                case: "disabled by the operator",
                cache_gc: Some("disabled"),
                threshold: 0,
                interval: 0,
                blobs: 1,
                last_gc_at: now,
                blobs_at_last_gc: 0,
                runs: false,
            },
            Row {
                case: "no growth since the last collection",
                cache_gc: None,
                threshold: GC_AUTO_BLOB_THRESHOLD,
                interval: 0,
                blobs: 1,
                last_gc_at: 0,
                blobs_at_last_gc: 1,
                runs: false,
            },
            Row {
                case: "growth equal to the threshold, recent collection",
                cache_gc: None,
                threshold: 1,
                interval: i64::MAX,
                blobs: 1,
                last_gc_at: now,
                blobs_at_last_gc: 0,
                runs: false,
            },
            Row {
                case: "growth above the threshold, recent collection",
                cache_gc: None,
                threshold: 1,
                interval: i64::MAX,
                blobs: 2,
                last_gc_at: now,
                blobs_at_last_gc: 0,
                runs: true,
            },
        ];
        for Row {
            case,
            cache_gc,
            threshold,
            interval,
            blobs,
            last_gc_at,
            blobs_at_last_gc,
            runs,
        } in rows
        {
            let _tuning = set_tuning_for_test(threshold, interval);
            let temp = tempfile::tempdir().unwrap();
            let repo_root = temp.path().canonicalize().unwrap();
            let repo = gitblob::test_repo::init_repo(&repo_root);
            let db_path = store_with_one_collectable_blob(&repo_root);
            if blobs == 2 {
                Connection::open(&db_path)
                    .unwrap()
                    .execute(
                        "INSERT INTO blobs(blob_oid, lang, generation)
                         VALUES('3333333333333333333333333333333333333333', 'go', 1)",
                        [],
                    )
                    .unwrap();
            }
            set_accounting_for_test(&db_path, last_gc_at, blobs_at_last_gc).unwrap();

            let outcome =
                with_cache_gc_env(cache_gc, || maybe_gc(&db_path, &repo, &repo_root)).unwrap();

            let remaining = if runs { 0 } else { blobs };
            assert_eq!(outcome.ran, runs, "{case}: {outcome:?}");
            assert_eq!(
                outcome.analyzer_dropped as i64,
                blobs - remaining,
                "{case}: {outcome:?}"
            );
            assert_eq!(outcome.total_blobs_after, remaining, "{case}: {outcome:?}");
            assert_eq!(total_blob_count(&db_path).unwrap(), remaining, "{case}");
            assert_eq!(gc_claim_until(&db_path), 0, "{case}: claim left behind");
        }
    }

    /// A collection records when it ran and how many blobs it left, and the
    /// store becomes due again once it grows past that count.
    #[test]
    fn superseded_never_selected_csharp_sets_are_collected() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let db = store_with_one_collectable_blob(&root);
        let mut conn = cache_db::open_unified_connection(&db).unwrap();
        conn.execute_batch("INSERT INTO csharp_compilation_sets(set_id, workspace_id, lang, generation, derivation_identity, input_digest, output_digest, gaps)
            VALUES (1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'csharp', 0, zeroblob(32), zeroblob(32), zeroblob(32), jsonb('[]')),
                   (2, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'csharp', 0, zeroblob(32), randomblob(32), zeroblob(32), jsonb('[]')),
                   (3, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'csharp', 0, zeroblob(32), randomblob(32), zeroblob(32), jsonb('[]')),
                   (4, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'csharp', 0, zeroblob(32), randomblob(32), zeroblob(32), jsonb('[]'));
            INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'csharp', 0, 1);
            INSERT INTO csharp_compilation_selections(workspace_id, lang, generation, revision, set_id) VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'csharp', 0, 1, 3);").unwrap();
        reclaim::mark_selection_sets(
            &mut conn,
            &db,
            Collection::Forced(cache_db::BUSY_TIMEOUT).into(),
        )
        .unwrap();
        let steps = reclaim::selection_set_steps(&conn).unwrap();
        let mut remaining = usize::MAX;
        reclaim::run_batches(
            &mut conn,
            &db,
            Collection::Forced(cache_db::BUSY_TIMEOUT).into(),
            &steps,
            reclaim::ROW_BUDGET,
            &mut remaining,
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let ids = tx
            .prepare("SELECT set_id FROM csharp_compilation_sets ORDER BY set_id")
            .unwrap()
            .query_map([], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            ids,
            [3, 4],
            "released workspace a has no revision context, so its newest set is reclaimable too"
        );
        tx.commit().unwrap();
        assert!(
            conn.query_row("PRAGMA foreign_key_check", [], |_| Ok(()))
                .optional()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn collection_records_its_accounting_and_becomes_due_after_growth() {
        let _tuning = set_tuning_for_test(0, i64::MAX);
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        let db_path = store_with_one_collectable_blob(&repo_root);

        let before = unix_now();
        let outcome = force_gc(&db_path, &repo, &repo_root).unwrap();
        let after = unix_now();
        assert!(outcome.ran, "{outcome:?}");
        assert_eq!(outcome.analyzer_dropped, 1);
        assert_eq!(outcome.total_blobs_after, 0);
        let (last_gc_at, blobs_at_last_gc) = gc_accounting_for_test(&db_path).unwrap();
        assert!(
            (before..=after).contains(&last_gc_at),
            "last_gc_at {last_gc_at} outside the collection window {before}..={after}"
        );
        assert_eq!(blobs_at_last_gc, 0);

        with_cache_gc_env(None, || {
            let idle = maybe_gc(&db_path, &repo, &repo_root).unwrap();
            assert!(!idle.ran, "nothing grew since the collection: {idle:?}");

            Connection::open(&db_path)
                .unwrap()
                .execute(
                    "INSERT INTO blobs(blob_oid, lang, generation)
                     VALUES('3333333333333333333333333333333333333333', 'go', 1)",
                    [],
                )
                .unwrap();
            let grown = maybe_gc(&db_path, &repo, &repo_root).unwrap();
            assert!(
                grown.ran,
                "one new blob is above a zero threshold: {grown:?}"
            );
            assert_eq!(grown.analyzer_dropped, 1);
        });
    }

    /// A collection has to return every page its deletes freed, not one page.
    /// `PRAGMA incremental_vacuum` emits a result row per page it moves, so a
    /// caller that steps it once frees one page and leaves the rest of the
    /// freelist in the file. This fixture deletes enough rows to free far more
    /// than the two pages the two pragma calls in a collection used to reclaim,
    /// which is what makes the assertion fail against that code.
    #[test]
    #[hardwon("#14925: forced GC shrank the logical database but left the main file unchanged")]
    fn collection_returns_every_freed_page_to_the_filesystem() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);

        let db_path = gitblob::cache_db_path(&repo_root);
        let filler = "x".repeat(4096);
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('go', 'a', 1)",
                [],
            )
            .unwrap();
            conn.execute_batch("BEGIN").unwrap();
            for index in 0..200 {
                conn.execute(
                    "INSERT INTO blobs(blob_oid, lang, generation)
                     VALUES(printf('%040x', ?1), 'go', 1)",
                    [index],
                )
                .unwrap();
                let blob_id = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO blob_meta(
                       blob_id, lang, contains_tests, content_package,
                       stored_unit_count, range_count, signature_count,
                       signature_metadata_count, supertype_count, child_count,
                       import_statement_count, type_identifier_count, is_complete
                     ) VALUES(?1, 'go', 0, ?2, 0, 0, 0, 0, 0, 0, 0, 0, 1)",
                    rusqlite::params![blob_id, filler],
                )
                .unwrap();
            }
            conn.execute_batch("COMMIT").unwrap();
            cache_db::checkpoint_wal_for_close(&conn).unwrap();
        }
        let bytes_before = std::fs::metadata(&db_path).unwrap().len();
        let pages_before: i64 = Connection::open(&db_path)
            .unwrap()
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();

        let outcome = force_gc(&db_path, &repo, &repo_root).unwrap();
        assert_eq!(outcome.analyzer_dropped, 200);
        let bytes_after = std::fs::metadata(&db_path).unwrap().len();
        assert!(
            bytes_after < bytes_before,
            "the main file must shrink before reopening: {bytes_before} -> {bytes_after} bytes"
        );

        let conn = cache_db::open_unified_connection(&db_path).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA freelist_count", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0,
            "a collection must leave no page on the freelist"
        );
        let pages_after: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        assert!(
            pages_after < pages_before,
            "the file must shrink: {pages_before} -> {pages_after} pages"
        );
    }

    #[test]
    fn forced_gc_keeps_blob_reachable_only_from_retained_workspace_revision() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        let retained_oid = "4444444444444444444444444444444444444444";
        let workspace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let projection_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let db_path = gitblob::cache_db_path(&repo_root);
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation)
                 VALUES('java', 'active', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation)
                 VALUES(?1, 'java', 1)",
                [retained_oid],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 0)",
                [retained_oid],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                 VALUES(?1, 'java', 1, 1)",
                [workspace_id],
            )
            .unwrap();
            // Retained means it is a head or leased: collection retires the rest.
            conn.execute(
                "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
                 VALUES(?1, 'java', 1, 1)",
                [workspace_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_file_versions(
                   workspace_id, lang, generation, rel_path, blob_oid,
                   projection_digest, valid_from, valid_until
                 ) VALUES(?1, 'java', 1, 'src/Retained.java', ?2, ?3, 1, 2)",
                rusqlite::params![workspace_id, retained_oid, projection_digest],
            )
            .unwrap();
        }

        let outcome = force_gc(&db_path, &repo, &repo_root).unwrap();
        assert!(outcome.ran);
        assert_eq!(outcome.analyzer_dropped, 1);

        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blobs WHERE blob_oid = ?1 AND lang = 'java' AND parse_variant = x''",
                [retained_oid],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
    }

    /// #12967: Ruby workspace signature heads have no `blobs` row, so the
    /// sweep collects them by their own content OID: a head for a live
    /// working-tree file stays, a head no live blob names leaves with its
    /// method and positional rows.
    #[test]
    fn forced_gc_collects_ruby_signature_heads_by_blob_liveness() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        std::fs::create_dir_all(repo_root.join("sig")).unwrap();
        let live_source = b"class A\n  def m: (Hash[String, untyped] x) -> void\nend\n";
        std::fs::write(repo_root.join("sig/a.rbs"), live_source).unwrap();
        let live_oid = git2::Oid::hash_object(git2::ObjectType::Blob, live_source)
            .unwrap()
            .to_string();
        let dead_oid = "5555555555555555555555555555555555555555";
        let db_path = gitblob::cache_db_path(&repo_root);
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            for (head, oid) in [(1, live_oid.as_str()), (2, dead_oid)] {
                conn.execute(
                    "INSERT INTO ruby_signature_files(signature_file_id, content_oid, producer_identity, parse_state)
                     VALUES(?1, ?2, zeroblob(32), 'complete')",
                    rusqlite::params![head, oid],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO ruby_signature_methods(signature_file_id, method_ordinal, owner, member, is_singleton, overload_count, leading_required)
                     VALUES(?1, 0, 'A', 'm', 0, 1, 1)",
                    [head],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO ruby_signature_positionals(signature_file_id, method_ordinal, ordinal, receiver_absolute, receiver_name, argument_count)
                     VALUES(?1, 0, 0, 0, 'Hash', 2)",
                    [head],
                )
                .unwrap();
            }
        }

        let outcome = force_gc(&db_path, &repo, &repo_root).unwrap();
        assert!(outcome.ran);

        let conn = Connection::open(&db_path).unwrap();
        for table in [
            "ruby_signature_files",
            "ruby_signature_methods",
            "ruby_signature_positionals",
        ] {
            let heads = conn
                .prepare(&format!("SELECT signature_file_id FROM {table}"))
                .unwrap()
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(heads, vec![1], "{table}");
        }
        assert_eq!(
            conn.query_row(
                "SELECT epoch FROM ruby_signature_collection_epoch",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    /// R5.3: a sealed resolution interior is reclaimed by collecting the blob
    /// that owns it, and nothing else. While a retained workspace revision
    /// still names the blob the whole interior stays; once that revision is
    /// retired the next collection drops the blob and its foreign keys take
    /// the interior and every family hanging off it.
    #[test]
    fn forced_gc_reclaims_sealed_resolution_interiors_once_the_revision_retires() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        let oid = "5555555555555555555555555555555555555555";
        let workspace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let projection_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let interior_tables = [
            "resolution_fragment_interiors",
            "resolution_reference_lookup_identities",
        ];

        let db_path = gitblob::cache_db_path(&repo_root);
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation)
                 VALUES('java', 'active', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 1)",
                [oid],
            )
            .unwrap();
            let blob_id: i64 = conn
                .query_row(
                    "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'java' AND parse_variant = x''",
                    [oid],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO blob_meta(
                   blob_id, lang, contains_tests, content_package,
                   stored_unit_count, range_count, signature_count,
                   signature_metadata_count, supertype_count, child_count,
                   import_statement_count, type_identifier_count, is_complete
                 ) VALUES(?1, 'java', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1)",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, expected_reference_lookup_identity_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'java', 'java', 'resolution-v1', zeroblob(32), 0, 2, 4, 64, 'building')",
                [blob_id],
            )
            .unwrap();
            for semantic_key in [0, 1] {
                conn.execute(
                    "INSERT INTO resolution_identities(id, identity_digest)
                     VALUES(?1, randomblob(32))",
                    [semantic_key + 1],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO resolution_reference_lookup_identities(
                       blob_id, semantic_key, identity_id
                     ) VALUES(?1, ?2, ?3)",
                    rusqlite::params![blob_id, semantic_key, semantic_key + 1],
                )
                .unwrap();
            }
            conn.execute(
                "UPDATE resolution_fragment_interiors
                 SET publication_state = 'complete' WHERE blob_id = ?1",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                 VALUES(?1, 'java', 1, 1)",
                [workspace_id],
            )
            .unwrap();
            // Retained means it is a head or leased: collection retires the rest.
            conn.execute(
                "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
                 VALUES(?1, 'java', 1, 1)",
                [workspace_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_file_versions(
                   workspace_id, lang, generation, rel_path, blob_oid,
                   projection_digest, valid_from, valid_until
                 ) VALUES(?1, 'java', 1, 'src/Retained.java', ?2, ?3, 1, 2)",
                rusqlite::params![workspace_id, oid, projection_digest],
            )
            .unwrap();
        }

        let pinned = force_gc(&db_path, &repo, &repo_root).unwrap();
        assert!(pinned.ran);
        assert_eq!(
            pinned.analyzer_dropped, 0,
            "a retained revision still pins the blob"
        );
        {
            let conn = Connection::open(&db_path).unwrap();
            for table in interior_tables {
                assert!(
                    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                        .unwrap()
                        > 0,
                    "{table} must survive while the revision is retained"
                );
            }
            // Retiring the revision cascades its file versions, so nothing
            // roots the blob any longer.
            conn.execute(
                "DELETE FROM workspace_heads WHERE workspace_id = ?1",
                [workspace_id],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM workspace_revisions WHERE workspace_id = ?1",
                [workspace_id],
            )
            .unwrap();
            assert_eq!(
                conn.query_row("SELECT COUNT(*) FROM workspace_file_versions", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
                0
            );
        }

        let retired = force_gc(&db_path, &repo, &repo_root).unwrap();
        assert!(retired.ran);
        assert_eq!(retired.analyzer_dropped, 1);
        assert_eq!(retired.total_blobs_after, 0);

        let conn = Connection::open(&db_path).unwrap();
        for table in interior_tables {
            assert_eq!(
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0,
                "the blob cascade must reclaim {table}"
            );
        }
        let violations: Vec<String> = conn
            .prepare("SELECT \"table\" FROM pragma_foreign_key_check")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            violations.is_empty(),
            "a reclaimed interior must leave no dangling rows: {violations:?}"
        );
    }

    /// Operator measurement for R5.3: how many bytes a collection returns to a
    /// populated store without `VACUUM`, and how long it takes.
    ///
    /// Two collections run against one copy. The first keeps the store's
    /// retained workspace revisions, which root every blob they name; the
    /// second runs after those revisions are retired, which is the state a
    /// reclaim actually happens in. Reporting both is what distinguishes "the
    /// sweep found nothing" from "the sweep cannot reclaim".
    ///
    /// `BIFROST_R53_STORE_PATH` names a populated `bifrost_cache.v117.db`. The
    /// store is copied into a temporary directory first, so this measurement
    /// can never collect the named store itself.
    ///
    /// `BIFROST_R53_REPO_PATH` names the repository whose reachability drives
    /// the sweep. Without it the sweep runs against an empty repository, which
    /// makes every analyzer blob unreachable.
    #[test]
    #[ignore = "operator measurement: needs a populated store"]
    fn measure_reclaim_on_a_disposable_store_copy() {
        let source = std::path::PathBuf::from(
            std::env::var("BIFROST_R53_STORE_PATH").expect("BIFROST_R53_STORE_PATH"),
        );
        let empty_repo = tempfile::tempdir().unwrap();
        let repo = match std::env::var("BIFROST_R53_REPO_PATH") {
            Ok(path) => Repository::discover(path).expect("open the reachability repository"),
            Err(_) => gitblob::test_repo::init_repo(empty_repo.path()),
        };
        let workspace_root = repo
            .workdir()
            .expect("the repository needs a working tree")
            .to_path_buf();

        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db::cache_db_file_name());
        std::fs::copy(&source, &db_path).expect("copy the store");
        // A copied store may carry an unapplied WAL; checkpoint it into the
        // copy so the before-size is the size of the data being collected.
        for suffix in ["-wal", "-shm"] {
            let sidecar = source.with_file_name(format!(
                "{}{suffix}",
                source.file_name().unwrap().to_string_lossy()
            ));
            if sidecar.exists() {
                std::fs::copy(
                    &sidecar,
                    db_path.with_file_name(format!(
                        "{}{suffix}",
                        db_path.file_name().unwrap().to_string_lossy()
                    )),
                )
                .expect("copy the store sidecar");
            }
        }
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("checkpoint the copy");
        }

        let checkpointed_bytes = |path: &std::path::Path| {
            let conn = cache_db::open_unified_connection(path).unwrap();
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("checkpoint the store");
            drop(conn);
            std::fs::metadata(path).unwrap().len()
        };
        let collect = |label: &str| {
            let bytes_before = checkpointed_bytes(&db_path);
            let blobs_before = total_blob_count(&db_path).unwrap();
            let started = std::time::Instant::now();
            let outcome = force_gc(&db_path, &repo, &workspace_root).unwrap();
            let elapsed = started.elapsed();
            let bytes_after = checkpointed_bytes(&db_path);
            println!(
                "R5.3 reclaim [{label}]: ran={} blobs {} -> {} (dropped {}), \
                 bytes {} -> {} (freed {}), version stores removed {}, {:.3} s",
                outcome.ran,
                blobs_before,
                outcome.total_blobs_after,
                outcome.analyzer_dropped,
                bytes_before,
                bytes_after,
                bytes_before.saturating_sub(bytes_after),
                outcome.version_stores_removed,
                elapsed.as_secs_f64(),
            );
            assert!(outcome.ran, "the {label} collection must run");
            assert!(
                bytes_after <= bytes_before,
                "the {label} collection must not grow the store: \
                 {bytes_before} -> {bytes_after}"
            );
            outcome
        };

        let retained = collect("revisions retained");
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            // `workspace_heads` names its revision through a foreign key with
            // no delete action, so retiring a revision starts by dropping the
            // head that points at it.
            conn.execute("DELETE FROM workspace_heads", [])
                .expect("drop the workspace heads");
            let revisions = conn
                .execute("DELETE FROM workspace_revisions", [])
                .expect("retire the workspace revisions");
            let versions: i64 = conn
                .query_row("SELECT COUNT(*) FROM workspace_file_versions", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                versions, 0,
                "retiring a revision cascades its file versions"
            );
            println!("R5.3 reclaim: retired {revisions} workspace revisions");
        }
        let retired = collect("revisions retired");
        assert!(
            retired.analyzer_dropped >= retained.analyzer_dropped,
            "retiring revisions cannot protect blobs it used to root"
        );
    }

    #[test]
    #[hardwon(
        "e21778d1d951: an old-generation GC candidate could delete a same-OID replacement in a newer generation"
    )]
    fn analyzer_gc_candidate_cannot_delete_newer_generation_replacement() {
        let mut conn = Connection::open_in_memory().unwrap();
        cache_db::configure_connection(&mut conn).unwrap();
        cache_db::migrate(&mut conn).unwrap();
        let oid = "1111111111111111111111111111111111111111";
        conn.execute(
            "INSERT INTO analysis_epochs(lang, epoch, generation)
             VALUES('java', 'a', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 1)",
            [oid],
        )
        .unwrap();
        let candidate = vec![(BlobKey::unvaried(Oid::from_str(oid).unwrap(), "java"), 1)];

        conn.execute(
            "DELETE FROM blobs WHERE blob_oid = ?1 AND lang = 'java' AND parse_variant = x''",
            [oid],
        )
        .unwrap();
        conn.execute(
            "UPDATE analysis_epochs SET epoch = 'b', generation = 2 WHERE lang = 'java'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 2)",
            [oid],
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        assert_eq!(delete_analyzer_candidates(&tx, &candidate).unwrap(), 0);
        tx.commit().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT generation FROM blobs WHERE blob_oid = ?1 AND lang = 'java' AND parse_variant = x''",
                [oid],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2
        );
    }

    #[test]
    fn forced_gc_preserves_using_publication_until_accounting_withdraws_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&root);
        let db = gitblob::cache_db_path(&root);
        {
            let conn = cache_db::open_unified_connection(&db).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('csharp','active',1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,?1,'csharp',1)",
                ["5555555555555555555555555555555555555555"],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO csharp_using_publications VALUES(1,'active')",
                [],
            )
            .unwrap();
            conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(2,'6666666666666666666666666666666666666666','csharp',1);
                INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064d',0),'csharp',1,1);
                INSERT INTO workspace_heads VALUES(printf('%064d',0),'csharp',1,1);
                INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps)
                VALUES(1,printf('%064d',0),'csharp',1,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'));
                INSERT INTO csharp_compilations(compilation_id,set_id,project_path,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to)
                VALUES(1,1,'App.csproj',1,1,1,1,jsonb('[]'),jsonb('[]'));
                INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                VALUES(2,'csharp','csharp','active',zeroblob(32),0,1,0,'building');
                INSERT INTO resolution_root_imports(blob_id,import_site,root_scope,anchor,kind) VALUES(2,1,0,'lexical','glob');
                INSERT INTO csharp_global_using_extent VALUES(printf('%064d',0),'csharp',1,1,'Unrooted.cs',2,1,1,NULL);").unwrap();
        }
        force_gc(&db, &repo, &root).unwrap();
        {
            let conn = cache_db::open_unified_connection(&db).unwrap();
            assert_eq!(
                conn.query_row("SELECT count(*) FROM blobs WHERE id=1", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                1
            );
            assert!(
                conn.execute("DELETE FROM blobs WHERE id=1", []).is_err(),
                "marker FK blocks bypasses"
            );
            assert_eq!(
                conn.query_row("SELECT count(*) FROM blobs WHERE id=2", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                1,
                "extent outlives every file version"
            );
            conn.execute("DELETE FROM csharp_global_using_extent WHERE blob_id=2", [])
                .unwrap();
            // No membership/certificate exists for this orphan: withdrawing its zero delta is exact.
            conn.execute("DELETE FROM csharp_using_publications WHERE blob_id=1", [])
                .unwrap();
        }
        force_gc(&db, &repo, &root).unwrap();
        let conn = cache_db::open_unified_connection(&db).unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM blobs WHERE id=1", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM blobs WHERE id=2", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn retained_revision_root_probe_uses_the_blob_identity_index() {
        let mut conn = Connection::open_in_memory().unwrap();
        cache_db::configure_connection(&mut conn).unwrap();
        cache_db::migrate(&mut conn).unwrap();
        roots::materialize(&conn).unwrap();
        let details = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {DELETE_ANALYZER_CANDIDATE_SQL}"
            ))
            .unwrap()
            .query_map(
                rusqlite::params![
                    "2222222222222222222222222222222222222222",
                    "java",
                    1,
                    ParseVariant::Empty
                ],
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            details.iter().any(|detail| {
                detail.contains("SEARCH versions USING INDEX idx_workspace_file_versions_blob_root")
            }),
            "retained-revision roots must be point-probed by blob identity: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("SCAN versions")),
            "retained-revision root checks must not scan file-version history: {details:?}"
        );
    }

    #[test]
    #[hardwon(
        "#1469: skipped network-backed reachability retained a stale GC claim and risked remote enumeration"
    )]
    fn gc_skips_network_promisor_repositories_and_releases_its_claim() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().canonicalize().unwrap();
        let repo = gitblob::test_repo::init_repo(&repo_root);
        std::fs::write(repo_root.join("tracked.txt"), "tracked\n").unwrap();
        gitblob::test_repo::commit_all(&repo, "initial content");
        repo.remote("origin", "https://example.invalid/repo.git")
            .unwrap();
        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", true)
            .unwrap();

        let db_path = gitblob::cache_db_path(&repo_root);
        let dead_oid = "3333333333333333333333333333333333333333";
        {
            let conn = cache_db::open_unified_connection(&db_path).unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('go', 'a', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'go', 1)",
                [dead_oid],
            )
            .unwrap();
        }

        let outcome = force_gc(&db_path, &repo, &repo_root).unwrap();
        assert!(!outcome.ran, "network-backed GC must be skipped");

        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blobs WHERE blob_oid = ?1",
                [dead_oid],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "a skipped sweep retains every candidate"
        );
        assert_eq!(
            conn.query_row(
                "SELECT gc_claim_until FROM cache_state WHERE id = 1",
                [],
                |row| { row.get::<_, i64>(0) }
            )
            .unwrap(),
            0,
            "the next eligible local sweep must not wait for a stale claim"
        );
    }

    #[test]
    fn analyzer_gc_candidate_cannot_delete_blob_rooted_only_by_retained_revision() {
        let mut conn = Connection::open_in_memory().unwrap();
        cache_db::configure_connection(&mut conn).unwrap();
        cache_db::migrate(&mut conn).unwrap();
        let oid = "2222222222222222222222222222222222222222";
        let workspace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let projection_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        conn.execute(
            "INSERT INTO analysis_epochs(lang, epoch, generation)
             VALUES('java', 'active', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 1)",
            [oid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             VALUES(?1, 'java', 1, 1)",
            [workspace_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_file_versions(
               workspace_id, lang, generation, rel_path, blob_oid,
               projection_digest, valid_from, valid_until
             ) VALUES(?1, 'java', 1, 'src/Retained.java', ?2, ?3, 1, 2)",
            rusqlite::params![workspace_id, oid, projection_digest],
        )
        .unwrap();

        let candidate = vec![(BlobKey::unvaried(Oid::from_str(oid).unwrap(), "java"), 1)];
        let tx = conn.transaction().unwrap();
        assert_eq!(delete_analyzer_candidates(&tx, &candidate).unwrap(), 0);
        tx.commit().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blobs WHERE blob_oid = ?1 AND lang = 'java' AND parse_variant = x''",
                [oid],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "closed file-version intervals still root retained revisions"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: the ignored-file keep pass read outside its scheduling root")]
    fn ignored_workspace_file_oids_observe_containment_and_keep_unmappable() {
        use git2::ObjectType;

        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path().join("repo");
        std::fs::create_dir(&repo_root).unwrap();
        let repo = Repository::init(&repo_root).unwrap();
        std::fs::write(repo_root.join(".gitignore"), "*.gen\n").unwrap();
        let nested = repo_root.join("app");
        std::fs::create_dir(&nested).unwrap();
        // An ignored regular file: hashed beneath the scheduling root and kept.
        std::fs::write(nested.join("kept.gen"), "kept\n").unwrap();
        // An ignored alias that escapes the scheduling root: refused, not kept.
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "secret\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), nested.join("escape.gen"))
            .unwrap();
        // An ignored alias reaching a Git-workdir sibling outside the nested
        // scheduling root: refused too.
        std::fs::write(repo_root.join("sibling.txt"), "sibling\n").unwrap();
        std::os::unix::fs::symlink("../sibling.txt", nested.join("sibling.gen")).unwrap();

        let oid = |bytes: &[u8]| {
            Oid::hash_object(ObjectType::Blob, bytes)
                .unwrap()
                .to_string()
        };
        let oids = ignored_workspace_file_oids(&repo, &nested).unwrap();
        assert!(oids.contains(&oid(b"kept\n")), "{oids:?}");
        assert!(
            !oids.contains(&oid(b"secret\n")),
            "an escaping ignored alias never keeps outside bytes"
        );
        assert!(
            !oids.contains(&oid(b"sibling\n")),
            "an alias reaching a workdir sibling outside the scheduling root is refused"
        );

        // An unmappable ignore key keeps conservatively: a scheduling root
        // outside the repository cannot be stripped, so its files are hashed
        // and kept rather than dropped.
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("loose.gen"), "loose\n").unwrap();
        let oids = ignored_workspace_file_oids(&repo, &external).unwrap();
        assert!(
            oids.contains(&oid(b"loose\n")),
            "an unmappable ignore key keeps conservatively: {oids:?}"
        );
    }
}
