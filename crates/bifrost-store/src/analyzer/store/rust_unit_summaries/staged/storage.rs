//! Pass-owned file staging. These files are disposable, never cache identities.
use super::{Result, SCHEMA, StoreError};
use brokk_bifrost_core::{cache_db, cache_gc::AnalyzerCacheBuildLock};
use rusqlite::Connection;
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex};

thread_local! {
    static CANCELLATIONS: std::cell::RefCell<Vec<crate::CancellationToken>> = const {std::cell::RefCell::new(Vec::new())};
}

/// The owner installs its token on each publication job, including cleanup.
/// A nested pass restores the preceding job's token even during unwinding.
pub(in crate::analyzer::store) struct CancellationScope {
    depth: usize,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl CancellationScope {
    pub(in crate::analyzer::store) fn enter(token: &crate::CancellationToken) -> Self {
        let depth = CANCELLATIONS.with(|stack| {
            let mut stack = stack.borrow_mut();
            stack.push(token.clone());
            stack.len()
        });
        Self {
            depth,
            _thread: std::marker::PhantomData,
        }
    }
}
impl Drop for CancellationScope {
    fn drop(&mut self) {
        CANCELLATIONS.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.depth,
                "staging cancellation scopes must nest"
            );
            stack.pop().expect("staging cancellation token");
        });
    }
}
pub(super) fn cancellation() -> crate::CancellationToken {
    CANCELLATIONS.with(|stack| stack.borrow().last().cloned().unwrap_or_default())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimOutcome {
    Claimed,
    Unowned,
}

fn inspect_ownership_sidecars(
    lock_path: &Path,
    sidecars: &[PathBuf; 3],
    attempt: usize,
) -> Result<Option<bool>> {
    let mut any_sidecar_preexisted = false;
    for sidecar in sidecars {
        match std::fs::symlink_metadata(sidecar) {
            Ok(meta) if !meta.is_file() => return Ok(None),
            Ok(_) => any_sidecar_preexisted = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) if attempt > 0 => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    if cache_db::reject_lock_file_aliases(lock_path, "Rust summary staging ownership lock").is_err()
    {
        return Ok(None);
    }
    Ok(Some(any_sidecar_preexisted))
}

fn try_claim_staging_directory(
    store: &Path,
    candidate: &Path,
    attempt: usize,
) -> Result<ClaimOutcome> {
    let lock_path = cache_db::rust_summary_staging_ownership_lock_path(candidate);
    let sidecars = cache_db::rust_summary_staging_ownership_sidecar_paths(candidate);
    match std::fs::symlink_metadata(candidate) {
        Ok(metadata) if !metadata.is_dir() => {
            // Symlinks, regular files, and other non-directory entries can never
            // be a Bifrost-owned staging directory; skip before opening or
            // creating any sibling ownership lock.
            return Ok(ClaimOutcome::Unowned);
        }
        Ok(_) => {
            let marked = match cache_db::has_rust_summary_staging_marker(candidate) {
                Ok(marked) => marked,
                Err(_) if attempt > 0 => return Ok(ClaimOutcome::Unowned),
                Err(error) => return Err(error.into()),
            };
            if marked {
                if attempt > 0
                    && inspect_ownership_sidecars(&lock_path, &sidecars, attempt)?.is_none()
                {
                    return Ok(ClaimOutcome::Unowned);
                }
                cache_db::register_rust_summary_staging_directory(store, candidate);
                return Ok(ClaimOutcome::Claimed);
            }
            // An existing unmarked directory is unowned unless another Bifrost
            // process already created its ownership lock and is between
            // `create_dir` and `File::create_new(marker)`.
            match std::fs::symlink_metadata(&lock_path) {
                Ok(lock_meta) if lock_meta.is_file() => {
                    if cache_db::reject_lock_file_aliases(
                        &lock_path,
                        "Rust summary staging ownership lock",
                    )
                    .is_err()
                    {
                        return Ok(ClaimOutcome::Unowned);
                    }
                    if attempt == 0 {
                        // Preserve cancellable wait-phase reporting on the
                        // primary path when another Bifrost owner holds its
                        // lock during first-use staging setup.
                        let _ownership = match coordinate(candidate) {
                            Ok(ownership) => ownership,
                            Err(error) if cancellation().is_cancelled() => return Err(error),
                            Err(_) => return Ok(ClaimOutcome::Unowned),
                        };
                        if cache_db::has_rust_summary_staging_marker(candidate)? {
                            cache_db::register_rust_summary_staging_directory(store, candidate);
                            return Ok(ClaimOutcome::Claimed);
                        }
                        return Ok(ClaimOutcome::Unowned);
                    }
                    // On fallback siblings, never block indefinitely on a
                    // foreign lock held beside an unmarked directory: poll
                    // briefly with non-blocking `try_acquire`, then advance.
                    let _ownership = try_coordinate_bounded(candidate)?;
                    let marked = match cache_db::has_rust_summary_staging_marker(candidate) {
                        Ok(marked) => marked,
                        Err(_) => return Ok(ClaimOutcome::Unowned),
                    };
                    if marked {
                        cache_db::register_rust_summary_staging_directory(store, candidate);
                        return Ok(ClaimOutcome::Claimed);
                    }
                    return Ok(ClaimOutcome::Unowned);
                }
                Ok(_) => return Ok(ClaimOutcome::Unowned),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(ClaimOutcome::Unowned);
                }
                Err(_) if attempt > 0 => return Ok(ClaimOutcome::Unowned),
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) if attempt > 0 => return Ok(ClaimOutcome::Unowned),
        Err(error) => return Err(error.into()),
    }
    let Some(any_sidecar_preexisted) = inspect_ownership_sidecars(&lock_path, &sidecars, attempt)?
    else {
        return Ok(ClaimOutcome::Unowned);
    };
    // Register candidate paths under `OPEN_STORES` BEFORE creating the
    // ownership lock files or directory so concurrent workspace walks never
    // observe or index newly created staging artifacts. Dropping the guard
    // without calling `commit()` rolls back only this in-flight claim.
    let registration = cache_db::begin_rust_summary_staging_claim(store, candidate);
    let _ownership = if attempt == 0 {
        match coordinate(candidate) {
            Ok(ownership) => ownership,
            Err(error) if cancellation().is_cancelled() => return Err(error),
            Err(_) if any_sidecar_preexisted => return Ok(ClaimOutcome::Unowned),
            Err(error) => return Err(error),
        }
    } else {
        match try_coordinate_bounded(candidate)? {
            Some(ownership) => ownership,
            None => return Ok(ClaimOutcome::Unowned),
        }
    };
    match std::fs::create_dir(candidate) {
        Ok(()) => {
            if let Err(error) =
                std::fs::File::create_new(candidate.join(cache_db::RUST_SUMMARY_STAGING_MARKER))
            {
                let _ = std::fs::remove_dir(candidate);
                if attempt > 0 {
                    return Ok(ClaimOutcome::Unowned);
                }
                return Err(error.into());
            }
            registration.commit();
            Ok(ClaimOutcome::Claimed)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if cache_db::has_rust_summary_staging_marker(candidate)? {
                registration.commit();
                Ok(ClaimOutcome::Claimed)
            } else {
                Ok(ClaimOutcome::Unowned)
            }
        }
        Err(_) if attempt > 0 => Ok(ClaimOutcome::Unowned),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn directory(conn: &Connection) -> Result<PathBuf> {
    if let Some(path) = conn
        .path()
        .filter(|path| !path.is_empty() && *path != ":memory:")
    {
        let store = Path::new(path);
        let primary = cache_db::rust_summary_staging_directory(store);
        // Resolve the parent for lock identity without following a staging
        // directory symlink, which may point to someone else's files.
        let parent = primary
            .parent()
            .expect("staging directory has a parent")
            .canonicalize()?;
        for attempt in 0..=cache_db::RUST_SUMMARY_STAGING_FALLBACK_LIMIT {
            let candidate_name = cache_db::rust_summary_staging_directory_candidate(store, attempt);
            let candidate = parent.join(
                candidate_name
                    .file_name()
                    .expect("staging directory has a name"),
            );
            if try_claim_staging_directory(store, &candidate, attempt)? == ClaimOutcome::Claimed {
                return Ok(candidate);
            }
        }
        eprintln!(
            "Bifrost found unowned Rust staging paths at {:?} (attempts 0..={}). Using process-private staging that cannot be reclaimed across runs.",
            parent.join(primary.file_name().expect("staging directory has a name")),
            cache_db::RUST_SUMMARY_STAGING_FALLBACK_LIMIT
        );
    }
    // Keep both staging and its sibling ownership files inside the same
    // process-private temporary directory.
    static TEMP_ROOT: Mutex<Option<tempfile::TempDir>> = Mutex::new(None);
    let mut root = TEMP_ROOT.lock().unwrap();
    if let Some(root) = root.as_ref() {
        return Ok(root.path().join("staging"));
    }
    let temp = crate::analyzer::store::private_tempdir(
        &std::env::temp_dir().canonicalize()?,
        "bifrost-rust-summary-",
    )?;
    let directory = temp.path().join("staging");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&directory)?;
    std::fs::File::create_new(directory.join(cache_db::RUST_SUMMARY_STAGING_MARKER))?;
    *root = Some(temp);
    Ok(directory)
}

pub(super) fn owned_path(conn: &Connection) -> Option<PathBuf> {
    super::cleanup_state(conn).file.lock().unwrap().clone()
}
pub(super) fn attached_path(conn: &Connection) -> Option<PathBuf> {
    let state = super::cleanup_state(conn);
    if !state.attached.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let path = state.file.lock().unwrap().clone();
    assert!(path.is_some(), "an attached stage owns its path");
    path
}

/// Staging directories whose ownership lock a thread of this process holds.
/// Threads of one process queue here on a condition variable instead of
/// polling the cross-process file lock, whose failed attempts sleep 25 ms;
/// a parallel wave of spool opens and closes would otherwise advance in
/// 25 ms steps. The file lock still excludes other processes.
static LOCAL_OWNERS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static LOCAL_RELEASED: Condvar = Condvar::new();

/// The staging ownership lock: this process's directory slot plus the
/// cross-process file lock. Fields drop in order, file lock first.
pub(super) struct Ownership {
    _file: AnalyzerCacheBuildLock,
    _local: LocalOwner,
}

struct LocalOwner(PathBuf);
impl Drop for LocalOwner {
    fn drop(&mut self) {
        let mut owners = LOCAL_OWNERS.lock().unwrap();
        let index = owners
            .iter()
            .position(|owner| *owner == self.0)
            .expect("a held staging directory is registered");
        owners.swap_remove(index);
        drop(owners);
        LOCAL_RELEASED.notify_all();
    }
}

pub(super) fn coordinate(directory: &Path) -> Result<Ownership> {
    let cancellation = cancellation();
    let cancelled = || StoreError::cancelled("Rust summary staging ownership wait cancelled");
    let local = {
        let mut owners = LOCAL_OWNERS.lock().unwrap();
        while owners.iter().any(|owner| owner == directory) {
            if cancellation.is_cancelled() {
                return Err(cancelled());
            }
            owners = LOCAL_RELEASED
                .wait_timeout(owners, std::time::Duration::from_millis(10))
                .unwrap()
                .0;
        }
        owners.push(directory.to_path_buf());
        LocalOwner(directory.to_path_buf())
    };
    // This bounded coordination record is a sibling of the data directory,
    // never a leftover pass file. Reuse the cache's cross-process lock owner.
    let file = AnalyzerCacheBuildLock::acquire_cancellable(
        &cache_db::rust_summary_staging_ownership_anchor(directory),
        "Rust summary staging ownership",
        &cancellation,
    )
    .map_err(|error| {
        // Keep a cancelled wait typed, like every other cancellation point
        // of the request, so the outcome does not depend on where it waited.
        if cancellation.is_cancelled() {
            StoreError::cancelled(error)
        } else {
            StoreError::new(error)
        }
    })?;
    Ok(Ownership {
        _file: file,
        _local: local,
    })
}

const FALLBACK_LOCK_POLLS: usize = 10;
const FALLBACK_LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(5);

/// Single non-blocking ownership attempt for sweeping other marked fallback
/// siblings without stalling active staging.
fn try_coordinate_once(directory: &Path) -> Result<Option<Ownership>> {
    let cancellation = cancellation();
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "Rust summary staging ownership wait cancelled",
        ));
    }
    let anchor = cache_db::rust_summary_staging_ownership_anchor(directory);
    let local = {
        let mut owners = LOCAL_OWNERS.lock().unwrap();
        if owners.iter().any(|owner| owner == directory) {
            return Ok(None);
        }
        owners.push(directory.to_path_buf());
        LocalOwner(directory.to_path_buf())
    };
    match AnalyzerCacheBuildLock::try_acquire(&anchor, "Rust summary staging ownership") {
        Ok(Some(file)) => Ok(Some(Ownership {
            _file: file,
            _local: local,
        })),
        Ok(None) | Err(_) => Ok(None),
    }
}

/// Non-blocking bounded variant of [`coordinate`] for numbered fallback
/// siblings (`attempt > 0`). Acquires both the in-process `LOCAL_OWNERS` slot
/// and the cross-process `AnalyzerCacheBuildLock` using bounded `try_acquire`
/// polling so a foreign or stalled lock holder never hangs staging when later
/// siblings are available. Returns `Ok(None)` when the lock remains contended
/// or unusable while still propagating cancellation.
fn try_coordinate_bounded(directory: &Path) -> Result<Option<Ownership>> {
    for poll in 0..FALLBACK_LOCK_POLLS {
        if let Some(ownership) = try_coordinate_once(directory)? {
            return Ok(Some(ownership));
        }
        if poll + 1 < FALLBACK_LOCK_POLLS {
            std::thread::sleep(FALLBACK_LOCK_POLL_INTERVAL);
        }
    }
    Ok(None)
}

/// Best-effort non-blocking reclamation of abandoned pass/unit spools left in
/// other marked fallback staging siblings (e.g. `.2` after contention on `.1`
/// has cleared). Must be called without holding another sibling's ownership lock.
pub(super) fn reclaim_other_marked_siblings(conn: &Connection, selected: &Path) -> Result<()> {
    let Some(path) = conn
        .path()
        .filter(|path| !path.is_empty() && *path != ":memory:")
    else {
        return Ok(());
    };
    let store = Path::new(path);
    let primary = cache_db::rust_summary_staging_directory(store);
    let Ok(parent) = primary
        .parent()
        .expect("staging directory has a parent")
        .canonicalize()
    else {
        return Ok(());
    };
    let selected_canonical = selected
        .canonicalize()
        .unwrap_or_else(|_| selected.to_path_buf());
    for attempt in 0..=cache_db::RUST_SUMMARY_STAGING_FALLBACK_LIMIT {
        if cancellation().is_cancelled() {
            return Err(StoreError::cancelled("Rust staging reclamation cancelled"));
        }
        let candidate_name = cache_db::rust_summary_staging_directory_candidate(store, attempt);
        let sibling = parent.join(
            candidate_name
                .file_name()
                .expect("staging directory has a name"),
        );
        if sibling == selected_canonical {
            continue;
        }
        if !std::fs::symlink_metadata(&sibling).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        if !cache_db::has_rust_summary_staging_marker(&sibling).unwrap_or(false) {
            continue;
        }
        let lock_path = cache_db::rust_summary_staging_ownership_lock_path(&sibling);
        let sidecars = cache_db::rust_summary_staging_ownership_sidecar_paths(&sibling);
        if !matches!(
            inspect_ownership_sidecars(&lock_path, &sidecars, attempt.max(1)),
            Ok(Some(_))
        ) {
            continue;
        }
        if let Some(_ownership) = try_coordinate_once(&sibling)?
            && let Err(error) = reclaim_abandoned(&sibling)
            && cancellation().is_cancelled()
        {
            return Err(error);
        }
    }
    Ok(())
}

pub(super) fn reclaim_abandoned(directory: &Path) -> Result<()> {
    if !cache_db::has_rust_summary_staging_marker(directory)? {
        return Ok(());
    }
    for entry in std::fs::read_dir(directory).map_err(StoreError::from)? {
        if cancellation().is_cancelled() {
            return Err(StoreError::cancelled("Rust staging reclamation cancelled"));
        }
        let entry = entry.map_err(StoreError::from)?;
        let file_type = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(StoreError::from(error)),
        };
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let base = [
            ".initial-build.holder.lock",
            ".initial-build.holder",
            ".initial-build.lock",
            "-journal",
            "-wal",
            "-shm",
        ]
        .into_iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name);
        if base.starts_with("summary-stage-") && base.ends_with(".sqlite") {
            let path = directory.join(base);
            let guard =
                AnalyzerCacheBuildLock::try_acquire(&path, "Rust summary snapshot reclamation")
                    .map_err(StoreError::new)?;
            if let Some(guard) = guard {
                remove_files(&path)?;
                drop(guard);
                remove_snapshot_lock_files(&path)?;
            }
            continue;
        }
        // Both pass files and worker spools retain a SQLite lock for their
        // whole life that excludes the reclamation probe's write transaction.
        if !(base.starts_with("pass-") || base.starts_with("unit-")) || !base.ends_with(".sqlite") {
            continue;
        }
        let path = directory.join(base);
        if !path.try_exists().map_err(StoreError::from)? {
            remove_files(&path)?;
            continue;
        }
        // Creation, probing and deletion hold the same short ownership lock.
        // Live attached owners retain their SQLite file locks between units.
        // A worker spool's owner removes its own files without this lock, so
        // the file can vanish between the existence check and this open (the
        // probe never creates). A vanished file needs no reclamation.
        let probe = match cache_db::open_owned_sqlite(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ) {
            Ok(probe) => probe,
            Err(_) if !path.try_exists().map_err(StoreError::from)? => continue,
            Err(error) => return Err(error.into()),
        };
        let ownership = cache_db::begin_rust_summary_staging_probe(&probe);
        match ownership {
            Ok(()) => {}
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                continue;
            }
            // SQLite takes its file lock before validating page 1, so a live
            // owner answers BUSY above and only an unowned file reaches here.
            // A killed owner (or a truncated or zero-filled file) leaves a
            // header SQLite cannot read; it is disposable like any orphan.
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
                ) =>
            {
                probe
                    .close()
                    .map_err(|(_, error)| StoreError::from(error))?;
                remove_files(&path)?;
                crate::profiling::note_with(|| {
                    format!(
                        "rust_summary.staging_reclaimed_unreadable path={path:?} error={error:?}"
                    )
                });
                continue;
            }
            Err(error) => {
                return Err(StoreError::new(format!(
                    "inspect abandoned Rust staging {}: {error}",
                    path.display()
                )));
            }
        }
        probe.execute_batch("ROLLBACK")?;
        probe
            .close()
            .map_err(|(_, error)| StoreError::from(error))?;
        remove_files(&path)?;
        crate::profiling::note_with(|| format!("rust_summary.staging_reclaimed path={path:?}"));
    }
    Ok(())
}

pub(super) fn attach(conn: &Connection) -> Result<()> {
    if attached_path(conn).is_some() {
        return Ok(());
    }
    // A prior unlink failure may leave an already-detached owned file.
    detach_and_remove(conn)?;
    let selected = directory(conn)?;
    reclaim_other_marked_siblings(conn, &selected)?;
    attach_in_directory(conn, &selected)
}

fn attach_in_directory(conn: &Connection, directory: &Path) -> Result<()> {
    assert!(
        conn.is_autocommit(),
        "attach before unit publication transactions"
    );
    if cancellation().is_cancelled() {
        return Err(StoreError::cancelled("Rust staging setup cancelled"));
    }
    let directory = directory.canonicalize().map_err(StoreError::from)?;
    let _ownership = coordinate(&directory)?;
    reclaim_abandoned(&directory)?;
    let mut pending = tempfile::Builder::new()
        .prefix("pass-")
        .suffix(".sqlite")
        .tempfile_in(&directory)
        .map_err(StoreError::from)?
        .into_temp_path();
    let state = super::cleanup_state(conn);
    state
        .files_created
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = pending
        .to_str()
        .ok_or_else(|| StoreError::new("Rust staging cache path is not UTF-8"))?;
    // Register under OPEN_STORES synchronization BEFORE SQLite opens the
    // attachment. Extant paths stay registered after the pre-opener closes,
    // so hashing/Git cannot open any live database or sidecar (#13703).
    let registration = cache_db::open_owned_sqlite(
        &pending,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    registration
        .close()
        .map_err(|(_, error)| StoreError::from(error))?;
    conn.execute(&format!("ATTACH DATABASE ?1 AS {SCHEMA}"), [path])?;
    *state.file.lock().unwrap() = Some(pending.to_path_buf());
    state
        .attached
        .store(true, std::sync::atomic::Ordering::Relaxed);
    pending.disable_cleanup(true);
    conn.execute_batch(&format!(
        "PRAGMA {SCHEMA}.journal_mode=DELETE; PRAGMA {SCHEMA}.cache_size=-1024;
         PRAGMA {SCHEMA}.synchronous={}; PRAGMA {SCHEMA}.locking_mode=EXCLUSIVE;",
        cache_db::sqlite_synchronous()
    ))?;
    // EXCLUSIVE locking mode retains the first read's SHARED lock until
    // detach. That already blocks the reclamation probe's BEGIN EXCLUSIVE.
    // Read only the attached schema while holding the directory lock.
    conn.query_row(
        &format!("SELECT count(*) FROM {SCHEMA}.sqlite_schema"),
        [],
        |row| row.get::<_, i64>(0),
    )?;
    Ok(())
}

pub(super) fn detach_and_remove(conn: &Connection) -> Result<Option<PathBuf>> {
    let Some(path) = owned_path(conn) else {
        return Ok(None);
    };
    assert!(
        conn.is_autocommit(),
        "unit transaction must finish before detaching staging"
    );
    let _ownership = coordinate(path.parent().expect("staging file has a directory"))?;
    let state = super::cleanup_state(conn);
    if state.attached.load(std::sync::atomic::Ordering::Relaxed) {
        conn.flush_prepared_statement_cache();
        conn.execute_batch(&format!("DETACH DATABASE {SCHEMA}"))?;
        state
            .attached
            .store(false, std::sync::atomic::Ordering::Relaxed);
        state
            .prepared
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
    remove_files(&path)?;
    *state.file.lock().unwrap() = None;
    Ok(Some(path))
}

pub(super) fn remove_snapshot_lock_files(path: &Path) -> Result<()> {
    for suffix in [
        ".initial-build.holder",
        ".initial-build.holder.lock",
        ".initial-build.lock",
    ] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match std::fs::remove_file(PathBuf::from(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(super) fn remove_files(path: &Path) -> Result<()> {
    // After closing SQLite ownership, every sidecar is disposable.
    // Attempt every removal even if one fails, then verify that none survived.
    let mut errors = Vec::new();
    for suffix in ["-journal", "-wal", "-shm", ""] {
        let mut owned = path.as_os_str().to_os_string();
        owned.push(suffix);
        let owned = PathBuf::from(owned);
        match owned.try_exists() {
            Ok(true) => {
                // A concurrent reclaimer may remove the same disposable file.
                match std::fs::remove_file(&owned) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => errors.push(format!("{}: {error}", owned.display())),
                }
            }
            Ok(false) => {}
            Err(error) => errors.push(format!("{}: {error}", owned.display())),
        }
        match owned.try_exists() {
            Ok(false) => {}
            Ok(true) => errors.push(format!("file survived cleanup: {}", owned.display())),
            Err(error) => errors.push(format!("{}: {error}", owned.display())),
        }
    }
    if !errors.is_empty() {
        return Err(StoreError::new(format!(
            "Rust staging file cleanup: {errors:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use brokk_bifrost_core::gitblob::{CACHE_DIR_ENV, CACHE_DIR_STORE_SUBDIR, CACHE_ROOT_ENV};
    use brokk_bifrost_core::process::OwnedProcess;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_test_macros::hardwon;
    use std::process::{Command, ExitStatus};
    use std::time::{Duration, Instant};

    const DIRECTORY: &str = "BIFROST_M6_STAGE_TEST_DIRECTORY";
    const MODE: &str = "BIFROST_M6_STAGE_TEST_MODE";
    const CHILD_TEST: &str =
        "analyzer::store::rust_unit_summaries::staged::storage::tests::stage_owner_child";

    struct Child(OwnedProcess);
    impl Drop for Child {
        fn drop(&mut self) {
            match self.0.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {}
                Err(error) => eprintln!("inspect staging test child during cleanup: {error}"),
            }
            if let Err(error) = self.0.terminate_tree_and_wait() {
                eprintln!("terminate staging test child during cleanup: {error}");
            }
        }
    }

    fn start_owner(directory: &Path, mode: &str) -> Child {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
            .env(DIRECTORY, directory)
            .env(MODE, mode);
        let mut child = Child(OwnedProcess::spawn(&mut command).unwrap());
        let started = Instant::now();
        let ready = directory.parent().unwrap().join("ready");
        while !ready.try_exists().unwrap() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "staging child exited before readiness"
            );
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "staging child did not become ready"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    }

    fn wait_for_exit(child: &mut Child) -> ExitStatus {
        let started = Instant::now();
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                return status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "staging child did not finish"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn create_marked_directory(directory: &Path) {
        std::fs::create_dir(directory).unwrap();
        std::fs::File::create_new(directory.join(cache_db::RUST_SUMMARY_STAGING_MARKER)).unwrap();
    }

    fn files(directory: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.file_name().unwrap() != cache_db::RUST_SUMMARY_STAGING_MARKER)
            .collect()
    }

    // Like the ephemeral temp-root tests, change cache variables in an exact
    // subprocess so concurrent tests never observe the overrides.
    fn run_with_staging_env(test_name: &str, configure: impl FnOnce(&mut Command, &Path)) -> bool {
        const CHILD: &str = "BIFROST_TEST_STAGING_ENV_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return false;
        }
        let root = tempfile::tempdir().unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        let test_module = module_path!().split_once("::").unwrap().1;
        command
            .args([
                "--exact",
                &format!("{test_module}::{test_name}"),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("TMPDIR", root.path())
            .env("TMP", root.path())
            .env("TEMP", root.path())
            .env("XDG_CACHE_HOME", root.path().join("xdg"))
            .env_remove(CACHE_DIR_ENV)
            .env_remove(CACHE_ROOT_ENV);
        configure(&mut command, root.path());
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    #[test]
    #[hardwon(
        "8196f8d1139c: staging ignored the store's cache directory and shared one temp-root directory across users"
    )]
    fn ephemeral_staging_is_private_and_removed_with_its_store() {
        if run_with_staging_env(
            "ephemeral_staging_is_private_and_removed_with_its_store",
            |_, _| {},
        ) {
            return;
        }
        let temp_root = std::env::temp_dir().canonicalize().unwrap();
        let stores = [
            AnalyzerStore::open_ephemeral().unwrap(),
            AnalyzerStore::open_ephemeral().unwrap(),
        ];
        let paths = stores.each_ref().map(|store| {
            let conn = store.conn.lock().unwrap();
            let database = PathBuf::from(conn.path().unwrap());
            attach(&conn).unwrap();
            let staging = directory(&conn).unwrap();
            assert_eq!(
                attached_path(&conn).unwrap().parent(),
                Some(staging.as_path())
            );
            assert_eq!(staging.parent(), database.parent());
            assert_ne!(staging, temp_root.join("rust-summary-staging"));
            (database, staging)
        });
        assert_ne!(paths[0].1, paths[1].1);
        let memory = Connection::open_in_memory().unwrap();
        let fallback = directory(&memory).unwrap();
        assert_ne!(fallback, temp_root.join("rust-summary-staging"));
        assert_eq!(
            fallback,
            directory(&Connection::open_in_memory().unwrap()).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [
                &fallback,
                fallback.parent().unwrap(),
                paths[0].0.parent().unwrap(),
            ] {
                assert_eq!(
                    path.metadata().unwrap().permissions().mode() & 0o777,
                    0o700,
                    "{path:?}"
                );
            }
        }
        drop(stores);
        for (database, staging) in paths {
            assert!(!database.try_exists().unwrap(), "{database:?}");
            assert!(!staging.try_exists().unwrap(), "{staging:?}");
        }
    }

    #[test]
    #[hardwon(
        "8196f8d1139c: staging ignored the store's cache directory and shared one temp-root directory across users"
    )]
    fn staging_and_spool_follow_cache_dir_override() {
        if run_with_staging_env(
            "staging_and_spool_follow_cache_dir_override",
            |command, root| {
                let selected = root.join("selected");
                std::fs::create_dir(&selected).unwrap();
                let machine = root.join("machine");
                std::fs::create_dir(&machine).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&machine, std::fs::Permissions::from_mode(0o555))
                        .unwrap();
                }
                command
                    .env(CACHE_DIR_ENV, selected)
                    .env(CACHE_ROOT_ENV, machine.join("missing"));
            },
        ) {
            return;
        }
        let workspace = tempfile::tempdir().unwrap();
        git2::Repository::init(workspace.path()).unwrap();
        let budget = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let store = AnalyzerStore::open_for_workspace(workspace.path(), &budget).unwrap();
        let selected = PathBuf::from(std::env::var_os(CACHE_DIR_ENV).unwrap())
            .join(CACHE_DIR_STORE_SUBDIR)
            .canonicalize()
            .unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: staging storage unit test inspects connection path"
        )]
        let conn = store.read_conn().unwrap();
        let staging = directory(&conn).unwrap();
        assert_eq!(staging.parent(), Some(selected.as_path()));
        let spool =
            super::super::owned::OwnedRows::create(&conn, &store.cache_budget, &Default::default())
                .unwrap();
        spool.seal().unwrap();
        assert_eq!(spool.path().parent(), Some(staging.as_path()));
        assert!(spool.path().try_exists().unwrap());
    }

    #[test]
    #[hardwon(
        "9dde204c508d: staging retirement trusted a directory name and let an unrelated entry pin an expired store"
    )]
    fn first_attach_preserves_unmarked_staging_sibling() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("store.sqlite");
        let conn = Connection::open(&path).unwrap();
        let sibling = cache_db::rust_summary_staging_directory(&path);
        std::fs::create_dir(&sibling).unwrap();
        let caller_file = sibling.join("pass-caller.sqlite");
        Connection::open(&caller_file)
            .unwrap()
            .execute_batch("CREATE TABLE caller(value);")
            .unwrap();

        attach(&conn).unwrap();
        let attached = attached_path(&conn).unwrap();
        let canonical_parent = root.path().canonicalize().unwrap();
        let expected_fallback = cache_db::rust_summary_staging_directory_candidate(
            &canonical_parent.join("store.sqlite"),
            1,
        );
        assert_eq!(attached.parent(), Some(expected_fallback.as_path()));
        assert_eq!(expected_fallback.parent(), Some(canonical_parent.as_path()));
        assert!(cache_db::has_rust_summary_staging_marker(&expected_fallback).unwrap());
        {
            let _ownership = coordinate(&sibling).unwrap();
            reclaim_abandoned(&sibling).unwrap();
        }
        assert!(!cache_db::has_rust_summary_staging_marker(&sibling).unwrap());
        assert_eq!(files(&sibling), [caller_file]);
        super::super::clear(&conn).unwrap();
    }

    #[test]
    #[ignore = "subprocess helper for staging ownership tests"]
    fn stage_owner_child() {
        let directory =
            PathBuf::from(std::env::var_os(DIRECTORY).expect("child staging directory"));
        let conn = Connection::open_in_memory().unwrap();
        attach_in_directory(&conn, &directory).unwrap();
        let mode = std::env::var(MODE).unwrap();
        let prepare = || {
            super::super::prepare(&conn).unwrap();
            conn.execute_batch(&format!("CREATE TABLE {SCHEMA}.lease_probe(value INTEGER); INSERT INTO {SCHEMA}.lease_probe VALUES(7);")).unwrap();
        };
        if mode != "shared" {
            prepare();
        }
        if mode == "killed" {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE; INSERT INTO {SCHEMA}.lease_probe VALUES(8);"
            ))
            .unwrap();
        }
        let ownership = (mode == "ownership").then(|| coordinate(&directory).unwrap());
        let root = directory.parent().unwrap();
        std::fs::write(root.join("ready"), b"ready").unwrap();
        let started = Instant::now();
        while !root.join("finish").try_exists().unwrap() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "parent did not release staging child"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(ownership);
        if mode == "shared" {
            prepare();
        }
        let value: i64 = conn
            .query_row(
                &format!("SELECT value FROM {SCHEMA}.lease_probe"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(value, 7, "another pass changed live staging");
        conn.execute_batch(&format!("INSERT INTO {SCHEMA}.lease_probe VALUES(9);"))
            .unwrap();
        super::super::clear(&conn).unwrap();
    }

    #[test]
    #[hardwon("#11173: killed summary owners left unreachable staging databases and journals")]
    fn next_pass_reclaims_killed_process_staging() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("staging");
        create_marked_directory(&directory);
        let mut child = start_owner(&directory, "killed");
        let orphan_journal = directory.join("pass-partial-cleanup.sqlite-journal");
        std::fs::write(&orphan_journal, b"orphaned journal").unwrap();
        let abandoned = files(&directory);
        assert!(
            abandoned
                .iter()
                .any(|p| p.extension().is_some_and(|e| e == "sqlite")),
            "child produced no database: {abandoned:?}"
        );
        assert!(
            abandoned.iter().any(|p| p
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-journal")),
            "child produced no journal: {abandoned:?}"
        );
        child.0.terminate_tree_and_wait().unwrap();
        let next = Connection::open_in_memory().unwrap();
        attach_in_directory(&next, &directory).unwrap();
        for path in abandoned {
            assert!(
                !path.try_exists().unwrap(),
                "abandoned staging survived: {path:?}"
            );
        }
        super::super::prepare(&next).unwrap();
        super::super::clear(&next).unwrap();
        assert!(
            files(&directory).is_empty(),
            "pass files survived cleanup: {:?}",
            files(&directory)
        );
    }

    #[test]
    #[hardwon("#11173: one unreadable abandoned staging file blocked every later staging setup")]
    fn next_pass_reclaims_unreadable_abandoned_staging() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("staging");
        create_marked_directory(&directory);
        let garbage = directory.join("pass-garbage.sqlite");
        std::fs::write(&garbage, vec![0xAB_u8; 8192]).unwrap();
        let zeroed = directory.join("pass-zeroed.sqlite");
        std::fs::write(&zeroed, vec![0_u8; 8192]).unwrap();
        let next = Connection::open_in_memory().unwrap();
        attach_in_directory(&next, &directory).unwrap();
        for path in [&garbage, &zeroed] {
            assert!(
                !path.try_exists().unwrap(),
                "unreadable staging survived: {path:?}"
            );
        }
        super::super::prepare(&next).unwrap();
        super::super::clear(&next).unwrap();
        assert!(
            files(&directory).is_empty(),
            "pass files survived cleanup: {:?}",
            files(&directory)
        );
    }

    #[test]
    fn reclamation_preserves_live_process_staging() {
        for mode in ["shared", "live"] {
            assert_live_process_staging_preserved(mode);
        }
    }

    fn assert_live_process_staging_preserved(mode: &str) {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("staging");
        create_marked_directory(&directory);
        let mut child = start_owner(&directory, mode);
        let live = files(&directory);
        assert!(!live.is_empty());
        let next = Connection::open_in_memory().unwrap();
        attach_in_directory(&next, &directory).unwrap();
        super::super::prepare(&next).unwrap();
        for path in &live {
            assert!(
                path.try_exists().unwrap(),
                "reclaimed live staging: {path:?}"
            );
        }
        super::super::clear(&next).unwrap();
        std::fs::write(root.path().join("finish"), b"finish").unwrap();
        assert!(
            wait_for_exit(&mut child).success(),
            "live process failed after reclamation"
        );
        assert!(
            files(&directory).is_empty(),
            "pass files survived cleanup: {:?}",
            files(&directory)
        );
    }

    #[test]
    #[hardwon("#11173: staging setup took the main database write lock under directory ownership")]
    fn attach_staging_while_main_has_a_writer() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("staging");
        create_marked_directory(&directory);
        let main = root.path().join("main.sqlite");
        let writer = Connection::open(&main).unwrap();
        writer
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE data(value); BEGIN IMMEDIATE;")
            .unwrap();
        let conn = Connection::open(&main).unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        attach_in_directory(&conn, &directory).unwrap();
        super::super::clear(&conn).unwrap();
        writer.execute_batch("ROLLBACK").unwrap();
    }
    #[test]
    #[hardwon(
        "#11173: staging ownership waits ignored request cancellation and blocked publication"
    )]
    fn cancelled_cleanup_releases_waiter_and_next_pass_disposes_attachment() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("staging");
        create_marked_directory(&directory);
        let conn = Connection::open_in_memory().unwrap();
        attach_in_directory(&conn, &directory).unwrap();
        super::super::prepare(&conn).unwrap();
        let retained = attached_path(&conn).unwrap();
        let mut child = start_owner(&directory, "ownership");
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let token = crate::CancellationToken::default().with_phase_sink(move |phase| {
            if !phase.is_empty() {
                waiting_tx.send(()).expect("ownership wait observer");
            }
        });
        let worker_token = token.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _scope = CancellationScope::enter(&worker_token);
            let result = super::super::clear(&conn);
            done_tx
                .send((conn, result))
                .expect("cleanup result observer");
        });
        waiting_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("cleanup reached contended ownership wait");
        token.cancel();
        let (conn, result) = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("cancelled cleanup must not wait for lock owner");
        worker.join().expect("cleanup worker panic");
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        assert!(token.is_cancelled());
        assert_eq!(attached_path(&conn).as_ref(), Some(&retained));
        std::fs::write(root.path().join("finish"), b"finish").unwrap();
        assert!(wait_for_exit(&mut child).success());
        // This is the real new-pass boundary, using a fresh request token.
        let _fresh = CancellationScope::enter(&crate::CancellationToken::default());
        super::super::super::prepare_feature_stage(&conn, None).unwrap();
        assert!(
            !retained.try_exists().unwrap(),
            "next pass retained cancelled attachment"
        );
        assert!(
            attached_path(&conn).is_none(),
            "empty new pass must not open staging"
        );
        super::super::prepare(&conn).unwrap();
        assert_ne!(attached_path(&conn).unwrap(), retained);
        super::super::clear(&conn).unwrap();
        assert!(
            files(&directory).is_empty(),
            "residual pass files: {:?}",
            files(&directory)
        );
    }

    #[test]
    #[hardwon("4a366b5bc47e: a worker's first staging ownership wait ignored request cancellation")]
    fn cancelled_first_staging_ownership_wait_returns_promptly() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("store.sqlite");
        let directory = cache_db::rust_summary_staging_directory(&database);
        std::fs::create_dir(&directory).unwrap();
        let mut child = start_owner(&directory, "ownership");
        let conn = Connection::open(&database).unwrap();
        let retention = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let budget = crate::analyzer::store::cache_budget::StoreCacheBudget::new(&retention);
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let token = crate::CancellationToken::default().with_phase_sink(move |phase| {
            if !phase.is_empty() {
                let _ = waiting_tx.send(());
            }
        });
        let worker_token = token.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = super::super::owned::OwnedRows::create(&conn, &budget, &worker_token);
            done_tx
                .send(result.map(|rows| rows.path().to_path_buf()))
                .unwrap();
        });
        waiting_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("worker reached initial staging ownership wait");
        token.cancel();
        let result = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("cancelled first-use staging wait must return promptly");
        worker.join().unwrap();
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        std::fs::write(root.path().join("finish"), b"finish").unwrap();
        assert!(wait_for_exit(&mut child).success());
    }

    #[test]
    #[hardwon("#11173: unit snapshot ownership waits ignored request cancellation")]
    fn cancelled_unit_snapshot_create_and_drop_ownership_waits() {
        use super::super::{RustSummaryStagedProducts, UnitStageSnapshot, owned};
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        for dropping in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let database = root.path().join("store.sqlite");
            let conn = Connection::open(&database).unwrap();
            let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
            let budget = crate::analyzer::store::cache_budget::StoreCacheBudget::new(&owner);
            let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
            let token = crate::CancellationToken::default().with_phase_sink(move |phase| {
                if !phase.is_empty() {
                    let _ = waiting_tx.send(());
                }
            });
            let spool = owned::OwnedRows::create(&conn, &budget, &token).unwrap();
            spool.seal().unwrap();
            let mut products = RustSummaryStagedProducts::with_spool(spool);
            let selected = WorkspaceSnapshotId {
                workspace_id: WorkspaceId("w".into()),
                lang: "rust".into(),
                generation: GenerationId::from_persisted(0),
                revision: 1,
            };
            products.charge(&budget, &selected, [1; 32], [2; 32], [3; 32]);
            let snapshot = if dropping {
                Some(UnitStageSnapshot::from_owned_rows(&conn, &products, &budget, &token).unwrap())
            } else {
                None
            };
            let directory = directory(&conn).unwrap();
            while waiting_rx.try_recv().is_ok() {}
            let mut child = start_owner(&directory, "ownership");
            let worker_token = token.clone();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                if let Some(snapshot) = snapshot {
                    drop(snapshot);
                    done_tx.send(true).unwrap();
                } else {
                    let result = UnitStageSnapshot::from_owned_rows(
                        &conn,
                        &products,
                        &budget,
                        &worker_token,
                    );
                    done_tx
                        .send(result.err().is_some_and(|error| error.is_cancelled()))
                        .unwrap();
                }
            });
            waiting_rx
                .recv_timeout(Duration::from_secs(30))
                .expect("snapshot reached ownership wait");
            token.cancel();
            assert!(
                done_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("cancelled snapshot must return promptly")
            );
            worker.join().unwrap();
            std::fs::write(root.path().join("finish"), b"finish").unwrap();
            assert!(wait_for_exit(&mut child).success());
        }
    }

    #[test]
    #[hardwon(
        "#13703: unregistered summary staging files could be hashed and lose SQLite ownership locks"
    )]
    fn attached_files_are_registered_before_hashing() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("staging");
        create_marked_directory(&directory);
        let conn = Connection::open_in_memory().unwrap();
        attach_in_directory(&conn, &directory).unwrap();
        super::super::prepare(&conn).unwrap();
        let path = attached_path(&conn).unwrap();
        conn.execute_batch(&format!("CREATE TABLE {SCHEMA}.hash_probe(value INTEGER); INSERT INTO {SCHEMA}.hash_probe VALUES(1);
            BEGIN IMMEDIATE; INSERT INTO {SCHEMA}.hash_probe VALUES(2);")).unwrap();
        for suffix in cache_db::STORE_FILE_SUFFIXES {
            let mut owned = path.as_os_str().to_os_string();
            owned.push(suffix);
            let owned = PathBuf::from(owned);
            if owned.try_exists().unwrap() {
                assert!(
                    cache_db::is_open_store_file(&owned),
                    "unregistered attached file: {owned:?}"
                );
                assert_eq!(
                    brokk_bifrost_core::gitblob::working_tree_file_oid(&owned).unwrap(),
                    None,
                    "hash opened attached file: {owned:?}"
                );
            }
        }
        conn.execute_batch("ROLLBACK").unwrap();
        let other = Connection::open_in_memory().unwrap();
        attach_in_directory(&other, &directory).unwrap();
        super::super::prepare(&other).unwrap();
        assert_eq!(
            conn.query_row(
                &format!("SELECT value FROM {SCHEMA}.hash_probe"),
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        super::super::clear(&other).unwrap();
        super::super::clear(&conn).unwrap();
        assert!(!cache_db::is_open_store_file(&path));
    }

    #[test]
    #[cfg(unix)]
    #[hardwon(
        "#11173: NOFOLLOW reclamation probes rejected symlinked cache-root directory spellings"
    )]
    fn probes_resolve_symlinked_staging_directories() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        create_marked_directory(&real);
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let first = Connection::open_in_memory().unwrap();
        attach_in_directory(&first, &alias).unwrap();
        super::super::prepare(&first).unwrap();
        let second = Connection::open_in_memory().unwrap();
        attach_in_directory(&second, &alias).unwrap();
        super::super::prepare(&second).unwrap();
        super::super::clear(&second).unwrap();
        super::super::clear(&first).unwrap();
        assert!(
            files(&real).is_empty(),
            "residual pass files: {:?}",
            files(&real)
        );
    }

    #[test]
    #[hardwon(
        "#15089: unowned regular file or symlink at staging path took sibling ownership lock before falling back"
    )]
    fn unowned_file_and_symlink_skip_sibling_lock_and_claim_cache_sibling() {
        let cases: &[&str] = if cfg!(unix) {
            &["file", "symlink"]
        } else {
            &["file"]
        };
        for &kind in cases {
            for &block_lock in &[false, true] {
                let root = tempfile::tempdir().unwrap();
                let parent = root.path().canonicalize().unwrap();
                let store = parent.join("store.sqlite");
                let conn = Connection::open(&store).unwrap();
                let primary = cache_db::rust_summary_staging_directory(&store);
                let target_dir = parent.join("external-target");
                match kind {
                    "file" => std::fs::write(&primary, b"not a directory").unwrap(),
                    "symlink" => {
                        #[cfg(unix)]
                        {
                            std::fs::create_dir(&target_dir).unwrap();
                            std::os::unix::fs::symlink(&target_dir, &primary).unwrap();
                        }
                    }
                    _ => unreachable!(),
                }
                let anchor = cache_db::rust_summary_staging_ownership_anchor(&primary);
                let lock_paths = [
                    PathBuf::from(format!("{}.initial-build.lock", anchor.display())),
                    PathBuf::from(format!("{}.initial-build.holder", anchor.display())),
                    PathBuf::from(format!("{}.initial-build.holder.lock", anchor.display())),
                ];
                if block_lock {
                    // A directory at the lock path prevents opening it as a lock file.
                    std::fs::create_dir(&lock_paths[0]).unwrap();
                }

                let claimed = directory(&conn).unwrap();
                let expected = PathBuf::from(format!("{}.1", primary.display()));
                assert_eq!(claimed, expected, "kind={kind} block_lock={block_lock}");
                assert!(cache_db::has_rust_summary_staging_marker(&claimed).unwrap());
                assert_eq!(
                    directory(&conn).unwrap(),
                    expected,
                    "subsequent calls must reuse the claimed cache-filesystem sibling"
                );
                if !block_lock {
                    for lock_path in &lock_paths {
                        assert!(
                            !lock_path.try_exists().unwrap(),
                            "unowned {kind} must not create sibling lock sidecar {lock_path:?}"
                        );
                    }
                } else {
                    assert!(lock_paths[0].is_dir());
                }
                match kind {
                    "file" => assert_eq!(std::fs::read(&primary).unwrap(), b"not a directory"),
                    "symlink" => {
                        assert!(std::fs::symlink_metadata(&primary).unwrap().is_symlink());
                        assert!(
                            !target_dir
                                .join(cache_db::RUST_SUMMARY_STAGING_MARKER)
                                .exists()
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#15089: unmarked staging sibling pushed every later request onto the system temp root"
    )]
    fn unmarked_sibling_directory_stays_on_cache_filesystem_even_with_unwritable_tmpdir() {
        if run_with_staging_env(
            "unmarked_sibling_directory_stays_on_cache_filesystem_even_with_unwritable_tmpdir",
            |command, root| {
                // Point TMPDIR at a regular file so any process-private TEMP_ROOT
                // fallback fails even when tests run as root.
                let blocked_tmp = root.join("blocked-tmp-file");
                std::fs::write(&blocked_tmp, b"not a directory").unwrap();
                command
                    .env("TMPDIR", &blocked_tmp)
                    .env("TMP", &blocked_tmp)
                    .env("TEMP", &blocked_tmp);
            },
        ) {
            return;
        }
        let cache_dir = tempfile::tempdir_in(
            std::env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .unwrap()
                .parent()
                .unwrap(),
        )
        .unwrap();
        let parent = cache_dir.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::create_dir(&primary).unwrap();
        let caller_file = primary.join("pass-caller.sqlite");
        std::fs::write(&caller_file, b"caller").unwrap();

        attach(&conn).unwrap();
        let attached = attached_path(&conn).unwrap();
        let expected = PathBuf::from(format!("{}.1", primary.display()));
        assert_eq!(attached.parent(), Some(expected.as_path()));
        assert_eq!(expected.parent(), Some(parent.as_path()));
        assert!(cache_db::has_rust_summary_staging_marker(&expected).unwrap());
        assert!(!cache_db::has_rust_summary_staging_marker(&primary).unwrap());
        assert_eq!(files(&primary), [caller_file]);
        let anchor = cache_db::rust_summary_staging_ownership_anchor(&primary);
        assert!(
            !PathBuf::from(format!("{}.initial-build.lock", anchor.display()))
                .try_exists()
                .unwrap(),
            "unmarked directory with no prior lock must not create sibling lock"
        );
        super::super::clear(&conn).unwrap();
    }

    #[test]
    #[hardwon(
        "#15089: unmarked directory left behind by a killed creator must advance to a numbered sibling"
    )]
    fn killed_creator_unmarked_directory_with_lock_advances_to_numbered_sibling() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::create_dir(&primary).unwrap();
        let anchor = cache_db::rust_summary_staging_ownership_anchor(&primary);
        drop(AnalyzerCacheBuildLock::acquire(&anchor, "killed creator").unwrap());

        let claimed = directory(&conn).unwrap();
        let expected = PathBuf::from(format!("{}.1", primary.display()));
        assert_eq!(claimed, expected);
        assert!(!cache_db::has_rust_summary_staging_marker(&primary).unwrap());
        assert!(cache_db::has_rust_summary_staging_marker(&claimed).unwrap());
    }

    #[test]
    fn exhausted_cache_siblings_fall_back_to_private_tempdir() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::write(&primary, b"blocked").unwrap();
        for n in 1..=16 {
            std::fs::write(format!("{}.{n}", primary.display()), b"blocked").unwrap();
        }
        let fallback = directory(&conn).unwrap();
        let mem_fallback = directory(&Connection::open_in_memory().unwrap()).unwrap();
        assert_eq!(fallback, mem_fallback);
        assert!(cache_db::has_rust_summary_staging_marker(&fallback).unwrap());
    }

    #[test]
    #[hardwon(
        "#15089: unusable regular lock file (hard-link alias) on a fallback sibling must advance to the next sibling instead of failing"
    )]
    fn unusable_regular_lock_file_on_fallback_advances_to_next_sibling() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::write(&primary, b"unowned").unwrap();

        // `.1` does not exist yet, but its lock file is an existing regular file
        // with a hard-link alias, which `reject_lock_file_aliases` rejects.
        let sibling_1 = cache_db::rust_summary_staging_directory_candidate(&store, 1);
        let lock_1 = cache_db::rust_summary_staging_ownership_lock_path(&sibling_1);
        std::fs::write(&lock_1, b"aliased").unwrap();
        let alias = parent.join("lock-alias");
        std::fs::hard_link(&lock_1, &alias).unwrap();

        let claimed = directory(&conn).unwrap();
        let sibling_2 = cache_db::rust_summary_staging_directory_candidate(&store, 2);
        assert_eq!(claimed, sibling_2);
        assert!(cache_db::has_rust_summary_staging_marker(&sibling_2).unwrap());
        assert!(!sibling_1.try_exists().unwrap());
    }

    #[test]
    #[hardwon(
        "#15089: a held lock beside an unmarked fallback directory must not hang staging indefinitely"
    )]
    fn held_lock_on_unmarked_fallback_directory_advances_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::write(&primary, b"unowned").unwrap();

        let sibling_1 = cache_db::rust_summary_staging_directory_candidate(&store, 1);
        std::fs::create_dir(&sibling_1).unwrap();
        let anchor_1 = cache_db::rust_summary_staging_ownership_anchor(&sibling_1);
        let _held = AnalyzerCacheBuildLock::acquire(&anchor_1, "foreign holder").unwrap();

        let started = Instant::now();
        let claimed = directory(&conn).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "staging blocked on held lock beside unmarked fallback directory"
        );
        let sibling_2 = cache_db::rust_summary_staging_directory_candidate(&store, 2);
        assert_eq!(claimed, sibling_2);
        assert!(cache_db::has_rust_summary_staging_marker(&sibling_2).unwrap());
        assert!(!cache_db::has_rust_summary_staging_marker(&sibling_1).unwrap());
    }

    #[test]
    #[hardwon(
        "#15089: a held lock beside an absent fallback directory must not hang staging indefinitely"
    )]
    fn held_lock_beside_absent_fallback_directory_advances_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::write(&primary, b"unowned").unwrap();

        let sibling_1 = cache_db::rust_summary_staging_directory_candidate(&store, 1);
        let anchor_1 = cache_db::rust_summary_staging_ownership_anchor(&sibling_1);
        let _held = AnalyzerCacheBuildLock::acquire(&anchor_1, "stalled holder").unwrap();

        let started = Instant::now();
        let claimed = directory(&conn).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "staging blocked on held lock beside absent fallback directory"
        );
        let sibling_2 = cache_db::rust_summary_staging_directory_candidate(&store, 2);
        assert_eq!(claimed, sibling_2);
        assert!(cache_db::has_rust_summary_staging_marker(&sibling_2).unwrap());
        assert!(!sibling_1.try_exists().unwrap());
    }

    #[test]
    #[hardwon(
        "#15089: a marked fallback sibling whose ownership lock was replaced by a directory must advance to the next sibling"
    )]
    fn marked_fallback_with_replaced_lock_advances_to_next_sibling() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::write(&primary, b"unowned").unwrap();

        let sibling_1 = cache_db::rust_summary_staging_directory_candidate(&store, 1);
        create_marked_directory(&sibling_1);
        let lock_1 = cache_db::rust_summary_staging_ownership_lock_path(&sibling_1);
        std::fs::create_dir(&lock_1).unwrap();

        let claimed = directory(&conn).unwrap();
        let sibling_2 = cache_db::rust_summary_staging_directory_candidate(&store, 2);
        assert_eq!(claimed, sibling_2);
        assert!(cache_db::has_rust_summary_staging_marker(&sibling_2).unwrap());
    }

    #[test]
    #[hardwon(
        "#15089: abandoned spools left in a previously used fallback sibling must be reclaimed once an earlier sibling is selected"
    )]
    fn reclaim_sweeps_abandoned_spools_in_other_marked_fallback_siblings() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().canonicalize().unwrap();
        let store = parent.join("store.sqlite");
        let conn = Connection::open(&store).unwrap();
        let primary = cache_db::rust_summary_staging_directory(&store);
        std::fs::write(&primary, b"unowned").unwrap();

        let sibling_1 = cache_db::rust_summary_staging_directory_candidate(&store, 1);
        create_marked_directory(&sibling_1);
        let sibling_2 = cache_db::rust_summary_staging_directory_candidate(&store, 2);
        create_marked_directory(&sibling_2);
        let abandoned = sibling_2.join("pass-stranded.sqlite");
        Connection::open(&abandoned)
            .unwrap()
            .execute_batch("CREATE TABLE stranded(value INTEGER);")
            .unwrap();
        assert!(abandoned.try_exists().unwrap());

        attach(&conn).unwrap();
        assert_eq!(
            attached_path(&conn).unwrap().parent().unwrap(),
            sibling_1.as_path()
        );
        assert!(
            !abandoned.try_exists().unwrap(),
            "abandoned spool in sibling .2 should have been reclaimed"
        );
        detach_and_remove(&conn).unwrap();
    }
}
