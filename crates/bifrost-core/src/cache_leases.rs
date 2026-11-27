//! Revision leases: which workspace revisions a live process is still reading.
//!
//! Cache collection reclaims closed versions and retired revisions (issue
//! #13570). A reader that holds a revision across several read transactions,
//! and the `update_paths` fence that keeps its pre-fence revision readable,
//! must therefore be visible to the collector without writing to the cache
//! database from the read path. Each process that holds a lease owns two files
//! in `<db>.leases/`, the same pair the build lock holder record uses (see
//! `BuildLockHolder` in `cache_gc.rs`):
//!
//! - `<owner>.lock` is held under an exclusive OS file lock for as long as the
//!   process lives. The OS drops the lock when the process exits or crashes, so
//!   a lock the collector can take belongs to a dead owner.
//! - `<owner>.json` lists the revisions the owner holds. It is never locked,
//!   because on Windows a lock covers the whole file and the collector could
//!   not read it. It is replaced by writing `<owner>.tmp` and renaming, so a
//!   reader of the file never sees half a record.
//!
//! The ordering that makes the protocol safe (issue #13570):
//!
//! 1. A reader acquires its lease, which returns only after the `.json` rename
//!    completed, and only then reads `workspace_revisions.retiring` in its first
//!    checkout read.
//! 2. The collector marks candidates `retiring = 1`, commits, and only after
//!    that commit calls [`live_leases`].
//!
//! So a reader whose read saw `retiring = 0` read before the mark committed,
//! hence acquired before it, hence is listed by the later scan. A reader whose
//! read happened after the commit sees `retiring = 1` and refuses. The rescan
//! is therefore always after the commit; a scan taken before it proves nothing.
//! The reader's read must also start a fresh read transaction after the
//! acquire: a snapshot opened earlier could predate the commit.

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FAIL_NEXT_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Fail the next lease record write on this thread, before touching the file.
#[cfg(any(test, feature = "test-support"))]
pub fn fail_next_write_for_test() {
    FAIL_NEXT_WRITE.with(|fail| fail.set(true));
}

use std::collections::BTreeMap;
use std::fs::{File, FileType, OpenOptions};
use std::io::{self, Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cache_gc::analyzer_sidecar_path;

/// Appended to the store's file name to name the lease directory.
const LEASE_DIR_SUFFIX: &str = ".leases";
const LOCK_EXTENSION: &str = "lock";
const RECORD_EXTENSION: &str = "json";
const STAGING_EXTENSION: &str = "tmp";
/// A collector's probe holds an owner's fresh lock file for an instant, so an
/// owner that is starting retries a refused try a few times, briefly.
const OWNER_LOCK_ATTEMPTS: u32 = 20;
const OWNER_LOCK_RETRY: Duration = Duration::from_millis(5);

/// The directory holding the lease files of the store at `db_path`.
pub fn lease_dir(db_path: &Path) -> PathBuf {
    analyzer_sidecar_path(db_path, LEASE_DIR_SUFFIX)
}

fn check_lease_dir(dir: &Path) -> io::Result<()> {
    let kind = std::fs::symlink_metadata(dir)?.file_type();
    if kind.is_symlink() || !kind.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a real directory",
        ));
    }
    Ok(())
}

fn check_regular_lease_file(kind: FileType) -> io::Result<()> {
    if !kind.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok(())
}

fn check_lease_file_if_present(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => check_regular_lease_file(metadata.file_type()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn lease_open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    // A FIFO substituted during open must not block before the metadata check.
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    options
}

fn open_regular_lease_file(options: &OpenOptions, path: &Path) -> io::Result<File> {
    let file = options.open(path)?;
    check_regular_lease_file(file.metadata()?.file_type())?;
    Ok(file)
}

/// One workspace revision, named as the cache database names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RevisionKey {
    pub workspace_id: String,
    pub lang: String,
    pub generation: i64,
    pub revision: i64,
}

/// The `.json` payload. `pid` and `host` are for a person reading the file;
/// liveness comes only from the OS lock.
#[derive(Debug, Serialize, Deserialize)]
struct LeaseRecord {
    pid: u32,
    host: String,
    /// Positional rows: `[workspace_id, lang, generation, revision]`.
    leases: Vec<(String, String, i64, i64)>,
}

/// The leases one process holds on one store.
///
/// Cheap to create: no file exists until the first [`Self::acquire`]. Share it
/// through the store that owns it.
pub struct LeaseRegistry {
    dir: PathBuf,
    owner: Mutex<Option<Arc<Owner>>>,
}

struct Owner {
    json_path: PathBuf,
    staging_path: PathBuf,
    lock_path: PathBuf,
    /// Revision to the live leases on it, in this process. A request that finds
    /// its revision already held changes no file.
    counts: Mutex<BTreeMap<RevisionKey, Held>>,
    /// Closed last by `Drop`, after the files are removed.
    lock: Option<File>,
}

/// The in-process holders of one revision.
struct Held {
    count: usize,
    /// Some holder read `workspace_revisions.retiring` for this revision after
    /// the lease file named it, and saw 0. While the revision stays held, the
    /// collector's rescan lists it, so a later holder need not read again. A
    /// holder that has not seen the read confirmed cannot assume it: the first
    /// holder's own read may still be in flight, or may be about to see 1.
    verified: bool,
}

/// A held lease. Dropping it releases the revisions it names.
pub struct Lease {
    owner: Arc<Owner>,
    keys: Vec<RevisionKey>,
    /// The keys no earlier holder had verified when this lease was taken.
    unverified: Vec<RevisionKey>,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease").field("keys", &self.keys).finish()
    }
}

impl LeaseRegistry {
    pub fn new(db_path: &Path) -> Self {
        Self {
            dir: lease_dir(db_path),
            owner: Mutex::new(None),
        }
    }

    /// Hold `keys` until the returned lease drops.
    ///
    /// Returns after the lease file names every key, which is what the ordering
    /// in the module comment requires of the caller's next read. The in-process
    /// refcount makes a second lease on a held revision free of file writes.
    pub fn acquire(&self, keys: impl IntoIterator<Item = RevisionKey>) -> Result<Lease, String> {
        let mut keys: Vec<RevisionKey> = keys.into_iter().collect();
        keys.sort();
        keys.dedup();
        let owner = self.owner()?;
        let unverified = owner.add(&keys)?;
        Ok(Lease {
            owner,
            keys,
            unverified,
        })
    }

    fn owner(&self) -> Result<Arc<Owner>, String> {
        let mut slot = self.owner.lock().expect("lease registry poisoned");
        if let Some(owner) = slot.as_ref() {
            return Ok(Arc::clone(owner));
        }
        let owner = Arc::new(Owner::create(&self.dir)?);
        *slot = Some(Arc::clone(&owner));
        Ok(owner)
    }

    /// The revisions this process holds now, for tests and diagnostics.
    pub fn held(&self) -> Vec<RevisionKey> {
        match self.owner.lock().expect("lease registry poisoned").as_ref() {
            Some(owner) => owner
                .counts
                .lock()
                .expect("lease counts poisoned")
                .keys()
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    }
}

impl Owner {
    fn create(dir: &Path) -> Result<Self, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        match check_lease_dir(dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir).and_then(|()| check_lease_dir(dir))
            }
            result => result,
        }
        .map_err(|error| {
            format!(
                "failed to prepare lease directory {}: {error}",
                dir.display()
            )
        })?;
        let name = format!(
            "{}-{}-{}",
            std::process::id(),
            crate::cache_gc::unix_millis_now(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let lock_path = dir.join(&name).with_extension(LOCK_EXTENSION);
        #[cfg(all(test, unix))]
        BEFORE_OWNER_LOCK_OPEN.with(|slot| {
            if let Some(hook) = slot.borrow_mut().take() {
                hook(&lock_path);
            }
        });
        let lock = Self::lock_file(&lock_path)?;
        Ok(Self {
            json_path: dir.join(&name).with_extension(RECORD_EXTENSION),
            staging_path: dir.join(&name).with_extension(STAGING_EXTENSION),
            lock_path,
            counts: Mutex::new(BTreeMap::new()),
            lock: Some(lock),
        })
    }

    /// Create and exclusively lock the owner's lock file, and prove it is still
    /// the file at that path.
    ///
    /// A collector that probes a fresh lock file before it is locked takes the
    /// lock, believes the owner dead and removes the file. The owner would then
    /// hold a lock nobody can find, so after locking it checks that the path
    /// still names the file it holds, and starts over if it does not.
    fn lock_file(lock_path: &Path) -> Result<File, String> {
        let describe = |error: std::io::Error| {
            format!("failed to lock lease file {}: {error}", lock_path.display())
        };
        let mut read_options = lease_open_options();
        read_options.read(true);
        let mut create_options = read_options.clone();
        create_options.create(true).truncate(false).write(true);
        'restart: loop {
            check_lease_file_if_present(lock_path).map_err(describe)?;
            let file = open_regular_lease_file(&create_options, lock_path).map_err(describe)?;
            let mut attempt = 1;
            loop {
                match file.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::Error(error)) => return Err(describe(error)),
                    Err(std::fs::TryLockError::WouldBlock) if attempt == OWNER_LOCK_ATTEMPTS => {
                        return Err(describe(std::io::ErrorKind::WouldBlock.into()));
                    }
                    Err(std::fs::TryLockError::WouldBlock) => {
                        attempt += 1;
                        std::thread::sleep(OWNER_LOCK_RETRY);
                    }
                }
            }
            let held = same_file::Handle::from_file(file.try_clone().map_err(describe)?)
                .map_err(describe)?;
            match open_regular_lease_file(&read_options, lock_path)
                .and_then(same_file::Handle::from_file)
            {
                Ok(at_path) if at_path == held => return Ok(file),
                Ok(_) => continue 'restart,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue 'restart,
                Err(error) => return Err(describe(error)),
            }
        }
    }

    /// Count `keys` in and, when any was not held, rewrite the record. A failed
    /// write leaves the counts as they were. Returns the keys whose retiring
    /// read no holder has confirmed yet.
    fn add(&self, keys: &[RevisionKey]) -> Result<Vec<RevisionKey>, String> {
        let mut counts = self.counts.lock().expect("lease counts poisoned");
        let mut added = false;
        let mut unverified = Vec::new();
        for key in keys {
            let held = counts.entry(key.clone()).or_insert(Held {
                count: 0,
                verified: false,
            });
            added |= held.count == 0;
            held.count += 1;
            if !held.verified {
                unverified.push(key.clone());
            }
        }
        if added && let Err(error) = self.write(&counts) {
            for key in keys {
                Self::decrement(&mut counts, key);
            }
            return Err(error);
        }
        Ok(unverified)
    }

    /// Record that a holder read `retiring = 0` for `keys` after the record
    /// named them.
    fn confirm(&self, keys: &[RevisionKey]) {
        let mut counts = self.counts.lock().expect("lease counts poisoned");
        for key in keys {
            if let Some(held) = counts.get_mut(key) {
                held.verified = true;
            }
        }
    }

    fn decrement(counts: &mut BTreeMap<RevisionKey, Held>, key: &RevisionKey) -> bool {
        let held = counts.get_mut(key).expect("a lease key is counted");
        held.count -= 1;
        if held.count == 0 {
            counts.remove(key);
            true
        } else {
            false
        }
    }

    fn release(&self, keys: &[RevisionKey]) {
        let mut counts = self.counts.lock().expect("lease counts poisoned");
        let mut removed = false;
        for key in keys {
            removed |= Self::decrement(&mut counts, key);
        }
        // A failed rewrite leaves a revision listed that is no longer held.
        // That only delays reclaiming it, and the next successful write
        // corrects the file, so the failure is reported and nothing else.
        if removed && let Err(error) = self.write(&counts) {
            eprintln!("bifrost: could not withdraw a revision lease: {error}");
        }
    }

    fn write(&self, counts: &BTreeMap<RevisionKey, Held>) -> Result<(), String> {
        let record = LeaseRecord {
            pid: std::process::id(),
            host: crate::cache_gc::host_name(),
            leases: counts
                .keys()
                .map(|key| {
                    (
                        key.workspace_id.clone(),
                        key.lang.clone(),
                        key.generation,
                        key.revision,
                    )
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&record).expect("a lease record serializes");
        let describe = |error: std::io::Error| {
            format!(
                "failed to write lease record {}: {error}",
                self.json_path.display()
            )
        };
        #[cfg(any(test, feature = "test-support"))]
        if FAIL_NEXT_WRITE.with(|fail| fail.replace(false)) {
            return Err(describe(std::io::Error::other(
                "injected lease write failure",
            )));
        }
        check_lease_file_if_present(&self.staging_path).map_err(describe)?;
        let mut options = lease_open_options();
        options.create(true).truncate(false).write(true);
        let mut staged = open_regular_lease_file(&options, &self.staging_path).map_err(describe)?;
        // Truncate only after confirming that the opened file is regular.
        staged.set_len(0).map_err(describe)?;
        staged.write_all(&bytes).map_err(describe)?;
        drop(staged);
        std::fs::rename(&self.staging_path, &self.json_path).map_err(describe)
    }
}

impl Lease {
    /// The keys whose `retiring` flag the holder must read now, after this
    /// lease returned: no earlier holder has confirmed them.
    pub fn unverified(&self) -> &[RevisionKey] {
        &self.unverified
    }

    /// Call after reading `retiring = 0` for [`Self::unverified`]; later
    /// holders of the same revisions then skip the read while it stays held.
    pub fn confirm_unverified(&self) {
        self.owner.confirm(&self.unverified);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.owner.release(&self.keys);
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // The record goes first and the lock last, so a collector that finds
        // the lock free never reads a record that outlived its owner. The
        // handle closes before its file is removed, which Windows requires.
        // Leftovers are not an error: the collector removes the files of any
        // owner whose lock it can take.
        remove_ignoring_missing(&self.json_path);
        remove_ignoring_missing(&self.staging_path);
        drop(self.lock.take());
        remove_ignoring_missing(&self.lock_path);
    }
}

#[cfg(test)]
thread_local! {
    /// Runs in `live_leases` after it decided an owner is dead and before it
    /// unlinks that owner's lock file, while its probe lock is held.
    static BEFORE_DEAD_LOCK_UNLINK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
type BeforeOwnerLockOpen = Box<dyn FnOnce(&Path)>;

#[cfg(all(test, unix))]
thread_local! {
    static BEFORE_OWNER_LOCK_OPEN: std::cell::RefCell<Option<BeforeOwnerLockOpen>> =
        const { std::cell::RefCell::new(None) };
}

fn remove_ignoring_missing(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => eprintln!(
            "bifrost: could not remove lease file {}: {error}",
            path.display()
        ),
    }
}

/// Every revision a live process holds, for the collector.
///
/// Call it after the transaction that marks candidates `retiring` has
/// committed (see the module comment). An owner whose lock this call can take
/// is dead; its files are removed and it contributes nothing. An owner that has
/// created its lock but not yet written a record holds nothing yet: its first
/// lease is written before its first read of `retiring`.
///
/// A live owner's record that cannot be read or parsed is an error rather than
/// an empty set: collecting on a guess could delete a revision a reader holds.
pub fn live_leases(db_path: &Path) -> Result<Vec<RevisionKey>, String> {
    let dir = lease_dir(db_path);
    let entries = match check_lease_dir(&dir).and_then(|()| std::fs::read_dir(&dir)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "failed to list lease directory {}: {error}",
                dir.display()
            ));
        }
    };
    let mut read_options = lease_open_options();
    read_options.read(true);

    let mut live = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!("failed to list lease directory {}: {error}", dir.display())
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some(LOCK_EXTENSION) {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_file() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "failed to inspect lease file {}: {error}",
                    path.display()
                ));
            }
        }
        let probe = match open_regular_lease_file(&read_options, &path) {
            Ok(probe) => probe,
            // The owner exited between the listing and the open.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "failed to open lease file {}: {error}",
                    path.display()
                ));
            }
        };
        match probe.try_lock() {
            Ok(()) => {
                // Dead owner. The probe lock is held while its files go,
                // including the lock file itself: an owner that created this
                // file but had not locked it yet cannot take the lock until
                // the path is gone, and then its same-file check sends it to
                // create a fresh one. Unlinking after the probe is released
                // would let that owner lock a file about to be unlinked and
                // become invisible to every later listing (#13570).
                remove_ignoring_missing(&path.with_extension(RECORD_EXTENSION));
                remove_ignoring_missing(&path.with_extension(STAGING_EXTENSION));
                #[cfg(test)]
                BEFORE_DEAD_LOCK_UNLINK.with(|slot| {
                    if let Some(hook) = slot.borrow_mut().take() {
                        hook();
                    }
                });
                remove_ignoring_missing(&path);
                drop(probe);
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                let record_path = path.with_extension(RECORD_EXTENSION);
                let read_record = || -> io::Result<Vec<u8>> {
                    check_regular_lease_file(std::fs::symlink_metadata(&record_path)?.file_type())?;
                    let mut bytes = Vec::new();
                    open_regular_lease_file(&read_options, &record_path)?
                        .read_to_end(&mut bytes)?;
                    Ok(bytes)
                };
                let bytes = match read_record() {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(format!(
                            "failed to read lease record {}: {error}",
                            record_path.display()
                        ));
                    }
                };
                let record: LeaseRecord = serde_json::from_slice(&bytes).map_err(|error| {
                    format!("lease record {} is corrupt: {error}", record_path.display())
                })?;
                live.extend(record.leases.into_iter().map(
                    |(workspace_id, lang, generation, revision)| RevisionKey {
                        workspace_id,
                        lang,
                        generation,
                        revision,
                    },
                ));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(format!(
                    "failed to probe lease file {}: {error}",
                    path.display()
                ));
            }
        }
    }
    live.sort();
    live.dedup();
    Ok(live)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    use super::*;

    fn key(revision: i64) -> RevisionKey {
        RevisionKey {
            workspace_id: "w".to_string(),
            lang: "rust".to_string(),
            generation: 1,
            revision,
        }
    }

    const CHILD_DB: &str = "BIFROST_LEASE_TEST_CHILD_DB";

    /// The body of the child process of
    /// `a_dead_owner_is_dropped_from_the_listing_and_cleaned_up`. In an
    /// ordinary run the variable is absent and this passes at once. In the
    /// child it takes a lease, reports it, and waits to be killed.
    #[test]
    fn lease_holder_child_process() {
        let Some(db) = std::env::var_os(CHILD_DB) else {
            return;
        };
        let registry = LeaseRegistry::new(Path::new(&db));
        let _lease = registry.acquire([key(7)]).unwrap();
        println!("lease-held");
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    #[test]
    fn a_dead_owner_is_dropped_from_the_listing_and_cleaned_up() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cache_leases::tests::lease_holder_child_process"])
            .arg("--nocapture")
            .env(CHILD_DB, &db)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        loop {
            let line = lines.next().expect("the child reports its lease").unwrap();
            if line == "lease-held" {
                break;
            }
        }

        assert_eq!(live_leases(&db).unwrap(), vec![key(7)]);

        // A crash, not a release: the child never runs its destructors.
        child.kill().unwrap();
        child.wait().unwrap();

        assert_eq!(live_leases(&db).unwrap(), Vec::<RevisionKey>::new());
        assert_eq!(
            std::fs::read_dir(lease_dir(&db)).unwrap().count(),
            0,
            "the dead owner's files are removed"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: GC lease cleanup followed a symlinked lease directory and deleted files outside the cache"
    )]
    fn lease_directory_symlink_is_refused_by_collector_and_owner() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let outside_lock = outside.join("foo.lock");
        let outside_record = outside.join("foo.json");
        File::create(&outside_lock).unwrap();
        File::create(&outside_record).unwrap();
        std::os::unix::fs::symlink(&outside, lease_dir(&db)).unwrap();

        assert!(live_leases(&db).is_err());
        assert!(LeaseRegistry::new(&db).acquire([key(1)]).is_err());
        assert!(outside_lock.is_file());
        assert!(outside_record.is_file());
        assert_eq!(std::fs::read_dir(outside).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: GC lease cleanup followed a symlinked lease directory and deleted files outside the cache"
    )]
    fn lock_symlink_is_skipped_while_real_owners_are_listed() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let registry = LeaseRegistry::new(&db);
        let _lease = registry.acquire([key(1)]).unwrap();
        let outside_lock = temp.path().join("outside.lock");
        std::fs::write(&outside_lock, b"untouched").unwrap();
        let link = lease_dir(&db).join("foo.lock");
        std::os::unix::fs::symlink(&outside_lock, &link).unwrap();

        BEFORE_DEAD_LOCK_UNLINK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(|| panic!("collector locked the symlink target")));
        });
        assert_eq!(live_leases(&db).unwrap(), vec![key(1)]);
        BEFORE_DEAD_LOCK_UNLINK.with(|slot| assert!(slot.borrow_mut().take().is_some()));
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(std::fs::read(outside_lock).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: a lease owner could lock a symlink target while the collector skipped the link"
    )]
    fn acquire_refuses_a_symlink_at_the_owner_lock_path() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let outside_path = temp.path().join("outside.lock");
        std::fs::write(&outside_path, b"untouched").unwrap();
        let outside = File::open(&outside_path).unwrap();
        BEFORE_OWNER_LOCK_OPEN.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |lock_path| {
                std::os::unix::fs::symlink(outside_path, lock_path).unwrap();
            }));
        });

        let registry = LeaseRegistry::new(&db);
        let lease = registry.acquire([key(1)]);
        outside
            .try_lock()
            .expect("the owner must not lock the target");
        assert!(lease.is_err());
        assert!(registry.held().is_empty());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: publishing a lease through a symlinked staging file overwrote its target"
    )]
    fn acquire_refuses_a_symlink_at_the_owner_staging_path() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let outside = temp.path().join("outside");
        std::fs::write(&outside, b"untouched").unwrap();
        BEFORE_OWNER_LOCK_OPEN.with(|slot| {
            let outside = outside.clone();
            *slot.borrow_mut() = Some(Box::new(move |lock_path| {
                let staging_path = lock_path.with_extension(STAGING_EXTENSION);
                std::os::unix::fs::symlink(outside, staging_path).unwrap();
            }));
        });

        let registry = LeaseRegistry::new(&db);
        let lease = registry.acquire([key(1)]);
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
        assert!(lease.is_err());
        assert!(registry.held().is_empty());
        assert!(live_leases(&db).unwrap().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: the collector unlinked a dead-looking lock file after releasing its probe, so a new owner could hold an unlinked lock"
    )]
    fn an_owner_racing_the_dead_owner_probe_never_holds_an_unlinked_lock() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let dir = lease_dir(&db);
        std::fs::create_dir_all(&dir).unwrap();
        // A new owner has created its lock file and not locked it yet, so the
        // collector's probe succeeds and takes the owner for dead.
        let lock_path = dir.join(format!("racer.{LOCK_EXTENSION}"));
        File::create(&lock_path).unwrap();

        let owner = Rc::new(RefCell::new(None));
        let locked_during_probe = Rc::new(RefCell::new(None));
        // The receiver outlives the hook: the owner reports its lock after the
        // probe is gone, which is the outcome this test expects.
        let (locked, on_locked) = std::sync::mpsc::channel();
        let on_locked = Rc::new(on_locked);
        {
            let owner = Rc::clone(&owner);
            let locked_during_probe = Rc::clone(&locked_during_probe);
            let on_locked = Rc::clone(&on_locked);
            let racer_path = lock_path.clone();
            BEFORE_DEAD_LOCK_UNLINK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    *owner.borrow_mut() = Some(std::thread::spawn(move || {
                        let file = Owner::lock_file(&racer_path);
                        locked.send(()).unwrap();
                        file
                    }));
                    // Well inside the owner's retry window (20 x 5 ms).
                    *locked_during_probe.borrow_mut() =
                        Some(on_locked.recv_timeout(Duration::from_millis(20)).is_ok());
                }));
            });
        }

        assert_eq!(live_leases(&db).unwrap(), Vec::<RevisionKey>::new());
        assert_eq!(
            locked_during_probe.borrow_mut().take(),
            Some(false),
            "the owner took the lock while the collector still held its probe"
        );
        let held = owner
            .borrow_mut()
            .take()
            .expect("the probe found the racing owner's file")
            .join()
            .unwrap()
            .expect("the owner locks a fresh file once the probe is gone");
        assert_eq!(
            same_file::Handle::from_file(held.try_clone().unwrap()).unwrap(),
            same_file::Handle::from_path(&lock_path).unwrap(),
            "the owner holds the lock file that is at its path"
        );
        // While the owner still holds it, a later listing sees a live owner.
        assert_eq!(live_leases(&db).unwrap(), Vec::<RevisionKey>::new());
        assert!(lock_path.exists(), "a live owner's lock file is kept");
        drop(held);
    }

    #[test]
    fn a_revision_stays_leased_until_its_last_holder_drops() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().canonicalize().unwrap().join("cache.db");
        let registry = LeaseRegistry::new(&db);

        let first = registry.acquire([key(1), key(2)]).unwrap();
        let second = registry.acquire([key(2)]).unwrap();
        assert_eq!(live_leases(&db).unwrap(), vec![key(1), key(2)]);

        drop(first);
        assert_eq!(live_leases(&db).unwrap(), vec![key(2)]);
        drop(second);
        assert_eq!(live_leases(&db).unwrap(), Vec::<RevisionKey>::new());
        assert_eq!(registry.held(), Vec::<RevisionKey>::new());
    }
}
