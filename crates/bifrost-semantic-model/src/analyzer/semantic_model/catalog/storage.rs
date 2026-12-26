use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use brokk_bifrost_core::cache_db::sync_file;
use tempfile::NamedTempFile;

use crate::analyzer::semantic_model::catalog::CatalogError;

const PATH_INSPECTION_RETRY_DEADLINE: Duration = Duration::from_secs(5);
const PATH_INSPECTION_RETRY_BACKOFF: Duration = Duration::from_millis(5);
const PATH_INSPECTION_RETRY_MAX_BACKOFF: Duration = Duration::from_millis(100);

/// Refuse a catalog directory under `BIFROST_FORBID_CACHE_UNDER` (#22307).
#[doc(hidden)]
pub fn check_cache_allowed(path: &Path) -> Result<(), CatalogError> {
    brokk_bifrost_core::gitblob::check_cache_dir_allowed(path)
        .map_err(|error| CatalogError::io("check catalog cache root", error))
}

#[doc(hidden)]
pub fn prepare_root(root: &Path) -> Result<PathBuf, CatalogError> {
    reject_symlink(root, "catalog root")?;
    check_cache_allowed(root)?;
    let root_existed = root.exists();
    fs::create_dir_all(root).map_err(|error| CatalogError::io("create catalog root", error))?;
    if !root_existed && let Some(parent) = root.parent() {
        sync_directory(parent)?;
    }
    let root = root
        .canonicalize()
        .map_err(|error| CatalogError::io("canonicalize catalog root", error))?;
    check_cache_allowed(&root)?;
    for directory in [
        root.join("objects"),
        root.join("objects/sha256"),
        root.join("staging"),
        root.join("locks"),
    ] {
        reject_symlink(&directory, "catalog directory")?;
        let existed = directory.exists();
        fs::create_dir_all(&directory)
            .map_err(|error| CatalogError::io("create catalog directory", error))?;
        if !existed {
            sync_directory(
                directory
                    .parent()
                    .expect("catalog directory always has a parent"),
            )?;
        }
    }
    reject_symlink(
        &root.join(crate::analyzer::semantic_model::catalog::db::CATALOG_DB_FILE_NAME),
        "catalog database",
    )?;
    Ok(root)
}

/// Prepare only the transient directory needed by manifest-object migration.
pub(super) fn prepare_migration_staging(root: &Path) -> Result<(), CatalogError> {
    let staging = root.join("staging");
    reject_symlink(&staging, "catalog staging directory")?;
    if !staging.exists() {
        fs::create_dir_all(&staging)
            .map_err(|error| CatalogError::io("create catalog migration staging", error))?;
        sync_directory(root)?;
    }
    Ok(())
}

#[doc(hidden)]
pub fn open_read_only_root(root: &Path) -> Result<PathBuf, CatalogError> {
    reject_symlink(root, "catalog root")?;
    let root = root
        .canonicalize()
        .map_err(|error| CatalogError::io("canonicalize catalog root", error))?;
    for path in [
        root.join("objects"),
        root.join("objects/sha256"),
        root.join(crate::analyzer::semantic_model::catalog::db::CATALOG_DB_FILE_NAME),
    ] {
        reject_symlink(&path, "catalog path")?;
    }
    Ok(root)
}

#[doc(hidden)]
pub fn open_generated_production_lock(root: &Path, digest: &str) -> Result<File, CatalogError> {
    validate_digest(digest)?;
    let lock_root = root.join("locks");
    reject_symlink(&lock_root, "catalog lock directory")?;
    let lock_path = lock_root.join(format!("{digest}.lock"));
    reject_symlink(&lock_path, "generated-production lock")?;
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|error| CatalogError::io("open generated-production lock", error))
}

#[doc(hidden)]
pub fn acquire_initialization_lock(root: &Path) -> Result<File, CatalogError> {
    let lock_root = root.join("locks");
    reject_symlink(&lock_root, "catalog lock directory")?;
    if !lock_root.exists() {
        fs::create_dir_all(&lock_root)
            .map_err(|error| CatalogError::io("create catalog lock directory", error))?;
        sync_directory(root)?;
    }
    let lock_path = lock_root.join("catalog-initialization.lock");
    reject_symlink(&lock_path, "catalog initialization lock")?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|error| CatalogError::io("open catalog initialization lock", error))?;
    file.lock()
        .map_err(|error| CatalogError::io("acquire catalog initialization lock", error))?;
    Ok(file)
}

#[doc(hidden)]
pub fn publish(root: &Path, digest: &str, bytes: &[u8]) -> Result<(PathBuf, bool), CatalogError> {
    validate_digest(digest)?;
    if crate::analyzer::semantic_model::csmi::sha256_hex(bytes) != digest {
        return Err(CatalogError::Integrity(
            "object bytes do not match their stored digest".to_owned(),
        ));
    }
    let relative = relative_object_path(digest);
    let destination = root.join(&relative);
    let parent = destination
        .parent()
        .expect("digest object path always has a parent");
    reject_object_tree(root, parent)?;
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)
        .map_err(|error| CatalogError::io("create object prefix directory", error))?;
    reject_symlink(&destination, "catalog object")?;
    let staging = root.join("staging");
    reject_symlink(&staging, "catalog staging directory")?;
    let mut temporary = NamedTempFile::new_in(&staging)
        .map_err(|error| CatalogError::io("create staged object", error))?;
    temporary
        .write_all(bytes)
        .and_then(|()| sync_file(temporary.as_file()))
        .map_err(|error| CatalogError::io("write staged object", error))?;
    let published = if destination.exists() {
        match verify(&destination, digest, bytes.len() as u64) {
            Ok(()) => return Ok((relative, false)),
            Err(_) => temporary
                .persist(&destination)
                .map_err(|error| CatalogError::io("replace corrupt catalog object", error.error))?,
        }
    } else {
        match temporary.persist_noclobber(&destination) {
            Ok(file) => file,
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                verify(&destination, digest, bytes.len() as u64)?;
                return Ok((relative, false));
            }
            Err(error) => return Err(CatalogError::io("publish staged object", error.error)),
        }
    };
    sync_file(&published)
        .map_err(|error| CatalogError::io("sync published catalog object", error))?;
    sync_directory(parent)?;
    if !parent_existed {
        sync_directory(&root.join("objects/sha256"))?;
    }
    Ok((relative, true))
}

/// Enforce the digest-derived object path and no-symlink storage policy.
#[doc(hidden)]
pub fn validate_object_path(
    root: &Path,
    relative: &str,
    digest: &str,
) -> Result<PathBuf, CatalogError> {
    validate_digest(digest)?;
    let expected = relative_object_path(digest);
    if Path::new(relative) != expected {
        return Err(CatalogError::Integrity(
            "catalog object path does not match its digest".to_owned(),
        ));
    }
    let path = root.join(expected);
    reject_object_tree(
        root,
        path.parent()
            .expect("digest object path always has a prefix directory"),
    )?;
    reject_symlink(&path, "catalog object")?;
    Ok(path)
}

#[doc(hidden)]
pub fn read(
    root: &Path,
    relative: &str,
    digest: &str,
    stored_size: u64,
) -> Result<Vec<u8>, CatalogError> {
    let path = validate_object_path(root, relative, digest)?;
    verified_bytes(&path, digest, stored_size)
}

/// Verify immutable repair input and retain its full change-time identity.
#[doc(hidden)]
pub fn read_for_repair(
    root: &Path,
    relative: &str,
    digest: &str,
    stored_size: u64,
) -> Result<(Vec<u8>, brokk_bifrost_core::content_digest::FileIdentity), CatalogError> {
    let path = validate_object_path(root, relative, digest)?;
    let before = brokk_bifrost_core::content_digest::artifact_change_identity(&path)
        .map_err(|error| CatalogError::io("observe repair object identity", error))?
        .ok_or_else(|| {
            CatalogError::Integrity("repair object change identity is unavailable".into())
        })?;
    let bytes = verified_bytes(&path, digest, stored_size)?;
    let after = brokk_bifrost_core::content_digest::artifact_change_identity(&path)
        .map_err(|error| CatalogError::io("recheck repair object identity", error))?;
    if after.as_ref() != Some(&before) {
        return Err(CatalogError::Integrity(
            "repair object changed during verified read".into(),
        ));
    }
    Ok((bytes, before))
}

#[doc(hidden)]
pub fn delete(root: &Path, relative: &str, digest: &str) -> Result<bool, CatalogError> {
    validate_digest(digest)?;
    let expected = relative_object_path(digest);
    if Path::new(relative) != expected {
        return Err(CatalogError::Integrity(
            "catalog object path does not match its digest".to_owned(),
        ));
    }
    let path = root.join(expected);
    reject_object_tree(
        root,
        path.parent()
            .expect("digest object path always has a prefix directory"),
    )?;
    reject_symlink(&path, "catalog object")?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CatalogError::io("delete catalog object", error)),
    }
}

#[doc(hidden)]
pub fn verify_existing(
    root: &Path,
    relative: &Path,
    digest: &str,
    stored_size: u64,
) -> Result<(), CatalogError> {
    validate_digest(digest)?;
    let expected = relative_object_path(digest);
    if relative != expected {
        return Err(CatalogError::Integrity(
            "catalog object path does not match its digest".to_owned(),
        ));
    }
    let path = root.join(expected);
    reject_object_tree(
        root,
        path.parent()
            .expect("digest object path always has a prefix directory"),
    )?;
    reject_symlink(&path, "catalog object")?;
    verify(&path, digest, stored_size)
}

pub(in crate::analyzer::semantic_model::catalog) fn visit_object_files(
    root: &Path,
    mut visitor: impl FnMut(PathBuf, String) -> Result<bool, CatalogError>,
) -> Result<(), CatalogError> {
    let sha_root = root.join("objects/sha256");
    reject_symlink(&sha_root, "catalog object directory")?;
    for prefix in fs::read_dir(&sha_root)
        .map_err(|error| CatalogError::io("list catalog object prefixes", error))?
    {
        let prefix =
            prefix.map_err(|error| CatalogError::io("read catalog object prefix", error))?;
        let prefix_path = prefix.path();
        reject_symlink(&prefix_path, "catalog object prefix")?;
        if !prefix
            .file_type()
            .map_err(|error| CatalogError::io("stat catalog object prefix", error))?
            .is_dir()
        {
            continue;
        }
        let prefix_name = prefix.file_name();
        let Some(prefix_name) = prefix_name.to_str() else {
            continue;
        };
        if prefix_name.len() != 2 {
            continue;
        }
        for entry in fs::read_dir(&prefix_path)
            .map_err(|error| CatalogError::io("list catalog objects", error))?
        {
            let entry = entry.map_err(|error| CatalogError::io("read catalog object", error))?;
            let path = entry.path();
            reject_symlink(&path, "catalog object")?;
            if !entry
                .file_type()
                .map_err(|error| CatalogError::io("stat catalog object", error))?
                .is_file()
            {
                continue;
            }
            let Some(suffix) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let digest = format!("{prefix_name}{suffix}");
            if validate_digest(&digest).is_err() {
                continue;
            }
            let relative_path = path
                .strip_prefix(root)
                .expect("catalog object is below root")
                .to_owned();
            if !visitor(relative_path, digest)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

pub(in crate::analyzer::semantic_model::catalog) fn cleanup_stale_staging(
    root: &Path,
    minimum_age: Duration,
    limit: usize,
) -> Result<(), CatalogError> {
    let staging = root.join("staging");
    reject_symlink(&staging, "catalog staging directory")?;
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in fs::read_dir(&staging)
        .map_err(|error| CatalogError::io("list staged catalog objects", error))?
    {
        if removed == limit {
            break;
        }
        let entry = entry.map_err(|error| CatalogError::io("read staged catalog object", error))?;
        let path = entry.path();
        reject_symlink(&path, "staged catalog object")?;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(CatalogError::io("stat staged catalog object", error)),
        };
        if !metadata.is_file() {
            continue;
        }
        let old_enough = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= minimum_age);
        if old_enough {
            match fs::remove_file(path) {
                Ok(()) => removed += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(CatalogError::io(
                        "remove stale staged catalog object",
                        error,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn verify(path: &Path, digest: &str, stored_size: u64) -> Result<(), CatalogError> {
    verified_bytes(path, digest, stored_size).map(|_| ())
}

/// Check a previously implicated object without reading or allocating its bytes.
#[doc(hidden)]
pub fn check_object_size(
    root: &Path,
    relative: &str,
    digest: &str,
    stored_size: u64,
) -> Result<(), CatalogError> {
    let path = validate_object_path(root, relative, digest)?;
    open_bounded_object(&path, stored_size).map(|_| ())
}

fn open_bounded_object(path: &Path, stored_size: u64) -> Result<File, CatalogError> {
    // Confirm a nonregular object as metadata inconsistency. It has no content
    // verdict authority, but snapshot and reinstall callers can replace it.
    if !fs::metadata(path)
        .map_err(|error| CatalogError::io("stat catalog object", error))?
        .is_file()
    {
        return Err(CatalogError::Integrity(
            "catalog object is not a regular file".into(),
        ));
    }
    let file = brokk_bifrost_core::content_digest::open_regular_file(path)
        .map_err(|error| CatalogError::io("open catalog object", error))?;
    let size = file
        .metadata()
        .map_err(|error| CatalogError::io("stat catalog object", error))?
        .len();
    if size > stored_size {
        return Err(CatalogError::StoredObjectSizeMismatch {
            expected: stored_size,
            observed_at_least: size,
        });
    }
    Ok(file)
}

fn verified_bytes(path: &Path, digest: &str, stored_size: u64) -> Result<Vec<u8>, CatalogError> {
    use crate::analyzer::semantic_model::artifact::ArtifactError;
    let mut file = open_bounded_object(path, stored_size)?;
    let oversized = |observed_at_least| CatalogError::StoredObjectSizeMismatch {
        expected: stored_size,
        observed_at_least,
    };
    let mut bytes = Vec::new();
    let mut chunk = [0; 64 * 1024];
    loop {
        debug_assert!(bytes.len() as u64 <= stored_size);
        let remaining = stored_size - bytes.len() as u64;
        // Probe one byte at the bound to detect growth after metadata inspection,
        // but never append excess bytes or mistake an empty read buffer for EOF.
        let wanted = remaining.min(chunk.len() as u64).max(1) as usize;
        let read = file
            .read(&mut chunk[..wanted])
            .map_err(|error| CatalogError::io("read catalog object", error))?;
        if read == 0 {
            break;
        }
        if read as u64 > remaining {
            // We did not read the complete content, so excess data confers no
            // durable corruption authority. Keep this a retryable limit failure.
            return Err(oversized(bytes.len() as u64 + read as u64));
        }
        bytes
            .try_reserve(read)
            .map_err(|error| CatalogError::artifact(ArtifactError::Allocation(error)))?;
        bytes.extend_from_slice(&chunk[..read]);
    }
    // Hash the complete buffer returned to the decoder, never an earlier read
    // of a path that could change between verification and decoding (#14415).
    if crate::analyzer::semantic_model::csmi::sha256_hex(&bytes) != digest {
        return Err(CatalogError::artifact(ArtifactError::DigestMismatch(
            "stored object",
        )));
    }
    if bytes.len() as u64 != stored_size {
        // Correct digest with inconsistent metadata is not a content verdict.
        return Err(CatalogError::Integrity(format!(
            "catalog object size metadata mismatch for {digest}"
        )));
    }
    Ok(bytes)
}

#[cfg(unix)]
#[doc(hidden)]
pub fn sync_directory(path: &Path) -> Result<(), CatalogError> {
    File::open(path)
        .and_then(|directory| sync_file(&directory))
        .map_err(|error| CatalogError::io("sync catalog object directory", error))
}

#[cfg(not(unix))]
#[doc(hidden)]
pub fn sync_directory(_path: &Path) -> Result<(), CatalogError> {
    Ok(())
}

#[doc(hidden)]
pub fn relative_object_path(digest: &str) -> PathBuf {
    Path::new("objects")
        .join("sha256")
        .join(&digest[..2])
        .join(&digest[2..])
}

fn validate_digest(digest: &str) -> Result<(), CatalogError> {
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(CatalogError::Integrity(
            "catalog digest must be lowercase SHA-256 hex".to_owned(),
        ))
    }
}

fn reject_object_tree(root: &Path, prefix: &Path) -> Result<(), CatalogError> {
    for path in [root.join("objects"), root.join("objects/sha256")] {
        reject_symlink(&path, "catalog object directory")?;
    }
    reject_symlink(prefix, "object prefix directory")
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), CatalogError> {
    // Concurrent SQLite/catalog creation can briefly make Windows metadata
    // inspection report ERROR_ACCESS_DENIED. Keep the no-follow check, but give
    // that transient state the same bounded settling window as WAL setup.
    let started = Instant::now();
    let mut backoff = PATH_INSPECTION_RETRY_BACKOFF;
    loop {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(CatalogError::Integrity(format!(
                    "refusing to use symlinked {label}: {}",
                    path.display()
                )));
            }
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error)
                if cfg!(windows)
                    && error.kind() == std::io::ErrorKind::PermissionDenied
                    && started.elapsed() < PATH_INSPECTION_RETRY_DEADLINE =>
            {
                let remaining = PATH_INSPECTION_RETRY_DEADLINE.saturating_sub(started.elapsed());
                std::thread::sleep(backoff.min(remaining));
                backoff = backoff
                    .saturating_mul(2)
                    .min(PATH_INSPECTION_RETRY_MAX_BACKOFF);
            }
            Err(error) => return Err(CatalogError::io("inspect catalog path", error)),
        }
    }
}
