//! Shared git blob-OID plumbing for content-addressed caches.
//!
//! Files are hashed from the bytes visible in the working tree, using Git's
//! blob hashing, so analyzer cache keys line up with the exact byte stream used
//! for tree-sitter ranges and LSP positions. On LF checkouts this matches the
//! index OID for clean files; on CRLF checkouts it intentionally differs.

use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use git2::{AttrCheckFlags, AttrValue, ErrorCode, IndexEntry, ObjectType, Oid, Repository};
use growable_bloom_filter::GrowableBloom;
use sha1::{Digest, Sha1};

use crate::analyzer::canonical_hash::{hash_domain_bytes, lower_hex_string};
use crate::cancellation::optional_is_cancelled;
use crate::path_normalization::NormalizePath;

/// A parse product's content-derived identity. SQLite row IDs are not identities.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlobKey {
    pub oid: Oid,
    pub lang: String,
    pub variant: ParseVariant,
}

impl BlobKey {
    /// Identify a parse that does not depend on a selected configuration.
    pub fn unvaried(oid: Oid, lang: impl Into<String>) -> Self {
        Self {
            oid,
            lang: lang.into(),
            variant: ParseVariant::Empty,
        }
    }
}

/// The configuration-dependent component of a blob's parse identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParseVariant {
    Empty,
    Digest([u8; 32]),
}

impl ParseVariant {
    /// Optional File read-key field, shared by canonical and persisted forms.
    /// Omitting Empty preserves the encoding of pre-variant receipts.
    pub fn file_read_key_field(&self) -> Option<&[u8]> {
        match self {
            Self::Empty => None,
            Self::Digest(digest) => Some(digest),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Digest(digest) => digest,
        }
    }
}

impl rusqlite::types::ToSql for ParseVariant {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(self.as_bytes().into())
    }
}

impl rusqlite::types::FromSql for ParseVariant {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let bytes = value.as_blob()?;
        if bytes.is_empty() {
            Ok(Self::Empty)
        } else {
            bytes.try_into().map(Self::Digest).map_err(|_| {
                rusqlite::types::FromSqlError::Other("invalid parse variant length".into())
            })
        }
    }
}

pub type Result<T> = std::result::Result<T, String>;

/// Workspace-local directory holding Bifrost's tracked project configuration.
pub const PROJECT_DIR_NAME: &str = ".bifrost";

/// Generated state beneath [`PROJECT_DIR_NAME`].
pub const CACHE_SUBDIR_NAME: &str = "cache";
pub const CACHE_DIR_ENV: &str = "BIFROST_CACHE_DIR";
pub const CACHE_ROOT_ENV: &str = "BIFROST_CACHE_ROOT";

/// Path list (platform separator) of ancestor roots under which no
/// per-repository cache may be used. A test or gate run sets it to the primary
/// checkout so an analysis of unmerged code cannot write the checkout's shared
/// `.bifrost/cache` (#22307).
///
/// This is an entry-point guard, not a filesystem sandbox. Writable opens,
/// creations, repairs and cache-GC opens of per-repository stores and
/// semantic-pack catalogs are refused when their directory resolves under a
/// listed root; the check runs on entry and never rewrites the caller's path.
/// It does not govern independent machine-level caches such as
/// `store-templates` under `XDG_CACHE_HOME` (tests and gates isolate those with
/// a private `XDG_CACHE_HOME`), nor a listed root planted inside a cache
/// subdirectory, nor a non-existent intermediate component whose resolved
/// destination lies outside the listed root. Shipped binaries read it too.
pub const FORBID_CACHE_UNDER_ENV: &str = "BIFROST_FORBID_CACHE_UNDER";

/// The directory Bifrost creates beneath `BIFROST_CACHE_DIR` to hold the
/// store. `BIFROST_CACHE_DIR` itself names a directory the user owns, possibly a
/// repository root, so the store and its self-ignoring `.gitignore` live in a
/// child that only Bifrost writes (#13703).
pub const CACHE_DIR_STORE_SUBDIR: &str = "bifrost-store";

/// Directory name Bifrost owns inside a machine-local cache location.
const MACHINE_CACHE_APP_NAME: &str = "bifrost";

/// Subdirectory of the machine-local cache root that holds one database per
/// set of workspace roots (see [`multiroot_persistence_dir`]).
const MULTIROOT_SUBDIR_NAME: &str = "multiroot";

/// Discover the repository containing `root`, if any.
pub fn discover(root: &Path) -> Option<Repository> {
    Repository::discover(root)
        .ok()
        .filter(|repo| !repo.is_bare())
}

/// Resolve the selected worktree's index using libgit2, including linked gitdirs.
/// An unreadable index cannot supply an input path for receipt preflight.
pub fn worktree_index_path(root: &Path) -> Result<Option<PathBuf>> {
    let Some(repo) = discover(root) else {
        return Ok(None);
    };
    let index = repo.index().map_err(|error| error.to_string())?;
    let path = index.path().ok_or("Git index path unavailable")?;
    Ok(Some(path.to_path_buf().normalize()))
}

/// The repository's default branch reference, or `HEAD` when the checkout
/// does not advertise one through `refs/remotes/origin/HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultBranchRef {
    pub ref_name: String,
    pub display_name: String,
    pub fallback: bool,
}

/// Resolve the default branch without consulting a network host.
///
/// A remote's symbolic `origin/HEAD` is the only local Git record that
/// identifies its default branch unambiguously. Checkouts that do not carry
/// that record fall back to their current `HEAD` and report the fallback so
/// callers can describe the reduced evidence honestly.
pub fn resolve_default_branch_ref(repo: &Repository) -> DefaultBranchRef {
    if let Ok(head_ref) = repo.find_reference("refs/remotes/origin/HEAD")
        && let Some(target) = head_ref.symbolic_target()
    {
        let display_name = target
            .strip_prefix("refs/remotes/origin/")
            .unwrap_or(target)
            .to_string();
        return DefaultBranchRef {
            ref_name: target.to_string(),
            display_name,
            fallback: false,
        };
    }
    DefaultBranchRef {
        ref_name: "HEAD".to_string(),
        display_name: "HEAD (default branch unavailable)".to_string(),
        fallback: true,
    }
}

/// Whether `root` resolves to a Git object database, a bare repository
/// included.
///
/// This deliberately does not go through [`discover`], which filters bare
/// repositories out because the analyses built on it walk a checkout. Reading
/// an immutable revision needs no checkout: the blobs come out of the object
/// database, which a bare repository has, and `git clone --bare` is a normal
/// way to hand a tool history without a worktree. The cache location agrees --
/// [`cache_dir_path`] falls back to the given root, so a bare repository's
/// cache lands beside its object database, which is where the location
/// contract puts every other repository's cache too.
pub fn has_object_database(root: &Path) -> bool {
    Repository::discover(root).is_ok()
}

/// Resolve the primary repository root. Linked worktrees collapse to the
/// checkout that owns the common object database.
pub fn primary_repo_root(repo: &Repository) -> Option<PathBuf> {
    let root = if repo.is_bare() {
        None
    } else if repo.is_worktree() {
        repo.commondir().parent().map(Path::to_path_buf)
    } else {
        repo.workdir().map(Path::to_path_buf)
    };
    root.map(|root| root.canonicalize().unwrap_or(root))
}

/// Resolve the generated cache directory under `.bifrost/cache` at the primary
/// repo root. A Git-tracked cache database selects a machine-local fallback;
/// non-git roots fall back to the provided workspace root.
///
/// This is the single cache-location contract, and every entry point resolves
/// through it: CLI, LSP, and MCP sessions bound through client roots or Codex
/// sandbox metadata alike. The cache belongs at the primary root because it is
/// keyed by blob object ID and is therefore valid for every linked worktree of
/// that checkout, and because it sits beside the object database the analyzer
/// must already be able to read. Do not re-derive it per bound root: a private
/// per-worktree database splits the cache in two (a CLI and an MCP session on
/// the same checkout stop seeing each other's work) and costs a full extra copy
/// of the corpus. Scoping a session's *results* to its bound root is the job of
/// reconciliation against that worktree's current oids, not of the file's
/// location. `BIFROST_CACHE_ROOT` keeps that sharing contract while relocating
/// each primary repository to a stable child of one machine-local root.
/// `BIFROST_CACHE_DIR` deliberately overrides both locations with one
/// directory, at the cost of per-root divergence and cross-repository writer
/// contention; the store lives in its [`CACHE_DIR_STORE_SUBDIR`] child, and
/// version-keyed naming applies inside either override too.
///
pub fn cache_dir_path(workspace_root: &Path) -> PathBuf {
    cache_dir_path_with_overrides(
        workspace_root,
        std::env::var_os(CACHE_DIR_ENV).filter(|value| !value.is_empty()),
        std::env::var_os(CACHE_ROOT_ENV).filter(|value| !value.is_empty()),
    )
}

/// Why [`check_cache_dir_guard`] refused or could not decide.
#[derive(Debug)]
pub enum CacheDirGuardError {
    /// The directory resolves under a listed forbidden root.
    Forbidden(std::io::Error),
    /// A listed forbidden root could not be inspected.
    InspectForbiddenRoot(std::io::Error),
    /// The directory itself could not be inspected (not a confirmed match).
    InspectTarget(std::io::Error),
}

impl CacheDirGuardError {
    /// The underlying I/O error, whichever way the guard failed.
    pub fn into_io_error(self) -> std::io::Error {
        match self {
            Self::Forbidden(error)
            | Self::InspectForbiddenRoot(error)
            | Self::InspectTarget(error) => error,
        }
    }
}

impl std::fmt::Display for CacheDirGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden(error)
            | Self::InspectForbiddenRoot(error)
            | Self::InspectTarget(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CacheDirGuardError {}

/// Refuse a generated-cache directory that lies under a root named by
/// [`FORBID_CACHE_UNDER_ENV`]. Succeeds when the variable is unset or empty.
///
/// This is a pure check: it creates nothing and callers keep using the path
/// they passed. Every write entry point treats all errors as refusals; use
/// [`check_cache_dir_guard`] only where an uninspectable target may degrade.
pub fn check_cache_dir_allowed(path: &Path) -> std::io::Result<()> {
    check_cache_dir_guard(path).map_err(CacheDirGuardError::into_io_error)
}

/// [`check_cache_dir_allowed`] with the forbidden roots supplied directly.
#[doc(hidden)]
pub fn check_cache_dir_allowed_under(
    path: &Path,
    forbidden_roots: &[PathBuf],
) -> std::io::Result<()> {
    check_cache_dir_guard_under(path, forbidden_roots).map_err(CacheDirGuardError::into_io_error)
}

/// [`check_cache_dir_allowed`] that tells a confirmed refusal from a failure to
/// inspect the target.
pub fn check_cache_dir_guard(path: &Path) -> std::result::Result<(), CacheDirGuardError> {
    let roots = std::env::var_os(FORBID_CACHE_UNDER_ENV)
        .map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
        .unwrap_or_default();
    check_cache_dir_guard_under(path, &roots)
}

/// [`check_cache_dir_guard`] with the forbidden roots supplied directly.
#[doc(hidden)]
pub fn check_cache_dir_guard_under(
    path: &Path,
    forbidden_roots: &[PathBuf],
) -> std::result::Result<(), CacheDirGuardError> {
    let roots = forbidden_roots
        .iter()
        .filter(|root| !root.as_os_str().is_empty())
        .collect::<Vec<_>>();
    if roots.is_empty() {
        return Ok(());
    }
    let resolved_roots = roots
        .iter()
        .map(|root| resolve_for_cache_guard(root))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(CacheDirGuardError::InspectForbiddenRoot)?;
    let resolved = resolve_for_cache_guard(path).map_err(CacheDirGuardError::InspectTarget)?;
    for resolved_root in resolved_roots {
        if resolved.starts_with(&resolved_root) {
            return Err(CacheDirGuardError::Forbidden(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to open or prepare cache directory {} under forbidden root {} ({})",
                    resolved.display(),
                    resolved_root.display(),
                    FORBID_CACHE_UNDER_ENV
                ),
            )));
        }
    }
    Ok(())
}

/// Absolute, symlink-resolved spelling of `path` whether or not it exists.
///
/// The walk is component by component, resolving every prefix that exists, so a
/// symlink is followed even when a missing component and `..` precede it. A
/// prefix that cannot be inspected (a dangling link, a loop, no permission) is
/// an error: only a prefix that is genuinely absent is kept as spelled.
fn resolve_for_cache_guard(path: &Path) -> std::io::Result<PathBuf> {
    use std::path::Component;
    let mut resolved = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        match component {
            Component::Prefix(prefix) => {
                // Canonicalizing a bare drive prefix (`C:`) resolves the
                // process's drive-relative working directory on Windows.
                resolved.push(prefix.as_os_str());
                continue;
            }
            Component::RootDir => resolved.push(Component::RootDir.as_os_str()),
            Component::CurDir => continue,
            Component::Normal(part) => {
                crate::path_normalization::push_literal_component(&mut resolved, part);
            }
            Component::ParentDir => {
                resolved.pop();
            }
        }
        match resolved.canonicalize() {
            Ok(canonical) => resolved = canonical,
            Err(error) => match std::fs::symlink_metadata(&resolved) {
                Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(error),
            },
        }
    }
    #[cfg(windows)]
    let resolved = crate::path_normalization::NormalizePath::normalize(resolved);
    Ok(resolved)
}

fn cache_dir_path_with_overrides(
    workspace_root: &Path,
    cache_dir: Option<std::ffi::OsString>,
    cache_root: Option<std::ffi::OsString>,
) -> PathBuf {
    if let Some(cache_dir) = cache_dir {
        return PathBuf::from(cache_dir).join(CACHE_DIR_STORE_SUBDIR);
    }
    let repo = discover(workspace_root);
    let primary_root = repo
        .as_ref()
        .and_then(primary_repo_root)
        .unwrap_or_else(|| workspace_root.to_path_buf());
    if let Some(cache_root) = cache_root {
        let canonical_primary = primary_root.canonicalize().unwrap_or(primary_root);
        return PathBuf::from(cache_root).join(cache_repository_key(&canonical_primary));
    }
    match repo {
        Some(_) => default_cache_dir_for_repository(&primary_root),
        None => primary_root.join(PROJECT_DIR_NAME).join(CACHE_SUBDIR_NAME),
    }
}

/// Select once per primary checkout: a running process must not switch stores
/// if its Git index or HEAD changes after an analyzer has opened the cache.
static DEFAULT_CACHE_CHOICES: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();

fn default_cache_dir_for_repository(primary_root: &Path) -> PathBuf {
    let mut choices = DEFAULT_CACHE_CHOICES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("default cache choice mutex poisoned");
    choices
        .entry(primary_root.to_path_buf())
        .or_insert_with(|| {
            let default = primary_root.join(PROJECT_DIR_NAME).join(CACHE_SUBDIR_NAME);
            let probe = Repository::open(primary_root).and_then(|repo| tracked_cache_file(&repo));
            let reason = match probe {
                Ok(None) => return default,
                Ok(Some(path)) => format!("Git tracks cache file {}", primary_root.join(path).display()),
                Err(error) => format!("could not check Git-tracked cache files in {}: {error}", primary_root.display()),
            };
            let (root, temporary) = match platform_cache_root() {
                Some(root) => (root, false),
                None => (std::env::temp_dir().join("bifrost-cache"), true),
            };
            let fallback = root.join(cache_repository_key(primary_root));
            eprintln!(
                "Bifrost {reason}; using {}{} instead. Set BIFROST_CACHE_ROOT to choose a cache location.",
                fallback.display(),
                if temporary { " (temporary cache)" } else { "" }
            );
            fallback
        })
        .clone()
}

fn is_cache_database_name(name: &str) -> bool {
    // These platforms normally use case-insensitive paths, even though Git
    // stores the spelling of each entry.
    let folded = name.to_ascii_lowercase();
    let name = if cfg!(any(windows, target_os = "macos")) {
        folded.as_str()
    } else {
        name
    };
    crate::cache_db::STORE_FILE_SUFFIXES.iter().any(|suffix| {
        name.strip_suffix(suffix).is_some_and(|base| {
            base == crate::cache_db::LEGACY_CACHE_DB_FILE_NAME
                || crate::cache_db::LEGACY_CLEANUP_DB_FILE_NAMES.contains(&base)
                || crate::cache_db::store_file_version(base).is_some()
        })
    })
}

/// Original project directory for a default store relocated by this process.
pub(crate) fn fallback_project_dir(cache_dir: &Path) -> Option<PathBuf> {
    DEFAULT_CACHE_CHOICES
        .get()?
        .lock()
        .expect("default cache choice mutex poisoned")
        .iter()
        .find_map(|(root, chosen)| {
            let project = root.join(PROJECT_DIR_NAME);
            (chosen == cache_dir && *chosen != project.join(CACHE_SUBDIR_NAME)).then_some(project)
        })
}

fn cache_path_component_matches(actual: &str, expected: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        actual.eq_ignore_ascii_case(expected)
    } else {
        actual == expected
    }
}

/// Inspect the physical cache owner's index and committed tree, not a linked
/// worktree's independent index. Old stores can be imported or cleaned up.
fn tracked_cache_file(repo: &Repository) -> std::result::Result<Option<PathBuf>, git2::Error> {
    const PREFIX: &str = ".bifrost/cache/";
    let index = repo.index()?;
    let start = if cfg!(any(windows, target_os = "macos")) {
        // Git's index spelling may differ from the case-insensitive disk path.
        Some(0)
    } else {
        match index.find_prefix(PREFIX) {
            Ok(start) => Some(start),
            Err(error) if error.code() == ErrorCode::NotFound => None,
            Err(error) => return Err(error),
        }
    };
    if let Some(start) = start {
        for position in start..index.len() {
            let Some(entry) = index.get(position) else {
                break;
            };
            let Ok(path) = std::str::from_utf8(&entry.path) else {
                continue;
            };
            let Some(prefix) = path.get(..PREFIX.len()) else {
                if cfg!(any(windows, target_os = "macos")) {
                    continue;
                }
                break;
            };
            if !cache_path_component_matches(prefix, PREFIX) {
                if cfg!(any(windows, target_os = "macos")) {
                    continue;
                }
                break;
            }
            if is_cache_database_name(&path[PREFIX.len()..]) {
                return Ok(Some(PathBuf::from(path)));
            }
        }
    }
    let head = match repo.head() {
        Ok(head) => head,
        Err(error) if matches!(error.code(), ErrorCode::NotFound | ErrorCode::UnbornBranch) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let tree = head.peel_to_tree()?;
    let Some(project) = tree.iter().find(|entry| {
        entry
            .name()
            .is_some_and(|name| cache_path_component_matches(name, ".bifrost"))
    }) else {
        return Ok(None);
    };
    if project.kind() != Some(ObjectType::Tree) {
        return Ok(None);
    }
    let project_name = project.name().expect("matched UTF-8").to_owned();
    let project_tree = project.to_object(repo)?.peel_to_tree()?;
    let Some(directory) = project_tree.iter().find(|entry| {
        entry
            .name()
            .is_some_and(|name| cache_path_component_matches(name, "cache"))
    }) else {
        return Ok(None);
    };
    if directory.kind() != Some(ObjectType::Tree) {
        return Ok(None);
    }
    let directory_name = directory.name().expect("matched UTF-8").to_owned();
    let tree = directory.to_object(repo)?.peel_to_tree()?;
    for entry in &tree {
        if let Some(name) = entry.name()
            && is_cache_database_name(name)
        {
            return Ok(Some(
                PathBuf::from(&project_name)
                    .join(&directory_name)
                    .join(name),
            ));
        }
    }
    Ok(None)
}

/// Resolve the unified cache database path through [`cache_dir_path`].
///
/// The file name carries the schema version this build reads
/// (`crate::cache_db::cache_db_file_name`), so checkouts at different versions
/// share the directory without sharing a file (issue #1589).
pub fn cache_db_path(workspace_root: &Path) -> PathBuf {
    cache_dir_path(workspace_root).join(crate::cache_db::cache_db_file_name())
}

#[cfg(test)]
fn cache_db_path_with_overrides(
    workspace_root: &Path,
    cache_dir: Option<std::ffi::OsString>,
    cache_root: Option<std::ffi::OsString>,
) -> PathBuf {
    cache_dir_path_with_overrides(workspace_root, cache_dir, cache_root)
        .join(crate::cache_db::cache_db_file_name())
}

/// Whether Bifrost itself created `dir` as a store directory, so it may write a
/// self-ignoring `.gitignore` there: the child of `BIFROST_CACHE_DIR`, or a
/// `<name>-<16 hex digits>` child of `BIFROST_CACHE_ROOT`, or a default cache
/// path selected by this process. A directory the user chose, or a direct-API
/// store path, is never owned and never gets a `.gitignore`, because `*` there
/// would hide the user's own files.
pub fn is_bifrost_created_store_dir(dir: &Path) -> bool {
    // The name alone is not enough: a user may own a directory with the same
    // name. The parent must also be the configured override directory.
    if dir.file_name() == Some(std::ffi::OsStr::new(CACHE_DIR_STORE_SUBDIR)) {
        return parent_is_configured(dir, CACHE_DIR_ENV);
    }
    if DEFAULT_CACHE_CHOICES.get().is_some_and(|choices| {
        choices
            .lock()
            .expect("default cache choice mutex poisoned")
            .values()
            .any(|chosen| chosen == dir)
    }) {
        return true;
    }
    is_cache_root_child(dir)
}

/// Whether a run without `BIFROST_CACHE_DIR` keeps its store in `dir` too: a
/// child of the configured `BIFROST_CACHE_ROOT`, or, when that is not set, a
/// default `<repository>/.bifrost/cache`. This follows the precedence of
/// [`cache_dir_path`].
pub fn is_store_dir_without_cache_dir_override(dir: &Path) -> bool {
    if std::env::var_os(CACHE_ROOT_ENV).is_some_and(|value| !value.is_empty()) {
        return is_cache_root_child(dir);
    }
    dir.file_name() == Some(std::ffi::OsStr::new(CACHE_SUBDIR_NAME))
        && dir.parent().and_then(Path::file_name) == Some(std::ffi::OsStr::new(PROJECT_DIR_NAME))
}

/// Whether `dir` is a [`cache_repository_key`] child of the configured
/// `BIFROST_CACHE_ROOT`.
fn is_cache_root_child(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_cache_repository_key)
        && parent_is_configured(dir, CACHE_ROOT_ENV)
}

/// Whether `dir`'s parent is the directory the environment variable `env`
/// names, compared after resolving symlinks.
fn parent_is_configured(dir: &Path, env: &str) -> bool {
    std::env::var_os(env)
        .filter(|value| !value.is_empty())
        .is_some_and(|configured| {
            match (
                dir.parent().map(Path::canonicalize),
                Path::new(&configured).canonicalize(),
            ) {
                (Some(Ok(parent)), Ok(configured)) => parent == configured,
                _ => false,
            }
        })
}

pub use live_store_safe::{diff_tree_to_workdir_with_index, status_file, worktree_statuses};

/// The only place that calls libgit2's work-tree readers (#13703).
///
/// libgit2 opens untracked files for `show_untracked_content`, status and
/// `status_file`, and closing any descriptor on a SQLite `-shm` file drops the
/// process's fcntl locks on it. A store outside a self-ignoring directory can
/// sit in a work tree unignored, so each read first teaches the handle the
/// registered stores' files as in-memory ignore rules (no file is written). The
/// rules are applied immediately before every read, not when the handle opens,
/// because stores open later. `clippy.toml` denies the raw methods elsewhere.
mod live_store_safe {
    use super::Result;
    use git2::{DiffOptions, Repository, Status, StatusOptions, Statuses, Tree};
    use std::path::Path;

    fn hide_open_stores(repo: &Repository) -> Result<()> {
        let Some(workdir) = repo.workdir().and_then(|dir| dir.canonicalize().ok()) else {
            return Ok(());
        };
        // libgit2 appends internal rules without deduplicating them, and this
        // runs before every status or diff on the handle. Bifrost adds no other
        // internal rules, so start from the defaults each time.
        repo.clear_ignore_rules()
            .map_err(|err| format!("unable to reset the internal ignore rules: {err}"))?;
        for file in crate::cache_db::open_store_file_paths() {
            let Ok(relative) = file.strip_prefix(&workdir) else {
                continue;
            };
            // Build the anchored rule from path components, so a separator is
            // never confused with a backslash inside a name on Unix, and every
            // character of a name is matched literally.
            let mut rule = String::new();
            for component in relative.components() {
                let std::path::Component::Normal(name) = component else {
                    panic!(
                        "a canonical store path below the canonical work tree has only \
                         plain components: {}",
                        relative.display()
                    );
                };
                // libgit2 takes a rule as text. A store it cannot name stays
                // visible to status and diff, which is the #13703 defect, so
                // refuse rather than continue unhidden.
                let name = name.to_str().ok_or_else(|| {
                    format!(
                        "unable to hide the open store file {} from git: its path is not valid UTF-8",
                        file.display()
                    )
                })?;
                rule.push('/');
                for ch in name.chars() {
                    if matches!(ch, '*' | '?' | '[' | ']' | '\\' | '!' | '#' | ' ') {
                        rule.push('\\');
                    }
                    rule.push(ch);
                }
            }
            repo.add_ignore_rule(&rule).map_err(|err| {
                format!(
                    "unable to hide the open store file {}: {err}",
                    file.display()
                )
            })?;
        }
        Ok(())
    }

    pub fn worktree_statuses<'repo>(
        repo: &'repo Repository,
        options: Option<&mut StatusOptions>,
    ) -> Result<Statuses<'repo>> {
        hide_open_stores(repo)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "#13703: the live-store-hiding helper"
        )]
        let statuses = repo.statuses(options);
        statuses.map_err(|err| format!("unable to read the work tree status: {err}"))
    }

    pub fn status_file(repo: &Repository, path: &Path) -> Result<Status> {
        hide_open_stores(repo)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "#13703: the live-store-hiding helper"
        )]
        let status = repo.status_file(path);
        status.map_err(|err| format!("unable to read the status of {}: {err}", path.display()))
    }

    pub fn diff_tree_to_workdir_with_index<'repo>(
        repo: &'repo Repository,
        old_tree: Option<&Tree<'_>>,
        options: Option<&mut DiffOptions>,
    ) -> Result<git2::Diff<'repo>> {
        hide_open_stores(repo)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "#13703: the live-store-hiding helper"
        )]
        let diff = repo.diff_tree_to_workdir_with_index(old_tree, options);
        diff.map_err(|err| format!("work-tree diff failed: {err}"))
    }
}

/// Lower-case hex digits of the digest that ends a [`cache_repository_key`].
const CACHE_REPOSITORY_KEY_DIGEST_LEN: usize = 16;

fn cache_repository_key(primary_root: &Path) -> String {
    let digest = hash_domain_bytes(
        b"bifrost-cache-primary-root-v1",
        &platform_path_bytes(primary_root),
    );
    format!(
        "{}-{}",
        readable_path_name(primary_root),
        &lower_hex_string(&digest)[..CACHE_REPOSITORY_KEY_DIGEST_LEN]
    )
}

/// Whether `name` has the shape [`cache_repository_key`] builds:
/// `<readable name>-<lower-case hex digest>`.
fn is_cache_repository_key(name: &str) -> bool {
    name.rsplit_once('-').is_some_and(|(_, digest)| {
        digest.len() == CACHE_REPOSITORY_KEY_DIGEST_LEN
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// The last path component, reduced to characters every supported filesystem
/// accepts in a directory name. Cache keys carry it so a human listing the
/// cache can tell the entries apart; the digest beside it, not this name, is
/// what makes an entry unique.
fn readable_path_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| {
            name.chars()
                .map(|character| {
                    if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                        character
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "workspace".to_string())
}

/// Machine-local cache root for state that no single repository owns.
///
/// `BIFROST_CACHE_ROOT` wins when it is set and non-empty, exactly as it does
/// in [`cache_dir_path`], so one environment variable still relocates every
/// Bifrost cache on the machine. Otherwise this is the platform's conventional
/// per-user cache directory. No platform-directory crate is in this workspace,
/// and these environment variables are the platform contract on each system, so
/// resolve them directly, the way the MCP installer resolves its own
/// directories (`src/mcp_install.rs`).
///
/// A host with no resolvable home directory -- a stripped container, a service
/// account with no `%LOCALAPPDATA%` -- gets `None`. Its caller reports that
/// instead of inventing a location the next process would not find again.
fn machine_cache_root() -> Option<PathBuf> {
    machine_cache_root_with_overrides(
        std::env::var_os(CACHE_ROOT_ENV).filter(|value| !value.is_empty()),
    )
}

/// The machine-local cache root for callers outside this module.
///
/// This is the public form of [`machine_cache_root`], including the
/// `BIFROST_CACHE_ROOT` override. It resolves a location and creates nothing.
pub fn machine_cache_dir() -> Option<PathBuf> {
    machine_cache_root()
}

/// Directory holding downloaded open-pack releases, or `None` when the host has
/// no resolvable cache location.
///
/// This is the single owner of the location: the pack downloader writes here and
/// the workspace walk excludes it, so a workspace rooted at an ancestor of it
/// (for example `$HOME`) never lists cached pack fixtures as source. It is
/// independent of `BIFROST_CACHE_ROOT`: `BIFROST_LAUNCHER_CACHE_DIR` relocates
/// it, otherwise it sits under the platform's per-user cache directory. The path
/// is absolute; this resolves a location and creates nothing.
pub fn default_open_pack_cache_dir() -> Option<PathBuf> {
    let base = match std::env::var_os("BIFROST_LAUNCHER_CACHE_DIR")
        .filter(|value| !value.to_string_lossy().trim().is_empty())
    {
        Some(value) => PathBuf::from(value),
        None => open_pack_platform_cache_base()?,
    };
    let base = if base.is_absolute() {
        base
    } else {
        std::env::current_dir().ok()?.join(base)
    };
    Some(base.join(OPEN_PACK_CACHE_DIRECTORY))
}

const OPEN_PACK_CACHE_DIRECTORY: &str = "open-pack-releases";

// Windows caches under LOCALAPPDATA/Bifrost/AgentPlugin rather than a
// "bifrost-agent" directory, matching the launcher's historic layout.
#[cfg(not(target_os = "windows"))]
const OPEN_PACK_AGENT_DIRECTORY: &str = "bifrost-agent";

#[cfg(target_os = "macos")]
fn open_pack_platform_cache_base() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join("Library")
            .join("Caches")
            .join(OPEN_PACK_AGENT_DIRECTORY)
    })
}

#[cfg(target_os = "windows")]
fn open_pack_platform_cache_base() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join("AppData").join("Local"))
        })
        .map(|root| root.join("Bifrost").join("AgentPlugin"))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn open_pack_platform_cache_base() -> Option<PathBuf> {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .map(|root| root.join(OPEN_PACK_AGENT_DIRECTORY))
}

fn machine_cache_root_with_overrides(cache_root: Option<std::ffi::OsString>) -> Option<PathBuf> {
    match cache_root {
        Some(cache_root) => Some(PathBuf::from(cache_root)),
        None => platform_cache_root(),
    }
}

#[cfg(windows)]
fn platform_cache_root() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(|local_app_data| {
            PathBuf::from(local_app_data)
                .join(MACHINE_CACHE_APP_NAME)
                .join(CACHE_SUBDIR_NAME)
        })
}

#[cfg(target_os = "macos")]
fn platform_cache_root() -> Option<PathBuf> {
    home_dir().map(|home| {
        home.join("Library")
            .join("Caches")
            .join(MACHINE_CACHE_APP_NAME)
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn platform_cache_root() -> Option<PathBuf> {
    match std::env::var_os("XDG_CACHE_HOME").filter(|value| !value.is_empty()) {
        Some(xdg_cache_home) => Some(PathBuf::from(xdg_cache_home).join(MACHINE_CACHE_APP_NAME)),
        None => home_dir().map(|home| home.join(".cache").join(MACHINE_CACHE_APP_NAME)),
    }
}

#[cfg(not(any(unix, windows)))]
fn platform_cache_root() -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Persistence root for a workspace assembled from several repositories.
///
/// Such a workspace owns no repository of its own to hold a cache, and writing
/// into any one member would make that member's database depend on which other
/// folders happened to be open beside it. The database therefore lives at a
/// machine-local location named by the root set itself, so the same folders --
/// opened in any order, by any session -- find the same database and reuse the
/// parse work already in it.
///
/// The name is the first root's directory name, for a human reading the cache,
/// plus a digest over every canonical root path. Distinct root sets get
/// distinct directories; ordering does not matter, because the roots are
/// sorted before hashing. `None` means this machine has no resolvable cache
/// root (see [`machine_cache_root`]).
///
/// This resolves a path and creates nothing. The directory appears when a
/// store opens beneath it, at the location the [`cache_dir_path`] funnel picks
/// for this root -- which is `<dir>/.bifrost/cache` for a non-git directory,
/// and an override's own location when one is set.
pub fn multiroot_persistence_dir(roots: &[PathBuf]) -> Option<PathBuf> {
    multiroot_persistence_dir_under(machine_cache_root(), roots)
}

/// [`multiroot_persistence_dir`] with the machine cache root supplied directly.
///
/// A host that places its own caches, and a test that must not depend on the
/// developer's environment or mutate the process's, passes the root instead of
/// setting `BIFROST_CACHE_ROOT`.
pub fn multiroot_persistence_dir_with_overrides(
    roots: &[PathBuf],
    cache_root: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    multiroot_persistence_dir_under(machine_cache_root_with_overrides(cache_root), roots)
}

fn multiroot_persistence_dir_under(
    cache_root: Option<PathBuf>,
    roots: &[PathBuf],
) -> Option<PathBuf> {
    debug_assert!(
        !roots.is_empty(),
        "a multi-root workspace has at least one root"
    );
    Some(
        cache_root?
            .join(MULTIROOT_SUBDIR_NAME)
            .join(multiroot_key(roots)),
    )
}

fn multiroot_key(roots: &[PathBuf]) -> String {
    let mut roots = roots
        .iter()
        .map(|root| root.canonicalize().unwrap_or_else(|_| root.clone()))
        .collect::<Vec<_>>();
    roots.sort();
    roots.dedup();
    let mut bytes = Vec::new();
    for root in &roots {
        // Length-prefix each path so that no two different root sets can
        // flatten to the same byte stream.
        let path_bytes = platform_path_bytes(root);
        bytes.extend_from_slice(&(path_bytes.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&path_bytes);
    }
    let digest = hash_domain_bytes(b"bifrost-multiroot-roots-v1", &bytes);
    let readable = match roots.first() {
        Some(root) => readable_path_name(root),
        None => "workspace".to_string(),
    };
    format!("{readable}-{}", &lower_hex_string(&digest)[..16])
}

/// Stable machine-local identity of one bound workspace root.
///
/// A cache database is shared by linked worktrees, so workspace-derived rows
/// need the bound root in their identity even though blob-derived rows do not.
/// Hash the canonical platform path bytes rather than storing an absolute path
/// or requiring it to be Unicode.
pub fn workspace_cache_identity(workspace_root: &Path) -> String {
    let canonical = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    lower_hex_string(&hash_domain_bytes(
        b"bifrost-cache-workspace-root-v1",
        &platform_path_bytes(&canonical),
    ))
}

#[cfg(unix)]
fn platform_path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;

    path.as_os_str().as_bytes().to_vec()
}

#[cfg(windows)]
fn platform_path_bytes(path: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt as _;

    path.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[cfg(not(any(unix, windows)))]
fn platform_path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}

#[cfg(any(windows, test))]
fn normalize_windows_symlink_target(text: &str) -> Vec<u8> {
    text.replace('\\', "/").into_bytes()
}

#[cfg(unix)]
fn git_symlink_target_bytes(target: &Path) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt as _;
    Ok(target.as_os_str().as_bytes().to_vec())
}

#[cfg(windows)]
fn git_symlink_target_bytes(target: &Path) -> Result<Vec<u8>> {
    target
        .to_str()
        .map(normalize_windows_symlink_target)
        .ok_or_else(|| "non-UTF-8 symlink target".to_owned())
}

#[cfg(not(any(unix, windows)))]
fn git_symlink_target_bytes(target: &Path) -> Result<Vec<u8>> {
    target
        .to_str()
        .map(|text| text.as_bytes().to_vec())
        .ok_or_else(|| "non-UTF-8 symlink target".to_owned())
}

/// One-scan working-tree identity snapshot: index OIDs with their cached
/// stat data for tracked paths, and the set of dirty (modified, staged, or
/// untracked) paths.
///
/// Callers resolve individual paths against it and hash only the files whose
/// working bytes Git did not record. Building the snapshot reads no file
/// contents, so an unreadable file outside the caller's file set (for example
/// another process's live database under `.bifrost/cache`) cannot fail the
/// scan. Serving an index OID re-checks the file's current stat against the
/// index entry, the same way Git detects worktree edits, so a snapshot taken
/// at startup stays valid for later full-refresh sweeps.
pub struct WorkingTreeIdentity {
    /// The canonical working directory every tracked and dirty path is relative
    /// to.
    workdir: PathBuf,
    tracked: HashMap<String, TrackedIdentity>,
    dirty: HashSet<String>,
    /// Dirty paths Git reported that are not UTF-8. `dirty` holds their lossy
    /// spelling, which names no file; a listing reports these as omissions.
    non_utf8_dirty: Vec<PathBuf>,
    /// Whether the index holds a gitlink. A materialized submodule contributes
    /// its own repository's files and dirty set to a workspace listing, which
    /// this scan does not read.
    has_gitlinks: bool,
    verified_clean_paths: Mutex<HashSet<String>>,
    /// Paths a long-lived caller explicitly reported as changed after this
    /// identity was captured. Their current bytes must be hashed even when an
    /// editor or checkout preserved the size and mtime recorded in the index.
    invalidated_paths: Mutex<HashSet<String>>,
}

/// The filesystem observation a working-tree identity answer is paired with.
///
/// On Unix the stamp carries every field the analyzers and GC compare to
/// detect a swap: device, inode, mode, owner, size, mtime and change time.
/// Elsewhere it carries only `len` and the optional `modified` time; that
/// stamp never proves strict identity, only that the weaker observation did
/// not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkingTreeFileStat {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    unix: WorkingTreeUnixStat,
}

/// The Unix half of [`WorkingTreeFileStat`].
#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkingTreeUnixStat {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    ctime: i64,
    ctime_nsec: i64,
}

impl WorkingTreeFileStat {
    /// Stamp a capability metadata result, as observed through a
    /// [`crate::contained_read::ContainedRoot`].
    pub fn from_cap_metadata(metadata: &cap_std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let unix = {
            use cap_std::fs::MetadataExt;
            WorkingTreeUnixStat {
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        };
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok().map(|time| time.into_std()),
            #[cfg(unix)]
            unix,
        }
    }

    /// Stamp standard metadata, for example from an anchored open handle.
    pub fn from_std_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let unix = {
            use std::os::unix::fs::MetadataExt;
            WorkingTreeUnixStat {
                dev: metadata.dev(),
                ino: metadata.ino(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            }
        };
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            #[cfg(unix)]
            unix,
        }
    }

    /// Whether both filesystem clocks precede the capture by a full
    /// timestamp tick and are outside its wall-clock second. An editor
    /// can restore mtime after changing bytes, so ctime must qualify too.
    pub fn predates_saved_capture(&self, started: std::time::SystemTime) -> bool {
        #[cfg(unix)]
        {
            let Ok(start) = started.duration_since(std::time::UNIX_EPOCH) else {
                return false;
            };
            let Some(modified) = self
                .modified()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            else {
                return false;
            };
            let Ok(seconds) = u64::try_from(self.ctime()) else {
                return false;
            };
            let Ok(nanos) = u32::try_from(self.ctime_nsec()) else {
                return false;
            };
            let changed = Duration::new(seconds, nanos);
            let newest = changed.max(modified);
            newest.as_secs() < start.as_secs()
                && newest < start.saturating_sub(TRUSTED_LOCAL_TIMESTAMP_TICK)
        }
        #[cfg(not(unix))]
        {
            let _ = started;
            false
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn modified(&self) -> Option<std::time::SystemTime> {
        self.modified
    }

    #[cfg(unix)]
    pub fn dev(&self) -> u64 {
        self.unix.dev
    }

    #[cfg(unix)]
    pub fn ino(&self) -> u64 {
        self.unix.ino
    }

    #[cfg(unix)]
    pub fn mode(&self) -> u32 {
        self.unix.mode
    }

    #[cfg(unix)]
    pub fn uid(&self) -> u32 {
        self.unix.uid
    }

    #[cfg(unix)]
    pub fn gid(&self) -> u32 {
        self.unix.gid
    }

    #[cfg(unix)]
    pub fn ctime(&self) -> i64 {
        self.unix.ctime
    }

    #[cfg(unix)]
    pub fn ctime_nsec(&self) -> i64 {
        self.unix.ctime_nsec
    }
}

/// A working-tree OID paired with the filesystem observation used to resolve
/// it. Callers can retain the stamp without taking a second stat pass and
/// decide whether the observation is still current at their boundary.
#[derive(Clone, Debug)]
pub struct WorkingTreeResolution {
    pub oid: Oid,
    pub stat: WorkingTreeFileStat,
}

/// The per-path outcome of a live working-tree identity resolution. An
/// ordinary I/O failure stays an error at the batch boundary; the known
/// exclusions and instabilities are values.
#[derive(Clone, Debug)]
pub enum LiveOidOutcome {
    /// The file's current bytes, hashed or proven clean against the index.
    Resolved(WorkingTreeResolution),
    /// The path names no file in the owning root.
    Absent,
    /// The path is a live cache store file of this process, which is not
    /// source and has no blob identity (#13703).
    OpenStore,
    /// The path resolves outside its owning root; the read was refused.
    Refused(crate::contained_read::ContainedReadRefusal),
    /// The path names a non-regular file (directory, FIFO, socket, device).
    NonRegular,
    /// The file did not hold still for one resolution.
    Unstable,
}

/// One path offered to a batch resolution: its Git index key when the owning
/// root maps into the workdir spelling, and the untouched owning-root-relative
/// path the contained hasher opens.
#[derive(Clone, Debug)]
pub struct WorkingTreePath {
    /// The path as Git's index spells it, or `None` when the owning root does
    /// not map into this snapshot's workdir or the spelling is unrepresentable
    /// (non-UTF-8, or a separator-aliasing backslash). `None` only costs the
    /// clean-index shortcut; the file still hashes through its owning
    /// capability.
    pub index_key: Option<String>,
    /// The path beneath the owning root, never rewritten against the workdir.
    pub owning_relative: PathBuf,
}

/// A working-tree file whose observed stamps did not hold still for one
/// resolution: its length changed under the reader, or the pre-open,
/// opened-handle and post-hash stamps disagree. The resolution layer maps
/// only this typed payload to [`LiveOidOutcome::Unstable`]; unrelated I/O
/// errors propagate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnstableWorkingTreeFile;

impl std::fmt::Display for UnstableWorkingTreeFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("working-tree file changed while it was observed")
    }
}

impl std::error::Error for UnstableWorkingTreeFile {}

impl UnstableWorkingTreeFile {
    fn error() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self)
    }

    /// Whether `error` carries this payload.
    pub fn is(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<UnstableWorkingTreeFile>().is_some())
    }
}

/// Maximum retained distinct skip-worktree boundary nodes. Below this cap, work
/// tracks only the actual boundary count (never more nodes than skip entries),
/// so this limit bounds only retained receipt memory rather than typical reuse.
/// Set to 16,384 so broad file-extension exclusions stay well below the cap as
/// repositories grow; measured unmaterialized-dir/existing-parent counts on a
/// 29,320-file monorepo: docs+fixtures 2/8,705, lockfiles 153/153, test dirs
/// 157/551, markdown 338/387, Cargo.toml 1,088/1,092, JSON 1,635/1,774,
/// expected.txt 3,921/4,001; a 2,920-file service repository: docs+fixtures
/// 1/12, lockfiles 7/7, JSON 38/51, test dirs 100/145; excalidraw (1,455)
/// max 23/39; gin (130) max 7/8.
pub(crate) const MAX_SKIP_WORKTREE_BOUNDARY_WITNESSES: usize = 16_384;

#[cfg(test)]
thread_local! { static SKIP_WITNESS_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_SKIP_WORKTREE_BOUNDARY_WITNESSES) }; }
#[cfg(test)]
pub(crate) struct SkipWorktreeWitnessLimitGuard(usize);
#[cfg(test)]
impl Drop for SkipWorktreeWitnessLimitGuard {
    fn drop(&mut self) {
        SKIP_WITNESS_LIMIT.with(|limit| limit.set(self.0));
    }
}
#[cfg(test)]
pub(crate) fn set_skip_worktree_witness_limit_for_test(
    limit: usize,
) -> SkipWorktreeWitnessLimitGuard {
    SkipWorktreeWitnessLimitGuard(SKIP_WITNESS_LIMIT.with(|value| value.replace(limit)))
}
fn skip_witness_limit() -> usize {
    #[cfg(test)]
    {
        SKIP_WITNESS_LIMIT.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        MAX_SKIP_WORKTREE_BOUNDARY_WITNESSES
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SkipWorktreeUnresolvedKind {
    AncestorSymlink,
    Unreadable,
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SkipWorktreeBoundaryState {
    Absent,
    Directory,
    NonDirectory {
        is_symlink: bool,
        is_regular: bool,
        identity: crate::content_digest::FileIdentity,
    },
}
impl SkipWorktreeBoundaryState {
    pub(crate) fn identity(&self) -> Option<&crate::content_digest::FileIdentity> {
        match self {
            Self::Absent | Self::Directory => None,
            Self::NonDirectory { identity, .. } => Some(identity),
        }
    }
}
#[derive(Clone, Debug)]
pub(crate) struct SkipWorktreeBoundaryWitness {
    workdir: PathBuf,
    root_identity: crate::contained_read::DirectoryIdentity,
    entries: Vec<(PathBuf, SkipWorktreeBoundaryState)>,
    /// Parent directories observed when recording `Absent` or leaf `Directory`
    /// boundaries. Guarded only at receipt capture (`verify_capture`), never on
    /// warm `verify_current` checks, so unrelated sibling churn preserves warm
    /// updates.
    capture_directories: Vec<(PathBuf, crate::content_digest::FileIdentity)>,
}
impl PartialEq for SkipWorktreeBoundaryWitness {
    fn eq(&self, other: &Self) -> bool {
        self.workdir == other.workdir
            && self.root_identity == other.root_identity
            && self.entries == other.entries
    }
}
impl Eq for SkipWorktreeBoundaryWitness {}
impl SkipWorktreeBoundaryWitness {
    pub(crate) fn workdir(&self) -> &Path {
        &self.workdir
    }
    pub(crate) fn root_identity(&self) -> crate::contained_read::DirectoryIdentity {
        self.root_identity
    }
    pub(crate) fn entries(&self) -> &[(PathBuf, SkipWorktreeBoundaryState)] {
        &self.entries
    }
    pub(crate) fn capture_directories(&self) -> &[(PathBuf, crate::content_digest::FileIdentity)] {
        &self.capture_directories
    }
    pub(crate) fn clear_capture_directories(&mut self) {
        self.capture_directories.clear();
        self.capture_directories.shrink_to_fit();
    }
    pub(crate) fn retained_bytes(&self) -> usize {
        self.workdir.capacity()
            + self.entries.capacity() * std::mem::size_of::<(PathBuf, SkipWorktreeBoundaryState)>()
            + self
                .entries
                .iter()
                .map(|(p, _)| p.capacity())
                .sum::<usize>()
            + self.capture_directories.capacity()
                * std::mem::size_of::<(PathBuf, crate::content_digest::FileIdentity)>()
            + self
                .capture_directories
                .iter()
                .map(|(p, _)| p.capacity())
                .sum::<usize>()
    }
    fn open_lookup_root(&self) -> io::Result<Option<crate::contained_read::ContainedRoot>> {
        let root = match crate::contained_read::ContainedRoot::open_for_lookup(&self.workdir) {
            Ok(root) => root,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if root.directory_identity() != self.root_identity {
            return Ok(None);
        }
        Ok(Some(root))
    }
    pub(crate) fn verify_current(&self) -> io::Result<bool> {
        let Some(root) = self.open_lookup_root()? else {
            return Ok(false);
        };
        self.verify_entries(&root)
    }
    pub(crate) fn verify_capture(&self) -> io::Result<bool> {
        use crate::contained_read::ChildComponentProbe;
        let Some(root) = self.open_lookup_root()? else {
            return Ok(false);
        };
        if !self.verify_entries(&root)? {
            return Ok(false);
        }
        for (dir_path, expected) in &self.capture_directories {
            if dir_path.as_os_str().is_empty() {
                if root.dir_file_identity()? != *expected {
                    return Ok(false);
                }
                continue;
            }
            let mut held = None;
            let components: Vec<_> = dir_path.components().collect();
            for (i, part) in components.iter().enumerate() {
                let std::path::Component::Normal(name) = part else {
                    return Ok(false);
                };
                let last = i + 1 == components.len();
                let current = held.as_ref().unwrap_or(&root);
                match current.probe_child_component_for_lookup(name) {
                    ChildComponentProbe::Directory(child) if !last => {
                        held = Some(child);
                    }
                    ChildComponentProbe::Directory(child) => {
                        let identity = match child.dir_file_identity() {
                            Ok(v) => v,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                            Err(e) => return Err(e),
                        };
                        if identity != *expected {
                            return Ok(false);
                        }
                    }
                    ChildComponentProbe::Indeterminate(error) => return Err(error),
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }
    fn verify_entries(&self, root: &crate::contained_read::ContainedRoot) -> io::Result<bool> {
        use crate::contained_read::ChildComponentProbe;
        for (path, expected) in &self.entries {
            if path.as_os_str().is_empty() {
                return Ok(false);
            }
            let mut held = None;
            let components: Vec<_> = path.components().collect();
            for (i, part) in components.iter().enumerate() {
                let std::path::Component::Normal(name) = part else {
                    return Ok(false);
                };
                let last = i + 1 == components.len();
                let current = held.as_ref().unwrap_or(root);
                match current.probe_child_component_for_lookup(name) {
                    ChildComponentProbe::Directory(child) if !last => {
                        held = Some(child);
                    }
                    ChildComponentProbe::Absent
                        if last && matches!(expected, SkipWorktreeBoundaryState::Absent) => {}
                    ChildComponentProbe::Directory(_)
                        if last && matches!(expected, SkipWorktreeBoundaryState::Directory) => {}
                    ChildComponentProbe::NonDirectory {
                        is_symlink,
                        is_regular,
                    } if last => {
                        let identity = match current.child_link_identity(name) {
                            Ok(v) => v,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                            Err(e) => return Err(e),
                        };
                        if (SkipWorktreeBoundaryState::NonDirectory {
                            is_symlink,
                            is_regular,
                            identity,
                        }) != *expected
                        {
                            return Ok(false);
                        }
                    }
                    ChildComponentProbe::Indeterminate(error) => return Err(error),
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }
}
#[derive(Clone, Debug)]
pub(crate) enum SkipWorktreeWitnessCapture {
    None,
    Ready(SkipWorktreeBoundaryWitness),
    ChangedDuringCapture { path: PathBuf },
    Unresolved { path: PathBuf },
    CapExceeded { observed: usize, limit: usize },
}
#[derive(Debug)]
enum SkipWorktreeProbe {
    Present,
    Absent,
    Unresolved {
        blocked_rel: PathBuf,
        kind: SkipWorktreeUnresolvedKind,
        detail: String,
    },
}
fn is_stage0_skip_worktree_entry(entry: &IndexEntry) -> bool {
    entry.mode != 0o160000
        && entry.flags & 0x3000 == 0
        && entry.flags_extended & git2::IndexEntryExtendedFlag::SKIP_WORKTREE.bits() != 0
}

fn absent_skip_worktree_diff_error(path: &str) -> String {
    format!(
        "analyze_diff against the working tree does not yet support absent skip-worktree entry `{path}` (tracked in #13089)"
    )
}

fn changed_skip_worktree_diff_error(detail: &str) -> String {
    format!(
        "analyze_diff against the working tree aborted because skip-worktree state changed during diff capture: {detail} (tracked in #13089)"
    )
}

/// Captures stage-0 non-gitlink `skip-worktree` entries and materialized leaf
/// identities before `diff_tree_to_workdir_with_index`, then verifies before
/// rename detection that the index and skipped entries stayed intact and no
/// skipped entry produced a missing-worktree delta during capture.
pub struct SkipWorktreeDiffGuard {
    index_path: PathBuf,
    index_before: Option<crate::content_digest::FileIdentity>,
    skip_paths: HashSet<Vec<u8>>,
    witness: Option<SkipWorktreeBoundaryWitness>,
}

impl SkipWorktreeDiffGuard {
    pub fn capture(repo: &Repository) -> Result<Self> {
        let raw_workdir = workdir(repo)?;
        let mut index = repo
            .index()
            .map_err(|err| format!("failed to open git index: {err}"))?;
        let index_path = index
            .path()
            .map(Path::to_path_buf)
            .ok_or_else(|| "failed to locate git index file".to_string())?;
        let index_before = crate::analyzer::project::ignore_inputs::index_identity(&index_path)
            .map_err(|err| err.to_string())?;
        index
            .read(true)
            .map_err(|err| format!("failed to read git index: {err}"))?;
        let mut skip_paths = HashSet::new();
        let mut prober = None;
        for entry in index.iter() {
            if !is_stage0_skip_worktree_entry(&entry) {
                continue;
            }
            #[cfg(unix)]
            let rel = bytes_to_path(&entry.path);
            #[cfg(not(unix))]
            let rel = PathBuf::from(index_path_to_string(&entry)?);
            let active = match prober.as_mut() {
                Some(active) => active,
                None => {
                    let canonical = raw_workdir.canonicalize().map_err(|err| err.to_string())?;
                    prober.insert(
                        SkipWorktreeProber::new(&canonical, true).map_err(|err| err.to_string())?,
                    )
                }
            };
            match active.probe_path(&rel) {
                SkipWorktreeProbe::Absent => {
                    let display = String::from_utf8_lossy(&entry.path);
                    return Err(absent_skip_worktree_diff_error(&display));
                }
                SkipWorktreeProbe::Unresolved { detail, .. } => return Err(detail),
                SkipWorktreeProbe::Present => {
                    skip_paths.insert(entry.path);
                }
            }
        }
        let witness = match prober.map(SkipWorktreeProber::finish) {
            None => None,
            Some(SkipWorktreeWitnessCapture::Ready(witness)) => Some(witness),
            Some(SkipWorktreeWitnessCapture::ChangedDuringCapture { path }) => {
                return Err(changed_skip_worktree_diff_error(
                    &crate::path_utils::workspace_relative_slash_path(&path),
                ));
            }
            Some(SkipWorktreeWitnessCapture::Unresolved { path }) => {
                return Err(format!(
                    "skip-worktree path could not be verified: {}",
                    crate::path_utils::workspace_relative_slash_path(&path)
                ));
            }
            Some(SkipWorktreeWitnessCapture::CapExceeded { observed, limit }) => {
                return Err(format!(
                    "analyze_diff against the working tree cannot certify more than {limit} materialized skip-worktree entries (observed at least {observed}; tracked in #13089)"
                ));
            }
            Some(SkipWorktreeWitnessCapture::None) => {
                unreachable!("recording SkipWorktreeProber always produces a witness or failure")
            }
        };
        let index_after_read = crate::analyzer::project::ignore_inputs::index_identity(&index_path)
            .map_err(|err| err.to_string())?;
        if index_after_read != index_before {
            return Err(changed_skip_worktree_diff_error("git index modified"));
        }
        Ok(Self {
            index_path,
            index_before,
            skip_paths,
            witness,
        })
    }

    pub fn verify(self, repo: &Repository, diff: &git2::Diff<'_>) -> Result<()> {
        let mut index = repo
            .index()
            .map_err(|err| format!("failed to open git index: {err}"))?;
        if index.path() != Some(self.index_path.as_path()) {
            return Err(changed_skip_worktree_diff_error("git index path changed"));
        }
        let index_before_post =
            crate::analyzer::project::ignore_inputs::index_identity(&self.index_path)
                .map_err(|err| err.to_string())?;
        if index_before_post != self.index_before {
            return Err(changed_skip_worktree_diff_error("git index modified"));
        }
        index
            .read(true)
            .map_err(|err| format!("failed to read git index: {err}"))?;
        let index_after = crate::analyzer::project::ignore_inputs::index_identity(&self.index_path)
            .map_err(|err| err.to_string())?;
        if index_after != self.index_before {
            return Err(changed_skip_worktree_diff_error("git index modified"));
        }
        let post_skip: HashSet<Vec<u8>> = index
            .iter()
            .filter(is_stage0_skip_worktree_entry)
            .map(|entry| entry.path)
            .collect();
        if post_skip != self.skip_paths {
            return Err(changed_skip_worktree_diff_error(
                "skip-worktree index entries changed",
            ));
        }
        if let Some(witness) = self.witness {
            let mut present_new_skip_paths: HashSet<&[u8]> = HashSet::new();
            let mut removed_skip_paths: Vec<&[u8]> = Vec::new();
            for delta in diff.deltas() {
                let old_file = delta.old_file();
                let new_file = delta.new_file();
                let old_bytes = old_file.path_bytes();
                let new_bytes = new_file.path_bytes();
                let new_materialized = delta.status() != git2::Delta::Deleted
                    && new_file.exists()
                    && !matches!(
                        new_file.mode(),
                        git2::FileMode::Unreadable | git2::FileMode::Tree
                    );
                if let Some(key) = new_bytes.and_then(|bytes| self.skip_paths.get(bytes)) {
                    if new_materialized {
                        present_new_skip_paths.insert(key.as_slice());
                    } else if delta.status() == git2::Delta::Deleted {
                        removed_skip_paths.push(key.as_slice());
                    } else {
                        let display = String::from_utf8_lossy(key);
                        return Err(absent_skip_worktree_diff_error(&display));
                    }
                }
                if let Some(key) = old_bytes.and_then(|bytes| self.skip_paths.get(bytes))
                    && (delta.status() == git2::Delta::Deleted || new_bytes != old_bytes)
                {
                    removed_skip_paths.push(key.as_slice());
                }
            }
            for path_bytes in removed_skip_paths {
                if !present_new_skip_paths.contains(path_bytes) {
                    let display = String::from_utf8_lossy(path_bytes);
                    return Err(absent_skip_worktree_diff_error(&display));
                }
            }
            if !witness.verify_current().map_err(|err| err.to_string())? {
                return Err(changed_skip_worktree_diff_error(
                    "materialized skip-worktree entry changed or disappeared",
                ));
            }
        }
        Ok(())
    }
}

enum WitnessRecorder {
    Disabled,
    Recording {
        entries: std::collections::BTreeMap<PathBuf, SkipWorktreeBoundaryState>,
        capture_directories:
            std::collections::BTreeMap<PathBuf, crate::content_digest::FileIdentity>,
    },
    Failed(SkipWorktreeWitnessCapture),
}

struct SkipWorktreeProber {
    workdir: PathBuf,
    root: crate::contained_read::ContainedRoot,
    recorder: WitnessRecorder,
}
impl SkipWorktreeProber {
    fn new(workdir: &Path, record: bool) -> io::Result<Self> {
        Ok(Self {
            workdir: workdir.to_path_buf(),
            root: crate::contained_read::ContainedRoot::open_for_lookup(workdir)?,
            recorder: if record {
                WitnessRecorder::Recording {
                    entries: Default::default(),
                    capture_directories: Default::default(),
                }
            } else {
                WitnessRecorder::Disabled
            },
        })
    }
    fn is_recording(&self) -> bool {
        matches!(self.recorder, WitnessRecorder::Recording { .. })
    }
    fn fail_witness(&mut self, failure: SkipWorktreeWitnessCapture) {
        self.recorder = WitnessRecorder::Failed(failure);
    }
    fn mark_unresolved(
        &mut self,
        path: &Path,
        kind: SkipWorktreeUnresolvedKind,
        detail: String,
    ) -> SkipWorktreeProbe {
        if matches!(
            self.recorder,
            WitnessRecorder::Recording { .. }
                | WitnessRecorder::Failed(
                    SkipWorktreeWitnessCapture::CapExceeded { .. }
                        | SkipWorktreeWitnessCapture::ChangedDuringCapture { .. }
                )
        ) {
            self.fail_witness(SkipWorktreeWitnessCapture::Unresolved {
                path: path.to_path_buf(),
            });
        }
        SkipWorktreeProbe::Unresolved {
            blocked_rel: path.to_path_buf(),
            kind,
            detail,
        }
    }
    fn record(&mut self, path: PathBuf, state: SkipWorktreeBoundaryState) {
        let WitnessRecorder::Recording { entries, .. } = &mut self.recorder else {
            return;
        };
        if let Some(old) = entries.get(&path) {
            if *old != state {
                self.fail_witness(SkipWorktreeWitnessCapture::ChangedDuringCapture { path });
            }
        } else if entries.len() >= skip_witness_limit() {
            let limit = skip_witness_limit();
            self.fail_witness(SkipWorktreeWitnessCapture::CapExceeded {
                observed: limit + 1,
                limit,
            });
        } else {
            entries.insert(path, state);
        }
    }
    fn record_capture_directory(
        &mut self,
        dir_path: PathBuf,
        identity: crate::content_digest::FileIdentity,
    ) {
        let WitnessRecorder::Recording {
            capture_directories,
            ..
        } = &mut self.recorder
        else {
            return;
        };
        if let Some(old) = capture_directories.get(&dir_path) {
            if *old != identity {
                self.fail_witness(SkipWorktreeWitnessCapture::ChangedDuringCapture {
                    path: dir_path,
                });
            }
        } else {
            capture_directories.insert(dir_path, identity);
        }
    }
    fn finish(self) -> SkipWorktreeWitnessCapture {
        match self.recorder {
            WitnessRecorder::Disabled => SkipWorktreeWitnessCapture::None,
            WitnessRecorder::Failed(failure) => failure,
            WitnessRecorder::Recording {
                entries,
                capture_directories,
            } => SkipWorktreeWitnessCapture::Ready(SkipWorktreeBoundaryWitness {
                workdir: self.workdir,
                root_identity: self.root.directory_identity(),
                entries: entries.into_iter().collect(),
                capture_directories: capture_directories.into_iter().collect(),
            }),
        }
    }
    fn probe_path(&mut self, rel: &Path) -> SkipWorktreeProbe {
        use crate::contained_read::ChildComponentProbe;
        let parts: Vec<_> = rel
            .components()
            .map(|part| match part {
                std::path::Component::Normal(name) => Some(name.to_os_string()),
                _ => None,
            })
            .collect();
        if parts.is_empty() || parts.iter().any(Option::is_none) {
            return self.mark_unresolved(
                rel,
                SkipWorktreeUnresolvedKind::Unreadable,
                format!("invalid skip-worktree path {}", rel.display()),
            );
        }
        let parts: Vec<_> = parts.into_iter().flatten().collect();
        let parents = &parts[..parts.len() - 1];
        let mut current = PathBuf::new();
        let mut held = None;
        for name in parents {
            let parent = held.as_ref().unwrap_or(&self.root);
            let child = parent.probe_child_component_for_lookup(name);
            let mut next = current.clone();
            next.push(name);
            match child {
                ChildComponentProbe::Directory(child) => {
                    held = Some(child);
                    current = next;
                }
                ChildComponentProbe::Absent => {
                    if !self.is_recording() {
                        return SkipWorktreeProbe::Absent;
                    }
                    match parent.dir_file_identity() {
                        Ok(id) => {
                            self.record(next, SkipWorktreeBoundaryState::Absent);
                            self.record_capture_directory(current, id);
                        }
                        Err(e) => {
                            return self.mark_unresolved(
                                &next,
                                SkipWorktreeUnresolvedKind::Unreadable,
                                e.to_string(),
                            );
                        }
                    }
                    return SkipWorktreeProbe::Absent;
                }
                ChildComponentProbe::NonDirectory {
                    is_symlink,
                    is_regular,
                } => {
                    if !self.is_recording() {
                        return if is_symlink {
                            self.mark_unresolved(
                                &next,
                                SkipWorktreeUnresolvedKind::AncestorSymlink,
                                format!("skip-worktree ancestor is a symlink: {}", next.display()),
                            )
                        } else {
                            SkipWorktreeProbe::Absent
                        };
                    }
                    match parent.child_link_identity(name) {
                        Ok(identity) => self.record(
                            next.clone(),
                            SkipWorktreeBoundaryState::NonDirectory {
                                is_symlink,
                                is_regular,
                                identity,
                            },
                        ),
                        Err(e) => {
                            return self.mark_unresolved(
                                &next,
                                SkipWorktreeUnresolvedKind::Unreadable,
                                e.to_string(),
                            );
                        }
                    }
                    if is_symlink {
                        return self.mark_unresolved(
                            &next,
                            SkipWorktreeUnresolvedKind::AncestorSymlink,
                            format!("skip-worktree ancestor is a symlink: {}", next.display()),
                        );
                    }
                    return SkipWorktreeProbe::Absent;
                }
                ChildComponentProbe::Refused => {
                    return self.mark_unresolved(
                        &next,
                        SkipWorktreeUnresolvedKind::Unreadable,
                        format!("skip-worktree path refused: {}", next.display()),
                    );
                }
                #[cfg(target_os = "linux")]
                ChildComponentProbe::Indeterminate(e)
                    if e.kind() == io::ErrorKind::PermissionDenied =>
                {
                    // The parent was opened with O_PATH, which needs no
                    // permission on the parent itself. Its search permission is
                    // checked when looking up a child, so this denial means the
                    // held directory's entries are unknown, not just `next`.
                    return self.mark_unresolved(
                        &current,
                        SkipWorktreeUnresolvedKind::Unreadable,
                        e.to_string(),
                    );
                }
                ChildComponentProbe::Indeterminate(e) => {
                    return self.mark_unresolved(
                        &next,
                        SkipWorktreeUnresolvedKind::Unreadable,
                        e.to_string(),
                    );
                }
            }
        }
        let name = parts.last().expect("nonempty");
        let parent = held.as_ref().unwrap_or(&self.root);
        match parent.probe_child_component_for_lookup(name) {
            ChildComponentProbe::Directory(_) => {
                if !self.is_recording() {
                    SkipWorktreeProbe::Absent
                } else {
                    match parent.dir_file_identity() {
                        Ok(id) => {
                            self.record(rel.to_path_buf(), SkipWorktreeBoundaryState::Directory);
                            self.record_capture_directory(current, id);
                            SkipWorktreeProbe::Absent
                        }
                        Err(e) => self.mark_unresolved(
                            rel,
                            SkipWorktreeUnresolvedKind::Unreadable,
                            e.to_string(),
                        ),
                    }
                }
            }
            ChildComponentProbe::Absent => {
                if !self.is_recording() {
                    SkipWorktreeProbe::Absent
                } else {
                    match parent.dir_file_identity() {
                        Ok(id) => {
                            self.record(rel.to_path_buf(), SkipWorktreeBoundaryState::Absent);
                            self.record_capture_directory(current, id);
                            SkipWorktreeProbe::Absent
                        }
                        Err(e) => self.mark_unresolved(
                            rel,
                            SkipWorktreeUnresolvedKind::Unreadable,
                            e.to_string(),
                        ),
                    }
                }
            }
            ChildComponentProbe::NonDirectory {
                is_symlink,
                is_regular,
            } => {
                if !self.is_recording() {
                    if is_symlink || is_regular {
                        SkipWorktreeProbe::Present
                    } else {
                        SkipWorktreeProbe::Absent
                    }
                } else {
                    match parent.child_link_identity(name) {
                        Ok(identity) => {
                            self.record(
                                rel.to_path_buf(),
                                SkipWorktreeBoundaryState::NonDirectory {
                                    is_symlink,
                                    is_regular,
                                    identity,
                                },
                            );
                            if is_symlink || is_regular {
                                SkipWorktreeProbe::Present
                            } else {
                                SkipWorktreeProbe::Absent
                            }
                        }
                        Err(e) => self.mark_unresolved(
                            rel,
                            SkipWorktreeUnresolvedKind::Unreadable,
                            e.to_string(),
                        ),
                    }
                }
            }
            ChildComponentProbe::Refused => self.mark_unresolved(
                rel,
                SkipWorktreeUnresolvedKind::Unreadable,
                format!("skip-worktree path refused: {}", rel.display()),
            ),
            #[cfg(target_os = "linux")]
            ChildComponentProbe::Indeterminate(e)
                if e.kind() == io::ErrorKind::PermissionDenied =>
            {
                self.mark_unresolved(
                    &current,
                    SkipWorktreeUnresolvedKind::Unreadable,
                    e.to_string(),
                )
            }
            ChildComponentProbe::Indeterminate(e) => {
                self.mark_unresolved(rel, SkipWorktreeUnresolvedKind::Unreadable, e.to_string())
            }
        }
    }
}

struct TrackedIdentity {
    oid: Oid,
    /// The index entry's mode. A symbolic link's entry names the link text,
    /// while a by-path read follows the link, so it is never stat-clean.
    mode: u32,
    /// The entry is assume-unchanged or skip-worktree: `git status` does not
    /// check it, so its absence from the dirty set proves nothing.
    unchecked: bool,
    skip_worktree: bool,
    file_size: u32,
    mtime_seconds: i32,
    mtime_nanoseconds: u32,
    /// The change time the index recorded, which GC liveness checks
    /// ([`change_time_matches`]) as Git does by default (`core.trustctime`).
    #[cfg(unix)]
    ctime_seconds: i32,
    #[cfg(unix)]
    ctime_nanoseconds: u32,
    /// The inode the index recorded (Git keeps its low 32 bits). A same-size
    /// file renamed into place can carry matching timestamps but not this.
    #[cfg(unix)]
    inode: u32,
}

impl WorkingTreeIdentity {
    /// The canonical, normalized working directory this snapshot's paths are
    /// relative to. It is spelled the way
    /// [`crate::analyzer::project::collect_workspace_files`] spells a workdir,
    /// so a root selected through that spelling strips against it on every
    /// platform, including a Windows verbatim (`\\?\`) canonical path.
    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    /// The current worktree paths under `subtree`, from this snapshot's index
    /// and dirty sets, with every dirty path Git could not decode (unscoped: a
    /// caller keeps the ones under its root).
    ///
    /// This is the membership [`working_tree_paths_with_non_utf8`] computes,
    /// without another `git status`: the snapshot already observed which
    /// tracked paths disappeared and which untracked paths exist, and
    /// [`Self::invalidate_paths`] adds every path a caller later reported as
    /// changed. A dirty or invalidated path still costs one stat, so a file
    /// created, removed or renamed since the scan is classified from the
    /// filesystem rather than from stale state.
    ///
    /// `None` means the snapshot cannot reproduce that membership: it holds a
    /// gitlink, whose materialized submodule contributes its own repository's
    /// files and dirty set.
    pub fn working_tree_paths(
        &self,
        subtree: Option<&str>,
        owned: Option<&crate::analyzer::project::AnalyzerOwnedPaths>,
    ) -> Result<Option<(HashSet<String>, Vec<PathBuf>)>> {
        if self.has_gitlinks {
            return Ok(None);
        }
        let mut dirty = self.dirty.clone();
        dirty.extend(
            self.invalidated_paths
                .lock()
                .expect("working-tree identity invalidation mutex poisoned")
                .iter()
                .cloned(),
        );
        let mut paths = HashSet::new();
        let mut prober = None;
        listed_git_paths(
            self.tracked.keys().map(String::as_str),
            &dirty,
            |rel| self.tracked.contains_key(rel),
            &self.workdir,
            "",
            subtree,
            |_| Ok(true),
            |rel| {
                if !self
                    .tracked
                    .get(rel)
                    .is_some_and(|entry| entry.skip_worktree)
                {
                    return Ok(None);
                }
                if owned.is_some_and(|owned| owned.contains(&self.workdir.join(rel))) {
                    return Ok(Some(false));
                }
                if prober.is_none() {
                    prober = Some(
                        SkipWorktreeProber::new(&self.workdir, false).map_err(|e| e.to_string())?,
                    );
                }
                match prober
                    .as_mut()
                    .expect("initialized")
                    .probe_path(Path::new(rel))
                {
                    SkipWorktreeProbe::Present => Ok(Some(true)),
                    SkipWorktreeProbe::Absent => Ok(Some(false)),
                    SkipWorktreeProbe::Unresolved { detail, .. } => Err(detail),
                }
            },
            &mut paths,
        )?;
        Ok(Some((paths, self.non_utf8_dirty.clone())))
    }

    /// Stop serving this snapshot's index identity for explicitly changed paths.
    ///
    /// Invalidations last for the lifetime of this repository-wide snapshot.
    /// A later resolution hashes the visible bytes for these paths; replacing
    /// the snapshot after a full refresh makes the current Git index eligible
    /// again. Unnamed paths retain the clean-index fast path.
    pub fn invalidate_paths(&self, rel_paths: impl IntoIterator<Item = String>) {
        self.invalidated_paths
            .lock()
            .expect("working-tree identity invalidation mutex poisoned")
            .extend(rel_paths);
    }

    /// Index OID for `rel` when the file at `abs_path` still carries the
    /// bytes Git recorded: the path was clean at scan time and its current
    /// size, mtime, change time and inode match the index entry's cached
    /// stat. Dirty, untracked, ignored, and since-edited paths return `None`;
    /// their identity is the hash of the visible working bytes.
    #[cfg(test)]
    pub fn clean_index_oid(&self, repo: &Repository, rel: &str, abs_path: &Path) -> Option<Oid> {
        let stat = WorkingTreeFileStat::from_std_metadata(&std::fs::metadata(abs_path).ok()?);
        let tracked = self.stat_clean_entry(rel, &stat)?;

        if self
            .verified_clean_paths
            .lock()
            .expect("working-tree identity verification mutex poisoned")
            .contains(rel)
        {
            return Some(tracked.oid);
        }

        // Git can keep a transformed worktree clean while the index OID still
        // names the canonical blob. Hash those bytes instead of serving the
        // canonical OID. A line-ending conversion changes the worktree size,
        // while other filters need the attribute guard below.
        if canonical_blob_size(repo, tracked.oid) != Some(stat.len())
            || has_content_transform(repo, Path::new(rel))
        {
            return None;
        }
        self.verified_clean_paths
            .lock()
            .expect("working-tree identity verification mutex poisoned")
            .insert(rel.to_string());
        Some(tracked.oid)
    }

    /// The index OID this scan recorded for `rel` when the path was clean at
    /// scan time and the file at `abs_path` still carries the stat the index
    /// entry cached.
    ///
    /// This is [`Self::clean_index_oid`] without its per-path content-transform
    /// verdict, so the caller owes that verdict itself; a production caller
    /// that wants a whole path set at once uses
    /// [`Self::untransformed_clean_oids`], which batches the verdicts.
    #[cfg(test)]
    pub fn stat_clean_index_oid(&self, rel: &str, abs_path: &Path) -> Option<Oid> {
        let stat = WorkingTreeFileStat::from_std_metadata(&std::fs::metadata(abs_path).ok()?);
        self.stat_clean_entry(rel, &stat).map(|tracked| tracked.oid)
    }

    /// Resolve a batch of paths beneath one owning root, aligned 1:1 with
    /// `paths`. Clean tracked paths use one batched object-database size
    /// lookup instead of opening the ODB once per path. Known exclusions are
    /// per-path outcomes; an ordinary I/O failure aborts the batch with the
    /// path named.
    pub fn resolve_with_metadata(
        &self,
        repo: &Repository,
        root: &crate::contained_read::ContainedRoot,
        paths: &[WorkingTreePath],
    ) -> Result<Vec<LiveOidOutcome>> {
        // Initial contained stat per path: classify the typed outcomes and
        // keep the regular files for the clean/dirty decision.
        let mut initial: Vec<Option<(WorkingTreeFileStat, cap_std::fs::Metadata)>> =
            Vec::with_capacity(paths.len());
        let mut outcomes: Vec<Option<LiveOidOutcome>> = Vec::with_capacity(paths.len());
        for path in paths {
            let rel = &path.owning_relative;
            match root.metadata(rel) {
                Ok(metadata) if metadata.is_file() => {
                    initial.push(Some((
                        WorkingTreeFileStat::from_cap_metadata(&metadata),
                        metadata,
                    )));
                    outcomes.push(None);
                }
                Ok(_) => {
                    initial.push(None);
                    outcomes.push(Some(LiveOidOutcome::NonRegular));
                }
                Err(error) => {
                    initial.push(None);
                    if let Some(refusal) = crate::contained_read::refusal(&error) {
                        outcomes.push(Some(LiveOidOutcome::Refused(refusal.clone())));
                    } else if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) {
                        outcomes.push(Some(LiveOidOutcome::Absent));
                    } else {
                        return Err(format!("stat {}: {error}", rel.display()));
                    }
                }
            }
        }
        // D-4a: the registered open stores exclude a path from the clean
        // route exactly as the dirty fallback excludes it, before any index
        // OID is offered.
        {
            let guard = crate::cache_db::open_store_read_guard();
            for (index, path) in paths.iter().enumerate() {
                let Some((_, metadata)) = &initial[index] else {
                    continue;
                };
                if guard.is_open_store_metadata(root, &path.owning_relative, metadata) {
                    outcomes[index] = Some(LiveOidOutcome::OpenStore);
                    initial[index] = None;
                }
            }
        }
        // Clean candidates. Pin D2: the final component must be a regular
        // file under the contained root, not a symbolic link, so a contained
        // alias cannot spoof a regular file's clean stat.
        let mut clean_candidates: HashMap<usize, Oid> = HashMap::new();
        for (index, path) in paths.iter().enumerate() {
            let Some((stat, _)) = &initial[index] else {
                continue;
            };
            let Some(index_key) = path.index_key.as_deref() else {
                continue;
            };
            let not_a_link = root
                .symlink_metadata(&path.owning_relative)
                .is_ok_and(|metadata| !metadata.file_type().is_symlink());
            if !not_a_link {
                continue;
            }
            if let Some(tracked) = self.stat_clean_entry(index_key, stat) {
                clean_candidates.insert(index, tracked.oid);
            }
        }
        let blob_sizes = canonical_blob_sizes(repo, clean_candidates.values().copied());
        let mut clean_oids: Vec<Option<Oid>> = vec![None; paths.len()];
        for (index, oid) in &clean_candidates {
            let (stat, _) = initial[*index]
                .as_ref()
                .expect("clean candidates kept their stat");
            let index_key = paths[*index]
                .index_key
                .as_deref()
                .expect("clean candidates have an index key");
            // The verified set records the transform verdict only: it never
            // weakens the transform check itself, and the OpenStore exclusion
            // and post-stat below run for verified and unverified paths alike.
            let verified = self
                .verified_clean_paths
                .lock()
                .expect("working-tree identity verification mutex poisoned")
                .contains(index_key);
            let same_size = blob_sizes.get(oid).copied().flatten() == Some(stat.len());
            let untransformed = !has_content_transform(repo, Path::new(index_key));
            if verified || (same_size && untransformed) {
                self.verified_clean_paths
                    .lock()
                    .expect("working-tree identity verification mutex poisoned")
                    .insert(index_key.to_string());
                clean_oids[*index] = Some(*oid);
            }
        }
        for (index, path) in paths.iter().enumerate() {
            if outcomes[index].is_some() {
                continue;
            }
            let Some((pre_stat, _)) = &initial[index] else {
                continue;
            };
            let rel = &path.owning_relative;
            if let Some(oid) = clean_oids[index] {
                // The clean offer holds only if the file observed after the
                // ODB and attribute answers is the file the initial stat saw,
                // and is still not a live store. A post-stat refusal takes
                // precedence over the clean offer; a moved, swapped or
                // missing file is unstable, never clean.
                #[cfg(any(test, feature = "test-support"))]
                BEFORE_POST_STAT.with(|hook| {
                    if let Some(hook) = hook.borrow_mut().take() {
                        hook();
                    }
                });
                let guard = crate::cache_db::open_store_read_guard();
                outcomes[index] = Some(match root.metadata(rel) {
                    Ok(post_metadata) if post_metadata.is_file() => {
                        if guard.is_open_store_metadata(root, rel, &post_metadata) {
                            LiveOidOutcome::OpenStore
                        } else {
                            let post_stat = WorkingTreeFileStat::from_cap_metadata(&post_metadata);
                            if &post_stat == pre_stat {
                                LiveOidOutcome::Resolved(WorkingTreeResolution {
                                    oid,
                                    stat: post_stat,
                                })
                            } else {
                                LiveOidOutcome::Unstable
                            }
                        }
                    }
                    Ok(_) => LiveOidOutcome::Unstable,
                    Err(error) => {
                        if let Some(refusal) = crate::contained_read::refusal(&error) {
                            LiveOidOutcome::Refused(refusal.clone())
                        } else {
                            LiveOidOutcome::Unstable
                        }
                    }
                });
                drop(guard);
                continue;
            }
            // Dirty fallback: hash the visible bytes through the contained
            // hasher.
            match contained_working_tree_file_outcome(root, rel) {
                Ok(outcome) => outcomes[index] = Some(outcome),
                Err(error) => return Err(format!("hashing {}: {error}", rel.display())),
            }
        }
        Ok(outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every path was classified"))
            .collect())
    }

    /// The index OID of every path in `rel_paths` whose working bytes are the
    /// bytes Git recorded, without reading any file: the path is stat-clean
    /// against this snapshot, its canonical blob size matches the file (which
    /// rules out line-ending conversion), and no content-transforming attribute
    /// applies. One `git check-attr` process answers the attributes for the
    /// whole batch, instead of one libgit2 lookup per path (issue #1904's 55 s
    /// of CPU on Firefox). Other paths are absent: their identity is the hash
    /// of their visible bytes, which the caller computes.
    ///
    /// `index_written` is the mtime of the index file this snapshot was read
    /// from, observed before the snapshot. Git's racy-entry rule applies: an
    /// entry whose recorded timestamps are not older than it was recorded in
    /// the last clock tick before the index was written, and a later same-size
    /// edit in that tick can keep every timestamp, so such entries are hashed.
    pub fn untransformed_clean_oids<'a>(
        &self,
        repo: &Repository,
        root: &crate::contained_read::ContainedRoot,
        rel_paths: impl Iterator<Item = &'a str>,
        index_written: Duration,
    ) -> Result<HashMap<String, Oid>> {
        Ok(self
            .untransformed_clean_resolutions(repo, root, rel_paths, index_written)?
            .into_iter()
            .map(|(path, resolution)| (path, resolution.oid))
            .collect())
    }

    /// The clean OIDs together with the exact filesystem observations that
    /// certified them. Consumers can use the same observation for file mode.
    pub fn untransformed_clean_resolutions<'a>(
        &self,
        repo: &Repository,
        root: &crate::contained_read::ContainedRoot,
        rel_paths: impl Iterator<Item = &'a str>,
        index_written: Duration,
    ) -> Result<HashMap<String, WorkingTreeResolution>> {
        // Without a comparable change time no file qualifies (see
        // `change_time_matches`); skip the per-file stat pass.
        if cfg!(not(unix)) {
            return Ok(HashMap::new());
        }
        let workdir = workdir(repo)?;
        // Stat reports timestamp precision, not the update granularity. The
        // shortcut only trusts files, and only an index, on the allowlisted
        // local file systems, whose timestamps all come from the kernel's
        // coarse clock: one tick is at most a jiffy (10 ms at HZ=100). The
        // window allows ten times that. The shared digest code's 2 s allows for
        // FAT, which is never trusted here; with it, a checkout that writes its
        // files and index within two seconds would be rehashed on every
        // collection, since Bifrost never rewrites the index.
        let racy_cutoff = index_written.saturating_sub(TRUSTED_LOCAL_TIMESTAMP_TICK);
        let candidates: Vec<(String, Oid, WorkingTreeFileStat)> = rel_paths
            .filter_map(|rel| {
                let rel_path = Path::new(rel);
                // Contained initial stat: a path that escapes, is absent or is
                // not a regular file gets no clean offer; the dirty pass
                // classifies it.
                let metadata = root.metadata(rel_path).ok()?;
                if !metadata.is_file() {
                    return None;
                }
                // D-4a: a live cache store file is never source, on the clean
                // route exactly as on the dirty one.
                {
                    let guard = crate::cache_db::open_store_read_guard();
                    if guard.is_open_store_metadata(root, rel_path, &metadata) {
                        return None;
                    }
                }
                // Pin D2: a contained alias must not spoof a regular file's
                // clean stat.
                if root
                    .symlink_metadata(rel_path)
                    .ok()?
                    .file_type()
                    .is_symlink()
                {
                    return None;
                }
                let stat = WorkingTreeFileStat::from_cap_metadata(&metadata);
                let tracked = self.stat_clean_entry(rel, &stat)?;
                // A network file system can serve cached stat data after
                // another client changed the file; only a trusted local file
                // system's metadata proves the bytes unchanged (the same test
                // metadata-based digest reuse applies, per path, since a path
                // can cross a mount boundary).
                (recorded_before(tracked, racy_cutoff)
                    && crate::content_digest::contained_on_trusted_local_file_system(
                        root, rel_path, &stat,
                    ))
                .then_some((rel.to_string(), tracked.oid, stat))
            })
            .collect();
        let blob_sizes = canonical_blob_sizes(repo, candidates.iter().map(|(_, oid, _)| *oid));
        let same_size: Vec<(String, Oid, WorkingTreeFileStat)> = candidates
            .into_iter()
            .filter(|(_, oid, stat)| blob_sizes.get(oid).copied().flatten() == Some(stat.len()))
            .collect();
        // Sorted so each directory's paths are contiguous: Git drops a
        // directory's attribute rules when the batch leaves it and reloads them
        // on return.
        let mut batch: Vec<&str> = same_size.iter().map(|(rel, _, _)| rel.as_str()).collect();
        batch.sort_unstable();
        let transformed = content_transformed_paths(workdir, &batch, || false)?;
        // Observe each file again after the batch, through the contained root:
        // one edited or swapped while the size and attribute answers were
        // gathered is left to the caller to hash, and a live store file that
        // appeared in the window is excluded (D-4a).
        Ok(same_size
            .into_iter()
            .filter(|(rel, _, before)| {
                if transformed.contains(rel.as_str()) {
                    return false;
                }
                let rel_path = Path::new(rel);
                let Ok(post_metadata) = root.metadata(rel_path) else {
                    return false;
                };
                if !post_metadata.is_file()
                    || !root
                        .symlink_metadata(rel_path)
                        .is_ok_and(|metadata| !metadata.file_type().is_symlink())
                {
                    return false;
                }
                let excluded = {
                    let guard = crate::cache_db::open_store_read_guard();
                    guard.is_open_store_metadata(root, rel_path, &post_metadata)
                };
                if excluded {
                    return false;
                }
                WorkingTreeFileStat::from_cap_metadata(&post_metadata) == *before
            })
            .map(|(rel, oid, stat)| (rel, WorkingTreeResolution { oid, stat }))
            .collect())
    }

    /// The tracked entry for `index_key` when the scan saw the path clean and
    /// the supplied contained stamp still carries the recorded stat.
    /// One stamp serves the callers above.
    fn stat_clean_entry(
        &self,
        index_key: &str,
        stamp: &WorkingTreeFileStat,
    ) -> Option<&TrackedIdentity> {
        if self
            .invalidated_paths
            .lock()
            .expect("working-tree identity invalidation mutex poisoned")
            .contains(index_key)
        {
            return None;
        }
        if self.dirty.contains(index_key) {
            return None;
        }
        let tracked = self.tracked.get(index_key)?;
        // A symbolic link's index OID hashes the link text, but a by-path read
        // follows the link and the caller wants the target's bytes; a target
        // whose size and mtime happen to match the link's entry must not be
        // served the link-text OID.
        if tracked.mode & 0o170000 == 0o120000 || tracked.unchecked {
            return None;
        }
        if stamp.len() != u64::from(tracked.file_size) {
            return None;
        }
        let modified = stamp
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        if modified.as_secs() != u64::try_from(tracked.mtime_seconds).ok()? {
            return None;
        }
        // Index entries on some filesystems and Git versions truncate the
        // nanosecond field to zero; only a recorded value can disagree.
        if tracked.mtime_nanoseconds != 0 && modified.subsec_nanos() != tracked.mtime_nanoseconds {
            return None;
        }
        // Pin D2: clean admission requires the stronger scan/index identity
        // evidence GC already required -- the change time and inode the index
        // recorded. Size and mtime alone cannot distinguish a contained alias
        // or another contained file substituted after the dirty scan. Where no
        // comparable change time exists no file is proven clean; the caller
        // hashes its bytes instead.
        if !change_time_matches(tracked, stamp) {
            return None;
        }
        Some(tracked)
    }
}

/// An upper bound on one timestamp tick of the trusted local file systems
/// ([`crate::content_digest::on_trusted_local_file_system`]), the racy-entry
/// window of [`WorkingTreeIdentity::untransformed_clean_oids`]. Kernel
/// coarse-clock timestamps advance at most one jiffy at a time (10 ms at
/// HZ=100); 100 ms is a 10x margin. It is deliberately not the shared 2 s
/// digest granularity, which allows for FAT: FAT is never trusted here, and
/// with 2 s every `git worktree add` tree would rehash on every collection.
const TRUSTED_LOCAL_TIMESTAMP_TICK: Duration = Duration::from_millis(100);

/// Whether every timestamp the index entry recorded is strictly older than the
/// index file's own mtime, `written`, so the entry is not racily clean.
fn recorded_before(tracked: &TrackedIdentity, written: Duration) -> bool {
    let at = |seconds: i32, nanoseconds: u32| {
        u64::try_from(seconds)
            .ok()
            .map(|seconds| Duration::new(seconds, nanoseconds))
    };
    let modified_before = at(tracked.mtime_seconds, tracked.mtime_nanoseconds)
        .is_some_and(|modified| modified < written);
    #[cfg(unix)]
    let changed_before = at(tracked.ctime_seconds, tracked.ctime_nanoseconds)
        .is_some_and(|changed| changed < written);
    #[cfg(not(unix))]
    let changed_before = true;
    modified_before && changed_before
}

/// Whether the file's change time is the one its index entry recorded. A
/// rewrite that restores size and mtime, even one made before `git status`
/// ran or where Git ignores ctime, still moves the change time. Clean
/// admission requires it before trusting an index OID: a contained alias or
/// another contained file can carry a matching size and mtime, but not a
/// matching inode and change time. Windows offers no change time comparable
/// with the index entry's, so there no file is proven unchanged and every one
/// is hashed, as before #14876.
#[cfg_attr(not(unix), allow(unused_variables))]
fn change_time_matches(tracked: &TrackedIdentity, stamp: &WorkingTreeFileStat) -> bool {
    #[cfg(unix)]
    {
        // A zero nanosecond field carries no sub-second evidence (a file
        // system or index with whole-second timestamps), and a rewrite within
        // that second would match; such a file is hashed.
        tracked.ctime_nanoseconds != 0
            && stamp.ctime() == i64::from(tracked.ctime_seconds)
            && stamp.ctime_nsec() == i64::from(tracked.ctime_nanoseconds)
            // Git records the inode's low 32 bits.
            && stamp.ino() as u32 == tracked.inode
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn metadata_same(left: &Metadata, right: &Metadata) -> bool {
    if left.len() != right.len() || left.modified().ok() != right.modified().ok() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // A rewrite in place that keeps the size and restores the mtime still
        // moves the change time.
        left.dev() == right.dev()
            && left.ino() == right.ino()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
            && left.mode() == right.mode()
            && left.uid() == right.uid()
            && left.gid() == right.gid()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Take one repository-wide identity scan. Language analyzers share this
/// result instead of repeating Git index and dirty-tree work at startup.
pub fn working_tree_identity(repo: &Repository) -> Result<WorkingTreeIdentity> {
    let started = std::time::Instant::now();
    let mut index = repo.index().map_err(|e| e.to_string())?;
    index.read(true).map_err(|e| e.to_string())?;
    let (dirty, non_utf8_dirty) = dirty_worktree_paths_with_non_utf8(repo, None)?;
    working_tree_identity_from_parts(repo, index.iter().collect(), dirty, non_utf8_dirty, started)
}

/// Take a repository-wide identity scan from the index plus NUL-delimited Git
/// listings for untracked and staged paths. Tracked content is certified only
/// by the existing strict stat checks; gitlinks retain the established `git
/// status` handling.
pub fn working_tree_identity_for_capture(repo: &Repository) -> Result<WorkingTreeIdentity> {
    let started = std::time::Instant::now();
    let mut index = repo.index().map_err(|e| e.to_string())?;
    index.read(true).map_err(|e| e.to_string())?;
    let entries: Vec<IndexEntry> = index.iter().collect();
    if entries.iter().any(|entry| entry.mode == 0o160000) {
        return working_tree_identity(repo);
    }
    let Some((mut dirty, non_utf8_dirty)) = capture_dirty_paths(repo)? else {
        return working_tree_identity(repo);
    };
    let workdir = workdir(repo)?;
    // The capture listing has no worktree diff. Keep tracked paths whose
    // filesystem entry disappeared or became a directory out of the snapshot;
    // `ls-files --others` separately contributes any new descendants.
    for entry in &entries {
        if entry.flags & 0x8000 != 0 || entry.flags_extended & 0x4000 != 0 {
            continue;
        }
        let rel = index_path_to_string(entry)?;
        if !listed_working_tree_kind(&workdir.join(&rel)) {
            dirty.insert(rel);
        }
    }
    working_tree_identity_from_parts(repo, entries, dirty, non_utf8_dirty, started)
}

fn working_tree_identity_from_parts(
    repo: &Repository,
    entries: Vec<IndexEntry>,
    dirty: HashSet<String>,
    non_utf8_dirty: Vec<PathBuf>,
    started: std::time::Instant,
) -> Result<WorkingTreeIdentity> {
    // Normalized as the workspace listing normalizes its workdir: a Windows
    // canonical path is verbatim (`\\?\C:\...`), and a project root is not.
    let workdir = workdir(repo)?
        .canonicalize()
        .map_err(|error| format!("canonicalizing worktree: {error}"))?
        .normalize();
    // Keep the startup scan to index and dirty-tree data. Canonical blob sizes
    // and attributes are checked only when an analyzer requests that path.
    // This avoids object-database work for unrelated languages and files.
    let mut tracked = HashMap::with_capacity(entries.len());
    let mut has_gitlinks = false;
    for entry in entries {
        has_gitlinks |= entry.mode == 0o160000;
        let rel = index_path_to_string(&entry)?;
        tracked.insert(
            rel,
            TrackedIdentity {
                oid: entry.id,
                mode: entry.mode,
                // GIT_INDEX_ENTRY_VALID (assume-unchanged) and
                // GIT_INDEX_ENTRY_SKIP_WORKTREE.
                unchecked: entry.flags & 0x8000 != 0 || entry.flags_extended & 0x4000 != 0,
                skip_worktree: entry.mode != 0o160000
                    && entry.flags & 0x3000 == 0
                    && entry.flags_extended & git2::IndexEntryExtendedFlag::SKIP_WORKTREE.bits()
                        != 0,
                file_size: entry.file_size,
                mtime_seconds: entry.mtime.seconds(),
                mtime_nanoseconds: entry.mtime.nanoseconds(),
                #[cfg(unix)]
                ctime_seconds: entry.ctime.seconds(),
                #[cfg(unix)]
                ctime_nanoseconds: entry.ctime.nanoseconds(),
                #[cfg(unix)]
                inode: entry.ino,
            },
        );
    }
    if crate::profiling::enabled() {
        crate::profiling::note(format!(
            "git_identity_scan index={} dirty={} blob_headers=0 elapsed_ms={:.1}",
            tracked.len(),
            dirty.len(),
            started.elapsed().as_secs_f64() * 1000.0,
        ));
    }
    Ok(WorkingTreeIdentity {
        workdir,
        tracked,
        dirty,
        non_utf8_dirty,
        has_gitlinks,
        verified_clean_paths: Mutex::new(HashSet::new()),
        invalidated_paths: Mutex::new(HashSet::new()),
    })
}

/// Return whether Git may change the bytes visible in the worktree for `path`.
///
/// Text/eol conversion is handled by comparing the index stat size with the
/// canonical blob size in [`WorkingTreeIdentity::clean_index_oid`]. These
/// attributes cover custom filters and other byte transforms whose output can
/// have the same size as the canonical blob.
fn has_content_transform(repo: &Repository, path: &Path) -> bool {
    for name in CONTENT_TRANSFORM_ATTRIBUTES {
        let value = match repo.get_attr_bytes(path, name, AttrCheckFlags::FILE_THEN_INDEX) {
            Ok(value) => value,
            // An attribute lookup failure prevents proof of byte identity.
            // Hash the visible bytes instead of trusting the index OID.
            Err(_) => return true,
        };
        if !matches!(
            AttrValue::from_bytes(value),
            AttrValue::False | AttrValue::Unspecified
        ) {
            return true;
        }
    }
    false
}

/// The bound on a git process that scans a worktree for GC liveness (`git
/// status`, `git check-attr`). A file read can block in a worktree's file
/// system provider, collections have no cancellation of their own, and GC
/// joins its worker on workspace shutdown, so an unbounded child previously
/// prevented a workspace from closing. On expiry the shared bounded runner
/// terminates and reaps the child and its descendants.
const GIT_WORKTREE_SCAN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CHECK_ATTR_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECK_ATTR_STDERR_BYTES: usize = 1024 * 1024;
/// The bound on `git rev-list --objects --all` for GC reachability. It walks
/// all history, which takes about a minute on a repository the size of the
/// Linux kernel, so it gets more time than a worktree scan; its output streams
/// into the Bloom filter and needs no byte limit.
const GIT_REACHABLE_OBJECTS_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_BACKGROUND_GIT_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_BACKGROUND_GIT_STDERR_BYTES: usize = 1024 * 1024;

/// Attributes that can change the bytes Git writes to the worktree without
/// changing their size; text and eol conversion is caught by the size check.
const CONTENT_TRANSFORM_ATTRIBUTES: [&str; 3] = ["filter", "ident", "working-tree-encoding"];

/// The paths in `rel_paths` that a content-transforming attribute applies to,
/// or might: the attributes [`has_content_transform`] checks, answered for the
/// whole batch by one `git check-attr --stdin -z --all` process. Paths travel
/// through stdin, so no argument-length limit applies; the answer is buffered
/// whole, a transient cost proportional to the paths and the attributes Git
/// lists for them.
///
/// `--all` lists only attributes that are set, unset or valued, so a path it
/// does not list with one of these attributes has none. Every listed one
/// counts as transforming, including the text `unset` and `unspecified`: Git
/// prints a value of that literal name (`filter=unset`) exactly as it prints
/// the unset state, and a second resolver (libgit2) can read a different
/// configuration than the git process did, so an ambiguous answer is hashed
/// rather than decided. A failed process is an error: without the answer no
/// path's bytes are proven.
fn content_transformed_paths(
    workdir: &Path,
    rel_paths: &[&str],
    is_cancelled: impl Fn() -> bool,
) -> Result<HashSet<String>> {
    content_transformed_paths_with_limit(
        workdir,
        rel_paths,
        MAX_CHECK_ATTR_STDOUT_BYTES,
        is_cancelled,
    )
}

fn content_transformed_paths_with_limit(
    workdir: &Path,
    rel_paths: &[&str],
    stdout_limit: usize,
    is_cancelled: impl Fn() -> bool,
) -> Result<HashSet<String>> {
    if rel_paths.is_empty() {
        return Ok(HashSet::new());
    }
    let mut input = Vec::new();
    for rel in rel_paths {
        input.extend_from_slice(rel.as_bytes());
        input.push(0);
    }
    // The shared bounded runner writes stdin on its own thread while it drains
    // stdout, so a batch larger than the pipe buffers cannot deadlock, and it
    // reaps the child on the scan bound `git status` beside it already uses.
    // The process runs under the same hardening as status (#15006).
    let output = hardened_git_request(
        workdir,
        &["check-attr", "--stdin", "-z", "--all"],
        Some(input),
        format!("git check-attr in {}", workdir.display()),
    )
    .map(|mut request| {
        request.stdout_limit = stdout_limit;
        request.stderr_limit = MAX_CHECK_ATTR_STDERR_BYTES;
        request
    })
    .and_then(|request| crate::process::run_bounded_process(&request, &is_cancelled));
    if let Err(error) = &output
        && is_cancelled()
    {
        return Err(error.clone());
    }
    // Without a conclusive answer no path is proven, but its bytes can still
    // be hashed, which needs no attributes: every path is reported as
    // transformed instead of failing the collection. That covers a failed or
    // timed-out process (an attribute file on an unavailable mount) and a
    // successful one that warned it could not read an attribute file, whose
    // rules are then missing from the answer.
    let inconclusive = match &output {
        Err(error) => Some(error.clone()),
        Ok(output) if !output.status.success() || !output.stderr.is_empty() => Some(format!(
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )),
        Ok(_) => None,
    };
    if let Some(reason) = inconclusive {
        eprintln!(
            "bifrost: git check-attr in {} was inconclusive, hashing every candidate: {reason}",
            workdir.display()
        );
        return Ok(rel_paths.iter().map(|rel| rel.to_string()).collect());
    }
    let output = output.expect("an inconclusive answer returned above");
    let mut transformed = HashSet::new();
    let mut fields = output.stdout.split(|byte| *byte == 0);
    while let Some(path) = fields.next() {
        if path.is_empty() {
            break;
        }
        let (Some(attribute), Some(_value)) = (fields.next(), fields.next()) else {
            return Err(format!(
                "git check-attr output ended inside a record after {:?}",
                String::from_utf8_lossy(path)
            ));
        };
        if CONTENT_TRANSFORM_ATTRIBUTES
            .iter()
            .any(|name| name.as_bytes() == attribute)
        {
            transformed.insert(String::from_utf8_lossy(path).into_owned());
        }
    }
    Ok(transformed)
}

/// Read canonical blob sizes once per unique index OID.
///
/// A missing object or an unavailable object database returns `None`. Callers
/// treat that result as transformed and hash visible worktree bytes.
fn canonical_blob_sizes(
    repo: &Repository,
    oids: impl Iterator<Item = Oid>,
) -> HashMap<Oid, Option<u64>> {
    let mut object_db = None;
    let mut sizes = HashMap::new();
    for oid in oids {
        if sizes.contains_key(&oid) {
            continue;
        }
        if object_db.is_none() {
            object_db = repo.odb().ok();
        }
        let size = object_db.as_ref().and_then(|odb| {
            odb.read_header(oid)
                .ok()
                .and_then(|(size, kind)| (kind == ObjectType::Blob).then_some(size as u64))
        });
        sizes.insert(oid, size);
    }
    sizes
}

#[cfg(test)]
fn canonical_blob_size(repo: &Repository, oid: Oid) -> Option<u64> {
    canonical_blob_sizes(repo, std::iter::once(oid))
        .get(&oid)
        .copied()
        .flatten()
}

/// Resolve every existing tracked and untracked path in one repository snapshot.
///
/// The Git index supplies clean tracked paths without reading their bytes. The
/// worktree diff supplies only changed, deleted, and untracked paths that need
/// filesystem checks. Initialized submodules contribute their own local index
/// and dirty paths, prefixed relative to this repository. No child is fetched
/// or initialized. Callers that need the blob identity should use
/// [`all_working_tree_oid_values`]; this path-only form avoids hashing dirty
/// files when a caller only needs the active file set.
pub fn all_working_tree_paths(repo: &Repository) -> Result<HashSet<String>> {
    working_tree_paths(repo, None)
}

/// The Git pathspec that selects `canonical_root` inside `canonical_workdir`,
/// or `None` when both name the same directory.
///
/// Git spells pathspecs and index paths with `/` on every platform, so the
/// workdir-relative path is converted from the host separator. The trailing
/// `/` keeps the value usable as a prefix test against those index paths.
/// A root outside the working directory yields `None`, which asks for the
/// whole repository.
pub fn subtree_pathspec(canonical_workdir: &Path, canonical_root: &Path) -> Option<String> {
    let rel = canonical_root.strip_prefix(canonical_workdir).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let mut pathspec = crate::path_utils::normalize_pattern(&rel.to_string_lossy());
    pathspec.push('/');
    Some(pathspec)
}

/// [`all_working_tree_paths`] narrowed to the subtree that `subtree` selects.
///
/// An ancestor repository can own a workspace root. Scanning the whole
/// repository then costs the ancestor's size on every call, which a
/// filesystem-event-driven caller pays per event. `subtree` is a
/// [`subtree_pathspec`] value and prunes both the index iteration and Git's
/// worktree scan to the workspace.
pub fn working_tree_paths_under(repo: &Repository, subtree: &str) -> Result<HashSet<String>> {
    working_tree_paths(repo, Some(subtree))
}

/// The kind reached by resolving a symbolic link inside one immutable Git tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitTreeSymlinkTarget {
    File,
    Directory,
    /// A link whose target stays inside the Git tree and hits a missing entry
    /// (matching POSIX `ENOENT` -> `WorkspaceFileOmissionReason::DanglingSymlink`).
    Dangling,
    Unresolved,
}

impl GitTreeSymlinkTarget {
    /// Use the same omission vocabulary as the filesystem listing.
    pub fn omission_reason(self) -> crate::analyzer::project::WorkspaceFileOmissionReason {
        use crate::analyzer::project::WorkspaceFileOmissionReason;
        match self {
            Self::File => WorkspaceFileOmissionReason::Symlink,
            Self::Directory => WorkspaceFileOmissionReason::SymlinkToDirectory,
            Self::Dangling => WorkspaceFileOmissionReason::DanglingSymlink,
            Self::Unresolved => WorkspaceFileOmissionReason::UnreadableSymlink,
        }
    }
}

/// The entry of `root` named by `components`, each matched against an entry
/// name exactly. `Tree::get_path` takes a host `Path`, and on Windows libgit2
/// reads a backslash in it as a separator, so one immutable tree would answer
/// differently by host; a component here is never split or normalized.
pub fn tree_entry_by_components<'a>(
    repo: &Repository,
    root: &git2::Tree<'_>,
    components: impl IntoIterator<Item = &'a str>,
) -> Option<git2::TreeEntry<'static>> {
    let mut components = components.into_iter().peekable();
    let mut tree = root.clone();
    loop {
        let entry = tree.get_name(components.next()?)?.to_owned();
        if components.peek().is_none() {
            return Some(entry);
        }
        if entry.kind() != Some(ObjectType::Tree) {
            return None;
        }
        tree = repo.find_tree(entry.id()).ok()?;
    }
}

/// Resolve a link component by component, including links encountered inside
/// its target. `..` applies to the resolved real directory, not the lexical
/// target path. Git paths and link targets use `/` on every host. Names match
/// exactly, as on a case-sensitive volume.
pub fn resolve_git_tree_symlink(
    repo: &Repository,
    root: &git2::Tree<'_>,
    link_path: &str,
) -> GitTreeSymlinkTarget {
    resolve_git_tree_symlink_unless(repo, root, link_path, |_, _| false)
}

/// [`resolve_git_tree_symlink`], failing closed where `collides(tree, name)`
/// says a different entry of `tree` is indistinguishable from the entry that
/// `name` matched exactly (for example under a case-folded key): the link could
/// reach either, so it is Unresolved. The exact resolver passes a predicate
/// that never reads the siblings.
pub fn resolve_git_tree_symlink_unless(
    repo: &Repository,
    root: &git2::Tree<'_>,
    link_path: &str,
    collides: impl Fn(&git2::Tree<'_>, &str) -> bool,
) -> GitTreeSymlinkTarget {
    try_resolve_git_tree_symlink_unless(repo, root, link_path, collides)
        .unwrap_or(GitTreeSymlinkTarget::Unresolved)
}

/// Resolve within an immutable tree while preserving object acquisition failures.
pub fn try_resolve_git_tree_symlink_unless(
    repo: &Repository,
    root: &git2::Tree<'_>,
    link_path: &str,
    collides: impl Fn(&git2::Tree<'_>, &str) -> bool,
) -> std::result::Result<GitTreeSymlinkTarget, crate::git_file::RevisionOdbError> {
    Ok(
        match try_resolve_git_tree_link_unless(repo, root, link_path, collides)? {
            crate::link_resolution::LinkResolution::File { .. } => GitTreeSymlinkTarget::File,
            crate::link_resolution::LinkResolution::Directory { .. } => {
                GitTreeSymlinkTarget::Directory
            }
            crate::link_resolution::LinkResolution::Dangling => GitTreeSymlinkTarget::Dangling,
            crate::link_resolution::LinkResolution::Unresolved => GitTreeSymlinkTarget::Unresolved,
        },
    )
}

/// Resolve a Git tree link and retain its real workspace-relative target.
pub fn try_resolve_git_tree_link_unless<'repo>(
    repo: &'repo Repository,
    root: &git2::Tree<'repo>,
    link_path: &str,
    collides: impl Fn(&git2::Tree<'_>, &str) -> bool,
) -> std::result::Result<crate::link_resolution::LinkResolution, crate::git_file::RevisionOdbError>
{
    use crate::link_resolution::{LinkEntry, LinkNamespace};
    struct GitNamespace<'a, 'repo, F> {
        repo: &'repo Repository,
        link_path: &'a str,
        collides: F,
        trees: std::cell::RefCell<Vec<git2::Tree<'repo>>>,
    }
    impl<F: Fn(&git2::Tree<'_>, &str) -> bool> LinkNamespace for GitNamespace<'_, '_, F> {
        type Error = crate::git_file::RevisionOdbError;
        fn entry(
            &self,
            path: &str,
            load_link: bool,
        ) -> std::result::Result<LinkEntry, Self::Error> {
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
            // Keep only the trees on the active path. A parent component in
            // a link target can leave a previously visited branch.
            let depth = if parent.is_empty() {
                0
            } else {
                parent.split('/').count()
            };
            let tree = {
                let mut trees = self.trees.borrow_mut();
                trees.truncate(depth + 1);
                trees
                    .last()
                    .expect("resolved parent tree is on the stack")
                    .clone()
            };
            if (self.collides)(&tree, name) {
                return Ok(LinkEntry::Unresolved);
            }
            let Some(entry) = tree.get_name(name) else {
                return Ok(LinkEntry::Missing);
            };
            let error = |operation, cause| crate::git_file::RevisionOdbError {
                operation,
                path: PathBuf::from(self.link_path),
                cause,
            };
            if entry.filemode() == 0o120000 {
                if !load_link {
                    return Ok(LinkEntry::Link(String::new()));
                }
                let (size, _) = self
                    .repo
                    .odb()
                    .and_then(|odb| odb.read_header(entry.id()))
                    .map_err(|cause| error("load symlink blob header", cause))?;
                if size >= 4096 {
                    return Ok(LinkEntry::Unresolved);
                }
                let blob = self
                    .repo
                    .find_blob(entry.id())
                    .map_err(|cause| error("load symlink blob", cause))?;
                return Ok(match std::str::from_utf8(blob.content()) {
                    Ok(target) => LinkEntry::Link(target.to_owned()),
                    Err(_) => LinkEntry::Unresolved,
                });
            }
            Ok(match entry.kind() {
                Some(ObjectType::Tree) => {
                    let subtree = self
                        .repo
                        .find_tree(entry.id())
                        .map_err(|cause| error("load symlink target tree", cause))?;
                    self.trees.borrow_mut().push(subtree);
                    LinkEntry::Directory
                }
                Some(ObjectType::Commit) => LinkEntry::Gitlink,
                _ if matches!(entry.filemode(), 0o100644 | 0o100664 | 0o100755) => LinkEntry::File,
                _ => LinkEntry::Unresolved,
            })
        }
    }
    crate::link_resolution::resolve_link(
        &GitNamespace {
            repo,
            link_path,
            collides,
            trees: std::cell::RefCell::new(vec![root.clone()]),
        },
        link_path,
    )
}

/// Whether the gitlink at `rel` has no child Git metadata in the working-tree
/// directory `checkout`. Workspace listings never initialize or fetch a
/// submodule, so an uninitialized gitlink contributes no source.
pub fn gitlink_is_uninitialized(checkout: &Path, rel: &str) -> Result<bool> {
    match checkout.join(Path::new(rel)).join(".git").try_exists() {
        Ok(exists) => Ok(!exists),
        // A historical gitlink whose path, or an ancestor of it, is now a
        // file has no child Git metadata.
        Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => Ok(true),
        Err(error) => Err(error.to_string()),
    }
}

/// Open only an already materialized gitlink; never initialize or fetch it.
fn materialized_submodule(repo: &Repository, rel: &str) -> Result<Option<Repository>> {
    let relative = Path::new(rel);
    if !relative
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Err(format!("invalid submodule path: {rel}"));
    }
    // Opening an uninitialized gitlink through repository discovery would
    // incorrectly treat the parent as its child.
    if gitlink_is_uninitialized(workdir(repo)?, rel)? {
        return Ok(None);
    }
    let parent = workdir(repo)?
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let path = parent.join(relative);
    let canonical = path.canonicalize().map_err(|error| error.to_string())?;
    if canonical != path || !canonical.starts_with(&parent) || canonical == parent {
        return Err(format!(
            "submodule path escapes its parent or uses a symlink: {rel}"
        ));
    }
    let submodule = repo
        .find_submodule(rel)
        .map_err(|error| error.to_string())?;
    let child = submodule.open().map_err(|error| error.to_string())?;
    let child_root = workdir(&child)?
        .canonicalize()
        .map_err(|error| error.to_string())?;
    if child_root != canonical {
        return Err(format!(
            "submodule working directory does not match gitlink: {rel}"
        ));
    }
    Ok(Some(child))
}

fn contained_child_file(workdir: &Path, rel: &Path) -> Result<bool> {
    let path = workdir.join(rel);
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        // Removed since Git reported it: not listed, as before.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error.to_string()),
    };
    if metadata.is_symlink() && !path.is_file() {
        // The listing classifies these links as omissions without reading a
        // target. Regular source targets still require containment below.
        return Ok(true);
    }
    if !metadata.is_file() && !metadata.is_symlink() {
        return Ok(false);
    }
    let canonical = path.canonicalize().map_err(|error| error.to_string())?;
    if !canonical.starts_with(workdir) {
        return Err(format!(
            "submodule source escapes its working directory: {}",
            rel.display()
        ));
    }
    Ok(true)
}

fn working_tree_paths(repo: &Repository, subtree: Option<&str>) -> Result<HashSet<String>> {
    working_tree_paths_with_non_utf8(repo, subtree).map(|(paths, _)| paths)
}

/// Append the paths one Git index and dirty set describe.
///
/// `tracked` names the index entries that are ordinary files; a caller handles
/// gitlinks itself because they descend into their own repository.
/// `is_tracked` answers whether a dirty path also has an index entry. `scope`
/// keeps only paths under one [`subtree_pathspec`]; a dirty set Git already
/// scoped passes it unchanged.
#[allow(clippy::too_many_arguments)]
fn listed_git_paths<'a>(
    tracked: impl IntoIterator<Item = &'a str>,
    dirty: &HashSet<String>,
    is_tracked: impl Fn(&str) -> bool,
    workdir: &Path,
    prefix: &str,
    scope: Option<&str>,
    contained: impl Fn(&Path) -> Result<bool>,
    mut probe_skip: impl FnMut(&str) -> Result<Option<bool>>,
    paths: &mut HashSet<String>,
) -> Result<()> {
    for rel in tracked {
        if scope.is_some_and(|scope| !rel.starts_with(scope)) {
            continue;
        }
        if probe_skip(rel)?
            .unwrap_or_else(|| !dirty.contains(rel) || listed_working_tree_kind(&workdir.join(rel)))
            && (prefix.is_empty() || contained(Path::new(rel))?)
        {
            paths.insert(format!("{prefix}{rel}"));
        }
    }
    for rel in dirty {
        if !is_tracked(rel)
            && scope.is_none_or(|scope| rel.starts_with(scope))
            && listed_working_tree_kind(&workdir.join(rel))
            && (prefix.is_empty() || contained(Path::new(rel))?)
        {
            paths.insert(format!("{prefix}{rel}"));
        }
    }
    Ok(())
}

/// The stage-0 entries of one analyzer generation's Git index, for point
/// lookups of a tracked path's blob id.
///
/// Opening an index reads and verifies the whole file, which costs tens of
/// milliseconds in a large repository; discovering the repository costs well
/// under one. Each lookup still discovers the repository, so repository
/// selection and its configuration are exactly what a fresh lookup sees. The
/// entries are kept in an evictable budget region, keyed by the discovered Git
/// directory, its core.ignorecase and the index file's
/// `content_digest::FileIdentity` (device, inode, size, mtime, ctime). The
/// identity is sampled before a forced re-read, and the entries are kept only
/// when it is unchanged after the read, so they are never older than their
/// key. An index with no identity, or one the budget refuses, is used once.
/// The entries are copied out because `git2::Index` is not `Send`.
#[derive(Default)]
pub struct TrackedIndexCache {
    region:
        std::sync::OnceLock<crate::retention_budget::BudgetRegion<TrackedIndexKey, TrackedEntries>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TrackedIndexKey {
    git_dir: PathBuf,
    ignore_case: bool,
    identity: crate::content_digest::FileIdentity,
}

impl crate::retention_budget::RetainedBytes for TrackedIndexKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.git_dir.as_os_str().len()
    }
}

impl TrackedIndexCache {
    /// The blob id the index tracks for `rel_path` at stage 0, from the
    /// repository containing `root`. `Ok(None)` also covers no repository and
    /// a tracked symlink.
    pub fn blob_id(
        &self,
        root: &Path,
        rel_path: &Path,
        budget: &crate::retention_budget::RetentionBudget,
    ) -> Result<Option<Oid>> {
        use crate::content_digest::metadata_change_identity as identity;
        let Some(repo) = discover(root) else {
            return Ok(None);
        };
        // `repo.index()` gives the index the repository's core.ignorecase,
        // which `Index::get_path` honors; the entries fold the same way.
        let ignore_case = repo
            .config()
            .and_then(|config| config.get_bool("core.ignorecase"))
            .unwrap_or(false);
        // libgit2 opens the repository index at `<git dir>/index`.
        let index_path = repo.path().join("index");
        let region = self
            .region
            .get_or_init(|| budget.region("core.tracked_git_index", Some(1)));
        let key = identity(&index_path)
            .ok()
            .flatten()
            .map(|identity| TrackedIndexKey {
                git_dir: repo.path().to_path_buf(),
                ignore_case,
                identity,
            });
        if let Some(entries) = key.as_ref().and_then(|key| region.get(key)) {
            return Ok(entries.get(rel_path));
        }
        let mut index = repo.index().map_err(|error| error.to_string())?;
        debug_assert_eq!(index.path(), Some(index_path.as_path()));
        index.read(true).map_err(|error| error.to_string())?;
        let mut by_path = HashMap::new();
        // A symlink entry's blob is its link text, never the source a read
        // of the path returns, so it answers no blob id.
        for entry in index.iter().filter(|entry| (entry.flags >> 12) & 0b11 == 0) {
            let mut path = entry.path;
            if ignore_case {
                path.make_ascii_lowercase();
            }
            let oid = (entry.mode != 0o120000).then_some(entry.id);
            by_path
                .entry(path)
                .and_modify(|existing| {
                    if oid.is_none() {
                        *existing = None;
                    }
                })
                .or_insert(oid);
        }
        let entries = TrackedEntries {
            ignore_case,
            by_path,
        };
        let found = entries.get(rel_path);
        if let Some(key) = key
            && identity(&index_path).is_ok_and(|after| after.as_ref() == Some(&key.identity))
        {
            region.insert(key, entries);
        }
        Ok(found)
    }
}

/// Stage-0 blob ids by index path. With core.ignorecase, paths are stored and
/// looked up ASCII-lowercased, matching libgit2's case-insensitive index
/// comparison. Of entries that differ only in case, a symlink takes
/// precedence; otherwise the first is kept.
struct TrackedEntries {
    ignore_case: bool,
    by_path: HashMap<Vec<u8>, Option<Oid>>,
}

impl crate::retention_budget::RetainedBytes for TrackedEntries {
    fn retained_bytes(&self) -> usize {
        self.by_path.capacity() * (std::mem::size_of::<(Vec<u8>, Option<Oid>)>() + 1)
            + self.by_path.keys().map(Vec::capacity).sum::<usize>()
    }
}

impl TrackedEntries {
    fn get(&self, rel_path: &Path) -> Option<Oid> {
        let bytes = rel_path.as_os_str().as_encoded_bytes();
        #[cfg(windows)]
        let mut key: std::borrow::Cow<[u8]> = std::borrow::Cow::Owned(
            bytes
                .iter()
                .map(|byte| if *byte == b'\\' { b'/' } else { *byte })
                .collect(),
        );
        #[cfg(not(windows))]
        let mut key = std::borrow::Cow::Borrowed(bytes);
        if self.ignore_case {
            key.to_mut().make_ascii_lowercase();
        }
        self.by_path.get(&*key).copied().flatten()
    }
}

pub fn working_tree_paths_with_non_utf8(
    repo: &Repository,
    subtree: Option<&str>,
) -> Result<(HashSet<String>, Vec<std::path::PathBuf>)> {
    let listing =
        working_tree_listing_with_demand(repo, subtree, None, None, WitnessDemand::Discard)?;
    if listing.status_unverified {
        return Err(format!(
            "git status coverage unverified: {}",
            String::from_utf8_lossy(&listing.status_diagnostic)
        ));
    }
    if !listing.unresolved_skip_worktree.is_empty() {
        return Err(format!(
            "unresolved skip-worktree paths: {:?}",
            listing.unresolved_skip_worktree
        ));
    }
    Ok((listing.paths, listing.non_utf8))
}

/// The same Git listing, with index-only facts needed to capture its tree.
pub struct WorkingTreeCaptureListing {
    pub paths: HashSet<String>,
    pub non_utf8: Vec<PathBuf>,
    pub uninitialized_gitlinks: Vec<(String, Oid)>,
    pub skip_worktree: HashSet<String>,
}

pub fn working_tree_paths_for_capture(
    repo: &Repository,
    subtree: Option<&str>,
    owned: Option<&crate::analyzer::project::AnalyzerOwnedPaths>,
) -> Result<WorkingTreeCaptureListing> {
    let listing =
        working_tree_listing_with_demand(repo, subtree, owned, None, WitnessDemand::Discard)?;
    if listing.status_unverified {
        return Err(format!(
            "git status coverage unverified: {}",
            String::from_utf8_lossy(&listing.status_diagnostic)
        ));
    }
    if !listing.unresolved_skip_worktree.is_empty() {
        return Err(format!(
            "unresolved skip-worktree paths: {:?}",
            listing.unresolved_skip_worktree
        ));
    }
    Ok(WorkingTreeCaptureListing {
        paths: listing.paths,
        non_utf8: listing.non_utf8,
        uninitialized_gitlinks: listing.uninitialized_gitlinks,
        skip_worktree: listing.skip_worktree,
    })
}

pub(crate) struct WorkingTreeListing {
    pub(crate) status_unverified: bool,
    status_diagnostic: Vec<u8>,
    pub paths: HashSet<String>,
    pub non_utf8: Vec<PathBuf>,
    pub directories: Result<std::collections::BTreeSet<PathBuf>>,
    pub index_receipt: std::io::Result<crate::analyzer::project::ignore_inputs::IndexReceipt>,
    uninitialized_gitlinks: Vec<(String, Oid)>,
    skip_worktree: HashSet<String>,
    pub(crate) unresolved_skip_worktree:
        std::collections::BTreeSet<(String, SkipWorktreeUnresolvedKind)>,
    pub(crate) skip_worktree_witness: SkipWorktreeWitnessCapture,
}
impl WorkingTreeListing {
    pub(crate) fn has_scoped_skip_worktree(&self) -> bool {
        !self.skip_worktree.is_empty()
    }
    #[cfg(test)]
    pub(crate) fn for_test(
        paths: impl IntoIterator<Item = String>,
        non_utf8: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        Self {
            status_unverified: false,
            status_diagnostic: Vec::new(),
            paths: paths.into_iter().collect(),
            non_utf8: non_utf8.into_iter().collect(),
            directories: Ok(Default::default()),
            index_receipt: Err(io::Error::other("test")),
            uninitialized_gitlinks: Vec::new(),
            skip_worktree: Default::default(),
            unresolved_skip_worktree: Default::default(),
            skip_worktree_witness: SkipWorktreeWitnessCapture::None,
        }
    }
}

/// `owned` is the listing's analyzer-owned path set. Its entries, and the
/// directories only they would introduce, are not workspace data, so they must
/// not enter the ignore-input census: the candidate walk already prunes them
/// (`WorkspaceEnumeration::candidate_walk`). Otherwise the cache directory the
/// analyzer itself writes during a request becomes a racy ignore-input proxy.
pub(crate) fn working_tree_listing_with_inputs(
    repo: &Repository,
    subtree: Option<&str>,
    owned: Option<&crate::analyzer::project::AnalyzerOwnedPaths>,
    pre_inputs: Option<&crate::analyzer::project::ignore_inputs::GitPreInputs>,
) -> Result<WorkingTreeListing> {
    working_tree_listing_with_demand(repo, subtree, owned, pre_inputs, WitnessDemand::Retain)
}

#[derive(Clone, Copy)]
enum WitnessDemand {
    Retain,
    Discard,
}

fn working_tree_listing_with_demand(
    repo: &Repository,
    subtree: Option<&str>,
    owned: Option<&crate::analyzer::project::AnalyzerOwnedPaths>,
    pre_inputs: Option<&crate::analyzer::project::ignore_inputs::GitPreInputs>,
    witness_demand: WitnessDemand,
) -> Result<WorkingTreeListing> {
    let mut index_receipt = Err(std::io::Error::other("no listing index"));
    let mut directories = std::collections::BTreeSet::new();
    let mut census_failure = None;
    let mut paths = HashSet::new();
    let mut non_utf8 = Vec::new();
    let mut status_unverified = false;
    let mut status_diagnostic = Vec::new();
    let mut uninitialized_gitlinks = Vec::new();
    let mut skip_worktree = HashSet::new();
    let mut unresolved_skip_worktree = std::collections::BTreeSet::new();
    let mut skip_worktree_witness = SkipWorktreeWitnessCapture::None;
    // Strict descendant workdirs make traversal acyclic. The stack and full
    // listing belong to this query only, not to a retained workspace index.
    let mut pending = vec![(
        repo.path().to_path_buf(),
        String::new(),
        subtree.map(str::to_owned),
    )];
    while let Some((gitdir, prefix, scope)) = pending.pop() {
        let current = Repository::open(gitdir).map_err(|error| error.to_string())?;
        let workdir = workdir(&current)?
            .canonicalize()
            .map_err(|error| error.to_string())?;
        let (index, receipt) =
            crate::analyzer::project::ignore_inputs::read_listing_index(&current)
                .map_err(|error| error.to_string())?;
        if prefix.is_empty() {
            index_receipt = receipt;
        }
        // The receipt describes the outer repository's effective
        // configuration. A materialized submodule has its own configuration,
        // so it keeps the computing path.
        let current_pre_inputs = if prefix.is_empty() { pre_inputs } else { None };
        let (dirty, invalid, ignored, unverified, diagnostic) = dirty_worktree_paths_and_ignored(
            &current,
            scope.as_deref(),
            current_pre_inputs,
            || false,
        )?;
        status_unverified |= unverified;
        status_diagnostic.extend_from_slice(&diagnostic);
        if !crate::analyzer::project::ignore_inputs::supports_matching(&workdir) {
            census_failure = Some("Git older than 2.16 or version unavailable".to_owned());
        }
        if !invalid.is_empty() || ignored.iter().any(|path| path.to_str().is_none()) {
            census_failure = Some("non-UTF-8 Git entry prevents ignore-input census".to_owned());
        }
        directories.insert(workdir.clone());
        let mut record_entry = |path: &Path| {
            let absolute = workdir.join(path);
            if owned.is_some_and(|owned| owned.contains(&absolute)) {
                return;
            }
            if path.as_os_str().as_encoded_bytes().last() == Some(&b'/')
                && absolute.join(".git").exists()
            {
                census_failure = Some(format!("nested repository: {}", absolute.display()));
            }
            for ancestor in absolute.parent().into_iter().flat_map(Path::ancestors) {
                if !ancestor.starts_with(&workdir) {
                    break;
                }
                if directories.insert(ancestor.to_path_buf())
                    && ancestor != workdir
                    && ancestor.join(".git").exists()
                {
                    census_failure = Some(format!("nested repository: {}", ancestor.display()));
                }
            }
        };
        for path in dirty
            .iter()
            .map(Path::new)
            .chain(ignored.iter().map(PathBuf::as_path))
        {
            record_entry(path);
        }
        non_utf8.extend(
            invalid
                .into_iter()
                .map(|path| std::path::PathBuf::from(&prefix).join(path)),
        );
        let mut has_gitlinks = false;
        let mut visited_gitlinks = HashSet::new();
        let mut tracked = Vec::new();
        let mut local_skip = HashSet::new();
        for entry in index.iter() {
            let rel = index_path_to_string(&entry)?;
            if scope.as_deref().is_none_or(|scope| rel.starts_with(scope)) {
                record_entry(Path::new(&rel));
            }
            if entry.mode == 0o160000 {
                // Conflict stages may contain the same gitlink several times.
                if !visited_gitlinks.insert(rel.clone()) {
                    continue;
                }
                let child_prefix = format!("{rel}/");
                let child_scope = match scope.as_deref() {
                    Some(scope) if scope.starts_with(&child_prefix) => {
                        Some(scope[child_prefix.len()..].to_owned())
                    }
                    Some(scope) if !child_prefix.starts_with(scope) => continue,
                    _ => None,
                };
                // Only gitlinks intersecting the selected scope prevent certification.
                has_gitlinks = true;
                if let Some(child) = materialized_submodule(&current, &rel)? {
                    pending.push((
                        child.path().to_path_buf(),
                        format!("{prefix}{child_prefix}"),
                        child_scope,
                    ));
                } else if entry.flags & 0x3000 == 0 {
                    uninitialized_gitlinks.push((format!("{prefix}{rel}"), entry.id));
                }
                continue;
            }
            if scope.as_deref().is_none_or(|scope| rel.starts_with(scope))
                && is_stage0_skip_worktree_entry(&entry)
            {
                if owned.is_some_and(|owned| owned.contains(&workdir.join(&rel))) {
                    continue;
                }
                local_skip.insert(rel.clone());
                skip_worktree.insert(format!("{prefix}{rel}"));
            }
            tracked.push(rel);
        }
        let mut prober = if local_skip.is_empty() {
            None
        } else {
            Some(
                SkipWorktreeProber::new(
                    &workdir,
                    matches!(witness_demand, WitnessDemand::Retain)
                        && prefix.is_empty()
                        && !has_gitlinks,
                )
                .map_err(|e| e.to_string())?,
            )
        };
        if has_gitlinks {
            census_failure = Some("submodule input scope".to_owned());
        }
        listed_git_paths(
            tracked.iter().map(String::as_str),
            &dirty,
            |rel| index.get_path(Path::new(rel), 0).is_some(),
            &workdir,
            &prefix,
            scope.as_deref(),
            |rel| contained_child_file(&workdir, rel),
            |rel| {
                if !local_skip.contains(rel) {
                    return Ok(None);
                }
                match prober
                    .as_mut()
                    .expect("skip prober")
                    .probe_path(Path::new(rel))
                {
                    SkipWorktreeProbe::Present => Ok(Some(true)),
                    SkipWorktreeProbe::Absent => Ok(Some(false)),
                    SkipWorktreeProbe::Unresolved {
                        blocked_rel, kind, ..
                    } => {
                        let blocked =
                            crate::path_utils::workspace_relative_slash_path(&blocked_rel);
                        unresolved_skip_worktree.insert((format!("{prefix}{blocked}"), kind));
                        Ok(Some(false))
                    }
                }
            },
            &mut paths,
        )?;
        if prefix.is_empty()
            && let Some(prober) = prober
        {
            skip_worktree_witness = prober.finish();
        }
    }
    Ok(WorkingTreeListing {
        status_unverified,
        status_diagnostic,
        paths,
        non_utf8,
        directories: census_failure.map_or(Ok(directories), Err),
        index_receipt,
        uninitialized_gitlinks,
        skip_worktree,
        unresolved_skip_worktree,
        skip_worktree_witness,
    })
}

fn listed_working_tree_kind(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file() || metadata.is_symlink())
}

/// Whether one working-directory path belongs to the listing
/// [`all_working_tree_paths`] builds, decided for that path alone.
///
/// The listing holds tracked paths whose file exists and untracked files Git
/// does not ignore, including symlinks regardless of their target kind. A path
/// is listed when it is a file or symlink and either the index tracks it or no
/// ignore rule matches it. A file watcher uses this to update
/// a cached listing for one created, removed or renamed path without walking
/// the worktree.
pub fn working_tree_path_is_listed(repo: &Repository, rel_path: &Path) -> Result<bool> {
    if rel_path.as_os_str().is_empty()
        || !rel_path
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Ok(false);
    }
    WorkingTreeMembership::new(repo)?.contains(rel_path)
}

/// One index snapshot shared by a batch of point-membership probes.
pub struct WorkingTreeMembership {
    repo: Repository,
    workdir: PathBuf,
    normalized_workdir: PathBuf,
}

/// Directory pruning for a working-tree walk. Tracked descendants remain
/// reachable even below an ignored parent, as in `working_tree_listing_with_inputs`.
/// The caller owns the repository and reads its index once before walking;
/// `Repository::index` borrows that same native index snapshot on each probe.
pub(crate) fn directory_can_contain_worktree_paths(
    repo: &Repository,
    directory: &Path,
) -> Result<bool> {
    let relative = directory
        .strip_prefix(workdir(repo)?)
        .map_err(|error| error.to_string())?;
    if relative.as_os_str().is_empty() {
        return Ok(true);
    }
    let index = repo.index().map_err(|error| error.to_string())?;
    if (0..=3)
        .filter_map(|stage| index.get_path(relative, stage))
        .any(|entry| entry.mode == 0o160000)
    {
        // The full listing cannot certify ignore inputs across this boundary.
        return Err("submodule input scope".to_owned());
    }
    let prefix = format!(
        "{}/",
        crate::path_utils::workspace_relative_slash_path(relative)
    );
    let tracked_under_prefix = match index.find_prefix(&prefix) {
        Ok(_) => true,
        Err(error) if error.code() == git2::ErrorCode::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    if tracked_under_prefix {
        return Ok(true);
    }
    let ignored = repo
        .is_path_ignored(Path::new(&prefix))
        .map_err(|error| error.to_string())?;
    if !ignored && directory.join(".git").exists() {
        return Err("untracked nested repository input scope".to_owned());
    }
    Ok(!ignored)
}

fn validate_worktree_relative(relative: &Path) -> Result<()> {
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Err("invalid worktree relative path".to_owned());
    }
    Ok(())
}

impl WorkingTreeMembership {
    pub fn new(repo: &Repository) -> Result<Self> {
        let repo = Repository::open(repo.path()).map_err(|error| error.to_string())?;
        let workdir = workdir(&repo)?
            .canonicalize()
            .map_err(|error| error.to_string())?;
        let normalized_workdir = workdir.to_path_buf().normalize();
        let mut index = repo.index().map_err(|error| error.to_string())?;
        index.read(true).map_err(|error| error.to_string())?;
        drop(index);
        Ok(Self {
            repo,
            workdir,
            normalized_workdir,
        })
    }

    pub fn contains(&self, relative: &Path) -> Result<bool> {
        validate_worktree_relative(relative)?;
        self.contains_inner(relative, false)
    }

    /// Whether a directory entry named `relative` is visible as a link: tracked
    /// by the owning repository's index, or untracked and not ignored there.
    /// The owner is the outer repository or the materialized submodule holding
    /// the path. Only the link's own name is judged: its target is never read,
    /// so a link leaving its submodule is listed rather than refused.
    pub(crate) fn contains_link_name(&self, relative: &Path) -> Result<bool> {
        validate_worktree_relative(relative)?;
        let mut relative = relative.to_path_buf();
        let mut child_membership: Option<WorkingTreeMembership> = None;
        loop {
            let membership = child_membership.as_ref().unwrap_or(self);
            let index = membership.repo.index().map_err(|error| error.to_string())?;
            // Only strict ancestors can be gitlinks; a link sitting at a gitlink
            // path is judged by its own name.
            let gitlink = relative
                .parent()
                .into_iter()
                .flat_map(Path::ancestors)
                .filter(|path| !path.as_os_str().is_empty())
                .find_map(|path| {
                    (0..=3)
                        .filter_map(|stage| index.get_path(path, stage))
                        .find(|entry| entry.mode == 0o160000)
                })
                .map(|entry| index_path_to_string(&entry))
                .transpose()?;
            if let Some(gitlink) = gitlink {
                let Some(child) = materialized_submodule(&membership.repo, &gitlink)? else {
                    return Ok(false);
                };
                relative = relative
                    .strip_prefix(&gitlink)
                    .expect("gitlink prefix matched")
                    .to_path_buf();
                child_membership = Some(WorkingTreeMembership::new(&child)?);
                continue;
            }
            if (0..=3).any(|stage| index.get_path(&relative, stage).is_some()) {
                return Ok(true);
            }
            if membership.is_in_untracked_nested_repo(&relative)? {
                return Ok(false);
            }
            return membership
                .repo
                .is_path_ignored(&relative)
                .map(|ignored| !ignored)
                .map_err(|error| error.to_string());
        }
    }

    /// Native Git does not enumerate the contents of an untracked nested
    /// repository. A point update must not admit them either.
    fn is_in_untracked_nested_repo(&self, relative: &Path) -> Result<bool> {
        let Some(owner) = self.workdir.join(relative).parent().and_then(discover) else {
            return Ok(false);
        };
        let owner_workdir = owner
            .workdir()
            .map(Path::canonicalize)
            .transpose()
            .map_err(|error| error.to_string())?
            .map(NormalizePath::normalize);
        Ok(owner_workdir.as_deref() != Some(self.normalized_workdir.as_path()))
    }

    fn contains_inner(&self, relative: &Path, in_child: bool) -> Result<bool> {
        let mut relative = relative.to_path_buf();
        let mut in_child = in_child;
        let mut child_membership = None;
        loop {
            let membership = child_membership.as_ref().unwrap_or(self);
            let index = membership.repo.index().map_err(|error| error.to_string())?;
            // A gitlink can only be an ancestor of this path. Point membership
            // probes those index entries instead of scanning the whole index.
            let gitlink = relative
                .ancestors()
                .filter(|path| !path.as_os_str().is_empty())
                .find_map(|path| {
                    (0..=3)
                        .filter_map(|stage| index.get_path(path, stage))
                        .find(|entry| entry.mode == 0o160000)
                })
                .map(|entry| index_path_to_string(&entry))
                .transpose()?;
            if let Some(gitlink) = gitlink {
                let Some(child) = materialized_submodule(&membership.repo, &gitlink)? else {
                    return Ok(false);
                };
                relative = relative
                    .strip_prefix(&gitlink)
                    .expect("gitlink prefix matched")
                    .to_path_buf();
                child_membership = Some(WorkingTreeMembership::new(&child)?);
                in_child = true;
                continue;
            }
            let is_stage0_skip = !relative.as_os_str().is_empty()
                && index
                    .get_path(&relative, 0)
                    .is_some_and(|entry| is_stage0_skip_worktree_entry(&entry));
            if is_stage0_skip {
                let mut prober = SkipWorktreeProber::new(&membership.workdir, false)
                    .map_err(|e| e.to_string())?;
                match prober.probe_path(&relative) {
                    SkipWorktreeProbe::Absent => return Ok(false),
                    SkipWorktreeProbe::Unresolved { detail, .. } => return Err(detail),
                    SkipWorktreeProbe::Present => {
                        if in_child && !contained_child_file(&membership.workdir, &relative)? {
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                }
            }
            match membership.workdir.join(&relative).symlink_metadata() {
                Ok(metadata) if metadata.is_file() || metadata.is_symlink() => {}
                Ok(_) => return Ok(false),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error.to_string()),
            }
            if in_child && !contained_child_file(&membership.workdir, &relative)? {
                return Ok(false);
            }
            if index.get_path(&relative, 0).is_some() {
                return Ok(true);
            }
            if membership.is_in_untracked_nested_repo(&relative)? {
                return Ok(false);
            }
            return membership
                .repo
                .is_path_ignored(&relative)
                .map(|ignored| !ignored)
                .map_err(|error| error.to_string());
        }
    }
}

/// Read a blob's bytes by OID.
pub fn read_blob(repo: &Repository, oid_hex: &str) -> Result<Vec<u8>> {
    let oid = Oid::from_str(oid_hex).map_err(|e| e.to_string())?;
    let blob = repo.find_blob(oid).map_err(|e| e.to_string())?;
    Ok(blob.content().to_vec())
}

/// Target false-positive rate for the GC reachability filter. There are no
/// false negatives, so GC never drops a reachable blob.
const GC_BLOOM_FP_RATE: f64 = 0.05;
const GC_BLOOM_EST_OIDS: usize = 1 << 19;

/// Whether Git may lazily fetch missing objects from a promisor remote over a
/// network transport.
///
/// Object enumeration is not a local operation in that repository shape:
/// commands such as `rev-list --objects --all` may transparently fetch every
/// absent historical object. Callers that cannot bound or cancel that work
/// must decline it before spawning Git. Local-path promisors remain eligible
/// because their object transfer is filesystem-bound like an ordinary local
/// clone.
pub fn has_network_promisor_remote(repo: &Repository) -> Result<bool> {
    let config = repo.config().map_err(|error| error.to_string())?;
    let mut remote_names: HashSet<String> = repo
        .remotes()
        .map_err(|error| error.to_string())?
        .iter()
        .flatten()
        .map(str::to_owned)
        .collect();
    // A partially configured or hand-edited clone can retain the extension
    // marker even if its remote no longer appears in `Repository::remotes`.
    // Keep that state conservative rather than accidentally permitting a walk.
    if let Ok(remote) = config.get_string("extensions.partialclone") {
        remote_names.insert(remote);
    }
    for remote in remote_names {
        let key = format!("remote.{remote}.promisor");
        let promisor = match config.get_bool(&key) {
            Ok(promisor) => promisor,
            Err(error) if error.code() == ErrorCode::NotFound => false,
            Err(error) => return Err(format!("reading `{key}`: {error}")),
        };
        if promisor && !remote_url_is_local(&config, &remote) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a Git remote URL names a path handled by the local filesystem.
/// Plain relative paths, absolute paths, tilde paths and `file:` URLs are
/// local. Scheme URLs and scp-style `host:path` spellings are network-backed.
/// A missing URL stays conservative.
fn remote_url_is_local(config: &git2::Config, remote: &str) -> bool {
    let Ok(url) = config.get_string(&format!("remote.{remote}.url")) else {
        return false;
    };
    if url
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("file:"))
        || Path::new(&url).is_absolute()
        || url.starts_with('~')
    {
        return true;
    }
    !url.contains("://") && !url.contains(':')
}

/// A Bloom filter of every OID reachable from any ref or linked worktree HEAD,
/// built by streaming `git rev-list --objects --all <worktree-heads...>`.
pub fn reachable_bloom(repo: &Repository) -> Result<GrowableBloom> {
    if has_network_promisor_remote(repo)? {
        return Err(
            "refusing to enumerate reachable objects from a network-backed promisor clone"
                .to_string(),
        );
    }
    let workdir = workdir(repo)?;
    let mut args = vec!["rev-list", "--objects", "--all"];
    let heads = worktree_heads(repo)?;
    args.extend(heads.iter().map(String::as_str));
    let request = background_git_request(
        workdir,
        &args,
        GIT_REACHABLE_OBJECTS_TIMEOUT,
        format!("git rev-list --objects --all in {}", workdir.display()),
    );
    stream_reachable_bloom(&request)
}

/// Fold the `<oid>[ <path>]` records of a `git rev-list --objects` request
/// into a Bloom filter as they stream, so memory follows the filter rather
/// than the listing (see [`insert_rev_list_oids`]).
fn stream_reachable_bloom(
    request: &crate::process::BoundedProcessRequest,
) -> Result<GrowableBloom> {
    let output = crate::process::run_bounded_process_with_stdout(
        request,
        || false,
        |stdout| {
            let mut bloom = GrowableBloom::new(GC_BLOOM_FP_RATE, GC_BLOOM_EST_OIDS);
            insert_rev_list_oids(BufReader::new(stdout), &mut bloom)
                .map_err(|e| format!("reading git rev-list output: {e}"))?;
            Ok(bloom)
        },
    )?;
    if !output.status.success() {
        return Err(format!(
            "git rev-list --objects --all failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output.stdout)
}

/// Insert the OID that starts each `<oid>[ <path>]` record of `reader`.
///
/// The OID ends at a space, carriage return (CRLF output) or newline. Only its
/// first bytes are kept and the rest of the record is skipped in place, so
/// memory stays constant however long a path or a malformed line is. Paths
/// are never decoded. A token longer than a SHA-256 OID is not an OID.
fn insert_rev_list_oids(mut reader: impl BufRead, bloom: &mut GrowableBloom) -> io::Result<()> {
    const MAX_OID_HEX: usize = 64;
    let mut oid = [0u8; MAX_OID_HEX];
    let mut len = 0;
    let mut in_oid = true;
    let mut overlong = false;
    let mut finish = |oid: &[u8], overlong: bool| {
        if !overlong
            && oid.len() >= 40
            && let Ok(oid) = std::str::from_utf8(oid)
        {
            bloom.insert(oid);
        }
    };
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            finish(&oid[..len], overlong);
            return Ok(());
        }
        for &byte in buffer {
            if byte == b'\n' {
                finish(&oid[..len], overlong);
                (len, in_oid, overlong) = (0, true, false);
            } else if in_oid {
                if byte == b' ' || byte == b'\r' {
                    in_oid = false;
                } else if len < MAX_OID_HEX {
                    oid[len] = byte;
                    len += 1;
                } else {
                    overlong = true;
                }
            }
        }
        let consumed = buffer.len();
        reader.consume(consumed);
    }
}

/// Commit OIDs checked out by every linked worktree, including detached HEADs
/// that are not otherwise reachable from refs.
pub fn worktree_heads(repo: &Repository) -> Result<Vec<String>> {
    let text = worktree_porcelain(repo)?;
    let mut heads = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        if let Some(head) = line.strip_prefix("HEAD ")
            && let Ok(oid) = Oid::from_str(head)
            && !oid.is_zero()
            && seen.insert(head.to_string())
        {
            heads.push(head.to_string());
        }
    }
    Ok(heads)
}

/// Roots of every linked worktree of this repo, including the main worktree.
pub fn worktree_roots(repo: &Repository) -> Result<Vec<PathBuf>> {
    let text = worktree_porcelain(repo)?;
    let mut roots = Vec::new();
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("worktree ") {
            roots.push(PathBuf::from(path));
        }
    }
    Ok(roots)
}

fn worktree_porcelain(repo: &Repository) -> Result<String> {
    let workdir = workdir(repo)?;
    let request = background_git_request(
        workdir,
        &["worktree", "list", "--porcelain"],
        GIT_WORKTREE_SCAN_TIMEOUT,
        format!("git worktree list in {}", workdir.display()),
    );
    run_worktree_porcelain(&request)
}

fn run_worktree_porcelain(request: &crate::process::BoundedProcessRequest) -> Result<String> {
    let output = crate::process::run_bounded_process(request, || false)?;
    if !output.status.success() {
        return Err(format!(
            "git worktree list failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Blob OIDs (hex) for every existing tracked file and every untracked file in
/// `root`'s working tree.
///
/// GC must retain the bytes analyzers actually parsed, even when Git considers
/// those bytes clean after line-ending conversion. Missing files are skipped.
/// An unreadable worktree or file does not prove that its
/// cached bytes are dead, so errors abort collection instead of omitting them.
pub fn existing_working_tree_oids(root: &Path) -> Result<HashSet<String>> {
    // Git retains prunable registrations for worktrees whose directories were
    // removed. They cannot own current working files; an existing directory
    // whose repository cannot be opened is a different, uncertain case.
    if !root.try_exists().map_err(|error| error.to_string())? {
        return Ok(HashSet::new());
    }
    let repo = Repository::open(root)
        .map_err(|error| format!("opening GC worktree {}: {error}", root.display()))?;
    let workdir = workdir(&repo)?;
    // Every stat and hash in this pass resolves beneath the one selected
    // worktree root, so a link or mount swapped after listing cannot make GC
    // observe bytes outside the worktree.
    let checkout = crate::contained_read::ContainedRoot::open(workdir)
        .map_err(|error| format!("opening GC worktree {}: {error}", workdir.display()))?;
    // A clean file's bytes are the bytes Git recorded, so its index OID is its
    // identity and it need not be read: the scan costs about what `git status`
    // costs, and only dirty, untracked, transformed or since-edited files are
    // hashed (#14876). Hashing every file of every linked worktree made one
    // collection read whole repositories.
    // The index this snapshot reads must be the one whose mtime bounds its
    // racy entries, and the one `git status` compared: observe it before and
    // after, and trust no index OID if it was replaced in between.
    let index_path = repo.path().join("index");
    let index_before = std::fs::metadata(&index_path).ok();
    let identity = working_tree_identity(&repo)?;
    let paths: Vec<String> = match identity.working_tree_paths(None, None)? {
        Some((paths, _non_utf8)) => paths.into_iter().collect(),
        None => all_working_tree_paths(&repo)?.into_iter().collect(),
    };
    let index_after = std::fs::metadata(&index_path).ok();
    // The index's timestamp bounds racy entries only if it comes from the
    // same kind of local clock as the files: an index on a network mount can
    // carry a server's skewed time.
    let index_written = match (&index_before, &index_after) {
        (Some(before), Some(after))
            if metadata_same(before, after)
                && crate::content_digest::on_trusted_local_file_system(&index_path) =>
        {
            before
                .modified()
                .ok()
                .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        }
        _ => None,
    };
    let clean = match index_written {
        Some(written) => identity.untransformed_clean_oids(
            &repo,
            &checkout,
            paths.iter().map(String::as_str),
            written,
        )?,
        None => HashMap::new(),
    };
    let mut out = HashSet::new();
    for rel in paths {
        if let Some(oid) = clean.get(&rel) {
            out.insert(oid.to_string());
            continue;
        }
        let rel_path = Path::new(&rel);
        match stat_regular_file(&checkout, rel_path) {
            Ok(_) => {}
            // Leaf disappearance, a typed escape, and a non-regular file are
            // skips, never aborts.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if crate::contained_read::refusal(&error).is_some() => continue,
            Err(error) if crate::contained_read::NonRegularFile::is(&error) => continue,
            // A transient says nothing about the path; skipping could drop a live keep witness, so the next GC run retries.
            Err(error) if crate::contained_read::transient(&error).is_some() => {
                return Err(format!(
                    "inspecting GC file {}: {error}",
                    rel_path.display()
                ));
            }
            // A symlink whose target cannot be resolved (a loop, a link
            // through a regular file, a directory that cannot be read) is only
            // an omission in the listing, so no analyzer reads bytes through
            // it. Skipping it may let GC drop cached analysis of a target that
            // becomes readable again later; that analysis is re-derived on
            // demand. Aborting instead would stop GC on every run for as long
            // as the link exists. The final component is proved to be a link
            // through the same contained root, without following it; a path
            // that is not a link and cannot be inspected still aborts
            // collection.
            Err(_)
                if checkout
                    .symlink_metadata(rel_path)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink()) =>
            {
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "inspecting GC file {}: {error}",
                    rel_path.display()
                ));
            }
        }
        match hash_working_file(&checkout, rel_path) {
            Ok(Some(resolution)) => {
                out.insert(resolution.oid.to_string());
            }
            // A live store file is not source, so it has no blob identity.
            Ok(None) => {}
            // Definitive non-source/missing outcomes are skips; an unstable
            // observation (concurrent rewrite) or unrelated I/O error aborts
            // the destructive scan so GC never drops a live keep witness.
            // The earlier lstat never excuses a later, unrelated hash error.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if crate::contained_read::refusal(&error).is_some() => continue,
            Err(error) if crate::contained_read::NonRegularFile::is(&error) => continue,
            Err(error) => {
                return Err(format!("hashing GC file {}: {error}", rel_path.display()));
            }
        }
    }
    Ok(out)
}

fn workdir(repo: &Repository) -> Result<&Path> {
    repo.workdir()
        .ok_or_else(|| "repository has no working directory".to_string())
}

/// A git subprocess in `workdir` that takes no optional locks.
///
/// Bifrost is a background analyzer of someone else's repository. A plain
/// `git status` opportunistically takes `.git/index.lock` to write a
/// refreshed index stat cache, and that lock races the user's own git
/// commands: their `git commit` (or a test harness's libgit2 index write)
/// fails with "the index is locked" for work Bifrost was doing behind their
/// back. `GIT_OPTIONAL_LOCKS=0` is git's documented contract for exactly
/// this kind of tooling -- the command completes without performing any
/// optional sub-operation that requires a lock. Every git spawn goes through
/// this helper or [`hardened_git_process`], both of which set it for the
/// shared bounded process runner, so no call site can reintroduce the race.
/// The child inherits the rest of this process's environment.
fn background_git_request(
    workdir: &Path,
    args: &[&str],
    timeout: Duration,
    description: String,
) -> crate::process::BoundedProcessRequest {
    crate::process::BoundedProcessRequest {
        program: "git".into(),
        args: args.iter().map(Into::into).collect(),
        env: vec![("GIT_OPTIONAL_LOCKS".into(), "0".into())],
        clear_env: false,
        cwd: workdir.to_path_buf(),
        stdin: None,
        timeout,
        stdout_limit: MAX_BACKGROUND_GIT_STDOUT_BYTES,
        stderr_limit: MAX_BACKGROUND_GIT_STDERR_BYTES,
        description,
    }
}

/// A bounded git subprocess for reading a repository whose content may be
/// hostile (#15006).
///
/// Repository content chooses which attributes apply to which path, and a
/// `filter` attribute names a driver that the host's configuration (for
/// example a globally installed git-lfs) may define as a command. `git status`
/// runs a path's clean filter whenever the path's stat no longer matches the
/// index, so an attacker-chosen path could run a host command inside an
/// analysis request. The fixed hardening set is:
///
/// - `-c core.fsmonitor=false`: no fsmonitor hook process;
/// - `-c core.untrackedCache=false`: Git drops the index's untracked-cache
///   extension when it reads the index, so status scans every directory
///   instead of trusting directory stat data the receipts do not model;
/// - `-c core.hooksPath=/dev/null`: no hook can run;
/// - `-c submodule.recurse=false`, and `--ignore-submodules=all` on status:
///   Git must not descend into a submodule, whose own configuration can
///   define filter drivers this enumeration does not see. A listing that
///   analyzes a materialized submodule runs its own hardened status in it;
/// - for every filter driver the effective configuration names (read by Git
///   itself, so the same configuration files as the command),
///   `-c filter.<name>.clean= -c filter.<name>.smudge= -c filter.<name>.process=
///   -c filter.<name>.required=false`: Git skips an empty filter command, so no
///   clean, smudge or long-running process filter runs;
/// - the environment of [`hardened_git_environment`], which keeps only the
///   three `GIT_CONFIG_*` location variables of the inherited `GIT_*` set.
///
/// A neutralized filter can make a transformed path whose stat changed look
/// modified. Callers treat that as dirty, which fails closed.
fn hardened_git_request(
    workdir: &Path,
    args: &[&str],
    stdin: Option<Vec<u8>>,
    description: String,
) -> Result<crate::process::BoundedProcessRequest> {
    let drivers = git_filter_drivers(workdir)?;
    hardened_git_request_with_filters(workdir, args, stdin, description, &drivers)
}

/// The same hardening set as [`hardened_git_request`], with the effective
/// filter-driver names already read. Callers that hold the listing's Git input
/// receipt avoid a second `git config` subprocess this way.
fn hardened_git_request_with_filters(
    workdir: &Path,
    args: &[&str],
    stdin: Option<Vec<u8>>,
    description: String,
    filter_drivers: &[String],
) -> Result<crate::process::BoundedProcessRequest> {
    let mut hardened: Vec<std::ffi::OsString> = vec![
        "--no-pager".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "core.untrackedCache=false".into(),
        "-c".into(),
        "core.hooksPath=/dev/null".into(),
        "-c".into(),
        "submodule.recurse=false".into(),
    ];
    for name in filter_drivers {
        for variable in ["clean=", "smudge=", "process=", "required=false"] {
            hardened.push("-c".into());
            hardened.push(format!("filter.{name}.{variable}").into());
        }
    }
    hardened.extend(args.iter().map(Into::into));
    Ok(hardened_git_process(workdir, hardened, stdin, description))
}

/// The effective filter-driver names for `workdir`, read by Git itself.
pub(crate) fn git_filter_drivers(workdir: &Path) -> Result<Vec<String>> {
    let entries = git_config_entries(workdir, r"^filter\..*\.(clean|smudge|process|required)$")?;
    filter_drivers_from_keys(entries.iter().map(|(key, _)| key.as_slice()))
}

/// Driver names from `filter.<name>.<clean|smudge|process|required>` keys.
///
/// A driver name may itself contain dots, so the variable follows the last
/// dot. The same keys and validation decide both the hardening set and the
/// listing receipt's precomputed drivers.
pub(crate) fn filter_drivers_from_keys<'a>(
    keys: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<String>> {
    let mut drivers = std::collections::BTreeSet::new();
    for key in keys {
        let Some(rest) = key.strip_prefix(b"filter.") else {
            continue;
        };
        let Some(dot) = rest.iter().rposition(|byte| *byte == b'.') else {
            continue;
        };
        let variable = &rest[dot + 1..];
        if variable != b"clean".as_slice()
            && variable != b"smudge".as_slice()
            && variable != b"process".as_slice()
            && variable != b"required".as_slice()
        {
            continue;
        }
        let name = std::str::from_utf8(&rest[..dot]).map_err(|_| {
            format!(
                "unreadable filter driver key {:?}",
                String::from_utf8_lossy(key)
            )
        })?;
        if name.is_empty() || name.contains('=') || name.contains('\n') {
            return Err(format!("invalid filter driver name {name:?}"));
        }
        drivers.insert(name.to_owned());
    }
    Ok(drivers.into_iter().collect())
}

/// The environment of every hardened git subprocess: the inherited
/// environment without `GIT_*` variables (no redirected `GIT_DIR` or
/// `GIT_INDEX_FILE`, no injected `GIT_CONFIG_PARAMETERS`), except the three
/// that choose which configuration files Git reads -- `GIT_CONFIG_GLOBAL`,
/// `GIT_CONFIG_SYSTEM` and `GIT_CONFIG_NOSYSTEM` -- which the ignore-input
/// receipts model as inputs, so status must read the same files they certify,
/// and `GIT_CONFIG_COUNT` with its `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>`
/// pairs, which receipts cannot sample and so never certify a witness.
/// Added: `GIT_OPTIONAL_LOCKS=0` (see [`background_git`]), `GIT_NO_LAZY_FETCH=1`
/// (a partial clone must not reach the network) and `GIT_TERMINAL_PROMPT=0`.
pub(crate) fn hardened_git_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    hardened_git_environment_from(std::env::vars_os())
}

/// The variables every hardened git subprocess sets itself.
const HARDENED_GIT_SETTINGS: [(&str, &str); 3] = [
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// Whether a hardened git subprocess inherits the variable `name`.
fn hardened_git_environment_keeps(name: &std::ffi::OsStr) -> bool {
    const CONFIG_LOCATION: [&[u8]; 4] = [
        b"GIT_CONFIG_GLOBAL",
        b"GIT_CONFIG_SYSTEM",
        b"GIT_CONFIG_NOSYSTEM",
        b"GIT_CONFIG_COUNT",
    ];
    // Windows environment names are case-insensitive.
    let name = name.as_encoded_bytes();
    !name
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"GIT_"))
        || CONFIG_LOCATION
            .iter()
            .any(|kept| name.eq_ignore_ascii_case(kept))
        || {
            let lower = name.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
            [
                b"git_config_key_".as_slice(),
                b"git_config_value_".as_slice(),
            ]
            .iter()
            .any(|prefix| {
                lower.strip_prefix(*prefix).is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.iter().all(u8::is_ascii_digit)
                })
            })
        }
}

/// Whether a git subprocess that inherits this process's environment sees
/// the same configuration as a hardened one: no inherited variable is one the
/// hardened environment strips, such as `GIT_DIR` or `GIT_CONFIG_PARAMETERS`.
/// The variables hardening sets itself do not select configuration.
fn inherited_git_environment_is_hardened() -> bool {
    std::env::vars_os().all(|(name, _)| {
        hardened_git_environment_keeps(&name)
            || HARDENED_GIT_SETTINGS
                .iter()
                .any(|(set, _)| name.as_encoded_bytes().eq_ignore_ascii_case(set.as_bytes()))
    })
}

fn hardened_git_environment_from(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = vars
        .into_iter()
        .filter(|(name, _)| hardened_git_environment_keeps(name))
        .collect();
    env.extend(
        HARDENED_GIT_SETTINGS
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into())),
    );
    env
}

fn hardened_git_process(
    workdir: &Path,
    args: Vec<std::ffi::OsString>,
    stdin: Option<Vec<u8>>,
    description: String,
) -> crate::process::BoundedProcessRequest {
    crate::process::BoundedProcessRequest {
        program: "git".into(),
        args,
        env: hardened_git_environment(),
        clear_env: true,
        cwd: workdir.to_path_buf(),
        stdin,
        timeout: GIT_WORKTREE_SCAN_TIMEOUT,
        stdout_limit: usize::MAX,
        stderr_limit: usize::MAX,
        description,
    }
}

/// Every effective configuration entry whose key matches `pattern`, in Git's
/// order (later entries override earlier ones), read by `git config` itself
/// under the hardened environment. `git config` runs no filter, hook or
/// fsmonitor. libgit2 is not used here because it does not honor
/// `GIT_CONFIG_GLOBAL` or `GIT_CONFIG_SYSTEM`.
fn git_config_entries(workdir: &Path, pattern: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let request = hardened_git_process(
        workdir,
        vec![
            "-c".into(),
            "core.fsmonitor=false".into(),
            "-c".into(),
            "submodule.recurse=false".into(),
            "config".into(),
            "-z".into(),
            "--get-regexp".into(),
            pattern.into(),
        ],
        None,
        format!("git config in {}", workdir.display()),
    );
    let output = crate::process::run_bounded_process(&request, || false)?;
    // `git config --get-regexp` exits 1 when no key matches.
    match output.status.code() {
        Some(0) => {}
        Some(1) if output.stdout.is_empty() => return Ok(Vec::new()),
        _ => {
            return Err(format!(
                "git config failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    // `-z` records are `key\nvalue\0`; a key without a value has no newline.
    Ok(output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
        .map(
            |record| match record.iter().position(|byte| *byte == b'\n') {
                Some(newline) => (record[..newline].to_vec(), record[newline + 1..].to_vec()),
                None => (record.to_vec(), Vec::new()),
            },
        )
        .collect())
}

/// Where `workspace_root` lies beneath the work tree of `repo`, as a
/// work-tree-relative path that is empty for the work-tree root itself.
pub fn workspace_prefix(repo: &Repository, workspace_root: &Path) -> Result<PathBuf> {
    let workdir = repo.workdir().ok_or_else(|| {
        format!(
            "repository for {} has no working tree",
            workspace_root.display()
        )
    })?;
    let workdir = workdir.canonicalize().map_err(|err| {
        format!(
            "unable to resolve repository work tree {}: {err}",
            workdir.display()
        )
    })?;
    let workspace_root = workspace_root.canonicalize().map_err(|err| {
        format!(
            "unable to resolve workspace root {}: {err}",
            workspace_root.display()
        )
    })?;
    workspace_root
        .strip_prefix(&workdir)
        .map(Path::to_path_buf)
        .map_err(|_| {
            format!(
                "workspace root {} is outside the repository work tree {}",
                workspace_root.display(),
                workdir.display()
            )
        })
}

/// The tree holding `commit_id`'s content at `workspace_root`.
///
/// `workspace_root` may be the repository work-tree root or a subdirectory of
/// it; a subdirectory root peels to its own subtree, so every path this tree
/// names is workspace-relative and joins with a path the live workspace names.
pub fn workspace_subtree<'repo>(
    repo: &'repo Repository,
    workspace_root: &Path,
    commit_id: Oid,
    revision: &str,
) -> Result<git2::Tree<'repo>> {
    let prefix = workspace_prefix(repo, workspace_root)?;
    let commit_tree = repo
        .find_commit(commit_id)
        .and_then(|commit| commit.tree())
        .map_err(|err| format!("unable to read tree for commit {commit_id}: {err}"))?;
    if prefix.as_os_str().is_empty() {
        return Ok(commit_tree);
    }
    commit_tree
        .get_path(&prefix)
        .map_err(|err| {
            format!(
                "revision `{revision}` has no entry for workspace directory `{}`: {err}",
                prefix.display()
            )
        })?
        .to_object(repo)
        .and_then(|object| object.peel_to_tree())
        .map_err(|err| {
            format!(
                "workspace directory `{}` at revision `{revision}` is not a directory: {err}",
                prefix.display()
            )
        })
}

/// One observation of a Git checkout for an engine-owned revision update
/// (#15006). Two observations compare equal only when HEAD, the index file and
/// every dirty path in the workspace scope (including its stat identity, so
/// an edit to an already-dirty file changes the observation) are unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutObservation {
    pub head_commit: Oid,
    pub head_tree: Oid,
    /// Stat identity of the index file; `None` when the repository has none.
    pub index: Option<crate::content_digest::FileIdentity>,
    /// Dirty paths in the workspace scope, repository-relative with `/`
    /// separators, each with its stat identity (`None` when absent).
    pub dirty: std::collections::BTreeMap<String, Option<crate::content_digest::FileIdentity>>,
}

/// Why a checkout cannot be observed exactly. Each variant is one stable
/// refusal reason of the `update_to_revision` wire contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckoutRefusal {
    /// `selective_checkout`: a skip-worktree entry, sparse checkout, or a
    /// sparse index (whose extension libgit2 cannot read).
    SelectiveCheckout(String),
    /// `status_unknown`: an assume-unchanged entry, a conflict, an index or
    /// status read failure, or a path that is not UTF-8.
    StatusUnknown(String),
    /// `submodule_present`: a gitlink in the workspace scope of the index.
    SubmodulePresent(String),
    /// `git_error`: HEAD or its tree cannot be read.
    GitError(String),
    /// The caller cancelled the request while the status scan ran.
    Cancelled,
}

/// Observe the checkout of `repo` for the workspace scope `scope`
/// (repository-relative, empty for the work-tree root). The status scan is the
/// hardened native `git status` ([`hardened_git_request`]).
pub fn observe_checkout(
    repo: &Repository,
    scope: &Path,
    is_cancelled: impl Fn() -> bool,
) -> std::result::Result<CheckoutObservation, CheckoutRefusal> {
    use git2::{IndexEntryExtendedFlag, IndexEntryFlag};
    let workdir = workdir(repo).map_err(CheckoutRefusal::GitError)?;
    let sparse = git_config_entries(workdir, r"^(core\.sparsecheckout|index\.sparse)$")
        .map_err(CheckoutRefusal::GitError)?;
    // The last entry wins; a key without a value is true.
    let mut sparse_settings = std::collections::BTreeMap::new();
    for (key, value) in sparse {
        // Git's booleans: true/yes/on, any nonzero integer, or no value.
        let enabled = value.is_empty()
            || ["true", "yes", "on"]
                .iter()
                .any(|word| value.eq_ignore_ascii_case(word.as_bytes()))
            || std::str::from_utf8(&value)
                .ok()
                .and_then(|text| text.trim().parse::<i64>().ok())
                .is_some_and(|number| number != 0);
        sparse_settings.insert(key, enabled);
    }
    if let Some((key, _)) = sparse_settings.iter().find(|(_, enabled)| **enabled) {
        return Err(CheckoutRefusal::SelectiveCheckout(format!(
            "{} is true",
            String::from_utf8_lossy(key)
        )));
    }
    // The index lives in the (per-worktree) Git directory. Its identity is
    // read from the path alone, because opening the index through libgit2
    // already parses it, and a parse failure must be classified below.
    let index_identity =
        crate::analyzer::project::ignore_inputs::index_identity(&repo.path().join("index"))
            .map_err(|error| CheckoutRefusal::StatusUnknown(format!("index stat: {error}")))?;
    // libgit2 refuses an index with an unknown mandatory extension, both when
    // it opens the index and when it rereads it; the sparse-index extension
    // is `sdir`.
    let classify = |stage: &str, error: git2::Error| {
        let message = error.to_string();
        if message.contains("sdir") {
            CheckoutRefusal::SelectiveCheckout(format!("sparse index: {message}"))
        } else {
            CheckoutRefusal::StatusUnknown(format!("index {stage}: {message}"))
        }
    };
    let mut index = repo.index().map_err(|error| classify("open", error))?;
    index.read(true).map_err(|error| classify("read", error))?;
    if scope.to_str().is_none() {
        return Err(CheckoutRefusal::StatusUnknown(
            "workspace scope is not UTF-8".into(),
        ));
    }
    // Joins components with `/`; a backslash in a Unix directory name stays
    // literal, as Git spells it.
    let scope = crate::path_utils::workspace_relative_slash_path(scope);
    let in_scope = |path: &[u8]| {
        scope.is_empty()
            || path
                .strip_prefix(scope.as_bytes())
                .is_some_and(|rest| rest.first() == Some(&b'/'))
    };
    for entry in index.iter() {
        let path = String::from_utf8_lossy(&entry.path);
        // A skip-worktree entry anywhere can change what is materialized
        // without changing the tree, so it refuses even outside the scope.
        if entry.flags_extended & IndexEntryExtendedFlag::SKIP_WORKTREE.bits() != 0 {
            return Err(CheckoutRefusal::SelectiveCheckout(format!(
                "skip-worktree entry {path}"
            )));
        }
        if !in_scope(&entry.path) {
            continue;
        }
        if entry.flags & IndexEntryFlag::VALID.bits() != 0 {
            return Err(CheckoutRefusal::StatusUnknown(format!(
                "assume-unchanged entry {path}"
            )));
        }
        // Stage bits 12-13 are nonzero for a conflicted entry.
        if (entry.flags >> 12) & 0x3 != 0 {
            return Err(CheckoutRefusal::StatusUnknown(format!(
                "conflicted entry {path}"
            )));
        }
        if entry.mode == 0o160000 {
            return Err(CheckoutRefusal::SubmodulePresent(format!("gitlink {path}")));
        }
        if std::str::from_utf8(&entry.path).is_err() {
            return Err(CheckoutRefusal::StatusUnknown(format!(
                "non-UTF-8 index path {path}"
            )));
        }
    }
    let head = repo
        .head()
        .and_then(|head| head.peel_to_commit())
        .map_err(|error| CheckoutRefusal::GitError(format!("HEAD: {error}")))?;
    let (dirty, non_utf8, _ignored, unverified, diagnostic) = dirty_worktree_paths_and_ignored(
        repo,
        (!scope.is_empty()).then_some(scope.as_str()),
        None,
        &is_cancelled,
    )
    .map_err(|error| {
        if is_cancelled() {
            CheckoutRefusal::Cancelled
        } else {
            CheckoutRefusal::StatusUnknown(format!("git status: {error}"))
        }
    })?;
    if unverified {
        return Err(CheckoutRefusal::StatusUnknown(format!(
            "git status coverage unverified: {}",
            String::from_utf8_lossy(&diagnostic)
        )));
    }
    if !non_utf8.is_empty() {
        return Err(CheckoutRefusal::StatusUnknown(format!(
            "non-UTF-8 dirty paths: {non_utf8:?}"
        )));
    }
    // Files the analyzer itself writes beneath the workspace (the default
    // `.bifrost/cache` store, a workspace-local pack catalog) are not edits.
    let owned = crate::analyzer::project::AnalyzerOwnedPaths::new(&workdir.join(Path::new(&scope)));
    let dirty = dirty
        .into_iter()
        .filter(|path| !owned.contains(&workdir.join(path)))
        .map(|path| {
            let identity = crate::content_digest::stat_identity(&workdir.join(&path))
                .map_err(|error| CheckoutRefusal::StatusUnknown(format!("stat {path}: {error}")))?;
            Ok((path, identity))
        })
        .collect::<std::result::Result<_, CheckoutRefusal>>()?;
    Ok(CheckoutObservation {
        head_commit: head.id(),
        head_tree: head.tree_id(),
        index: index_identity,
        dirty,
    })
}

/// A digest of every setting outside the tree that changes how a blob becomes
/// the bytes Bifrost reads (#15006): the `filter.*` driver settings,
/// `core.autocrlf`, `core.eol`, and the content of `$GIT_DIR/info/attributes`.
/// Semantic-pack documents are added by the MCP layer, which owns them.
pub fn git_content_config_digest(repo: &Repository) -> Result<[u8; 32]> {
    let workdir = workdir(repo)?;
    let settings = git_config_entries(workdir, r"^(filter\..*|core\.autocrlf|core\.eol)$")?;
    // Later entries override earlier ones, so keep the configuration order.
    let mut hasher =
        crate::analyzer::canonical_hash::CanonicalHasher::new(b"bifrost.git-content-config.v2");
    for (name, value) in &settings {
        hasher.field("name", name);
        hasher.field("value", value);
    }
    // The effective attribute files outside the tree: `core.attributesFile`
    // (by default `$XDG_CONFIG_HOME/git/attributes`, else
    // `~/.config/git/attributes`), and `info/attributes` in the common Git
    // directory, which a linked worktree shares with the main checkout.
    let global = match git_config_path(workdir, "core.attributesFile")? {
        // Git resolves a relative value from the worktree it runs in.
        Some(path) => Some(workdir.join(path)),
        None => std::env::var_os("XDG_CONFIG_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .map(|config| config.join("git").join("attributes")),
    };
    let info = repo.commondir().join("info").join("attributes");
    for (label, path) in [
        ("global-attributes", global),
        ("info-attributes", Some(info)),
    ] {
        let Some(path) = path else {
            hasher.field(label, b"unset");
            continue;
        };
        hasher.field(label, path.as_os_str().as_encoded_bytes());
        let stores = crate::cache_db::open_store_read_guard();
        if stores.is_open_store_file(&path) {
            return Err(format!(
                "refusing to read open cache store file {}",
                path.display()
            ));
        }
        match crate::content_digest::open_regular_file(&path) {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut file, &mut bytes)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                drop(file);
                drop(stores);
                hasher.field("bytes", &bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                hasher.field("absent", &[]);
            }
            // A FIFO or directory at the path: Git cannot read attributes from
            // it either, and opening it must not block.
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                hasher.field("not-regular", &[]);
            }
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Ok(hasher.finish())
}

/// The value of path-typed configuration `key` as Git expands it (`~`), or
/// `None` when unset, read under the hardened environment.
fn git_config_path(workdir: &Path, key: &str) -> Result<Option<PathBuf>> {
    let request = hardened_git_process(
        workdir,
        vec![
            "-c".into(),
            "core.fsmonitor=false".into(),
            "-c".into(),
            "submodule.recurse=false".into(),
            "config".into(),
            "--type=path".into(),
            "--get".into(),
            key.into(),
        ],
        None,
        format!("git config {key} in {}", workdir.display()),
    );
    let output = crate::process::run_bounded_process(&request, || false)?;
    match output.status.code() {
        Some(0) => {
            let mut value = output.stdout;
            if value.last() == Some(&b'\n') {
                value.pop();
            }
            Ok(Some(bytes_to_path(&value)))
        }
        Some(1) if output.stdout.is_empty() => Ok(None),
        _ => Err(format!(
            "git config {key} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )),
    }
}

fn normalize_crlf_to_lf(bytes: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
            normalized.push(b'\n');
            index += 2;
        } else {
            normalized.push(bytes[index]);
            index += 1;
        }
    }
    normalized
}

/// Why recorded inputs do not match a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedInputMismatch {
    /// An input's recorded blob is not what the commit (or, outside the tree,
    /// the current disk) says it should be, or an absent candidate exists.
    Differs(String),
    /// The comparison could not be completed.
    Failed(String),
}

/// Compare every input a generation recorded with the commit tree `tree`
/// (#15006). `present` holds repository-relative paths with the blob of the
/// bytes the generation read; `absent` holds repository-relative candidates
/// it probed and found absent. The caller has already observed a clean
/// status at that commit, so for a tracked path the current visible bytes are
/// Git's checkout of the tree blob.
///
/// Expected blob per input:
/// - tracked, untransformed regular file: the tree blob, or, when a
///   line-ending conversion makes the visible bytes differ, the hash of the
///   current visible bytes;
/// - tracked, transformed (`filter`, `ident`, `working-tree-encoding`): the
///   hash of the current visible bytes, since one blob can have several
///   visible forms;
/// - tracked symlink: the link text must be the tree blob, and the recorded
///   blob must be the hash of the target's current bytes;
/// - not in the tree (an ignored configuration file, an untracked admitted
///   file): the hash of its current bytes.
///
/// Absent candidates must still be absent.
pub fn verify_recorded_inputs(
    repo: &Repository,
    tree: Oid,
    present: &[(String, Oid)],
    absent: &[String],
    is_cancelled: impl Fn() -> bool,
) -> std::result::Result<(), RecordedInputMismatch> {
    use RecordedInputMismatch::{Differs, Failed};
    let workdir = workdir(repo).map_err(Failed)?;
    let tree = repo
        .find_tree(tree)
        .map_err(|error| Failed(format!("tree {tree}: {error}")))?;
    let tracked: Vec<String> = present
        .iter()
        .filter(|(path, _)| tree.get_path(Path::new(path)).is_ok())
        .map(|(path, _)| path.clone())
        .collect();
    let tracked: Vec<&str> = tracked.iter().map(String::as_str).collect();
    let transformed =
        content_transformed_paths(workdir, &tracked, &is_cancelled).map_err(Failed)?;
    let blob_sizes = canonical_blob_sizes(
        repo,
        present
            .iter()
            .filter_map(|(path, _)| tree.get_path(Path::new(path)).ok().map(|entry| entry.id())),
    );
    // Opened non-blocking and only as a regular file: a recorded input that
    // became a FIFO must not hang the capture, which can hold the session
    // write lock.
    let current_bytes =
        |path: &str| -> std::result::Result<Option<Vec<u8>>, RecordedInputMismatch> {
            let absolute = workdir.join(path);
            let stores = crate::cache_db::open_store_read_guard();
            if stores.is_open_store_file(&absolute) {
                return Err(Failed(format!(
                    "refusing to read open cache store file {}",
                    absolute.display()
                )));
            }
            let mut file = match crate::content_digest::open_regular_file(&absolute) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                    return Err(Differs(format!("{path} is not a regular file")));
                }
                Err(error) => return Err(Failed(format!("open {path}: {error}"))),
            };
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut bytes)
                .map_err(|error| Failed(format!("read {path}: {error}")))?;
            drop(file);
            drop(stores);
            Ok(Some(bytes))
        };
    let current = |path: &str| -> std::result::Result<Option<Oid>, RecordedInputMismatch> {
        current_bytes(path)?
            .map(|bytes| {
                Oid::hash_object(ObjectType::Blob, &bytes)
                    .map_err(|error| Failed(error.to_string()))
            })
            .transpose()
    };
    for (path, recorded) in present {
        if is_cancelled() {
            return Err(Failed("cancelled".into()));
        }
        let entry = tree.get_path(Path::new(path)).ok();
        let matches = match entry {
            Some(entry) if entry.filemode() == 0o120000 => {
                let link = std::fs::read_link(workdir.join(path))
                    .map_err(|error| Differs(format!("symlink {path}: {error}")))?;
                let text = Oid::hash_object(
                    ObjectType::Blob,
                    &git_symlink_target_bytes(&link).map_err(Failed)?,
                )
                .map_err(|error| Failed(error.to_string()))?;
                text == entry.id() && current(path)? == Some(*recorded)
            }
            Some(entry) if entry.kind() == Some(ObjectType::Blob) => {
                // The tree blob stands for the visible bytes only when no
                // transform applies and the visible size is the blob size: a
                // line-ending conversion changes the size, while text
                // normalization can keep the status clean.
                if transformed.contains(path) {
                    current(path)? == Some(*recorded)
                } else {
                    let canonical_size = blob_sizes.get(&entry.id()).copied().flatten();
                    let disk_size = std::fs::metadata(workdir.join(path)).ok().map(|m| m.len());
                    if canonical_size.is_some() && canonical_size == disk_size {
                        entry.id() == *recorded
                    } else if let Some(disk_bytes) = current_bytes(path)? {
                        let disk_oid = Oid::hash_object(ObjectType::Blob, &disk_bytes)
                            .map_err(|error| Failed(error.to_string()))?;
                        let blob = repo
                            .find_blob(entry.id())
                            .map_err(|error| Failed(error.to_string()))?;
                        disk_oid == *recorded
                            && normalize_crlf_to_lf(&disk_bytes)
                                == normalize_crlf_to_lf(blob.content())
                    } else {
                        false
                    }
                }
            }
            Some(entry) => {
                return Err(Differs(format!(
                    "{path} is a {:?} in the commit",
                    entry.kind()
                )));
            }
            None => current(path)? == Some(*recorded),
        };
        if !matches {
            return Err(Differs(format!("{path}: recorded blob {recorded}")));
        }
    }
    for path in absent {
        match std::fs::symlink_metadata(workdir.join(path)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(Differs(format!("absent candidate {path} exists"))),
            Err(error) => return Err(Failed(format!("stat {path}: {error}"))),
        }
    }
    Ok(())
}

/// Why diffing two revision trees in workspace scope cannot proceed safely
/// (#15006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionDiffRefusal {
    /// `submodule_present`: a gitlink (mode 160000) appeared in the diff in
    /// workspace scope.
    SubmodulePresent(String),
    /// `configuration_changed`: a `.gitattributes` file changed in workspace
    /// scope or any ancestor directory up to the repository root.
    ConfigurationChanged(String),
    /// `status_unknown`: a changed path in scope is not valid UTF-8.
    StatusUnknown(String),
    /// `git_error`: libgit2 failed to read a tree or compute the diff.
    GitError(String),
}

/// Compute workspace-relative paths changed between `from_tree` and `to_tree`
/// within `scope` (repository-relative, empty for the repository root), taking
/// additions, modifications, deletions, and both sides of renames.
///
/// Refuses `ConfigurationChanged` if any `.gitattributes` file changed in
/// `scope` or in any ancestor directory of `scope` up to the repository root;
/// refuses `SubmodulePresent` if any diff entry in `scope` is a gitlink;
/// refuses `StatusUnknown` if any path in `scope` is not valid UTF-8.
pub fn diff_revision_trees_in_scope(
    repo: &Repository,
    from_tree: Oid,
    to_tree: Oid,
    scope: &Path,
) -> std::result::Result<std::collections::BTreeSet<PathBuf>, RevisionDiffRefusal> {
    if scope.to_str().is_none() {
        return Err(RevisionDiffRefusal::StatusUnknown(
            "workspace scope is not UTF-8".into(),
        ));
    }
    let scope_slash = crate::path_utils::workspace_relative_slash_path(scope);
    let mut ancestor_attributes: Vec<String> = vec![".gitattributes".to_owned()];
    if !scope_slash.is_empty() {
        let mut prefix = String::new();
        for segment in scope_slash.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(segment);
            ancestor_attributes.push(format!("{prefix}/.gitattributes"));
        }
    }

    let from = repo.find_tree(from_tree).map_err(|error| {
        RevisionDiffRefusal::GitError(format!("from tree {from_tree}: {error}"))
    })?;
    let to = repo
        .find_tree(to_tree)
        .map_err(|error| RevisionDiffRefusal::GitError(format!("to tree {to_tree}: {error}")))?;
    let diff = repo
        .diff_tree_to_tree(Some(&from), Some(&to), None)
        .map_err(|error| RevisionDiffRefusal::GitError(format!("diff_tree_to_tree: {error}")))?;

    let mut changed = std::collections::BTreeSet::new();
    for delta in diff.deltas() {
        for file in [delta.old_file(), delta.new_file()] {
            let Some(bytes) = file.path_bytes() else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            if ancestor_attributes
                .iter()
                .any(|attr| attr.as_bytes() == bytes)
            {
                return Err(RevisionDiffRefusal::ConfigurationChanged(format!(
                    "ancestor attributes changed: {}",
                    String::from_utf8_lossy(bytes)
                )));
            }
            let relative_bytes = if scope_slash.is_empty() {
                bytes
            } else if let Some(rest) = bytes
                .strip_prefix(scope_slash.as_bytes())
                .and_then(|rest| rest.strip_prefix(b"/"))
            {
                rest
            } else {
                continue;
            };
            if relative_bytes == b".gitattributes" || relative_bytes.ends_with(b"/.gitattributes") {
                return Err(RevisionDiffRefusal::ConfigurationChanged(format!(
                    "attributes changed in workspace scope: {}",
                    String::from_utf8_lossy(bytes)
                )));
            }
            if file.mode() == git2::FileMode::Commit {
                return Err(RevisionDiffRefusal::SubmodulePresent(format!(
                    "gitlink changed in workspace scope: {}",
                    String::from_utf8_lossy(bytes)
                )));
            }
            let relative_str = std::str::from_utf8(relative_bytes).map_err(|_| {
                RevisionDiffRefusal::StatusUnknown(format!(
                    "non-UTF-8 diff path in workspace scope: {}",
                    String::from_utf8_lossy(bytes)
                ))
            })?;
            changed.insert(PathBuf::from(relative_str));
        }
    }
    Ok(changed)
}

/// Compute the visible-byte SHA-256 digest of every tracked regular file in
/// `scope` to which Git applies a content transformation (`filter`,
/// `eol`/`text`, `ident`, or `working-tree-encoding`).
///
/// For repositories without transformed paths, returns an empty map without
/// reading file bodies.
pub fn transformed_path_visible_digests(
    repo: &Repository,
    scope: &Path,
    is_cancelled: impl Fn() -> bool,
) -> std::result::Result<std::collections::BTreeMap<PathBuf, [u8; 32]>, CheckoutRefusal> {
    let workdir = workdir(repo).map_err(CheckoutRefusal::GitError)?;
    if scope.to_str().is_none() {
        return Err(CheckoutRefusal::StatusUnknown(
            "workspace scope is not UTF-8".into(),
        ));
    }
    let scope_slash = crate::path_utils::workspace_relative_slash_path(scope);
    let classify = |stage: &str, error: git2::Error| {
        let message = error.to_string();
        if message.contains("sdir") {
            CheckoutRefusal::SelectiveCheckout(format!("sparse index: {message}"))
        } else {
            CheckoutRefusal::StatusUnknown(format!("index {stage}: {message}"))
        }
    };
    let mut index = repo.index().map_err(|error| classify("open", error))?;
    index.read(true).map_err(|error| classify("read", error))?;

    let mut tracked_repo_paths: Vec<String> = Vec::new();
    for entry in index.iter() {
        if entry.mode == 0o160000 || entry.mode == 0o120000 {
            continue;
        }
        let in_scope = scope_slash.is_empty()
            || entry
                .path
                .strip_prefix(scope_slash.as_bytes())
                .is_some_and(|rest| rest.first() == Some(&b'/'));
        if !in_scope {
            continue;
        }
        let path_str = std::str::from_utf8(&entry.path).map_err(|_| {
            CheckoutRefusal::StatusUnknown(format!(
                "non-UTF-8 index path: {}",
                String::from_utf8_lossy(&entry.path)
            ))
        })?;
        tracked_repo_paths.push(path_str.to_owned());
    }
    if tracked_repo_paths.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let refs: Vec<&str> = tracked_repo_paths.iter().map(String::as_str).collect();
    let transformed =
        content_transformed_paths(workdir, &refs, &is_cancelled).map_err(|error| {
            if is_cancelled() {
                CheckoutRefusal::Cancelled
            } else {
                CheckoutRefusal::StatusUnknown(format!("check-attr: {error}"))
            }
        })?;
    if transformed.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }

    let mut digests = std::collections::BTreeMap::new();
    for repo_path in transformed {
        if is_cancelled() {
            return Err(CheckoutRefusal::Cancelled);
        }
        let ws_rel = if scope_slash.is_empty() {
            PathBuf::from(&repo_path)
        } else if let Some(rest) = repo_path
            .strip_prefix(&scope_slash)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            PathBuf::from(rest)
        } else {
            continue;
        };
        let absolute = workdir.join(&repo_path);
        let stores = crate::cache_db::open_store_read_guard();
        if stores.is_open_store_file(&absolute) {
            return Err(CheckoutRefusal::StatusUnknown(format!(
                "refusing to read open cache store file {}",
                absolute.display()
            )));
        }
        let mut hasher = crate::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost.transformed-visible.v1",
        );
        match crate::content_digest::open_regular_file(&absolute) {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|error| {
                    CheckoutRefusal::StatusUnknown(format!("read {repo_path}: {error}"))
                })?;
                drop(file);
                drop(stores);
                hasher.field("present", &bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                drop(stores);
                hasher.field("absent", &[]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                drop(stores);
                hasher.field("not-regular", &[]);
            }
            Err(error) => {
                drop(stores);
                return Err(CheckoutRefusal::StatusUnknown(format!(
                    "open {repo_path}: {error}"
                )));
            }
        }
        digests.insert(ws_rel, hasher.finish());
    }
    Ok(digests)
}

/// Classification of the resolved target of a tracked symlink (#15006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackedSymlinkTargetKind {
    Absent,
    RegularFile,
    Directory,
    Other,
}

/// Observed state of one tracked symlink and the target it resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedSymlinkTargetObservation {
    pub link_target: Vec<u8>,
    pub target_kind: TrackedSymlinkTargetKind,
    pub target_identity: Option<crate::content_digest::FileIdentity>,
}

/// Observe every tracked symlink (index mode `120000`) inside `scope`, whether
/// its target is admitted, ignored, a directory, or dangling.
pub fn tracked_symlink_observations_in_scope(
    repo: &Repository,
    scope: &Path,
) -> std::result::Result<
    std::collections::BTreeMap<PathBuf, TrackedSymlinkTargetObservation>,
    CheckoutRefusal,
> {
    let workdir = workdir(repo).map_err(CheckoutRefusal::GitError)?;
    if scope.to_str().is_none() {
        return Err(CheckoutRefusal::StatusUnknown(
            "workspace scope is not UTF-8".into(),
        ));
    }
    let scope_slash = crate::path_utils::workspace_relative_slash_path(scope);
    let classify = |stage: &str, error: git2::Error| {
        let message = error.to_string();
        if message.contains("sdir") {
            CheckoutRefusal::SelectiveCheckout(format!("sparse index: {message}"))
        } else {
            CheckoutRefusal::StatusUnknown(format!("index {stage}: {message}"))
        }
    };
    let mut index = repo.index().map_err(|error| classify("open", error))?;
    index.read(true).map_err(|error| classify("read", error))?;

    let mut observations = std::collections::BTreeMap::new();
    for entry in index.iter() {
        if entry.mode != 0o120000 {
            continue;
        }
        let rel_bytes = if scope_slash.is_empty() {
            entry.path.as_slice()
        } else if let Some(rest) = entry
            .path
            .strip_prefix(scope_slash.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"/"))
        {
            rest
        } else {
            continue;
        };
        let repo_rel = std::str::from_utf8(&entry.path).map_err(|_| {
            CheckoutRefusal::StatusUnknown(format!(
                "non-UTF-8 symlink path: {}",
                String::from_utf8_lossy(&entry.path)
            ))
        })?;
        let ws_rel = std::str::from_utf8(rel_bytes).map_err(|_| {
            CheckoutRefusal::StatusUnknown(format!(
                "non-UTF-8 symlink path: {}",
                String::from_utf8_lossy(rel_bytes)
            ))
        })?;
        let abs = workdir.join(repo_rel);
        let link_target = match std::fs::read_link(&abs) {
            Ok(target) => git_symlink_target_bytes(&target).map_err(|error| {
                CheckoutRefusal::StatusUnknown(format!("symlink {repo_rel}: {error}"))
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                // Non-symlink replacement (e.g. regular file on disk) or IO error.
                if std::fs::symlink_metadata(&abs).is_ok() {
                    Vec::new()
                } else {
                    return Err(CheckoutRefusal::StatusUnknown(format!(
                        "read_link {repo_rel}: {error}"
                    )));
                }
            }
        };
        let (target_kind, target_identity) = match std::fs::metadata(&abs) {
            Ok(meta) => {
                let kind = if meta.is_file() {
                    TrackedSymlinkTargetKind::RegularFile
                } else if meta.is_dir() {
                    TrackedSymlinkTargetKind::Directory
                } else {
                    TrackedSymlinkTargetKind::Other
                };
                let identity = crate::content_digest::stat_identity(&abs).map_err(|error| {
                    CheckoutRefusal::StatusUnknown(format!(
                        "stat symlink target {repo_rel}: {error}"
                    ))
                })?;
                (kind, identity)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (TrackedSymlinkTargetKind::Absent, None)
            }
            Err(error) => {
                return Err(CheckoutRefusal::StatusUnknown(format!(
                    "metadata symlink target {repo_rel}: {error}"
                )));
            }
        };
        observations.insert(
            PathBuf::from(ws_rel),
            TrackedSymlinkTargetObservation {
                link_target,
                target_kind,
                target_identity,
            },
        );
    }
    Ok(observations)
}

/// `None` when the entry is a live cache store file, which has no blob identity.
///
/// The entry's working bytes are resolved through the contained hasher even
/// when the index records a symbolic link: a link that stays inside the
/// workdir contributes its target's bytes, and an escaping link is refused.
#[cfg(any(test, feature = "test-support"))]
pub fn resolve_index_entry_oid(workdir: &Path, entry: &IndexEntry) -> Result<Option<Oid>> {
    let rel = index_path_to_string(entry)?;
    let checkout = crate::contained_read::ContainedRoot::open(workdir)
        .map_err(|error| format!("opening workdir {}: {error}", workdir.display()))?;
    contained_working_tree_file_oid_in_root(&checkout, Path::new(&rel))
        .map_err(|error| error.to_string())
}

pub fn index_path_to_string(entry: &IndexEntry) -> Result<String> {
    String::from_utf8(entry.path.clone()).map_err(|err| format!("non-UTF-8 git index path: {err}"))
}

#[cfg(test)]
thread_local! {
    static GIT_ENUMERATION_OUTPUT: std::cell::RefCell<Option<(Vec<u8>, Vec<u8>)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn override_enumeration_output(
    mut output: crate::process::BoundedProcessOutput,
) -> crate::process::BoundedProcessOutput {
    GIT_ENUMERATION_OUTPUT.with(|replacement| {
        if let Some((stdout, stderr)) = replacement.borrow_mut().take() {
            output.stdout = stdout;
            output.stderr = stderr;
        }
    });
    output
}

fn capture_dirty_paths(repo: &Repository) -> Result<Option<(HashSet<String>, Vec<PathBuf>)>> {
    let workdir = workdir(repo)?;
    // --deduplicate is a no-op with --others and proves Git >= 2.31 in this
    // listing process; older Git falls back to status when it rejects the flag.
    let filter_drivers = git_filter_drivers(workdir)?;
    let commands: [&[&str]; 2] = [
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "--deduplicate",
            "-z",
        ],
        &[
            "diff",
            "--cached",
            "--name-only",
            "--no-renames",
            "--ignore-submodules=all",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
        ],
    ];
    let mut dirty = HashSet::new();
    let mut non_utf8 = Vec::new();
    for args in commands {
        let description = format!("git {} in {}", args[0], workdir.display());
        let request =
            hardened_git_request_with_filters(workdir, args, None, description, &filter_drivers)?;
        let output = crate::process::run_bounded_process(&request, || false)?;
        if args[0] == "ls-files" && output.status.code() == Some(129) {
            return Ok(None);
        }
        #[cfg(test)]
        let output = override_enumeration_output(output);
        if !output.status.success() {
            return Err(format!(
                "git {} failed: {}",
                args[0],
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        if !output.stderr.is_empty()
            || (!output.stdout.is_empty() && output.stdout.last() != Some(&0))
            || output.stdout.windows(2).any(|window| window == [0, 0])
            || output.stdout.first() == Some(&0)
        {
            return Err(format!("git {} output coverage unverified", args[0]));
        }
        for path in output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
        {
            if std::str::from_utf8(path).is_err() {
                non_utf8.push(bytes_to_path(path));
            }
            dirty.insert(String::from_utf8_lossy(path).into_owned());
        }
    }
    Ok(Some((dirty, non_utf8)))
}

fn dirty_worktree_paths_with_non_utf8(
    repo: &Repository,
    subtree: Option<&str>,
) -> Result<(HashSet<String>, Vec<std::path::PathBuf>)> {
    let (dirty, invalid, _, unverified, diagnostic) =
        dirty_worktree_paths_and_ignored(repo, subtree, None, || false)?;
    if unverified {
        return Err(format!(
            "git status coverage unverified: {}",
            String::from_utf8_lossy(&diagnostic)
        ));
    }
    Ok((dirty, invalid))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static STATUS_SCAN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count status scans on the current thread during a directed test.
#[cfg(any(test, feature = "test-support"))]
pub fn measure_status_scans<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = STATUS_SCAN_COUNT.with(std::cell::Cell::get);
    let result = f();
    let after = STATUS_SCAN_COUNT.with(std::cell::Cell::get);
    (result, after - before)
}

#[cfg(any(test, feature = "test-support"))]
pub fn current_status_scan_count() -> usize {
    STATUS_SCAN_COUNT.with(std::cell::Cell::get)
}

type GitStatusPaths = (HashSet<String>, Vec<PathBuf>, Vec<PathBuf>, bool, Vec<u8>);

fn dirty_worktree_paths_and_ignored(
    repo: &Repository,
    subtree: Option<&str>,
    pre_inputs: Option<&crate::analyzer::project::ignore_inputs::GitPreInputs>,
    is_cancelled: impl Fn() -> bool,
) -> Result<GitStatusPaths> {
    #[cfg(any(test, feature = "test-support"))]
    STATUS_SCAN_COUNT.with(|count| count.set(count.get() + 1));
    let _scope = crate::profiling::scope("gitblob::dirty_worktree_paths");
    let workdir = workdir(repo)?;
    let warnings_supported =
        crate::analyzer::project::ignore_inputs::supports_unreadable_dir_warnings(workdir);
    // libgit2's recursive index-to-worktree diff can rescan very large trees
    // one entry at a time. Native Git uses its optimized index and filesystem
    // checks for the same dirty overlay. This matters for repositories such as
    // Firefox, where the libgit2 scan exceeded the MCP request budget.
    let mut args = vec![
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignore-submodules=all",
    ];
    if warnings_supported {
        args.push("--no-ahead-behind");
    }
    if crate::analyzer::project::ignore_inputs::supports_matching(workdir) {
        args.push("--ignored=matching");
    }
    // Porcelain paths stay relative to the working directory root, so the
    // pathspec changes only which part of the tree Git walks. `:(literal)`
    // keeps a directory name containing `*`, `?`, `[`, or a leading `:`
    // from being read as pathspec magic.
    // A trailing slash makes Git warn for an absent scoped directory. Query
    // the same component without it and retain the original prefix when
    // selecting paths, so a missing scope remains an exact empty listing.
    let literal_subtree = subtree.map(|subtree| {
        let path = subtree.trim_end_matches('/');
        format!(":(literal){}", if path.is_empty() { subtree } else { path })
    });
    if let Some(subtree) = literal_subtree.as_deref() {
        args.push("--");
        args.push(subtree);
    }
    // A regular file read can block in a worktree's filesystem provider. The
    // shared runner terminates and reaps the child and its descendants on
    // GIT_WORKTREE_SCAN_TIMEOUT. Preserve the complete porcelain stream; no
    // output is silently truncated. The request is hardened against filter,
    // hook and fsmonitor execution.
    let description = format!("git status in {}", workdir.display());
    // A receipt's drivers may come from an earlier capture. Re-prove its
    // config inputs just before the spawn, so a driver added since then is
    // still neutralized; this leaves the same window as reading the config
    // here. The receipt reads its config under the same hardened environment
    // as this status. Reuse is still declined when the inherited environment
    // carries variables hardening strips (an inherited `GIT_DIR`), and on any
    // doubt or failed stat the reading path runs.
    let receipt_drivers = pre_inputs
        .filter(|pre_inputs| {
            inherited_git_environment_is_hardened() && matches!(pre_inputs.inputs.valid(), Ok(true))
        })
        .map(|pre_inputs| pre_inputs.filter_drivers.as_slice());
    let request = match receipt_drivers {
        Some(drivers) => {
            hardened_git_request_with_filters(workdir, &args, None, description, drivers)?
        }
        None => hardened_git_request(workdir, &args, None, description)?,
    };
    let output = crate::process::run_bounded_process(&request, is_cancelled)?;
    #[cfg(test)]
    let output = override_enumeration_output(output);
    if !output.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let (dirty, non_utf8, ignored, malformed) = parse_status_records(&output.stdout);
    // `git status` reports `opendir()` failures on stderr (caught by the
    // `!output.stderr.is_empty()` gate below, #21264), whereas upstream Git's
    // `dir.c::read_cached_dir` treats a mid-stream `readdir()` failure (such as
    // `EIO`/`ESTALE` after `opendir()` succeeded) as end-of-directory with no
    // warning and exit status 0. Untracked files past that point are an
    // explicit upstream Git/OS boundary rather than a detectable listing error
    // (#22082); tracked files remain unaffected because they come from the
    // index.
    let unverified = malformed || !output.stderr.is_empty() || !warnings_supported;
    Ok((dirty, non_utf8, ignored, unverified, output.stderr))
}

fn parse_status_records(stdout: &[u8]) -> (HashSet<String>, Vec<PathBuf>, Vec<PathBuf>, bool) {
    let mut ignored = Vec::new();
    let mut dirty = HashSet::new();
    let mut non_utf8 = Vec::new();
    let mut malformed = !stdout.is_empty() && stdout.last() != Some(&0);
    let mut fields = stdout.split(|byte| *byte == 0).peekable();
    while let Some(field) = fields.next() {
        if field.is_empty() {
            if fields.peek().is_some() {
                malformed = true;
            }
            continue;
        }
        if field.len() < 4 || field[2] != b' ' {
            malformed = true;
            continue;
        }
        let status = &field[..2];
        let path = &field[3..];
        if status == b"  "
            || !status.iter().all(|byte| b" MADRCUT?!".contains(byte))
            || ((status.contains(&b'?') || status.contains(&b'!'))
                && status != b"??"
                && status != b"!!")
        {
            malformed = true;
            continue;
        }
        if status == b"!!" {
            ignored.push(bytes_to_path(path));
        }
        if status != b"  " && status != b"!!" {
            if std::str::from_utf8(path).is_err() {
                non_utf8.push(bytes_to_path(path));
            }
            dirty.insert(String::from_utf8_lossy(path).into_owned());
            if status.contains(&b'R') || status.contains(&b'C') {
                match fields.next().filter(|previous| !previous.is_empty()) {
                    Some(previous) => {
                        if std::str::from_utf8(previous).is_err() {
                            non_utf8.push(bytes_to_path(previous));
                        }
                        dirty.insert(String::from_utf8_lossy(previous).into_owned());
                    }
                    None => malformed = true,
                }
            }
        }
    }
    (dirty, non_utf8, ignored, malformed)
}

pub(crate) fn bytes_to_path(bytes: &[u8]) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(bytes).into()
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Stamp a regular file for saved-disk blob reuse only on trusted local
/// storage and after excluding registered stores, including inode aliases.
pub fn reusable_capture_stat(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
    metadata: &cap_std::fs::Metadata,
) -> Option<WorkingTreeFileStat> {
    if !metadata.is_file()
        || crate::cache_db::open_store_read_guard().is_open_store_metadata(root, rel, metadata)
    {
        return None;
    }
    let stat = WorkingTreeFileStat::from_cap_metadata(metadata);
    crate::content_digest::contained_on_trusted_local_file_system(root, rel, &stat).then_some(stat)
}

/// Contained stat of the regular file at `rel` beneath `root`, stamped for
/// identity comparison. Anything but a regular file is [`NonRegularFile`]'s
/// error; a path that resolves outside the root carries the typed refusal.
pub fn stat_regular_file(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
) -> io::Result<WorkingTreeFileStat> {
    let metadata = root.metadata(rel)?;
    if !metadata.is_file() {
        return Err(crate::contained_read::NonRegularFile::error());
    }
    Ok(WorkingTreeFileStat::from_cap_metadata(&metadata))
}

/// Hash the regular file at `rel` beneath `root` as a Git blob through the
/// contained opener, streaming in bounded memory and skipping any live cache
/// store registered in this process (#13703).
///
/// The returned resolution is paired with the stamp observed on the opened
/// handle. The stamps must agree at every observation: the pre-open path stat,
/// the opened handle before and after hashing, and the post-hash path stat.
/// A disagreement is [`UnstableWorkingTreeFile`]'s typed error, so the
/// resolution layer can map only genuine length/stamp instability to
/// [`LiveOidOutcome::Unstable`] while unrelated I/O errors propagate. A
/// containment refusal at the post-hash stat takes precedence over both.
pub fn hash_working_file(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
) -> io::Result<Option<WorkingTreeResolution>> {
    Ok(with_stable_working_file(root, rel, |handle, len| {
        hash_blob_reader(handle, len, None).map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) {
                UnstableWorkingTreeFile::error()
            } else {
                error
            }
        })
    })?
    .map(|(oid, stat)| WorkingTreeResolution { oid, stat }))
}

/// Read visible bytes through the same guarded, stable observation used by the
/// streaming hasher. A live registered store returns `None` without opening it.
pub fn read_working_file(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
) -> io::Result<Option<(Vec<u8>, WorkingTreeFileStat)>> {
    with_stable_working_file(root, rel, |mut handle, len| {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut handle, &mut bytes)?;
        if bytes.len() as u64 != len {
            return Err(UnstableWorkingTreeFile::error());
        }
        Ok(bytes)
    })
}

/// Scan visible bytes through the same guarded, stable observation used by
/// [`read_working_file`]: the scan receives the opened regular file and its
/// recorded length, and a live registered store returns `None` without opening
/// it, so closing the data descriptor cannot release the store's POSIX locks.
pub fn scan_working_file<T>(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
    scan: impl FnOnce(&std::fs::File, u64) -> io::Result<T>,
) -> io::Result<Option<(T, WorkingTreeFileStat)>> {
    with_stable_working_file(root, rel, scan)
}

fn with_stable_working_file<T>(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
    read: impl FnOnce(&std::fs::File, u64) -> io::Result<T>,
) -> io::Result<Option<(T, WorkingTreeFileStat)>> {
    let stores = crate::cache_db::open_store_read_guard();
    let metadata = root.metadata(rel)?;
    if !metadata.is_file() {
        return Err(crate::contained_read::NonRegularFile::error());
    }
    // A live store file is not source, so it has no identity. On Linux the
    // check runs again against the pinned inode below, because this path stat
    // can race a rename that substitutes a registered store.
    #[cfg(not(target_os = "linux"))]
    if stores.is_open_store_contained(root, rel, &metadata) {
        return Ok(None);
    }
    let pre_stat = WorkingTreeFileStat::from_cap_metadata(&metadata);
    #[cfg(test)]
    {
        HASH_WORKING_FILE_CALLS.with(|calls| calls.set(calls.get() + 1));
        BEFORE_WORKING_TREE_HASH.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }
    // The pre-stat above already observed a regular file; losing it or seeing a
    // non-regular replacement before open is an interrupted observation and
    // carries the same instability as a post-open loss. A containment refusal
    // remains the stronger typed signal.
    fn observation_error(error: io::Error) -> io::Error {
        if crate::contained_read::refusal(&error).is_some() {
            return error;
        }
        if matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) || crate::contained_read::NonRegularFile::is(&error)
        {
            return UnstableWorkingTreeFile::error();
        }
        error
    }
    // The inode is pinned by an `O_PATH` descriptor and judged before any data
    // descriptor exists, so a path swapped for a live store between the stat
    // above and the open cannot be opened, and its POSIX locks are never
    // released (#13703).
    #[cfg(target_os = "linux")]
    let handle = match root.open_regular_file_if_allowed(rel, |dev, ino| {
        stores.is_open_store_identity(root, rel, dev, ino)
    }) {
        Ok(Some(handle)) => handle,
        Ok(None) => return Ok(None),
        Err(error) => return Err(observation_error(error)),
    };
    // Elsewhere the identity is read by path and the file opened afterwards, so
    // a store swapped in between is still opened. Judging the opened descriptor
    // instead cannot help: closing it releases the store's POSIX locks
    // (#13703), and bundled SQLite has no open-file-description lock VFS.
    #[cfg(not(target_os = "linux"))]
    let handle = match root.open_file(rel) {
        Ok(handle) => handle,
        Err(error) => return Err(observation_error(error)),
    };
    let open_pre_stat = WorkingTreeFileStat::from_std_metadata(&handle.metadata()?);
    if open_pre_stat != pre_stat {
        return Err(UnstableWorkingTreeFile::error());
    }
    let len = open_pre_stat.len();
    let value = read(&handle, len)?;
    let open_post_stat = WorkingTreeFileStat::from_std_metadata(&handle.metadata()?);
    // hash_blob_reader has consumed `handle`; close it before registration of
    // a live store may proceed, and only then drop the guard.
    drop(handle);
    drop(stores);
    if open_post_stat != open_pre_stat {
        return Err(UnstableWorkingTreeFile::error());
    }
    #[cfg(any(test, feature = "test-support"))]
    BEFORE_POST_STAT.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    let post_path_stat = match stat_regular_file(root, rel) {
        Ok(stat) => stat,
        Err(error) => {
            // A containment refusal takes precedence over an unstable or
            // resolved verdict: it is the stronger, typed signal.
            if crate::contained_read::refusal(&error).is_some() {
                return Err(error);
            }
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) || crate::contained_read::NonRegularFile::is(&error)
            {
                return Err(UnstableWorkingTreeFile::error());
            }
            return Err(error);
        }
    };
    if post_path_stat != open_pre_stat {
        return Err(UnstableWorkingTreeFile::error());
    }
    Ok(Some((value, open_pre_stat)))
}

/// The typed outcome of hashing `rel` beneath `root`, for the resolution
/// layer. Only an unrelated I/O failure is an error.
pub fn contained_working_tree_file_outcome(
    root: &crate::contained_read::ContainedRoot,
    rel: &Path,
) -> io::Result<LiveOidOutcome> {
    match hash_working_file(root, rel) {
        Ok(Some(resolution)) => Ok(LiveOidOutcome::Resolved(resolution)),
        Ok(None) => Ok(LiveOidOutcome::OpenStore),
        Err(error) => {
            if let Some(refusal) = crate::contained_read::refusal(&error) {
                Ok(LiveOidOutcome::Refused(refusal.clone()))
            } else if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) {
                Ok(LiveOidOutcome::Absent)
            } else if crate::contained_read::NonRegularFile::is(&error) {
                Ok(LiveOidOutcome::NonRegular)
            } else if UnstableWorkingTreeFile::is(&error) {
                Ok(LiveOidOutcome::Unstable)
            } else {
                Err(error)
            }
        }
    }
}

/// Hash one working-tree file beneath `root` as a Git blob through the
/// contained opener, streaming in bounded memory and skipping any live cache
/// store registered in this process (#13703).
pub fn contained_working_tree_file_oid(root: &Path, rel_path: &Path) -> io::Result<Option<Oid>> {
    let checkout = crate::contained_read::ContainedRoot::open(root)?;
    contained_working_tree_file_oid_in_root(&checkout, rel_path)
}

/// [`contained_working_tree_file_oid`] over an already-opened root, for loops.
pub fn contained_working_tree_file_oid_in_root(
    root: &crate::contained_read::ContainedRoot,
    rel_path: &Path,
) -> io::Result<Option<Oid>> {
    hash_working_file(root, rel_path).map(|resolved| resolved.map(|resolution| resolution.oid))
}

/// Hash an open byte stream as a Git blob. The caller supplies its length from
/// the same open handle. A short read or growth past that length is an error.
pub fn hash_blob_reader(
    mut reader: impl Read,
    len: u64,
    cancellation: Option<&crate::CancellationToken>,
) -> io::Result<Oid> {
    // Ordinary SHA-1 yields the same OID as libgit2 for every non-colliding blob.
    let mut hash = Sha1::new();
    hash.update(format!("blob {len}\0"));
    let mut buffer = [0; 32 * 1024];
    let mut remaining = len;
    loop {
        if optional_is_cancelled(cancellation) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "blob hashing cancelled",
            ));
        }
        let count = match reader.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        let Some(after_read) = remaining.checked_sub(count as u64) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob grew while hashing",
            ));
        };
        remaining = after_read;
        hash.update(&buffer[..count]);
    }
    if remaining != 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "blob shrank while hashing",
        ));
    }
    Ok(Oid::from_bytes(&hash.finalize()).expect("SHA-1 digest is a Git OID"))
}

/// Hash one working-tree file as a Git blob without resolving it through an index.
///
/// This is the ambient, uncontained spelling retained for the hard-won store
/// tests that predate the contained hasher; production by-path reads go
/// through [`hash_working_file`] (D-4d). Hashing opens and closes the file,
/// which would release the SQLite locks this process holds on a live cache
/// store that sits in the working tree (#13703), so a store file returns
/// `None` instead: it is not source and has no identity.
#[cfg(any(test, feature = "test-support"))]
pub fn working_tree_file_oid(path: &Path) -> Result<Option<Oid>> {
    let stores = crate::cache_db::open_store_read_guard();
    if stores.is_open_store_file(path) {
        return Ok(None);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#13703: the chokepoint that skips live stores"
    )]
    let oid = Oid::hash_file(ObjectType::Blob, path)
        .map(Some)
        .map_err(|e| e.to_string());
    // hash_file has closed its descriptor before registration can proceed.
    drop(stores);
    oid
}

#[cfg(test)]
thread_local! {
   static BEFORE_WORKING_TREE_HASH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
   static HASH_WORKING_FILE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Fired once before validating a resolved file's path again.
    static BEFORE_POST_STAT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Exercise a path substitution between resolution and contained post-stat.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_before_working_tree_post_stat_for_test<T>(
    hook: impl FnOnce() + 'static,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            BEFORE_POST_STAT.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    BEFORE_POST_STAT.with(|slot| {
        assert!(
            slot.borrow_mut().replace(Box::new(hook)).is_none(),
            "one post-stat observer at a time"
        );
    });
    let _reset = Reset;
    run()
}

/// Throwaway repositories for tests, not published API. The analyzer store,
/// workspace and tree-sitter unit tests in `brokk-bifrost-analysis` build these
/// fixtures too, and a `cfg(test)` module is invisible across a crate boundary,
/// so dependents reach it by enabling this crate's `test-support` feature. Same
/// gate as the `*_for_test` entry points in [`crate::cache_gc`].
#[cfg(any(test, feature = "test-support"))]
pub mod test_repo {
    use git2::{IndexTime, Oid, Repository, Signature};
    use std::path::Path;
    use std::time::UNIX_EPOCH;

    pub fn init_repo(dir: &Path) -> Repository {
        let repo = Repository::init(dir).unwrap();
        {
            let mut config = repo.config().unwrap();
            config.set_str("user.email", "t@example.com").unwrap();
            config.set_str("user.name", "T").unwrap();
        }
        repo
    }

    pub fn commit_all(repo: &Repository, message: &str) -> Oid {
        let signature = Signature::now("T", "t@example.com").unwrap();
        crate::test_git_support::commit_all(repo, message, &signature)
    }

    pub fn commit_paths(repo: &Repository, paths: &[&str], message: &str) -> Oid {
        let signature = Signature::now("T", "t@example.com").unwrap();
        crate::test_git_support::commit_paths(repo, paths, message, &signature)
    }

    /// Refresh the index stat for a worktree file while preserving its OID.
    pub fn refresh_index_stat_preserving_oid(repo: &Repository, path: &str) -> Oid {
        let workdir = repo.workdir().expect("test repository workdir");
        let metadata = std::fs::metadata(workdir.join(path)).unwrap();
        let modified = metadata
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap();
        let mut index = repo.index().unwrap();
        let mut entry = index
            .get_path(Path::new(path), 0)
            .expect("source index entry");
        let oid = entry.id;
        entry.file_size = u32::try_from(metadata.len()).unwrap();
        let index_time = IndexTime::new(
            i32::try_from(modified.as_secs()).unwrap(),
            modified.subsec_nanos(),
        );
        entry.mtime = index_time;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            entry.ctime = IndexTime::new(
                i32::try_from(metadata.ctime()).unwrap(),
                u32::try_from(metadata.ctime_nsec()).unwrap(),
            );
            // Git records the inode's low 32 bits.
            entry.ino = metadata.ino() as u32;
        }
        #[cfg(not(unix))]
        {
            entry.ctime = index_time;
        }
        index.add(&entry).unwrap();
        index.write().unwrap();
        oid
    }
}

/// Resolve test paths through the production batch API, mapping each
/// workdir-relative spelling to its working-tree path pair.
#[cfg(test)]
fn resolve_with_contained_root(
    identity: &WorkingTreeIdentity,
    repo: &Repository,
    rels: &[&str],
) -> Vec<LiveOidOutcome> {
    let root = crate::contained_read::ContainedRoot::open(workdir(repo).unwrap()).unwrap();
    let paths: Vec<WorkingTreePath> = rels
        .iter()
        .map(|rel| WorkingTreePath {
            index_key: Some((*rel).to_string()),
            owning_relative: PathBuf::from(rel),
        })
        .collect();
    identity.resolve_with_metadata(repo, &root, &paths).unwrap()
}

/// The resolved outcome for one path, panicking on any other outcome.
#[cfg(test)]
fn expect_resolved<'a>(outcome: &'a LiveOidOutcome, rel: &str) -> &'a WorkingTreeResolution {
    match outcome {
        LiveOidOutcome::Resolved(resolution) => resolution,
        other => panic!("{rel}: expected a resolved outcome, got {other:?}"),
    }
}

#[cfg(test)]
fn resolved_oid_at(outcomes: &[LiveOidOutcome], rels: &[&str], rel: &str) -> Oid {
    let index = rels.iter().position(|candidate| candidate == &rel).unwrap();
    expect_resolved(&outcomes[index], rel).oid
}

/// Whether this platform's working-tree identity can admit a stat-clean path
/// from the index. Clean admission needs the change time and inode the index
/// recorded ([`change_time_matches`]); Windows has no comparable change time,
/// so both index forms decline and every file's visible bytes are hashed.
#[cfg(test)]
const STAT_CLEAN_INDEX_ADMISSION: bool = cfg!(unix);

#[cfg(test)]
mod tests {

    use super::test_repo::{commit_all, commit_paths, init_repo};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#21264: successful Git commands with warnings or malformed records cannot certify coverage"
    )]
    fn git_enumeration_refuses_unverified_output() {
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("Main.java"), "class Main {}\n").unwrap();
        commit_all(&repo, "initial");
        let inject = |stdout: &[u8], stderr: &[u8]| {
            GIT_ENUMERATION_OUTPUT.with(|output| {
                *output.borrow_mut() = Some((stdout.to_vec(), stderr.to_vec()));
            });
        };
        for (stdout, stderr) in [
            (&b""[..], &b"\xffwarning"[..]),
            (&b"?? truncated"[..], &b""[..]),
        ] {
            inject(stdout, stderr);
            assert!(matches!(
                observe_checkout(&repo, Path::new(""), || false),
                Err(CheckoutRefusal::StatusUnknown(_))
            ));
            inject(stdout, stderr);
            assert!(working_tree_identity(&repo).is_err());
            inject(stdout, stderr);
            assert!(working_tree_paths_with_non_utf8(&repo, None).is_err());
        }
        inject(b"", b"\xffwarning");
        assert!(working_tree_identity_for_capture(&repo).is_err());
        inject(b"unterminated", b"");
        assert!(working_tree_identity_for_capture(&repo).is_err());
        assert!(parse_status_records(b"R  new\0").3);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21264: status rejects a Git executable without the required compatibility flag")]
    fn status_compatibility_flag_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "BIFROST_21264_STATUS_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let temp = tempfile::tempdir().unwrap();
            let repo = init_repo(temp.path());
            crate::analyzer::project::ignore_inputs::UNREADABLE_DIR_WARNINGS_OVERRIDE
                .with(|v| v.set(Some(true)));
            let error = dirty_worktree_paths_and_ignored(&repo, None, None, || false).unwrap_err();
            assert!(error.contains("git status failed"), "{error}");
            return;
        }
        let git = Path::new("/usr/bin/git");
        if !git.is_file() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        let real = std::process::Command::new(git)
            .current_dir(temp.path())
            .args(["status", "--no-ahead-behind", "--porcelain"])
            .output()
            .unwrap();
        assert!(real.status.success(), "{real:?}");
        drop(repo);
        let shim = temp.path().join("git");
        std::fs::write(&shim, "#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = --no-ahead-behind ]; then exit 129; fi; done\nexec /usr/bin/git \"$@\"\n").unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path =
            std::env::join_paths([temp.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("gitblob::tests::status_compatibility_flag_fails_closed")
            .env(CHILD, "1")
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#22084: capture proves Git version via --deduplicate and falls back to status on older Git"
    )]
    fn capture_compatibility_flag_proves_version_and_falls_back() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "BIFROST_22084_COMPAT_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = PathBuf::from(root);
            let new = init_repo(&root.join("repo_new"));
            let mid = init_repo(&root.join("repo_mid"));
            let old = init_repo(&root.join("repo_old"));
            for name in ["repo_new", "repo_mid", "repo_old"] {
                std::fs::write(root.join(name).join("sentinel.txt"), "sentinel").unwrap();
            }
            struct ResetWarnings;
            impl Drop for ResetWarnings {
                fn drop(&mut self) {
                    crate::analyzer::project::ignore_inputs::UNREADABLE_DIR_WARNINGS_OVERRIDE
                        .with(|v| v.set(None));
                }
            }
            let _reset = ResetWarnings;
            let (modern, new_scans) =
                measure_status_scans(|| working_tree_identity_for_capture(&new));
            let modern = modern.unwrap();
            assert!(
                modern
                    .working_tree_paths(None, None)
                    .unwrap()
                    .unwrap()
                    .0
                    .contains("sentinel.txt")
            );
            assert!(!root.join("versions").exists());
            assert_eq!(new_scans, 0);
            working_tree_identity(&new).unwrap();
            assert!(working_tree_identity_for_capture(&old).is_err());
            let (capture, scans) = measure_status_scans(|| working_tree_identity_for_capture(&mid));
            assert_eq!(scans, 1);
            let captured = capture
                .unwrap()
                .working_tree_paths(None, None)
                .unwrap()
                .unwrap();
            let direct = working_tree_identity(&mid)
                .unwrap()
                .working_tree_paths(None, None)
                .unwrap()
                .unwrap();
            assert_eq!(captured, direct);
            assert!(captured.0.contains("sentinel.txt"));
            crate::analyzer::project::ignore_inputs::UNREADABLE_DIR_WARNINGS_OVERRIDE
                .with(|v| v.set(Some(false)));
            assert!(working_tree_identity_for_capture(&mid).is_err());
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for dir in ["repo_new", "repo_mid", "repo_old", "bin"] {
            std::fs::create_dir(root.join(dir)).unwrap();
        }
        let path_env = std::env::var_os("PATH").expect("PATH must locate Git");
        let real = std::env::split_paths(&path_env)
            .map(|dir| dir.join("git"))
            .find(|path| {
                std::fs::metadata(path)
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
            .expect("Git executable must exist on PATH");
        let quote = |path: &Path| path.to_string_lossy().replace('\'', "'\\''");
        let script = format!(
            r##"#!/bin/sh
if [ "$1" = --version ]; then printf 'v\n' >> '{}'; fi
for arg in "$@"; do
  shift
  case "$PWD:$arg" in
    */repo_mid:--deduplicate|*/repo_old:--deduplicate|*/repo_old:--no-ahead-behind) exit 129;;
    */repo_new:--deduplicate) continue;;
  esac
  set -- "$@" "$arg"
done
exec '{}' "$@"
"##,
            quote(&root.join("versions")),
            quote(&real)
        );
        let shim = root.join("bin/git");
        std::fs::write(&shim, script).unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths(
            std::iter::once(root.join("bin")).chain(std::env::split_paths(&path_env)),
        )
        .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gitblob::tests::capture_compatibility_flag_proves_version_and_falls_back",
            ])
            .env(CHILD, &root)
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
    }

    #[test]
    #[hardwon("#21264: older Git cannot certify unreadable directory coverage")]
    fn old_git_cannot_certify_directory_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("Main.java"), "class Main {}\n").unwrap();
        commit_all(&repo, "initial");
        use crate::analyzer::project::ignore_inputs::UNREADABLE_DIR_WARNINGS_OVERRIDE;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                UNREADABLE_DIR_WARNINGS_OVERRIDE.with(|v| v.set(None));
            }
        }
        let _reset = Reset;
        UNREADABLE_DIR_WARNINGS_OVERRIDE.with(|v| v.set(Some(false)));
        assert!(
            working_tree_listing_with_inputs(&repo, None, None, None)
                .unwrap()
                .status_unverified
        );
        assert!(working_tree_paths_with_non_utf8(&repo, None).is_err());
        assert!(working_tree_paths_for_capture(&repo, None, None).is_err());
        assert!(working_tree_identity(&repo).is_err());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21264: real Git warnings open unreadable directory coverage")]
    fn real_git_unreadable_directory_is_unverified() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("Main.java"), "class Main {}\n").unwrap();
        commit_all(&repo, "initial");
        let directory = temp.path().join("unreadable");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("inside.json"), "{}").unwrap();
        let _restore = Restore(directory.clone());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(std::fs::read_dir(&directory).is_err());
        assert!(
            working_tree_listing_with_inputs(&repo, None, None, None)
                .unwrap()
                .status_unverified
        );
        assert!(working_tree_paths_with_non_utf8(&repo, None).is_err());
        assert!(working_tree_identity(&repo).is_err());
        assert!(working_tree_identity_for_capture(&repo).is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            !working_tree_listing_with_inputs(&repo, None, None, None)
                .unwrap()
                .status_unverified
        );
        assert!(working_tree_paths_with_non_utf8(&repo, None).is_ok());
        assert!(working_tree_identity(&repo).is_ok());
        assert!(working_tree_identity_for_capture(&repo).is_ok());
    }

    #[test]
    #[hardwon("#13089: one-shot sibling probes must not reuse a replaced parent")]
    fn one_shot_skip_probe_reopens_replaced_parent() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("dir")).unwrap();
        let mut prober = SkipWorktreeProber::new(root, false).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("dir/a.rs")),
            SkipWorktreeProbe::Absent
        ));
        std::fs::rename(root.join("dir"), root.join("old")).unwrap();
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/b.rs"), "new").unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("dir/b.rs")),
            SkipWorktreeProbe::Present
        ));
    }

    #[test]
    #[hardwon("#13089: probes after witness capture fails must reopen replaced parents")]
    fn failed_witness_skip_probe_reopens_replaced_parent() {
        {
            let _limit = set_skip_worktree_witness_limit_for_test(1);
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            std::fs::create_dir_all(root.join("dir/sub")).unwrap();
            let mut prober = SkipWorktreeProber::new(root, true).unwrap();
            assert!(matches!(
                prober.probe_path(Path::new("dir/a.rs")),
                SkipWorktreeProbe::Absent
            ));
            assert!(matches!(
                prober.probe_path(Path::new("dir/sub/x.rs")),
                SkipWorktreeProbe::Absent
            ));
            std::fs::rename(root.join("dir"), root.join("old")).unwrap();
            std::fs::create_dir(root.join("dir")).unwrap();
            std::fs::write(root.join("dir/b.rs"), "new").unwrap();
            assert!(matches!(
                prober.probe_path(Path::new("dir/b.rs")),
                SkipWorktreeProbe::Present
            ));
            assert!(matches!(
                prober.finish(),
                SkipWorktreeWitnessCapture::CapExceeded {
                    observed: 2,
                    limit: 1
                }
            ));
        }
        {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            std::fs::create_dir(root.join("dir")).unwrap();
            let mut prober = SkipWorktreeProber::new(root, true).unwrap();
            assert!(matches!(
                prober.probe_path(Path::new("dir/a.rs")),
                SkipWorktreeProbe::Absent
            ));
            assert!(matches!(
                prober.probe_path(Path::new("../escape")),
                SkipWorktreeProbe::Unresolved { .. }
            ));
            std::fs::rename(root.join("dir"), root.join("old")).unwrap();
            std::fs::create_dir(root.join("dir")).unwrap();
            std::fs::write(root.join("dir/b.rs"), "new").unwrap();
            assert!(matches!(
                prober.probe_path(Path::new("dir/b.rs")),
                SkipWorktreeProbe::Present
            ));
            assert!(matches!(
                prober.finish(),
                SkipWorktreeWitnessCapture::Unresolved { .. }
            ));
        }
    }

    #[test]
    #[hardwon("#13089: recording probes must not reuse a replaced parent")]
    fn recording_skip_probe_reopens_replaced_parent_and_detects_change() {
        for materialized in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            std::fs::create_dir(root.join("dir")).unwrap();
            let mut prober = SkipWorktreeProber::new(root, true).unwrap();
            assert!(matches!(
                prober.probe_path(Path::new("dir/a.rs")),
                SkipWorktreeProbe::Absent
            ));
            std::fs::rename(root.join("dir"), root.join("old")).unwrap();
            std::fs::create_dir(root.join("dir")).unwrap();
            if materialized {
                std::fs::write(root.join("dir/b.rs"), "new").unwrap();
                assert!(matches!(
                    prober.probe_path(Path::new("dir/b.rs")),
                    SkipWorktreeProbe::Present
                ));
                let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
                    panic!("expected witness")
                };
                assert!(!witness.verify_capture().unwrap());
            } else {
                assert!(matches!(
                    prober.probe_path(Path::new("dir/b.rs")),
                    SkipWorktreeProbe::Absent
                ));
                assert!(
                    matches!(prober.finish(), SkipWorktreeWitnessCapture::ChangedDuringCapture { path } if path == Path::new("dir"))
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#13089: materialized skip-worktree type changes must not be refused as absent")]
    fn skip_worktree_diff_guard_allows_materialized_typechange() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        std::fs::write(root.join("a.rs"), "pub fn old() {}\n").unwrap();
        std::fs::write(root.join("target.rs"), "pub fn linked() {}\n").unwrap();
        commit_all(&repo, "base");
        let base_tree = repo.head().unwrap().peel_to_tree().unwrap();
        std::fs::remove_file(root.join("a.rs")).unwrap();
        std::os::unix::fs::symlink("target.rs", root.join("a.rs")).unwrap();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["add", "a.rs"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["update-index", "--skip-worktree", "a.rs"])
                .status()
                .unwrap()
                .success()
        );
        let guard = SkipWorktreeDiffGuard::capture(&repo).unwrap();
        let mut opts = git2::DiffOptions::new();
        opts.include_untracked(true)
            .recurse_untracked_dirs(true)
            .show_untracked_content(true);
        let diff =
            diff_tree_to_workdir_with_index(&repo, Some(&base_tree), Some(&mut opts)).unwrap();
        let statuses: Vec<_> = diff
            .deltas()
            .filter(|delta| {
                delta.old_file().path() == Some(Path::new("a.rs"))
                    || delta.new_file().path() == Some(Path::new("a.rs"))
            })
            .map(|delta| delta.status())
            .collect();
        assert!(
            statuses.contains(&git2::Delta::Deleted) && statuses.contains(&git2::Delta::Added),
            "expected split typechange deltas for a.rs, got {statuses:?}"
        );
        guard.verify(&repo, &diff).unwrap();
        // Removing the materialized symlink after capture must still fail verification.
        let guard_after = SkipWorktreeDiffGuard::capture(&repo).unwrap();
        std::fs::remove_file(root.join("a.rs")).unwrap();
        let removed_diff =
            diff_tree_to_workdir_with_index(&repo, Some(&base_tree), Some(&mut opts)).unwrap();
        assert!(guard_after.verify(&repo, &removed_diff).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#13089: search-only worktree roots must open with O_PATH on Linux")]
    fn skipped_file_below_search_only_root_uses_opath() {
        use std::os::unix::fs::PermissionsExt;
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755))
                    .expect("restore root permissions");
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        std::fs::write(root.join("file.rs"), "present").unwrap();
        std::fs::write(root.join("missing.rs"), "missing").unwrap();
        commit_all(&repo, "initial");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["update-index", "--skip-worktree", "file.rs", "missing.rs"])
                .status()
                .unwrap()
                .success()
        );
        std::fs::remove_file(root.join("missing.rs")).unwrap();
        std::fs::set_permissions(root.join(".git"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let _restore = Restore(root.to_path_buf());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o111)).unwrap();
        let lookup = crate::contained_read::ContainedRoot::open_for_lookup(root).unwrap();
        // SAFETY: lookup holds this descriptor throughout the call.
        let flags = unsafe { libc::fcntl(lookup.raw_fd_for_test(), libc::F_GETFL) };
        assert!(flags >= 0 && flags & libc::O_PATH != 0);
        assert!(working_tree_path_is_listed(&repo, Path::new("file.rs")).unwrap());
        assert!(!working_tree_path_is_listed(&repo, Path::new("missing.rs")).unwrap());
        let mut prober = SkipWorktreeProber::new(root, true).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("missing.rs")),
            SkipWorktreeProbe::Absent
        ));
        let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
            panic!("expected witness")
        };
        assert!(witness.verify_current().unwrap());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(root.join("missing.rs"), "created").unwrap();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o111)).unwrap();
        assert!(!witness.verify_current().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#13089: search-only ancestors must be traversed with O_PATH")]
    fn skipped_file_below_search_only_directory_uses_opath() {
        use std::os::unix::fs::PermissionsExt;
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755))
                    .expect("restore directory permissions");
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        let directory = root.join("dir");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("file.rs"), "source").unwrap();
        commit_all(&repo, "initial");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["update-index", "--skip-worktree", "dir/file.rs"])
                .status()
                .unwrap()
                .success()
        );
        let _restore = Restore(directory.clone());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o111)).unwrap();
        let parent = crate::contained_read::ContainedRoot::open(root).unwrap();
        let crate::contained_read::ChildComponentProbe::Directory(child) =
            parent.probe_child_component_for_lookup(std::ffi::OsStr::new("dir"))
        else {
            panic!("expected lookup directory")
        };
        // SAFETY: child holds this open descriptor throughout the call.
        let flags = unsafe { libc::fcntl(child.raw_fd_for_test(), libc::F_GETFL) };
        assert!(flags >= 0 && flags & libc::O_PATH != 0);
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            assert!(
                all_working_tree_paths(&repo)
                    .unwrap()
                    .contains("dir/file.rs")
            );
        } else {
            // Git cannot list a search-only directory, so its untracked files
            // are unverified and the checked listing fails closed. The listing
            // still names the skipped file, proving the O_PATH traversal.
            assert!(all_working_tree_paths(&repo).is_err());
            let listing = working_tree_listing_with_inputs(&repo, None, None, None).unwrap();
            assert!(listing.status_unverified);
            assert!(listing.paths.contains("dir/file.rs"));
            assert!(listing.unresolved_skip_worktree.is_empty());
        }
        let mut prober = SkipWorktreeProber::new(root, true).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("dir/file.rs")),
            SkipWorktreeProbe::Present
        ));
        let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
            panic!("expected witness")
        };
        assert!(witness.verify_current().unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#21160: a skipped leaf below an unsearchable ancestor reports the ancestor")]
    fn skip_worktree_nested_path_below_unsearchable_ancestor_reports_the_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755))
                    .expect("restore directory permissions");
            }
        }
        let temp = tempfile::tempdir().expect("temporary workspace");
        let root = temp.path();
        std::fs::create_dir(root.join("blocked")).expect("create blocked directory");
        let _restore = Restore(root.join("blocked"));
        std::fs::set_permissions(root.join("blocked"), std::fs::Permissions::from_mode(0o0))
            .expect("make blocked directory unsearchable");
        let mut prober = SkipWorktreeProber::new(root, false).expect("open skip-worktree prober");
        match prober.probe_path(Path::new("blocked/sub/skip.rs")) {
            SkipWorktreeProbe::Unresolved {
                blocked_rel, kind, ..
            } => {
                assert_eq!(blocked_rel, Path::new("blocked"));
                assert_eq!(kind, SkipWorktreeUnresolvedKind::Unreadable);
            }
            other => panic!("expected the unsearchable ancestor, got {other:?}"),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    #[hardwon("#21040: macOS opened search-only skip-worktree ancestors to read; omitted them")]
    fn skip_worktree_probe_traverses_search_only_root_and_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        struct Restore(Vec<PathBuf>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for path in &self.0 {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
                        .expect("restore directory permissions");
                }
            }
        }
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().join("work");
        let directory = root.join("dir");
        std::fs::create_dir_all(&directory).expect("create search-only ancestor");
        std::fs::write(directory.join("file.rs"), "source").expect("write skipped file");
        let _restore = Restore(vec![root.clone(), directory.clone()]);
        for path in [&directory, &root] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o111))
                .expect("make directory search-only");
        }
        let mut prober = SkipWorktreeProber::new(&root, true).expect("open search-only root");
        assert!(matches!(
            prober.probe_path(Path::new("dir/file.rs")),
            SkipWorktreeProbe::Present
        ));
        assert!(matches!(
            prober.probe_path(Path::new("dir/missing.rs")),
            SkipWorktreeProbe::Absent
        ));
        let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
            panic!("expected witness")
        };
        assert!(witness.verify_current().expect("replay witness"));
    }

    #[test]
    #[hardwon("#13089: skipped index entries are listed only when materialized")]
    fn skip_worktree_listing_follows_materialization_and_preserves_assume_valid() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        std::fs::write(root.join("skip.rs"), "old").unwrap();
        std::fs::write(root.join("assumed.rs"), "old").unwrap();
        commit_all(&repo, "initial");
        for (flag, path) in [
            ("--skip-worktree", "skip.rs"),
            ("--assume-unchanged", "assumed.rs"),
        ] {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(["update-index", flag, path])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-t", "skip.rs"])
            .output()
            .unwrap();
        assert!(status.stdout.starts_with(b"S "));
        std::fs::remove_file(root.join("skip.rs")).unwrap();
        std::fs::remove_file(root.join("assumed.rs")).unwrap();
        let paths = all_working_tree_paths(&repo).unwrap();
        assert!(!paths.contains("skip.rs"));
        assert!(paths.contains("assumed.rs"));
        assert!(!working_tree_path_is_listed(&repo, Path::new("skip.rs")).unwrap());
        std::fs::write(root.join("skip.rs"), "changed").unwrap();
        assert!(all_working_tree_paths(&repo).unwrap().contains("skip.rs"));
        assert_eq!(std::fs::read(root.join("skip.rs")).unwrap(), b"changed");
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#13089: skipped paths behind symlinks must fail closed")]
    fn skip_worktree_probe_preserves_dangling_leaf_and_refuses_ancestor_link() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/file.rs"), "old").unwrap();
        symlink("missing", root.join("leaf.rs")).unwrap();
        commit_all(&repo, "initial");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["update-index", "--skip-worktree", "dir/file.rs", "leaf.rs"])
                .status()
                .unwrap()
                .success()
        );
        assert!(all_working_tree_paths(&repo).unwrap().contains("leaf.rs"));
        std::fs::remove_file(root.join("dir/file.rs")).unwrap();
        std::fs::remove_dir(root.join("dir")).unwrap();
        symlink(".", root.join("dir")).unwrap();
        let listing = working_tree_listing_with_inputs(&repo, None, None, None).unwrap();
        assert!(listing.unresolved_skip_worktree.contains(&(
            "dir".to_owned(),
            SkipWorktreeUnresolvedKind::AncestorSymlink
        )));
        assert!(all_working_tree_paths(&repo).is_err());
        assert!(working_tree_path_is_listed(&repo, Path::new("dir/file.rs")).is_err());
        assert!(
            working_tree_identity(&repo)
                .unwrap()
                .working_tree_paths(None, None)
                .is_err()
        );
    }

    #[test]
    #[hardwon("#13089: skip-worktree boundary changes must invalidate a listing witness")]
    fn skip_worktree_boundary_witness_detects_creation_and_cap() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("pkg")).unwrap();
        let mut prober = SkipWorktreeProber::new(root, true).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("pkg/new/file.rs")),
            SkipWorktreeProbe::Absent
        ));
        let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
            panic!("expected witness")
        };
        assert!(witness.verify_current().unwrap());
        std::fs::create_dir(root.join("pkg/new")).unwrap();
        std::fs::write(root.join("pkg/new/file.rs"), "new").unwrap();
        assert!(!witness.verify_current().unwrap());
        let _limit = set_skip_worktree_witness_limit_for_test(0);
        let mut prober = SkipWorktreeProber::new(root, true).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("pkg/new/file.rs")),
            SkipWorktreeProbe::Present
        ));
        assert!(matches!(
            prober.finish(),
            SkipWorktreeWitnessCapture::CapExceeded {
                observed: 1,
                limit: 0
            }
        ));
    }

    #[test]
    #[hardwon("#13089: plain sparse checkout listed absent skipped entries")]
    fn plain_sparse_checkout_matches_git_materialization_in_both_modes() {
        for cone in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let repo = init_repo(root);
            for dir in ["inside", "outside"] {
                std::fs::create_dir(root.join(dir)).unwrap();
            }
            for path in ["inside/a.rs", "outside/b.rs"] {
                std::fs::write(root.join(path), "fn f() {}\n").unwrap();
            }
            commit_all(&repo, "initial");
            let run = |args: &[&str]| {
                let output = std::process::Command::new("git")
                    .arg("-C")
                    .arg(root)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                output.stdout
            };
            if cone {
                run(&["sparse-checkout", "init", "--cone"]);
                run(&["sparse-checkout", "set", "inside"]);
            } else {
                run(&["sparse-checkout", "init", "--no-cone"]);
                run(&["sparse-checkout", "set", "--no-cone", "/inside/"]);
            }
            assert!(run(&["ls-files", "-t", "outside/b.rs"]).starts_with(b"S "));
            assert!(!root.join("outside/b.rs").exists());
            let listed = all_working_tree_paths(&repo).unwrap();
            assert!(listed.contains("inside/a.rs"));
            assert!(!listed.contains("outside/b.rs"));
        }
    }

    #[test]
    #[hardwon("#13089: skip-worktree parent replacement must invalidate the boundary")]
    fn skip_worktree_boundary_detects_removal_and_non_directory_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join("block"), "old").unwrap();
        let mut prober = SkipWorktreeProber::new(root, true).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("block/file.rs")),
            SkipWorktreeProbe::Absent
        ));
        let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
            panic!("expected witness")
        };
        std::fs::remove_file(root.join("block")).unwrap();
        std::fs::create_dir(root.join("block")).unwrap();
        std::fs::write(root.join("block/file.rs"), "new").unwrap();
        assert!(!witness.verify_current().unwrap());
        let mut prober = SkipWorktreeProber::new(root, true).unwrap();
        assert!(matches!(
            prober.probe_path(Path::new("block/file.rs")),
            SkipWorktreeProbe::Present
        ));
        let SkipWorktreeWitnessCapture::Ready(witness) = prober.finish() else {
            panic!("expected witness")
        };
        std::fs::remove_file(root.join("block/file.rs")).unwrap();
        assert!(!witness.verify_current().unwrap());
    }

    #[test]
    #[hardwon(
        "#13089: capture guards directory churn while warm updates survive unrelated siblings"
    )]
    fn skip_worktree_boundary_detects_sibling_and_directory_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("pkg")).unwrap();
        let capture = || {
            let mut probe = SkipWorktreeProber::new(root, true).unwrap();
            assert!(matches!(
                probe.probe_path(Path::new("pkg/missing.rs")),
                SkipWorktreeProbe::Absent
            ));
            let SkipWorktreeWitnessCapture::Ready(witness) = probe.finish() else {
                panic!("expected witness")
            };
            witness
        };
        let witness = capture();
        std::fs::write(root.join("pkg/ignored.txt"), "ignored").unwrap();
        // NTFS can apply a directory's timestamp update lazily, so an
        // immediate sibling write does not reliably move the captured
        // identity. Force the change this capture-only guard compares instead
        // of depending on the filesystem's update timing (#21328).
        filetime::set_file_mtime(
            root.join("pkg"),
            filetime::FileTime::from_unix_time(1_000_000_000, 0),
        )
        .unwrap();
        assert!(!witness.verify_capture().unwrap());
        assert!(witness.verify_current().unwrap());
        let witness = capture();
        std::fs::rename(root.join("pkg"), root.join("old-pkg")).unwrap();
        std::fs::create_dir(root.join("pkg")).unwrap();
        assert!(!witness.verify_capture().unwrap());
        assert!(witness.verify_current().unwrap());
        std::fs::write(root.join("pkg/missing.rs"), "materialized").unwrap();
        assert!(!witness.verify_current().unwrap());
        std::fs::remove_file(root.join("pkg/missing.rs")).unwrap();
        #[cfg(unix)]
        {
            let witness = capture();
            std::fs::remove_dir(root.join("pkg")).unwrap();
            std::os::unix::fs::symlink(root.join("old-pkg"), root.join("pkg")).unwrap();
            assert!(!witness.verify_capture().unwrap());
            assert!(!witness.verify_current().unwrap());
        }
    }

    #[test]
    #[hardwon("#13089: owned skip-worktree paths must not enter listing witnesses")]
    fn skip_worktree_owned_path_is_filtered_before_probe() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        std::fs::create_dir_all(root.join(".bifrost/cache")).unwrap();
        std::fs::write(root.join(".bifrost/cache/owned.rs"), "private").unwrap();
        commit_all(&repo, "initial");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["update-index", "--skip-worktree", ".bifrost/cache/owned.rs"])
                .status()
                .unwrap()
                .success()
        );
        std::fs::remove_file(root.join(".bifrost/cache/owned.rs")).unwrap();
        let owned = crate::analyzer::project::AnalyzerOwnedPaths::new(root);
        let listing = working_tree_listing_with_inputs(&repo, None, Some(&owned), None).unwrap();
        assert!(listing.skip_worktree.is_empty());
        assert!(listing.unresolved_skip_worktree.is_empty());
        assert!(matches!(
            listing.skip_worktree_witness,
            SkipWorktreeWitnessCapture::None
        ));
        let capture = working_tree_paths_for_capture(&repo, None, Some(&owned)).unwrap();
        assert!(capture.skip_worktree.is_empty());
        assert!(!capture.paths.contains(".bifrost/cache/owned.rs"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            struct Restore(PathBuf, std::fs::Permissions);
            impl Drop for Restore {
                fn drop(&mut self) {
                    std::fs::set_permissions(&self.0, self.1.clone())
                        .expect("restore directory permissions");
                }
            }
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } != 0 {
                let dir = root.join(".bifrost/cache");
                let _restore = Restore(dir.clone(), std::fs::metadata(&dir).unwrap().permissions());
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
                // Git warns on the unreadable directory even with the owned
                // path excluded, so the checked capture fails closed.
                assert!(working_tree_paths_for_capture(&repo, None, Some(&owned)).is_err());
                let listing =
                    working_tree_listing_with_inputs(&repo, None, Some(&owned), None).unwrap();
                assert!(listing.status_unverified);
                assert!(listing.skip_worktree.is_empty());
                assert!(listing.unresolved_skip_worktree.is_empty());
                assert!(matches!(
                    listing.skip_worktree_witness,
                    SkipWorktreeWitnessCapture::None
                ));
                assert!(!listing.paths.contains(".bifrost/cache/owned.rs"));
                // The walk fallback treats the analyzer-owned directory as
                // owned, not as a walk error.
                let walked =
                    crate::analyzer::project::collect_workspace_files_with_omissions(root).unwrap();
                assert!(!walked.omissions.iter().any(|omission| {
                    omission.path.starts_with(".bifrost/cache")
                        && omission.reason
                            == crate::analyzer::project::WorkspaceFileOmissionReason::WalkError
                }));
            }
        }
    }

    fn stage_cache_file(repo: &Repository, relative: &str) {
        let path = repo.workdir().unwrap().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"test cache").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new(relative)).unwrap();
        index.write().unwrap();
    }

    #[test]
    fn tracked_cache_families_are_detected_in_index_and_head() {
        for name in [
            crate::cache_db::cache_db_file_name().to_owned(),
            crate::cache_db::cache_db_file_name_for_version(123),
            crate::cache_db::LEGACY_CACHE_DB_FILE_NAME.to_owned(),
            crate::cache_db::LEGACY_ANALYZER_DB_FILE_NAME.to_owned(),
            format!("{}-wal", crate::cache_db::LEGACY_ANALYZER_DB_FILE_NAME),
            format!("{}-wal", crate::cache_db::cache_db_file_name()),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let repo = init_repo(temp.path());
            let relative = format!(".bifrost/cache/{name}");
            stage_cache_file(&repo, &relative);
            assert_eq!(
                tracked_cache_file(&repo).unwrap(),
                Some(PathBuf::from(&relative))
            );
            commit_all(&repo, "cache");
            let mut index = repo.index().unwrap();
            index.remove_path(Path::new(&relative)).unwrap();
            index.write().unwrap();
            assert_eq!(
                tracked_cache_file(&repo).unwrap(),
                Some(PathBuf::from(&relative))
            );
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn tracked_cache_spelling_respects_case_insensitive_paths() {
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        let relative = format!(
            ".BIFROST/CACHE/{}",
            crate::cache_db::cache_db_file_name().to_ascii_uppercase()
        );
        stage_cache_file(&repo, &relative);
        assert_eq!(
            tracked_cache_file(&repo).unwrap(),
            Some(PathBuf::from(&relative))
        );
        commit_all(&repo, "cache");
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new(&relative)).unwrap();
        index.write().unwrap();
        assert_eq!(
            tracked_cache_file(&repo).unwrap(),
            Some(PathBuf::from(&relative))
        );
    }

    #[test]
    fn default_cache_keeps_untracked_and_gitignore_only_repositories() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        stage_cache_file(&repo, ".bifrost/cache/.gitignore");
        let untracked = root
            .join(".bifrost/cache")
            .join(crate::cache_db::cache_db_file_name());
        std::fs::write(&untracked, b"untracked").unwrap();
        assert_eq!(tracked_cache_file(&repo).unwrap(), None);
        assert_eq!(
            cache_dir_path_with_overrides(&root, None, None),
            root.join(".bifrost/cache")
        );
        // The process keeps the already selected path even if its index changes.
        let mut index = repo.index().unwrap();
        index
            .add_path(
                Path::new(".bifrost/cache")
                    .join(crate::cache_db::cache_db_file_name())
                    .as_path(),
            )
            .unwrap();
        index.write().unwrap();
        assert_eq!(
            cache_dir_path_with_overrides(&root, None, None),
            root.join(".bifrost/cache")
        );
    }

    #[test]
    fn tracked_primary_cache_falls_back_for_linked_worktrees_and_respects_overrides() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("primary");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("source.rs"), "fn main() {}\n").unwrap();
        commit_all(&repo, "initial");
        let linked = temp.path().join("linked");
        repo.worktree("linked", &linked, None).unwrap();
        let relative = format!(".bifrost/cache/{}", crate::cache_db::cache_db_file_name());
        stage_cache_file(&repo, &relative);
        assert_eq!(
            tracked_cache_file(&Repository::open(&linked).unwrap()).unwrap(),
            None
        );
        let first = cache_dir_path_with_overrides(&root, None, None);
        assert_ne!(first, root.join(".bifrost/cache"));
        assert_eq!(first, cache_dir_path_with_overrides(&linked, None, None));
        let chosen = temp.path().join("explicit");
        assert_eq!(
            cache_dir_path_with_overrides(&root, Some(chosen.clone().into_os_string()), None),
            chosen.join(CACHE_DIR_STORE_SUBDIR)
        );
        assert_eq!(
            cache_dir_path_with_overrides(&root, None, Some(chosen.clone().into_os_string())),
            chosen.join(cache_repository_key(&root))
        );
    }

    #[test]
    fn nongit_cache_keeps_workspace_default() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(
            cache_dir_path_with_overrides(temp.path(), None, None),
            temp.path().join(".bifrost/cache")
        );
        let bare = temp.path().join("bare.git");
        Repository::init_bare(&bare).unwrap();
        assert_eq!(
            cache_dir_path_with_overrides(&bare, None, None),
            bare.join(".bifrost/cache")
        );
    }

    #[test]
    fn tracked_cache_warning_names_file_and_fallback() {
        const CHILD: &str = "BIFROST_16768_WARNING_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let selected = cache_dir_path(Path::new(&root));
            assert_eq!(selected, cache_dir_path(Path::new(&root)));
            crate::cache_db::open_unified_connection(
                &selected.join(crate::cache_db::cache_db_file_name()),
            )
            .unwrap();
            assert_eq!(
                std::fs::read_to_string(selected.join(".gitignore")).unwrap(),
                "*\n"
            );
            println!("SELECTED={}", selected.display());
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let repo = init_repo(&root);
        let relative = format!(
            ".bifrost/cache/{}",
            crate::cache_db::LEGACY_ANALYZER_DB_FILE_NAME
        );
        stage_cache_file(&repo, &relative);
        for temporary in [false, true] {
            std::fs::write(root.join(".bifrost/.gitignore"), "*\n").unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "gitblob::tests::tracked_cache_warning_names_file_and_fallback",
                    "--nocapture",
                ])
                .env(CHILD, &root)
                .env_remove(CACHE_ROOT_ENV)
                .env_remove(CACHE_DIR_ENV)
                .env("TMPDIR", temp.path());
            if temporary {
                child
                    .env_remove("HOME")
                    .env_remove("XDG_CACHE_HOME")
                    .env_remove("LOCALAPPDATA");
            } else {
                child
                    .env("HOME", temp.path())
                    .env("XDG_CACHE_HOME", temp.path())
                    .env("LOCALAPPDATA", temp.path());
            }
            let output = child.output().unwrap();
            assert!(output.status.success(), "{:?}", output);
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            let selected = stdout
                .split("SELECTED=")
                .nth(1)
                .unwrap()
                .lines()
                .next()
                .unwrap();
            assert!(
                stderr.contains(&root.join(&relative).display().to_string()),
                "{stderr}"
            );
            assert!(stderr.contains(selected), "{stderr}");
            assert_eq!(stderr.contains("temporary cache"), temporary);
            assert_eq!(
                stderr.matches("Git tracks cache file").count(),
                1,
                "{stderr}"
            );
            assert!(selected.ends_with(&cache_repository_key(&root.canonicalize().unwrap())));
            assert_eq!(std::fs::read(root.join(&relative)).unwrap(), b"test cache");
            assert_eq!(
                std::fs::read(root.join(".bifrost/.gitignore")).unwrap(),
                b"/.gitignore\n/bifrost_cache.db\n/bifrost_cache.db-wal\n/bifrost_cache.db-shm\n/bifrost_cache.db-journal\n"
            );
        }
        let explicit = temp.path().join("explicit-root");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gitblob::tests::tracked_cache_warning_names_file_and_fallback",
                "--nocapture",
            ])
            .env(CHILD, &root)
            .env_remove(CACHE_DIR_ENV)
            .env(CACHE_ROOT_ENV, &explicit)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("Git tracks cache file")
        );
    }

    /// Repository attributes choose filter drivers that host configuration
    /// defines as commands. The control proves that a plain `git status` on
    /// this repository runs both a clean filter and a long-running process
    /// filter; the hardened status and attribute classification must run
    /// neither.
    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15006: native git status could run a filter command that repository attributes select"
    )]
    fn hardened_git_runs_no_filter_command() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let markers = tempfile::tempdir().unwrap();
        let clean_marker = markers.path().join("clean-ran");
        let process_marker = markers.path().join("process-ran");
        let repo = init_repo(&root);
        // Captured before the drivers exist, as a cached listing receipt can be.
        let stale = crate::analyzer::project::ignore_inputs::git_pre_inputs(&root).unwrap();
        // Host config may define other drivers, such as git-lfs's.
        assert!(
            !stale
                .filter_drivers
                .iter()
                .any(|name| name == "mark" || name == "long"),
            "{:?}",
            stale.filter_drivers
        );
        {
            let mut config = repo.config().unwrap();
            config
                .set_str(
                    "filter.mark.clean",
                    &format!("touch '{}'; cat", clean_marker.display()),
                )
                .unwrap();
            config
                .set_str(
                    "filter.long.process",
                    &format!("touch '{}'", process_marker.display()),
                )
                .unwrap();
        }
        std::fs::write(
            root.join(".gitattributes"),
            "*.txt filter=mark\n*.dat filter=long\n",
        )
        .unwrap();
        std::fs::write(root.join("a.txt"), "hello\n").unwrap();
        std::fs::write(root.join("b.dat"), "data\n").unwrap();
        // libgit2 runs no external filter command, so the commit itself
        // leaves no marker.
        commit_all(&repo, "init");
        assert!(!clean_marker.exists() && !process_marker.exists());
        // A stat that no longer matches the index makes Git re-hash the
        // content through the path's filter.
        let later =
            filetime::FileTime::from_unix_time(filetime::FileTime::now().unix_seconds() + 10, 0);
        for path in ["a.txt", "b.dat"] {
            filetime::set_file_mtime(root.join(path), later).unwrap();
        }

        let control = std::process::Command::new("git")
            .args(["status", "--porcelain"])
            .env("GIT_OPTIONAL_LOCKS", "0")
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            clean_marker.exists() && process_marker.exists(),
            "control: plain git status must run both filters, or this test proves nothing: {control:?}"
        );
        std::fs::remove_file(&clean_marker).unwrap();
        std::fs::remove_file(&process_marker).unwrap();

        // The stale receipt names neither driver; status must notice the changed
        // config and neutralize the drivers it now defines.
        dirty_worktree_paths_and_ignored(&repo, None, Some(&stale), || false).unwrap();
        assert!(
            !clean_marker.exists() && !process_marker.exists(),
            "hardened git ran a filter command added after the receipt's capture"
        );
        dirty_worktree_paths_and_ignored(&repo, None, None, || false).unwrap();
        let transformed =
            content_transformed_paths(&root, &["a.txt", "b.dat", ".gitattributes"], || false)
                .unwrap();
        assert_eq!(
            transformed,
            HashSet::from(["a.txt".to_owned(), "b.dat".to_owned()])
        );
        assert!(
            !clean_marker.exists() && !process_marker.exists(),
            "hardened git ran a filter command"
        );
    }

    /// A submodule's own configuration can define a filter driver that the
    /// parent's enumeration never sees. The control proves that a plain
    /// parent `git status` descends into the submodule and runs that filter;
    /// the hardened parent status must not descend, and the hardened status a
    /// listing runs inside the submodule must neutralize the submodule's own
    /// drivers.
    #[cfg(unix)]
    #[test]
    #[hardwon("#15006: native git status descended into a submodule and ran its filter command")]
    fn hardened_git_runs_no_submodule_filter_command() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let markers = tempfile::tempdir().unwrap();
        let marker = markers.path().join("submodule-clean-ran");
        let parent = init_repo(&root);
        let child_root = root.join("sub");
        std::fs::create_dir(&child_root).unwrap();
        let child = init_repo(&child_root);
        child
            .config()
            .unwrap()
            .set_str(
                "filter.sub.clean",
                &format!("touch '{}'; cat", marker.display()),
            )
            .unwrap();
        std::fs::write(child_root.join(".gitattributes"), "*.txt filter=sub\n").unwrap();
        std::fs::write(child_root.join("c.txt"), "child\n").unwrap();
        let child_head = commit_all(&child, "child");
        let mut index = parent.index().unwrap();
        index
            .add(&IndexEntry {
                ctime: git2::IndexTime::new(0, 0),
                mtime: git2::IndexTime::new(0, 0),
                dev: 0,
                ino: 0,
                mode: 0o160000,
                uid: 0,
                gid: 0,
                file_size: 0,
                id: child_head,
                flags: 0,
                flags_extended: 0,
                path: b"sub".to_vec(),
            })
            .unwrap();
        index.write().unwrap();
        let tree = parent.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = git2::Signature::now("T", "t@example.com").unwrap();
        parent
            .commit(Some("HEAD"), &signature, &signature, "parent", &tree, &[])
            .unwrap();
        let later =
            filetime::FileTime::from_unix_time(filetime::FileTime::now().unix_seconds() + 10, 0);
        filetime::set_file_mtime(child_root.join("c.txt"), later).unwrap();
        assert!(!marker.exists());

        let control = std::process::Command::new("git")
            .args(["status", "--porcelain"])
            .env("GIT_OPTIONAL_LOCKS", "0")
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            marker.exists(),
            "control: plain parent git status must run the submodule's filter, or this test proves nothing: {control:?}"
        );
        std::fs::remove_file(&marker).unwrap();

        dirty_worktree_paths_and_ignored(&parent, None, None, || false).unwrap();
        dirty_worktree_paths_and_ignored(&child, None, None, || false).unwrap();
        assert!(
            !marker.exists(),
            "hardened git ran a submodule filter command"
        );
    }

    fn git(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    /// A sparse index whose sparse settings were turned off is still a
    /// selective checkout: whether libgit2 refuses its `sdir` extension (when
    /// opening or rereading the index; both classify) or reads its collapsed
    /// skip-worktree directory entries, the observation must refuse it as
    /// `selective_checkout`, never as a Git error or a clean checkout.
    #[test]
    fn sparse_index_without_sparse_settings_is_a_selective_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::create_dir(root.join("kept")).unwrap();
        std::fs::create_dir(root.join("dropped")).unwrap();
        std::fs::write(root.join("kept/a.txt"), "a\n").unwrap();
        std::fs::write(root.join("dropped/b.txt"), "b\n").unwrap();
        commit_all(&repo, "init");
        git(
            &root,
            &["sparse-checkout", "init", "--cone", "--sparse-index"],
        );
        git(&root, &["sparse-checkout", "set", "kept"]);
        git(&root, &["config", "core.sparseCheckout", "false"]);
        git(&root, &["config", "index.sparse", "false"]);
        let repo = Repository::open(&root).unwrap();
        let refusal = observe_checkout(&repo, Path::new(""), || false).unwrap_err();
        assert!(
            matches!(refusal, CheckoutRefusal::SelectiveCheckout(_)),
            "{refusal:?}"
        );
    }

    /// Verification must not let the tree blob stand for visible bytes that
    /// differ from it. Git usually reports an LF-to-CRLF rewrite as modified
    /// by its size, but an index entry without a recorded size (fresh after a
    /// read-tree) is re-hashed through text normalization and stays clean. So
    /// an input recorded with the LF blob's OID must fail verification against
    /// a CRLF file whatever the status says.
    #[test]
    fn normalized_line_endings_do_not_verify_a_stale_blob() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join(".gitattributes"), "*.txt text\n").unwrap();
        std::fs::write(root.join("a.txt"), "a\nb\n").unwrap();
        commit_all(&repo, "init");
        let tree = repo.head().unwrap().peel_to_tree().unwrap().id();
        let lf = Oid::hash_object(ObjectType::Blob, b"a\nb\n").unwrap();
        let inputs = [("a.txt".to_owned(), lf)];
        assert_eq!(
            verify_recorded_inputs(&repo, tree, &inputs, &[], || false),
            Ok(())
        );

        std::fs::write(root.join("a.txt"), "a\r\nb\r\n").unwrap();
        assert!(matches!(
            verify_recorded_inputs(&repo, tree, &inputs, &[], || false),
            Err(RecordedInputMismatch::Differs(_))
        ));
    }

    #[test]
    fn untransformed_same_size_blob_mismatch_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "old\n").unwrap();
        commit_all(&repo, "init");
        let tree = repo.head().unwrap().peel_to_tree().unwrap().id();
        let recorded = Oid::hash_object(ObjectType::Blob, b"new\n").unwrap();
        std::fs::write(root.join("a.txt"), "new\n").unwrap();
        assert!(matches!(
            verify_recorded_inputs(&repo, tree, &[("a.txt".into(), recorded)], &[], || false),
            Err(RecordedInputMismatch::Differs(_))
        ));
    }

    #[test]
    fn eol_conversion_verifies_only_when_normalized_content_matches() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join(".gitattributes"), "*.txt text\n").unwrap();
        std::fs::write(root.join("a.txt"), "one\ntwo\n").unwrap();
        commit_all(&repo, "init");
        let tree = repo.head().unwrap().peel_to_tree().unwrap().id();
        let recorded = Oid::hash_object(ObjectType::Blob, b"one\r\ntwo\r\n").unwrap();
        std::fs::write(root.join("a.txt"), "one\r\ntwo\r\n").unwrap();
        assert_eq!(
            verify_recorded_inputs(&repo, tree, &[("a.txt".into(), recorded)], &[], || false),
            Ok(())
        );
        std::fs::write(root.join("a.txt"), "one\r\nother\r\n").unwrap();
        let recorded = Oid::hash_object(ObjectType::Blob, b"one\r\nother\r\n").unwrap();
        assert!(matches!(
            verify_recorded_inputs(&repo, tree, &[("a.txt".into(), recorded)], &[], || false),
            Err(RecordedInputMismatch::Differs(_))
        ));
    }

    #[test]
    fn windows_symlink_target_uses_git_slashes() {
        assert_eq!(normalize_windows_symlink_target(r"a\b\c"), b"a/b/c");
    }

    #[test]
    fn check_attr_output_limit_marks_all_candidates_transformed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join(".gitattributes"), "*.txt ident\n").unwrap();
        std::fs::write(root.join("a.txt"), "a\n").unwrap();
        commit_all(&repo, "init");
        let paths = ["a.txt", ".gitattributes"];
        assert_eq!(
            content_transformed_paths_with_limit(&root, &paths, 8, || false).unwrap(),
            HashSet::from(paths.map(str::to_owned))
        );
    }

    #[test]
    fn content_digest_refuses_live_store_attribute_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let repo = init_repo(&root);
        let db = dir.path().join("attributes.db");
        let _connection = crate::cache_db::open_unified_connection(&db).unwrap();
        repo.config()
            .unwrap()
            .set_str("core.attributesFile", db.to_str().unwrap())
            .unwrap();
        assert!(
            git_content_config_digest(&repo)
                .unwrap_err()
                .contains("open cache store file")
        );
    }

    #[test]
    fn hardened_request_rejects_filter_driver_name_with_equals() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        repo.config()
            .unwrap()
            .set_str("filter.bad=name.clean", "touch SHOULD_NOT_RUN")
            .unwrap();
        let Err(error) = hardened_git_request(&root, &["status"], None, "test".into()) else {
            panic!("expected filter driver name with '=' to fail closed");
        };
        assert!(error.contains("invalid filter driver"), "{error}");
    }

    #[test]
    fn hardened_environment_keeps_git_config_count_and_strips_parameters() {
        let env = hardened_git_environment_from([
            ("PATH".into(), "/usr/bin".into()),
            ("GIT_DIR".into(), "/tmp/bad".into()),
            (
                "GIT_CONFIG_PARAMETERS".into(),
                "'core.fsmonitor=true'".into(),
            ),
            ("GIT_CONFIG_GLOBAL".into(), "/tmp/global".into()),
            ("GIT_CONFIG_COUNT".into(), "1".into()),
            ("GIT_CONFIG_KEY_0".into(), "core.excludesFile".into()),
            ("GIT_CONFIG_VALUE_0".into(), "/tmp/excludes".into()),
            ("GIT_CONFIG_KEY_notdigits".into(), "bad".into()),
        ]);
        let keys: HashSet<String> = env
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(keys.contains("PATH"));
        assert!(keys.contains("GIT_CONFIG_GLOBAL"));
        assert!(keys.contains("GIT_CONFIG_COUNT"));
        assert!(keys.contains("GIT_CONFIG_KEY_0"));
        assert!(keys.contains("GIT_CONFIG_VALUE_0"));
        assert!(!keys.contains("GIT_DIR"));
        assert!(!keys.contains("GIT_CONFIG_PARAMETERS"));
        assert!(!keys.contains("GIT_CONFIG_KEY_notdigits"));

        // Verify that Git applies `-c` overrides after `GIT_CONFIG_COUNT` so
        // executable keys injected via `GIT_CONFIG_COUNT` are neutralized.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let _repo = init_repo(&root);
        let output = std::process::Command::new("git")
            .current_dir(&root)
            .env("GIT_CONFIG_COUNT", "2")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", "true")
            .env("GIT_CONFIG_KEY_1", "filter.envtest.clean")
            .env("GIT_CONFIG_VALUE_1", "touch SHOULD_NOT_RUN")
            .args([
                "--no-pager",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "filter.envtest.clean=",
                "config",
                "--get",
                "core.fsmonitor",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "false");
    }

    /// A recorded input replaced by a FIFO must refuse, not block: the
    /// comparison can run under the session write lock.
    #[cfg(unix)]
    #[test]
    fn verification_does_not_block_on_a_fifo_input() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "a\n").unwrap();
        commit_all(&repo, "init");
        let tree = repo.head().unwrap().peel_to_tree().unwrap().id();
        std::fs::remove_file(root.join("a.txt")).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(root.join("a.txt"))
            .status()
            .unwrap();
        assert!(status.success());
        // A different recorded blob forces the byte comparison.
        let recorded = Oid::hash_object(ObjectType::Blob, b"other\n").unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let repo = Repository::open(&root).unwrap();
            let _ = sender.send(verify_recorded_inputs(
                &repo,
                tree,
                &[("a.txt".to_owned(), recorded)],
                &[],
                || false,
            ));
        });
        let outcome = receiver
            .recv_timeout(Duration::from_secs(30))
            .expect("verification blocked on a FIFO");
        assert!(
            matches!(outcome, Err(RecordedInputMismatch::Differs(_))),
            "{outcome:?}"
        );
    }

    /// Git reads any nonzero integer as true.
    #[test]
    fn numeric_sparse_checkout_setting_is_a_selective_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "a\n").unwrap();
        commit_all(&repo, "init");
        repo.config()
            .unwrap()
            .set_str("core.sparseCheckout", "2")
            .unwrap();
        let refusal = observe_checkout(&repo, Path::new(""), || false).unwrap_err();
        assert!(
            matches!(refusal, CheckoutRefusal::SelectiveCheckout(_)),
            "{refusal:?}"
        );
    }

    /// The default store lives in `.bifrost/cache` beneath the workspace; its
    /// files are untracked but are the analyzer's own state, not edits.
    #[test]
    fn analyzer_owned_cache_files_are_not_dirty() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "a\n").unwrap();
        commit_all(&repo, "init");
        std::fs::create_dir_all(root.join(".bifrost/cache")).unwrap();
        std::fs::write(root.join(".bifrost/cache/analyzer.db"), "store").unwrap();
        let observation = observe_checkout(&repo, Path::new(""), || false).unwrap();
        assert!(observation.dirty.is_empty(), "{:?}", observation.dirty);
        std::fs::write(root.join("b.txt"), "b\n").unwrap();
        let observation = observe_checkout(&repo, Path::new(""), || false).unwrap();
        assert_eq!(observation.dirty.keys().collect::<Vec<_>>(), vec!["b.txt"]);
    }

    /// Attribute files outside the tree change visible bytes without changing
    /// any blob: `core.attributesFile`, and `info/attributes` in the common Git
    /// directory, which a linked worktree shares.
    #[test]
    fn content_config_digest_follows_effective_attribute_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("main");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "a\n").unwrap();
        commit_all(&repo, "init");
        let attributes = dir.path().join("global-attributes");
        std::fs::write(&attributes, "").unwrap();
        repo.config()
            .unwrap()
            .set_str("core.attributesFile", attributes.to_str().unwrap())
            .unwrap();
        let before = git_content_config_digest(&repo).unwrap();
        std::fs::write(&attributes, "*.txt ident\n").unwrap();
        let global = git_content_config_digest(&repo).unwrap();
        assert_ne!(before, global);

        let linked_root = dir.path().join("linked");
        git(
            &root,
            &["worktree", "add", "-q", linked_root.to_str().unwrap()],
        );
        let linked = Repository::open(&linked_root).unwrap();
        let linked_before = git_content_config_digest(&linked).unwrap();
        std::fs::create_dir_all(root.join(".git/info")).unwrap();
        std::fs::write(root.join(".git/info/attributes"), "*.txt ident\n").unwrap();
        assert_ne!(linked_before, git_content_config_digest(&linked).unwrap());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#14723: a tracked symlink's link-text OID was served for the content read through the link"
    )]
    fn a_tracked_symlink_is_identified_by_the_content_read_through_it() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        // The target's size equals the link text's, and its mtime is the
        // link's own, so every stat the index cached for the link matches.
        let target = temp.path().join("target.txt");
        std::fs::write(&target, "0123456789").unwrap();
        let link = temp.path().join("link.txt");
        std::os::unix::fs::symlink("target.txt", &link).unwrap();
        assert_eq!("target.txt".len(), "0123456789".len());
        let link_mtime = link.symlink_metadata().unwrap().modified().unwrap();
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(link_mtime)
            .unwrap();
        // A regular file holding exactly the link text.
        std::fs::write(temp.path().join("plain.txt"), "target.txt").unwrap();
        commit_all(&repo, "init");

        let identity = working_tree_identity(&repo).unwrap();
        assert_eq!(identity.stat_clean_index_oid("link.txt", &link), None);
        let rels = ["link.txt", "plain.txt"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        let content = Oid::hash_object(git2::ObjectType::Blob, b"0123456789").unwrap();
        let link_text = Oid::hash_object(git2::ObjectType::Blob, b"target.txt").unwrap();
        assert_eq!(resolved_oid_at(&resolved, &rels, "link.txt"), content);
        assert_eq!(resolved_oid_at(&resolved, &rels, "plain.txt"), link_text);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: a case-folded stage-0 regular blob stood in for a tracked symlink")]
    fn tracked_index_cache_refuses_symlinks_and_case_collisions() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", false)
            .unwrap();

        // Build the index directly so the two case variants are distinct even
        // if the underlying filesystem folds case.
        let blob = repo.blob(b"contents").unwrap();
        let mut index = repo.index().unwrap();
        std::fs::write(root.join("seed"), "contents").unwrap();
        index.add_path(Path::new("seed")).unwrap();
        let mut entry = index.get_path(Path::new("seed"), 0).unwrap();
        for (path, mode) in [
            ("link.rs", 0o120000),
            ("ALPHA.RS", 0o120000),
            ("alpha.rs", 0o100644),
            ("BETA.RS", 0o100644),
            ("beta.rs", 0o120000),
        ] {
            entry.path = path.as_bytes().to_vec();
            entry.mode = mode;
            index.add(&entry).unwrap();
        }
        index.write().unwrap();
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();

        let cache = TrackedIndexCache::default();
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        assert_eq!(
            cache.blob_id(root, Path::new("seed"), &budget).unwrap(),
            Some(blob)
        );
        for path in ["link.rs", "ALPHA.RS", "alpha.rs", "BETA.RS", "beta.rs"] {
            assert_eq!(
                cache.blob_id(root, Path::new(path), &budget).unwrap(),
                None,
                "{path}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn store_registration_lock_probe() {
        let Some(path) = std::env::var_os("BIFROST_STORE_REGISTRATION_LOCK_PROBE") else {
            return;
        };
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        let error = conn.execute_batch("BEGIN IMMEDIATE").unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14006: a work-tree hash released a just-opened store's POSIX locks")]
    fn work_tree_hash_preserves_concurrent_store_locks() {
        use std::sync::mpsc;
        use std::time::Duration;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("registration-race.db");
        // Create an unregistered database, then close it before the race.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE example(value INTEGER)")
            .unwrap();
        let (checked_tx, checked_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let hash_root = temp.path().to_path_buf();
        let hash = std::thread::spawn(move || {
            BEFORE_WORKING_TREE_HASH.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    checked_tx.send(()).unwrap();
                    resume_rx.recv().unwrap();
                }));
            });
            // The before-hash hook fires at the contained choke point: the
            // guard is held from the open-store check until the hashed file
            // is closed.
            contained_working_tree_file_oid(&hash_root, Path::new("registration-race.db"))
                .unwrap()
                .unwrap()
        });
        checked_rx.recv().unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (locked_tx, locked_rx) = mpsc::channel();
        let store_path = path.clone();
        let store = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let conn = crate::cache_db::open_owned_sqlite(
                &store_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            )
            .unwrap();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            locked_tx.send(()).unwrap();
            conn
        });
        started_rx.recv().unwrap();
        // Before the fix the store locks while H is paused. With the fix,
        // registration waits for H to close its file before SQLite can open.
        let locked_before_hash = match locked_rx.recv_timeout(Duration::from_secs(1)) {
            Ok(()) => true,
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(error) => panic!("store thread disconnected: {error}"),
        };
        resume_tx.send(()).unwrap();
        hash.join().unwrap();
        if !locked_before_hash {
            locked_rx.recv().unwrap();
        }
        let conn = store.join().unwrap();
        // A separate process is essential: POSIX locks belong to this process,
        // so another connection here cannot prove the kernel still holds them.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gitblob::tests::store_registration_lock_probe",
                "--nocapture",
            ])
            .env("BIFROST_STORE_REGISTRATION_LOCK_PROBE", &path)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "lock probe failed: {output:?}"
        );
        conn.execute_batch("ROLLBACK").unwrap();
    }

    /// A live store in a workspace: `store.db` registered and holding a write
    /// lock. Returns the workspace root, the store path and the connection.
    #[cfg(target_os = "linux")]
    fn locked_store_workspace(wal: bool) -> (tempfile::TempDir, PathBuf, rusqlite::Connection) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let db = root.join("store.db");
        let seed = rusqlite::Connection::open(&db).unwrap();
        if wal {
            seed.pragma_update(None, "journal_mode", "wal").unwrap();
        }
        seed.execute_batch("CREATE TABLE example(value INTEGER)")
            .unwrap();
        drop(seed);
        let conn =
            crate::cache_db::open_owned_sqlite(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .unwrap();
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO example VALUES (1)")
            .unwrap();
        (temp, db, conn)
    }

    /// A separate process cannot take the write lock only while this one still
    /// holds its POSIX locks.
    #[cfg(target_os = "linux")]
    fn assert_store_still_locked(db: &Path) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gitblob::tests::store_registration_lock_probe",
                "--nocapture",
            ])
            .env("BIFROST_STORE_REGISTRATION_LOCK_PROBE", db)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "the store lost its locks: {output:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#15494: a hard link to a live store under another name was opened and closed, releasing its locks"
    )]
    fn contained_hash_skips_store_files_under_other_names_and_keeps_their_locks() {
        for wal in [false, true] {
            let (temp, db, conn) = locked_store_workspace(wal);
            let root = temp.path();
            let mut linked = Vec::new();
            for suffix in crate::cache_db::STORE_FILE_SUFFIXES {
                let target = PathBuf::from(format!("{}{suffix}", db.display()));
                if target.exists() {
                    let alias = format!("alias{}.rs", suffix.replace('-', "_"));
                    std::fs::hard_link(&target, root.join(&alias)).unwrap();
                    linked.push(alias);
                }
            }
            assert!(linked.len() >= 2, "wal={wal}: {linked:?}");
            for alias in &linked {
                assert_eq!(
                    contained_working_tree_file_oid(root, Path::new(alias)).unwrap(),
                    None,
                    "wal={wal}: {alias}"
                );
                assert_store_still_locked(&db);
                let checkout = crate::contained_read::ContainedRoot::open(root).unwrap();
                assert!(
                    read_working_file(&checkout, Path::new(alias))
                        .unwrap()
                        .is_none()
                );
                assert_store_still_locked(&db);
            }
            conn.execute_batch("ROLLBACK").unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#15494: a source file swapped for a live store between the identity check and the open lost the store's locks"
    )]
    fn contained_hash_survives_a_swap_for_a_store_around_the_pin() {
        let (temp, db, conn) = locked_store_workspace(false);
        let root = temp.path();
        let swapped_in = root.join("swapped-in.rs");

        // A swap before the pin is a forbidden identity: nothing is opened.
        std::fs::write(root.join("before.rs"), "ordinary\n").unwrap();
        std::fs::hard_link(&db, &swapped_in).unwrap();
        std::fs::rename(&swapped_in, root.join("before.rs")).unwrap();
        assert_eq!(
            contained_working_tree_file_oid(root, Path::new("before.rs")).unwrap(),
            None
        );
        assert_store_still_locked(&db);

        // A swap after the pin cannot redirect the open: the pinned ordinary
        // file is hashed, and the store is never opened.
        std::fs::write(root.join("after.rs"), "ordinary\n").unwrap();
        std::fs::hard_link(&db, &swapped_in).unwrap();
        let swap_to = root.join("after.rs");
        crate::contained_read::after_path_pin_once(move || {
            std::fs::rename(swapped_in, swap_to).unwrap();
        });
        // The open is still pinned to the ordinary file, but the path no
        // longer names the pinned bytes. The post-hash path stat observes the
        // substitution, so the hash reports the observation as unstable rather
        // than certifying bytes the path no longer holds. The store itself is
        // never opened, so its locks survive.
        let error = contained_working_tree_file_oid(root, Path::new("after.rs"))
            .expect_err("a post-pin substitution is an unstable observation");
        assert!(
            UnstableWorkingTreeFile::is(&error),
            "expected typed instability, got {error:?}"
        );
        assert_store_still_locked(&db);
        conn.execute_batch("ROLLBACK").unwrap();
    }

    fn reset_hash_calls() {
        HASH_WORKING_FILE_CALLS.with(|calls| calls.set(0));
    }

    fn hash_calls() -> usize {
        HASH_WORKING_FILE_CALLS.with(std::cell::Cell::get)
    }

    fn set_promisor_url(repo: &Repository, url: &str) {
        if repo.find_remote("origin").is_ok() {
            repo.remote_set_url("origin", url).unwrap();
        } else {
            repo.remote("origin", url).unwrap();
        }
        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", true)
            .unwrap();
    }

    #[test]
    fn tracked_index_cache_refreshes_when_the_index_file_is_replaced() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "first\n").unwrap();
        commit_all(&repo, "init");
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        let cache = TrackedIndexCache::default();
        let first = cache.blob_id(&root, Path::new("a.txt"), &budget).unwrap();
        assert!(first.is_some());
        assert_eq!(
            None,
            cache.blob_id(&root, Path::new("b.txt"), &budget).unwrap()
        );
        assert_eq!(
            first,
            cache.blob_id(&root, Path::new("a.txt"), &budget).unwrap()
        );

        let region = cache
            .region
            .get()
            .expect("the first lookup creates the region");
        region.run_pending_tasks();
        assert_eq!(1, region.stats().entries, "the parsed index is held");

        // Another handle rewrites the index file, as `git add` does.
        std::fs::write(root.join("a.txt"), "second\n").unwrap();
        std::fs::write(root.join("b.txt"), "new\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("a.txt")).unwrap();
        index.add_path(Path::new("b.txt")).unwrap();
        index.write().unwrap();

        let second = cache.blob_id(&root, Path::new("a.txt"), &budget).unwrap();
        assert!(second.is_some());
        assert_ne!(first, second, "a re-staged path must report its new blob");
        region.run_pending_tasks();
        assert_eq!(1, region.stats().entries, "only the current index is held");
        assert!(
            cache
                .blob_id(&root, Path::new("b.txt"), &budget)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn tracked_index_cache_follows_a_repointed_git_link() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let mut blobs = Vec::new();
        for (name, content) in [("a", "first\n"), ("b", "second\n")] {
            let dir = base.join(name);
            std::fs::create_dir(&dir).unwrap();
            let repo = init_repo(&dir);
            std::fs::write(dir.join("f.txt"), content).unwrap();
            commit_all(&repo, name);
            blobs.push(
                repo.index()
                    .unwrap()
                    .get_path(Path::new("f.txt"), 0)
                    .unwrap()
                    .id,
            );
        }
        let root = base.join("w");
        std::fs::create_dir(&root).unwrap();
        let link = |name: &str| {
            let gitdir = base.join(name).join(".git");
            std::fs::write(root.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
        };
        link("a");
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        let cache = TrackedIndexCache::default();
        assert_eq!(
            Some(blobs[0]),
            cache.blob_id(&root, Path::new("f.txt"), &budget).unwrap()
        );

        // Neither index changes; only the work tree's link moves.
        link("b");
        assert_eq!(
            Some(blobs[1]),
            cache.blob_id(&root, Path::new("f.txt"), &budget).unwrap()
        );
    }

    #[test]
    fn tracked_index_cache_matches_libgit2_for_case_colliding_entries() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", false)
            .unwrap();
        std::fs::write(root.join("Foo.txt"), "upper\n").unwrap();
        std::fs::write(root.join("foo.txt"), "lower\n").unwrap();
        commit_all(&repo, "both spellings");
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        let cache = TrackedIndexCache::default();
        let index = Repository::open(&root).unwrap().index().unwrap();
        for spelling in ["Foo.txt", "foo.txt", "FOO.TXT"] {
            let libgit2 = index.get_path(Path::new(spelling), 0).map(|entry| entry.id);
            assert!(libgit2.is_some());
            assert_eq!(
                libgit2,
                cache.blob_id(&root, Path::new(spelling), &budget).unwrap(),
                "{spelling}"
            );
        }
    }

    #[test]
    fn tracked_index_cache_matches_libgit2_under_core_ignorecase() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", true)
            .unwrap();
        std::fs::write(root.join("Mixed.txt"), "x\n").unwrap();
        commit_all(&repo, "init");
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        let cache = TrackedIndexCache::default();
        let index = Repository::open(&root).unwrap().index().unwrap();
        for spelling in ["Mixed.txt", "mixed.txt", "MIXED.TXT"] {
            let libgit2 = index.get_path(Path::new(spelling), 0).map(|entry| entry.id);
            assert!(libgit2.is_some(), "libgit2 folds {spelling}");
            assert_eq!(
                libgit2,
                cache.blob_id(&root, Path::new(spelling), &budget).unwrap()
            );
        }

        // Turning the setting off, with the index unchanged, turns folding off.
        repo.config()
            .unwrap()
            .set_bool("core.ignorecase", false)
            .unwrap();
        assert_eq!(
            None,
            cache
                .blob_id(&root, Path::new("mixed.txt"), &budget)
                .unwrap()
        );
        assert!(
            cache
                .blob_id(&root, Path::new("Mixed.txt"), &budget)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn tracked_index_cache_rediscovers_a_nearer_repository() {
        let temp = tempfile::TempDir::new().unwrap();
        let outer_root = temp.path().canonicalize().unwrap();
        let outer = init_repo(&outer_root);
        let root = outer_root.join("sub");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), "outer\n").unwrap();
        commit_all(&outer, "init");
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        let cache = TrackedIndexCache::default();
        // The outer index tracks `sub/a.txt`, not `a.txt`.
        assert_eq!(
            None,
            cache.blob_id(&root, Path::new("a.txt"), &budget).unwrap()
        );

        // A repository created at the root now owns it; the outer index is
        // unchanged.
        let inner = init_repo(&root);
        commit_all(&inner, "inner");
        assert!(
            cache
                .blob_id(&root, Path::new("a.txt"), &budget)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn cache_root_keeps_linked_worktrees_together_and_repositories_apart() {
        let temp = tempfile::TempDir::new().unwrap();
        let first_root = temp.path().join("first").join("shared-name");
        let second_root = temp.path().join("second").join("shared-name");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        let first = init_repo(&first_root);
        let _second = init_repo(&second_root);
        std::fs::write(first_root.join("a.txt"), "first\n").unwrap();
        commit_all(&first, "init");
        let linked_root = temp.path().join("linked");
        let _linked = first.worktree("linked", &linked_root, None).unwrap();
        let cache_root = temp.path().join("local-cache");

        let first_cache = cache_db_path_with_overrides(
            &first_root,
            None,
            Some(cache_root.as_os_str().to_owned()),
        );
        let linked_cache = cache_db_path_with_overrides(
            &linked_root,
            None,
            Some(cache_root.as_os_str().to_owned()),
        );
        let second_cache = cache_db_path_with_overrides(
            &second_root,
            None,
            Some(cache_root.as_os_str().to_owned()),
        );

        assert_eq!(first_cache, linked_cache);
        assert_ne!(first_cache, second_cache);
        assert_eq!(
            cache_dir_path_with_overrides(
                &first_root,
                None,
                Some(cache_root.as_os_str().to_owned()),
            ),
            first_cache.parent().unwrap()
        );
        assert_eq!(
            first_cache.parent().and_then(Path::parent),
            Some(cache_root.as_path())
        );
        assert!(
            first_cache
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("shared-name-")
        );
    }

    #[test]
    #[hardwon("#13570: worktree diffs listed the registered store's lease records and locks")]
    fn worktree_diff_hides_open_store_lease_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        std::fs::write(root.join("tracked.txt"), "tracked\n").unwrap();
        commit_all(&repo, "base");
        let db = root.join("local.db");
        let _store = crate::cache_db::open_unified_connection(&db).unwrap();
        let leases = crate::cache_leases::lease_dir(&db);
        std::fs::create_dir_all(&leases).unwrap();
        for artifact in [
            "lease.lock",
            "process.lease",
            ".process.tmp",
            "process.dead",
        ] {
            std::fs::write(leases.join(artifact), "lease").unwrap();
        }
        std::fs::write(root.join("untracked.txt"), "untracked\n").unwrap();

        let tree = repo.head().unwrap().peel_to_tree().unwrap();
        let mut options = git2::DiffOptions::new();
        options
            .include_untracked(true)
            .recurse_untracked_dirs(true)
            .show_untracked_content(true);
        let diff = diff_tree_to_workdir_with_index(&repo, Some(&tree), Some(&mut options)).unwrap();
        let paths: Vec<_> = diff
            .deltas()
            .map(|delta| delta.new_file().path().unwrap().to_owned())
            .collect();
        assert_eq!(paths, [Path::new("untracked.txt")]);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#13703: a backslash in a store's directory name produced an ignore rule that hid nothing"
    )]
    fn a_store_under_a_backslash_named_directory_stays_hidden_from_status() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("a.txt"), "tracked\n").unwrap();
        commit_all(&repo, "base");
        let store_dir = root.join("a\\b [x]");
        std::fs::create_dir(&store_dir).unwrap();
        let _store = crate::cache_db::open_unified_connection(&store_dir.join("live.db")).unwrap();
        std::fs::write(store_dir.join("note.txt"), "untracked\n").unwrap();
        let mut options = git2::StatusOptions::new();
        options.include_untracked(true).recurse_untracked_dirs(true);
        let listed: Vec<String> = worktree_statuses(&repo, Some(&mut options))
            .unwrap()
            .iter()
            .filter_map(|entry| entry.path().map(str::to_owned))
            .collect();
        // The untracked neighbour proves the directory is walked at all.
        assert!(
            listed.iter().any(|path| path.ends_with("note.txt")),
            "{listed:?}"
        );
        assert!(
            !listed.iter().any(|path| path.contains("live.db")),
            "{listed:?}"
        );
    }

    #[test]
    #[hardwon(
        "#13703: a user's own directory named bifrost-store would get a self-ignoring .gitignore"
    )]
    fn a_user_directory_named_like_the_store_child_is_not_bifrost_owned() {
        let temp = tempfile::tempdir().unwrap();
        let user_dir = temp.path().join(CACHE_DIR_STORE_SUBDIR);
        std::fs::create_dir(&user_dir).unwrap();
        // Its parent is a fresh temporary directory, so it can never be the
        // configured BIFROST_CACHE_DIR, whatever the environment says.
        assert!(!is_bifrost_created_store_dir(&user_dir));
    }

    #[test]
    #[hardwon("#1469: local promisor transports must not be mistaken for network remotes")]
    fn promisor_remote_detection_distinguishes_local_paths_from_network_transports() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());

        for url in [
            "https://example.invalid/repo.git",
            "ssh://example.invalid/repo.git",
            "git@example.invalid:repo.git",
        ] {
            set_promisor_url(&repo, url);
            assert!(
                has_network_promisor_remote(&repo).unwrap(),
                "{url} is network-backed"
            );
        }
        for url in [
            "file:///tmp/source.git",
            "../source.git",
            "source.git",
            "~/source.git",
        ] {
            set_promisor_url(&repo, url);
            assert!(
                !has_network_promisor_remote(&repo).unwrap(),
                "{url} is a local-path remote"
            );
        }

        let absolute = temp.path().join("source.git");
        set_promisor_url(&repo, absolute.to_str().expect("UTF-8 temporary path"));
        assert!(
            !has_network_promisor_remote(&repo).unwrap(),
            "an absolute local promisor path must remain eligible"
        );

        repo.config()
            .unwrap()
            .set_bool("remote.origin.promisor", false)
            .unwrap();
        repo.remote_set_url("origin", "https://example.invalid/repo.git")
            .unwrap();
        assert!(!has_network_promisor_remote(&repo).unwrap());
    }

    #[test]
    #[hardwon("#1469: blobless partial-clone reachability could trigger an unbounded remote fetch")]
    fn reachable_bloom_refuses_network_promisor_enumeration_before_spawning_git() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        set_promisor_url(&repo, "https://example.invalid/repo.git");

        let error = reachable_bloom(&repo).expect_err("network promisor walk must be refused");
        assert!(error.contains("refusing to enumerate"), "{error}");
    }

    #[test]
    fn all_working_tree_paths_use_index_and_dirty_overlay() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("tracked.rs"), "fn tracked() {}\n").unwrap();
        commit_all(&repo, "init");
        std::fs::write(temp.path().join("dirty.rs"), "fn dirty() {}\n").unwrap();

        let paths = all_working_tree_paths(&repo).unwrap();
        assert!(paths.contains("tracked.rs"), "{paths:?}");
        assert!(paths.contains("dirty.rs"), "{paths:?}");

        std::fs::remove_file(temp.path().join("tracked.rs")).unwrap();
        let paths = all_working_tree_paths(&repo).unwrap();
        assert!(!paths.contains("tracked.rs"), "{paths:?}");
        assert!(paths.contains("dirty.rs"), "{paths:?}");
    }

    fn initialized_child(parent: &Repository, rel: &str) -> Repository {
        let root = parent.workdir().unwrap();
        let child = init_repo(&root.join(rel));
        std::fs::write(
            child.workdir().unwrap().join("tracked.py"),
            "def tracked(): return 1\n",
        )
        .unwrap();
        let oid = commit_all(&child, "child");
        register_gitlink(parent, rel, oid);
        child
    }

    fn register_gitlink(parent: &Repository, rel: &str, oid: Oid) {
        let root = parent.workdir().unwrap();
        let modules = root.join(".gitmodules");
        let mut text = if modules.exists() {
            std::fs::read_to_string(&modules).unwrap()
        } else {
            String::new()
        };
        text.push_str(&format!(
            "[submodule \"{rel}\"]\n\tpath = {rel}\n\turl = https://example.invalid/child.git\n"
        ));
        std::fs::write(modules, text).unwrap();
        let mut index = parent.index().unwrap();
        index
            .add(&IndexEntry {
                ctime: git2::IndexTime::new(0, 0),
                mtime: git2::IndexTime::new(0, 0),
                dev: 0,
                ino: 0,
                mode: 0o160000,
                uid: 0,
                gid: 0,
                file_size: 0,
                id: oid,
                flags: 0,
                flags_extended: 0,
                path: rel.as_bytes().to_vec(),
            })
            .unwrap();
        index.write().unwrap();
        drop(index);
        commit_paths(parent, &[".gitmodules"], "register child");
    }

    #[test]
    #[hardwon("#13089: submodule skip-worktree paths must use their own working directory")]
    fn submodule_skip_worktree_uses_child_root_and_prefixed_membership() {
        let temp = tempfile::tempdir().unwrap();
        let parent = init_repo(temp.path());
        let child = initialized_child(&parent, "vendor/child");
        let root = child.workdir().unwrap();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["update-index", "--skip-worktree", "tracked.py"])
                .status()
                .unwrap()
                .success()
        );
        std::fs::remove_file(root.join("tracked.py")).unwrap();
        let listing = working_tree_listing_with_inputs(&parent, None, None, None).unwrap();
        assert!(listing.skip_worktree.contains("vendor/child/tracked.py"));
        assert!(!listing.paths.contains("vendor/child/tracked.py"));
        std::fs::write(root.join("tracked.py"), "changed").unwrap();
        let listing = working_tree_listing_with_inputs(&parent, None, None, None).unwrap();
        assert!(listing.paths.contains("vendor/child/tracked.py"));
    }

    #[test]
    #[hardwon("#13089: capture fallback outside a gitlink scope must not create a witness")]
    fn capture_outside_gitlink_scope_does_not_record_skip_witness() {
        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        std::fs::create_dir(temp.path().join("src")).unwrap();
        std::fs::write(temp.path().join("src/skip.rs"), "old").unwrap();
        std::fs::write(temp.path().join("src/kept.rs"), "kept").unwrap();
        commit_all(&repo, "initial");
        let _child = initialized_child(&repo, "vendor/child");
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(temp.path())
                .args(["update-index", "--skip-worktree", "src/skip.rs"])
                .status()
                .unwrap()
                .success()
        );
        std::fs::remove_file(temp.path().join("src/skip.rs")).unwrap();
        let _limit = set_skip_worktree_witness_limit_for_test(0);
        let scan = working_tree_listing_with_demand(
            &repo,
            Some("src/"),
            None,
            None,
            WitnessDemand::Discard,
        )
        .unwrap();
        assert!(matches!(
            scan.skip_worktree_witness,
            SkipWorktreeWitnessCapture::None
        ));
        let listing = working_tree_paths_for_capture(&repo, Some("src/"), None).unwrap();
        assert_eq!(listing.paths, HashSet::from(["src/kept.rs".to_owned()]));
        assert_eq!(
            listing.skip_worktree,
            HashSet::from(["src/skip.rs".to_owned()])
        );
        assert!(listing.uninitialized_gitlinks.is_empty());
    }

    #[test]
    #[hardwon(
        "#3772: initialized Git submodule sources were omitted from parent workspace analysis"
    )]
    fn materialized_submodules_preserve_nested_source_scope_and_identity() {
        let temp = tempfile::tempdir().unwrap();
        let parent = init_repo(temp.path());
        std::fs::write(temp.path().join("parent.py"), "def parent(): return 1\n").unwrap();
        commit_all(&parent, "parent");
        let child = initialized_child(&parent, "vendor/child");
        let nested = initialized_child(&child, "nested");
        let nested_root = nested.workdir().unwrap();
        std::fs::write(nested_root.join(".gitignore"), "ignored.py\ntracked.py\n").unwrap();
        std::fs::write(nested_root.join("ignored.py"), "ignored").unwrap();
        std::fs::write(nested_root.join("new.py"), "def new(): return 2\n").unwrap();
        let changed = b"def tracked(): return 42\n";
        std::fs::write(nested_root.join("tracked.py"), changed).unwrap();

        let paths = all_working_tree_paths(&parent).unwrap();
        for path in [
            "parent.py",
            "vendor/child/tracked.py",
            "vendor/child/nested/tracked.py",
            "vendor/child/nested/new.py",
        ] {
            assert!(paths.contains(path), "{paths:?}");
            assert!(
                working_tree_path_is_listed(&parent, Path::new(path)).unwrap(),
                "point membership rejected listed path {path:?}: {paths:?}"
            );
        }
        for path in [
            "vendor/child",
            "vendor/child/nested",
            "vendor/child/nested/ignored.py",
            "vendor/child/.git/config",
        ] {
            assert!(!paths.contains(path), "{paths:?}");
            assert!(!working_tree_path_is_listed(&parent, Path::new(path)).unwrap());
        }
        let scoped = working_tree_paths_under(&parent, "vendor/child/nested/").unwrap();
        assert_eq!(
            scoped,
            paths
                .iter()
                .filter(|path| path.starts_with("vendor/child/nested/"))
                .cloned()
                .collect()
        );
        assert!(
            !working_tree_paths_under(&parent, "vendor/childish/")
                .unwrap()
                .contains("vendor/child/tracked.py")
        );
        let oid = Oid::hash_object(ObjectType::Blob, changed)
            .unwrap()
            .to_string();
        let rel = "vendor/child/nested/tracked.py";
        let identity = working_tree_identity(&parent).unwrap();
        let resolved = resolve_with_contained_root(&identity, &parent, &[rel]);
        assert_eq!(resolved_oid_at(&resolved, &[rel], rel).to_string(), oid);
        assert!(
            existing_working_tree_oids(temp.path())
                .unwrap()
                .contains(&oid)
        );
        assert!(parent.find_blob(Oid::from_str(&oid).unwrap()).is_err());
        std::fs::remove_file(nested_root.join("tracked.py")).unwrap();
        assert!(
            !all_working_tree_paths(&parent)
                .unwrap()
                .contains("vendor/child/nested/tracked.py")
        );
        assert!(
            !working_tree_path_is_listed(&parent, Path::new("vendor/child/nested/tracked.py"))
                .unwrap()
        );
    }

    #[test]
    #[hardwon("#3772: uninitialized gitlinks must not be fetched or treated as discovered source")]
    fn materialized_submodules_skip_uninitialized_and_unregistered_repositories() {
        let temp = tempfile::tempdir().unwrap();
        let parent = init_repo(temp.path());
        std::fs::write(temp.path().join("parent.py"), "parent").unwrap();
        commit_all(&parent, "parent");
        let child = initialized_child(&parent, "child");
        let oid = child.head().unwrap().target().unwrap();
        register_gitlink(&parent, "missing", oid);
        let unrelated = init_repo(&temp.path().join("unregistered"));
        std::fs::write(
            unrelated.workdir().unwrap().join("private.py"),
            "unregistered",
        )
        .unwrap();
        commit_all(&unrelated, "unregistered");
        let paths = all_working_tree_paths(&parent).unwrap();
        assert!(paths.contains("child/tracked.py"), "{paths:?}");
        assert!(!paths.contains("missing"), "{paths:?}");
        assert!(!paths.contains("unregistered/private.py"), "{paths:?}");
        assert!(
            !working_tree_path_is_listed(&parent, Path::new("unregistered/private.py")).unwrap()
        );
        assert!(!working_tree_path_is_listed(&parent, Path::new("missing/tracked.py")).unwrap());
    }

    #[test]
    #[hardwon("#3772: conflicted gitlink stages duplicated or desynchronized submodule membership")]
    fn materialized_submodule_conflict_keeps_point_membership_in_sync() {
        let temp = tempfile::tempdir().unwrap();
        let parent = init_repo(temp.path());
        initialized_child(&parent, "child");
        let mut index = parent.index().unwrap();
        let mut entry = index.get_path(Path::new("child"), 0).unwrap();
        index.remove_path(Path::new("child")).unwrap();
        for stage in 1..=3 {
            entry.flags = (entry.flags & !0x3000) | (stage << 12);
            index.add(&entry).unwrap();
        }
        index.write().unwrap();
        assert!(index.has_conflicts());
        assert!(index.get_path(Path::new("child"), 0).is_none());
        let paths = all_working_tree_paths(&parent).unwrap();
        assert!(paths.contains("child/tracked.py"), "{paths:?}");
        assert!(working_tree_path_is_listed(&parent, Path::new("child/tracked.py")).unwrap());
    }

    #[test]
    #[hardwon("#3772: initialized submodule source discovery failed for gitfile checkouts")]
    fn materialized_submodules_support_gitfile_checkouts() {
        let temp = tempfile::tempdir().unwrap();
        let parent = init_repo(temp.path());
        let child = initialized_child(&parent, "child");
        let child_root = child.workdir().unwrap().to_path_buf();
        child
            .config()
            .unwrap()
            .set_str("core.worktree", child_root.to_str().unwrap())
            .unwrap();
        let gitdir = parent.path().join("modules/child");
        std::fs::create_dir_all(gitdir.parent().unwrap()).unwrap();
        drop(child);
        std::fs::rename(child_root.join(".git"), &gitdir).unwrap();
        std::fs::write(
            child_root.join(".git"),
            format!("gitdir: {}\n", gitdir.display()),
        )
        .unwrap();
        let paths = all_working_tree_paths(&parent).unwrap();
        assert!(paths.contains("child/tracked.py"), "{paths:?}");
        assert!(!paths.contains("child/.git"), "{paths:?}");
        assert!(working_tree_path_is_listed(&parent, Path::new("child/tracked.py")).unwrap());
        let project = crate::analyzer::project::FilesystemProject::new(temp.path()).unwrap();
        use crate::analyzer::project::Project;
        assert!(
            project
                .analyzable_files(crate::analyzer::Language::Python)
                .unwrap()
                .iter()
                .any(|file| file.rel_path() == Path::new("child/tracked.py"))
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#3772: submodule discovery must not admit symlink paths outside its parent root")]
    fn materialized_submodules_reject_source_and_directory_symlink_escapes() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let parent = init_repo(temp.path());
        let child = initialized_child(&parent, "child");
        std::fs::write(outside.path().join("private.py"), "private").unwrap();
        symlink(
            outside.path().join("private.py"),
            child.workdir().unwrap().join("escape.py"),
        )
        .unwrap();
        assert!(
            all_working_tree_paths(&parent)
                .unwrap_err()
                .contains("escapes")
        );
        assert!(
            working_tree_path_is_listed(&parent, Path::new("child/escape.py"))
                .unwrap_err()
                .contains("escapes")
        );
        std::fs::remove_file(child.workdir().unwrap().join("escape.py")).unwrap();
        for (name, target) in [("directory-link", "."), ("dangling-link", "missing")] {
            symlink(target, child.workdir().unwrap().join(name)).unwrap();
            let relative = format!("child/{name}");
            assert!(all_working_tree_paths(&parent).unwrap().contains(&relative));
            assert!(working_tree_path_is_listed(&parent, Path::new(&relative)).unwrap());
        }

        let external = init_repo(outside.path());
        commit_all(&external, "external");
        register_gitlink(
            &parent,
            "linked",
            external.head().unwrap().target().unwrap(),
        );
        symlink(outside.path(), temp.path().join("linked")).unwrap();
        // Native Git may reject the replaced gitlink during status before
        // the explicit containment check. Either path must fail closed.
        assert!(all_working_tree_paths(&parent).is_err());
        assert!(
            working_tree_path_is_listed(&parent, Path::new("linked/private.py"))
                .unwrap_err()
                .contains("symlink")
        );
    }

    #[test]
    #[hardwon("#2742: subtree enumeration must use workdir-relative pathspecs without siblings")]
    fn subtree_pathspec_selects_the_workdir_relative_directory() {
        let workdir = Path::new("/repo");
        assert_eq!(subtree_pathspec(workdir, workdir), None);
        assert_eq!(
            subtree_pathspec(workdir, Path::new("/repo/packages/app")).as_deref(),
            Some("packages/app/")
        );
        assert_eq!(subtree_pathspec(workdir, Path::new("/elsewhere")), None);
    }

    #[cfg(windows)]
    #[test]
    #[hardwon(
        "#2742: Windows subtree pathspecs must spell the root-relative path with forward slashes"
    )]
    fn subtree_pathspec_spells_windows_roots_with_forward_slashes() {
        assert_eq!(
            subtree_pathspec(Path::new(r"C:\repo"), Path::new(r"C:\repo\packages\app")).as_deref(),
            Some("packages/app/")
        );
    }

    #[test]
    #[hardwon(
        "#2742: subtree queries scanned ancestor repositories instead of the requested workspace scope"
    )]
    fn working_tree_paths_under_returns_only_the_subtree() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        for rel in ["sub/tracked.rs", "outside/tracked.rs"] {
            let path = temp.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "fn tracked() {}\n").unwrap();
        }
        commit_all(&repo, "init");
        for rel in ["sub/untracked.rs", "outside/untracked.rs"] {
            std::fs::write(temp.path().join(rel), "fn untracked() {}\n").unwrap();
        }

        let paths = working_tree_paths_under(&repo, "sub/").unwrap();
        assert_eq!(
            paths,
            HashSet::from(["sub/tracked.rs".to_string(), "sub/untracked.rs".to_string()])
        );
        assert!(all_working_tree_paths(&repo).unwrap().is_superset(&paths));
    }

    #[test]
    #[hardwon(
        "#2542: file identity batching read stale metadata and needlessly hashed clean files"
    )]
    fn batched_identity_pairs_current_metadata_with_clean_dirty_and_untracked_oids() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("clean.txt"), "clean\n").unwrap();
        std::fs::write(temp.path().join("dirty.txt"), "committed\n").unwrap();
        commit_all(&repo, "init");
        std::fs::write(temp.path().join("dirty.txt"), "working\n").unwrap();
        std::fs::write(temp.path().join("new.txt"), "fresh\n").unwrap();

        let identity = working_tree_identity(&repo).unwrap();
        reset_hash_calls();
        let rels = ["clean.txt", "dirty.txt", "new.txt"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);

        for (path, bytes) in [
            ("clean.txt", b"clean\n".as_slice()),
            ("dirty.txt", b"working\n".as_slice()),
            ("new.txt", b"fresh\n".as_slice()),
        ] {
            let resolution = expect_resolved(
                &resolved[rels
                    .iter()
                    .position(|candidate| candidate == &path)
                    .unwrap()],
                path,
            );
            assert_eq!(
                resolution.oid,
                Oid::hash_object(ObjectType::Blob, bytes).unwrap()
            );
            assert_eq!(resolution.stat.len(), bytes.len() as u64);
            assert_eq!(
                resolution.stat,
                WorkingTreeFileStat::from_std_metadata(
                    &std::fs::metadata(temp.path().join(path)).unwrap()
                )
            );
        }
        if STAT_CLEAN_INDEX_ADMISSION {
            assert_eq!(
                hash_calls(),
                2,
                "only dirty and untracked files should read visible bytes"
            );
        } else {
            assert_eq!(
                hash_calls(),
                3,
                "without a comparable change time every file reads visible bytes"
            );
        }
    }

    #[test]
    #[hardwon("#1679: announced edits stayed invisible because Git file identities were stale")]
    fn invalidating_one_path_retains_other_clean_index_identities() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("changed.txt"), "before!\n").unwrap();
        std::fs::write(temp.path().join("untouched.txt"), "stable\n").unwrap();
        commit_all(&repo, "init");

        let identity = working_tree_identity(&repo).unwrap();
        identity.invalidate_paths(["changed.txt".to_string()]);
        reset_hash_calls();
        let rels = ["changed.txt", "untouched.txt"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);

        assert_eq!(
            resolved_oid_at(&resolved, &rels, "changed.txt"),
            Oid::hash_object(ObjectType::Blob, b"before!\n").unwrap()
        );
        assert_eq!(
            resolved_oid_at(&resolved, &rels, "untouched.txt"),
            Oid::hash_object(ObjectType::Blob, b"stable\n").unwrap()
        );
        if STAT_CLEAN_INDEX_ADMISSION {
            assert_eq!(
                hash_calls(),
                1,
                "only the explicitly invalidated path should leave the index fast path"
            );
        } else {
            assert_eq!(
                hash_calls(),
                2,
                "without a comparable change time both paths leave the index fast path"
            );
        }
    }

    #[test]
    fn gc_oids_include_existing_tracked_and_untracked_bytes() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("clean.txt"), "clean\n").unwrap();
        std::fs::write(temp.path().join("changed.txt"), "committed\n").unwrap();
        std::fs::write(temp.path().join("deleted.txt"), "deleted\n").unwrap();
        commit_all(&repo, "init");

        std::fs::write(temp.path().join("changed.txt"), "working\r\n").unwrap();
        std::fs::remove_file(temp.path().join("deleted.txt")).unwrap();
        std::fs::write(temp.path().join("untracked.txt"), "untracked\n").unwrap();

        let oids = existing_working_tree_oids(temp.path()).unwrap();
        for bytes in [
            b"clean\n".as_slice(),
            b"working\r\n".as_slice(),
            b"untracked\n".as_slice(),
        ] {
            let oid = Oid::hash_object(ObjectType::Blob, bytes)
                .unwrap()
                .to_string();
            assert!(oids.contains(&oid), "missing working-tree OID {oid}");
        }
        let deleted_oid = Oid::hash_object(ObjectType::Blob, b"deleted\n")
            .unwrap()
            .to_string();
        assert!(!oids.contains(&deleted_oid));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10321: an unresolvable untracked symlink aborted cache GC once Git listed every symlink"
    )]
    #[hardwon("#14723: a worktree link that escapes is refused, never read, during GC liveness")]
    fn gc_oids_skip_unresolvable_symlinks_and_keep_file_links() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("clean.txt"), "clean\n").unwrap();
        commit_all(&repo, "init");
        std::fs::write(temp.path().join("target.txt"), "linked\n").unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("target.txt"), "outside\n").unwrap();
        std::os::unix::fs::symlink("loop", temp.path().join("loop")).unwrap();
        // A loop in an intermediate component, and a link through a regular
        // file, fail to resolve just as a direct loop does.
        std::os::unix::fs::symlink("loop/file", temp.path().join("through-loop")).unwrap();
        std::os::unix::fs::symlink("clean.txt/inner", temp.path().join("through-file")).unwrap();
        std::os::unix::fs::symlink("target.txt", temp.path().join("linked.txt")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("target.txt"),
            temp.path().join("escape.txt"),
        )
        .unwrap();

        let oids = existing_working_tree_oids(temp.path()).unwrap();
        // A link that stays inside is analyzed through the link, so its
        // target's bytes stay live.
        let linked = Oid::hash_object(ObjectType::Blob, b"linked\n")
            .unwrap()
            .to_string();
        assert!(oids.contains(&linked), "missing linked OID {linked}");
        // A link that escapes is refused: the outside bytes are never read
        // and never kept.
        let escaped = Oid::hash_object(ObjectType::Blob, b"outside\n")
            .unwrap()
            .to_string();
        assert!(
            !oids.contains(&escaped),
            "an escaping link must not keep outside bytes {escaped}"
        );
    }

    #[test]
    #[hardwon(
        "#13399: Tree::get_path turned a backslash in a symlink target into a separator on Windows"
    )]
    fn tree_symlink_target_backslash_is_a_name_character_on_every_host() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let blob = |bytes: &[u8]| repo.blob(bytes).unwrap();
        let mut dir = repo.treebuilder(None).unwrap();
        dir.insert("file", blob(b"x\n"), 0o100644).unwrap();
        let dir = dir.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("dir", dir, 0o040000).unwrap();
        root.insert("slash", blob(b"dir/file"), 0o120000).unwrap();
        root.insert("backslash", blob(b"dir\\file"), 0o120000)
            .unwrap();
        root.insert("drive", blob(b"C:config.json"), 0o120000)
            .unwrap();
        let root = repo.find_tree(root.write().unwrap()).unwrap();

        assert_eq!(
            resolve_git_tree_symlink(&repo, &root, "slash"),
            GitTreeSymlinkTarget::File
        );
        // No entry is named `dir\file`, on any host.
        assert_eq!(
            resolve_git_tree_symlink(&repo, &root, "backslash"),
            GitTreeSymlinkTarget::Unresolved
        );
        // Construct a Git tree directly: the host cannot create this name on
        // Windows, but Git's tree namespace can contain it on every host.
        // `C:config.json` sorts before every other name, so it comes first.
        let mut raw = b"100644 C:config.json\0".to_vec();
        raw.extend_from_slice(blob(b"drive literal").as_bytes());
        for entry in root.iter() {
            // `dir\file` sorts after `dir/` and before `drive`.
            if entry.name() == Some("drive") {
                raw.extend_from_slice(b"100644 dir\\file\0");
                raw.extend_from_slice(blob(b"literal").as_bytes());
            }
            raw.extend_from_slice(format!("{:o} ", entry.filemode()).as_bytes());
            raw.extend_from_slice(entry.name_bytes());
            raw.push(0);
            raw.extend_from_slice(entry.id().as_bytes());
        }
        let tree_oid = repo.odb().unwrap().write(ObjectType::Tree, &raw).unwrap();
        let with_literal = repo.find_tree(tree_oid).unwrap();
        assert_eq!(
            resolve_git_tree_symlink(&repo, &with_literal, "backslash"),
            GitTreeSymlinkTarget::File
        );
    }

    #[test]
    fn link_target_respects_host_component_names() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let mut names = vec![
            "CON",
            "prn.txt",
            "aux  .txt",
            "nul\u{2003}.rs",
            "conin$",
            "ConOut$.log",
            "COM0.txt",
            "lpt9 .txt",
            "COM¹ .txt",
            "settings.json.",
            "settings.json ",
            "settings.json:backup",
            "file:ads",
            "C:config.json",
            "dir\\file",
        ]
        .into_iter()
        .map(|name| (name.to_owned(), false))
        .collect::<Vec<_>>();
        for prefix in ["COM", "lpt"] {
            for digit in [
                "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³",
            ] {
                let name = format!("{prefix}{digit} .txt");
                if !names.iter().any(|(existing, _)| existing == &name) {
                    names.push((name, false));
                }
            }
        }
        names.extend(
            [
                ".CON",
                ".CON.txt",
                "COM",
                "COM10",
                "LPT⁴",
                "console",
                "con x",
                "conin$x",
                "ordinary.txt",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), true)),
        );
        let data = repo.blob(b"data").unwrap();
        let mut entries = Vec::new();
        for (i, (name, _)) in names.iter().enumerate() {
            entries.push((name.to_string(), data, 0o100644));
            entries.push((
                format!("link{i:02}"),
                repo.blob(name.as_bytes()).unwrap(),
                0o120000,
            ));
        }
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut raw = Vec::new();
        for (name, oid, mode) in entries {
            raw.extend_from_slice(format!("{mode:o} {name}\0").as_bytes());
            raw.extend_from_slice(oid.as_bytes());
        }
        let oid = repo.odb().unwrap().write(ObjectType::Tree, &raw).unwrap();
        let tree = repo.find_tree(oid).unwrap();
        for (i, (name, windows_legal)) in names.iter().enumerate() {
            let result =
                try_resolve_git_tree_link_unless(&repo, &tree, &format!("link{i:02}"), |_, _| {
                    false
                })
                .unwrap();
            assert_eq!(
                result,
                crate::link_resolution::LinkResolution::File {
                    target: if cfg!(windows) && !windows_legal {
                        None
                    } else {
                        Some(PathBuf::from(name))
                    },
                },
                "{name}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#13399: a gitlink symlink target with a trailing separator was classified unreadable"
    )]
    fn tree_symlink_to_gitlink_accepts_trailing_separator_spellings() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let mut vendor = repo.treebuilder(None).unwrap();
        let commit = Oid::from_str("0123456789012345678901234567890123456789").unwrap();
        vendor.insert("dep", commit, 0o160000).unwrap();
        let vendor = vendor.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("vendor", vendor, 0o040000).unwrap();
        for (name, target) in [
            ("plain", "vendor/dep"),
            ("slash", "vendor/dep/"),
            ("dot", "vendor/dep/."),
            ("parent", "vendor/dep/.."),
            ("below", "vendor/dep/x"),
        ] {
            let blob = repo.blob(target.as_bytes()).unwrap();
            root.insert(name, blob, 0o120000).unwrap();
        }
        let root = repo.find_tree(root.write().unwrap()).unwrap();
        let resolve = |name: &str| resolve_git_tree_symlink(&repo, &root, name);

        for name in ["plain", "slash", "dot"] {
            assert_eq!(resolve(name), GitTreeSymlinkTarget::Directory, "{name}");
        }
        for name in ["parent", "below"] {
            assert_eq!(resolve(name), GitTreeSymlinkTarget::Unresolved, "{name}");
        }
    }

    #[test]
    fn tree_symlink_classifies_in_tree_dangling_separately_from_unresolved() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let blob = |bytes: &[u8]| repo.blob(bytes).unwrap();
        let mut dir = repo.treebuilder(None).unwrap();
        dir.insert("file", blob(b"x\n"), 0o100644).unwrap();
        let dir = dir.write().unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("dir", dir, 0o040000).unwrap();
        for (name, target) in [
            ("dangling", "missing"),
            ("dangling_nested", "dir/missing/sub"),
            ("escape", "../outside"),
            ("abs", "/tmp/missing"),
            ("file_sub", "dir/file/sub"),
            ("cycle_a", "cycle_b"),
            ("cycle_b", "cycle_a"),
        ] {
            root.insert(name, blob(target.as_bytes()), 0o120000)
                .unwrap();
        }
        let root = repo.find_tree(root.write().unwrap()).unwrap();

        assert_eq!(
            resolve_git_tree_symlink(&repo, &root, "dangling"),
            GitTreeSymlinkTarget::Dangling
        );
        assert_eq!(
            resolve_git_tree_symlink(&repo, &root, "dangling_nested"),
            GitTreeSymlinkTarget::Dangling
        );
        assert_eq!(
            GitTreeSymlinkTarget::Dangling.omission_reason(),
            crate::analyzer::project::WorkspaceFileOmissionReason::DanglingSymlink
        );
        for name in ["escape", "abs", "file_sub", "cycle_a", "nonexistent_link"] {
            assert_eq!(
                resolve_git_tree_symlink(&repo, &root, name),
                GitTreeSymlinkTarget::Unresolved,
                "{name}"
            );
        }
        // A case-folded sibling collision on a missing component stays fail-closed.
        assert_eq!(
            resolve_git_tree_symlink_unless(&repo, &root, "dangling", |_, name| name == "missing"),
            GitTreeSymlinkTarget::Unresolved
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21365: GC rev-list and worktree list ran git with no timeout or output cap")]
    fn gc_git_listings_time_out_and_cap_output() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Instant;

        let temp = tempfile::tempdir().unwrap();
        let fake_git = |name: &str, script: &str| {
            let program = temp.path().join(name);
            std::fs::write(&program, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            program
        };
        let request = |program: &Path, args: &[&str]| {
            let mut request = background_git_request(
                temp.path(),
                args,
                Duration::from_millis(200),
                "fake git".to_string(),
            );
            request.program = program.into();
            request
        };

        let hang = fake_git(
            "hang",
            "echo e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\nexec sleep 30",
        );
        let started = Instant::now();
        let error = stream_reachable_bloom(&request(&hang, &["rev-list"])).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        let error = run_worktree_porcelain(&request(&hang, &["worktree"])).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );

        // 64 KiB of stderr, or 64 KiB of porcelain stdout, overruns a 1 KiB cap.
        let flood = fake_git(
            "flood",
            "head -c 65536 /dev/zero | tr '\\0' x >&\"${FD:-1}\"",
        );
        let mut capped = request(&flood, &["worktree"]);
        capped.stdout_limit = 1024;
        let error = run_worktree_porcelain(&capped).unwrap_err();
        assert!(error.contains("exceeded"), "{error}");
        let mut capped = request(&flood, &["rev-list"]);
        capped.stderr_limit = 1024;
        capped.env.push(("FD".into(), "2".into()));
        let error = stream_reachable_bloom(&capped).unwrap_err();
        assert!(error.contains("exceeded"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#21365: a non-UTF-8 path in rev-list output failed GC reachability")]
    fn reachable_bloom_keeps_oids_of_non_utf8_paths() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().unwrap();
        let repo = init_repo(temp.path());
        let name = std::ffi::OsStr::from_bytes(b"caf\xe9.rs");
        std::fs::write(temp.path().join(name), "fn latin1() {}\n").unwrap();
        std::fs::write(temp.path().join("z.rs"), "fn after() {}\n").unwrap();
        commit_all(&repo, "non-UTF-8 path");

        let bloom = reachable_bloom(&repo).unwrap();
        for content in [&b"fn latin1() {}\n"[..], b"fn after() {}\n"] {
            let oid = Oid::hash_object(ObjectType::Blob, content).unwrap();
            assert!(bloom.contains(oid.to_string().as_str()), "{oid}");
        }
    }

    #[test]
    #[hardwon("#21365: rev-list records kept a CRLF carriage return and buffered whole lines")]
    fn rev_list_oids_end_at_space_or_crlf_and_skip_long_records() {
        let commit = "1111111111111111111111111111111111111111";
        let latin1 = "2222222222222222222222222222222222222222";
        let after_long = "3333333333333333333333333333333333333333";
        let last = "4444444444444444444444444444444444444444";
        let mut listing = format!("{commit}\r\n{latin1} caf").into_bytes();
        listing.extend_from_slice(b"\xe9.rs\r\n");
        listing.extend_from_slice(format!("{after_long} ").as_bytes());
        listing.extend(std::iter::repeat_n(b'p', 1 << 20));
        listing.extend_from_slice(b"\n");
        listing.extend(std::iter::repeat_n(b'f', 1 << 20));
        listing.extend_from_slice(format!("\n{last}").as_bytes());
        // A tiny buffer splits records across reads.
        let reader = BufReader::with_capacity(7, listing.as_slice());
        let mut bloom = GrowableBloom::new(GC_BLOOM_FP_RATE, 16);
        insert_rev_list_oids(reader, &mut bloom).unwrap();
        for oid in [commit, latin1, after_long, last] {
            assert!(bloom.contains(oid), "{oid}");
        }
        assert!(!bloom.contains(format!("{commit}\r").as_str()));
        assert!(!bloom.contains("f".repeat(64).as_str()));
    }

    /// GC keeps an analyzer row while its blob is in `live_bloom`, which joins
    /// `reachable_bloom` with `existing_working_tree_oids` for every
    /// registered worktree. Each set must hold every blob a row can name.
    #[test]
    fn gc_liveness_covers_history_empty_files_and_removed_worktrees() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        // An ordinary clone: a network remote without `remote.origin.promisor`.
        // Git treats a remote as a promisor only when that key is true or
        // `extensions.partialclone` names it.
        repo.remote("origin", "https://example.invalid/repo.git")
            .unwrap();
        assert!(!has_network_promisor_remote(&repo).unwrap());

        std::fs::write(root.join("a.rs"), "fn first() {}\n").unwrap();
        std::fs::write(root.join("__init__.py"), "").unwrap();
        let first = commit_all(&repo, "first");
        std::fs::write(root.join("a.rs"), "fn second() {}\n").unwrap();
        commit_all(&repo, "second");
        std::fs::write(root.join("untracked.py"), "").unwrap();

        // A linked worktree whose directory was deleted without
        // `git worktree prune` stays registered.
        let linked = temp.path().join("linked");
        repo.worktree("linked", &linked, None).unwrap();
        std::fs::remove_dir_all(&linked).unwrap();
        assert_eq!(worktree_roots(&repo).unwrap().len(), 2);
        assert_eq!(existing_working_tree_oids(&linked).unwrap(), HashSet::new());

        // A blob reachable only from history, read from the first commit's tree.
        let history_blob = repo
            .find_commit(first)
            .unwrap()
            .tree()
            .unwrap()
            .get_name("a.rs")
            .expect("a.rs in the first commit")
            .id();
        assert_eq!(
            history_blob,
            Oid::hash_object(ObjectType::Blob, b"fn first() {}\n").unwrap()
        );
        let bloom = reachable_bloom(&repo).unwrap();
        assert!(bloom.contains(history_blob.to_string().as_str()));

        // Empty files share Git's well-known empty blob OID.
        let empty_blob = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
        assert!(
            existing_working_tree_oids(&root)
                .unwrap()
                .contains(empty_blob)
        );
        std::fs::remove_file(root.join("__init__.py")).unwrap();
        assert!(
            existing_working_tree_oids(&root)
                .unwrap()
                .contains(empty_blob),
            "an untracked empty file alone keeps the empty blob live"
        );
    }

    /// A tracked symbolic link's index OID hashes the link text, while GC
    /// keeps the bytes reached through it. A target whose size and mtime match
    /// the link's index entry must still be hashed, not served the link-text
    /// OID. A target outside the worktree is refused (#14723): only a target
    /// inside keeps its bytes live through the link.
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14723: a worktree link's outside target was hashed and kept by GC liveness"
    )]
    fn worktree_liveness_hashes_a_symlinks_target_even_when_its_stat_matches() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        let target = root.join("t");
        // The target is ignored, so only the link can keep its bytes live.
        std::fs::write(root.join(".gitignore"), "t\n").unwrap();
        std::os::unix::fs::symlink("t", root.join("link")).unwrap();
        std::fs::write(&target, b"x").unwrap();
        commit_all(&repo, "link");
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("link"), 0)
            .unwrap();
        // Same size as the link text, and the link entry's recorded mtime.
        let link_text_len = Path::new("t").as_os_str().len();
        std::fs::write(&target, vec![b'x'; link_text_len]).unwrap();
        assert_eq!(entry.file_size as usize, link_text_len);
        filetime::set_file_mtime(
            &target,
            filetime::FileTime::from_unix_time(
                i64::from(entry.mtime.seconds()),
                entry.mtime.nanoseconds(),
            ),
        )
        .unwrap();
        // A second link escapes the worktree: refused, never read, never kept.
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("t"), b"outside-bytes").unwrap();
        std::os::unix::fs::symlink(outside.path().join("t"), root.join("escape")).unwrap();
        let live = existing_working_tree_oids(&root).unwrap();
        let target_oid = Oid::hash_object(ObjectType::Blob, &vec![b'x'; link_text_len]).unwrap();
        assert!(
            live.contains(&target_oid.to_string()),
            "the bytes reached through the link must be live, not the link text: {live:?}"
        );
        let outside_oid = Oid::hash_object(ObjectType::Blob, b"outside-bytes").unwrap();
        assert!(
            !live.contains(&outside_oid.to_string()),
            "an escaping link must not keep outside bytes: {live:?}"
        );
    }

    /// The whole batch goes through one `git check-attr --stdin` process.
    /// Well over 64 KB of paths, more than a pipe buffer holds, must come back
    /// complete and exact: a pipe deadlock or a truncated answer shows only at
    /// that size. The paths need not exist; attributes match on names.
    #[test]
    fn batched_attribute_check_answers_far_more_than_a_pipe_buffer_of_paths() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(
            temp.path().join(".gitattributes"),
            "*.stamped ident\n*.rs diff\n",
        )
        .unwrap();
        let paths: Vec<String> = (0..8000)
            .map(|index| {
                let extension = if index % 7 == 0 { "stamped" } else { "rs" };
                format!("crates/module_{index:05}/source_file_{index:05}.{extension}")
            })
            .collect();
        let input_bytes: usize = paths.iter().map(|path| path.len() + 1).sum();
        assert!(input_bytes > 4 * 65_536, "{input_bytes} bytes of paths");
        let workdir = repo.workdir().unwrap();
        let transformed = content_transformed_paths(
            workdir,
            &paths.iter().map(String::as_str).collect::<Vec<_>>(),
            || false,
        )
        .unwrap();
        let expected: HashSet<String> = paths
            .iter()
            .filter(|path| path.ends_with(".stamped"))
            .cloned()
            .collect();
        assert_eq!(transformed.len(), expected.len());
        assert_eq!(transformed, expected);
    }

    /// A rewrite that keeps the size and restores the recorded mtime, made
    /// where `git status` cannot see it (here: Git told to ignore ctime, the
    /// index newer than the entry), still moves the change time the index
    /// recorded, so the scan hashes the new bytes instead of serving the
    /// index OID.
    #[cfg(unix)]
    #[test]
    fn worktree_liveness_hashes_a_rewrite_that_restores_size_and_mtime() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        repo.config()
            .unwrap()
            .set_bool("core.trustCtime", false)
            .unwrap();
        std::fs::write(root.join("a.rs"), b"fn a() {}\n").unwrap();
        commit_all(&repo, "a");
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("a.rs"), 0)
            .unwrap();
        // Let the clock move past the entry's ctime, then rewrite in place.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let rewritten = b"fn b() {}\n";
        std::fs::write(root.join("a.rs"), rewritten).unwrap();
        filetime::set_file_mtime(
            root.join("a.rs"),
            filetime::FileTime::from_unix_time(
                i64::from(entry.mtime.seconds()),
                entry.mtime.nanoseconds(),
            ),
        )
        .unwrap();
        // An index clearly newer than the entry is not racy, so `git status`
        // trusts the matching size and mtime and reports the file clean.
        filetime::set_file_mtime(
            repo.path().join("index"),
            filetime::FileTime::from_unix_time(i64::from(entry.mtime.seconds()) + 10, 0),
        )
        .unwrap();
        let live = existing_working_tree_oids(&root).unwrap();
        let visible = Oid::hash_object(ObjectType::Blob, rewritten).unwrap();
        assert!(
            live.contains(&visible.to_string()),
            "the rewritten bytes must be live: {live:?}"
        );
    }

    /// `git check-attr` prints a filter driver named `unset` exactly as it
    /// prints an unset attribute. With such a driver configured, a smudge that
    /// keeps the size but changes the bytes must still be hashed.
    #[test]
    fn worktree_liveness_hashes_files_under_a_filter_driver_named_like_a_state() {
        let temp = tempfile::TempDir::new().unwrap();
        let main = temp.path().join("main");
        std::fs::create_dir_all(&main).unwrap();
        let repo = init_repo(&main);
        // A host's core.autocrlf would check the fixture out as CRLF and decide
        // it by size, never reaching the attribute question this test asks.
        repo.config()
            .unwrap()
            .set_bool("core.autocrlf", false)
            .unwrap();
        std::fs::write(main.join(".gitattributes"), "*.txt filter=unset\n").unwrap();
        std::fs::write(main.join("a.txt"), "aaaa\n").unwrap();
        commit_all(&repo, "filtered");
        {
            let mut config = repo.config().unwrap();
            config.set_str("filter.unset.smudge", "tr a b").unwrap();
            config.set_str("filter.unset.clean", "tr b a").unwrap();
        }
        // The git CLI runs the smudge driver on checkout; libgit2 does not.
        let linked = temp.path().join("linked");
        let added = std::process::Command::new("git")
            .current_dir(&main)
            .args(["worktree", "add", "--detach"])
            .arg(&linked)
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
        assert_eq!(std::fs::read(linked.join("a.txt")).unwrap(), b"bbbb\n");
        // Settle the index, so the smudged file is not decided by the racy
        // rule but reaches the attribute question this test asks.
        filetime::set_file_mtime(
            Repository::open(&linked).unwrap().path().join("index"),
            filetime::FileTime::from_system_time(
                std::time::SystemTime::now() + std::time::Duration::from_secs(10),
            ),
        )
        .unwrap();
        let live = existing_working_tree_oids(&linked).unwrap();
        let visible = Oid::hash_object(ObjectType::Blob, b"bbbb\n").unwrap();
        assert!(
            live.contains(&visible.to_string()),
            "the smudged bytes must be live: {live:?}"
        );

        // Removing the driver leaves the attribute and the smudged checkout.
        {
            let mut config = repo.config().unwrap();
            config.remove("filter.unset.smudge").unwrap();
            config.remove("filter.unset.clean").unwrap();
        }
        let live = existing_working_tree_oids(&linked).unwrap();
        assert!(
            live.contains(&visible.to_string()),
            "the smudged bytes stay live once the driver is unconfigured: {live:?}"
        );
    }

    /// #14876: GC liveness over many linked worktrees reads only the files
    /// whose bytes Git did not record. A clean file's index OID is its
    /// identity, so a worktree costs about what `git status` costs; dirty,
    /// untracked and content-transformed files are hashed.
    /// Before this, every file of every registered worktree was hashed.
    // Unix only: without a comparable change time, Windows hashes every file.
    #[cfg(unix)]
    #[test]
    #[hardwon("#14876: GC hashed every file of every linked worktree to establish liveness")]
    fn worktree_liveness_hashes_only_files_whose_bytes_git_did_not_record() {
        const WORKTREES: usize = 6;
        const FILES: usize = 40;
        let blob_oid = |bytes: &[u8]| Oid::hash_object(ObjectType::Blob, bytes).unwrap();
        let temp = tempfile::TempDir::new().unwrap();
        let main = temp.path().join("main");
        std::fs::create_dir_all(&main).unwrap();
        let repo = init_repo(&main);
        // A host's global core.autocrlf would check the fixtures out as CRLF,
        // which the size check rightly hashes; pin LF so the count is exact.
        repo.config()
            .unwrap()
            .set_bool("core.autocrlf", false)
            .unwrap();
        // One file with a content-transforming attribute: its visible bytes
        // may differ from the canonical blob, so it is always hashed.
        std::fs::write(main.join(".gitattributes"), "stamped.txt ident\n").unwrap();
        std::fs::write(main.join("stamped.txt"), "$Id$\n").unwrap();
        for file in 0..FILES {
            std::fs::write(
                main.join(format!("f{file}.rs")),
                format!("fn f{file}() {{}}\n"),
            )
            .unwrap();
        }
        commit_all(&repo, "base");
        let clean_oid = blob_oid(b"fn f1() {}\n").to_string();

        let mut roots = vec![main.clone()];
        let mut expected_live = Vec::new();
        for worktree in 0..WORKTREES {
            let root = temp.path().join(format!("wt{worktree}"));
            repo.worktree(&format!("wt{worktree}"), &root, None)
                .unwrap();
            // One dirty tracked file and one untracked file per worktree.
            let dirty = format!("fn dirty{worktree}() {{ changed(); }}\n");
            std::fs::write(root.join("f0.rs"), &dirty).unwrap();
            let untracked = format!("fn untracked{worktree}() {{}}\n");
            std::fs::write(root.join("new.rs"), &untracked).unwrap();
            expected_live.push(blob_oid(dirty.as_bytes()).to_string());
            expected_live.push(blob_oid(untracked.as_bytes()).to_string());
            roots.push(root);
        }

        // A repository at rest: every index written well after its entries.
        // A checkout writes its index within the same clock tick as its last
        // files, which the racy-entry rule rightly hashes; the racy case has
        // its own test below.
        let settled = filetime::FileTime::from_system_time(
            std::time::SystemTime::now() + std::time::Duration::from_secs(10),
        );
        for root in &roots {
            let index = Repository::open(root).unwrap().path().join("index");
            filetime::set_file_mtime(index, settled).unwrap();
        }

        reset_hash_calls();
        let mut live = HashSet::new();
        for root in &roots {
            live.extend(existing_working_tree_oids(root).unwrap());
        }
        for oid in expected_live.iter().chain([&clean_oid]) {
            assert!(live.contains(oid), "{oid} must be live: {live:?}");
        }
        // The exact count needs what the shortcut requires: sub-second change
        // times and a trusted local file system. Elsewhere every file is
        // hashed.
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("f1.rs"), 0)
            .unwrap();
        if entry.ctime.nanoseconds() != 0
            && crate::content_digest::on_trusted_local_file_system(temp.path())
        {
            // Per linked worktree: the dirty file, the untracked file and the
            // transformed file; the main worktree: the transformed file. Not
            // the 1 + (FILES + 2) clean files of every worktree.
            assert_eq!(
                hash_calls(),
                WORKTREES * 3 + 1,
                "only files whose bytes Git did not record are hashed"
            );
        }
    }

    /// A worktree is not rehashed on every collection just because its
    /// checkout wrote the index soon after its files: Bifrost never rewrites
    /// the index, so its write time is fixed, and only entries within one
    /// trusted-local timestamp tick of it are racy. Here the index, left
    /// unsettled, is written a few hundred milliseconds after the files, and
    /// no clean file is hashed.
    #[cfg(unix)]
    #[test]
    fn worktree_liveness_trusts_entries_recorded_before_an_unsettled_index() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        for file in 0..10 {
            std::fs::write(
                root.join(format!("f{file}.rs")),
                format!("fn f{file}() {{}}\n"),
            )
            .unwrap();
        }
        std::thread::sleep(TRUSTED_LOCAL_TIMESTAMP_TICK * 3);
        commit_all(&repo, "files");
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("f1.rs"), 0)
            .unwrap();
        reset_hash_calls();
        let live = existing_working_tree_oids(&root).unwrap();
        assert!(
            live.contains(
                &Oid::hash_object(ObjectType::Blob, b"fn f1() {}\n")
                    .unwrap()
                    .to_string()
            )
        );
        if entry.ctime.nanoseconds() != 0
            && crate::content_digest::on_trusted_local_file_system(&root)
        {
            assert_eq!(
                hash_calls(),
                0,
                "no clean file of an unsettled checkout is hashed"
            );
        }
    }

    /// The racy-entry rule alone withholds an index OID: both files are
    /// unchanged, so `git status` reports them clean and every stat check
    /// passes, but the entry recorded no earlier than its index was written is
    /// left to the caller to hash, while the older entry is served.
    #[cfg(unix)]
    #[test]
    fn clean_oids_withhold_an_entry_recorded_no_earlier_than_its_index() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        std::fs::write(root.join("old.rs"), b"fn old() {}\n").unwrap();
        let earlier = filetime::FileTime::from_system_time(
            std::time::SystemTime::now() - std::time::Duration::from_secs(100),
        );
        filetime::set_file_mtime(root.join("old.rs"), earlier).unwrap();
        // Past the racy window, so racy.rs is recorded well after old.rs's
        // last change time and only racy.rs is racy against the index below.
        std::thread::sleep(TRUSTED_LOCAL_TIMESTAMP_TICK * 3);
        std::fs::write(root.join("racy.rs"), b"fn racy() {}\n").unwrap();
        commit_all(&repo, "files");
        let index = repo.index().unwrap();
        let racy_entry = index.get_path(Path::new("racy.rs"), 0).unwrap();
        let old_entry = index.get_path(Path::new("old.rs"), 0).unwrap();
        // The index carries the racy entry's own mtime: no older than it.
        let written = Duration::new(
            u64::try_from(racy_entry.mtime.seconds()).unwrap(),
            racy_entry.mtime.nanoseconds(),
        );
        filetime::set_file_mtime(
            repo.path().join("index"),
            filetime::FileTime::from_unix_time(
                i64::from(racy_entry.mtime.seconds()),
                racy_entry.mtime.nanoseconds(),
            ),
        )
        .unwrap();
        let identity = working_tree_identity(&repo).unwrap();
        let checkout = crate::contained_read::ContainedRoot::open(&root).unwrap();
        let clean = identity
            .untransformed_clean_oids(&repo, &checkout, ["old.rs", "racy.rs"].into_iter(), written)
            .unwrap();
        if old_entry.ctime.nanoseconds() != 0
            && crate::content_digest::on_trusted_local_file_system(&root)
        {
            assert_eq!(clean.get("old.rs"), Some(&old_entry.id), "{clean:?}");
        }
        assert!(!clean.contains_key("racy.rs"), "{clean:?}");
    }

    /// A racily-clean entry, recorded no earlier than its index was written,
    /// is hashed: a same-size edit in that clock tick can keep both the mtime
    /// and the change time. Here the edit restores the mtime and the index
    /// carries that same instant, with Git told to compare only what `minimal`
    /// compares and to ignore ctime.
    #[cfg(unix)]
    #[test]
    fn worktree_liveness_hashes_a_racily_clean_entry() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        {
            let mut config = repo.config().unwrap();
            config.set_str("core.checkStat", "minimal").unwrap();
            config.set_bool("core.trustCtime", false).unwrap();
        }
        std::fs::write(root.join("a.rs"), b"fn a() {}\n").unwrap();
        commit_all(&repo, "a");
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("a.rs"), 0)
            .unwrap();
        let racy = b"fn r() {}\n";
        std::fs::write(root.join("a.rs"), racy).unwrap();
        let recorded = filetime::FileTime::from_unix_time(
            i64::from(entry.mtime.seconds()),
            entry.mtime.nanoseconds(),
        );
        filetime::set_file_mtime(root.join("a.rs"), recorded).unwrap();
        filetime::set_file_mtime(repo.path().join("index"), recorded).unwrap();
        let live = existing_working_tree_oids(&root).unwrap();
        let visible = Oid::hash_object(ObjectType::Blob, racy).unwrap();
        assert!(
            live.contains(&visible.to_string()),
            "the racily edited bytes must be live: {live:?}"
        );
    }

    #[test]
    fn multiroot_persistence_dir_is_order_insensitive() {
        let temp = tempfile::TempDir::new().unwrap();
        let cache_root = temp.path().join("machine-cache");
        let first = temp.path().join("service-a");
        let second = temp.path().join("service-b");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();

        let forward = multiroot_persistence_dir_with_overrides(
            &[first.clone(), second.clone()],
            Some(cache_root.as_os_str().to_owned()),
        )
        .unwrap();
        let reversed = multiroot_persistence_dir_with_overrides(
            &[second.clone(), first.clone()],
            Some(cache_root.as_os_str().to_owned()),
        )
        .unwrap();
        let repeated = multiroot_persistence_dir_with_overrides(
            &[second, first.clone(), first],
            Some(cache_root.as_os_str().to_owned()),
        )
        .unwrap();

        assert_eq!(forward, reversed);
        assert_eq!(
            forward, repeated,
            "a repeated root names the same workspace"
        );
        assert_eq!(
            forward.parent(),
            Some(cache_root.join("multiroot").as_path())
        );
        assert!(
            forward
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("service-a-"),
            "the first root should name the directory: {}",
            forward.display()
        );
        assert!(
            !forward.exists(),
            "resolving a persistence directory must not create it"
        );
    }

    #[test]
    fn distinct_root_sets_get_distinct_dirs() {
        let temp = tempfile::TempDir::new().unwrap();
        let cache_root = temp.path().join("machine-cache");
        let first = temp.path().join("service-a");
        let second = temp.path().join("service-b");
        let third = temp.path().join("service-c");
        for root in [&first, &second, &third] {
            std::fs::create_dir_all(root).unwrap();
        }
        let dir_for = |roots: &[PathBuf]| {
            multiroot_persistence_dir_with_overrides(roots, Some(cache_root.as_os_str().to_owned()))
                .unwrap()
        };

        let pair = dir_for(&[first.clone(), second.clone()]);
        let other_pair = dir_for(&[first.clone(), third.clone()]);
        let triple = dir_for(&[first.clone(), second.clone(), third]);
        let single = dir_for(&[first]);

        assert_ne!(pair, other_pair);
        assert_ne!(pair, triple, "a superset is a different workspace");
        assert_ne!(pair, single);
        assert_ne!(second, other_pair);
    }

    #[test]
    fn cache_root_override_relocates_the_dir() {
        let temp = tempfile::TempDir::new().unwrap();
        let first = temp.path().join("service-a");
        let second = temp.path().join("service-b");
        std::fs::create_dir_all(&first).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let roots = [first, second];
        let one = temp.path().join("cache-one");
        let other = temp.path().join("cache-other");

        let under_one =
            multiroot_persistence_dir_with_overrides(&roots, Some(one.as_os_str().to_owned()))
                .unwrap();
        let under_other =
            multiroot_persistence_dir_with_overrides(&roots, Some(other.as_os_str().to_owned()))
                .unwrap();

        assert!(under_one.starts_with(&one));
        assert!(under_other.starts_with(&other));
        assert_eq!(
            under_one.strip_prefix(&one),
            under_other.strip_prefix(&other),
            "the same roots keep the same name under either cache root"
        );
        assert_eq!(
            machine_cache_root_with_overrides(Some(one.as_os_str().to_owned())),
            Some(one)
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: the clean-index shortcut served a live store file's OID (D-4a)")]
    fn clean_index_and_gc_clean_route_exclude_a_live_store_file() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("clean.rs"), b"fn clean() {}\n").unwrap();
        // A live cache store inside the workdir, registered in this process.
        let db = temp.path().join("store.db");
        let conn = crate::cache_db::open_owned_sqlite(
            &db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
        )
        .unwrap();
        conn.execute_batch("CREATE TABLE t(v INTEGER)").unwrap();
        commit_all(&repo, "init");

        let identity = working_tree_identity(&repo).unwrap();
        let rels = ["clean.rs", "store.db"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        let store_index = rels.iter().position(|rel| rel == &"store.db").unwrap();
        assert!(
            matches!(resolved[store_index], LiveOidOutcome::OpenStore),
            "D-4a: the clean-index shortcut must exclude a live store: {:?}",
            resolved[store_index]
        );
        assert_eq!(
            resolved_oid_at(&resolved, &rels, "clean.rs"),
            Oid::hash_object(ObjectType::Blob, b"fn clean() {}\n").unwrap()
        );

        // The GC clean route applies the same exclusion.
        let checkout = crate::contained_read::ContainedRoot::open(temp.path()).unwrap();
        let written = std::fs::metadata(repo.path().join("index"))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let clean = identity
            .untransformed_clean_oids(&repo, &checkout, rels.into_iter(), written)
            .unwrap();
        assert!(
            !clean.contains_key("store.db"),
            "D-4a: the GC clean route must exclude a live store: {clean:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: a contained alias spoofed a regular file's clean-index stat (Pin D2)")]
    fn clean_index_shortcut_denies_current_aliases() {
        // The file is renamed aside, preserving inode and change time, and its
        // path becomes a symlink after the identity scan. Size, mtime, ctime
        // and inode still match the index, but the path is now an alias, so
        // the clean shortcut must hash the target bytes instead.
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("victim.txt"), b"0123456789").unwrap();
        commit_all(&repo, "init");
        let identity = working_tree_identity(&repo).unwrap();
        std::fs::rename(temp.path().join("victim.txt"), temp.path().join("real.txt")).unwrap();
        std::os::unix::fs::symlink("real.txt", temp.path().join("victim.txt")).unwrap();

        reset_hash_calls();
        let rels = ["victim.txt"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        assert_eq!(
            resolved_oid_at(&resolved, &rels, "victim.txt"),
            Oid::hash_object(ObjectType::Blob, b"0123456789").unwrap()
        );
        assert_eq!(
            hash_calls(),
            1,
            "a current alias must hash the target bytes, never serve the clean index OID"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: size and mtime alone could not prove clean-index identity (Pin D2)")]
    fn clean_index_requires_the_index_recorded_change_time_and_inode() {
        // A same-length rewrite with the mtime restored keeps every stat the
        // old shortcut compared; only the change time and inode convict it.
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), b"fn a() {}\n").unwrap();
        commit_all(&repo, "init");
        let entry_mtime = repo
            .index()
            .unwrap()
            .get_path(Path::new("a.rs"), 0)
            .unwrap()
            .mtime;
        let identity = working_tree_identity(&repo).unwrap();
        std::fs::write(temp.path().join("a.rs"), b"fn b() {}\n").unwrap();
        filetime::set_file_mtime(
            temp.path().join("a.rs"),
            filetime::FileTime::from_unix_time(
                i64::from(entry_mtime.seconds()),
                entry_mtime.nanoseconds(),
            ),
        )
        .unwrap();

        reset_hash_calls();
        let rels = ["a.rs"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        assert_eq!(
            resolved_oid_at(&resolved, &rels, "a.rs"),
            Oid::hash_object(ObjectType::Blob, b"fn b() {}\n").unwrap()
        );
        assert_eq!(
            hash_calls(),
            1,
            "a ctime/inode mismatch must leave the clean shortcut and hash"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: a post-stat refusal lost to a clean-index offer")]
    fn post_stat_refusal_takes_precedence_over_a_clean_offer() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("a.rs"), b"fn a() {}\n").unwrap();
        commit_all(&repo, "init");
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("target.rs"), b"fn outside() {}\n").unwrap();
        let identity = working_tree_identity(&repo).unwrap();

        // The clean offer is assembled from the initial stat; the file is
        // swapped for an escaping alias before the post-stat.
        let path = temp.path().join("a.rs");
        let target = outside.path().join("target.rs");
        BEFORE_POST_STAT.with(|hook| {
            let swap_path = path.clone();
            let target = target.clone();
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&swap_path).unwrap();
                std::os::unix::fs::symlink(&target, &swap_path).unwrap();
            }));
        });
        let rels = ["a.rs"];
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        assert!(
            matches!(resolved[0], LiveOidOutcome::Refused(_)),
            "a post-stat refusal beats the clean offer: {:?}",
            resolved[0]
        );

        // A swap to a different regular file instead is instability, never a
        // clean offer and never a resolution.
        let identity = working_tree_identity(&repo).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"fn a() {}\n").unwrap();
        let swap = temp.path().join("a.rs");
        BEFORE_POST_STAT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(&swap, b"fn zzzzzzzzzzzzz() {}\n").unwrap();
            }));
        });
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        assert!(
            matches!(resolved[0], LiveOidOutcome::Unstable),
            "a post-stat stamp mismatch is instability: {:?}",
            resolved[0]
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: a post-stat refusal was reported as instability")]
    fn contained_hash_post_stat_refusal_beats_instability() {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::write(temp.path().join("a.rs"), b"fn a() {}\n").unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("target.rs"), b"fn outside() {}\n").unwrap();
        let root = crate::contained_read::ContainedRoot::open(temp.path()).unwrap();

        // Swapped for an escaping alias after the open: the refusal is the
        // stronger signal, never instability.
        let path = temp.path().join("a.rs");
        let target = outside.path().join("target.rs");
        BEFORE_POST_STAT.with(|hook| {
            let swap_path = path.clone();
            let target = target.clone();
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&swap_path).unwrap();
                std::os::unix::fs::symlink(&target, &swap_path).unwrap();
            }));
        });
        let error = hash_working_file(&root, Path::new("a.rs")).unwrap_err();
        assert!(
            crate::contained_read::refusal(&error).is_some(),
            "a post-stat refusal takes precedence: {error:?}"
        );

        // Swapped for a different regular file: typed instability.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"fn a() {}\n").unwrap();
        let swap = temp.path().join("a.rs");
        BEFORE_POST_STAT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(&swap, b"fn zzzzzzzzzzzzz() {}\n").unwrap();
            }));
        });
        let error = hash_working_file(&root, Path::new("a.rs")).unwrap_err();
        assert!(
            UnstableWorkingTreeFile::is(&error),
            "a post-stat stamp mismatch is instability: {error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: GC keep sets read outside the worktree through swapped links")]
    fn gc_contained_keep_sets_observe_owner_and_link_modes() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("clean.txt"), "clean\n").unwrap();
        std::fs::write(temp.path().join(".gitignore"), "ignored/\n").unwrap();
        std::fs::create_dir(temp.path().join("ignored")).unwrap();
        // An ignored, never-listed target kept alive only through the alias.
        std::fs::write(temp.path().join("ignored/target.txt"), "target\n").unwrap();
        std::os::unix::fs::symlink("ignored/target.txt", temp.path().join("link.txt")).unwrap();
        commit_all(&repo, "init");
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "secret\n").unwrap();
        // A tracked alias that escapes.
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            temp.path().join("escape.txt"),
        )
        .unwrap();
        // An untracked alias that escapes.
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            temp.path().join("untracked-escape.txt"),
        )
        .unwrap();
        // A broken link and a FIFO: skips, never aborts.
        std::os::unix::fs::symlink("missing/target", temp.path().join("broken.txt")).unwrap();
        let fifo = temp.path().join("pipe.txt");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        let oids = existing_working_tree_oids(temp.path()).unwrap();
        let target_oid = Oid::hash_object(ObjectType::Blob, b"target\n")
            .unwrap()
            .to_string();
        assert!(
            oids.contains(&target_oid),
            "a valid tracked alias keeps its unlisted target's bytes"
        );
        let secret_oid = Oid::hash_object(ObjectType::Blob, b"secret\n")
            .unwrap()
            .to_string();
        assert!(
            !oids.contains(&secret_oid),
            "an escaping alias never keeps outside bytes"
        );
        let clean_oid = Oid::hash_object(ObjectType::Blob, b"clean\n")
            .unwrap()
            .to_string();
        assert!(oids.contains(&clean_oid));
        let link_text_oid = Oid::hash_object(ObjectType::Blob, b"ignored/target.txt")
            .unwrap()
            .to_string();
        assert!(
            !oids.contains(&link_text_oid),
            "a link's index OID hashes its text, which is not an identity"
        );

        // The GC clean route also denies a current alias, even one whose
        // inode and change time still match the index.
        let victim = tempfile::TempDir::new().unwrap();
        let victim_repo = init_repo(victim.path());
        std::fs::write(victim.path().join("victim.txt"), b"0123456789").unwrap();
        commit_all(&victim_repo, "init");
        let identity = working_tree_identity(&victim_repo).unwrap();
        std::fs::rename(
            victim.path().join("victim.txt"),
            victim.path().join("real.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink("real.txt", victim.path().join("victim.txt")).unwrap();
        // Age the index out of the racy window, so the recorded stat is old
        // enough that only the alias veto can deny the clean offer.
        std::thread::sleep(TRUSTED_LOCAL_TIMESTAMP_TICK * 3);
        let index_path = victim_repo.path().join("index");
        filetime::set_file_mtime(&index_path, filetime::FileTime::now()).unwrap();
        let checkout = crate::contained_read::ContainedRoot::open(victim.path()).unwrap();
        let written = std::fs::metadata(&index_path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let clean = identity
            .untransformed_clean_oids(&victim_repo, &checkout, ["victim.txt"].into_iter(), written)
            .unwrap();
        assert!(
            !clean.contains_key("victim.txt"),
            "a current alias gets no clean offer on the GC route: {clean:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: an unexplained healthy-file error must abort the destructive GC scan")]
    fn gc_aborts_on_an_unexplained_inspection_error() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::create_dir(temp.path().join("spin")).unwrap();
        std::fs::write(temp.path().join("spin/file.txt"), "data\n").unwrap();
        commit_all(&repo, "init");
        // The tracked file's parent becomes a symlink loop: the leaf cannot
        // be proved to be a link, so the scan must abort rather than drop
        // the file's bytes.
        std::fs::remove_dir_all(temp.path().join("spin")).unwrap();
        std::os::unix::fs::symlink("spin", temp.path().join("spin")).unwrap();

        let error = existing_working_tree_oids(temp.path()).unwrap_err();
        assert!(
            error.contains("spin/file.txt"),
            "an unexplained inspection error aborts with path context: {error}"
        );
    }
}

/// Cache-identity tests on real repositories. The oracles are git2's own
/// `Oid::hash_object` over the bytes on disk, `Repository::status_file`, and
/// the committed blob's byte length; none of them reuse the code under test.
#[cfg(test)]
mod working_tree_identity_tests {
    use super::test_repo::{commit_all, init_repo};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A fixed time well before any index file written during a test, so no
    /// index entry is ever racily clean.
    fn mtime(step: u64) -> SystemTime {
        UNIX_EPOCH + Duration::new(1_700_000_000 + step, 123_456_789)
    }

    fn set_mtime(path: &Path, step: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(mtime(step))
            .unwrap();
    }

    /// Write `bytes` with mode 0644 (independent of the umask) and a chosen
    /// mtime. Equal file system timestamps are otherwise common for writes
    /// made within one kernel tick.
    pub(super) fn write_file(path: &Path, bytes: &[u8], step: u64) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        set_mtime(path, step);
    }

    pub(super) fn blob_oid(bytes: &[u8]) -> Oid {
        Oid::hash_object(ObjectType::Blob, bytes).unwrap()
    }

    fn index_oid(repo: &Repository, rel: &str) -> Oid {
        repo.index()
            .unwrap()
            .get_path(Path::new(rel), 0)
            .expect("tracked path")
            .id
    }

    #[test]
    fn stat_clean_identity_serves_the_index_oid_until_the_stat_changes() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let file = temp.path().join("a.rs");
        let committed: &[u8] = b"fn a() {}\n";
        write_file(&file, committed, 0);
        write_file(&temp.path().join("other.rs"), b"fn o() {}\n", 0);
        commit_all(&repo, "init");
        let identity = working_tree_identity(&repo).unwrap();
        let both = |rel: &str| {
            let abs = temp.path().join(rel);
            (
                identity.clean_index_oid(&repo, rel, &abs),
                identity.stat_clean_index_oid(rel, &abs),
            )
        };
        // The production path, `resolve_with_metadata`, answers from the same
        // snapshot and the same verified-clean memo.
        let resolve = |rel: &str| {
            let outcomes = resolve_with_contained_root(&identity, &repo, &[rel]);
            resolved_oid_at(&outcomes, &[rel], rel)
        };
        let modified = |rel: &str| {
            status_file(&repo, Path::new(rel))
                .unwrap()
                .contains(git2::Status::WT_MODIFIED)
        };
        let committed_oid = blob_oid(committed);
        let admitted = |oid: Oid| {
            if STAT_CLEAN_INDEX_ADMISSION {
                (Some(oid), Some(oid))
            } else {
                (None, None)
            }
        };

        assert_eq!(both("a.rs"), admitted(committed_oid));
        // Served again from the verified-clean memo where the platform admits
        // a clean entry.
        assert_eq!(both("a.rs"), admitted(committed_oid));

        // A different size alone stops the fast path, even with the recorded
        // mtime and a path already in the verified-clean memo.
        let longer: &[u8] = b"fn a() { 1; }\n";
        write_file(&file, longer, 0);
        assert!(modified("a.rs"));
        assert_eq!(both("a.rs"), (None, None));
        assert_eq!(resolve("a.rs"), blob_oid(longer));

        // A different size or a different mtime stops the fast path.
        write_file(&file, b"fn a() { 1; }\n", 1);
        assert_eq!(both("a.rs"), (None, None));
        write_file(&file, b"fn z() {}\n", 2);
        assert_eq!(both("a.rs"), (None, None));

        // Restoring the bytes and mtime does not restore the clean shortcut:
        // the rewrite moved the change time (Pin D2, #14723), so the bytes
        // are hashed -- the resolution is the same OID because the bytes are
        // genuinely the committed ones.
        write_file(&file, committed, 0);
        assert_eq!(both("a.rs"), (None, None));
        assert_eq!(resolve("a.rs"), committed_oid);

        // A same-size edit that keeps the whole-second mtime but changes the
        // recorded nanoseconds stops the fast path too. The nanosecond value
        // is a multiple of 100 ns so that NTFS can store it. Skip this step
        // where the file system or the index dropped the nanoseconds, because
        // then no stat difference exists.
        let same_size: &[u8] = b"fn y() {}\n";
        assert_eq!(same_size.len(), committed.len());
        std::fs::write(&file, same_size).unwrap();
        let nanos_mtime = UNIX_EPOCH + Duration::new(1_700_000_000, 987_654_300);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(nanos_mtime)
            .unwrap();
        let stored = std::fs::metadata(&file).unwrap().modified().unwrap();
        let index_nanos = repo
            .index()
            .unwrap()
            .get_path(Path::new("a.rs"), 0)
            .expect("tracked path")
            .mtime
            .nanoseconds();
        if stored == nanos_mtime && index_nanos != 0 && index_nanos != 987_654_300 {
            assert!(modified("a.rs"));
            assert_eq!(both("a.rs"), (None, None));
            assert_eq!(resolve("a.rs"), blob_oid(same_size));
        } else {
            eprintln!(
                "skipping the nanosecond step: stored mtime {stored:?}, index nanoseconds {index_nanos}"
            );
        }

        // A same-size edit that restores the mtime used to be invisible to
        // the stat check. Under Pin D2 (#14723) the moved change time convicts
        // it, so the snapshot declines and hashes instead of serving the old
        // OID. Caller-supplied invalidation applies per path as before.
        write_file(&file, b"fn z() {}\n", 0);
        assert_eq!(both("a.rs"), (None, None));
        assert_eq!(resolve("a.rs"), blob_oid(b"fn z() {}\n"));
        identity.invalidate_paths(["a.rs".to_string()]);
        assert_eq!(both("a.rs"), (None, None));
        assert_eq!(both("other.rs"), admitted(blob_oid(b"fn o() {}\n")));

        // Missing and untracked paths have no index identity.
        write_file(&temp.path().join("new.rs"), b"fn n() {}\n", 0);
        assert_eq!(both("new.rs"), (None, None));
        assert_eq!(both("ghost.rs"), (None, None));
    }

    #[test]
    fn paths_dirty_at_scan_time_have_no_index_identity() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let file = temp.path().join("a.rs");
        write_file(&file, b"fn a() {}\n", 0);
        commit_all(&repo, "init");

        write_file(&file, b"fn z() {}\n", 1);
        let identity = working_tree_identity(&repo).unwrap();
        // The edit is reverted after the scan, so the stat matches the index
        // again; the scan still saw the path dirty and refuses its OID.
        write_file(&file, b"fn a() {}\n", 0);
        assert_eq!(identity.clean_index_oid(&repo, "a.rs", &file), None);
        assert_eq!(identity.stat_clean_index_oid("a.rs", &file), None);
    }

    #[test]
    fn transformed_or_unverifiable_clean_entries_only_serve_the_stat_form() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        write_file(&temp.path().join("eol.cs"), b"class A {}\n", 0);
        write_file(&temp.path().join("filtered.txt"), b"hello\n", 0);
        write_file(&temp.path().join("plain.txt"), b"plain\n", 0);
        write_file(&temp.path().join("missing.rs"), b"fn m() {}\n", 0);
        commit_all(&repo, "init");
        write_file(
            &temp.path().join(".gitattributes"),
            b"*.cs text eol=crlf\nfiltered.txt filter=opaque\n",
            0,
        );
        commit_all(&repo, "attributes");

        // The CRLF checkout keeps the canonical LF blob in the index but a
        // longer file on disk. Git records that file's stat in the index.
        write_file(&temp.path().join("eol.cs"), b"class A {}\r\n", 1);
        let eol_oid = super::test_repo::refresh_index_stat_preserving_oid(&repo, "eol.cs");
        assert_eq!(eol_oid, blob_oid(b"class A {}\n"));

        // Delete the loose object behind missing.rs, so the index names an
        // object the database no longer holds while the stat still matches.
        let absent = index_oid(&repo, "missing.rs");
        let hex = absent.to_string();
        std::fs::remove_file(repo.path().join("objects").join(&hex[..2]).join(&hex[2..])).unwrap();
        let repo = Repository::open(temp.path()).unwrap();

        let identity = working_tree_identity(&repo).unwrap();
        let abs = |rel: &str| temp.path().join(rel);

        // Transformed or unverifiable: the checked form declines (the caller
        // must hash the visible bytes). Both forms admit an index OID only
        // where the platform can prove the entry's change time and inode
        // (Unix); elsewhere they decline and every file is hashed.
        let admitted = |index: Oid| {
            if STAT_CLEAN_INDEX_ADMISSION {
                Some(index)
            } else {
                None
            }
        };
        for (rel, index) in [
            ("eol.cs", eol_oid),
            ("filtered.txt", blob_oid(b"hello\n")),
            ("missing.rs", absent),
        ] {
            assert_eq!(
                identity.clean_index_oid(&repo, rel, &abs(rel)),
                None,
                "{rel}"
            );
            assert_eq!(
                identity.stat_clean_index_oid(rel, &abs(rel)),
                admitted(index),
                "{rel}"
            );
        }
        assert_eq!(
            identity.clean_index_oid(&repo, "plain.txt", &abs("plain.txt")),
            admitted(blob_oid(b"plain\n"))
        );
    }

    /// Each attribute lets a clean checkout show bytes that differ from the
    /// canonical blob the index names. Git keeps the path clean because the
    /// index stat matches, so only the attribute (or, for eol, the size)
    /// tells the production path to hash the visible bytes.
    #[test]
    #[hardwon(
        "#1742: CRLF and same-size filtered checkouts got the index OID, not the visible bytes"
    )]
    fn transformed_clean_entries_resolve_to_the_visible_bytes() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        // The fixture rewrites each file in place and then records its size
        // and mtime in the index, as a transforming checkout would. It cannot
        // record the real ctime, so tell `git status` not to compare it; a
        // ctime mismatch would make Git rehash and report the path dirty.
        repo.config()
            .unwrap()
            .set_bool("core.trustctime", false)
            .unwrap();
        let ident_committed = format!("$Id: {} $\n", "0".repeat(40)).into_bytes();
        // Checkout replaces any expanded `$Id: ... $` with the blob's own OID.
        let ident_visible = format!("$Id: {} $\n", blob_oid(&ident_committed)).into_bytes();
        // (path, committed bytes, bytes a transforming checkout writes)
        let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
            (
                "eol.cs",
                b"class A {}\n".to_vec(),
                b"class A {}\r\n".to_vec(),
            ),
            // A filter driver whose smudge output keeps the length.
            ("filtered.txt", b"hello\n".to_vec(), b"HELLO\n".to_vec()),
            ("ident.txt", ident_committed, ident_visible),
            // "text\n" in EBCDIC code page 037: one byte per character.
            (
                "encoded.txt",
                b"text\n".to_vec(),
                vec![0xA3, 0x85, 0xA7, 0xA3, 0x25],
            ),
        ];
        for (rel, committed, _) in &cases {
            write_file(&temp.path().join(rel), committed, 0);
        }
        commit_all(&repo, "init");
        write_file(
            &temp.path().join(".gitattributes"),
            b"*.cs text eol=crlf\nfiltered.txt filter=opaque\nident.txt ident\n\
              encoded.txt working-tree-encoding=IBM037\n",
            0,
        );
        super::test_repo::commit_paths(&repo, &[".gitattributes"], "attributes");
        for (rel, committed, visible) in &cases {
            assert_ne!(blob_oid(visible), blob_oid(committed), "{rel}");
            write_file(&temp.path().join(rel), visible, 1);
            let index = super::test_repo::refresh_index_stat_preserving_oid(&repo, rel);
            assert_eq!(index, blob_oid(committed), "{rel}");
        }

        let identity = working_tree_identity(&repo).unwrap();
        let rels: Vec<&str> = cases.iter().map(|(rel, _, _)| *rel).collect();
        let resolved = resolve_with_contained_root(&identity, &repo, &rels);
        for (rel, committed, visible) in &cases {
            let abs = temp.path().join(rel);
            // The scan saw the path clean with a matching stat, so where the
            // platform can prove the entry's change time and inode (Unix) the
            // index fast path was available to every resolver below. Elsewhere
            // every path is hashed and the visible bytes still win.
            let stat_form = if STAT_CLEAN_INDEX_ADMISSION {
                Some(blob_oid(committed))
            } else {
                None
            };
            assert_eq!(identity.stat_clean_index_oid(rel, &abs), stat_form, "{rel}");
            assert_eq!(
                resolved_oid_at(&resolved, &rels, rel),
                blob_oid(visible),
                "{rel}"
            );
            assert_eq!(identity.clean_index_oid(&repo, rel, &abs), None, "{rel}");
        }
    }

    #[test]
    fn canonical_blob_size_is_the_stored_byte_length_of_blobs_only() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let bytes = b"line one\nline two\r\n\0binary tail";
        let blob = repo.blob(bytes).unwrap();
        let empty = repo.blob(b"").unwrap();
        write_file(&temp.path().join("a.rs"), b"fn a() {}\n", 0);
        let commit = commit_all(&repo, "init");
        let tree = repo.find_commit(commit).unwrap().tree_id();

        assert_eq!(canonical_blob_size(&repo, blob), Some(bytes.len() as u64));
        assert_eq!(canonical_blob_size(&repo, empty), Some(0));
        // Present, but not a blob.
        assert_eq!(canonical_blob_size(&repo, tree), None);
        assert_eq!(canonical_blob_size(&repo, commit), None);
        // Absent from the object database.
        assert_eq!(canonical_blob_size(&repo, blob_oid(b"never stored")), None);
    }

    #[test]
    fn index_entry_oid_is_the_hash_of_the_visible_bytes_not_the_recorded_id() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        let file = temp.path().join("a.rs");
        write_file(&file, b"fn a() {}\n", 0);
        commit_all(&repo, "init");
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("a.rs"), 0)
            .unwrap();
        assert_eq!(
            resolve_index_entry_oid(temp.path(), &entry).unwrap(),
            Some(entry.id)
        );

        write_file(&file, b"fn changed() {}\n", 1);
        let resolved = resolve_index_entry_oid(temp.path(), &entry)
            .unwrap()
            .unwrap();
        assert_eq!(resolved, blob_oid(b"fn changed() {}\n"));
        assert_ne!(resolved, entry.id);

        // A deleted file is an error, not a stale OID.
        std::fs::remove_file(&file).unwrap();
        assert!(resolve_index_entry_oid(temp.path(), &entry).is_err());

        // An index path that is not UTF-8 cannot name a file for the caller.
        let mut bad = entry;
        bad.path = vec![0xff, 0xfe];
        assert!(
            resolve_index_entry_oid(temp.path(), &bad)
                .unwrap_err()
                .contains("non-UTF-8")
        );
    }

    #[test]
    fn read_blob_returns_stored_bytes_and_rejects_non_blobs() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        write_file(&temp.path().join("a.rs"), b"fn a() {}\n", 0);
        let commit = commit_all(&repo, "init");
        let tree = repo.find_commit(commit).unwrap().tree_id();
        let stored = repo.blob(b"\xff\0not utf8\r\n").unwrap();

        assert_eq!(
            read_blob(&repo, &stored.to_string()).unwrap(),
            b"\xff\0not utf8\r\n"
        );
        assert!(read_blob(&repo, "not a hex oid").is_err());
        assert!(read_blob(&repo, &blob_oid(b"never stored").to_string()).is_err());
        assert!(read_blob(&repo, &tree.to_string()).is_err());
    }

    #[test]
    fn default_branch_ref_follows_origin_head_and_otherwise_falls_back_to_head() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        write_file(&temp.path().join("a.rs"), b"fn a() {}\n", 0);
        let commit = commit_all(&repo, "init");

        assert_eq!(
            resolve_default_branch_ref(&repo),
            DefaultBranchRef {
                ref_name: "HEAD".to_string(),
                display_name: "HEAD (default branch unavailable)".to_string(),
                fallback: true,
            }
        );

        repo.reference("refs/remotes/origin/main", commit, true, "main")
            .unwrap();
        // A non-symbolic origin/HEAD does not identify a branch.
        repo.reference("refs/remotes/origin/HEAD", commit, true, "detached")
            .unwrap();
        assert!(resolve_default_branch_ref(&repo).fallback);

        repo.reference_symbolic(
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
            true,
            "origin/HEAD",
        )
        .unwrap();
        assert_eq!(
            resolve_default_branch_ref(&repo),
            DefaultBranchRef {
                ref_name: "refs/remotes/origin/main".to_string(),
                display_name: "main".to_string(),
                fallback: false,
            }
        );
    }

    #[test]
    #[hardwon("f288e4d7d2e6: a default branch with slashes showed only its last segment")]
    fn default_branch_display_name_keeps_slashes_in_branch_names() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        write_file(&temp.path().join("a.rs"), b"fn a() {}\n", 0);
        let commit = commit_all(&repo, "init");
        repo.reference("refs/remotes/origin/release/1.0", commit, true, "branch")
            .unwrap();
        repo.reference_symbolic(
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/release/1.0",
            true,
            "origin/HEAD",
        )
        .unwrap();
        let resolved = resolve_default_branch_ref(&repo);
        assert_eq!(resolved.ref_name, "refs/remotes/origin/release/1.0");
        assert_eq!(resolved.display_name, "release/1.0");
    }

    #[test]
    fn object_database_exists_for_checkouts_and_bare_repositories_only() {
        let temp = tempfile::TempDir::new().unwrap();

        // Discovery searches parent directories, so a plain directory has an
        // object database exactly when git finds one above it (a TMPDIR inside
        // a checkout). Ask git rather than assume the temp root is outside one.
        let plain = temp.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        let git_finds_one = std::process::Command::new("git")
            .arg("-C")
            .arg(&plain)
            .args(["rev-parse", "--git-dir"])
            .output()
            .unwrap()
            .status
            .success();
        assert_eq!(has_object_database(&plain), git_finds_one);

        let checkout = temp.path().join("checkout");
        std::fs::create_dir(&checkout).unwrap();
        init_repo(&checkout);
        std::fs::create_dir(checkout.join("sub")).unwrap();
        assert!(has_object_database(&checkout));
        assert!(has_object_database(&checkout.join("sub")));
        assert!(discover(&checkout).is_some());

        // A bare repository has objects but no checkout, so `discover`
        // filters it out while `has_object_database` accepts it.
        let bare = temp.path().join("bare.git");
        Repository::init_bare(&bare).unwrap();
        assert!(has_object_database(&bare));
        assert!(discover(&bare).is_none());
    }

    #[test]
    #[hardwon(
        "#14723: a file removed between pre-stat and open reported Absent instead of Unstable"
    )]
    fn hash_working_file_reports_unstable_when_file_vanishes_before_open() {
        let temp = tempfile::TempDir::new().unwrap();
        let root_path = temp.path().canonicalize().unwrap();
        let target = root_path.join("vanish.rs");
        std::fs::write(&target, b"fn vanish() {}\n").unwrap();
        let root = crate::contained_read::ContainedRoot::open(&root_path).unwrap();
        let target_for_hook = target.clone();
        BEFORE_WORKING_TREE_HASH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&target_for_hook).unwrap();
            }));
        });
        let outcome = contained_working_tree_file_outcome(&root, Path::new("vanish.rs")).unwrap();
        assert!(
            matches!(outcome, LiveOidOutcome::Unstable),
            "vanishing between pre-stat and open must report Unstable, got {outcome:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14723: replacing a parent directory with a regular file before post-stat aborted hashing instead of reporting Unstable"
    )]
    fn hash_working_file_reports_unstable_when_parent_becomes_file_before_post_stat() {
        let temp = tempfile::TempDir::new().unwrap();
        let root_path = temp.path().canonicalize().unwrap();
        let parent = root_path.join("dir");
        std::fs::create_dir(&parent).unwrap();
        let target = parent.join("child.rs");
        std::fs::write(&target, b"fn child() {}\n").unwrap();
        let root = crate::contained_read::ContainedRoot::open(&root_path).unwrap();
        let parent_for_hook = parent.clone();
        let target_for_hook = target.clone();
        BEFORE_POST_STAT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&target_for_hook).unwrap();
                std::fs::remove_dir(&parent_for_hook).unwrap();
                std::fs::write(&parent_for_hook, b"now a regular file").unwrap();
            }));
        });
        let outcome =
            contained_working_tree_file_outcome(&root, Path::new("dir/child.rs")).unwrap();
        assert!(
            matches!(outcome, LiveOidOutcome::Unstable),
            "parent replaced by regular file before post-stat must report Unstable, got {outcome:?}"
        );
        // A subsequent point observation against the already-replaced parent
        // observes NotADirectory on initial stat and classifies it as Absent,
        // matching batch resolution.
        let after = contained_working_tree_file_outcome(&root, Path::new("dir/child.rs")).unwrap();
        assert!(
            matches!(after, LiveOidOutcome::Absent),
            "non-directory ancestor on initial point stat must report Absent, got {after:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14723: destructive GC skipped an unstable live file rewrite instead of aborting collection"
    )]
    fn existing_working_tree_oids_aborts_when_file_is_unstable() {
        let temp = tempfile::TempDir::new().unwrap();
        let root_path = temp.path().canonicalize().unwrap();
        let repo = init_repo(&root_path);
        let tracked = root_path.join("live.rs");
        write_file(&tracked, b"fn v1() {}\n", 0);
        commit_all(&repo, "init");
        // Dirty the tracked file so GC takes the byte-hashing path, then
        // rewrite it between hash and post-stat to trigger UnstableWorkingTreeFile.
        write_file(&tracked, b"fn v2_dirty() {}\n", 10);
        let tracked_for_hook = tracked.clone();
        BEFORE_POST_STAT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::write(&tracked_for_hook, b"fn v3_rewritten_during_gc() {}\n").unwrap();
            }));
        });
        let err = existing_working_tree_oids(&root_path)
            .expect_err("unstable rewrite during destructive GC must abort the scan");
        assert!(
            err.contains("live.rs"),
            "GC abort error should name the unstable path, got: {err}"
        );
    }
}
