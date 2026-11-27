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
use std::process::{Command, Stdio};
use std::sync::Mutex;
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
/// repo root. Non-git roots fall back to the provided workspace root.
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

fn cache_dir_path_with_overrides(
    workspace_root: &Path,
    cache_dir: Option<std::ffi::OsString>,
    cache_root: Option<std::ffi::OsString>,
) -> PathBuf {
    if let Some(cache_dir) = cache_dir {
        return PathBuf::from(cache_dir).join(CACHE_DIR_STORE_SUBDIR);
    }
    let primary_root = discover(workspace_root)
        .as_ref()
        .and_then(primary_repo_root)
        .unwrap_or_else(|| workspace_root.to_path_buf());
    if let Some(cache_root) = cache_root {
        let canonical_primary = primary_root.canonicalize().unwrap_or(primary_root);
        return PathBuf::from(cache_root).join(cache_repository_key(&canonical_primary));
    }
    primary_root.join(PROJECT_DIR_NAME).join(CACHE_SUBDIR_NAME)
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
/// `<name>-<16 hex digits>` child of `BIFROST_CACHE_ROOT`. A directory the user
/// chose, or a direct-API store path, is never owned and never gets a
/// `.gitignore`, because `*` there would hide the user's own files.
pub fn is_bifrost_created_store_dir(dir: &Path) -> bool {
    // The name alone is not enough: a user may own a directory with the same
    // name. The parent must also be the configured override directory.
    if dir.file_name() == Some(std::ffi::OsStr::new(CACHE_DIR_STORE_SUBDIR)) {
        return parent_is_configured(dir, CACHE_DIR_ENV);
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

/// A working-tree OID paired with the filesystem observation used to resolve
/// it. Callers can retain the metadata without taking a second stat pass and
/// decide whether the observation is still current at their boundary.
pub struct WorkingTreeResolution {
    pub oid: Oid,
    pub metadata: Metadata,
}

struct TrackedIdentity {
    oid: Oid,
    /// The index entry's mode. A symbolic link's entry names the link text,
    /// while a by-path read follows the link, so it is never stat-clean.
    mode: u32,
    /// The entry is assume-unchanged or skip-worktree: `git status` does not
    /// check it, so its absence from the dirty set proves nothing.
    unchecked: bool,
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
    ) -> Option<(HashSet<String>, Vec<PathBuf>)> {
        if self.has_gitlinks {
            return None;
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
        listed_git_paths(
            self.tracked.keys().map(String::as_str),
            &dirty,
            |rel| self.tracked.contains_key(rel),
            &self.workdir,
            "",
            subtree,
            |_| Ok(true),
            &mut paths,
        )
        .expect("an unprefixed listing checks no containment");
        Some((paths, self.non_utf8_dirty.clone()))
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
    /// size and mtime match the index entry's cached stat. Dirty, untracked,
    /// ignored, and since-edited paths return `None`; their identity is the
    /// hash of the visible working bytes.
    #[cfg(test)]
    pub fn clean_index_oid(&self, repo: &Repository, rel: &str, abs_path: &Path) -> Option<Oid> {
        let (tracked, file_size) = self.stat_clean_entry(rel, abs_path)?;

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
        if canonical_blob_size(repo, tracked.oid) != Some(file_size.len())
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
    /// scan time and the file at `abs_path` still carries the size and mtime
    /// the index entry cached.
    ///
    /// This is [`Self::clean_index_oid`] without its per-path content-transform
    /// verdict, so the caller owes that verdict itself; a production caller
    /// that wants a whole path set at once uses
    /// [`Self::untransformed_clean_oids`], which batches the verdicts.
    #[cfg(test)]
    pub fn stat_clean_index_oid(&self, rel: &str, abs_path: &Path) -> Option<Oid> {
        self.stat_clean_entry(rel, abs_path)
            .map(|(tracked, _)| tracked.oid)
    }

    /// Resolve a batch of paths while retaining the metadata observed for
    /// each returned OID. Clean tracked paths use one batched object-database
    /// size lookup instead of opening the ODB once per path. A path is omitted
    /// when its bytes were not stable for the duration of its resolution;
    /// callers can then fall back to point resolution.
    pub fn resolve_with_metadata(
        &self,
        repo: &Repository,
        rel_paths: &[String],
    ) -> Result<HashMap<String, WorkingTreeResolution>> {
        let workdir = workdir(repo)?;
        let clean_candidates: HashMap<String, (Oid, Metadata)> = rel_paths
            .iter()
            .filter_map(|rel| {
                let abs_path = workdir.join(rel);
                let (tracked, metadata) = self.stat_clean_entry(rel, &abs_path)?;
                Some((rel.clone(), (tracked.oid, metadata)))
            })
            .collect();
        let blob_sizes = canonical_blob_sizes(repo, clean_candidates.values().map(|(oid, _)| *oid));
        let mut resolved = HashMap::with_capacity(rel_paths.len());
        for rel in rel_paths {
            let abs_path = workdir.join(rel);
            let Some(metadata_before) = clean_candidates
                .get(rel)
                .map(|(_, metadata)| metadata.clone())
                .or_else(|| std::fs::metadata(&abs_path).ok())
            else {
                continue;
            };
            if !metadata_before.is_file() {
                continue;
            }

            let clean_oid = clean_candidates.get(rel).and_then(|(oid, _)| {
                let verified = self
                    .verified_clean_paths
                    .lock()
                    .expect("working-tree identity verification mutex poisoned")
                    .contains(rel);
                let same_size =
                    blob_sizes.get(oid).copied().flatten() == Some(metadata_before.len());
                let untransformed = !has_content_transform(repo, Path::new(rel));
                (verified || (same_size && untransformed)).then_some(*oid)
            });
            let oid = if let Some(oid) = clean_oid {
                self.verified_clean_paths
                    .lock()
                    .expect("working-tree identity verification mutex poisoned")
                    .insert(rel.clone());
                oid
            } else {
                // A live store file is not source, so it has no identity.
                let Some(oid) = hash_working_file(workdir, rel)? else {
                    continue;
                };
                oid
            };
            let Some(metadata_after) = std::fs::metadata(&abs_path).ok() else {
                continue;
            };
            if !metadata_same(&metadata_before, &metadata_after) {
                continue;
            }
            resolved.insert(
                rel.clone(),
                WorkingTreeResolution {
                    oid,
                    metadata: metadata_after,
                },
            );
        }
        Ok(resolved)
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
        rel_paths: impl Iterator<Item = &'a str>,
        index_written: Duration,
    ) -> Result<HashMap<String, Oid>> {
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
        let candidates: Vec<(&str, Oid, Metadata)> = rel_paths
            .filter_map(|rel| {
                let abs_path = workdir.join(rel);
                let (tracked, metadata) = self.stat_clean_entry(rel, &abs_path)?;
                // A network file system can serve cached stat data after
                // another client changed the file; only a trusted local file
                // system's metadata proves the bytes unchanged (the same test
                // metadata-based digest reuse applies, per path, since a path
                // can cross a mount boundary).
                (recorded_before(tracked, racy_cutoff)
                    && change_time_matches(tracked, &metadata)
                    && crate::content_digest::on_trusted_local_file_system(&abs_path))
                .then_some((rel, tracked.oid, metadata))
            })
            .collect();
        let blob_sizes = canonical_blob_sizes(repo, candidates.iter().map(|(_, oid, _)| *oid));
        let same_size: Vec<(&str, Oid, Metadata)> = candidates
            .into_iter()
            .filter(|(_, oid, metadata)| {
                blob_sizes.get(oid).copied().flatten() == Some(metadata.len())
            })
            .collect();
        // Sorted so each directory's paths are contiguous: Git drops a
        // directory's attribute rules when the batch leaves it and reloads them
        // on return.
        let mut batch: Vec<&str> = same_size.iter().map(|(rel, _, _)| *rel).collect();
        batch.sort_unstable();
        let transformed = content_transformed_paths(workdir, &batch, || false)?;
        // Observe each file again after the batch: one edited while the size
        // and attribute answers were gathered is left to the caller to hash.
        Ok(same_size
            .into_iter()
            .filter(|(rel, _, before)| {
                !transformed.contains(*rel)
                    && std::fs::metadata(workdir.join(rel))
                        .is_ok_and(|after| metadata_same(before, &after))
            })
            .map(|(rel, oid, _)| (rel.to_string(), oid))
            .collect())
    }

    /// The tracked entry for `rel` and the file's current metadata, when the
    /// scan saw the path clean and the file still carries the recorded stat.
    /// One `metadata` call serves the callers above.
    fn stat_clean_entry(&self, rel: &str, abs_path: &Path) -> Option<(&TrackedIdentity, Metadata)> {
        if self
            .invalidated_paths
            .lock()
            .expect("working-tree identity invalidation mutex poisoned")
            .contains(rel)
        {
            return None;
        }
        if self.dirty.contains(rel) {
            return None;
        }
        let tracked = self.tracked.get(rel)?;
        // A symbolic link's index OID hashes the link text, but `metadata`
        // follows the link and the caller wants the target's bytes; a target
        // whose size and mtime happen to match the link's entry must not be
        // served the link-text OID.
        if tracked.mode & 0o170000 == 0o120000 || tracked.unchecked {
            return None;
        }
        let metadata = std::fs::metadata(abs_path).ok()?;
        if !metadata.is_file() || metadata.len() != u64::from(tracked.file_size) {
            return None;
        }
        let modified = metadata
            .modified()
            .ok()?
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
        Some((tracked, metadata))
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
/// ran or where Git ignores ctime, still moves the change time. GC liveness
/// requires it before trusting an index OID, because omitting live bytes
/// lets a collection delete their analysis; the analyzers' size-and-mtime fast
/// path does not. Windows offers no change time comparable with the index
/// entry's, so there no file is proven unchanged and every one is hashed, as
/// before #14876.
#[cfg_attr(not(unix), allow(unused_variables))]
fn change_time_matches(tracked: &TrackedIdentity, metadata: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // A zero nanosecond field carries no sub-second evidence (a file
        // system or index with whole-second timestamps), and a rewrite within
        // that second would match; such a file is hashed.
        tracked.ctime_nanoseconds != 0
            && metadata.ctime() == i64::from(tracked.ctime_seconds)
            && metadata.ctime_nsec() == i64::from(tracked.ctime_nanoseconds)
            // Git records the inode's low 32 bits.
            && metadata.ino() as u32 == tracked.inode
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
    // Normalized as the workspace listing normalizes its workdir: a Windows
    // canonical path is verbatim (`\\?\C:\...`), and a project root is not.
    let workdir = workdir(repo)?
        .canonicalize()
        .map_err(|error| format!("canonicalizing worktree: {error}"))?
        .normalize();
    // Keep the startup scan to index and dirty-tree data. Canonical blob sizes
    // and attributes are checked only when an analyzer requests that path.
    // This avoids object-database work for unrelated languages and files.
    let entries: Vec<IndexEntry> = index.iter().collect();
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
    use GitTreeSymlinkTarget::{Dangling, Directory, File, Unresolved};
    let mut pending: std::collections::VecDeque<String> =
        link_path.split('/').map(str::to_owned).collect();
    // The trees of the resolved real directory, the root first, so each step
    // opens at most one tree.
    let mut trees = vec![root.clone()];
    let mut hops = 0;
    while let Some(component) = pending.pop_front() {
        match component.as_str() {
            "" | "." => continue,
            ".." => {
                if trees.len() == 1 {
                    return Unresolved;
                }
                trees.pop();
                continue;
            }
            _ => {}
        }
        let tree = trees.last().expect("the root is never popped").clone();
        if collides(&tree, &component) {
            return Unresolved;
        }
        let Some(entry) = tree.get_name(&component) else {
            // Only a missing target reached after following a link is dangling;
            // a missing `link_path` itself or a component containing `\` (which
            // Windows treats as a separator under `core.symlinks = true`) stays
            // fail-closed `Unresolved`.
            return if hops > 0 && !component.contains('\\') {
                Dangling
            } else {
                Unresolved
            };
        };
        if entry.filemode() == 0o120000 {
            // Linux MAXSYMLINKS is 40; following another link fails with ELOOP.
            if hops == 40 {
                return Unresolved;
            }
            hops += 1;
            // Linux PATH_MAX is 4096 including the NUL, so a longer target
            // cannot exist; refuse before loading an arbitrarily large blob.
            let Ok((size, _)) = repo.odb().and_then(|odb| odb.read_header(entry.id())) else {
                return Unresolved;
            };
            if size >= 4096 {
                return Unresolved;
            }
            let Ok(blob) = repo.find_blob(entry.id()) else {
                return Unresolved;
            };
            let Ok(target) = std::str::from_utf8(blob.content()) else {
                return Unresolved;
            };
            if target.is_empty() || target.starts_with('/') || target.contains('\0') {
                return Unresolved;
            }
            // Empty trailing components require a directory, just like `/.`.
            for part in target.split('/').rev() {
                pending.push_front(if part.is_empty() { "." } else { part }.to_owned());
            }
        } else if entry.kind() == Some(ObjectType::Tree) {
            let Ok(subtree) = repo.find_tree(entry.id()) else {
                return Unresolved;
            };
            trees.push(subtree);
        } else if entry.kind() == Some(ObjectType::Commit) {
            // `.` components (from a trailing separator or `/.`) still name
            // the gitlink; `..` out of a submodule stays Unresolved.
            return if pending.iter().all(|part| part == ".") {
                Directory
            } else {
                Unresolved
            };
        } else if matches!(entry.filemode(), 0o100644 | 0o100664 | 0o100755) {
            return if pending.is_empty() { File } else { Unresolved };
        } else {
            return Unresolved;
        }
    }
    Directory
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
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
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
    paths: &mut HashSet<String>,
) -> Result<()> {
    for rel in tracked {
        if scope.is_some_and(|scope| !rel.starts_with(scope)) {
            continue;
        }
        if (!dirty.contains(rel) || listed_working_tree_kind(&workdir.join(rel)))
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
    let listing = working_tree_listing_with_inputs(repo, subtree, None, None)?;
    Ok((listing.paths, listing.non_utf8))
}

pub(crate) struct WorkingTreeListing {
    pub paths: HashSet<String>,
    pub non_utf8: Vec<PathBuf>,
    pub directories: Result<std::collections::BTreeSet<PathBuf>>,
    pub index_receipt: std::io::Result<crate::analyzer::project::ignore_inputs::IndexReceipt>,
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
    let mut index_receipt = Err(std::io::Error::other("no listing index"));
    let mut directories = std::collections::BTreeSet::new();
    let mut census_failure = None;
    let mut paths = HashSet::new();
    let mut non_utf8 = Vec::new();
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
        let (dirty, invalid, ignored) = dirty_worktree_paths_and_ignored(
            &current,
            scope.as_deref(),
            current_pre_inputs,
            || false,
        )?;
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
                }
                continue;
            }
            tracked.push(rel);
        }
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
            &mut paths,
        )?;
    }
    Ok(WorkingTreeListing {
        paths,
        non_utf8,
        directories: census_failure.map_or(Ok(directories), Err),
        index_receipt,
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
    if !rel_path
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Ok(false);
    }
    WorkingTreeMembership::new(repo)?.contains(rel_path)
}

/// One index snapshot shared by a batch of point-membership probes.
pub(crate) struct WorkingTreeMembership {
    repo: Repository,
    index: git2::Index,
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

impl WorkingTreeMembership {
    pub(crate) fn new(repo: &Repository) -> Result<Self> {
        let repo = Repository::open(repo.path()).map_err(|error| error.to_string())?;
        let workdir = workdir(&repo)?
            .canonicalize()
            .map_err(|error| error.to_string())?;
        let normalized_workdir = workdir.to_path_buf().normalize();
        let mut index = repo.index().map_err(|error| error.to_string())?;
        index.read(true).map_err(|error| error.to_string())?;
        Ok(Self {
            repo,
            index,
            workdir,
            normalized_workdir,
        })
    }

    pub(crate) fn contains(&self, relative: &Path) -> Result<bool> {
        self.contains_inner(relative, false)
    }

    fn contains_inner(&self, relative: &Path, in_child: bool) -> Result<bool> {
        let mut relative = relative.to_path_buf();
        let mut in_child = in_child;
        let mut child_membership = None;
        loop {
            let membership = child_membership.as_ref().unwrap_or(self);
            // A gitlink can only be an ancestor of this path. Point membership
            // probes those index entries instead of scanning the whole index.
            let gitlink = relative
                .ancestors()
                .filter(|path| !path.as_os_str().is_empty())
                .find_map(|path| {
                    (0..=3)
                        .filter_map(|stage| membership.index.get_path(path, stage))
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
            if !listed_working_tree_kind(&membership.workdir.join(&relative)) {
                return Ok(false);
            }
            if in_child && !contained_child_file(&membership.workdir, &relative)? {
                return Ok(false);
            }
            if membership.index.get_path(&relative, 0).is_some() {
                return Ok(true);
            }
            // Native Git does not enumerate the contents of an untracked nested
            // repository. A point update must not admit them either.
            if let Some(owner) = membership
                .workdir
                .join(&relative)
                .parent()
                .and_then(discover)
            {
                let owner_workdir = owner
                    .workdir()
                    .map(Path::canonicalize)
                    .transpose()
                    .map_err(|error| error.to_string())?
                    .map(NormalizePath::normalize);
                if owner_workdir.as_deref() != Some(membership.normalized_workdir.as_path()) {
                    return Ok(false);
                }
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
    let mut args = vec![
        "rev-list".to_string(),
        "--objects".to_string(),
        "--all".to_string(),
    ];
    args.extend(worktree_heads(repo)?);
    let mut child = background_git(workdir)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("git rev-list failed to spawn: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "git rev-list produced no stdout".to_string())?;

    let mut bloom = GrowableBloom::new(GC_BLOOM_FP_RATE, GC_BLOOM_EST_OIDS);
    for line in BufReader::new(stdout).lines() {
        let line = line.map_err(|e| format!("reading git rev-list output: {e}"))?;
        let oid = line.split(' ').next().unwrap_or("");
        if oid.len() >= 40 {
            bloom.insert(oid);
        }
    }
    let status = child
        .wait()
        .map_err(|e| format!("git rev-list wait failed: {e}"))?;
    if !status.success() {
        return Err("git rev-list --objects --all failed".to_string());
    }
    Ok(bloom)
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
    let output = background_git(workdir)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .map_err(|e| format!("git worktree list failed to spawn: {e}"))?;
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
    let paths: Vec<String> = match identity.working_tree_paths(None) {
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
        Some(written) => {
            identity.untransformed_clean_oids(&repo, paths.iter().map(String::as_str), written)?
        }
        None => HashMap::new(),
    };
    let mut out = HashSet::new();
    for rel in paths {
        if let Some(oid) = clean.get(&rel) {
            out.insert(oid.to_string());
            continue;
        }
        let path = workdir.join(&rel);
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            // A symlink whose target cannot be resolved (a loop, a link
            // through a regular file, a directory that cannot be read) is only
            // an omission in the listing, so no analyzer reads bytes through
            // it. Skipping it may let GC drop cached analysis of a target that
            // becomes readable again later; that analysis is re-derived on
            // demand. Aborting instead would stop GC on every run for as long
            // as the link exists. A path that is not a link and cannot be
            // inspected still aborts collection.
            Err(_)
                if path
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_symlink()) =>
            {
                continue;
            }
            Err(error) => return Err(format!("inspecting GC file {}: {error}", path.display())),
        };
        if metadata.is_file() {
            let oid = hash_working_file(workdir, &rel)
                .map_err(|error| format!("hashing GC file {}: {error}", path.display()))?;
            // A live store file is not source, so it has no blob identity.
            if let Some(oid) = oid {
                out.insert(oid.to_string());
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
/// this helper, or explicitly supplies that environment to the shared bounded
/// process runner, so no call site can reintroduce the race.
fn background_git(workdir: &Path) -> Command {
    let mut command = Command::new("git");
    command.current_dir(workdir).env("GIT_OPTIONAL_LOCKS", "0");
    command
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
/// receipts model as inputs, so status must read the same files they certify.
/// Added: `GIT_OPTIONAL_LOCKS=0` (see [`background_git`]), `GIT_NO_LAZY_FETCH=1`
/// (a partial clone must not reach the network) and `GIT_TERMINAL_PROMPT=0`.
fn hardened_git_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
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
    let (dirty, non_utf8, _ignored) = dirty_worktree_paths_and_ignored(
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
pub fn resolve_index_entry_oid(workdir: &Path, entry: &IndexEntry) -> Result<Option<Oid>> {
    let rel = index_path_to_string(entry)?;
    hash_working_file(workdir, &rel)
}

pub fn index_path_to_string(entry: &IndexEntry) -> Result<String> {
    String::from_utf8(entry.path.clone()).map_err(|err| format!("non-UTF-8 git index path: {err}"))
}

fn dirty_worktree_paths_with_non_utf8(
    repo: &Repository,
    subtree: Option<&str>,
) -> Result<(HashSet<String>, Vec<std::path::PathBuf>)> {
    let (dirty, invalid, _) = dirty_worktree_paths_and_ignored(repo, subtree, None, || false)?;
    Ok((dirty, invalid))
}

fn dirty_worktree_paths_and_ignored(
    repo: &Repository,
    subtree: Option<&str>,
    pre_inputs: Option<&crate::analyzer::project::ignore_inputs::GitPreInputs>,
    is_cancelled: impl Fn() -> bool,
) -> Result<(HashSet<String>, Vec<PathBuf>, Vec<PathBuf>)> {
    let _scope = crate::profiling::scope("gitblob::dirty_worktree_paths");
    let workdir = workdir(repo)?;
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
    if crate::analyzer::project::ignore_inputs::supports_matching(workdir) {
        args.push("--ignored=matching");
    }
    // Porcelain paths stay relative to the working directory root, so the
    // pathspec changes only which part of the tree Git walks. `:(literal)`
    // keeps a directory name containing `*`, `?`, `[`, or a leading `:`
    // from being read as pathspec magic.
    let literal_subtree = subtree.map(|subtree| format!(":(literal){subtree}"));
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
    // here. The receipt read its config under the inherited environment, so
    // it names this status's drivers only when that environment carries no
    // variable hardening strips (an inherited `GIT_DIR` names another
    // repository's config). Any doubt, or a failed stat, takes the reading
    // path.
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
    if !output.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let mut ignored = Vec::new();
    let mut dirty = HashSet::new();
    let mut non_utf8 = Vec::new();
    let mut fields = output.stdout.split(|byte| *byte == 0);
    while let Some(field) = fields.next() {
        if field.is_empty() {
            continue;
        }
        // Porcelain v1 records two status bytes, one space, then the path.
        // With -z, rename and copy records contain the second path as the next
        // NUL-delimited field. Keep both paths so deletions and additions are
        // removed or overlaid correctly by callers.
        if field.len() < 4 {
            continue;
        }
        let status = &field[..2];
        let path = &field[3..];
        if status == b"!!" {
            ignored.push(bytes_to_path(path));
        }
        if status != b"  " && status != b"!!" {
            if std::str::from_utf8(path).is_err() {
                non_utf8.push(bytes_to_path(path));
            }
            dirty.insert(String::from_utf8_lossy(path).into_owned());
            if (status.contains(&b'R') || status.contains(&b'C'))
                && let Some(previous) = fields.next().filter(|previous| !previous.is_empty())
            {
                if std::str::from_utf8(previous).is_err() {
                    non_utf8.push(bytes_to_path(previous));
                }
                dirty.insert(String::from_utf8_lossy(previous).into_owned());
            }
        }
    }
    Ok((dirty, non_utf8, ignored))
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

fn hash_working_file(workdir: &Path, rel: &str) -> Result<Option<Oid>> {
    #[cfg(test)]
    HASH_WORKING_FILE_CALLS.with(|calls| calls.set(calls.get() + 1));
    working_tree_file_oid(&workdir.join(rel))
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
/// Every by-path read of a working-tree file goes through here. Hashing opens
/// and closes the file, which would release the SQLite locks this process
/// holds on a live cache store that sits in the working tree (#13703), so a
/// store file returns `None` instead: it is not source and has no identity.
pub fn working_tree_file_oid(path: &Path) -> Result<Option<Oid>> {
    let stores = crate::cache_db::open_store_read_guard();
    if stores.is_open_store_file(path) {
        return Ok(None);
    }
    #[cfg(test)]
    BEFORE_WORKING_TREE_HASH.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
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

/// Hash one working-tree file beneath `root` as a Git blob through the
/// contained opener, streaming in bounded memory and skipping any live cache
/// store registered in this process (#13703).
pub fn contained_working_tree_file_oid(root: &Path, rel_path: &Path) -> io::Result<Option<Oid>> {
    let checkout = crate::contained_read::ContainedRoot::open(root)?;
    let stores = crate::cache_db::open_store_read_guard();
    let metadata = checkout.metadata(rel_path)?;
    if stores.is_open_store_contained(&checkout, rel_path, &metadata) {
        return Ok(None);
    }
    let handle = checkout.open_file(rel_path)?;
    let len = handle.metadata()?.len();
    let oid = hash_blob_reader(handle, len, None)?;
    // hash_blob_reader has closed `handle` before registration can proceed.
    drop(stores);
    Ok(Some(oid))
}

#[cfg(test)]
thread_local! {
    static BEFORE_WORKING_TREE_HASH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static HASH_WORKING_FILE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
        entry.ctime = index_time;
        index.add(&entry).unwrap();
        index.write().unwrap();
        oid
    }
}

#[cfg(test)]
mod tests {
    use super::test_repo::{commit_all, commit_paths, init_repo};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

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
        let resolved = identity
            .resolve_with_metadata(&repo, &["link.txt".to_string(), "plain.txt".to_string()])
            .unwrap();
        let content = Oid::hash_object(git2::ObjectType::Blob, b"0123456789").unwrap();
        let link_text = Oid::hash_object(git2::ObjectType::Blob, b"target.txt").unwrap();
        assert_eq!(resolved["link.txt"].oid, content);
        assert_eq!(resolved["plain.txt"].oid, link_text);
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
        let hash_path = path.clone();
        let hash = std::thread::spawn(move || {
            BEFORE_WORKING_TREE_HASH.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    checked_tx.send(()).unwrap();
                    resume_rx.recv().unwrap();
                }));
            });
            working_tree_file_oid(&hash_path).unwrap().unwrap()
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
        let rel = "vendor/child/nested/tracked.py".to_string();
        let resolved = working_tree_identity(&parent)
            .unwrap()
            .resolve_with_metadata(&parent, std::slice::from_ref(&rel))
            .unwrap();
        assert_eq!(resolved[&rel].oid.to_string(), oid);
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
        let resolved = identity
            .resolve_with_metadata(
                &repo,
                &[
                    "clean.txt".to_string(),
                    "dirty.txt".to_string(),
                    "new.txt".to_string(),
                ],
            )
            .unwrap();

        for (path, bytes) in [
            ("clean.txt", b"clean\n".as_slice()),
            ("dirty.txt", b"working\n".as_slice()),
            ("new.txt", b"fresh\n".as_slice()),
        ] {
            let resolution = &resolved[path];
            assert_eq!(
                resolution.oid,
                Oid::hash_object(ObjectType::Blob, bytes).unwrap()
            );
            assert_eq!(resolution.metadata.len(), bytes.len() as u64);
            assert!(metadata_same(
                &resolution.metadata,
                &std::fs::metadata(temp.path().join(path)).unwrap()
            ));
        }
        assert_eq!(
            hash_calls(),
            2,
            "only dirty and untracked files should read visible bytes"
        );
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
        let resolved = identity
            .resolve_with_metadata(
                &repo,
                &["changed.txt".to_string(), "untouched.txt".to_string()],
            )
            .unwrap();

        assert_eq!(
            resolved["changed.txt"].oid,
            Oid::hash_object(ObjectType::Blob, b"before!\n").unwrap()
        );
        assert_eq!(
            resolved["untouched.txt"].oid,
            Oid::hash_object(ObjectType::Blob, b"stable\n").unwrap()
        );
        assert_eq!(
            hash_calls(),
            1,
            "only the explicitly invalidated path should leave the index fast path"
        );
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
    fn gc_oids_skip_unresolvable_symlinks_and_keep_file_links() {
        let temp = tempfile::TempDir::new().unwrap();
        let repo = init_repo(temp.path());
        std::fs::write(temp.path().join("clean.txt"), "clean\n").unwrap();
        commit_all(&repo, "init");
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("target.txt"), "linked\n").unwrap();
        std::os::unix::fs::symlink("loop", temp.path().join("loop")).unwrap();
        // A loop in an intermediate component, and a link through a regular
        // file, fail to resolve just as a direct loop does.
        std::os::unix::fs::symlink("loop/file", temp.path().join("through-loop")).unwrap();
        std::os::unix::fs::symlink("clean.txt/inner", temp.path().join("through-file")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("target.txt"),
            temp.path().join("linked.txt"),
        )
        .unwrap();

        let oids = existing_working_tree_oids(temp.path()).unwrap();
        // A link to a regular file is analyzed through the link, so its bytes
        // stay live.
        let linked = Oid::hash_object(ObjectType::Blob, b"linked\n")
            .unwrap()
            .to_string();
        assert!(oids.contains(&linked), "missing linked OID {linked}");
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
    /// OID; the target here lies outside the worktree, so only the link keeps
    /// its bytes live.
    #[cfg(unix)]
    #[test]
    fn worktree_liveness_hashes_a_symlinks_target_even_when_its_stat_matches() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("main");
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_repo(&root);
        let target = temp.path().join("t");
        std::os::unix::fs::symlink(&target, root.join("link")).unwrap();
        std::fs::write(&target, b"x").unwrap();
        commit_all(&repo, "link");
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("link"), 0)
            .unwrap();
        // Same size as the link text, and the link entry's recorded mtime.
        let link_text_len = target.as_os_str().len();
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
        let live = existing_working_tree_oids(&root).unwrap();
        let target_oid = Oid::hash_object(ObjectType::Blob, &vec![b'x'; link_text_len]).unwrap();
        assert!(
            live.contains(&target_oid.to_string()),
            "the bytes reached through the link must be live, not the link text: {live:?}"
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
        let clean = identity
            .untransformed_clean_oids(&repo, ["old.rs", "racy.rs"].into_iter(), written)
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
            identity
                .resolve_with_metadata(&repo, &[rel.to_string()])
                .unwrap()[rel]
                .oid
        };
        let modified = |rel: &str| {
            status_file(&repo, Path::new(rel))
                .unwrap()
                .contains(git2::Status::WT_MODIFIED)
        };
        let committed_oid = blob_oid(committed);

        assert_eq!(both("a.rs"), (Some(committed_oid), Some(committed_oid)));
        // Served again from the verified-clean memo.
        assert_eq!(both("a.rs"), (Some(committed_oid), Some(committed_oid)));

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

        // Restoring the bytes and mtime restores the identity.
        write_file(&file, committed, 0);
        assert_eq!(both("a.rs"), (Some(committed_oid), Some(committed_oid)));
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

        // Racy case: a same-size edit that restores the mtime is invisible to
        // the stat check, so the snapshot still serves the old OID. The
        // caller-supplied invalidation is the remedy and applies per path.
        write_file(&file, b"fn z() {}\n", 0);
        assert_eq!(both("a.rs"), (Some(committed_oid), Some(committed_oid)));
        identity.invalidate_paths(["a.rs".to_string()]);
        assert_eq!(both("a.rs"), (None, None));
        assert_eq!(
            both("other.rs"),
            (
                Some(blob_oid(b"fn o() {}\n")),
                Some(blob_oid(b"fn o() {}\n"))
            )
        );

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
        // must hash the visible bytes), the stat form still names the index OID.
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
                Some(index),
                "{rel}"
            );
        }
        assert_eq!(
            identity.clean_index_oid(&repo, "plain.txt", &abs("plain.txt")),
            Some(blob_oid(b"plain\n"))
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
        let rels: Vec<String> = cases.iter().map(|(rel, _, _)| rel.to_string()).collect();
        let resolved = identity.resolve_with_metadata(&repo, &rels).unwrap();
        for (rel, committed, visible) in &cases {
            let abs = temp.path().join(rel);
            // The scan saw the path clean with a matching stat, so the index
            // fast path was available to every resolver below.
            assert_eq!(
                identity.stat_clean_index_oid(rel, &abs),
                Some(blob_oid(committed)),
                "{rel}"
            );
            assert_eq!(resolved[*rel].oid, blob_oid(visible), "{rel}");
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
}
