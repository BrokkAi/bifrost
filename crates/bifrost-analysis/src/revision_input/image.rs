//! Shared tree-backed project reads for immutable revision images.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
pub mod bounded_listing;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::analyzer::project::{
    AsProject, BifrostIgnoreMatcher, ExactAbsenceAuthority, FileSetProject, ImmutableTreeIdentity,
    Project, ProjectCoverage, ProjectViewStamp, SharedWorkspaceFileListing, WorkspaceFileOmission,
    WorkspaceFileOmissionReason,
};
use brokk_bifrost_core::analyzer::project_reads::{
    ProjectReadSlot, PublishedInventoryReads, capture_exact_path_inventory_reads,
    capture_published_inventory_reads, replay_published_inventory_reads,
};
use brokk_bifrost_core::analyzer::tree_identity::{
    HostExternalContext, LogicalRepoId, TreeLogicalRoot, TreeOid, TreeScope,
};
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, RefusalCause, RetainedBytes, RetentionBudget,
};
use git2::{FileMode, ObjectType, Oid, Repository};

use crate::analyzer::tree_sitter_analyzer::RevisionBlobIdentities;
use crate::analyzer::workspace::{
    SharedAnalyzerCache, WorkspaceAnalyzer, WorkspaceProjectionLease,
};

const MAX_TREE_DEPTH: usize = 256;

/// Return the case-fold plus NFD key bounded images use for collision checks.
pub fn folded_path_key(path: &str) -> String {
    brokk_bifrost_rust::cargo_routes::rust_omission_path_key(path)
}

#[cfg(test)]
std::thread_local! {
    static FULL_BLOB_MATERIALIZATION_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FOLDED_INDEX_WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    static CONTENDED_BATCH_WORK: std::cell::Cell<(usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0)) };
}

#[cfg(test)]
fn note_full_blob_materialization() {
    FULL_BLOB_MATERIALIZATION_COUNT.with(|count| count.set(count.get() + 1));
}

/// Workspace configuration documents resolved from the full pinned tree even
/// when a `TreeScope::Subset` excludes them from source admission (#16501).
const PINNED_CONFIG_DOCUMENT_PATHS: &[&str] =
    &[".bifrost/packs.json", ".bifrost/jvm-toolchains.json"];

fn is_pinned_config_document_path(rel_path: &Path) -> bool {
    matches!(
        revision_coordinate(rel_path),
        RevisionCoordinate::Exact(slash)
            if PINNED_CONFIG_DOCUMENT_PATHS.contains(&slash.as_str())
    )
}

fn collect_pinned_config_blobs(
    tree: &git2::Tree<'_>,
    inventory: &RevisionPathInventory,
    capture_omissions: &BTreeSet<PathBuf>,
) -> BTreeMap<String, Oid> {
    let mut pinned = BTreeMap::new();
    for &rel in PINNED_CONFIG_DOCUMENT_PATHS {
        let rel_path = Path::new(rel);
        if inventory
            .uncertain
            .iter()
            .any(|path| path.as_os_str().is_empty() || rel_path.starts_with(path))
            || capture_omissions
                .iter()
                .any(|path| path.as_os_str().is_empty() || rel_path.starts_with(path))
        {
            continue;
        }
        let Ok(entry) = tree.get_path(rel_path) else {
            continue;
        };
        if entry.kind() == Some(ObjectType::Blob) && is_regular_file_mode(entry.filemode()) {
            pinned.insert(rel.to_owned(), entry.id());
        }
    }
    pinned
}

type TreeWalkInventory = (
    RevisionPathInventory,
    BTreeMap<PathBuf, Oid>,
    Vec<WorkspaceFileOmission>,
    Vec<String>,
);

fn non_utf8_omission_parents(omissions: &[WorkspaceFileOmission]) -> BTreeSet<String> {
    omissions
        .iter()
        .filter(|omission| {
            omission.path.to_str().is_none()
                || omission.reason == WorkspaceFileOmissionReason::NonUtf8GitPath
        })
        .filter_map(|omission| {
            let path = if omission.path.to_str().is_some() {
                omission.path.as_path()
            } else {
                omission
                    .path
                    .ancestors()
                    .find(|ancestor| ancestor.to_str().is_some())?
            };
            Some(brokk_bifrost_core::path_utils::workspace_relative_slash_path(path))
        })
        .collect()
}

/// The final members of `files`: analyzer-owned coordinates are already
/// removed, so this is the exact set the image admits and serves.
fn visible_paths(files: &FileSetProject) -> std::io::Result<BTreeSet<PathBuf>> {
    Ok(files
        .all_files()?
        .into_iter()
        .map(|file| file.rel_path().to_path_buf())
        .collect())
}

/// An immutable selected view's folded membership and the inventory read that
/// produced it. A failed listing cannot certify absence.
struct FoldedVisibleIndex {
    paths: std::collections::HashSet<String>,
    receipt: PublishedInventoryReads,
    receipt_root_bytes: usize,
}

impl RetainedBytes for FoldedVisibleIndex {
    fn retained_bytes(&self) -> usize {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::allocated();
        heap.hash_set(&self.paths);
        for path in &self.paths {
            heap.add_allocation(path.capacity());
        }
        // One inventory read owns a small vector and one root path. The fixed
        // allowance covers the receipt and vector/control allocations.
        std::mem::size_of::<Self>()
            .saturating_add(heap.total())
            .saturating_add(1024)
            .saturating_add(self.receipt_root_bytes)
    }
}

struct FoldedIndexRegion {
    entries: BudgetRegion<u8, FoldedVisibleIndex>,
    budget: RetentionBudget,
    // Oversized immutable values cannot fit; transient pressure gets periodic retries.
    point_oversized: AtomicBool,
    point_retry: AtomicUsize,
    retired: AtomicBool,
    filling: AtomicBool,
    #[cfg(test)]
    fill_count: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    fill_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[derive(Default)]
enum FoldedOwnerState {
    #[default]
    Empty,
    Single(Weak<FoldedIndexRegion>),
    Disabled,
}

struct FoldedFillGuard<'a>(&'a AtomicBool);
impl Drop for FoldedFillGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
impl FoldedIndexRegion {
    // Do not wait: a project-read callback can re-enter on this or another
    // thread. Contenders use the old scan without allocating another index.
    fn try_fill(&self) -> Option<FoldedFillGuard<'_>> {
        if self.retired.load(Ordering::SeqCst) {
            return None;
        }
        self.filling
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(FoldedFillGuard(&self.filling))
    }
    fn admit(&self, index: FoldedVisibleIndex) -> BudgetedValue<FoldedVisibleIndex> {
        if self.retired.load(Ordering::SeqCst) {
            return BudgetedValue::request_only(index);
        }
        let value = self.entries.insert(0, index);
        // The total order pairs this post-insert check with retirement's
        // store: whichever wins, a later invalidation removes the entry.
        if self.retired.load(Ordering::SeqCst) {
            self.entries.invalidate_all();
        }
        value
    }
    fn note_admission(&self, value: &BudgetedValue<FoldedVisibleIndex>) {
        match value {
            BudgetedValue::RequestOwned {
                cause: RefusalCause::Oversized | RefusalCause::WeightOverflow,
                ..
            } => {
                self.point_oversized.store(true, Ordering::Relaxed);
            }
            BudgetedValue::RequestOwned {
                cause: RefusalCause::NoCapacity,
                ..
            } => {
                self.point_retry.store(32, Ordering::Relaxed);
            }
            BudgetedValue::Retained(_) => {
                self.point_retry.store(0, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    fn retry_due(&self) -> bool {
        self.point_retry
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_err()
    }
    #[cfg(test)]
    fn before_fill(&self) {
        self.fill_count.fetch_add(1, Ordering::Relaxed);
        let hook = self.fill_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Apply the same coordinate validation for both the point evaluator and the
/// batch's demand-shaped collision set.
fn explicit_absence_slash_path(rel_path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str()?),
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn build_folded_visible_index(
    files: &BTreeSet<ProjectFile>,
    receipt: PublishedInventoryReads,
    root: &Path,
) -> FoldedVisibleIndex {
    let paths = files
        .iter()
        .map(|file| {
            #[cfg(test)]
            FOLDED_INDEX_WORK.with(|work| {
                let (built, queried) = work.get();
                work.set((built + 1, queried));
            });
            let slash = file.rel_path().to_string_lossy().replace('\\', "/");
            brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&slash)
        })
        .collect();
    FoldedVisibleIndex {
        paths,
        receipt,
        receipt_root_bytes: brokk_bifrost_core::allocation_size::allocation_size(
            root.as_os_str().len(),
        ),
    }
}

/// The immediate children reported by the file set and the pinned tree.
/// Construct this for each image's own selected files, including explicit
/// source views, while sharing the pinned tree evidence they inherit.
fn directory_index(
    visible: &BTreeSet<PathBuf>,
    inventory: Option<&RevisionPathInventory>,
) -> HashMap<PathBuf, HashSet<PathBuf>> {
    use brokk_bifrost_core::git_file::RevisionEntryMode as Mode;

    let mut entries: HashMap<PathBuf, HashSet<PathBuf>> = HashMap::new();
    for file in visible {
        let mut child = file.as_path();
        while let Some(parent) = child.parent() {
            if !entries
                .entry(parent.to_path_buf())
                .or_default()
                .insert(child.to_path_buf())
            {
                // The previously inserted child already installed its parents.
                break;
            }
            child = parent;
        }
    }
    if let Some(inventory) = inventory {
        for (path, mode) in &inventory.nodes {
            if matches!(
                mode,
                Mode::Directory | Mode::Symlink | Mode::Gitlink | Mode::Other(_) | Mode::Unknown(_)
            ) {
                let path = PathBuf::from(path);
                if let Some(parent) = path.parent() {
                    entries
                        .entry(parent.to_path_buf())
                        .or_default()
                        .insert(path.clone());
                }
            }
        }
    }
    entries
}

/// Whether an omission row for an entry an explicit selection did not request
/// still bears on the selected sources: it may hide source under its path, or
/// a present language could read it as a build or adopted input. Revision
/// images do not guarantee that a supplied-but-unselected input is readable
/// through their build authority: a subset has none, and an omitted input may
/// be a link the pinned object database cannot serve. Those rows stay and fail
/// closed (#17389). Rows only other languages could read are outside the
/// selected source domain.
fn unselected_omission_is_relevant(
    omission: &WorkspaceFileOmission,
    present: &BTreeSet<Language>,
) -> bool {
    brokk_bifrost_core::analyzer::project::omission_may_hide_source(omission.reason)
        || crate::analyzer::languages::omission_is_language_wide_input(omission, present)
}

fn walk_revision_tree(
    repo: &Repository,
    root: &git2::Tree<'_>,
    scope: &TreeScope,
) -> std::io::Result<TreeWalkInventory> {
    let mut nodes = BTreeMap::new();
    let mut uncertain = BTreeSet::new();
    let mut blobs = BTreeMap::new();
    let mut omissions = Vec::new();
    let mut excluded = Vec::new();
    let present: BTreeSet<Language> = match scope {
        TreeScope::Subset(paths) => paths
            .iter()
            .map(|path| brokk_bifrost_core::analyzer::common::workspace_language_for_path(path))
            .filter(|language| *language != Language::None)
            .collect(),
        TreeScope::Whole => BTreeSet::new(),
    };
    let mut stack = vec![(root.id(), PathBuf::new(), 0usize)];
    while let Some((tree_oid, parent, depth)) = stack.pop() {
        let tree = repo.find_tree(tree_oid).map_err(std::io::Error::other)?;
        for entry in tree.iter() {
            let Some(name) = entry.name() else {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: parent.clone(),
                    reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
                    bounded: None,
                });
                uncertain.insert(parent.clone());
                continue;
            };
            let Ok(component) = safe_tree_entry_name(name) else {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: parent.clone(),
                    reason: WorkspaceFileOmissionReason::WalkError,
                    bounded: None,
                });
                uncertain.insert(parent.clone());
                continue;
            };
            let path = parent.join(component);
            let slash = brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path);
            let mode =
                brokk_bifrost_core::git_file::RevisionEntryMode::from_raw(entry.filemode_raw());
            nodes.insert(slash.clone(), mode);
            if entry.kind() == Some(ObjectType::Tree) {
                if depth >= MAX_TREE_DEPTH {
                    omissions.push(WorkspaceFileOmission {
                        directory_entries: None,
                        link_target: None,
                        path: path.clone(),
                        reason: WorkspaceFileOmissionReason::WalkError,
                        bounded: None,
                    });
                    uncertain.insert(path);
                } else {
                    stack.push((entry.id(), path, depth + 1));
                }
                continue;
            }
            let mut link_target = None;
            let reason = if entry.filemode() == 0o120000 {
                let resolved = brokk_bifrost_core::gitblob::try_resolve_git_tree_link_unless(
                    repo,
                    root,
                    &slash,
                    |_, _| false,
                )
                .map_err(std::io::Error::other)?;
                use brokk_bifrost_core::link_resolution::LinkResolution;
                match resolved {
                    LinkResolution::File { target } => {
                        link_target = target;
                        WorkspaceFileOmissionReason::Symlink
                    }
                    LinkResolution::Directory { target } => {
                        link_target = target;
                        WorkspaceFileOmissionReason::SymlinkToDirectory
                    }
                    LinkResolution::Dangling => WorkspaceFileOmissionReason::DanglingSymlink,
                    LinkResolution::Unresolved => WorkspaceFileOmissionReason::UnreadableSymlink,
                }
            } else if entry.kind() == Some(ObjectType::Commit) {
                WorkspaceFileOmissionReason::Unknown
            } else if entry.kind() != Some(ObjectType::Blob)
                || !is_regular_file_mode(entry.filemode())
            {
                WorkspaceFileOmissionReason::NonRegular
            } else if matches!(scope, TreeScope::Whole)
                || matches!(scope, TreeScope::Subset(paths) if paths.contains(&path))
            {
                blobs.insert(path, entry.id());
                continue;
            } else {
                excluded.push(slash);
                let omission = WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path,
                    reason: WorkspaceFileOmissionReason::NotSupplied,
                    bounded: None,
                };
                if unselected_omission_is_relevant(&omission, &present) {
                    omissions.push(omission);
                }
                continue;
            };
            let omission = WorkspaceFileOmission {
                directory_entries: None,
                link_target,
                path,
                reason,
                bounded: None,
            };
            // A subset never selects a link, so a known-path link row is
            // outside the declared source domain unless it bears on the
            // selected sources, exactly as `RevisionImageProject::
            // for_explicit_sources` treats supplied-but-unselected known
            // paths. The selection's root `NotSelected` row covers it. Rows
            // that may hide source anywhere, and rows a present language
            // could adopt, stay, so the certified listing still fails closed
            // on every real hiding entry.
            if entry.filemode() == 0o120000
                && matches!(scope, TreeScope::Subset(_))
                && !unselected_omission_is_relevant(&omission, &present)
            {
                continue;
            }
            omissions.push(omission);
        }
    }
    Ok((
        RevisionPathInventory { nodes, uncertain },
        blobs,
        omissions,
        excluded,
    ))
}

/// Reads an immutable revision image's file bytes out of the repository's Git
/// object database.
///
/// A revision's source blobs are already stored, deduplicated, in the
/// repository the request names. Inflating all of them per request is the cost
/// this exists to remove: on a warm shared cache almost none of them is ever
/// read, since the parsed facts they would produce are already published. No
/// revision source content is copied to disk.
///
/// `git2::Repository` is `Send` but not `Sync`, so handles are pooled rather
/// than shared behind one lock: a reader borrows a handle, reads, and returns
/// it. The pool grows to the number of concurrent readers -- one per parse
/// worker at the peak -- and the lock is held only for the borrow and the
/// return, never for the object read. Libgit2's default process-wide object
/// cache is a fixed 256 MiB overhead outside RetentionBudget. We do not mutate
/// it here: git2's opts.rs documents its cache settings as unsynchronized
/// globals that must be changed before any thread is spawned.
pub struct RevisionObjectDatabase {
    git_dir: PathBuf,
    alternate_object_dirs: Vec<PathBuf>,
    idle: Mutex<Vec<Repository>>,
    idle_limit: usize,
    writable: bool,
    // Declared after the pooled handles so they close before the directory is removed.
    _owned_dir: Option<EphemeralOdbDir>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BlobReadOutcome {
    Bytes(Vec<u8>),
    TooLarge {
        actual_bytes: usize,
        limit_bytes: usize,
    },
    MissingObject(Oid),
}

impl RevisionObjectDatabase {
    /// `alternate_object_dirs` must be the same trusted set the request's own
    /// repository handle carries (`DiffRepository::alternate_object_dirs`).
    ///
    /// An immutable comparison runs against a private bare repository whose
    /// only objects are the real repository's, attached as an in-memory
    /// alternate (`open_repository`). Reopening that bare repository without
    /// the alternate produces a handle that finds no object at all, and the
    /// symptom is not an error but silence: every read fails, every file goes
    /// unparsed, and the answer is simply smaller. `probe` turns that into a
    /// failure at construction.
    pub fn new(repo: &Repository, alternate_object_dirs: &[PathBuf]) -> Self {
        Self {
            git_dir: repo.path().to_path_buf(),
            alternate_object_dirs: alternate_object_dirs.to_vec(),
            idle: Mutex::new(Vec::new()),
            idle_limit: std::thread::available_parallelism().map_or(4, |n| n.get().clamp(4, 32)),
            writable: false,
            _owned_dir: None,
        }
    }

    /// Open a bare object store; alternates are attached only to read handles.
    pub fn open_bare(
        bare_dir: PathBuf,
        alternate_object_dirs: &[PathBuf],
    ) -> std::io::Result<Self> {
        let repo = Repository::open_bare(&bare_dir).map_err(std::io::Error::other)?;
        if repo.path().join("objects/info/alternates").exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bare store must not configure persistent alternates",
            ));
        }
        let mut db = Self::new(&repo, alternate_object_dirs);
        db.writable = true;
        Ok(db)
    }

    pub fn new_ephemeral(alternate_object_dirs: &[PathBuf]) -> std::io::Result<Self> {
        let dir = EphemeralOdbDir::new("objects").map_err(std::io::Error::other)?;
        let repo = Repository::init_bare(dir.path()).map_err(std::io::Error::other)?;
        let mut db = Self::new(&repo, alternate_object_dirs);
        db.writable = true;
        db._owned_dir = Some(dir);
        Ok(db)
    }

    /// Reuse blobs already visible in alternates. Otherwise write through a
    /// fresh handle with no attached alternate backends: libgit2's write path
    /// freshens objects in every backend, including alternates.
    pub fn write_blob(&self, bytes: &[u8]) -> std::io::Result<Oid> {
        self.write_object(ObjectType::Blob, bytes)
    }

    /// Write an object only if it is absent from the complete read view.
    pub fn write_object(&self, kind: ObjectType, bytes: &[u8]) -> std::io::Result<Oid> {
        if !self.writable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "revision repository is read-only",
            ));
        }
        let oid = Oid::hash_object(kind, bytes).map_err(std::io::Error::other)?;
        let exists = self
            .with_repository(|repo| repo.odb().map(|odb| odb.exists(oid)))
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        if exists {
            return Ok(oid);
        }
        let repo = Repository::open_bare(&self.git_dir).map_err(std::io::Error::other)?;
        if repo.path().join("objects/info/alternates").exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bare store must not configure persistent alternates",
            ));
        }
        repo.odb()
            .and_then(|odb| odb.write(kind, bytes))
            .map_err(std::io::Error::other)
    }

    /// Copy the objects that are visible only through an alternate into the
    /// private store.
    ///
    /// Capture reuses the checkout's objects: a clean index resolution records
    /// the index OID, and a hash found in the alternate is not written again.
    /// Git protects only reachable objects, so `git gc --prune=now` can remove
    /// an unreferenced staged blob, a synthetic tree, or a dirty file's
    /// matching loose blob while an image is open. Retaining the objects here
    /// keeps the image readable after that prune.
    pub fn retain_privately(&self, oids: impl IntoIterator<Item = Oid>) -> std::io::Result<()> {
        if !self.writable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "revision repository is read-only",
            ));
        }
        let repo = Repository::open_bare(&self.git_dir).map_err(std::io::Error::other)?;
        if repo.path().join("objects/info/alternates").exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bare store must not configure persistent alternates",
            ));
        }
        let private = repo.odb().map_err(std::io::Error::other)?;
        let missing: Vec<Oid> = oids
            .into_iter()
            .filter(|oid| !private.exists(*oid))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        self.with_repository(|read| -> std::io::Result<()> {
            let odb = read.odb().map_err(std::io::Error::other)?;
            for oid in missing {
                let object = odb.read(oid).map_err(std::io::Error::other)?;
                #[cfg(test)]
                if object.kind() == ObjectType::Blob {
                    note_full_blob_materialization();
                }
                private
                    .write(object.kind(), object.data())
                    .map_err(std::io::Error::other)?;
            }
            Ok(())
        })
        .map_err(std::io::Error::other)?
    }

    pub fn read_blob_bounded(
        &self,
        path: &Path,
        oid: Oid,
        max_bytes: usize,
    ) -> std::io::Result<BlobReadOutcome> {
        self.with_repository(|repo| -> std::io::Result<BlobReadOutcome> {
            let odb = repo.odb().map_err(std::io::Error::other)?;
            let (size, kind) = match odb.read_header(oid) {
                Ok(header) => header,
                Err(error) if error.code() == git2::ErrorCode::NotFound => {
                    return Ok(BlobReadOutcome::MissingObject(oid));
                }
                Err(error) => {
                    return Err(std::io::Error::other(format!(
                        "{}: {error}",
                        path.display()
                    )));
                }
            };
            if kind != ObjectType::Blob {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{}: object {oid} is not a blob", path.display()),
                ));
            }
            if size > max_bytes {
                return Ok(BlobReadOutcome::TooLarge {
                    actual_bytes: size,
                    limit_bytes: max_bytes,
                });
            }
            match odb.read(oid) {
                Ok(object) => {
                    #[cfg(test)]
                    note_full_blob_materialization();
                    Ok(BlobReadOutcome::Bytes(object.data().to_vec()))
                }
                Err(error) if error.code() == git2::ErrorCode::NotFound => {
                    Ok(BlobReadOutcome::MissingObject(oid))
                }
                Err(error) => Err(std::io::Error::other(format!(
                    "{}: {error}",
                    path.display()
                ))),
            }
        })
        .map_err(std::io::Error::other)?
    }

    /// Read one of the image's own blobs, so a handle that cannot see the
    /// revision's objects is reported here rather than as missing analysis.
    pub fn probe(&self, oid: Oid) -> Result<(), String> {
        self.read_blob(Path::new("<revision object probe>"), oid)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    /// Read one admitted blob of the revision. Every failure is operational
    /// (`ErrorKind::Other`) and carries the typed `RevisionOdbError` with the
    /// operation, the path and the original cause: a missing object for a
    /// known member is unavailable, never "no such file".
    fn read_blob(&self, path: &Path, oid: Oid) -> std::io::Result<Vec<u8>> {
        self.with_repository(|repo| {
            let odb =
                repo.odb()
                    .map_err(|cause| brokk_bifrost_core::git_file::RevisionOdbError {
                        operation: "open revision object database",
                        path: path.to_path_buf(),
                        cause,
                    })?;
            let object =
                odb.read(oid)
                    .map_err(|cause| brokk_bifrost_core::git_file::RevisionOdbError {
                        operation: "read revision blob",
                        path: path.to_path_buf(),
                        cause,
                    })?;
            #[cfg(test)]
            if object.kind() == ObjectType::Blob {
                note_full_blob_materialization();
            }
            Ok::<_, brokk_bifrost_core::git_file::RevisionOdbError>(object.data().to_vec())
        })
        .map_err(|error| std::io::Error::other(format!("{}: {error}", path.display())))?
        .map_err(std::io::Error::other)
    }

    /// Run `read` on a handle borrowed from the pool, and return the handle.
    /// The lock is held only for the borrow and the return, never for `read`.
    pub fn with_repository<T>(&self, read: impl FnOnce(&Repository) -> T) -> Result<T, String> {
        let repo = match self
            .idle
            .lock()
            .expect("revision object database mutex poisoned")
            .pop()
        {
            Some(repo) => repo,
            None => self.open()?,
        };
        let result = read(&repo);
        let mut idle = self
            .idle
            .lock()
            .expect("revision object database mutex poisoned");
        if idle.len() < self.idle_limit {
            idle.push(repo);
        }
        Ok(result)
    }

    fn open(&self) -> Result<Repository, String> {
        let repo = Repository::open(&self.git_dir).map_err(|error| {
            format!(
                "unable to reopen repository {}: {error}",
                self.git_dir.display()
            )
        })?;
        if !self.alternate_object_dirs.is_empty() {
            let odb = repo
                .odb()
                .map_err(|error| format!("unable to open revision object database: {error}"))?;
            for directory in &self.alternate_object_dirs {
                let path = directory.to_str().ok_or_else(|| {
                    format!(
                        "trusted Git object directory {} is not valid UTF-8",
                        directory.display()
                    )
                })?;
                odb.add_disk_alternate(path).map_err(|error| {
                    format!("unable to trust Git object directory {path}: {error}")
                })?;
            }
        }
        Ok(repo)
    }
}

/// The pinned path evidence of one immutable revision tree: every entry's
/// exact Git path (slash-separated) and original mode, with tree-only
/// directories, symlinks, gitlinks and opaque entries retained.
pub struct RevisionPathInventory {
    nodes: BTreeMap<String, brokk_bifrost_core::git_file::RevisionEntryMode>,
    uncertain: BTreeSet<PathBuf>,
}

/// One answer of the shared revision path decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RevisionPathVerdict {
    /// An admitted file of the image, or an admitted frozen overlay file,
    /// served by its matching pinned snapshot.
    File,
    /// A tree or admitted directory.
    Directory,
    /// A Git symlink at the path or as one of its prefixes.
    Refused,
    /// A nonregular leaf, terminal for a file literal.
    Other,
    /// A gitlink, opaque or unknown subtree, unsupported admission, or an
    /// unmaterialized regular path of a bounded view.
    Indeterminate,
    /// Known absence, or an explicit frozen overlay deletion.
    Absent,
}

impl RevisionPathVerdict {
    fn kind(self) -> brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        match self {
            Self::File => WorkspacePathKind::File,
            Self::Directory => WorkspacePathKind::Directory,
            Self::Refused => WorkspacePathKind::Refused,
            Self::Other => WorkspacePathKind::Other,
            Self::Indeterminate => WorkspacePathKind::Indeterminate,
            Self::Absent => WorkspacePathKind::Absent,
        }
    }
}

/// A workspace-relative coordinate as exact Git components.
enum RevisionCoordinate {
    /// Slash-separated exact components; empty for the image root.
    Exact(String),
    /// An escape or anchor component; refused.
    Refused,
    /// Bytes that cannot name Git entries exactly.
    Opaque,
}

fn revision_coordinate(rel: &Path) -> RevisionCoordinate {
    let mut slash = String::new();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let Some(part) = part.to_str() else {
                    return RevisionCoordinate::Opaque;
                };
                if !slash.is_empty() {
                    slash.push('/');
                }
                slash.push_str(part);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return RevisionCoordinate::Refused;
            }
        }
    }
    RevisionCoordinate::Exact(slash)
}

/// A typed refusal for a coordinate the pinned revision view does not serve.
fn revision_refusal(rel_path: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        brokk_bifrost_core::contained_read::ContainedReadRefusal {
            rel_path: rel_path.to_path_buf(),
            cause: brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
        },
    )
}

/// Whether any strict ancestor of `slash` is a member of `set`.
fn has_strict_ancestor(set: &BTreeSet<String>, slash: &str) -> bool {
    let mut cursor = slash;
    while let Some((parent, _)) = cursor.rsplit_once('/') {
        if set.contains(parent) {
            return true;
        }
        cursor = parent;
    }
    false
}

/// Whether any member of `admitted` or `overlay` lies strictly below `slash`.
fn has_admitted_below(
    admitted: &BTreeSet<String>,
    overlay: &BTreeSet<String>,
    slash: &str,
) -> bool {
    let below = format!("{slash}/");
    let has_below = |set: &BTreeSet<String>| {
        set.range(below.clone()..)
            .next()
            .is_some_and(|path| path.starts_with(&below))
    };
    has_below(admitted) || has_below(overlay)
}

/// Point lookup against the pinned tree of a bounded image.
#[derive(Clone)]
struct BoundedPointLookup {
    objects: Arc<RevisionObjectDatabase>,
    tree: Oid,
}

/// The shared in-memory revision path decision of a [`RevisionImageProject`]:
/// pinned tree entries (path and mode), the view's admission and omission
/// evidence, and any frozen target overlay.
///
/// Precedence is frozen overlay deletion or replacement, then admitted
/// membership, then pinned mode or omission evidence, with a bounded point
/// tree lookup before an indeterminate answer when the tree is readable.
#[derive(Clone)]
struct RevisionPathAuthority {
    /// Whole-tree evidence; `None` for a bounded image.
    inventory: Option<Arc<RevisionPathInventory>>,
    /// The image's admitted files, slash-separated.
    admitted: BTreeSet<String>,
    /// The image root, for probing the blob inventory with an exact file.
    root: PathBuf,
    /// The image's blob identities: explicit admission evidence beyond the
    /// file set, naming every file the image serves from the object database
    /// (admitted configuration and build blobs included). A tree entry the
    /// image does not admit is in neither and stays indeterminate.
    blob_ids: Arc<RevisionBlobIdentities>,
    /// The frozen target overlay, both empty for a commit endpoint.
    overlay_present: BTreeSet<String>,
    overlay_absent: BTreeSet<String>,
    bounded: Option<BoundedPointLookup>,
    subset: bool,
    capture_omissions: BTreeSet<PathBuf>,
    /// Folded keys of the regular files a `TreeScope::Subset` excluded. A
    /// probe at or under one of them may name that file.
    subset_omitted_keys: HashSet<String>,
    /// Folded keys of the directories above those files. A probe equal to one
    /// may name that directory; a probe below it names a sibling the tree
    /// still decides.
    subset_omitted_dir_keys: HashSet<String>,
    /// Regular `.bifrost/*` configuration documents present in the full pinned
    /// tree, readable independently of `TreeScope::Subset` source admission.
    pinned_config_paths: BTreeSet<String>,
}

impl RevisionPathAuthority {
    fn new(
        files: &[PathBuf],
        omissions: &[WorkspaceFileOmission],
        inventory: Option<Arc<RevisionPathInventory>>,
        root: PathBuf,
        blob_ids: &Arc<RevisionBlobIdentities>,
        objects: &Arc<RevisionObjectDatabase>,
    ) -> Self {
        let admitted: BTreeSet<String> = files
            .iter()
            .map(|path| brokk_bifrost_core::path_utils::workspace_relative_slash_path(path))
            .collect();
        let mut overlay_present = BTreeSet::new();
        let mut overlay_absent = BTreeSet::new();
        let mut bounded = None;
        for omission in omissions {
            let Some(record) = omission.bounded.as_ref() else {
                continue;
            };
            overlay_present.extend(record.overlay_present().iter().cloned());
            overlay_absent.extend(record.overlay_absent().iter().cloned());
            bounded = Some(BoundedPointLookup {
                objects: Arc::clone(objects),
                tree: record.tree(),
            });
        }
        // A replacement file blocks traversal of base descendants, so the
        // overlay cannot hold a file and its own descendant at once.
        debug_assert!(
            !overlay_present
                .iter()
                .any(|path| has_strict_ancestor(&overlay_present, path)),
            "contradictory frozen overlay file/descendant entries"
        );
        Self {
            inventory,
            admitted,
            root,
            blob_ids: Arc::clone(blob_ids),
            overlay_present,
            overlay_absent,
            bounded,
            subset: false,
            capture_omissions: BTreeSet::new(),
            subset_omitted_keys: HashSet::new(),
            subset_omitted_dir_keys: HashSet::new(),
            pinned_config_paths: BTreeSet::new(),
        }
    }

    /// Whether the image explicitly admits `slash`: a member of the file set
    /// or of its blob identities (admitted configuration and build blobs
    /// included). A tree entry the image does not admit names nothing it can
    /// serve.
    fn is_admitted(&self, slash: &str) -> bool {
        if self.admitted.contains(slash) || self.pinned_config_paths.contains(slash) {
            return true;
        }
        let file = ProjectFile::new(self.root.clone(), PathBuf::from(slash));
        self.blob_ids.oid_for(&file).is_some()
    }

    /// The view answer for one workspace-relative coordinate, or the typed
    /// listing failure of a bounded point lookup. Callers without an error
    /// channel map the failure to `Indeterminate`.
    fn decide(
        &self,
        rel: &Path,
    ) -> Result<RevisionPathVerdict, brokk_bifrost_core::analyzer::project::ListingUnknown> {
        let slash = match revision_coordinate(rel) {
            RevisionCoordinate::Exact(slash) => slash,
            RevisionCoordinate::Refused => return Ok(RevisionPathVerdict::Refused),
            RevisionCoordinate::Opaque => return Ok(RevisionPathVerdict::Indeterminate),
        };
        if slash.is_empty() {
            return Ok(RevisionPathVerdict::Directory);
        }
        if self
            .capture_omissions
            .iter()
            .any(|omitted| omitted.as_os_str().is_empty() || Path::new(&slash).starts_with(omitted))
        {
            return Ok(RevisionPathVerdict::Indeterminate);
        }
        // A frozen overlay deletion shadows the whole subtree.
        let mut cursor = slash.as_str();
        loop {
            if self.overlay_absent.contains(cursor) {
                return Ok(RevisionPathVerdict::Absent);
            }
            let Some((parent, _)) = cursor.rsplit_once('/') else {
                break;
            };
            cursor = parent;
        }
        // A frozen overlay replacement is an admitted file, blocks traversal
        // of base descendants, and supplies directory prefix evidence.
        if self.overlay_present.contains(&slash) {
            return Ok(RevisionPathVerdict::File);
        }
        if has_strict_ancestor(&self.overlay_present, &slash) {
            return Ok(RevisionPathVerdict::Absent);
        }
        // Admitted membership. A known omitted regular file never becomes an
        // exact hit because a sibling export wrote it: admission is the file
        // set or the blob identities, nothing else.
        if self.is_admitted(&slash) {
            return Ok(RevisionPathVerdict::File);
        }
        // Tree or admitted directory evidence. A directory containing an
        // admitted file is itself admitted; pinned tree evidence below covers
        // the rest.
        if has_admitted_below(&self.admitted, &self.overlay_present, &slash) {
            return Ok(RevisionPathVerdict::Directory);
        }
        // Pinned mode or omission evidence.
        match &self.inventory {
            Some(inventory) => {
                let verdict = inventory.decide(&slash);
                if self.subset
                    && verdict == RevisionPathVerdict::Indeterminate
                    && matches!(
                        inventory.nodes.get(&slash),
                        Some(
                            brokk_bifrost_core::git_file::RevisionEntryMode::Regular
                                | brokk_bifrost_core::git_file::RevisionEntryMode::Executable
                        )
                    )
                {
                    Ok(RevisionPathVerdict::Absent)
                } else {
                    Ok(verdict)
                }
            }
            None => match &self.bounded {
                Some(lookup) => {
                    let entry = bounded_listing::lookup_exact_tree(
                        &lookup.objects,
                        lookup.tree,
                        |path| self.overlay_absent.contains(path),
                        &slash,
                    )?;
                    Ok(match entry {
                        // An unmaterialized regular path of a bounded view is
                        // unavailable, never absent.
                        bounded_listing::ExactTreeEntry::File => RevisionPathVerdict::Indeterminate,
                        bounded_listing::ExactTreeEntry::Directory => {
                            RevisionPathVerdict::Directory
                        }
                        bounded_listing::ExactTreeEntry::Symlink => RevisionPathVerdict::Refused,
                        bounded_listing::ExactTreeEntry::NonRegular => RevisionPathVerdict::Other,
                        bounded_listing::ExactTreeEntry::Opaque => {
                            RevisionPathVerdict::Indeterminate
                        }
                        bounded_listing::ExactTreeEntry::Absent => RevisionPathVerdict::Absent,
                    })
                }
                None => Ok(RevisionPathVerdict::Indeterminate),
            },
        }
    }

    /// The unrecorded kind answer: a bounded lookup failure is indeterminate.
    fn kind_of(
        &self,
        rel: &Path,
    ) -> brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        self.decide(rel)
            .map_or(WorkspacePathKind::Indeterminate, RevisionPathVerdict::kind)
    }
}

impl RevisionPathInventory {
    /// Whether any entry of the pinned tree is a gitlink. Its listing
    /// completeness is then a function of the live checkout, not of the tree.
    pub fn has_gitlink(&self) -> bool {
        self.nodes.values().any(|mode| {
            matches!(
                mode,
                brokk_bifrost_core::git_file::RevisionEntryMode::Gitlink
            )
        })
    }

    pub fn from_tree_oid(
        objects: &RevisionObjectDatabase,
        tree_oid: TreeOid,
        scope: &TreeScope,
    ) -> std::io::Result<TreeWalkInventory> {
        objects
            .with_repository(|repo| {
                let tree = repo
                    .find_tree(tree_oid.into())
                    .map_err(std::io::Error::other)?;
                walk_revision_tree(repo, &tree, scope)
            })
            .map_err(std::io::Error::other)?
    }

    /// The pinned-tree answer for one exact slash coordinate in a whole-tree
    /// inventory. Prefix evidence dominates: a symlink prefix refuses, a file
    /// prefix means absence, and a missing entry in a complete inventory is
    /// known absence.
    fn decide(&self, slash: &str) -> RevisionPathVerdict {
        use brokk_bifrost_core::git_file::RevisionEntryMode as Mode;
        let mut prefix = String::new();
        for part in slash.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let leaf = prefix.len() == slash.len();
            match self.nodes.get(prefix.as_str()) {
                None => {
                    if self.uncertain.iter().any(|path| {
                        path.as_os_str().is_empty() || Path::new(slash).starts_with(path)
                    }) {
                        return RevisionPathVerdict::Indeterminate;
                    }
                    return RevisionPathVerdict::Absent;
                }
                Some(Mode::Directory) => {
                    if leaf {
                        return RevisionPathVerdict::Directory;
                    }
                }
                Some(Mode::Symlink) => return RevisionPathVerdict::Refused,
                Some(Mode::Gitlink | Mode::Unknown(_)) => {
                    return RevisionPathVerdict::Indeterminate;
                }
                Some(Mode::Regular | Mode::Executable) => {
                    return if leaf {
                        // A regular member the image did not admit is
                        // unavailable, never absent.
                        RevisionPathVerdict::Indeterminate
                    } else {
                        RevisionPathVerdict::Absent
                    };
                }
                Some(Mode::Other(_)) => {
                    return if leaf {
                        RevisionPathVerdict::Other
                    } else {
                        RevisionPathVerdict::Indeterminate
                    };
                }
            }
        }
        RevisionPathVerdict::Absent
    }
}

/// The [`Project`] an immutable revision image is analyzed through.
///
/// It names every analyzer-visible file of the image, exactly as the plain
/// file set does, so absence still means absence and `analyzed_files` is
/// complete. Every admitted file's bytes are served from the repository's
/// object database; no revision source is materialized on disk. Every path
/// answer comes from the pinned [`RevisionPathAuthority`], never from the live
/// checkout.
pub struct RevisionImageProject {
    configuration_listing_certified: bool,
    tree_oid: TreeOid,
    view_stamp: brokk_bifrost_core::analyzer::project::ProjectViewStamp,
    project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot,
    paths: RevisionPathAuthority,
    files: FileSetProject,
    folded_visible_paths: Mutex<FoldedOwnerState>,
    exact_absence_authority: ExactAbsenceAuthority,
    directory_entries: HashMap<PathBuf, HashSet<PathBuf>>,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    non_utf8_omission_parents: Arc<BTreeSet<String>>,
    objects: Arc<RevisionObjectDatabase>,
    object_blobs: Arc<RevisionBlobIdentities>,
    pinned_config_blobs: BTreeMap<String, Oid>,
    coverage: ProjectCoverage,
    explicit_persistence_root: Option<PathBuf>,
    host_external: HostExternalContext,
    tree_scope: Option<TreeScope>,
    tree_selection_marker: bool,
    missing_revision_build_authority: bool,
    /// The revision's own `.bifrostignore` rules, compiled on first use. The
    /// head applies the working tree's rules to its analyzable file set, so a
    /// revision analyzed for comparison against it must apply its own, or every
    /// finding in an ignored file looks repaired.
    explicit_build: Option<(Arc<RevisionImageProject>, BTreeSet<ProjectFile>)>,
    bifrost_ignore: OnceLock<
        Result<BifrostIgnoreMatcher, brokk_bifrost_core::analyzer::project::IgnoreObservationError>,
    >,
}

impl Project for RevisionImageProject {
    fn configuration_listing_omissions_complete(&self) -> bool {
        brokk_bifrost_core::analyzer::project_reads::record_omission_certification(
            self.as_project(),
            self.configuration_listing_certified,
        );
        self.configuration_listing_certified
    }
    fn adopt_retention_budget(&self, budget: &RetentionBudget) -> Option<Arc<dyn Send + Sync>> {
        let (answer, retire) = {
            let mut slot = self
                .folded_visible_paths
                .lock()
                .expect("folded index budget poisoned");
            let previous = match &*slot {
                FoldedOwnerState::Disabled => return None,
                FoldedOwnerState::Single(previous) => previous.upgrade(),
                FoldedOwnerState::Empty => None,
            };
            if let Some(old) = previous {
                if old.budget.ptr_eq(budget) {
                    (Some(old), None)
                } else {
                    // The same project can be captured by two analyzers, but
                    // its probes do not name which budget owns the reader.
                    old.retired.store(true, Ordering::SeqCst);
                    *slot = FoldedOwnerState::Disabled;
                    (None, Some(old))
                }
            } else {
                let region = Arc::new(FoldedIndexRegion {
                    entries: budget.region("analysis.revision_folded_visible_paths", Some(1)),
                    budget: budget.clone(),
                    point_oversized: AtomicBool::new(false),
                    point_retry: AtomicUsize::new(0),
                    retired: AtomicBool::new(false),
                    filling: AtomicBool::new(false),
                    #[cfg(test)]
                    fill_count: std::sync::atomic::AtomicUsize::new(0),
                    #[cfg(test)]
                    fill_hook: Mutex::new(None),
                });
                *slot = FoldedOwnerState::Single(Arc::downgrade(&region));
                (Some(region), None)
            }
        };
        // Destruction and budget eviction can call back into project code.
        if let Some(region) = retire {
            region.entries.invalidate_all();
        }
        answer.map(|region| region as Arc<dyn Send + Sync>)
    }

    fn exact_absence_authority(&self) -> Option<ExactAbsenceAuthority> {
        Some(self.exact_absence_authority.clone())
    }

    fn host_external_context(&self) -> Option<&HostExternalContext> {
        Some(&self.host_external)
    }

    fn selected_configuration_lists_path(&self, path: &Path) -> bool {
        matches!(
            self.paths.kind_of(path),
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File
        )
    }

    fn build_authority(&self) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
        if self.missing_revision_build_authority {
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        } else if let Some((project, inventory)) = &self.explicit_build {
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Full {
                project: project.as_ref(),
                inventory: Some(inventory),
            }
        } else if matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            self.files.build_authority()
        } else {
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::Current
        }
    }

    /// An explicit build projects a subset of the revision tree, and its
    /// selected absence converts a present revision path into `Absent`. Only
    /// the revision tree itself can prove absence for that projection; the
    /// current disk says nothing about it.
    fn is_live_sources_subset(&self) -> bool {
        self.explicit_build.is_some()
    }

    fn retained_ignore_observation(
        &self,
    ) -> brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation {
        use brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation;
        if self.explicit_build.is_some() {
            return RetainedIgnoreObservation::NoIgnoreInputs;
        }
        if matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            return self.files.retained_ignore_observation();
        }
        match self.bifrost_ignore.get() {
            None => RetainedIgnoreObservation::NotListed,
            Some(Ok(_)) => RetainedIgnoreObservation::Ok,
            Some(Err(cause)) => RetainedIgnoreObservation::Failed(cause.clone()),
        }
    }

    fn listing_ignore_inputs_verified(
        &self,
        _listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> bool {
        // The file set and ignore rules are pinned to one immutable revision.
        true
    }

    fn view_stamp(&self) -> Option<brokk_bifrost_core::analyzer::project::ProjectViewStamp> {
        Some(self.view_stamp.clone())
    }

    fn revision_blob_oid(&self, file: &ProjectFile) -> Option<Oid> {
        self.object_blobs.oid_for(file)
    }

    fn revision_blob_size_bytes(&self, file: &ProjectFile) -> std::io::Result<Option<u64>> {
        let Some(oid) = self.revision_blob_oid(file) else {
            return Ok(None);
        };
        self.objects
            .with_repository(|repo| {
                let odb = repo.odb().map_err(std::io::Error::other)?;
                let (size, kind) = odb.read_header(oid).map_err(std::io::Error::other)?;
                if kind != ObjectType::Blob {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "revision source {} is not a blob",
                            file.rel_path().display()
                        ),
                    ));
                }
                Ok(u64::try_from(size).expect("Git blob sizes fit in u64"))
            })
            .map_err(std::io::Error::other)?
            .map(Some)
    }

    fn coverage(&self) -> brokk_bifrost_core::analyzer::project::ProjectCoverage {
        if self.explicit_build.is_some() {
            return self.files.coverage();
        }
        self.coverage
    }

    fn ignore_rules_digest(&self) -> std::io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        if matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            return self.files.ignore_rules_digest();
        }
        Ok(self.bifrost_ignore()?.rules_digest())
    }
    fn project_read_slot(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(
        &self,
        capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    ) -> bool {
        self.files.install_read_recorder(capability.clone());
        self.project_reads.install(capability);
        true
    }
    fn root(&self) -> &Path {
        self.files.root()
    }

    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.files.analyzer_languages())
    }

    fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let files = self.files.all_files()?;
        if self.explicit_build.is_none() && !matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            self.bifrost_ignore()?;
        }
        Ok(files)
    }

    /// The file set's entries plus the tree's other children (symlinks,
    /// gitlinks, directories with no listed file), as a disk listing reports omitted entries too: a symlink
    /// among a directory's members is never invisible to a caller that checks
    /// every child.
    fn directory_entries(&self, parent: &Path) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), parent));
        Ok(self
            .indexed_directory(parent)?
            .into_iter()
            .flatten()
            .map(|path| ProjectFile::new(self.root(), path))
            .collect())
    }

    fn has_exact_directory_entry(&self, file: &ProjectFile) -> std::io::Result<bool> {
        let parent = file.rel_path().parent().expect("file parent");
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), parent));
        let entries = self.indexed_directory(parent)?;
        Ok(file.root() == self.root()
            && entries.is_some_and(|entries| entries.contains(file.rel_path())))
    }

    fn all_files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        // all_files also publishes the applicable ignore-rule receipt.
        let files = self.all_files()?;
        brokk_bifrost_core::analyzer::project_reads::publish_omission_evidence(
            self.configuration_listing_certified,
            Arc::clone(&self.omissions),
            None,
        );
        Ok(
            brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::new(files),
                Arc::clone(&self.omissions),
            ),
        )
    }

    /// The revision's analyzable files, less what its own `.bifrostignore`
    /// excludes, exactly as the working tree's project answers.
    fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        let files = self.files.analyzable_files(language)?;
        if self.explicit_build.is_some() || matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            return Ok(files);
        }
        let ignore = self.bifrost_ignore()?;
        Ok(files
            .into_iter()
            .filter(|file| !ignore.is_ignored(file))
            .collect())
    }

    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        let files = self.files.analyzable_files_from(files, language)?;
        if self.explicit_build.is_some() || matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            return Ok(files);
        }
        let ignore = self.bifrost_ignore()?;
        Ok(files
            .into_iter()
            .filter(|file| !ignore.is_ignored(file))
            .collect())
    }

    fn is_bifrostignored(
        &self,
        rel_path: &Path,
    ) -> Result<bool, brokk_bifrost_core::analyzer::project::IgnoreObservationError> {
        if self.explicit_build.is_some() {
            return Ok(false);
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        if matches!(self.tree_scope, Some(TreeScope::Subset(_))) {
            return self.files.is_bifrostignored(rel_path);
        }
        self.bifrost_ignore()
            .map(|ignore| ignore.is_ignored_path(rel_path))
            .map_err(|cause| {
                brokk_bifrost_core::analyzer::project::IgnoreObservationError::new(
                    self.root().join(rel_path),
                    brokk_bifrost_core::analyzer::project::IgnoreObservationOperation::Matcher,
                    cause,
                )
            })
    }

    fn probe_selected_path_absence(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::SelectedPathAbsence {
        use brokk_bifrost_core::analyzer::project::{ProjectPathAbsence, SelectedPathAbsence};
        if let Some((build_project, _)) = &self.explicit_build {
            if self.files.file_by_rel_path(rel_path).is_some() {
                return SelectedPathAbsence::Present;
            }
            return match build_project.probe_selected_path_absence(rel_path) {
                SelectedPathAbsence::Present => SelectedPathAbsence::Absent,
                other => other,
            };
        }
        if self.files.file_by_rel_path(rel_path).is_some() {
            SelectedPathAbsence::Present
        } else if self.probe_exact_path_absence(rel_path) == ProjectPathAbsence::ProvenAbsent {
            SelectedPathAbsence::Absent
        } else {
            SelectedPathAbsence::Unknown
        }
    }

    /// Immutable `RevisionImage::Snapshot` endpoints only (constructed from a
    /// `git2::Tree` with `WorktreeOverlay::default()`, where every committed
    /// entry is in the tree regardless of `.gitignore`). Working-tree endpoints
    /// (`RevisionImage::Worktree`) use `FileSetProject::with_live_delegate` and
    /// delegate to `FilesystemProject::probe_exact_path_absence`.
    fn probe_exact_path_absence(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        if rel_path.as_os_str().is_empty() || rel_path.components().any(|component| !matches!(component, Component::Normal(part) if part.to_str().is_some())) {
            return ProjectPathAbsence::PresentOrUnproven;
        }
        match self.is_bifrostignored(rel_path) {
            Ok(false) => self.probe_explicit_path_absence(rel_path),
            Ok(true) | Err(_) => ProjectPathAbsence::PresentOrUnproven,
        }
    }

    fn probe_exact_path_absence_in_window(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        if self
            .exact_absence_authority()
            .is_none_or(|authority| !authority.is_live())
        {
            return self.probe_exact_path_absence(rel_path);
        }
        if explicit_absence_slash_path(rel_path).is_none() {
            return ProjectPathAbsence::PresentOrUnproven;
        }
        match self.is_bifrostignored(rel_path) {
            Ok(false) => self.probe_explicit_path_absence_impl(rel_path, true),
            Ok(true) | Err(_) => ProjectPathAbsence::PresentOrUnproven,
        }
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        self.lookup_literal(rel_path).0
    }

    fn observe_rel_path(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project_reads::PathObservation {
        if self.explicit_build.is_some() && !is_pinned_config_document_path(rel_path) {
            return self.files.observe_rel_path(rel_path);
        }
        brokk_bifrost_core::analyzer::project_reads::PathObservation {
            workspace_rel: rel_path.to_owned(),
            // Immutable evidence has no live checkout spelling to report.
            observed_root: None,
            kind: self.paths.kind_of(rel_path),
        }
    }

    fn observe_absolute_path(
        &self,
        absolute: &Path,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project_reads::PathObservation> {
        if self.explicit_build.is_some()
            && !absolute
                .strip_prefix(self.root())
                .is_ok_and(is_pinned_config_document_path)
        {
            return self.files.observe_absolute_path(absolute);
        }
        let rel = absolute
            .strip_prefix(self.root())
            .map_err(|_| revision_refusal(absolute))?;
        let kind = self
            .paths
            .decide(rel)
            .map_err(|unknown| std::io::Error::other(unknown.reason))?
            .kind();
        Ok(
            brokk_bifrost_core::analyzer::project_reads::PathObservation {
                workspace_rel: rel.to_owned(),
                observed_root: None,
                kind,
            },
        )
    }

    fn path_kind(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let observed = self.observe_rel_path(rel_path);
        brokk_bifrost_core::analyzer::project_reads::publish_path_observation(
            self.root(),
            &observed,
            false,
        );
        observed.kind
    }

    fn lookup_literal(
        &self,
        rel_path: &Path,
    ) -> (
        Option<ProjectFile>,
        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    ) {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        let observed = self.observe_rel_path(rel_path);
        brokk_bifrost_core::analyzer::project_reads::publish_path_observation(
            self.root(),
            &observed,
            false,
        );
        let file = (observed.kind
            == brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File)
            .then(|| ProjectFile::new(self.root().to_path_buf(), rel_path.to_path_buf()));
        (file, observed.kind)
    }

    fn observe_directory(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), rel_path));
        let observed = self.observe_rel_path(rel_path);
        brokk_bifrost_core::analyzer::project_reads::publish_path_observation(
            self.root(),
            &observed,
            false,
        );
        brokk_bifrost_core::analyzer::project_reads::publish_directory_kind(observed.kind);
        observed.kind
    }

    fn file_by_abs_path_allow_missing(&self, abs_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), abs_path));
        // Only an admitted file or a proven absent in-scope coordinate
        // qualifies; everything else is unavailable, not deletable-missing.
        let observed = self.observe_absolute_path(abs_path).ok()?;
        brokk_bifrost_core::analyzer::project_reads::publish_path_observation(
            self.root(),
            &observed,
            false,
        );
        matches!(
            observed.kind,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File
                | brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent
        )
        .then(|| ProjectFile::new(self.root().to_path_buf(), observed.workspace_rel))
    }

    /// A revision image has no on-disk copy of its own: every byte is served
    /// from the object database, so no physical handle is ever handed out.
    fn open_disk_file(&self, file: &ProjectFile) -> std::io::Result<std::fs::File> {
        Err(revision_refusal(&file.abs_path()))
    }

    fn read_disk_bytes(&self, file: &ProjectFile) -> std::io::Result<Vec<u8>> {
        if let Some(error) = self.admission_error(file) {
            return Err(error);
        }
        self.revision_bytes(file)
            .unwrap_or_else(|| Err(revision_refusal(file.rel_path())))
    }

    fn persistence_root(&self) -> Option<&Path> {
        self.explicit_persistence_root
            .as_deref()
            .or_else(|| self.files.persistence_root())
    }

    fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                self.tree_source_limited(file, usize::MAX)?
                    .ok_or_else(|| std::io::Error::other("source exceeds addressable size"))
            },
            |source| {
                Some(Oid::hash_object(ObjectType::Blob, source.as_bytes()).expect("hash source"))
            },
        )
    }

    fn read_source_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> std::io::Result<Option<String>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || self.tree_source_limited(file, max_bytes),
            |source| {
                source
                    .as_ref()
                    .map(|s| Oid::hash_object(ObjectType::Blob, s.as_bytes()).expect("hash source"))
            },
        )
    }

    fn read_file_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                self.read_disk_bytes(file)
                    .map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk)
            },
            |snapshot| Some(snapshot.oid()),
        )
    }

    fn read_source_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
        self.read_file_snapshot(file)?.decode()
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                self.tree_bytes_limited(file, max_bytes)?
                    .map(brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk_bytes)
                    .transpose()
            },
            |source| source.as_ref().map(|source| source.oid()),
        )
    }

    fn read_file_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || {
                Ok(self
                    .tree_bytes_limited(file, max_bytes)?
                    .map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk))
            },
            |snapshot| snapshot.as_ref().map(|snapshot| snapshot.oid()),
        )
    }
}

impl RevisionImageProject {
    fn indexed_directory(&self, parent: &Path) -> std::io::Result<Option<&HashSet<PathBuf>>> {
        if parent.to_str().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "directory path is not valid UTF-8",
            ));
        }
        let inventory_parent =
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(parent);
        if self.non_utf8_omission_parents.contains(&inventory_parent) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "directory listing is incomplete at `{inventory_parent}`: non-UTF-8 Git path"
                ),
            ));
        }
        Ok(self.directory_entries.get(parent))
    }

    /// A synthetic absolute root for one immutable revision image.
    ///
    /// The root names no directory: every byte is served from the object
    /// database. It only gives the image an unambiguous identity, so two
    /// simultaneous images of the same tree (a diff base and target, a whole
    /// and a scoped view) never share a `WorkspaceId::for_root` in the shared
    /// analyzer cache. The monotonic counter makes a repeated request in one
    /// process distinct too.
    pub fn synthetic_revision_root(label: &str, tree_oid: TreeOid) -> PathBuf {
        static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let id = format!("{label}:{tree_oid}:{}:{sequence}", std::process::id());
        TreeLogicalRoot::for_repo(&LogicalRepoId::from_explicit_id(id))
            .as_path()
            .to_path_buf()
    }

    /// Prove absence from the pinned tree for an explicitly selected path.
    /// Explicit sources override ignore rules, but not omissions, symlinks or
    /// case-fold collisions.
    pub(crate) fn unproven_explicit_paths(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        if paths.is_empty() {
            return Vec::new();
        }
        let region = self.folded_region();
        if let Some(index) = region.as_ref().and_then(|owner| owner.entries.get(&0)) {
            self.replay_folded_inventory(&index.receipt);
            return paths
                .iter()
                .filter(|path| {
                    self.probe_explicit_path_absence_with_files(path, |key| {
                        Some(Self::folded_index_contains(&index.paths, key))
                    }) != ProjectPathAbsence::ProvenAbsent
                })
                .cloned()
                .collect();
        }
        let guard = region.as_ref().and_then(|owner| owner.try_fill());
        if let (Some(owner), Some(_guard)) = (region.as_ref(), guard.as_ref()) {
            if let Some(index) = owner.entries.get(&0) {
                self.replay_folded_inventory(&index.receipt);
                return paths
                    .iter()
                    .filter(|path| {
                        self.probe_explicit_path_absence_with_files(path, |key| {
                            Some(Self::folded_index_contains(&index.paths, key))
                        }) != ProjectPathAbsence::ProvenAbsent
                    })
                    .cloned()
                    .collect();
            }
            #[cfg(test)]
            owner.before_fill();
            let (files, receipt) = capture_published_inventory_reads(|| self.files.all_files());
            let Ok(files) = files else {
                return paths.to_vec();
            };
            let index = owner.admit(build_folded_visible_index(&files, receipt, self.root()));
            owner.note_admission(&index);
            return paths
                .iter()
                .filter(|path| {
                    self.probe_explicit_path_absence_with_files(path, |key| {
                        Some(Self::folded_index_contains(&index.paths, key))
                    }) != ProjectPathAbsence::ProvenAbsent
                })
                .cloned()
                .collect();
        }
        let Ok(files) = self.files.all_files() else {
            return paths.to_vec();
        };
        if region.is_none() {
            // No shared owner: retain the original linear batch algorithm.
            let folded: std::collections::HashSet<_> = files
                .iter()
                .map(|file| {
                    let path = file.rel_path().to_string_lossy().replace('\\', "/");
                    brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&path)
                })
                .collect();
            return paths
                .iter()
                .filter(|path| {
                    self.probe_explicit_path_absence_with_files(path, |key| {
                        Some(folded.contains(key))
                    }) != ProjectPathAbsence::ProvenAbsent
                })
                .cloned()
                .collect();
        }
        // A competing or re-entrant fill owns the claim. Index only requested
        // folded keys, then scan the inventory once; this stays O(files + paths)
        // without waiting or building a second full-file index.
        let mut demanded = std::collections::HashMap::<String, bool>::new();
        for path in paths {
            #[cfg(test)]
            CONTENDED_BATCH_WORK.with(|work| {
                let (paths, files, evaluated) = work.get();
                work.set((paths + 1, files, evaluated));
            });
            if let Some(slash) = explicit_absence_slash_path(path) {
                demanded
                    .entry(brokk_bifrost_rust::cargo_routes::rust_omission_path_key(
                        &slash,
                    ))
                    .or_insert(false);
            }
        }
        for file in &files {
            #[cfg(test)]
            CONTENDED_BATCH_WORK.with(|work| {
                let (paths, files, evaluated) = work.get();
                work.set((paths, files + 1, evaluated));
            });
            let path = file.rel_path().to_string_lossy().replace('\\', "/");
            let key = brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&path);
            if let Some(present) = demanded.get_mut(&key) {
                *present = true;
            }
        }
        paths
            .iter()
            .filter(|path| {
                #[cfg(test)]
                CONTENDED_BATCH_WORK.with(|work| {
                    let (paths, files, evaluated) = work.get();
                    work.set((paths, files, evaluated + 1));
                });
                self.probe_explicit_path_absence_with_files(path, |key| demanded.get(key).copied())
                    != ProjectPathAbsence::ProvenAbsent
            })
            .cloned()
            .collect()
    }

    fn replay_folded_inventory(&self, receipt: &PublishedInventoryReads) {
        // Match the real FileSetProject inventory getter, including keeping its
        // depth guard installed while the recorder receives the completed read.
        let _read = self
            .files
            .project_read_slot()
            .map(|slot| slot.inventory(self.files.as_project()));
        replay_published_inventory_reads(receipt);
    }

    fn folded_region(&self) -> Option<Arc<FoldedIndexRegion>> {
        match &*self
            .folded_visible_paths
            .lock()
            .expect("folded index budget poisoned")
        {
            FoldedOwnerState::Single(region) => region.upgrade(),
            FoldedOwnerState::Empty | FoldedOwnerState::Disabled => None,
        }
    }

    fn folded_index_contains(index: &std::collections::HashSet<String>, key: &str) -> bool {
        #[cfg(test)]
        FOLDED_INDEX_WORK.with(|work| {
            let (built, queried) = work.get();
            work.set((built, queried + 1));
        });
        index.contains(key)
    }

    fn scan_folded_files(files: &BTreeSet<ProjectFile>, key: &str) -> bool {
        files.iter().any(|file| {
            let path = file.rel_path().to_string_lossy().replace('\\', "/");
            brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&path) == key
        })
    }

    fn probe_explicit_path_absence(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        self.probe_explicit_path_absence_impl(rel_path, false)
    }

    fn probe_explicit_path_absence_impl(
        &self,
        rel_path: &Path,
        windowed: bool,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        self.probe_explicit_path_absence_with_files_impl(rel_path, windowed, |key| {
            let Some(owner) = self.folded_region() else {
                return self
                    .files
                    .all_files()
                    .ok()
                    .map(|files| Self::scan_folded_files(&files, key));
            };
            if let Some(index) = owner.entries.get(&0) {
                self.replay_folded_inventory(&index.receipt);
                return Some(Self::folded_index_contains(&index.paths, key));
            }
            // The minimum fixed payload cannot fit; do not build a candidate.
            let minimum = std::mem::size_of::<FoldedVisibleIndex>()
                .saturating_add(1024)
                .saturating_add(brokk_bifrost_core::retention_budget::ENTRY_OVERHEAD_BYTES);
            if owner.point_oversized.load(Ordering::Relaxed)
                || owner.budget.capacity_bytes() < minimum as u64
                || owner.budget.process_required_bytes() >= owner.budget.capacity_bytes()
            {
                return self
                    .files
                    .all_files()
                    .ok()
                    .map(|files| Self::scan_folded_files(&files, key));
            }
            if !owner.retry_due() {
                return self
                    .files
                    .all_files()
                    .ok()
                    .map(|files| Self::scan_folded_files(&files, key));
            }
            let Some(_guard) = owner.try_fill() else {
                return self
                    .files
                    .all_files()
                    .ok()
                    .map(|files| Self::scan_folded_files(&files, key));
            };
            if let Some(index) = owner.entries.get(&0) {
                self.replay_folded_inventory(&index.receipt);
                return Some(Self::folded_index_contains(&index.paths, key));
            }
            if owner.retired.load(Ordering::SeqCst) || owner.point_oversized.load(Ordering::Relaxed)
            {
                return self
                    .files
                    .all_files()
                    .ok()
                    .map(|files| Self::scan_folded_files(&files, key));
            }
            #[cfg(test)]
            owner.before_fill();
            let (files, receipt) = capture_published_inventory_reads(|| self.files.all_files());
            let files = files.ok()?;
            let index = build_folded_visible_index(&files, receipt, self.root());
            let admitted = owner.admit(index);
            owner.note_admission(&admitted);
            match admitted {
                BudgetedValue::Retained(index) => {
                    Some(Self::folded_index_contains(&index.paths, key))
                }
                BudgetedValue::RequestOwned { .. } => Some(Self::scan_folded_files(&files, key)),
            }
        })
    }

    fn probe_explicit_path_absence_with_files(
        &self,
        rel_path: &Path,
        collision: impl FnOnce(&str) -> Option<bool>,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        self.probe_explicit_path_absence_with_files_impl(rel_path, false, collision)
    }

    fn probe_explicit_path_absence_with_files_impl(
        &self,
        rel_path: &Path,
        windowed: bool,
        collision: impl FnOnce(&str) -> Option<bool>,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        let Some(slash_rel_path) = explicit_absence_slash_path(rel_path) else {
            return ProjectPathAbsence::PresentOrUnproven;
        };
        let target_key = brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&slash_rel_path);

        let _path_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));

        // Authoritative exact absence from the pinned revision decision; the
        // folded-collision and omission checks below supply the additional
        // proof this stronger hook requires.
        if !matches!(self.paths.decide(rel_path), Ok(RevisionPathVerdict::Absent)) {
            return ProjectPathAbsence::PresentOrUnproven;
        }

        // Bounded-tree resolvers are arbitrary trait objects and can perform
        // their own project reads. Do not place that callback inside an
        // inventory-only tap, or certify it with this narrower proof.
        let certifiable = windowed
            && !self
                .omissions
                .iter()
                .any(|omission| omission.reason == WorkspaceFileOmissionReason::BoundedTree);
        let (collision, captured) = if certifiable {
            let (result, captured) = capture_exact_path_inventory_reads(|| collision(&target_key));
            (result, Some(captured))
        } else {
            (collision(&target_key), None)
        };
        let proven = collision == Some(false)
            && self.explicit_omissions_allow_absence(&slash_rel_path, &target_key);
        if windowed
            && !certifiable
            && let Some(read) = _path_read.as_ref()
        {
            read.refuse_unverified_windowed_exact_path();
        }
        if !proven {
            if let (Some(read), Some(captured)) = (_path_read.as_ref(), captured.as_ref()) {
                read.refuse_unexpected_exact_path_reads(captured);
            }
            return ProjectPathAbsence::PresentOrUnproven;
        }
        if let (Some(read), Some(captured)) = (_path_read.as_ref(), captured.as_ref()) {
            if !read.complete_windowed_exact_path_absence(&self.files, captured) {
                read.refuse_unverified_windowed_exact_path();
            }
            read.refuse_unexpected_exact_path_reads(captured);
        }
        ProjectPathAbsence::ProvenAbsent
    }

    fn explicit_omissions_allow_absence(&self, slash_rel_path: &str, target_key: &str) -> bool {
        if self.tree_selection_marker
            && (self.paths.subset_omitted_dir_keys.contains(target_key)
                || Path::new(target_key).ancestors().any(|prefix| {
                    self.paths
                        .subset_omitted_keys
                        .contains(prefix.to_string_lossy().as_ref())
                }))
        {
            return false;
        }
        for omission in self.omissions.iter() {
            if self.tree_selection_marker
                && omission.reason == WorkspaceFileOmissionReason::NotSelected
                && omission.path.as_os_str().is_empty()
            {
                continue;
            }
            if omission.reason == WorkspaceFileOmissionReason::BoundedTree {
                let Some(resolver) = omission.bounded.as_ref().and_then(|b| b.resolver()) else {
                    return false;
                };
                match resolver.omitted_files(&[slash_rel_path]) {
                    Ok(found) if found.is_empty() => continue,
                    Ok(_) | Err(_) => return false,
                }
            }
            if matches!(
                omission.reason,
                WorkspaceFileOmissionReason::Unknown
                    | WorkspaceFileOmissionReason::NotSelected
                    | WorkspaceFileOmissionReason::NonUtf8GitPath
            ) {
                return false;
            }
            let omission_rel = omission.path.to_string_lossy().replace('\\', "/");
            if omission_rel.is_empty() {
                return false;
            }
            let omission_key =
                brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&omission_rel);
            if Path::new(target_key).starts_with(Path::new(&omission_key)) {
                return false;
            }
        }
        true
    }

    /// A project over a whole `TreeScope` of one committed tree.
    ///
    /// The tree walk is the one [`Self::from_revision_tree`] uses: a symbolic
    /// link is not an analyzable file and records its `Symlink`,
    /// `SymlinkToDirectory`, `DanglingSymlink` or `UnreadableSymlink`
    /// omission, and an unreadable name, a bounded depth or another walk
    /// failure records a failing-closed omission. A whole-tree image accounts
    /// for every entry. A subset records its selection with a root
    /// `NotSelected` row and keeps every omission that could hide an entry in
    /// the selected source domain: rows that may hide source anywhere stay, as
    /// do build or adopted inputs of the selection's own languages. A
    /// supplied-but-unselected known path that only other languages could read
    /// is outside the domain and the selection row covers it. Both scopes
    /// therefore certify their configuration listing.
    /// This never certifies directory links: callers may pass filtered or synthetic
    /// trees with omissions not represented in `capture_omissions` (#20757, #20826).
    pub fn from_tree(
        objects: Arc<RevisionObjectDatabase>,
        tree_oid: TreeOid,
        root: PathBuf,
        scope: TreeScope,
        host_external: HostExternalContext,
        mut capture_omissions: Vec<WorkspaceFileOmission>,
        explicit_persistence_root: Option<PathBuf>,
    ) -> std::io::Result<Self> {
        let (inventory, blobs, mut omissions, excluded) =
            RevisionPathInventory::from_tree_oid(&objects, tree_oid, &scope)?;
        let capture_paths: BTreeSet<PathBuf> = capture_omissions
            .iter()
            .map(|omission| omission.path.clone())
            .collect();
        // A subset image records its own selection, over a tree it can still
        // decide path absence from; a caller-supplied root marker in any
        // scope would be indistinguishable from it in the view identity.
        let tree_selection_marker = matches!(scope, TreeScope::Subset(_));
        assert!(
            !capture_omissions.iter().any(|o| {
                o.path.as_os_str().is_empty()
                    && o.reason == WorkspaceFileOmissionReason::NotSelected
            }),
            "a tree image cannot capture a root selection marker: {capture_omissions:?}"
        );
        for omission in &mut capture_omissions {
            omission.directory_entries = None;
        }
        omissions.extend(capture_omissions);
        if tree_selection_marker {
            omissions.push(WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::NotSelected,
                bounded: None,
            });
        }
        if let TreeScope::Subset(requested) = &scope {
            let missing: Vec<_> = requested
                .iter()
                .filter(|path| !blobs.contains_key(*path))
                .collect();
            if !missing.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("tree scope contains unavailable paths: {missing:?}"),
                ));
            }
        }
        let mut files =
            FileSetProject::from_listing(root, blobs.keys().cloned(), omissions.clone());
        if matches!(scope, TreeScope::Subset(_)) {
            files = files.with_missing_revision_build_authority();
        }
        // FileSetProject removes analyzer-owned coordinates. Blob identities
        // are also admission evidence, so they must name only final members.
        let visible = visible_paths(&files)?;
        let (identity, pinned_config_blobs) = objects
            .with_repository(|repo| {
                repo.find_tree(tree_oid.into()).map(|tree| {
                    let identity = if tree_selection_marker {
                        ImmutableTreeIdentity::from_tree_selection(&tree, &visible, &omissions)
                    } else {
                        ImmutableTreeIdentity::from_tree(&tree, &visible, &omissions)
                    };
                    let pinned_config_blobs =
                        collect_pinned_config_blobs(&tree, &inventory, &capture_paths);
                    (identity, pinned_config_blobs)
                })
            })
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        // Regular files outside the final admission: those the selection
        // excluded and those FileSetProject dropped. The view identity binds
        // `visible`, so the absence guards must derive from the same decision.
        let unadmitted_regular: Vec<PathBuf> = if tree_selection_marker {
            excluded
                .iter()
                .map(PathBuf::from)
                .chain(
                    blobs
                        .keys()
                        .filter(|path| !visible.contains(*path))
                        .cloned(),
                )
                .collect()
        } else {
            Vec::new()
        };
        let identities = Arc::new(RevisionBlobIdentities::complete_tree(
            blobs
                .into_iter()
                .filter(|(path, _)| visible.contains(path))
                .collect(),
        ));
        let coverage = if matches!(scope, TreeScope::Whole) {
            ProjectCoverage::Whole
        } else {
            files.coverage()
        };
        let mut paths = RevisionPathAuthority::new(
            &visible.iter().cloned().collect::<Vec<_>>(),
            &omissions,
            Some(Arc::new(inventory)),
            files.root().to_path_buf(),
            &identities,
            &objects,
        );
        paths.capture_omissions = capture_paths;
        paths.pinned_config_paths = pinned_config_blobs.keys().cloned().collect();
        paths.subset = matches!(scope, TreeScope::Subset(_));
        let folded_key = |path: &Path| {
            let slash = brokk_bifrost_core::path_utils::workspace_relative_slash_path(path);
            brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&slash)
        };
        if tree_selection_marker {
            paths.subset_omitted_keys = unadmitted_regular
                .iter()
                .map(|path| folded_key(path))
                .collect();
            paths.subset_omitted_dir_keys = unadmitted_regular
                .iter()
                .flat_map(|path| path.ancestors().skip(1))
                .filter(|path| !path.as_os_str().is_empty())
                .map(folded_key)
                .collect();
        }
        let directory_entries = directory_index(&visible, paths.inventory.as_deref());
        let non_utf8_omission_parents = Arc::new(non_utf8_omission_parents(&omissions));
        // Both scopes account for every entry that could hide a selected
        // source: the walk keeps each real hiding row and each build or
        // adopted input of the selection's languages, and a subset states the
        // rest of the workspace with its root `NotSelected` row.
        let configuration_listing_certified = true;
        Ok(Self {
            tree_oid,
            project_reads: ProjectReadSlot::default(),
            view_stamp: ProjectViewStamp::immutable_content(&identity),
            paths,
            files,
            folded_visible_paths: Mutex::new(FoldedOwnerState::Empty),
            exact_absence_authority: ExactAbsenceAuthority::immutable(),
            directory_entries,
            omissions: Arc::new(omissions),
            non_utf8_omission_parents,
            objects,
            object_blobs: identities,
            pinned_config_blobs,
            coverage,
            explicit_persistence_root,
            host_external,
            tree_scope: Some(scope),
            tree_selection_marker,
            missing_revision_build_authority: false,
            explicit_build: None,
            configuration_listing_certified,
            bifrost_ignore: OnceLock::new(),
        })
    }

    /// A project over a whole committed tree, optionally restricted to the
    /// regular files `path_filter` admits.
    ///
    /// This walks `tree_oid` exactly once, whether or not a filter is given,
    /// and writes nothing to disk. A filtered-out regular file is a
    /// `NotSupplied` listing omission, so a caller replacing an ecosystem
    /// export keeps the same "named but not analyzed" answer in one walk.
    ///
    /// Symbolic links record the same `Symlink`, `SymlinkToDirectory`,
    /// `DanglingSymlink` and `UnreadableSymlink` omissions as
    /// [`Self::from_tree`]. A gitlink's `Unknown` reason and a filtered file's
    /// `NotSupplied` reason are recorded in every case.
    ///
    /// The tree's own `.bifrostignore` is applied because `tree_scope` is
    /// `None`, and `subset` is false so a regular tree entry the image does not
    /// admit answers `Indeterminate`, never `Absent`.
    pub fn from_revision_tree(
        objects: Arc<RevisionObjectDatabase>,
        tree_oid: TreeOid,
        root: PathBuf,
        path_filter: Option<&dyn Fn(&Path) -> bool>,
        host_external: HostExternalContext,
        explicit_persistence_root: Option<PathBuf>,
    ) -> std::io::Result<Self> {
        let (inventory, mut blobs, mut omissions, _) =
            RevisionPathInventory::from_tree_oid(&objects, tree_oid, &TreeScope::Whole)?;
        if let Some(accept) = path_filter {
            let omitted: Vec<PathBuf> = blobs
                .keys()
                .filter(|path| !accept(path.as_path()))
                .cloned()
                .collect();
            for path in omitted {
                blobs.remove(&path);
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path,
                    reason: WorkspaceFileOmissionReason::NotSupplied,
                    bounded: None,
                });
            }
        }
        let files = FileSetProject::from_listing(root, blobs.keys().cloned(), omissions.clone());
        let visible = visible_paths(&files)?;
        let (identity, pinned_config_blobs) = objects
            .with_repository(|repo| {
                repo.find_tree(tree_oid.into()).map(|tree| {
                    let identity = ImmutableTreeIdentity::from_tree(&tree, &visible, &omissions);
                    // Config documents are pinned even when the filter leaves
                    // them out of the analyzed set; only an uncertain subtree
                    // can hide them (#16501).
                    let pinned_config_blobs =
                        collect_pinned_config_blobs(&tree, &inventory, &BTreeSet::new());
                    (identity, pinned_config_blobs)
                })
            })
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        let identities = Arc::new(RevisionBlobIdentities::complete_tree(
            blobs
                .into_iter()
                .filter(|(path, _)| visible.contains(path))
                .collect(),
        ));
        let coverage = if path_filter.is_none() {
            ProjectCoverage::Whole
        } else {
            files.coverage()
        };
        let mut paths = RevisionPathAuthority::new(
            &visible.iter().cloned().collect::<Vec<_>>(),
            &omissions,
            Some(Arc::new(inventory)),
            files.root().to_path_buf(),
            &identities,
            &objects,
        );
        paths.pinned_config_paths = pinned_config_blobs.keys().cloned().collect();
        let directory_entries = directory_index(&visible, paths.inventory.as_deref());
        let non_utf8_omission_parents = Arc::new(non_utf8_omission_parents(&omissions));
        Ok(Self {
            tree_oid,
            project_reads: ProjectReadSlot::default(),
            view_stamp: ProjectViewStamp::immutable_content(&identity),
            paths,
            files,
            folded_visible_paths: Mutex::new(FoldedOwnerState::Empty),
            exact_absence_authority: ExactAbsenceAuthority::immutable(),
            directory_entries,
            omissions: Arc::new(omissions),
            non_utf8_omission_parents,
            objects,
            object_blobs: identities,
            pinned_config_blobs,
            coverage,
            explicit_persistence_root,
            host_external,
            tree_scope: None,
            tree_selection_marker: false,
            missing_revision_build_authority: false,
            explicit_build: None,
            configuration_listing_certified: true,
            bifrost_ignore: OnceLock::new(),
        })
    }

    /// A project over a bounded selection of one committed tree.
    ///
    /// Unlike [`Self::from_revision_tree`] this does not walk the tree: a
    /// changed-path diff must stay `O(changed)`. `entries` names selected
    /// source files; bounded Cargo metadata is pinned separately.
    /// `omissions` carries the caller's `BoundedTreeOmission` record, and
    /// path queries are answered by a point lookup against
    /// `tree_oid`. The first entry is probed so an unreadable alternate object
    /// database fails here rather than as silently missing analysis.
    ///
    /// `tree_scope` is `None`, so the tree's `.bifrostignore` applies, and
    /// `subset` is false: an admitted file is served from the object database,
    /// and a regular tree entry outside `entries` and the pins answers
    /// `Indeterminate`.
    pub fn from_bounded_tree(
        objects: Arc<RevisionObjectDatabase>,
        tree_oid: TreeOid,
        root: PathBuf,
        entries: Vec<(PathBuf, Oid)>,
        omissions: Vec<WorkspaceFileOmission>,
        host_external: HostExternalContext,
        explicit_persistence_root: Option<PathBuf>,
    ) -> std::io::Result<Self> {
        if let Some((_, oid)) = entries.first() {
            objects.probe(*oid).map_err(std::io::Error::other)?;
        }
        let bounded: Vec<_> = omissions
            .iter()
            .filter(|omission| omission.reason == WorkspaceFileOmissionReason::BoundedTree)
            .collect();
        let actual_paths: Option<BTreeSet<String>> = entries
            .iter()
            .map(|(path, _)| {
                path.to_str()
                    .map(|_| brokk_bifrost_core::path_utils::workspace_relative_slash_path(path))
            })
            .collect();
        let configuration_listing_certified = match (bounded.as_slice(), actual_paths) {
            ([omission], Some(paths)) => omission.bounded.as_ref().is_some_and(|record| {
                let resolver = record.resolver().and_then(|resolver| {
                    let any: &dyn std::any::Any = resolver.as_ref();
                    any.downcast_ref::<bounded_listing::GitTreeResolver>()
                });
                record.tree() == tree_oid.into()
                    && record
                        .materialized()
                        .iter()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        == paths
                    && resolver.is_some_and(|resolver| resolver.certifies_listing(record))
            }),
            _ => false,
        };
        let files = FileSetProject::from_listing(
            root,
            entries.iter().map(|(path, _)| path.clone()),
            omissions.clone(),
        );
        let visible = visible_paths(&files)?;
        let capture_paths: BTreeSet<PathBuf> = omissions
            .iter()
            .filter(|omission| {
                omission.reason != WorkspaceFileOmissionReason::BoundedTree
                    && omission.reason != WorkspaceFileOmissionReason::NotSelected
            })
            .map(|omission| omission.path.clone())
            .collect();
        let (identity, pinned_config_blobs) = objects
            .with_repository(|repo| {
                repo.find_tree(tree_oid.into()).map(|tree| {
                    let identity = ImmutableTreeIdentity::from_tree(&tree, &visible, &omissions);
                    // A bounded image has no tree inventory to consult, so it
                    // looks up the two pinned config documents directly
                    // (#16501). Capture omissions do not gate them: a root
                    // `Unknown` row only says the listing is unknown.
                    let mut pinned_config_blobs = collect_pinned_config_blobs(
                        &tree,
                        &RevisionPathInventory {
                            nodes: BTreeMap::new(),
                            uncertain: BTreeSet::new(),
                        },
                        &BTreeSet::new(),
                    );
                    // Cargo configuration and implicit target roots are admitted
                    // separately from source membership. Any capture omission covering a candidate,
                    // including a root `Unknown` fallback that also drops the
                    // worktree overlay, leaves it unadmitted (Indeterminate).
                    let manifests: Vec<_> = visible
                        .iter()
                        .filter(|path| path.file_name().is_some_and(|name| name == "Cargo.toml"))
                        .map(|path| ProjectFile::new(files.root(), path.clone()))
                        .collect();
                    // A frozen worktree overlay shadows base-tree paths: a
                    // replaced, deleted or overlay-shadowed metadata must not
                    // be served from the historical blob.
                    let overlay: BTreeSet<String> = omissions
                        .iter()
                        .filter_map(|omission| omission.bounded.as_ref())
                        .flat_map(|record| {
                            record
                                .overlay_present()
                                .iter()
                                .chain(record.overlay_absent().iter())
                                .cloned()
                        })
                        .collect();
                    let overlay_shadows = |slash: &str| {
                        overlay.contains(slash) || has_strict_ancestor(&overlay, slash)
                    };
                    let mut candidates = BTreeSet::new();
                    for directory in
                        brokk_bifrost_store_api::workspace_inputs::metadata_ancestor_directories(
                            manifests.iter(),
                        )
                    {
                        for name in [".cargo/config.toml", ".cargo/config"] {
                            candidates.insert(directory.join(name));
                        }
                    }
                    // One pass over the selection: a strict ancestor
                    // `name_dir` of a selected path is an implicit target
                    // directory when its parent is `<manifest dir>/<layout>`.
                    // `Path::ends_with` compares whole components, so
                    // `my_tests` never matches `tests`.
                    let manifest_dirs: std::collections::HashSet<&Path> = manifests
                        .iter()
                        .map(|manifest| manifest.rel_path().parent().unwrap_or(Path::new("")))
                        .collect();
                    for path in &visible {
                        for name_dir in path.ancestors().skip(1) {
                            let Some(layout_dir) = name_dir.parent() else {
                                break;
                            };
                            for layout in
                                brokk_bifrost_core::analyzer::project::RUST_TARGET_LAYOUT_DIRECTORIES
                            {
                                let layout = Path::new(layout);
                                if layout_dir.ends_with(layout)
                                    && let Some(directory) =
                                        layout_dir.ancestors().nth(layout.components().count())
                                    && manifest_dirs.contains(&directory)
                                {
                                    let candidate = name_dir.join("main.rs");
                                    if !visible.contains(&candidate) {
                                        candidates.insert(candidate);
                                    }
                                }
                            }
                        }
                    }
                    // The Go probe runs only for a workspace with Go files and
                    // reads exactly this set; go.sum, go.work.sum and
                    // vendor/modules.txt are not identity files, so the
                    // selection does not otherwise admit them.
                    if files.analyzer_languages().contains(&Language::Go) {
                        candidates.extend(
                            brokk_bifrost_store_api::workspace_inputs::go_metadata_paths(
                                visible.iter().map(PathBuf::as_path),
                            )
                            .into_iter()
                            .filter(|path| !visible.contains(path)),
                        );
                    }
                    for path in candidates {
                        // Failed probes are not absence proofs: bounded lookup
                        // rechecks the tree and reports unknown on errors.
                        if !capture_paths.iter().any(|omitted| {
                            omitted.as_os_str().is_empty() || path.starts_with(omitted)
                        }) && let Ok(entry) = tree.get_path(&path)
                            && entry.kind() == Some(ObjectType::Blob)
                            && is_regular_file_mode(entry.filemode())
                            // Header only: the bounded config reader owns byte limits.
                            && repo.odb().is_ok_and(|odb| {
                                odb.read_header(entry.id())
                                    .is_ok_and(|(_, kind)| kind == ObjectType::Blob)
                            })
                            && let RevisionCoordinate::Exact(slash) = revision_coordinate(&path)
                            && !overlay_shadows(&slash)
                        {
                            pinned_config_blobs.insert(slash, entry.id());
                        }
                    }
                    (identity, pinned_config_blobs)
                })
            })
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        let identities = Arc::new(RevisionBlobIdentities::complete_tree(
            entries
                .into_iter()
                .filter(|(path, _)| visible.contains(path))
                .collect(),
        ));
        let coverage = files.coverage();
        let mut paths = RevisionPathAuthority::new(
            &visible.iter().cloned().collect::<Vec<_>>(),
            &omissions,
            None,
            files.root().to_path_buf(),
            &identities,
            &objects,
        );
        paths.pinned_config_paths = pinned_config_blobs.keys().cloned().collect();
        // Capture omissions only gate the metadata admission above. Copying
        // them into the path authority would let a root listing omission
        // override the verified selected blobs; an unadmitted tree file is
        // already Indeterminate through the bounded lookup.
        let directory_entries = directory_index(&visible, paths.inventory.as_deref());
        let non_utf8_omission_parents = Arc::new(non_utf8_omission_parents(&omissions));
        Ok(Self {
            tree_oid,
            project_reads: ProjectReadSlot::default(),
            view_stamp: ProjectViewStamp::immutable_content(&identity),
            paths,
            files,
            folded_visible_paths: Mutex::new(FoldedOwnerState::Empty),
            exact_absence_authority: ExactAbsenceAuthority::immutable(),
            directory_entries,
            omissions: Arc::new(omissions),
            non_utf8_omission_parents,
            objects,
            object_blobs: identities,
            pinned_config_blobs,
            coverage,
            explicit_persistence_root,
            host_external,
            tree_scope: None,
            tree_selection_marker: false,
            missing_revision_build_authority: false,
            explicit_build: None,
            configuration_listing_certified,
            bifrost_ignore: OnceLock::new(),
        })
    }

    /// The regular files this image admits, as sorted workspace-relative paths.
    ///
    /// The inner file set performs no filesystem access for a revision image,
    /// so this listing cannot fail; it reports exactly what `all_files` lists
    /// after analyzer-owned coordinates are removed.
    pub fn visible_files(&self) -> Vec<PathBuf> {
        self.files
            .all_files()
            .expect("a revision file set lists only its own pinned paths")
            .into_iter()
            .map(|file| file.rel_path().to_path_buf())
            .collect()
    }

    /// Whether any entry of the pinned tree is a gitlink.
    ///
    /// A bounded image has no tree inventory, so it answers `false`; only a
    /// whole-tree image can certify that its listing is a function of the tree.
    pub fn has_gitlink(&self) -> bool {
        self.paths
            .inventory
            .as_ref()
            .is_some_and(|inventory| inventory.has_gitlink())
    }

    /// The raw blob identities used by analyzer store contexts for this view.
    pub fn blob_identities(&self) -> Arc<RevisionBlobIdentities> {
        Arc::clone(&self.object_blobs)
    }

    fn tree_source_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> std::io::Result<Option<String>> {
        self.tree_bytes_limited(file, limit)?
            .map(brokk_bifrost_core::analyzer::project::decode_source_bytes)
            .transpose()
    }

    fn tree_bytes_limited(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> std::io::Result<Option<Vec<u8>>> {
        if let Some(error) = self.admission_error(file) {
            return Err(error);
        }
        let oid = self
            .object_blobs
            .oid_for(file)
            .or_else(|| self.pinned_config_oid(file))
            .ok_or_else(|| revision_refusal(file.rel_path()))?;
        match self
            .objects
            .read_blob_bounded(file.rel_path(), oid, limit)?
        {
            BlobReadOutcome::Bytes(bytes) => Ok(Some(bytes)),
            BlobReadOutcome::TooLarge { .. } => Ok(None),
            BlobReadOutcome::MissingObject(oid) => Err(std::io::Error::other(format!(
                "{}: missing revision object {oid}",
                file.rel_path().display()
            ))),
        }
    }

    /// Build a scoped pure-tree revision image over the subset of `sources`
    /// present in this whole-revision image, keeping `self` as full build
    /// authority so manifests and metadata resolve from the full pinned tree
    /// while `all_files` / `analyzable_files` expose only the selected sources.
    pub(crate) fn for_explicit_sources(
        self: &Arc<Self>,
        sources: &[PathBuf],
    ) -> std::io::Result<Self> {
        let inventory = self.files.all_files()?;
        let selected: Vec<PathBuf> = sources
            .iter()
            .filter(|path| inventory.contains(&ProjectFile::new(self.root(), path)))
            .cloned()
            .collect();
        // The selection is explicit and taken from this revision's own
        // inventory, so the file set is a complete listing of what it names.
        // Building it with `FileSetProject::new` would inject its placeholder
        // root `Unknown` row, which would make a scoped diff base look like an
        // unread listing.
        let files = FileSetProject::from_listing(self.root(), selected.iter().cloned(), Vec::new());
        let visible = visible_paths(&files)?;
        let additional_omissions = Arc::clone(files.all_files_with_omissions()?.omissions());
        let additional_non_utf8_parents = non_utf8_omission_parents(&additional_omissions);
        let non_utf8_omission_parents = if additional_non_utf8_parents
            .iter()
            .all(|parent| self.non_utf8_omission_parents.contains(parent))
        {
            Arc::clone(&self.non_utf8_omission_parents)
        } else {
            let mut parents = self.non_utf8_omission_parents.as_ref().clone();
            parents.extend(additional_non_utf8_parents);
            Arc::new(parents)
        };
        // A known-path row (a file `Symlink`, a `NotSupplied` file) for a path
        // the caller did not request is outside the declared domain and is
        // covered by the selection's `NotSelected` row, exactly as the live
        // `--sources` view drops its supplied unselected aliases. A revision
        // export never supplies a symlink path as a file -- `walk_revision_tree`
        // records each link as an omission and only blobs enter `files` -- so
        // membership is tested against the requested `sources`, not the
        // selection intersected with this inventory: a requested path the base
        // withheld keeps its row and fails closed. Rows that may hide source
        // of any language under their path also stay.
        let mut omissions =
            Vec::with_capacity(self.omissions.len() + additional_omissions.len() + 1);
        let requested_paths: std::collections::HashSet<&Path> =
            sources.iter().map(PathBuf::as_path).collect();
        // The selection's own languages decide which supplied-but-unselected
        // known-path rows could still bear on the selected sources, exactly as
        // the live `--sources` subset's present set does. The scoped image
        // keeps this full revision as build authority, but an omitted input may
        // be a link the pinned object database cannot serve, so a build or
        // adopted input of a selected language keeps its row and fails closed.
        // A path only other languages could read is outside the selection and
        // the root `NotSelected` row covers it.
        let present: std::collections::BTreeSet<Language> = selected
            .iter()
            .map(|path| brokk_bifrost_core::analyzer::common::workspace_language_for_path(path))
            .filter(|language| *language != Language::None)
            .collect();
        for omission in self.omissions.iter() {
            if omission.path.as_os_str().is_empty()
                || requested_paths.contains(omission.path.as_path())
                || unselected_omission_is_relevant(omission, &present)
            {
                omissions.push(omission.clone());
            }
        }
        omissions.extend(additional_omissions.iter().cloned());
        // Files outside the explicit selection were not requested: record the
        // selection itself, as every scoped source view does. RQL's scoped
        // reader excludes this row; real revision-image omissions still fail
        // closed.
        if !omissions.iter().any(|o| {
            o.path.as_os_str().is_empty() && o.reason == WorkspaceFileOmissionReason::NotSelected
        }) {
            omissions.push(WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::NotSelected,
                bounded: None,
            });
        }
        let identity = self
            .objects
            .with_repository(|repo| {
                repo.find_tree(self.tree_oid.into())
                    .map(|tree| ImmutableTreeIdentity::from_tree(&tree, &visible, &omissions))
            })
            .map_err(std::io::Error::other)?
            .map_err(std::io::Error::other)?;
        let coverage = files.coverage();
        let directory_entries = directory_index(&visible, self.paths.inventory.as_deref());
        Ok(Self {
            tree_oid: self.tree_oid,
            project_reads: ProjectReadSlot::default(),
            view_stamp: ProjectViewStamp::immutable_content(&identity),
            paths: self.paths.clone(),
            files,
            folded_visible_paths: Mutex::new(FoldedOwnerState::Empty),
            exact_absence_authority: ExactAbsenceAuthority::immutable(),
            directory_entries,
            omissions: Arc::new(omissions),
            non_utf8_omission_parents,
            objects: Arc::clone(&self.objects),
            object_blobs: Arc::clone(&self.object_blobs),
            pinned_config_blobs: self.pinned_config_blobs.clone(),
            coverage,
            explicit_persistence_root: self.explicit_persistence_root.clone(),
            host_external: self.host_external.clone(),
            tree_scope: None,
            tree_selection_marker: false,
            missing_revision_build_authority: self.missing_revision_build_authority,
            explicit_build: Some((Arc::clone(self), inventory)),
            // The selection inherits its base listing's certification: it
            // keeps every omission that could hide a selected source and
            // records the entries it leaves out with the root `NotSelected`
            // row added above, so its listing is exhaustive exactly when the
            // full listing it selected from is.
            configuration_listing_certified: self.configuration_listing_certified,
            bifrost_ignore: OnceLock::new(),
        })
    }

    /// Mark this view as a historical subset whose full revision build is
    /// unavailable, even when its tree scope covers the whole tree.
    pub fn with_missing_revision_build_authority(mut self) -> Self {
        self.missing_revision_build_authority = true;
        self
    }

    /// The revision's `.bifrostignore` rules, compiled once from the bytes the
    /// revision itself holds.
    ///
    /// The rules cannot come from a directory: a revision image has no
    /// on-disk copy of its sources, and every admitted file is served from the
    /// object database. Every regular file of the revision is in the blob
    /// identities, so an ignore file the revision commits is readable through
    /// the object database like any other.
    fn bifrost_ignore(&self) -> std::io::Result<&BifrostIgnoreMatcher> {
        use brokk_bifrost_core::analyzer::project::{
            IgnoreObservationError, IgnoreObservationOperation,
        };
        let observation = self.bifrost_ignore.get_or_init(|| {
            let root = self.files.root();
            let files = match &self.explicit_build {
                Some((_, inventory)) => Ok(inventory.clone()),
                None => self.files.all_files().map_err(|cause| {
                    IgnoreObservationError::new(root, IgnoreObservationOperation::Listing, cause)
                }),
            };
            let result = files.and_then(|files| {
                BifrostIgnoreMatcher::build_with(root, &files, |path| {
                    let rel_path = path.strip_prefix(root).expect(
                        "ignore-file candidates are the project root joined with a relative path",
                    );
                    let file = ProjectFile::new(root.to_path_buf(), rel_path.to_path_buf());
                    if let Some(oid) = self.object_blobs.oid_for(&file) {
                        if self.explicit_build.is_some() {
                            self.read_object_blob(&file, oid)
                                .and_then(
                                    brokk_bifrost_core::analyzer::project::decode_source_bytes,
                                )
                                .map(Some)
                        } else {
                            let snapshot = self.read_file_snapshot(&file)?;
                            std::str::from_utf8(snapshot.bytes())
                                .map(|rules| Some(rules.to_owned()))
                                .map_err(|error| {
                                    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
                                })
                        }
                    } else {
                        Ok(None)
                    }
                })
                .map_err(|cause| {
                    IgnoreObservationError::new(root, IgnoreObservationOperation::Matcher, cause)
                })
            });
            if let Err(error) = &result {
                eprintln!("workspace ignore observation incomplete: {error}");
            }
            result
        });
        match observation {
            Ok(ignore) => {
                brokk_bifrost_core::analyzer::project_reads::publish_receipt(
                    ignore.listing_receipt(),
                );
                Ok(ignore)
            }
            Err(error) => {
                brokk_bifrost_core::analyzer::project_reads::publish_receipt(
                    brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt {
                        incomplete: Some(error.clone()),
                        ..Default::default()
                    },
                );
                Err(error.clone().into())
            }
        }
    }

    /// The failure of a read whose coordinate the pinned revision decision
    /// does not admit, or `None` for an admitted file. Only proven absence is
    /// `NotFound`; a refused coordinate keeps its typed refusal and every
    /// other outcome is operationally unavailable.
    fn admission_error(&self, file: &ProjectFile) -> Option<std::io::Error> {
        if self.explicit_build.is_some()
            && self.files.file_by_rel_path(file.rel_path()).is_none()
            && self.pinned_config_oid(file).is_none()
        {
            return Some(revision_refusal(file.rel_path()));
        }
        match self.paths.decide(file.rel_path()) {
            Ok(RevisionPathVerdict::File) => None,
            Ok(RevisionPathVerdict::Absent) => Some(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "{} is absent from the pinned revision",
                    file.rel_path().display()
                ),
            )),
            Ok(RevisionPathVerdict::Refused) => Some(revision_refusal(file.rel_path())),
            Ok(verdict) => Some(std::io::Error::other(
                brokk_bifrost_core::analyzer::project_reads::RevisionViewUnavailable::new(format!(
                    "{} is unavailable in the pinned revision view ({verdict:?})",
                    file.rel_path().display()
                )),
            )),
            Err(unknown) => Some(std::io::Error::other(format!(
                "{}: {}",
                file.rel_path().display(),
                unknown.reason
            ))),
        }
    }

    /// `file`'s bytes as the revision holds them, or `None` for a file this
    /// image does not name -- whose read then fails, as it should.
    fn pinned_config_oid(&self, file: &ProjectFile) -> Option<Oid> {
        if file.root() != self.root() {
            return None;
        }
        let RevisionCoordinate::Exact(slash) = revision_coordinate(file.rel_path()) else {
            return None;
        };
        self.pinned_config_blobs.get(&slash).copied()
    }

    fn revision_bytes(&self, file: &ProjectFile) -> Option<std::io::Result<Vec<u8>>> {
        self.object_blobs
            .oid_for(file)
            .or_else(|| self.pinned_config_oid(file))
            .map(|oid| self.read_object_blob(file, oid))
    }

    fn read_object_blob(&self, file: &ProjectFile, oid: Oid) -> std::io::Result<Vec<u8>> {
        match self
            .objects
            .read_blob_bounded(file.rel_path(), oid, usize::MAX)?
        {
            BlobReadOutcome::Bytes(bytes) => Ok(bytes),
            BlobReadOutcome::TooLarge { .. } => {
                Err(std::io::Error::other("blob exceeds addressable size"))
            }
            BlobReadOutcome::MissingObject(oid) => Err(std::io::Error::other(format!(
                "{}: missing revision object {oid}",
                file.rel_path().display()
            ))),
        }
    }
}

/// A private temporary directory for one isolated bare Git object database.
///
/// This is not a source export: it exists only so a caller can run
/// `Repository::init_bare` on a private path and attach the real repository's
/// object directories as in-memory alternates. The directory carries
/// owner-only permissions, is canonicalized so handles opened later agree on
/// its spelling, and is removed when this value drops.
#[doc(hidden)]
pub struct EphemeralOdbDir {
    path: PathBuf,
}

impl EphemeralOdbDir {
    #[doc(hidden)]
    pub fn new(label: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        for attempt in 0..100 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default();
            let path = base.join(format!(
                "bifrost-analyze-{}-{nanos}-{attempt}-{label}",
                std::process::id()
            ));
            match create_private_dir(&path) {
                Ok(()) => {
                    set_private_dir_permissions(&path)?;
                    // A bare repository path is canonical: handles opened
                    // later resolve alternates against the same spelling. On
                    // macOS the temp directory is under the `/var` ->
                    // `/private/var` symlink, so the raw path would differ.
                    let path = path.canonicalize().map_err(|err| {
                        format!(
                            "unable to resolve temp revision directory {}: {err}",
                            path.display()
                        )
                    })?;
                    return Ok(Self { path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "unable to create temp revision directory {}: {err}",
                        path.display()
                    ));
                }
            }
        }
        Err("unable to create unique temp revision directory".to_string())
    }

    #[doc(hidden)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralOdbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn set_private_dir_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
        format!(
            "unable to set private permissions on {}: {err}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn set_private_dir_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

pub fn safe_tree_entry_name(name: &str) -> Result<PathBuf, String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || matches!(name.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
        || name.bytes().any(|byte| matches!(byte, b'/' | b'\\' | 0))
    {
        return Err(format!("unsafe tree entry path `{name}`"));
    }
    let path = Path::new(name);
    if !matches!(path.components().next(), Some(Component::Normal(_)))
        || path.components().count() != 1
    {
        return Err(format!("unsafe tree entry path `{name}`"));
    }
    Ok(path.to_path_buf())
}

/// Validate a slash-separated Git-relative path, including each raw segment.
pub fn safe_tree_entry_path(path: &str) -> Result<PathBuf, String> {
    let mut relative = PathBuf::new();
    for name in path.split('/') {
        relative.push(safe_tree_entry_name(name)?);
    }
    Ok(relative)
}

pub fn is_regular_file_mode(mode: i32) -> bool {
    mode == i32::from(FileMode::Blob)
        || mode == i32::from(FileMode::BlobGroupWritable)
        || mode == i32::from(FileMode::BlobExecutable)
}

pub fn build_with_revision_projection(
    root: &Path,
    cache: Option<&SharedAnalyzerCache>,
    build: impl FnOnce() -> Result<WorkspaceAnalyzer, brokk_bifrost_store_api::error::StoreError>,
) -> Result<
    (WorkspaceAnalyzer, Option<WorkspaceProjectionLease>),
    brokk_bifrost_store_api::error::StoreError,
> {
    // Claimed before the build, so a build that fails partway still leaves no
    // workspace rows naming this image's root behind.
    let projection = cache.map(|cache| cache.claim_revision_workspace(root));
    let workspace = build()?;
    Ok((workspace, projection))
}

#[cfg(test)]
mod tree_project_tests {
    use super::*;
    use crate::workspace_document::{WorkspaceDirectoryEntryKind, WorkspaceRoot};
    use brokk_bifrost_core::analyzer::project::Project;
    use std::process::Command;
    use tempfile::TempDir;

    // The original per-query evaluator scans the image's file set, then uses
    // the same path authority and omission checks as the indexed evaluator.
    fn scanned_explicit_absence(
        project: &RevisionImageProject,
        path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        project.probe_explicit_path_absence_with_files(path, |key| {
            project.files.all_files().ok().map(|files| {
                files.iter().any(|file| {
                    let slash = file.rel_path().to_string_lossy().replace('\\', "/");
                    brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&slash) == key
                })
            })
        })
    }

    fn scanned_explicit_batch(project: &RevisionImageProject, paths: &[PathBuf]) -> Vec<PathBuf> {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        if paths.is_empty() {
            return Vec::new();
        }
        let Ok(files) = project.files.all_files() else {
            return paths.to_vec();
        };
        let folded: std::collections::HashSet<_> = files
            .iter()
            .map(|file| {
                let path = file.rel_path().to_string_lossy().replace('\\', "/");
                brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&path)
            })
            .collect();
        paths
            .iter()
            .filter(|path| {
                project
                    .probe_explicit_path_absence_with_files(path, |key| Some(folded.contains(key)))
                    != ProjectPathAbsence::ProvenAbsent
            })
            .cloned()
            .collect()
    }

    #[derive(Clone, Default)]
    struct AbsenceReadTape(Arc<Mutex<Vec<String>>>);

    impl brokk_bifrost_core::analyzer::internal_memo_partitions::DeferredMemoAttribution
        for AbsenceReadTape
    {
        fn capture_deferred(
            &self,
            build: &mut dyn FnMut(),
        ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
            use brokk_bifrost_core::analyzer::project_reads::ErasedReadAttribution;
            self.capture(build)
        }
    }

    impl brokk_bifrost_core::analyzer::project_reads::ErasedReadAttribution for AbsenceReadTape {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            true
        }
        fn record(
            &self,
            _: &dyn Project,
            read: brokk_bifrost_core::analyzer::project_reads::ProjectRead<'_>,
            receipt: brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt,
        ) {
            use brokk_bifrost_core::analyzer::project_reads::ProjectRead;
            let label = match read {
                ProjectRead::Path { rel_path } => format!("path: {rel_path:?}"),
                _ => "other project read".to_owned(),
            };
            self.0.lock().unwrap().push(format!("{label}: {receipt:?}"));
        }
        fn record_inventory(
            &self,
            receipt: &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt,
        ) {
            self.0
                .lock()
                .unwrap()
                .push(format!("inventory: {receipt:?}"));
        }
        fn capture_identity(
            &self,
        ) -> Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity> {
            None
        }
        fn record_unattributed(&self) {
            panic!("unexpected unattributed read")
        }
        fn capture(
            &self,
            _: &mut dyn FnMut(),
        ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
            unimplemented!()
        }
        fn capture_authority(
            &self,
            _: &mut dyn FnMut(),
        ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
            unimplemented!()
        }
        fn replay(
            &self,
            _: &[brokk_bifrost_core::analyzer::project_reads::OpaqueReadReceipt],
            _: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
        ) {
            unimplemented!()
        }
    }

    #[test]
    fn warm_batch_recorder_reentry_keeps_inventory_getter_guard() {
        use brokk_bifrost_core::analyzer::project_reads::{ErasedReadAttribution, ReadCapability};
        struct Reenter {
            project: Weak<RevisionImageProject>,
            calls: Arc<AtomicUsize>,
            tape: AbsenceReadTape,
        }
        impl brokk_bifrost_core::analyzer::internal_memo_partitions::DeferredMemoAttribution for Reenter {
            fn capture_deferred(
                &self,
                build: &mut dyn FnMut(),
            ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
                self.capture(build)
            }
        }
        impl ErasedReadAttribution for Reenter {
            fn is_live(&self) -> bool {
                true
            }
            fn is_capturing(&self) -> bool {
                true
            }
            fn record(
                &self,
                project: &dyn Project,
                read: brokk_bifrost_core::analyzer::project_reads::ProjectRead<'_>,
                receipt: brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt,
            ) {
                self.tape.record(project, read, receipt);
            }
            fn record_inventory(
                &self,
                receipt: &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt,
            ) {
                let n = self.calls.fetch_add(1, Ordering::Relaxed);
                assert!(n < 4, "inventory recorder recursively reentered");
                self.tape.record_inventory(receipt);
                if n == 0 {
                    assert!(
                        self.project
                            .upgrade()
                            .unwrap()
                            .unproven_explicit_paths(&[PathBuf::from("missing.rs")])
                            .is_empty()
                    );
                }
            }
            fn capture_identity(
                &self,
            ) -> Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity>
            {
                None
            }
            fn record_unattributed(&self) {
                panic!("unexpected unattributed read")
            }
            fn capture(
                &self,
                _: &mut dyn FnMut(),
            ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
                unimplemented!()
            }
            fn capture_authority(
                &self,
                _: &mut dyn FnMut(),
            ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
                unimplemented!()
            }
            fn replay(
                &self,
                _: &[brokk_bifrost_core::analyzer::project_reads::OpaqueReadReceipt],
                _: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
            ) {
                unimplemented!()
            }
        }
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = Arc::new(
            RevisionImageProject::from_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = project.adopt_retention_budget(&budget).unwrap();
        let paths = [PathBuf::from("missing.rs")];
        assert!(project.unproven_explicit_paths(&paths).is_empty());
        assert!(cached_folded_index(&project));
        let calls = Arc::new(AtomicUsize::new(0));
        assert!(project.install_read_recorder(ReadCapability::new(Reenter {
            project: Arc::downgrade(&project),
            calls: Arc::clone(&calls),
            tape: AbsenceReadTape::default()
        })));
        assert!(project.unproven_explicit_paths(&paths).is_empty());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    fn cached_folded_index(project: &RevisionImageProject) -> bool {
        project
            .folded_region()
            .is_some_and(|owner| owner.entries.get(&0).is_some())
    }

    fn folded_contains(project: &RevisionImageProject, key: &str) -> bool {
        let _ = project.unproven_explicit_paths(&[PathBuf::from("missing.rs")]);
        let owner = project.folded_region().expect("region lease");
        owner
            .entries
            .get(&0)
            .expect("admitted index")
            .paths
            .contains(key)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17389: subset selection blocked pinned-tree absence and hid folded excluded paths"
    )]
    fn subset_selection_preserves_pinned_tree_absence_and_collisions() {
        use brokk_bifrost_core::analyzer::project::{ProjectPathAbsence, SelectedPathAbsence};
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let directory = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"file.rs", blob))
            .unwrap();
        let cache = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"Foo.rs", blob))
            .unwrap();
        let bifrost = db
            .write_object(ObjectType::Tree, &tree_entry("40000", b"cache", cache))
            .unwrap();
        let mut raw = tree_entry("40000", b".bifrost", bifrost);
        raw.extend(tree_entry("40000", b"Dir", directory));
        raw.extend(tree_entry("100644", b"Keep.rs", blob));
        raw.extend(tree_entry("100644", b"Other.rs", blob));
        raw.extend(tree_entry("100600", b"RawMode.rs", blob));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let make = |omissions| {
            RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Subset(Arc::new(BTreeSet::from([PathBuf::from("Keep.rs")]))),
                HostExternalContext::default(),
                omissions,
                None,
            )
            .unwrap()
        };
        let subset = make(Vec::new());
        let with_owned = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Subset(Arc::new(BTreeSet::from([
                PathBuf::from("Keep.rs"),
                PathBuf::from(".bifrost/cache/Foo.rs"),
            ]))),
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let owned_key =
            brokk_bifrost_rust::cargo_routes::rust_omission_path_key(".bifrost/cache/Foo.rs");
        assert!(with_owned.paths.subset_omitted_keys.contains(&owned_key));
        assert!(
            !with_owned
                .all_files()
                .unwrap()
                .iter()
                .any(|file| file.rel_path() == Path::new(".bifrost/cache/Foo.rs"))
        );
        assert_eq!(subset.view_stamp(), with_owned.view_stamp());
        let probe = Path::new(".bifrost/cache/foo.rs");
        assert_eq!(
            with_owned.probe_explicit_path_absence(probe),
            ProjectPathAbsence::PresentOrUnproven
        );
        assert_eq!(
            subset.probe_explicit_path_absence(probe),
            with_owned.probe_explicit_path_absence(probe)
        );
        assert_eq!(
            with_owned.probe_exact_path_absence(probe),
            ProjectPathAbsence::PresentOrUnproven
        );
        assert_eq!(
            subset.probe_exact_path_absence(probe),
            with_owned.probe_exact_path_absence(probe)
        );
        assert_eq!(
            subset.probe_exact_path_absence(Path::new("missing.rs")),
            ProjectPathAbsence::ProvenAbsent
        );
        assert_eq!(
            subset.probe_selected_path_absence(Path::new("missing.rs")),
            SelectedPathAbsence::Absent
        );
        assert!(subset.paths.subset_omitted_keys.contains(
            &brokk_bifrost_rust::cargo_routes::rust_omission_path_key("RawMode.rs")
        ));
        for path in [
            "other.rs",
            "other.rs/child",
            "rawmode.rs",
            "rawmode.rs/child",
            "dir",
        ] {
            assert_eq!(
                subset.probe_exact_path_absence(Path::new(path)),
                ProjectPathAbsence::PresentOrUnproven,
                "{path}"
            );
        }
        // A missing sibling under an excluded file's directory is still
        // decided by the pinned tree.
        for path in ["Dir/missing.rs", "dir/missing.rs"] {
            assert_eq!(
                subset.probe_exact_path_absence(Path::new(path)),
                ProjectPathAbsence::ProvenAbsent,
                "{path}"
            );
        }
        let all_sources: Vec<_> = ["Dir/file.rs", "Keep.rs", "Other.rs", "RawMode.rs"]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        let whole = Arc::new(
            RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let projected = whole.for_explicit_sources(&all_sources).unwrap();
        let full_subset = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Subset(Arc::new(all_sources.into_iter().collect())),
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            full_subset.all_files_with_omissions().unwrap(),
            projected.all_files_with_omissions().unwrap()
        );
        assert_ne!(full_subset.view_stamp(), projected.view_stamp());
        let selected = Arc::new(subset)
            .for_explicit_sources(&[PathBuf::from("Keep.rs")])
            .unwrap();
        assert_eq!(
            selected.probe_exact_path_absence(Path::new("missing.rs")),
            ProjectPathAbsence::PresentOrUnproven
        );
    }

    #[test]
    fn folded_index_matches_scanned_absence_in_each_revision_view() {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let nested = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"File.rs", blob))
            .unwrap();
        let mut raw = tree_entry("100644", b"Alpha.rs", blob);
        raw.extend(tree_entry("40000", b"nested", nested));
        raw.extend(tree_entry("100644", "É.rs".as_bytes(), blob));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let omissions = vec![WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from("Generated"),
            reason: WorkspaceFileOmissionReason::NotSupplied,
            bounded: None,
        }];
        let whole = Arc::new(
            RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                omissions.clone(),
                None,
            )
            .unwrap(),
        );
        let subset = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Subset(Arc::new(BTreeSet::from([PathBuf::from("Alpha.rs")]))),
            HostExternalContext::default(),
            omissions.clone(),
            None,
        )
        .unwrap();
        let filtered = RevisionImageProject::from_revision_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            Some(&|path| path != Path::new("Alpha.rs")),
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let bounded = RevisionImageProject::from_bounded_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            vec![(PathBuf::from("Alpha.rs"), blob)],
            omissions,
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let selected = whole
            .for_explicit_sources(&[PathBuf::from("nested/File.rs")])
            .unwrap();
        let budget = RetentionBudget::for_tests();
        let _leases: Vec<_> = [whole.as_ref(), &subset, &filtered, &bounded, &selected]
            .into_iter()
            .map(|project| project.adopt_retention_budget(&budget).unwrap())
            .collect();
        let authority = whole.exact_absence_authority().unwrap();
        assert!(authority.is_live());
        assert!(authority.same_window(&whole.exact_absence_authority().unwrap()));
        assert!(!authority.same_window(&selected.exact_absence_authority().unwrap()));
        assert!(!authority.same_window(&subset.exact_absence_authority().unwrap()));
        let alpha = brokk_bifrost_rust::cargo_routes::rust_omission_path_key("alpha.rs");
        assert!(folded_contains(&whole, &alpha));
        assert!(!folded_contains(&selected, &alpha));
        assert!(!folded_contains(&filtered, &alpha));
        assert!(folded_contains(&subset, &alpha));
        assert!(folded_contains(&bounded, &alpha));

        #[cfg_attr(not(unix), expect(unused_mut))]
        let mut probes: Vec<PathBuf> = [
            "Alpha.rs",
            "alpha.rs",
            "É.rs",
            "e\u{301}.rs",
            "nested/File.rs",
            "nested/file.rs",
            "NESTED/file.rs",
            "nested/missing.rs",
            "missing.rs",
            "generated/child.rs",
            "generatedness/child.rs",
            "",
            "../outside",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            probes.push(PathBuf::from(std::ffi::OsString::from_vec(
                b"bad\xff".to_vec(),
            )));
        }
        for project in [whole.as_ref(), &subset, &filtered, &bounded, &selected] {
            for path in &probes {
                assert_eq!(
                    project.probe_explicit_path_absence(path),
                    scanned_explicit_absence(project, path),
                    "{path:?}"
                );
            }
            let expected: Vec<_> = probes
                .iter()
                .filter(|path| {
                    scanned_explicit_absence(project, path) != ProjectPathAbsence::ProvenAbsent
                })
                .cloned()
                .collect();
            assert_eq!(project.unproven_explicit_paths(&probes), expected);
        }
        // Compare the actual project read publications, including the nested
        // inventory digest and the standalone inventory emitted by a batch.
        let tape = AbsenceReadTape::default();
        assert!(whole.install_read_recorder(
            brokk_bifrost_core::analyzer::project_reads::ReadCapability::new(tape.clone())
        ));
        for path in [Path::new("missing.rs"), Path::new("Alpha.rs")] {
            let old = scanned_explicit_absence(&whole, path);
            let old_reads = std::mem::take(&mut *tape.0.lock().unwrap());
            let new = whole.probe_explicit_path_absence(path);
            let new_reads = std::mem::take(&mut *tape.0.lock().unwrap());
            assert_eq!(old, new);
            assert_eq!(old_reads, new_reads, "point receipt {path:?}");
        }
        let batch = [PathBuf::from("missing.rs"), PathBuf::from("alpha.rs")];
        let old = scanned_explicit_batch(&whole, &batch);
        let old_reads = std::mem::take(&mut *tape.0.lock().unwrap());
        assert_eq!(old, whole.unproven_explicit_paths(&batch));
        let new_reads = std::mem::take(&mut *tape.0.lock().unwrap());
        assert_eq!(old_reads, new_reads, "batch receipts");
        assert!(old_reads.iter().any(|read| read.starts_with("inventory:")));
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(whole.clone());
        let _scope = crate::analyzer::i_analyzer::AnalyzerQueryScope::new(&analyzer);
        let point_capture = |scan: bool| {
            let path = Path::new("missing.rs");
            let _read = whole
                .project_read_slot()
                .unwrap()
                .path(whole.as_ref(), path);
            let observation = whole.observe_rel_path(path);
            brokk_bifrost_core::analyzer::project_reads::publish_path_observation(
                whole.root(),
                &observation,
                false,
            );
            if scan {
                scanned_explicit_absence(&whole, path)
            } else {
                whole.probe_explicit_path_absence(path)
            }
        };
        let (_, reads) =
            crate::analyzer::i_analyzer::capture_query_reads(&analyzer, || point_capture(true));
        let (_, hit_reads) =
            crate::analyzer::i_analyzer::capture_query_reads(&analyzer, || point_capture(false));
        assert!(!reads.keys().is_empty());
        assert_eq!(reads.digest(), hit_reads.digest());
        let (_, old_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(&analyzer, || {
                point_capture(true)
            });
        let (_, new_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(&analyzer, || {
                point_capture(false)
            });
        assert!(
            !old_receipt.captured_keys().is_empty(),
            "point capture must record real dependencies"
        );
        assert_eq!(old_receipt.digest(), new_receipt.digest());
        assert_eq!(
            old_receipt.incomplete_reasons(),
            new_receipt.incomplete_reasons()
        );
        let (_, old_batch_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(&analyzer, || {
                scanned_explicit_batch(&whole, &batch)
            });
        let (_, new_batch_receipt) =
            crate::analyzer::i_analyzer::QueryReadReceipt::capture(&analyzer, || {
                whole.unproven_explicit_paths(&batch)
            });
        assert!(
            !old_batch_receipt.captured_keys().is_empty(),
            "batch capture must record inventory"
        );
        assert_eq!(old_batch_receipt.digest(), new_batch_receipt.digest());
        assert_eq!(
            old_batch_receipt.incomplete_reasons(),
            new_batch_receipt.incomplete_reasons()
        );
        assert_eq!(
            whole.probe_explicit_path_absence(Path::new("generated/child.rs")),
            ProjectPathAbsence::PresentOrUnproven
        );
        assert_eq!(
            whole.probe_explicit_path_absence(Path::new("generatedness/child.rs")),
            ProjectPathAbsence::ProvenAbsent
        );
    }

    #[test]
    fn folded_index_builds_once_and_probes_once_per_missing_path() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let mut raw = Vec::new();
        for i in 0..128 {
            raw.extend(tree_entry(
                "100644",
                format!("file-{i:03}.rs").as_bytes(),
                blob,
            ));
        }
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        FOLDED_INDEX_WORK.with(|work| work.set((0, 0)));
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let budget = RetentionBudget::for_tests();
        let _lease = project.adopt_retention_budget(&budget).unwrap();
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (0, 0));
        assert!(!cached_folded_index(&project));
        assert!(project.unproven_explicit_paths(&[]).is_empty());
        assert_eq!(
            project.probe_explicit_path_absence(Path::new("file-000.rs")),
            brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven
        );
        assert!(!cached_folded_index(&project));
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (0, 0));
        let paths: Vec<_> = (0..128)
            .map(|i| PathBuf::from(format!("missing-{i:03}.rs")))
            .collect();
        assert!(project.unproven_explicit_paths(&paths).is_empty());
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (128, 128));
        for path in &paths {
            assert_eq!(
                project.probe_explicit_path_absence(path),
                brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent
            );
        }
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (128, 256));
    }

    #[test]
    fn folded_index_is_lazy_per_selected_view_and_listing_failure_is_closed() {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let mut raw = tree_entry("100644", b"a.rs", blob);
        raw.extend(tree_entry("100644", b"b.rs", blob));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let whole = Arc::new(
            RevisionImageProject::from_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let selected = whole
            .for_explicit_sources(&[PathBuf::from("a.rs")])
            .unwrap();
        assert!(!cached_folded_index(&whole));
        assert!(!cached_folded_index(&selected));
        let budget = RetentionBudget::for_tests();
        let _lease = selected.adopt_retention_budget(&budget).unwrap();
        FOLDED_INDEX_WORK.with(|work| work.set((0, 0)));
        // The selected view still holds its full build authority; probing it
        // must not allocate the full authority's index.
        let _ = selected.probe_explicit_path_absence(Path::new("missing.rs"));
        assert!(cached_folded_index(&selected));
        assert!(!cached_folded_index(&whole));
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (1, 1));
        let _ = selected.probe_explicit_path_absence(Path::new("another.rs"));
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (1, 2));
        assert!(!cached_folded_index(&whole));
        assert_eq!(
            whole.probe_explicit_path_absence_with_files(Path::new("missing.rs"), |_| None),
            ProjectPathAbsence::PresentOrUnproven
        );
    }

    #[test]
    fn folded_index_pressure_evicts_and_refused_points_scan() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let missing = Path::new("missing.rs");
        let expected = scanned_explicit_absence(&project, missing);
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
        assert!(!cached_folded_index(&project));
        let budget = RetentionBudget::for_test_capacity(16_384);
        let lease = project.adopt_retention_budget(&budget).unwrap();
        let baseline = budget.accounted_bytes();
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
        assert!(cached_folded_index(&project));
        let indexed = budget.accounted_bytes();
        assert!(indexed > baseline);
        // A competing budgeted resident forces LRU eviction, while both the
        // project and its owner lease remain alive.
        // Fill with individually pinned, fixed-size entries instead of one
        // near-capacity Vec: the allocator's size-class estimate can exceed a
        // Vec's requested capacity, making that single entry oversized.
        let pressure = budget.region::<u8, [u8; 32]>("test.revision_pressure", None);
        let mut fillers = Vec::new();
        let mut refused_filler = false;
        for key in 0..=u8::MAX {
            match pressure.insert(key, [0; 32]) {
                BudgetedValue::Retained(filler) => fillers.push(filler),
                BudgetedValue::RequestOwned { .. } => {
                    refused_filler = true;
                    break;
                }
            }
        }
        assert!(!fillers.is_empty());
        assert!(refused_filler, "pinned fillers must exhaust the budget");
        assert!(
            !cached_folded_index(&project),
            "pressure must evict the index"
        );
        assert!(
            budget.capacity_bytes() - budget.accounted_bytes() < indexed - baseline,
            "the remaining space must be too small to readmit the index"
        );
        // The pinned pressure forces an actual refusal. The first attempt
        // builds once; later point probes scan without rebuilding.
        FOLDED_INDEX_WORK.with(|work| work.set((0, 0)));
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (1, 0));
        for _ in 0..3 {
            assert_eq!(project.probe_explicit_path_absence(missing), expected);
        }
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (1, 0));
        drop(fillers);
        // Point calls alone retry after transient pressure; dropping pins makes
        // the residents evictable even before explicit invalidation.
        for _ in 0..33 {
            assert_eq!(project.probe_explicit_path_absence(missing), expected);
        }
        assert!(cached_folded_index(&project));
        // Release the owner while the project remains, freeing its region.
        drop(lease);
        assert!(project.folded_region().is_none());
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
        drop(pressure);
        let refused = RetentionBudget::for_test_capacity(0);
        let refused_lease = project.adopt_retention_budget(&refused).unwrap();
        FOLDED_INDEX_WORK.with(|work| work.set((0, 0)));
        for _ in 0..3 {
            assert_eq!(project.probe_explicit_path_absence(missing), expected);
        }
        assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (0, 0));
        assert!(!cached_folded_index(&project));
        assert_eq!(refused.accounted_bytes(), 0);
        drop(refused_lease);
        assert!(project.folded_region().is_none());
    }

    #[test]
    fn membership_owns_folded_region_until_last_snapshot_drops() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let budget = RetentionBudget::for_tests();
        let listing = project.all_files_with_omissions().unwrap();
        let membership =
            crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::observe(
                Some(listing),
                &project,
                &budget,
            );
        let cloned_membership = Arc::clone(&membership);
        assert_eq!(
            project.probe_explicit_path_absence(Path::new("missing.rs")),
            brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent
        );
        assert!(cached_folded_index(&project));
        drop(membership);
        assert!(cached_folded_index(&project));
        drop(cloned_membership);
        assert!(project.folded_region().is_none());
        assert_eq!(
            project.probe_explicit_path_absence(Path::new("missing.rs")),
            brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent
        );
    }

    #[test]
    fn lazy_index_first_and_later_reads_match_scan_at_each_boundary() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        for (batch, nested, capacity) in [
            (false, false, 0),
            (false, true, 0),
            (true, false, 0),
            (true, true, 0),
            (false, false, 1_000_000),
            (false, true, 1_000_000),
            (true, false, 1_000_000),
            (true, true, 1_000_000),
        ] {
            let project = RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap();
            let budget = RetentionBudget::for_test_capacity(capacity);
            let _lease = project.adopt_retention_budget(&budget).unwrap();
            let tape = AbsenceReadTape::default();
            assert!(project.install_read_recorder(
                brokk_bifrost_core::analyzer::project_reads::ReadCapability::new(tape.clone())
            ));
            let present = Path::new("present.rs");
            assert_eq!(
                scanned_explicit_absence(&project, present),
                project.probe_explicit_path_absence(present)
            );
            let _ = std::mem::take(&mut *tape.0.lock().unwrap());
            assert!(project.unproven_explicit_paths(&[]).is_empty());
            assert!(!cached_folded_index(&project));
            assert!(tape.0.lock().unwrap().is_empty());
            let paths = [PathBuf::from("missing.rs"), PathBuf::from("other.rs")];
            let run = |old: bool| {
                let _outer = nested.then(|| {
                    project
                        .project_read_slot()
                        .unwrap()
                        .path(&project, Path::new("outer"))
                });
                if batch {
                    if old {
                        scanned_explicit_batch(&project, &paths)
                    } else {
                        project.unproven_explicit_paths(&paths)
                    }
                } else {
                    let result = if old {
                        scanned_explicit_absence(&project, &paths[0])
                    } else {
                        project.probe_explicit_path_absence(&paths[0])
                    };
                    vec![PathBuf::from(format!("{result:?}"))]
                }
            };
            for attempt in 0..2 {
                let expected = run(true);
                let expected_reads = std::mem::take(&mut *tape.0.lock().unwrap());
                let actual = run(false);
                let actual_reads = std::mem::take(&mut *tape.0.lock().unwrap());
                assert_eq!(actual, expected);
                assert_eq!(
                    actual_reads, expected_reads,
                    "batch={batch}, nested={nested}, attempt={attempt}"
                );
                assert_eq!(cached_folded_index(&project), capacity != 0);
            }
        }
    }

    #[test]
    fn multiple_live_budget_owners_retire_index_and_disable_reuse() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let first = RetentionBudget::for_test_capacity(1_000_000);
        let second = RetentionBudget::for_test_capacity(1_000_000);
        let lease = project.adopt_retention_budget(&first).unwrap();
        let same = project.adopt_retention_budget(&first).unwrap();
        let missing = Path::new("missing.rs");
        let expected = scanned_explicit_absence(&project, missing);
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
        let owner = project.folded_region().unwrap();
        let pin = owner.entries.get(&0).unwrap();
        assert!(first.accounted_bytes() > 0);
        assert!(project.adopt_retention_budget(&second).is_none());
        assert!(owner.retired.load(Ordering::SeqCst));
        assert!(owner.entries.get(&0).is_none());
        assert!(project.folded_region().is_none());
        assert!(first.accounted_bytes() > 0, "in-flight pin stays charged");
        drop(pin);
        assert_eq!(first.accounted_bytes(), 0);
        assert_eq!(second.accounted_bytes(), 0);
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
        drop((lease, same, owner));
        assert!(project.adopt_retention_budget(&first).is_none());
        assert!(project.adopt_retention_budget(&second).is_none());
    }

    #[test]
    fn concurrent_point_and_batch_share_one_fill_and_record_same_reads() {
        use std::sync::mpsc;
        for leader_batch in [false, true] {
            let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
            let blob = db.write_blob(b"content").unwrap();
            let tree = db
                .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
                .unwrap();
            let root = tempfile::tempdir().unwrap();
            let project = Arc::new(
                RevisionImageProject::from_tree(
                    db,
                    tree.into(),
                    root.path().to_path_buf(),
                    TreeScope::Whole,
                    HostExternalContext::default(),
                    Vec::new(),
                    None,
                )
                .unwrap(),
            );
            let budget = RetentionBudget::for_test_capacity(1_000_000);
            let _lease = project.adopt_retention_budget(&budget).unwrap();
            let owner = project.folded_region().unwrap();
            let tape = AbsenceReadTape::default();
            assert!(project.install_read_recorder(
                brokk_bifrost_core::analyzer::project_reads::ReadCapability::new(tape.clone())
            ));
            let paths = [PathBuf::from("missing.rs"), PathBuf::from("other.rs")];
            let point = scanned_explicit_absence(&project, &paths[0]);
            let batch = scanned_explicit_batch(&project, &paths);
            let mut expected_reads = std::mem::take(&mut *tape.0.lock().unwrap());
            let (resume_tx, resume_rx) = mpsc::sync_channel::<()>(1);
            let resume_rx = Arc::new(Mutex::new(resume_rx));
            let (tx, rx) = mpsc::sync_channel(1);
            *owner.fill_hook.lock().unwrap() = Some(Arc::new({
                let resume_rx = Arc::clone(&resume_rx);
                move || {
                    tx.send(()).unwrap();
                    resume_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .unwrap();
                }
            }));
            std::thread::scope(|scope| {
                let leader = scope.spawn(|| {
                    if leader_batch {
                        assert_eq!(project.unproven_explicit_paths(&paths), batch);
                    } else {
                        assert_eq!(project.probe_explicit_path_absence(&paths[0]), point);
                    }
                });
                rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
                if leader_batch {
                    assert_eq!(project.probe_explicit_path_absence(&paths[0]), point);
                } else {
                    assert_eq!(project.unproven_explicit_paths(&paths), batch);
                }
                resume_tx.send(()).unwrap();
                leader.join().unwrap();
            });
            let mut actual_reads = std::mem::take(&mut *tape.0.lock().unwrap());
            expected_reads.sort();
            actual_reads.sort();
            assert_eq!(actual_reads, expected_reads);
            assert_eq!(owner.fill_count.load(Ordering::Relaxed), 1);
            assert!(cached_folded_index(&project));
            *owner.fill_hook.lock().unwrap() = None;
            assert_eq!(project.probe_explicit_path_absence(&paths[0]), point);
            assert_eq!(project.unproven_explicit_paths(&paths), batch);
            assert_eq!(owner.fill_count.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn contended_many_path_batch_scans_inventory_once_and_preserves_reads() {
        use std::sync::mpsc;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let mut raw = Vec::new();
        for i in 0..128 {
            raw.extend(tree_entry(
                "100644",
                format!("file-{i:03}.rs").as_bytes(),
                blob,
            ));
        }
        raw.extend(tree_entry("100644", "É.rs".as_bytes(), blob));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = Arc::new(
            RevisionImageProject::from_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = project.adopt_retention_budget(&budget).unwrap();
        let owner = project.folded_region().unwrap();
        let tape = AbsenceReadTape::default();
        assert!(project.install_read_recorder(
            brokk_bifrost_core::analyzer::project_reads::ReadCapability::new(tape.clone())
        ));
        let mut paths: Vec<PathBuf> = (0..128)
            .map(|i| PathBuf::from(format!("FILE-{i:03}.rs")))
            .collect();
        paths.extend((0..128).map(|i| PathBuf::from(format!("missing-{i:03}.rs"))));
        paths.extend(
            [
                "e\u{301}.rs",
                "É.rs",
                "FILE-000.rs",
                "nested/missing.rs",
                "../outside",
                "",
            ]
            .into_iter()
            .map(PathBuf::from),
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            paths.push(PathBuf::from(std::ffi::OsString::from_vec(
                b"bad\xff".to_vec(),
            )));
        }
        let expected = scanned_explicit_batch(&project, &paths);
        let expected_reads = std::mem::take(&mut *tape.0.lock().unwrap());
        let (resume_tx, resume_rx) = mpsc::sync_channel::<()>(1);
        let resume_rx = Arc::new(Mutex::new(resume_rx));
        let (tx, rx) = mpsc::sync_channel(1);
        *owner.fill_hook.lock().unwrap() = Some(Arc::new({
            let resume_rx = Arc::clone(&resume_rx);
            move || {
                tx.send(()).unwrap();
                resume_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
            }
        }));
        std::thread::scope(|scope| {
            let leader =
                scope.spawn(|| project.probe_explicit_path_absence(Path::new("leader-missing.rs")));
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            CONTENDED_BATCH_WORK.with(|work| work.set((0, 0, 0)));
            FOLDED_INDEX_WORK.with(|work| work.set((0, 0)));
            assert_eq!(project.unproven_explicit_paths(&paths), expected);
            assert_eq!(
                CONTENDED_BATCH_WORK.with(|work| work.get()),
                (paths.len(), 129, paths.len())
            );
            assert_eq!(FOLDED_INDEX_WORK.with(|work| work.get()), (0, 0));
            assert_eq!(std::mem::take(&mut *tape.0.lock().unwrap()), expected_reads);
            resume_tx.send(()).unwrap();
            assert_eq!(
                leader.join().unwrap(),
                brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent
            );
        });
        assert_eq!(owner.fill_count.load(Ordering::Relaxed), 1);
        assert!(cached_folded_index(&project));
    }

    #[test]
    fn reentrant_fill_scans_and_concurrent_owner_retirement_prevents_publication() {
        use std::sync::mpsc;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"present.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = Arc::new(
            RevisionImageProject::from_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let first = RetentionBudget::for_test_capacity(1_000_000);
        let second = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = project.adopt_retention_budget(&first).unwrap();
        let owner = project.folded_region().unwrap();
        let missing = Path::new("missing.rs");
        let expected = scanned_explicit_absence(&project, missing);
        let (resume_tx, resume_rx) = mpsc::sync_channel::<()>(1);
        let resume_rx = Arc::new(Mutex::new(resume_rx));
        let (tx, rx) = mpsc::sync_channel(1);
        *owner.fill_hook.lock().unwrap() = Some(Arc::new({
            let project = Arc::clone(&project);
            let resume_rx = Arc::clone(&resume_rx);
            move || {
                assert_eq!(
                    project.probe_explicit_path_absence(Path::new("missing.rs")),
                    expected
                );
                tx.send(()).unwrap();
                resume_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
            }
        }));
        std::thread::scope(|scope| {
            let leader = scope.spawn(|| project.probe_explicit_path_absence(missing));
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            assert!(project.adopt_retention_budget(&second).is_none());
            resume_tx.send(()).unwrap();
            assert_eq!(leader.join().unwrap(), expected);
        });
        assert!(owner.retired.load(Ordering::SeqCst));
        assert!(owner.entries.get(&0).is_none());
        assert_eq!(first.accounted_bytes(), 0);
        assert_eq!(second.accounted_bytes(), 0);
        assert_eq!(owner.fill_count.load(Ordering::Relaxed), 1);
        assert_eq!(project.probe_explicit_path_absence(missing), expected);
    }

    #[test]
    fn windowed_image_refuses_unrelated_reentrant_path_observation() {
        use crate::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{LookupQuestion, ReadKey, WorkspaceFactFamily};
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"other.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = Arc::new(
            RevisionImageProject::from_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let _lease = project.adopt_retention_budget(&budget).unwrap();
        let owner = project.folded_region().unwrap();
        *owner.fill_hook.lock().unwrap() = Some(Arc::new({
            let project = Arc::clone(&project);
            move || {
                assert!(project.file_by_rel_path(Path::new("other.rs")).is_some());
            }
        }));
        let analyzer = EmptyAnalyzer::new(project.clone());
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let (answer, reads) = capture_query_reads(&analyzer, || {
            project.probe_exact_path_absence_in_window(Path::new("missing.rs"))
        });
        assert_eq!(answer, ProjectPathAbsence::ProvenAbsent);
        assert!(reads.unattributed_reads() > 0);
        assert_eq!(reads.request_pinned_dependences(), 0);
        assert!(reads.publishable_keys().is_none());
        assert!(
            !reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::WorkspacePathKind,
                        ..
                    },
                    ..
                }
            )),
            "a nested path must not certify the outer negative: {:?}",
            reads.keys()
        );
    }

    #[test]
    fn windowed_bounded_resolver_getter_is_not_certified_or_panicked() {
        use crate::analyzer::i_analyzer::{AnalyzerQueryScope, capture_query_reads};
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{LookupQuestion, ReadKey, WorkspaceFactFamily};
        use brokk_bifrost_core::analyzer::project::{
            BoundedListingResolver, BoundedTreeOmission, ListingUnknown, ProjectPathAbsence,
        };
        struct Resolver {
            source: FileSetProject,
        }
        impl BoundedListingResolver for Resolver {
            fn any_omitted_configuration_file(
                &self,
                _: &dyn Fn(
                    &str,
                    brokk_bifrost_core::analyzer::project::BoundedConfigurationEntry,
                ) -> bool,
                _: &dyn Fn(&str) -> bool,
                _: &brokk_bifrost_core::CancellationToken,
            ) -> Result<bool, brokk_bifrost_core::analyzer::project::ConfigurationListingError>
            {
                Err(ListingUnknown {
                    reason: "not implemented by test resolver".to_owned(),
                }
                .into())
            }
            fn omitted_files(&self, _: &[&str]) -> Result<Vec<String>, ListingUnknown> {
                let _ = self.source.file_by_rel_path(Path::new("other.rs"));
                Ok(Vec::new())
            }
            fn dirs_with_omissions(&self, _: &[&str]) -> Result<Vec<String>, ListingUnknown> {
                Ok(Vec::new())
            }
            fn changed_paths(
                &self,
                _: &dyn BoundedListingResolver,
            ) -> Result<Vec<String>, ListingUnknown> {
                Ok(Vec::new())
            }
        }
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let tree = db.write_object(ObjectType::Tree, &[]).unwrap();
        let root = tempfile::tempdir().unwrap();
        let resolver = Arc::new(Resolver {
            source: FileSetProject::new(root.path(), [PathBuf::from("other.rs")]),
        });
        let omission = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            bounded: Some(Arc::new(
                BoundedTreeOmission::new(tree, Vec::<String>::new()).with_resolver(resolver),
            )),
        };
        let project = Arc::new(
            RevisionImageProject::from_bounded_tree(
                db,
                tree.into(),
                root.path().to_path_buf(),
                Vec::new(),
                vec![omission],
                HostExternalContext::default(),
                None,
            )
            .unwrap(),
        );
        let analyzer = EmptyAnalyzer::new(project.clone());
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let (answer, reads) = capture_query_reads(&analyzer, || {
            project.probe_exact_path_absence_in_window(Path::new("missing.rs"))
        });
        assert_eq!(answer, ProjectPathAbsence::ProvenAbsent);
        assert!(reads.unattributed_reads() > 0);
        assert_eq!(reads.request_pinned_dependences(), 0);
        assert!(
            !reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::WorkspacePathKind,
                        ..
                    },
                    ..
                }
            )),
            "resolver reads cannot certify the outer negative: {:?}",
            reads.keys()
        );
    }

    #[test]
    fn tree_directory_listings_share_the_traversal_budget() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("root.rql"), "(root)").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        fs::write(workspace.path().join("nested/child.rql"), "(child)").unwrap();
        let project =
            crate::revision_input::tree_builder::revision_project_with_edits(workspace.path(), &[]);
        let root = WorkspaceRoot::open_for_project(project).unwrap();
        let directory = root.root_directory().unwrap();
        for (initial, child_fits) in [(2, false), (3, true)] {
            let mut remaining = initial;
            let entries = directory
                .entries_within_budget(&mut remaining)
                .unwrap()
                .unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(remaining, initial - 2);
            let child = entries
                .into_iter()
                .find(|entry| entry.kind() == WorkspaceDirectoryEntryKind::Directory)
                .unwrap()
                .open_directory()
                .unwrap();
            let entries = child.entries_within_budget(&mut remaining).unwrap();
            assert_eq!(entries.is_some(), child_fits);
            assert_eq!(remaining, 0);
        }
    }

    fn tree_entry(mode: &str, name: &[u8], oid: Oid) -> Vec<u8> {
        let mut bytes = format!("{mode} ").into_bytes();
        bytes.extend_from_slice(name);
        bytes.push(0);
        bytes.extend_from_slice(oid.as_bytes());
        bytes
    }

    #[test]
    fn directory_entries_fails_for_exact_parent_with_non_utf8_git_path() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let content = db.write_blob(b"source").unwrap();
        let mut nested_raw = tree_entry("100644", b"bad\xff.rs", content);
        nested_raw.extend(tree_entry("100644", b"good.rs", content));
        let nested = db.write_object(ObjectType::Tree, &nested_raw).unwrap();
        let valid_sibling = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"good.rs", content))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut root_raw = tree_entry("40000", b"nested", nested);
        root_raw.extend(tree_entry("40000", "nested�".as_bytes(), valid_sibling));
        root_raw.extend(tree_entry("100644", b"root.rs", content));
        let tree = db.write_object(ObjectType::Tree, &root_raw).unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();

        assert!(project.directory_entries(Path::new("")).is_ok());
        assert_eq!(
            project
                .directory_entries(Path::new("nested"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let raw_sibling = PathBuf::from(std::ffi::OsString::from_vec(b"nested\xff".to_vec()));
            assert_eq!(
                project.directory_entries(&raw_sibling).unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn directory_entries_fails_when_root_has_non_utf8_git_path() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let content = db.write_blob(b"source").unwrap();
        let tree = db
            .write_object(
                ObjectType::Tree,
                &tree_entry("100644", b"bad\xff.rs", content),
            )
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();

        assert_eq!(
            project.directory_entries(Path::new("")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_entries_fails_for_saved_disk_capture_non_utf8_sibling() {
        use crate::revision_input::tree_builder::SavedDiskCapture;
        use std::os::unix::ffi::OsStringExt;

        let root = tempfile::tempdir().unwrap();
        let raw_name = std::ffi::OsString::from_vec(b"sibling\xff.rs".to_vec());
        match fs::write(root.path().join(raw_name), b"raw name") {
            Ok(()) => {}
            // APFS refuses non-UTF-8 names with EILSEQ (#10379), so the saved
            // disk capture cannot hold the sibling this test needs there.
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => return,
            Err(error) => panic!("non-UTF-8 sibling: {error:?}"),
        }
        fs::write(root.path().join("sibling�.rs"), b"valid name").unwrap();
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let capture = SavedDiskCapture::capture(root.path(), &db, u64::MAX).unwrap();
        use std::os::unix::ffi::OsStrExt;
        assert!(capture.omissions.iter().any(|omission| {
            omission.reason == WorkspaceFileOmissionReason::NonUtf8Name
                && omission
                    .path
                    .file_name()
                    .is_some_and(|name| name.as_bytes() == b"sibling\xff.rs")
        }));
        let project = RevisionImageProject::from_tree(
            db,
            capture.tree_oid,
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            capture.omissions,
            None,
        )
        .unwrap();

        assert_eq!(
            project.directory_entries(Path::new("")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_entries_refuses_raw_omission_below_invalid_component() {
        use std::os::unix::ffi::OsStringExt;

        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let content = db.write_blob(b"source").unwrap();
        let sibling = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"file.go", content))
            .unwrap();
        let tree = db
            .write_object(
                ObjectType::Tree,
                &tree_entry("40000", "bad�".as_bytes(), sibling),
            )
            .unwrap();
        let omitted_path =
            PathBuf::from(std::ffi::OsString::from_vec(b"bad\xff".to_vec())).join("file.go");
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: omitted_path,
                reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
                bounded: None,
            }],
            None,
        )
        .unwrap();

        assert_eq!(
            project.directory_entries(Path::new("")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert!(project.directory_entries(Path::new("bad�")).is_ok());
    }

    #[test]
    fn revision_blob_size_uses_header_for_large_blob() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let bytes = vec![b'x'; 32 * 1024 * 1024];
        let oid = db.write_blob(&bytes).unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"large.ts", oid))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let file = ProjectFile::new(project.root(), Path::new("large.ts").to_path_buf());
        let materializations = || FULL_BLOB_MATERIALIZATION_COUNT.with(std::cell::Cell::get);
        let before = materializations();

        assert_eq!(
            project.revision_blob_size_bytes(&file).unwrap(),
            Some(bytes.len() as u64)
        );
        assert_eq!(
            materializations(),
            before,
            "header sizing must not materialize the large blob"
        );

        let snapshot = project.read_file_snapshot(&file).unwrap();
        assert_eq!(snapshot.bytes().len(), bytes.len());
        assert_eq!(
            materializations(),
            before + 1,
            "the full-read control must hit the byte materialization path"
        );
    }

    #[test]
    fn tree_object_database_isolates_alternates_and_bounds_concurrent_handles() {
        let alternate_dir = tempfile::tempdir().unwrap();
        let alternate = Repository::init_bare(alternate_dir.path()).unwrap();
        let old = alternate.blob(b"alternate object").unwrap();
        let object_dir = alternate.path().join("objects");
        let db = Arc::new(
            RevisionObjectDatabase::new_ephemeral(std::slice::from_ref(&object_dir)).unwrap(),
        );
        let old_hex = old.to_string();
        let object_file = object_dir.join(&old_hex[..2]).join(&old_hex[2..]);
        let before = fs::metadata(&object_file).unwrap().modified().unwrap();
        assert_eq!(db.write_blob(b"alternate object").unwrap(), old);
        assert_eq!(
            fs::metadata(&object_file).unwrap().modified().unwrap(),
            before
        );
        let own = db.write_blob(b"owned object").unwrap();
        let own_hex = own.to_string();
        assert!(!object_dir.join(&own_hex[..2]).join(&own_hex[2..]).exists());
        std::thread::scope(|scope| {
            for _ in 0..40 {
                let db = Arc::clone(&db);
                scope.spawn(move || {
                    for _ in 0..10 {
                        assert_eq!(
                            db.read_blob_bounded(Path::new("own"), own, 32).unwrap(),
                            BlobReadOutcome::Bytes(b"owned object".to_vec())
                        );
                    }
                });
            }
        });
        assert!(db.idle.lock().unwrap().len() <= db.idle_limit);
        drop(alternate);
        let status = Command::new("git")
            .arg("--git-dir")
            .arg(alternate_dir.path())
            .args(["gc", "--prune=now"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!object_file.exists());
        assert_eq!(
            db.read_blob_bounded(Path::new("old"), old, 100).unwrap(),
            BlobReadOutcome::MissingObject(old)
        );
    }

    #[test]
    fn tree_ignore_rejects_invalid_utf8_like_filesystem() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, RetainedIgnoreObservation};

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::write(root.join("main.rs"), b"fn main() {}\n").unwrap();
        let live = FilesystemProject::new(&root).unwrap();
        let rules = b"main\xff.rs\n";
        fs::write(root.join(".bifrostignore"), rules).unwrap();
        live.invalidate_cached_file_listing();

        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let rules_oid = objects.write_blob(rules).unwrap();
        let source_oid = objects.write_blob(b"fn main() {}\n").unwrap();
        let mut raw = tree_entry("100644", b".bifrostignore", rules_oid);
        raw.extend(tree_entry("100644", b"main.rs", source_oid));
        let tree = objects.write_object(ObjectType::Tree, &raw).unwrap();
        let project = RevisionImageProject::from_tree(
            objects,
            tree.into(),
            root,
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let live_error = live.is_bifrostignored(Path::new("main.rs")).unwrap_err();
        let tree_error = project.is_bifrostignored(Path::new("main.rs")).unwrap_err();
        assert_eq!(live_error.operation, tree_error.operation);
        assert_eq!(live_error.cause.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(tree_error.cause.kind(), live_error.cause.kind());
        assert!(matches!(
            live.retained_ignore_observation(),
            RetainedIgnoreObservation::Failed(_)
        ));
        assert!(matches!(
            project.retained_ignore_observation(),
            RetainedIgnoreObservation::Failed(_)
        ));
        assert_eq!(
            project.all_files().unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn tree_link_target_with_literal_backslash_keeps_its_kind() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let file = db.write_blob(b"data").unwrap();
        let link = db.write_blob(b"dir\\file").unwrap();
        let mut raw = tree_entry("120000", b"alias", link);
        raw.extend(tree_entry("100644", b"dir\\file", file));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let image = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let listing = image.all_files_with_omissions().unwrap();
        let row = listing
            .omissions()
            .iter()
            .find(|row| row.path == Path::new("alias"))
            .unwrap();
        assert_eq!(row.reason, WorkspaceFileOmissionReason::Symlink);
        assert_eq!(
            row.link_target,
            if cfg!(windows) {
                None
            } else {
                Some(PathBuf::from("dir\\file"))
            }
        );
    }

    #[test]
    fn tree_project_reads_objects_and_refuses_symlinks_binary_and_oversize() {
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let text = db.write_blob(b"fn main() {}\n").unwrap();
        let binary = db.write_blob(b"\0\xffbad").unwrap();
        let link = db.write_blob(b"main.rs").unwrap();
        let lossy = db.write_blob(b"//\xff\n").unwrap();
        let nul = db.write_blob(b"x\0y").unwrap();
        let mut raw = tree_entry("100644", b"binary.xyz", binary);
        raw.extend(tree_entry("120000", b"link", link));
        raw.extend(tree_entry("100644", b"main.rs", text));
        raw.extend(tree_entry("100644", b"nonutf8.rs", lossy));
        raw.extend(tree_entry("100644", b"payload.xyz", nul));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let project = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            Some(root.clone()),
        )
        .unwrap();
        let main = ProjectFile::new(root.clone(), "main.rs");
        assert_eq!(project.read_source(&main).unwrap(), "fn main() {}\n");
        assert_eq!(project.read_disk_bytes(&main).unwrap(), b"fn main() {}\n");
        assert!(project.open_disk_file(&main).is_err());
        assert_eq!(project.read_source_limited(&main, 4).unwrap(), None);
        assert_eq!(
            project
                .read_source(&ProjectFile::new(root.clone(), "binary.xyz"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(project.persistence_root(), Some(root.as_path()));
        assert_eq!(
            project.path_kind(Path::new("link")),
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Refused
        );
        assert_eq!(
            project
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .as_slice(),
            [WorkspaceFileOmission {
                directory_entries: None,
                link_target: Some(PathBuf::from("main.rs")),
                path: PathBuf::from("link"),
                reason: WorkspaceFileOmissionReason::Symlink,
                bounded: None,
            }]
        );
        assert_eq!(project.authoritative_files().unwrap().len(), 4);
        let lossy_file = ProjectFile::new(root.clone(), "nonutf8.rs");
        let lossy_snapshot = project.read_source_snapshot(&lossy_file).unwrap();
        assert_eq!(lossy_snapshot.source(), "//\u{fffd}\n");
        assert_eq!(lossy_snapshot.oid(), lossy);
        assert_eq!(
            project
                .read_source(&ProjectFile::new(root.clone(), "payload.xyz"))
                .unwrap(),
            "x\0y"
        );
        let incomplete = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::from("lost"),
                reason: WorkspaceFileOmissionReason::WalkError,
                bounded: None,
            }],
            Some(root),
        )
        .unwrap();
        assert_eq!(
            incomplete
                .all_files_with_omissions()
                .unwrap()
                .omissions()
                .len(),
            2
        );
        for path in ["lost", "lost/child.rs"] {
            assert_eq!(
                incomplete.path_kind(Path::new(path)),
                brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Indeterminate
            );
            assert_eq!(
                incomplete.lookup_literal(Path::new(path)).1,
                brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Indeterminate
            );
        }
        assert_eq!(
            incomplete.path_kind(Path::new("other.rs")),
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent
        );
        assert_ne!(project.view_stamp(), incomplete.view_stamp());
        let subset = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            project.root().to_path_buf(),
            TreeScope::Subset(Arc::new(BTreeSet::from([PathBuf::from("main.rs")]))),
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert!(matches!(
            subset.build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        ));
        let wrong_kind = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"bad.rs", tree))
            .unwrap();
        let invalid = RevisionImageProject::from_tree(
            db,
            wrong_kind.into(),
            subset.root().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let invalid_file = ProjectFile::new(invalid.root().to_path_buf(), "bad.rs");
        assert_eq!(
            invalid.read_disk_bytes(&invalid_file).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(
            invalid
                .read_file_snapshot(&invalid_file)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn tree_project_does_not_admit_analyzer_owned_blobs() {
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let hidden_oid = objects.write_blob(b"fn private() {}\n").unwrap();
        let keep_oid = objects.write_blob(b"fn visible() {}\n").unwrap();
        let cache = objects
            .write_object(
                ObjectType::Tree,
                &tree_entry("100644", b"hidden.rs", hidden_oid),
            )
            .unwrap();
        let bifrost = objects
            .write_object(ObjectType::Tree, &tree_entry("40000", b"cache", cache))
            .unwrap();
        let mut raw = tree_entry("40000", b".bifrost", bifrost);
        raw.extend(tree_entry("100644", b"keep.rs", keep_oid));
        let tree = objects.write_object(ObjectType::Tree, &raw).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        let project = RevisionImageProject::from_tree(
            Arc::clone(&objects),
            tree.into(),
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let hidden = ProjectFile::new(root.clone(), ".bifrost/cache/hidden.rs");
        let visible = ProjectFile::new(root, "keep.rs");
        assert_eq!(
            project.authoritative_files().unwrap(),
            BTreeSet::from([visible.clone()])
        );
        assert!(project.file_by_rel_path(hidden.rel_path()).is_none());
        assert!(project.blob_identities().oid_for(&hidden).is_none());
        assert!(project.object_blobs.oid_for(&hidden).is_none());
        assert!(project.read_disk_bytes(&hidden).is_err());
        assert!(project.read_file_snapshot(&hidden).is_err());
        assert!(project.read_source_snapshot(&hidden).is_err());
        assert!(project.read_source(&hidden).is_err());
        assert_eq!(project.read_source(&visible).unwrap(), "fn visible() {}\n");
        let subset = RevisionImageProject::from_tree(
            objects,
            tree.into(),
            visible.root().to_path_buf(),
            TreeScope::Subset(Arc::new(BTreeSet::from([
                hidden.rel_path().to_path_buf(),
                visible.rel_path().to_path_buf(),
            ]))),
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert!(subset.blob_identities().oid_for(&hidden).is_none());
        assert!(subset.object_blobs.oid_for(&hidden).is_none());
        assert!(subset.file_by_rel_path(hidden.rel_path()).is_none());
        assert!(subset.read_source(&hidden).is_err());
    }

    #[test]
    fn tree_inventory_refuses_hostile_components_and_deep_trees() {
        assert_eq!(
            safe_tree_entry_path("pkg/inner/file.rs").unwrap(),
            PathBuf::from("pkg").join("inner").join("file.rs")
        );
        for path in [
            "",
            "/a",
            "a/",
            "a//b",
            "a/./b",
            "a/../b",
            "a\\b",
            "dir/C:relative",
        ] {
            assert!(safe_tree_entry_path(path).is_err(), "accepted {path:?}");
        }
        for name in ["", ".", "..", "a/b", "a\\b", "a\0b", "a:b"] {
            assert!(safe_tree_entry_name(name).is_err(), "accepted {name:?}");
        }
        let db = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let blob = db.write_blob(b"x").unwrap();
        for name in [b"".as_slice(), b".", b"..", b"a/b", b"bad\\name", b"a:b"] {
            let raw = tree_entry("100644", name, blob);
            if let Ok(hostile) = db.write_object(ObjectType::Tree, &raw)
                && let Ok((_, _, omissions, _)) =
                    RevisionPathInventory::from_tree_oid(&db, hostile.into(), &TreeScope::Whole)
            {
                assert!(
                    omissions
                        .iter()
                        .any(|o| o.reason == WorkspaceFileOmissionReason::WalkError),
                    "tree accepted hostile name {name:?}"
                );
            }
        }
        let mut tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"file", blob))
            .unwrap();
        for _ in 0..258 {
            tree = db
                .write_object(ObjectType::Tree, &tree_entry("40000", b"d", tree))
                .unwrap();
        }
        let (_, blobs, omissions, _) =
            RevisionPathInventory::from_tree_oid(&db, tree.into(), &TreeScope::Whole).unwrap();
        assert!(blobs.is_empty());
        assert!(
            omissions
                .iter()
                .any(|o| o.reason == WorkspaceFileOmissionReason::WalkError)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a committed revision read the live checkout's .bifrost/packs.json"
    )]
    fn committed_revision_config_documents_are_answered_by_the_tree_alone() {
        use crate::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
        use crate::workspace_document::read_project_config_document;

        let live = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(live.path().join(".bifrost")).unwrap();
        // A host fallback would return this document, so the absent-tree
        // answer below proves the live checkout was never read.
        std::fs::write(live.path().join(".bifrost/packs.json"), b"not JSON").unwrap();

        let objects = std::sync::Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let packs = br#"{"schema_version":1,"ecosystems":[]}"#;
        let with_document = SyntheticTreeBuilder::build(
            &objects,
            None,
            &[TreeChange::UpsertBytes {
                rel_path: PathBuf::from(".bifrost/packs.json"),
                bytes: packs.to_vec(),
                mode: 0o100644,
            }],
        )
        .unwrap();
        let empty = SyntheticTreeBuilder::build(&objects, None, &[]).unwrap();
        // Also plant a poisoned document at `<synthetic-root>/.bifrost/packs.json`
        // so the test proves the synthetic root is never probed on the host disk.
        let synthetic_root = live.path().join("tree-root");
        std::fs::create_dir_all(synthetic_root.join(".bifrost")).unwrap();
        std::fs::write(synthetic_root.join(".bifrost/packs.json"), b"not JSON").unwrap();

        let opened = |tree| {
            RevisionImageProject::from_tree(
                std::sync::Arc::clone(&objects),
                tree,
                synthetic_root.clone(),
                TreeScope::Whole,
                HostExternalContext::for_committed_revision(Some(live.path().to_path_buf())),
                Vec::new(),
                None,
            )
            .unwrap()
        };

        let project = opened(with_document);
        assert!(
            !project
                .host_external_context()
                .expect("a tree-backed project has a host context")
                .allows_host_workspace_fallback()
        );
        let document = read_project_config_document(
            &project,
            Path::new(".bifrost/packs.json"),
            &["json"],
            u64::MAX,
        )
        .unwrap()
        .expect("the tree's own packs document is read");
        assert_eq!(document.source(), std::str::from_utf8(packs).unwrap());

        let project = opened(empty);
        assert!(
            read_project_config_document(
                &project,
                Path::new(".bifrost/packs.json"),
                &["json"],
                u64::MAX,
            )
            .unwrap()
            .is_none(),
            "a committed revision must not read the live checkout's packs document"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: explicit-source diff baselines hid committed .bifrost/semantic-models"
    )]
    fn explicit_source_revision_image_preserves_committed_semantic_models() {
        use crate::analyzer::packs_document::workspace_models_present;
        use crate::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
        use crate::workspace_document::read_project_config_document;

        let live = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(live.path().join(".bifrost/semantic-models")).unwrap();
        std::fs::write(
            live.path().join(".bifrost/semantic-models/live-only.json"),
            b"{}",
        )
        .unwrap();

        let objects = std::sync::Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let toolchains = br#"{"schema_version":1,"toolchains":[]}"#;
        let with_models_tree = SyntheticTreeBuilder::build(
            &objects,
            None,
            &[
                TreeChange::UpsertBytes {
                    rel_path: PathBuf::from("src/lib.rs"),
                    bytes: b"pub fn alpha() {}\n".to_vec(),
                    mode: 0o100644,
                },
                TreeChange::UpsertBytes {
                    rel_path: PathBuf::from(".bifrost/semantic-models/committed.json"),
                    bytes: b"{}".to_vec(),
                    mode: 0o100644,
                },
                TreeChange::UpsertBytes {
                    rel_path: PathBuf::from(".bifrost/jvm-toolchains.json"),
                    bytes: toolchains.to_vec(),
                    mode: 0o100644,
                },
            ],
        )
        .unwrap();
        let without_models_tree = SyntheticTreeBuilder::build(
            &objects,
            None,
            &[TreeChange::UpsertBytes {
                rel_path: PathBuf::from("src/lib.rs"),
                bytes: b"pub fn alpha() {}\n".to_vec(),
                mode: 0o100644,
            }],
        )
        .unwrap();

        let open_scoped = |tree| {
            let full = Arc::new(
                RevisionImageProject::from_revision_tree(
                    Arc::clone(&objects),
                    tree,
                    RevisionImageProject::synthetic_revision_root("scoped-models", tree),
                    None,
                    HostExternalContext::for_committed_revision(Some(live.path().to_path_buf())),
                    None,
                )
                .unwrap(),
            );
            full.for_explicit_sources(&[PathBuf::from("src/lib.rs")])
                .unwrap()
        };

        let scoped_with = open_scoped(with_models_tree);
        assert_eq!(
            scoped_with.visible_files(),
            vec![PathBuf::from("src/lib.rs")]
        );
        assert!(
            workspace_models_present(&scoped_with),
            "explicit-source base must still see committed .bifrost/semantic-models"
        );
        let toolchain_doc = read_project_config_document(
            &scoped_with,
            Path::new(".bifrost/jvm-toolchains.json"),
            &["json"],
            u64::MAX,
        )
        .unwrap()
        .expect("explicit-source base must still read committed .bifrost/jvm-toolchains.json");
        assert_eq!(
            toolchain_doc.source(),
            std::str::from_utf8(toolchains).unwrap()
        );

        let scoped_without = open_scoped(without_models_tree);
        assert_eq!(
            scoped_without.visible_files(),
            vec![PathBuf::from("src/lib.rs")]
        );
        assert!(
            !workspace_models_present(&scoped_without),
            "explicit-source base without committed models must not fall back to live checkout"
        );
    }

    // Reference implementation of directory_entries before the indexed lookup.
    fn scan_directory_entries(
        project: &RevisionImageProject,
        parent: &Path,
    ) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _read = project
            .project_read_slot()
            .map(|slot| slot.directory(project, parent));
        if parent.to_str().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "directory path is not valid UTF-8",
            ));
        }
        let key = brokk_bifrost_core::path_utils::workspace_relative_slash_path(parent);
        if project.non_utf8_omission_parents.contains(&key) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("directory listing is incomplete at `{key}`: non-UTF-8 Git path"),
            ));
        }
        let mut entries = project.files.directory_entries(parent)?;
        if let Some(inventory) = &project.paths.inventory {
            use brokk_bifrost_core::git_file::RevisionEntryMode as Mode;
            let prefix = if key.is_empty() {
                String::new()
            } else {
                format!("{key}/")
            };
            entries.extend(
                inventory
                    .nodes
                    .range(prefix.clone()..)
                    .take_while(|(path, _)| path.starts_with(&prefix))
                    .filter(|(path, mode)| {
                        !path[prefix.len()..].contains('/')
                            && matches!(
                                mode,
                                Mode::Directory
                                    | Mode::Symlink
                                    | Mode::Gitlink
                                    | Mode::Other(_)
                                    | Mode::Unknown(_)
                            )
                    })
                    .map(|(path, _)| {
                        ProjectFile::new(project.root().to_path_buf(), PathBuf::from(path))
                    }),
            );
        }
        Ok(entries)
    }

    #[derive(Clone, Default)]
    struct DirectoryTape(Arc<std::sync::Mutex<Vec<(String, PathBuf, String)>>>);

    impl brokk_bifrost_core::analyzer::internal_memo_partitions::DeferredMemoAttribution
        for DirectoryTape
    {
        fn capture_deferred(
            &self,
            build: &mut dyn FnMut(),
        ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
            use brokk_bifrost_core::analyzer::project_reads::ErasedReadAttribution;
            self.capture(build)
        }
    }
    impl brokk_bifrost_core::analyzer::project_reads::ErasedReadAttribution for DirectoryTape {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            true
        }
        fn record(
            &self,
            _: &dyn Project,
            read: brokk_bifrost_core::analyzer::project_reads::ProjectRead<'_>,
            receipt: brokk_bifrost_core::analyzer::project_reads::ProjectReadReceipt,
        ) {
            use brokk_bifrost_core::analyzer::project_reads::ProjectRead;
            let (kind, path) = match read {
                ProjectRead::Directory { rel_path } => ("directory", rel_path.to_path_buf()),
                _ => ("other", PathBuf::new()),
            };
            self.0
                .lock()
                .unwrap()
                .push((kind.to_string(), path, format!("{receipt:?}")));
        }
        fn record_inventory(
            &self,
            _: &brokk_bifrost_core::analyzer::project_reads::InventoryReadReceipt,
        ) {
            panic!("unexpected inventory read")
        }
        fn capture_identity(
            &self,
        ) -> Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity> {
            None
        }
        fn record_unattributed(&self) {
            panic!("unexpected unattributed read")
        }
        fn capture(
            &self,
            _: &mut dyn FnMut(),
        ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
            unimplemented!()
        }
        fn capture_authority(
            &self,
            _: &mut dyn FnMut(),
        ) -> brokk_bifrost_core::analyzer::project_reads::ErasedCapturedReads {
            unimplemented!()
        }
        fn replay(
            &self,
            _: &[brokk_bifrost_core::analyzer::project_reads::OpaqueReadReceipt],
            _: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
        ) {
            unimplemented!()
        }
    }

    fn compare_directory_scan(project: &RevisionImageProject, parent: &Path, tape: &DirectoryTape) {
        let expected =
            scan_directory_entries(project, parent).map_err(|e| (e.kind(), e.to_string()));
        let before = std::mem::take(&mut *tape.0.lock().unwrap());
        assert_eq!(
            before.len(),
            1,
            "reference must record a directory read at {parent:?}"
        );
        assert_eq!(
            (&*before[0].0, before[0].1.as_path()),
            ("directory", parent)
        );
        let actual = project
            .directory_entries(parent)
            .map_err(|e| (e.kind(), e.to_string()));
        let after = std::mem::take(&mut *tape.0.lock().unwrap());
        assert_eq!(actual, expected, "directory {parent:?}");
        assert_eq!(after, before, "directory receipt {parent:?}");
    }

    fn compare_exact_scan(
        project: &RevisionImageProject,
        file: &ProjectFile,
        tape: &DirectoryTape,
    ) {
        let parent = file.rel_path().parent().expect("file parent");
        let expected = scan_directory_entries(project, parent)
            .map(|entries| entries.contains(file))
            .map_err(|e| (e.kind(), e.to_string()));
        let before = std::mem::take(&mut *tape.0.lock().unwrap());
        assert_eq!(
            before.len(),
            1,
            "reference must record a directory read at {parent:?}"
        );
        assert_eq!(
            (&*before[0].0, before[0].1.as_path()),
            ("directory", parent)
        );
        let actual = project
            .has_exact_directory_entry(file)
            .map_err(|e| (e.kind(), e.to_string()));
        let after = std::mem::take(&mut *tape.0.lock().unwrap());
        assert_eq!(actual, expected, "exact entry {:?}", file.rel_path());
        assert_eq!(after, before, "exact receipt {:?}", file.rel_path());
    }

    #[test]
    fn directory_and_exact_entries_match_scan_and_record_reads() {
        use brokk_bifrost_core::analyzer::project_reads::ReadCapability;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let empty = db.write_object(ObjectType::Tree, &[]).unwrap();
        let mut nested_raw = tree_entry("100644", b"kept.rs", blob);
        nested_raw.extend(tree_entry("100644", b"omitted.rs", blob));
        let nested = db.write_object(ObjectType::Tree, &nested_raw).unwrap();
        let mut bad_raw = tree_entry("100644", b"bad\xff.rs", blob);
        bad_raw.extend(tree_entry("100644", b"good.rs", blob));
        let bad = db.write_object(ObjectType::Tree, &bad_raw).unwrap();
        let cargo = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"other", blob))
            .unwrap();
        let mut raw = tree_entry("40000", b".cargo", cargo);
        raw.extend(tree_entry("100644", b"Case.rs", blob));
        raw.extend(tree_entry("40000", b"bad", bad));
        raw.extend(tree_entry("40000", b"empty", empty));
        raw.extend(tree_entry("160000", b"gitlink", blob));
        raw.extend(tree_entry("120000", b"link", blob));
        raw.extend(tree_entry("40000", b"nested", nested));
        raw.extend(tree_entry("100644", b"root.rs", blob));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let make = |scope| {
            Arc::new(
                RevisionImageProject::from_tree(
                    Arc::clone(&db),
                    tree.into(),
                    root.path().to_path_buf(),
                    scope,
                    HostExternalContext::default(),
                    vec![WorkspaceFileOmission {
                        directory_entries: None,
                        link_target: None,
                        path: PathBuf::from("nested/omission.rs"),
                        reason: WorkspaceFileOmissionReason::NotSupplied,
                        bounded: None,
                    }],
                    None,
                )
                .unwrap(),
            )
        };
        let whole = make(TreeScope::Whole);
        let subset = make(TreeScope::Subset(Arc::new(BTreeSet::from([
            PathBuf::from("nested/kept.rs"),
        ]))));
        let explicit = Arc::new(
            whole
                .for_explicit_sources(&[PathBuf::from("nested/kept.rs")])
                .unwrap(),
        );
        for project in [whole, subset, explicit] {
            let tape = DirectoryTape::default();
            assert!(project.install_read_recorder(ReadCapability::new(tape.clone())));
            for parent in [
                "", ".", "nested", "./nested", "nested/", "nested//", ".cargo", "empty", "missing",
                "link", "bad",
            ] {
                compare_directory_scan(&project, Path::new(parent), &tape);
            }
            for path in [
                "root.rs",
                "Case.rs",
                "case.rs",
                ".cargo/config",
                ".cargo/config.toml",
                "nested/kept.rs",
                "nested/omitted.rs",
                "nested/omission.rs",
                "nested/missing.rs",
                "empty",
                "gitlink",
                "link",
                "missing/file.rs",
                "bad/good.rs",
            ] {
                compare_exact_scan(&project, &ProjectFile::new(project.root(), path), &tape);
            }
            compare_exact_scan(
                &project,
                &ProjectFile::new(root.path().join("other"), "root.rs"),
                &tape,
            );
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                let raw_parent = PathBuf::from(std::ffi::OsString::from_vec(b"bad\xff".to_vec()));
                compare_directory_scan(&project, &raw_parent, &tape);
                compare_exact_scan(
                    &project,
                    &ProjectFile::new(project.root(), raw_parent.join("file.rs")),
                    &tape,
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17869: bounded diff omitted tracked Cargo configuration and failed both endpoint analyses"
    )]
    fn bounded_cargo_metadata_authority() {
        use brokk_bifrost_core::analyzer::project::BoundedTreeOmission;
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let manifest = db
            .write_blob(b"[package]\nname='fixture'\nversion='0.1.0'\n")
            .unwrap();
        let config = db.write_blob(b"historical configuration").unwrap();
        let missing = Oid::from_str("1111111111111111111111111111111111111111").unwrap();
        let root = tempfile::tempdir().unwrap();
        for (mode, oid, omitted) in [
            ("100644", config, false),
            ("120000", config, false),
            ("100644", missing, false),
            ("100644", config, true),
        ] {
            let cargo = db
                .write_object(ObjectType::Tree, &tree_entry(mode, b"config.toml", oid))
                .unwrap();
            let mut raw = tree_entry("40000", b".cargo", cargo);
            raw.extend(tree_entry("100644", b"Cargo.toml", manifest));
            let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
            let mut omissions = vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::BoundedTree,
                bounded: Some(Arc::new(BoundedTreeOmission::new(
                    tree,
                    vec!["Cargo.toml".to_string()],
                ))),
            }];
            if omitted {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: PathBuf::from(".cargo/config.toml"),
                    reason: WorkspaceFileOmissionReason::WalkError,
                    bounded: None,
                });
            }
            let project = RevisionImageProject::from_bounded_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                vec![(PathBuf::from("Cargo.toml"), manifest)],
                omissions,
                HostExternalContext::default(),
                None,
            )
            .unwrap();
            let path = Path::new(".cargo/config.toml");
            let (file, kind) = project.lookup_literal(path);
            if omitted {
                assert_eq!(kind, WorkspacePathKind::Indeterminate);
            } else if mode == "120000" {
                assert_eq!(kind, WorkspacePathKind::Refused);
            } else if oid == missing {
                assert_eq!(kind, WorkspacePathKind::Indeterminate);
                assert!(file.is_none());
            } else {
                assert_eq!(kind, WorkspacePathKind::File);
                assert_eq!(
                    project.read_file_snapshot(&file.unwrap()).unwrap().bytes(),
                    b"historical configuration"
                );
                assert!(!project.visible_files().contains(&path.to_path_buf()));
            }
            assert_eq!(
                project.lookup_literal(Path::new(".cargo/config")).1,
                WorkspacePathKind::Absent
            );
        }

        // A frozen worktree overlay replacing or deleting the config shadows
        // the base blob: it is never served as the endpoint's bytes.
        let cargo = db
            .write_object(
                ObjectType::Tree,
                &tree_entry("100644", b"config.toml", config),
            )
            .unwrap();
        let mut raw = tree_entry("40000", b".cargo", cargo);
        raw.extend(tree_entry("100644", b"Cargo.toml", manifest));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        for replaced in [true, false] {
            let (present, absent) = if replaced {
                (vec![".cargo/config.toml".to_string()], Vec::new())
            } else {
                (Vec::new(), vec![".cargo/config.toml".to_string()])
            };
            let project = RevisionImageProject::from_bounded_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                vec![(PathBuf::from("Cargo.toml"), manifest)],
                vec![WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: PathBuf::new(),
                    reason: WorkspaceFileOmissionReason::BoundedTree,
                    bounded: Some(Arc::new(BoundedTreeOmission::with_overlay(
                        tree,
                        vec!["Cargo.toml".to_string()],
                        present,
                        absent,
                    ))),
                }],
                HostExternalContext::default(),
                None,
            )
            .unwrap();
            let (file, kind) = project.lookup_literal(Path::new(".cargo/config.toml"));
            if replaced {
                assert_eq!(kind, WorkspacePathKind::File);
                assert!(project.read_file_snapshot(&file.unwrap()).is_err());
            } else {
                assert_eq!(kind, WorkspacePathKind::Absent);
            }
        }

        // A root `Unknown` fallback (listing unknown, no overlay record) keeps
        // the pinned Bifrost documents readable but does not admit Cargo
        // configuration from the base tree.
        let packs = db.write_blob(b"{}").unwrap();
        let bifrost = db
            .write_object(
                ObjectType::Tree,
                &tree_entry("100644", b"packs.json", packs),
            )
            .unwrap();
        let mut raw = tree_entry("40000", b".bifrost", bifrost);
        raw.extend(tree_entry("40000", b".cargo", cargo));
        raw.extend(tree_entry("100644", b"Cargo.toml", manifest));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let project = RevisionImageProject::from_bounded_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            vec![(PathBuf::from("Cargo.toml"), manifest)],
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::Unknown,
                bounded: None,
            }],
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let (file, kind) = project.lookup_literal(Path::new(".bifrost/packs.json"));
        assert_eq!(kind, WorkspacePathKind::File);
        assert_eq!(
            project.read_file_snapshot(&file.unwrap()).unwrap().bytes(),
            b"{}"
        );
        assert_eq!(
            project.lookup_literal(Path::new(".cargo/config.toml")).1,
            WorkspacePathKind::Indeterminate
        );
        assert_eq!(
            project.lookup_literal(Path::new("Cargo.toml")).1,
            WorkspacePathKind::File
        );
    }

    #[test]
    fn bounded_directory_entries_match_scan_for_deep_implied_ancestors() {
        use brokk_bifrost_core::analyzer::project_reads::ReadCapability;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"content").unwrap();
        let mut tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"file.rs", blob))
            .unwrap();
        for name in [b"four".as_slice(), b"three", b"two", b"one"] {
            tree = db
                .write_object(ObjectType::Tree, &tree_entry("40000", name, tree))
                .unwrap();
        }
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_bounded_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            vec![(PathBuf::from("one/two/three/four/file.rs"), blob)],
            Vec::new(),
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        assert!(project.paths.inventory.is_none());
        let tape = DirectoryTape::default();
        assert!(project.install_read_recorder(ReadCapability::new(tape.clone())));
        for parent in [
            "",
            "one",
            "one/two",
            "one/two/three",
            "one/two/three/four",
            "one/two/missing",
        ] {
            compare_directory_scan(&project, Path::new(parent), &tape);
        }
        for path in [
            "one",
            "one/two",
            "one/two/three",
            "one/two/three/four",
            "one/two/three/four/file.rs",
            "one/two/three/four/missing.rs",
        ] {
            compare_exact_scan(&project, &ProjectFile::new(project.root(), path), &tape);
        }
    }
    #[test]
    #[cfg(unix)]
    #[brokk_bifrost_test_macros::hardwon(
        "#20757: capture omissions must constrain directory-link certificates"
    )]
    fn certified_directory_link_capture_omissions_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir(root.join("data")).unwrap();
        fs::create_dir(root.join("other")).unwrap();
        fs::write(root.join("data/a.rs"), "fn a() {}\n").unwrap();
        fs::write(root.join("other/b.rs"), "fn b() {}\n").unwrap();
        std::os::unix::fs::symlink("data", root.join("link")).unwrap();
        let repo = Repository::init(&root).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let tree = index.write_tree().unwrap();
        let db = Arc::new(
            RevisionObjectDatabase::new_ephemeral(&[repo.path().join("objects")]).unwrap(),
        );
        for (path, reason) in [
            ("data/sub", WorkspaceFileOmissionReason::WalkError),
            ("data", WorkspaceFileOmissionReason::WalkError),
            ("other/x.rs", WorkspaceFileOmissionReason::Unknown),
            ("other/x.rs", WorkspaceFileOmissionReason::WalkError),
            ("forged", WorkspaceFileOmissionReason::SymlinkToDirectory),
        ] {
            let capture = WorkspaceFileOmission {
                path: path.into(),
                reason,
                link_target: Some("data".into()),
                bounded: None,
                directory_entries: Some(Arc::from([PathBuf::from("forged.rs")])),
            };
            let image = RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.clone(),
                TreeScope::Whole,
                HostExternalContext::default(),
                vec![capture],
                None,
            )
            .unwrap();
            let listing = image.all_files_with_omissions().unwrap();
            let row = listing
                .omissions()
                .iter()
                .find(|o| o.path == Path::new("link"))
                .unwrap();
            assert!(row.directory_entries.is_none(), "{path}: {row:?}");
            let captured = listing
                .omissions()
                .iter()
                .find(|o| o.path == Path::new(path))
                .unwrap();
            assert!(captured.directory_entries.is_none());
        }
    }

    #[test]
    #[cfg(unix)]
    #[brokk_bifrost_test_macros::hardwon(
        "#20757: committed and live directory-link proofs must enumerate the same paths"
    )]
    fn certified_directory_link_tree_live_parity() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir(root.join("data")).unwrap();
        fs::write(root.join("data/file.py"), "pass\n").unwrap();
        fs::write(root.join("app.py"), "pass\n").unwrap();
        symlink("file.py", root.join("data/alias.py")).unwrap();
        symlink("data", root.join("link")).unwrap();
        let repo = Repository::init(&root).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let tree = index.write_tree().unwrap();
        index.write().unwrap();
        let db = Arc::new(
            RevisionObjectDatabase::new_ephemeral(&[repo.path().join("objects")]).unwrap(),
        );
        let image = |scope| {
            RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.clone(),
                scope,
                HostExternalContext::default(),
                vec![],
                None,
            )
            .unwrap()
        };
        let whole = image(TreeScope::Whole);
        let subset = image(TreeScope::Subset(Arc::new(BTreeSet::from([
            PathBuf::from("app.py"),
        ]))));
        let conservative = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            vec![],
            None,
        )
        .unwrap();
        let conservative_listing = conservative.all_files_with_omissions().unwrap();
        assert!(
            conservative_listing
                .omissions()
                .iter()
                .find(|o| o.path == Path::new("link"))
                .unwrap()
                .directory_entries
                .is_none()
        );
        let revision = RevisionImageProject::from_revision_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            None,
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let live = FilesystemProject::new(&root).unwrap();
        for project in [&whole as &dyn Project, &subset, &revision] {
            let listing = project.all_files_with_omissions().unwrap();
            let row = listing
                .omissions()
                .iter()
                .find(|o| o.path == Path::new("link"))
                .unwrap();
            assert!(row.directory_entries.is_none());
        }
        let listing = live.all_files_with_omissions().unwrap();
        let row = listing
            .omissions()
            .iter()
            .find(|o| o.path == Path::new("link"))
            .unwrap();
        assert_eq!(
            row.directory_entries.as_deref(),
            Some([PathBuf::from("alias.py"), PathBuf::from("file.py")].as_slice())
        );
    }

    #[test]
    #[cfg(unix)]
    #[brokk_bifrost_test_macros::hardwon(
        "#20757: a gitlink below a directory link cannot certify its target closure"
    )]
    fn certified_directory_link_gitlink_is_uncertified() {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("data/submodule")).unwrap();
        fs::write(root.join("data/a.txt"), "a").unwrap();
        std::os::unix::fs::symlink("data", root.join("link")).unwrap();
        let repo = Repository::init(&root).unwrap();
        let tree_id = repo.treebuilder(None).unwrap().write().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let signature = git2::Signature::now("Bifrost Test", "test@example.com").unwrap();
        let commit = repo
            .commit(None, &signature, &signature, "fixture", &tree, &[])
            .unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index
            .add(&git2::IndexEntry {
                ctime: git2::IndexTime::new(0, 0),
                mtime: git2::IndexTime::new(0, 0),
                dev: 0,
                ino: 0,
                mode: 0o160000,
                uid: 0,
                gid: 0,
                file_size: 0,
                id: commit,
                flags: 0,
                flags_extended: 0,
                path: b"data/submodule".to_vec(),
            })
            .unwrap();
        let tree = index.write_tree().unwrap();
        index.write().unwrap();
        let db = Arc::new(
            RevisionObjectDatabase::new_ephemeral(&[repo.path().join("objects")]).unwrap(),
        );
        let image = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            vec![],
            None,
        )
        .unwrap();
        let live = FilesystemProject::new(&root).unwrap();
        for project in [&image as &dyn Project, &live] {
            let listing = project.all_files_with_omissions().unwrap();
            let row = listing
                .omissions()
                .iter()
                .find(|o| o.path == Path::new("link"))
                .unwrap();
            assert!(row.directory_entries.is_none(), "{row:?}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn link_listing_neutrality_baseline() {
        use super::bounded_listing::{BoundedSets, GitTreeResolver};
        use brokk_bifrost_core::analyzer::project::{BoundedTreeOmission, FilesystemProject};
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("dir/nested")).unwrap();
        fs::write(root.join("dir/file.rs"), "fn f() {}\n").unwrap();
        for (path, target) in [
            ("file", "dir/file.rs"),
            ("chain", "file"),
            ("dir/up", "../dir/file.rs"),
            ("dir/x", ".."),
            ("dir/nested/link", "../x/dir"),
            ("dirlink", "dir/nested/link"),
            ("dangling", "missing"),
            ("escaping", "../outside"),
            ("a", "b"),
            ("b", "a"),
        ] {
            symlink(target, root.join(path)).unwrap();
        }
        let repo = Repository::init(&root).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let tree = index.write_tree().unwrap();
        index.write().unwrap();
        let db = Arc::new(
            RevisionObjectDatabase::new_ephemeral(&[repo.path().join("objects")]).unwrap(),
        );
        let whole = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            vec![],
            None,
        )
        .unwrap();
        let revision = RevisionImageProject::from_revision_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            None,
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let record = BoundedTreeOmission::new(tree, Vec::<String>::new());
        let resolver = GitTreeResolver::open(
            Arc::clone(&db),
            BoundedSets {
                tree,
                materialized: Arc::clone(record.materialized()),
                overlay_present: Arc::clone(record.overlay_present()),
                overlay_absent: Arc::clone(record.overlay_absent()),
                digest: record.digest(),
            },
        )
        .unwrap();
        let bounded = RevisionImageProject::from_bounded_tree(
            Arc::clone(&db),
            tree.into(),
            root.clone(),
            vec![],
            vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::new(),
                reason: WorkspaceFileOmissionReason::BoundedTree,
                bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
            }],
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        let live = FilesystemProject::new(&root).unwrap();
        let mut output = String::new();
        for (name, project) in [
            ("live", &live as &dyn Project),
            ("revision", &revision),
            ("whole", &whole),
            ("bounded", &bounded),
        ] {
            let listing = project.all_files_with_omissions().unwrap();
            output.push_str(&format!(
                "{name} certified={}\n",
                project.configuration_listing_omissions_complete()
            ));
            for file in listing.files().iter() {
                output.push_str(&format!("file {:?}\n", file.rel_path()));
            }
            if name != "bounded" {
                for (path, target) in [
                    ("file", Some("dir/file.rs")),
                    ("chain", Some("dir/file.rs")),
                    ("dir/up", Some("dir/file.rs")),
                    ("dir/x", Some("")),
                    ("dir/nested/link", Some("dir")),
                    ("dirlink", Some("dir")),
                    ("dangling", None),
                    ("escaping", None),
                    ("a", None),
                    ("b", None),
                ] {
                    let row = listing
                        .omissions()
                        .iter()
                        .find(|row| row.path == Path::new(path))
                        .unwrap();
                    assert_eq!(
                        row.link_target.as_deref(),
                        target.map(Path::new),
                        "{name}: {path}"
                    );
                }
            }
            let mut rows: Vec<_> = listing.omissions().iter().collect();
            if name == "live" {
                rows.sort_unstable();
                rows.dedup();
            }
            for row in rows {
                output.push_str(&format!("omission {:?} {:?}\n", row.path, row.reason));
            }
        }
        let golden = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/revision_input/link-listing-neutrality.golden"
        );
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::write(golden, &output).unwrap();
        }
        assert_eq!(output, fs::read_to_string(golden).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18352: configuration listing proofs require producer omission coverage"
    )]
    fn revision_configuration_listing_attests_only_audited_images() {
        use super::bounded_listing::{BoundedSets, GitTreeResolver};
        use brokk_bifrost_core::analyzer::project::BoundedTreeOmission;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let regular = db.write_blob(b"{}").unwrap();
        let file_link = db.write_blob(b"file.json").unwrap();
        let dir_link = db.write_blob(b"dir").unwrap();
        let dangling = db.write_blob(b"missing").unwrap();
        let escaping = db.write_blob(b"../outside.json").unwrap();
        let nested = db
            .write_object(
                ObjectType::Tree,
                &tree_entry("100644", b"inside.json", regular),
            )
            .unwrap();
        let mut raw = tree_entry("100644", b"bad\xff.json", regular);
        raw.extend(tree_entry("120000", b"dangling.json", dangling));
        raw.extend(tree_entry("120000", b"dir-link", dir_link));
        raw.extend(tree_entry("40000", b"dir", nested));
        raw.extend(tree_entry("120000", b"escaping.json", escaping));
        raw.extend(tree_entry("120000", b"file-link.json", file_link));
        raw.extend(tree_entry("100644", b"file.json", regular));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let tree_image = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            vec![],
            None,
        )
        .unwrap();
        assert!(tree_image.configuration_listing_omissions_complete());
        let whole = Arc::new(
            RevisionImageProject::from_revision_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                None,
                HostExternalContext::default(),
                None,
            )
            .unwrap(),
        );
        assert!(whole.configuration_listing_omissions_complete());
        let (files, omissions, _) = whole.all_files_with_omissions().unwrap().into_parts();
        // #18427: both whole-tree constructors classify committed links through
        // one walk, so neither can prove absence the other cannot.
        let links: BTreeSet<_> = omissions
            .iter()
            .filter(|o| {
                matches!(
                    o.reason,
                    WorkspaceFileOmissionReason::Symlink
                        | WorkspaceFileOmissionReason::SymlinkToDirectory
                        | WorkspaceFileOmissionReason::DanglingSymlink
                        | WorkspaceFileOmissionReason::UnreadableSymlink
                )
            })
            .map(|o| (o.path.clone(), o.reason))
            .collect();
        assert_eq!(
            links,
            BTreeSet::from([
                (
                    PathBuf::from("dangling.json"),
                    WorkspaceFileOmissionReason::DanglingSymlink
                ),
                (
                    PathBuf::from("dir-link"),
                    WorkspaceFileOmissionReason::SymlinkToDirectory
                ),
                (
                    PathBuf::from("escaping.json"),
                    WorkspaceFileOmissionReason::UnreadableSymlink
                ),
                (
                    PathBuf::from("file-link.json"),
                    WorkspaceFileOmissionReason::Symlink
                ),
            ])
        );
        let (tree_files, tree_omissions, _) =
            tree_image.all_files_with_omissions().unwrap().into_parts();
        assert_eq!(tree_files, files);
        assert_eq!(tree_omissions, omissions);
        // A subset never selects a link: only links that may hide source stay,
        // as in an explicit source selection. The root `NotSelected` row
        // records the entries the selection leaves out, so the subset
        // certifies its configuration listing for the selected domain.
        let subset = RevisionImageProject::from_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Subset(Arc::new(BTreeSet::from([PathBuf::from("file.json")]))),
            HostExternalContext::default(),
            vec![],
            None,
        )
        .unwrap();
        assert!(subset.configuration_listing_omissions_complete());
        let (_, subset_omissions, _) = subset.all_files_with_omissions().unwrap().into_parts();
        let subset_links: BTreeSet<_> = subset_omissions
            .iter()
            .map(|o| (o.path.clone(), o.reason))
            .filter(|row| links.contains(row))
            .collect();
        assert_eq!(
            subset_links,
            BTreeSet::from([
                (
                    PathBuf::from("dir-link"),
                    WorkspaceFileOmissionReason::SymlinkToDirectory
                ),
                (
                    PathBuf::from("escaping.json"),
                    WorkspaceFileOmissionReason::UnreadableSymlink
                ),
            ])
        );
        // The explicit-source view is the scoped diff-base constructor. It
        // must account for the same entries and certify the same listing.
        let explicit = whole
            .for_explicit_sources(&[PathBuf::from("file.json")])
            .unwrap();
        assert!(explicit.configuration_listing_omissions_complete());
        let (explicit_files, explicit_omissions, _) =
            explicit.all_files_with_omissions().unwrap().into_parts();
        assert_eq!(*explicit_files, subset.all_files().unwrap());
        assert_eq!(explicit_omissions, subset_omissions);
        for expected in ["file-link.json", "dir-link", "dangling.json"] {
            assert!(
                files
                    .iter()
                    .any(|file| file.rel_path() == Path::new(expected))
                    || omissions
                        .iter()
                        .any(|omission| omission.path == Path::new(expected)),
                "{expected}: {omissions:?}"
            );
        }
        assert!(
            omissions
                .iter()
                .any(|o| o.reason == WorkspaceFileOmissionReason::NonUtf8GitPath
                    || o.reason == WorkspaceFileOmissionReason::NonUtf8Name
                    || o.reason == WorkspaceFileOmissionReason::Unknown),
            "{omissions:?}"
        );
        let unproven = RevisionImageProject::from_bounded_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            vec![],
            vec![],
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        assert!(!unproven.configuration_listing_omissions_complete());
        let record = BoundedTreeOmission::new(tree, Vec::<String>::new());
        let resolver = GitTreeResolver::open(
            Arc::clone(&db),
            BoundedSets {
                tree,
                materialized: Arc::clone(record.materialized()),
                overlay_present: Arc::clone(record.overlay_present()),
                overlay_absent: Arc::clone(record.overlay_absent()),
                digest: record.digest(),
            },
        )
        .unwrap();
        let omission = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
        };
        let bounded = RevisionImageProject::from_bounded_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            vec![],
            vec![omission],
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        assert!(bounded.configuration_listing_omissions_complete());
        let (_, omissions, _) = bounded.all_files_with_omissions().unwrap().into_parts();
        let resolver = omissions
            .iter()
            .find_map(|omission| omission.bounded.as_ref()?.resolver())
            .unwrap();
        assert!(
            resolver
                .any_omitted_configuration_file(
                    &|_, _| true,
                    &|_| true,
                    &brokk_bifrost_core::CancellationToken::default()
                )
                .is_err(),
            "non-UTF-8 tree names cannot disappear from an exhaustive answer"
        );
        let record = BoundedTreeOmission::new(tree, ["file-link.json".to_owned()]);
        let resolver = GitTreeResolver::open(
            Arc::clone(&db),
            BoundedSets {
                tree,
                materialized: Arc::clone(record.materialized()),
                overlay_present: Arc::clone(record.overlay_present()),
                overlay_absent: Arc::clone(record.overlay_absent()),
                digest: record.digest(),
            },
        )
        .unwrap();
        let omission = WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::new(),
            reason: WorkspaceFileOmissionReason::BoundedTree,
            bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
        };
        let bounded_with_link = RevisionImageProject::from_bounded_tree(
            Arc::clone(&db),
            tree.into(),
            root.path().to_path_buf(),
            vec![("file-link.json".into(), file_link)],
            vec![omission],
            HostExternalContext::default(),
            None,
        )
        .unwrap();
        assert!(bounded_with_link.configuration_listing_omissions_complete());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19426: an explicit-build revision subset answered workspace absence from its own selection"
    )]
    fn explicit_build_subset_proves_absence_against_the_revision_tree() {
        use crate::analyzer::read_verification::{PathAbsentRefusal, prove_path_absent};
        use crate::analyzer::workspace::EmptyAnalyzer;

        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let blob = db.write_blob(b"pub fn kept() {}\n").unwrap();
        let mut raw = tree_entry("100644", b"Kept.rb", blob);
        raw.extend(tree_entry("100644", b"Other.rb", blob));
        let tree = db.write_object(ObjectType::Tree, &raw).unwrap();
        let root = tempfile::tempdir().unwrap();
        let whole = Arc::new(
            RevisionImageProject::from_tree(
                Arc::clone(&db),
                tree.into(),
                root.path().to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                None,
            )
            .unwrap(),
        );
        let scoped = whole
            .for_explicit_sources(&[PathBuf::from("Kept.rb")])
            .unwrap();
        assert!(
            scoped.is_live_sources_subset(),
            "an explicit build scopes this view"
        );
        let analyzer = EmptyAnalyzer::new(Arc::new(scoped));

        // The selection does not name it, but the revision tree commits it.
        assert_eq!(
            prove_path_absent(&analyzer, Language::Ruby, "Other.rb", || None, None),
            Err(PathAbsentRefusal::Unproven),
            "a path the revision tree holds is not absent"
        );
        // Nothing in the revision or the selection names this one.
        assert_eq!(
            prove_path_absent(&analyzer, Language::Ruby, "Missing.rb", || None, None),
            Ok(()),
            "a path the revision tree lacks stays absent"
        );
    }

    #[test]
    fn revision_image_bounded_raw_snapshot_reads_the_blob_within_the_bound() {
        use brokk_bifrost_core::analyzer::project::ProjectFileSnapshot;
        let db = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let body = [0xff, 0x00, b'a', b'\n'];
        let blob = db.write_blob(&body).unwrap();
        let tree = db
            .write_object(ObjectType::Tree, &tree_entry("100644", b"a.rs", blob))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let project = RevisionImageProject::from_tree(
            db,
            tree.into(),
            root.path().to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            None,
        )
        .unwrap();
        let file = ProjectFile::new(project.root().to_path_buf(), "a.rs");
        let unbounded = project.read_file_snapshot(&file).unwrap();
        assert_eq!(unbounded, ProjectFileSnapshot::disk(body.to_vec()));
        assert_eq!(
            project
                .read_file_snapshot_limited(&file, body.len())
                .unwrap(),
            Some(unbounded)
        );
        assert_eq!(
            project
                .read_file_snapshot_limited(&file, body.len() - 1)
                .unwrap(),
            None
        );
    }
}
