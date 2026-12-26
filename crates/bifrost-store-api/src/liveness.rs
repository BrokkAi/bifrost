use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock};

use git2::{Oid, Repository};

use brokk_bifrost_core::analyzer::ProjectFile;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::contained_read::ContainedReadRefusal;
use brokk_bifrost_core::contained_read::ContainedRoot;
use brokk_bifrost_core::gitblob;
use brokk_bifrost_core::hash::{HashMap, map_with_capacity};
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_semantic_api::analyzer::semantic::ids::StableDigest;

type Result<T> = std::result::Result<T, String>;

pub struct Liveness {
    repo: Mutex<Repository>,
    /// The configured lexical Git workdir, retained alongside its trusted
    /// canonical spelling `workdir`; per-file paths are never re-canonicalized
    /// against either.
    lexical_workdir: PathBuf,
    workdir: PathBuf,
    startup_identity: Mutex<Option<Arc<gitblob::WorkingTreeIdentity>>>,
    #[cfg(any(test, feature = "test-support"))]
    startup_oid_batches: Arc<AtomicUsize>,
    /// The fixture overlay feeding the test index view (`Self::snapshot`).
    #[cfg(any(test, feature = "test-support"))]
    overlay: Mutex<OverlayState>,
    /// Canonical form of each project root this handle has been asked about.
    /// A workspace has one root, so this is one entry and one `canonicalize`.
    canonical_roots: Mutex<HashMap<PathBuf, Arc<Path>>>,
    /// Canonicalizations performed after construction, for the regression pin.
    #[doc(hidden)]
    pub canonicalizations: AtomicUsize,
}

impl Liveness {
    pub fn new(repo: Repository) -> Result<Self> {
        let lexical_workdir = repo
            .workdir()
            .ok_or_else(|| "repository has no working directory".to_string())?
            .to_path_buf();
        let workdir = lexical_workdir
            .canonicalize()
            .map_err(|err| format!("canonicalizing git workdir: {err}"))?;
        Ok(Self {
            repo: Mutex::new(repo),
            lexical_workdir,
            workdir,
            startup_identity: Mutex::new(None),
            #[cfg(any(test, feature = "test-support"))]
            startup_oid_batches: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            overlay: Mutex::new(OverlayState::default()),
            canonical_roots: Mutex::new(HashMap::default()),
            canonicalizations: AtomicUsize::new(0),
        })
    }

    /// Point resolution through the file's owning root: the typed outcome of
    /// hashing the exact bytes visible in the working tree. An authority open
    /// failure is an I/O failure, never leaf absence.
    pub fn oid_for_path(&self, file: &ProjectFile) -> std::io::Result<gitblob::LiveOidOutcome> {
        let root = ContainedRoot::open(file.root())?;
        gitblob::contained_working_tree_file_outcome(&root, file.rel_path())
    }

    /// Resolve a set of analyzer files to the blob identity their bytes have
    /// in the working tree right now.
    ///
    /// One batched Git index plus dirty-tree scan seeds every path, so a cold
    /// start on a large repository does not hash the clean files it can read
    /// from the index. That scan describes the instant it ran, so it is not an
    /// answer for later calls: every path is stat-checked against the stat it
    /// was last resolved under, and an explicitly reported path is invalidated
    /// before an incremental re-resolution. The explicit invalidation covers
    /// edits that preserve both size and mtime; either signal makes
    /// `update_paths`, a watcher delta, or `refresh` report the edited blob
    /// rather than the one the scan saw.
    ///
    /// Only `Resolved` outcomes appear here; refused, absent, excluded and
    /// unstable files are omitted.
    pub fn oids_for_files(&self, files: &[ProjectFile]) -> Result<HashMap<ProjectFile, Oid>> {
        Ok(self
            .oids_and_stats_for_files(files)?
            .into_iter()
            .filter_map(|(file, outcome)| match outcome {
                gitblob::LiveOidOutcome::Resolved(resolution) => Some((file, resolution.oid)),
                _ => None,
            })
            .collect())
    }

    /// Resolve a batch once and retain the typed outcome for every requested
    /// file, aligned with the input. Workspace startup uses this to avoid a
    /// separate pre-stat and post-stat walk over the same files.
    #[doc(hidden)]
    pub fn oids_and_stats_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Result<HashMap<ProjectFile, gitblob::LiveOidOutcome>> {
        #[cfg(any(test, feature = "test-support"))]
        self.startup_oid_batches
            .fetch_add(1, AtomicOrdering::Relaxed);
        let identity = {
            let mut guard = self
                .startup_identity
                .lock()
                .expect("liveness startup identity mutex poisoned");
            if guard.is_none() {
                let repo = self.repo.lock().expect("liveness repo mutex poisoned");
                *guard = Some(Arc::new(gitblob::working_tree_identity(&repo)?));
            }
            Arc::clone(
                guard
                    .as_ref()
                    .expect("startup identity was initialized above"),
            )
        };

        // Apache Camel has tens of thousands of Java files. Batch by lexical
        // owner, open each owner once, and let language analyzers consume the
        // result without another filesystem pass.
        let mut by_owner: HashMap<PathBuf, Vec<(usize, gitblob::WorkingTreePath)>> =
            HashMap::default();
        for (index, file) in files.iter().enumerate() {
            by_owner
                .entry(file.root().to_path_buf())
                .or_default()
                .push((index, self.working_tree_path(file)));
        }
        let mut outcomes: Vec<Option<gitblob::LiveOidOutcome>> =
            (0..files.len()).map(|_| None).collect();
        for (owner, paths) in &by_owner {
            // An authority open failure is an I/O failure, never leaf absence.
            let root = ContainedRoot::open(owner)
                .map_err(|error| format!("opening owning root {}: {error}", owner.display()))?;
            let batch: Vec<gitblob::WorkingTreePath> =
                paths.iter().map(|(_, path)| path.clone()).collect();
            // Keep the lock around one batched identity resolution,
            // including its canonical blob size lookup.
            let repo = self.repo.lock().expect("liveness repo mutex poisoned");
            let resolved = identity.resolve_with_metadata(&repo, &root, &batch)?;
            for ((index, _), outcome) in paths.iter().zip(resolved) {
                outcomes[*index] = Some(outcome);
            }
        }
        let mut resolved = map_with_capacity(files.len());
        for (file, outcome) in files.iter().zip(outcomes) {
            resolved.insert(file.clone(), outcome.expect("every owner was resolved"));
        }
        Ok(resolved)
    }

    /// The repository-wide Git identity scan this handle already took, if it
    /// has one.
    ///
    /// It never takes one: a caller that needs OIDs asks for them and pays for
    /// the scan there. This accessor exists so a second consumer of the same
    /// worktree -- the semantic indexer, which must derive its own content
    /// identities -- can reuse the index entries and dirty set this scan already
    /// read instead of re-reading the index and re-diffing the working tree. On
    /// the firefox workspace that duplicate cost 4.1 s over 401,804 index
    /// entries at cold start. This is OID evidence, not generation membership;
    /// discovery uses the generation's retained build/update listing.
    ///
    /// `None` means no scan has been taken yet, or one was invalidated by
    /// [`Self::invalidate_startup_oids`]; the caller then does its own.
    pub fn taken_startup_identity(&self) -> Option<Arc<gitblob::WorkingTreeIdentity>> {
        self.startup_identity
            .lock()
            .expect("liveness startup identity mutex poisoned")
            .clone()
    }

    pub fn invalidate_startup_oids(&self) {
        *self
            .startup_identity
            .lock()
            .expect("liveness startup identity mutex poisoned") = None;
    }

    /// Force explicitly changed files off the startup scan's clean-index fast
    /// path while retaining that scan for every other workspace file.
    pub fn invalidate_startup_oids_for_files<'a>(
        &self,
        files: impl IntoIterator<Item = &'a ProjectFile>,
    ) -> Result<()> {
        let mut keys = Vec::new();
        for file in files {
            match self.rel_path_from_workdir(file) {
                // A file outside the workdir has no clean verdict to retire.
                Err(_) => {}
                Ok(rel) => match git_index_key(&rel) {
                    Some(key) => keys.push(key),
                    // A valid owner whose alias cannot be mapped to an index
                    // key clears the startup identity rather than leaving the
                    // old clean verdict addressable by another spelling.
                    None => {
                        self.invalidate_startup_oids();
                        return Ok(());
                    }
                },
            }
        }
        if let Some(identity) = self
            .startup_identity
            .lock()
            .expect("liveness startup identity mutex poisoned")
            .as_ref()
        {
            identity.invalidate_paths(keys);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn startup_oid_batch_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.startup_oid_batches)
    }

    /// Full live view of the Git index, built fresh on every call, with the
    /// per-path refusal witnesses alongside.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn snapshot_with_refusals(
        &self,
    ) -> Result<(
        Arc<LiveSnapshot>,
        HashMap<ProjectFile, ContainedReadRefusal>,
    )> {
        let repo = self.repo.lock().expect("liveness repo mutex poisoned");
        let overlay_paths = self
            .overlay
            .lock()
            .expect("liveness overlay mutex poisoned")
            .paths
            .clone();
        let (snapshot, refusals) = build_snapshot(&repo, &self.workdir, &overlay_paths)?;
        Ok((Arc::new(snapshot), refusals))
    }

    /// Full live view of the Git index, built fresh on every call so a disk
    /// refusal and its repair are both observable without any index or
    /// overlay change. Test-only: production resolves live identities through
    /// [`LivePathMap`]'s own snapshots (D3).
    #[cfg(any(test, feature = "test-support"))]
    pub fn snapshot(&self) -> Result<Arc<LiveSnapshot>> {
        self.snapshot_with_refusals().map(|(snapshot, _)| snapshot)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn refresh_overlay(&self, entries: impl IntoIterator<Item = LivePathEntry>) -> Result<()> {
        let repo = self.repo.lock().expect("liveness repo mutex poisoned");
        let index = repo.index().map_err(|e| e.to_string())?;
        let mut overlay = self
            .overlay
            .lock()
            .expect("liveness overlay mutex poisoned");
        let mut changed = false;

        for entry in entries {
            let file = entry.file.clone();
            let rel_path = self.rel_path_from_workdir(&file)?;
            if index.get_path(&rel_path, 0).is_some() && entry.validation.is_filesystem() {
                changed |= reconcile_path_state(&mut overlay.paths, file, None);
                continue;
            }
            let Some(state) = PathState::new(&entry, true) else {
                changed |= reconcile_path_state(&mut overlay.paths, file, None);
                continue;
            };
            changed |= reconcile_path_state(&mut overlay.paths, file, Some(state));
        }

        if changed {
            overlay.generation = overlay.generation.wrapping_add(1);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn remove_overlay_paths(&self, files: impl IntoIterator<Item = ProjectFile>) {
        let mut overlay = self
            .overlay
            .lock()
            .expect("liveness overlay mutex poisoned");
        let mut changed = false;
        for file in files {
            changed |= overlay.paths.remove(&file).is_some();
        }
        if changed {
            overlay.generation = overlay.generation.wrapping_add(1);
        }
    }

    /// The repository-relative path of an analyzer file, when its owning root
    /// maps beneath this handle's workdir.
    ///
    /// The canonicalization here exists to reconcile a project root reached
    /// through a symlink with the canonical git workdir `new` recorded -- the
    /// workspace of issue #1793 is a symlink to a package directory inside the
    /// repository. That is a property of the ROOT, so it is resolved once per
    /// root and the file's relative path is joined onto the result. Doing it
    /// per file cost one `readlink` per path component per workspace file:
    /// 352,494 always-`EINVAL` `readlink` calls in one profiled process, the
    /// largest syscall count observed. There is deliberately no per-file
    /// fallback: a symlink BELOW the root is resolved by the contained reader
    /// at hash time, never by an ambient `canonicalize` here.
    #[doc(hidden)]
    pub fn rel_path_from_workdir(&self, file: &ProjectFile) -> Result<PathBuf> {
        self.canonical_root(file.root())
            .join(file.rel_path())
            .strip_prefix(&self.workdir)
            .map(Path::to_path_buf)
            .map_err(|_| {
                format!(
                    "project file {} is not under git workdir {}",
                    file.abs_path().display(),
                    self.workdir.display()
                )
            })
    }

    /// The working-tree path mapping for one analyzer file: its Git index key
    /// when the owning root reconciles into the workdir spelling, and the
    /// untouched owning-root-relative path the contained hasher opens.
    fn working_tree_path(&self, file: &ProjectFile) -> gitblob::WorkingTreePath {
        gitblob::WorkingTreePath {
            index_key: self
                .rel_path_from_workdir(file)
                .ok()
                .and_then(|rel| git_index_key(&rel)),
            owning_relative: file.rel_path().to_path_buf(),
        }
    }

    /// The canonical form of one workspace root, resolved once.
    fn canonical_root(&self, root: &Path) -> Arc<Path> {
        if let Some(cached) = self
            .canonical_roots
            .lock()
            .expect("liveness canonical-root mutex poisoned")
            .get(root)
        {
            return Arc::clone(cached);
        }
        let canonical: Arc<Path> = self
            .canonicalize_counted(root)
            .map_or_else(|| Arc::from(root), |resolved| Arc::from(resolved.as_path()));
        self.canonical_roots
            .lock()
            .expect("liveness canonical-root mutex poisoned")
            .insert(root.to_path_buf(), Arc::clone(&canonical));
        canonical
    }

    /// Every `canonicalize` this type performs after construction goes through
    /// here, so the regression pin can count them.
    fn canonicalize_counted(&self, path: &Path) -> Option<PathBuf> {
        self.canonicalizations.fetch_add(1, AtomicOrdering::Relaxed);
        path.canonicalize().ok()
    }

    /// Canonicalizations performed since construction. The pin: this is one per
    /// workspace root plus the rare below-root symlink fallback, not one per
    /// workspace file.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn canonicalizations(&self) -> usize {
        self.canonicalizations.load(AtomicOrdering::Relaxed)
    }

    /// The configured lexical Git workdir this handle was constructed with.
    #[doc(hidden)]
    pub fn lexical_workdir(&self) -> &Path {
        &self.lexical_workdir
    }
}

/// The Git index key for a workdir-relative path, when it can be represented
/// exactly. Git spells paths with `/` separators and arbitrary non-UTF-8
/// bytes; a spelling that is not UTF-8, or whose backslash another path's
/// separator could alias, is ineligible for the clean-index shortcut and
/// falls back to contained hashing.
fn git_index_key(rel: &Path) -> Option<String> {
    let mut key = String::new();
    for component in rel.components() {
        let std::path::Component::Normal(part) = component else {
            return None;
        };
        let text = part.to_str()?;
        if text.contains('\\') {
            return None;
        }
        if !key.is_empty() {
            key.push('/');
        }
        key.push_str(text);
    }
    if key.is_empty() { None } else { Some(key) }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct OverlayState {
    generation: u64,
    paths: HashMap<ProjectFile, PathState>,
}

#[derive(Clone)]
struct PathState {
    oid: Oid,
    /// Where the bytes named by `oid` came from. This provenance survives in
    /// a frozen snapshot after the mutable `Project` overlay has moved on, and
    /// therefore decides whether readers must prefer an in-memory file state
    /// over persisted rows -- and whether a disk-only retirement may withdraw
    /// the entry (D-2d).
    provenance: LivePathValidation,
    /// The owning root and owning-relative name every later stamp check goes
    /// through, never the caller's spelling (D-2e). Defaults to the entry's
    /// `ProjectFile` root and relative path; an aliased or nested selection
    /// records its own pair.
    owning_root: PathBuf,
    owning_rel_path: PathBuf,
    /// The stat this entry's *liveness* is checked against. `Some` means "a
    /// disk change invalidates this generation": the entry is dropped from a
    /// snapshot and refused by `validated_oid_for_path` once the file moves.
    /// `None` means the identity is current for as long as the map holds it,
    /// which is what an overlay, an immutable revision and a hashed non-Git
    /// identity all need: the analyzer indexed that content, and it must keep
    /// answering from the generation it indexed until it is explicitly
    /// refreshed.
    stat: Option<WorkingTreeFileStat>,
    /// The stat observed when this identity was captured, whether or not the
    /// identity's liveness is checked against it. This answers a different
    /// question from `stat`: not "is this generation still live" but "is the
    /// file's content still exactly the content this oid names", which is what
    /// a caller needs to reuse content-derived work without reading the file.
    /// Only an identity taken from disk has one; an overlay's content is not a
    /// function of anything on disk, so no disk stat can confirm it.
    capture_stat: Option<WorkingTreeFileStat>,
    /// Length of the bytes this OID names, from the stat the caller resolved
    /// the identity with. A stat taken here later could describe other bytes,
    /// so it never supplies one.
    selected_byte_len: Option<u64>,
    /// The analyzer owns this entry's generation and advances it only through
    /// an explicit refresh. Such an entry is a sound content-reuse token for
    /// the lifetime of the generation without a filesystem stat: an
    /// out-of-band edit is intentionally invisible until the caller updates
    /// the analyzer. Overlay entries do not use this bit because their source
    /// identity also depends on the overlay revision held by the project.
    generation_trusted: bool,
    /// Whether this entry is intrinsically current for the lifetime of the
    /// `LiveSnapshot`. Overlay entries have no filesystem stat and can be
    /// trusted until their overlay generation changes. Filesystem entries keep
    /// this `false` even after snapshot construction: direct analyzers have no
    /// watcher, so an out-of-band disk edit can stale an otherwise memoized
    /// snapshot without bumping `LivePathMap`'s generation.
    validated: bool,
}

impl PathState {
    fn is_overlay(&self) -> bool {
        matches!(self.provenance, LivePathValidation::Overlay)
    }
}

fn reconcile_path_state(
    paths: &mut HashMap<ProjectFile, PathState>,
    file: ProjectFile,
    state: Option<PathState>,
) -> bool {
    match state {
        Some(mut state) => {
            let old = paths.get(&file);
            if let Some(old) = old.filter(|old| old.oid == state.oid) {
                state.selected_byte_len = old.selected_byte_len.or(state.selected_byte_len);
            }
            if old != Some(&state)
                || old.is_some_and(|old| old.selected_byte_len != state.selected_byte_len)
            {
                paths.insert(file, state);
                true
            } else {
                false
            }
        }
        None => paths.remove(&file).is_some(),
    }
}

impl PartialEq for PathState {
    /// Deliberately ignores `validated`: it is build provenance, not part of
    /// a path's live content, so two states that agree on
    /// `oid`/`stat`/`provenance`/owning authority must
    /// compare equal regardless of which one (if either) has been through a
    /// `LiveSnapshot` validation pass. `refresh`/`replace_all` rely on this
    /// to detect genuine content changes without being fooled into treating
    /// a validation-flag difference as a change (in practice the two sides
    /// they compare are always both `false`, since only `PathState::new`
    /// feeds the source-of-truth maps — but the exclusion is correct either
    /// way and documents the intent explicitly rather than relying on that
    /// invariant silently holding).
    ///
    /// Provenance and owning authority are included even when the oid is
    /// unchanged (D-2d). Equal bytes do not make disk, an unsaved buffer and
    /// an immutable revision interchangeable: readers select different
    /// authoritative derived state for the three sources, so an
    /// `ImmutableRevision` <-> `FilesystemHashed` transition at the same OID
    /// is a change, never a false no-op.
    ///
    /// It ignores `capture_stat` for a related reason: a file that was touched
    /// without changing its bytes keeps the same `oid`, so it is not a content
    /// change and must not bump the map's generation. The retained older
    /// `capture_stat` still names the same content, and the re-stat in
    /// `reusable_oid_for_path` simply declines until the identity is
    /// captured again, which is the conservative direction.
    fn eq(&self, other: &Self) -> bool {
        self.oid == other.oid
            && self.stat == other.stat
            && self.provenance == other.provenance
            && self.owning_root == other.owning_root
            && self.owning_rel_path == other.owning_rel_path
    }
}

impl Eq for PathState {}

impl PathState {
    fn new(entry: &LivePathEntry, revalidate_filesystem: bool) -> Option<Self> {
        let (stat, capture_stat) = match entry.validation {
            LivePathValidation::Filesystem if revalidate_filesystem => {
                // Disk admission uses the stat the caller captured with its
                // identity when it supplies one, so a swap between hashing
                // and entry construction cannot stamp an old OID with another
                // file's stat.
                let stat = entry
                    .stat
                    .clone()
                    .or_else(|| file_stat(&entry.owning_file()).ok())?;
                (Some(stat.clone()), Some(stat))
            }
            // A hashed identity is checked for content reuse but not for
            // generation liveness, so a failed stat here is not a reason to
            // drop the path: the analyzer indexed this content and keeps
            // answering from it.
            LivePathValidation::FilesystemHashed if revalidate_filesystem => (
                None,
                entry
                    .stat
                    .clone()
                    .or_else(|| file_stat(&entry.owning_file()).ok()),
            ),
            LivePathValidation::Filesystem | LivePathValidation::FilesystemHashed => (None, None),
            // Overlay bytes and immutable revision bytes are not a function of
            // anything on disk, so no disk stat can confirm or invalidate them.
            LivePathValidation::Overlay | LivePathValidation::ImmutableRevision => (None, None),
        };
        Some(Self {
            oid: entry.oid,
            provenance: entry.validation,
            owning_root: entry.owning_root.clone(),
            owning_rel_path: entry.owning_rel_path.clone(),
            stat,
            capture_stat,
            selected_byte_len: entry.stat.as_ref().map(WorkingTreeFileStat::len),
            generation_trusted: !revalidate_filesystem && entry.validation.is_filesystem(),
            validated: false,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LivePathValidation {
    /// An identity supplied by a Git identity source for a file on disk. The
    /// source can see a working-tree edit the analyzer has not been told
    /// about, so the entry's liveness is checked against the file's stat.
    Filesystem,
    /// An identity computed here by hashing the file's bytes, because no Git
    /// identity source is available. The analyzer indexed exactly those bytes,
    /// and nothing else will notice a later disk edit on its behalf, so this
    /// entry stays live until the analyzer refreshes it. The capture stat is
    /// still recorded, so content-derived work can be reused only while the
    /// file provably still holds the hashed bytes.
    FilesystemHashed,
    /// An unsaved overlay. Its content is not a function of anything on disk,
    /// so no disk stat can confirm or invalidate it.
    Overlay,
    /// A named immutable revision. Its bytes are pinned by construction, so
    /// no working-tree stat is ever consulted for it, and a disk-only
    /// retirement must not withdraw it.
    ImmutableRevision,
}

impl LivePathValidation {
    fn is_filesystem(self) -> bool {
        matches!(self, Self::Filesystem | Self::FilesystemHashed)
    }
}

#[derive(Clone)]
pub struct LivePathEntry {
    file: ProjectFile,
    oid: Oid,
    validation: LivePathValidation,
    /// The owning root and name later stamp checks go through; defaults to
    /// `file`'s own root and relative path.
    owning_root: PathBuf,
    owning_rel_path: PathBuf,
    /// The stat captured with this identity, when the resolver observed one.
    /// Disk admission uses it instead of taking a fresh stat, so a swap
    /// between resolution and admission cannot pair this OID with another
    /// file's stamp. Its length is the length of the bytes the OID names: a
    /// resolved working-tree identity either hashed exactly those bytes or
    /// proved them clean against an index blob of the same size.
    stat: Option<WorkingTreeFileStat>,
}

impl LivePathEntry {
    pub fn filesystem(file: ProjectFile, oid: Oid) -> Self {
        Self::with_validation(file, oid, LivePathValidation::Filesystem)
    }

    /// [`Self::filesystem`] carrying the stat its identity was resolved with.
    pub fn filesystem_with_stat(file: ProjectFile, oid: Oid, stat: WorkingTreeFileStat) -> Self {
        Self {
            stat: Some(stat),
            ..Self::with_validation(file, oid, LivePathValidation::Filesystem)
        }
    }

    /// An identity produced by hashing the file's bytes here, because the
    /// workspace has no Git identity source. See
    /// [`LivePathValidation::FilesystemHashed`].
    pub fn filesystem_hashed(file: ProjectFile, oid: Oid) -> Self {
        Self::with_validation(file, oid, LivePathValidation::FilesystemHashed)
    }

    /// [`Self::filesystem_hashed`] carrying the stat its identity was
    /// resolved with.
    pub fn filesystem_hashed_with_stat(
        file: ProjectFile,
        oid: Oid,
        stat: WorkingTreeFileStat,
    ) -> Self {
        Self {
            stat: Some(stat),
            ..Self::with_validation(file, oid, LivePathValidation::FilesystemHashed)
        }
    }

    pub fn overlay(file: ProjectFile, oid: Oid) -> Self {
        Self::with_validation(file, oid, LivePathValidation::Overlay)
    }

    /// An identity pinned by a named immutable revision. See
    /// [`LivePathValidation::ImmutableRevision`].
    pub fn immutable_revision(file: ProjectFile, oid: Oid) -> Self {
        Self::with_validation(file, oid, LivePathValidation::ImmutableRevision)
    }

    fn with_validation(file: ProjectFile, oid: Oid, validation: LivePathValidation) -> Self {
        Self {
            owning_root: file.root().to_path_buf(),
            owning_rel_path: file.rel_path().to_path_buf(),
            file,
            oid,
            validation,
            stat: None,
        }
    }

    /// Record the owning authority this identity was resolved under when it
    /// differs from `file`'s own root and relative path (an aliased or nested
    /// selection). Every later stamp check goes through this pair.
    pub fn with_owning_file(mut self, owning: &ProjectFile) -> Self {
        self.owning_root = owning.root().to_path_buf();
        self.owning_rel_path = owning.rel_path().to_path_buf();
        self
    }

    #[doc(hidden)]
    pub fn oid(&self) -> Oid {
        self.oid
    }

    #[doc(hidden)]
    pub fn is_overlay(&self) -> bool {
        matches!(self.validation, LivePathValidation::Overlay)
    }

    #[doc(hidden)]
    fn owning_file(&self) -> ProjectFile {
        ProjectFile::new(self.owning_root.clone(), self.owning_rel_path.clone())
    }
}

fn native_path_is_lossy(file: &ProjectFile) -> bool {
    file.rel_path()
        .to_str()
        .is_none_or(|path| cfg!(unix) && path.contains('\\'))
}

pub struct LivePathMap {
    revalidate_filesystem: bool,
    #[cfg(any(test, feature = "test-support"))]
    revalidate_delegates_for_test: bool,
    state: Mutex<LivePathMapState>,
}

#[derive(Default)]
struct LivePathMapState {
    generation: u64,
    ever_lossy_native_path: bool,
    paths: Arc<HashMap<ProjectFile, PathState>>,
    additional_mounts: Arc<HashMap<ProjectFile, BTreeSet<String>>>,
    snapshot: Option<MemoizedLivePathMapSnapshot>,
}

struct MemoizedLivePathMapSnapshot {
    generation: u64,
    snapshot: Arc<LiveSnapshot>,
}

impl Default for LivePathMap {
    fn default() -> Self {
        Self {
            revalidate_filesystem: true,
            #[cfg(any(test, feature = "test-support"))]
            revalidate_delegates_for_test: false,
            state: Mutex::new(LivePathMapState::default()),
        }
    }
}

impl LivePathMap {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn revalidate_delegates_for_test() -> Self {
        Self {
            revalidate_filesystem: true,
            revalidate_delegates_for_test: true,
            state: Mutex::new(LivePathMapState::default()),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn revalidates_delegates_for_test(&self) -> bool {
        self.revalidate_delegates_for_test
    }

    pub fn trust_filesystem_generation() -> Self {
        Self {
            revalidate_filesystem: false,
            #[cfg(any(test, feature = "test-support"))]
            revalidate_delegates_for_test: false,
            state: Mutex::new(LivePathMapState::default()),
        }
    }

    pub fn fork(&self) -> Self {
        let guard = self.state.lock().expect("live path map mutex poisoned");
        Self {
            revalidate_filesystem: self.revalidate_filesystem,
            #[cfg(any(test, feature = "test-support"))]
            revalidate_delegates_for_test: self.revalidate_delegates_for_test,
            state: Mutex::new(LivePathMapState {
                generation: guard.generation,
                ever_lossy_native_path: guard.ever_lossy_native_path,
                paths: Arc::clone(&guard.paths),
                additional_mounts: Arc::clone(&guard.additional_mounts),
                snapshot: None,
            }),
        }
    }

    /// Fork this mutable projection from one immutable analyzer generation.
    ///
    /// The mutable map an older analyzer owns may have changed in place since
    /// `snapshot` was taken. A later analyzer generation must not inherit
    /// those changes for files it did not reconcile, because their indexed
    /// state still belongs to `snapshot`.
    pub fn fork_from_snapshot(&self, snapshot: Arc<LiveSnapshot>) -> Self {
        Self {
            revalidate_filesystem: self.revalidate_filesystem,
            #[cfg(any(test, feature = "test-support"))]
            revalidate_delegates_for_test: self.revalidate_delegates_for_test,
            state: Mutex::new(LivePathMapState {
                generation: 0,
                ever_lossy_native_path: snapshot.may_have_lossy_native_path,
                paths: Arc::clone(&snapshot.path_to_state),
                additional_mounts: Arc::clone(&snapshot.additional_mounts),
                snapshot: Some(MemoizedLivePathMapSnapshot {
                    generation: 0,
                    snapshot,
                }),
            }),
        }
    }

    /// Files owned by this analyzer generation, without revalidating current
    /// filesystem stats or probing persisted parse products.
    pub fn files(&self) -> Vec<ProjectFile> {
        self.state
            .lock()
            .expect("live path map mutex poisoned")
            .paths
            .keys()
            .cloned()
            .collect()
    }

    /// Monotone within this mutable projection. A false answer proves no
    /// native path currently held here renders with a different spelling.
    #[doc(hidden)]
    pub fn may_have_lossy_native_path(&self) -> bool {
        self.state
            .lock()
            .expect("live path map mutex poisoned")
            .ever_lossy_native_path
    }

    pub fn refresh(&self, entries: impl IntoIterator<Item = LivePathEntry>) {
        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        let mut changed = false;
        for entry in entries {
            if brokk_bifrost_core::path_utils::exact_rel_path_key(entry.file.rel_path()).is_none() {
                continue;
            }
            let file = entry.file.clone();
            guard.ever_lossy_native_path |= native_path_is_lossy(&file);
            let path_state = PathState::new(&entry, self.revalidate_filesystem);
            if path_state.is_none() {
                changed |= Arc::make_mut(&mut guard.additional_mounts)
                    .remove(&file)
                    .is_some();
            }
            changed |= reconcile_path_state(Arc::make_mut(&mut guard.paths), file, path_state);
        }
        if changed {
            guard.generation = guard.generation.wrapping_add(1);
            guard.snapshot = None;
        }
    }

    pub fn replace_all(&self, entries: impl IntoIterator<Item = LivePathEntry>) {
        let mut next_paths = HashMap::default();
        let mut ever_lossy_native_path = false;
        for entry in entries {
            if brokk_bifrost_core::path_utils::exact_rel_path_key(entry.file.rel_path()).is_none() {
                continue;
            }
            ever_lossy_native_path |= native_path_is_lossy(&entry.file);
            if let Some(path_state) = PathState::new(&entry, self.revalidate_filesystem) {
                next_paths.insert(entry.file.clone(), path_state);
            }
        }

        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        guard.ever_lossy_native_path |= ever_lossy_native_path;
        let mut length_changed = false;
        for (file, next) in &mut next_paths {
            if let Some(old) = guard.paths.get(file).filter(|old| old.oid == next.oid) {
                next.selected_byte_len = old.selected_byte_len.or(next.selected_byte_len);
                length_changed |= old.selected_byte_len != next.selected_byte_len;
            }
        }
        if length_changed || guard.paths.as_ref() != &next_paths {
            guard.paths = Arc::new(next_paths);
            let LivePathMapState {
                paths,
                additional_mounts,
                ..
            } = &mut *guard;
            Arc::make_mut(additional_mounts).retain(|file, _| paths.contains_key(file));
            guard.generation = guard.generation.wrapping_add(1);
            guard.snapshot = None;
        }
    }

    /// Apply positive disk entries and retire refused or unavailable disk
    /// bindings under one lock (D1). A disk entry whose contained stat fails
    /// retires its own path. A `retired` file the entries do not refresh is
    /// removed together with its additional mounts ONLY when its existing
    /// state is disk-backed (`Filesystem` or `FilesystemHashed`); an `Overlay`
    /// or `ImmutableRevision` identity is independently authorized and is
    /// preserved. One generation bump and one snapshot invalidation cover the
    /// whole mutation.
    pub fn refresh_and_retire_disk(
        &self,
        entries: impl IntoIterator<Item = LivePathEntry>,
        retired: impl IntoIterator<Item = ProjectFile>,
    ) {
        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        let mut changed = false;
        let mut refreshed = std::collections::HashSet::new();
        for entry in entries {
            if brokk_bifrost_core::path_utils::exact_rel_path_key(entry.file.rel_path()).is_none() {
                continue;
            }
            let file = entry.file.clone();
            guard.ever_lossy_native_path |= native_path_is_lossy(&file);
            refreshed.insert(file.clone());
            let path_state = PathState::new(&entry, self.revalidate_filesystem);
            if path_state.is_none() {
                // A disk entry that fails its contained stat retires, with
                // its additional mounts, rather than stranding the old value.
                changed |= Arc::make_mut(&mut guard.paths).remove(&file).is_some();
                changed |= Arc::make_mut(&mut guard.additional_mounts)
                    .remove(&file)
                    .is_some();
                continue;
            }
            changed |= reconcile_path_state(Arc::make_mut(&mut guard.paths), file, path_state);
        }
        for file in retired {
            if refreshed.contains(&file) {
                continue;
            }
            if guard
                .paths
                .get(&file)
                .is_some_and(|state| state.provenance.is_filesystem())
            {
                changed |= Arc::make_mut(&mut guard.paths).remove(&file).is_some();
                changed |= Arc::make_mut(&mut guard.additional_mounts)
                    .remove(&file)
                    .is_some();
            }
        }
        if changed {
            guard.generation = guard.generation.wrapping_add(1);
            guard.snapshot = None;
        }
    }

    /// [`Self::refresh_and_retire_disk`] plus an unconditional retirement
    /// arm: `retired_any` withdraws the file and its additional mounts
    /// regardless of provenance, so a closed overlay over a refused disk path
    /// is withdrawn under the same lock as the positive entries (D-2c). A
    /// file the entries refresh is never retired.
    pub fn refresh_and_retire(
        &self,
        entries: impl IntoIterator<Item = LivePathEntry>,
        retired_disk: impl IntoIterator<Item = ProjectFile>,
        retired_any: impl IntoIterator<Item = ProjectFile>,
    ) {
        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        let mut changed = false;
        let mut refreshed = std::collections::HashSet::new();
        for entry in entries {
            if brokk_bifrost_core::path_utils::exact_rel_path_key(entry.file.rel_path()).is_none() {
                continue;
            }
            let file = entry.file.clone();
            guard.ever_lossy_native_path |= native_path_is_lossy(&file);
            refreshed.insert(file.clone());
            let path_state = PathState::new(&entry, self.revalidate_filesystem);
            if path_state.is_none() {
                changed |= Arc::make_mut(&mut guard.paths).remove(&file).is_some();
                changed |= Arc::make_mut(&mut guard.additional_mounts)
                    .remove(&file)
                    .is_some();
                continue;
            }
            changed |= reconcile_path_state(Arc::make_mut(&mut guard.paths), file, path_state);
        }
        for file in retired_disk {
            if refreshed.contains(&file) {
                continue;
            }
            if guard
                .paths
                .get(&file)
                .is_some_and(|state| state.provenance.is_filesystem())
            {
                changed |= Arc::make_mut(&mut guard.paths).remove(&file).is_some();
                changed |= Arc::make_mut(&mut guard.additional_mounts)
                    .remove(&file)
                    .is_some();
            }
        }
        for file in retired_any {
            if refreshed.contains(&file) {
                continue;
            }
            changed |= Arc::make_mut(&mut guard.paths).remove(&file).is_some();
            changed |= Arc::make_mut(&mut guard.additional_mounts)
                .remove(&file)
                .is_some();
        }
        if changed {
            guard.generation = guard.generation.wrapping_add(1);
            guard.snapshot = None;
        }
    }

    pub fn remove(&self, files: impl IntoIterator<Item = ProjectFile>) {
        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        let mut changed = false;
        for file in files {
            changed |= Arc::make_mut(&mut guard.paths).remove(&file).is_some();
            changed |= Arc::make_mut(&mut guard.additional_mounts)
                .remove(&file)
                .is_some();
        }
        if changed {
            guard.generation = guard.generation.wrapping_add(1);
            guard.snapshot = None;
        }
    }

    #[doc(hidden)]
    pub fn replace_additional_mounts(
        &self,
        storage_lang: &str,
        files: impl IntoIterator<Item = ProjectFile>,
    ) {
        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        let mut changed = false;
        for mounts in Arc::make_mut(&mut guard.additional_mounts).values_mut() {
            changed |= mounts.remove(storage_lang);
        }
        Arc::make_mut(&mut guard.additional_mounts).retain(|_, mounts| !mounts.is_empty());
        for file in files {
            if brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path()).is_none() {
                continue;
            }
            if guard.paths.contains_key(&file) {
                changed |= Arc::make_mut(&mut guard.additional_mounts)
                    .entry(file)
                    .or_default()
                    .insert(storage_lang.to_string());
            }
        }
        if changed {
            guard.generation = guard.generation.wrapping_add(1);
            guard.snapshot = None;
        }
    }

    pub fn snapshot(&self) -> Arc<LiveSnapshot> {
        let mut guard = self.state.lock().expect("live path map mutex poisoned");
        if let Some(memoized) = guard.snapshot.as_ref()
            && memoized.generation == guard.generation
        {
            return Arc::clone(&memoized.snapshot);
        }
        let snapshot = Arc::new(snapshot_from_path_states(
            &guard.paths,
            &guard.additional_mounts,
            self.revalidate_filesystem,
        ));
        guard.snapshot = Some(MemoizedLivePathMapSnapshot {
            generation: guard.generation,
            snapshot: Arc::clone(&snapshot),
        });
        snapshot
    }
}

pub struct LiveSnapshot {
    lossy_identities: OnceLock<HashMap<String, Option<ProjectFile>>>,
    may_have_lossy_native_path: bool,
    #[cfg(any(test, feature = "test-support"))]
    identity_renders: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    path_inspections: std::sync::atomic::AtomicUsize,
    oid_to_paths: HashMap<Oid, Vec<ProjectFile>>,
    path_to_state: Arc<HashMap<ProjectFile, PathState>>,
    additional_mounts: Arc<HashMap<ProjectFile, BTreeSet<String>>>,
    /// The paths this snapshot takes from an unsaved overlay rather than the
    /// filesystem, derived once when the snapshot is minted.
    ///
    /// A query that needs the files whose in-memory state overrides the store
    /// needs exactly this set, and it is bounded by the open buffers a host
    /// has handed the analyzer. Deriving it here is what lets those queries
    /// stop walking every cached file state to find the handful that are
    /// overlays (#2883).
    overlay_files: Vec<ProjectFile>,
    /// The #2449 content identity of this exact live file set, derived once.
    ///
    /// A snapshot is immutable and is itself memoized by its owning
    /// [`LivePathMap`] until the map's paths change, so deriving the digest
    /// here makes it a once-per-analyzer-update cost rather than a per-query
    /// one. See [`Self::content_digest`].
    content_digest: OnceLock<StableDigest>,
}

impl LiveSnapshot {
    #[doc(hidden)]
    pub fn oids(&self) -> impl Iterator<Item = Oid> + '_ {
        self.oid_to_paths.keys().copied()
    }

    /// A digest over this snapshot's (workspace-relative path, blob identity)
    /// pairs.
    ///
    /// This is the analyzed-content half of a
    /// [`crate::analyzer::content_identity::WorkspaceContentIdentity`]: the
    /// identity of the exact content the analyzer indexed, with no absolute
    /// path and no generation counter in it. The recorded blob identity is
    /// used as-is rather than re-stat-validated, because that is what the
    /// analyzer's derived values were built from; a filesystem edit the
    /// analyzer has not been told about is invisible to its derived values by
    /// the same rule that makes it invisible to its declarations.
    ///
    /// Cost is one sort and one hash over the live path set, paid once per
    /// snapshot. A snapshot is minted only when the path map changes, so an
    /// unchanged language pays nothing for another language's edit.
    #[doc(hidden)]
    pub fn content_digest(&self) -> StableDigest {
        *self.content_digest.get_or_init(|| {
            crate::file_set_identity::analyzed_file_set_digest(
                self.path_to_state
                    .iter()
                    .map(|(file, state)| (rel_path_string(file), state.oid)),
            )
        })
    }

    pub fn paths_for_oid(&self, oid: Oid) -> &[ProjectFile] {
        self.oid_to_paths
            .get(&oid)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn oid_for_path(&self, file: &ProjectFile) -> Option<Oid> {
        self.path_to_state.get(file).map(|state| state.oid)
    }

    /// The byte length captured with this path's identity, without consulting
    /// the filesystem.
    pub fn captured_byte_len(&self, file: &ProjectFile) -> Option<u64> {
        self.path_to_state
            .get(file)?
            .capture_stat
            .as_ref()
            .map(WorkingTreeFileStat::len)
    }

    /// Length paired with this exact selected OID, without reading the file.
    pub fn selected_byte_len(&self, file: &ProjectFile, oid: Oid) -> Option<u64> {
        let state = self.path_to_state.get(file)?;
        (state.oid == oid)
            .then_some(state.selected_byte_len)
            .flatten()
    }

    #[doc(hidden)]
    pub fn is_mounted_under(
        &self,
        file: &ProjectFile,
        primary_storage_lang: &str,
        storage_lang: &str,
    ) -> bool {
        primary_storage_lang == storage_lang
            || self
                .additional_mounts
                .get(file)
                .is_some_and(|mounts| mounts.contains(storage_lang))
    }

    /// Whether this exact frozen generation takes `file` from an unsaved
    /// overlay rather than the filesystem.
    #[doc(hidden)]
    pub fn is_overlay_path(&self, file: &ProjectFile) -> bool {
        self.path_to_state
            .get(file)
            .is_some_and(|state| state.is_overlay())
    }

    /// Every path [`Self::is_overlay_path`] answers `true` for, in path order.
    #[doc(hidden)]
    pub fn overlay_files(&self) -> &[ProjectFile] {
        &self.overlay_files
    }

    /// Whether any path in this frozen generation comes from an unsaved
    /// overlay. Relational reads consult this on every lookup to decide
    /// whether overlay-authoritative file states can exist at all.
    #[doc(hidden)]
    pub fn has_overlay_paths(&self) -> bool {
        !self.overlay_files.is_empty()
    }

    pub fn validated_oid_for_path(&self, file: &ProjectFile) -> Option<Oid> {
        let state = self.path_to_state.get(file)?;
        if state.validated {
            return Some(state.oid);
        }
        // Overlay and immutable-revision identities need no working-tree stat.
        match (&state.stat, state.provenance) {
            (_, LivePathValidation::Overlay | LivePathValidation::ImmutableRevision) => {
                Some(state.oid)
            }
            (None, _) => Some(state.oid),
            (Some(expected), _) => {
                (state_current_stat(state).as_ref() == Some(expected)).then_some(state.oid)
            }
        }
    }

    /// The blob identity that can be reused for content-derived work without
    /// reading `file`.
    ///
    /// A filesystem-revalidated entry must still have the stat captured with
    /// its identity. An entry owned by an explicit analyzer generation can be
    /// reused directly: filesystem edits are outside that snapshot until an
    /// explicit update advances the generation. Overlay entries answer `None`
    /// because their source identity also depends on the project's overlay
    /// revision rather than on the path map alone.
    ///
    /// This is the token a caller uses to reuse content-derived work without
    /// reading the file. It asks a different question from the token that
    /// decides which persisted rows are live, which is why it reads its own
    /// stat: a hashed non-Git identity stays live for the generation that
    /// indexed it, while the content it names is reusable only while the file
    /// provably still holds those bytes.
    pub fn reusable_oid_for_path(&self, file: &ProjectFile) -> Option<Oid> {
        let state = self.path_to_state.get(file)?;
        if state.generation_trusted {
            return Some(state.oid);
        }
        // An immutable revision's bytes are pinned by construction: they are
        // reusable without any working-tree observation.
        if matches!(state.provenance, LivePathValidation::ImmutableRevision) {
            return Some(state.oid);
        }
        let expected = state.capture_stat.as_ref()?;
        (state_current_stat(state).as_ref() == Some(expected)).then_some(state.oid)
    }

    /// Whether this frozen generation answers every path from its own recorded
    /// identity: no entry is stat-revalidated against the filesystem and none
    /// comes from an unsaved overlay. Only such a snapshot is a sound basis
    /// for a listing reused across requests (#14587), because its answer is a
    /// function of the snapshot alone. One pass over the paths, so a caller
    /// asks it once per derivation, not once per hit.
    #[doc(hidden)]
    pub fn is_generation_trusted(&self) -> bool {
        self.path_to_state
            .values()
            .all(|state| state.generation_trusted)
    }

    pub fn contains_oid(&self, oid: Oid) -> bool {
        self.oid_to_paths.contains_key(&oid)
    }

    /// Combine exact membership with the lazily captured lossy identities.
    pub fn rendered_identity_matches(&self, key: &str, file: &ProjectFile) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        self.path_inspections.fetch_add(1, AtomicOrdering::Relaxed);
        // A valid relative filesystem name can render as an absolute key
        // (for example a leading literal backslash on Unix). Such a key is
        // corrupt for this lookup; never pass it to the asserting constructor.
        if Path::new(key).is_absolute() {
            return false;
        }
        let lossy = self.lossy_identities.get_or_init(|| {
            let mut identities = HashMap::default();
            for identity in self.path_to_state.keys() {
                let bytes = identity.rel_path().as_os_str().as_encoded_bytes();
                if !bytes.contains(&b'\\') && std::str::from_utf8(bytes).is_ok() {
                    continue;
                }
                #[cfg(any(test, feature = "test-support"))]
                self.identity_renders.fetch_add(1, AtomicOrdering::Relaxed);
                identities
                    .entry(rel_path_string(identity))
                    .and_modify(|identity| *identity = None)
                    .or_insert_with(|| Some(identity.clone()));
            }
            identities
        });
        // Only an unchanged spelling belongs to the exact side. A lossy
        // identity is counted once, through the index, even on Windows.
        let exact_file = file.with_rel_path(key);
        let exact = self.path_to_state.contains_key(&exact_file)
            && exact_file.rel_path().as_os_str().as_encoded_bytes() == key.as_bytes();
        match (exact, lossy.get(key)) {
            (true, None) => exact_file == *file,
            (false, Some(Some(identity))) => identity == file,
            (false, None) => true,
            _ => false,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn identity_render_count_for_test(&self) -> usize {
        self.identity_renders.load(AtomicOrdering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn take_path_inspections_for_test(&self) -> usize {
        self.path_inspections
            .swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    pub fn all_paths(&self) -> impl Iterator<Item = &ProjectFile> {
        self.path_to_state.keys().inspect(|_| {
            #[cfg(any(test, feature = "test-support"))]
            self.path_inspections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
    }

    /// Stat-validate a handful of result paths; return the stale ones.
    pub fn validate<'a>(&self, files: impl Iterator<Item = &'a ProjectFile>) -> Vec<ProjectFile> {
        let mut stale = Vec::new();
        for file in files {
            let state = self.path_to_state.get(file).or_else(|| {
                let abs_path = file.abs_path();
                self.path_to_state.iter().find_map(|(candidate, state)| {
                    (candidate.abs_path() == abs_path).then_some(state)
                })
            });
            let Some(state) = state else {
                stale.push(file.clone());
                continue;
            };
            if state.validated {
                continue;
            }
            // D-2e: the stat check goes through the stored state's recorded
            // owning root and owning-relative name, never the caller's
            // spelling, which may resolve elsewhere when root scopes overlap.
            match (&state.stat, state.provenance) {
                (_, LivePathValidation::Overlay | LivePathValidation::ImmutableRevision) => {}
                (None, _) => {}
                (Some(expected), _) => {
                    if state_current_stat(state).as_ref() != Some(expected) {
                        stale.push(file.clone());
                    }
                }
            }
        }
        stale
    }
}

#[cfg(any(test, feature = "test-support"))]
fn build_snapshot(
    repo: &Repository,
    workdir: &Path,
    overlay: &HashMap<ProjectFile, PathState>,
) -> Result<(LiveSnapshot, HashMap<ProjectFile, ContainedReadRefusal>)> {
    let index = repo.index().map_err(|e| e.to_string())?;
    let root = workdir.to_path_buf();
    let checkout = ContainedRoot::open(workdir)
        .map_err(|error| format!("opening workdir {}: {error}", workdir.display()))?;
    let mut refusals: HashMap<ProjectFile, ContainedReadRefusal> = HashMap::default();
    let mut oid_to_paths: HashMap<Oid, Vec<ProjectFile>> = map_with_capacity(index.len());
    let mut path_to_state = map_with_capacity(index.len());
    let mut may_have_lossy_native_path = false;

    for entry in index.iter() {
        let rel = gitblob::index_path_to_string(&entry)?;
        // Resolve the entry's bytes through the contained hasher even when the
        // index records a symbolic link: a valid alias contributes its
        // target's bytes, and an escaping alias is a typed refusal witness,
        // never a link-text OID and never an outside read.
        let (oid, stat) = match gitblob::hash_working_file(&checkout, Path::new(&rel)) {
            Ok(Some(resolution)) => (resolution.oid, resolution.stat),
            // A live store file is not source.
            Ok(None) => continue,
            Err(error) => {
                if let Some(refusal) = brokk_bifrost_core::contained_read::refusal(&error) {
                    refusals.insert(
                        ProjectFile::new(root.clone(), PathBuf::from(&rel)),
                        refusal.clone(),
                    );
                    continue;
                }
                if error.kind() == std::io::ErrorKind::NotFound
                    || brokk_bifrost_core::contained_read::NonRegularFile::is(&error)
                    || gitblob::UnstableWorkingTreeFile::is(&error)
                {
                    continue;
                }
                return Err(format!("hashing index entry {rel}: {error}"));
            }
        };
        let file = ProjectFile::new(root.clone(), PathBuf::from(rel));
        may_have_lossy_native_path |= native_path_is_lossy(&file);
        let owning_rel_path = file.rel_path().to_path_buf();
        oid_to_paths.entry(oid).or_default().push(file.clone());
        path_to_state.insert(
            file,
            PathState {
                oid,
                provenance: LivePathValidation::Filesystem,
                owning_root: root.clone(),
                owning_rel_path,
                stat: Some(stat.clone()),
                selected_byte_len: Some(stat.len()),
                capture_stat: Some(stat),
                generation_trusted: false,
                // `Liveness::snapshot()` intentionally never promotes to
                // `true` -- see the `validated` field doc.
                validated: false,
            },
        );
    }

    for (file, state) in overlay {
        if state
            .stat
            .as_ref()
            .is_some_and(|stat| state_current_stat(state).as_ref() != Some(stat))
        {
            continue;
        }
        may_have_lossy_native_path |= native_path_is_lossy(file);
        if let Some(previous) = path_to_state.insert(file.clone(), state.clone())
            && let Some(paths) = oid_to_paths.get_mut(&previous.oid)
        {
            paths.retain(|existing| existing != file);
        }
        oid_to_paths
            .entry(state.oid)
            .or_default()
            .push(file.clone());
    }

    oid_to_paths.retain(|_, paths| !paths.is_empty());
    Ok((
        LiveSnapshot {
            lossy_identities: OnceLock::new(),
            may_have_lossy_native_path,
            #[cfg(any(test, feature = "test-support"))]
            identity_renders: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            path_inspections: std::sync::atomic::AtomicUsize::new(0),
            oid_to_paths,
            overlay_files: overlay_files_of(&path_to_state),
            path_to_state: Arc::new(path_to_state),
            additional_mounts: Arc::new(HashMap::default()),
            content_digest: OnceLock::new(),
        },
        refusals,
    ))
}

/// The overlay-sourced paths in one path map, in path order.
fn overlay_files_of(path_to_state: &HashMap<ProjectFile, PathState>) -> Vec<ProjectFile> {
    let mut files = path_to_state
        .iter()
        .filter(|(_, state)| state.is_overlay())
        .map(|(file, _)| file.clone())
        .collect::<Vec<_>>();
    files.sort();
    files
}

fn snapshot_from_path_states(
    path_to_state: &HashMap<ProjectFile, PathState>,
    additional_mounts: &HashMap<ProjectFile, BTreeSet<String>>,
    revalidate_filesystem: bool,
) -> LiveSnapshot {
    let mut oid_to_paths: HashMap<Oid, Vec<ProjectFile>> = HashMap::default();
    let mut live_states = HashMap::default();
    let mut may_have_lossy_native_path = false;
    for (file, state) in path_to_state {
        if state
            .stat
            .as_ref()
            .is_some_and(|stat| state_current_stat(state).as_ref() != Some(stat))
        {
            continue;
        }
        may_have_lossy_native_path |= native_path_is_lossy(file);
        oid_to_paths
            .entry(state.oid)
            .or_default()
            .push(file.clone());
        let mut live_state = state.clone();
        live_state.validated = state.stat.is_none() || !revalidate_filesystem;
        live_states.insert(file.clone(), live_state);
    }
    LiveSnapshot {
        lossy_identities: OnceLock::new(),
        may_have_lossy_native_path,
        #[cfg(any(test, feature = "test-support"))]
        identity_renders: AtomicUsize::new(0),
        #[cfg(any(test, feature = "test-support"))]
        path_inspections: std::sync::atomic::AtomicUsize::new(0),
        oid_to_paths,
        overlay_files: overlay_files_of(&live_states),
        path_to_state: Arc::new(live_states),
        additional_mounts: Arc::new(
            additional_mounts
                .iter()
                .filter(|(file, _)| path_to_state.contains_key(*file))
                .map(|(file, mounts)| (file.clone(), mounts.clone()))
                .collect(),
        ),
        content_digest: OnceLock::new(),
    }
}

// Per-thread contained-stat call counter for the M3 stat-storm regression
// tests below (and for other test modules driving a real analyzer/session on
// a single thread, via the `pub(crate)` accessors). Thread-local rather than
// a single process-wide counter: `cargo test` runs tests concurrently on
// separate threads, and each test that cares about this count only wants to
// see the stat calls its own synchronous call chain made, not ones
// from unrelated tests' threads (or from the production watcher's background
// thread, which never touches the counting thread).
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static STAT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
fn note_stat_call() {
    STAT_CALLS.with(|calls| calls.set(calls.get() + 1));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn stat_call_count_for_test() -> usize {
    STAT_CALLS.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_stat_call_count_for_test() {
    STAT_CALLS.with(|calls| calls.set(0));
}

use gitblob::WorkingTreeFileStat;

/// Contained stat of a regular file through its owning root. Every live
/// stat check in this module goes through here (D2): no ambient
/// `std::fs::metadata` on an absolute path.
fn file_stat(file: &ProjectFile) -> std::io::Result<WorkingTreeFileStat> {
    #[cfg(any(test, feature = "test-support"))]
    note_stat_call();
    let root = ContainedRoot::open(file.root())?;
    gitblob::stat_regular_file(&root, file.rel_path())
}

/// The current contained stat for a stored state, observed through the
/// state's recorded owning root and owning-relative name (D-2e). Any
/// failure -- refusal, absence, non-regular, an unopenable root -- is no
/// stat, so a refused observation is never a reusable match.
fn state_current_stat(state: &PathState) -> Option<WorkingTreeFileStat> {
    #[cfg(any(test, feature = "test-support"))]
    note_stat_call();
    let root = ContainedRoot::open(&state.owning_root).ok()?;
    gitblob::stat_regular_file(&root, &state.owning_rel_path).ok()
}

/// Opaque filesystem state captured alongside a startup identity. Callers can
/// ask this module whether the state still matches without depending on the
/// platform-specific fields inside [`WorkingTreeFileStat`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct FileStatStamp(WorkingTreeFileStat);

#[doc(hidden)]
impl From<WorkingTreeFileStat> for FileStatStamp {
    fn from(stat: WorkingTreeFileStat) -> Self {
        Self(stat)
    }
}

impl Liveness {
    #[doc(hidden)]
    pub fn file_stat_matches(file: &ProjectFile, expected: &FileStatStamp) -> bool {
        file_stat(file).ok().as_ref() == Some(&expected.0)
    }
}

#[cfg(test)]
mod arc_map_tests {
    use super::LivePathMap;
    #[cfg(unix)]
    use super::{LivePathEntry, ProjectFile};
    use std::sync::Arc;

    #[test]
    fn fork_shares_maps_until_a_mutation_detaches_them() {
        let original = LivePathMap::default();
        let fork = original.fork();

        {
            let original_state = original.state.lock().unwrap();
            let fork_state = fork.state.lock().unwrap();
            assert!(Arc::ptr_eq(&original_state.paths, &fork_state.paths));
            assert!(Arc::ptr_eq(
                &original_state.additional_mounts,
                &fork_state.additional_mounts
            ));
        }

        {
            let mut fork_state = fork.state.lock().unwrap();
            Arc::make_mut(&mut fork_state.paths).clear();
            Arc::make_mut(&mut fork_state.additional_mounts).clear();
        }

        let original_state = original.state.lock().unwrap();
        let fork_state = fork.state.lock().unwrap();
        assert!(!Arc::ptr_eq(&original_state.paths, &fork_state.paths));
        assert!(!Arc::ptr_eq(
            &original_state.additional_mounts,
            &fork_state.additional_mounts
        ));
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20816: every live path mutation rejects non-exact paths"
    )]
    fn lossy_guard_covers_mutation_and_fork_paths() {
        let root = brokk_bifrost_core::test_support::absolute_test_root("workspace");
        let normal = ProjectFile::new(&root, "src/main.rs");
        let lossy = ProjectFile::new(&root, r"src\main.rs");
        let entry = |file| LivePathEntry::overlay(file, git2::Oid::zero());
        let map = LivePathMap::default();
        map.replace_all([entry(normal.clone()), entry(lossy.clone())]);
        let fork = map.fork();
        fork.refresh([entry(lossy.clone())]);
        fork.refresh_and_retire_disk([entry(lossy.clone())], []);
        fork.refresh_and_retire([entry(lossy.clone())], [], []);
        fork.replace_additional_mounts("rust", [lossy.clone()]);
        assert!(fork.snapshot().oid_for_path(&normal).is_some());
        assert!(fork.snapshot().oid_for_path(&lossy).is_none());
        assert!(!fork.may_have_lossy_native_path());
        assert!(!map.may_have_lossy_native_path());
    }
}
