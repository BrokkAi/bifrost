use crate::analyzer::{is_language_configuration_input, language_signature_input_root};
use crate::hash::HashSet;
use crate::path_normalization::NormalizePath;
use crate::{BIFROST_IGNORE_FILE_NAME, Project, ProjectFile};
use brokk_bifrost_core::analyzer::project::AnalyzerOwnedPaths;
use brokk_bifrost_core::profiling::view_trace;
use notify::event::{CreateKind, ModifyKind, RemoveKind};
use notify::{
    Config, Event, EventKind, EventKindMask, PathOp, PollWatcher, RecommendedWatcher,
    RecursiveMode, WatchPathConfig, Watcher,
};
use std::mem;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Own reads can flood inotify's queue; a Rescan remains correct if events are lost.
/// The Access discard in `handle_event` is defense only.
/// Never follow symlinks during recursive walks or polling scans (#14789).
fn watcher_config() -> Config {
    Config::default()
        .with_event_kinds(EventKindMask::CORE | EventKindMask::ACCESS_CLOSE)
        .with_follow_symlinks(false)
}

fn non_recursive_watch_config() -> WatchPathConfig {
    WatchPathConfig::new(RecursiveMode::NonRecursive).with_dereference_symlinks(false)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangeDelta {
    pub files: HashSet<ProjectFile>,
    pub requires_full_refresh: bool,
    pub revalidate_listing: bool,
    /// An ignore-rule input (`.git/info/exclude`) changed, not only the index.
    pub ignore_input_changed: bool,
}

impl ChangeDelta {
    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty()
            && !self.requires_full_refresh
            && !self.revalidate_listing
            && !self.ignore_input_changed
    }

    pub(crate) fn merge(&mut self, newer: Self) {
        self.files.extend(newer.files);
        self.requires_full_refresh |= newer.requires_full_refresh;
        self.revalidate_listing |= newer.revalidate_listing;
        self.ignore_input_changed |= newer.ignore_input_changed;
    }
}

#[derive(Default)]
struct PendingChanges {
    // Each ancestor-only watch records every directly watched child in
    // the registration batch, including intermediate ancestor directories.
    // Events naming those directories still get ordinary handling.
    ancestor_only: crate::hash::HashMap<PathBuf, HashSet<std::ffi::OsString>>,
    files: HashSet<ProjectFile>,
    requires_full_refresh: bool,
    revalidate_listing: bool,
    ignore_input_changed: bool,
    rearm_exclude_watch: bool,
}

pub struct ProjectChangeWatcher {
    _watcher: WatcherBackend,
    exclude_authority: Option<PathBuf>,
    exclude_directory: Option<PathBuf>,
    index_authority: Option<PathBuf>,
    index_directory: Option<PathBuf>,
    recursive_exclude_ancestor: Option<PathBuf>,
    /// Set per Git watch authority when it was missing or unsafe during
    /// re-arming so later owner-side `rearm_exclude_watch` calls restore
    /// monitoring once that authority returns as a real directory.
    retry_exclude_authority: bool,
    retry_index_authority: bool,
    /// The project root as it was when the watcher started (#15989).
    anchor: RootAnchor,
    /// Set whenever `anchor` failed to verify, cleared when the next
    /// `rearm_exclude_watch` finds it verifying again and queues the refresh.
    root_replacement_observed: AtomicBool,
    pending: Arc<Mutex<PendingChanges>>,
    #[cfg(test)]
    rearm_failure: Option<String>,
    #[cfg(test)]
    test_event_handler: Option<Mutex<TestEventHandler>>,
}

/// The watched project root and the identity of the directory it named when the
/// watcher started.
///
/// Containment governs components inside the checkout. Ancestors above the
/// root belong to the host environment (a mounted-folder volume, a junction, a
/// symlinked home) and are never refused one by one; see `ensure_real_directory`.
/// Protection against the root being replaced after startup comes from this
/// identity instead: `verify` fails when the path now names another directory.
/// Holding the handle keeps the directory's file id from being reused.
struct RootAnchor {
    root: PathBuf,
    identity: same_file::Handle,
}

impl RootAnchor {
    fn new(root: &Path) -> Result<Self, String> {
        ensure_real_directory(root, root)?;
        let identity = same_file::Handle::from_path(root).map_err(|err| {
            format!(
                "Failed to identify watched directory {}: {err}",
                root.display()
            )
        })?;
        Ok(Self {
            root: root.to_path_buf(),
            identity,
        })
    }

    /// Fail when the root is no longer a real directory or no longer the
    /// directory the watcher anchored to.
    fn verify(&self) -> Result<(), String> {
        ensure_real_directory(&self.root, &self.root)?;
        let current = same_file::Handle::from_path(&self.root).map_err(|err| {
            format!(
                "Failed to identify watched directory {}: {err}",
                self.root.display()
            )
        })?;
        if current != self.identity {
            return Err(format!(
                "Watched directory {} was replaced after the watcher started",
                self.root.display()
            ));
        }
        Ok(())
    }
}
#[cfg(test)]
type TestEventHandler = Box<dyn FnMut(notify::Result<Event>) + Send>;

enum WatcherBackend {
    Recommended { _watcher: RecommendedWatcher },
    Poll { _watcher: PollWatcher },
}

impl ProjectChangeWatcher {
    pub fn start(project: Arc<dyn Project>) -> Result<Self, String> {
        Self::start_with_claimed_files(project, &[])
    }

    pub(crate) fn start_with_claimed_files(
        project: Arc<dyn Project>,
        claimed_files: &[ProjectFile],
    ) -> Result<Self, String> {
        let handler_project = Arc::clone(&project);
        Self::start_with_backend(project, claimed_files, move |pending| {
            RecommendedWatcher::new(event_handler(&handler_project, pending), watcher_config())
                .map(|watcher| WatcherBackend::Recommended { _watcher: watcher })
                .map_err(|err| format!("Failed to create project watcher: {err}"))
        })
    }

    #[doc(hidden)]
    pub fn start_polling_for_tests(project: Arc<dyn Project>) -> Result<Self, String> {
        Self::start_polling_with_claimed_files_for_tests(project, &[])
    }

    /// A polling watcher that never scans on its own, so a test that renames
    /// watched paths controls exactly which deltas exist when it asserts.
    #[cfg(all(test, unix))]
    pub(crate) fn start_unpolled_for_tests(project: Arc<dyn Project>) -> Result<Self, String> {
        let handler_project = Arc::clone(&project);
        Self::start_with_backend(project, &[], move |pending| {
            let config = watcher_config().with_poll_interval(Duration::from_secs(24 * 60 * 60));
            PollWatcher::new(event_handler(&handler_project, pending), config)
                .map(|watcher| WatcherBackend::Poll { _watcher: watcher })
                .map_err(|err| format!("Failed to create polling project watcher: {err}"))
        })
    }

    #[doc(hidden)]
    pub fn start_polling_with_claimed_files_for_tests(
        project: Arc<dyn Project>,
        claimed_files: &[ProjectFile],
    ) -> Result<Self, String> {
        let handler_project = Arc::clone(&project);
        Self::start_with_backend(project, claimed_files, move |pending| {
            let config = watcher_config()
                .with_poll_interval(Duration::from_millis(20))
                .with_compare_contents(true);
            PollWatcher::new(event_handler(&handler_project, pending), config)
                .map(|watcher| WatcherBackend::Poll { _watcher: watcher })
                .map_err(|err| format!("Failed to create polling project watcher: {err}"))
        })
    }

    fn start_with_backend(
        project: Arc<dyn Project>,
        claimed_files: &[ProjectFile],
        create_backend: impl FnOnce(&Arc<Mutex<PendingChanges>>) -> Result<WatcherBackend, String>,
    ) -> Result<Self, String> {
        let anchor = RootAnchor::new(project.root())?;
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        #[cfg(test)]
        let test_event_handler: TestEventHandler = Box::new(event_handler(&project, &pending));
        let mut watcher = create_backend(&pending)?;
        let recursive_roots = match &mut watcher {
            WatcherBackend::Recommended { _watcher } => {
                _watcher
                    .configure(watcher_config())
                    .map_err(|err| format!("Failed to configure project watcher: {err}"))?;
                watch_project_paths(_watcher, project.as_ref(), claimed_files, &pending)?
            }
            WatcherBackend::Poll { _watcher } => {
                watch_project_paths(_watcher, project.as_ref(), claimed_files, &pending)?
            }
        };
        let exclude_target = git_exclude_target(project.as_ref());
        let index_target = git_index_target(project.as_ref());
        // Minimal recursive roots are disjoint, so at most one can contain
        // info. Keep only that path, rather than duplicating all source roots.
        let recursive_exclude_ancestor = recursive_roots.into_iter().find(|root| {
            exclude_target
                .as_ref()
                .is_some_and(|target| target.watch_target.starts_with(root))
        });
        Ok(Self {
            _watcher: watcher,
            exclude_authority: exclude_target.as_ref().map(|t| t.authority_root.clone()),
            exclude_directory: exclude_target.map(|t| t.watch_target),
            index_authority: index_target.as_ref().map(|t| t.authority_root.clone()),
            index_directory: index_target.map(|t| t.watch_target),
            recursive_exclude_ancestor,
            retry_exclude_authority: false,
            retry_index_authority: false,
            anchor,
            root_replacement_observed: AtomicBool::new(false),
            pending,
            #[cfg(test)]
            rearm_failure: None,
            #[cfg(test)]
            test_event_handler: Some(Mutex::new(test_event_handler)),
        })
    }

    /// Whether the watched root now names another directory than the one this
    /// watcher anchored to, or is no longer a real directory (#15989). A
    /// replaced root raises no event, so the owner asks. Every mismatch seen is
    /// remembered, so the full refresh owed for changes made while the root was
    /// swapped away is queued once the anchor verifies again, even if no owner
    /// call observed the mismatch itself.
    pub(crate) fn root_replaced(&self) -> bool {
        let replaced = self.anchor.verify().is_err();
        if replaced {
            self.root_replacement_observed
                .store(true, Ordering::Relaxed);
        }
        replaced
    }

    /// The root this watcher anchored to.
    pub(crate) fn root(&self) -> &Path {
        &self.anchor.root
    }

    /// Owner-side maintenance only: notify registration may wait on its
    /// callback thread. Never call this while holding pending's mutex.
    pub(crate) fn rearm_exclude_watch(&mut self) -> Result<(), String> {
        // Verify on every call, before the early return below. A replaced root
        // is terminal for this watcher: nothing is re-armed under it and no
        // pending state is consumed, so the owner reports the error and the
        // next call verifies again.
        if self.root_replaced() {
            return Err(format!(
                "workspace root {} was replaced after it was opened; restore the original directory or restart the Bifrost server to open the new one",
                self.anchor.root.display()
            ));
        }
        if self
            .root_replacement_observed
            .swap(false, Ordering::Relaxed)
        {
            // The root verifies again, so it is the directory this watcher has
            // watched all along; whatever changed while it was swapped away
            // went unobserved.
            let mut state = self
                .pending
                .lock()
                .expect("project watcher pending state poisoned");
            state.requires_full_refresh = true;
            state.revalidate_listing = true;
            state.ignore_input_changed = true;
        }
        // Consume only the current request. Events during registration must
        // remain pending; a registration failure restores the consumed request.
        let triggered_by_event = mem::take(
            &mut self
                .pending
                .lock()
                .expect("project watcher pending state poisoned")
                .rearm_exclude_watch,
        );
        let prev_retry_exclude = mem::take(&mut self.retry_exclude_authority);
        let prev_retry_index = mem::take(&mut self.retry_index_authority);
        if !triggered_by_event && !prev_retry_exclude && !prev_retry_index {
            return Ok(());
        }
        let mut next_retry_exclude = false;
        let mut next_retry_index = false;
        let mut any_authority_restored = false;
        let result = (|| {
            #[cfg(test)]
            if let Some(error) = self.rearm_failure.take() {
                return Err(error);
            }
            for (is_exclude, authority, directory, was_retrying) in [
                (
                    true,
                    self.exclude_authority.as_deref(),
                    self.exclude_directory.as_deref(),
                    prev_retry_exclude,
                ),
                (
                    false,
                    self.index_authority.as_deref(),
                    self.index_directory.as_deref(),
                    prev_retry_index,
                ),
            ] {
                if !triggered_by_event && !was_retrying {
                    continue;
                }
                let (Some(authority), Some(directory)) = (authority, directory) else {
                    continue;
                };
                // If the saved Git authority disappeared or gained a symlink
                // component, do not wedge incremental source delivery in an
                // error loop or re-register an unsafe watch. Record per-authority
                // retry so a later owner-side call restores monitoring once that
                // authority comes back as a real directory.
                if ensure_real_directory(&self.anchor.root, authority).is_err() {
                    if is_exclude {
                        next_retry_exclude = true;
                    } else {
                        next_retry_index = true;
                    }
                    if triggered_by_event {
                        let mut state = self
                            .pending
                            .lock()
                            .expect("project watcher pending state poisoned");
                        state.requires_full_refresh = true;
                        state.revalidate_listing = true;
                    }
                    continue;
                }
                let path =
                    existing_bounded_watch_directory(&self.anchor.root, authority, directory)?;
                let is_recursive = self.recursive_exclude_ancestor.as_ref() == Some(&path);
                let config = if is_recursive {
                    WatchPathConfig::new(RecursiveMode::Recursive)
                } else {
                    non_recursive_watch_config()
                };
                match &mut self._watcher {
                    WatcherBackend::Recommended { _watcher } => _watcher.watch_with(&path, config),
                    WatcherBackend::Poll { _watcher } => _watcher.watch_with(&path, config),
                }
                .map_err(|error| {
                    format!(
                        "Failed to re-arm Git input watch at {}: {error}",
                        path.display()
                    )
                })?;
                if was_retrying {
                    any_authority_restored = true;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            if triggered_by_event {
                self.pending
                    .lock()
                    .expect("project watcher pending state poisoned")
                    .rearm_exclude_watch = true;
            }
            self.retry_exclude_authority = prev_retry_exclude || next_retry_exclude;
            self.retry_index_authority = prev_retry_index || next_retry_index;
        } else {
            self.retry_exclude_authority = next_retry_exclude;
            self.retry_index_authority = next_retry_index;
            if any_authority_restored {
                // Refs, index, or info/exclude may have changed while the Git
                // authority was absent; force full refresh + listing + ignore
                // revalidation on recovery.
                let mut state = self
                    .pending
                    .lock()
                    .expect("project watcher pending state poisoned");
                state.requires_full_refresh = true;
                state.revalidate_listing = true;
                state.ignore_input_changed = true;
            }
        }
        result
    }

    /// Drain after owner-side `rearm_exclude_watch` maintenance. Read-only
    /// accumulator users do not register watches from this method.
    pub fn take_changed_files(&self) -> ChangeDelta {
        let mut pending = self
            .pending
            .lock()
            .expect("project watcher pending state poisoned");
        ChangeDelta {
            files: mem::take(&mut pending.files),
            requires_full_refresh: mem::take(&mut pending.requires_full_refresh),
            revalidate_listing: mem::take(&mut pending.revalidate_listing),
            ignore_input_changed: mem::take(&mut pending.ignore_input_changed),
        }
    }

    /// Snapshot queued paths for timing preflight without consuming delivery.
    /// Events arriving afterward still belong to the final fence's fresh gate.
    pub(crate) fn pending_delta(&self) -> ChangeDelta {
        let pending = self
            .pending
            .lock()
            .expect("project watcher pending state poisoned");
        ChangeDelta {
            files: pending.files.clone(),
            requires_full_refresh: pending.requires_full_refresh,
            revalidate_listing: pending.revalidate_listing,
            ignore_input_changed: pending.ignore_input_changed,
        }
    }

    #[cfg(test)]
    pub(crate) fn accumulator_for_tests() -> Self {
        let config = Config::default()
            .with_follow_symlinks(false)
            .with_poll_interval(Duration::from_secs(24 * 60 * 60));
        let watcher = PollWatcher::new(|_: notify::Result<Event>| {}, config)
            .expect("an unwatched poll watcher must start");
        Self {
            _watcher: WatcherBackend::Poll { _watcher: watcher },
            exclude_authority: None,
            exclude_directory: None,
            index_authority: None,
            index_directory: None,
            recursive_exclude_ancestor: None,
            retry_exclude_authority: false,
            retry_index_authority: false,
            anchor: RootAnchor::new(
                &std::env::current_dir().expect("the test working directory must exist"),
            )
            .expect("the test working directory must be a real directory"),
            root_replacement_observed: AtomicBool::new(false),
            pending: Arc::new(Mutex::new(PendingChanges::default())),
            rearm_failure: None,
            test_event_handler: None,
        }
    }

    /// Drive one full scan of a polling backend and block until it finishes,
    /// so polling tests never sleep on the poll interval.
    #[cfg(all(test, any(target_os = "linux", windows)))]
    pub(crate) fn poll_once_for_tests(&self) {
        if let WatcherBackend::Poll { _watcher } = &self._watcher {
            _watcher.poll_blocking().expect("poll watcher cycle");
        }
    }

    #[cfg(test)]
    pub(crate) fn deliver_event_for_tests(&self, project: &Arc<dyn Project>, event: Event) {
        // Real watchers capture Git authority paths at startup. Rediscovering
        // them after a removal or symlink swap would make injected events depend
        // on whether the asynchronous backend callback had already arrived.
        if let Some(handler) = &self.test_event_handler {
            handler.lock().unwrap()(Ok(event));
        } else {
            // Accumulator-only watchers have no project until event delivery.
            event_handler(project, &self.pending)(Ok(event));
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_next_rearm_for_test(&mut self) {
        self.pending.lock().unwrap().rearm_exclude_watch = true;
        self.rearm_failure = Some("test watch registration failed".to_string());
    }

    /// Return a test delivery without overwriting newly arrived events.
    #[cfg(test)]
    pub(crate) fn restore_changed_files(&self, delta: ChangeDelta) {
        let mut pending = self
            .pending
            .lock()
            .expect("project watcher pending state poisoned");
        pending.files.extend(delta.files);
        pending.requires_full_refresh |= delta.requires_full_refresh;
        pending.revalidate_listing |= delta.revalidate_listing;
        pending.ignore_input_changed |= delta.ignore_input_changed;
    }

    #[cfg(test)]
    pub(crate) fn has_pending_files(&self, files: &[ProjectFile]) -> bool {
        let pending = self
            .pending
            .lock()
            .expect("project watcher pending state poisoned");
        !pending.requires_full_refresh && files.iter().all(|file| pending.files.contains(file))
    }

    #[cfg(test)]
    pub(crate) fn has_pending_listing_revalidation(&self) -> bool {
        self.pending
            .lock()
            .expect("project watcher pending state poisoned")
            .revalidate_listing
    }

    /// Cheap peek at whether a subsequent `take_changed_files` would return a
    /// non-empty delta, without draining it. Locks only the watcher's own
    /// pending-state mutex, never the caller's session lock, so callers can
    /// decide whether an exclusive lock is worth taking before acquiring one.
    pub fn has_pending(&self) -> bool {
        // A replaced root, and the recovery after one, must reach the delivery
        // path, where `rearm_exclude_watch` reports it or queues the refresh.
        if self.root_replaced() || self.root_replacement_observed.load(Ordering::Relaxed) {
            return true;
        }
        let pending = self
            .pending
            .lock()
            .expect("project watcher pending state poisoned");
        pending.rearm_exclude_watch
            || pending.requires_full_refresh
            || pending.revalidate_listing
            || !pending.files.is_empty()
            || (self.retry_exclude_authority
                && self.exclude_authority.as_deref().is_some_and(|authority| {
                    ensure_real_directory(&self.anchor.root, authority).is_ok()
                }))
            || (self.retry_index_authority
                && self.index_authority.as_deref().is_some_and(|authority| {
                    ensure_real_directory(&self.anchor.root, authority).is_ok()
                }))
    }
}

fn is_packs_config_path(project: &dyn Project, path: &std::path::Path) -> bool {
    project
        .analyzer_owned_paths()
        .matches_workspace_path(path, std::path::Path::new(".bifrost/packs.json"))
}

fn event_handler(
    project: &Arc<dyn Project>,
    pending: &Arc<Mutex<PendingChanges>>,
) -> impl FnMut(notify::Result<Event>) + Send + 'static {
    let pending_for_callback = Arc::clone(pending);
    let project_for_callback = Arc::clone(project);
    watcher_owned_paths(project.as_ref());
    let exclude_directory = git_exclude_target(project.as_ref()).map(|t| t.event_path);
    let index_path = git_index_target(project.as_ref()).map(|t| t.event_path);
    move |result: notify::Result<Event>| {
        brokk_bifrost_analysis::analyzer::without_project_reads(|| match result {
            Ok(event) => {
                if event
                    .paths
                    .iter()
                    .any(|path| is_packs_config_path(project_for_callback.as_ref(), path))
                {
                    brokk_bifrost_analysis::analyzer::generated_paths::refresh_project(
                        project_for_callback.as_ref(),
                    );
                }
                let owned_paths = project_for_callback.analyzer_owned_paths();
                handle_event_with_exclude_directory(
                    &project_for_callback,
                    &owned_paths,
                    &pending_for_callback,
                    event,
                    exclude_directory.as_deref(),
                    index_path.as_deref(),
                )
            }
            Err(_) => {
                handle_lost_watch_event(
                    &pending_for_callback,
                    exclude_directory.as_deref(),
                    index_path.as_deref(),
                );
            }
        })
    }
}

/// A watcher error or rescan cannot reliably name every changed path: the cached
/// listing cannot be point-updated from it. Do not drop the live listing here.
/// A notification that carries no workspace edit must not move the project
/// view under an in-flight request, whose reader admitted its selections for
/// that view. The full refresh re-lists the workspace at the next request
/// boundary, under the publication lock, so no change goes unobserved.
fn handle_lost_watch_event(
    pending: &Arc<Mutex<PendingChanges>>,
    exclude_directory: Option<&Path>,
    index_path: Option<&Path>,
) {
    let mut state = pending
        .lock()
        .expect("project watcher pending state poisoned");
    state.requires_full_refresh = true;
    let has_git_input_watch = exclude_directory.is_some() || index_path.is_some();
    state.rearm_exclude_watch |= has_git_input_watch;
    state.revalidate_listing |= has_git_input_watch;
    state.ignore_input_changed |= exclude_directory.is_some();
}

/// The generated paths a workspace watcher must ignore.
///
/// Besides the analyzer cache, a configured semantic-pack catalog lives in the
/// workspace and is opened read-write by the session warm. SQLite creates and
/// writes its WAL, shared-memory and lock files there, and Windows also reports
/// the catalog directory's own modification. Any non-empty delta is enough to
/// invalidate the dependency evidence and start a pack refresh, so these
/// generated writes must not look like workspace edits.
fn watcher_owned_paths(project: &dyn Project) -> AnalyzerOwnedPaths {
    brokk_bifrost_analysis::analyzer::generated_paths::refresh_project(project);
    project.analyzer_owned_paths().as_ref().clone()
}

#[cfg(test)]
fn handle_event(
    project: &Arc<dyn Project>,
    owned_paths: &AnalyzerOwnedPaths,
    pending: &Arc<Mutex<PendingChanges>>,
    event: Event,
) {
    handle_event_with_exclude_directory(
        project,
        owned_paths,
        pending,
        event,
        git_exclude_target(project.as_ref())
            .map(|t| t.event_path)
            .as_deref(),
        git_index_target(project.as_ref())
            .map(|t| t.event_path)
            .as_deref(),
    );
}

fn handle_event_with_exclude_directory(
    project: &Arc<dyn Project>,
    owned_paths: &AnalyzerOwnedPaths,
    pending: &Arc<Mutex<PendingChanges>>,
    event: Event,
    exclude_directory: Option<&Path>,
    index_path: Option<&Path>,
) {
    if event.need_rescan() {
        handle_lost_watch_event(pending, exclude_directory, index_path);
        return;
    }

    if matches!(event.kind, EventKind::Access(_)) {
        return;
    }

    if event.paths.is_empty() {
        handle_lost_watch_event(pending, exclude_directory, index_path);
        return;
    }

    // Priority is a security contract: exclude_directory -> index_path ->
    // git_internal_disposition MUST run strictly BEFORE owned_paths.contains.
    // Otherwise general .git exclusion swallows HEAD/ref/index/exclude refreshes.
    // `.git` internals are never project files: the workspace walk refuses to
    // descend a `.git` directory and the git-backed listing cannot report one,
    // so they are split off before anything below reads or drops the listing.
    // Doing this here is what breaks the watcher's feedback loop (#1848):
    // classification calls `is_bifrostignored`, which walks the whole tree and
    // runs `git status`, and `git status` writes `.git/index.lock`, which is
    // the next event. Ref state is exempt from the listing and project-file
    // decisions too, but still reaches the full-refresh decision below,
    // because HEAD movement changes tracked membership and blob identity for
    // files whose own contents never change.
    let mut git_ref_state_changed = false;
    let mut paths = Vec::with_capacity(event.paths.len());
    for path in &event.paths {
        // Configuration remains an authority even when its catalog encloses it.
        if is_packs_config_path(project.as_ref(), path) {
            let before = project.view_stamp();
            project.invalidate_cached_file_listing();
            view_trace(|| {
                format!(
                    "watcher branch=packs-config path={} before={before:?} after={:?}",
                    path.display(),
                    project.view_stamp()
                )
            });
            mark_full_refresh(pending);
            pending
                .lock()
                .expect("project watcher pending state poisoned")
                .files
                .insert(ProjectFile::new(project.root(), ".bifrost/packs.json"));
            continue;
        }
        let lifecycle = matches!(
            event.kind,
            EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_))
        );
        if let Some(_info) = exclude_directory.filter(|info| {
            path.to_path_buf().normalize() == info.join("exclude").normalize()
                || (lifecycle && info.starts_with(path.to_path_buf().normalize()))
        }) {
            let mut state = pending
                .lock()
                .expect("project watcher pending state poisoned");
            state.rearm_exclude_watch |= lifecycle;
            state.revalidate_listing = true;
            state.ignore_input_changed = true;
            continue;
        }
        let normalized = path.to_path_buf().normalize();
        if exclude_directory.is_some_and(|info| normalized.starts_with(info)) {
            continue;
        }
        if let Some(index) = index_path {
            if normalized == index
                || (lifecycle
                    && index
                        .parent()
                        .is_some_and(|parent| parent.starts_with(&normalized)))
            {
                // Schedule owner-side receipt validation, retaining the listing.
                let mut state = pending
                    .lock()
                    .expect("project watcher pending state poisoned");
                state.revalidate_listing = true;
                state.rearm_exclude_watch |= lifecycle;
                continue;
            }
            // An external gitdir watch also reports index.lock and other
            // bookkeeping. Classify those before the project-root filter.
            if let Some(relative) = index
                .parent()
                .and_then(|parent| normalized.strip_prefix(parent).ok())
            {
                if matches!(
                    git_directory_entry_disposition(relative),
                    GitInternalPath::RefState
                ) {
                    git_ref_state_changed = true;
                }
                continue;
            }
        }
        if lifecycle && is_nested_git_marker(project.root(), path) {
            project.invalidate_cached_file_listing();
            mark_full_refresh(pending);
            continue;
        }
        match git_internal_disposition(project.as_ref(), path) {
            Some(GitInternalPath::RefState) => git_ref_state_changed = true,
            Some(GitInternalPath::Churn) => {}
            None => {
                // An ancestor-only watch exists for configuration probes, not
                // every sibling build artifact. Filter before listing mutation.
                let unrelated = normalized.parent().zip(normalized.file_name()).is_some_and(
                    |(parent, name)| {
                        name != BIFROST_IGNORE_FILE_NAME
                            && name != GITIGNORE_FILE_NAME
                            && pending
                                .lock()
                                .expect("project watcher pending state poisoned")
                                .ancestor_only
                                .get(parent)
                                .is_some_and(|watched| !watched.contains(name))
                    },
                );
                if !unrelated || is_configuration_path(project.as_ref(), &normalized) {
                    paths.push(path.as_path());
                }
            }
        }
    }

    if git_ref_state_changed && triggers_refresh_fallback(&event) {
        mark_full_refresh(pending);
    }

    if paths.is_empty() {
        return;
    }

    // A change that may add or remove listed paths, or alter what the listing
    // means (`.gitignore` edits), drops the session's cached workspace listing
    // before classification below -- `classify_project_path` consults
    // `is_gitignored`, which refills the cache from the now-current filesystem
    // state, and a refill walks the whole worktree and runs its dirty-path
    // scan. A content write to an existing file changes neither: the listing
    // is membership, not content. Keeping the listing for those is what keeps
    // an editor's save proportional to the file; before, each save paid two
    // whole-worktree walks in this handler before its path reached the pending
    // set (gate 13 defect 3). Events touching only the analyzer's own SQLite
    // state are exempt, exactly like the snapshot: those writes follow every
    // analyzed change, and letting them drop the listing would defeat the
    // cache during normal operation.
    let project_paths = paths
        .iter()
        .copied()
        .filter(|path| {
            !owned_paths.contains(path)
                && !matches!(
                    classify_contained_path(project.root(), path),
                    ContainedPathState::SymlinkAncestor
                )
        })
        .collect::<Vec<_>>();
    if listing_may_change(&event, &project_paths)
        && !project_paths.is_empty()
        && !update_listing_incrementally(project.as_ref(), &event, &project_paths)
    {
        let before = project.view_stamp();
        project.invalidate_cached_file_listing();
        view_trace(|| {
            format!(
                "watcher branch=listing kind={:?} paths={project_paths:?} before={before:?} after={:?}",
                event.kind,
                project.view_stamp()
            )
        });
    }

    let mut refresh = false;
    for path in &paths {
        match classify_project_path(project.as_ref(), owned_paths, path) {
            PathDisposition::ProjectFile(project_file) => {
                let mut state = pending
                    .lock()
                    .expect("project watcher pending state poisoned");
                state.files.insert(project_file);
            }
            PathDisposition::IgnoredInternal => {}
            PathDisposition::IgnoreInputRefresh => {
                let mut state = pending
                    .lock()
                    .expect("project watcher pending state poisoned");
                state.requires_full_refresh = true;
                state.revalidate_listing = true;
                state.ignore_input_changed = true;
            }
            PathDisposition::RefreshFallback => {
                // A new directory or refused link can make a configuration
                // input unavailable. Never deliver the link as a source.
                refresh |= triggers_refresh_fallback(&event)
                    || (matches!(event.kind, EventKind::Create(_))
                        && is_configuration_path(project.as_ref(), path));
            }
        }
    }
    if refresh {
        mark_full_refresh(pending);
    }
}

/// Whether an event can change the cached workspace listing. Content and
/// metadata writes to regular files cannot, except to a `.gitignore`, whose
/// rules the listing walk applies. Metadata writes to non-regular entries
/// (such as directory permission changes that hide or reveal a subtree, or
/// entries that cannot be inspected) still invalidate the cached listing. An
/// in-place content write to `.bifrostignore` is not listed here: the file is
/// still reported as a changed project file, and the analyzer revalidates its
/// ignore inputs on the next update (file-tool membership is unchanged by it).
/// Every other kind (create, remove, rename, and the backend's unclassified
/// `Any`/`Other`) can change the listing.
fn listing_may_change(event: &Event, paths: &[&Path]) -> bool {
    if matches!(event.kind, EventKind::Modify(ModifyKind::Metadata(_)))
        && paths.iter().any(|path| !is_non_symlink_regular_file(path))
    {
        return true;
    }

    let content_write = matches!(
        event.kind,
        EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Metadata(_))
    );
    !content_write
        || paths
            .iter()
            .any(|path| path.file_name() == Some(std::ffi::OsStr::new(GITIGNORE_FILE_NAME)))
}

const GITIGNORE_FILE_NAME: &str = ".gitignore";

/// Update the cached listing for a create, remove or rename by deciding each
/// named path alone, instead of dropping the listing and walking the
/// worktree. An editor that saves through a temporary file and a rename
/// produces exactly these events, one path each. Returns `false`, and the
/// caller drops the listing, for any other kind, a `.gitignore` (its rules
/// change membership elsewhere), a path outside the root, or a path the
/// project cannot decide alone (a directory, a workspace outside git).
fn update_listing_incrementally(project: &dyn Project, event: &Event, paths: &[&Path]) -> bool {
    let membership_event = matches!(
        event.kind,
        EventKind::Create(CreateKind::File | CreateKind::Any)
            | EventKind::Remove(RemoveKind::File | RemoveKind::Any)
            | EventKind::Modify(ModifyKind::Name(_))
            // Windows ReadDirectoryChangesW reports every in-place write as
            // FILE_ACTION_MODIFIED, which notify maps to Modify(Any), for
            // content and metadata writes alike (#14347). Decide the named
            // path alone as for a create: an already-listed regular file keeps
            // its membership, so the listing and its point lineage survive.
            | EventKind::Modify(ModifyKind::Any)
    );
    membership_event
        && paths.iter().all(|path| {
            if path.file_name() == Some(std::ffi::OsStr::new(GITIGNORE_FILE_NAME)) {
                return false;
            }
            if matches!(
                classify_contained_path(project.root(), path),
                ContainedPathState::Outside
                    | ContainedPathState::SymlinkAncestor
                    | ContainedPathState::SymlinkLeaf
                    | ContainedPathState::Error
            ) {
                return false;
            }
            let path = path.to_path_buf().normalize();
            path.strip_prefix(project.root())
                .is_ok_and(|rel_path| project.update_cached_listing_for_path(rel_path))
        })
}

fn is_configuration_path(project: &dyn Project, path: &Path) -> bool {
    path.strip_prefix(project.root()).is_ok_and(|rel| {
        let file = ProjectFile::new(project.root(), rel);
        project
            .analyzer_languages()
            .iter()
            .any(|language| is_language_configuration_input(*language, &file))
    })
}

/// Event kinds that can invalidate more than the paths they name, so a path
/// the incremental update cannot represent forces a whole-workspace refresh.
fn triggers_refresh_fallback(event: &Event) -> bool {
    matches!(
        event.kind,
        EventKind::Any | EventKind::Other | EventKind::Modify(_) | EventKind::Remove(_)
    )
}

/// Git's own bookkeeping inside a `.git` directory, split by whether the
/// analyzer's view of the workspace can depend on it.
enum GitInternalPath {
    /// HEAD, refs, and merge state: a branch switch or commit changes which
    /// blobs are live and which paths are tracked, so the workspace needs a
    /// full refresh even though no working-tree file was reported.
    RefState,
    /// Index lockfiles, objects, logs, and the rest: pure VCS churn
    /// that the analyzer never reads. `git status` -- which every workspace
    /// listing runs -- writes `.git/index.lock` on each invocation, so
    /// treating this churn as a change is a self-sustaining walk loop.
    Churn,
}

/// The `.git` entries whose changes reach the full-refresh decision. Other
/// `.git` internals are bookkeeping and are not read as workspace source.
const GIT_REF_STATE_FILE_NAMES: [&str; 4] = ["HEAD", "packed-refs", "MERGE_HEAD", "ORIG_HEAD"];
const GIT_REFS_DIR_NAME: &str = "refs";
const GIT_DIR_NAME: &str = ".git";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContainedPathState {
    Outside,
    SymlinkAncestor,
    SymlinkLeaf,
    RealDirectory,
    RealNonDirectory,
    Missing,
    Error,
}

/// Whether `path` is a strict ancestor of `anchor_root`: a host-environment
/// prefix of the watched root (#15989).
///
/// The root is canonical when the project is built, and a component above it can
/// still be a symlink, a junction, or a mounted-folder volume (a CI runner's
/// work directory). None of those is inside the checkout, so containment does
/// not govern them; `RootAnchor::verify` guards against the root being
/// replaced.
fn is_host_ancestor(anchor_root: &Path, path: &Path) -> bool {
    anchor_root != path && anchor_root.starts_with(path)
}

/// Verify that `path` is an absolute path to a real directory with no `..`
/// component, and that no component of it is a symlink or reparse point,
/// except strict ancestors of `anchor_root`, which are host environment and are
/// not inspected. The root itself, everything below it, and any path off the
/// root's ancestor chain (an external linked-worktree common directory) are
/// inspected.
fn ensure_real_directory(anchor_root: &Path, path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "Refusing to watch non-absolute directory {}",
            path.display()
        ));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "Refusing to watch directory with parent traversal {}",
                    path.display()
                ));
            }
            Component::Normal(segment) => {
                current.push(segment);
                if is_host_ancestor(anchor_root, &current) {
                    continue;
                }
                let metadata = std::fs::symlink_metadata(&current).map_err(|err| {
                    format!(
                        "Failed to inspect watched directory component {}: {err}",
                        current.display()
                    )
                })?;
                if metadata.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing to watch directory through symlinked component {}",
                        current.display()
                    ));
                }
                if !metadata.file_type().is_dir() {
                    return Err(format!(
                        "Refusing to watch non-directory component {}",
                        current.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Inspect `candidate` relative to an already-verified `authority_root`
/// component-by-component using `symlink_metadata`, without resolving `..`
/// across symlinks or `stat`ing any symlink target.
fn classify_relative_contained_path(authority_root: &Path, candidate: &Path) -> ContainedPathState {
    let Ok(rel) = candidate.strip_prefix(authority_root) else {
        return ContainedPathState::Outside;
    };
    let mut segments = Vec::new();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => segments.push(segment),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return ContainedPathState::Outside;
            }
        }
    }
    if segments.is_empty() {
        return ContainedPathState::RealDirectory;
    }

    let mut current = authority_root.to_path_buf();
    let last_index = segments.len() - 1;
    for (index, segment) in segments.into_iter().enumerate() {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                let file_type = meta.file_type();
                if file_type.is_symlink() {
                    return if index == last_index {
                        ContainedPathState::SymlinkLeaf
                    } else {
                        ContainedPathState::SymlinkAncestor
                    };
                }
                if index == last_index {
                    return if file_type.is_dir() {
                        ContainedPathState::RealDirectory
                    } else {
                        ContainedPathState::RealNonDirectory
                    };
                }
                if !file_type.is_dir() {
                    return ContainedPathState::Missing;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return ContainedPathState::Missing;
            }
            Err(_) => return ContainedPathState::Error,
        }
    }
    ContainedPathState::Error
}

/// Inspect `candidate` relative to `authority_root` component-by-component
/// using `symlink_metadata`, verifying `authority_root` first.
fn classify_contained_path(authority_root: &Path, candidate: &Path) -> ContainedPathState {
    if ensure_real_directory(authority_root, authority_root).is_err() {
        return ContainedPathState::Error;
    }
    classify_relative_contained_path(authority_root, candidate)
}

fn is_relative_contained_real_directory(authority_root: &Path, candidate: &Path) -> bool {
    matches!(
        classify_relative_contained_path(authority_root, candidate),
        ContainedPathState::RealDirectory
    )
}

struct GitWatchTarget {
    authority_root: PathBuf,
    watch_target: PathBuf,
    event_path: PathBuf,
}

/// Walk `target` (absolute, or relative to `base`) component-by-component
/// verifying every traversed component via `symlink_metadata` is a real
/// directory (never a symlink). Because each pushed component is verified
/// before any subsequent `..` pops it, `..` can never pivot across a symlink.
///
/// Components that are strict ancestors of `anchor_root` are host environment
/// and are not inspected, so a pointer sharing the root's host prefix is not
/// refused for that prefix alone (#15989); see `ensure_real_directory`.
fn resolve_real_directory_no_symlinks(
    anchor_root: &Path,
    base: &Path,
    target: &Path,
) -> Result<PathBuf, String> {
    let mut current = if target.is_absolute() {
        PathBuf::new()
    } else {
        ensure_real_directory(anchor_root, base)?;
        base.to_path_buf()
    };
    for component in target.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !current.pop() {
                    return Err(format!(
                        "Refusing to traverse above filesystem root for {}",
                        target.display()
                    ));
                }
            }
            Component::Normal(segment) => {
                current.push(segment);
                if is_host_ancestor(anchor_root, &current) {
                    continue;
                }
                let metadata = std::fs::symlink_metadata(&current).map_err(|err| {
                    format!(
                        "Failed to inspect directory component {}: {err}",
                        current.display()
                    )
                })?;
                if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                    return Err(format!(
                        "Refusing to traverse non-directory or symlink component {}",
                        current.display()
                    ));
                }
            }
        }
    }
    ensure_real_directory(anchor_root, &current)?;
    Ok(current)
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn bytes_to_path_buf(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

struct GitAuthorities {
    gitdir: PathBuf,
    commondir: PathBuf,
}

fn is_non_symlink_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

fn is_non_symlink_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

fn is_symlink_entry(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Confirm `dir` has the minimal primary Git directory structure using
/// `symlink_metadata` only, without opening `.git/config`, `.git/info/grafts`,
/// `.git/shallow`, or `.git/index`.
fn is_valid_primary_gitdir_no_follow(dir: &Path) -> bool {
    is_non_symlink_regular_file(&dir.join("HEAD"))
        && is_non_symlink_directory(&dir.join("objects"))
        && is_non_symlink_directory(&dir.join("refs"))
}

/// Read the first line of a small Git pointer file (`gitdir:` / `commondir`)
/// through `open_regular_file_without_symlinks` (`O_NOFOLLOW` + `openat`
/// component walk on Unix; reparse-point check on Windows).
fn read_first_line_without_symlinks(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut file = brokk_bifrost_core::host_input::open_regular_file_without_symlinks(path).ok()?;
    let mut raw = Vec::new();
    file.by_ref().take(64 * 1024).read_to_end(&mut raw).ok()?;
    let first_line = raw.split(|&b| b == b'\n').next()?;
    Some(first_line.to_vec())
}

/// Resolve a file path (absolute, or relative to `base`) component-by-component
/// with zero symlinks in any ancestor directory and verifying the final leaf is
/// a non-symlink regular file.
fn resolve_real_file_no_symlinks(
    anchor_root: &Path,
    base: &Path,
    target: &Path,
) -> Result<PathBuf, String> {
    let parent = target.parent().ok_or_else(|| {
        format!(
            "Refusing Git backlink path without parent: {}",
            target.display()
        )
    })?;
    let file_name = target.file_name().ok_or_else(|| {
        format!(
            "Refusing Git backlink path without filename: {}",
            target.display()
        )
    })?;
    let resolved_parent = if parent.as_os_str().is_empty() {
        ensure_real_directory(anchor_root, base)?;
        base.to_path_buf()
    } else {
        resolve_real_directory_no_symlinks(anchor_root, base, parent)?
    };
    let candidate = resolved_parent.join(file_name);
    if !is_non_symlink_regular_file(&candidate) {
        return Err(format!(
            "Refusing non-regular or symlinked Git backlink target {}",
            candidate.display()
        ));
    }
    Ok(candidate)
}

/// Authenticate a `.git` regular-file pointer as a genuine linked worktree:
/// - `dot_git` (`<ancestor>/.git`) starts with `gitdir: <target>`
/// - `<target>` resolves with zero symlinks to a real directory `gitdir`
/// - `gitdir/HEAD` is a non-symlink regular file
/// - `gitdir/gitdir` is a non-symlink regular file whose resolved path matches
///   `dot_git` (reciprocal worktree backlink, rejecting crafted pointers to
///   arbitrary external real Git repositories)
/// - `gitdir/commondir` is a non-symlink regular file resolving with zero
///   symlinks to a primary Git directory `commondir` whose `worktrees/<name>`
///   directly equals `gitdir`.
fn resolve_linked_worktree_authorities(
    anchor_root: &Path,
    ancestor: &Path,
    dot_git: &Path,
) -> Option<GitAuthorities> {
    let first_line = read_first_line_without_symlinks(dot_git)?;
    let rest = first_line.strip_prefix(b"gitdir:")?;
    let trimmed = trim_ascii_whitespace(rest);
    if trimmed.is_empty() {
        return None;
    }
    let target_path = bytes_to_path_buf(trimmed)?;
    let gitdir = resolve_real_directory_no_symlinks(anchor_root, ancestor, &target_path).ok()?;
    if !is_non_symlink_regular_file(&gitdir.join("HEAD")) {
        return None;
    }

    let backlink_line = read_first_line_without_symlinks(&gitdir.join("gitdir"))?;
    let backlink_trimmed = trim_ascii_whitespace(&backlink_line);
    if backlink_trimmed.is_empty() {
        return None;
    }
    let backlink_path = bytes_to_path_buf(backlink_trimmed)?;
    let resolved_backlink =
        resolve_real_file_no_symlinks(anchor_root, &gitdir, &backlink_path).ok()?;
    if resolved_backlink != dot_git {
        return None;
    }

    let commondir_line = read_first_line_without_symlinks(&gitdir.join("commondir"))?;
    let commondir_trimmed = trim_ascii_whitespace(&commondir_line);
    if commondir_trimmed.is_empty() {
        return None;
    }
    let common_path = bytes_to_path_buf(commondir_trimmed)?;
    let commondir = resolve_real_directory_no_symlinks(anchor_root, &gitdir, &common_path).ok()?;
    if gitdir.parent() != Some(commondir.join("worktrees").as_path()) {
        return None;
    }
    if std::fs::symlink_metadata(commondir.join("commondir")).is_ok() {
        return None;
    }
    if !is_valid_primary_gitdir_no_follow(&commondir) {
        return None;
    }

    Some(GitAuthorities { gitdir, commondir })
}

/// Discover `(gitdir, commondir)` purely via no-follow `symlink_metadata` and
/// `open_regular_file_without_symlinks`, without calling `libgit2`
/// (`gitblob::discover` / `Repository::open`), so internal `.git/config`,
/// `.git/info/grafts`, `.git/shallow`, or `.git/index` symlinks are never
/// opened, empty `.git/` placeholders cannot cause an unvalidated parent climb,
/// and crafted external `gitdir:`/`commondir` pointers are refused.
fn discover_safe_git_authorities(project: &dyn Project) -> Option<GitAuthorities> {
    let anchor_root = project.root();
    ensure_real_directory(anchor_root, anchor_root).ok()?;
    for ancestor in anchor_root.ancestors() {
        let dot_git = ancestor.join(GIT_DIR_NAME);
        match std::fs::symlink_metadata(&dot_git) {
            Ok(meta) if meta.file_type().is_symlink() => return None,
            Ok(meta) if meta.file_type().is_file() => {
                return resolve_linked_worktree_authorities(anchor_root, ancestor, &dot_git);
            }
            Ok(meta) if meta.file_type().is_dir() => {
                // Reject plain `.git/` directories that carry a `commondir`
                // redirect or symlinked core entries (`HEAD`/`objects`/`refs`).
                if std::fs::symlink_metadata(dot_git.join("commondir")).is_ok()
                    || is_symlink_entry(&dot_git.join("HEAD"))
                    || is_symlink_entry(&dot_git.join("objects"))
                    || is_symlink_entry(&dot_git.join("refs"))
                {
                    return None;
                }
                if is_valid_primary_gitdir_no_follow(&dot_git) {
                    return Some(GitAuthorities {
                        gitdir: dot_git.clone(),
                        commondir: dot_git,
                    });
                }
                // Empty/non-repo placeholder `.git/` directory: continue
                // climbing under the exact same no-symlink validation rules.
                continue;
            }
            Ok(_) => return None,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

fn git_exclude_target(project: &dyn Project) -> Option<GitWatchTarget> {
    let authorities = discover_safe_git_authorities(project)?;
    let authority_root = authorities.commondir;
    let info = authority_root.join("info");
    Some(GitWatchTarget {
        authority_root,
        watch_target: info.clone(),
        event_path: info,
    })
}

fn git_index_target(project: &dyn Project) -> Option<GitWatchTarget> {
    let authorities = discover_safe_git_authorities(project)?;
    let authority_root = authorities.gitdir;
    // Compute `.git/index` directly from the verified real `gitdir` without
    // opening `.git/index`. Watching `authority_root` non-recursively still
    // observes a symlinked `.git/index` being replaced by a real index later.
    let index_path = authority_root.join("index");
    Some(GitWatchTarget {
        authority_root: authority_root.clone(),
        watch_target: authority_root,
        event_path: index_path,
    })
}

#[cfg(test)]
fn git_index_path(project: &dyn Project) -> Option<PathBuf> {
    git_index_target(project).map(|target| target.event_path)
}

/// Resolve the deepest existing real directory along `authority_root..=target`
/// without following any symlink or climbing above `authority_root`.
fn existing_bounded_watch_directory(
    anchor_root: &Path,
    authority_root: &Path,
    target: &Path,
) -> Result<PathBuf, String> {
    ensure_real_directory(anchor_root, authority_root)?;
    let rel = target.strip_prefix(authority_root).map_err(|_| {
        format!(
            "Git watch target {} escapes authority {}",
            target.display(),
            authority_root.display()
        )
    })?;
    let mut deepest = authority_root.to_path_buf();
    let mut current = authority_root.to_path_buf();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(segment) => {
                current.push(segment);
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_dir() => {
                        deepest = current.clone();
                    }
                    _ => break,
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Git watch target {} contains forbidden traversal component",
                    target.display()
                ));
            }
        }
    }
    Ok(deepest)
}

/// Classify a path that lives inside a `.git` directory of the watched tree,
/// or `None` when the path is not `.git`-internal. The `.git` boundary matches
/// the workspace walk, which refuses to descend *any* directory named `.git`
/// ("VCS internals, never source", `collect_workspace_files`), so a vendored
/// sub-repository's internals are outside the project-file universe exactly
/// like the workspace's own. Paths outside the root are not classified here:
/// they keep feeding the refresh fallback.
fn is_nested_git_marker(root: &Path, path: &Path) -> bool {
    let path = path.to_path_buf().normalize();
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut components = relative.components();
    let Some(first) = components.next() else {
        return false;
    };
    if first.as_os_str() == GIT_DIR_NAME {
        return false;
    }
    while let Some(component) = components.next() {
        if component.as_os_str() == GIT_DIR_NAME {
            return components.as_path().as_os_str().is_empty();
        }
    }
    false
}

fn git_internal_disposition(project: &dyn Project, path: &Path) -> Option<GitInternalPath> {
    let path = path.to_path_buf().normalize();
    let rel_path = path.strip_prefix(project.root()).ok()?;
    let mut components = rel_path.components();
    components.find(|component| component.as_os_str() == GIT_DIR_NAME)?;

    Some(git_directory_entry_disposition(components.as_path()))
}

fn git_directory_entry_disposition(relative: &Path) -> GitInternalPath {
    let mut components = relative.components();
    let Some(entry) = components.next() else {
        return GitInternalPath::Churn;
    };
    let entry = entry.as_os_str();
    if entry == GIT_REFS_DIR_NAME
        || (components.next().is_none()
            && GIT_REF_STATE_FILE_NAMES.iter().any(|name| entry == *name))
    {
        GitInternalPath::RefState
    } else {
        GitInternalPath::Churn
    }
}

enum PathDisposition {
    ProjectFile(ProjectFile),
    IgnoredInternal,
    IgnoreInputRefresh,
    RefreshFallback,
}

fn classify_project_path(
    project: &dyn Project,
    owned_paths: &AnalyzerOwnedPaths,
    path: &Path,
) -> PathDisposition {
    let state = classify_contained_path(project.root(), path);
    match state {
        ContainedPathState::SymlinkAncestor => return PathDisposition::IgnoredInternal,
        ContainedPathState::SymlinkLeaf => {
            let is_ignore_input = path.file_name().is_some_and(|name| {
                name == BIFROST_IGNORE_FILE_NAME || name == GITIGNORE_FILE_NAME
            });
            return if is_ignore_input {
                PathDisposition::IgnoreInputRefresh
            } else {
                PathDisposition::RefreshFallback
            };
        }
        ContainedPathState::Outside | ContainedPathState::Error => {
            return PathDisposition::RefreshFallback;
        }
        ContainedPathState::RealDirectory
        | ContainedPathState::RealNonDirectory
        | ContainedPathState::Missing => {}
    }
    let path = path.to_path_buf().normalize();
    let Ok(rel_path) = path.strip_prefix(project.root()) else {
        return PathDisposition::RefreshFallback;
    };
    if rel_path.as_os_str().is_empty() {
        return PathDisposition::RefreshFallback;
    }
    if owned_paths.contains(&path) {
        return PathDisposition::IgnoredInternal;
    }

    let file = ProjectFile::new(project.root().to_path_buf(), rel_path.to_path_buf());
    // Ignore-input delivery precedes filtering; the analyzer owns membership rebuilds.
    if is_bifrost_ignore_path(project, &path) {
        return PathDisposition::ProjectFile(file);
    }
    match project.is_bifrostignored(rel_path) {
        // Literal configuration probes can retain ignored paths. Recapture
        // them without treating the ignored entry as a source.
        Ok(true) if is_configuration_path(project, &path) => {
            return PathDisposition::RefreshFallback;
        }
        Ok(true) => return PathDisposition::IgnoredInternal,
        Ok(false) => {}
        Err(_) => return PathDisposition::RefreshFallback,
    }
    let exists = matches!(
        state,
        ContainedPathState::RealDirectory | ContainedPathState::RealNonDirectory
    );
    if exists && project.is_gitignored(rel_path) {
        return PathDisposition::RefreshFallback;
    }

    PathDisposition::ProjectFile(file)
}

fn is_bifrost_ignore_path(project: &dyn Project, path: &Path) -> bool {
    let path = path.to_path_buf().normalize();
    path.strip_prefix(project.root()).is_ok_and(|rel_path| {
        rel_path
            .file_name()
            .is_some_and(|name| name == BIFROST_IGNORE_FILE_NAME)
    })
}

fn mark_full_refresh(pending: &Arc<Mutex<PendingChanges>>) {
    let mut state = pending
        .lock()
        .expect("project watcher pending state poisoned");
    state.requires_full_refresh = true;
}

fn watch_project_paths(
    watcher: &mut impl Watcher,
    project: &dyn Project,
    claimed_files: &[ProjectFile],
    pending: &Mutex<PendingChanges>,
) -> Result<Vec<PathBuf>, String> {
    ensure_real_directory(project.root(), project.root())?;
    let recursive_roots = watch_roots(project, claimed_files)?;
    let mut operations = Vec::new();

    // Include listed configuration directories even outside source trees.
    let languages = project.analyzer_languages();
    let mut candidate_config_directories = crate::hash::HashSet::default();
    for file in project
        .all_files()
        .map_err(|err| format!("Failed to list workspace files for watcher setup: {err}"))?
    {
        if file
            .rel_path()
            .file_name()
            .is_some_and(|name| name == BIFROST_IGNORE_FILE_NAME)
            || languages
                .iter()
                .any(|language| is_language_configuration_input(*language, &file))
        {
            let directory = file
                .abs_path()
                .parent()
                .expect("workspace file must have a parent")
                .to_path_buf();
            candidate_config_directories.insert(directory);
        }
    }
    let mut configuration_directories = crate::hash::HashSet::default();
    configuration_directories.insert(project.root().to_path_buf());
    configuration_directories.extend(
        candidate_config_directories
            .into_iter()
            .filter(|dir| is_relative_contained_real_directory(project.root(), dir)),
    );
    // Walk only validated source and configuration paths, before adding
    // potentially external Git authorities. Stop on a shared ancestor.
    let mut ancestor_only = crate::hash::HashMap::default();
    for directory in recursive_roots.iter().chain(&configuration_directories) {
        for ancestor in directory.ancestors().skip(1) {
            if !ancestor.starts_with(project.root()) || ancestor == project.root() {
                break;
            }
            if ancestor_only
                .insert(ancestor.to_path_buf(), HashSet::default())
                .is_some()
            {
                break;
            }
        }
    }
    if let Some(exclude) = git_exclude_target(project) {
        // Setup never creates watched directories; owner-side re-arming uses
        // this same bounded no-follow resolution after directory creation or replacement.
        configuration_directories.insert(existing_bounded_watch_directory(
            project.root(),
            &exclude.authority_root,
            &exclude.watch_target,
        )?);
    }
    if let Some(index) = git_index_target(project) {
        configuration_directories.insert(existing_bounded_watch_directory(
            project.root(),
            &index.authority_root,
            &index.watch_target,
        )?);
    }
    ancestor_only.retain(|dir, _| {
        !configuration_directories.contains(dir)
            && !recursive_roots.iter().any(|root| dir.starts_with(root))
    });
    operations.extend(
        ancestor_only
            .keys()
            .map(|dir| PathOp::Watch(dir.clone(), non_recursive_watch_config())),
    );
    for directory in configuration_directories {
        if !recursive_roots
            .iter()
            .any(|root| directory.starts_with(root))
        {
            operations.push(PathOp::Watch(directory, non_recursive_watch_config()));
        }
    }

    for path in &recursive_roots {
        operations.push(PathOp::watch_recursive(path.clone()));
    }

    for operation in &operations {
        if let PathOp::Watch(directory, _) = operation
            && let Some(parent) = directory.parent()
            && let Some(watched) = ancestor_only.get_mut(parent)
        {
            watched.insert(
                directory
                    .file_name()
                    .expect("child directory name")
                    .to_owned(),
            );
        }
    }
    pending
        .lock()
        .expect("project watcher pending state poisoned")
        .ancestor_only = ancestor_only;

    // FSEvents represents all paths in one stream. Adding them one at a time
    // stops and restarts that stream between calls, which can race the run-loop
    // thread before it begins waiting. Install the initial set atomically so
    // startup creates the stream only after every path has been registered.
    watcher
        .update_paths(operations)
        .map_err(|err| format!("Failed to watch project paths: {err:?}"))?;
    Ok(recursive_roots)
}

fn watch_roots(
    project: &dyn Project,
    claimed_files: &[ProjectFile],
) -> Result<Vec<PathBuf>, String> {
    ensure_real_directory(project.root(), project.root())?;
    let mut candidates = crate::hash::HashSet::default();
    for language in project.analyzer_languages() {
        let files = project
            .analyzable_files(language)
            .map_err(|err| format!("Failed to list analyzable files for {language:?}: {err}"))?;
        for file in files {
            let dir = file
                .abs_path()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| project.root().to_path_buf());
            candidates.insert(dir);
        }
    }
    for file in claimed_files {
        let dir = file
            .abs_path()
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| project.root().to_path_buf());
        candidates.insert(dir);
    }
    // Signature files (Ruby `sig/**/*.rbs`, #12967) type sources but are not
    // sources; their root directory is watched recursively, so a file added
    // anywhere below it is seen. A root that holds no signature file at
    // startup is not watched until the next rebuild.
    let languages = project.analyzer_languages();
    for file in project
        .all_files()
        .map_err(|err| format!("Failed to list workspace files for watcher setup: {err}"))?
    {
        candidates.extend(
            languages
                .iter()
                .filter_map(|language| language_signature_input_root(*language, &file))
                .map(|root| project.root().join(root)),
        );
    }

    candidates.insert(project.root().join(crate::gitblob::PROJECT_DIR_NAME));

    // Validate each unique candidate directory once rather than once per file.
    let mut directories: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|dir| is_relative_contained_real_directory(project.root(), dir))
        .collect();

    if directories.is_empty() {
        return Ok(vec![project.root().to_path_buf()]);
    }

    directories.sort();
    directories.dedup();

    let mut minimal = Vec::new();
    for dir in directories {
        if minimal
            .iter()
            .any(|existing: &PathBuf| dir.starts_with(existing))
        {
            continue;
        }
        minimal.push(dir);
    }
    Ok(minimal)
}

#[cfg(test)]
mod tests {
    use super::{
        AnalyzerOwnedPaths, BIFROST_IGNORE_FILE_NAME, PendingChanges, ProjectChangeWatcher,
        handle_event, handle_lost_watch_event, watch_project_paths, watch_roots,
        watcher_owned_paths,
    };
    use crate::ProjectFile;
    use crate::path_normalization::NormalizePath;
    use crate::{FilesystemProject, Project};
    use brokk_bifrost_test_macros::hardwon;
    use notify::event::{CreateKind, ModifyKind, RemoveKind};
    use notify::{Event, EventKind};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    #[hardwon("#21264: directory permission events must invalidate the cached listing")]
    fn directory_metadata_events_invalidate_listing() {
        use std::os::unix::fs::PermissionsExt;

        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let directory = root.join("src");
        fs::create_dir(&directory).unwrap();
        let _restore = Restore(directory.clone());
        let source = directory.join("file.rs");
        fs::write(&source, "fn main() {}\n").unwrap();
        let cache = Arc::new(crate::WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn crate::Project> =
            Arc::new(FilesystemProject::with_cached_listing(root, Arc::clone(&cache)).unwrap());
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        let owned = AnalyzerOwnedPaths::new(project.root());
        let extra = ProjectFile::new(project.root().to_path_buf(), "extra.rs");
        cache.files().unwrap();
        fs::write(extra.abs_path(), "fn extra() {}\n").unwrap();
        let kind = EventKind::Modify(ModifyKind::Metadata(
            notify::event::MetadataKind::Permissions,
        ));
        handle_event(
            &project,
            &owned,
            &pending,
            Event::new(kind).add_path(source),
        );
        assert!(!cache.files().unwrap().contains(&extra));
        for (index, mode) in [0o000, 0o700].into_iter().enumerate() {
            let newly_added =
                ProjectFile::new(project.root().to_path_buf(), format!("extra{index}.rs"));
            fs::write(newly_added.abs_path(), "fn extra() {}\n").unwrap();
            if fs::read_dir(&directory).is_ok() {
                assert!(!cache.files().unwrap().contains(&newly_added));
            }
            fs::set_permissions(&directory, fs::Permissions::from_mode(mode)).unwrap();
            handle_event(
                &project,
                &owned,
                &pending,
                Event::new(kind).add_path(directory.clone()),
            );
            if fs::read_dir(&directory).is_err() {
                assert!(cache.files().is_err());
            } else {
                assert!(cache.files().unwrap().contains(&extra));
                assert!(cache.files().unwrap().contains(&newly_added));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#21264: an unreadable untracked directory must open configuration queries")]
    fn unreadable_git_directory_opens_rql_configuration() {
        use brokk_bifrost_analysis::{AnalyzerConfig, WorkspaceAnalyzer};
        use brokk_bifrost_rql::{CodeQuery, CodeQueryDiagnosticImpact, execute_workspace};
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;

        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let repo = git2::Repository::init(&root).unwrap();
        fs::write(root.join("Main.java"), "class Main {}\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("Main.java")).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let signature = git2::Signature::now("Test", "test@example.invalid").unwrap();
        repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
            .unwrap();
        fs::write(root.join("visible.json"), "{\"visible\": 1}").unwrap();
        let run = |key: &str| {
            let project: Arc<dyn crate::Project> =
                Arc::new(FilesystemProject::new(root.clone()).unwrap());
            let workspace =
                WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                    .unwrap();
            let query = CodeQuery::from_json(&serde_json::json!({
                "configuration_facts": {"formats": ["json"], "keys": [key]}
            }))
            .unwrap();
            execute_workspace(
                &workspace,
                &brokk_bifrost_flow_lib::FlowWorkspaceState::default(),
                &query,
            )
        };
        let visible = run("visible");
        assert!(!visible.results.is_empty(), "{}", visible.render_text());
        fs::remove_file(root.join("visible.json")).unwrap();
        let baseline = run("hidden");
        assert!(baseline.results.is_empty());
        let inspection = FilesystemProject::new(root.clone())
            .unwrap()
            .all_files_with_omissions()
            .unwrap();
        assert!(
            !baseline
                .diagnostics
                .iter()
                .any(|d| d.impact() == CodeQueryDiagnosticImpact::Incomplete),
            "{}; omissions={:?}",
            baseline.render_text(),
            inspection.omissions()
        );

        let directory = root.join("unreadable");
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("inside.json"), "{\"hidden\": 1}").unwrap();
        let _restore = Restore(directory.clone());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&directory).is_ok() {
            return;
        }
        let result = run("hidden");
        assert!(result.results.is_empty());
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.impact() == CodeQueryDiagnosticImpact::Incomplete),
            "{}",
            result.render_text()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: enclosing catalogs and recovery must not strand config events"
    )]
    fn enclosing_catalog_and_recovery_use_current_ownership() {
        let (_guard, project) = project_with_files(&["old/model.rs", "new/model.rs"]);
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        let mut handler = super::event_handler(&project, &pending);
        let config = project.root().join(".bifrost/packs.json");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        for _ in 0..2 {
            fs::write(
                &config,
                r#"{"schema_version":1,"catalog":".bifrost","ecosystems":[]}"#,
            )
            .unwrap();
            handler(Ok(
                Event::new(EventKind::Modify(ModifyKind::Any)).add_path(config.clone())
            ));
            assert!(pending.lock().unwrap().requires_full_refresh);
            assert!(
                pending
                    .lock()
                    .unwrap()
                    .files
                    .contains(&ProjectFile::new(project.root(), ".bifrost/packs.json"))
            );
            *pending.lock().unwrap() = PendingChanges::default();
            handler(Ok(Event::new(EventKind::Modify(ModifyKind::Any))
                .add_path(project.root().join(".bifrost/generated.rs"))));
            assert!(pending.lock().unwrap().files.is_empty());
            assert!(!pending.lock().unwrap().requires_full_refresh);
        }
        project.configure_generated_directories(&[project.root().join("new")]);
        let snapshot = project.analyzer_owned_paths();
        handler(Ok(Event::new(EventKind::Modify(ModifyKind::Any))
            .add_path(project.root().join("new/model.rs"))));
        assert!(pending.lock().unwrap().files.is_empty());
        handler(Ok(Event::new(EventKind::Modify(ModifyKind::Any))
            .add_path(project.root().join("old/model.rs"))));
        assert!(
            pending
                .lock()
                .unwrap()
                .files
                .contains(&ProjectFile::new(project.root(), "old/model.rs"))
        );
        assert!(Arc::ptr_eq(&snapshot, &project.analyzer_owned_paths()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: watcher namespace exclusion swallowed Git authority refresh events"
    )]
    fn git_refresh_priority_precedes_general_ownership() {
        let (_guard, project) = project_with_files(&["src/main.rs"]);
        let owned = watcher_owned_paths(project.as_ref());
        let info = project.root().join(".git/info");
        let exclude = info.join("exclude");
        let head = project.root().join(".git/HEAD");
        // Deliberately overlap authorities: the earlier authority must win.
        for (path, index, expect_ignore, expect_revalidate, expect_full) in [
            (exclude.clone(), Some(exclude.clone()), true, true, false),
            (head.clone(), Some(head.clone()), false, true, false),
            (head.clone(), None, false, false, true),
            (
                project.root().join(".git/objects/ab/cdef"),
                None,
                false,
                false,
                false,
            ),
        ] {
            assert!(owned.contains(&path));
            let pending = Arc::new(Mutex::new(PendingChanges::default()));
            super::handle_event_with_exclude_directory(
                &project,
                &owned,
                &pending,
                Event::new(EventKind::Modify(ModifyKind::Any)).add_path(path),
                Some(&info),
                index.as_deref(),
            );
            let state = pending.lock().unwrap();
            assert_eq!(state.ignore_input_changed, expect_ignore);
            assert_eq!(state.revalidate_listing, expect_revalidate);
            assert_eq!(state.requires_full_refresh, expect_full);
            assert!(state.files.is_empty());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: project inventory and watcher kept different catalog roots after packs reload"
    )]
    fn packs_reload_updates_listing_getters_and_watcher_snapshot() {
        let (_guard, project) = project_with_files(&[
            "src/main.rs",
            "old-catalog/model.rs",
            "new-catalog/model.rs",
            ".bifrost/policies/rule.rqlp",
            ".bifrost/cachex/main.rs",
        ]);
        let config = project.root().join(".bifrost/packs.json");
        fs::write(
            &config,
            r#"{"schema_version":1,"catalog":"old-catalog","ecosystems":[]}"#,
        )
        .unwrap();
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        let mut handler = super::event_handler(&project, &pending);
        let old = ProjectFile::new(project.root(), "old-catalog/model.rs");
        let new = ProjectFile::new(project.root(), "new-catalog/model.rs");
        assert!(!project.all_files().unwrap().contains(&old));
        assert!(project.file_by_rel_path(old.rel_path()).is_none());
        assert!(project.file_by_rel_path(new.rel_path()).is_some());
        let service = crate::searchtools_service::SearchToolsService::new_manual_ephemeral_footgun_for_project(
            Arc::clone(&project), brokk_bifrost_analysis::AnalyzerConfig::default()).unwrap();
        let response = service.call_tool_value("get_file_contents", serde_json::json!({
            "file_paths": ["old-catalog/model.rs", "src/main.rs", ".bifrost/policies/rule.rqlp"]
        })).unwrap();
        assert_eq!(response["files"].as_array().unwrap().len(), 2, "{response}");
        assert_eq!(
            response["analyzer_owned_paths"],
            serde_json::json!([{"input": "old-catalog/model.rs", "class": "generated_state"}]),
            "{response}"
        );
        assert_eq!(
            response["not_found"].as_array().unwrap().len(),
            0,
            "{response}"
        );
        drop(service);
        let snapshot = project.analyzer_owned_paths();
        for _ in 0..32 {
            handler(Ok(
                Event::new(EventKind::Modify(ModifyKind::Any)).add_path(old.abs_path())
            ));
        }
        assert!(
            Arc::ptr_eq(&snapshot, &project.analyzer_owned_paths()),
            "ordinary batches rebuilt the configured owner"
        );
        assert!(pending.lock().unwrap().files.is_empty());
        fs::write(
            &config,
            r#"{"schema_version":1,"catalog":"new-catalog","ecosystems":[]}"#,
        )
        .unwrap();
        handler(Ok(
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(config)
        ));
        let next = project.analyzer_owned_paths();
        assert!(!Arc::ptr_eq(&snapshot, &next));
        assert!(!next.contains(&old.abs_path()));
        assert!(next.contains(&new.abs_path()));
        assert!(project.all_files().unwrap().contains(&old));
        assert!(!project.all_files().unwrap().contains(&new));
        assert!(project.file_by_rel_path(old.rel_path()).is_some());
        assert!(project.file_by_rel_path(new.rel_path()).is_none());
        *pending.lock().unwrap() = PendingChanges::default();
        handler(Ok(
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(new.abs_path())
        ));
        assert!(pending.lock().unwrap().files.is_empty());
        for path in [".bifrost/policies/rule.rqlp", ".bifrost/cachex/main.rs"] {
            assert!(
                project
                    .file_by_rel_path(std::path::Path::new(path))
                    .is_some()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#12889: our own reads overflowed the inotify queue and forced a full rescan")]
    fn watcher_registers_mutation_bits_without_read_access_bits() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        for n in 0..3 {
            let dir = temp.path().join(format!("d{n}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("f{n}.rs")), b"fn item() {}\n").unwrap();
        }
        let project = Arc::new(FilesystemProject::new(temp.path().canonicalize().unwrap()).unwrap())
            as Arc<dyn Project>;
        let watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();
        use std::os::unix::fs::MetadataExt;
        let root_ino = fs::metadata(temp.path()).unwrap().ino();
        let subdir_ino = fs::metadata(temp.path().join("d0")).unwrap().ino();
        let candidates = inotify_fd_masks();
        let matching = candidates
            .into_iter()
            .filter(|(_, watches)| {
                watches.iter().any(|(_, ino, _)| *ino == root_ino)
                    && watches.iter().any(|(_, ino, _)| *ino == subdir_ino)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            1,
            "expected one inotify fd watching root inode {root_ino} and subdirectory inode {subdir_ino}; matching={matching:#x?}"
        );
        let (fd, masks) = matching.into_iter().next().unwrap();
        assert!(!masks.is_empty(), "no inotify watch masks found on fd {fd}");
        for (wd, _, mask) in &masks {
            assert_eq!(mask & 0x20, 0, "IN_OPEN set for wd {wd}; masks={masks:#x?}");
            assert_eq!(
                mask & 0x10,
                0,
                "IN_CLOSE_NOWRITE set for wd {wd}; masks={masks:#x?}"
            );
            for (bit, name) in [
                (0x8, "IN_CLOSE_WRITE"),
                (0x2, "IN_MODIFY"),
                (0x4, "IN_ATTRIB"),
                (0x100, "IN_CREATE"),
                (0x200, "IN_DELETE"),
                (0x40, "IN_MOVED_FROM"),
                (0x80, "IN_MOVED_TO"),
                (0x800, "IN_MOVE_SELF"),
            ] {
                assert_ne!(
                    mask & bit,
                    0,
                    "{name} missing for wd {wd}; masks={masks:#x?}"
                );
            }
        }
        let changed = temp.path().join("d0/f0.rs");
        fs::write(&changed, b"changed").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert!(watcher.has_pending(), "write event was not delivered");
        assert!(!watcher.take_changed_files().requires_full_refresh);
    }

    #[cfg(target_os = "linux")]
    type InotifyWatchMask = (i32, u64, u32);

    #[cfg(target_os = "linux")]
    type InotifyFdMasks = (i32, Vec<InotifyWatchMask>);

    #[cfg(target_os = "linux")]
    pub(super) fn inotify_fd_masks() -> Vec<InotifyFdMasks> {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let fd = entry.file_name().to_string_lossy().parse::<i32>().ok()?;
                if fs::read_link(entry.path()).ok()?.to_string_lossy() != "anon_inode:inotify" {
                    return None;
                }
                let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
                let watches = fdinfo
                    .lines()
                    .filter_map(|line| {
                        let mut fields = line.split_whitespace();
                        if fields.next() != Some("inotify") {
                            return None;
                        }
                        let mut wd = None;
                        let mut ino = None;
                        let mut mask = None;
                        for field in fields {
                            if let Some(value) = field.strip_prefix("wd:") {
                                wd = i32::from_str_radix(value, 16).ok();
                            } else if let Some(value) = field.strip_prefix("ino:") {
                                ino = u64::from_str_radix(value, 16).ok();
                            } else if let Some(value) = field.strip_prefix("mask:") {
                                mask = u32::from_str_radix(value, 16).ok();
                            }
                        }
                        Some((wd?, ino?, mask?))
                    })
                    .collect::<Vec<_>>();
                Some((fd, watches))
            })
            .collect()
    }

    pub(super) struct ProjectWithFilesGuard {
        _ignore_home: crate::test_ignore_home::IsolatedIgnoreHome,
        _temp: TempDir,
    }

    pub(super) fn project_with_files(paths: &[&str]) -> (ProjectWithFilesGuard, Arc<dyn Project>) {
        let ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let files = paths
            .iter()
            .map(|path| (*path, "fn item() {}\n"))
            .collect::<Vec<_>>();
        brokk_bifrost_analysis::test_support::write_fixture_files(&root, &files);
        let project = Arc::new(FilesystemProject::new(root).unwrap()) as Arc<dyn Project>;
        (
            ProjectWithFilesGuard {
                _ignore_home: ignore_home,
                _temp: temp,
            },
            project,
        )
    }

    #[derive(Default)]
    struct BatchOnlyWatcher {
        batches: Vec<Vec<(std::path::PathBuf, notify::RecursiveMode)>>,
    }

    impl notify::Watcher for BatchOnlyWatcher {
        fn new<F: notify::EventHandler>(
            _event_handler: F,
            _config: notify::Config,
        ) -> notify::Result<Self> {
            Ok(Self::default())
        }

        fn watch(
            &mut self,
            _path: &std::path::Path,
            _recursive_mode: notify::RecursiveMode,
        ) -> notify::Result<()> {
            panic!("watcher startup must not install paths one at a time")
        }

        fn unwatch(&mut self, _path: &std::path::Path) -> notify::Result<()> {
            panic!("watcher startup never removes paths")
        }

        fn update_paths(
            &mut self,
            operations: Vec<notify::PathOp>,
        ) -> Result<(), notify::UpdatePathsError> {
            self.batches.push(
                operations
                    .into_iter()
                    .map(|operation| match operation {
                        notify::PathOp::Watch(path, config) => (path, config.recursive_mode()),
                        notify::PathOp::Unwatch(_) => panic!("watcher startup never removes paths"),
                    })
                    .collect(),
            );
            Ok(())
        }

        fn kind() -> notify::WatcherKind {
            notify::WatcherKind::NullWatcher
        }
    }

    #[test]
    #[hardwon("18a38bca1916: per-path FSEvents startup could deadlock the watcher worker")]
    fn watcher_startup_installs_initial_paths_in_one_batch() {
        let (_temp, project) = project_with_files(&["src/main.rs", "tests/a.rs"]);
        let mut watcher = BatchOnlyWatcher::default();

        watch_project_paths(&mut watcher, project.as_ref(), &[], &Mutex::default()).unwrap();

        assert_eq!(watcher.batches.len(), 1);
        let batch = &watcher.batches[0];
        assert!(batch.iter().any(|(path, mode)| {
            path == project.root() && *mode == notify::RecursiveMode::NonRecursive
        }));
        for directory in ["src", "tests"] {
            assert!(batch.iter().any(|(path, mode)| {
                path == &project.root().join(directory) && *mode == notify::RecursiveMode::Recursive
            }));
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#22427: ancestor-only watches dropped metadata changes on intermediate directories")]
    fn ancestor_watch_preserves_intermediate_directory_events() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        fs::create_dir_all(root.join("pkg/mid/src")).unwrap();
        fs::write(root.join("pkg/mid/src/main.py"), "pass\n").unwrap();
        fs::create_dir(root.join("pkg/output")).unwrap();
        let cache = Arc::new(crate::WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );
        let watcher = ProjectChangeWatcher::start_unpolled_for_tests(Arc::clone(&project)).unwrap();
        // An unreported file makes invalidation observable without relying on
        // permission checks or directory timestamp resolution.
        let extra = ProjectFile::new(&root, "pkg/mid/src/extra.py");
        cache.files().unwrap();
        fs::write(extra.abs_path(), "pass\n").unwrap();
        let metadata = |path: &str| {
            let kind = EventKind::Modify(ModifyKind::Metadata(
                notify::event::MetadataKind::Permissions,
            ));
            watcher.deliver_event_for_tests(&project, Event::new(kind).add_path(root.join(path)));
            watcher.take_changed_files()
        };
        let sibling = metadata("pkg/output");
        assert!(sibling.is_empty(), "{sibling:?}");
        assert!(!cache.files().unwrap().contains(&extra));

        let intermediate = metadata("pkg/mid");
        assert!(intermediate.requires_full_refresh, "{intermediate:?}");
        assert!(cache.files().unwrap().contains(&extra));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#22427: ancestor-only watches rebuilt on ignored sibling writes")]
    fn ancestor_watch_skips_unrelated_sibling_writes() {
        let (_temp, project) = project_with_files(&["pkg/src/main.py", "pkg/build.log"]);
        let root = project.root();
        git2::Repository::init(root).unwrap();
        fs::write(root.join(".gitignore"), "pkg/build.log\n").unwrap();
        project.invalidate_cached_file_listing();
        assert!(project.is_gitignored(std::path::Path::new("pkg/build.log")));
        let watcher = ProjectChangeWatcher::start_unpolled_for_tests(Arc::clone(&project)).unwrap();
        let log = root.join("pkg/build.log");
        fs::write(&log, "new output").unwrap();
        std::fs::File::open(&log)
            .unwrap()
            .set_modified(std::time::SystemTime::now() + Duration::from_secs(5))
            .unwrap();
        watcher.poll_once_for_tests();
        let delta = watcher.take_changed_files();
        assert!(delta.is_empty(), "{delta:?}");

        fs::write(root.join("pkg/pyproject.toml"), "[project]").unwrap();
        watcher.poll_once_for_tests();
        let delta = watcher.take_changed_files();
        assert!(
            delta
                .files
                .contains(&ProjectFile::new(root, "pkg/pyproject.toml")),
            "{delta:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#22427: ignored ancestor manifest changes left unavailable rows stale")]
    fn ancestor_watch_refreshes_ignored_configuration() {
        let (_temp, project) = project_with_files(&["pkg/src/main.py"]);
        let root = project.root();
        fs::write(root.join(BIFROST_IGNORE_FILE_NAME), "pkg/setup.py\n").unwrap();
        let manifest = root.join("pkg/setup.py");
        fs::create_dir(&manifest).unwrap();
        project.invalidate_cached_file_listing();
        assert!(
            project
                .is_bifrostignored(std::path::Path::new("pkg/setup.py"))
                .unwrap()
        );
        let watcher = ProjectChangeWatcher::start_unpolled_for_tests(Arc::clone(&project)).unwrap();
        let assert_refresh = || {
            watcher.poll_once_for_tests();
            let delta = watcher.take_changed_files();
            assert!(
                delta.requires_full_refresh
                    && !delta
                        .files
                        .contains(&ProjectFile::new(root, "pkg/setup.py")),
                "{delta:?}"
            );
        };
        fs::remove_dir(&manifest).unwrap();
        assert_refresh();
        fs::create_dir(&manifest).unwrap();
        assert_refresh();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon("#22427: unlisted ancestor manifests did not reach the watcher")]
    fn watcher_reports_unlisted_ancestor_manifests() {
        let (_temp, project) = project_with_files(&[
            "pkg/deep/src/main.py",
            "js/vendor/package.json",
            "web/site.js",
        ]);
        let lock = project.root().join("js/yarn.lock");
        fs::create_dir(&lock).unwrap();
        let dir = project.root().join("pkg/setup.py");
        let link = project.root().join("pkg/deep/pyproject.toml");
        fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("missing", &link).unwrap();
        let watcher = ProjectChangeWatcher::start_unpolled_for_tests(Arc::clone(&project)).unwrap();

        fs::remove_dir(&dir).unwrap();
        fs::remove_dir(&lock).unwrap();
        fs::remove_file(&link).unwrap();
        watcher.poll_once_for_tests();
        let delta = watcher.take_changed_files();
        for path in [&dir, &link, &lock] {
            assert!(
                delta.files.iter().any(|file| file.abs_path() == *path),
                "{path:?} removal: {delta:?}"
            );
        }

        let assert_created = |path: &std::path::Path| {
            watcher.poll_once_for_tests();
            let delta = watcher.take_changed_files();
            assert!(
                delta.requires_full_refresh
                    && delta.files.iter().all(|file| file.abs_path() != path),
                "{path:?} creation: {delta:?}"
            );
        };
        fs::create_dir(&dir).unwrap();
        assert_created(&dir);
        std::os::unix::fs::symlink("missing", &link).unwrap();
        assert_created(&link);
    }

    /// A language's configuration input often sits one directory above every
    /// source file it governs (`crates/x/Cargo.toml` over `crates/x/src`), so
    /// no recursive source root covers it. An edit to it must still reach
    /// the pending delta, or the analyzer keeps the old crate, module or
    /// path-alias layout until a restart (#3755).
    #[test]
    #[hardwon("#3755: watcher missed edits to nested language manifests")]
    fn polling_watcher_delivers_nested_configuration_edits() {
        for (manifest, files) in [
            (
                "crates/x/Cargo.toml",
                &["Cargo.toml", "crates/x/Cargo.toml", "crates/x/src/lib.rs"][..],
            ),
            ("svc/go.mod", &["svc/go.mod", "svc/pkg/foo.go"][..]),
            (
                "packages/web/tsconfig.json",
                &["packages/web/tsconfig.json", "packages/web/src/index.ts"][..],
            ),
        ] {
            let (_temp, project) = project_with_files(files);
            let manifest_path = project.root().join(manifest);
            let watcher =
                ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&project)).unwrap();

            fs::write(&manifest_path, "updated configuration\n").unwrap();
            for _ in 0..100 {
                if watcher.has_pending() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }

            let delta = watcher.take_changed_files();
            assert!(
                delta
                    .files
                    .iter()
                    .any(|file| file.abs_path() == manifest_path),
                "the watcher must deliver the edit to {manifest}: {delta:?}"
            );
        }
    }

    #[test]
    fn bifrostignore_events_report_listing_changes() {
        let (_temp, project) = project_with_files(&["src/main.rs"]);
        let path = project.root().join(BIFROST_IGNORE_FILE_NAME);
        for kind in [
            EventKind::Create(CreateKind::File),
            EventKind::Modify(ModifyKind::Any),
            EventKind::Modify(ModifyKind::Data(notify::event::DataChange::Content)),
            EventKind::Remove(RemoveKind::File),
        ] {
            let pending = Arc::new(Mutex::new(PendingChanges::default()));
            handle_event(
                &project,
                &AnalyzerOwnedPaths::new(project.root()),
                &pending,
                Event::new(kind).add_path(path.clone()),
            );

            let state = pending.lock().unwrap();
            assert!(
                state
                    .files
                    .contains(&ProjectFile::new(project.root(), BIFROST_IGNORE_FILE_NAME))
            );
            assert!(!state.requires_full_refresh);
        }
    }

    /// #10698: the session warm opens a configured workspace semantic-pack
    /// catalog read-write. SQLite's WAL, shared-memory and lock files, and on
    /// Windows the catalog directory's own modification event, are generated
    /// analyzer state. Any non-empty delta makes the dependency evidence stale,
    /// so treating one as an edit invalidated the activation that had just
    /// published and made the first query report WarmPending.
    #[test]
    #[hardwon("#10698: a warm's own semantic-pack catalog writes invalidated its installed stage")]
    fn configured_semantic_pack_catalog_writes_are_not_workspace_edits() {
        let (_temp, project) = project_with_files(&[
            "src/Main.java",
            ".bifrost/packs.json",
            ".bifrost/semantic-models/model.rqlp",
        ]);
        fs::write(
            project.root().join(".bifrost/packs.json"),
            r#"{ "schema_version": 1, "catalog": ".bifrost/packs-catalog", "ecosystems": ["jvm"] }"#,
        )
        .unwrap();
        let owned = watcher_owned_paths(project.as_ref());
        let catalog = project.root().join(".bifrost/packs-catalog");
        fs::create_dir_all(&catalog).unwrap();
        let wal = catalog.join("catalog.db-wal");
        fs::write(&wal, "wal").unwrap();

        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        for event in [
            Event::new(EventKind::Create(CreateKind::File)).add_path(wal.clone()),
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(wal),
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(catalog),
        ] {
            handle_event(&project, &owned, &pending, event);
        }
        {
            let state = pending.lock().unwrap();
            assert!(
                state.files.is_empty(),
                "generated catalog events became workspace files: {:?}",
                state.files
            );
            assert!(!state.requires_full_refresh);
        }

        // The packs document and authored workspace models stay real inputs.
        handle_event(
            &project,
            &owned,
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Any))
                .add_path(project.root().join(".bifrost/semantic-models/model.rqlp")),
        );
        let state = pending.lock().unwrap();
        assert_eq!(
            state
                .files
                .iter()
                .map(|file| file.rel_path().to_path_buf())
                .collect::<Vec<_>>(),
            vec![PathBuf::from(".bifrost/semantic-models/model.rqlp")]
        );
        assert!(!state.requires_full_refresh);
    }

    /// #17057: a watcher error or a path-less rescan names no changed path, so
    /// it cannot point-update the cached listing. Dropping the live listing
    /// from the watcher thread moved the project view under an in-flight policy
    /// request, whose JVM reader had admitted its selections for that view, and
    /// the run answered `inconclusive` with "JVM catalog stale". Defer the
    /// re-list to the next request boundary, which applies a full refresh under
    /// the publication lock.
    #[test]
    fn lost_watcher_events_defer_the_full_refresh_to_the_next_boundary() {
        let (_temp, project) = project_with_files(&["src/Main.java"]);
        let before = project.view_stamp();
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &project.analyzer_owned_paths(),
            &pending,
            Event::new(EventKind::Any),
        );
        {
            let state = pending.lock().unwrap();
            assert!(
                state.requires_full_refresh,
                "a path-less rescan must queue the boundary refresh"
            );
            assert!(state.files.is_empty());
        }
        assert_eq!(
            project.view_stamp(),
            before,
            "a path-less rescan must not move the live project view"
        );

        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_lost_watch_event(&pending, None, None);
        let state = pending.lock().unwrap();
        assert!(
            state.requires_full_refresh,
            "a watcher error must queue the boundary refresh"
        );
        assert!(state.files.is_empty());
        drop(state);
        assert_eq!(
            project.view_stamp(),
            before,
            "a watcher error must not move the live project view"
        );
    }

    #[test]
    #[hardwon("#19463: path-bearing rescan event was filtered instead of treated as lost")]
    fn watcher_path_bearing_rescan_requires_full_refresh() {
        use notify::event::Flag;

        let (_temp, project) = project_with_files(&["src/main.rs", "src/lib.rs"]);
        let root = project.root();
        let cases = [
            (EventKind::Other, vec![root.join("src/main.rs")]),
            (EventKind::Other, vec![root.join(".git/objects/pack")]),
            (
                EventKind::Modify(ModifyKind::Any),
                vec![root.join("src/main.rs")],
            ),
            (
                EventKind::Modify(ModifyKind::Any),
                vec![
                    root.join("src/main.rs"),
                    root.join("src/lib.rs"),
                    root.join(".git/index.lock"),
                ],
            ),
        ];
        for (kind, paths) in cases {
            let pending = Arc::new(Mutex::new(PendingChanges::default()));
            let previous = ProjectFile::new(root, "src/lib.rs");
            pending.lock().unwrap().files.insert(previous.clone());
            let mut event = Event::new(kind).set_flag(Flag::Rescan);
            for path in paths {
                event = event.add_path(path);
            }
            handle_event(&project, &project.analyzer_owned_paths(), &pending, event);
            let state = pending.lock().unwrap();
            assert!(
                state.requires_full_refresh,
                "{kind:?} must queue a full refresh"
            );
            assert_eq!(state.files.len(), 1, "rescan must not add path updates");
            assert!(
                state.files.contains(&previous),
                "prior pending paths must survive"
            );
        }
    }

    #[test]
    #[hardwon("#19463: path-bearing rescan event was filtered instead of treated as lost")]
    fn watcher_rescan_rearms_git_input_watches() {
        use notify::event::{Flag, RenameMode};

        let (_temp, repo) = exclude_watch_fixture();
        let project: Arc<dyn Project> =
            Arc::new(FilesystemProject::new(repo.workdir().unwrap()).unwrap());
        let index_dir = super::git_index_target(project.as_ref())
            .unwrap()
            .watch_target;
        let exclude_dir = super::git_exclude_target(project.as_ref())
            .unwrap()
            .watch_target;
        for path in [&index_dir, &exclude_dir] {
            for kind in [
                EventKind::Create(CreateKind::Any),
                EventKind::Remove(RemoveKind::Any),
                EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
            ] {
                let pending = Arc::new(Mutex::new(PendingChanges::default()));
                handle_event(
                    &project,
                    &project.analyzer_owned_paths(),
                    &pending,
                    Event::new(kind)
                        .add_path(path.clone())
                        .set_flag(Flag::Rescan),
                );
                let state = pending.lock().unwrap();
                assert!(
                    state.requires_full_refresh
                        && state.rearm_exclude_watch
                        && state.revalidate_listing
                        && state.ignore_input_changed,
                    "{kind:?} {path:?}"
                );
                assert!(state.files.is_empty());
            }
        }
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &project.analyzer_owned_paths(),
            &pending,
            Event::new(EventKind::Other).set_flag(Flag::Rescan),
        );
        let state = pending.lock().unwrap();
        assert!(
            state.requires_full_refresh
                && state.rearm_exclude_watch
                && state.revalidate_listing
                && state.ignore_input_changed
        );
        assert!(state.files.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12752: info exclude writes were discarded as Git churn before update delivery"
    )]
    fn ignore_membership_info_exclude_reaches_update() {
        use crate::WorkspaceFileListingCache;
        use notify::event::DataChange;
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let repo = git2::Repository::init(&root).unwrap();
        fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn crate::Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );
        cache.files().unwrap();
        let walks = cache.walk_count();
        let exclude = repo.commondir().join("info/exclude");
        fs::write(&exclude, "main.rs\n").unwrap();
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content)))
                .add_path(exclude.clone()),
        );
        let state = pending.lock().unwrap();
        assert!(state.revalidate_listing);
        assert!(state.files.is_empty());
        assert!(!state.requires_full_refresh);
        // This is the maintenance entry used by the next explicit update.
        project.revalidate_symlink_omissions(&state.files.iter().cloned().collect());
        assert!(
            !project
                .all_files()
                .unwrap()
                .contains(&ProjectFile::new(&root, "main.rs"))
        );
        assert_eq!(cache.walk_count(), walks + 1);
    }

    #[test]
    #[hardwon("#13071: index-only membership changes never scheduled watcher updates")]
    #[hardwon("#14279: a raw symlinked TMPDIR root diverged from the canonical listing cache root")]
    fn ignore_membership_real_index_watch_and_settle() {
        if !brokk_bifrost_core::analyzer::project::rerun_test_with_symlinked_tempdir(
            "project_watcher::tests::ignore_membership_real_index_watch_and_settle",
            "BIFROST_ISSUE_14279_PROJECT_WATCHER_CHILD",
        ) {
            return;
        }
        use crate::WorkspaceFileListingCache;
        use brokk_bifrost_core::analyzer::project::age_ignore_test_inputs;
        let temp = TempDir::new().unwrap();
        let _env = crate::test_ignore_home::IsolatedIgnoreHome::in_dir(&temp.path().join("home"));
        let root = temp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap().normalize();
        git2::Repository::init(&root).unwrap();
        fs::write(root.join(".gitignore"), "*.rs\n").unwrap();
        fs::write(root.join("ignored.rs"), "fn f() {}\n").unwrap();
        age_ignore_test_inputs(&root);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn Project> =
            Arc::new(FilesystemProject::with_cached_listing(&root, cache.clone()).unwrap());
        cache.files().unwrap();
        let watcher = ProjectChangeWatcher::start(project.clone()).unwrap();
        for (args, listed) in [
            (vec!["add", "-f", "ignored.rs"], true),
            (vec!["rm", "--cached", "ignored.rs"], false),
        ] {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if watcher.take_changed_files().revalidate_listing {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "index event never scheduled update"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            // Let atomic-replacement notifications coalesce before consuming.
            std::thread::sleep(Duration::from_millis(200));
            watcher.take_changed_files();
            project.revalidate_symlink_omissions(&Default::default());
            assert_eq!(
                project
                    .all_files()
                    .unwrap()
                    .contains(&ProjectFile::new(&root, "ignored.rs")),
                listed
            );
            std::thread::sleep(Duration::from_millis(400));
            let delta = watcher.take_changed_files();
            assert!(
                !delta.requires_full_refresh && !delta.revalidate_listing && delta.files.is_empty(),
                "{delta:?}"
            );
        }
    }

    #[test]
    #[hardwon("#13071: external index lockfiles must not turn receipt checks into full refreshes")]
    fn ignore_membership_external_index_lock_is_churn() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let (_temp, repo) = exclude_watch_fixture();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("src/main.rs")).unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("test", "test@example.com").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
            .unwrap();
        let linked = repo.workdir().unwrap().parent().unwrap().join("linked");
        repo.worktree("linked-index", &linked, None).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&linked).unwrap());
        let index = super::git_index_path(project.as_ref()).unwrap();
        assert!(!index.starts_with(project.root()));
        for (name, revalidate, full) in [
            ("index.lock", false, false),
            ("index", true, false),
            ("HEAD", false, true),
        ] {
            let pending = Arc::new(Mutex::new(PendingChanges::default()));
            handle_event(
                &project,
                &AnalyzerOwnedPaths::new(project.root()),
                &pending,
                Event::new(EventKind::Modify(ModifyKind::Any)).add_path(index.with_file_name(name)),
            );
            let state = pending.lock().unwrap();
            assert_eq!(state.revalidate_listing, revalidate, "{name}");
            assert_eq!(state.requires_full_refresh, full, "{name}");
            assert!(state.files.is_empty(), "{name}");
        }
    }

    fn exclude_watch_fixture() -> (TempDir, git2::Repository) {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("repo");
        let repo = git2::Repository::init(&root).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        (temp, repo)
    }

    fn assert_real_exclude_watch(selected: &std::path::Path, exclude: &std::path::Path) {
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(selected).unwrap());
        let watcher = ProjectChangeWatcher::start(project).unwrap();
        fs::write(exclude, "*.rs\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let pending = watcher.pending.lock().unwrap();
            let received = pending.revalidate_listing;
            if received {
                break;
            }
            drop(pending);
            assert!(
                std::time::Instant::now() < deadline,
                "exclude event never arrived"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    #[hardwon("#12752: the watcher never subscribed to the git exclude directory")]
    fn ignore_membership_real_subdirectory_exclude_watch() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let (_temp, repo) = exclude_watch_fixture();
        assert_real_exclude_watch(
            repo.workdir().unwrap(),
            &repo.commondir().join("info/exclude"),
        );
    }

    #[test]
    #[hardwon("#12752: the watcher never subscribed to the git exclude directory")]
    fn ignore_membership_real_worktree_exclude_watch() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let (temp, repo) = exclude_watch_fixture();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("src/main.rs")).unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("test", "test@example.com").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])
            .unwrap();
        let selected = temp.path().join("linked");
        repo.worktree("linked", &selected, None).unwrap();
        assert_real_exclude_watch(&selected, &repo.commondir().join("info/exclude"));
    }

    #[test]
    #[hardwon("#12752: a git info directory created after watcher start was never watched")]
    fn ignore_membership_real_info_directory_recreation() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        fn drain(watcher: &mut ProjectChangeWatcher, _expected: &ProjectFile) {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if watcher.pending.lock().unwrap().revalidate_listing {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "exclude change was not delivered"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            watcher.rearm_exclude_watch().unwrap();
            let delta = watcher.take_changed_files();
            assert!(delta.revalidate_listing, "{delta:?}");
        }
        let (_temp, repo) = exclude_watch_fixture();
        let root = repo.workdir().unwrap();
        let info = repo.commondir().join("info");
        fs::remove_dir_all(&info).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root).unwrap());
        let mut watcher = ProjectChangeWatcher::start(project).unwrap();
        let expected = ProjectFile::new(root, ".git/info/exclude");
        for cycle in 0..2 {
            fs::create_dir(&info).unwrap();
            fs::write(info.join("exclude"), "# created\n").unwrap();
            drain(&mut watcher, &expected);
            // This write needs the info watch installed by the preceding drain.
            fs::write(info.join("exclude"), "*.rs\n").unwrap();
            drain(&mut watcher, &expected);
            if cycle == 0 {
                fs::remove_dir_all(&info).unwrap();
                drain(&mut watcher, &expected);
            }
        }
    }

    /// Gate 13 defect 3: a content write to a listed file changes the file,
    /// not the listing, so the watcher keeps the listing (no worktree walk)
    /// and still hands the file to the next snapshot. A write to a
    /// `.gitignore` can change membership, so it still drops the listing.
    #[test]
    #[hardwon(
        "fe0249334d3c: watcher scans could outrun a content edit and leave the request stale"
    )]
    #[hardwon(
        "#14347: Windows reports every content write as Modify(Any), which dropped the cached listing"
    )]
    fn content_writes_keep_the_cached_listing_and_still_report_the_file() {
        use crate::WorkspaceFileListingCache;
        use notify::event::DataChange;

        // Host-global Git input parents can churn while other workers build.
        let _environment = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(root.join(".gitignore"), "target/\n").unwrap();
        let repository = git2::Repository::init(&root).unwrap();
        // A warm-save control needs an established receipt, rather than the
        // racy timestamps of freshly created fixture rules and directories.
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        for path in [
            root.join(".gitignore"),
            repository.path().join("config"),
            repository.commondir().join("info/exclude"),
        ] {
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        for path in [
            root.clone(),
            root.join("src"),
            repository.path().to_path_buf(),
            repository.commondir().join("info"),
        ] {
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_WRITE_ATTRIBUTES and FILE_FLAG_BACKUP_SEMANTICS.
                options.access_mode(0x100).custom_flags(0x02000000);
            }
            options.open(path).unwrap().set_modified(old).unwrap();
        }
        drop(repository);
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn crate::Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );
        cache.files().unwrap();
        let walks = cache.walk_count();

        let main = ProjectFile::new(root.clone(), "src/main.rs");
        fs::write(main.abs_path(), "fn main() { let edited = 1; }\n").unwrap();
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        for kind in [
            EventKind::Modify(ModifyKind::Data(DataChange::Content)),
            EventKind::Modify(ModifyKind::Data(DataChange::Any)),
            // ReadDirectoryChangesW reports FILE_ACTION_MODIFIED as
            // Modify(Any) on Windows, for content and metadata writes alike.
            EventKind::Modify(ModifyKind::Any),
        ] {
            handle_event(
                &project,
                &AnalyzerOwnedPaths::new(project.root()),
                &pending,
                Event::new(kind).add_path(main.abs_path()),
            );
        }
        project.revalidate_symlink_omissions(&std::collections::BTreeSet::from([main.clone()]));
        cache.files().unwrap();
        assert_eq!(
            cache.walk_count(),
            walks,
            "a content write must not walk the worktree"
        );
        let state = pending.lock().unwrap();
        assert!(
            state.files.contains(&main),
            "the written file is still reported"
        );
        assert!(!state.requires_full_refresh);
        drop(state);

        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content)))
                .add_path(root.join(".gitignore")),
        );
        cache.files().unwrap();
        assert_eq!(
            cache.walk_count(),
            walks + 1,
            "a .gitignore write can change membership and must drop the listing"
        );
    }

    /// An editor that saves through a temporary file writes `name.tmp` and
    /// renames it over `name`. Both paths are decided alone, so the save walks
    /// nothing, the saved file is still reported, and the temporary file is
    /// listed while it exists and gone after the rename. A new ignored file is
    /// decided the same way and stays out of the listing.
    #[test]
    #[hardwon("4520464a4dde: editor rename saves caused repeated worktree scans")]
    fn a_rename_save_walks_nothing_and_still_reports_the_file() {
        use crate::WorkspaceFileListingCache;
        use notify::event::{DataChange, RenameMode};

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        let repository = git2::Repository::init(&root).unwrap();
        let mut index = repository.index().unwrap();
        index.add_path(std::path::Path::new("src/main.rs")).unwrap();
        index.add_path(std::path::Path::new(".gitignore")).unwrap();
        index.write().unwrap();
        drop(index);
        drop(repository);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn crate::Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );
        cache.files().unwrap();
        let walks = cache.walk_count();

        let main = ProjectFile::new(root.clone(), "src/main.rs");
        let temp_file = ProjectFile::new(root.clone(), "src/main.rs.tmp");
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        fs::write(temp_file.abs_path(), "fn main() { let saved = 1; }\n").unwrap();
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Create(CreateKind::File)).add_path(temp_file.abs_path()),
        );
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content)))
                .add_path(temp_file.abs_path()),
        );
        assert!(cache.files().unwrap().contains(&temp_file));
        fs::rename(temp_file.abs_path(), main.abs_path()).unwrap();
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(temp_file.abs_path())
                .add_path(main.abs_path()),
        );
        let listing = cache.files().unwrap();
        assert!(listing.contains(&main));
        assert!(!listing.contains(&temp_file));

        let log = ProjectFile::new(root.clone(), "src/run.log");
        fs::write(log.abs_path(), "log\n").unwrap();
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Create(CreateKind::File)).add_path(log.abs_path()),
        );
        assert!(
            !cache.files().unwrap().contains(&log),
            "an ignored file is not listed"
        );

        assert_eq!(
            cache.walk_count(),
            walks,
            "a rename save must not walk the worktree"
        );
        let state = pending.lock().unwrap();
        assert!(
            state.files.contains(&main),
            "the saved file is still reported"
        );
        assert!(!state.requires_full_refresh);
    }

    /// Issue #1848. `git status` -- which every workspace listing runs -- writes
    /// and removes `.git/index.lock`, so classifying that churn as a change made
    /// the watcher walk the tree, which ran `git status`, which produced the next
    /// event. The exemption must cost nothing: no walk, no pending change.
    fn git_churn_paths(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        vec![
            root.join(".git/index.lock"),
            root.join(".git/objects/ab/cdef"),
            root.join(".git/logs/HEAD"),
            root.join(".git"),
        ]
    }

    #[test]
    #[hardwon("#20757: nested Git marker lifecycle must invalidate directory certificates")]
    fn nested_git_marker_lifecycle_invalidates_listing() {
        let (_temp, project) = project_with_files(&["pkg/data/a.rs"]);
        for (relative, refresh) in [
            ("pkg/.git", true),
            ("pkg/.git/objects/a", false),
            ("pkg/.git/index.lock", false),
            (".git", false),
        ] {
            let pending = Arc::new(Mutex::new(PendingChanges::default()));
            handle_event(
                &project,
                &AnalyzerOwnedPaths::new(project.root()),
                &pending,
                Event::new(EventKind::Create(CreateKind::Any))
                    .add_path(project.root().join(relative)),
            );
            assert_eq!(
                pending.lock().unwrap().requires_full_refresh,
                refresh,
                "{relative}"
            );
        }
    }

    #[test]
    #[hardwon("#1848: Git index-lock churn drove an unbounded watcher feedback loop")]
    fn git_churn_events_neither_walk_the_workspace_nor_update_the_project() {
        let (_temp, project) = project_with_files(&["src/main.rs"]);
        let baseline = project.workspace_file_listing_count();

        for path in git_churn_paths(project.root()) {
            for kind in [
                EventKind::Create(CreateKind::File),
                EventKind::Modify(ModifyKind::Any),
                EventKind::Remove(RemoveKind::File),
            ] {
                let pending = Arc::new(Mutex::new(PendingChanges::default()));
                handle_event(
                    &project,
                    &AnalyzerOwnedPaths::new(project.root()),
                    &pending,
                    Event::new(kind).add_path(path.clone()),
                );

                let state = pending.lock().unwrap();
                assert!(
                    state.files.is_empty(),
                    "{} must never be a project file",
                    path.display()
                );
                assert!(
                    !state.requires_full_refresh,
                    "{} must not force a full refresh",
                    path.display()
                );
            }
        }

        assert_eq!(
            project.workspace_file_listing_count(),
            baseline,
            "Git's own bookkeeping must not walk the workspace"
        );
    }

    #[test]
    #[hardwon("#1848: Git ref changes need refresh without classifying refs as project files")]
    fn git_ref_state_events_refresh_the_workspace_without_walking_it() {
        let (_temp, project) = project_with_files(&["src/main.rs"]);
        let baseline = project.workspace_file_listing_count();

        for relative in [
            ".git/HEAD",
            ".git/ORIG_HEAD",
            ".git/MERGE_HEAD",
            ".git/packed-refs",
            ".git/refs/heads/main",
        ] {
            let pending = Arc::new(Mutex::new(PendingChanges::default()));
            handle_event(
                &project,
                &AnalyzerOwnedPaths::new(project.root()),
                &pending,
                Event::new(EventKind::Modify(ModifyKind::Any))
                    .add_path(project.root().join(relative)),
            );

            let state = pending.lock().unwrap();
            assert!(state.files.is_empty(), "{relative} is never a project file");
            assert!(
                state.requires_full_refresh,
                "{relative} changes tracked membership, so it must still refresh"
            );
        }

        assert_eq!(
            project.workspace_file_listing_count(),
            baseline,
            "the refresh decision is a path decision and must not walk the workspace"
        );
    }

    #[test]
    #[hardwon("#1848: nested repository internals and .github paths crossed the watcher boundary")]
    fn nested_repository_internals_follow_the_same_boundary_as_the_workspace_walk() {
        let (_temp, project) = project_with_files(&["src/main.rs", ".github/workflows/ci.yml"]);
        let baseline = project.workspace_file_listing_count();

        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Any))
                .add_path(project.root().join("vendor/lib/.git/index.lock")),
        );
        {
            let state = pending.lock().unwrap();
            assert!(
                state.files.is_empty(),
                "a vendored repository's index churn"
            );
            assert!(!state.requires_full_refresh);
        }
        assert_eq!(
            project.workspace_file_listing_count(),
            baseline,
            "the workspace walk skips every `.git` directory, so the watcher must too"
        );

        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Any))
                .add_path(project.root().join("vendor/lib/.git/HEAD")),
        );
        {
            let state = pending.lock().unwrap();
            assert!(state.files.is_empty());
            assert!(
                state.requires_full_refresh,
                "a vendored repository's HEAD moves its blobs too"
            );
        }

        // `.github` only starts with `.git`: it is ordinary tracked input.
        let workflow = ProjectFile::new(project.root().to_path_buf(), ".github/workflows/ci.yml");
        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(workflow.abs_path()),
        );
        let state = pending.lock().unwrap();
        assert!(state.files.contains(&workflow));
        assert!(!state.requires_full_refresh);
    }

    #[test]
    #[hardwon("#1848: the Git internal-path exemption must preserve ordinary source events")]
    fn source_events_still_invalidate_the_listing_and_classify() {
        use crate::WorkspaceFileListingCache;

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );

        cache.files().unwrap();
        let extra = ProjectFile::new(root.clone(), "src/extra.rs");
        fs::write(extra.abs_path(), "fn extra() {}\n").unwrap();

        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Create(CreateKind::File)).add_path(extra.abs_path()),
        );

        assert!(
            cache.files().unwrap().contains(&extra),
            "a source event must still drop the cached listing"
        );
        let state = pending.lock().unwrap();
        assert!(
            state.files.contains(&extra),
            "a source event must still classify as a project file"
        );
        assert!(!state.requires_full_refresh);
    }

    /// The live loop, reproduced end to end: a real watcher over a real
    /// repository, driven only by Git's own bookkeeping. Before the exemption
    /// the first `.git` event walked the tree, that walk ran `git status`, and
    /// `git status` wrote the next `.git/index.lock` event -- 50-56 walks per
    /// second, indefinitely (issue #1848). No walk is legitimate here: nothing
    /// under the working tree changes.
    #[test]
    #[hardwon("#1848: Git bookkeeping events caused a self-sustaining workspace scan loop")]
    fn git_bookkeeping_in_a_watched_repository_never_walks_the_workspace() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        let repository = git2::Repository::init(&root).unwrap();
        let mut index = repository.index().unwrap();
        index.add_path(std::path::Path::new("main.rs")).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        {
            let tree = repository.find_tree(tree_id).unwrap();
            let signature = git2::Signature::now("T", "t@example.com").unwrap();
            repository
                .commit(Some("HEAD"), &signature, &signature, "init", &tree, &[])
                .unwrap();
        }
        drop(index);
        drop(repository);
        // Written before the watcher starts and staged after it, so every
        // event the watcher sees comes from Git's index, not from a source
        // file.
        fs::write(root.join("later.rs"), "fn later() {}\n").unwrap();

        let project = Arc::new(FilesystemProject::new(root.clone()).unwrap()) as Arc<dyn Project>;
        let watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();
        let baseline = project.workspace_file_listing_count();

        for arguments in [
            ["status", "--porcelain"].as_slice(),
            ["add", "-A"].as_slice(),
            ["status", "--porcelain"].as_slice(),
        ] {
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(500));

        assert_eq!(
            project.workspace_file_listing_count(),
            baseline,
            "Git's index bookkeeping must not make the watcher walk the workspace"
        );
        let delta = watcher.take_changed_files();
        assert!(delta.files.is_empty());
        assert!(
            delta.revalidate_listing,
            "staging changed index membership; the owner must validate its receipt"
        );
        assert!(!delta.requires_full_refresh);
    }

    #[test]
    #[hardwon("#692: cache writes must not trigger full workspace refreshes")]
    fn source_events_are_incremental_but_git_events_trigger_full_refresh() {
        let (_temp, project) = project_with_files(&["src/main.rs"]);
        let source = ProjectFile::new(project.root().to_path_buf(), "src/main.rs");
        let source_pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &source_pending,
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(source.abs_path()),
        );
        let source_state = source_pending.lock().unwrap();
        assert_eq!(source_state.files.len(), 1);
        assert!(source_state.files.contains(&source));
        assert!(!source_state.requires_full_refresh);
        drop(source_state);

        let git_head = project.root().join(".git/HEAD");
        fs::create_dir_all(git_head.parent().unwrap()).unwrap();
        fs::write(&git_head, "ref: refs/heads/main\n").unwrap();
        let git_pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &git_pending,
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(git_head),
        );
        let git_state = git_pending.lock().unwrap();
        assert!(git_state.files.is_empty());
        assert!(git_state.requires_full_refresh);
    }

    #[test]
    #[hardwon("86e7440a87d3: watcher scope stays limited to top-level analyzed directories")]
    fn watch_roots_collapse_to_top_level_analyzed_dirs() {
        let (_temp, project) =
            project_with_files(&["src/main.rs", "src/nested/lib.rs", "tests/a.rs"]);
        let roots = watch_roots(project.as_ref(), &[]).unwrap();
        let rels: Vec<_> = roots
            .iter()
            .map(|path| {
                path.strip_prefix(project.root())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(rels, vec!["src", "tests"]);
    }

    #[test]
    #[hardwon("#3755: tracked Bifrost configuration files must be watched")]
    fn watch_roots_include_existing_bifrost_project_configuration() {
        let (_temp, project) = project_with_files(&[
            "src/main.rs",
            ".bifrost/policies/example.rqlp",
            ".bifrost/suppressions.json",
        ]);
        let roots = watch_roots(project.as_ref(), &[]).unwrap();
        let rels: Vec<_> = roots
            .iter()
            .map(|path| {
                path.strip_prefix(project.root())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();

        assert_eq!(rels, vec![".bifrost", "src"]);
    }

    #[test]
    #[hardwon("#3755: a Bifrost configuration edit reaches the live watcher delta")]
    fn polling_watcher_delivers_bifrost_configuration_edits() {
        let (_temp, project) = project_with_files(&["src/main.rs", ".bifrost/suppressions.json"]);
        let suppression_path = project.root().join(".bifrost/suppressions.json");
        let watcher = ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&project)).unwrap();

        fs::write(&suppression_path, "updated configuration").unwrap();
        for _ in 0..100 {
            if watcher.has_pending() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let delta = watcher.take_changed_files();
        assert!(!delta.requires_full_refresh);
        assert!(
            delta
                .files
                .iter()
                .any(|file| file.abs_path() == suppression_path),
            "the live watcher must deliver tracked suppression edits"
        );
    }

    #[test]
    #[hardwon("86e7440a87d3: empty source workspaces still watch the project root")]
    fn watch_roots_fall_back_to_project_root_when_no_analyzable_files_exist() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::write(root.join(".gitignore"), "").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        let project = FilesystemProject::new(root.clone()).unwrap();
        let roots = watch_roots(&project, &[]).unwrap();
        assert_eq!(roots, vec![root.normalize()]);
    }

    #[test]
    fn tracked_bifrost_configuration_events_are_project_updates() {
        let (_temp, project) = project_with_files(&["src/main.rs"]);
        for relative in [
            ".bifrost/policies/example.rqlp",
            ".bifrost/suppressions.json",
        ] {
            let path = project.root().join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "configuration").unwrap();
            let pending = Arc::new(Mutex::new(PendingChanges::default()));

            handle_event(
                &project,
                &AnalyzerOwnedPaths::new(project.root()),
                &pending,
                Event::new(EventKind::Modify(ModifyKind::Any)).add_path(path.clone()),
            );

            let state = pending.lock().unwrap();
            assert_eq!(state.files.len(), 1, "{relative} must remain watched");
            assert!(
                state
                    .files
                    .contains(&ProjectFile::new(project.root().to_path_buf(), relative))
            );
            assert!(!state.requires_full_refresh);
        }
    }

    #[test]
    #[hardwon(
        "#692+#1401: analyzer cache events triggered project updates or invalidated the cached listing"
    )]
    fn events_invalidate_the_projects_cached_file_listing() {
        use crate::WorkspaceFileListingCache;

        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn crate::Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );

        cache.files().unwrap();
        let extra = ProjectFile::new(root.clone(), "src/extra.rs");
        fs::write(extra.abs_path(), "fn extra() {}\n").unwrap();
        assert!(
            !cache.files().unwrap().contains(&extra),
            "listing must be cached until an event invalidates it"
        );

        // Analyzer-owned SQLite state writes must not drop the listing: they
        // follow every analyzed change and would defeat the cache.
        let cache_db = root
            .join(crate::gitblob::PROJECT_DIR_NAME)
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(crate::cache_db::cache_db_file_name());
        let legacy_cache_dir = root.join(crate::gitblob::PROJECT_DIR_NAME);
        let cache_paths = std::iter::once(cache_db)
            .chain(
                [
                    crate::cache_db::LEGACY_CACHE_DB_FILE_NAME,
                    "bifrost_cache.db-wal",
                    "bifrost_cache.db-shm",
                    "bifrost_cache.db-journal",
                ]
                .map(|name| legacy_cache_dir.join(name)),
            )
            .collect::<Vec<_>>();
        for path in &cache_paths {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "cache state").unwrap();
        }
        for path in cache_paths {
            for kind in [
                EventKind::Modify(ModifyKind::Any),
                EventKind::Remove(RemoveKind::Any),
            ] {
                let pending = Arc::new(Mutex::new(PendingChanges::default()));
                handle_event(
                    &project,
                    &AnalyzerOwnedPaths::new(project.root()),
                    &pending,
                    Event::new(kind).add_path(path.clone()),
                );
                let state = pending.lock().unwrap();
                assert!(state.files.is_empty(), "{path:?} must remain internal");
                assert!(!state.requires_full_refresh);
                assert!(
                    !cache.files().unwrap().contains(&extra),
                    "internal cache-state events must not drop the cached listing: {path:?}"
                );
            }
        }

        let pending = Arc::new(Mutex::new(PendingChanges::default()));
        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Any)).add_path(extra.abs_path()),
        );

        assert!(
            cache.files().unwrap().contains(&extra),
            "a watcher event must drop the cached listing"
        );
    }

    #[test]
    #[hardwon("#1848: a coalesced Git event must force refresh alongside source changes")]
    fn mixed_source_and_git_events_trigger_full_refresh() {
        let (_temp, project) = project_with_files(&["src/main.rs"]);
        let source = ProjectFile::new(project.root().to_path_buf(), "src/main.rs");
        let git_head = project.root().join(".git/HEAD");
        fs::create_dir_all(git_head.parent().unwrap()).unwrap();
        fs::write(&git_head, "ref: refs/heads/main\n").unwrap();
        let pending = Arc::new(Mutex::new(PendingChanges::default()));

        handle_event(
            &project,
            &AnalyzerOwnedPaths::new(project.root()),
            &pending,
            Event::new(EventKind::Modify(ModifyKind::Any))
                .add_path(source.abs_path())
                .add_path(git_head),
        );

        let state = pending.lock().unwrap();
        assert!(state.files.contains(&source));
        assert!(
            state.requires_full_refresh,
            "a coalesced Git event can invalidate files beyond the incremental source path"
        );
    }
}

/// #14789 regression tests: the watcher must never follow a symlink out of
/// the checkout. The inotify backend walked escaping directory symlinks and
/// registered watches on the outside tree; the polling backend additionally
/// opened and hashed outside files because it runs with
/// `with_compare_contents(true)`.
///
/// The leak detector is an independent inotify observer over the outside
/// tree, configured with ACCESS_OPEN so any open or read of an outside path
/// is recorded. Every test positively calibrates the observer (a deliberate
/// read of a calibration file must be seen) before trusting its silence, and
/// the inotify tests additionally compare `/proc/self/fdinfo` watch inodes
/// before and after the project watcher starts.
#[cfg(all(test, target_os = "linux"))]
mod symlink_containment_tests {
    use super::tests::inotify_fd_masks;
    use super::{ProjectChangeWatcher, watch_roots};
    use crate::analyzer::{Language, TestProject};
    use crate::{FilesystemProject, Project, ProjectFile};
    use brokk_bifrost_test_macros::hardwon;
    use notify::event::{CreateKind, RemoveKind};
    use notify::{Config, Event, EventKind, EventKindMask, RecommendedWatcher, Watcher};
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    /// An independent inotify watcher over the outside tree that records every
    /// path that is opened. Silence is meaningful only after calibration.
    struct AccessObserver {
        _watcher: RecommendedWatcher,
        opened: mpsc::Receiver<(EventKind, Vec<PathBuf>)>,
    }

    /// Keep fixture trees off `/tmp`: a boot-time `systemd-tmpfiles --clean`
    /// sweep recurses `/tmp` and opens every directory it visits. An inotify
    /// observer cannot distinguish that from the code under test reading an
    /// escaping symlink target. Linux `/dev/shm` is not a tmpfiles cleanup
    /// root; fall back to the default temporary directory when unavailable.
    fn fixture_tempdir() -> TempDir {
        TempDir::new_in("/dev/shm")
            .or_else(|_| TempDir::new())
            .expect("fixture temp directory")
    }

    fn access_observer(outside: &Path) -> AccessObserver {
        let (sender, opened) = mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                if let Ok(event) = result
                    && matches!(event.kind, EventKind::Access(_))
                {
                    let _ = sender.send((event.kind, event.paths));
                }
            },
            Config::default()
                .with_event_kinds(EventKindMask::ACCESS_OPEN | EventKindMask::ALL_ACCESS),
        )
        .expect("observer watcher must start");
        watcher
            .watch(outside, notify::RecursiveMode::Recursive)
            .expect("observer watch must register");
        AccessObserver {
            _watcher: watcher,
            opened,
        }
    }

    fn drain_opened(observer: &AccessObserver) -> Vec<PathBuf> {
        observer
            .opened
            .try_iter()
            .flat_map(|(_, paths)| paths)
            .collect()
    }

    /// Assert that the observer saw no access event, and on failure print every
    /// event with its kind so a late calibration event, an external reader and
    /// an open by the code under test can be told apart.
    fn assert_nothing_opened(observer: &AccessObserver, message: &str) {
        let events: Vec<(EventKind, Vec<PathBuf>)> = observer.opened.try_iter().collect();
        assert!(events.is_empty(), "{message}: observed {events:?}");
    }

    /// Prove the observer catches opens of the calibration file, then leave it
    /// drained so any later event is a leak.
    fn calibrate_observer(observer: &AccessObserver, calibration: &Path) {
        fs::read(calibration).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if drain_opened(observer)
                .iter()
                .any(|path| path == calibration)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the observer never saw the calibration read of {}",
                calibration.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Discard late close events from the calibration reads.
        std::thread::sleep(Duration::from_millis(300));
        drain_opened(observer);
    }

    /// Two files inside the observed tree that only `assert_no_opens_during`
    /// reads. Create them before the observer so their creation is not seen.
    struct Fences {
        begin: PathBuf,
        end: PathBuf,
    }

    fn fences_in(observed: &Path) -> Fences {
        let begin = observed.join("fence-begin");
        let end = observed.join("fence-end");
        fs::write(&begin, "begin\n").unwrap();
        fs::write(&end, "end\n").unwrap();
        Fences { begin, end }
    }

    /// Run `f` and assert that no access event for the outside tree falls
    /// between two fence reads. inotify delivers events in kernel order, so a
    /// read of `begin` before `f` and a read of `end` after it bracket exactly
    /// the opens that `f` could have made, however late the observer thread
    /// delivers them. Events before the begin fence (late calibration events,
    /// or a foreign process listing the tree) and after the end fence cannot
    /// be caused by `f`. The fences are files that only this helper reads.
    fn assert_no_opens_during(
        observer: &AccessObserver,
        fences: &Fences,
        message: &str,
        f: impl FnOnce(),
    ) {
        read_fence(observer, &fences.begin);
        f();
        let window = read_fence(observer, &fences.end);
        assert!(
            window.is_empty(),
            "{message}: observed between the fence reads {window:?}"
        );
    }

    /// Read `fence` and consume events up to and including its close. Returns
    /// the events before the fence's own, in order, for the caller to judge.
    fn read_fence(observer: &AccessObserver, fence: &Path) -> Vec<(EventKind, Vec<PathBuf>)> {
        fs::read(fence).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut before = Vec::new();
        let mut fence_events = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match observer.opened.recv_timeout(remaining) {
                Ok((kind, paths)) if paths.iter().any(|path| path == fence) => {
                    let closed =
                        matches!(kind, EventKind::Access(notify::event::AccessKind::Close(_)));
                    fence_events.push((kind, paths));
                    if closed {
                        return before;
                    }
                }
                Ok(event) => before.push(event),
                Err(error) => panic!(
                    "the observer never delivered the close of fence {}: {error}; \
                     fence events {fence_events:?}, other events {before:?}",
                    fence.display()
                ),
            }
        }
    }

    fn inode_of(path: &Path) -> u64 {
        fs::metadata(path).unwrap().ino()
    }

    /// The inotify fds in this process that watch any of the given inodes.
    fn fds_watching(inodes: &[u64]) -> BTreeSet<i32> {
        inotify_fd_masks()
            .into_iter()
            .filter(|(_, watches)| watches.iter().any(|(_, ino, _)| inodes.contains(ino)))
            .map(|(fd, _)| fd)
            .collect()
    }

    /// A project with real sources and pre-existing escaping symlinks inside
    /// the recursive source root, next to a separate outside tree holding a
    /// sentinel file. The project is constructed after the symlinks exist, so
    /// its listing records them as omissions.
    struct EscapeFixture {
        _ignore_home: crate::test_ignore_home::IsolatedIgnoreHome,
        temp: TempDir,
        root: PathBuf,
        outside: PathBuf,
        sentinel: PathBuf,
        calibration: PathBuf,
        project: Arc<dyn Project>,
    }

    fn escape_fixture() -> EscapeFixture {
        let ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let outside = temp.path().join("outside");
        fs::create_dir_all(outside.join("lib")).unwrap();
        fs::write(outside.join("lib/sentinel.py"), "secret = 'do not read'\n").unwrap();
        fs::write(outside.join("calibration.txt"), "calibration\n").unwrap();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        let outside = outside.canonicalize().unwrap();
        // Isolate the fixture from any ancestor repository of the build host.
        git2::Repository::init(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("src/outside-link")).unwrap();
        std::os::unix::fs::symlink(
            outside.join("lib/sentinel.py"),
            root.join("src/outside-file.py"),
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root.clone()).unwrap()) as Arc<dyn Project>;
        EscapeFixture {
            _ignore_home: ignore_home,
            temp,
            root,
            sentinel: outside.join("lib/sentinel.py"),
            calibration: outside.join("calibration.txt"),
            outside,
            project,
        }
    }

    /// Wait until the watcher reports both control files, accumulating every
    /// file it reports along the way.
    fn wait_for_controls(
        watcher: &ProjectChangeWatcher,
        controls: &[ProjectFile],
    ) -> Vec<ProjectFile> {
        let mut delivered = Vec::new();
        let mut log = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let delta = watcher.take_changed_files();
            log.push(format!(
                "files={:?} full={} revalidate={}",
                delta
                    .files
                    .iter()
                    .map(|file| file.rel_path().to_path_buf())
                    .collect::<Vec<_>>(),
                delta.requires_full_refresh,
                delta.revalidate_listing
            ));
            delivered.extend(delta.files);
            if controls.iter().all(|file| delivered.contains(file)) {
                return delivered;
            }
            assert!(
                Instant::now() < deadline,
                "positive control files were never delivered: {controls:?}; log={log:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn assert_no_link_path(delivered: &[ProjectFile]) {
        for file in delivered {
            let spelled = file.abs_path().to_string_lossy().replace('\\', "/");
            assert!(
                !spelled.contains("outside-link")
                    && !spelled.contains("dynamic")
                    && !spelled.contains("moved-file")
                    && !spelled.contains("moved-dir"),
                "an escaping symlink path was reported as a project file: {}",
                file.abs_path().display()
            );
        }
    }

    #[test]
    #[hardwon(
        "#14789: the inotify watcher descended escaping directory symlinks and watched outside files"
    )]
    fn recommended_watcher_never_watches_outside_symlink_targets() {
        let fixture = escape_fixture();
        let outside_inodes = [
            inode_of(&fixture.outside),
            inode_of(&fixture.outside.join("lib")),
        ];
        let observer = access_observer(&fixture.outside);
        calibrate_observer(&observer, &fixture.calibration);
        let observer_fds = fds_watching(&outside_inodes);
        assert!(
            !observer_fds.is_empty(),
            "the observer must hold inotify watches on the outside tree"
        );

        let watcher = ProjectChangeWatcher::start(Arc::clone(&fixture.project)).unwrap();

        // Positive control: wait until the project watcher has actually
        // installed an inotify watch on the newly created real subdirectory
        // before writing into it (notify processes IN_CREATE|IN_ISDIR on its
        // event thread).
        let inner = fixture.root.join("src/inner");
        fs::create_dir_all(&inner).unwrap();
        let inner_inode = [inode_of(&inner)];
        let inner_deadline = Instant::now() + Duration::from_secs(5);
        while fds_watching(&inner_inode).is_empty() {
            assert!(
                Instant::now() < inner_deadline,
                "the project watcher never registered an inotify watch on newly created real dir {}",
                inner.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let control = ProjectFile::new(fixture.root.clone(), "src/control-first.rs");
        fs::write(control.abs_path(), "fn control() {}\n").unwrap();
        let delivered = wait_for_controls(&watcher, &[control]);
        assert_no_link_path(&delivered);

        // Dynamic escaping symlinks: created and moved in while watching.
        std::os::unix::fs::symlink(&fixture.outside, fixture.root.join("src/dynamic-link"))
            .unwrap();
        std::os::unix::fs::symlink(&fixture.sentinel, fixture.root.join("src/dynamic-file.py"))
            .unwrap();
        let staged = fixture.temp.path().join("moved-file.py");
        std::os::unix::fs::symlink(&fixture.sentinel, &staged).unwrap();
        fs::rename(&staged, fixture.root.join("src/moved-file.py")).unwrap();
        let staged_dir = fixture.temp.path().join("moved-dir");
        std::os::unix::fs::symlink(&fixture.outside, &staged_dir).unwrap();
        fs::rename(&staged_dir, fixture.root.join("src/moved-dir")).unwrap();

        // inotify delivers in order: once this second control arrives from the
        // dynamically added directory, the symlink events before it were
        // processed.
        let after = ProjectFile::new(fixture.root.clone(), "src/inner/after.rs");
        fs::write(after.abs_path(), "fn after() {}\n").unwrap();
        let delivered = wait_for_controls(&watcher, &[after]);
        assert_no_link_path(&delivered);

        std::thread::sleep(Duration::from_millis(500));
        let stray = watcher.take_changed_files();
        assert_no_link_path(&stray.files.iter().cloned().collect::<Vec<_>>());
        assert_eq!(
            fds_watching(&outside_inodes),
            observer_fds,
            "the project watcher registered inotify watches on the outside tree"
        );
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "the project watcher opened outside paths: {opened:?}"
        );

        // Mutating the outside target must not reach the watcher at all.
        fs::write(&fixture.sentinel, "secret = 'mutated'\n").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let delta = watcher.take_changed_files();
        assert!(
            delta.files.is_empty(),
            "an outside mutation reached the watcher: {delta:?}"
        );
        assert!(
            !delta.requires_full_refresh,
            "an outside mutation forced a refresh: {delta:?}"
        );
        assert!(!delta.revalidate_listing && !delta.ignore_input_changed);
    }

    #[test]
    #[hardwon(
        "#14789: the polling watcher opened and hashed outside files reached through symlinks"
    )]
    fn polling_watcher_never_reads_outside_symlink_targets() {
        let fixture = escape_fixture();
        let observer = access_observer(&fixture.outside);
        calibrate_observer(&observer, &fixture.calibration);

        // Registration performs the initial poll scan synchronously.
        let watcher =
            ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&fixture.project)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "the polling watcher read outside paths at startup: {opened:?}"
        );

        // Dynamic escaping symlinks plus a real edit, found by one scan.
        std::os::unix::fs::symlink(&fixture.outside, fixture.root.join("src/dynamic-link"))
            .unwrap();
        std::os::unix::fs::symlink(&fixture.sentinel, fixture.root.join("src/dynamic-file.py"))
            .unwrap();
        let control = ProjectFile::new(fixture.root.clone(), "src/main.rs");
        fs::write(control.abs_path(), "fn main() { let edited = 1; }\n").unwrap();
        let mut delivered = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            watcher.poll_once_for_tests();
            let delta = watcher.take_changed_files();
            delivered.extend(delta.files);
            if delivered.contains(&control) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "an edit to a real inside file was not detected"
            );
        }
        watcher.poll_once_for_tests();
        delivered.extend(watcher.take_changed_files().files);
        assert_no_link_path(&delivered);
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "the polling watcher read outside paths after symlink creation: {opened:?}"
        );

        // Mutating the outside target must neither be re-read nor reported.
        fs::write(&fixture.sentinel, "secret = 'mutated'\n").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        drain_opened(&observer); // our own write opened the sentinel
        watcher.poll_once_for_tests();
        watcher.poll_once_for_tests();
        std::thread::sleep(Duration::from_millis(100));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "the polling watcher re-read the outside target: {opened:?}"
        );
        let delta = watcher.take_changed_files();
        assert!(
            delta.files.is_empty() && !delta.requires_full_refresh,
            "an outside edit must not reach the project: {delta:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14789: watch roots accepted a symlinked .bifrost and symlinked candidate directories"
    )]
    fn watch_roots_skip_symlinked_and_escaping_directories() {
        let fixture = escape_fixture();
        // A Bifrost configuration directory that is a symlink out of the tree.
        let outside_config = fixture.temp.path().join("outside-config");
        fs::create_dir_all(&outside_config).unwrap();
        fs::write(outside_config.join("suppressions.json"), "{}\n").unwrap();
        std::os::unix::fs::symlink(&outside_config, fixture.root.join(".bifrost")).unwrap();
        // Claimed files below a symlinked leaf dir, a symlinked intermediate
        // ancestor, a `..` parent traversal, and a real directory.
        let through_symlink_leaf =
            ProjectFile::new(fixture.root.clone(), "src/outside-link/fragment.cc");
        let through_symlink_ancestor =
            ProjectFile::new(fixture.root.clone(), "src/outside-link/lib/fragment.cc");
        let parent_traversal =
            ProjectFile::new(fixture.root.clone(), "src/../outside-config/fragment.cc");
        let real = ProjectFile::new(fixture.root.clone(), "src/real/fragment.cc");
        fs::create_dir_all(fixture.root.join("src/real")).unwrap();
        fs::write(real.abs_path(), "int fragment() { return 1; }\n").unwrap();

        let roots = watch_roots(
            fixture.project.as_ref(),
            &[
                through_symlink_leaf,
                through_symlink_ancestor,
                parent_traversal,
                real,
            ],
        )
        .unwrap();
        assert!(
            !roots
                .iter()
                .any(|root| root == &fixture.root.join(".bifrost")),
            "a symlinked .bifrost must not be a watch root: {roots:?}"
        );
        assert!(
            !roots
                .iter()
                .any(|root| root.starts_with(fixture.root.join("src/outside-link"))),
            "a symlinked ancestor or leaf must not produce a watch root: {roots:?}"
        );
        assert!(
            !roots
                .iter()
                .any(|root| root.to_string_lossy().contains("outside-config")),
            "a `..` traversal must not produce a watch root: {roots:?}"
        );
        assert!(
            roots.iter().any(|root| root == &fixture.root.join("src")),
            "real source roots stay watched: {roots:?}"
        );
        // Raw parent-traversal paths pointing at an *existing* real directory
        // must still be rejected by the containment check itself (not merely
        // because the normalized target happened to be absent).
        assert!(
            !super::is_relative_contained_real_directory(
                &fixture.root,
                &fixture.root.join("src/../src/real"),
            ),
            "raw `..` traversal to an existing directory must be rejected"
        );
        assert!(
            !super::is_relative_contained_real_directory(
                &fixture.root,
                &fixture.root.join("src/outside-link/../real"),
            ),
            "raw `..` traversal across a symlink to an existing directory must be rejected"
        );
        assert!(
            super::is_relative_contained_real_directory(
                &fixture.root,
                &fixture.root.join("src/real"),
            ),
            "direct real directory inside root must be accepted"
        );

        // Runtime proof: starting the watcher with `.bifrost -> outside-config`
        // neither registers an inotify watch on nor opens `outside-config`.
        fs::write(outside_config.join("calibration.txt"), "cal\n").unwrap();
        let outside_config = outside_config.canonicalize().unwrap();
        let config_inodes = [inode_of(&outside_config)];
        let observer = access_observer(&outside_config);
        calibrate_observer(&observer, &outside_config.join("calibration.txt"));
        let observer_fds = fds_watching(&config_inodes);
        let _watcher = ProjectChangeWatcher::start(Arc::clone(&fixture.project)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            fds_watching(&config_inodes),
            observer_fds,
            "the watcher registered a watch on the symlinked .bifrost target"
        );
        assert_nothing_opened(
            &observer,
            "the watcher opened files inside the symlinked .bifrost target",
        );
    }

    #[test]
    #[hardwon(
        "#14789: a symlinked .git entry made the watcher register watches outside the checkout"
    )]
    fn symlinked_git_directory_disables_git_watches() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        fs::create_dir_all(root.join(".git/info")).unwrap();
        // Move the real gitdir out of the checkout and replace it with a
        // symlink: `gitblob::discover` follows it, so Git watches must be
        // refused even when the project does not invoke `git status`.
        let outside_git = temp.path().join("outside-git");
        fs::rename(root.join(".git"), &outside_git).unwrap();
        let outside_git = outside_git.canonicalize().unwrap();
        std::os::unix::fs::symlink(&outside_git, root.join(".git")).unwrap();
        let project = Arc::new(PlainProject {
            files: vec![ProjectFile::new(root.clone(), "src/main.rs")],
            root: root.clone(),
        }) as Arc<dyn Project>;

        let gitdir_inodes = [inode_of(&outside_git), inode_of(&outside_git.join("info"))];
        let observer = access_observer(&outside_git);
        calibrate_observer(&observer, &outside_git.join("info/exclude"));
        let observer_fds = fds_watching(&gitdir_inodes);
        assert!(!observer_fds.is_empty());

        let watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();
        // Repository discovery reads the gitdir even when its watches are
        // refused; those opens are not part of the leak check.
        std::thread::sleep(Duration::from_millis(300));
        drain_opened(&observer);
        assert_eq!(
            fds_watching(&gitdir_inodes),
            observer_fds,
            "the project watcher registered inotify watches inside the outside gitdir"
        );

        fs::write(outside_git.join("info/exclude"), "*.rs\n").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let delta = watcher.take_changed_files();
        assert!(
            delta.files.is_empty() && !delta.requires_full_refresh && !delta.revalidate_listing,
            "an outside Git input reached the watcher: {delta:?}"
        );
        assert!(!delta.ignore_input_changed);
    }

    #[test]
    #[hardwon("#14789: a symlinked .git/info made the exclude watch follow it out of the gitdir")]
    fn git_info_symlink_is_bounded_to_the_git_authority_at_startup() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        let info = root.join(".git/info");
        fs::create_dir_all(&info).unwrap();
        let outside_info = temp.path().join("outside-info");
        fs::create_dir_all(&outside_info).unwrap();
        fs::write(outside_info.join("exclude"), "# outside\n").unwrap();
        fs::write(outside_info.join("calibration.txt"), "calibration\n").unwrap();
        let outside_info = outside_info.canonicalize().unwrap();
        fs::remove_dir_all(&info).unwrap();
        std::os::unix::fs::symlink(&outside_info, &info).unwrap();
        let project = Arc::new(FilesystemProject::new(root.clone()).unwrap()) as Arc<dyn Project>;

        let outside_inodes = [inode_of(&outside_info)];
        let observer = access_observer(&outside_info);
        calibrate_observer(&observer, &outside_info.join("calibration.txt"));
        let observer_fds = fds_watching(&outside_inodes);
        assert!(!observer_fds.is_empty());

        let watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        drain_opened(&observer);
        assert_eq!(
            fds_watching(&outside_inodes),
            observer_fds,
            "the exclude watch escaped through the .git/info symlink"
        );

        fs::write(outside_info.join("exclude"), "*.rs\n").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let delta = watcher.take_changed_files();
        assert!(
            delta.files.is_empty() && !delta.requires_full_refresh && !delta.revalidate_listing,
            "an outside exclude file reached the watcher: {delta:?}"
        );
        assert!(!delta.ignore_input_changed);
    }

    #[test]
    #[hardwon(
        "#14789: re-arming the exclude watch followed a .git/info symlink swapped in at runtime"
    )]
    fn rearm_after_info_symlink_swap_stays_bounded_to_the_git_authority() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        fs::create_dir_all(root.join(".git/info")).unwrap();
        let project = Arc::new(FilesystemProject::new(root.clone()).unwrap()) as Arc<dyn Project>;
        let mut watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();

        let outside_info = temp.path().join("outside-info");
        fs::create_dir_all(&outside_info).unwrap();
        fs::write(outside_info.join("exclude"), "# outside\n").unwrap();
        fs::write(outside_info.join("calibration.txt"), "calibration\n").unwrap();
        let outside_info = outside_info.canonicalize().unwrap();
        let outside_inodes = [inode_of(&outside_info)];
        let observer = access_observer(&outside_info);
        calibrate_observer(&observer, &outside_info.join("calibration.txt"));
        let observer_fds = fds_watching(&outside_inodes);
        assert!(!observer_fds.is_empty());

        // Replace the real info directory with an escaping symlink, deliver
        // the removal event that schedules the re-arm, then re-arm.
        fs::remove_dir_all(root.join(".git/info")).unwrap();
        std::os::unix::fs::symlink(&outside_info, root.join(".git/info")).unwrap();
        watcher.deliver_event_for_tests(
            &project,
            Event::new(EventKind::Remove(RemoveKind::Folder)).add_path(root.join(".git/info")),
        );
        watcher.rearm_exclude_watch().unwrap();
        // Drain the revalidation flags scheduled by the `.git/info` removal
        // event itself before mutating the outside target.
        let _ = watcher.take_changed_files();
        assert_eq!(
            fds_watching(&outside_inodes),
            observer_fds,
            "re-arming followed the .git/info symlink out of the gitdir"
        );
        std::thread::sleep(Duration::from_millis(200));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "re-arming opened paths inside the symlinked .git/info target: {opened:?}"
        );

        fs::write(outside_info.join("exclude"), "*.rs\n").unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let delta = watcher.take_changed_files();
        assert!(
            delta.files.is_empty() && !delta.requires_full_refresh && !delta.revalidate_listing,
            "an outside exclude file reached the watcher after re-arming: {delta:?}"
        );
        assert!(!delta.ignore_input_changed);
    }

    #[test]
    #[hardwon("#14789: a symlinked project root must be refused, not followed")]
    fn symlinked_project_root_is_refused() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let project = Arc::new(TestProject::new(&link, Language::Rust)) as Arc<dyn Project>;
        let result = ProjectChangeWatcher::start(project);
        assert!(result.is_err(), "a symlinked project root must be refused");
    }

    #[test]
    #[hardwon(
        "#14789: replacing a tracked file with a symlink must drop it without reading the target"
    )]
    fn replacing_a_tracked_file_with_a_symlink_invalidates_the_listing_without_reads() {
        use crate::WorkspaceFileListingCache;
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let outside = temp.path().join("outside");
        fs::create_dir_all(outside.join("lib")).unwrap();
        fs::write(outside.join("lib/sentinel.py"), "secret = 'do not read'\n").unwrap();
        fs::write(outside.join("calibration.txt"), "calibration\n").unwrap();
        let outside = outside.canonicalize().unwrap();
        let sentinel = outside.join("lib/sentinel.py");
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/tracked.rs"), "fn tracked() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        let repository = git2::Repository::init(&root).unwrap();
        let mut index = repository.index().unwrap();
        index.add_path(Path::new("src/tracked.rs")).unwrap();
        index.write().unwrap();
        drop(index);
        drop(repository);
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project: Arc<dyn Project> = Arc::new(
            FilesystemProject::with_cached_listing(root.clone(), Arc::clone(&cache)).unwrap(),
        );
        let tracked = ProjectFile::new(root.clone(), "src/tracked.rs");
        assert!(cache.files().unwrap().contains(&tracked));
        let walks = cache.walk_count();

        let observer = access_observer(&outside);
        calibrate_observer(&observer, &outside.join("calibration.txt"));

        // Replace the tracked file with an escaping directory symlink, then
        // deliver the watcher events for that replacement.
        fs::remove_file(tracked.abs_path()).unwrap();
        std::os::unix::fs::symlink(&outside, tracked.abs_path()).unwrap();
        let watcher = ProjectChangeWatcher::accumulator_for_tests();
        watcher.deliver_event_for_tests(
            &project,
            Event::new(EventKind::Remove(RemoveKind::File)).add_path(tracked.abs_path()),
        );
        watcher.deliver_event_for_tests(
            &project,
            Event::new(EventKind::Create(CreateKind::File)).add_path(tracked.abs_path()),
        );

        let delta = watcher.take_changed_files();
        assert!(
            !delta.files.contains(&tracked),
            "a symlink leaf must not be delivered as a project file"
        );
        assert!(
            delta.requires_full_refresh,
            "replacing a real file with a symlink must refresh fully"
        );
        let listing = cache.files().unwrap();
        assert!(
            !listing.contains(&tracked),
            "the invalidated listing must drop the replaced file"
        );
        assert!(
            cache.walk_count() > walks,
            "the listing must have been invalidated and rebuilt"
        );
        std::thread::sleep(Duration::from_millis(200));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "handling the symlink read its target: {opened:?}"
        );
        // Also verify a regular-file symlink replacement invalidates the cache
        // without opening the target file.
        let tracked2 = ProjectFile::new(root.clone(), "src/tracked2.rs");
        fs::write(tracked2.abs_path(), "fn tracked2() {}\n").unwrap();
        project.invalidate_cached_file_listing();
        assert!(cache.files().unwrap().contains(&tracked2));
        let walks2 = cache.walk_count();
        fs::remove_file(tracked2.abs_path()).unwrap();
        std::os::unix::fs::symlink(&sentinel, tracked2.abs_path()).unwrap();
        watcher.deliver_event_for_tests(
            &project,
            Event::new(EventKind::Modify(notify::event::ModifyKind::Name(
                notify::event::RenameMode::Any,
            )))
            .add_path(tracked2.abs_path()),
        );
        let delta2 = watcher.take_changed_files();
        assert!(!delta2.files.contains(&tracked2));
        assert!(delta2.requires_full_refresh);
        let _ = cache.files().unwrap();
        assert!(cache.walk_count() > walks2);
        std::thread::sleep(Duration::from_millis(200));
        let opened2 = drain_opened(&observer);
        assert!(
            opened2.is_empty(),
            "handling the file symlink read its target: {opened2:?}"
        );
    }

    #[test]
    #[hardwon("#14789: a symlinked .git/index must not be opened during watcher startup")]
    fn symlinked_git_index_is_never_opened_at_startup() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sentinel = outside.join("secret-index");
        fs::write(&sentinel, "secret\n").unwrap();
        let calibration = outside.join("calibration.txt");
        fs::write(&calibration, "calibration\n").unwrap();
        let outside = outside.canonicalize().unwrap();
        let sentinel = outside.join("secret-index");
        let calibration = outside.join("calibration.txt");

        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        let index_link = root.join(".git/index");
        let _ = fs::remove_file(&index_link);
        std::os::unix::fs::symlink(&sentinel, &index_link).unwrap();

        let observer = access_observer(&outside);
        calibrate_observer(&observer, &calibration);

        let project = Arc::new(PlainProject {
            files: vec![ProjectFile::new(root.clone(), "src/main.rs")],
            root: root.clone(),
        }) as Arc<dyn Project>;
        let outside_inodes = [inode_of(&outside)];
        let observer_fds = fds_watching(&outside_inodes);
        let watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "watcher startup opened the symlinked .git/index target: {opened:?}"
        );
        assert_eq!(
            fds_watching(&outside_inodes),
            observer_fds,
            "watcher registered a watch on the outside directory of a symlinked .git/index"
        );
        // Mutating the outside target directly must not trigger watcher events.
        fs::write(&sentinel, "mutated\n").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let delta = watcher.take_changed_files();
        assert!(
            !delta.revalidate_listing && !delta.requires_full_refresh && delta.files.is_empty(),
            "mutating symlinked .git/index target reached watcher: {delta:?}"
        );
        // Replacing the symlinked `.git/index` with a real index file must
        // still be observed by the `.git` parent watch.
        fs::remove_file(&index_link).unwrap();
        fs::write(&index_link, "real-index\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if watcher.take_changed_files().revalidate_listing {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "replacing symlinked .git/index with a real file did not revalidate listing"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    #[hardwon(
        "#14789: a nested project must check ancestor .git symlinks before discovery opens them"
    )]
    fn nested_project_under_symlinked_ancestor_git_never_opens_outside_gitdir() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let repo = temp.path().join("repo");
        let sub = repo.join("packages/app");
        fs::create_dir_all(sub.join("src")).unwrap();
        fs::write(sub.join("src/main.rs"), "fn main() {}\n").unwrap();
        let repo = repo.canonicalize().unwrap();
        let sub = sub.canonicalize().unwrap();
        git2::Repository::init(&repo).unwrap();
        let outside_git = temp.path().join("outside-git");
        fs::rename(repo.join(".git"), &outside_git).unwrap();
        let outside_git = outside_git.canonicalize().unwrap();
        std::os::unix::fs::symlink(&outside_git, repo.join(".git")).unwrap();

        let gitdir_inodes = [inode_of(&outside_git), inode_of(&outside_git.join("info"))];
        let observer = access_observer(&outside_git);
        calibrate_observer(&observer, &outside_git.join("info/exclude"));
        let observer_fds = fds_watching(&gitdir_inodes);

        let project = Arc::new(PlainProject {
            files: vec![ProjectFile::new(sub.clone(), "src/main.rs")],
            root: sub,
        }) as Arc<dyn Project>;
        // Prove the watcher's own Git discovery checks ancestor `.git` entries
        // via symlink_metadata before calling `gitblob::discover`, opening
        // nothing inside `outside-git`.
        assert!(super::git_exclude_target(project.as_ref()).is_none());
        assert!(super::git_index_path(project.as_ref()).is_none());
        std::thread::sleep(Duration::from_millis(200));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "watcher Git discovery opened outside gitdir through ancestor .git symlink: {opened:?}"
        );
        // Starting the full watcher also installs zero watches on `outside-git`
        // (note: `AnalyzerOwnedPaths::new` in `bifrost-core` separately calls
        // `gitblob::discover` outside this watcher module).
        let _watcher = ProjectChangeWatcher::start(project).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            fds_watching(&gitdir_inodes),
            observer_fds,
            "nested project watched outside gitdir through ancestor .git symlink"
        );
    }

    #[test]
    #[hardwon(
        "#14789: a disappearing or symlinked Git authority must not wedge incremental delivery"
    )]
    fn disappearing_or_symlinked_git_authority_preserves_incremental_delivery() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        let root = root.canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        fs::create_dir_all(root.join(".git/info")).unwrap();
        let project = Arc::new(FilesystemProject::new(root.clone()).unwrap()) as Arc<dyn Project>;
        let mut watcher = ProjectChangeWatcher::start(Arc::clone(&project)).unwrap();

        let outside_git = temp.path().join("outside-git");
        fs::create_dir_all(outside_git.join("info")).unwrap();
        let outside_git = outside_git.canonicalize().unwrap();
        let outside_inodes = [inode_of(&outside_git), inode_of(&outside_git.join("info"))];
        let observer = access_observer(&outside_git);
        fs::write(outside_git.join("calibration.txt"), "cal\n").unwrap();
        calibrate_observer(&observer, &outside_git.join("calibration.txt"));
        let observer_fds = fds_watching(&outside_inodes);

        // Replace `.git` with a symlink out of the checkout, then trigger
        // re-arming. Re-arming must succeed (no error loop), mark a full
        // refresh + revalidation, and never watch the outside gitdir.
        fs::remove_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink(&outside_git, root.join(".git")).unwrap();
        watcher.deliver_event_for_tests(
            &project,
            Event::new(EventKind::Remove(RemoveKind::Folder)).add_path(root.join(".git")),
        );
        watcher
            .rearm_exclude_watch()
            .expect("symlinked Git authority must not fail re-arming");
        assert_eq!(
            fds_watching(&outside_inodes),
            observer_fds,
            "re-arming watched the symlinked .git target"
        );
        let delta = watcher.take_changed_files();
        assert!(delta.requires_full_refresh && delta.revalidate_listing);

        // Removing `.git` altogether also succeeds without wedging delivery.
        fs::remove_file(root.join(".git")).unwrap();
        watcher.deliver_event_for_tests(
            &project,
            Event::new(EventKind::Remove(RemoveKind::Folder)).add_path(root.join(".git")),
        );
        watcher
            .rearm_exclude_watch()
            .expect("missing Git authority must not fail re-arming");
        let _ = watcher.take_changed_files();

        // Subsequent edits in still-watched source directories still arrive.
        let edited = ProjectFile::new(root.clone(), "src/main.rs");
        fs::write(edited.abs_path(), "fn main() { let still_works = 1; }\n").unwrap();
        let delivered = wait_for_controls(&watcher, &[edited]);
        assert!(!delivered.is_empty());

        // Drain any asynchronous inotify event from removing `.git` before
        // asserting `has_pending()` stays quiet while the authority is absent.
        watcher
            .rearm_exclude_watch()
            .expect("absent Git authority re-arm must still succeed");
        let _ = watcher.take_changed_files();
        assert!(
            !watcher.has_pending(),
            "missing Git authority must not spin has_pending() while absent"
        );
        fs::create_dir_all(root.join(".git/info")).unwrap();
        assert!(
            watcher.has_pending(),
            "restored Git authority must expose pending retry to the session owner"
        );
        watcher
            .rearm_exclude_watch()
            .expect("restored real Git authority must re-arm cleanly");
        let restored = watcher.take_changed_files();
        assert!(
            restored.requires_full_refresh
                && restored.revalidate_listing
                && restored.ignore_input_changed,
            "restoring Git authority must schedule full refresh, listing, and ignore revalidation: {restored:?}"
        );
        fs::write(root.join(".git/info/exclude"), "*.tmp\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let delta = watcher.take_changed_files();
            if delta.revalidate_listing && delta.ignore_input_changed {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "restored Git authority did not resume observing .git/info/exclude"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    #[hardwon(
        "#14789: a .git gitdir or commondir pointer through a symlink must be refused before discovery"
    )]
    fn gitdir_and_commondir_pointers_through_symlinks_are_refused_before_discovery() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let temp_root = temp.path().canonicalize().unwrap();
        let outside_git = temp_root.join("outside-git");
        fs::create_dir_all(&outside_git).unwrap();
        git2::Repository::init_bare(&outside_git).unwrap();
        let link_to_git = temp_root.join("link-to-git");
        std::os::unix::fs::symlink(&outside_git, &link_to_git).unwrap();

        let gitdir_inodes = [inode_of(&outside_git), inode_of(&outside_git.join("info"))];
        let fences = fences_in(&outside_git);
        let observer = access_observer(&outside_git);
        calibrate_observer(&observer, &outside_git.join("info/exclude"));
        let observer_fds = fds_watching(&gitdir_inodes);

        // Case 1: regular `.git` file pointing `gitdir:` through a symlink.
        let repo1 = temp_root.join("repo-gitdir-link");
        fs::create_dir_all(repo1.join("src")).unwrap();
        fs::write(repo1.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(
            repo1.join(".git"),
            format!("gitdir: {}\n", link_to_git.display()),
        )
        .unwrap();
        let project1 = Arc::new(PlainProject {
            files: vec![ProjectFile::new(repo1.clone(), "src/main.rs")],
            root: repo1,
        }) as Arc<dyn Project>;
        assert_no_opens_during(
            &observer,
            &fences,
            "gitdir pointer through symlink opened outside gitdir",
            || {
                assert!(super::git_exclude_target(project1.as_ref()).is_none());
                assert!(super::git_index_path(project1.as_ref()).is_none());
            },
        );
        let _w1 = ProjectChangeWatcher::start(project1).unwrap();
        assert_eq!(
            fds_watching(&gitdir_inodes),
            observer_fds,
            "gitdir pointer through symlink registered watch on outside gitdir"
        );
        drain_opened(&observer);

        // Case 2: real worktree gitdir whose `commondir` points through a symlink.
        let wt_gitdir = temp_root.join("real-wt-gitdir");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            wt_gitdir.join("commondir"),
            format!("{}\n", link_to_git.display()),
        )
        .unwrap();
        let repo2 = temp_root.join("repo-commondir-link");
        fs::create_dir_all(repo2.join("src")).unwrap();
        fs::write(repo2.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(
            repo2.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        let project2 = Arc::new(PlainProject {
            files: vec![ProjectFile::new(repo2.clone(), "src/main.rs")],
            root: repo2,
        }) as Arc<dyn Project>;
        assert_no_opens_during(
            &observer,
            &fences,
            "commondir pointer through symlink opened outside gitdir",
            || {
                assert!(super::git_exclude_target(project2.as_ref()).is_none());
                assert!(super::git_index_path(project2.as_ref()).is_none());
            },
        );
        let _w2 = ProjectChangeWatcher::start(project2).unwrap();
        assert_eq!(
            fds_watching(&gitdir_inodes),
            observer_fds,
            "commondir pointer through symlink registered watch on outside gitdir"
        );
    }

    #[test]
    #[hardwon(
        "#14789: creating a symlinked .gitignore or .bifrostignore must refresh without reading its target"
    )]
    fn creating_symlinked_ignore_input_schedules_refresh_without_reads() {
        let fixture = escape_fixture();
        let observer = access_observer(&fixture.outside);
        calibrate_observer(&observer, &fixture.calibration);

        let watcher = ProjectChangeWatcher::accumulator_for_tests();
        for name in [".gitignore", ".bifrostignore"] {
            let link_path = fixture.root.join(name);
            std::os::unix::fs::symlink(&fixture.sentinel, &link_path).unwrap();
            watcher.deliver_event_for_tests(
                &fixture.project,
                Event::new(EventKind::Create(CreateKind::File)).add_path(link_path),
            );
            let delta = watcher.take_changed_files();
            assert!(
                delta.requires_full_refresh
                    && delta.revalidate_listing
                    && delta.ignore_input_changed,
                "creating symlinked {name} must schedule full refresh + ignore revalidation: {delta:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "handling symlinked ignore input opened its target: {opened:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14789: an empty sub/.git directory must not let Git discovery follow a parent symlink"
    )]
    fn empty_dot_git_dir_cannot_bypass_parent_git_symlink_or_pointer() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let temp_root = temp.path().canonicalize().unwrap();
        let outside_git = temp_root.join("outside-git");
        fs::create_dir_all(&outside_git).unwrap();
        git2::Repository::init_bare(&outside_git).unwrap();
        let link_to_git = temp_root.join("link-to-git");
        std::os::unix::fs::symlink(&outside_git, &link_to_git).unwrap();

        let gitdir_inodes = [inode_of(&outside_git), inode_of(&outside_git.join("info"))];
        let fences = fences_in(&outside_git);
        let observer = access_observer(&outside_git);
        calibrate_observer(&observer, &outside_git.join("info/exclude"));
        let observer_fds = fds_watching(&gitdir_inodes);

        // Case A: empty real `sub/.git/` under parent `.git -> outside_git`.
        let parent_a = temp_root.join("parent-a");
        let sub_a = parent_a.join("sub");
        fs::create_dir_all(sub_a.join("src")).unwrap();
        fs::create_dir_all(sub_a.join(".git")).unwrap();
        fs::write(sub_a.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::os::unix::fs::symlink(&outside_git, parent_a.join(".git")).unwrap();
        let project_a = Arc::new(PlainProject {
            files: vec![ProjectFile::new(sub_a.clone(), "src/main.rs")],
            root: sub_a,
        }) as Arc<dyn Project>;
        assert_no_opens_during(
            &observer,
            &fences,
            "empty sub/.git let discovery open parent symlinked .git",
            || {
                assert!(super::git_exclude_target(project_a.as_ref()).is_none());
                assert!(super::git_index_path(project_a.as_ref()).is_none());
            },
        );
        let _wa = ProjectChangeWatcher::start(project_a).unwrap();
        assert_eq!(
            fds_watching(&gitdir_inodes),
            observer_fds,
            "empty sub/.git registered watch on parent symlinked .git"
        );
        drain_opened(&observer);

        // Case B: empty real `sub/.git/` under parent `.git` regular file
        // containing `gitdir: link_to_git`.
        let parent_b = temp_root.join("parent-b");
        let sub_b = parent_b.join("sub");
        fs::create_dir_all(sub_b.join("src")).unwrap();
        fs::create_dir_all(sub_b.join(".git")).unwrap();
        fs::write(sub_b.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(
            parent_b.join(".git"),
            format!("gitdir: {}\n", link_to_git.display()),
        )
        .unwrap();
        let project_b = Arc::new(PlainProject {
            files: vec![ProjectFile::new(sub_b.clone(), "src/main.rs")],
            root: sub_b,
        }) as Arc<dyn Project>;
        assert_no_opens_during(
            &observer,
            &fences,
            "empty sub/.git let discovery open parent gitdir pointer through symlink",
            || {
                assert!(super::git_exclude_target(project_b.as_ref()).is_none());
                assert!(super::git_index_path(project_b.as_ref()).is_none());
            },
        );
        let _wb = ProjectChangeWatcher::start(project_b).unwrap();
        assert_eq!(
            fds_watching(&gitdir_inodes),
            observer_fds,
            "empty sub/.git registered watch on parent gitdir pointer target"
        );
    }

    #[test]
    #[hardwon(
        "#14789: crafted external gitdir/commondir pointers without a reciprocal worktree backlink must be refused"
    )]
    fn crafted_external_gitdir_or_commondir_without_backlink_is_refused() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let temp_root = temp.path().canonicalize().unwrap();
        let victim = temp_root.join("victim-repo");
        fs::create_dir_all(victim.join("src")).unwrap();
        fs::write(victim.join("src/main.rs"), "fn victim() {}\n").unwrap();
        let victim_repo = git2::Repository::init(&victim).unwrap();
        let mut idx = victim_repo.index().unwrap();
        idx.add_path(Path::new("src/main.rs")).unwrap();
        let tree_id = idx.write_tree().unwrap();
        let tree = victim_repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("test", "test@example.com").unwrap();
        victim_repo
            .commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])
            .unwrap();
        let victim_git = victim.join(".git");
        let victim_inodes = [inode_of(&victim_git), inode_of(&victim_git.join("info"))];
        let fences = fences_in(&victim_git);
        let observer = access_observer(&victim_git);
        calibrate_observer(&observer, &victim_git.join("info/exclude"));
        let observer_fds = fds_watching(&victim_inodes);

        // Case A: untrusted checkout `.git` file pointing to external real victim `.git`.
        let hostile_a = temp_root.join("hostile-gitdir");
        fs::create_dir_all(hostile_a.join("src")).unwrap();
        fs::write(hostile_a.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(
            hostile_a.join(".git"),
            format!("gitdir: {}\n", victim_git.display()),
        )
        .unwrap();
        let project_a = Arc::new(PlainProject {
            files: vec![ProjectFile::new(hostile_a.clone(), "src/main.rs")],
            root: hostile_a,
        }) as Arc<dyn Project>;
        assert_no_opens_during(
            &observer,
            &fences,
            "hostile external gitdir opened victim .git",
            || {
                assert!(super::git_exclude_target(project_a.as_ref()).is_none());
                assert!(super::git_index_path(project_a.as_ref()).is_none());
            },
        );
        let _wa = ProjectChangeWatcher::start(project_a).unwrap();
        assert_eq!(
            fds_watching(&victim_inodes),
            observer_fds,
            "hostile external gitdir registered watches on victim .git"
        );
        drain_opened(&observer);

        // Case B: plain checkout `.git/` dir with `.git/commondir` pointing to victim `.git`.
        let hostile_b = temp_root.join("hostile-commondir");
        fs::create_dir_all(hostile_b.join("src")).unwrap();
        fs::write(hostile_b.join("src/main.rs"), "fn main() {}\n").unwrap();
        git2::Repository::init(&hostile_b).unwrap();
        fs::write(
            hostile_b.join(".git/commondir"),
            format!("{}\n", victim_git.display()),
        )
        .unwrap();
        let project_b = Arc::new(PlainProject {
            files: vec![ProjectFile::new(hostile_b.clone(), "src/main.rs")],
            root: hostile_b,
        }) as Arc<dyn Project>;
        assert_no_opens_during(
            &observer,
            &fences,
            "hostile .git/commondir opened victim .git",
            || {
                assert!(super::git_exclude_target(project_b.as_ref()).is_none());
                assert!(super::git_index_path(project_b.as_ref()).is_none());
            },
        );
        let _wb = ProjectChangeWatcher::start(project_b).unwrap();
        assert_eq!(
            fds_watching(&victim_inodes),
            observer_fds,
            "hostile .git/commondir registered watches on victim .git"
        );

        // Positive control: a legitimate linked worktree with reciprocal backlink
        // still discovers both `commondir` and the worktree `gitdir`.
        let linked = temp_root.join("real-linked-worktree");
        victim_repo.worktree("real-wt", &linked, None).unwrap();
        let linked_project: Arc<dyn Project> =
            Arc::new(FilesystemProject::new(linked.clone()).unwrap());
        let exclude = super::git_exclude_target(linked_project.as_ref())
            .expect("legitimate linked worktree must resolve commondir exclude target");
        assert_eq!(exclude.authority_root, victim_git);
        let index = super::git_index_path(linked_project.as_ref())
            .expect("legitimate linked worktree must resolve worktree index path");
        assert_eq!(index, victim_git.join("worktrees/real-wt/index"));
    }

    #[test]
    #[hardwon(
        "#14789: internal .git/config and .git/info symlinks must never be opened during Git authority discovery"
    )]
    fn git_internal_symlinks_config_and_info_are_never_opened_at_startup() {
        struct PlainProject {
            root: PathBuf,
            files: Vec<ProjectFile>,
        }
        impl Project for PlainProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(self.files.iter().cloned().collect())
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                [Language::Rust].into_iter().collect()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(if language == Language::Rust {
                    self.files.iter().cloned().collect()
                } else {
                    BTreeSet::new()
                })
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.files
                    .iter()
                    .find(|file| file.rel_path() == rel_path)
                    .cloned()
            }
        }

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        let temp_root = temp.path().canonicalize().unwrap();
        let outside = temp_root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let secret_config = outside.join("secret-config");
        fs::write(&secret_config, "[core]\n\trepositoryformatversion = 0\n").unwrap();
        fs::write(outside.join("grafts"), "# grafts\n").unwrap();
        fs::write(outside.join("exclude"), "# exclude\n").unwrap();
        let calibration = outside.join("calibration.txt");
        fs::write(&calibration, "calibration\n").unwrap();

        let repo = temp_root.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        git2::Repository::init(&repo).unwrap();
        fs::remove_file(repo.join(".git/config")).unwrap();
        std::os::unix::fs::symlink(&secret_config, repo.join(".git/config")).unwrap();
        fs::remove_dir_all(repo.join(".git/info")).unwrap();
        std::os::unix::fs::symlink(&outside, repo.join(".git/info")).unwrap();

        let observer = access_observer(&outside);
        calibrate_observer(&observer, &calibration);

        let project = Arc::new(PlainProject {
            files: vec![ProjectFile::new(repo.clone(), "src/main.rs")],
            root: repo.clone(),
        }) as Arc<dyn Project>;
        // Call the watcher's Git authority helpers directly (without
        // `FilesystemProject::new`'s `bifrost-core` repository discovery) and
        // assert ZERO opens on `outside/secret-config`, `outside/grafts`, or
        // `outside/exclude`.
        let exclude = super::git_exclude_target(project.as_ref())
            .expect("real .git dir still resolves exclude target bounded to .git");
        assert_eq!(exclude.authority_root, repo.join(".git"));
        assert_eq!(
            super::existing_bounded_watch_directory(
                &repo,
                &exclude.authority_root,
                &exclude.watch_target
            )
            .unwrap(),
            repo.join(".git")
        );
        let index = super::git_index_path(project.as_ref())
            .expect("real .git dir still resolves index path");
        assert_eq!(index, repo.join(".git/index"));
        std::thread::sleep(Duration::from_millis(300));
        let opened = drain_opened(&observer);
        assert!(
            opened.is_empty(),
            "watcher Git discovery opened internal .git/config or .git/info symlink targets: {opened:?}"
        );
    }

    /// A project whose root is reached through a symlinked ancestor, the Unix
    /// shape of a mounted-folder volume above a canonical checkout. `repo_a`
    /// and `repo_b` live under two real parents, `link-parent` points at the
    /// first, and the project root is `link-parent/repo`.
    struct HostAncestorFixture {
        _ignore_home: crate::test_ignore_home::IsolatedIgnoreHome,
        temp: TempDir,
        link_parent: PathBuf,
        root: PathBuf,
        project: Arc<dyn Project>,
    }

    fn host_ancestor_fixture() -> HostAncestorFixture {
        let ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = fixture_tempdir();
        for parent in ["real-parent-a", "real-parent-b"] {
            let repo = temp.path().join(parent).join("repo");
            fs::create_dir_all(repo.join("src")).unwrap();
            fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
            git2::Repository::init(&repo).unwrap();
        }
        let link_parent = temp.path().join("link-parent");
        std::os::unix::fs::symlink(
            temp.path().join("real-parent-a").canonicalize().unwrap(),
            &link_parent,
        )
        .unwrap();
        let root = link_parent.join("repo");
        let project = Arc::new(TestProject::new(&root, Language::Rust)) as Arc<dyn Project>;
        HostAncestorFixture {
            _ignore_home: ignore_home,
            temp,
            link_parent,
            root,
            project,
        }
    }

    #[test]
    #[hardwon(
        "#15989: a project root under a symlinked or mounted host ancestor was refused at watcher start"
    )]
    fn symlinked_project_root_ancestor_is_accepted() {
        let fixture = host_ancestor_fixture();
        let watcher =
            ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&fixture.project)).unwrap();
        drop(ProjectChangeWatcher::start(Arc::clone(&fixture.project)).unwrap());

        // The primary Git authority under the root is still discovered.
        let exclude = super::git_exclude_target(fixture.project.as_ref())
            .expect("the primary .git under a host ancestor must resolve");
        assert_eq!(exclude.authority_root, fixture.root.join(".git"));
        assert_eq!(
            super::git_index_path(fixture.project.as_ref()).unwrap(),
            fixture.root.join(".git/index")
        );

        let edited = ProjectFile::new(fixture.root.clone(), "src/main.rs");
        fs::write(edited.abs_path(), "fn main() { let edited = 1; }\n").unwrap();
        let mut delivered = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !delivered.contains(&edited) {
            watcher.poll_once_for_tests();
            delivered.extend(watcher.take_changed_files().files);
            assert!(
                Instant::now() < deadline,
                "an edit under a symlinked host ancestor was not delivered"
            );
        }
    }

    #[test]
    fn repointed_host_ancestor_reports_root_replaced() {
        let fixture = host_ancestor_fixture();
        let mut watcher =
            ProjectChangeWatcher::start_unpolled_for_tests(Arc::clone(&fixture.project)).unwrap();
        watcher.take_changed_files();
        assert!(!watcher.has_pending());

        // The same-named root now lives in another directory.
        fs::remove_file(&fixture.link_parent).unwrap();
        std::os::unix::fs::symlink(
            fixture
                .temp
                .path()
                .join("real-parent-b")
                .canonicalize()
                .unwrap(),
            &fixture.link_parent,
        )
        .unwrap();

        assert!(watcher.root_replaced());
        assert!(watcher.has_pending(), "a replaced root must reach delivery");
        let error = watcher.rearm_exclude_watch().unwrap_err();
        assert!(
            error.contains("was replaced after it was opened"),
            "{error}"
        );
        assert!(watcher.take_changed_files().is_empty());

        // Restoring the original directory verifies again: the anchor is the
        // directory, not the path.
        fs::remove_file(&fixture.link_parent).unwrap();
        std::os::unix::fs::symlink(
            fixture
                .temp
                .path()
                .join("real-parent-a")
                .canonicalize()
                .unwrap(),
            &fixture.link_parent,
        )
        .unwrap();
        assert!(!watcher.root_replaced());
        assert_recovery_queues_one_full_refresh(&mut watcher);
    }

    /// After a replaced root verifies again, changes made while it was swapped
    /// away went unobserved: one full refresh is owed, exactly once.
    fn assert_recovery_queues_one_full_refresh(watcher: &mut ProjectChangeWatcher) {
        assert!(
            watcher.has_pending(),
            "the recovery must reach delivery even though the root verifies again"
        );
        watcher.rearm_exclude_watch().unwrap();
        let delta = watcher.take_changed_files();
        assert!(
            delta.requires_full_refresh && delta.revalidate_listing && delta.ignore_input_changed,
            "{delta:?}"
        );
        assert!(!watcher.has_pending());
        watcher.rearm_exclude_watch().unwrap();
        assert!(watcher.take_changed_files().is_empty());
    }

    #[test]
    fn recreated_project_root_reports_root_replaced() {
        let fixture = host_ancestor_fixture();
        let mut watcher =
            ProjectChangeWatcher::start_unpolled_for_tests(Arc::clone(&fixture.project)).unwrap();
        watcher.take_changed_files();
        assert!(!watcher.has_pending());

        // Keep the original directory alive so its inode cannot be reused.
        let moved = fixture.temp.path().join("moved-repo");
        fs::rename(&fixture.root, &moved).unwrap();
        fs::create_dir_all(fixture.root.join("src")).unwrap();

        assert!(watcher.root_replaced());
        assert!(
            watcher.has_pending(),
            "a recreated root must reach delivery"
        );
        assert!(watcher.rearm_exclude_watch().is_err());

        fs::remove_dir_all(&fixture.root).unwrap();
        fs::rename(&moved, &fixture.root).unwrap();
        assert!(!watcher.root_replaced());
        assert_recovery_queues_one_full_refresh(&mut watcher);
    }
}

/// The Windows shape of #15989: a junction (reparse tag MOUNT_POINT) above or
/// inside the checkout. Kept apart from `symlink_containment_tests`, which
/// observes inotify and builds on Linux only.
#[cfg(all(test, windows))]
mod windows_junction_tests {
    use super::{ContainedPathState, ProjectChangeWatcher};
    use crate::analyzer::{Language, TestProject};
    use crate::{Project, ProjectFile};
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J {link:?} {target:?} failed");
    }

    fn repo_under(parent: &Path) {
        let repo = parent.join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
        git2::Repository::init(&repo).unwrap();
    }

    #[test]
    #[hardwon(
        "#15989: a project root under a symlinked or mounted host ancestor was refused at watcher start"
    )]
    fn project_root_under_a_junction_ancestor_is_accepted() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let real_parent = temp.path().join("real-parent");
        repo_under(&real_parent);
        let link_parent = temp.path().join("link-parent");
        junction(&link_parent, &real_parent);
        let root = link_parent.join("repo");
        let project = Arc::new(TestProject::new(&root, Language::Rust)) as Arc<dyn Project>;
        let watcher = ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&project)).unwrap();
        assert_eq!(
            super::git_exclude_target(project.as_ref())
                .unwrap()
                .authority_root,
            root.join(".git")
        );

        let edited = ProjectFile::new(root.clone(), "src/main.rs");
        fs::write(edited.abs_path(), "fn main() { let edited = 1; }\n").unwrap();
        let mut delivered = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !delivered.contains(&edited) {
            watcher.poll_once_for_tests();
            delivered.extend(watcher.take_changed_files().files);
            assert!(
                Instant::now() < deadline,
                "an edit under a junction host ancestor was not delivered"
            );
        }
    }

    #[test]
    fn junction_inside_the_checkout_is_still_refused() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("lib.rs"), "fn outside() {}\n").unwrap();
        // Join per component: `cmd` reads the `/` in `src/link` as a switch.
        junction(&root.join("src").join("link"), &outside);

        assert_eq!(
            super::classify_contained_path(&root, &root.join("src/link/lib.rs")),
            ContainedPathState::SymlinkAncestor
        );
        assert!(!super::is_relative_contained_real_directory(
            &root,
            &root.join("src/link")
        ));
    }

    #[test]
    fn repointed_junction_ancestor_reports_root_replaced() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        for parent in ["real-parent-a", "real-parent-b"] {
            repo_under(&temp.path().join(parent));
        }
        let link_parent = temp.path().join("link-parent");
        junction(&link_parent, &temp.path().join("real-parent-a"));
        let root = link_parent.join("repo");
        let project = Arc::new(TestProject::new(&root, Language::Rust)) as Arc<dyn Project>;
        let mut watcher =
            ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&project)).unwrap();
        watcher.take_changed_files();
        assert!(!watcher.has_pending());

        fs::remove_dir(&link_parent).unwrap();
        junction(&link_parent, &temp.path().join("real-parent-b"));

        assert!(watcher.root_replaced());
        assert!(watcher.has_pending());
        assert!(watcher.rearm_exclude_watch().is_err());

        fs::remove_dir(&link_parent).unwrap();
        junction(&link_parent, &temp.path().join("real-parent-a"));
        assert!(!watcher.root_replaced());
        assert!(watcher.has_pending());
        watcher.rearm_exclude_watch().unwrap();
        assert!(watcher.take_changed_files().requires_full_refresh);
    }

    #[test]
    fn root_replaced_by_a_junction_is_refused_by_the_starter() {
        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = TempDir::new().unwrap();
        repo_under(temp.path());
        let root = temp.path().join("repo");
        let project = Arc::new(TestProject::new(&root, Language::Rust)) as Arc<dyn Project>;
        let watcher = ProjectChangeWatcher::start_polling_for_tests(Arc::clone(&project)).unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();

        fs::rename(&root, temp.path().join("moved-repo")).unwrap();
        junction(&root, &outside);

        assert!(watcher.root_replaced());
        assert!(ProjectChangeWatcher::start_polling_for_tests(project).is_err());
    }
}

/// Operation-sequence properties for the change accumulator.
///
/// `PendingChanges` is meant to be a commutative, idempotent monoid over
/// (file set, full-refresh flag): set union on the files, sticky OR on the
/// flag, and `take_changed_files` is its only drain. Everything the watcher
/// does between a raw `notify::Event` and that pair -- the `.git` split that
/// broke the #1848 feedback loop, ignore-input delivery, the
/// internal-state exemption, the refresh fallback for paths the incremental
/// update cannot name -- must preserve that algebra no matter what order the
/// operating system delivers events in, or how often it repeats one.
///
/// The example-based tests above pin single events. These pin sequences: the
/// properties generate an event script over the alphabet of path shapes the
/// watcher classifies, then compare drains across permutation, duplication,
/// and splitting.
///
/// Events are fed to the real `handle_event` synchronously against a real
/// `FilesystemProject` over a temporary tree, and drained through the real
/// `take_changed_files`. The watcher backend is a `PollWatcher` that watches
/// no path at all, so the only events the accumulator ever sees are the
/// generated ones: no watcher thread, no sleeps, no filesystem race. The tree
/// is never mutated during a case, which is what makes classification a pure
/// function of the path shape and the permutation property meaningful.
#[cfg(test)]
mod pending_changes_properties {
    use super::tests::project_with_files;
    use super::{AnalyzerOwnedPaths, ChangeDelta, ProjectChangeWatcher, handle_event};
    use crate::{Project, ProjectFile};
    use notify::event::{AccessKind, CreateKind, DataChange, ModifyKind, RemoveKind, RenameMode};
    use notify::{Event, EventKind};
    use proptest::prelude::*;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Cases per property. Classifying a tracked path costs two whole-workspace
    /// walks (`is_bifrostignored` and `is_gitignored` each read the listing),
    /// so the module's cost is dominated by real filesystem work rather than by
    /// generation. This count keeps all five properties inside a few seconds;
    /// `PROPTEST_CASES` raises it for a deliberate stress run.
    const CASES: u32 = 64;

    /// `ProptestConfig::with_cases` would pin the count and silently ignore
    /// `PROPTEST_CASES`, so the documented stress knob is honoured explicitly:
    /// the default is the cheap count above, and an operator asking for more
    /// gets exactly what they asked for.
    fn config() -> ProptestConfig {
        let mut config = ProptestConfig::default();
        if std::env::var_os("PROPTEST_CASES").is_none() {
            config.cases = CASES;
        }
        config
    }
    /// Events per generated script. Long enough that permutation, duplication
    /// and stickiness have something to say, short enough that a shrunk
    /// counterexample stays readable.
    const MAX_EVENTS: usize = 6;

    /// Tracked source files: present on disk, present in the workspace
    /// listing, so each one classifies as an incremental project file.
    const SOURCE_RELATIVE_PATHS: [&str; 3] = ["src/main.rs", "src/lib.rs", "tests/it.rs"];
    /// Tracked configuration: `.bifrost` project input that is *not* generated
    /// state, plus a dotted directory that merely starts with `.git`.
    const CONFIG_RELATIVE_PATHS: [&str; 3] = [
        ".bifrost/suppressions.json",
        ".bifrost/policies/example.rqlp",
        ".github/workflows/ci.yml",
    ];
    /// Analyzer-owned SQLite state, in both the current and the legacy layout.
    const INTERNAL_STATE_RELATIVE_PATHS: [&str; 3] = [
        ".bifrost/cache/bifrost_cache.db",
        ".bifrost/cache/bifrost_cache.db-wal",
        ".bifrost/bifrost_cache.db-wal",
    ];
    /// `.bifrostignore` at the root and nested: the watcher matches on the
    /// file name alone, so neither has to exist for the event to be real.
    const BIFROST_IGNORE_RELATIVE_PATHS: [&str; 2] = [".bifrostignore", "src/.bifrostignore"];
    /// Git bookkeeping the analyzer never reads (issue #1848).
    const GIT_CHURN_RELATIVE_PATHS: [&str; 4] = [
        ".git",
        ".git/index.lock",
        ".git/objects/ab/cdef",
        ".git/logs/HEAD",
    ];
    /// Git state that moves which blobs are live and which paths are tracked.
    const GIT_REF_STATE_RELATIVE_PATHS: [&str; 5] = [
        ".git/HEAD",
        ".git/ORIG_HEAD",
        ".git/MERGE_HEAD",
        ".git/packed-refs",
        ".git/refs/heads/main",
    ];
    /// Directory-level events, including the project root itself (the empty
    /// relative path).
    const DIRECTORY_RELATIVE_PATHS: [&str; 3] = ["", "src", "tests"];
    const OUTSIDE_ROOT_FILE_NAME: &str = "outside-the-workspace.rs";

    /// Everything the fixture materializes on disk. `.bifrostignore` and the
    /// `.git` shapes are deliberately absent: the watcher decides both by path
    /// alone, and creating a real `.git` here would turn the temporary tree
    /// into a repository and change what the workspace listing reports.
    fn fixture_relative_paths() -> Vec<&'static str> {
        SOURCE_RELATIVE_PATHS
            .iter()
            .chain(CONFIG_RELATIVE_PATHS.iter())
            .chain(INTERNAL_STATE_RELATIVE_PATHS.iter())
            .copied()
            .collect()
    }

    /// A real `ProjectChangeWatcher` whose backend watches nothing, so
    /// `take_changed_files` under test is the shipped drain while the pending
    /// state receives only the events a property feeds it.
    fn accumulator() -> ProjectChangeWatcher {
        ProjectChangeWatcher::accumulator_for_tests()
    }

    /// The path shapes the watcher classifies differently from one another.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Target {
        Source(usize),
        Config(usize),
        InternalState(usize),
        BifrostIgnore(usize),
        GitChurn(usize),
        GitRefState(usize),
        Directory(usize),
        OutsideRoot,
    }

    impl Target {
        fn abs_path(self, root: &Path) -> PathBuf {
            match self {
                Self::Source(index) => root.join(SOURCE_RELATIVE_PATHS[index]),
                Self::Config(index) => root.join(CONFIG_RELATIVE_PATHS[index]),
                Self::InternalState(index) => root.join(INTERNAL_STATE_RELATIVE_PATHS[index]),
                Self::BifrostIgnore(index) => root.join(BIFROST_IGNORE_RELATIVE_PATHS[index]),
                Self::GitChurn(index) => root.join(GIT_CHURN_RELATIVE_PATHS[index]),
                Self::GitRefState(index) => root.join(GIT_REF_STATE_RELATIVE_PATHS[index]),
                Self::Directory(index) => {
                    let relative = DIRECTORY_RELATIVE_PATHS[index];
                    if relative.is_empty() {
                        root.to_path_buf()
                    } else {
                        root.join(relative)
                    }
                }
                Self::OutsideRoot => root
                    .parent()
                    .expect("a temporary project root has a parent")
                    .join(OUTSIDE_ROOT_FILE_NAME),
            }
        }

        /// The project file this shape contributes to an incremental delta.
        fn project_file(self, root: &Path) -> Option<ProjectFile> {
            match self {
                Self::Source(index) => Some(ProjectFile::new(
                    root.to_path_buf(),
                    SOURCE_RELATIVE_PATHS[index],
                )),
                Self::BifrostIgnore(index) => Some(ProjectFile::new(
                    root.to_path_buf(),
                    BIFROST_IGNORE_RELATIVE_PATHS[index],
                )),
                Self::Config(index) => Some(ProjectFile::new(
                    root.to_path_buf(),
                    CONFIG_RELATIVE_PATHS[index],
                )),
                _ => None,
            }
        }
    }

    /// The `notify` event kinds the watcher distinguishes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EventShape {
        CreateFile,
        CreateFolder,
        ModifyAny,
        ModifyData,
        ModifyName,
        RemoveFile,
        RemoveFolder,
        AccessAny,
        Any,
        Other,
    }

    impl EventShape {
        fn to_kind(self) -> EventKind {
            match self {
                Self::CreateFile => EventKind::Create(CreateKind::File),
                Self::CreateFolder => EventKind::Create(CreateKind::Folder),
                Self::ModifyAny => EventKind::Modify(ModifyKind::Any),
                Self::ModifyData => EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                Self::ModifyName => EventKind::Modify(ModifyKind::Name(RenameMode::Any)),
                Self::RemoveFile => EventKind::Remove(RemoveKind::File),
                Self::RemoveFolder => EventKind::Remove(RemoveKind::Folder),
                Self::AccessAny => EventKind::Access(AccessKind::Any),
                Self::Any => EventKind::Any,
                Self::Other => EventKind::Other,
            }
        }

        /// Contract: reads never change anything, so the watcher drops them
        /// before it looks at a single path.
        fn is_read_only(self) -> bool {
            matches!(self, Self::AccessAny)
        }

        /// Contract: an event kind that can invalidate more than the paths it
        /// names, so a path the incremental update cannot represent forces a
        /// whole-workspace refresh. Creations name exactly what they created;
        /// modifications, removals and the unspecified kinds do not.
        fn can_invalidate_beyond_its_paths(self) -> bool {
            match self {
                Self::CreateFile | Self::CreateFolder | Self::AccessAny => false,
                Self::ModifyAny
                | Self::ModifyData
                | Self::ModifyName
                | Self::RemoveFile
                | Self::RemoveFolder
                | Self::Any
                | Self::Other => true,
            }
        }
    }

    /// One generated operation: a `notify` event carrying zero or more of the
    /// classified path shapes. Zero paths is the backend's "I lost track,
    /// rescan" report.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct GeneratedEvent {
        shape: EventShape,
        targets: Vec<Target>,
    }

    impl GeneratedEvent {
        fn to_notify_event(&self, root: &Path) -> Event {
            let mut event = Event::new(self.shape.to_kind());
            for target in &self.targets {
                event = event.add_path(target.abs_path(root));
            }
            event
        }
    }

    /// One step of a generated script: the event plus the two knobs the
    /// properties use to derive a second delivery of the same operations --
    /// a sort key that produces a permutation, and a flag that repeats the
    /// event where a coalescing backend would.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ScriptStep {
        event: GeneratedEvent,
        order_key: u16,
        repeated: bool,
    }

    fn event_shape() -> impl Strategy<Value = EventShape> {
        prop_oneof![
            Just(EventShape::CreateFile),
            Just(EventShape::CreateFolder),
            Just(EventShape::ModifyAny),
            Just(EventShape::ModifyData),
            Just(EventShape::ModifyName),
            Just(EventShape::RemoveFile),
            Just(EventShape::RemoveFolder),
            Just(EventShape::AccessAny),
            Just(EventShape::Any),
            Just(EventShape::Other),
        ]
    }

    /// Weighted so that ordinary tracked churn dominates: every shape that
    /// forces a full refresh is a sequence absorber, and an alphabet made
    /// mostly of absorbers would stop exercising the incremental file set.
    fn target() -> impl Strategy<Value = Target> {
        prop_oneof![
            6 => (0..SOURCE_RELATIVE_PATHS.len()).prop_map(Target::Source),
            4 => (0..CONFIG_RELATIVE_PATHS.len()).prop_map(Target::Config),
            3 => (0..INTERNAL_STATE_RELATIVE_PATHS.len()).prop_map(Target::InternalState),
            3 => (0..GIT_CHURN_RELATIVE_PATHS.len()).prop_map(Target::GitChurn),
            2 => (0..GIT_REF_STATE_RELATIVE_PATHS.len()).prop_map(Target::GitRefState),
            1 => (0..BIFROST_IGNORE_RELATIVE_PATHS.len()).prop_map(Target::BifrostIgnore),
            1 => (0..DIRECTORY_RELATIVE_PATHS.len()).prop_map(Target::Directory),
            1 => Just(Target::OutsideRoot),
        ]
    }

    fn generated_event() -> impl Strategy<Value = GeneratedEvent> {
        (
            event_shape(),
            prop_oneof![
                9 => prop::collection::vec(target(), 1..=2),
                1 => Just(Vec::new()),
            ],
        )
            .prop_map(|(shape, targets)| GeneratedEvent { shape, targets })
    }

    fn event_script() -> impl Strategy<Value = Vec<ScriptStep>> {
        prop::collection::vec(
            (generated_event(), any::<u16>(), any::<bool>()).prop_map(
                |(event, order_key, repeated)| ScriptStep {
                    event,
                    order_key,
                    repeated,
                },
            ),
            0..=MAX_EVENTS,
        )
    }

    fn script_events(script: &[ScriptStep]) -> Vec<GeneratedEvent> {
        script.iter().map(|step| step.event.clone()).collect()
    }

    /// The same operations in a generated order. Sorting by the generated key
    /// (ties broken by position, so the result is deterministic) reaches every
    /// permutation the shrinker can then simplify toward the identity one.
    fn permuted_events(script: &[ScriptStep]) -> Vec<GeneratedEvent> {
        let mut order: Vec<(u16, usize)> = script
            .iter()
            .enumerate()
            .map(|(index, step)| (step.order_key, index))
            .collect();
        order.sort_unstable();
        order
            .into_iter()
            .map(|(_, index)| script[index].event.clone())
            .collect()
    }

    /// The same operations with a generated subsequence delivered twice, back
    /// to back, the way a backend that fails to coalesce repeats them.
    fn repeated_events(script: &[ScriptStep]) -> Vec<GeneratedEvent> {
        let mut events = Vec::with_capacity(script.len() * 2);
        for step in script {
            events.push(step.event.clone());
            if step.repeated {
                events.push(step.event.clone());
            }
        }
        events
    }

    fn apply(
        project: &Arc<dyn Project>,
        watcher: &ProjectChangeWatcher,
        events: &[GeneratedEvent],
    ) {
        let owned_paths = AnalyzerOwnedPaths::new(project.root());
        for event in events {
            handle_event(
                project,
                &owned_paths,
                &watcher.pending,
                event.to_notify_event(project.root()),
            );
        }
    }

    /// The accumulator's intended value: a file set and a sticky flag.
    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    struct ModelDelta {
        files: BTreeSet<ProjectFile>,
        requires_full_refresh: bool,
    }

    impl ModelDelta {
        /// The watcher's contract, restated over the generated alphabet.
        ///
        /// This is written from what each path shape *means* rather than by
        /// calling `classify_project_path`, `git_internal_disposition`,
        /// `is_internal_state_path` or `triggers_refresh_fallback`: a model
        /// built on those helpers would agree with the implementation by
        /// construction and could only ever catch accumulation bugs. The one
        /// place the model cannot be independent is the ignore state, and it
        /// does not have to be: the fixture has no `.bifrostignore` file and
        /// no repository, so nothing under the root is git- or
        /// Bifrost-ignored and both probes are constant here.
        fn apply(&mut self, root: &Path, event: &GeneratedEvent) {
            if event.shape.is_read_only() {
                return;
            }
            // A pathless report means the backend cannot say what changed.
            if event.targets.is_empty() {
                self.requires_full_refresh = true;
                return;
            }

            // `.git` internals are never project files. Ref state still
            // reaches the refresh decision because HEAD movement changes
            // tracked membership; the rest is pure churn and costs nothing.
            let mut git_ref_state_changed = false;
            let mut remaining = Vec::with_capacity(event.targets.len());
            for target in &event.targets {
                match target {
                    Target::GitRefState(_) => git_ref_state_changed = true,
                    Target::GitChurn(_) => {}
                    other => remaining.push(*other),
                }
            }
            if git_ref_state_changed && event.shape.can_invalidate_beyond_its_paths() {
                self.requires_full_refresh = true;
            }
            if remaining.is_empty() {
                return;
            }

            let mut saw_unrepresentable_path = false;
            for target in remaining {
                match target {
                    Target::Source(_) | Target::Config(_) | Target::BifrostIgnore(_) => {
                        self.files.insert(
                            target
                                .project_file(root)
                                .expect("tracked shapes name a project file"),
                        );
                    }
                    // Generated analyzer state follows every analyzed change
                    // and is never itself an input.
                    Target::InternalState(_) => {}
                    // A directory, the root itself, and anything outside the
                    // root are all paths an incremental update cannot name.
                    Target::Directory(_) | Target::OutsideRoot => saw_unrepresentable_path = true,
                    Target::GitChurn(_) | Target::GitRefState(_) => {
                        unreachable!("handled above: {target:?}")
                    }
                }
            }
            if saw_unrepresentable_path && event.shape.can_invalidate_beyond_its_paths() {
                self.requires_full_refresh = true;
            }
        }

        fn fold(root: &Path, events: &[GeneratedEvent]) -> Self {
            let mut model = Self::default();
            for event in events {
                model.apply(root, event);
            }
            model
        }
    }

    fn as_model(delta: &ChangeDelta) -> ModelDelta {
        ModelDelta {
            files: delta.files.iter().cloned().collect(),
            requires_full_refresh: delta.requires_full_refresh,
        }
    }

    /// Property 1. The accumulator is a commutative monoid: the operating
    /// system's delivery order is not part of the answer. This is the property
    /// the `.git` split has to preserve -- a filter that ran only on the first
    /// event of a batch, or that let one path's decision depend on an earlier
    /// path's, would show up here and nowhere in the single-event tests.
    #[test]
    fn accumulating_an_event_sequence_is_order_independent() {
        let (_temp, project) = project_with_files(&fixture_relative_paths());
        let watcher = accumulator();
        // Both deliveries agreeing proves nothing if the second is never a
        // different order, so the run has to have reordered something.
        let reordered_a_sequence = AtomicBool::new(false);

        proptest!(config(), |(script in event_script())| {
            let events = script_events(&script);
            let shuffled = permuted_events(&script);
            if shuffled != events {
                reordered_a_sequence.store(true, Ordering::Relaxed);
            }

            apply(&project, &watcher, &events);
            let in_order = watcher.take_changed_files();
            apply(&project, &watcher, &shuffled);
            let permuted = watcher.take_changed_files();

            prop_assert_eq!(
                in_order,
                permuted,
                "delivery order changed the delta for {:?}",
                script
            );
        });

        assert!(
            reordered_a_sequence.load(Ordering::Relaxed),
            "the generator never produced a reordered delivery"
        );
    }

    /// Property 2. The accumulator is idempotent: a backend that repeats an
    /// event -- every inotify batch that fans one write out into several, and
    /// the poll backend's re-report of an unchanged file -- adds nothing.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn repeating_events_does_not_change_the_delta() {
        let (_temp, project) = project_with_files(&fixture_relative_paths());
        let watcher = accumulator();
        let repeated_a_sequence = AtomicBool::new(false);

        proptest!(config(), |(script in event_script())| {
            let events = script_events(&script);
            let repeated = repeated_events(&script);
            if repeated != events {
                repeated_a_sequence.store(true, Ordering::Relaxed);
            }

            apply(&project, &watcher, &events);
            let once = watcher.take_changed_files();
            apply(&project, &watcher, &repeated);
            let twice = watcher.take_changed_files();

            prop_assert_eq!(once, twice, "repeated delivery changed the delta for {:?}", script);
        });

        assert!(
            repeated_a_sequence.load(Ordering::Relaxed),
            "the generator never produced a repeated delivery"
        );
    }

    /// Property 4. The drained delta equals an independent fold of the same
    /// sequence: union of the project files each event names, OR of the
    /// refresh decisions.
    #[test]
    fn the_drained_delta_matches_an_independent_fold() {
        let (_temp, project) = project_with_files(&fixture_relative_paths());
        let watcher = accumulator();

        proptest!(config(), |(script in event_script())| {
            let events = script_events(&script);
            let expected = ModelDelta::fold(project.root(), &events);

            apply(&project, &watcher, &events);
            let delta = watcher.take_changed_files();

            prop_assert_eq!(
                as_model(&delta),
                expected,
                "the accumulator disagreed with the contract for {:?}",
                script
            );
        });
    }

    /// Property 5. The drain is a reset, not a peek: it leaves no residue, so
    /// draining in the middle of a sequence splits the fold instead of
    /// duplicating or dropping part of it.
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn draining_resets_the_accumulator() {
        let (_temp, project) = project_with_files(&fixture_relative_paths());
        let watcher = accumulator();

        proptest!(
            config(),
            |(script in event_script(), split in any::<prop::sample::Index>())| {
                let events = script_events(&script);
                apply(&project, &watcher, &events);
                let peek = watcher.pending_delta();
                prop_assert_eq!(watcher.pending_delta(), peek.clone());
                let first = watcher.take_changed_files();
                prop_assert_eq!(peek, first.clone());

                prop_assert!(!watcher.has_pending(), "residue after a drain of {:?}", script);
                apply(&project, &watcher, &[]);
                prop_assert_eq!(
                    watcher.take_changed_files(),
                    ChangeDelta::default(),
                    "a second drain reported a change for {:?}",
                    script
                );

                // The same sequence, drained in two halves, must partition the
                // single drain: nothing accumulated twice, nothing lost.
                let boundary = split.index(events.len() + 1);
                let (head, tail) = events.split_at(boundary);
                apply(&project, &watcher, head);
                let head_delta = watcher.take_changed_files();
                apply(&project, &watcher, tail);
                let tail_delta = watcher.take_changed_files();

                let mut union = head_delta.files;
                union.extend(tail_delta.files);
                prop_assert_eq!(
                    union,
                    first.files,
                    "a split drain lost or invented files for {:?}",
                    script
                );
                prop_assert_eq!(
                    head_delta.requires_full_refresh || tail_delta.requires_full_refresh,
                    first.requires_full_refresh,
                    "a split drain changed the refresh decision for {:?}",
                    script
                );
            }
        );
    }

    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    #[test]
    fn full_refresh_is_the_sticky_or_of_the_sequence() {
        let (_temp, project) = project_with_files(&fixture_relative_paths());
        let watcher = accumulator();

        proptest!(config(), |(script in event_script())| {
            let events = script_events(&script);

            let mut any_alone = false;
            for event in &events {
                apply(&project, &watcher, std::slice::from_ref(event));
                any_alone |= watcher.take_changed_files().requires_full_refresh;
            }

            let mut previously_set = false;
            for event in &events {
                apply(&project, &watcher, std::slice::from_ref(event));
                let now_set = watcher
                    .pending
                    .lock()
                    .expect("project watcher pending state poisoned")
                    .requires_full_refresh;
                prop_assert!(
                    now_set || !previously_set,
                    "a later event cleared the full-refresh flag in {:?}",
                    script
                );
                previously_set = now_set;
            }

            let delta = watcher.take_changed_files();
            prop_assert_eq!(
                delta.requires_full_refresh,
                previously_set,
                "the drain disagreed with the accumulated flag for {:?}",
                script
            );
            prop_assert_eq!(
                delta.requires_full_refresh,
                any_alone,
                "the sequence flag is not the OR of the individual events for {:?}",
                script
            );
        });
    }
}
