//! Type-erased project read capability. Only analysis constructs recorders.
use super::ProjectFile;
use super::project::Project;
use std::cell::{Cell, RefCell};
use std::io;
use std::sync::{Arc, RwLock};

#[derive(Clone, Copy)]
pub enum ProjectRead<'a> {
    Listing,
    Inventory,
    AnalyzerLanguages {
        languages: &'a std::collections::BTreeSet<super::Language>,
    },
    IgnoreRules,
    GitIgnore {
        rel_path: &'a std::path::Path,
    },
    OverlayMembership {
        rel_path: &'a std::path::Path,
    },
    Directory {
        rel_path: &'a std::path::Path,
    },
    Path {
        rel_path: &'a std::path::Path,
    },
    AbsolutePath {
        abs_path: &'a std::path::Path,
    },
    Overlays,
    Content {
        file: &'a ProjectFile,
        blob: Option<git2::Oid>,
    },
    Unattributed,
}

/// Certificates produced by the getter, never by the recorder.
/// Listing caches retain only the scalar fields; overlay Arcs live for one call.
#[derive(Clone, Debug, Default)]
pub struct ProjectReadReceipt {
    pub incomplete: Option<super::project::IgnoreObservationError>,
    pub listing: Option<[u8; 32]>,
    pub inventory: Option<[u8; 32]>,
    pub ignore_rules: Option<[u8; 32]>,
    pub directory: Option<bool>,
    pub path_kind: Option<WorkspacePathKind>,
    pub observed_path: Option<std::path::PathBuf>,
    pub overlay_membership: Option<bool>,
    pub path_overlay_membership: Option<bool>,
    pub overlays: Option<Option<Arc<super::project::WorkspaceOverlayContent>>>,
    pub git_ignore_presence_only: bool,
}

/// Hash the actual configured/discovered set, independent of enum order.
pub fn workspace_analyzer_languages_digest(
    languages: &std::collections::BTreeSet<super::Language>,
) -> [u8; 32] {
    let mut labels = languages
        .iter()
        .map(|language| language.config_label())
        .collect::<Vec<_>>();
    labels.sort_unstable();
    let mut hash =
        super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-analyzer-languages:v1");
    hash.sequence("languages", &labels, |hash, language| {
        hash.field("language", language.as_bytes())
    });
    hash.finish()
}

/// The physical kind of a workspace path, resolved beneath the workspace
/// root: links that stay inside are followed, and a path that would leave the
/// workspace is `Refused` (see [`crate::contained_read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspacePathKind {
    Absent,
    File,
    Directory,
    Other,
    Refused,
}

pub fn workspace_path_kind(
    root: &std::path::Path,
    rel_path: &std::path::Path,
) -> WorkspacePathKind {
    match crate::contained_read::metadata(root, rel_path) {
        Ok(metadata) if metadata.is_file() => WorkspacePathKind::File,
        Ok(metadata) if metadata.is_dir() => WorkspacePathKind::Directory,
        Ok(_) => WorkspacePathKind::Other,
        Err(error) if crate::contained_read::refusal(&error).is_some() => {
            WorkspacePathKind::Refused
        }
        Err(_) => WorkspacePathKind::Absent,
    }
}

pub fn observed_path_kind_digest(kind: WorkspacePathKind) -> [u8; 32] {
    let kind = match kind {
        WorkspacePathKind::Absent => "absent",
        WorkspacePathKind::File => "file",
        WorkspacePathKind::Directory => "directory",
        WorkspacePathKind::Other => "other",
        WorkspacePathKind::Refused => "refused",
    };
    let mut hash = super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-path-kind:v1");
    hash.field("kind", kind.as_bytes());
    hash.finish()
}

thread_local! {
    static READ_RECEIPT: RefCell<ProjectReadReceipt> = RefCell::new(ProjectReadReceipt::default());
    static BUILDING_RECEIPT: Cell<bool> = const { Cell::new(false) };
    static RECEIPT_TAPS: RefCell<Vec<ReceiptTap>> = const { RefCell::new(Vec::new()) };
}

/// A completed inventory's source inputs, independent of the source's lifetime.
/// Other receipt fields do not participate in Inventory attribution.
#[derive(Clone, Debug)]
pub struct InventoryReadReceipt {
    pub source_root: std::path::PathBuf,
    pub inventory: Option<[u8; 32]>,
    pub incomplete: Option<super::project::IgnoreObservationError>,
}

impl InventoryReadReceipt {
    fn of(project: &dyn Project, receipt: &ProjectReadReceipt) -> Self {
        Self {
            source_root: project.root().to_path_buf(),
            inventory: receipt.inventory,
            incomplete: receipt.incomplete.clone(),
        }
    }
}

/// One getter call's publication and original inventory owners. Request-local
/// listing cells retain source slots rather than borrowed Project objects.
#[derive(Clone, Debug, Default)]
pub struct PublishedInventoryReads {
    publication: ProjectReadReceipt,
    reads: Vec<(ProjectReadSlot, InventoryReadReceipt)>,
}

struct ReceiptTap {
    base_depth: usize,
    publication: Option<ProjectReadReceipt>,
    reads: Vec<(ProjectReadSlot, InventoryReadReceipt)>,
}

fn capture_inventory_read(slot: &ProjectReadSlot, receipt: &InventoryReadReceipt, depth: usize) {
    RECEIPT_TAPS.with_borrow_mut(|taps| {
        for tap in taps.iter_mut().filter(|tap| tap.base_depth == depth) {
            tap.reads.push((slot.clone(), receipt.clone()));
        }
    });
}

/// The getter proved its answer without consulting listing membership.
pub fn publish_git_ignore_presence_only() {
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.git_ignore_presence_only = true);
}

pub fn publish_directory(exists: bool) {
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.directory = Some(exists));
}

/// Observe a physical path once within the current getter, including delegates.
pub fn observed_path_kind(root: &std::path::Path, rel_path: &std::path::Path) -> WorkspacePathKind {
    let path = root.join(rel_path);
    READ_RECEIPT.with_borrow_mut(|receipt| {
        if receipt.observed_path.as_deref() != Some(path.as_path()) {
            receipt.path_kind = Some(workspace_path_kind(root, rel_path));
            receipt.observed_path = Some(path);
            receipt.path_overlay_membership = None;
        }
        receipt
            .path_kind
            .expect("the observed path carries its kind")
    })
}
/// The outer path getter and its delegates share one overlay observation.
fn observe_path_overlay_membership(project: &dyn Project, file: &ProjectFile) {
    if READ_RECEIPT.with_borrow(|receipt| receipt.path_overlay_membership.is_some()) {
        return;
    }
    let present = project.has_overlay(file);
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.path_overlay_membership = Some(present));
}

pub fn observed_overlay_membership() -> bool {
    READ_RECEIPT.with_borrow(|receipt| {
        receipt
            .path_overlay_membership
            .expect("a path getter observes overlay membership before delegating")
    })
}

pub fn publish_overlay_membership(present: bool) {
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.overlay_membership = Some(present));
}
pub fn publish_overlays(overlays: &Option<Arc<super::project::WorkspaceOverlayContent>>) {
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.overlays = Some(overlays.clone()));
}

pub fn publish_ignore_rules(digest: [u8; 32]) {
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.ignore_rules = Some(digest));
}

pub fn publish_receipt(receipt: ProjectReadReceipt) {
    READ_RECEIPT.with_borrow_mut(|current| {
        let kind = current.path_kind;
        let path = current.observed_path.take();
        let overlay = current.overlay_membership;
        let path_overlay = current.path_overlay_membership;
        *current = receipt;
        current.path_kind = kind.or(current.path_kind);
        current.observed_path = path.or(current.observed_path.take());
        current.overlay_membership = overlay.or(current.overlay_membership);
        current.path_overlay_membership = path_overlay.or(current.path_overlay_membership);
    });
}

/// Capture every inventory that completes at the getter-relative outer
/// boundary, even when maintenance suppression prevents ordinary recording.
/// The enclosing receipt and capture stack survive both success and unwind.
pub fn capture_published_inventory_reads<T>(
    getter: impl FnOnce() -> T,
) -> (T, PublishedInventoryReads) {
    struct Restore {
        enclosing: ProjectReadReceipt,
        tap_count: usize,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            READ_RECEIPT.with_borrow_mut(|receipt| *receipt = std::mem::take(&mut self.enclosing));
            RECEIPT_TAPS.with_borrow_mut(|taps| taps.truncate(self.tap_count));
        }
    }
    let base_depth = PROJECT_READ_DEPTH.with(Cell::get);
    let restore = Restore {
        enclosing: READ_RECEIPT.with_borrow_mut(std::mem::take),
        tap_count: RECEIPT_TAPS.with_borrow_mut(|taps| {
            let count = taps.len();
            taps.push(ReceiptTap {
                base_depth,
                publication: None,
                reads: Vec::new(),
            });
            count
        }),
    };
    let result = getter();
    let tap = RECEIPT_TAPS.with_borrow_mut(|taps| taps.pop().expect("the getter's capture"));
    let captured = PublishedInventoryReads {
        publication: tap
            .publication
            .unwrap_or_else(|| READ_RECEIPT.with_borrow(Clone::clone)),
        reads: tap.reads,
    };
    drop(restore);
    if project_getter_in_progress() {
        publish_receipt(captured.publication.clone());
    }
    (result, captured)
}

/// Replay completed inventories through their original slots and current
/// registrations. Nested getters contribute only their aggregate publication.
pub fn replay_published_inventory_reads(captured: &PublishedInventoryReads) {
    let depth = PROJECT_READ_DEPTH.with(Cell::get);
    // A capture of a hit must retain the same latent effects as a fresh walk.
    for (slot, receipt) in &captured.reads {
        capture_inventory_read(slot, receipt, depth);
    }
    RECEIPT_TAPS.with_borrow_mut(|taps| {
        for tap in taps.iter_mut().filter(|tap| tap.base_depth == depth) {
            tap.publication = Some(captured.publication.clone());
        }
    });
    if depth != 0 {
        publish_receipt(captured.publication.clone());
    } else if !project_reads_suppressed() {
        for (slot, receipt) in &captured.reads {
            slot.record_inventory(receipt);
        }
    }
}

/// Compose only from the completed call's files and already-built rule inputs.
/// Delegates can contribute receipts, but recursive receipt construction cannot.
pub fn publish_file_set(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
) -> io::Result<()> {
    publish_file_set_receipt(|| file_set_receipt(project, files))
}

/// Publish the decisions acquired by this owner, without reopening live rules.
pub(crate) fn publish_captured_file_set(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
    selection: &super::project::CapturedWorkspaceSelection,
) -> io::Result<()> {
    publish_file_set_receipt(|| file_set_receipt_from_capture(project, files, selection.clone()))
}

/// Publish an observation already computed from a captured selection.
pub(crate) fn publish_observed_file_set(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
    observation: &super::project::IgnoreObservation,
) -> io::Result<()> {
    publish_file_set_receipt(|| file_set_receipt_from_observation(project, files, observation))
}

fn publish_file_set_receipt(
    receipt: impl FnOnce() -> Result<ProjectReadReceipt, super::project::IgnoreObservationError>,
) -> io::Result<()> {
    if PROJECT_READ_DEPTH.with(Cell::get) == 0 || BUILDING_RECEIPT.with(|flag| flag.replace(true)) {
        return Ok(());
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            BUILDING_RECEIPT.with(|flag| flag.set(false));
        }
    }
    let _reset = Reset;
    // Certification must not change a successful getter into an IO
    // failure. In particular, legacy custom projects may not expose
    // their ignore rules. Publish the typed cause and clear any delegate's
    // listing certificates so the recorder refuses reuse.
    let receipt = match receipt() {
        Ok(receipt) => receipt,
        Err(cause) => ProjectReadReceipt {
            incomplete: Some(cause),
            ..ProjectReadReceipt::default()
        },
    };
    publish_receipt(receipt);
    Ok(())
}

fn with_file_set_receipt_build<T>(build: impl FnOnce() -> T) -> T {
    let was_building = BUILDING_RECEIPT.with(|flag| flag.replace(true));
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            BUILDING_RECEIPT.with(|flag| flag.set(self.0));
        }
    }
    let _reset = Reset(was_building);
    build()
}

pub fn file_set_receipt(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
) -> Result<ProjectReadReceipt, super::project::IgnoreObservationError> {
    with_file_set_receipt_build(|| {
        let observation = project.ignore_observation_for_files(files)?;
        file_set_receipt_from_observation(project, files, &observation)
    })
}

/// Replay frozen inventories without live discovery; overlay admission must
/// instead share the exact listing capture. Suppress nested receipt builders
/// during either owner's selection acquisition, including default captures.
pub fn workspace_file_set_receipt(project: &dyn Project) -> io::Result<ProjectReadReceipt> {
    with_file_set_receipt_build(|| {
        if project.overlay_content().is_none() {
            let files = project.all_files_shared()?;
            return file_set_receipt(project, &files).map_err(Into::into);
        }
        let observed = project.all_files_with_ignore_observation()?;
        file_set_receipt_from_capture(project, &observed.listing.0, observed.selection)
            .map_err(Into::into)
    })
}

/// Build both digests from one acquired selection without probing live paths.
fn file_set_receipt_from_capture(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
    selection: super::project::CapturedWorkspaceSelection,
) -> Result<ProjectReadReceipt, super::project::IgnoreObservationError> {
    let observation = selection.into_observation(files)?;
    file_set_receipt_from_observation(project, files, &observation)
}

fn file_set_receipt_from_observation(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
    observation: &super::project::IgnoreObservation,
) -> Result<ProjectReadReceipt, super::project::IgnoreObservationError> {
    let rules_digest = match &observation.rules_evidence {
        super::project::IgnoreRulesEvidence::Known(digest) => *digest,
        super::project::IgnoreRulesEvidence::Unavailable(cause) => return Err(cause.clone()),
    };
    assert_eq!(
        observation.ignored.len(),
        files.len(),
        "one ignore decision per supplied path"
    );
    let paths = files
        .iter()
        .zip(observation.ignored.iter().copied())
        .map(|(file, ignored)| {
            (
                crate::path_utils::rel_path_string(file),
                ignored,
                project.has_overlay(file),
            )
        })
        .collect::<Vec<_>>();
    let selected = observation
        .selected
        .iter()
        .map(|file| {
            (
                crate::path_utils::rel_path_string(file),
                project.has_overlay(file),
            )
        })
        .collect::<Vec<_>>();
    let overlays = project
        .overlay_content()
        .into_iter()
        .flat_map(|content| {
            content
                .entries()
                .iter()
                .map(|(file, _)| crate::path_utils::rel_path_string(file))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    Ok(file_set_receipt_from_entries(
        paths,
        selected,
        overlays,
        rules_digest,
    ))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FILE_SET_RECEIPT_BUILDS: Cell<usize> = const { Cell::new(0) };
}

/// Per-thread work counter for inventory complexity regressions.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn file_set_receipt_build_count() -> usize {
    FILE_SET_RECEIPT_BUILDS.with(Cell::get)
}

pub(crate) fn file_set_receipt_from_entries(
    mut paths: Vec<(String, bool, bool)>,
    mut selected: Vec<(String, bool)>,
    mut overlays: Vec<String>,
    rules: [u8; 32],
) -> ProjectReadReceipt {
    #[cfg(any(test, feature = "test-support"))]
    FILE_SET_RECEIPT_BUILDS.with(|count| count.set(count.get() + 1));
    paths.sort_unstable();
    selected.sort_unstable();
    overlays.sort_unstable();
    overlays.dedup();
    let mut listing =
        super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-file-listing:v1");
    listing.sequence("files", &selected, |hash, (path, overlay)| {
        hash.field("rel_path", path.as_bytes());
        hash.field("overlay", &[*overlay as u8]);
    });
    let mut inventory =
        super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-file-inventory:v1");
    inventory.sequence("files", &paths, |hash, (path, ignored, overlay)| {
        hash.field("rel_path", path.as_bytes());
        hash.field("ignored", &[*ignored as u8]);
        hash.field("overlay", &[*overlay as u8]);
    });
    inventory.sequence("overlays", &overlays, |hash, path| {
        hash.field("rel_path", path.as_bytes())
    });
    ProjectReadReceipt {
        listing: Some(listing.finish()),
        inventory: Some(inventory.finish()),
        ignore_rules: Some(rules),
        ..ProjectReadReceipt::default()
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProjectIoCounts {
    pub walks: usize,
    pub rule_reads: usize,
    pub source_reads: usize,
    /// Symlink omissions that an update rechecked against the filesystem.
    pub symlink_rechecks: usize,
    /// In-workspace symlinks that the changed-path index offered for a recheck.
    pub symlink_candidates: usize,
    pub recording_io: usize,
}
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PROJECT_IO: Cell<ProjectIoCounts> = Cell::new(ProjectIoCounts::default());
    static RECORDING: Cell<bool> = const { Cell::new(false) };
}
#[cfg(any(test, feature = "test-support"))]
pub(crate) enum ProjectIo {
    Walk,
    Rule,
    Source,
    SymlinkRecheck,
    SymlinkCandidate,
}
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn count_project_io(kind: ProjectIo) {
    PROJECT_IO.with(|counts| {
        let mut value = counts.get();
        match kind {
            ProjectIo::Walk => value.walks += 1,
            ProjectIo::Rule => value.rule_reads += 1,
            ProjectIo::Source => value.source_reads += 1,
            ProjectIo::SymlinkRecheck => value.symlink_rechecks += 1,
            ProjectIo::SymlinkCandidate => value.symlink_candidates += 1,
        }
        value.recording_io += usize::from(RECORDING.with(Cell::get));
        counts.set(value);
    });
}
#[cfg(any(test, feature = "test-support"))]
pub fn measure_project_io<T>(read: impl FnOnce() -> T) -> (T, ProjectIoCounts) {
    let before = PROJECT_IO.with(Cell::get);
    let result = read();
    let after = PROJECT_IO.with(Cell::get);
    (
        result,
        ProjectIoCounts {
            walks: after.walks - before.walks,
            rule_reads: after.rule_reads - before.rule_reads,
            source_reads: after.source_reads - before.source_reads,
            symlink_rechecks: after.symlink_rechecks - before.symlink_rechecks,
            symlink_candidates: after.symlink_candidates - before.symlink_candidates,
            recording_io: after.recording_io - before.recording_io,
        },
    )
}

/// Implemented only by analysis; receipts contain no core-visible read keys.
pub trait ErasedReadAttribution:
    super::internal_memo_partitions::DeferredMemoAttribution + Send + Sync
{
    fn is_live(&self) -> bool;
    fn is_capturing(&self) -> bool;
    fn record(&self, project: &dyn Project, read: ProjectRead<'_>, receipt: ProjectReadReceipt);
    fn record_inventory(&self, receipt: &InventoryReadReceipt);
    fn capture_identity(&self) -> Option<super::memo_attribution::CaptureIdentity>;
    #[track_caller]
    fn record_unattributed(&self);
    fn capture(&self, build: &mut dyn FnMut()) -> ErasedCapturedReads;
    fn capture_authority(&self, build: &mut dyn FnMut()) -> ErasedCapturedReads;
    fn replay(
        &self,
        receipts: &[OpaqueReadReceipt],
        channels: super::memo_attribution::ReadChannels,
    );
}

#[derive(Clone, Debug)]
pub struct OpaqueReadReceipt {
    value: Arc<dyn std::any::Any + Send + Sync>,
    retained_bytes: usize,
}
impl OpaqueReadReceipt {
    /// Analysis alone constructs receipts; the source gate enforces ownership.
    pub fn new(value: Arc<dyn std::any::Any + Send + Sync>, retained_bytes: usize) -> Self {
        Self {
            value,
            retained_bytes,
        }
    }
    pub fn downcast_ref<T: std::any::Any>(&self) -> Option<&T> {
        self.value.downcast_ref()
    }
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
    pub(super) fn allocation_identity(&self) -> usize {
        Arc::as_ptr(&self.value) as *const () as usize
    }
}

pub struct ErasedCapturedReads {
    pub receipt: OpaqueReadReceipt,
    pub channels: super::memo_attribution::ReadChannels,
    pub first_refusal: Option<crate::profiling::ReadRefusal>,
    pub first_execution_refusal: Option<crate::profiling::ReadRefusal>,
    pub forwarded_to: Option<super::memo_attribution::CaptureIdentity>,
}

#[derive(Clone)]
pub struct ReadCapability(pub(super) Arc<dyn ErasedReadAttribution>);
impl ReadCapability {
    pub fn new(recorder: impl ErasedReadAttribution + 'static) -> Self {
        Self(Arc::new(recorder))
    }
    pub fn memo_attribution(
        &self,
    ) -> super::memo_attribution::MemoCapability<ErasedMemoAttribution> {
        super::memo_attribution::MemoCapability::from_erased(self.clone())
    }
}
impl std::fmt::Debug for ReadCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ReadCapability")
            .field(&Arc::as_ptr(&self.0))
            .finish()
    }
}

/// One slot per project source. Registrations hold weak analyzer owners in
/// analysis, so a project cannot keep an analyzer or its request caches alive.
#[derive(Clone, Debug, Default)]
pub struct ProjectReadSlot(Arc<RwLock<Vec<ReadCapability>>>);
thread_local! {
    static PROJECT_READ_DEPTH: Cell<usize> = const { Cell::new(0) };
    static PROJECT_READ_SUPPRESSION_DEPTH: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn project_reads_suppressed() -> bool {
    PROJECT_READ_SUPPRESSION_DEPTH.with(|depth| depth.get() != 0)
}

pub(crate) fn project_getter_in_progress() -> bool {
    PROJECT_READ_DEPTH.with(|depth| depth.get() != 0)
}

/// Install the transported work's state independently of a suspended job on
/// this worker. Rayon can service an unrelated task while that job waits.
/// Its partially built getter receipt must survive the task as well.
///
/// The two depths mean different things. `PROJECT_READ_DEPTH` is getter
/// nesting: the outermost getter builds and records the receipt.
/// `PROJECT_READ_SUPPRESSION_DEPTH` is maintenance intent. Under suppression
/// the read depth starts at 1, so a getter on the worker is nested into a
/// fresh receipt that is thrown away. For unrelated work it starts at 0, so
/// the worker's getter is outermost and records as usual.
pub fn with_project_read_suppression<T>(suppressed: bool, build: impl FnOnce() -> T) -> T {
    struct Restore {
        depth: usize,
        suppression_depth: usize,
        receipt: ProjectReadReceipt,
        taps: Vec<ReceiptTap>,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            RECEIPT_TAPS.with_borrow_mut(|taps| *taps = std::mem::take(&mut self.taps));
            PROJECT_READ_DEPTH.with(|depth| depth.set(self.depth));
            PROJECT_READ_SUPPRESSION_DEPTH.with(|depth| depth.set(self.suppression_depth));
            READ_RECEIPT.with_borrow_mut(|receipt| {
                *receipt = std::mem::take(&mut self.receipt);
            });
        }
    }
    let _restore = Restore {
        taps: RECEIPT_TAPS.with_borrow_mut(std::mem::take),
        depth: PROJECT_READ_DEPTH.with(|depth| depth.replace(usize::from(suppressed))),
        suppression_depth: PROJECT_READ_SUPPRESSION_DEPTH
            .with(|depth| depth.replace(usize::from(suppressed))),
        receipt: READ_RECEIPT.with_borrow_mut(std::mem::take),
    };
    build()
}

impl ProjectReadSlot {
    /// Whether both handles belong to the same original project read source.
    pub fn is_same_source(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Whether any installed recorder is capturing reads, the only consumer
    /// of a published receipt.
    pub(crate) fn has_capturing_recorder(&self) -> bool {
        self.is_capturing()
    }

    pub fn is_capturing(&self) -> bool {
        self.0
            .read()
            .expect("project read recorders poisoned")
            .iter()
            .any(|recorder| recorder.0.is_capturing())
    }

    pub fn install(&self, capability: ReadCapability) {
        let mut recorders = self.0.write().expect("project read recorders poisoned");
        recorders.retain(|recorder| recorder.0.is_live());
        if !recorders
            .iter()
            .any(|other| Arc::ptr_eq(&other.0, &capability.0))
        {
            recorders.push(capability);
        }
    }

    /// Nested delegate reads contribute to the outer answer. Its certificate
    /// is recorded only after the complete getter releases its locks.
    fn enter<'a>(
        &'a self,
        project: Option<&'a dyn Project>,
        read: ProjectRead<'a>,
    ) -> ProjectListingRead<'a> {
        let outermost = PROJECT_READ_DEPTH.with(|depth| {
            let old = depth.get();
            depth.set(old + 1);
            if old == 0 {
                READ_RECEIPT.with_borrow_mut(|receipt| *receipt = ProjectReadReceipt::default());
            }
            old == 0
        });
        ProjectListingRead {
            slot: self,
            outermost,
            read,
            project,
            _depth: ProjectReadDepth,
        }
    }
    pub fn listing<'a>(&'a self, project: &'a dyn Project) -> ProjectListingRead<'a> {
        self.enter(Some(project), ProjectRead::Listing)
    }
    pub fn languages(
        &self,
        project: &dyn Project,
        read: impl FnOnce() -> std::collections::BTreeSet<super::Language>,
    ) -> std::collections::BTreeSet<super::Language> {
        let mut guard = self.enter(Some(project), ProjectRead::Unattributed);
        let languages = read();
        if guard.outermost {
            self.record(project, || ProjectRead::AnalyzerLanguages {
                languages: &languages,
            });
        }
        guard.outermost = false;
        languages
    }

    pub fn inventory<'a>(&'a self, project: &'a dyn Project) -> ProjectListingRead<'a> {
        self.enter(Some(project), ProjectRead::Inventory)
    }
    pub fn ignore_rules<'a>(&'a self, project: &'a dyn Project) -> ProjectListingRead<'a> {
        self.enter(Some(project), ProjectRead::IgnoreRules)
    }
    pub fn git_ignore<'a>(
        &'a self,
        project: &'a dyn Project,
        rel_path: &'a std::path::Path,
    ) -> ProjectListingRead<'a> {
        let guard = self.enter(Some(project), ProjectRead::GitIgnore { rel_path });
        observed_path_kind(project.root(), rel_path);
        let file = ProjectFile::new(project.root().to_path_buf(), rel_path);
        observe_path_overlay_membership(project, &file);
        guard
    }
    pub fn overlay_membership<'a>(
        &'a self,
        project: &'a dyn Project,
        rel_path: &'a std::path::Path,
    ) -> ProjectListingRead<'a> {
        self.enter(Some(project), ProjectRead::OverlayMembership { rel_path })
    }
    pub fn directory<'a>(
        &'a self,
        project: &'a dyn Project,
        rel_path: &'a std::path::Path,
    ) -> ProjectListingRead<'a> {
        self.enter(Some(project), ProjectRead::Directory { rel_path })
    }
    pub fn path<'a>(
        &'a self,
        project: &'a dyn Project,
        rel_path: &'a std::path::Path,
    ) -> ProjectListingRead<'a> {
        let guard = self.enter(Some(project), ProjectRead::Path { rel_path });
        observed_path_kind(project.root(), rel_path);
        let file = ProjectFile::new(project.root().to_path_buf(), rel_path);
        observe_path_overlay_membership(project, &file);
        guard
    }
    pub fn absolute_path<'a>(
        &'a self,
        project: &'a dyn Project,
        abs_path: &'a std::path::Path,
    ) -> ProjectListingRead<'a> {
        let guard = self.enter(Some(project), ProjectRead::AbsolutePath { abs_path });
        if let Ok(rel_path) = abs_path.strip_prefix(project.root()) {
            observed_path_kind(project.root(), rel_path);
            let file = ProjectFile::new(project.root().to_path_buf(), rel_path);
            observe_path_overlay_membership(project, &file);
        }
        guard
    }
    pub fn overlays<'a>(&'a self, project: &'a dyn Project) -> ProjectListingRead<'a> {
        self.enter(Some(project), ProjectRead::Overlays)
    }

    pub fn cached_inventory<T>(
        &self,
        root: &std::path::Path,
        read: impl FnOnce() -> io::Result<(Arc<std::collections::BTreeSet<ProjectFile>>, T)>,
    ) -> io::Result<(Arc<std::collections::BTreeSet<ProjectFile>>, T)> {
        let mut guard = self.enter(None, ProjectRead::Unattributed);
        let files = read();
        let depth = PROJECT_READ_DEPTH.with(Cell::get);
        let captured_boundary =
            RECEIPT_TAPS.with_borrow(|taps| taps.iter().any(|tap| tap.base_depth + 1 == depth));
        if guard.outermost || captured_boundary {
            match &files {
                Ok((files, _)) => {
                    let source =
                        super::project::FilesystemProject::from_listing(root, Arc::clone(files));
                    if captured_boundary {
                        let receipt = READ_RECEIPT
                            .with_borrow(|receipt| InventoryReadReceipt::of(&source, receipt));
                        capture_inventory_read(self, &receipt, depth - 1);
                        RECEIPT_TAPS.with_borrow_mut(|taps| {
                            for tap in taps.iter_mut().filter(|tap| tap.base_depth + 1 == depth) {
                                tap.publication = Some(READ_RECEIPT.with_borrow(Clone::clone));
                            }
                        });
                    }
                    if guard.outermost {
                        self.record(&source, || ProjectRead::Inventory);
                    }
                }
                Err(_) if guard.outermost => {
                    self.dispatch(|recorder| recorder.record_unattributed())
                }
                Err(_) => {}
            }
        }
        guard.outermost = false;
        files
    }

    fn record<'a>(&self, project: &dyn Project, read: impl Fn() -> ProjectRead<'a>) {
        if matches!(read(), ProjectRead::Inventory) {
            let receipt =
                READ_RECEIPT.with_borrow(|receipt| InventoryReadReceipt::of(project, receipt));
            self.record_inventory(&receipt);
        } else {
            self.dispatch(|recorder| {
                recorder.record(project, read(), READ_RECEIPT.with_borrow(Clone::clone))
            });
        }
    }

    fn record_inventory(&self, receipt: &InventoryReadReceipt) {
        self.dispatch(|recorder| recorder.record_inventory(receipt));
    }

    fn dispatch(&self, record: impl Fn(&dyn ErasedReadAttribution)) {
        #[cfg(any(test, feature = "test-support"))]
        let _recording = {
            struct Reset(bool);
            impl Drop for Reset {
                fn drop(&mut self) {
                    RECORDING.with(|flag| flag.set(self.0));
                }
            }
            Reset(RECORDING.with(|flag| flag.replace(true)))
        };

        let recorders = self
            .0
            .read()
            .expect("project read recorders poisoned")
            .clone();
        for recorder in recorders {
            if recorder.0.is_capturing() {
                record(&*recorder.0);
            }
        }
    }

    pub fn overlay<T>(
        &self,
        project: &dyn Project,
        file: &ProjectFile,
        read: impl FnOnce() -> Option<T>,
        blob: impl FnOnce(&T) -> git2::Oid,
    ) -> Option<T> {
        let mut guard = self.listing(project);
        let result = read();
        if guard.outermost {
            match &result {
                Some(value) => {
                    let blob = blob(value);
                    self.record(project, || ProjectRead::Content {
                        file,
                        blob: Some(blob),
                    });
                }
                None => {
                    publish_overlay_membership(false);
                    self.record(project, || ProjectRead::OverlayMembership {
                        rel_path: file.rel_path(),
                    });
                }
            }
        }
        guard.outermost = false;
        result
    }

    pub fn source<T>(
        &self,
        project: &dyn Project,
        file: &ProjectFile,
        read: impl FnOnce() -> io::Result<T>,
        snapshot: impl FnOnce(&T) -> Option<git2::Oid>,
    ) -> io::Result<T> {
        let guard = self.listing(project);
        let result = read();
        if guard.outermost && !std::thread::panicking() {
            match &result {
                Ok(value) => match snapshot(value) {
                    Some(source) => self.record(project, || ProjectRead::Content {
                        file,
                        blob: Some(source),
                    }),
                    None => self.record(project, || ProjectRead::Unattributed),
                },
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.record(project, || ProjectRead::Content { file, blob: None })
                }
                Err(_) => self.record(project, || ProjectRead::Unattributed),
            }
        }
        // Source reads name their exact snapshot, never the listing.
        let mut guard = guard;
        guard.outermost = false;
        result
    }
}

pub struct ProjectListingRead<'a> {
    slot: &'a ProjectReadSlot,
    outermost: bool,
    read: ProjectRead<'a>,
    project: Option<&'a dyn Project>,
    _depth: ProjectReadDepth,
}
struct ProjectReadDepth;
impl Drop for ProjectReadDepth {
    fn drop(&mut self) {
        PROJECT_READ_DEPTH.with(|depth| {
            let remaining = depth.get() - 1;
            depth.set(remaining);
            if remaining == 0 {
                READ_RECEIPT.with_borrow_mut(|receipt| *receipt = ProjectReadReceipt::default());
            }
        });
    }
}
impl Drop for ProjectListingRead<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let depth = PROJECT_READ_DEPTH.with(Cell::get);
            let captured_boundary =
                RECEIPT_TAPS.with_borrow(|taps| taps.iter().any(|tap| tap.base_depth + 1 == depth));
            if captured_boundary && self.project.is_some() {
                assert!(
                    matches!(self.read, ProjectRead::Inventory),
                    "listing captures require Inventory at the getter-relative outer boundary"
                );
                let receipt = READ_RECEIPT.with_borrow(|receipt| {
                    InventoryReadReceipt::of(
                        self.project.expect("inventory getter carries its source"),
                        receipt,
                    )
                });
                capture_inventory_read(self.slot, &receipt, depth - 1);
                RECEIPT_TAPS.with_borrow_mut(|taps| {
                    for tap in taps.iter_mut().filter(|tap| tap.base_depth + 1 == depth) {
                        tap.publication = Some(READ_RECEIPT.with_borrow(Clone::clone));
                    }
                });
            }
        }
        // Keep nested suppression installed while recording the completed receipt. Never record a partially unwound build.
        if self.outermost && !std::thread::panicking() {
            self.slot.record(
                self.project
                    .expect("ordinary Project getter carries its source view"),
                || self.read,
            );
        }
    }
}

/// Suppress project input reads during maintenance or a covering fact build.
/// The scope is thread-local; `CarriedContext` transports it to nested workers.
/// Independent maintenance entry points must enter it on their own thread.
/// Ordinary readers record the resulting state when a query consumes it.
pub fn without_project_reads<T>(build: impl FnOnce() -> T) -> T {
    struct RestoreSuppression(usize);
    impl Drop for RestoreSuppression {
        fn drop(&mut self) {
            PROJECT_READ_SUPPRESSION_DEPTH.with(|depth| depth.set(self.0));
        }
    }
    let _suppression = RestoreSuppression(PROJECT_READ_SUPPRESSION_DEPTH.with(|depth| {
        let previous = depth.get();
        depth.set(previous + 1);
        previous
    }));
    let slot = ProjectReadSlot::default();
    let mut guard = slot.enter(None, ProjectRead::Unattributed);
    guard.outermost = false;
    build()
}

/// Obtain the optional capability carried by legacy custom project types.
pub fn listing_read(project: &(impl Project + ?Sized)) -> Option<ProjectListingRead<'_>> {
    project
        .project_read_slot()
        .map(|slot| slot.listing(project.as_project()))
}

/// Concrete adapter usable by object-safe sources in language core crates.
#[derive(Clone, Debug)]
pub struct ErasedMemoAttribution(pub(crate) ReadCapability);
impl super::memo_attribution::MemoAttribution for ErasedMemoAttribution {
    type Key = OpaqueReadReceipt;
    fn is_capturing(&self) -> bool {
        self.0.0.is_capturing()
    }
    fn capture_identity(&self) -> Option<super::memo_attribution::CaptureIdentity> {
        self.0.0.capture_identity()
    }
    #[track_caller]
    fn record_unattributed(&self) {
        self.0.0.record_unattributed();
    }
    fn capture<T>(
        &self,
        build: impl FnOnce() -> T,
    ) -> (
        T,
        super::memo_attribution::CapturedMemoReads<Self::Key>,
        Option<super::memo_attribution::CaptureIdentity>,
    ) {
        self.capture_value(build, |backend, build| backend.capture(build))
    }
    fn capture_authority<T>(
        &self,
        build: impl FnOnce() -> T,
    ) -> (T, super::memo_attribution::CapturedMemoReads<Self::Key>) {
        let (value, reads, _) =
            self.capture_value(build, |backend, build| backend.capture_authority(build));
        (value, reads)
    }
    fn replay(&self, reads: &super::memo_attribution::CapturedMemoReads<Self::Key>) {
        let _refusal = crate::profiling::read_refusal_scope(reads.first_refusal.clone());
        let _execution_refusal =
            crate::profiling::read_execution_refusal_scope(reads.first_execution_refusal.clone());
        self.0.0.replay(&reads.keys, reads.channels);
    }
}
impl ErasedMemoAttribution {
    fn capture_value<T>(
        &self,
        build: impl FnOnce() -> T,
        capture: impl FnOnce(&dyn ErasedReadAttribution, &mut dyn FnMut()) -> ErasedCapturedReads,
    ) -> (
        T,
        super::memo_attribution::CapturedMemoReads<OpaqueReadReceipt>,
        Option<super::memo_attribution::CaptureIdentity>,
    ) {
        let mut build = Some(build);
        let mut value = None;
        let reads = capture(self.0.0.as_ref(), &mut || {
            value = Some(build
                .take()
                .expect("capture invokes its builder exactly once")(
            ));
        });
        (
            value.expect("capture invokes its builder"),
            super::memo_attribution::CapturedMemoReads {
                runtime_cache_touched: false,
                keys: Arc::from([reads.receipt]),
                channels: reads.channels,
                first_refusal: reads.first_refusal,
                first_execution_refusal: reads.first_execution_refusal,
            },
            reads.forwarded_to,
        )
    }
}

#[cfg(test)]
mod ignore_receipt_tests {
    use super::*;
    use crate::analyzer::Language;
    use crate::analyzer::project::{IgnoreObservationError, IgnoreObservationOperation};
    use crate::path_normalization::NormalizePath;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::path::Path;

    struct LiveRecorder;
    impl super::super::internal_memo_partitions::DeferredMemoAttribution for LiveRecorder {
        fn capture_deferred(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
    }
    impl ErasedReadAttribution for LiveRecorder {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            true
        }
        fn record(&self, _: &dyn Project, _: ProjectRead<'_>, _: ProjectReadReceipt) {
            unimplemented!()
        }
        fn record_inventory(&self, _: &InventoryReadReceipt) {
            unimplemented!()
        }
        fn capture_identity(&self) -> Option<super::super::memo_attribution::CaptureIdentity> {
            unimplemented!()
        }
        fn record_unattributed(&self) {
            unimplemented!()
        }
        fn capture(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
        fn capture_authority(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
        fn replay(&self, _: &[OpaqueReadReceipt], _: super::super::memo_attribution::ReadChannels) {
            unimplemented!()
        }
    }

    #[test]
    #[hardwon(
        "#13095: a per-language selection built the whole-listing receipt even when nothing recorded reads"
    )]
    fn the_whole_listing_receipt_is_built_only_for_a_capturing_recorder() {
        let slot = ProjectReadSlot::default();
        assert!(!slot.has_capturing_recorder());
        slot.install(ReadCapability(Arc::new(LiveRecorder)));
        assert!(slot.has_capturing_recorder());
    }

    struct FailedListingProject {
        root: std::path::PathBuf,
        reads: ProjectReadSlot,
    }
    impl Project for FailedListingProject {
        fn root(&self) -> &Path {
            &self.root
        }
        fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
            Some(&self.reads)
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            [Language::Rust].into()
        }
        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            Err(io::Error::other("injected listing failure"))
        }
        fn analyzable_files(&self, _: Language) -> io::Result<BTreeSet<ProjectFile>> {
            self.all_files()
        }
        fn file_by_rel_path(&self, _: &Path) -> Option<ProjectFile> {
            None
        }
        fn is_bifrostignored(&self, path: &Path) -> Result<bool, IgnoreObservationError> {
            self.all_files().map(|_| false).map_err(|cause| {
                IgnoreObservationError::new(
                    self.root.join(path),
                    IgnoreObservationOperation::Listing,
                    cause,
                )
            })
        }
    }

    #[test]
    #[hardwon("#12889: filesystem receipt matching replaced custom project selection")]
    fn ignore_receipt_preserves_custom_selection() {
        struct Custom(crate::analyzer::project::TestProject);
        impl Project for Custom {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.analyzable_files_from(&self.all_files()?, language)
            }
            fn analyzable_files_from(
                &self,
                files: &BTreeSet<ProjectFile>,
                language: Language,
            ) -> io::Result<BTreeSet<ProjectFile>> {
                Ok(files
                    .iter()
                    .filter(|file| {
                        file.language() == language && file.rel_path() == Path::new("selected.rs")
                    })
                    .cloned()
                    .collect())
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
                self.0.ignore_rules_digest()
            }
            fn is_bifrostignored(&self, path: &Path) -> Result<bool, IgnoreObservationError> {
                Ok(path == Path::new("ignored.rs"))
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let project = Custom(crate::analyzer::project::TestProject::new(
            temp.path(),
            Language::Rust,
        ));
        let files = ["ignored.rs", "selected.rs", "unselected.rs"]
            .into_iter()
            .map(|path| ProjectFile::new(temp.path(), path))
            .collect();
        let observation = project.ignore_observation_for_files(&files).unwrap();
        assert_eq!(observation.ignored, vec![true, false, false]);
        assert_eq!(
            observation.selected,
            [ProjectFile::new(temp.path(), "selected.rs")].into()
        );
    }

    #[test]
    #[hardwon("#14054: unavailable ignore proof discarded a successful source selection")]
    #[hardwon("#14279: a raw symlinked TMPDIR root diverged from the canonical project root")]
    fn ignore_receipt_unavailable_proof_preserves_selection_but_matcher_failure_does_not() {
        if !crate::analyzer::project::rerun_test_with_symlinked_tempdir(
            "analyzer::project_reads::ignore_receipt_tests::ignore_receipt_unavailable_proof_preserves_selection_but_matcher_failure_does_not",
            "BIFROST_ISSUE_14279_PROJECT_READ_SELECTION_CHILD",
        ) {
            return;
        }
        struct Opaque(crate::analyzer::project::TestProject);
        impl Project for Opaque {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.analyzable_files_from(&self.all_files()?, language)
            }
            fn analyzable_files_from(
                &self,
                files: &BTreeSet<ProjectFile>,
                language: Language,
            ) -> io::Result<BTreeSet<ProjectFile>> {
                Ok(files
                    .iter()
                    .filter(|file| {
                        file.language() == language && file.rel_path() == Path::new("selected.rs")
                    })
                    .cloned()
                    .collect())
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        for path in ["selected.rs", "unselected.rs"] {
            std::fs::write(root.join(path), "pub struct Marker;\n").unwrap();
        }
        let opaque = Opaque(crate::analyzer::project::TestProject::new(
            &root,
            Language::Rust,
        ));
        let files = opaque.all_files().unwrap();
        let selected = BTreeSet::from([ProjectFile::new(&root, "selected.rs")]);
        let observation = opaque
            .ignore_observation_for_files(&files)
            .expect("successful custom selection does not require reusable ignore proof");
        assert_eq!(observation.selected, selected);
        let cause = file_set_receipt(&opaque, &files).unwrap_err();
        assert_eq!(cause.operation, IgnoreObservationOperation::Matcher);
        assert!(cause.to_string().contains("custom Project must name"));

        let filesystem = crate::analyzer::project::FilesystemProject::new(&root).unwrap();
        let healthy = filesystem.ignore_observation_for_files(&files).unwrap();
        assert_eq!(healthy.selected, files);
        std::fs::write(root.join(".bifrostignore"), "[z-a]\n").unwrap();
        filesystem.invalidate_cached_file_listing();
        let files = filesystem.all_files().unwrap();
        let failure = filesystem.ignore_observation_for_files(&files).unwrap_err();
        assert_eq!(failure.operation, IgnoreObservationOperation::Matcher);
        assert!(!failure.cause.to_string().is_empty());
        {
            let _read = filesystem.project_read_slot().unwrap().listing(&filesystem);
            publish_file_set(&filesystem, &files).unwrap();
            READ_RECEIPT.with_borrow(|receipt| {
                assert!(receipt.incomplete.is_some());
                assert!(receipt.listing.is_none());
                assert!(receipt.inventory.is_none());
            });
        }
        std::fs::write(root.join(".bifrostignore"), "unselected.rs\n").unwrap();
        filesystem.invalidate_cached_file_listing();
        let files = filesystem.all_files().unwrap();
        assert_eq!(
            filesystem
                .ignore_observation_for_files(&files)
                .unwrap()
                .selected,
            selected
        );
        assert!(file_set_receipt(&filesystem, &files).is_ok());
    }

    #[test]
    #[hardwon("#12889: listing failure was published as a default certificate")]
    fn ignore_receipt_generic_listing_failure_is_typed_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        let project = FailedListingProject {
            root: temp.path().to_path_buf(),
            reads: ProjectReadSlot::default(),
        };
        let files = [ProjectFile::new(project.root.clone(), "a.rs")].into();
        assert!(project.is_bifrostignored(Path::new("a.rs")).is_err());
        let _read = project.reads.listing(&project);
        publish_file_set(&project, &files).unwrap();
        READ_RECEIPT.with_borrow(|receipt| {
            let cause = receipt
                .incomplete
                .as_ref()
                .expect("typed incomplete certificate");
            assert_eq!(cause.operation, IgnoreObservationOperation::Listing);
            assert!(cause.to_string().contains("injected listing failure"));
            assert!(receipt.listing.is_none());
            assert!(receipt.inventory.is_none());
        });
    }

    #[test]
    #[hardwon("#12889: invalid ignore rules erased certification failure causes")]
    fn ignore_receipt_invalid_matcher_is_typed_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}\n").unwrap();
        let project = crate::analyzer::project::FilesystemProject::new(temp.path()).unwrap();
        std::fs::write(temp.path().join(".bifrostignore"), "[z-a]\n").unwrap();
        project.invalidate_cached_file_listing();
        let files = project
            .all_files()
            .expect("certification failure preserves the file getter");
        assert!(project.is_bifrostignored(Path::new("a.rs")).is_err());
        let _read = project.project_read_slot().unwrap().listing(&project);
        publish_file_set(&project, &files).unwrap();
        READ_RECEIPT.with_borrow(|receipt| {
            let cause = receipt
                .incomplete
                .as_ref()
                .expect("typed incomplete certificate");
            assert_eq!(cause.operation, IgnoreObservationOperation::Matcher);
            assert!(!cause.cause.to_string().is_empty());
            assert!(receipt.listing.is_none());
        });
    }

    #[test]
    #[hardwon(
        "#13799: capture_published_inventory_reads left the enclosing receipt replaced when its getter unwound"
    )]
    fn capture_published_inventory_reads_restores_the_enclosing_receipt_when_the_getter_unwinds() {
        let enclosing = ProjectReadReceipt {
            inventory: Some([7; 32]),
            ..ProjectReadReceipt::default()
        };
        publish_receipt(enclosing);
        let source = crate::analyzer::project::FileSetProject::from_listing(
            std::env::current_dir().unwrap(),
            [],
            vec![],
        );
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_published_inventory_reads(|| {
                source.all_files().unwrap();
                publish_receipt(ProjectReadReceipt {
                    inventory: Some([9; 32]),
                    ..ProjectReadReceipt::default()
                });
                panic!("getter failed")
            })
        }));
        assert!(unwound.is_err());
        READ_RECEIPT.with_borrow(|receipt| assert_eq!(receipt.inventory, Some([7; 32])));
        RECEIPT_TAPS
            .with_borrow(|taps| assert!(taps.is_empty(), "the capture's tap must be removed"));
        READ_RECEIPT.with_borrow_mut(|receipt| *receipt = ProjectReadReceipt::default());
    }

    /// The outermost getter clears the thread's receipt as its depth guard
    /// drops, so a capture that reads the thread afterwards gets a default
    /// receipt. The capture takes the receipt before the guard clears it.
    #[test]
    #[hardwon(
        "#13799: capturing a filesystem walk at read depth 0 returned the cleared default receipt"
    )]
    fn capture_published_inventory_reads_returns_the_receipt_a_depth_zero_getter_recorded() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}").unwrap();
        let project = crate::analyzer::project::FilesystemProject::new(temp.path()).unwrap();
        assert_eq!(PROJECT_READ_DEPTH.with(Cell::get), 0);

        let (listing, captured) =
            capture_published_inventory_reads(|| project.all_files_with_omissions());
        listing.expect("walk");

        assert!(captured.publication.listing.is_some(), "{captured:?}");
        assert!(captured.publication.inventory.is_some(), "{captured:?}");
        assert!(captured.publication.ignore_rules.is_some(), "{captured:?}");
        READ_RECEIPT.with_borrow(|receipt| {
            assert!(
                receipt.inventory.is_none(),
                "the getter's guard cleared the thread's receipt, which is why it is captured in the guard"
            );
        });
        RECEIPT_TAPS.with_borrow(|taps| assert!(taps.is_empty()));
    }
    #[test]
    #[hardwon(
        "#13799: carried worker jobs could replace a suspended listing capture's receipt and owners"
    )]
    fn listing_capture_ignores_independently_carried_worker_reads() {
        use crate::analyzer::project::FileSetProject;
        let root = tempfile::tempdir().unwrap();
        let other_root = tempfile::tempdir().unwrap();
        let source = FileSetProject::from_listing(root.path(), [], vec![]);
        let other = FileSetProject::from_listing(other_root.path(), [], vec![]);
        let (_, captured) = capture_published_inventory_reads(|| {
            with_project_read_suppression(false, || other.all_files().unwrap());
            source.all_files().unwrap();
        });
        assert_eq!(captured.reads.len(), 1);
        assert_eq!(captured.reads[0].1.source_root, source.root());
        assert_eq!(
            captured.publication.inventory,
            captured.reads[0].1.inventory
        );
        RECEIPT_TAPS.with_borrow(|taps| assert!(taps.is_empty()));
    }

    #[test]
    #[hardwon(
        "#13095: a multi-root acquisition recorded its inventory read through live child rules, not its captured selection"
    )]
    fn multi_root_inventory_read_records_the_captured_selection() {
        let temp = tempfile::tempdir().unwrap();
        let _env = crate::analyzer::project::IgnoreTestEnvironment::new(&temp.path().join("home"));
        let mut roots = Vec::new();
        for name in ["one", "two"] {
            let root = temp.path().join(name);
            git2::Repository::init(&root).unwrap();
            let root = root.canonicalize().unwrap();
            std::fs::write(root.join("a.rs"), "fn a() {}\n").unwrap();
            std::fs::write(root.join(".bifrostignore"), "nothing.rs\n").unwrap();
            crate::analyzer::project::age_ignore_test_inputs(&root);
            roots.push(root);
        }
        let project = crate::analyzer::project::MultiRootProject::new(roots.clone()).unwrap();
        // The construction seeds are consumed first, so the next acquisition is
        // a reader's private observation of each child.
        project.all_files_with_omissions().unwrap();
        // After the second child captured its rules and before the
        // acquisition records its inventory read, that child's rules change.
        let rules = roots[1].join(".bifrostignore");
        let second = roots[1].clone();
        crate::analyzer::project::BEFORE_IGNORE_MATCHER_PUBLICATION.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                crate::analyzer::project::BEFORE_IGNORE_MATCHER_PUBLICATION.with(|inner| {
                    *inner.borrow_mut() = Some(Box::new(move || {
                        std::fs::write(rules, "a.rs\n").unwrap();
                        crate::analyzer::project::age_ignore_test_inputs(&second);
                    }));
                });
            }));
        });
        let _read = project.project_read_slot().unwrap().listing(&project);
        let (observed, io) =
            measure_project_io(|| project.all_files_with_ignore_observation().unwrap());
        // Recording the read must not re-observe the children through their
        // live rules: one private observation per child, no more.
        assert_eq!(io.walks, 2);
        let captured = observed
            .selection
            .clone()
            .into_observation(&observed.listing.0)
            .unwrap();
        let crate::analyzer::project::IgnoreRulesEvidence::Known(captured_digest) =
            captured.rules_evidence
        else {
            panic!("captured rules are known");
        };
        // The captured selection kept the second child's file; the live rules
        // would now hide it.
        assert_eq!(captured.selected.len(), 2, "{:?}", captured.selected);
        READ_RECEIPT.with_borrow(|receipt| {
            assert_eq!(receipt.ignore_rules, Some(captured_digest));
        });
    }
}
