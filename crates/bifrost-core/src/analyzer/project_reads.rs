//! Type-erased project read capability. Only analysis constructs recorders.
use super::ProjectFile;
use super::project::Project;
use std::cell::{Cell, RefCell};
use std::io;
use std::sync::{Arc, OnceLock, RwLock};

/// A pinned revision coordinate the view intentionally does not materialize.
///
/// Revision-image projects wrap their intentional refusals in this marker so
/// higher layers can recognize an absence without depending on the image
/// implementation crate.
#[derive(Debug)]
pub struct RevisionViewUnavailable(String);

impl RevisionViewUnavailable {
    pub fn new(message: String) -> Self {
        Self(message)
    }
}

impl std::fmt::Display for RevisionViewUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for RevisionViewUnavailable {}

/// Whether this error is a revision-view coordinate the view does not materialize.
pub fn revision_view_unavailable(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<RevisionViewUnavailable>())
}

/// Bytes intentionally unavailable in a pinned project view, without proof of absence.
#[derive(Debug)]
pub struct PinnedBytesUnavailable {
    message: String,
    kind: WorkspacePathKind,
}

impl PinnedBytesUnavailable {
    pub fn new(message: String, kind: WorkspacePathKind) -> Self {
        Self { message, kind }
    }
}

impl std::fmt::Display for PinnedBytesUnavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PinnedBytesUnavailable {}

/// Whether the pinned view intentionally cannot supply these bytes.
pub fn pinned_bytes_unavailable(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<PinnedBytesUnavailable>())
        .is_some_and(|source| {
            matches!(
                source.kind,
                WorkspacePathKind::File
                    | WorkspacePathKind::Refused
                    | WorkspacePathKind::Indeterminate
            )
        })
}

/// Whether a pinned view proves that the requested path is not a file.
pub fn pinned_path_not_file(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<PinnedBytesUnavailable>())
        .is_some_and(|source| {
            matches!(
                source.kind,
                WorkspacePathKind::Directory | WorkspacePathKind::Other
            )
        })
}

#[derive(Clone, Copy)]
pub enum ProjectRead<'a> {
    Listing,
    Inventory,
    OmissionCertification {
        certified: bool,
    },
    AnalyzerLanguages {
        languages: &'a std::collections::BTreeSet<super::Language>,
    },
    IgnoreRules,
    GitIgnore {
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
    Content {
        file: &'a ProjectFile,
        blob: Option<git2::Oid>,
    },
    Unattributed,
}

/// Certificates produced by the getter, never by the recorder.
/// Listing caches retain only the scalar fields.
#[derive(Clone, Debug, Default)]
pub struct ProjectReadReceipt {
    pub incomplete: Option<super::project::IgnoreObservationError>,
    pub listing: Option<[u8; 32]>,
    pub inventory: Option<[u8; 32]>,
    pub omissions: Option<OmissionEvidence>,
    pub ignore_rules: Option<[u8; 32]>,
    pub directory: Option<bool>,
    pub directory_kind: Option<WorkspacePathKind>,
    pub path_kind: Option<WorkspacePathKind>,
    pub observed_path: Option<std::path::PathBuf>,
    pub observed_root: Option<std::path::PathBuf>,
    pub observed_rel_path: Option<std::path::PathBuf>,
    #[doc(hidden)]
    pub path_observation_depth: Option<usize>,
    pub git_ignore_presence_only: bool,
    /// A completed exact-negative observation, valid only within its owning
    /// live observation window. It is never a persisted workspace fact.
    pub exact_absence: Option<ExactAbsenceObservation>,
}

/// Omission evidence is retained lazily until a recorder or tap consumes it.
#[derive(Clone, Debug)]
pub enum OmissionEvidence {
    Digest([u8; 32]),
    Lazy {
        certified: bool,
        omissions: Arc<Vec<super::project::WorkspaceFileOmission>>,
        cached: Option<Arc<OnceLock<[u8; 32]>>>,
    },
}

impl OmissionEvidence {
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Digest(digest) => *digest,
            Self::Lazy {
                certified,
                omissions,
                cached,
            } => match cached {
                Some(cell) if *certified => {
                    *cell.get_or_init(|| workspace_omission_digest(true, omissions))
                }
                _ => workspace_omission_digest(*certified, omissions),
            },
        }
    }
}

impl PartialEq for OmissionEvidence {
    fn eq(&self, other: &Self) -> bool {
        self.digest() == other.digest()
    }
}
impl Eq for OmissionEvidence {}

impl ProjectReadReceipt {
    fn materialize_omissions(&mut self) {
        if let Some(evidence) = &mut self.omissions {
            *evidence = OmissionEvidence::Digest(evidence.digest());
        }
    }

    pub fn omission_digest(&self) -> Option<[u8; 32]> {
        self.omissions.as_ref().map(OmissionEvidence::digest)
    }
}

/// Materialize before a selected consumer retains or dispatches a receipt.
fn completed_receipt() -> ProjectReadReceipt {
    READ_RECEIPT.with_borrow_mut(|receipt| {
        receipt.materialize_omissions();
        receipt.clone()
    })
}

/// Opaque evidence emitted only after a windowed exact probe proves absence.
/// The consuming selected fence owns the captured receipt.
#[derive(Clone, Debug)]
pub struct ExactAbsenceObservation {
    root: std::path::PathBuf,
    relative: std::path::PathBuf,
    authority: super::project::ExactAbsenceAuthority,
    getter_id: u64,
}

impl ExactAbsenceObservation {
    /// Check the source, normalized coordinate and still-live window before
    /// treating this one crossing as request-pinned.
    pub fn matches(
        &self,
        project: &dyn Project,
        workspace_root: &std::path::Path,
        relative: &std::path::Path,
    ) -> bool {
        let normalized: std::path::PathBuf = relative.components().collect();
        self.root.as_path() == workspace_root
            && project.root() == workspace_root
            && self.relative == normalized
            && self.authority.is_live()
            && project
                .exact_absence_authority()
                .is_some_and(|current| current.is_live() && current.same_window(&self.authority))
    }
}

pub(crate) fn publish_exact_absence(
    getter: &ProjectListingRead<'_>,
    root: &std::path::Path,
    relative: &std::path::Path,
    authority: super::project::ExactAbsenceAuthority,
) {
    static NEXT_GETTER_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    assert!(getter.outermost);
    assert!(
        matches!(getter.read, ProjectRead::GitIgnore { rel_path } | ProjectRead::Path { rel_path } if rel_path == relative)
    );
    let getter_id = NEXT_GETTER_ID
        .try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |id| id.checked_add(1),
        )
        .expect("exact absence getter identity exhausted");
    assert!(getter.exact_absence_id.replace(Some(getter_id)).is_none());
    READ_RECEIPT.with_borrow_mut(|receipt| {
        receipt.exact_absence = Some(ExactAbsenceObservation {
            root: root.to_owned(),
            relative: relative.components().collect(),
            authority,
            getter_id,
        });
    });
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
    Indeterminate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathObservation {
    pub workspace_rel: std::path::PathBuf,
    pub observed_root: Option<std::path::PathBuf>,
    pub kind: WorkspacePathKind,
}

pub fn workspace_path_kind(
    root: &std::path::Path,
    rel_path: &std::path::Path,
) -> WorkspacePathKind {
    match crate::contained_read::ContainedRoot::open(root) {
        Ok(root) => workspace_path_kind_for_root(&root, rel_path),
        Err(_) => WorkspacePathKind::Indeterminate,
    }
}

pub fn workspace_path_kind_for_root(
    root: &crate::contained_read::ContainedRoot,
    rel_path: &std::path::Path,
) -> WorkspacePathKind {
    match root.metadata(rel_path) {
        Ok(metadata) if metadata.is_file() => WorkspacePathKind::File,
        Ok(metadata) if metadata.is_dir() => WorkspacePathKind::Directory,
        Ok(_) => WorkspacePathKind::Other,
        Err(error) => path_kind_for_error(&error),
    }
}

pub(crate) fn path_kind_for_error(error: &io::Error) -> WorkspacePathKind {
    if crate::contained_read::refusal(error).is_some() {
        WorkspacePathKind::Refused
    } else if crate::path_utils::is_absent_entry_error(error)
        || error.kind() == io::ErrorKind::NotADirectory
    {
        WorkspacePathKind::Absent
    } else {
        WorkspacePathKind::Indeterminate
    }
}

/// Observe a path using the same source admission authority as replay.
pub fn admitted_workspace_path_kind(
    project: &dyn Project,
    relative: &std::path::Path,
) -> WorkspacePathKind {
    without_project_reads(|| {
        if project.admits_source_path(relative) {
            project.observe_rel_path(relative).kind
        } else {
            WorkspacePathKind::Refused
        }
    })
}

pub fn observed_path_kind_digest(kind: WorkspacePathKind) -> Option<[u8; 32]> {
    let kind = match kind {
        WorkspacePathKind::Absent => "absent",
        WorkspacePathKind::File => "file",
        WorkspacePathKind::Directory => "directory",
        WorkspacePathKind::Other => "other",
        WorkspacePathKind::Refused => "refused",
        WorkspacePathKind::Indeterminate => return None,
    };
    let mut hash = super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-path-kind:v1");
    hash.field("kind", kind.as_bytes());
    Some(hash.finish())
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
    pub omissions: Option<[u8; 32]>,
    pub incomplete: Option<super::project::IgnoreObservationError>,
}

impl InventoryReadReceipt {
    fn of(project: &dyn Project, receipt: &ProjectReadReceipt) -> Self {
        Self {
            source_root: project.root().to_path_buf(),
            inventory: receipt.inventory,
            omissions: receipt.omission_digest(),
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

/// Synchronous proof capture; deliberately cannot be replayed as a memo.
#[doc(hidden)]
pub struct ExactInventoryCapture {
    inventory: PublishedInventoryReads,
    unexpected_getter: bool,
}

struct ReceiptTap {
    base_depth: usize,
    publication: Option<ProjectReadReceipt>,
    reads: Vec<(ProjectReadSlot, InventoryReadReceipt)>,
    tolerate_other_getters: bool,
    unexpected_getter: bool,
    unexpected_root: Option<std::path::PathBuf>,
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
    publish_directory_kind(if exists {
        WorkspacePathKind::Directory
    } else {
        WorkspacePathKind::Absent
    });
}

pub fn publish_directory_kind(kind: WorkspacePathKind) {
    READ_RECEIPT.with_borrow_mut(|receipt| {
        receipt.directory_kind = Some(kind);
        receipt.directory = match kind {
            WorkspacePathKind::Refused | WorkspacePathKind::Indeterminate => None,
            kind => Some(kind == WorkspacePathKind::Directory),
        };
    });
}

/// Publish the complete selected-view observation. A nested getter cannot
/// replace an observation published by its caller.
///
/// The third argument is the retired overlay-membership marker (#16342 M2):
/// selected-view projects no longer carry unsaved-buffer overlays. It is
/// accepted for callers that still pass one and ignored.
pub fn publish_path_observation(
    workspace_root: &std::path::Path,
    observation: &PathObservation,
    _overlay_membership: bool,
) {
    let depth = PROJECT_READ_DEPTH.with(Cell::get);
    if depth == 0 {
        return;
    }
    READ_RECEIPT.with_borrow_mut(|receipt| {
        if receipt
            .path_observation_depth
            .is_some_and(|outer| outer < depth)
        {
            return;
        }
        receipt.path_observation_depth = Some(depth);
        receipt.observed_path = Some(workspace_root.join(&observation.workspace_rel));
        receipt.observed_rel_path = Some(observation.workspace_rel.clone());
        receipt.observed_root = observation.observed_root.clone();
        receipt.path_kind = Some(observation.kind);
    });
}

/// Ownership refusal is a path observation, not a disk-presence observation.
pub fn publish_path_refused(root: &std::path::Path, relative: &std::path::Path) {
    READ_RECEIPT.with_borrow_mut(|receipt| {
        receipt.observed_path = Some(root.join(relative));
        receipt.path_kind = Some(WorkspacePathKind::Refused);
    });
}

/// Source admission and read-receipt replay share the same ownership authority.
pub fn project_path_kind(project: &dyn Project, relative: &std::path::Path) -> WorkspacePathKind {
    if !project.admits_source_path(relative) {
        return WorkspacePathKind::Refused;
    }
    workspace_path_kind(project.root(), relative)
}

/// Publish an ownership refusal before a path getter runs. An admitted path's
/// complete observation is published by the project getter itself, which owns
/// the selected view's kind.
fn observe_project_path(project: &dyn Project, relative: &std::path::Path) {
    if !project.admits_source_path(relative) {
        publish_path_refused(project.root(), relative);
    }
}

pub fn observed_path_kind(root: &std::path::Path, rel_path: &std::path::Path) -> WorkspacePathKind {
    let kind = workspace_path_kind(root, rel_path);
    publish_path_observation(
        root,
        &PathObservation {
            workspace_rel: rel_path.to_owned(),
            observed_root: Some(root.to_owned()),
            kind,
        },
        false,
    );
    kind
}

/// Digest the exact omission evidence a listing consumer sees. Listings do not
/// truncate omissions; unreadable or unknown enumeration is represented by a
/// typed omission instead.
pub fn workspace_omission_digest(
    certified: bool,
    omissions: &[super::project::WorkspaceFileOmission],
) -> [u8; 32] {
    #[cfg(any(test, feature = "test-support"))]
    OMISSION_DIGEST_BUILDS.with(|count| count.set(count.get() + 1));
    let mut records: Vec<_> = omissions
        .iter()
        .map(|omission| {
            (
                omission.path.as_os_str().as_encoded_bytes().to_vec(),
                omission.reason,
                omission
                    .link_target
                    .as_ref()
                    .map(|path| path.as_os_str().as_encoded_bytes().to_vec()),
                omission.bounded.as_ref().map(|bounded| {
                    (
                        bounded.tree().as_bytes().to_vec(),
                        bounded.digest(),
                        bounded.resolver().is_some(),
                    )
                }),
                omission.directory_entries.as_ref().map(|entries| {
                    entries
                        .iter()
                        .map(|path| path.as_os_str().as_encoded_bytes().to_vec())
                        .collect::<Vec<_>>()
                }),
            )
        })
        .collect();
    records.sort_unstable();
    records.dedup();
    let mut hash = super::canonical_hash::CanonicalHasher::new(b"workspace-omissions:v2");
    hash.field("certified", &[u8::from(certified)]);
    hash.field("truncated", &[0]);
    hash.sequence(
        "omissions",
        &records,
        |hash, (path, reason, target, bounded, entries)| {
            hash.value(path);
            hash.value(format!("{reason:?}").as_bytes());
            match target {
                Some(target) => {
                    hash.value(&[1]);
                    hash.value(target);
                }
                None => hash.value(&[0]),
            }
            if let Some((tree, digest, resolver)) = bounded {
                hash.value(tree);
                hash.value(digest);
                hash.value(&[u8::from(*resolver)]);
            } else {
                hash.value(&[]);
            }
            if let Some(entries) = entries {
                hash.value(b"directory-entries:v1");
                hash.sequence("entries", entries, |hash, entry| hash.value(entry));
            }
        },
    );
    hash.finish()
}

/// Attach the omission proof to the same completed inventory receipt.
pub fn publish_omission_evidence(
    certified: bool,
    omissions: Arc<Vec<super::project::WorkspaceFileOmission>>,
    cached: Option<Arc<OnceLock<[u8; 32]>>>,
) {
    if PROJECT_READ_DEPTH.with(Cell::get) == 0 && RECEIPT_TAPS.with_borrow(|taps| taps.is_empty()) {
        return;
    }
    READ_RECEIPT.with_borrow_mut(|receipt| {
        receipt.omissions = Some(OmissionEvidence::Lazy {
            certified,
            omissions,
            cached,
        });
    });
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static OMISSION_DIGEST_BUILDS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn omission_digest_build_count() -> usize {
    OMISSION_DIGEST_BUILDS.with(Cell::get)
}

/// Digest only the producer's certification, without enumerating a listing.
pub fn workspace_omission_certification_digest(certified: bool) -> [u8; 32] {
    let mut hash =
        super::canonical_hash::CanonicalHasher::new(b"workspace-omission-certification:v1");
    hash.field("certified", &[u8::from(certified)]);
    hash.finish()
}

/// Record a standalone certification getter without acquiring a listing.
pub fn record_omission_certification(project: &dyn Project, certified: bool) {
    let Some(slot) = project.project_read_slot() else {
        return;
    };
    if project_reads_suppressed() || !slot.is_capturing() {
        return;
    }
    let _guard = slot.omission_certification(project, certified);
}

pub fn publish_ignore_rules(digest: [u8; 32]) {
    READ_RECEIPT.with_borrow_mut(|receipt| receipt.ignore_rules = Some(digest));
}

pub fn publish_receipt(receipt: ProjectReadReceipt) {
    READ_RECEIPT.with_borrow_mut(|current| {
        let old = std::mem::replace(current, receipt);
        if old.path_kind.is_some() {
            current.path_kind = old.path_kind;
            current.observed_path = old.observed_path;
            current.observed_rel_path = old.observed_rel_path;
            current.observed_root = old.observed_root;
            current.path_observation_depth = old.path_observation_depth;
        }
    });
}

/// Capture every inventory that completes at the getter-relative outer
/// boundary, even when maintenance suppression prevents ordinary recording.
/// The enclosing receipt and capture stack survive both success and unwind.
pub fn capture_published_inventory_reads<T>(
    getter: impl FnOnce() -> T,
) -> (T, PublishedInventoryReads) {
    let (result, captured) = capture_inventory_reads_impl(getter, false);
    (result, captured.inventory)
}

/// Capture an inventory source for a narrow proof. Other getters are not
/// certified and cause completion to decline, rather than panicking.
#[doc(hidden)]
pub fn capture_exact_path_inventory_reads<T>(
    getter: impl FnOnce() -> T,
) -> (T, ExactInventoryCapture) {
    capture_inventory_reads_impl(getter, true)
}

fn capture_inventory_reads_impl<T>(
    getter: impl FnOnce() -> T,
    tolerate_other_getters: bool,
) -> (T, ExactInventoryCapture) {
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
                tolerate_other_getters,
                unexpected_getter: false,
                unexpected_root: None,
            });
            count
        }),
    };
    let result = getter();
    let tap = RECEIPT_TAPS.with_borrow_mut(|taps| taps.pop().expect("the getter's capture"));
    let mut captured = PublishedInventoryReads {
        publication: tap.publication.unwrap_or_else(completed_receipt),
        reads: tap.reads,
    };
    if tap.unexpected_getter {
        taint_unexpected_inventory_publication(
            &mut captured.publication,
            tap.unexpected_root.as_deref(),
        );
    }
    drop(restore);
    if project_getter_in_progress() {
        publish_receipt(captured.publication.clone());
    }
    (
        result,
        ExactInventoryCapture {
            inventory: captured,
            unexpected_getter: tap.unexpected_getter,
        },
    )
}

fn taint_unexpected_inventory_publication(
    receipt: &mut ProjectReadReceipt,
    root: Option<&std::path::Path>,
) {
    if receipt.incomplete.is_none() {
        receipt.incomplete = Some(super::project::IgnoreObservationError::new(
            root.unwrap_or_else(|| std::path::Path::new("")),
            super::project::IgnoreObservationOperation::Listing,
            io::Error::other("inventory capture observed an unrelated getter"),
        ));
    }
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
    files: &std::collections::BTreeSet<ProjectFile>,
    selection: &super::project::CapturedWorkspaceSelection,
) -> io::Result<()> {
    publish_file_set_receipt(|| file_set_receipt_from_capture(files, selection.clone()))
}

/// Publish an observation already computed from a captured selection.
pub(crate) fn publish_observed_file_set(
    files: &std::collections::BTreeSet<ProjectFile>,
    observation: &super::project::IgnoreObservation,
) -> io::Result<()> {
    publish_file_set_receipt(|| file_set_receipt_from_observation(files, observation))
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
    #[cfg(any(test, feature = "test-support"))]
    FILE_SET_RECEIPT_CALLS.with(|count| count.set(count.get() + 1));
    with_file_set_receipt_build(|| {
        let observation = project.ignore_observation_for_files(files)?;
        file_set_receipt_from_observation(files, &observation)
    })
}

/// Replay frozen inventories without live discovery. Suppress nested receipt
/// builders during the owner's selection acquisition, including default
/// captures.
pub fn workspace_file_set_receipt(project: &dyn Project) -> io::Result<ProjectReadReceipt> {
    with_file_set_receipt_build(|| {
        let files = project.all_files_shared()?;
        file_set_receipt(project, &files).map_err(Into::into)
    })
}

/// Build both digests from one acquired selection without probing live paths.
fn file_set_receipt_from_capture(
    files: &std::collections::BTreeSet<ProjectFile>,
    selection: super::project::CapturedWorkspaceSelection,
) -> Result<ProjectReadReceipt, super::project::IgnoreObservationError> {
    let observation = selection.into_observation(files)?;
    file_set_receipt_from_observation(files, &observation)
}

fn file_set_receipt_from_observation(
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
        .map(|(file, ignored)| (crate::path_utils::rel_path_string(file), ignored))
        .collect::<Vec<_>>();
    let selected = observation
        .selected
        .iter()
        .map(crate::path_utils::rel_path_string)
        .collect::<Vec<_>>();
    Ok(file_set_receipt_from_entries(paths, selected, rules_digest))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FILE_SET_RECEIPT_BUILDS: Cell<usize> = const { Cell::new(0) };
    static FILE_SET_RECEIPT_CALLS: Cell<usize> = const { Cell::new(0) };
}

/// Per-thread work counter for inventory complexity regressions.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn file_set_receipt_build_count() -> usize {
    FILE_SET_RECEIPT_BUILDS.with(Cell::get)
}

/// Count direct file_set_receipt calls, excluding other receipt builders.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn file_set_receipt_call_count() -> usize {
    FILE_SET_RECEIPT_CALLS.with(Cell::get)
}

pub(crate) fn file_set_receipt_from_entries(
    mut paths: Vec<(String, bool)>,
    selected: Vec<String>,
    rules: [u8; 32],
) -> ProjectReadReceipt {
    #[cfg(any(test, feature = "test-support"))]
    FILE_SET_RECEIPT_BUILDS.with(|count| count.set(count.get() + 1));
    paths.sort_unstable();
    let listing = workspace_selected_listing_digest(selected);
    let mut inventory =
        super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-file-inventory:v1");
    inventory.sequence("files", &paths, |hash, (path, ignored)| {
        hash.field("rel_path", path.as_bytes());
        hash.field("ignored", &[*ignored as u8]);
        hash.field("overlay", &[0]);
    });
    let empty_overlays: [&str; 0] = [];
    inventory.sequence("overlays", &empty_overlays, |hash, path| {
        hash.field("rel_path", path.as_bytes());
    });
    ProjectReadReceipt {
        listing: Some(listing),
        inventory: Some(inventory.finish()),
        ignore_rules: Some(rules),
        ..ProjectReadReceipt::default()
    }
}

/// The existing selected file-listing authority, computed from captured paths.
pub fn workspace_selected_listing_digest(mut selected: Vec<String>) -> [u8; 32] {
    selected.sort_unstable();
    let mut listing =
        super::canonical_hash::CanonicalHasher::new(b"bifrost-workspace-file-listing:v1");
    listing.sequence("files", &selected, |hash, path| {
        hash.field("rel_path", path.as_bytes());
        // Preserve the legacy overlay=false field so persisted file-set
        // receipts for unchanged disk workspaces stay identical after #16342 M2.
        hash.field("overlay", &[0]);
    });
    listing.finish()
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
type WorkspaceWalkCounts =
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, (u64, usize)>>;

#[cfg(any(test, feature = "test-support"))]
fn workspace_walk_counts() -> &'static WorkspaceWalkCounts {
    static COUNTS: std::sync::OnceLock<WorkspaceWalkCounts> = std::sync::OnceLock::new();
    COUNTS.get_or_init(Default::default)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// The measurement this thread's work belongs to. `CarriedContext`
    /// transports it to dedicated pools; work started without the measuring
    /// context has none and is not attributed to the measured read.
    static WORKSPACE_WALK_MEASUREMENT: Cell<Option<u64>> = const { Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn current_workspace_walk_measurement() -> Option<u64> {
    WORKSPACE_WALK_MEASUREMENT.with(Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn with_workspace_walk_measurement<T>(
    measurement: Option<u64>,
    read: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKSPACE_WALK_MEASUREMENT.with(|slot| slot.set(self.0));
        }
    }
    let _restore = Restore(WORKSPACE_WALK_MEASUREMENT.with(|slot| slot.replace(measurement)));
    read()
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn count_workspace_walk(root: &std::path::Path) {
    let Some(measurement) = current_workspace_walk_measurement() else {
        return;
    };
    {
        let mut counts = workspace_walk_counts().lock().unwrap();
        if let Some((owner, count)) = counts.get_mut(root)
            && *owner == measurement
        {
            *count += 1;
        }
    }
}

/// Read the active test measurement at a boundary within the measured call.
#[cfg(any(test, feature = "test-support"))]
pub fn measured_workspace_walk_count(root: &std::path::Path) -> usize {
    let measurement = current_workspace_walk_measurement().expect("active walk measurement");
    let counts = workspace_walk_counts().lock().unwrap();
    let (owner, count) = counts.get(root).expect("measured workspace root");
    assert_eq!(*owner, measurement);
    *count
}

/// Count walks for one test workspace: the measuring thread and dedicated-pool
/// work that carries its context. Unrelated background work on the same
/// workspace, such as a resident's ambient warm, does not count. Measurements
/// must not nest on one thread.
#[cfg(any(test, feature = "test-support"))]
pub fn measure_workspace_walks<T>(root: &std::path::Path, read: impl FnOnce() -> T) -> (T, usize) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_MEASUREMENT: AtomicU64 = AtomicU64::new(1);
    let measurement = NEXT_MEASUREMENT.fetch_add(1, Ordering::Relaxed);
    struct RemoveRoot<'a> {
        root: &'a std::path::Path,
        previous: Option<u64>,
    }
    impl Drop for RemoveRoot<'_> {
        fn drop(&mut self) {
            workspace_walk_counts().lock().unwrap().remove(self.root);
            WORKSPACE_WALK_MEASUREMENT.with(|slot| slot.set(self.previous));
        }
    }
    let previous = WORKSPACE_WALK_MEASUREMENT.with(Cell::get);
    assert!(
        previous.is_none(),
        "workspace walk measurements must not nest on one thread"
    );
    assert!(
        workspace_walk_counts()
            .lock()
            .unwrap()
            .insert(root.to_path_buf(), (measurement, 0))
            .is_none()
    );
    let guard = RemoveRoot { root, previous };
    WORKSPACE_WALK_MEASUREMENT.with(|slot| slot.set(Some(measurement)));
    let result = read();
    let count = workspace_walk_counts().lock().unwrap().get(root).unwrap().1;
    drop(guard);
    (result, count)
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

impl crate::retention_budget::RetainedBytes for OpaqueReadReceipt {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(self.retained_bytes)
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

/// Memo replay writes keys directly and must not bypass suppression or getter aggregation.
#[doc(hidden)]
pub fn project_read_memo_replay_blocked() -> bool {
    project_reads_suppressed() || project_getter_in_progress()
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
            exact_absence_id: Cell::new(None),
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

    pub fn omission_certification<'a>(
        &'a self,
        project: &'a dyn Project,
        certified: bool,
    ) -> ProjectListingRead<'a> {
        self.enter(
            Some(project),
            ProjectRead::OmissionCertification { certified },
        )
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
        observe_project_path(project, rel_path);
        guard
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
        observe_project_path(project, rel_path);
        guard
    }
    pub fn absolute_path<'a>(
        &'a self,
        project: &'a dyn Project,
        abs_path: &'a std::path::Path,
    ) -> ProjectListingRead<'a> {
        let guard = self.enter(Some(project), ProjectRead::AbsolutePath { abs_path });
        if let Ok(rel_path) = abs_path.strip_prefix(project.root()) {
            observe_project_path(project, rel_path);
        }
        guard
    }
    pub fn cached_inventory<T>(
        &self,
        root: &std::path::Path,
        read: impl FnOnce() -> io::Result<(super::project::SharedWorkspaceFileListing, T)>,
    ) -> io::Result<(super::project::SharedWorkspaceFileListing, T)> {
        let mut guard = self.enter(None, ProjectRead::Unattributed);
        let files = read();
        let depth = PROJECT_READ_DEPTH.with(Cell::get);
        let captured_boundary =
            RECEIPT_TAPS.with_borrow(|taps| taps.iter().any(|tap| tap.base_depth + 1 == depth));
        if guard.outermost || captured_boundary {
            match &files {
                Ok((listing, _)) => {
                    let source = super::project::FilesystemProject::from_listing(
                        root,
                        Arc::clone(listing.files()),
                    );
                    if captured_boundary {
                        let completed = completed_receipt();
                        let receipt = InventoryReadReceipt::of(&source, &completed);
                        capture_inventory_read(self, &receipt, depth - 1);
                        RECEIPT_TAPS.with_borrow_mut(|taps| {
                            for tap in taps.iter_mut().filter(|tap| tap.base_depth + 1 == depth) {
                                tap.publication = Some(completed.clone());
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
        // Dispatch selects a capturing recorder before constructing the proof.
        let completed = std::cell::OnceCell::new();
        self.dispatch(|recorder| {
            let receipt = completed.get_or_init(completed_receipt);
            if matches!(read(), ProjectRead::Inventory) {
                recorder.record_inventory(&InventoryReadReceipt::of(project, receipt));
            } else {
                recorder.record(project, read(), receipt.clone());
            }
        });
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
    exact_absence_id: Cell<Option<u64>>,
    _depth: ProjectReadDepth,
}
impl ProjectListingRead<'_> {
    /// Complete this exact Path getter only after its caller proved absence
    /// through the entire immutable source decision. The captured inventory
    /// must be the single read from the actual file-set source. Nested getters,
    /// mismatched sources and incomplete publications never emit evidence.
    #[doc(hidden)]
    pub fn complete_windowed_exact_path_absence(
        &self,
        inventory_source: &dyn Project,
        captured: &ExactInventoryCapture,
    ) -> bool {
        let unexpected_getter = captured.unexpected_getter;
        let captured = &captured.inventory;
        let Some(project) = self.project else {
            return false;
        };
        let ProjectRead::Path { rel_path } = self.read else {
            return false;
        };
        if !self.outermost
            || !project.admits_source_path(rel_path)
            || project.root() != inventory_source.root()
        {
            return false;
        }
        let Some(authority) = project
            .exact_absence_authority()
            .filter(|authority| authority.is_live())
        else {
            return false;
        };
        let Some(slot) = inventory_source.project_read_slot() else {
            return false;
        };
        let [(captured_slot, inventory)] = captured.reads.as_slice() else {
            return false;
        };
        if unexpected_getter
            || !slot.is_same_source(captured_slot)
            || inventory.source_root != inventory_source.root()
            || inventory.incomplete.is_some()
            || inventory.inventory.is_none()
            || captured.publication.incomplete.is_some()
            || captured.publication.inventory != inventory.inventory
        {
            return false;
        }
        let current_matches = READ_RECEIPT.with_borrow(|current| {
            current.incomplete.is_none()
                && current.inventory == inventory.inventory
                && current.listing == captured.publication.listing
                && current.ignore_rules == captured.publication.ignore_rules
                && current.directory.is_none()
                && current.directory_kind.is_none()
                && current.path_kind.is_none()
                && current.observed_path.is_none()
                && current.observed_root.is_none()
                && current.observed_rel_path.is_none()
                && current.path_observation_depth.is_none()
                && !current.git_ignore_presence_only
                && current.exact_absence.is_none()
        });
        if !current_matches {
            return false;
        }
        publish_path_observation(
            project.root(),
            &PathObservation {
                workspace_rel: rel_path.components().collect(),
                observed_root: None,
                kind: WorkspacePathKind::Absent,
            },
            false,
        );
        publish_exact_absence(self, project.root(), rel_path, authority);
        true
    }

    /// Keep unexpected nested reads from being mistaken for this outer
    /// getter's path evidence. Preserve any earlier incomplete cause.
    #[doc(hidden)]
    pub fn refuse_unexpected_exact_path_reads(&self, captured: &ExactInventoryCapture) {
        if captured.unexpected_getter {
            self.refuse_unverified_windowed_exact_path();
        }
    }

    /// Refuse attribution when a scoped proof invokes an unverified resolver.
    #[doc(hidden)]
    pub fn refuse_unverified_windowed_exact_path(&self) {
        let Some(project) = self.project else {
            return;
        };
        let ProjectRead::Path { rel_path } = self.read else {
            return;
        };
        READ_RECEIPT.with_borrow_mut(|receipt| {
            if receipt.incomplete.is_none() {
                receipt.incomplete = Some(super::project::IgnoreObservationError::new(
                    project.root().join(rel_path),
                    super::project::IgnoreObservationOperation::Listing,
                    io::Error::other("exact-path probe observed an unverified nested read"),
                ));
            }
        });
    }

    pub(crate) fn is_outermost(&self) -> bool {
        self.outermost
    }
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
            if captured_boundary && let Some(project) = self.project {
                if !matches!(self.read, ProjectRead::Inventory) {
                    RECEIPT_TAPS.with_borrow_mut(|taps| {
                        for tap in taps.iter_mut().filter(|tap| tap.base_depth + 1 == depth) {
                            assert!(tap.tolerate_other_getters, "listing captures require Inventory at the getter-relative outer boundary");
                            tap.unexpected_getter = true;
                            tap.unexpected_root.get_or_insert_with(|| project.root().to_path_buf());
                        }
                    });
                } else {
                    let completed = completed_receipt();
                    let receipt = InventoryReadReceipt::of(project, &completed);
                    capture_inventory_read(self.slot, &receipt, depth - 1);
                    RECEIPT_TAPS.with_borrow_mut(|taps| {
                        for tap in taps.iter_mut().filter(|tap| tap.base_depth + 1 == depth) {
                            tap.publication = Some(completed.clone());
                        }
                    });
                }
            }
        }
        // Keep nested suppression installed while recording the completed receipt. Never record a partially unwound build.
        if self.outermost && !std::thread::panicking() {
            // A proof belongs to one getter invocation, not merely the same
            // path and authority in a later or enclosing getter.
            READ_RECEIPT.with_borrow_mut(|receipt| {
                if receipt
                    .exact_absence
                    .as_ref()
                    .is_some_and(|evidence| Some(evidence.getter_id) != self.exact_absence_id.get())
                {
                    receipt.exact_absence = None;
                }
            });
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
    fn key_retained_bytes(key: &OpaqueReadReceipt) -> usize {
        key.retained_bytes()
    }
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
        reads.replay(
            |keys| self.0.0.replay(keys, reads.channels),
            |receipt| self.0.0.replay(&receipt.materialize(), reads.channels),
        );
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
            super::memo_attribution::CapturedMemoReads::flat(
                Arc::from([reads.receipt]),
                false,
                reads.channels,
                reads.first_refusal,
                reads.first_execution_refusal,
            ),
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

    #[cfg(unix)]
    #[test]
    #[hardwon("#14869: operational directory failure cannot certify a reusable negative")]
    fn indeterminate_directory_receipt_has_no_boolean_or_digest() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project = crate::analyzer::project::FilesystemProject::new(&root).unwrap();
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
        let relative = Path::new("loop/input");
        let _guard = project
            .project_read_slot()
            .unwrap()
            .directory(&project, relative);
        assert_eq!(
            project.observe_directory(relative),
            WorkspacePathKind::Indeterminate
        );
        READ_RECEIPT.with_borrow(|receipt| {
            assert_eq!(receipt.directory, None);
            assert_eq!(
                receipt.directory_kind,
                Some(WorkspacePathKind::Indeterminate)
            );
            assert_eq!(receipt.observed_rel_path.as_deref(), Some(relative));
            assert_eq!(receipt.observed_root.as_deref(), Some(root.as_path()));
            assert_eq!(observed_path_kind_digest(receipt.path_kind.unwrap()), None);
        });
        assert_eq!(
            path_kind_for_error(&io::Error::from_raw_os_error(libc::EIO)),
            WorkspacePathKind::Indeterminate
        );
    }

    #[test]
    #[hardwon("#14869: nested path observations must not overwrite the captured outer path tuple")]
    fn path_observation_is_atomic_across_nested_publication() {
        let root = Path::new("/workspace");
        let slot = ProjectReadSlot::default();
        let outer = PathObservation {
            workspace_rel: "nested/input".into(),
            observed_root: Some(root.join("nested")),
            kind: WorkspacePathKind::File,
        };
        let mut guard = slot.enter(None, ProjectRead::Unattributed);
        guard.outermost = false;
        publish_path_observation(root, &outer, true);
        {
            let _nested = slot.enter(None, ProjectRead::Unattributed);
            publish_path_observation(
                root,
                &PathObservation {
                    workspace_rel: "input".into(),
                    observed_root: Some(root.to_owned()),
                    kind: WorkspacePathKind::Absent,
                },
                false,
            );
        }
        READ_RECEIPT.with_borrow(|receipt| {
            assert_eq!(receipt.path_kind, Some(outer.kind));
            assert_eq!(
                receipt.observed_rel_path.as_ref(),
                Some(&outer.workspace_rel)
            );
            assert_eq!(receipt.observed_root, outer.observed_root);
        });
    }

    struct LiveRecorder;

    #[derive(Clone, Default)]
    struct ExactReceiptTape(
        Arc<std::sync::Mutex<Vec<ProjectReadReceipt>>>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::Mutex<Vec<InventoryReadReceipt>>>,
    );
    impl super::super::internal_memo_partitions::DeferredMemoAttribution for ExactReceiptTape {
        fn capture_deferred(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
    }
    impl ErasedReadAttribution for ExactReceiptTape {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            true
        }
        fn record(&self, _: &dyn Project, read: ProjectRead<'_>, receipt: ProjectReadReceipt) {
            if matches!(read, ProjectRead::GitIgnore { .. }) {
                self.0.lock().unwrap().push(receipt);
            }
        }
        fn record_inventory(&self, receipt: &InventoryReadReceipt) {
            self.2.lock().unwrap().push(receipt.clone());
        }
        fn capture_identity(&self) -> Option<super::super::memo_attribution::CaptureIdentity> {
            None
        }
        fn record_unattributed(&self) {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
    #[hardwon("#17234: a raw temp-root alias diverged from the canonical project root")]
    fn exact_path_completion_requires_matching_single_inventory_source_and_outer_getter() {
        if !crate::analyzer::project::rerun_test_with_symlinked_tempdir(
            "analyzer::project_reads::ignore_receipt_tests::exact_path_completion_requires_matching_single_inventory_source_and_outer_getter",
            "BIFROST_ISSUE_17234_EXACT_PATH_SOURCE_CHILD",
        ) {
            return;
        }
        use crate::analyzer::project::{FileSetProject, FilesystemProject};
        let dir = tempfile::tempdir().unwrap();
        let (project, _window) = FilesystemProject::new(dir.path())
            .unwrap()
            .with_exact_absence_window();
        // `FilesystemProject` canonicalizes its root while `FileSetProject`
        // only normalizes, so a raw temp root (the Windows runner's 8.3 alias,
        // or a Unix symlinked TMPDIR) would not match the opened project. The
        // inventory source must use the project's own root.
        let root = project.root().to_path_buf();
        let source = FileSetProject::new(root.clone(), [std::path::PathBuf::from("a.rs")]);
        // Same root and same files, but a distinct source slot is not the
        // inventory observed from the actual file set.
        let foreign = FileSetProject::new(root.clone(), [std::path::PathBuf::from("a.rs")]);
        let changed = FileSetProject::new(root, [std::path::PathBuf::from("b.rs")]);
        let path = Path::new("missing.rs");
        {
            let read = project.project_read_slot().unwrap().path(&project, path);
            let (_, receipt) = capture_exact_path_inventory_reads(|| source.all_files());
            assert!(!read.complete_windowed_exact_path_absence(&foreign, &receipt));
            assert!(read.complete_windowed_exact_path_absence(&source, &receipt));
            READ_RECEIPT.with_borrow(|receipt| {
                assert_eq!(receipt.path_kind, Some(WorkspacePathKind::Absent));
                assert_eq!(receipt.observed_rel_path.as_deref(), Some(path));
                assert!(receipt.inventory.is_some());
                assert!(
                    receipt
                        .exact_absence
                        .as_ref()
                        .is_some_and(|proof| proof.matches(&project, project.root(), path))
                );
            });
        }
        {
            let read = project.project_read_slot().unwrap().path(&project, path);
            let (_, receipt) = capture_exact_path_inventory_reads(|| source.all_files());
            changed.all_files().unwrap();
            assert!(
                !read.complete_windowed_exact_path_absence(&source, &receipt),
                "changed current publication must not inherit an earlier proof"
            );
        }
        {
            let read = project.project_read_slot().unwrap().path(&project, path);
            let (_, receipt) = capture_exact_path_inventory_reads(|| {
                source.all_files().unwrap();
                foreign.all_files().unwrap();
            });
            assert!(
                !read.complete_windowed_exact_path_absence(&source, &receipt),
                "mixed source inventory must fail closed"
            );
        }
        {
            let _outer = project
                .project_read_slot()
                .unwrap()
                .path(&project, Path::new("outer"));
            let inner = project.project_read_slot().unwrap().path(&project, path);
            let (_, receipt) = capture_exact_path_inventory_reads(|| source.all_files());
            assert!(
                !inner.complete_windowed_exact_path_absence(&source, &receipt),
                "nested proof cannot escape into an outer getter"
            );
        }
    }

    #[test]
    fn exact_inventory_tap_refuses_unrelated_getters_without_panicking() {
        use crate::analyzer::project::{FileSetProject, FilesystemProject};
        let dir = tempfile::tempdir().unwrap();
        let (project, _window) = FilesystemProject::new(dir.path())
            .unwrap()
            .with_exact_absence_window();
        let source = FileSetProject::new(dir.path(), [std::path::PathBuf::from("a.rs")]);
        let path = Path::new("missing.rs");
        let read = project.project_read_slot().unwrap().path(&project, path);
        let (_, captured) = capture_exact_path_inventory_reads(|| {
            assert!(source.file_by_rel_path(Path::new("a.rs")).is_some());
            source.all_files().unwrap();
        });
        assert!(!read.complete_windowed_exact_path_absence(&source, &captured));
        read.refuse_unexpected_exact_path_reads(&captured);
        READ_RECEIPT.with_borrow(|receipt| {
            assert!(receipt.incomplete.is_some());
            assert!(receipt.exact_absence.is_none());
        });
    }

    #[test]
    #[should_panic(
        expected = "listing captures require Inventory at the getter-relative outer boundary"
    )]
    fn tolerant_exact_tap_does_not_relax_enclosing_strict_tap() {
        use crate::analyzer::project::FileSetProject;
        let dir = tempfile::tempdir().unwrap();
        let source = FileSetProject::new(dir.path(), [std::path::PathBuf::from("a.rs")]);
        capture_published_inventory_reads(|| {
            capture_exact_path_inventory_reads(|| source.file_by_rel_path(Path::new("a.rs")))
        });
    }

    #[test]
    fn exact_absence_evidence_is_scoped_to_completed_probe_and_own_window() {
        use crate::analyzer::project::{FilesystemProject, ProjectPathAbsence};
        let dir = tempfile::tempdir().unwrap();
        let (project, guard) = FilesystemProject::new(dir.path())
            .unwrap()
            .with_exact_absence_window();
        let tape = ExactReceiptTape::default();
        project.install_read_recorder(ReadCapability::new(tape.clone()));
        let path = Path::new("missing");
        assert_eq!(
            project.probe_exact_path_absence_in_window(path),
            ProjectPathAbsence::ProvenAbsent
        );
        let receipt = tape.0.lock().unwrap().pop().unwrap();
        let observation = receipt.exact_absence.clone().unwrap();
        assert!(observation.matches(&project, project.root(), path));
        assert!(!observation.matches(&project, project.root(), Path::new("other")));
        let (other, _other_guard) = FilesystemProject::new(dir.path())
            .unwrap()
            .with_exact_absence_window();
        assert!(!observation.matches(&other, other.root(), path));
        assert!(!observation.matches(&project, Path::new("/foreign"), path));
        {
            let _ordinary = project
                .project_read_slot()
                .unwrap()
                .git_ignore(&project, path);
            publish_receipt(receipt);
        }
        assert!(
            tape.0
                .lock()
                .unwrap()
                .pop()
                .unwrap()
                .exact_absence
                .is_none(),
            "a later ordinary getter cannot inherit old proof"
        );

        std::fs::write(dir.path().join(path), "present").unwrap();
        assert_eq!(
            project.probe_exact_path_absence_in_window(path),
            ProjectPathAbsence::PresentOrUnproven
        );
        assert!(
            tape.0
                .lock()
                .unwrap()
                .pop()
                .unwrap()
                .exact_absence
                .is_none()
        );
        std::fs::remove_file(dir.path().join(path)).unwrap();
        std::fs::write(dir.path().join(".gitignore"), "ignored\n").unwrap();
        assert_eq!(
            project.probe_exact_path_absence_in_window(Path::new("ignored")),
            ProjectPathAbsence::PresentOrUnproven
        );
        assert!(
            tape.0
                .lock()
                .unwrap()
                .pop()
                .unwrap()
                .exact_absence
                .is_none()
        );
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
            assert_eq!(
                project.probe_exact_path_absence_in_window(Path::new("link/missing")),
                ProjectPathAbsence::PresentOrUnproven
            );
            assert!(
                tape.0
                    .lock()
                    .unwrap()
                    .pop()
                    .unwrap()
                    .exact_absence
                    .is_none()
            );
        }
        {
            let _outer = project
                .project_read_slot()
                .unwrap()
                .git_ignore(&project, Path::new("outer"));
            assert_eq!(
                project.probe_exact_path_absence_in_window(path),
                ProjectPathAbsence::ProvenAbsent
            );
        }
        assert!(
            tape.0
                .lock()
                .unwrap()
                .pop()
                .unwrap()
                .exact_absence
                .is_none()
        );
        drop(guard);
        assert!(!observation.matches(&project, project.root(), path));
        assert_eq!(
            project.probe_exact_path_absence_in_window(path),
            ProjectPathAbsence::ProvenAbsent
        );
        assert!(
            tape.0
                .lock()
                .unwrap()
                .pop()
                .unwrap()
                .exact_absence
                .is_none()
        );
    }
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

    #[cfg(unix)]
    #[test]
    fn cached_listing_reuses_omission_digest_without_unrecorded_recomputation() {
        use crate::analyzer::project::{FilesystemProject, WorkspaceFileListingCache};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rs"), "fn a() {}").unwrap();
        std::os::unix::fs::symlink("a.rs", root.join("link.rs")).unwrap();
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, cache).unwrap();
        let before = omission_digest_build_count();
        let listing = project.all_files_with_omissions().unwrap();
        assert!(!listing.omissions().is_empty());
        assert_eq!(omission_digest_build_count(), before);
        let (_, first) =
            capture_published_inventory_reads(|| project.all_files_with_omissions().unwrap());
        assert!(first.publication.omissions.is_some());
        assert_eq!(omission_digest_build_count(), before + 1);
        let (_, second) =
            capture_published_inventory_reads(|| project.all_files_with_omissions().unwrap());
        assert_eq!(first.publication.omissions, second.publication.omissions);
        assert_eq!(omission_digest_build_count(), before + 1);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#18704: a capturing wrapper lost omission evidence from a delegate with another slot"
    )]
    fn captured_wrapper_records_delegate_omissions_without_a_tap() {
        use crate::analyzer::project::{FilesystemProject, SharedWorkspaceFileListing};
        struct Wrapper {
            delegate: FilesystemProject,
            slot: ProjectReadSlot,
        }
        impl Project for Wrapper {
            fn root(&self) -> &Path {
                self.delegate.root()
            }
            fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
                Some(&self.slot)
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.delegate.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.delegate.all_files()
            }
            fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
                let _guard = self.slot.inventory(self);
                self.delegate.all_files_with_omissions()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.delegate.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.delegate.file_by_rel_path(path)
            }
            fn is_bifrostignored(&self, path: &Path) -> Result<bool, IgnoreObservationError> {
                self.delegate.is_bifrostignored(path)
            }
        }
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}").unwrap();
        std::os::unix::fs::symlink("a.rs", temp.path().join("link.rs")).unwrap();
        let delegate = FilesystemProject::new(temp.path()).unwrap();
        let tape = ExactReceiptTape::default();
        let slot = ProjectReadSlot::default();
        slot.install(ReadCapability::new(tape.clone()));
        assert!(!delegate.project_read_slot().unwrap().is_capturing());
        let wrapper = Wrapper { delegate, slot };
        let listing = wrapper.all_files_with_omissions().unwrap();
        assert!(!listing.omissions().is_empty());
        let receipts = tape.2.lock().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            receipts[0].omissions,
            Some(workspace_omission_digest(true, listing.omissions()))
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#18704: a recorder installed after omission publication missed the dependency")]
    fn late_recorder_consumes_published_omission_evidence() {
        use crate::analyzer::project::FilesystemProject;
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("a.rs"), "fn a() {}").unwrap();
        std::os::unix::fs::symlink("a.rs", temp.path().join("link.rs")).unwrap();
        let project = FilesystemProject::new(temp.path()).unwrap();
        let slot = ProjectReadSlot::default();
        let before = omission_digest_build_count();
        READ_RECEIPT.with_borrow_mut(|receipt| *receipt = ProjectReadReceipt::default());
        publish_omission_evidence(true, Arc::new(Vec::new()), None);
        READ_RECEIPT.with_borrow(|receipt| assert!(receipt.omissions.is_none()));
        assert_eq!(omission_digest_build_count(), before);
        let guard = slot.inventory(&project);
        let listing = project.all_files_with_omissions().unwrap();
        assert!(!listing.omissions().is_empty());
        assert_eq!(omission_digest_build_count(), before);
        let tape = ExactReceiptTape::default();
        slot.install(ReadCapability::new(tape.clone()));
        drop(guard);
        assert_eq!(omission_digest_build_count(), before + 1);
        let receipts = tape.2.lock().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            receipts[0].omissions,
            Some(workspace_omission_digest(true, listing.omissions()))
        );
        drop(receipts);
        let after = omission_digest_build_count();
        project.all_files_with_omissions().unwrap();
        assert_eq!(omission_digest_build_count(), after);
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
            .into_observation(observed.listing.files())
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
    /// Each getter call's recorded reads, as (read, digest missing).
    #[cfg(unix)]
    #[derive(Clone, Default)]
    struct DigestTape(Arc<std::sync::Mutex<Vec<(&'static str, bool)>>>);
    #[cfg(unix)]
    impl super::super::internal_memo_partitions::DeferredMemoAttribution for DigestTape {
        fn capture_deferred(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
    }
    #[cfg(unix)]
    impl ErasedReadAttribution for DigestTape {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            true
        }
        fn record(&self, _: &dyn Project, read: ProjectRead<'_>, receipt: ProjectReadReceipt) {
            let entry = match read {
                ProjectRead::Listing => ("listing", receipt.listing.is_none()),
                ProjectRead::IgnoreRules => ("ignore_rules", receipt.ignore_rules.is_none()),
                _ => panic!("only listing and ignore-rule getters record here"),
            };
            self.0.lock().unwrap().push(entry);
        }
        fn record_inventory(&self, receipt: &InventoryReadReceipt) {
            self.0
                .lock()
                .unwrap()
                .push(("inventory", receipt.inventory.is_none()));
        }
        fn capture_identity(&self) -> Option<super::super::memo_attribution::CaptureIdentity> {
            None
        }
        fn record_unattributed(&self) {
            self.0.lock().unwrap().push(("unattributed", true));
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

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#18564: a replaced multi-root checkout failed before the read guard, so a capture recorded nothing for the failed read and could be reused"
    )]
    fn multi_root_binding_failure_records_the_failed_read() {
        use crate::analyzer::project::MultiRootProject;
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let child = root.join("repo");
        crate::test_support::write_file(&child, "source.rs", "original");
        crate::test_support::write_file(&root.join("replacement"), "source.rs", "replacement");
        let project = MultiRootProject::new([root.clone(), child.clone()]).unwrap();
        let tape = DigestTape::default();
        assert!(project.install_read_recorder(ReadCapability::new(tape.clone())));
        let files = BTreeSet::new();
        // A successful read records its digest, so the tape sees real receipts.
        project.all_files_with_omissions().unwrap();
        assert_eq!(
            tape.0.lock().unwrap().drain(..).collect::<Vec<_>>(),
            [("inventory", false)]
        );

        std::fs::rename(&child, root.join("moved")).unwrap();
        std::fs::rename(root.join("replacement"), &child).unwrap();
        type Getter<'a> = (&'static str, Box<dyn Fn() -> io::Result<()> + 'a>);
        let getters: [Getter<'_>; 7] = [
            ("inventory", Box::new(|| project.all_files().map(drop))),
            // The outer guard records; the nested one adds nothing.
            (
                "inventory",
                Box::new(|| project.all_files_with_omissions().map(drop)),
            ),
            (
                "inventory",
                Box::new(|| project.cached_omissions_if_available().map(drop)),
            ),
            (
                "inventory",
                Box::new(|| project.cached_listing_if_available().map(drop)),
            ),
            (
                "listing",
                Box::new(|| {
                    project
                        .cached_analyzable_files_from(&files, Language::Rust)
                        .map(drop)
                }),
            ),
            (
                "listing",
                Box::new(|| {
                    project
                        .analyzable_files_from(&files, Language::Rust)
                        .map(drop)
                }),
            ),
            (
                "ignore_rules",
                Box::new(|| project.ignore_rules_digest().map(drop)),
            ),
        ];
        for (index, (read, getter)) in getters.iter().enumerate() {
            let error = getter().unwrap_err();
            assert!(
                crate::contained_read::refusal(&error).is_some(),
                "getter {index}: {error:?}"
            );
            // A missing digest is what analysis records as an unattributed
            // read, which keeps the capture from being reused.
            assert_eq!(
                tape.0.lock().unwrap().drain(..).collect::<Vec<_>>(),
                [(*read, true)],
                "getter {index}"
            );
        }
    }
}

#[cfg(test)]
mod workspace_walk_measurement_tests {
    use super::*;
    use crate::analyzer::carried_context::CarriedContext;
    use brokk_bifrost_test_macros::hardwon;
    use std::path::Path;

    #[test]
    #[hardwon("#17493: a background workspace walk counted against a measured query")]
    fn measured_walks_count_only_the_measuring_context() {
        let root = Path::new("/workspace/measured-walks");
        // Work that entered its context before the measurement is background
        // work, even when it runs during the measured closure.
        let background = CarriedContext::current();
        let ((), walks) = measure_workspace_walks(root, || {
            // The measuring thread is measured.
            count_workspace_walk(root);
            // A raw thread has no measuring context.
            std::thread::spawn(|| count_workspace_walk(root))
                .join()
                .unwrap();
            // A background context stays unmeasured.
            let context = background.clone();
            std::thread::spawn(move || context.run(|| count_workspace_walk(root)))
                .join()
                .unwrap();
            // Dedicated-pool work that carries the caller's context is part of
            // the measured read.
            let context = CarriedContext::current();
            std::thread::spawn(move || context.run(|| count_workspace_walk(root)))
                .join()
                .unwrap();
        });
        assert_eq!(
            walks, 2,
            "the measuring thread and its transported work count; background work does not"
        );
        // The guard removed the root, so a later unmeasured walk is a no-op.
        count_workspace_walk(root);
        let context = background;
        let ((), walks) = measure_workspace_walks(root, || {
            std::thread::spawn(move || context.run(|| count_workspace_walk(root)))
                .join()
                .unwrap();
        });
        assert_eq!(walks, 0);
    }
}

#[cfg(test)]
mod owned_path_receipt_regressions {
    use super::*;
    use crate::analyzer::project::FilesystemProject;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: ownership refusal left a physical File receipt on a NotFound getter"
    )]
    fn refused_getter_records_refused_receipt() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join(".bifrost/cache")).unwrap();
        std::fs::write(temp.path().join(".bifrost/cache/private.rs"), "private").unwrap();
        std::fs::write(temp.path().join("public.rs"), "fn public() {}\n").unwrap();
        let project = Arc::new(FilesystemProject::new(temp.path()).unwrap());
        // Inspect while the enclosing request still owns the receipt;
        // dropping its outer guard deliberately clears thread-local state.
        let _request = project.project_read_slot().unwrap().listing(&*project);
        let answer = project.file_by_rel_path(std::path::Path::new(".bifrost/cache/private.rs"));
        let captured = READ_RECEIPT.with_borrow(Clone::clone);
        assert!(answer.is_none());
        assert_eq!(captured.path_kind, Some(WorkspacePathKind::Refused));
        assert_eq!(
            project_path_kind(&*project, std::path::Path::new(".bifrost/cache/private.rs")),
            WorkspacePathKind::Refused
        );
    }
}

#[cfg(test)]
mod owned_listing_receipt_regression {
    use crate::analyzer::project::{FileSetProject, Project};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20757: directory-link certificates must not change legacy omission digests"
    )]
    fn omission_receipt_changes_when_link_target_changes() {
        use super::workspace_omission_digest;
        use crate::analyzer::project::{WorkspaceFileOmission, WorkspaceFileOmissionReason};
        use std::path::PathBuf;
        use std::sync::Arc;
        let mut row = WorkspaceFileOmission {
            directory_entries: None,
            path: "alias".into(),
            reason: WorkspaceFileOmissionReason::Symlink,
            link_target: Some("first".into()),
            bounded: None,
        };
        let before = workspace_omission_digest(true, &[row.clone()]);
        // Preserve the original omission receipt when no additional evidence
        // is present: old cached receipts must retain their byte identity.
        assert_eq!(
            before,
            [
                5, 162, 87, 184, 29, 174, 27, 195, 129, 34, 247, 174, 52, 84, 180, 213, 195, 15,
                76, 154, 48, 213, 110, 133, 86, 152, 182, 241, 39, 241, 84, 35,
            ]
        );
        row.directory_entries = Some(Arc::from([]));
        assert_ne!(before, workspace_omission_digest(true, &[row.clone()]));
        row.directory_entries = Some(Arc::from([PathBuf::from("a.txt")]));
        let one = workspace_omission_digest(true, &[row.clone()]);
        let mut uncertified = row.clone();
        uncertified.directory_entries = None;
        assert_ne!(
            one,
            workspace_omission_digest(true, &[uncertified, row.clone()])
        );
        row.directory_entries = Some(Arc::from([PathBuf::from("a.txt"), PathBuf::from("b.txt")]));
        assert_ne!(one, workspace_omission_digest(true, &[row.clone()]));
        row.directory_entries = None;
        row.link_target = Some("second".into());
        assert_ne!(before, workspace_omission_digest(true, &[row.clone()]));
        row.link_target = None;
        assert_ne!(before, workspace_omission_digest(true, &[row]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: filtered selected inventories must publish the receipt of their actual result"
    )]
    fn file_set_filtered_receipt_matches_fresh_selection() {
        use crate::analyzer::project_reads::capture_published_inventory_reads;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let project = FileSetProject::new(root, ["catalog/private.rs".into(), "normal.rs".into()]);
        let (_, before) = capture_published_inventory_reads(|| project.all_files().unwrap());
        project.configure_generated_directories(&[root.join("catalog")]);
        let (filtered, after) = capture_published_inventory_reads(|| project.all_files().unwrap());
        let fresh = FileSetProject::new(root, ["normal.rs".into()]);
        let (expected, fresh_receipt) =
            capture_published_inventory_reads(|| fresh.all_files().unwrap());
        assert_eq!(filtered, expected);
        assert_ne!(before.publication.listing, after.publication.listing);
        assert_eq!(after.publication.listing, fresh_receipt.publication.listing);
        let (listing, omissions_receipt) =
            capture_published_inventory_reads(|| project.all_files_with_omissions().unwrap());
        assert_eq!(**listing.files(), expected);
        assert_eq!(
            omissions_receipt.publication.listing,
            fresh_receipt.publication.listing
        );
    }
}
