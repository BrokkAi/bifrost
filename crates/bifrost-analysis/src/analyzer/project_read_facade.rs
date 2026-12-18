//! Legacy/custom Projects without a recorder slot enter analysis through this facade.
use super::{Language, Project, ProjectFile, ProjectSourceSnapshot};
use crate::analyzer::store::Oid;
use crate::analyzer::store::liveness::LiveSnapshot;
use crate::analyzer::tree_sitter_analyzer::{
    GenerationListingUnavailable, GenerationWorkspaceMembership, PinnedSourceBytes,
    PinnedSourceRecord, pinned_source_size,
};
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::project::{
    AsProject, BinarySourceRejection, ProjectFileSnapshot, is_nul_binary_source,
};
use brokk_bifrost_core::analyzer::project::{
    ObservedWorkspaceFileListing, ProjectCoverage, ProjectViewStamp, SelectedPathAbsence,
    SharedWorkspaceFileListing, WorkspaceFileOmissionReason,
};
use brokk_bifrost_core::analyzer::project_reads::{
    PathObservation, ProjectReadSlot, ReadCapability, WorkspacePathKind, listing_read,
    publish_directory_kind, publish_file_set, publish_path_observation, publish_path_refused,
};
use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

pub(super) fn with_project_read_slot(project: Arc<dyn Project>) -> Arc<dyn Project> {
    if project.project_read_slot().is_some() {
        project
    } else {
        Arc::new(ProjectReadFacade {
            delegate: ProjectDelegate::Owned(project),
            project_reads: ProjectReadSlot::default(),
            listing: None,
            pinned: None,
            configuration_omissions_complete: false,
            listing_covered_prefixes: None,
            listing_membership: None,
        })
    }
}

/// Install the view of a live project that has pinned its generation.
///
/// The returned project answers every source-byte read from the pinned
/// generation: the generation's frozen listing, its indexed identities, the
/// exact bytes the view retained for files the object database cannot
/// reproduce, and immutable Git blobs by OID. The workspace's empty view does
/// not read the delegate's working tree.
///
/// `sources` carries one entry per pinned language delegate. A composite
/// workspace installs one facade over all of them, so a source identity from
/// any delegate resolves even when another delegate owns the first one.
#[cfg(all(test, unix))]
fn with_pinned_sources(
    project: Arc<dyn Project>,
    listing: Result<SharedWorkspaceFileListing, GenerationListingUnavailable>,
    sources: Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)>,
    budget: &RetentionBudget,
) -> Arc<dyn Project> {
    let paths = PinnedPathIndex::new(project.root(), &listing, budget);
    paths.register_sources(&sources);
    let owned_paths = project.analyzer_owned_paths();
    let pinned = PinnedSourceView::new(project.root(), paths, sources, None, None, owned_paths);
    let listing_covered_prefixes = project.listing_covered_prefixes();
    Arc::new(ProjectReadFacade {
        delegate: ProjectDelegate::Owned(project),
        project_reads: ProjectReadSlot::default(),
        listing: Some(listing),
        pinned: Some(pinned),
        configuration_omissions_complete: false,
        listing_covered_prefixes,
        listing_membership: None,
    })
}

/// Pin a live empty workspace, capturing listed non-source files on first read.
#[cfg(test)]
pub(super) fn with_live_empty_pinned_sources(
    project: Arc<dyn Project>,
    listing: Result<SharedWorkspaceFileListing, GenerationListingUnavailable>,
    budget: &RetentionBudget,
) -> Arc<dyn Project> {
    with_live_empty_pinned_sources_with_contract(project, listing, budget, false)
}

pub(super) fn with_live_empty_pinned_sources_with_contract(
    project: Arc<dyn Project>,
    listing: Result<SharedWorkspaceFileListing, GenerationListingUnavailable>,
    budget: &RetentionBudget,
    configuration_omissions_complete: bool,
) -> Arc<dyn Project> {
    let paths = PinnedPathIndex::new(project.root(), &listing, budget);
    let owned_paths = project.analyzer_owned_paths();
    paths.register_source_claims(Language::ANALYZABLE.to_vec(), BTreeSet::new());
    let pinned = PinnedSourceView::new(
        project.root(),
        paths,
        Vec::new(),
        None,
        Some(Arc::clone(&project)),
        owned_paths,
    );
    let listing_covered_prefixes = project.listing_covered_prefixes();
    Arc::new(ProjectReadFacade {
        delegate: ProjectDelegate::Owned(project),
        project_reads: ProjectReadSlot::default(),
        listing: Some(listing),
        pinned: Some(pinned),
        configuration_omissions_complete,
        listing_covered_prefixes,
        listing_membership: None,
    })
}

/// Install selected configuration identities alongside pinned source identities.
/// The store supplies bytes from the selected revision, never from live disk.
#[cfg(test)]
pub(super) fn with_pinned_sources_and_configuration(
    project: Arc<dyn Project>,
    listing: Result<SharedWorkspaceFileListing, GenerationListingUnavailable>,
    sources: Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)>,
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    paths: &Arc<PinnedPathIndex>,
    snapshots: impl IntoIterator<Item = brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId>,
) -> Arc<dyn Project> {
    with_pinned_sources_and_configuration_with_contract(
        project, listing, sources, store, paths, snapshots, false,
    )
}

pub(super) fn with_pinned_sources_and_configuration_with_contract(
    project: Arc<dyn Project>,
    listing: Result<SharedWorkspaceFileListing, GenerationListingUnavailable>,
    sources: Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)>,
    store: Arc<crate::analyzer::store::AnalyzerStore>,
    paths: &Arc<PinnedPathIndex>,
    snapshots: impl IntoIterator<Item = brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId>,
    configuration_omissions_complete: bool,
) -> Arc<dyn Project> {
    let cache = store
        .retention_budget()
        .region("analysis.pinned_configuration_inputs", None);
    let snapshots: Vec<_> = snapshots.into_iter().collect();
    let registration_bytes = 512usize
        .saturating_add(sources.len().saturating_mul(64))
        .saturating_add(
            snapshots
                .iter()
                .map(|snapshot| {
                    256 + snapshot.lang.len() * 4 + snapshot.workspace_id.as_str().len() * 4
                })
                .sum::<usize>(),
        );
    paths
        .registrations
        .lock()
        .expect("pinned index poisoned")
        .push(AllocationCharge::acquire_required(
            &paths.budget,
            registration_bytes,
        ));
    paths.register_sources(&sources);
    let mut configurations = paths.configurations.lock().expect("pinned index poisoned");
    assert!(
        configurations
            .iter()
            .all(|(registered, _)| Arc::ptr_eq(registered, &store)),
        "a pinned path index serves one workspace store"
    );
    Arc::make_mut(&mut configurations).push((Arc::clone(&store), snapshots.clone()));
    drop(configurations);
    let live_project = (project.host_external_context().is_none()).then(|| Arc::clone(&project));
    let owned_paths = project.analyzer_owned_paths();
    let configuration = PinnedConfigurationInputs {
        failures: store.selected_failure_counter().clone(),
        presence_cache: store
            .retention_budget()
            .region("analysis.pinned_configuration_presence", None),
        cache,
    };
    let pinned = PinnedSourceView::new(
        project.root(),
        Arc::clone(paths),
        sources,
        Some(configuration),
        live_project,
        owned_paths,
    );
    let listing_covered_prefixes = project.listing_covered_prefixes();
    Arc::new(ProjectReadFacade {
        delegate: ProjectDelegate::Owned(project),
        project_reads: ProjectReadSlot::default(),
        listing: Some(listing),
        pinned: Some(pinned),
        configuration_omissions_complete,
        listing_covered_prefixes,
        listing_membership: None,
    })
}

#[cfg(test)]
thread_local! {
    static CONFIGURATION_PRESENCE_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CONFIGURATION_PRESENCE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Raw reads of an unindexed live file, which a bounded snapshot must
    /// refuse from the file's size before taking one.
    static LIVE_UNINDEXED_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Retained configuration BLOB fetches, which a bounded read must decide
    /// from the SQL length before taking one.
    static CONFIGURATION_BLOB_FETCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn live_unindexed_reads_for_test() -> usize {
    LIVE_UNINDEXED_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn configuration_blob_fetches_for_test() -> usize {
    CONFIGURATION_BLOB_FETCHES.with(std::cell::Cell::get)
}

type PinnedConfigurationSelection = (
    Arc<crate::analyzer::store::AnalyzerStore>,
    Vec<brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId>,
);

type PinnedConfigurationCacheKey = (usize, PathBuf);

struct PinnedConfigurationInputs {
    failures: brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter,
    cache: brokk_bifrost_core::retention_budget::BudgetRegion<
        PinnedConfigurationCacheKey,
        Option<Vec<u8>>,
    >,
    presence_cache: brokk_bifrost_core::retention_budget::BudgetRegion<
        PinnedConfigurationCacheKey,
        Option<bool>,
    >,
}

fn selected_configuration_presence(
    configurations: &[PinnedConfigurationSelection],
    path: &str,
    refused_path: &Path,
) -> io::Result<Option<bool>> {
    let mut presence = None;
    let requested_path = [path.to_owned()];
    for (store, snapshots) in configurations {
        for snapshot in snapshots {
            for row in store
                .selected_configuration_inputs_at_paths(
                    snapshot,
                    &requested_path,
                    &crate::CancellationToken::new(),
                )
                .map_err(super::workspace::selected_store_failure)?
            {
                let value = row
                    .file_present
                    .ok_or_else(|| pinned_refusal(refused_path))?;
                if presence.is_some_and(|previous| previous != value) {
                    return Err(pinned_refusal(refused_path));
                }
                presence = Some(value);
            }
        }
    }
    Ok(presence)
}

fn selected_configuration_bytes(
    configurations: &[PinnedConfigurationSelection],
    path: &str,
) -> io::Result<Option<Vec<u8>>> {
    #[cfg(test)]
    CONFIGURATION_BLOB_FETCHES.with(|fetches| fetches.set(fetches.get() + 1));
    let mut selected: Option<Vec<u8>> = None;
    for (store, snapshots) in configurations {
        for snapshot in snapshots {
            if let Some(bytes) = store
                .selected_configuration_source(snapshot, path)
                .map_err(super::workspace::selected_store_failure)?
            {
                if let Some(previous) = &selected
                    && previous != &bytes
                {
                    return Err(io::Error::other(format!(
                        "conflicting selected configuration bytes for {path}"
                    )));
                }
                selected = Some(bytes);
            }
        }
    }
    Ok(selected)
}

// Count independently selected bodies as well as their maximum size. Length
// alone cannot prove that two equal-sized bodies agree.
fn selected_configuration_lengths(
    configurations: &[PinnedConfigurationSelection],
    path: &str,
) -> io::Result<(usize, Option<u64>, bool)> {
    let mut count = 0;
    let mut maximum: Option<u64> = None;
    let mut equal = true;
    for (store, snapshots) in configurations {
        for snapshot in snapshots {
            if let Some(length) = store
                .selected_configuration_source_length(snapshot, path)
                .map_err(super::workspace::selected_store_failure)?
            {
                count += 1;
                equal &= maximum.is_none_or(|old| old == length);
                maximum = Some(maximum.map_or(length, |old| old.max(length)));
            }
        }
    }
    Ok((count, maximum, equal))
}

// Input rows carry the content OID used to join each retained BLOB. Equal
// OIDs prove agreement without materializing any body.
fn selected_configuration_oids_agree(
    configurations: &[PinnedConfigurationSelection],
    path: &str,
) -> io::Result<bool> {
    let mut oid = None;
    let requested = [path.to_owned()];
    for (store, snapshots) in configurations {
        for snapshot in snapshots {
            for row in store
                .selected_configuration_inputs_at_paths(
                    snapshot,
                    &requested,
                    &crate::CancellationToken::new(),
                )
                .map_err(super::workspace::selected_store_failure)?
            {
                if row.file_present == Some(true) {
                    if oid.is_some_and(|previous| previous != row.blob_oid) {
                        return Ok(false);
                    }
                    oid = Some(row.blob_oid);
                }
            }
        }
    }
    Ok(oid.is_some())
}

#[cfg(unix)]
fn has_literal_unix_backslash(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    path.components().any(|component| {
        matches!(component, Component::Normal(name) if name.as_bytes().contains(&b'\\'))
    })
}

#[cfg(not(unix))]
fn has_literal_unix_backslash(_path: &Path) -> bool {
    false
}

/// The pinned generation a facade serves instead of the delegate's working
/// tree.
struct PinnedSourceView {
    /// One pinned identity source per language delegate. A source read may
    /// resolve from any of them: the composite workspace indexes a file in
    /// exactly one delegate.
    sources: Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)>,
    configuration: Option<PinnedConfigurationInputs>,
    live_project: Option<Arc<dyn Project>>,
    /// Analyzer-owned namespace as it existed when this generation was pinned.
    owned_paths: Arc<brokk_bifrost_core::analyzer::project::AnalyzerOwnedPaths>,
    root: PathBuf,
    /// The frozen listing's path index, or `None` when the generation never
    /// observed a listing. A missing listing fails every path query closed;
    /// it is never replaced with a live disk probe.
    paths: Arc<PinnedPathIndex>,
}

enum ConfigurationAnswer {
    Absent,
    OverBound,
    Bytes(Vec<u8>),
}

enum PinnedLiveError {
    Refused(brokk_bifrost_core::contained_read::ContainedReadRefusal),
    /// The live project's own read refused the bytes as binary.
    Binary,
    Other(Box<str>),
    Oversized(usize),
}

impl PinnedLiveError {
    /// The error every reader replays for this observation. `None` for the
    /// source cap's oversized verdict, which readers answer as no source.
    fn to_io_error(&self) -> Option<io::Error> {
        match self {
            Self::Refused(refusal) => Some(io::Error::new(
                io::ErrorKind::PermissionDenied,
                refusal.clone(),
            )),
            Self::Binary => Some(io::Error::new(
                io::ErrorKind::InvalidData,
                BinarySourceRejection,
            )),
            Self::Other(message) => Some(io::Error::other(message.to_string())),
            Self::Oversized(_) => None,
        }
    }
}

type LiveObservation = Result<Box<[u8]>, PinnedLiveError>;

/// The view's single immutable observation of one live unindexed file (bytes,
/// or the error that stands for them) and its charge. The first publication
/// wins, and every reader is a pure projection of it.
type PinnedLiveFile = (LiveObservation, AllocationCharge);

/// One charged path index shared by all facades of a pinned generation.
#[doc(hidden)]
pub struct PinnedPathIndex {
    paths: Option<FrozenPinnedPaths>,
    budget: RetentionBudget,
    live_files: Mutex<BTreeMap<PathBuf, PinnedLiveFile>>,
    indexed: Mutex<Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)>>,
    source_claims: Mutex<(Vec<Language>, BTreeSet<PathBuf>)>,
    registrations: Mutex<Vec<AllocationCharge>>,
    configurations: Mutex<Arc<Vec<PinnedConfigurationSelection>>>,
    _charge: AllocationCharge,
}

impl PinnedPathIndex {
    pub(super) fn register_sources(&self, sources: &[(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)]) {
        let mut indexed = self.indexed.lock().expect("pinned index poisoned");
        for (snapshot, bytes) in sources {
            if !indexed.iter().any(|(known_snapshot, known_bytes)| {
                Arc::ptr_eq(snapshot, known_snapshot) && Arc::ptr_eq(bytes, known_bytes)
            }) {
                indexed.push((Arc::clone(snapshot), Arc::clone(bytes)));
            }
        }
    }

    /// Clone immutable registrations once for batch readers such as the
    /// structural census, rather than locking once per file.
    pub(super) fn registered_sources(&self) -> Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)> {
        self.indexed.lock().expect("pinned index poisoned").clone()
    }

    pub(super) fn registered_source_size_reader(
        &self,
    ) -> impl Fn(&ProjectFile) -> Option<u64> + Send + Sync + 'static {
        let sources = self.registered_sources();
        move |file| {
            sources
                .iter()
                .find_map(|(snapshot, pinned)| pinned_source_size(snapshot, pinned, file))
        }
    }

    pub(super) fn register_source_claims(
        &self,
        languages: Vec<Language>,
        refused: BTreeSet<PathBuf>,
    ) {
        let bytes = 512
            + languages.capacity() * std::mem::size_of::<Language>()
            + refused
                .iter()
                .map(|path| 128 + path.as_os_str().len() * 4)
                .sum::<usize>();
        self.registrations
            .lock()
            .expect("pinned index poisoned")
            .push(AllocationCharge::acquire_required(&self.budget, bytes));
        *self.source_claims.lock().expect("pinned index poisoned") = (languages, refused);
    }

    #[doc(hidden)]
    pub fn new(
        root: &Path,
        listing: &Result<SharedWorkspaceFileListing, GenerationListingUnavailable>,
        budget: &RetentionBudget,
    ) -> Arc<Self> {
        let paths = listing
            .as_ref()
            .ok()
            .map(|listing| FrozenPinnedPaths::new(root, listing));
        let bytes = allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
            .saturating_add(paths.as_ref().map_or(0, FrozenPinnedPaths::retained_bytes));
        Arc::new(Self {
            paths,
            budget: budget.clone(),
            live_files: Mutex::new(BTreeMap::new()),
            indexed: Mutex::new(Vec::new()),
            source_claims: Mutex::new((Vec::new(), BTreeSet::new())),
            registrations: Mutex::new(Vec::new()),
            configurations: Mutex::new(Arc::new(Vec::new())),
            _charge: AllocationCharge::acquire_required(budget, bytes),
        })
    }
}

/// The path answers a pinned generation can give from its frozen listing
/// alone, without touching the delegate's working tree.
struct FrozenPinnedPaths {
    /// Normalized workspace-relative path to its listed file.
    files_by_rel: BTreeMap<PathBuf, ProjectFile>,
    /// Every proper ancestor directory of a listed file, plus the empty root.
    directories: BTreeSet<PathBuf>,
    /// Immediate file and directory entries per parent directory.
    entries_by_parent: BTreeMap<PathBuf, BTreeSet<ProjectFile>>,
    /// Legacy slash keys for listed Unix filenames containing backslashes.
    /// These are sparse because ordinary file lookups never need this map.
    legacy_backslash_keys: BTreeSet<String>,
    /// Normalized omission paths. A query at or below one cannot be proved
    /// absent, exactly as an unreadable live traversal could not be.
    omissions: Vec<(PathBuf, WorkspaceFileOmissionReason)>,
}

impl FrozenPinnedPaths {
    fn new(root: &Path, listing: &SharedWorkspaceFileListing) -> Self {
        let (files, omissions, _) = listing.parts();
        let mut frozen = Self {
            files_by_rel: BTreeMap::new(),
            directories: BTreeSet::new(),
            entries_by_parent: BTreeMap::new(),
            legacy_backslash_keys: BTreeSet::new(),
            omissions: omissions
                .iter()
                .filter_map(|omission| {
                    normalize_relative_for_index(&omission.path).map(|path| (path, omission.reason))
                })
                .collect(),
        };
        frozen.directories.insert(PathBuf::new());
        for file in files.iter() {
            let Some(rel) = normalize_relative_for_index(file.rel_path()) else {
                continue;
            };
            if has_literal_unix_backslash(file.rel_path()) {
                frozen
                    .legacy_backslash_keys
                    .insert(crate::path_utils::rel_path_string(file));
            }
            let mut ancestor = rel.parent();
            while let Some(directory) = ancestor {
                frozen.directories.insert(directory.to_path_buf());
                ancestor = directory.parent();
            }
            if let Some(parent) = rel.parent() {
                frozen
                    .entries_by_parent
                    .entry(parent.to_path_buf())
                    .or_default()
                    .insert(file.clone());
            }
            frozen.files_by_rel.insert(rel, file.clone());
        }
        // A listed file names its ancestor directories; each of them is an
        // immediate entry of its own parent, as a disk enumeration reports.
        for directory in frozen.directories.iter() {
            if directory.as_os_str().is_empty() {
                continue;
            }
            if let Some(parent) = directory.parent() {
                frozen
                    .entries_by_parent
                    .entry(parent.to_path_buf())
                    .or_default()
                    .insert(ProjectFile::new(root.to_path_buf(), directory.clone()));
            }
        }
        frozen
    }

    fn retained_bytes(&self) -> usize {
        // These trees only receive inserts. Rust's B-tree nodes contain at
        // least five entries apart from the root. Bound each node as an
        // internal node, with eleven key/value slots, twelve child pointers,
        // metadata and alignment; count ProjectFile Arcs conservatively too.
        fn tree_slots<T>(len: usize) -> usize {
            if len == 0 {
                return 0;
            }
            let nodes = len.div_ceil(5) + 1;
            nodes.saturating_mul(allocation_size(
                2 * (11 * std::mem::size_of::<T>() + 12 * std::mem::size_of::<usize>() + 64),
            ))
        }
        let files = tree_slots::<(PathBuf, ProjectFile)>(self.files_by_rel.len())
            + self
                .files_by_rel
                .iter()
                .map(|(path, file)| allocation_size(path.capacity()) + file.retained_bytes())
                .sum::<usize>();
        let directories = tree_slots::<PathBuf>(self.directories.len())
            + self
                .directories
                .iter()
                .map(|path| allocation_size(path.capacity()))
                .sum::<usize>();
        let entries = tree_slots::<(PathBuf, BTreeSet<ProjectFile>)>(self.entries_by_parent.len())
            + self
                .entries_by_parent
                .iter()
                .map(|(path, children)| {
                    allocation_size(path.capacity())
                        + tree_slots::<ProjectFile>(children.len())
                        + children
                            .iter()
                            .map(ProjectFile::retained_bytes)
                            .sum::<usize>()
                })
                .sum::<usize>();
        let omissions = allocation_size(
            self.omissions.capacity()
                * std::mem::size_of::<(PathBuf, WorkspaceFileOmissionReason)>(),
        ) + self
            .omissions
            .iter()
            .map(|(path, _)| allocation_size(path.capacity()))
            .sum::<usize>();
        let legacy_backslash_keys = tree_slots::<String>(self.legacy_backslash_keys.len())
            + self
                .legacy_backslash_keys
                .iter()
                .map(|key| allocation_size(key.capacity()))
                .sum::<usize>();
        files
            .saturating_add(directories)
            .saturating_add(entries)
            .saturating_add(omissions)
            .saturating_add(legacy_backslash_keys)
    }

    fn is_omitted(&self, rel: &Path) -> bool {
        self.omissions
            .iter()
            .any(|(omitted, _)| omitted.as_os_str().is_empty() || rel.starts_with(omitted))
    }

    /// Whether the frozen listing may be missing immediate entries of
    /// `parent`.
    ///
    /// An omission at or above `parent` hides the directory itself. An
    /// omission below `parent` hides a descendant, and with it every
    /// intermediate directory that would otherwise be one of `parent`'s
    /// entries. `Path::starts_with` treats every path as starting with the
    /// empty root, so any omission makes the root listing incomplete.
    fn omits_entries_under(&self, parent: &Path) -> bool {
        self.is_omitted(parent)
            || self
                .omissions
                .iter()
                .any(|(omitted, _)| omitted.starts_with(parent))
    }

    /// The frozen kind of an already validated relative path.
    fn kind(&self, rel: &Path) -> WorkspacePathKind {
        if rel.as_os_str().is_empty() {
            return WorkspacePathKind::Directory;
        }
        if self.files_by_rel.contains_key(rel) {
            return WorkspacePathKind::File;
        }
        if self.is_omitted(rel) {
            return WorkspacePathKind::Indeterminate;
        }
        if self.directories.contains(rel) {
            return WorkspacePathKind::Directory;
        }
        WorkspacePathKind::Absent
    }
}

fn normalize_relative_for_index(path: &Path) -> Option<PathBuf> {
    brokk_bifrost_core::analyzer_owned_paths::normalize_relative(path)
}

fn validate_pinned_relative(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !(cfg!(windows) && path.as_os_str().as_encoded_bytes().contains(&b':'))
}

fn pinned_refusal(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        brokk_bifrost_core::contained_read::ContainedReadRefusal {
            rel_path: path.to_path_buf(),
            cause: brokk_bifrost_core::contained_read::ContainedReadRefusalCause::Containment,
        },
    )
}

fn relative_path_under_root(abs_path: &Path, root: &Path) -> Option<PathBuf> {
    use brokk_bifrost_core::path_normalization::NormalizePath;
    abs_path
        .to_path_buf()
        .normalize()
        .strip_prefix(root)
        .ok()
        .map(Path::to_path_buf)
}

impl PinnedSourceView {
    fn new(
        root: &Path,
        paths: Arc<PinnedPathIndex>,
        sources: Vec<(Arc<LiveSnapshot>, Arc<PinnedSourceBytes>)>,
        configuration: Option<PinnedConfigurationInputs>,
        live_project: Option<Arc<dyn Project>>,
        owned_paths: Arc<brokk_bifrost_core::analyzer::project::AnalyzerOwnedPaths>,
    ) -> Self {
        Self {
            sources,
            configuration,
            live_project,
            owned_paths,
            root: root.to_path_buf(),
            paths,
        }
    }

    fn oid_for(&self, file: &ProjectFile) -> Option<Oid> {
        self.sources
            .iter()
            .find_map(|(snapshot, _)| snapshot.oid_for_path(file))
            .or_else(|| {
                self.sources
                    .iter()
                    .find_map(|(_, pinned)| pinned.oid_for(file))
            })
    }

    /// The retained record, preferring an exact `(file, oid)` match in any
    /// pinned delegate and then the same content identity on another path.
    fn retained(&self, file: &ProjectFile, oid: Oid) -> Option<PinnedSourceRecord<'_>> {
        self.sources
            .iter()
            .find_map(|(_, pinned)| pinned.pinned(file, oid))
            .or_else(|| {
                self.sources
                    .iter()
                    .find_map(|(_, pinned)| pinned.pinned_oid(oid))
            })
    }

    fn kind(&self, rel: &Path) -> WorkspacePathKind {
        if !validate_pinned_relative(rel) {
            return WorkspacePathKind::Refused;
        }
        match &self.paths.paths {
            Some(paths) => paths.kind(rel),
            None => WorkspacePathKind::Indeterminate,
        }
    }

    fn observation(&self, rel: &Path) -> PathObservation {
        PathObservation {
            workspace_rel: rel.to_owned(),
            observed_root: Some(self.root.clone()),
            kind: self.kind(rel),
        }
    }

    fn observe_rel_path(&self, rel: &Path) -> PathObservation {
        self.observation(rel)
    }

    fn observe_absolute_path(&self, absolute: &Path) -> io::Result<PathObservation> {
        let rel = absolute
            .strip_prefix(&self.root)
            .map_err(|_| pinned_refusal(absolute))?;
        if !validate_pinned_relative(rel) {
            return Err(pinned_refusal(absolute));
        }
        Ok(self.observation(rel))
    }

    fn file_by_rel_path(&self, rel: &Path) -> Option<ProjectFile> {
        self.paths.paths.as_ref()?.files_by_rel.get(rel).cloned()
    }

    fn directory_entries(&self, parent: &Path) -> io::Result<BTreeSet<ProjectFile>> {
        let Some(paths) = &self.paths.paths else {
            return Err(io::Error::other(GenerationListingUnavailable));
        };
        if paths.omits_entries_under(parent) {
            // The frozen listing never recorded the entries behind an
            // omission, so the enumeration below would look complete while
            // silently missing a child. Fail closed instead of answering.
            return Err(io::Error::other(format!(
                "pinned view {:?} cannot enumerate {}: the frozen listing omits a path at or below it",
                self.root,
                parent.display()
            )));
        }
        Ok(paths
            .entries_by_parent
            .get(parent)
            .cloned()
            .unwrap_or_default())
    }

    fn selected_path_absence(&self, rel: &Path) -> SelectedPathAbsence {
        if rel.is_absolute() || !validate_pinned_relative(rel) {
            return SelectedPathAbsence::Unavailable;
        }
        let file = ProjectFile::new(self.root.clone(), rel);
        match self.configuration_presence(&file) {
            Ok(Some(true)) => return SelectedPathAbsence::Present,
            Ok(Some(false)) => return SelectedPathAbsence::Absent,
            Err(_) => return SelectedPathAbsence::Unavailable,
            Ok(None) => {}
        }
        let Some(paths) = &self.paths.paths else {
            return SelectedPathAbsence::Unknown;
        };
        if rel.as_os_str().is_empty() {
            // The root is not a file, exactly as a live directory probe says.
            return SelectedPathAbsence::Absent;
        }
        if paths.files_by_rel.contains_key(rel) {
            return SelectedPathAbsence::Present;
        }
        if paths.is_omitted(rel) {
            return SelectedPathAbsence::Unknown;
        }
        SelectedPathAbsence::Absent
    }

    /// The error for a path whose pinned bytes this view does not hold.
    ///
    /// Only a path the frozen listing proves absent is `NotFound`. A path the
    /// generation listed but never indexed, such as `tsconfig.json`, a path
    /// inside an omitted subtree, and a path whose frozen kind is otherwise
    /// unknown all exist as far as a caller can tell. Callers record `NotFound`
    /// as a path-absence dependency, so unavailable bytes must not report it.
    fn unavailable_bytes(&self, file: &ProjectFile) -> io::Error {
        let kind = normalize_relative_for_index(file.rel_path())
            .map_or(WorkspacePathKind::Indeterminate, |rel| self.kind(&rel));
        if matches!(kind, WorkspacePathKind::Absent) {
            return io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "pinned view {:?} does not list {}",
                    self.root,
                    file.rel_path().display()
                ),
            );
        }
        let message = format!(
            "pinned view {:?} retains no source bytes for {} (frozen path kind {kind:?})",
            self.root,
            file.rel_path().display()
        );
        io::Error::other(
            brokk_bifrost_core::analyzer::project_reads::PinnedBytesUnavailable::new(message, kind),
        )
    }

    fn has_legacy_backslash_alias(&self, file: &ProjectFile) -> bool {
        #[cfg(unix)]
        {
            let selected_key = crate::path_utils::rel_path_string(file);
            self.paths
                .paths
                .as_ref()
                .is_some_and(|paths| paths.legacy_backslash_keys.contains(&selected_key))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            false
        }
    }

    fn configuration_presence(&self, file: &ProjectFile) -> io::Result<Option<bool>> {
        #[cfg(test)]
        CONFIGURATION_PRESENCE_CALLS.with(|count| count.set(count.get() + 1));
        #[cfg(test)]
        if CONFIGURATION_PRESENCE_FAIL.with(|fail| fail.get()) {
            return Err(io::Error::other("injected configuration store failure"));
        }
        let Some(configuration) = &self.configuration else {
            return Ok(None);
        };
        if has_literal_unix_backslash(file.rel_path()) {
            return Err(pinned_refusal(file.rel_path()));
        }
        let path = crate::path_utils::workspace_relative_slash_path(file.rel_path());
        let registrations = Arc::clone(
            &*self
                .paths
                .configurations
                .lock()
                .expect("pinned index poisoned"),
        );
        let key = (registrations.len(), file.rel_path().to_owned());
        if let Some(cached) = configuration.presence_cache.get(&key) {
            return Ok(*cached);
        }
        let presence =
            selected_configuration_presence(registrations.as_slice(), &path, file.rel_path())?;
        if presence.is_some() && self.has_legacy_backslash_alias(file) {
            return Err(pinned_refusal(file.rel_path()));
        }
        Ok(*configuration.presence_cache.insert(key, presence))
    }

    fn configuration_bytes(&self, file: &ProjectFile) -> io::Result<Option<Vec<u8>>> {
        Ok(match self.configuration_bytes_limited(file, None)? {
            ConfigurationAnswer::Bytes(bytes) => Some(bytes),
            ConfigurationAnswer::Absent | ConfigurationAnswer::OverBound => None,
        })
    }

    /// The captured configuration bytes, refusing an answer above `max`
    /// before copying or retaining it. The bytes come from the selected
    /// revision's configuration rows, not from live disk. `OverBound` is
    /// distinct from `Absent`, so a bounded caller does not fall through to
    /// the live-file path for a present but oversized answer.
    fn configuration_bytes_limited(
        &self,
        file: &ProjectFile,
        max: Option<usize>,
    ) -> io::Result<ConfigurationAnswer> {
        let Some(configuration) = &self.configuration else {
            return Ok(ConfigurationAnswer::Absent);
        };
        if has_literal_unix_backslash(file.rel_path()) {
            return Err(pinned_refusal(file.rel_path()));
        }
        let path = crate::path_utils::workspace_relative_slash_path(file.rel_path());
        let registrations = Arc::clone(
            &*self
                .paths
                .configurations
                .lock()
                .expect("pinned index poisoned"),
        );
        let key = (registrations.len(), file.rel_path().to_owned());
        if let Some(cached) = configuration.cache.get(&key) {
            return Ok(match cached.as_ref() {
                Some(bytes) if max.is_some_and(|max| bytes.len() > max) => {
                    ConfigurationAnswer::OverBound
                }
                Some(bytes) => ConfigurationAnswer::Bytes(bytes.clone()),
                None => ConfigurationAnswer::Absent,
            });
        }
        let presence =
            selected_configuration_presence(registrations.as_slice(), &path, file.rel_path())?;
        if presence.is_some() && self.has_legacy_backslash_alias(file) {
            return Err(pinned_refusal(file.rel_path()));
        }
        match presence {
            Some(false) => return Err(io::ErrorKind::NotFound.into()),
            None => {
                configuration.presence_cache.insert(key.clone(), presence);
                configuration.cache.insert(key, None);
                return Ok(ConfigurationAnswer::Absent);
            }
            Some(true) => {}
        }
        let (_, length, _) = selected_configuration_lengths(registrations.as_slice(), &path)?;
        let length = length.ok_or_else(|| pinned_refusal(file.rel_path()))?;
        if max.is_some_and(|max| length > u64::try_from(max).unwrap_or(u64::MAX)) {
            return Ok(ConfigurationAnswer::OverBound);
        }
        let bytes = selected_configuration_bytes(registrations.as_slice(), &path)?
            .ok_or_else(|| pinned_refusal(file.rel_path()))?;
        if max.is_some_and(|max| bytes.len() > max) {
            return Ok(ConfigurationAnswer::OverBound);
        }
        configuration.presence_cache.insert(key.clone(), presence);
        Ok(match &*configuration.cache.insert(key, Some(bytes)) {
            Some(bytes) if max.is_some_and(|max| bytes.len() > max) => {
                ConfigurationAnswer::OverBound
            }
            Some(bytes) => ConfigurationAnswer::Bytes(bytes.clone()),
            None => ConfigurationAnswer::Absent,
        })
    }

    /// The live project this pinned view may read an unindexed file from,
    /// after proving no pinned source, source claim or configuration source
    /// owns the path.
    fn live_unindexed_project(&self, file: &ProjectFile) -> io::Result<&dyn Project> {
        let Some(project) = self.live_project.as_deref() else {
            return Err(self.unavailable_bytes(file));
        };
        let source_claims = self
            .paths
            .source_claims
            .lock()
            .expect("pinned index poisoned");
        if self.kind(file.rel_path()) != WorkspacePathKind::File
            || source_claims
                .0
                .contains(&super::common::language_for_file(file))
            || source_claims.1.contains(file.rel_path())
            || self
                .paths
                .indexed
                .lock()
                .expect("pinned index poisoned")
                .iter()
                .any(|(snapshot, _)| snapshot.oid_for_path(file).is_some())
        {
            return Err(self.unavailable_bytes(file));
        }
        drop(source_claims);
        let literal_backslash = has_literal_unix_backslash(file.rel_path());
        let legacy_alias = !literal_backslash && self.has_legacy_backslash_alias(file);
        let path = if literal_backslash || legacy_alias {
            crate::path_utils::rel_path_string(file)
        } else {
            crate::path_utils::workspace_relative_slash_path(file.rel_path())
        };
        let configurations = Arc::clone(
            &self
                .paths
                .configurations
                .lock()
                .expect("pinned index poisoned"),
        );
        if (literal_backslash || legacy_alias)
            && selected_configuration_presence(configurations.as_slice(), &path, file.rel_path())?
                .is_some()
        {
            return Err(self.unavailable_bytes(file));
        }
        if selected_configuration_lengths(configurations.as_slice(), &path)?
            .1
            .is_some()
        {
            return Err(self.unavailable_bytes(file));
        }
        Ok(project)
    }

    /// Publish the view's observation of a live unindexed file unless one
    /// exists. Disk I/O stays outside this lock; only the first publication
    /// under it allocates a charge and wins.
    fn publish_live(&self, file: &ProjectFile, result: LiveObservation) {
        let bytes = live_memo_charge_bytes(file, &result);
        let mut memo = self.paths.live_files.lock().expect("pinned memo poisoned");
        memo.entry(file.rel_path().to_owned()).or_insert_with(|| {
            (
                result,
                AllocationCharge::acquire_required(&self.paths.budget, bytes),
            )
        });
    }

    /// The live unindexed file's raw bytes when they fit `max`, from the
    /// view's single observation.
    fn live_unindexed_raw(&self, file: &ProjectFile, max: usize) -> io::Result<Option<Vec<u8>>> {
        let project = self.live_unindexed_project(file)?;
        self.live_raw_from(project, file, max)
    }

    fn live_raw_from(
        &self,
        project: &dyn Project,
        file: &ProjectFile,
        max: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        self.acquire_live_raw(project, file, max);
        self.published_raw_answer(file, max).unwrap_or(Ok(None))
    }

    /// Fill a vacant entry with one bounded raw read at the source cap (never
    /// beyond it, whatever `max` asks). A read over a smaller `max` publishes
    /// nothing, so a later reader with a larger bound may still observe.
    fn acquire_live_raw(&self, project: &dyn Project, file: &ProjectFile, max: usize) {
        if self
            .paths
            .live_files
            .lock()
            .expect("pinned memo poisoned")
            .contains_key(file.rel_path())
        {
            return;
        }
        let cap = super::source_admission::MAX_SOURCE_BYTES;
        let limit = max.min(cap);
        #[cfg(test)]
        LIVE_UNINDEXED_READS.with(|reads| reads.set(reads.get() + 1));
        // Perform disk I/O without holding the shared memo lock.
        match project.read_file_snapshot_limited(file, limit) {
            Ok(Some(snapshot)) => self.publish_live(file, Ok(snapshot.bytes().into())),
            Ok(None) if max >= cap => self.publish_live(
                file,
                Err(PinnedLiveError::Oversized(limit.saturating_add(1))),
            ),
            Ok(None) => {}
            Err(error) => self.publish_live(file, Err(live_error(&error))),
        }
    }

    /// The live unindexed file's bytes for an unbounded text reader: the
    /// view's observation, checked to be lossless text.
    fn live_unindexed_text_bytes(&self, file: &ProjectFile) -> io::Result<Option<Vec<u8>>> {
        let project = self.live_unindexed_project(file)?;
        let bytes = self.live_raw_from(project, file, usize::MAX)?;
        if let Some(bytes) = &bytes {
            check_live_text_bytes(file, bytes)?;
        }
        Ok(bytes)
    }

    /// The live unindexed file's bounded snapshot. The project's limited
    /// text reader checks the file's size before loading it where it can, and
    /// it preserves the raw blob identity for the digest. A metadata read
    /// never falls back to the unbounded raw path.
    ///
    /// The live memo can already hold a raw read's outcome or the source cap's
    /// oversized verdict; both govern this path too, so a bounded read cannot
    /// resurrect a file the source cap already refused. A text read that
    /// refuses the bytes publishes no verdict of its own: the view pins the
    /// raw bytes with one bounded raw read, and every reader, this one
    /// included, projects that observation.
    fn live_unindexed_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        let project = self.live_unindexed_project(file)?;
        // The source cap applies to every reader, whatever bound this caller
        // asked for. Over the cap the file is not a source, and the outcome
        // is remembered so an unbounded reader cannot later load it either.
        let source_capped = max_bytes >= super::source_admission::MAX_SOURCE_BYTES;
        let limit = max_bytes.min(super::source_admission::MAX_SOURCE_BYTES);
        if let Some(answer) = self.published_text_answer(file, limit) {
            return answer;
        }
        match project.read_source_snapshot_limited(file, limit) {
            // The text cannot stand for the bytes (lossy decoding changed
            // them, or they are binary): pin the raw bytes instead.
            Ok(Some(snapshot)) if snapshot_is_lossy(&snapshot) => {
                self.acquire_live_raw(project, file, max_bytes)
            }
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<BinarySourceRejection>()) =>
            {
                self.acquire_live_raw(project, file, max_bytes)
            }
            Ok(Some(snapshot)) => self.publish_live(file, Ok(snapshot.source().as_bytes().into())),
            Ok(None) if source_capped => self.publish_live(
                file,
                Err(PinnedLiveError::Oversized(limit.saturating_add(1))),
            ),
            Ok(None) => {}
            // A listed path whose bytes are missing from the live project is
            // unavailable, never absent: absence for a listed path is not this
            // read's to prove.
            Err(error) => self.publish_live(file, Err(live_error(&error))),
        }
        self.published_text_answer(file, limit).unwrap_or(Ok(None))
    }

    /// The published live-file observation projected through a bounded text
    /// reader's limit. `None` when the view has not observed the file. A
    /// concurrent fill's loser returns the winner's entry, not its own read.
    fn published_text_answer(
        &self,
        file: &ProjectFile,
        limit: usize,
    ) -> Option<io::Result<Option<ProjectSourceSnapshot>>> {
        let memo = self.paths.live_files.lock().expect("pinned memo poisoned");
        let (observed, _) = memo.get(file.rel_path())?;
        Some(project_live_memo_answer(file, observed, limit))
    }

    /// The published observation projected through a raw caller's bound, or
    /// `None` when the view has not observed the file. Bytes beyond `max` are
    /// refused before they are copied.
    fn published_raw_answer(
        &self,
        file: &ProjectFile,
        max: usize,
    ) -> Option<io::Result<Option<Vec<u8>>>> {
        let memo = self.paths.live_files.lock().expect("pinned memo poisoned");
        let (observed, _) = memo.get(file.rel_path())?;
        Some(match observed {
            Ok(bytes) if bytes.len() > max => Ok(None),
            Ok(bytes) => Ok(Some(bytes.to_vec())),
            Err(error) => match error.to_io_error() {
                Some(error) => Err(error),
                None => {
                    debug_assert!(matches!(error, PinnedLiveError::Oversized(len)
                        if *len > super::source_admission::MAX_SOURCE_BYTES));
                    Ok(None)
                }
            },
        })
    }

    /// The pinned source's byte length, or the live file's length, proved
    /// without reading the body.
    fn source_len(&self, file: &ProjectFile) -> io::Result<Option<u64>> {
        if let Some(oid) = self.oid_for(file) {
            if let Some(record) = self.retained(file, oid) {
                return Ok(Some(record.byte_len as u64));
            }
            return read_pinned_blob_len(&self.root, file, oid);
        }
        if let Some(configuration) = &self.configuration {
            if has_literal_unix_backslash(file.rel_path()) {
                return Err(pinned_refusal(file.rel_path()));
            }
            let path = crate::path_utils::workspace_relative_slash_path(file.rel_path());
            let registrations = Arc::clone(
                &*self
                    .paths
                    .configurations
                    .lock()
                    .expect("pinned index poisoned"),
            );
            let key = (registrations.len(), file.rel_path().to_owned());
            if let Some(cached) = configuration.cache.get(&key)
                && let Some(bytes) = cached.as_ref()
            {
                return Ok(Some(bytes.len() as u64));
            }
            let presence =
                selected_configuration_presence(registrations.as_slice(), &path, file.rel_path())?;
            if presence.is_some() && self.has_legacy_backslash_alias(file) {
                return Err(pinned_refusal(file.rel_path()));
            }
            match presence {
                Some(false) => return Err(io::ErrorKind::NotFound.into()),
                Some(true) => {
                    let (count, length, equal_lengths) =
                        selected_configuration_lengths(registrations.as_slice(), &path)?;
                    if count > 1
                        && (!equal_lengths
                            || !selected_configuration_oids_agree(registrations.as_slice(), &path)?)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "multiple selected configuration bodies cannot be compared by length",
                        ));
                    }
                    return length
                        .map(Some)
                        .ok_or_else(|| pinned_refusal(file.rel_path()));
                }
                None => {}
            }
        }
        {
            let memo = self.paths.live_files.lock().expect("pinned memo poisoned");
            if let Some((answer, _)) = memo.get(file.rel_path()) {
                return match answer {
                    Ok(bytes) => Ok(Some(bytes.len() as u64)),
                    Err(error) => Err(error.to_io_error().unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            "pinned live file exceeds the source limit",
                        )
                    })),
                };
            }
        }
        self.live_unindexed_project(file)?.source_len(file)
    }

    /// The pinned source or the first observed non-indexed live file.
    fn snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        let Some(oid) = self.oid_for(file) else {
            return match self.configuration_bytes(file)? {
                Some(bytes) => ProjectSourceSnapshot::disk_bytes(bytes),
                None => ProjectSourceSnapshot::disk_bytes(
                    self.live_unindexed_text_bytes(file)?
                        .ok_or_else(|| self.unavailable_bytes(file))?,
                ),
            };
        };
        if let Some(record) = self.retained(file, oid) {
            return Ok(record.snapshot.clone());
        }
        let bytes = read_pinned_blob(&self.root, file, oid)?;
        ProjectSourceSnapshot::disk_bytes(bytes)
    }

    /// The pinned snapshot only when its raw bytes fit `max_bytes`, checking
    /// the Git object header before loading a clean tracked blob so oversized
    /// blobs are rejected without decompressing or copying their body.
    fn snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        let Some(oid) = self.oid_for(file) else {
            return match self.configuration_bytes_limited(file, Some(max_bytes))? {
                ConfigurationAnswer::Bytes(bytes) => {
                    ProjectSourceSnapshot::disk_bytes_limited(bytes, max_bytes)
                }
                ConfigurationAnswer::OverBound => Ok(None),
                ConfigurationAnswer::Absent => {
                    self.live_unindexed_snapshot_limited(file, max_bytes)
                }
            };
        };
        if let Some(record) = self.retained(file, oid) {
            return Ok((record.byte_len <= max_bytes).then(|| record.snapshot.clone()));
        }
        let Some(bytes) = read_pinned_blob_limited(&self.root, file, oid, max_bytes)? else {
            return Ok(None);
        };
        ProjectSourceSnapshot::disk_bytes_limited(bytes, max_bytes)
    }

    /// The pinned bytes as the generation read them.
    fn bytes(&self, file: &ProjectFile) -> io::Result<Vec<u8>> {
        let Some(oid) = self.oid_for(file) else {
            return self.configuration_bytes(file)?.map_or_else(
                || {
                    self.live_unindexed_raw(file, usize::MAX)?
                        .ok_or_else(|| self.unavailable_bytes(file))
                },
                Ok,
            );
        };
        if let Some(record) = self.retained(file, oid) {
            return Ok(record.bytes.to_vec());
        }
        read_pinned_blob(&self.root, file, oid)
    }

    fn file_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectFileSnapshot> {
        Ok(ProjectFileSnapshot::disk(self.bytes(file)?))
    }

    /// The pinned raw bytes only when they fit `max_bytes`, refused before
    /// they are copied from a retained record, the Git object header, the
    /// selected configuration's length or the live file's own size.
    fn file_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> io::Result<Option<ProjectFileSnapshot>> {
        let Some(oid) = self.oid_for(file) else {
            return match self.configuration_bytes_limited(file, Some(max_bytes))? {
                ConfigurationAnswer::Bytes(bytes) => Ok(Some(ProjectFileSnapshot::disk(bytes))),
                ConfigurationAnswer::OverBound => Ok(None),
                ConfigurationAnswer::Absent => Ok(self
                    .live_unindexed_raw(file, max_bytes)?
                    .map(ProjectFileSnapshot::disk)),
            };
        };
        if let Some(record) = self.retained(file, oid) {
            return Ok((record.byte_len <= max_bytes)
                .then(|| ProjectFileSnapshot::disk(record.bytes.to_vec())));
        }
        Ok(read_pinned_blob_limited(&self.root, file, oid, max_bytes)?
            .map(ProjectFileSnapshot::disk))
    }
}

/// Read an immutable blob by OID. A clean tracked file's bytes belong to the
/// repository, not to the view, so this costs no retained RAM.
fn read_pinned_blob(root: &Path, file: &ProjectFile, oid: Oid) -> io::Result<Vec<u8>> {
    // The generation indexed this file at `oid`, so the path exists. When the
    // object database cannot reproduce its bytes they are unavailable, not
    // absent, and `NotFound` would record a path-absence dependency for a file
    // that is present.
    let unavailable = || {
        io::Error::other(format!(
            "pinned view {:?} cannot read the blob for {} at {oid}",
            root,
            file.rel_path().display()
        ))
    };
    let repo = crate::gitblob::discover(root).ok_or_else(unavailable)?;
    crate::gitblob::read_blob(&repo, &oid.to_string()).map_err(|_| unavailable())
}

/// Read an immutable blob by OID only when its raw byte size fits `max_bytes`,
/// inspecting the ODB object header first so oversized blobs are never loaded.
/// Whether a bounded snapshot's text reproduces its blob identity exactly. A
/// lossy decode replaces invalid UTF-8, so hashing the text yields a different
/// OID; that text must never stand in for the file's bytes.
fn snapshot_is_lossy(snapshot: &ProjectSourceSnapshot) -> bool {
    git2::Oid::hash_object(git2::ObjectType::Blob, snapshot.source().as_bytes())
        .map_or(true, |oid| oid != snapshot.oid())
}

/// The memoized form of a live read's acquisition error.
fn live_error(error: &io::Error) -> PinnedLiveError {
    if let Some(refusal) = brokk_bifrost_core::contained_read::refusal(error) {
        return PinnedLiveError::Refused(refusal.clone());
    }
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<BinarySourceRejection>())
    {
        return PinnedLiveError::Binary;
    }
    PinnedLiveError::Other(error.to_string().into_boxed_str())
}

/// The refusal text for live bytes whose lossy decoding would not reproduce
/// their blob identity.
fn lossy_live_bytes_message(file: &ProjectFile) -> Box<str> {
    format!(
        "pinned live bytes for {} do not decode to their blob identity",
        file.rel_path().display()
    )
    .into_boxed_str()
}

/// Whether raw live bytes are lossless text, with the refusal every text
/// reader gives otherwise, whichever reader observed the file first.
fn check_live_text_bytes(file: &ProjectFile, bytes: &[u8]) -> io::Result<()> {
    if is_nul_binary_source(bytes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            BinarySourceRejection,
        ));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(io::Error::other(
            lossy_live_bytes_message(file).into_string(),
        ));
    }
    Ok(())
}

/// Project one published live-file memo entry through a caller's bound:
/// bytes when they fit, `None` for an over-bound answer or the source cap's
/// oversized verdict, and the published error otherwise. All readers use this
/// projection, so a concurrent fill's loser agrees with the winner.
fn project_live_memo_answer(
    file: &ProjectFile,
    entry: &Result<Box<[u8]>, PinnedLiveError>,
    limit: usize,
) -> io::Result<Option<ProjectSourceSnapshot>> {
    match entry {
        Ok(bytes) => {
            if bytes.len() > limit {
                return Ok(None);
            }
            check_live_text_bytes(file, bytes)?;
            ProjectSourceSnapshot::disk_bytes_limited(bytes.to_vec(), limit)
        }
        Err(error) => error.to_io_error().map_or(Ok(None), Err),
    }
}

/// The charge for one live-file memo entry: its path key, its result, and the
/// map slot. The live memo and the bounded snapshot path use one estimator so
/// neither can retain an outcome for free.
fn live_memo_charge_bytes(
    file: &ProjectFile,
    result: &Result<Box<[u8]>, PinnedLiveError>,
) -> usize {
    match result {
        Ok(bytes) => live_memo_bytes_charge(file, bytes.len()),
        Err(error) => live_memo_error_charge(file, error),
    }
}

fn live_memo_bytes_charge(file: &ProjectFile, bytes: usize) -> usize {
    file.rel_path()
        .as_os_str()
        .len()
        .saturating_mul(4)
        .saturating_add(bytes)
        .saturating_add(512)
}

fn live_memo_error_charge(file: &ProjectFile, error: &PinnedLiveError) -> usize {
    file.rel_path()
        .as_os_str()
        .len()
        .saturating_mul(4)
        .saturating_add(match error {
            PinnedLiveError::Refused(refusal) => refusal.rel_path.as_os_str().len() * 4,
            PinnedLiveError::Binary => BinarySourceRejection.to_string().len(),
            PinnedLiveError::Other(message) => message.len(),
            PinnedLiveError::Oversized(_) => 0,
        })
        .saturating_add(512)
}

fn read_pinned_blob_len(root: &Path, file: &ProjectFile, oid: Oid) -> io::Result<Option<u64>> {
    let unavailable = || {
        io::Error::other(format!(
            "pinned view {:?} cannot size the blob for {} at {oid}",
            root,
            file.rel_path().display()
        ))
    };
    let repo = crate::gitblob::discover(root).ok_or_else(unavailable)?;
    let odb = repo.odb().map_err(|_| unavailable())?;
    let (size, kind) = odb.read_header(oid).map_err(|_| unavailable())?;
    if kind != git2::ObjectType::Blob {
        return Err(unavailable());
    }
    Ok(Some(size as u64))
}

fn read_pinned_blob_limited(
    root: &Path,
    file: &ProjectFile,
    oid: Oid,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let unavailable = || {
        io::Error::other(format!(
            "pinned view {:?} cannot read the blob for {} at {oid}",
            root,
            file.rel_path().display()
        ))
    };
    let repo = crate::gitblob::discover(root).ok_or_else(unavailable)?;
    let odb = repo.odb().map_err(|_| unavailable())?;
    let (size, kind) = odb.read_header(oid).map_err(|_| unavailable())?;
    if kind != git2::ObjectType::Blob {
        return Err(unavailable());
    }
    if size > max_bytes {
        return Ok(None);
    }
    let bytes = crate::gitblob::read_blob(&repo, &oid.to_string()).map_err(|_| unavailable())?;
    if bytes.len() > max_bytes {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// A discovery view over an already captured membership-and-omissions record.
/// File reads still delegate to the host project and share its recorder slot.
#[cfg(all(test, unix))]
fn with_workspace_file_listing(
    project: &dyn Project,
    listing: SharedWorkspaceFileListing,
) -> Arc<dyn Project + '_> {
    with_workspace_file_listing_and_contract(project, listing, false)
}

#[cfg(all(test, unix))]
fn with_workspace_file_listing_and_contract(
    project: &dyn Project,
    listing: SharedWorkspaceFileListing,
    configuration_omissions_complete: bool,
) -> Arc<dyn Project + '_> {
    with_workspace_file_listing_and_contract_evidence(
        project,
        listing,
        configuration_omissions_complete,
        None,
    )
}

fn with_workspace_file_listing_and_contract_evidence(
    project: &dyn Project,
    listing: SharedWorkspaceFileListing,
    configuration_omissions_complete: bool,
    listing_membership: Option<Arc<GenerationWorkspaceMembership>>,
) -> Arc<dyn Project + '_> {
    // Share the host project's recorder slot so the dependency discovery
    // capture attributes the listing and file reads that discovery performs.
    let project_reads = project.project_read_slot().cloned().unwrap_or_default();
    // A generation's own capture decides the domain; a caller-owned listing
    // answers for the delegate's.
    let listing_covered_prefixes = listing_membership.as_ref().map_or_else(
        || project.listing_covered_prefixes(),
        |membership| membership.listing_covered_prefixes(),
    );
    Arc::new(ProjectReadFacade {
        delegate: ProjectDelegate::Borrowed(project),
        project_reads,
        listing: Some(Ok(listing)),
        pinned: None,
        configuration_omissions_complete,
        listing_covered_prefixes,
        listing_membership,
    })
}

/// Borrow the generation's one membership record, including an unavailable record.
pub(super) fn for_generation(analyzer: &dyn super::IAnalyzer) -> Arc<dyn Project + '_> {
    let membership = analyzer.generation_membership();
    let listing_membership = Some(Arc::clone(membership));
    if let Ok(listing) = membership.listing() {
        return with_workspace_file_listing_and_contract_evidence(
            analyzer.project(),
            listing.clone(),
            membership.configuration_omissions_complete(),
            listing_membership,
        );
    }
    Arc::new(ProjectReadFacade {
        delegate: ProjectDelegate::Borrowed(analyzer.project()),
        project_reads: analyzer
            .project()
            .project_read_slot()
            .cloned()
            .unwrap_or_default(),
        listing: Some(membership.listing().cloned()),
        pinned: None,
        configuration_omissions_complete: false,
        listing_covered_prefixes: None,
        listing_membership,
    })
}

enum ProjectDelegate<'a> {
    Owned(Arc<dyn Project>),
    Borrowed(&'a dyn Project),
}
impl<'a> std::ops::Deref for ProjectDelegate<'a> {
    type Target = dyn Project + 'a;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(project) => project.as_ref(),
            Self::Borrowed(project) => *project,
        }
    }
}

struct ProjectReadFacade<'a> {
    delegate: ProjectDelegate<'a>,
    project_reads: ProjectReadSlot,
    /// A listing the caller already owns, served instead of the delegate's.
    listing: Option<
        Result<
            SharedWorkspaceFileListing,
            super::tree_sitter_analyzer::GenerationListingUnavailable,
        >,
    >,
    /// The pinned generation served instead of the delegate's working tree.
    pinned: Option<PinnedSourceView>,
    configuration_omissions_complete: bool,
    /// The workspace-relative prefixes `listing` answers for (`None` covers
    /// the whole workspace), captured with the certification so a rebuilt
    /// observed listing keeps the domain the certification was proved over.
    listing_covered_prefixes: Option<Arc<[PathBuf]>>,
    /// The generation whose listing this view serves. Its captured ignore
    /// decisions answer per-file observations; without them, or for files
    /// outside its listing, observations come from the delegate.
    listing_membership: Option<Arc<GenerationWorkspaceMembership>>,
}
impl ProjectReadFacade<'_> {
    fn selected_configuration_presence(
        &self,
        pinned: &PinnedSourceView,
        file: &ProjectFile,
    ) -> io::Result<Option<bool>> {
        let presence = pinned.configuration_presence(file);
        if matches!(presence, Ok(None)) {
            return presence;
        }
        let recorded_absent = matches!(presence, Ok(Some(false)));
        self.project_reads
            .source(
                self.as_project(),
                file,
                || match presence {
                    Ok(Some(true)) => pinned
                        .configuration_bytes(file)?
                        .ok_or_else(|| pinned_refusal(file.rel_path())),
                    Ok(Some(false)) => Err(io::Error::from(io::ErrorKind::NotFound)),
                    Ok(None) => unreachable!(),
                    Err(error) => Err(error),
                },
                |bytes| git2::Oid::hash_object(git2::ObjectType::Blob, bytes).ok(),
            )
            .map(|_| Some(true))
            .or_else(|error| {
                if error.kind() == io::ErrorKind::NotFound && recorded_absent {
                    Ok(Some(false))
                } else {
                    Err(error)
                }
            })
    }

    /// A delegate without a recorder slot never publishes an absolute-path
    /// receipt, so this scope publishes the delegate's unrecorded decision as
    /// the selected tuple. A delegate with a slot publishes its own
    /// authoritative tuple and overlay membership, which nothing here may
    /// replace. A failed absolute observation publishes no coordinate, which
    /// lowers as unattributed evidence.
    fn publish_unrecorded_delegate_observation(&self, absolute: &Path, admitted: bool) {
        if self.delegate.project_read_slot().is_some() {
            return;
        }
        if let Ok(mut observed) = self.delegate.observe_absolute_path(absolute) {
            if admitted {
                observed.kind = WorkspacePathKind::File;
            }
            publish_path_observation(self.delegate.root(), &observed, false);
        }
    }
}
impl Project for ProjectReadFacade<'_> {
    fn listing_covered_prefixes(&self) -> Option<Arc<[PathBuf]>> {
        if self.listing.is_some() {
            self.listing_covered_prefixes.clone()
        } else {
            self.delegate.listing_covered_prefixes()
        }
    }
    fn configuration_listing_omissions_complete(&self) -> bool {
        let certified = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            if self.listing.is_some() {
                self.configuration_omissions_complete
            } else {
                self.pinned.is_none() && self.delegate.configuration_listing_omissions_complete()
            }
        });
        brokk_bifrost_core::analyzer::project_reads::record_omission_certification(
            self.as_project(),
            certified,
        );
        certified
    }
    fn replay_selected_store_failure(
        &self,
        error: brokk_bifrost_core::analyzer::store_error::StoreError,
    ) {
        crate::analyzer::i_analyzer::record_selected_store_failure(error);
    }

    fn selected_failure_counter(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter> {
        self.pinned
            .as_ref()
            .and_then(|pinned| pinned.configuration.as_ref())
            .map(|configuration| &configuration.failures)
            .or_else(|| self.delegate.selected_failure_counter())
    }

    fn selected_configuration_view(
        &self,
    ) -> Option<Box<dyn brokk_bifrost_core::analyzer::project::SelectedConfigurationView + '_>>
    {
        self.delegate.selected_configuration_view()
    }

    fn adopt_retention_budget(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Option<Arc<dyn Send + Sync>> {
        if self.pinned.is_some() {
            None
        } else {
            self.delegate.adopt_retention_budget(budget)
        }
    }

    fn exact_absence_authority(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::project::ExactAbsenceAuthority> {
        // This facade refuses exact absence for a pinned source generation;
        // the delegate's authority cannot certify that different view.
        if self.pinned.is_some() {
            None
        } else {
            self.delegate.exact_absence_authority()
        }
    }

    fn host_external_context(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
        self.delegate.host_external_context()
    }

    fn selected_configuration_lists_path(&self, path: &Path) -> bool {
        self.delegate.selected_configuration_lists_path(path)
    }

    fn selected_configuration_retained_bytes(&self) -> usize {
        self.delegate.selected_configuration_retained_bytes()
    }

    fn selected_configuration_bytes(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        self.delegate.selected_configuration_bytes(path)
    }

    fn source_path_refusal(
        &self,
        relative: &Path,
    ) -> Option<brokk_bifrost_core::analyzer::project::SourcePathRefusal> {
        if let Some(pinned) = &self.pinned {
            use brokk_bifrost_core::analyzer::project::SourcePathRefusal;
            if !validate_pinned_relative(relative)
                || normalize_relative_for_index(relative).is_none()
            {
                return Some(SourcePathRefusal::Unresolvable);
            }
            // Classify the delegate's analyzer-owned namespace (including
            // configured generated directories) lexically. The delegate's
            // source_path_refusal may probe the live filesystem, which is not
            // authoritative for a pinned generation.
            if let Some(class) = pinned.owned_paths.classify(&pinned.root.join(relative)) {
                return Some(SourcePathRefusal::Owned(class));
            }
            if pinned.paths.paths.as_ref().is_some_and(|paths| {
                !paths.files_by_rel.contains_key(relative)
                    && !paths.directories.contains(relative)
                    && paths.omissions.iter().any(|(path, reason)| {
                        relative.starts_with(path)
                            && matches!(
                                reason,
                                WorkspaceFileOmissionReason::Symlink
                                    | WorkspaceFileOmissionReason::SymlinkToDirectory
                                    | WorkspaceFileOmissionReason::DanglingSymlink
                                    | WorkspaceFileOmissionReason::UnreadableSymlink
                            )
                    })
            }) {
                return Some(SourcePathRefusal::Unresolvable);
            }
            return None;
        }
        self.delegate.source_path_refusal(relative)
    }

    fn check_source_read_admission(&self, relative: &Path) -> io::Result<()> {
        if self.pinned.is_some() {
            return if self.source_path_refusal(relative).is_some() {
                Err(pinned_refusal(relative))
            } else {
                Ok(())
            };
        }
        self.delegate.check_source_read_admission(relative)
    }

    fn listing_receipt_structurally_unknown(&self) -> bool {
        self.delegate.listing_receipt_structurally_unknown()
    }

    fn entry_is_symlink(&self, rel_path: &Path) -> io::Result<bool> {
        if let Some(pinned) = &self.pinned {
            if !validate_pinned_relative(rel_path)
                || normalize_relative_for_index(rel_path).is_none()
            {
                return Err(pinned_refusal(rel_path));
            }
            let paths = pinned
                .paths
                .paths
                .as_ref()
                .ok_or_else(|| io::Error::other(GenerationListingUnavailable))?;
            return Ok(paths.omissions.iter().any(|(path, reason)| {
                path == rel_path
                    && matches!(
                        reason,
                        WorkspaceFileOmissionReason::Symlink
                            | WorkspaceFileOmissionReason::SymlinkToDirectory
                            | WorkspaceFileOmissionReason::DanglingSymlink
                            | WorkspaceFileOmissionReason::UnreadableSymlink
                    )
            }));
        }
        self.delegate.entry_is_symlink(rel_path)
    }

    fn enumerates_listing_per_observation(&self) -> bool {
        // A facade serving a pinned pair observes nothing.
        self.listing.is_none() && self.delegate.enumerates_listing_per_observation()
    }

    fn membership_point_observation(
        &self,
        listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> Option<brokk_bifrost_core::analyzer::project::WorkspaceMembershipPointObservation> {
        self.delegate.membership_point_observation(listing)
    }

    fn listing_ignore_inputs_verified(
        &self,
        listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> bool {
        self.delegate.listing_ignore_inputs_verified(listing)
    }

    fn build_authority(&self) -> brokk_bifrost_core::analyzer::project::ProjectBuildAuthority<'_> {
        self.delegate.build_authority()
    }

    /// The facade serves the delegate's membership, so the delegate's scope
    /// marker is this view's scope marker. Losing it here would let a subset's
    /// selected absence stand for whole-workspace absence.
    fn is_live_sources_subset(&self) -> bool {
        self.delegate.is_live_sources_subset()
    }

    /// A served listing or a pinned generation answers from a frozen
    /// observation, not from the disk behind the delegate.
    fn is_pinned_view(&self) -> bool {
        self.pinned.is_some() || self.listing.is_some()
    }

    fn view_stamp(&self) -> Option<ProjectViewStamp> {
        if self.listing.is_some() {
            return None;
        }
        self.delegate.view_stamp()
    }

    fn file_listing_stamp(&self) -> Option<Vec<ProjectViewStamp>> {
        // A captured pair has its own membership but no independent stable
        // view identity. The delegate's revisions cannot identify that pair.
        if self.listing.is_some() {
            return None;
        }
        self.delegate.file_listing_stamp()
    }

    fn directory_entries(&self, parent: &Path) -> std::io::Result<BTreeSet<ProjectFile>> {
        if let Some(pinned) = &self.pinned {
            let _project_read = self
                .project_read_slot()
                .map(|slot| slot.directory(self.as_project(), parent));
            return pinned.directory_entries(parent);
        }
        self.delegate.directory_entries(parent)
    }

    fn ignore_rules_digest(&self) -> std::io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.delegate.ignore_rules_digest()
    }
    fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
        Some(&self.project_reads)
    }
    fn install_read_recorder(&self, capability: ReadCapability) -> bool {
        self.project_reads.install(capability);
        true
    }
    fn analyzer_owned_paths(
        &self,
    ) -> Arc<brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths> {
        self.delegate.analyzer_owned_paths()
    }
    fn configure_generated_directories(&self, directories: &[PathBuf]) {
        self.delegate.configure_generated_directories(directories);
    }
    fn root(&self) -> &Path {
        self.delegate.root()
    }
    fn coverage(&self) -> ProjectCoverage {
        self.delegate.coverage()
    }
    fn workspace_root_for_file(&self, file: &ProjectFile) -> PathBuf {
        self.delegate.workspace_root_for_file(file)
    }
    fn analyzer_languages(&self) -> BTreeSet<Language> {
        self.project_reads
            .languages(self.as_project(), || self.delegate.analyzer_languages())
    }
    fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        match &self.listing {
            Some(Ok(listing)) => Ok((**listing.files()).clone()),
            Some(Err(error)) => Err(io::Error::other(*error)),
            None => self.delegate.all_files(),
        }
    }
    fn authoritative_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
        if self.listing.is_some() {
            return self.all_files();
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.delegate.authoritative_files()
    }
    fn authoritative_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        // A pinned generation listing is the pair validation must re-read.
        // Without one, the delegate's own fresh pair is the authority.
        if self.listing.is_some() {
            return self.all_files_with_omissions();
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.delegate.authoritative_files_with_omissions()
    }
    fn all_files_shared(&self) -> io::Result<Arc<BTreeSet<ProjectFile>>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        match &self.listing {
            Some(Ok(listing)) => {
                publish_file_set(self, listing.files().as_ref())?;
                Ok(Arc::clone(listing.files()))
            }
            Some(Err(error)) => Err(io::Error::other(*error)),
            None => self.delegate.all_files_shared(),
        }
    }
    fn cached_omissions_if_available(
        &self,
    ) -> io::Result<Option<Arc<Vec<brokk_bifrost_core::analyzer::project::WorkspaceFileOmission>>>>
    {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        match &self.listing {
            Some(Ok(listing)) => Ok(Some(Arc::clone(listing.omissions()))),
            Some(Err(error)) => Err(io::Error::other(*error)),
            None => self.delegate.cached_omissions_if_available(),
        }
    }
    fn cached_listing_if_available(&self) -> io::Result<Option<SharedWorkspaceFileListing>> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        match &self.listing {
            Some(Ok(listing)) => Ok(Some(listing.clone())),
            Some(Err(error)) => Err(io::Error::other(*error)),
            None => self.delegate.cached_listing_if_available(),
        }
    }
    fn cached_analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<Option<BTreeSet<ProjectFile>>> {
        let _project_read = listing_read(self);
        self.delegate.cached_analyzable_files_from(files, language)
    }
    fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        let listing = match &self.listing {
            Some(Ok(listing)) => {
                publish_file_set(self, listing.files().as_ref())?;
                listing.clone()
            }
            Some(Err(error)) => return Err(io::Error::other(*error)),
            None => self.delegate.all_files_with_omissions()?,
        };
        let certified = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            self.configuration_listing_omissions_complete()
        });
        brokk_bifrost_core::analyzer::project_reads::publish_omission_evidence(
            certified,
            Arc::clone(listing.omissions()),
            None,
        );
        Ok(listing)
    }
    fn all_files_with_ignore_observation(&self) -> io::Result<ObservedWorkspaceFileListing> {
        if self.listing.is_some() {
            return self.all_files_with_ignore_observation_for(&BTreeSet::new());
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.inventory(self.as_project()));
        self.delegate.all_files_with_ignore_observation()
    }
    fn all_files_with_ignore_observation_for(
        &self,
        additional_files: &BTreeSet<ProjectFile>,
    ) -> io::Result<ObservedWorkspaceFileListing> {
        if self.listing.is_none() {
            let _project_read = self
                .project_read_slot()
                .map(|slot| slot.inventory(self.as_project()));
            return self
                .delegate
                .all_files_with_ignore_observation_for(additional_files);
        }
        // Discovery stays on its pinned pair; only the live facade can ask
        // the host to acquire a new atomic listing and ignore-input receipt.
        let mut observed = ObservedWorkspaceFileListing::from_uncertified_listing(
            self,
            self.all_files_with_omissions()?,
            additional_files,
        );
        observed.configuration_omissions_complete = self.configuration_omissions_complete;
        observed.omission_digest = None;
        Ok(observed)
    }

    fn workspace_file_listing_count(&self) -> usize {
        self.delegate.workspace_file_listing_count()
    }
    fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
        let _read = listing_read(self);
        match &self.listing {
            Some(Ok(listing)) => {
                publish_file_set(self, listing.files().as_ref())?;
                self.delegate
                    .analyzable_files_from(listing.files(), language)
            }
            Some(Err(error)) => Err(io::Error::other(*error)),
            None => self.delegate.analyzable_files(language),
        }
    }
    fn analyzable_files_from(
        &self,
        files: &BTreeSet<ProjectFile>,
        language: Language,
    ) -> io::Result<BTreeSet<ProjectFile>> {
        let _read = listing_read(self);
        self.delegate.analyzable_files_from(files, language)
    }
    fn probe_selected_path_absence(&self, path: &Path) -> SelectedPathAbsence {
        if let Some(pinned) = &self.pinned {
            return pinned.selected_path_absence(path);
        }
        self.delegate.probe_selected_path_absence(path)
    }
    fn probe_fixed_metadata_nonmember(&self, path: &Path) -> SelectedPathAbsence {
        if self.pinned.is_some() {
            SelectedPathAbsence::Unknown
        } else {
            self.delegate.probe_fixed_metadata_nonmember(path)
        }
    }
    fn observe_rel_path(&self, path: &Path) -> PathObservation {
        if let Some(pinned) = &self.pinned {
            return pinned.observe_rel_path(path);
        }
        self.delegate.observe_rel_path(path)
    }
    fn observe_absolute_path(&self, path: &Path) -> io::Result<PathObservation> {
        if let Some(pinned) = &self.pinned {
            return pinned.observe_absolute_path(path);
        }
        self.delegate.observe_absolute_path(path)
    }
    fn workspace_coordinate(&self, path: &Path) -> io::Result<PathBuf> {
        self.delegate.workspace_coordinate(path)
    }
    fn revision_blob_oid(&self, file: &ProjectFile) -> Option<git2::Oid> {
        self.delegate.revision_blob_oid(file)
    }
    fn revision_blob_size_bytes(&self, file: &ProjectFile) -> io::Result<Option<u64>> {
        let Some(pinned) = &self.pinned else {
            return self.delegate.revision_blob_size_bytes(file);
        };
        let Some(oid) = pinned.oid_for(file) else {
            return Ok(None);
        };
        if let Some(record) = pinned.retained(file, oid) {
            return Ok(Some(
                u64::try_from(record.byte_len).expect("pinned source lengths fit in u64"),
            ));
        }
        if self.delegate.revision_blob_oid(file) != Some(oid) {
            return Ok(None);
        }
        self.delegate.revision_blob_size_bytes(file)
    }
    // The delegate's own getter publishes its authoritative (path, kind, root)
    // tuple under this scope. The scope does not probe.
    fn path_kind(&self, path: &Path) -> WorkspacePathKind {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), path));
        if let Some(pinned) = &self.pinned {
            let observed = pinned.observe_rel_path(path);
            publish_path_observation(&pinned.root, &observed, false);
            return observed.kind;
        }
        self.delegate.path_kind(path)
    }
    fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
        if let Some(pinned) = &self.pinned {
            let Some(normalized) = normalize_relative_for_index(path) else {
                let _project_read = self
                    .project_read_slot()
                    .map(|slot| slot.path(self.as_project(), path));
                return (None, WorkspacePathKind::Refused);
            };
            if !self.admits_source_path(&normalized) {
                let _project_read = self
                    .project_read_slot()
                    .map(|slot| slot.path(self.as_project(), path));
                publish_path_refused(&pinned.root, &normalized);
                return (None, WorkspacePathKind::Refused);
            }
            let observed = pinned.observe_rel_path(&normalized);
            if matches!(
                observed.kind,
                WorkspacePathKind::Absent | WorkspacePathKind::Indeterminate
            ) {
                let file = ProjectFile::new(pinned.root.clone(), &normalized);
                match self.selected_configuration_presence(pinned, &file) {
                    Ok(Some(true)) => return (Some(file), WorkspacePathKind::File),
                    Ok(Some(false)) => return (None, WorkspacePathKind::Absent),
                    Err(_) => return (None, WorkspacePathKind::Indeterminate),
                    Ok(None) => {}
                }
            }
            let _project_read = self
                .project_read_slot()
                .map(|slot| slot.path(self.as_project(), path));
            publish_path_observation(&pinned.root, &observed, false);
            let file = (observed.kind == WorkspacePathKind::File).then(|| {
                pinned
                    .file_by_rel_path(&normalized)
                    .expect("a pinned file kind resolves its listed file")
            });
            return (file, observed.kind);
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), path));
        self.delegate.lookup_literal(path)
    }
    fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
        let (listed, kind) = self.lookup_literal(path);
        if listed.is_some() || kind == WorkspacePathKind::Refused {
            return listed;
        }
        if let Some(pinned) = &self.pinned {
            let rel = normalize_relative_for_index(path)?;
            if !validate_pinned_relative(&rel) {
                return None;
            }
            let file = ProjectFile::new(pinned.root.clone(), &rel);
            return match self.selected_configuration_presence(pinned, &file) {
                Ok(Some(true)) => Some(file),
                Ok(Some(false)) | Ok(None) | Err(_) => None,
            };
        }
        listed
    }
    fn file_by_abs_path(&self, path: &Path) -> Option<ProjectFile> {
        if let Some(pinned) = &self.pinned {
            let Some(rel) = relative_path_under_root(path, self.delegate.root()) else {
                let _project_read = self
                    .project_read_slot()
                    .map(|slot| slot.absolute_path(self.as_project(), path));
                return None;
            };
            // Resolve selected configuration before entering the absolute
            // path scope. Its content/presence receipt must be recorded as an
            // actual configuration read, rather than suppressed as a nested
            // read under AbsolutePath.
            let (file, kind) = self.lookup_literal(&rel);
            let _project_read = self
                .project_read_slot()
                .map(|slot| slot.absolute_path(self.as_project(), path));
            // The configuration receipt above accounts for a selected file
            // omitted from the listing. Replay checks path-kind receipts
            // against the frozen listing, so publish that observation here.
            if kind == WorkspacePathKind::Refused {
                publish_path_refused(&pinned.root, &rel);
            } else {
                publish_path_observation(&pinned.root, &pinned.observe_rel_path(&rel), false);
            }
            return file;
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), path));
        let file = self.delegate.file_by_abs_path(path);
        self.publish_unrecorded_delegate_observation(path, file.is_some());
        file
    }
    fn file_by_abs_path_allow_missing(&self, path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.absolute_path(self.as_project(), path));
        if let Some(pinned) = &self.pinned {
            let observed = pinned.observe_absolute_path(path).ok()?;
            if !self.admits_source_path(&observed.workspace_rel) {
                return None;
            }
            publish_path_observation(&pinned.root, &observed, false);
            return matches!(
                observed.kind,
                WorkspacePathKind::File | WorkspacePathKind::Absent
            )
            .then(|| ProjectFile::new(pinned.root.clone(), observed.workspace_rel));
        }
        let file = self.delegate.file_by_abs_path_allow_missing(path);
        self.publish_unrecorded_delegate_observation(path, false);
        file
    }
    fn observe_directory(&self, path: &Path) -> WorkspacePathKind {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), path));
        if let Some(pinned) = &self.pinned {
            let observed = pinned.observe_rel_path(path);
            publish_path_observation(&pinned.root, &observed, false);
            publish_directory_kind(observed.kind);
            return observed.kind;
        }
        self.delegate.observe_directory(path)
    }
    fn has_directory(&self, path: &Path) -> bool {
        if self.pinned.is_some() {
            return self.observe_directory(path) == WorkspacePathKind::Directory;
        }
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.directory(self.as_project(), path));
        let exists = self.delegate.has_directory(path);
        if self.delegate.project_read_slot().is_none() {
            // A custom directory answer still has to name its selected path
            // and kind; a delegate with a slot publishes its own.
            let mut observed = self.delegate.observe_rel_path(path);
            observed.kind = match (exists, observed.kind) {
                (true, _) => WorkspacePathKind::Directory,
                (false, WorkspacePathKind::Directory) => WorkspacePathKind::Absent,
                (false, kind) => kind,
            };
            publish_path_observation(self.delegate.root(), &observed, false);
            publish_directory_kind(observed.kind);
        }
        exists
    }
    fn persistence_root(&self) -> Option<&Path> {
        self.delegate.persistence_root()
    }
    fn is_gitignored(&self, path: &Path) -> bool {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.git_ignore(self.as_project(), path));
        self.delegate.is_gitignored(path)
    }
    fn retained_ignore_input_paths(&self) -> Vec<PathBuf> {
        self.delegate.retained_ignore_input_paths()
    }

    fn preflight_ignore_input_timestamps(
        &self,
        changed: &BTreeSet<ProjectFile>,
        directory_scopes: &BTreeSet<ProjectFile>,
    ) -> Result<
        brokk_bifrost_core::analyzer::project::IgnoreInputPreflight,
        brokk_bifrost_core::analyzer::project::InputReceiptUnavailable,
    > {
        self.delegate
            .preflight_ignore_input_timestamps(changed, directory_scopes)
    }
    fn retained_ignore_observation(
        &self,
    ) -> brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation {
        self.delegate.retained_ignore_observation()
    }
    fn ignore_observation_for_files(
        &self,
        files: &BTreeSet<ProjectFile>,
    ) -> Result<
        brokk_bifrost_core::analyzer::project::IgnoreObservation,
        brokk_bifrost_core::analyzer::project::IgnoreObservationError,
    > {
        // A request reading the pinned generation's listing already owns the
        // decisions that selected it. Answering from the live delegate
        // re-observed ignore inputs and walked the workspace for a file set
        // the generation had already certified (#20157). The listing keeps
        // ignored paths (#20216), so the generation's own decisions answer, never
        // a fabricated "unignored".
        if let Some(observation) = self
            .listing_membership
            .as_ref()
            .and_then(|membership| membership.captured_ignore_observation(files))
        {
            return Ok(observation);
        }
        self.delegate.ignore_observation_for_files(files)
    }
    fn bind_listing(
        &self,
        listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing> {
        self.delegate.bind_listing(listing)
    }

    fn is_bifrostignored(
        &self,
        path: &Path,
    ) -> Result<bool, brokk_bifrost_core::analyzer::project::IgnoreObservationError> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
        self.delegate.is_bifrostignored(path)
    }
    fn probe_exact_path_absence(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        if self.pinned.is_some() {
            // A pinned generation's frozen listing omits ignored paths and
            // cannot certify exact filesystem absence without consulting the
            // live working tree, which may already describe a successor. Fail
            // closed instead of probing live disk.
            return brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven;
        }
        self.delegate.probe_exact_path_absence(rel_path)
    }
    fn probe_exact_path_absence_in_window(
        &self,
        rel_path: &Path,
    ) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence {
        if self.pinned.is_some() {
            return brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven;
        }
        self.delegate.probe_exact_path_absence_in_window(rel_path)
    }
    fn analysis_generation(&self) -> u64 {
        self.delegate.analysis_generation()
    }
    fn invalidate_cached_file_listing(&self) {
        self.delegate.invalidate_cached_file_listing();
    }

    fn revalidate_symlink_omissions(&self, changed: &BTreeSet<ProjectFile>) {
        self.delegate.revalidate_symlink_omissions(changed);
    }

    fn unlisted_changed_path_requires_listing_refresh(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<bool> {
        if self.pinned.is_some() {
            return Ok(true);
        }
        self.delegate
            .unlisted_changed_path_requires_listing_refresh(file)
    }

    fn has_exact_directory_entry(&self, file: &ProjectFile) -> std::io::Result<bool> {
        if let Some(pinned) = &self.pinned {
            if file.root() != pinned.root {
                return Err(pinned_refusal(file.rel_path()));
            }
            let Some(rel) = normalize_relative_for_index(file.rel_path()) else {
                return Err(pinned_refusal(file.rel_path()));
            };
            if !validate_pinned_relative(&rel) {
                return Err(pinned_refusal(file.rel_path()));
            }
            if rel.as_os_str().is_empty() {
                return Ok(false);
            }
            let paths = pinned
                .paths
                .paths
                .as_ref()
                .ok_or_else(|| io::Error::other(GenerationListingUnavailable))?;
            if paths.files_by_rel.contains_key(&rel) || paths.directories.contains(&rel) {
                let _read = self.project_reads.path(self.as_project(), &rel);
                let observed = pinned.observe_rel_path(&rel);
                publish_path_observation(&pinned.root, &observed, false);
                return Ok(true);
            }
            return self
                .selected_configuration_presence(pinned, file)?
                .ok_or_else(|| pinned_refusal(&rel));
        }
        self.delegate.has_exact_directory_entry(file)
    }

    #[cfg(windows)]
    fn watcher_path_requires_listing_refresh(&self, file: &ProjectFile) -> bool {
        self.pinned.is_none() && self.delegate.watcher_path_requires_listing_refresh(file)
    }

    fn update_cached_listing_for_resolved_path(&self, file: &ProjectFile) -> bool {
        self.delegate.update_cached_listing_for_resolved_path(file)
    }

    fn update_cached_listing_for_path(&self, path: &Path) -> bool {
        self.delegate.update_cached_listing_for_path(path)
    }
    fn update_cached_listing_for_removed_paths(&self, files: &[ProjectFile]) -> bool {
        self.delegate.update_cached_listing_for_removed_paths(files)
    }
    fn open_disk_file(&self, file: &ProjectFile) -> io::Result<std::fs::File> {
        if self.pinned.is_some() {
            return Err(pinned_refusal(&file.abs_path()));
        }
        self.delegate.open_disk_file(file)
    }
    fn read_disk_bytes(&self, file: &ProjectFile) -> io::Result<Vec<u8>> {
        if let Some(pinned) = &self.pinned {
            return self.project_reads.source(
                self.as_project(),
                file,
                || pinned.bytes(file),
                |bytes| git2::Oid::hash_object(git2::ObjectType::Blob, bytes).ok(),
            );
        }
        self.delegate.read_disk_bytes(file)
    }
    fn read_source(&self, file: &ProjectFile) -> io::Result<String> {
        if let Some(pinned) = &self.pinned {
            return self
                .project_reads
                .source(
                    self.as_project(),
                    file,
                    || pinned.snapshot(file),
                    |source| Some(source.oid()),
                )
                .map(|snapshot| snapshot.source().to_owned());
        }
        self.project_reads.source(
            self.as_project(),
            file,
            || self.delegate.read_source(file),
            |source| {
                Some(
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                        .expect("hashing legacy project source"),
                )
            },
        )
    }
    fn read_source_limited(&self, file: &ProjectFile, max: usize) -> io::Result<Option<String>> {
        if let Some(pinned) = &self.pinned {
            return self
                .project_reads
                .source(
                    self.as_project(),
                    file,
                    || pinned.snapshot_limited(file, max),
                    |source| source.as_ref().map(ProjectSourceSnapshot::oid),
                )
                .map(|source| source.map(|source| source.source().to_owned()));
        }
        self.project_reads.source(
            self.as_project(),
            file,
            || self.delegate.read_source_limited(file, max),
            |source| {
                source.as_ref().map(|source| {
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                        .expect("hashing legacy project source")
                })
            },
        )
    }
    fn read_file_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
        if let Some(pinned) = &self.pinned {
            return self.project_reads.source(
                self.as_project(),
                file,
                || pinned.file_snapshot(file),
                |snapshot| Some(snapshot.oid()),
            );
        }
        self.project_reads.source(
            self.as_project(),
            file,
            || self.delegate.read_file_snapshot(file),
            |snapshot| Some(snapshot.oid()),
        )
    }
    fn read_file_snapshot_limited(
        &self,
        file: &ProjectFile,
        max: usize,
    ) -> io::Result<Option<ProjectFileSnapshot>> {
        self.project_reads.source(
            self.as_project(),
            file,
            || match &self.pinned {
                Some(pinned) => pinned.file_snapshot_limited(file, max),
                None => self.delegate.read_file_snapshot_limited(file, max),
            },
            |snapshot| snapshot.as_ref().map(ProjectFileSnapshot::oid),
        )
    }
    fn read_source_snapshot(&self, file: &ProjectFile) -> io::Result<ProjectSourceSnapshot> {
        if let Some(pinned) = &self.pinned {
            return self.project_reads.source(
                self.as_project(),
                file,
                || pinned.snapshot(file),
                |source| Some(source.oid()),
            );
        }
        self.project_reads.source(
            self.as_project(),
            file,
            || self.delegate.read_source_snapshot(file),
            |source| Some(source.oid()),
        )
    }
    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max: usize,
    ) -> io::Result<Option<ProjectSourceSnapshot>> {
        if let Some(pinned) = &self.pinned {
            return self.project_reads.source(
                self.as_project(),
                file,
                || pinned.snapshot_limited(file, max),
                |source| source.as_ref().map(ProjectSourceSnapshot::oid),
            );
        }
        self.project_reads.source(
            self.as_project(),
            file,
            || self.delegate.read_source_snapshot_limited(file, max),
            |source| source.as_ref().map(ProjectSourceSnapshot::oid),
        )
    }

    fn source_len(&self, file: &ProjectFile) -> io::Result<Option<u64>> {
        match &self.pinned {
            Some(pinned) => pinned.source_len(file),
            None => self.delegate.source_len(file),
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::project::{
        FilesystemProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };

    /// A generation that captured no ignore decisions must ask the project,
    /// never answer "unignored" for a listing that keeps ignored paths.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20216: generation facade fabricated unignored decisions for .bifrostignore-excluded files"
    )]
    fn a_generation_without_captured_ignore_decisions_asks_the_delegate() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".bifrostignore"),
            "Hidden.java\nignored/\n",
        )
        .unwrap();
        std::fs::create_dir(root.path().join("ignored")).unwrap();
        for path in ["Hidden.java", "Kept.java", "ignored/pom.xml"] {
            std::fs::write(root.path().join(path), "x").unwrap();
        }
        let project = FilesystemProject::new(root.path()).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        let files = Arc::clone(listing.files());
        // `new` records a listing without any selection.
        let membership = GenerationWorkspaceMembership::new(
            Some(listing.clone()),
            &RetentionBudget::for_tests(),
        );
        assert!(membership.captured_ignore_observation(&files).is_none());
        let view = with_workspace_file_listing_and_contract_evidence(
            &project,
            listing,
            false,
            Some(membership),
        );
        let got = view.ignore_observation_for_files(&files).unwrap();
        let want = project.ignore_observation_for_files(&files).unwrap();
        assert!(want.ignored.iter().any(|ignored| *ignored));
        assert_eq!(got.ignored, want.ignored);
        assert_eq!(got.selected, want.selected);
    }

    #[test]
    fn fixed_metadata_probe_follows_only_unpinned_delegate() {
        use crate::analyzer::read_ledger::MetadataPathState;
        use crate::analyzer::workspace_authority::resolve_metadata_path;
        use brokk_bifrost_core::analyzer::project::FileSetProject;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("sibling.toml"), b"sibling").unwrap();
        let fixed: Arc<dyn Project> = Arc::new(FileSetProject::new(root.path(), []));
        let listing =
            SharedWorkspaceFileListing::new(Arc::new(BTreeSet::new()), Arc::new(Vec::new()));
        let view = with_workspace_file_listing(fixed.as_ref(), listing.clone());
        assert_eq!(
            resolve_metadata_path(view.as_ref(), Path::new("sibling.toml")),
            Ok(MetadataPathState::Absent)
        );
        let pinned = with_live_empty_pinned_sources(
            fixed.clone(),
            Ok(listing),
            &RetentionBudget::for_tests(),
        );
        assert_eq!(
            pinned.probe_fixed_metadata_nonmember(Path::new("sibling.toml")),
            SelectedPathAbsence::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a composite pinned view resolved source identities from only its first delegate"
    )]
    fn composite_pinned_view_reads_every_delegates_sources_after_disk_changes() {
        use crate::analyzer::store::liveness::{LivePathEntry, LivePathMap};
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let file_a = ProjectFile::new(root.clone(), "a.rb");
        let file_b = ProjectFile::new(root.clone(), "b.rb");
        let source_a = "def a_only\n  1\nend\n";
        let source_b = "def b_only\n  2\nend\n";
        std::fs::write(root.join("a.rb"), source_a).unwrap();
        std::fs::write(root.join("b.rb"), source_b).unwrap();

        let budget = RetentionBudget::for_tests();
        let sources = [(file_a.clone(), source_a), (file_b.clone(), source_b)]
            .into_iter()
            .map(|(file, source)| {
                let snapshot = ProjectSourceSnapshot::disk(source);
                let map = LivePathMap::trust_filesystem_generation();
                map.replace_all([LivePathEntry::filesystem_hashed(
                    file.clone(),
                    snapshot.oid(),
                )]);
                let pinned = Arc::new(PinnedSourceBytes::charged(
                    &budget,
                    [(file, snapshot, None)],
                ));
                (map.snapshot(), pinned)
            })
            .collect::<Vec<_>>();
        let listing: SharedWorkspaceFileListing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file_a.clone(), file_b.clone()])),
            Arc::new(Vec::new()),
        );
        let view =
            with_pinned_sources(project, Ok(listing), sources, &RetentionBudget::for_tests());

        // The successor working tree overwrites one listed file and deletes
        // the other. Neither may change what the composite view answers.
        std::fs::write(root.join("a.rb"), "def a_successor\nend\n").unwrap();
        std::fs::remove_file(root.join("b.rb")).unwrap();

        assert_eq!(
            view.read_source_snapshot(&file_a).unwrap().source(),
            source_a,
            "the first delegate's file stays pinned"
        );
        assert_eq!(
            view.read_source_snapshot(&file_b).unwrap().source(),
            source_b,
            "the second delegate's file is pinned by the one composite view"
        );
        assert_eq!(view.read_source(&file_b).unwrap(), source_b);
        assert_eq!(view.read_source(&file_a).unwrap(), source_a);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#11968: captured listings aliased their delegate stamp")]
    fn facade_listing_refuses_stamp_and_recorder_forwards() {
        let dir = tempfile::tempdir().unwrap();
        let delegate = FilesystemProject::new(dir.path()).unwrap();
        let first = with_workspace_file_listing(
            &delegate,
            SharedWorkspaceFileListing::new(Arc::new(BTreeSet::new()), Arc::new(Vec::new())),
        );
        let second = with_workspace_file_listing(
            &delegate,
            SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([ProjectFile::new(
                    delegate.root().to_path_buf(),
                    "selected.java",
                )])),
                Arc::new(Vec::new()),
            ),
        );
        assert!(first.view_stamp().is_none());
        assert!(second.view_stamp().is_none());
        assert!(first.file_listing_stamp().is_none());
        assert!(second.file_listing_stamp().is_none());
        delegate.invalidate_cached_file_listing();
        assert!(first.file_listing_stamp().is_none());
        assert!(first.view_stamp().is_none());
        let recorder = ProjectReadFacade {
            delegate: ProjectDelegate::Borrowed(&delegate),
            project_reads: ProjectReadSlot::default(),
            listing: None,
            pinned: None,
            configuration_omissions_complete: false,
            listing_covered_prefixes: None,
            listing_membership: None,
        };
        assert!(delegate.view_stamp().is_some());
        assert_eq!(recorder.view_stamp(), delegate.view_stamp());
        assert_eq!(recorder.file_listing_stamp(), delegate.file_listing_stamp());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#11902: C++ discovery bypassed the generation listing")]
    fn discovery_analyzable_files_respects_supplied_membership() {
        use brokk_bifrost_core::analyzer::project::FileSetProject;
        let root = tempfile::tempdir().unwrap();
        let project: Arc<dyn Project> = Arc::new(FileSetProject::new(
            root.path(),
            [PathBuf::from("selected.cpp"), PathBuf::from("later.cpp")],
        ));
        let selected = ProjectFile::new(root.path().to_path_buf(), "selected.cpp");
        let facade = with_workspace_file_listing(
            project.as_ref(),
            SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([selected.clone()])),
                Arc::new(Vec::new()),
            ),
        );
        assert_eq!(
            facade.analyzable_files(Language::Cpp).unwrap(),
            BTreeSet::from([selected])
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#9737: the read facade discarded symlink omissions")]
    fn facade_forwards_listing_omissions() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("source.rs"), "fn source() {}\n").unwrap();
        std::os::unix::fs::symlink(root.join("source.rs"), root.join("linked.rs")).unwrap();
        let inner: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let facade = ProjectReadFacade {
            delegate: ProjectDelegate::Owned(inner),
            project_reads: ProjectReadSlot::default(),
            listing: None,
            pinned: None,
            configuration_omissions_complete: false,
            listing_covered_prefixes: None,
            listing_membership: None,
        };
        let listing = facade.all_files_with_omissions().unwrap();
        let omissions = Arc::clone(listing.omissions());
        let retained = with_workspace_file_listing(&facade, listing.clone());
        std::fs::write(root.join("later.rs"), "fn later() {}\n").unwrap();
        let observed = retained.all_files_with_omissions().unwrap();
        let cached = retained.cached_listing_if_available().unwrap().unwrap();
        assert!(Arc::ptr_eq(observed.files(), listing.files()));
        assert!(Arc::ptr_eq(observed.omissions(), &omissions));
        assert!(Arc::ptr_eq(cached.files(), listing.files()));
        assert!(Arc::ptr_eq(cached.omissions(), &omissions));
        assert!(Arc::ptr_eq(
            &retained.cached_omissions_if_available().unwrap().unwrap(),
            &omissions,
        ));
        assert!(omissions.iter().any(|omission| {
            omission.path == Path::new("linked.rs")
                && omission.reason == WorkspaceFileOmissionReason::Symlink
        }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: pinned path indexes were duplicated and uncharged"
    )]
    fn pinned_path_index_is_shared_and_charged_until_last_facade_drops() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let budget = RetentionBudget::for_tests();
        let files = (0..100)
            .map(|i| ProjectFile::new(root.clone(), format!("nested/{i}/file.rb")))
            .collect();
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(files),
            Arc::new(Vec::new()),
        ));
        let before = budget.accounted_bytes();
        let index = PinnedPathIndex::new(&root, &listing, &budget);
        let expected = allocation_size(
            std::mem::size_of::<PinnedPathIndex>() + 2 * std::mem::size_of::<usize>(),
        ) + index.paths.as_ref().unwrap().retained_bytes();
        assert!(budget.accounted_bytes() - before >= expected as u64);
        let owned_paths = Arc::new(
            brokk_bifrost_core::analyzer::project::AnalyzerOwnedPaths::lexical_namespace(&root),
        );
        let first = PinnedSourceView::new(
            &root,
            Arc::clone(&index),
            Vec::new(),
            None,
            None,
            Arc::clone(&owned_paths),
        );
        let second = PinnedSourceView::new(
            &root,
            Arc::clone(&index),
            Vec::new(),
            None,
            None,
            owned_paths,
        );
        assert!(Arc::ptr_eq(&first.paths, &second.paths));
        let charged = budget.accounted_bytes();
        assert_eq!(charged - before, expected as u64);
        drop(index);
        drop(first);
        assert_eq!(budget.accounted_bytes(), charged);
        drop(second);
        assert_eq!(budget.accounted_bytes(), before);
    }

    #[test]
    fn pinned_index_census_sizes_include_sibling_language_sources() {
        use crate::analyzer::store::liveness::{LivePathEntry, LivePathMap};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let rust_file = ProjectFile::new(root.clone(), "src/lib.rs");
        let python_file = ProjectFile::new(root.clone(), "tools/check.py");
        let budget = RetentionBudget::for_tests();
        let make_source = |file: &ProjectFile, bytes: &[u8]| {
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, bytes).unwrap();
            let map = LivePathMap::trust_filesystem_generation();
            map.replace_all([LivePathEntry::filesystem_hashed(file.clone(), oid)]);
            let mut known_sizes = crate::hash::HashMap::default();
            known_sizes.insert(oid, bytes.len());
            let pinned = Arc::new(PinnedSourceBytes::charged_with_known_blob_sizes(
                &budget,
                Vec::new(),
                known_sizes,
            ));
            (map.snapshot(), pinned)
        };
        let rust_source = make_source(&rust_file, b"fn lib() {}");
        let python_source = make_source(&python_file, b"def check(): pass");
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::new()),
            Arc::new(Vec::new()),
        ));
        let index = PinnedPathIndex::new(&root, &listing, &budget);
        index.register_sources(&[rust_source, python_source]);

        let sibling_size = index.registered_source_size_reader();
        let rust_size = sibling_size(&rust_file).unwrap();
        let python_size = sibling_size(&python_file).unwrap();
        assert_eq!(rust_size, 11);
        assert_eq!(python_size, 17);
        assert_eq!(rust_size + python_size, 28);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: pinned hash indexes omitted spare buckets and control bytes"
    )]
    fn pinned_source_index_is_included_in_retention_charge() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let file = ProjectFile::new(root, "source.rb");
        let snapshot = ProjectSourceSnapshot::disk("source");
        let oid = snapshot.oid();
        let pinned = PinnedSourceBytes::charged(&budget, [(file, snapshot, None)]);
        assert_eq!(pinned.pinned_oid(oid).unwrap().bytes, b"source");
        assert!(budget.accounted_bytes() >= pinned.retained_bytes() as u64);
        // Even the smallest two hash tables allocate control groups as well
        // as buckets; a capacity-times-entry estimate omits those bytes.
        assert!(
            pinned.retained_bytes()
                >= 2 * 16
                    + 4 * (std::mem::size_of::<(ProjectFile, usize)>()
                        + std::mem::size_of::<(Oid, usize)>()
                        + 2)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#16779: bounded pinned reads loaded oversized Git blobs")]
    fn bounded_pinned_blob_checks_header_and_refuses_non_blobs() {
        use crate::analyzer::store::liveness::{LivePathEntry, LivePathMap};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let oid = repo.blob(b"large blob").unwrap();
        let tree = repo.treebuilder(None).unwrap().write().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let blob = ProjectFile::new(root.clone(), "blob.rs");
        let nonblob = ProjectFile::new(root.clone(), "tree.rs");
        let map = LivePathMap::trust_filesystem_generation();
        map.replace_all([
            LivePathEntry::filesystem_hashed(blob.clone(), oid),
            LivePathEntry::filesystem_hashed(nonblob.clone(), tree),
        ]);
        let listing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([blob.clone(), nonblob.clone()])),
            Arc::new(Vec::new()),
        );
        let view = with_pinned_sources(
            project,
            Ok(listing),
            vec![(map.snapshot(), Arc::new(PinnedSourceBytes::empty()))],
            &RetentionBudget::for_tests(),
        );
        assert!(
            view.read_source_snapshot_limited(&blob, 2)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            view.read_source_snapshot_limited(&blob, 10)
                .unwrap()
                .unwrap()
                .source(),
            "large blob"
        );
        assert_eq!(
            view.read_source_snapshot_limited(&nonblob, 100)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn pinned_live_oversized_file_is_not_retained() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "large.json");
        std::fs::write(
            root.join("large.json"),
            vec![b'a'; super::super::source_admission::MAX_SOURCE_BYTES + 1],
        )
        .unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let view = with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
        assert!(
            view.read_source_snapshot_limited(&file, usize::MAX)
                .unwrap()
                .is_none()
        );
        std::fs::write(root.join("large.json"), "small").unwrap();
        assert!(
            view.read_source_snapshot_limited(&file, usize::MAX)
                .unwrap()
                .is_none()
        );
        assert!(view.read_disk_bytes(&file).is_err());
        assert!(view.read_source_snapshot(&file).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16984: a bounded pinned read did not memoize its first observation"
    )]
    fn pinned_bounded_live_read_memoizes_the_first_observation() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "memo.txt");
        std::fs::write(root.join("memo.txt"), "first").unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let view = with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
        let first = view
            .read_source_snapshot_limited(&file, 1024)
            .unwrap()
            .unwrap();
        assert_eq!(first.source(), "first");

        std::fs::write(root.join("memo.txt"), "second").unwrap();
        assert_eq!(
            view.source_len(&file).unwrap(),
            Some(5),
            "length follows the published bytes"
        );
        let bounded = view
            .read_source_snapshot_limited(&file, 1024)
            .unwrap()
            .unwrap();
        assert_eq!(
            bounded.source(),
            "first",
            "a later bounded read sees the first observation"
        );
        let unbounded = view.read_source_snapshot(&file).unwrap();
        assert_eq!(
            unbounded.source(),
            "first",
            "an unbounded read sees the first observation"
        );
        assert!(
            view.read_source_snapshot_limited(&file, 2)
                .unwrap()
                .is_none(),
            "a smaller bound refuses the memoized bytes instead of re-reading"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16984: a listed live file's missing bytes were reported as absence"
    )]
    fn pinned_bounded_live_read_of_missing_listed_file_is_unavailable() {
        use crate::analyzer::workspace_authority::{
            MetadataPathUnavailable, resolve_metadata_path,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        // The frozen listing names the path, but its live bytes never existed.
        let file = ProjectFile::new(root.clone(), "gone.txt");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let view = with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
        let error = view.read_source_snapshot_limited(&file, 1024).unwrap_err();
        assert_ne!(
            error.kind(),
            io::ErrorKind::NotFound,
            "a listed path must not propagate the live project's absence"
        );
        assert_eq!(
            resolve_metadata_path(view.as_ref(), file.rel_path()),
            Err(MetadataPathUnavailable),
            "a listed path without live bytes is unavailable, not absent"
        );
        let again = view.read_source_snapshot_limited(&file, 1024).unwrap_err();
        assert_ne!(again.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16984: a lossy bounded read memoized replacement text under a different OID"
    )]
    fn pinned_lossy_bounded_live_read_is_unavailable_for_every_reader() {
        use crate::analyzer::workspace_authority::{
            MetadataPathUnavailable, resolve_metadata_path,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "lossy.txt");
        // Invalid UTF-8 without NUL: decode_source_bytes substitutes
        // replacement characters, so the text hashes to a different OID.
        std::fs::write(root.join("lossy.txt"), [0xff, 0xfe, b'a']).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let view = with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
        let bounded = view.read_source_snapshot_limited(&file, 1024).unwrap_err();
        assert_ne!(bounded.kind(), io::ErrorKind::NotFound);
        let unbounded = view.read_source_snapshot(&file).unwrap_err();
        assert_ne!(unbounded.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            resolve_metadata_path(view.as_ref(), file.rel_path()),
            Err(MetadataPathUnavailable),
            "a lossy snapshot cannot stand in for the file's bytes"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16984: a concurrent bounded fill returned its own observation instead of the published one"
    )]
    fn published_live_memo_entry_governs_every_reader() {
        let published: Result<Box<[u8]>, PinnedLiveError> =
            Ok(b"first".to_vec().into_boxed_slice());
        let file = ProjectFile::new(PathBuf::from("/root"), "f.txt");
        let answer = project_live_memo_answer(&file, &published, 1024)
            .unwrap()
            .unwrap();
        assert_eq!(answer.source(), "first");
        assert!(
            project_live_memo_answer(&file, &published, 2)
                .unwrap()
                .is_none(),
            "a smaller bound applies to the published bytes"
        );
        let unavailable: Result<Box<[u8]>, PinnedLiveError> =
            Err(PinnedLiveError::Other("gone".into()));
        assert!(project_live_memo_answer(&file, &unavailable, 1024).is_err());
        let capped: Result<Box<[u8]>, PinnedLiveError> = Err(PinnedLiveError::Oversized(
            super::super::source_admission::MAX_SOURCE_BYTES + 1,
        ));
        assert!(
            project_live_memo_answer(&file, &capped, 1024)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a pinned view reported a listed but unindexed file as absent"
    )]
    fn frozen_pinned_view_reports_unretained_listed_bytes_as_unavailable_not_absent() {
        use crate::analyzer::store::liveness::{LivePathEntry, LivePathMap};
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("source.rs"), "fn source() {}\n").unwrap();
        // The generation lists the configuration file but never indexes it, so
        // the pinned view retains no identity for its bytes.
        std::fs::write(root.join("tsconfig.json"), "{\"compilerOptions\":{}}\n").unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let source = ProjectFile::new(root.clone(), "source.rs");
        let config = ProjectFile::new(root.clone(), "tsconfig.json");
        let absent = ProjectFile::new(root.clone(), "absent.rs");

        let snapshot = ProjectSourceSnapshot::disk("fn source() {}\n");
        let map = LivePathMap::trust_filesystem_generation();
        map.replace_all([LivePathEntry::filesystem_hashed(
            source.clone(),
            snapshot.oid(),
        )]);
        let budget = RetentionBudget::for_tests();
        let pinned = Arc::new(PinnedSourceBytes::charged(
            &budget,
            [(source.clone(), snapshot, None)],
        ));
        let listing: SharedWorkspaceFileListing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([source.clone(), config.clone()])),
            Arc::new(Vec::new()),
        );
        let view = with_pinned_sources(
            project,
            Ok(listing),
            vec![(map.snapshot(), pinned)],
            &budget,
        );

        assert_eq!(
            view.read_source_snapshot(&source).unwrap().source(),
            "fn source() {}\n"
        );

        let unretained = [
            view.read_source_snapshot(&config).unwrap_err(),
            view.read_source_snapshot_limited(&config, 4096)
                .unwrap_err(),
            view.read_file_snapshot(&config).unwrap_err(),
            view.read_disk_bytes(&config).unwrap_err(),
        ];
        for error in unretained {
            assert_eq!(
                error.kind(),
                io::ErrorKind::Other,
                "a listed file without retained bytes is unavailable, not absent: {error}"
            );
        }

        let genuinely_absent = [
            view.read_source_snapshot(&absent).unwrap_err(),
            view.read_source_snapshot_limited(&absent, 4096)
                .unwrap_err(),
            view.read_file_snapshot(&absent).unwrap_err(),
            view.read_disk_bytes(&absent).unwrap_err(),
        ];
        for error in genuinely_absent {
            assert_eq!(
                error.kind(),
                io::ErrorKind::NotFound,
                "a path the frozen listing does not name is absent: {error}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a pinned view reported a listed but unindexed file as absent"
    )]
    fn pinned_view_reports_unretained_listed_bytes_as_unavailable_not_absent() {
        use crate::analyzer::store::liveness::{LivePathEntry, LivePathMap};
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("source.rs"), "fn source() {}\n").unwrap();
        // The generation lists the configuration file but never indexes it, so
        // the pinned view retains no identity for its bytes.
        std::fs::write(root.join("tsconfig.json"), "{\"compilerOptions\":{}}\n").unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let source = ProjectFile::new(root.clone(), "source.rs");
        let config = ProjectFile::new(root.clone(), "tsconfig.json");
        let absent = ProjectFile::new(root.clone(), "absent.rs");
        let linked = ProjectFile::new(root.clone(), "linked.json");
        std::os::unix::fs::symlink("/etc/passwd", root.join("linked.json")).unwrap();
        let refused = ProjectFile::new(root.clone(), "refused.rs");
        std::fs::write(root.join("refused.rs"), "fn refused() {}\n").unwrap();

        let snapshot = ProjectSourceSnapshot::disk("fn source() {}\n");
        let map = LivePathMap::trust_filesystem_generation();
        map.replace_all([LivePathEntry::filesystem_hashed(
            source.clone(),
            snapshot.oid(),
        )]);
        let budget = RetentionBudget::for_tests();
        let listing: SharedWorkspaceFileListing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([
                source.clone(),
                config.clone(),
                refused.clone(),
                linked.clone(),
            ])),
            Arc::new(Vec::new()),
        );
        let listing = Ok(listing);
        let paths = PinnedPathIndex::new(&root, &listing, &budget);
        let indexed = map.snapshot();
        let pinned_bytes = Arc::new(PinnedSourceBytes::empty());
        paths.register_sources(&[(Arc::clone(&indexed), Arc::clone(&pinned_bytes))]);
        paths.register_source_claims(
            vec![Language::Rust],
            BTreeSet::from([refused.rel_path().to_path_buf()]),
        );
        let pinned = PinnedSourceView::new(
            &root,
            paths,
            vec![(indexed, pinned_bytes)],
            None,
            Some(Arc::clone(&project)),
            project.analyzer_owned_paths(),
        );
        let view = ProjectReadFacade {
            delegate: ProjectDelegate::Owned(project),
            project_reads: ProjectReadSlot::default(),
            listing: Some(listing),
            pinned: Some(pinned),
            configuration_omissions_complete: false,
            listing_covered_prefixes: None,
            listing_membership: None,
        };
        for _ in 0..2 {
            let error = view.read_disk_bytes(&linked).unwrap_err();
            assert!(
                brokk_bifrost_core::contained_read::refusal(&error).is_some(),
                "{error:?}"
            );
        }
        assert_eq!(
            view.read_disk_bytes(&refused).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            view.read_source_snapshot(&source).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            view.read_disk_bytes(&config).unwrap(),
            b"{\"compilerOptions\":{}}\n"
        );
        std::fs::write(root.join("tsconfig.json"), "changed").unwrap();
        assert_eq!(
            view.read_source_snapshot(&config).unwrap().source(),
            "{\"compilerOptions\":{}}\n"
        );
        assert!(
            view.read_source_snapshot_limited(&config, 1)
                .unwrap()
                .is_none()
        );

        let genuinely_absent = [
            view.read_source_snapshot(&absent).unwrap_err(),
            view.read_source_snapshot_limited(&absent, 4096)
                .unwrap_err(),
            view.read_file_snapshot(&absent).unwrap_err(),
            view.read_disk_bytes(&absent).unwrap_err(),
        ];
        for error in genuinely_absent {
            assert_eq!(
                error.kind(),
                io::ErrorKind::NotFound,
                "a path the frozen listing does not name is absent: {error}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a pinned directory listing answered without the entries behind an omission"
    )]
    fn pinned_directory_entries_fail_closed_on_omitted_children() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let files = ["src/kept.rs", "src/sub/other.rs", "ok/visible.rs"]
            .map(|rel| ProjectFile::new(root.clone(), rel));
        let omission = |rel: &str| WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from(rel),
            reason: WorkspaceFileOmissionReason::WalkError,
            bounded: None,
        };
        let listing: SharedWorkspaceFileListing = SharedWorkspaceFileListing::new(
            Arc::new(files.iter().cloned().collect()),
            // One direct child of `src`, and one nested below `src/sub`, whose
            // own entry `blocked` is missing from the frozen entries.
            Arc::new(vec![omission("src/blocked"), omission("src/sub/blocked")]),
        );
        let view = with_pinned_sources(
            project,
            Ok(listing),
            Vec::new(),
            &RetentionBudget::for_tests(),
        );

        assert!(view.has_exact_directory_entry(&files[0]).unwrap());
        let other_root = tempfile::tempdir().unwrap();
        let foreign = ProjectFile::new(other_root.path().canonicalize().unwrap(), "src/kept.rs");
        assert_eq!(
            view.has_exact_directory_entry(&foreign).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        for parent in ["", "src", "src/sub"] {
            let error = view.directory_entries(Path::new(parent)).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::Other,
                "enumerating {parent:?} would hide an omitted entry: {error}"
            );
        }
        assert_eq!(
            view.directory_entries(Path::new("ok")).unwrap(),
            BTreeSet::from([ProjectFile::new(root.clone(), "ok/visible.rs")]),
            "an unaffected sibling directory still enumerates cleanly"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#16342: a listed symlink was reported as a regular file")]
    fn pinned_listed_symlink_retains_omission_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([ProjectFile::new(root.clone(), "pom.xml")])),
            Arc::new(vec![WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path: PathBuf::from("pom.xml"),
                reason: WorkspaceFileOmissionReason::Symlink,
                bounded: None,
            }]),
        );
        let view = with_pinned_sources(
            project,
            Ok(listing),
            Vec::new(),
            &RetentionBudget::for_tests(),
        );
        assert!(view.entry_is_symlink(Path::new("pom.xml")).unwrap());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20757: pinned directory-link probes must refuse the alias path"
    )]
    fn certified_directory_link_pinned_probe_differs_from_live() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(root.join("data/helper.py"), "pass\n").unwrap();
        std::os::unix::fs::symlink("data", root.join("link")).unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = project.all_files_with_omissions().unwrap();
        let row = listing
            .omissions()
            .iter()
            .find(|o| o.path == Path::new("link"))
            .unwrap();
        assert!(row.directory_entries.is_some(), "{row:?}");
        assert_eq!(
            project.lookup_literal(Path::new("link/helper.py")).1,
            WorkspacePathKind::File
        );
        let view = with_pinned_sources(
            project,
            Ok(listing),
            Vec::new(),
            &RetentionBudget::for_tests(),
        );
        assert_eq!(
            view.lookup_literal(Path::new("link/helper.py")).1,
            WorkspacePathKind::Refused
        );
    }

    #[test]
    fn pinned_exact_path_probes_do_not_read_live_disk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/kept.rs"), "fn kept() {}\n").unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let kept = ProjectFile::new(root.clone(), "src/kept.rs");
        let added_later = ProjectFile::new(root.clone(), "src/added_later.rs");
        let listing: SharedWorkspaceFileListing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([kept.clone()])),
            Arc::new(Vec::new()),
        );
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let view = with_pinned_sources(project, Ok(listing), Vec::new(), &budget);

        // Mutate live disk after the view is pinned: remove `kept`, add `added_later`.
        std::fs::remove_file(root.join("src/kept.rs")).unwrap();
        std::fs::write(root.join("src/added_later.rs"), "fn later() {}\n").unwrap();

        assert_eq!(
            view.probe_exact_path_absence(Path::new("src/never_existed.rs")),
            brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven,
            "pinned views must fail closed rather than probing live disk for exact absence"
        );
        assert!(
            view.has_exact_directory_entry(&kept).unwrap(),
            "pinned exact directory entry stays true after live deletion"
        );
        assert!(
            view.has_exact_directory_entry(&added_later).is_err(),
            "pinned exact directory entry refuses unrecorded files"
        );
    }

    #[test]
    fn exact_absence_authority_forwards_only_for_unpinned_facades() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (project, guard) = FilesystemProject::new(&root)
            .unwrap()
            .with_exact_absence_window();
        let authority = project.exact_absence_authority().unwrap();
        let project: Arc<dyn Project> = Arc::new(project);
        let live = ProjectReadFacade {
            delegate: ProjectDelegate::Owned(Arc::clone(&project)),
            project_reads: ProjectReadSlot::default(),
            listing: None,
            pinned: None,
            configuration_omissions_complete: false,
            listing_covered_prefixes: None,
            listing_membership: None,
        };
        assert!(
            live.exact_absence_authority()
                .unwrap()
                .same_window(&authority)
        );
        let listing =
            SharedWorkspaceFileListing::new(Arc::new(BTreeSet::new()), Arc::new(Vec::new()));
        let pinned = with_pinned_sources(
            project,
            Ok(listing),
            Vec::new(),
            &RetentionBudget::for_tests(),
        );
        assert!(pinned.exact_absence_authority().is_none());
        assert_eq!(
            pinned.probe_exact_path_absence_in_window(Path::new("missing")),
            brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven
        );
        drop(guard);
        assert!(live.exact_absence_authority().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18442: a decorator must preserve the selected store's failure counter for Rust naming"
    )]
    fn selected_counter_survives_rust_project_decorators() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let store: Arc<crate::analyzer::store::AnalyzerStore> =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let project = with_project_read_slot(project);
        for language in [Language::Rust, Language::Php] {
            let selected: Arc<dyn Project> = Arc::new(
                crate::analyzer::workspace::SelectedConfigurationProject::new(
                    Arc::clone(&project),
                    language,
                    Arc::clone(&store),
                    brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId {
                        workspace_id: brokk_bifrost_store_api::snapshot::WorkspaceId::for_root(
                            &root,
                        ),
                        lang: language.config_label().to_owned(),
                        generation: brokk_bifrost_store_api::snapshot::GenerationId::BOOTSTRAP,
                        revision: 0,
                    },
                    None,
                ),
            );
            let facade = ProjectReadFacade {
                delegate: ProjectDelegate::Owned(selected),
                project_reads: ProjectReadSlot::default(),
                listing: None,
                pinned: None,
                configuration_omissions_complete: false,
                listing_covered_prefixes: None,
                listing_membership: None,
            };
            assert!(
                facade
                    .selected_failure_counter()
                    .unwrap()
                    .ptr_eq(store.selected_failure_counter())
            );
        }
    }

    #[test]
    fn pinned_configuration_lookups_include_sibling_selections() {
        use crate::analyzer::store::{WorkspaceConfigurationInput, WorkspaceId};
        use brokk_bifrost_resolution::store_api::AnalyzerStoreApi;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let workspace = WorkspaceId("c".repeat(64));
        let rust_generation = store
            .ensure_language_epoch_value("fixture_a", "test")
            .unwrap();
        let python_generation = store
            .ensure_language_epoch_value("fixture_b", "test")
            .unwrap();
        let rust_snapshot = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "fixture_a",
                rust_generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[
                    WorkspaceConfigurationInput::new(
                        "shared.toml".into(),
                        b"same".to_vec().into_boxed_slice(),
                    ),
                    WorkspaceConfigurationInput::new(
                        ".cargo/config.toml".into(),
                        b"rust config".to_vec().into_boxed_slice(),
                    ),
                    WorkspaceConfigurationInput::new(
                        "rust-toolchain.toml".into(),
                        b"rust toolchain".to_vec().into_boxed_slice(),
                    ),
                ],
                &[],
                &[],
            )
            .unwrap();
        let python_snapshot = store
            .sync_workspace_inputs_for_workspace(
                &workspace,
                "fixture_b",
                python_generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[
                    WorkspaceConfigurationInput::new(
                        "shared.toml".into(),
                        b"same".to_vec().into_boxed_slice(),
                    ),
                    WorkspaceConfigurationInput::absent(".cargo/config.toml".into()),
                    WorkspaceConfigurationInput::new(
                        "rust-toolchain.toml".into(),
                        b"other toolchai".to_vec().into_boxed_slice(),
                    ),
                ],
                &[],
                &[],
            )
            .unwrap();
        let listing = || {
            Ok(SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::new()),
                Arc::new(Vec::new()),
            ))
        };
        let paths = PinnedPathIndex::new(&root, &listing(), &RetentionBudget::for_tests());
        let rust_view = with_pinned_sources_and_configuration(
            Arc::clone(&project),
            listing(),
            Vec::new(),
            store.clone(),
            &paths,
            [rust_snapshot],
        );
        assert!(
            rust_view
                .selected_failure_counter()
                .unwrap()
                .ptr_eq(store.selected_failure_counter())
        );
        let conflicting_presence = ProjectFile::new(root.clone(), ".cargo/config.toml");
        assert!(
            rust_view
                .has_exact_directory_entry(&conflicting_presence)
                .unwrap()
        );

        let conflicting_bytes = ProjectFile::new(root.clone(), "rust-toolchain.toml");
        let before = configuration_blob_fetches_for_test();
        assert_eq!(rust_view.source_len(&conflicting_bytes).unwrap(), Some(14));
        assert!(
            rust_view
                .read_source_snapshot_limited(&conflicting_bytes, 3)
                .unwrap()
                .is_none()
        );
        assert_eq!(configuration_blob_fetches_for_test(), before);

        let _python_view = with_pinned_sources_and_configuration(
            Arc::clone(&project),
            listing(),
            Vec::new(),
            store,
            &paths,
            [python_snapshot],
        );
        assert!(
            rust_view
                .has_exact_directory_entry(&conflicting_presence)
                .is_err()
        );
        assert!(rust_view.read_disk_bytes(&conflicting_presence).is_err());

        let shared = ProjectFile::new(root.clone(), "shared.toml");
        let before_shared = configuration_blob_fetches_for_test();
        assert_eq!(rust_view.source_len(&shared).unwrap(), Some(4));
        assert_eq!(configuration_blob_fetches_for_test(), before_shared);
        assert_eq!(
            rust_view.source_len(&conflicting_bytes).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let before = configuration_blob_fetches_for_test();
        assert!(
            rust_view
                .read_source_snapshot_limited(&conflicting_bytes, 3)
                .unwrap()
                .is_none()
        );
        assert_eq!(configuration_blob_fetches_for_test(), before);
        assert!(
            rust_view
                .read_source_snapshot_limited(&conflicting_bytes, 14)
                .is_err()
        );
        let conflicting_bytes = ProjectFile::new(root, "rust-toolchain.toml");
        assert!(
            rust_view
                .has_exact_directory_entry(&conflicting_bytes)
                .is_err()
        );
        assert!(rust_view.read_disk_bytes(&conflicting_bytes).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pinned_admission_uses_lexical_generated_namespace_without_live_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let generated = root.join("target/generated");
        project.configure_generated_directories(std::slice::from_ref(&generated));
        let project: Arc<dyn Project> = Arc::new(project);
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::new()),
            Arc::new(Vec::new()),
        ));
        let view = with_pinned_sources(
            Arc::clone(&project),
            listing,
            Vec::new(),
            &RetentionBudget::for_tests(),
        );
        project.configure_generated_directories(&[root.join("target/generated-after-pin")]);

        std::fs::remove_dir_all(&root).unwrap();

        assert!(view.source_path_refusal(Path::new("src/new.rs")).is_none());
        assert!(
            view.source_path_refusal(Path::new("target/generated/cache.rs"))
                .is_some(),
            "the namespace configured at pin time remains refused"
        );
        assert!(
            view.source_path_refusal(Path::new("target/generated-after-pin/cache.rs"))
                .is_none(),
            "later generated-directory changes do not alter a pinned classifier"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: ignored selected configuration receipts were verified using the listing"
    )]
    fn pinned_ignored_configuration_replays_selected_presence_and_content() {
        use crate::analyzer::read_verification::selected_head_path_blob;
        use crate::analyzer::store::{WorkspaceConfigurationInput, WorkspaceId};
        use crate::analyzer::workspace::EmptyAnalyzer;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let file = ProjectFile::new(root.clone(), ".cargo/config.toml");
        let make_view = |present: bool| {
            let store =
                Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
            let generation = store
                .ensure_language_epoch_value("fixture", "test")
                .unwrap();
            let input = if present {
                WorkspaceConfigurationInput::new(
                    ".cargo/config.toml".into(),
                    b"[build]\n".to_vec().into_boxed_slice(),
                )
            } else {
                WorkspaceConfigurationInput::absent(".cargo/config.toml".into())
            };
            let snapshot = store
                .sync_workspace_inputs_for_workspace(
                    &WorkspaceId("a".repeat(64)),
                    "fixture",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[input],
                    &[],
                    &[],
                )
                .unwrap();
            let listing = Ok(SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::new()),
                Arc::new(Vec::new()),
            ));
            let paths = PinnedPathIndex::new(&root, &listing, &RetentionBudget::for_tests());
            with_pinned_sources_and_configuration(
                Arc::clone(&project),
                listing,
                Vec::new(),
                store,
                &paths,
                [snapshot],
            )
        };
        use crate::analyzer::i_analyzer::capture_with_read_ledger_scope;
        use crate::analyzer::read_ledger::ReadKey;
        use crate::analyzer::read_verification::{
            ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_read_set,
        };
        use crate::analyzer::semantic::ids::StableDigest;
        use crate::analyzer::workspace::WorkspaceAnalyzer;

        let absent = make_view(false);
        assert_eq!(
            absent.read_disk_bytes(&file).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            absent.source_len(&file).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            absent
                .read_source_snapshot_limited(&file, 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let present = make_view(true);
        let absent_head = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(Arc::clone(&absent)));
        let present_head = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(Arc::clone(&present)));
        let (_, absent_reads) =
            capture_with_read_ledger_scope(absent_head.analyzer(), None, || {
                assert!(!absent.has_exact_directory_entry(&file).unwrap());
            });
        let (_, probe_reads) =
            capture_with_read_ledger_scope(present_head.analyzer(), None, || {
                assert!(present.has_exact_directory_entry(&file).unwrap());
            });
        let (_, lookup_reads) =
            capture_with_read_ledger_scope(present_head.analyzer(), None, || {
                assert_eq!(
                    present.file_by_rel_path(file.rel_path()),
                    Some(file.clone())
                );
            });
        let (_, abs_lookup_reads) =
            capture_with_read_ledger_scope(present_head.analyzer(), None, || {
                assert_eq!(
                    present.file_by_abs_path(&file.abs_path()),
                    Some(file.clone())
                );
            });
        let (_, literal_reads) =
            capture_with_read_ledger_scope(present_head.analyzer(), None, || {
                assert_eq!(
                    present.lookup_literal(file.rel_path()),
                    (Some(file.clone()), WorkspacePathKind::File)
                );
                assert_eq!(
                    absent.lookup_literal(file.rel_path()),
                    (None, WorkspacePathKind::Absent)
                );
            });
        let (_, content_reads) =
            capture_with_read_ledger_scope(present_head.analyzer(), None, || {
                assert_eq!(present.read_disk_bytes(&file).unwrap(), b"[build]\n");
            });
        let path = ".cargo/config.toml";
        assert!(absent_reads.keys().iter().any(
            |key| matches!(key, ReadKey::PathAbsent { rel_path, .. } if rel_path.as_ref() == path)
        ));
        for reads in [
            &probe_reads,
            &content_reads,
            &lookup_reads,
            &abs_lookup_reads,
            &literal_reads,
        ] {
            assert!(
                reads.keys().iter().any(
                    |key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == path)
                ),
                "{:?}",
                reads.keys()
            );
            assert_eq!(reads.unattributed_reads(), 0);
        }
        let digest = StableDigest::sha256(b"fixture");
        let inputs = HeadInputs {
            models: digest,
            policy_semantic_hash: digest,
            policy_source: digest,
            configuration: digest,
            epoch: digest,
        };
        let verify = |head: &WorkspaceAnalyzer, keys: &[ReadKey]| {
            verify_read_set(
                head,
                &ChangedFacts::between(head, head),
                &inputs,
                keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        assert!(verify(&absent_head, &absent_reads.keys()).is_unchanged());
        assert!(!verify(&present_head, &absent_reads.keys()).is_unchanged());
        assert!(
            verify(&present_head, &probe_reads.keys()).is_unchanged(),
            "{:?}",
            probe_reads.keys()
        );
        assert!(
            verify(&present_head, &content_reads.keys()).is_unchanged(),
            "{:?}",
            content_reads.keys()
        );
        assert!(verify(&present_head, &lookup_reads.keys()).is_unchanged());
        assert!(!verify(&absent_head, &lookup_reads.keys()).is_unchanged());
        assert!(
            verify(&present_head, &abs_lookup_reads.keys()).is_unchanged(),
            "absolute configuration lookup must retain its selected content receipt: {:?}",
            abs_lookup_reads.keys()
        );
        assert!(!verify(&absent_head, &abs_lookup_reads.keys()).is_unchanged());
        let absent_blob =
            selected_head_path_blob(absent_head.analyzer(), Language::None, path).unwrap();
        let present_blob =
            selected_head_path_blob(present_head.analyzer(), Language::None, path).unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, b"[build]\n").unwrap();
        assert_eq!(absent_blob, None);
        assert_eq!(present_blob, Some(oid));
    }

    #[cfg(unix)]
    #[test]
    fn pinned_legacy_slash_configuration_refuses_unix_backslash_aliases() {
        use crate::analyzer::store::{WorkspaceConfigurationInput, WorkspaceId};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let literal_path = r".cargo\config.toml";
        let nested_path = ".cargo/config.toml";
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::write(root.join(literal_path), b"live literal config").unwrap();
        std::fs::write(root.join(nested_path), b"live nested config").unwrap();
        let store =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("fixture", "test")
            .unwrap();
        let snapshot = store
            .sync_workspace_inputs_for_workspace(
                &WorkspaceId("b".repeat(64)),
                "fixture",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[WorkspaceConfigurationInput::new(
                    nested_path.into(),
                    b"legacy selected config".to_vec().into_boxed_slice(),
                )],
                &[],
                &[],
            )
            .unwrap();
        let literal_file = ProjectFile::new(root.clone(), literal_path);
        let nested_file = ProjectFile::new(root.clone(), nested_path);
        let listing = || {
            Ok(SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([literal_file.clone(), nested_file.clone()])),
                Arc::new(Vec::new()),
            ))
        };
        let listing_with_only_nested = || {
            Ok(SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([nested_file.clone()])),
                Arc::new(Vec::new()),
            ))
        };
        let paths = PinnedPathIndex::new(&root, &listing(), &RetentionBudget::for_tests());
        let view = with_pinned_sources_and_configuration(
            Arc::clone(&project),
            listing(),
            Vec::new(),
            store.clone(),
            &paths,
            [snapshot.clone()],
        );

        assert!(view.source_len(&literal_file).is_err());
        assert!(view.read_source_snapshot_limited(&nested_file, 1).is_err());
        assert!(view.read_disk_bytes(&literal_file).is_err());
        assert!(view.read_disk_bytes(&nested_file).is_err());

        let normal_paths = PinnedPathIndex::new(
            &root,
            &listing_with_only_nested(),
            &RetentionBudget::for_tests(),
        );
        let normal_view = with_pinned_sources_and_configuration(
            project,
            listing_with_only_nested(),
            Vec::new(),
            store,
            &normal_paths,
            [snapshot],
        );
        assert_eq!(
            normal_view.read_disk_bytes(&nested_file).unwrap(),
            b"legacy selected config"
        );
    }

    #[test]
    fn pinned_configuration_lookup_failure_records_unattributed_read() {
        use crate::analyzer::i_analyzer::capture_with_read_ledger_scope;
        use crate::analyzer::workspace::{EmptyAnalyzer, WorkspaceAnalyzer};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let view = with_pinned_sources(
            project,
            Ok(SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::new()),
                Arc::new(Vec::new()),
            )),
            Vec::new(),
            &RetentionBudget::for_tests(),
        );
        let head = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(Arc::clone(&view)));
        CONFIGURATION_PRESENCE_FAIL.with(|fail| fail.set(true));
        let (_, reads) = capture_with_read_ledger_scope(head.analyzer(), None, || {
            assert!(
                view.file_by_rel_path(Path::new(".cargo/config.toml"))
                    .is_none()
            );
        });
        CONFIGURATION_PRESENCE_FAIL.with(|fail| fail.set(false));
        assert!(reads.unattributed_reads() > 0);
    }

    #[test]
    fn pinned_listed_lookup_skips_configuration_presence() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let file = ProjectFile::new(root, "src/kept.rs");
        let view = with_pinned_sources(
            project,
            Ok(SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([file.clone()])),
                Arc::new(Vec::new()),
            )),
            Vec::new(),
            &RetentionBudget::for_tests(),
        );
        CONFIGURATION_PRESENCE_CALLS.with(|count| count.set(0));
        assert_eq!(view.file_by_rel_path(file.rel_path()), Some(file.clone()));
        assert_eq!(
            view.lookup_literal(file.rel_path()),
            (Some(file), WorkspacePathKind::File)
        );
        assert_eq!(
            view.lookup_literal(Path::new("src")),
            (None, WorkspacePathKind::Directory)
        );
        CONFIGURATION_PRESENCE_CALLS.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: listed exact-entry probes did not record their frozen path observation"
    )]
    fn pinned_exact_entry_records_path_kind() {
        use crate::analyzer::read_ledger::{LookupQuestion, ReadKey, WorkspaceFactFamily};
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{AnalyzerQueryScope, ReadLedger};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let file = ProjectFile::new(root.clone(), "src/kept.rs");
        let make_view = |files| {
            with_pinned_sources(
                Arc::clone(&project),
                Ok(SharedWorkspaceFileListing::new(
                    Arc::new(files),
                    Arc::new(Vec::new()),
                )),
                Vec::new(),
                &RetentionBudget::for_tests(),
            )
        };
        let before = make_view(BTreeSet::from([file.clone()]));
        let after = make_view(BTreeSet::new());
        let analyzer = EmptyAnalyzer::new(Arc::clone(&before));
        let ledger = Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        assert!(before.has_exact_directory_entry(&file).unwrap());
        drop(scope);
        let keys = ledger.keys();
        let digest = keys
            .iter()
            .find_map(|key| match key {
                ReadKey::Lookup {
                    question:
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::WorkspacePathKind,
                            ..
                        },
                    digest,
                    ..
                } => Some(*digest),
                _ => None,
            })
            .expect("exact-entry probe must record a path key");
        assert_ne!(
            Some(digest),
            crate::analyzer::workspace_authority::workspace_path_kind_answer(
                after.as_ref(),
                "src/kept.rs"
            )
        );
        use crate::analyzer::read_verification::{
            ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_read_set,
        };
        use crate::analyzer::semantic::ids::StableDigest;
        use crate::analyzer::workspace::WorkspaceAnalyzer;
        let head = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(after));
        let digest = StableDigest::sha256(b"fixture");
        let inputs = HeadInputs {
            models: digest,
            policy_semantic_hash: digest,
            policy_source: digest,
            configuration: digest,
            epoch: digest,
        };
        let verdict = verify_read_set(
            &head,
            &ChangedFacts::between(&head, &head),
            &inputs,
            &keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        assert!(!verdict.is_unchanged(), "{verdict:?}");
    }

    /// A pinned live view over one listed, unindexed file, plus the view itself.
    fn live_view_with(root: &Path, name: &str, body: &[u8]) -> (ProjectFile, Arc<dyn Project>) {
        std::fs::write(root.join(name), body).unwrap();
        let file = ProjectFile::new(root.to_path_buf(), name);
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root).unwrap());
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let view = with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
        (file, view)
    }

    fn live_pinned_view(
        root: &Path,
        file: &ProjectFile,
        budget: &RetentionBudget,
    ) -> Arc<PinnedSourceView> {
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(root).unwrap());
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let paths = PinnedPathIndex::new(root, &listing, budget);
        paths.register_source_claims(Language::ANALYZABLE.to_vec(), BTreeSet::new());
        let owned_paths = project.analyzer_owned_paths();
        Arc::new(PinnedSourceView::new(
            root,
            paths,
            Vec::new(),
            None,
            Some(project),
            owned_paths,
        ))
    }

    /// The raw observation of one fixture, in the order a test asks for it.
    fn raw_outcome(view: &dyn Project, file: &ProjectFile, max: usize) -> Option<(Vec<u8>, Oid)> {
        view.read_file_snapshot_limited(file, max)
            .unwrap()
            .map(|snapshot| (snapshot.bytes().to_vec(), snapshot.oid()))
    }

    fn fixture_bytes(class: &str) -> Vec<u8> {
        match class {
            "valid" => "caf\u{e9} text\n".as_bytes().to_vec(),
            "valid_utf8_with_nul" => b"a\0b".to_vec(),
            "invalid_utf8" => vec![0xff, 0xfe, b'a'],
            "nul_binary" => vec![0xff, 0x00, b'a'],
            // A byte-order mark makes UTF-16 invalid UTF-8; without one, ASCII
            // text in UTF-16 happens to be valid UTF-8 with NULs.
            "utf16" => "\u{feff}hi\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            "oversized" => vec![b'a'; super::super::source_admission::MAX_SOURCE_BYTES + 1],
            other => panic!("unknown fixture class {other}"),
        }
    }

    const MAX_SOURCE: usize = super::super::source_admission::MAX_SOURCE_BYTES;

    /// A comparable description of one text read, including its error type.
    fn text_desc(result: io::Result<Option<ProjectSourceSnapshot>>) -> String {
        let description = match result {
            Ok(Some(snapshot)) => format!("ok {:?} {}", snapshot.source(), snapshot.oid()),
            Ok(None) => "none".to_owned(),
            Err(error) => format!(
                "err {:?} binary={} {error}",
                error.kind(),
                error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<BinarySourceRejection>())
            ),
        };
        // Each fixture view has its own temporary root; mask it in messages.
        match description.split_once("pinned view \"") {
            Some((head, rest)) => match rest.split_once('"') {
                Some((_, tail)) => format!("{head}pinned view <root>{tail}"),
                None => description,
            },
            None => description,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a pinned live file's raw bytes and text refusals depended on whether a text or raw reader asked first"
    )]
    fn pinned_live_raw_bytes_do_not_depend_on_text_or_raw_read_order() {
        let classes = [
            "valid",
            "valid_utf8_with_nul",
            "invalid_utf8",
            "nul_binary",
            "utf16",
            "oversized",
        ];
        for class in classes {
            let view_for = || {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path().canonicalize().unwrap();
                let (file, view) = live_view_with(&root, "f.bin", &fixture_bytes(class));
                (dir, file, view)
            };
            let (_a, file, text_first) = view_for();
            let (_b, raw_first_file, raw_first) = view_for();
            let (_c, unbounded_file, unbounded_first) = view_for();

            let before = live_unindexed_reads_for_test();
            let bounded = text_desc(text_first.read_source_snapshot_limited(&file, MAX_SOURCE));
            // Text the view can use takes no raw read; a refusal pins the
            // raw bytes with exactly one.
            let refused = matches!(class, "invalid_utf8" | "nul_binary" | "utf16");
            assert_eq!(
                live_unindexed_reads_for_test(),
                before + usize::from(refused),
                "{class}: raw reads for a bounded text read"
            );
            let unbounded = text_desc(text_first.read_source_snapshot(&file).map(Some));

            // Raw first: the raw reader observes the file, then text reads.
            let raw_then = raw_outcome(raw_first.as_ref(), &raw_first_file, MAX_SOURCE);
            let text_after =
                text_desc(raw_first.read_source_snapshot_limited(&raw_first_file, MAX_SOURCE));
            let unbounded_after =
                text_desc(raw_first.read_source_snapshot(&raw_first_file).map(Some));
            assert_eq!(text_after, bounded, "{class}: bounded text by read order");
            assert_eq!(
                unbounded_after, unbounded,
                "{class}: unbounded text by read order"
            );

            // Unbounded text first agrees with both.
            assert_eq!(
                text_desc(
                    unbounded_first
                        .read_source_snapshot(&unbounded_file)
                        .map(Some)
                ),
                unbounded,
                "{class}: unbounded-first"
            );
            assert_eq!(
                text_desc(
                    unbounded_first.read_source_snapshot_limited(&unbounded_file, MAX_SOURCE)
                ),
                bounded,
                "{class}: bounded after unbounded"
            );

            // Raw outcomes are identical whichever reader came first.
            let text_then_raw = raw_outcome(text_first.as_ref(), &file, MAX_SOURCE);
            assert_eq!(
                text_then_raw, raw_then,
                "{class}: raw outcome by read order"
            );
            assert_eq!(
                raw_outcome(unbounded_first.as_ref(), &unbounded_file, MAX_SOURCE),
                raw_then,
                "{class}: raw after unbounded text"
            );
            if class == "oversized" {
                assert!(text_then_raw.is_none(), "{class}");
                assert_eq!(bounded, "none", "{class}");
            } else {
                let (bytes, oid) = text_then_raw.expect("the raw bytes are admitted");
                assert_eq!(bytes, fixture_bytes(class), "{class}");
                assert_eq!(
                    oid,
                    ProjectFileSnapshot::disk(fixture_bytes(class)).oid(),
                    "{class}: the raw OID names the original bytes"
                );
                // The unbounded raw readers agree with the bounded one.
                assert_eq!(
                    text_first.read_file_snapshot(&file).unwrap().bytes(),
                    bytes.as_slice(),
                    "{class}"
                );
                assert_eq!(
                    raw_first.read_disk_bytes(&raw_first_file).unwrap(),
                    bytes,
                    "{class}"
                );
            }

            match class {
                "valid" | "valid_utf8_with_nul" => {
                    assert!(bounded.starts_with("ok "), "{class}: {bounded}");
                    assert!(unbounded.starts_with("ok "), "{class}: {unbounded}");
                }
                "invalid_utf8" => {
                    assert!(
                        bounded.contains("err Other binary=false")
                            && bounded.contains("do not decode to their blob identity"),
                        "{bounded}"
                    );
                    assert_eq!(unbounded, bounded);
                }
                "nul_binary" | "utf16" => {
                    assert!(
                        bounded.starts_with("err InvalidData binary=true"),
                        "{class}: {bounded}"
                    );
                    assert_eq!(unbounded, bounded);
                }
                _ => {}
            }
            // A refusal replays to every later text reader, in both views.
            for _ in 0..2 {
                for (view, file) in [(&text_first, &file), (&raw_first, &raw_first_file)] {
                    assert_eq!(
                        text_desc(view.read_source_snapshot_limited(file, MAX_SOURCE)),
                        bounded,
                        "{class}"
                    );
                    assert_eq!(
                        text_desc(view.read_source_snapshot(file).map(Some)),
                        unbounded,
                        "{class}"
                    );
                }
            }

            // A small bound refuses identically on a fresh view, whether or
            // not a raw read came first.
            if class != "oversized" {
                let (_d, small_file, text_small) = view_for();
                let (_e, small_raw_file, raw_small) = view_for();
                raw_outcome(raw_small.as_ref(), &small_raw_file, MAX_SOURCE).unwrap();
                assert_eq!(
                    text_desc(text_small.read_source_snapshot_limited(&small_file, 1)),
                    "none",
                    "{class}"
                );
                assert_eq!(
                    text_desc(raw_small.read_source_snapshot_limited(&small_raw_file, 1)),
                    "none",
                    "{class}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a cached text refusal ignored a smaller caller bound that every other read order answers with none"
    )]
    fn cached_text_refusal_respects_the_callers_byte_bound() {
        for class in ["invalid_utf8", "nul_binary", "utf16"] {
            let len = fixture_bytes(class).len();
            let make = || {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path().canonicalize().unwrap();
                let (file, view) = live_view_with(&root, "f.bin", &fixture_bytes(class));
                (dir, file, view)
            };
            let (_a, file, text_first) = make();
            let refused = text_desc(text_first.read_source_snapshot_limited(&file, MAX_SOURCE));
            assert!(refused.starts_with("err "), "{class}: {refused}");
            assert_eq!(
                text_desc(text_first.read_source_snapshot_limited(&file, 1)),
                "none",
                "{class}: a bound the bytes exceed is none after a cached refusal"
            );
            assert_eq!(
                text_desc(text_first.read_source_snapshot_limited(&file, len - 1)),
                "none",
                "{class}"
            );
            assert_eq!(
                text_desc(text_first.read_source_snapshot_limited(&file, len)),
                refused,
                "{class}: a bound the bytes fit replays the typed refusal"
            );
            assert_eq!(
                text_desc(text_first.read_source_snapshot(&file).map(Some)),
                refused,
                "{class}: unbounded text replays the refusal"
            );

            let (_b, fresh_file, fresh) = make();
            assert_eq!(
                text_desc(fresh.read_source_snapshot_limited(&fresh_file, 1)),
                "none",
                "{class}"
            );
            let (_c, raw_file, raw_first) = make();
            raw_outcome(raw_first.as_ref(), &raw_file, MAX_SOURCE).unwrap();
            assert_eq!(
                text_desc(raw_first.read_source_snapshot_limited(&raw_file, 1)),
                "none",
                "{class}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a refused bounded text read left the pinned bytes to be re-read, so later readers could see a replacement"
    )]
    fn pinned_live_text_refusal_pins_the_bytes_with_one_raw_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (file, view) = live_view_with(&root, "f.bin", &fixture_bytes("nul_binary"));
        let before = live_unindexed_reads_for_test();
        view.read_source_snapshot_limited(&file, 1024).unwrap_err();
        assert_eq!(live_unindexed_reads_for_test(), before + 1);
        view.read_source_snapshot(&file).unwrap_err();
        assert_eq!(
            view.source_len(&file).unwrap(),
            Some(fixture_bytes("nul_binary").len() as u64)
        );
        let raw = raw_outcome(view.as_ref(), &file, 1024).unwrap();
        assert_eq!(raw.0, fixture_bytes("nul_binary"));
        std::fs::write(root.join("f.bin"), b"changed").unwrap();
        assert_eq!(raw_outcome(view.as_ref(), &file, 1024).unwrap(), raw);
        assert_eq!(
            live_unindexed_reads_for_test(),
            before + 1,
            "every later reader projects the pinned observation"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a replaced live file after a refused text read gave raw and text readers different bytes"
    )]
    fn pinned_live_text_refusal_survives_replacement_of_the_file() {
        enum Replacement {
            Longer,
            Shorter,
            EqualLength,
            Unlinked,
        }
        for class in ["nul_binary", "invalid_utf8", "utf16"] {
            for replacement in [
                Replacement::Longer,
                Replacement::Shorter,
                Replacement::EqualLength,
                Replacement::Unlinked,
            ] {
                let original = fixture_bytes(class);
                let n = original.len();
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path().canonicalize().unwrap();
                let (file, view) = live_view_with(&root, "f.bin", &original);
                let refused = text_desc(view.read_source_snapshot_limited(&file, n));
                assert!(refused.starts_with("err "), "{class}: {refused}");
                let reads = live_unindexed_reads_for_test();

                let replaced: Option<Vec<u8>> = match replacement {
                    Replacement::Longer => Some(b"ten bytes!".to_vec()),
                    Replacement::Shorter => Some(b"x".to_vec()),
                    Replacement::EqualLength => Some(vec![b'a'; n]),
                    Replacement::Unlinked => None,
                };
                match &replaced {
                    Some(bytes) => std::fs::write(root.join("f.bin"), bytes).unwrap(),
                    None => std::fs::remove_file(root.join("f.bin")).unwrap(),
                }

                let expected = (
                    original.clone(),
                    ProjectFileSnapshot::disk(original.clone()).oid(),
                );
                assert_eq!(
                    raw_outcome(view.as_ref(), &file, n).as_ref(),
                    Some(&expected),
                    "{class}"
                );
                assert_eq!(
                    raw_outcome(view.as_ref(), &file, usize::MAX).as_ref(),
                    Some(&expected),
                    "{class}"
                );
                assert_eq!(view.read_disk_bytes(&file).unwrap(), original, "{class}");
                assert_eq!(view.source_len(&file).unwrap(), Some(n as u64), "{class}");
                assert_eq!(
                    text_desc(view.read_source_snapshot_limited(&file, n)),
                    refused,
                    "{class}: the typed refusal replays"
                );
                assert_eq!(
                    text_desc(view.read_source_snapshot(&file).map(Some)),
                    refused,
                    "{class}"
                );
                assert_eq!(
                    text_desc(view.read_source_snapshot_limited(&file, n - 1)),
                    "none",
                    "{class}"
                );
                assert_eq!(
                    live_unindexed_reads_for_test(),
                    reads,
                    "{class}: no read after the pin"
                );

                // A fresh view sees the replacement.
                let listing = Ok(SharedWorkspaceFileListing::new(
                    Arc::new(BTreeSet::from([file.clone()])),
                    Arc::new(Vec::new()),
                ));
                let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
                let fresh =
                    with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
                match replaced {
                    Some(bytes) => assert_eq!(
                        raw_outcome(fresh.as_ref(), &file, MAX_SOURCE).unwrap().0,
                        bytes,
                        "{class}"
                    ),
                    None => assert!(fresh.read_file_snapshot(&file).is_err(), "{class}"),
                }
            }
        }
    }

    /// A project whose text and raw readers answer from separate cells, so a
    /// test can replace the file between a text read and the raw read that
    /// follows it, and whose size probe is unsupported.
    struct ReplacingProject {
        delegate: FilesystemProject,
        text_content: Arc<Mutex<Vec<u8>>>,
        raw_content: Arc<Mutex<Vec<u8>>>,
        raw_is_binary_error: bool,
    }

    impl Project for ReplacingProject {
        fn root(&self) -> &Path {
            self.delegate.root()
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }
        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.delegate.all_files()
        }
        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }
        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }
        fn read_source_snapshot_limited(
            &self,
            _file: &ProjectFile,
            max_bytes: usize,
        ) -> io::Result<Option<ProjectSourceSnapshot>> {
            let bytes = self.text_content.lock().unwrap().clone();
            ProjectSourceSnapshot::disk_bytes_limited(bytes, max_bytes)
        }
        fn read_file_snapshot_limited(
            &self,
            _file: &ProjectFile,
            max_bytes: usize,
        ) -> io::Result<Option<ProjectFileSnapshot>> {
            if self.raw_is_binary_error {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    BinarySourceRejection,
                ));
            }
            let bytes = self.raw_content.lock().unwrap().clone();
            Ok((bytes.len() <= max_bytes).then(|| ProjectFileSnapshot::disk(bytes)))
        }
    }

    type ReplacingViewFixture = (
        tempfile::TempDir,
        ProjectFile,
        Arc<dyn Project>,
        Arc<Mutex<Vec<u8>>>,
        Arc<Mutex<Vec<u8>>>,
    );

    fn replacing_view(text: &[u8], raw: &[u8], raw_is_binary_error: bool) -> ReplacingViewFixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("f.bin"), b"unused").unwrap();
        let file = ProjectFile::new(root.clone(), "f.bin");
        let text_content = Arc::new(Mutex::new(text.to_vec()));
        let raw_content = Arc::new(Mutex::new(raw.to_vec()));
        let project: Arc<dyn Project> = Arc::new(ReplacingProject {
            delegate: FilesystemProject::new(&root).unwrap(),
            text_content: Arc::clone(&text_content),
            raw_content: Arc::clone(&raw_content),
            raw_is_binary_error,
        });
        let listing = Ok(SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([file.clone()])),
            Arc::new(Vec::new()),
        ));
        let view = with_live_empty_pinned_sources(project, listing, &RetentionBudget::for_tests());
        (dir, file, view, text_content, raw_content)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a project without a size probe let a replaced file change the answer after a refused text read"
    )]
    fn pinned_live_refusal_without_a_size_probe_pins_the_bytes() {
        let binary = vec![0xff, 0x00, b'a'];
        let (_dir, file, view, text, raw) = replacing_view(&binary, &binary, false);
        assert!(view.source_len(&file).is_err(), "the probe is unsupported");
        let refused = text_desc(view.read_source_snapshot_limited(&file, 3));
        assert!(
            refused.starts_with("err InvalidData binary=true"),
            "{refused}"
        );
        *text.lock().unwrap() = b"x".to_vec();
        *raw.lock().unwrap() = b"x".to_vec();
        assert_eq!(
            text_desc(view.read_source_snapshot_limited(&file, 2)),
            "none"
        );
        assert_eq!(
            text_desc(view.read_source_snapshot_limited(&file, 3)),
            refused
        );
        assert_eq!(view.source_len(&file).unwrap(), Some(3));
        assert_eq!(raw_outcome(view.as_ref(), &file, 3).unwrap().0, binary);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a file replaced between a text refusal and the raw read behind it gave two answers"
    )]
    fn pinned_live_refusal_then_replacement_uses_the_raw_observation() {
        // The raw read finds valid text: text readers use it too.
        let (_dir, file, view, _text, _raw) = replacing_view(&[0xff, 0x00, b'a'], b"abc", false);
        let answer = view
            .read_source_snapshot_limited(&file, 3)
            .unwrap()
            .unwrap();
        assert_eq!(answer.source(), "abc");
        assert_eq!(raw_outcome(view.as_ref(), &file, 3).unwrap().0, b"abc");
        assert_eq!(view.read_source_snapshot(&file).unwrap().source(), "abc");
        assert_eq!(view.source_len(&file).unwrap(), Some(3));

        // The raw read finds the file grown past the bound: nothing is
        // published, and a later raw reader makes the observation.
        let (_dir, file, view, _text, raw) =
            replacing_view(&[0xff, 0x00, b'a'], b"ten bytes!", false);
        let before = live_unindexed_reads_for_test();
        assert_eq!(
            text_desc(view.read_source_snapshot_limited(&file, 3)),
            "none"
        );
        assert_eq!(live_unindexed_reads_for_test(), before + 1);
        *raw.lock().unwrap() = b"later".to_vec();
        assert_eq!(raw_outcome(view.as_ref(), &file, 100).unwrap().0, b"later");
        assert_eq!(live_unindexed_reads_for_test(), before + 2);

        // A project whose own raw read refuses the bytes as binary replays
        // that typed refusal to every reader.
        let (_dir, file, view, _text, _raw) =
            replacing_view(&[0xff, 0x00, b'a'], &[0xff, 0x00, b'a'], true);
        let refused = text_desc(view.read_source_snapshot_limited(&file, 3));
        assert!(
            refused.starts_with("err InvalidData binary=true"),
            "{refused}"
        );
        let raw_error = view.read_file_snapshot_limited(&file, 3).unwrap_err();
        assert_eq!(raw_error.kind(), io::ErrorKind::InvalidData);
        assert!(
            raw_error
                .get_ref()
                .is_some_and(|c| c.is::<BinarySourceRejection>())
        );
        assert_eq!(
            text_desc(view.read_source_snapshot(&file).map(Some)),
            refused
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: a small raw bound or the source cap was not applied to the one pinned observation"
    )]
    fn pinned_live_raw_bounds_share_one_observation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (file, view) = live_view_with(&root, "f.txt", b"0123456789");
        assert!(raw_outcome(view.as_ref(), &file, 4).is_none());
        std::fs::write(root.join("f.txt"), b"abc").unwrap();
        let larger = raw_outcome(view.as_ref(), &file, 100).unwrap();
        assert_eq!(larger.0, b"abc", "a refused small bound publishes nothing");
        std::fs::write(root.join("f.txt"), b"changed after the observation").unwrap();
        assert!(
            raw_outcome(view.as_ref(), &file, 2).is_none(),
            "bound applies to the memo"
        );
        assert_eq!(raw_outcome(view.as_ref(), &file, 100).unwrap(), larger);

        // The source cap is sticky, whichever reader meets it first.
        for text_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let (file, view) = live_view_with(&root, "big.txt", &fixture_bytes("oversized"));
            if text_first {
                assert!(
                    view.read_source_snapshot_limited(&file, usize::MAX)
                        .unwrap()
                        .is_none()
                );
            } else {
                assert!(raw_outcome(view.as_ref(), &file, usize::MAX).is_none());
            }
            std::fs::write(root.join("big.txt"), b"small now").unwrap();
            assert!(raw_outcome(view.as_ref(), &file, usize::MAX).is_none());
            assert!(view.read_file_snapshot(&file).is_err());
            assert!(
                view.read_source_snapshot_limited(&file, usize::MAX)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21893: concurrent text and raw readers of a pinned live file did not agree on one observation"
    )]
    fn pinned_live_publication_races_resolve_to_one_observation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "f.bin");
        std::fs::write(root.join("f.bin"), fixture_bytes("invalid_utf8")).unwrap();

        // The first publication wins, whichever reader it came from, and only
        // the winner is charged.
        let budget = RetentionBudget::for_tests();
        let view = live_pinned_view(&root, &file, &budget);
        let before = budget.accounted_bytes();
        view.publish_live(&file, Ok(b"first".to_vec().into_boxed_slice()));
        let charged = budget.accounted_bytes();
        assert!(charged > before);
        view.publish_live(&file, Ok(b"a longer second".to_vec().into_boxed_slice()));
        view.publish_live(&file, Err(PinnedLiveError::Other("late".into())));
        assert_eq!(budget.accounted_bytes(), charged, "a loser is not charged");
        assert_eq!(
            view.published_raw_answer(&file, 100)
                .unwrap()
                .unwrap()
                .unwrap(),
            b"first"
        );
        assert_eq!(
            view.published_text_answer(&file, 100)
                .unwrap()
                .unwrap()
                .unwrap()
                .source(),
            "first"
        );
        assert_eq!(view.source_len(&file).unwrap(), Some(5));

        // Raw and bounded text readers on different bytes derive from the
        // one observation that won, in either order and under contention.
        for raw_first in [true, false] {
            let (_dir, file, view, _text, _raw) = replacing_view(b"text!", b"raw!!!", false);
            let (raw, text) = if raw_first {
                let raw = raw_outcome(view.as_ref(), &file, MAX_SOURCE).unwrap();
                (raw, view.read_source_snapshot_limited(&file, MAX_SOURCE))
            } else {
                let text = view.read_source_snapshot_limited(&file, MAX_SOURCE);
                (raw_outcome(view.as_ref(), &file, MAX_SOURCE).unwrap(), text)
            };
            assert_eq!(
                raw.0,
                if raw_first {
                    b"raw!!!".to_vec()
                } else {
                    b"text!".to_vec()
                }
            );
            assert_eq!(text.unwrap().unwrap().source().as_bytes(), raw.0.as_slice());
            assert_eq!(view.source_len(&file).unwrap(), Some(raw.0.len() as u64));
        }
        for _ in 0..20 {
            let (_dir, file, view, _text, _raw) = replacing_view(b"text!", b"raw!!!", false);
            let outcomes: Vec<_> = std::thread::scope(|scope| {
                (0..8)
                    .map(|index| {
                        let (view, file) = (&view, &file);
                        scope.spawn(move || {
                            let text = (index % 2 == 0)
                                .then(|| view.read_source_snapshot_limited(file, MAX_SOURCE));
                            (text, raw_outcome(view.as_ref(), file, MAX_SOURCE))
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            let winner = outcomes[0].1.clone().unwrap();
            for (text, raw) in outcomes {
                assert_eq!(raw.unwrap(), winner);
                if let Some(text) = text {
                    assert_eq!(
                        text.unwrap().unwrap().source().as_bytes(),
                        winner.0.as_slice()
                    );
                }
            }
        }
    }

    #[test]
    fn unpinned_facade_forwards_the_bounded_raw_read_to_its_delegate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("f.bin"), [0xff, 0x00, b'a']).unwrap();
        let file = ProjectFile::new(root.clone(), "f.bin");
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let facade = ProjectReadFacade {
            delegate: ProjectDelegate::Owned(project),
            project_reads: ProjectReadSlot::default(),
            listing: None,
            pinned: None,
            configuration_omissions_complete: false,
            listing_covered_prefixes: None,
            listing_membership: None,
        };
        assert_eq!(
            raw_outcome(&facade, &file, 3).unwrap().0,
            [0xff, 0x00, b'a']
        );
        assert!(raw_outcome(&facade, &file, 2).is_none());
    }

    #[test]
    fn pinned_retained_bounded_raw_read_is_refused_before_copying() {
        use crate::analyzer::store::liveness::{LivePathEntry, LivePathMap};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("source.rs"), "fn disk() {}\n").unwrap();
        std::fs::write(root.join("other.cfg"), "listed\n").unwrap();
        let project: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        let source = ProjectFile::new(root.clone(), "source.rs");
        let other = ProjectFile::new(root.clone(), "other.cfg");
        let snapshot = ProjectSourceSnapshot::disk("fn pinned() {}\n");
        let map = LivePathMap::trust_filesystem_generation();
        map.replace_all([LivePathEntry::filesystem_hashed(
            source.clone(),
            snapshot.oid(),
        )]);
        let budget = RetentionBudget::for_tests();
        let pinned = Arc::new(PinnedSourceBytes::charged(
            &budget,
            [(source.clone(), snapshot.clone(), None)],
        ));
        let listing: SharedWorkspaceFileListing = SharedWorkspaceFileListing::new(
            Arc::new(BTreeSet::from([source.clone(), other.clone()])),
            Arc::new(Vec::new()),
        );
        let view = with_pinned_sources(
            project,
            Ok(listing),
            vec![(map.snapshot(), pinned)],
            &budget,
        );
        let len = snapshot.source().len();
        let retained = view
            .read_file_snapshot_limited(&source, len)
            .unwrap()
            .unwrap();
        assert_eq!(retained.bytes(), snapshot.source().as_bytes());
        assert_eq!(retained.oid(), snapshot.oid());
        assert!(
            view.read_file_snapshot_limited(&source, len - 1)
                .unwrap()
                .is_none()
        );
        let unretained = view.read_file_snapshot_limited(&other, 4096).unwrap_err();
        assert_eq!(unretained.kind(), io::ErrorKind::Other);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22124: pinned generation facade must preserve MultiRootProject enrolled-root coverage alongside omission certification"
    )]
    fn a_generation_facade_keeps_the_enrolled_roots_with_the_omission_certification() {
        use crate::analyzer::workspace::SelectedConfigurationProject;
        use brokk_bifrost_core::analyzer::project::MultiRootProject;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for (dir, name) in [("first", "a.ts"), ("second", "b.ts")] {
            std::fs::create_dir(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join(name), "export const x = 1;\n").unwrap();
        }
        let props = Path::new("Directory.Build.props");
        std::fs::write(root.join(props), "<Project/>\n").unwrap();
        let multi = MultiRootProject::new([root.join("first"), root.join("second")]).unwrap();
        let budget = RetentionBudget::for_tests();
        let membership = GenerationWorkspaceMembership::observe_captured(
            multi.all_files_with_ignore_observation().unwrap(),
            &multi,
            &budget,
        );
        assert!(membership.configuration_omissions_complete());
        assert!(membership.covers_relative_path(Path::new("first/a.ts")));
        assert!(!membership.covers_relative_path(props));
        assert!(!membership.covers_relative_path(Path::new("first2/a.ts")));

        let view = with_workspace_file_listing_and_contract_evidence(
            &multi,
            membership.listing().unwrap().clone(),
            membership.configuration_omissions_complete(),
            Some(Arc::clone(&membership)),
        );
        let observed = view.all_files_with_ignore_observation().unwrap();
        assert!(observed.configuration_omissions_complete);
        for rel in ["first/a.ts", "second/b.ts"] {
            assert!(observed.covers_relative_path(Path::new(rel)), "{rel}");
        }
        for rel in ["Directory.Build.props", "other/c.ts", "../first/a.ts"] {
            assert!(!observed.covers_relative_path(Path::new(rel)), "{rel}");
        }
        assert_eq!(
            view.lookup_literal(props),
            (None, WorkspacePathKind::Refused)
        );

        drop(view);

        // A selected-configuration wrapper forwards the enrolled roots.
        let live: Arc<dyn Project> = Arc::new(multi);
        let selected = SelectedConfigurationProject::captured(
            live,
            Language::TypeScript,
            Arc::new(Vec::new()),
            &[],
        );
        assert_eq!(
            selected.listing_covered_prefixes().as_deref(),
            Some([PathBuf::from("first"), PathBuf::from("second")].as_slice())
        );
    }
}
