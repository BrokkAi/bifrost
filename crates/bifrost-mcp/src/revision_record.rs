//! The commit a published snapshot was built from (#15006).
//!
//! A snapshot carries a [`RecordedRevision`] only when its build can be bound
//! to a commit: a Git-backed listing, a clean checkout, and every input the
//! generation recorded matching that commit's tree. `update_to_revision`
//! diffs the recorded tree against the target instead of trusting a caller's
//! list of changed paths, so a record that described anything but exactly the
//! published analysis would make that diff incomplete.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use brokk_bifrost_analysis::workspace_document::{
    WorkspaceDirectoryEntryKind, WorkspaceDocumentError, WorkspaceFileFingerprint, WorkspaceRoot,
};
use brokk_bifrost_core::analyzer::project::{
    IgnoreObservationError, IgnoreObservationOperation, InputReceiptUnavailable,
    RetainedIgnoreObservation,
};
use brokk_bifrost_core::retention_budget::{RetentionBudget, SharedBackingLease};

use crate::analyzer::packs_document::WORKSPACE_PACKS_DOCUMENT_PATH;
use crate::{ProjectFile, WorkspaceAnalyzer, gitblob};

/// The commit, its tree and the dirty paths that one published snapshot was
/// built from, with the content configuration it was built under.
#[derive(Clone)]
pub(crate) struct RecordedRevision {
    pub(crate) commit: git2::Oid,
    pub(crate) tree: git2::Oid,
    /// Dirty paths in the workspace scope, sorted. Empty unless the snapshot
    /// was built in worktree mode.
    pub(crate) dirty: Arc<[ProjectFile]>,
    pub(crate) content_config: ContentConfigIdentity,
    /// Visible-byte SHA-256 digests of every Git-transformed path in workspace
    /// scope (empty for repositories without transformed paths).
    pub(crate) transformed_digests: Arc<BTreeMap<ProjectFile, [u8; 32]>>,
    /// Observed link targets and target stat identities for every tracked
    /// symlink in workspace scope (admitted or omitted).
    pub(crate) tracked_symlinks:
        Arc<BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation>>,
    _retention_lease: Option<SharedBackingLease>,
}

impl std::fmt::Debug for RecordedRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordedRevision")
            .field("commit", &self.commit)
            .field("tree", &self.tree)
            .field("dirty_len", &self.dirty.len())
            .field("content_config", &self.content_config)
            .field("transformed_len", &self.transformed_digests.len())
            .field("tracked_symlinks_len", &self.tracked_symlinks.len())
            .finish()
    }
}

impl PartialEq for RecordedRevision {
    fn eq(&self, other: &Self) -> bool {
        self.commit == other.commit
            && self.tree == other.tree
            && self.dirty == other.dirty
            && self.content_config == other.content_config
            && self.transformed_digests == other.transformed_digests
            && self.tracked_symlinks == other.tracked_symlinks
    }
}

impl Eq for RecordedRevision {}

impl RecordedRevision {
    pub(crate) fn new_charged(
        budget: &RetentionBudget,
        commit: git2::Oid,
        tree: git2::Oid,
        dirty: Vec<ProjectFile>,
        content_config: ContentConfigIdentity,
        transformed_digests: BTreeMap<ProjectFile, [u8; 32]>,
        tracked_symlinks: BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation>,
    ) -> Result<Self, &'static str> {
        let dirty: Arc<[ProjectFile]> = Arc::from(dirty);
        let transformed_digests = Arc::new(transformed_digests);
        let tracked_symlinks = Arc::new(tracked_symlinks);
        let bytes = Self::estimated_bytes(&dirty, &transformed_digests, &tracked_symlinks);
        let lease = if bytes == 0 {
            None
        } else {
            Some(budget.shared_backing(bytes).ok_or("dirty_set_too_large")?)
        };
        Ok(Self {
            commit,
            tree,
            dirty,
            content_config,
            transformed_digests,
            tracked_symlinks,
            _retention_lease: lease,
        })
    }

    fn estimated_bytes(
        dirty: &[ProjectFile],
        transformed_digests: &BTreeMap<ProjectFile, [u8; 32]>,
        tracked_symlinks: &BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation>,
    ) -> u64 {
        let mut total = 0u64;
        for file in dirty {
            total = total.saturating_add(
                file.rel_path().as_os_str().len() as u64
                    + std::mem::size_of::<ProjectFile>() as u64,
            );
        }
        for file in transformed_digests.keys() {
            total = total.saturating_add(
                file.rel_path().as_os_str().len() as u64
                    + std::mem::size_of::<ProjectFile>() as u64
                    + 64,
            );
        }
        for (file, obs) in tracked_symlinks {
            total = total.saturating_add(
                file.rel_path().as_os_str().len() as u64
                    + obs.link_target.len() as u64
                    + std::mem::size_of::<ProjectFile>() as u64
                    + 96,
            );
        }
        total
    }
}

/// Every setting outside the tree that changes how a blob becomes the bytes
/// Bifrost reads, or which semantic packs activate. The pack half is kept
/// separately so a settled pack activation can be bound to the document
/// bytes its worker read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContentConfigIdentity {
    pub(crate) git: [u8; 32],
    pub(crate) packs: [u8; 32],
}

/// One observation of the semantic-pack configuration documents. `content`
/// digests their bytes and paths; `with_stat` also folds every document's stat
/// identity, ctime included, and the directory listing of the models tree. A
/// pack activation bracketed by two equal `with_stat` observations read stable
/// documents: a change that restores the bytes still advances ctime, which user
/// tools cannot restore (#15006).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PackDocumentsObservation {
    pub(crate) content: [u8; 32],
    pub(crate) with_stat: [u8; 32],
}

/// The largest prefix of one pack document that is hashed. Activation
/// refuses a packs document above 256 KiB and a model source above 64 MiB, so a
/// larger file means the same failed activation whatever its tail holds.
const MAX_FINGERPRINT_BYTES: u64 = 64 * 1024 * 1024;

/// The largest number of entries walked under `.bifrost/semantic-models/`
/// when fingerprinting workspace pack documents.
const MAX_MODEL_DIRECTORY_ENTRIES: usize = 65_536;

fn fold_fingerprint(
    content: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
    with_stat: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
    label: &str,
    relative: &[u8],
    fingerprint: &WorkspaceFileFingerprint,
) {
    content.field(label, relative);
    with_stat.field(label, relative);
    match fingerprint {
        WorkspaceFileFingerprint::Bytes { sha256, identity } => {
            content.field("sha256", sha256);
            with_stat.field("sha256", sha256);
            with_stat.field("stat", format!("{identity:?}").as_bytes());
        }
        WorkspaceFileFingerprint::Absent => {
            content.field("absent", &[]);
            with_stat.field("absent", &[]);
        }
        WorkspaceFileFingerprint::NotRegular => {
            content.field("not-regular", &[]);
            with_stat.field("not-regular", &[]);
        }
        WorkspaceFileFingerprint::Symlink => {
            content.field("symlink", &[]);
            with_stat.field("symlink", &[]);
        }
    }
}

pub(crate) fn observe_pack_documents(
    workspace_root: &Path,
) -> Result<PackDocumentsObservation, String> {
    observe_pack_documents_at(Some(workspace_root), None)
}

pub(crate) fn observe_project_pack_documents(
    project: &dyn crate::Project,
) -> Option<Result<PackDocumentsObservation, String>> {
    match project.host_external_context() {
        None => Some(observe_pack_documents(project.root())),
        Some(host)
            if !host.allows_host_workspace_fallback()
                || (host.host_root.is_none() && host.host_config_dir.is_none()) =>
        {
            None
        }
        Some(host) => Some(observe_pack_documents_at(
            host.host_root.as_deref(),
            host.host_config_dir.as_deref(),
        )),
    }
}

fn observe_pack_documents_at(
    workspace_root: Option<&Path>,
    config_dir: Option<&Path>,
) -> Result<PackDocumentsObservation, String> {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let root = workspace_root
        .map(WorkspaceRoot::open)
        .transpose()
        .map_err(|error| error.to_string())?;
    let mut content = CanonicalHasher::new(b"bifrost.workspace-pack-documents.v1");
    let mut with_stat = CanonicalHasher::new(b"bifrost.workspace-pack-documents-stat.v1");

    // Open `.bifrost/packs.json` through the workspace directory capability so
    // a symlinked file or parent directory can never escape the workspace root.
    let packs_fingerprint = if let Some(config_dir) = config_dir {
        match WorkspaceRoot::open(config_dir) {
            Ok(config) => config
                .fingerprint_workspace_file(Path::new("packs.json"), MAX_FINGERPRINT_BYTES)
                .map_err(|error| error.to_string())?,
            Err(WorkspaceDocumentError::OpenWorkspace { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                WorkspaceFileFingerprint::Absent
            }
            Err(error) => return Err(error.to_string()),
        }
    } else if let Some(root) = &root {
        root.fingerprint_workspace_file(
            Path::new(WORKSPACE_PACKS_DOCUMENT_PATH),
            MAX_FINGERPRINT_BYTES,
        )
        .map_err(|error| error.to_string())?
    } else {
        WorkspaceFileFingerprint::Absent
    };
    fold_fingerprint(
        &mut content,
        &mut with_stat,
        "packs.json",
        WORKSPACE_PACKS_DOCUMENT_PATH.as_bytes(),
        &packs_fingerprint,
    );

    let models_rel = Path::new(".bifrost/semantic-models");
    let mut files = BTreeMap::<PathBuf, WorkspaceFileFingerprint>::new();
    let mut directories = BTreeSet::<PathBuf>::new();
    // Model discovery refuses a symlink at `.bifrost` or `.bifrost/semantic-models`
    // and never reads through it, so open the models directory no-follow through
    // `WorkspaceRoot`.
    let mut pending = Vec::new();
    match root.as_ref().map(|root| root.open_directory(models_rel)) {
        None => {}
        Some(Ok(models_dir)) => pending.push((PathBuf::new(), models_dir)),
        Some(Err(WorkspaceDocumentError::OpenDirectory { source, .. }))
            if source.kind() == std::io::ErrorKind::NotFound => {}
        Some(Err(WorkspaceDocumentError::SymlinkNotAllowed { .. })) => {
            content.field("models-root-symlink", &[]);
            with_stat.field("models-root-symlink", &[]);
        }
        Some(Err(WorkspaceDocumentError::NotDirectory { .. })) => {
            content.field("models-root-not-directory", &[]);
            with_stat.field("models-root-not-directory", &[]);
        }
        Some(Err(error)) => return Err(error.to_string()),
    }
    let mut remaining_entries = MAX_MODEL_DIRECTORY_ENTRIES;
    while let Some((relative_dir, directory)) = pending.pop() {
        directories.insert(relative_dir);
        let entries = directory
            .entries_within_budget(&mut remaining_entries)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                format!("semantic-models directory exceeded {MAX_MODEL_DIRECTORY_ENTRIES} entries")
            })?;
        for entry in entries {
            let relative = entry
                .relative_path()
                .strip_prefix(models_rel)
                .expect("walked beneath the models root")
                .to_path_buf();
            if entry.kind() == WorkspaceDirectoryEntryKind::Directory {
                match entry.open_directory() {
                    Ok(subdir) => pending.push((relative, subdir)),
                    Err(WorkspaceDocumentError::OpenDirectory { source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound => {}
                    Err(WorkspaceDocumentError::SymlinkNotAllowed { .. }) => {
                        files.insert(relative, WorkspaceFileFingerprint::Symlink);
                    }
                    Err(WorkspaceDocumentError::NotDirectory { .. }) => {
                        files.insert(relative, WorkspaceFileFingerprint::NotRegular);
                    }
                    Err(error) => return Err(error.to_string()),
                }
            } else {
                let fingerprint = entry
                    .fingerprint_file_nofollow(MAX_FINGERPRINT_BYTES)
                    .map_err(|error| error.to_string())?;
                files.insert(relative, fingerprint);
            }
        }
    }
    for relative in &directories {
        with_stat.field("directory", relative.as_os_str().as_encoded_bytes());
    }
    for (relative, fingerprint) in &files {
        fold_fingerprint(
            &mut content,
            &mut with_stat,
            "model",
            relative.as_os_str().as_encoded_bytes(),
            fingerprint,
        );
    }
    Ok(PackDocumentsObservation {
        content: content.finish(),
        with_stat: with_stat.finish(),
    })
}

/// The record for a snapshot that a clean build just produced, or the reason
/// none can be recorded. The checkout is observed twice around the pinned-input
/// content comparison, and the closing invariant re-lists every input kind
/// against the generation's pinned rows after the final checkout observation.
pub(crate) fn capture_recorded_revision(
    snapshot: &WorkspaceAnalyzer,
) -> Result<RecordedRevision, String> {
    #[cfg(test)]
    if let Some(hook) = BEFORE_CAPTURE.with_borrow_mut(Option::take) {
        hook();
    }
    let analyzer = snapshot.analyzer();
    let root = analyzer.project().root().to_path_buf();
    let repo = gitblob::discover(&root).ok_or("the workspace is not in a Git checkout")?;
    let workdir = repo
        .workdir()
        .ok_or("the repository has no working tree")?
        .to_path_buf();
    if !analyzer.generation_membership().listing_is_git_backed() {
        return Err("the listing was not taken from Git".into());
    }
    let prefix = gitblob::workspace_prefix(&repo, &root)?;
    let before = gitblob::observe_checkout(&repo, &prefix, || false)
        .map_err(|refusal| format!("{refusal:?}"))?;
    if !before.dirty.is_empty() {
        return Err(format!(
            "the checkout is dirty: {:?}",
            before.dirty.keys().collect::<Vec<_>>()
        ));
    }
    let pack_before = observe_pack_documents(&root)?;
    let git_before = gitblob::git_content_config_digest(&repo)?;
    let transformed_before: BTreeMap<ProjectFile, [u8; 32]> =
        gitblob::transformed_path_visible_digests(&repo, &prefix, || false)
            .map_err(|refusal| format!("{refusal:?}"))?
            .into_iter()
            .map(|(rel, digest)| (ProjectFile::new(root.clone(), rel), digest))
            .collect();
    let symlinks_before: BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation> =
        gitblob::tracked_symlink_observations_in_scope(&repo, &prefix)
            .map_err(|refusal| format!("{refusal:?}"))?
            .into_iter()
            .map(|(rel, obs)| (ProjectFile::new(root.clone(), rel), obs))
            .collect();

    let repository_path = |file: &ProjectFile| -> Result<String, String> {
        let path = prefix.join(file.rel_path());
        path.to_str()
            .ok_or_else(|| format!("non-UTF-8 input path {}", path.display()))?;
        // Joins components with `/`; a backslash in a Unix filename stays literal.
        Ok(brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path))
    };
    snapshot
        .require_expected_source_roster()
        .map_err(|error| error.to_string())?;
    let mut present = Vec::new();
    let mut absent = Vec::new();
    for index in analyzer.workspace_fact_indexes() {
        let inputs = index.recorded_revision_inputs().ok_or_else(|| {
            format!(
                "{:?} cannot enumerate its recorded inputs",
                index.fact_index_language()
            )
        })?;
        if !inputs.external_unchanged {
            return Err(format!(
                "{:?} external configuration reads changed",
                index.fact_index_language()
            ));
        }
        for (file, blob) in &inputs.present {
            present.push((repository_path(file)?, *blob));
        }
        for file in &inputs.absent {
            absent.push(repository_path(file)?);
        }
    }
    gitblob::verify_recorded_inputs(&repo, before.head_tree, &present, &absent, || false)
        .map_err(|mismatch| format!("{mismatch:?}"))?;

    let after = gitblob::observe_checkout(&repo, &prefix, || false)
        .map_err(|refusal| format!("{refusal:?}"))?;
    if after != before {
        return Err("the checkout moved during the build".into());
    }

    #[cfg(test)]
    if let Some(hook) = AFTER_FINAL_OBSERVATION.with_borrow_mut(Option::take) {
        hook();
    }

    // Closing invariant, run strictly after the final checkout observation:
    // re-list every input kind (workspace listing, sources, refused sources,
    // signature inputs, configuration presence/absence, package-identity
    // digests, external discovery reads, transformed-path visible bytes,
    // tracked symlink targets, and pack/git content configuration) and refuse
    // unless the re-listing matches the generation's pinned rows.
    if observe_pack_documents(&root)? != pack_before {
        return Err("pack documents changed during the build".into());
    }
    if gitblob::git_content_config_digest(&repo)? != git_before {
        return Err("the content configuration changed during the build".into());
    }
    let transformed_after: BTreeMap<ProjectFile, [u8; 32]> =
        gitblob::transformed_path_visible_digests(&repo, &prefix, || false)
            .map_err(|refusal| format!("{refusal:?}"))?
            .into_iter()
            .map(|(rel, digest)| (ProjectFile::new(root.clone(), rel), digest))
            .collect();
    if transformed_after != transformed_before {
        return Err("transformed paths changed during the build".into());
    }
    let symlinks_after: BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation> =
        gitblob::tracked_symlink_observations_in_scope(&repo, &prefix)
            .map_err(|refusal| format!("{refusal:?}"))?
            .into_iter()
            .map(|(rel, obs)| (ProjectFile::new(root.clone(), rel), obs))
            .collect();
    if symlinks_after != symlinks_before {
        return Err("tracked symlink targets changed during the build".into());
    }
    analyzer.project().invalidate_cached_file_listing();
    let (changed, observation) = snapshot
        .revalidate_listing_membership_with_observation()
        .map_err(|error| format!("listing revalidation: {error}"))?;
    if changed {
        return Err("the listing changed during the build".into());
    }
    if !matches!(
        observation,
        RetainedIgnoreObservation::Ok | RetainedIgnoreObservation::NoIgnoreInputs
    ) {
        return Err(format!("the listing is not certified: {observation:?}"));
    }
    let relisted = analyzer
        .project()
        .all_files_shared()
        .map_err(|error| format!("relisting workspace files: {error}"))?;
    let member_files = analyzer
        .generation_membership()
        .listing()
        .map_err(|error| format!("generation listing: {error}"))?
        .files();
    if *relisted != **member_files {
        return Err("relisted workspace files differ from generation membership".into());
    }
    for index in analyzer.workspace_fact_indexes() {
        index.verify_closing_revision_inputs(&relisted)?;
    }
    for path in &absent {
        match std::fs::symlink_metadata(workdir.join(path)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(format!("absent candidate {path} exists after final scan")),
            Err(error) => return Err(format!("stat {path}: {error}")),
        }
    }

    RecordedRevision::new_charged(
        snapshot.retention_budget(),
        before.head_commit,
        before.head_tree,
        Vec::new(),
        ContentConfigIdentity {
            git: git_before,
            packs: pack_before.content,
        },
        transformed_before,
        symlinks_before,
    )
    .map_err(|reason| format!("retention budget refused recorded revision: {reason}"))
}

/// Configuration and symlink expectations collected from the previously
/// published generation for step 5 / 5a of `update_to_revision` (#15006).
#[derive(Debug, Default)]
pub(crate) struct RevalidationSpec {
    owned_paths:
        Option<std::sync::Arc<brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths>>,
    pub(crate) present_configuration: Vec<(ProjectFile, git2::Oid)>,
    pub(crate) absent: Vec<ProjectFile>,
    pub(crate) package_identity_digests: Vec<(ProjectFile, [u8; 32])>,
}

/// Reason collecting `RevalidationSpec` from the published generation failed.
pub(crate) enum RevalidationSpecError {
    StatusUnknown(String),
    ConfigurationChanged(String),
}

pub(crate) fn collect_revalidation_spec(
    snapshot: &WorkspaceAnalyzer,
) -> Result<RevalidationSpec, RevalidationSpecError> {
    let mut spec = RevalidationSpec {
        owned_paths: Some(snapshot.analyzer().project().analyzer_owned_paths()),
        ..RevalidationSpec::default()
    };
    for index in snapshot.analyzer().workspace_fact_indexes() {
        let Some(inputs) = index.recorded_revision_inputs() else {
            return Err(RevalidationSpecError::StatusUnknown(format!(
                "{:?} cannot enumerate its recorded configuration inputs",
                index.fact_index_language()
            )));
        };
        if !inputs.external_unchanged {
            return Err(RevalidationSpecError::ConfigurationChanged(format!(
                "{:?} external discovery inputs changed since the recorded revision",
                index.fact_index_language()
            )));
        }
        spec.present_configuration
            .extend(inputs.present_configuration);
        spec.absent.extend(inputs.absent);
        spec.package_identity_digests
            .extend(inputs.package_identity_digests);
    }
    Ok(spec)
}

/// Stat identity map captured at steps 5a, 7, and 9 of `update_to_revision`.
pub(crate) type InputIdentityMap =
    BTreeMap<PathBuf, Option<brokk_bifrost_core::content_digest::FileIdentity>>;

/// Stat `abs` for the input identity map, treating missing files and dangling
/// symlinks as `Ok(None)`.
pub(crate) fn stat_identity_or_absent(
    abs: &Path,
) -> Result<Option<brokk_bifrost_core::content_digest::FileIdentity>, String> {
    match std::fs::symlink_metadata(abs) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("stat {}: {error}", abs.display())),
        Ok(meta) if meta.is_symlink() => match std::fs::metadata(abs) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("stat symlink target {}: {error}", abs.display())),
            Ok(_) => brokk_bifrost_core::content_digest::stat_identity(abs)
                .map_err(|error| format!("stat {}: {error}", abs.display())),
        },
        Ok(_) => brokk_bifrost_core::content_digest::stat_identity(abs)
            .map_err(|error| format!("stat {}: {error}", abs.display())),
    }
}

fn read_regular_file_bytes(
    abs: &Path,
    relative: &Path,
    owned: &brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths,
) -> Result<Option<Vec<u8>>, String> {
    if !owned.admits_live_path(relative) {
        return Err(format!(
            "refusing analyzer-owned or uncontained path {}",
            abs.display()
        ));
    }
    if brokk_bifrost_core::cache_db::is_open_store_file(abs) {
        return Err(format!(
            "refusing to read open cache store file {}",
            abs.display()
        ));
    }
    match brokk_bifrost_core::content_digest::open_regular_file(abs) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut file, &mut bytes)
                .map_err(|error| format!("read {}: {error}", abs.display()))?;
            Ok(Some(bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => Ok(None),
        Err(error) => Err(format!("open {}: {error}", abs.display())),
    }
}

/// Capture the step 5a/7/9 `InputIdentityMap` and derive the changed
/// revalidation members from the same observation pass (never an earlier probe).
pub(crate) fn capture_input_identity_map_and_revalidation_changes(
    root: &Path,
    diff_and_prior_dirty: &BTreeSet<ProjectFile>,
    dirty_repo_paths: &BTreeMap<String, Option<brokk_bifrost_core::content_digest::FileIdentity>>,
    workdir: &Path,
    spec: &RevalidationSpec,
    recorded_symlinks: &BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation>,
    current_symlinks: &BTreeMap<ProjectFile, gitblob::TrackedSymlinkTargetObservation>,
) -> Result<(InputIdentityMap, BTreeSet<ProjectFile>), String> {
    let owned = spec.owned_paths.clone().unwrap_or_else(|| {
        std::sync::Arc::new(
            brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths::lexical_namespace(root),
        )
    });
    let mut map = InputIdentityMap::new();
    let mut revalidation_changed = BTreeSet::new();

    for file in diff_and_prior_dirty {
        let rel = file.rel_path().to_path_buf();
        let identity = stat_identity_or_absent(&file.abs_path())?;
        map.insert(rel, identity);
    }
    for repo_path in dirty_repo_paths.keys() {
        let abs = workdir.join(repo_path);
        let rel = abs
            .strip_prefix(root)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| PathBuf::from(repo_path));
        if let std::collections::btree_map::Entry::Vacant(entry) = map.entry(rel) {
            entry.insert(stat_identity_or_absent(&abs)?);
        }
    }

    for (file, expected_oid) in &spec.present_configuration {
        let abs = file.abs_path();
        let identity = stat_identity_or_absent(&abs)?;
        map.insert(file.rel_path().to_path_buf(), identity.clone());
        let matches = if identity.is_some() {
            match read_regular_file_bytes(&abs, file.rel_path(), &owned)? {
                Some(bytes) => {
                    git2::Oid::hash_object(git2::ObjectType::Blob, &bytes)
                        .map_err(|error| error.to_string())?
                        == *expected_oid
                }
                None => false,
            }
        } else {
            false
        };
        if !matches {
            revalidation_changed.insert(file.clone());
        }
    }

    for file in &spec.absent {
        let abs = file.abs_path();
        let exists = match std::fs::symlink_metadata(&abs) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Ok(_) => true,
            Err(error) => return Err(format!("stat absent candidate {}: {error}", abs.display())),
        };
        let identity = if exists {
            stat_identity_or_absent(&abs)?
        } else {
            None
        };
        map.insert(file.rel_path().to_path_buf(), identity);
        if exists {
            revalidation_changed.insert(file.clone());
        }
    }

    for (file, expected_sha256) in &spec.package_identity_digests {
        let abs = file.abs_path();
        let identity = stat_identity_or_absent(&abs)?;
        map.insert(file.rel_path().to_path_buf(), identity.clone());
        let matches = if identity.is_some() {
            match read_regular_file_bytes(&abs, file.rel_path(), &owned)? {
                Some(bytes) => {
                    brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&bytes)
                        == *expected_sha256
                }
                None => false,
            }
        } else {
            false
        };
        if !matches {
            revalidation_changed.insert(file.clone());
        }
    }

    for symlink_file in recorded_symlinks
        .keys()
        .chain(current_symlinks.keys())
        .collect::<BTreeSet<_>>()
    {
        let abs = symlink_file.abs_path();
        map.insert(
            symlink_file.rel_path().to_path_buf(),
            stat_identity_or_absent(&abs)?,
        );
        if recorded_symlinks.get(symlink_file) != current_symlinks.get(symlink_file) {
            revalidation_changed.insert(symlink_file.clone());
        }
    }

    Ok((map, revalidation_changed))
}

/// Stat every file in `paths` relative to workspace root.
pub(crate) fn stat_project_files(
    files: impl IntoIterator<Item = ProjectFile>,
) -> Result<InputIdentityMap, String> {
    let mut map = InputIdentityMap::new();
    for file in files {
        let rel = file.rel_path().to_path_buf();
        if let std::collections::btree_map::Entry::Vacant(entry) = map.entry(rel) {
            entry.insert(stat_identity_or_absent(&file.abs_path())?);
        }
    }
    Ok(map)
}

/// Bounded wait window for racy ignore-input timestamps.
pub(crate) fn racy_ignore_wait_maximum() -> Duration {
    brokk_bifrost_core::content_digest::FILE_TIMESTAMP_GRANULARITY + Duration::from_millis(100)
}

/// Remaining bounded wait for a racy ignore-input timestamp within
/// [`racy_ignore_wait_maximum`] of `now`.
///
/// Returns `None` for non-racy causes, metadata-failed racy bounds, overflow,
/// or future timestamps beyond the bounded window.
pub(crate) fn racy_ignore_wait_within(
    cause: &InputReceiptUnavailable,
    now: SystemTime,
) -> Option<Duration> {
    let maximum = racy_ignore_wait_maximum();
    let timestamp = cause.racy_timestamp()?;
    let deadline = timestamp.checked_add(maximum)?;
    let wait = deadline.duration_since(now).unwrap_or_default();
    (wait <= maximum).then_some(wait)
}

/// Single owner deciding whether an unavailable ignore-input receipt is
/// retryable via another `update_to_revision` call once timestamps settle
/// (#15251).
///
/// Only a typed racy-timestamp refusal whose recorded bound lies within
/// [`racy_ignore_wait_maximum`] of `now` can recover through `preflight`
/// without a full `refresh`. Structural errors, non-racy transient capture or
/// confirmation races (which `preflight` retains and refuses without
/// timing-only recovery), metadata-failed racy bounds, and future timestamps
/// beyond the bounded window all return `false`.
pub(crate) fn ignore_receipt_retryable(cause: &InputReceiptUnavailable, now: SystemTime) -> bool {
    racy_ignore_wait_within(cause, now).is_some()
}

/// Single owner deciding whether a non-certified [`RetainedIgnoreObservation`]
/// is retryable via another `update_to_revision` call once timestamps settle
/// (#15251).
pub(crate) fn ignore_observation_retryable(
    observation: &RetainedIgnoreObservation,
    now: SystemTime,
) -> bool {
    match observation {
        RetainedIgnoreObservation::InputsUnconfirmed(cause) => ignore_receipt_retryable(cause, now),
        RetainedIgnoreObservation::Ok
        | RetainedIgnoreObservation::NoIgnoreInputs
        | RetainedIgnoreObservation::Failed(_)
        | RetainedIgnoreObservation::Unavailable
        | RetainedIgnoreObservation::NotListed => false,
    }
}

/// Why step 9 candidate verification refused publication.
pub(crate) enum CandidateVerifyRefusal {
    WorktreeChanged(String),
    IgnoreNotCertified(RetainedIgnoreObservation),
    StatusUnknown(String),
}

/// Step 9 closing invariant on a candidate snapshot built by
/// `update_to_revision`: verifies every recorded input against `to_tree`,
/// checks external discovery receipts, revalidates the exact ignore receipt,
/// re-lists workspace files against generation membership, and checks
/// per-language closing invariants and post-scan absence witnesses.
pub(crate) fn verify_candidate_for_revision(
    candidate: &WorkspaceAnalyzer,
    repo: &git2::Repository,
    prefix: &Path,
    to_tree: git2::Oid,
    is_cancelled: impl Fn() -> bool,
) -> Result<(), CandidateVerifyRefusal> {
    let analyzer = candidate.analyzer();
    let workdir = repo
        .workdir()
        .ok_or_else(|| CandidateVerifyRefusal::StatusUnknown("repository has no workdir".into()))?
        .to_path_buf();
    if !analyzer.generation_membership().listing_is_git_backed() {
        return Err(CandidateVerifyRefusal::StatusUnknown(
            "candidate listing fell back from Git to a filesystem walk".into(),
        ));
    }

    let repository_path = |file: &ProjectFile| -> Result<String, CandidateVerifyRefusal> {
        let path = prefix.join(file.rel_path());
        path.to_str().ok_or_else(|| {
            CandidateVerifyRefusal::StatusUnknown(format!(
                "non-UTF-8 candidate input path {}",
                path.display()
            ))
        })?;
        Ok(brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path))
    };

    candidate
        .require_expected_source_roster()
        .map_err(|error| CandidateVerifyRefusal::StatusUnknown(error.to_string()))?;
    let mut present = Vec::new();
    let mut absent = Vec::new();
    for index in analyzer.workspace_fact_indexes() {
        let Some(inputs) = index.recorded_revision_inputs() else {
            return Err(CandidateVerifyRefusal::StatusUnknown(format!(
                "{:?} cannot enumerate its recorded inputs",
                index.fact_index_language()
            )));
        };
        if !inputs.external_unchanged {
            return Err(CandidateVerifyRefusal::WorktreeChanged(format!(
                "{:?} external discovery inputs changed while building candidate",
                index.fact_index_language()
            )));
        }
        for (file, blob) in &inputs.present {
            present.push((repository_path(file)?, *blob));
        }
        for file in &inputs.absent {
            absent.push(repository_path(file)?);
        }
    }

    gitblob::verify_recorded_inputs(repo, to_tree, &present, &absent, is_cancelled).map_err(
        |mismatch| match mismatch {
            gitblob::RecordedInputMismatch::Differs(msg) => {
                CandidateVerifyRefusal::WorktreeChanged(msg)
            }
            gitblob::RecordedInputMismatch::Failed(msg) => {
                CandidateVerifyRefusal::StatusUnknown(msg)
            }
        },
    )?;

    analyzer.project().invalidate_cached_file_listing();
    let (changed, observation) = candidate
        .revalidate_listing_membership_with_observation()
        .map_err(|error| {
            if let Some(ignore_error) = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<IgnoreObservationError>())
                .filter(|ignore_error| {
                    ignore_error.operation == IgnoreObservationOperation::Matcher
                })
            {
                CandidateVerifyRefusal::IgnoreNotCertified(RetainedIgnoreObservation::Failed(
                    ignore_error.clone(),
                ))
            } else {
                CandidateVerifyRefusal::WorktreeChanged(format!("listing revalidation: {error}"))
            }
        })?;
    // Check ignore-receipt certification before membership equality so an
    // unconfirmed or failed observation (such as a future-timestamped
    // `.bifrostignore` rewrite that also changes selection) preserves its typed
    // refusal and retryability instead of being masked by `WorktreeChanged`.
    if !matches!(
        observation,
        RetainedIgnoreObservation::Ok | RetainedIgnoreObservation::NoIgnoreInputs
    ) {
        return Err(CandidateVerifyRefusal::IgnoreNotCertified(observation));
    }
    if changed {
        return Err(CandidateVerifyRefusal::WorktreeChanged(
            "workspace listing changed while building candidate".into(),
        ));
    }
    let relisted = analyzer.project().all_files_shared().map_err(|error| {
        CandidateVerifyRefusal::WorktreeChanged(format!("relisting workspace files: {error}"))
    })?;
    let member_files = analyzer
        .generation_membership()
        .listing()
        .map_err(|error| {
            CandidateVerifyRefusal::StatusUnknown(format!("generation listing: {error}"))
        })?
        .files();
    if *relisted != **member_files {
        return Err(CandidateVerifyRefusal::WorktreeChanged(
            "relisted workspace files differ from candidate generation membership".into(),
        ));
    }
    for index in analyzer.workspace_fact_indexes() {
        index
            .verify_closing_revision_inputs(&relisted)
            .map_err(CandidateVerifyRefusal::WorktreeChanged)?;
    }
    for path in &absent {
        match std::fs::symlink_metadata(workdir.join(path)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(CandidateVerifyRefusal::WorktreeChanged(format!(
                    "absent candidate {path} exists after final scan"
                )));
            }
            Err(error) => {
                return Err(CandidateVerifyRefusal::StatusUnknown(format!(
                    "stat {path}: {error}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Runs once at the start of the next capture on this thread: after the
    /// build read its inputs, before the checkout is observed.
    pub(crate) static BEFORE_CAPTURE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };

    /// Runs once after the final checkout observation and before the closing
    /// invariant check.
    pub(crate) static AFTER_FINAL_OBSERVATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };

    /// Runs once in `handle_update_to_revision` after step 6 preflight wait
    /// and before step 7 takes the session write lock.
    pub(crate) static BEFORE_STEP7_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };

    /// Runs once in `handle_update_to_revision` immediately after step 8 builds
    /// the candidate snapshot and before step 9 verifies and publishes it.
    pub(crate) static AFTER_FENCE_BUILD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostless_tree_never_observes_poisoned_logical_root() {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};

        let temp = tempfile::tempdir().unwrap();
        let logical = temp.path().join("synthetic-tree-root");
        std::fs::create_dir_all(logical.join(".bifrost/semantic-models")).unwrap();
        std::fs::write(logical.join(".bifrost/packs.json"), b"poison").unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        let tree = objects.write_object(git2::ObjectType::Tree, b"").unwrap();
        let make_project = |host_external| {
            RevisionImageProject::from_tree(
                Arc::clone(&objects),
                tree.into(),
                logical.clone(),
                TreeScope::Whole,
                host_external,
                Vec::new(),
                None,
            )
            .unwrap()
        };
        let project = make_project(HostExternalContext::default());
        assert!(observe_project_pack_documents(&project).is_none());

        let config = temp.path().join("host-config");
        std::fs::create_dir(&config).unwrap();
        std::fs::write(config.join("packs.json"), b"host config").unwrap();
        let project = make_project(HostExternalContext {
            host_root: None,
            host_config_dir: Some(config.clone()),
            ..Default::default()
        });
        let before = observe_project_pack_documents(&project).unwrap().unwrap();
        std::fs::write(logical.join(".bifrost/packs.json"), b"changed poison").unwrap();
        assert_eq!(
            before,
            observe_project_pack_documents(&project).unwrap().unwrap()
        );
        std::fs::write(config.join("packs.json"), b"changed host config").unwrap();
        assert_ne!(
            before,
            observe_project_pack_documents(&project).unwrap().unwrap()
        );

        // A committed revision image is tree-only: the host's untracked pack
        // documents never reach its observation, even when the context names a
        // configuration directory.
        let project = make_project(HostExternalContext {
            host_root: None,
            host_config_dir: Some(config),
            workspace_fallback:
                brokk_bifrost_core::analyzer::tree_identity::HostWorkspaceFallback::TreeOnly,
        });
        assert!(observe_project_pack_documents(&project).is_none());
    }

    /// A FIFO at a pack-document path must not block the observation, which
    /// runs on session assembly and in the pack warm worker.
    #[cfg(unix)]
    #[test]
    fn fifo_pack_document_does_not_block() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        std::fs::create_dir_all(root.join(".bifrost/semantic-models")).unwrap();
        for fifo in [
            root.join(WORKSPACE_PACKS_DOCUMENT_PATH),
            root.join(".bifrost/semantic-models/model.json"),
        ] {
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success(), "mkfifo {}", fifo.display());
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(observe_pack_documents(&root));
        });
        let observation = receiver
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("observing a FIFO pack document blocked")
            .unwrap();
        assert_eq!(observation, observe_pack_documents(temp.path()).unwrap());
    }

    /// A pack document changed and restored to identical bytes during an
    /// activation keeps its content digest, so only the stat half of the
    /// bracket (ctime advances on every write) can show the activation may
    /// have read other bytes.
    #[test]
    fn restored_pack_document_bytes_still_change_the_stat_observation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join(".bifrost/semantic-models/nested")).unwrap();
        std::fs::write(
            root.join(WORKSPACE_PACKS_DOCUMENT_PATH),
            b"{\"packs\":[]}\n",
        )
        .unwrap();
        std::fs::write(root.join(".bifrost/semantic-models/nested/m.json"), b"{}\n").unwrap();
        let before = observe_pack_documents(root).unwrap();
        assert_eq!(before, observe_pack_documents(root).unwrap());

        // Coarse ctime granularity must not hide the rewrite.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(
            root.join(".bifrost/semantic-models/nested/m.json"),
            b"{\"x\":1}\n",
        )
        .unwrap();
        std::fs::write(root.join(".bifrost/semantic-models/nested/m.json"), b"{}\n").unwrap();
        let after = observe_pack_documents(root).unwrap();
        assert_eq!(after.content, before.content);
        assert_ne!(after.with_stat, before.with_stat);

        // A new empty directory changes the listing, not the content.
        std::fs::create_dir(root.join(".bifrost/semantic-models/empty")).unwrap();
        let listed = observe_pack_documents(root).unwrap();
        assert_eq!(listed.content, after.content);
        assert_ne!(listed.with_stat, after.with_stat);
    }

    /// Symlinked `.bifrost/packs.json` or a symlinked `.bifrost` parent
    /// pointing outside the workspace must be refused by `WorkspaceRoot`,
    /// never reading outside the workspace boundary.
    #[cfg(unix)]
    #[test]
    fn symlinked_pack_documents_cannot_escape_workspace() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.json");
        std::fs::write(&secret, b"{\"secret\":true}\n").unwrap();

        let ws_file = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws_file.path().join(".bifrost")).unwrap();
        symlink(&secret, ws_file.path().join(WORKSPACE_PACKS_DOCUMENT_PATH)).unwrap();
        assert!(
            observe_pack_documents(ws_file.path()).is_err(),
            "symlinked packs.json escaping workspace must fail closed"
        );

        let ws_parent = tempfile::tempdir().unwrap();
        symlink(outside.path(), ws_parent.path().join(".bifrost")).unwrap();
        assert!(
            observe_pack_documents(ws_parent.path()).is_err(),
            "symlinked .bifrost parent escaping workspace must fail closed"
        );

        // A symlink inside `.bifrost/semantic-models/` is never followed
        // (even if its target is outside the workspace), and adding it changes
        // the observation.
        let ws_model = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws_model.path().join(".bifrost/semantic-models")).unwrap();
        let before = observe_pack_documents(ws_model.path()).unwrap();
        symlink(
            &secret,
            ws_model.path().join(".bifrost/semantic-models/link.json"),
        )
        .unwrap();
        let after = observe_pack_documents(ws_model.path()).unwrap();
        assert_ne!(before, after);
        // Modifying the outside target must not change the observation, proving
        // the symlink target was not read.
        std::fs::write(&secret, b"{\"secret\":false,\"other\":1}\n").unwrap();
        let after_edit = observe_pack_documents(ws_model.path()).unwrap();
        assert_eq!(after, after_edit);
    }

    #[test]
    fn ignore_observation_retryable_single_owner_rules() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};

        let _ignore_home = crate::test_ignore_home::IsolatedIgnoreHome::new();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let gitignore = root.join(".gitignore");
        let changed = BTreeSet::from([ProjectFile::new(&root, ".gitignore")]);

        // Non-racy transient cause is never retryable via update_to_revision.
        let non_racy = InputReceiptUnavailable::new(
            &root,
            std::io::Error::other("ignore input directory changed during capture"),
        );
        let now = SystemTime::now();
        assert!(!ignore_receipt_retryable(&non_racy, now));
        assert!(!ignore_observation_retryable(
            &RetainedIgnoreObservation::InputsUnconfirmed(non_racy),
            now
        ));

        // Future racy timestamp beyond the bounded window is not retryable.
        std::fs::File::create(&gitignore)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(now + Duration::from_secs(120)))
            .unwrap();
        let future_racy = project
            .preflight_ignore_input_timestamps(&changed, &BTreeSet::new())
            .unwrap_err();
        assert!(!ignore_receipt_retryable(&future_racy, now));
        assert!(!ignore_observation_retryable(
            &RetainedIgnoreObservation::InputsUnconfirmed(future_racy),
            now
        ));

        // Within-window racy timestamp is retryable both immediately and once settled.
        std::fs::write(&gitignore, "*.tmp\n").unwrap();
        let current_racy = project
            .preflight_ignore_input_timestamps(&changed, &BTreeSet::new())
            .unwrap_err();
        let sampled = SystemTime::now();
        assert!(ignore_receipt_retryable(&current_racy, sampled));
        assert!(ignore_receipt_retryable(
            &current_racy,
            sampled + Duration::from_secs(5)
        ));
        assert!(ignore_observation_retryable(
            &RetainedIgnoreObservation::InputsUnconfirmed(current_racy),
            sampled
        ));

        // Non-InputsUnconfirmed observations are never retryable.
        for obs in [
            RetainedIgnoreObservation::Unavailable,
            RetainedIgnoreObservation::NotListed,
            RetainedIgnoreObservation::Failed(IgnoreObservationError::new(
                &root,
                IgnoreObservationOperation::Matcher,
                std::io::Error::other("broken ignore rule"),
            )),
        ] {
            assert!(!ignore_observation_retryable(&obs, sampled), "{obs:?}");
        }
    }
}
