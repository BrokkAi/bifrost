//! Git revision inputs for analysis of a committed workspace subtree.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::tree_identity::HostExternalContext;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use git2::{DiffOptions, ObjectType, Oid, Repository, TreeWalkMode, TreeWalkResult};

use crate::analyzer::store::StoreError;
use crate::analyzer::workspace::{
    SharedAnalyzerCache, WorkspaceAnalyzer, WorkspaceProjectionLease,
};

#[doc(hidden)]
pub mod image;
pub mod tree_builder;
use image::{
    RevisionImageProject, RevisionObjectDatabase, build_with_revision_projection,
    is_regular_file_mode, safe_tree_entry_name,
};

#[doc(hidden)]
pub enum GitRevision {
    Commit(Oid),
    Tree(Oid),
}

#[doc(hidden)]
pub fn resolve_git_revision(repo: &Repository, revision: &str) -> Result<GitRevision, String> {
    let object = repo
        .revparse_single(revision)
        .map_err(|err| format!("unable to resolve revision `{revision}`: {err}"))?;
    if let Ok(commit) = object.peel_to_commit() {
        return Ok(GitRevision::Commit(commit.id()));
    }
    if let Ok(tree) = object.peel(ObjectType::Tree) {
        return Ok(GitRevision::Tree(tree.id()));
    }
    Err(format!(
        "revision `{revision}` resolves to {}, not a commit or tree",
        object
            .kind()
            .map_or("an unknown object type", |kind| match kind {
                ObjectType::Any => "an unspecified object",
                ObjectType::Commit => "a commit",
                ObjectType::Tree => "a tree",
                ObjectType::Blob => "a blob",
                ObjectType::Tag => "a tag",
            })
    ))
}

#[doc(hidden)]
pub fn resolve_commit(repo: &Repository, revision: &str) -> Result<Oid, String> {
    match resolve_git_revision(repo, revision)? {
        GitRevision::Commit(oid) => Ok(oid),
        GitRevision::Tree(_) => Err(format!("revision `{revision}` is a tree, not a commit")),
    }
}

/// Changed hunks in the head buffer, as half-open byte ranges. Context lines
/// are excluded; a deletion is a zero-width position in the head. This uses
/// the same libgit2 diff machinery as repository diff analysis, without
/// interpreting rendered patches or reading the live working tree.
pub fn changed_buffer_ranges(
    base: &str,
    head: &str,
) -> Result<Vec<std::ops::Range<usize>>, String> {
    let mut options = DiffOptions::new();
    options.context_lines(0).interhunk_lines(0);
    let patch = git2::Patch::from_buffers(
        base.as_bytes(),
        None,
        head.as_bytes(),
        None,
        Some(&mut options),
    )
    .map_err(|error| format!("unable to compare source buffers: {error}"))?;
    // libgit2 counts LF-delimited lines. A lone CR is content, whereas the
    // display-coordinate helper also treats it as a line break.
    let starts = std::iter::once(0)
        .chain(
            head.bytes()
                .enumerate()
                .filter_map(|(offset, byte)| (byte == b'\n').then_some(offset + 1)),
        )
        .collect::<Vec<_>>();
    let offset = |line: usize| starts.get(line).copied().unwrap_or(head.len());
    (0..patch.num_hunks())
        .map(|index| {
            let (hunk, _) = patch
                .hunk(index)
                .map_err(|error| format!("unable to read source hunk: {error}"))?;
            let count = hunk.new_lines() as usize;
            let start = if count == 0 {
                hunk.new_start() as usize
            } else {
                hunk.new_start() as usize - 1
            };
            Ok(offset(start)..offset(start + count))
        })
        .collect()
}

/// One committed revision's workspace subtree, analyzed as a tree-backed
/// image, plus the resolved commit id.
///
/// Diff-aware policy gating evaluates policies against this image instead of
/// the checkout. The image names a synthetic root and serves every byte from
/// the repository's object database, so no revision content is copied to disk
/// and nothing is deleted when this value drops.
pub struct RevisionExport {
    project: Arc<RevisionImageProject>,
    files: Vec<PathBuf>,
    commit_id: String,
    tree_id: Oid,
    /// Whether the exported tree holds no gitlink. The image classifies a
    /// gitlink by whether the live checkout initialized it, so only a tree
    /// without one is a function of the tree alone.
    holds_no_gitlink: bool,
}

impl RevisionExport {
    /// The image's synthetic workspace root.
    ///
    /// It names no directory: the revision's bytes live in the object
    /// database. Use [`Self::project`] to read them, and pass a real
    /// repository root (never this spelling) to [`Self::build_workspace`] when
    /// the shared analyzer cache must live under the primary repository.
    pub fn root(&self) -> &Path {
        self.project.root()
    }

    /// The tree-backed project over this revision, for a caller that must read
    /// the revision's own files (its packs document, its semantic models)
    /// rather than a copy on disk.
    #[doc(hidden)]
    pub fn project(&self) -> Arc<RevisionImageProject> {
        Arc::clone(&self.project)
    }

    /// Id of the workspace subtree this image represents.
    ///
    /// The tree id determines the served bytes exactly, including for a
    /// workspace root that is a subdirectory of the repository, which is why
    /// it -- and not the commit id -- is what a content-keyed record of this
    /// evaluation is keyed by. Two commits that leave the workspace subtree
    /// untouched serve the same bytes and share this id.
    pub fn tree_id(&self) -> Oid {
        self.tree_id
    }

    /// Whether everything an analyzer over this image reads is a function of
    /// [`Self::tree_id`] (#11607). The image holds only the tree's tracked
    /// regular files, and its listing omissions depend on the live checkout
    /// only for a gitlink: an initialized submodule is an unknown omission,
    /// an uninitialized one is none.
    pub fn is_function_of_tree(&self) -> bool {
        self.holds_no_gitlink
    }

    /// Workspace-relative paths of every regular file of the revision.
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Paths for which the pinned revision cannot prove absence. Used after
    /// the selected base analyzer failed to admit a head source: an excluded
    /// symlink or omitted tree is not evidence of a new finding.
    pub fn sources_with_unproven_absence(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
        self.project.unproven_explicit_paths(paths)
    }

    /// Full hex id of the commit the requested revision resolved to.
    pub fn commit_id(&self) -> &str {
        &self.commit_id
    }

    /// Build an analyzer over this whole revision image, reading and writing
    /// the primary repository's shared content-addressed cache.
    ///
    /// `repository_root` is the *live* workspace root this image came from,
    /// never [`Self::root`]. The cache location resolves through the standard
    /// funnel, which walks up to the primary repository, and the image's
    /// synthetic root has no repository to walk up to. Because the revision's
    /// content is immutable, every fact this build publishes is keyed by blob
    /// id and is reusable by the worktree build, by a linked worktree, and by
    /// every later revision request -- and this build in turn parses only the
    /// blobs no earlier request already published.
    ///
    /// `config` is the configuration the *head* of the comparison was built
    /// with, not a configuration of this function's choosing. The analyzer
    /// configuration selects dependency discovery, dispatch expansion, and
    /// per-language behavior, and it is folded into every content identity the
    /// build publishes, so a base built with a different one answers a
    /// different question than the head it is compared against.
    ///
    /// The returned workspace borrows nothing from this export and keeps the
    /// revision image alive itself, so dropping the export does not delete
    /// anything the workspace still reads.
    pub fn build_workspace(
        &self,
        repository_root: &Path,
        config: AnalyzerConfig,
        cancellation: &CancellationToken,
        retention_budget: &RetentionBudget,
    ) -> Result<RevisionWorkspace, String> {
        // The build carries the operation's own token, so the cache stores
        // none: concurrent revisions of one repository must not cancel each
        // other (#14874).
        let cache = SharedAnalyzerCache::open_shared(repository_root, retention_budget)
            .map_err(|error| error.to_string())?;
        self.build_workspace_with_cache_and_cancellation(
            config,
            &cache,
            retention_budget,
            cancellation,
        )
        .map_err(|error| format!("Failed to build the revision export analyzer: {error}"))
    }

    /// Build the revision over the same explicit source membership as a scoped
    /// head. The pinned tree supplies source bytes and full build inputs; a
    /// selected source overrides the revision's ignore rules just as it does at
    /// the head. Paths absent from this revision are not part of its listing.
    pub fn build_workspace_for_sources(
        &self,
        repository_root: &Path,
        config: AnalyzerConfig,
        sources: &[PathBuf],
        cancellation: &CancellationToken,
        retention_budget: &RetentionBudget,
    ) -> Result<RevisionWorkspace, String> {
        // The build carries the operation's own token, so the cache stores
        // none: concurrent revisions of one repository must not cancel each
        // other (#14874).
        let cache = SharedAnalyzerCache::open_shared(repository_root, retention_budget)
            .map_err(|error| error.to_string())?;
        let scoped = Arc::new(
            self.project
                .for_explicit_sources(sources)
                .map_err(|error| error.to_string())?,
        );
        let (workspace, projection) =
            build_with_revision_projection(self.root(), Some(&cache), || {
                WorkspaceAnalyzer::build_revision_image_with_cancellation(
                    Arc::clone(&scoped) as Arc<dyn Project>,
                    config,
                    None,
                    Some(&cache),
                    self.project.blob_identities(),
                    retention_budget,
                    cancellation,
                )
            })
            .map_err(|error| {
                format!("Failed to build the scoped revision export analyzer: {error}")
            })?;
        Ok(RevisionWorkspace {
            workspace,
            _projection: projection.expect("a revision export always has a shared cache"),
        })
    }

    /// Build this revision image under an explicit operation token.
    ///
    /// Each request passes its own token, so a cancelled
    /// request stops its own build without touching a concurrent one.
    #[doc(hidden)]
    pub fn build_workspace_with_cache_and_cancellation(
        &self,
        config: AnalyzerConfig,
        cache: &SharedAnalyzerCache,
        retention_budget: &RetentionBudget,
        cancellation: &CancellationToken,
    ) -> Result<RevisionWorkspace, StoreError> {
        let (workspace, projection) =
            build_with_revision_projection(self.root(), Some(cache), || {
                WorkspaceAnalyzer::build_revision_image_with_cancellation(
                    Arc::clone(&self.project) as Arc<dyn Project>,
                    config,
                    None,
                    Some(cache),
                    self.project.blob_identities(),
                    retention_budget,
                    cancellation,
                )
            })?;
        let projection = projection.expect("a revision export always has a shared cache");
        Ok(RevisionWorkspace {
            workspace,
            _projection: projection,
        })
    }
}

/// An analyzer over one whole revision image, together with the workspace
/// projection rows that image published into the shared analyzer cache.
///
/// The projection is declared after the analyzer so it drops after it: every
/// query the request makes still sees the image's files mounted, and the rows
/// naming its synthetic root are gone before the request returns.
pub struct RevisionWorkspace {
    workspace: WorkspaceAnalyzer,
    _projection: WorkspaceProjectionLease,
}

impl RevisionWorkspace {
    /// The built analyzer. Concrete rather than `&dyn IAnalyzer` because pack
    /// activation and policy evaluation both read the workspace itself.
    pub fn workspace(&self) -> &WorkspaceAnalyzer {
        &self.workspace
    }
}

/// Resolve `revision` in the repository that contains `workspace_root`, peel it
/// to a commit, and open its workspace subtree as an immutable tree-backed
/// image.
///
/// `workspace_root` may be the repository work-tree root or a subdirectory of
/// it. The image always names paths relative to `workspace_root`, so a finding
/// identity computed over it joins with one computed over the live workspace.
pub fn export_revision(workspace_root: &Path, revision: &str) -> Result<RevisionExport, String> {
    let (repo, commit_id) = resolve_revision_commit(workspace_root, revision)?;
    let tree =
        brokk_bifrost_core::gitblob::workspace_subtree(&repo, workspace_root, commit_id, revision)?;
    let tree_id = tree.id();
    let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
    let synthetic_root =
        RevisionImageProject::synthetic_revision_root("revision-export", tree_id.into());
    let host_external =
        HostExternalContext::for_committed_revision(Some(workspace_root.to_path_buf()));
    let project = Arc::new(
        RevisionImageProject::from_revision_tree(
            objects,
            tree_id.into(),
            synthetic_root,
            None,
            host_external,
            None,
        )
        .map_err(|error| format!("unable to inventory immutable revision tree: {error}"))?,
    );
    let files = project.visible_files();
    let holds_no_gitlink = !project.has_gitlink();
    Ok(RevisionExport {
        project,
        files,
        commit_id: commit_id.to_string(),
        tree_id,
        holds_no_gitlink,
    })
}

/// One committed workspace subtree, resolved without exporting a byte of it.
///
/// A run that already holds a complete record of evaluating this subtree needs
/// its identity, its file listing and the bytes of the few blobs that moved --
/// never the whole tree on disk. Exporting to answer that would cost the very
/// work the record exists to avoid, so this stops at the tree.
pub struct RevisionSubtree {
    repository: Repository,
    commit_id: String,
    tree_id: Oid,
    blobs: Vec<(Box<str>, Oid)>,
}

impl RevisionSubtree {
    /// Full hex id of the commit the requested revision resolved to.
    pub fn commit_id(&self) -> &str {
        &self.commit_id
    }

    /// Id of the workspace subtree, the same id [`RevisionExport::tree_id`]
    /// reports for the same revision.
    pub fn tree_id(&self) -> Oid {
        self.tree_id
    }

    /// Every regular file of the subtree, as its normalized
    /// workspace-relative path and the blob that path holds.
    pub fn blobs(&self) -> &[(Box<str>, Oid)] {
        &self.blobs
    }

    /// Length of an indexed blob in this revision's repository, without reading its bytes.
    pub fn blob_size(&self, oid: Oid) -> Option<usize> {
        let (size, kind) = self.repository.odb().ok()?.read_header(oid).ok()?;
        (kind == ObjectType::Blob).then_some(size)
    }

    /// The source text of one committed blob.
    ///
    /// `None` for a blob this repository cannot read or whose bytes are not
    /// text, which for a caller rebuilding a file's facts is the same answer:
    /// this blob's facts cannot be enumerated from here.
    pub fn source(&self, blob: Oid) -> Option<String> {
        let blob = self.repository.find_blob(blob).ok()?;
        String::from_utf8(blob.content().to_vec()).ok()
    }
}

// Git's promisor-remote.c recognizes partialclone, promisor and partialclonefilter.
fn has_promisor_objects(repo: &Repository) -> Result<bool, String> {
    let config = repo
        .config()
        .and_then(|mut config| config.snapshot())
        .map_err(|error| format!("unable to read partial clone configuration: {error}"))?;
    let mut entries = config
        .entries(None)
        .map_err(|error| format!("unable to read partial clone configuration: {error}"))?;
    let mut partial = false;
    while let Some(entry) = entries.next() {
        let entry = entry
            .map_err(|error| format!("unable to read partial clone configuration: {error}"))?;
        let Some(name) = entry.name() else { continue };
        let name = name.to_ascii_lowercase();
        if name == "extensions.partialclone"
            || (name.starts_with("remote.") && name.ends_with(".partialclonefilter"))
        {
            partial = true;
        } else if name.starts_with("remote.") && name.ends_with(".promisor") {
            let value = entry.value().unwrap_or("true");
            partial |= git2::Config::parse_bool(value)
                .map_err(|error| format!("unable to read partial clone configuration: {error}"))?;
        }
    }
    let pack_dir = repo.commondir().join("objects/pack");
    match std::fs::read_dir(&pack_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry =
                    entry.map_err(|error| format!("unable to read promisor packs: {error}"))?;
                if entry
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == "promisor")
                {
                    partial = true;
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("unable to read promisor packs: {error}")),
    }
    Ok(partial)
}

/// Discover the repository containing `workspace_root`.
///
/// A root outside a repository keeps the diagnostic the diff-base surface
/// documents. The displayed root is normalized and the not-found detail is
/// omitted, so Windows' extended-length spelling (`\\?\C:\...`) stays out of
/// user-facing text; any other discovery failure keeps libgit2's detail.
fn discover_repository(workspace_root: &Path) -> Result<Repository, String> {
    Repository::discover(workspace_root).map_err(|error| {
        let root = workspace_root.to_path_buf().normalize();
        if error.code() == git2::ErrorCode::NotFound {
            format!(
                "workspace root {} is not inside a git repository",
                root.display()
            )
        } else {
            format!(
                "workspace root {} is not inside a git repository: {error}",
                root.display()
            )
        }
    })
}

/// Refuse a policy diff base whose partial clone lacks workspace objects.
/// Object database existence checks are local and never invoke a promisor fetch.
pub fn preflight_partial_clone(
    workspace_root: &Path,
    revision: &str,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<Oid>, String> {
    if cancellation.is_some_and(|token| token.is_cancelled()) {
        return Ok(None);
    }
    let repo = discover_repository(workspace_root)?;
    if !has_promisor_objects(&repo)? {
        return resolve_commit(&repo, revision).map(Some);
    }

    let missing = |path: &Path, oid: &str, directory: bool| {
        let kind = if directory {
            "directory"
        } else {
            "file contents"
        };
        format!(
            "{kind} for {:?} (object {oid}) are not present locally; partial clone detected. Use a full checkout without a blob filter (for actions/checkout: fetch-depth: 0 and no filter), or fetch the base revision's objects without a filter.",
            path
        )
    };
    let odb = repo
        .odb()
        .map_err(|error| format!("unable to open object database: {error}"))?;
    let commit_id = match resolve_commit(&repo, revision) {
        Ok(id) => id,
        Err(error) => {
            // A full object ID or named ref can identify an absent object.
            if revision.len() == 40
                && let Ok(id) = Oid::from_str(revision)
                && !odb.exists(id)
            {
                return Err(missing(Path::new("."), &id.to_string(), true));
            }
            if let Ok(reference) = repo.resolve_reference_from_short_name(revision)
                && let Ok(reference) = reference.resolve()
                && let Some(id) = reference.target()
                && !odb.exists(id)
            {
                return Err(missing(Path::new("."), &id.to_string(), true));
            }
            return Err(error);
        }
    };
    let commit = repo.find_commit(commit_id).map_err(|error| {
        if error.code() == git2::ErrorCode::NotFound {
            missing(Path::new("."), &commit_id.to_string(), true)
        } else {
            format!("unable to read commit {commit_id}: {error}")
        }
    })?;
    let root_id = commit.tree_id();
    if !odb.exists(root_id) {
        return Err(missing(Path::new("."), &root_id.to_string(), true));
    }
    // Check each ancestor before resolving the subtree: get_path otherwise
    // reports a raw not-found error for a missing intermediate tree.
    let prefix = brokk_bifrost_core::gitblob::workspace_prefix(&repo, workspace_root)?;
    let mut ancestor = repo
        .find_tree(root_id)
        .map_err(|error| format!("unable to read root tree {root_id}: {error}"))?;
    let mut seen = std::collections::HashSet::new();
    seen.insert(root_id);
    let mut path = PathBuf::new();
    for component in prefix.components() {
        path.push(component.as_os_str());
        let entry = ancestor
            .get_path(Path::new(component.as_os_str()))
            .map_err(|_| format!("revision {revision:?} has no workspace directory {path:?}"))?;
        let id = entry.id();
        if entry.filemode() != 0o040000 {
            return Err(format!("workspace path {path:?} is not a directory"));
        }
        if seen.insert(id) && !odb.exists(id) {
            return Err(missing(&path, &id.to_string(), true));
        }
        let next = repo
            .find_tree(id)
            .map_err(|error| format!("unable to read directory {path:?}: {error}"))?;
        drop(entry);
        ancestor = next;
    }
    let tree =
        brokk_bifrost_core::gitblob::workspace_subtree(&repo, workspace_root, commit_id, revision)?;
    let mut stack = vec![(PathBuf::new(), tree)];
    let mut visited = 0usize;
    while let Some((parent, tree)) = stack.pop() {
        for entry in &tree {
            if brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint(cancellation, visited) {
                return Ok(None);
            }
            visited += 1;
            let mode = entry.filemode();
            // Revision probing resolves symlinks, so missing link blobs must be
            // refused; blob:none clones already lack base-only regular blobs.
            if mode != 0o040000 && mode != 0o100644 && mode != 0o100755 && mode != 0o120000 {
                continue;
            }
            let path = parent.join(std::ffi::OsStr::new(
                &String::from_utf8_lossy(entry.name_bytes()).into_owned(),
            ));
            let id = entry.id();
            if !seen.insert(id) {
                continue;
            }
            if !odb.exists(id) {
                return Err(missing(&path, &id.to_string(), mode == 0o040000));
            }
            if mode == 0o040000 {
                let child = repo
                    .find_tree(id)
                    .map_err(|error| format!("unable to read directory {path:?}: {error}"))?;
                stack.push((path, child));
            }
        }
    }
    Ok(Some(commit_id))
}

/// Resolve `revision` to the workspace subtree it names, and list that
/// subtree's regular files, without materializing any of them.
pub fn resolve_revision_subtree(
    workspace_root: &Path,
    revision: &str,
) -> Result<RevisionSubtree, String> {
    let (repository, commit_id) = resolve_revision_commit(workspace_root, revision)?;
    let tree = brokk_bifrost_core::gitblob::workspace_subtree(
        &repository,
        workspace_root,
        commit_id,
        revision,
    )?;
    let tree_id = tree.id();
    let mut blobs = Vec::new();
    let mut failure = None;
    let walk = tree.walk(TreeWalkMode::PreOrder, |parent, entry| {
        let Some(name) = entry.name() else {
            return TreeWalkResult::Ok;
        };
        let rel = match safe_tree_entry_name(name) {
            Ok(component) => Path::new(parent).join(component),
            Err(error) => {
                failure = Some(error);
                return TreeWalkResult::Abort;
            }
        };
        if entry.kind() != Some(ObjectType::Blob) || !is_regular_file_mode(entry.filemode()) {
            return TreeWalkResult::Ok;
        }
        blobs.push((
            Box::from(rel.to_string_lossy().replace('\\', "/").as_str()),
            entry.id(),
        ));
        TreeWalkResult::Ok
    });
    if let Some(error) = failure {
        return Err(error);
    }
    walk.map_err(|error| format!("unable to walk immutable revision tree: {error}"))?;
    drop(tree);
    Ok(RevisionSubtree {
        repository,
        commit_id: commit_id.to_string(),
        tree_id,
        blobs,
    })
}

fn resolve_revision_commit(
    workspace_root: &Path,
    revision: &str,
) -> Result<(Repository, Oid), String> {
    let repository = discover_repository(workspace_root)?;
    let commit_id = resolve_commit(&repository, revision)?;
    Ok((repository, commit_id))
}

/// Whether the work tree holds exactly what `HEAD` commits at each of
/// `rel_paths` beneath `workspace_root`: nothing there is staged, modified,
/// deleted, untracked or ignored. A path names a file or a directory, and a
/// directory is compared recursively.
pub fn worktree_paths_match_head(
    workspace_root: &Path,
    rel_paths: &[&str],
) -> Result<bool, String> {
    let repository = discover_repository(workspace_root)?;
    let prefix = brokk_bifrost_core::gitblob::workspace_prefix(&repository, workspace_root)?;
    let mut options = git2::StatusOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(true)
        .recurse_ignored_dirs(true)
        .exclude_submodules(true);
    for rel_path in rel_paths {
        // A pathspec is relative to the work tree and always uses `/`.
        let pathspec = prefix.join(rel_path).to_string_lossy().replace('\\', "/");
        options.pathspec(pathspec);
    }
    let statuses = brokk_bifrost_core::gitblob::worktree_statuses(&repository, Some(&mut options))?;
    Ok(statuses
        .iter()
        .all(|entry| entry.status() == git2::Status::CURRENT))
}

/// Whether the tracked content of the work tree at `workspace_root` is exactly
/// the committed tree `tree_id`: `HEAD`'s workspace subtree is that tree and no
/// tracked file is staged, modified or deleted. Untracked and ignored files are
/// not examined, so a caller that needs them compared checks the analyzed file
/// set separately. Index entries marked assume-unchanged or skip-worktree are
/// refused because Git status can conceal changes to their worktree content.
pub fn worktree_tracked_content_is_tree(
    workspace_root: &Path,
    tree_id: Oid,
) -> Result<bool, String> {
    Ok(
        worktree_tracked_content_differences(workspace_root, tree_id)?
            .is_some_and(|paths| paths.is_empty()),
    )
}

/// Tracked paths whose status or index flags prevent a tree-content proof.
/// `None` means HEAD no longer names the requested tree.
pub fn worktree_tracked_content_differences(
    workspace_root: &Path,
    tree_id: Oid,
) -> Result<Option<Vec<String>>, String> {
    let (repository, head_commit) = resolve_revision_commit(workspace_root, "HEAD")?;
    if brokk_bifrost_core::gitblob::workspace_subtree(
        &repository,
        workspace_root,
        head_commit,
        "HEAD",
    )?
    .id()
        != tree_id
    {
        return Ok(None);
    }
    let prefix = brokk_bifrost_core::gitblob::workspace_prefix(&repository, workspace_root)?;
    let index = repository
        .index()
        .map_err(|error| format!("unable to read index: {error}"))?;
    let prefix_slash = prefix.to_str().map(|prefix| prefix.replace('\\', "/"));
    let mut paths = std::collections::BTreeSet::new();
    for entry in index.iter() {
        // Git index CE_VALID (assume-unchanged) and CE_SKIP_WORKTREE.
        let under_prefix = prefix_slash.as_ref().is_none_or(|prefix| {
            prefix.is_empty()
                || entry
                    .path
                    .strip_prefix(prefix.as_bytes())
                    .is_some_and(|rest| rest.first() == Some(&b'/'))
        });
        if under_prefix && (entry.flags & 0x8000 != 0 || entry.flags_extended & 0x4000 != 0) {
            paths.insert(String::from_utf8_lossy(&entry.path).into_owned());
        }
    }
    let mut options = git2::StatusOptions::new();
    options
        .include_untracked(false)
        .include_ignored(false)
        .exclude_submodules(true);
    if !prefix.as_os_str().is_empty() {
        options.pathspec(prefix.to_string_lossy().replace('\\', "/"));
    }
    let statuses = brokk_bifrost_core::gitblob::worktree_statuses(&repository, Some(&mut options))?;
    for entry in statuses.iter() {
        if entry.status() != git2::Status::CURRENT {
            paths.insert(String::from_utf8_lossy(entry.path_bytes()).into_owned());
        }
    }
    Ok(Some(paths.into_iter().collect()))
}

#[cfg(test)]
mod tests {
    //! Concurrent tree views and the shared analyzer cache's build lock.
    //!
    //! Both build real revision images from a Git object database, so they
    //! live beside the revision input that owns the image. The analyzer
    //! workspace is reached only downwards from this module, which the
    //! crate-boundary gate requires (#4452).

    use super::*;
    use crate::analyzer::AnalyzerQueryScope;
    use crate::analyzer::Language;
    use crate::analyzer::ProjectFile;
    use crate::analyzer::i_analyzer::read_attribution_fallback_count;
    use crate::analyzer::test_support::{
        definitions_of, indexed_source_of, pinned_view_fixture, workspace_test_budget,
    };
    use crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes;
    use brokk_bifrost_core::analyzer::tree_identity::{
        HostExternalContext, LogicalRepoId, TreeLogicalRoot, TreeScope,
    };
    use std::sync::Barrier;
    use std::time::Duration;

    const TREE_B1_APP: &str = "def alpha_only\n  1\nend\n";
    const TREE_B2_APP: &str = "def beta_only\n  2\nend\n";
    const TREE_B1_LIB: &str = "def shared_entry\n  1\nend\n";
    const TREE_B2_LIB: &str = "def shared_entry\n  2\nend\n";
    const STORAGE_LANGUAGE: &str = "ruby";

    fn analyzed_files_of(workspace: &WorkspaceAnalyzer) -> Vec<ProjectFile> {
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        workspace.analyzer().analyzed_files()
    }

    /// Exactly the one `present` declaration and none of `absent`.
    ///
    /// Each view must answer from its own tree: another view's published
    /// declaration is not visible here.
    fn assert_only(workspace: &WorkspaceAnalyzer, present: &str, absent: &str) {
        let present_units = definitions_of(workspace, present);
        assert_eq!(
            present_units
                .iter()
                .map(crate::CodeUnit::identifier)
                .collect::<Vec<_>>(),
            [present],
            "the view must answer its own tree's declarations"
        );
        assert!(
            definitions_of(workspace, absent).is_empty(),
            "a definition published by another view must not be visible here"
        );
    }
    fn stage_tree_and_get_oid(
        repo: &git2::Repository,
        root: &Path,
        files: &[(&str, &str)],
    ) -> git2::Oid {
        for (relative, source) in files {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().expect("fixture parent")).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let mut index = repo.index().unwrap();
        index.clear().unwrap();
        // add_all uses a worktree diff, which can miss rapid same-size
        // overwrites when the index stat matches. Stage each named path so
        // the tree always holds the fixture's requested bytes.
        for (relative, _) in files {
            index.add_path(Path::new(relative)).unwrap();
        }
        let tree_oid = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_oid).unwrap();
        for (relative, source) in files {
            let oid = tree.get_path(Path::new(relative)).unwrap().id();
            assert_eq!(repo.find_blob(oid).unwrap().content(), source.as_bytes());
        }
        tree_oid
    }

    /// One immutable tree of `repo`'s object database, read through the one
    /// deterministic synthetic root every view of this repository shares.
    fn tree_project(
        objects: &Arc<RevisionObjectDatabase>,
        tree: git2::Oid,
        logical_root: &Path,
        persistence_root: &Path,
    ) -> Arc<RevisionImageProject> {
        Arc::new(
            RevisionImageProject::from_tree(
                Arc::clone(objects),
                tree.into(),
                logical_root.to_path_buf(),
                TreeScope::Whole,
                HostExternalContext::default(),
                Vec::new(),
                Some(persistence_root.to_path_buf()),
            )
            .unwrap(),
        )
    }

    #[test]
    fn seeded_tree_view_preserves_base_and_reports_placements() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        // `canonicalize` keeps the verbatim `\\?\` spelling on Windows; the
        // analyzer and libgit2 both use the normalized root spelling.
        let root = temp.path().canonicalize().unwrap().normalize();
        let repo = git2::Repository::init(&root).unwrap();
        let first = stage_tree_and_get_oid(
            &repo,
            &root,
            &[
                ("app.rb", TREE_B1_APP),
                ("src/lib.rb", TREE_B1_LIB),
                ("one.rb", "# old\n"),
                ("two.rb", "# old\n"),
            ],
        );
        let second = stage_tree_and_get_oid(
            &repo,
            &root,
            &[
                ("app.rb", TREE_B2_APP),
                ("src/lib.rb", TREE_B1_LIB),
                ("one.rb", "# new\n"),
                ("two.rb", "# new\n"),
            ],
        );
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let logical_root =
            TreeLogicalRoot::for_repo(&LogicalRepoId::from_explicit_id("seeded-paired-view"))
                .as_path()
                .to_path_buf();
        let base_project = tree_project(&objects, first, &logical_root, &root);
        let head_project = tree_project(&objects, second, &logical_root, &root);
        let budget = workspace_test_budget();
        let cache = SharedAnalyzerCache::open_shared(&root, &budget).unwrap();
        let token = crate::CancellationToken::new();
        let base = WorkspaceAnalyzer::open_tree_view(
            base_project.clone(),
            AnalyzerConfig::default(),
            None,
            Some(&cache),
            Some(base_project.blob_identities()),
            &budget,
            &token,
        )
        .unwrap();
        let missing_inventory = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            WorkspaceAnalyzer::open_tree_view_from_base(
                &base,
                head_project.clone(),
                &cache,
                None,
                &token,
            )
        }));
        assert!(
            missing_inventory.is_err(),
            "tree-backed head without blob inventory must fail at construction"
        );
        let db_path = base.store().unwrap().db_path().unwrap().to_path_buf();
        let (build_entered, build_entered_rx) = std::sync::mpsc::channel();
        let (resume_build, resume_build_rx) = std::sync::mpsc::channel();
        crate::analyzer::tree_sitter_analyzer::register_after_build_enumeration_hook(
            logical_root.clone(),
            Language::Ruby,
            Box::new(move || {
                build_entered.send(()).unwrap();
                resume_build_rx
                    .recv_timeout(Duration::from_secs(120))
                    .unwrap();
            }),
        );
        let head = std::thread::scope(|scope| {
            let build = scope.spawn(|| {
                WorkspaceAnalyzer::open_tree_view_from_base(
                    &base,
                    head_project.clone(),
                    &cache,
                    Some(head_project.blob_identities()),
                    &token,
                )
            });
            build_entered_rx
                .recv_timeout(Duration::from_secs(120))
                .unwrap();
            assert!(
                brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::try_acquire(
                    &db_path,
                    "test collector lock"
                )
                .unwrap()
                .is_none(),
                "the head build holds the collector lock"
            );
            let (gc_started, gc_started_rx) = std::sync::mpsc::channel();
            let gc_root = root.clone();
            let gc_db_path = db_path.clone();
            let gc = scope.spawn(move || {
                let repo = git2::Repository::open(&gc_root).unwrap();
                gc_started.send(()).unwrap();
                brokk_bifrost_core::cache_gc::force_gc(&gc_db_path, &repo, &gc_root)
            });
            gc_started_rx
                .recv_timeout(Duration::from_secs(120))
                .unwrap();
            resume_build.send(()).unwrap();
            let head = build.join().unwrap().unwrap();
            gc.join().unwrap().unwrap();
            head
        });
        let base_snapshot = &base.snapshots()[STORAGE_LANGUAGE];
        let head_snapshot = &head.snapshots()[STORAGE_LANGUAGE];
        assert_ne!(base_snapshot.workspace_id, head_snapshot.workspace_id);
        assert!(
            head_snapshot.revision > 1,
            "seeded input must advance from revision 1"
        );
        assert!(
            !definitions_of(base.analyzer(), "alpha_only").is_empty(),
            "base {:?}",
            base.snapshots()
        );
        assert!(
            definitions_of(base.analyzer(), "beta_only").is_empty(),
            "base {:?}",
            base.snapshots()
        );
        assert!(
            !definitions_of(head.analyzer(), "beta_only").is_empty(),
            "seeded head with tree blob inventory {:?}",
            head.snapshots()
        );
        assert!(
            definitions_of(head.analyzer(), "alpha_only").is_empty(),
            "seeded head {:?}",
            head.snapshots()
        );
        let input = base
            .paired_reconcile_input(
                &head,
                &["app.rb".into(), "one.rb".into(), "two.rb".into()],
                &token,
            )
            .unwrap();
        assert_eq!(input.paths.len(), 3);
        assert_ne!(
            input.paths[0].base.as_ref().unwrap().oid,
            input.paths[0].head.as_ref().unwrap().oid
        );
        assert_eq!(
            input.paths[1].base.as_ref().unwrap().oid,
            input.paths[2].base.as_ref().unwrap().oid
        );
        assert_eq!(
            input.paths[1].head.as_ref().unwrap().oid,
            input.paths[2].head.as_ref().unwrap().oid
        );
        assert_eq!(input.stamps.len(), 3);
        // The synthetic Ruby adapter defers resolution at cold open and does
        // not publish canonical source facts for a later pinned-view ensure.
        assert!(input.stamps.iter().all(|stamp| !stamp.facts_published));
        let destination = head_snapshot.workspace_id.clone();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("INSERT INTO pending_candidate_revisions(fence_id,workspace_id,lang,generation,min_candidate_revision,owner_lock_name) VALUES('seed-test',?1,?2,?3,?4,'seed-test')", rusqlite::params![base_snapshot.workspace_id.as_str(), base_snapshot.lang, base_snapshot.generation.0, base_snapshot.revision + 1]).unwrap();
        let cold = WorkspaceAnalyzer::open_tree_view_from_base(
            &base,
            head_project.clone(),
            &cache,
            Some(head_project.blob_identities()),
            &token,
        )
        .unwrap();
        conn.execute(
            "DELETE FROM pending_candidate_revisions WHERE fence_id='seed-test'",
            [],
        )
        .unwrap();
        assert_eq!(
            cold.snapshots()[STORAGE_LANGUAGE].revision,
            1,
            "a refused seed builds a fresh view"
        );
        assert!(
            !definitions_of(cold.analyzer(), "beta_only").is_empty(),
            "cold fallback {:?}",
            cold.snapshots()
        );
        assert!(
            definitions_of(cold.analyzer(), "alpha_only").is_empty(),
            "cold fallback {:?}",
            cold.snapshots()
        );
        drop(cold);
        let head_count: i64 = conn
            .query_row("SELECT count(*) FROM workspace_heads", [], |row| row.get(0))
            .unwrap();
        let cancelled = crate::CancellationToken::cancel_after_checks_for_test(1);
        assert!(
            WorkspaceAnalyzer::open_tree_view_from_base(
                &base,
                head_project.clone(),
                &cache,
                Some(head_project.blob_identities()),
                &cancelled
            )
            .is_err()
        );
        let after_cancel: i64 = conn
            .query_row("SELECT count(*) FROM workspace_heads", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            head_count, after_cancel,
            "a cancelled seeded build clears its heads"
        );
        drop(conn);
        brokk_bifrost_core::cache_gc::force_gc(&db_path, &repo, &root).unwrap();
        assert!(
            !definitions_of(base.analyzer(), "alpha_only").is_empty(),
            "base after GC {:?}",
            base.snapshots()
        );
        assert!(
            definitions_of(base.analyzer(), "beta_only").is_empty(),
            "base after GC {:?}",
            base.snapshots()
        );
        assert!(
            !definitions_of(head.analyzer(), "beta_only").is_empty(),
            "seeded head after GC {:?}",
            head.snapshots()
        );
        assert!(
            definitions_of(head.analyzer(), "alpha_only").is_empty(),
            "seeded head after GC {:?}",
            head.snapshots()
        );
        drop(head);
        brokk_bifrost_core::cache_gc::force_gc(&db_path, &repo, &root).unwrap();
        let conn = rusqlite::Connection::open(db_path).unwrap();
        let rows: i64 = conn
            .query_row(
                "SELECT count(*) FROM workspace_revisions WHERE workspace_id=?1",
                [destination.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0, "released destination must be reclaimed");
    }

    #[test]
    fn concurrent_distinct_tree_views_at_gen_1_conflicting_same_path() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let b1_tree = stage_tree_and_get_oid(
            &repo,
            &root,
            &[("app.rb", TREE_B1_APP), ("src/lib.rb", TREE_B1_LIB)],
        );
        let b2_tree = stage_tree_and_get_oid(
            &repo,
            &root,
            &[("app.rb", TREE_B2_APP), ("src/lib.rb", TREE_B2_LIB)],
        );
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let logical_root =
            TreeLogicalRoot::for_repo(&LogicalRepoId::from_explicit_id("pinned-views-concurrent"))
                .as_path()
                .to_path_buf();
        assert!(
            !logical_root.exists(),
            "the tree root names no checkout: {}",
            logical_root.display()
        );
        let b1_project = tree_project(&objects, b1_tree, &logical_root, &root);
        let b2_project = tree_project(&objects, b2_tree, &logical_root, &root);
        let b1_arc: Arc<dyn Project> = Arc::clone(&b1_project) as Arc<dyn Project>;
        let b2_arc: Arc<dyn Project> = Arc::clone(&b2_project) as Arc<dyn Project>;
        let b1_blobs = b1_project.blob_identities();
        let b2_blobs = b2_project.blob_identities();
        let budget = workspace_test_budget();
        let cache = SharedAnalyzerCache::open_shared(&root, &budget).unwrap();
        let config = AnalyzerConfig::default();
        let token = crate::CancellationToken::new();
        let b1 = WorkspaceAnalyzer::open_tree_view(
            Arc::clone(&b1_arc),
            config.clone(),
            None,
            Some(&cache),
            Some(b1_blobs),
            &budget,
            &token,
        )
        .expect("the first tree view builds");
        let b2 = WorkspaceAnalyzer::open_tree_view(
            Arc::clone(&b2_arc),
            config,
            None,
            Some(&cache),
            Some(b2_blobs),
            &budget,
            &token,
        )
        .expect("the second tree view builds");

        // Two trees of one repository share the synthetic root, so their
        // projections must differ by session identity: same generation, same
        // revision, same root, different workspace.
        let b1_snapshot = b1
            .snapshots()
            .get(STORAGE_LANGUAGE)
            .expect("the first view published ruby");
        let b2_snapshot = b2
            .snapshots()
            .get(STORAGE_LANGUAGE)
            .expect("the second view published ruby");
        assert_ne!(
            b1_snapshot.workspace_id, b2_snapshot.workspace_id,
            "concurrent tree views must not share a workspace projection"
        );
        assert_eq!(b1_snapshot.generation.get(), 1);
        assert_eq!(b2_snapshot.generation.get(), 1);
        assert_eq!(b1_snapshot.revision, 1);
        assert_eq!(b2_snapshot.revision, 1);
        assert!(
            b1.incarnations().contains_key(STORAGE_LANGUAGE),
            "a pinned view captures its projection incarnation"
        );

        // Each delegate owns its selected-snapshot cell: one view's later
        // publication must not redirect the other.
        let b1_delegate = pinned_view_fixture::pinned_analyzer(b1.analyzer())
            .expect("the fixture built a python delegate");
        let b2_delegate = pinned_view_fixture::pinned_analyzer(b2.analyzer())
            .expect("the fixture built a python delegate");
        assert!(
            !Arc::ptr_eq(
                &b1_delegate.relational_workspace_snapshots,
                &b2_delegate.relational_workspace_snapshots,
            ),
            "each view must own its selected-snapshot cell"
        );

        let app = ProjectFile::new(logical_root.clone(), "app.rb");
        let lib = ProjectFile::new(logical_root.clone(), "src/lib.rb");
        let barrier = Barrier::new(2);
        let fallbacks_before = read_attribution_fallback_count();
        let b1_answer = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                let _scope = AnalyzerQueryScope::new(b1.analyzer().analyzer());
                barrier.wait();
                (
                    definitions_of(b1.analyzer(), "alpha_only"),
                    definitions_of(b1.analyzer(), "beta_only"),
                    indexed_source_of(b1.analyzer(), &app),
                    indexed_source_of(b1.analyzer(), &lib),
                    analyzed_files_of(b1.analyzer()),
                )
            });
            let second = scope.spawn(|| {
                let _scope = AnalyzerQueryScope::new(b2.analyzer().analyzer());
                barrier.wait();
                (
                    definitions_of(b2.analyzer(), "alpha_only"),
                    definitions_of(b2.analyzer(), "beta_only"),
                    indexed_source_of(b2.analyzer(), &app),
                    indexed_source_of(b2.analyzer(), &lib),
                    analyzed_files_of(b2.analyzer()),
                )
            });
            (
                first.join().expect("the first query thread ran"),
                second.join().expect("the second query thread ran"),
            )
        });
        assert_eq!(read_attribution_fallback_count() - fallbacks_before, 0);
        let (
            (b1_alpha, b1_beta, b1_app, b1_lib, b1_files),
            (b2_alpha, b2_beta, b2_app, b2_lib, b2_files),
        ) = b1_answer;
        assert_eq!(b1_alpha.len(), 1);
        assert_eq!(b1_alpha[0].identifier(), "alpha_only");
        assert!(b1_beta.is_empty());
        assert_eq!(b2_beta.len(), 1);
        assert_eq!(b2_beta[0].identifier(), "beta_only");
        assert!(b2_alpha.is_empty());
        assert_eq!(b1_app.as_deref(), Some(TREE_B1_APP));
        assert_eq!(b2_app.as_deref(), Some(TREE_B2_APP));
        assert_eq!(b1_lib.as_deref(), Some(TREE_B1_LIB));
        assert_eq!(b2_lib.as_deref(), Some(TREE_B2_LIB));
        for files in [&b1_files, &b2_files] {
            assert!(
                files.contains(&app),
                "listing holds the shared path: {files:?}"
            );
            assert!(
                files.contains(&lib),
                "listing holds the second file: {files:?}"
            );
        }
        assert_only(b1.analyzer(), "alpha_only", "beta_only");
        assert_only(b2.analyzer(), "beta_only", "alpha_only");

        // A tree view reads strictly from the object database, so it retains
        // no source bytes at all.
        assert!(
            b1.pinned_source_bytes()
                .is_none_or(PinnedSourceBytes::is_empty),
            "an immutable tree view needs no captured overlay sources"
        );
        assert!(!b1.pins_source_against_live_disk());
    }

    #[test]
    fn shared_cache_build_lock_cancellation_isolation() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let repo = git2::Repository::init(&root).unwrap();
        let tree = stage_tree_and_get_oid(&repo, &root, &[("app.rb", TREE_B1_APP)]);
        let objects = Arc::new(RevisionObjectDatabase::new(&repo, &[]));
        let logical_root =
            TreeLogicalRoot::for_repo(&LogicalRepoId::from_explicit_id("pinned-views-build-lock"))
                .as_path()
                .to_path_buf();
        let project = || tree_project(&objects, tree, &logical_root, &root);
        let blobs = project().blob_identities();
        let budget = workspace_test_budget();
        let config = AnalyzerConfig::default();
        let cache = SharedAnalyzerCache::open_shared(&root, &budget).unwrap();
        let db_path = crate::analyzer::store::analyzer_db_path(&root);
        let holder = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
            &db_path,
            "the test holds the analyzer cache build lock",
            &crate::CancellationToken::default(),
        )
        .expect("the test takes the build lock");

        let token_a = crate::CancellationToken::new();
        let token_b = crate::CancellationToken::new();
        let barrier = Barrier::new(2);
        let (a_tx, a_rx) = std::sync::mpsc::channel();
        let (b_tx, b_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                let result = WorkspaceAnalyzer::open_tree_view(
                    project(),
                    config.clone(),
                    None,
                    Some(&cache),
                    Some(Arc::clone(&blobs)),
                    &budget,
                    &token_a,
                );
                a_tx.send(result.map(|_| ()))
                    .expect("send the first opener result");
            });
            scope.spawn(|| {
                barrier.wait();
                let result = WorkspaceAnalyzer::open_tree_view(
                    project(),
                    config.clone(),
                    None,
                    Some(&cache),
                    Some(Arc::clone(&blobs)),
                    &budget,
                    &token_b,
                );
                b_tx.send(result.map(|_| ()))
                    .expect("send the second opener result");
            });
            token_a.cancel();
            let cancelled = a_rx
                .recv_timeout(Duration::from_secs(120))
                .expect("the cancelled opener returns while it waits for the build lock");
            let error =
                cancelled.expect_err("an opener cancelled while waiting for the build lock fails");
            assert!(
                error.to_string().contains("cancelled"),
                "the failure names the cancellation: {error}"
            );
            drop(holder);
            b_rx.recv_timeout(Duration::from_secs(120))
                .expect("the uncancelled opener completes once the lock is free")
                .expect("another opener's cancellation must not cancel this one");
        });
    }
}
