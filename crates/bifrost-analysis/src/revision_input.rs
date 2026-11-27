//! Git revision inputs for analysis of a committed workspace subtree.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::project::{
    FileSetProject, ImmutableTreeIdentity, WorkspaceFileOmission,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use git2::{DiffOptions, ObjectType, Oid, Repository, TreeWalkMode, TreeWalkResult};

use crate::analyzer::store::StoreError;
use crate::analyzer::tree_sitter_analyzer::RevisionBlobIdentities;
use crate::analyzer::workspace::{
    SharedAnalyzerCache, WorkspaceAnalyzer, WorkspaceProjectionLease,
};

#[doc(hidden)]
pub mod image;
use image::{
    ImageCheckout, RevisionImageProject, RevisionObjectDatabase, RevisionTempDir, TreeInventory,
    build_with_revision_projection, export_complete_tree, is_regular_file_mode,
    revision_tree_omissions, safe_tree_entry_path,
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

/// A complete private on-disk export of one committed revision's workspace
/// subtree, plus the resolved commit id.
///
/// Diff-aware policy gating evaluates policies against this image instead of
/// the checkout. The export directory lives under the process temp directory
/// with owner-only permissions and is deleted when this value drops.
pub struct RevisionExport {
    temp: RevisionTempDir,
    files: Vec<PathBuf>,
    identity: ImmutableTreeIdentity,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    objects: Arc<RevisionObjectDatabase>,
    blobs: Arc<RevisionBlobIdentities>,
    commit_id: String,
    tree_id: Oid,
    /// Whether the exported tree holds no gitlink. The image classifies a
    /// gitlink by whether the live checkout initialized it, so only a tree
    /// without one is a function of the tree alone.
    holds_no_gitlink: bool,
}

impl RevisionExport {
    /// Root directory containing the exported files.
    pub fn root(&self) -> &Path {
        self.temp.path()
    }

    /// Id of the workspace subtree this export materialized.
    ///
    /// The tree id determines the exported bytes exactly, including for a
    /// workspace root that is a subdirectory of the repository, which is why
    /// it -- and not the commit id -- is what a content-keyed record of this
    /// evaluation is keyed by. Two commits that leave the workspace subtree
    /// untouched export the same bytes and share this id.
    pub fn tree_id(&self) -> Oid {
        self.tree_id
    }

    /// Whether everything an analyzer over this export reads is a function of
    /// [`Self::tree_id`] (#11607). The export holds only the tree's tracked
    /// regular files, and its listing omissions depend on the live checkout
    /// only for a gitlink: an initialized submodule is an unknown omission,
    /// an uninitialized one is none.
    pub fn is_function_of_tree(&self) -> bool {
        self.holds_no_gitlink
    }

    /// Workspace-relative paths of every exported regular file.
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Full hex id of the commit the requested revision resolved to.
    pub fn commit_id(&self) -> &str {
        &self.commit_id
    }

    /// Build an analyzer over this whole exported revision, reading and writing
    /// the primary repository's shared content-addressed cache.
    ///
    /// `repository_root` is the *live* workspace root this export came from,
    /// never [`Self::root`]. The cache location resolves through the standard
    /// funnel, which walks up to the primary repository, and a temp export
    /// directory has no repository to walk up to. Because the revision's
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
    /// The returned value borrows nothing, but the files it analyzes live under
    /// this export, so the caller must keep the export alive for the whole
    /// lifetime of the returned workspace: dropping the export deletes the tree
    /// out from under it.
    pub fn build_workspace(
        &self,
        repository_root: &Path,
        config: AnalyzerConfig,
        cancellation: &CancellationToken,
        retention_budget: &RetentionBudget,
    ) -> Result<RevisionWorkspace, String> {
        let cache =
            SharedAnalyzerCache::open_with_budget(repository_root, cancellation, retention_budget)
                .map_err(|error| error.to_string())?;
        self.build_workspace_with_cache(config, &cache, retention_budget)
            .map_err(|error| format!("Failed to build the revision export analyzer: {error}"))
    }

    #[doc(hidden)]
    pub fn build_workspace_with_cache(
        &self,
        config: AnalyzerConfig,
        cache: &SharedAnalyzerCache,
        retention_budget: &RetentionBudget,
    ) -> Result<RevisionWorkspace, StoreError> {
        let (workspace, projection) =
            build_with_revision_projection(self.root(), Some(cache), || {
                WorkspaceAnalyzer::build_revision_image_with_budget(
                    Arc::new(RevisionImageProject::new(
                        &self.identity,
                        FileSetProject::new(self.root().to_path_buf(), self.files.iter().cloned()),
                        Arc::clone(&self.omissions),
                        Arc::clone(&self.objects),
                        Arc::clone(&self.blobs),
                        Arc::new(RevisionBlobIdentities::new(Vec::new(), Vec::new())),
                    )),
                    config,
                    None,
                    Some(cache),
                    Arc::clone(&self.blobs),
                    retention_budget,
                )
            })?;
        let projection = projection.expect("a revision export always has a shared cache");
        Ok(RevisionWorkspace {
            workspace,
            _projection: projection,
        })
    }
}

/// An analyzer over one whole exported revision, together with the workspace
/// projection rows that export published into the shared analyzer cache.
///
/// The projection is declared after the analyzer so it drops after it: every
/// query the request makes still sees the export's files mounted, and the rows
/// naming a temp-directory root are gone before the request returns.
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
/// to a commit, and export that commit's workspace subtree into a private
/// temporary directory.
///
/// `workspace_root` may be the repository work-tree root or a subdirectory of
/// it. The export always contains paths relative to `workspace_root`, so a
/// finding identity computed over the export joins with one computed over the
/// live workspace.
pub fn export_revision(workspace_root: &Path, revision: &str) -> Result<RevisionExport, String> {
    let (repo, commit_id) = resolve_revision_commit(workspace_root, revision)?;
    let tree =
        brokk_bifrost_core::gitblob::workspace_subtree(&repo, workspace_root, commit_id, revision)?;
    let tree_id = tree.id();
    let temp = RevisionTempDir::new(&tree_id.to_string())?;
    let written = export_complete_tree(&repo, &tree, temp.path())?;
    let files: Vec<_> = written.iter().map(|(path, _)| path.clone()).collect();
    let checkout = match repo.workdir() {
        Some(_) => ImageCheckout::At(workspace_root),
        None => ImageCheckout::NoWorkingTree,
    };
    let omissions = revision_tree_omissions(
        &repo,
        TreeInventory {
            tree: &tree,
            checkout,
        },
        &files,
    )?;
    let identity =
        ImmutableTreeIdentity::from_tree(&tree, &files.iter().cloned().collect(), &omissions);
    let blobs = Arc::new(RevisionBlobIdentities::new(written, Vec::new()));
    let mut holds_gitlink = false;
    tree.walk(TreeWalkMode::PreOrder, |_, entry| {
        holds_gitlink |= entry.kind() == Some(ObjectType::Commit);
        TreeWalkResult::Ok
    })
    .map_err(|error| format!("unable to inventory immutable revision tree: {error}"))?;
    Ok(RevisionExport {
        temp,
        files,
        identity,
        omissions: Arc::new(omissions),
        objects: Arc::new(RevisionObjectDatabase::new(&repo, &[])),
        blobs,
        commit_id: commit_id.to_string(),
        tree_id,
        holds_no_gitlink: !holds_gitlink,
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
        let raw_path = format!("{parent}{name}");
        let rel = match safe_tree_entry_path(&raw_path) {
            Ok(rel) => rel,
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
    let repository = Repository::discover(workspace_root).map_err(|err| {
        format!(
            "workspace root {} is not inside a git repository: {err}",
            workspace_root.display()
        )
    })?;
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
    let repository = Repository::discover(workspace_root).map_err(|err| {
        format!(
            "workspace root {} is not inside a git repository: {err}",
            workspace_root.display()
        )
    })?;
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
/// set separately.
pub fn worktree_tracked_content_is_tree(
    workspace_root: &Path,
    tree_id: Oid,
) -> Result<bool, String> {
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
        return Ok(false);
    }
    let prefix = brokk_bifrost_core::gitblob::workspace_prefix(&repository, workspace_root)?;
    let mut options = git2::StatusOptions::new();
    options
        .include_untracked(false)
        .include_ignored(false)
        .exclude_submodules(true);
    if !prefix.as_os_str().is_empty() {
        options.pathspec(prefix.to_string_lossy().replace('\\', "/"));
    }
    let statuses = brokk_bifrost_core::gitblob::worktree_statuses(&repository, Some(&mut options))?;
    Ok(statuses
        .iter()
        .all(|entry| entry.status() == git2::Status::CURRENT))
}
