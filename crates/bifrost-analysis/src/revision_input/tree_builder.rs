//! Construction and comparison of immutable Git trees.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use brokk_bifrost_core::analyzer::tree_identity::TreeOid;
use git2::{IndexEntryExtendedFlag, ObjectType, Oid, Repository};

use super::image::{RevisionObjectDatabase, safe_tree_entry_name};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::project::{
    BifrostIgnoreMatcher, WorkspaceFileOmission, WorkspaceFileOmissionReason,
    collect_workspace_files_with_omissions,
};
use brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths;
use brokk_bifrost_core::contained_read::ContainedRoot;
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_core::{content_digest, gitblob, path_utils::workspace_relative_slash_path};

type TreeEntry = (Oid, i32);
type DirectoryEdits = BTreeMap<String, Vec<(String, Option<TreeEntry>)>>;
type ComparedTreeEntries = BTreeMap<Vec<u8>, (Option<TreeEntry>, Option<TreeEntry>)>;

pub enum TreeChange {
    UpsertBytes {
        rel_path: PathBuf,
        bytes: Vec<u8>,
        mode: i32,
    },
    UpsertBlob {
        rel_path: PathBuf,
        blob_oid: Oid,
        mode: i32,
    },
    Delete {
        rel_path: PathBuf,
    },
}

impl TreeChange {
    fn path(&self) -> &Path {
        match self {
            Self::UpsertBytes { rel_path, .. }
            | Self::UpsertBlob { rel_path, .. }
            | Self::Delete { rel_path } => rel_path,
        }
    }
}

pub struct SyntheticTreeBuilder;

fn validated_tree_path(path: &Path) -> io::Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 tree path"))?;
    // Components normalize embedded dots and repeated separators, so check
    // the supplied spelling as well as the platform's actual components.
    for name in text.split(|c| c == '/' || (cfg!(windows) && c == '\\')) {
        safe_tree_entry_name(name)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(name) => {
                let name = name.to_str().expect("whole path is UTF-8");
                safe_tree_entry_name(name)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "non-relative tree path",
                ));
            }
        }
    }
    Ok(workspace_relative_slash_path(path))
}

impl SyntheticTreeBuilder {
    /// Update only changed ancestor trees.
    ///
    /// A replacement of a base file by a directory (or conversely) is allowed.
    /// An ancestor deletion resets the replaced directory to empty, and an
    /// ancestor upsert replaces the whole subtree, which subsumes deletes
    /// beneath it. An ancestor upsert with a descendant upsert is still a
    /// collision, as is a duplicate path.
    pub fn build(
        odb: &RevisionObjectDatabase,
        base_tree: Option<TreeOid>,
        changes: &[TreeChange],
    ) -> io::Result<TreeOid> {
        let mut paths = BTreeMap::new();
        let mut normalized = Vec::with_capacity(changes.len());
        for change in changes {
            let text = validated_tree_path(change.path())?;
            let deleted = matches!(change, TreeChange::Delete { .. });
            if paths.insert(text.clone(), deleted).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate tree path",
                ));
            }
            let mode = match change {
                TreeChange::UpsertBytes { mode, .. } | TreeChange::UpsertBlob { mode, .. } => {
                    Some(*mode)
                }
                TreeChange::Delete { .. } => None,
            };
            if mode.is_some_and(|mode| {
                !matches!(mode, 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000)
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Git mode",
                ));
            }
            normalized.push(text);
        }
        // A file upsert replaces the whole directory subtree, so deletes below
        // it are subsumed. Any other ancestor upsert/descendant upsert pair is
        // a collision, and a delete above any descendant change rebuilds that
        // directory from empty (handled in `build_trees`).
        let mut subsumed = BTreeSet::new();
        for (path, deleted) in &paths {
            let mut parent = Path::new(path).parent();
            while let Some(dir) = parent {
                let ancestor = dir.to_str().expect("validated UTF-8");
                if let Some(ancestor_deleted) = paths.get(ancestor)
                    && !ancestor_deleted
                {
                    if *deleted {
                        subsumed.insert(path.clone());
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "file and directory changes collide",
                        ));
                    }
                }
                parent = dir.parent();
            }
        }
        let mut dirs = BTreeSet::from([String::new()]);
        let mut deleted_dirs = BTreeSet::new();
        let mut direct: DirectoryEdits = BTreeMap::new();
        for (change, normalized) in changes.iter().zip(&normalized) {
            if subsumed.contains(normalized) {
                continue;
            }
            let path = Path::new(normalized);
            let mut ancestor = path.parent();
            while let Some(dir) = ancestor {
                dirs.insert(dir.to_str().expect("validated UTF-8").to_owned());
                ancestor = dir.parent();
            }
            let parent = path
                .parent()
                .expect("relative path has parent")
                .to_str()
                .expect("validated UTF-8")
                .to_owned();
            let name = path
                .file_name()
                .expect("validated entry")
                .to_str()
                .expect("validated UTF-8")
                .to_owned();
            let value = match change {
                TreeChange::UpsertBytes { bytes, mode, .. } => {
                    Some((odb.write_blob(bytes)?, *mode))
                }
                TreeChange::UpsertBlob { blob_oid, mode, .. } => Some((*blob_oid, *mode)),
                TreeChange::Delete { .. } => {
                    deleted_dirs.insert(normalized.clone());
                    None
                }
            };
            direct.entry(parent).or_default().push((name, value));
        }
        odb.with_repository(|repo| build_trees(odb, repo, base_tree, dirs, deleted_dirs, direct))
            .map_err(io::Error::other)?
    }
}

fn build_trees(
    odb: &RevisionObjectDatabase,
    repo: &Repository,
    base: Option<TreeOid>,
    dirs: BTreeSet<String>,
    deleted_dirs: BTreeSet<String>,
    mut direct: DirectoryEdits,
) -> io::Result<TreeOid> {
    let mut base_dirs = BTreeMap::new();
    base_dirs.insert(String::new(), base.map(Into::into));
    let mut ascending: Vec<_> = dirs.into_iter().collect();
    ascending.sort_by_key(|dir| (dir.matches('/').count(), dir.len()));
    for dir in ascending.iter().filter(|dir| !dir.is_empty()) {
        let path = Path::new(dir);
        let parent = path.parent().expect("parent").to_str().expect("UTF-8");
        let name = path.file_name().expect("name").to_str().expect("UTF-8");
        // An explicit deletion rebuilds the directory from empty rather than
        // inheriting the base subtree it used to hold.
        let subtree = if deleted_dirs.contains(dir) {
            None
        } else {
            match base_dirs[parent] {
                Some(oid) => {
                    let tree = repo.find_tree(oid).map_err(io::Error::other)?;
                    tree.get_name(name)
                        .filter(|entry| entry.kind() == Some(ObjectType::Tree))
                        .map(|entry| entry.id())
                }
                None => None,
            }
        };
        base_dirs.insert(dir.clone(), subtree);
    }
    for dir in ascending.into_iter().rev() {
        let original = base_dirs[&dir];
        let base_tree = original
            .map(|oid| repo.find_tree(oid))
            .transpose()
            .map_err(io::Error::other)?;
        let mut entries: BTreeMap<Vec<u8>, (Oid, i32)> = base_tree
            .iter()
            .flat_map(|tree| tree.iter())
            .map(|entry| {
                (
                    entry.name_bytes().to_vec(),
                    (entry.id(), entry.filemode_raw()),
                )
            })
            .collect();
        for (name, value) in direct.remove(&dir).unwrap_or_default() {
            match value {
                Some((oid, mode)) => {
                    entries.insert(name.into_bytes(), (oid, mode));
                }
                None => {
                    entries.remove(name.as_bytes());
                }
            }
        }
        let result = if entries.is_empty() && !dir.is_empty() {
            None
        } else {
            // Git compares a directory as if its name had a trailing slash;
            // ordinary byte ordering alone misorders e.g. `a.b` and `a/`.
            let mut ordered: Vec<_> = entries.into_iter().collect();
            ordered.sort_by(|(left, (_, lm)), (right, (_, rm))| {
                left.iter()
                    .copied()
                    .chain((*lm == 0o040000).then_some(b'/'))
                    .cmp(
                        right
                            .iter()
                            .copied()
                            .chain((*rm == 0o040000).then_some(b'/')),
                    )
            });
            let mut bytes = Vec::new();
            for (name, (oid, mode)) in ordered {
                bytes.extend_from_slice(format!("{mode:o} ").as_bytes());
                bytes.extend_from_slice(&name);
                bytes.push(0);
                bytes.extend_from_slice(oid.as_bytes());
            }
            Some(odb.write_object(ObjectType::Tree, &bytes)?)
        };
        if dir.is_empty() {
            return Ok(result.expect("root is always a tree").into());
        }
        if result != original {
            let path = Path::new(&dir);
            let parent = path
                .parent()
                .expect("parent")
                .to_str()
                .expect("UTF-8")
                .to_owned();
            let name = path
                .file_name()
                .expect("name")
                .to_str()
                .expect("UTF-8")
                .to_owned();
            direct
                .entry(parent)
                .or_default()
                .push((name, result.map(|oid| (oid, 0o040000))));
        }
    }
    unreachable!("root always present")
}

#[derive(Default, Debug)]
pub struct TreeDiffSummary {
    pub upserted: BTreeMap<PathBuf, (Option<Oid>, Oid, i32)>,
    pub deleted: BTreeMap<PathBuf, Oid>,
    pub non_utf8_omissions: Vec<PathBuf>,
    pub odb_tree_reads: usize,
}

/// Compare trees without descending into subtrees whose OIDs already agree.
pub fn diff_trees(
    odb: &RevisionObjectDatabase,
    old: TreeOid,
    new: TreeOid,
) -> io::Result<TreeDiffSummary> {
    odb.with_repository(|repo| {
        let mut result = TreeDiffSummary::default();
        let mut pending = vec![(PathBuf::new(), Some(old.into()), Some(new.into()))];
        while let Some((path, old, new)) = pending.pop() {
            if old == new {
                continue;
            }
            let mut entries: ComparedTreeEntries = BTreeMap::new();
            for (side, oid) in [(false, old), (true, new)] {
                if let Some(oid) = oid {
                    let tree = repo.find_tree(oid).map_err(io::Error::other)?;
                    result.odb_tree_reads += 1;
                    for entry in tree.iter() {
                        let slot = entries.entry(entry.name_bytes().to_vec()).or_default();
                        let value = Some((entry.id(), entry.filemode_raw()));
                        if side {
                            slot.1 = value;
                        } else {
                            slot.0 = value;
                        }
                    }
                }
            }
            for (name, (before, after)) in entries {
                if before == after {
                    continue;
                }
                let Ok(name) = std::str::from_utf8(&name) else {
                    #[cfg(unix)]
                    let name = {
                        use std::os::unix::ffi::OsStringExt;
                        std::ffi::OsString::from_vec(name)
                    };
                    #[cfg(not(unix))]
                    let name =
                        std::ffi::OsString::from(String::from_utf8_lossy(&name).into_owned());
                    result.non_utf8_omissions.push(path.join(name));
                    continue;
                };
                safe_tree_entry_name(name)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                let child = path.join(name);
                let old_tree = before
                    .filter(|(_, mode)| *mode == 0o040000)
                    .map(|(oid, _)| oid);
                let new_tree = after
                    .filter(|(_, mode)| *mode == 0o040000)
                    .map(|(oid, _)| oid);
                if old_tree.is_some() || new_tree.is_some() {
                    pending.push((child.clone(), old_tree, new_tree));
                }
                let old_file = before.filter(|(_, mode)| *mode != 0o040000);
                let new_file = after.filter(|(_, mode)| *mode != 0o040000);
                if old_file != new_file {
                    if let Some((oid, mode)) = new_file {
                        result
                            .upserted
                            .insert(child, (old_file.map(|(oid, _)| oid), oid, mode));
                    } else if let Some((oid, _)) = old_file {
                        result.deleted.insert(child, oid);
                    }
                }
            }
        }
        Ok(result)
    })
    .map_err(io::Error::other)?
}

#[derive(Default, Debug)]
pub struct CaptureStats {
    pub files_opened: usize,
    pub bytes_hashed: u64,
}

pub struct CaptureResult {
    pub tree_oid: TreeOid,
    pub omissions: Vec<WorkspaceFileOmission>,
    pub stats: CaptureStats,
}

/// A regular workspace file larger than the capture's text-file limit whose
/// content is not binary.
///
/// Capture refuses it before reading it whole: decoding it would only produce
/// the same source-size refusal after hashing and storing every byte. Binary
/// content is exempt because the surface reports it as unsupported content
/// instead of refusing the open. Carries the root-relative path so the
/// extension surface can render its existing open-limit message.
#[derive(Debug)]
pub struct OversizedSourceFile {
    pub rel_path: PathBuf,
}

impl std::fmt::Display for OversizedSourceFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "source file exceeds capture limit: {}",
            self.rel_path.display()
        )
    }
}

impl std::error::Error for OversizedSourceFile {}

/// Capture visible bytes using the existing workspace membership and Git's
/// index shortcuts. Git parity assumes no autocrlf, filters, LFS,
/// core.filemode=false or core.symlinks=false. Use [`SavedDiskCaptureCache`]
/// for repeated observations of dirty regular files. Each symlink's
/// target text is read and hashed on every capture, including clean links;
/// `files_opened` counts those readlink operations alongside file opens.
/// Materialized submodule files are read and hashed on every capture because
/// their blob identities belong to the child repository's object database.
///
/// A dirty regular file longer than `max_text_file_bytes` whose content is not
/// binary is refused with [`OversizedSourceFile`] before it is read, hashed or
/// written. Clean index resolutions are not pre-checked because capture does
/// not read them; the consumer's decoded-source check still covers them.
pub struct SavedDiskCapture;

impl SavedDiskCapture {
    pub fn capture(
        root: &Path,
        odb: &RevisionObjectDatabase,
        max_text_file_bytes: u64,
    ) -> io::Result<CaptureResult> {
        SavedDiskCapture::capture_with_cache(root, odb, max_text_file_bytes, None)
    }
}

/// Reuses dirty regular-file blobs across successful captures. Membership and
/// clean index resolutions are computed afresh for each capture.
#[derive(Default)]
pub struct SavedDiskCaptureCache {
    entries: std::collections::HashMap<PathBuf, (gitblob::WorkingTreeFileStat, Oid)>,
    started: Option<std::time::SystemTime>,
    source_limit: u64,
}

impl SavedDiskCaptureCache {
    pub fn capture(
        &mut self,
        root: &Path,
        odb: &RevisionObjectDatabase,
        max_text_file_bytes: u64,
    ) -> io::Result<CaptureResult> {
        SavedDiskCapture::capture_with_cache(root, odb, max_text_file_bytes, Some(self))
    }

    fn lookup(
        &self,
        path: &Path,
        stat: &gitblob::WorkingTreeFileStat,
        limit: u64,
        odb: &RevisionObjectDatabase,
    ) -> io::Result<Option<Oid>> {
        let Some((old, oid)) = self.entries.get(path) else {
            return Ok(None);
        };
        if old != stat || (stat.len() > limit && limit < self.source_limit) {
            return Ok(None);
        }
        if !self
            .started
            .is_some_and(|start| stat.predates_saved_capture(start))
        {
            return Ok(None);
        }
        let present = odb
            .with_repository(|repo| repo.odb().map(|objects| objects.exists(*oid)))
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        Ok(present.then_some(*oid))
    }
}

impl SavedDiskCapture {
    fn capture_with_cache(
        root: &Path,
        odb: &RevisionObjectDatabase,
        max_text_file_bytes: u64,
        cache: Option<&mut SavedDiskCaptureCache>,
    ) -> io::Result<CaptureResult> {
        let started = std::time::SystemTime::now();
        let mut next = std::collections::HashMap::new();
        let root = root.canonicalize()?;
        let checkout = ContainedRoot::open(&root)?;
        let owned = AnalyzerOwnedPaths::new(&root);
        let mut omissions = Vec::new();
        let mut gitlinks = BTreeMap::new();
        let mut skipped = BTreeSet::new();
        let mut captured_index = None;
        let mut clean = std::collections::HashMap::new();
        let paths: BTreeSet<PathBuf> = if let Some(repo) = gitblob::discover(&root) {
            let workdir = repo
                .workdir()
                .ok_or_else(|| io::Error::other("repository has no workdir"))?
                .canonicalize()?;
            let index_path = repo
                .index()
                .map_err(io::Error::other)?
                .path()
                .map(Path::to_owned);
            let before = index_path
                .as_deref()
                .map(content_digest::stat_identity)
                .transpose()?
                .flatten();
            let identity = if cache
                .as_deref()
                .is_some_and(|cache| !cache.entries.is_empty())
            {
                gitblob::working_tree_identity_for_capture(&repo)
            } else {
                gitblob::working_tree_identity(&repo)
            }
            .map_err(io::Error::other)?;
            let subtree = gitblob::subtree_pathspec(&workdir, &root);
            let (raw, invalid) = match identity
                .working_tree_paths(subtree.as_deref(), Some(&owned))
                .map_err(io::Error::other)?
            {
                Some(paths) => paths,
                None => {
                    let listing = gitblob::working_tree_paths_for_capture(
                        &repo,
                        subtree.as_deref(),
                        Some(&owned),
                    )
                    .map_err(io::Error::other)?;
                    for (rel, oid) in listing.uninitialized_gitlinks {
                        let absolute = workdir.join(rel);
                        if !owned.contains(&absolute)
                            && let Ok(path) = absolute.strip_prefix(&root)
                        {
                            gitlinks.insert(path.to_path_buf(), oid);
                        }
                    }
                    for rel in listing.skip_worktree {
                        let absolute = workdir.join(rel);
                        if !owned.contains(&absolute)
                            && let Ok(path) = absolute.strip_prefix(&root)
                        {
                            skipped.insert(path.to_path_buf());
                        }
                    }
                    (listing.paths, listing.non_utf8)
                }
            };
            for path in invalid {
                if let Ok(rel) = workdir.join(path).strip_prefix(&root) {
                    omissions.push(WorkspaceFileOmission {
                        directory_entries: None,
                        link_target: None,
                        path: rel.to_path_buf(),
                        reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
                        bounded: None,
                    });
                }
            }
            let index = repo.index().map_err(io::Error::other)?;
            for entry in index.iter().filter(|entry| {
                entry.flags & 0x3000 == 0
                    && entry.flags_extended & IndexEntryExtendedFlag::SKIP_WORKTREE.bits() != 0
            }) {
                let rel = gitblob::index_path_to_string(&entry).map_err(io::Error::other)?;
                let absolute = workdir.join(rel);
                if owned.contains(&absolute) {
                    continue;
                }
                if let Ok(path) = absolute.strip_prefix(&root) {
                    skipped.insert(path.to_path_buf());
                }
            }
            let paths: BTreeSet<_> = raw
                .into_iter()
                .filter_map(|rel| {
                    let absolute = workdir.join(rel);
                    let path = absolute.strip_prefix(&root).ok()?;
                    (!owned.contains(&absolute)
                        && !gitlinks.keys().any(|link| path.starts_with(link)))
                    .then(|| path.to_path_buf())
                })
                .collect();
            let after = index_path
                .as_deref()
                .map(content_digest::stat_identity)
                .transpose()?
                .flatten();
            if before.is_some()
                && before == after
                && index_path
                    .as_deref()
                    .is_some_and(content_digest::on_trusted_local_file_system)
            {
                let written = index_path
                    .as_ref()
                    .and_then(|path| std::fs::metadata(path).ok())
                    .and_then(|metadata| metadata.modified().ok())
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
                if let Some(written) = written {
                    // Index keys and the capability must both be workdir-relative.
                    let workdir_root = ContainedRoot::open(&workdir)?;
                    let prefix = root.strip_prefix(&workdir).map_err(io::Error::other)?;
                    let keys: Vec<_> = paths
                        .iter()
                        .filter_map(|path| {
                            let key = prefix.join(path);
                            key.to_str().map(|_| workspace_relative_slash_path(&key))
                        })
                        .collect();
                    let offered = identity
                        .untransformed_clean_resolutions(
                            &repo,
                            &workdir_root,
                            keys.iter().map(String::as_str),
                            written,
                        )
                        .map_err(io::Error::other)?;
                    for path in &paths {
                        let key = prefix.join(path);
                        if let Some(resolution) = key
                            .to_str()
                            .and_then(|_| offered.get(&workspace_relative_slash_path(&key)))
                        {
                            clean.insert(path.clone(), resolution.clone());
                        }
                    }
                }
            }
            if cache.is_some() {
                let prefix = root.strip_prefix(&workdir).map_err(io::Error::other)?;
                captured_index = Some((index, prefix.to_path_buf()));
            }
            paths
        } else {
            let listing = collect_workspace_files_with_omissions(&root)?;
            omissions = listing.omissions;
            listing
                .files
                .into_iter()
                .map(|file| file.rel_path().to_path_buf())
                .collect()
        };
        let mut stats = CaptureStats::default();
        let mut changes = Vec::with_capacity(paths.len() + gitlinks.len());
        // The live matcher consults rules even when Git excludes the rule
        // file itself. Reuse its candidate enumeration against the original
        // listing, then capture each additional rule exactly once.
        let files = paths
            .iter()
            .map(|path| ProjectFile::new(&root, path))
            .collect();
        // The matcher normalizes its root to `ProjectFile`'s spelling, so the
        // candidate paths it passes use that spelling rather than this
        // function's canonicalized (on Windows, verbatim) root.
        let matcher_root = root.to_path_buf().normalize();
        BifrostIgnoreMatcher::build_with(&root, &files, |candidate| {
            let rel = candidate
                .strip_prefix(&matcher_root)
                .expect("candidate under normalized project root");
            if paths.contains(rel) || owned.contains(candidate) {
                return Ok(None);
            }
            let rule_bytes = match checkout.metadata(rel) {
                Ok(metadata) if metadata.is_file() => metadata.len(),
                Ok(_) => return Ok(None),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) if brokk_bifrost_core::contained_read::refusal(&error).is_some() => {
                    let parent = rel.parent().expect("ignore file has a parent");
                    match checkout.metadata(parent) {
                        Err(parent_error)
                            if brokk_bifrost_core::contained_read::refusal(&parent_error)
                                .is_some() =>
                        {
                            return Ok(None);
                        }
                        Err(parent_error) => return Err(parent_error),
                        Ok(_) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            };
            // Only a rule file that exists is omitted; probing every candidate
            // directory must not create a row for an unsafe path with no file.
            // `Ok(None)` tells the matcher this directory has no usable rule
            // file, so the compiled rules and the captured tree agree: neither
            // carries the unsafe path's rules.
            if !capture_path_safe(rel) {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: rel.to_path_buf(),
                    reason: WorkspaceFileOmissionReason::Unknown,
                    bounded: None,
                });
                return Ok(None);
            }
            // A rule file Git excludes is still workspace content, so it gets
            // the same early size refusal as the main file loop below.
            if rule_bytes > max_text_file_bytes {
                let Some((binary, _)) = streamed_source_is_binary(&checkout, rel)? else {
                    return Ok(None);
                };
                if !binary {
                    return Err(io::Error::other(OversizedSourceFile {
                        rel_path: rel.to_path_buf(),
                    }));
                }
            }
            let bytes = checkout.read(rel)?;
            stats.files_opened += 1;
            stats.bytes_hashed += bytes.len() as u64;
            changes.push(TreeChange::UpsertBytes {
                rel_path: rel.to_path_buf(),
                bytes,
                mode: 0o100644,
            });
            Ok(None)
        })?;
        for (rel_path, blob_oid) in gitlinks {
            if !capture_path_safe(&rel_path) {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: rel_path,
                    reason: WorkspaceFileOmissionReason::Unknown,
                    bounded: None,
                });
                continue;
            }
            changes.push(TreeChange::UpsertBlob {
                rel_path,
                blob_oid,
                mode: 0o160000,
            });
        }
        for rel_path in paths {
            if !capture_path_safe(&rel_path) {
                omissions.push(WorkspaceFileOmission {
                    directory_entries: None,
                    link_target: None,
                    path: rel_path,
                    reason: WorkspaceFileOmissionReason::Unknown,
                    bounded: None,
                });
                continue;
            }
            if let Some(resolution) = clean.remove(&rel_path) {
                changes.push(TreeChange::UpsertBlob {
                    rel_path,
                    blob_oid: resolution.oid,
                    mode: file_mode(&resolution.stat),
                });
                continue;
            }
            let before = match checkout.symlink_metadata(&rel_path) {
                Ok(metadata) => metadata,
                Err(error)
                    if skipped.contains(&rel_path)
                        && matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let is_link = before.file_type().is_symlink();
            let mode = if is_link {
                0o120000
            } else {
                file_mode(&gitblob::WorkingTreeFileStat::from_cap_metadata(&before))
            };
            let reusable = cache
                .as_ref()
                .and_then(|_| gitblob::reusable_capture_stat(&checkout, &rel_path, &before));
            let mut cached = match (&reusable, cache.as_deref()) {
                (Some(stat), Some(previous)) => {
                    previous.lookup(&rel_path, stat, max_text_file_bytes, odb)?
                }
                _ => None,
            };
            let verify_current = || -> io::Result<_> {
                let after = checkout.symlink_metadata(&rel_path)?;
                if gitblob::WorkingTreeFileStat::from_cap_metadata(&before)
                    != gitblob::WorkingTreeFileStat::from_cap_metadata(&after)
                {
                    return Err(io::Error::other("file changed during capture"));
                }
                Ok(after)
            };
            if cached.is_some() {
                let after = verify_current()?;
                if gitblob::reusable_capture_stat(&checkout, &rel_path, &after).is_none() {
                    cached = None;
                }
            }
            let blob_oid = if let Some(oid) = cached {
                oid
            } else {
                if !is_link && before.len() > max_text_file_bytes {
                    // The read path below skips a live registered store without
                    // opening it; the classifier must skip it here the same way.
                    let Some((binary, opened)) = streamed_source_is_binary(&checkout, &rel_path)?
                    else {
                        continue;
                    };
                    if opened != gitblob::WorkingTreeFileStat::from_cap_metadata(&before) {
                        return Err(io::Error::other("file changed during capture"));
                    }
                    if !binary {
                        return Err(io::Error::other(OversizedSourceFile {
                            rel_path: rel_path.clone(),
                        }));
                    }
                }
                let bytes = if is_link {
                    stats.files_opened += 1;
                    let target = checkout.read_link(&rel_path)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::ffi::OsStringExt;
                        target.into_os_string().into_vec()
                    }
                    #[cfg(not(unix))]
                    {
                        target
                            .into_os_string()
                            .into_string()
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "non-UTF-8 symlink target",
                                )
                            })?
                            .into_bytes()
                    }
                } else {
                    let Some((bytes, opened)) = gitblob::read_working_file(&checkout, &rel_path)?
                    else {
                        continue;
                    };
                    stats.files_opened += 1;
                    if opened != gitblob::WorkingTreeFileStat::from_cap_metadata(&before) {
                        return Err(io::Error::other("file changed during capture"));
                    }
                    bytes
                };
                verify_current()?;
                stats.bytes_hashed += bytes.len() as u64;
                odb.write_blob(&bytes)?
            };
            if let Some(stat) = reusable
                && !captured_index.as_ref().is_some_and(|(index, prefix)| {
                    index
                        .get_path(&prefix.join(&rel_path), 0)
                        .is_some_and(|entry| entry.id == blob_oid && entry.mode == mode as u32)
                })
            {
                next.insert(rel_path.clone(), (stat, blob_oid));
            }
            changes.push(TreeChange::UpsertBlob {
                rel_path,
                blob_oid,
                mode,
            });
        }
        let tree_oid = SyntheticTreeBuilder::build(odb, None, &changes)?;
        // Capture reuses objects that were already in the checkout's object
        // database. Copy the ones Git reachability does not protect, so a
        // `git gc --prune=now` in the checkout cannot make this image
        // unreadable. A non-Git root wrote everything privately already.
        if let Some(repo) = gitblob::discover(&root) {
            retain_unprotected_objects(odb, &repo, &root, tree_oid)?;
        }
        if let Some(cache) = cache {
            cache.entries = next;
            cache.started = Some(started);
            cache.source_limit = max_text_file_bytes;
        }
        Ok(CaptureResult {
            tree_oid,
            omissions,
            stats,
        })
    }
}

/// Copy every captured object that HEAD does not protect into the private
/// store, walking both trees top-down and stopping at entries whose OID and
/// type already agree.
fn retain_unprotected_objects(
    odb: &RevisionObjectDatabase,
    repo: &Repository,
    root: &Path,
    captured: TreeOid,
) -> io::Result<()> {
    let head = head_tree_for_root(repo, root)?;
    let retained = odb
        .with_repository(|read| retained_objects(read, Oid::from(captured), head))
        .map_err(io::Error::other)??;
    odb.retain_privately(retained)
}

/// HEAD's tree at the capture root, or `None` when HEAD is unborn, the root
/// has no tracked counterpart, or the root is not inside the workdir. Treating
/// HEAD as absent is safe: the walk then copies every captured object
/// privately.
fn head_tree_for_root(repo: &Repository, root: &Path) -> io::Result<Option<Oid>> {
    let Ok(head) = repo.head().and_then(|head| head.peel_to_tree()) else {
        return Ok(None);
    };
    let Some(workdir) = repo.workdir() else {
        return Ok(None);
    };
    let workdir = workdir.canonicalize()?;
    let Ok(relative) = root.strip_prefix(&workdir) else {
        return Ok(None);
    };
    if relative.as_os_str().is_empty() {
        return Ok(Some(head.id()));
    }
    let components: Option<Vec<_>> = relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    Ok(components
        .and_then(|components| gitblob::tree_entry_by_components(repo, &head, components))
        .filter(|entry| entry.kind() == Some(ObjectType::Tree))
        .map(|entry| entry.id()))
}

/// The objects of the captured tree, and of its changed subtrees, that are not
/// protected by the matching HEAD entry. The gitlinks are skipped: their OIDs
/// name commits of another repository and never live in this object database.
fn retained_objects(
    read: &Repository,
    captured: Oid,
    head: Option<Oid>,
) -> io::Result<BTreeSet<Oid>> {
    let mut retained = BTreeSet::new();
    let mut pending = vec![(captured, head)];
    while let Some((tree_oid, head_tree)) = pending.pop() {
        if head_tree == Some(tree_oid) {
            continue;
        }
        retained.insert(tree_oid);
        let tree = read.find_tree(tree_oid).map_err(io::Error::other)?;
        let head_tree = head_tree
            .map(|oid| read.find_tree(oid))
            .transpose()
            .map_err(io::Error::other)?;
        for entry in tree.iter() {
            if entry.filemode_raw() == 0o160000 {
                continue;
            }
            let name = entry.name().expect("captured tree entry names are UTF-8");
            let head_entry = head_tree.as_ref().and_then(|tree| tree.get_name(name));
            if head_entry
                .as_ref()
                .is_some_and(|head| head.id() == entry.id() && head.kind() == entry.kind())
            {
                continue;
            }
            if entry.filemode_raw() == 0o040000 {
                pending.push((
                    entry.id(),
                    head_entry
                        .filter(|head| head.kind() == Some(ObjectType::Tree))
                        .map(|head| head.id()),
                ));
            } else {
                retained.insert(entry.id());
            }
        }
    }
    Ok(retained)
}

/// Classify oversized bytes the way
/// [`brokk_bifrost_core::analyzer::project::decode_source_bytes`] does: binary
/// means not valid UTF-8 and containing a NUL byte. That function cannot be
/// reused here because it needs the whole file in memory; this streams fixed
/// chunks instead, carrying at most the three bytes of a UTF-8 sequence split
/// across a chunk boundary, and stops as soon as both signals are known.
///
/// The scan observes the file through [`gitblob::scan_working_file`], so it
/// has the same live-store guard and stability checks as the read path. `None`
/// means a live registered store, which capture skips exactly as it skips a
/// `None` from [`gitblob::read_working_file`].
fn streamed_source_is_binary(
    checkout: &ContainedRoot,
    rel_path: &Path,
) -> io::Result<Option<(bool, gitblob::WorkingTreeFileStat)>> {
    const CHUNK_BYTES: usize = 64 * 1024;
    let scanned = gitblob::scan_working_file(checkout, rel_path, |mut handle, _len| {
        let mut chunk = vec![0; CHUNK_BYTES];
        let mut pending = Vec::with_capacity(CHUNK_BYTES + 3);
        let mut saw_nul = false;
        let mut valid_utf8 = true;
        loop {
            let read = handle.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            let bytes = &chunk[..read];
            saw_nul |= bytes.contains(&0);
            if valid_utf8 {
                pending.extend_from_slice(bytes);
                match std::str::from_utf8(&pending) {
                    Ok(_) => pending.clear(),
                    Err(error) if error.error_len().is_none() => {
                        let valid_up_to = error.valid_up_to();
                        pending.drain(..valid_up_to);
                    }
                    Err(_) => valid_utf8 = false,
                }
            }
            if saw_nul && !valid_utf8 {
                return Ok(true);
            }
        }
        if !pending.is_empty() {
            valid_utf8 = false;
        }
        Ok(saw_nul && !valid_utf8)
    })?;
    Ok(scanned)
}

fn capture_path_safe(path: &Path) -> bool {
    validated_tree_path(path).is_ok()
}

fn file_mode(stat: &gitblob::WorkingTreeFileStat) -> i32 {
    #[cfg(unix)]
    {
        if stat.mode() & 0o100 != 0 {
            0o100755
        } else {
            0o100644
        }
    }
    #[cfg(not(unix))]
    {
        let _ = stat;
        0o100644
    }
}

/// A pinned revision view over `root` with `edits` applied to the captured
/// tree, so a test can present source at a path that the checkout does not
/// hold. `edits` are absolute paths beneath `root`.
#[doc(hidden)]
pub fn revision_project_with_edits(
    root: &std::path::Path,
    edits: &[(&std::path::Path, &str)],
) -> std::sync::Arc<crate::revision_input::image::RevisionImageProject> {
    use crate::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
    use crate::revision_input::tree_builder::{SavedDiskCapture, SyntheticTreeBuilder, TreeChange};
    use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};

    let objects = std::sync::Arc::new(
        RevisionObjectDatabase::new_ephemeral(&[]).expect("revision object database"),
    );
    let capture =
        SavedDiskCapture::capture(root, &objects, u64::MAX).expect("capture the fixture workspace");
    let changes = edits
        .iter()
        .map(|(path, content)| TreeChange::UpsertBytes {
            rel_path: path
                .strip_prefix(root)
                .expect("an edited file lies beneath the fixture root")
                .to_path_buf(),
            bytes: content.as_bytes().to_vec(),
            mode: 0o100644,
        })
        .collect::<Vec<_>>();
    let tree = SyntheticTreeBuilder::build(&objects, Some(capture.tree_oid), &changes)
        .expect("apply edited bytes to the captured tree");
    std::sync::Arc::new(
        RevisionImageProject::from_tree(
            objects,
            tree,
            root.to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            capture.omissions,
            Some(root.to_path_buf()),
        )
        .expect("revision project over the edited tree"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn put(path: &str, bytes: &[u8], mode: i32) -> TreeChange {
        TreeChange::UpsertBytes {
            rel_path: path.into(),
            bytes: bytes.to_vec(),
            mode,
        }
    }

    fn changes_of(diff: &TreeDiffSummary) -> Vec<TreeChange> {
        let mut changes: Vec<_> = diff
            .deleted
            .keys()
            .map(|rel_path| TreeChange::Delete {
                rel_path: rel_path.clone(),
            })
            .collect();
        changes.extend(diff.upserted.iter().map(|(rel_path, (_, blob_oid, mode))| {
            TreeChange::UpsertBlob {
                rel_path: rel_path.clone(),
                blob_oid: *blob_oid,
                mode: *mode,
            }
        }));
        changes
    }

    #[cfg(unix)]
    fn run_git(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    fn wait_until_after_file_timestamp(path: &Path) {
        let modified = std::fs::metadata(path).unwrap().modified().unwrap();
        if let Ok(delay) = (modified + std::time::Duration::from_secs(1))
            .duration_since(std::time::SystemTime::now())
        {
            std::thread::sleep(delay);
        }
    }

    #[cfg(target_os = "linux")]
    fn watch_file_open_events(paths: &[PathBuf]) -> std::os::fd::OwnedFd {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(
            fd >= 0,
            "inotify_init1: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: inotify_init1 returned a fresh, valid descriptor.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        for path in paths {
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            let watch =
                unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), libc::IN_OPEN) };
            assert!(
                watch >= 0,
                "inotify_add_watch: {}",
                std::io::Error::last_os_error()
            );
        }
        fd
    }

    #[cfg(target_os = "linux")]
    fn assert_inotify_would_block(fd: std::os::fd::OwnedFd) {
        use std::os::fd::AsRawFd;
        let mut bytes = [0_u8; 4096];
        let read = unsafe { libc::read(fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        assert_eq!(read, -1, "unexpected inotify events for cached files");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EAGAIN),
            "nonblocking inotify read must have no open events"
        );
    }

    fn assert_same_tree_as_fresh_capture(
        root: &Path,
        odb: &RevisionObjectDatabase,
        capture: &CaptureResult,
    ) {
        let fresh = SavedDiskCapture::capture(root, odb, u64::MAX).unwrap();
        assert_eq!(capture.tree_oid, fresh.tree_oid);
    }

    /// Whether the capture's private object store contains `oid`, checked
    /// through a handle with no alternate backends.
    #[cfg(unix)]
    fn private_store_has(odb: &RevisionObjectDatabase, oid: Oid) -> bool {
        let git_dir = odb
            .with_repository(|repo| repo.path().to_path_buf())
            .unwrap();
        let private = Repository::open_bare(&git_dir).unwrap();
        private.odb().unwrap().exists(oid)
    }

    #[test]
    #[hardwon("#16449: file and directory transitions collided in synthetic trees")]
    fn synthetic_tree_round_trips_file_directory_transitions() {
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let file = SyntheticTreeBuilder::build(
            &odb,
            None,
            &[
                put("a", b"file", 0o100644),
                put("sibling", b"same", 0o100644),
            ],
        )
        .unwrap();
        let directory = SyntheticTreeBuilder::build(
            &odb,
            None,
            &[
                put("a/b", b"b", 0o100644),
                put("a/c", b"c", 0o100644),
                put("sibling", b"same", 0o100644),
            ],
        )
        .unwrap();
        let to_directory = changes_of(&diff_trees(&odb, file, directory).unwrap());
        assert_eq!(
            SyntheticTreeBuilder::build(&odb, Some(file), &to_directory).unwrap(),
            directory
        );
        let to_file = changes_of(&diff_trees(&odb, directory, file).unwrap());
        assert_eq!(
            SyntheticTreeBuilder::build(&odb, Some(directory), &to_file).unwrap(),
            file
        );
        // An explicit directory deletion rebuilds from empty, so a file that
        // only existed in the base subtree does not survive the transition.
        let rebuilt = SyntheticTreeBuilder::build(
            &odb,
            Some(directory),
            &[
                TreeChange::Delete {
                    rel_path: "a".into(),
                },
                put("a/b", b"b", 0o100644),
            ],
        )
        .unwrap();
        let expected = SyntheticTreeBuilder::build(
            &odb,
            None,
            &[
                put("a/b", b"b", 0o100644),
                put("sibling", b"same", 0o100644),
            ],
        )
        .unwrap();
        assert_eq!(rebuilt, expected);
    }

    #[test]
    fn synthetic_tree_updates_and_skips_unchanged_subtrees() {
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let a = SyntheticTreeBuilder::build(
            &odb,
            None,
            &[
                put("left/a", b"old", 0o100644),
                put("right/b", b"same", 0o100644),
                put("link", b"left/a", 0o120000),
            ],
        )
        .unwrap();
        assert_eq!(a, SyntheticTreeBuilder::build(&odb, Some(a), &[]).unwrap());
        let b = SyntheticTreeBuilder::build(
            &odb,
            Some(a),
            &[
                put("left/a", b"new", 0o100755),
                put("left/nested/new", b"add", 0o100644),
                TreeChange::Delete {
                    rel_path: "link".into(),
                },
            ],
        )
        .unwrap();
        let diff = diff_trees(&odb, a, b).unwrap();
        assert_eq!(diff.odb_tree_reads, 5); // roots, changed left and new nested subtree
        assert_eq!(diff.upserted.len(), 2);
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.upserted[Path::new("left/a")].2, 0o100755);
        let renamed = SyntheticTreeBuilder::build(
            &odb,
            Some(b),
            &[
                TreeChange::Delete {
                    rel_path: "left/a".into(),
                },
                put("renamed", b"new", 0o100755),
            ],
        )
        .unwrap();
        let rename_diff = diff_trees(&odb, b, renamed).unwrap();
        assert!(rename_diff.deleted.contains_key(Path::new("left/a")));
        assert!(rename_diff.upserted.contains_key(Path::new("renamed")));
        let c =
            SyntheticTreeBuilder::build(&odb, Some(b), &[put("left", b"file", 0o100644)]).unwrap();
        let d = SyntheticTreeBuilder::build(&odb, Some(c), &[put("left/child", b"file", 0o100644)])
            .unwrap();
        assert!(
            diff_trees(&odb, c, d)
                .unwrap()
                .upserted
                .contains_key(Path::new("left/child"))
        );
        let original_again = SyntheticTreeBuilder::build(
            &odb,
            None,
            &[
                put("right/b", b"same", 0o100644),
                put("link", b"left/a", 0o120000),
                put("left/a", b"old", 0o100644),
            ],
        )
        .unwrap();
        assert_eq!(a, original_again);
    }

    #[test]
    fn tree_diff_reports_raw_mode_change_with_same_blob() {
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let oid = odb.write_blob(b"same").unwrap();
        let tree = |mode: &str| {
            let mut bytes = format!("{mode} file\0").into_bytes();
            bytes.extend_from_slice(oid.as_bytes());
            odb.write_object(ObjectType::Tree, &bytes).unwrap().into()
        };
        let diff = diff_trees(&odb, tree("100664"), tree("100644")).unwrap();
        assert_eq!(diff.upserted[Path::new("file")], (Some(oid), oid, 0o100644));
        assert!(diff.deleted.is_empty());
        assert_eq!(diff.odb_tree_reads, 2);
    }

    #[test]
    fn tree_diff_omits_only_changed_non_utf8_entries() {
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let old_blob = odb.write_blob(b"old").unwrap();
        let new_blob = odb.write_blob(b"new").unwrap();
        let dir = odb.write_object(ObjectType::Tree, b"").unwrap();
        let other_dir = {
            let mut bytes = b"100644 child\0".to_vec();
            bytes.extend_from_slice(old_blob.as_bytes());
            odb.write_object(ObjectType::Tree, &bytes).unwrap()
        };
        let tree = |normal: Oid, opaque_file: (Oid, &str), opaque_dir: Oid| {
            let mut bytes = Vec::new();
            for (mode, name, oid) in [
                ("100644", b"normal".as_slice(), normal),
                (opaque_file.1, b"\xfe-file".as_slice(), opaque_file.0),
                ("40000", b"\xff-dir".as_slice(), opaque_dir),
            ] {
                bytes.extend_from_slice(mode.as_bytes());
                bytes.push(b' ');
                bytes.extend_from_slice(name);
                bytes.push(0);
                bytes.extend_from_slice(oid.as_bytes());
            }
            odb.write_object(ObjectType::Tree, &bytes).unwrap().into()
        };
        let before = tree(old_blob, (old_blob, "100644"), dir);
        let unchanged_opaque = tree(new_blob, (old_blob, "100644"), dir);
        let diff = diff_trees(&odb, before, unchanged_opaque).unwrap();
        assert!(diff.non_utf8_omissions.is_empty());
        assert_eq!(diff.odb_tree_reads, 2);
        assert_eq!(diff.upserted.len(), 1);
        for changed in [
            tree(new_blob, (new_blob, "100644"), dir),
            tree(new_blob, (old_blob, "100755"), dir),
            tree(new_blob, (old_blob, "100644"), other_dir),
        ] {
            assert_eq!(
                diff_trees(&odb, unchanged_opaque, changed)
                    .unwrap()
                    .non_utf8_omissions
                    .len(),
                1
            );
        }
    }

    #[test]
    fn synthetic_tree_rejects_hostile_and_colliding_paths() {
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        for path in [
            "",
            "/a",
            "a//b",
            "a/./b",
            "a/../b",
            "a\0b",
            "C:/a",
            "dir/C:relative",
        ] {
            assert!(
                SyntheticTreeBuilder::build(&odb, None, &[put(path, b"x", 0o100644)]).is_err(),
                "{path:?}"
            );
        }
        #[cfg(not(windows))]
        assert!(SyntheticTreeBuilder::build(&odb, None, &[put("a\\b", b"x", 0o100644)]).is_err());
        let native = TreeChange::UpsertBytes {
            rel_path: PathBuf::from("native").join("file"),
            bytes: b"x".to_vec(),
            mode: 0o100644,
        };
        assert_eq!(
            SyntheticTreeBuilder::build(&odb, None, &[native]).unwrap(),
            SyntheticTreeBuilder::build(&odb, None, &[put("native/file", b"x", 0o100644)]).unwrap(),
        );
        assert!(
            SyntheticTreeBuilder::build(
                &odb,
                None,
                &[put("a", b"x", 0o100644), put("a/b", b"x", 0o100644)]
            )
            .is_err()
        );
        assert!(
            SyntheticTreeBuilder::build(
                &odb,
                None,
                &[put("a", b"x", 0o100644), put("a", b"x", 0o100644)]
            )
            .is_err()
        );
        assert!(SyntheticTreeBuilder::build(&odb, None, &[put("a", b"x", 0o100600)]).is_err());
        let legacy =
            SyntheticTreeBuilder::build(&odb, None, &[put("legacy", b"x", 0o100664)]).unwrap();
        let changed =
            SyntheticTreeBuilder::build(&odb, Some(legacy), &[put("other", b"y", 0o100644)])
                .unwrap();
        odb.with_repository(|repo| {
            let tree = repo.find_tree(changed.into()).unwrap();
            assert_eq!(tree.get_name("legacy").unwrap().filemode_raw(), 0o100664);
        })
        .unwrap();
    }

    #[test]
    fn synthetic_tree_matches_git_index_order_modes_and_gitlink() {
        let temp = tempfile::tempdir().unwrap();
        let repo = Repository::init(temp.path()).unwrap();
        std::fs::write(temp.path().join("seed"), b"seed").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("seed")).unwrap();
        let seed_tree = index.write_tree().unwrap();
        let sig = git2::Signature::now("test", "test@example.invalid").unwrap();
        let commit = repo
            .commit(
                None,
                &sig,
                &sig,
                "seed",
                &repo.find_tree(seed_tree).unwrap(),
                &[],
            )
            .unwrap();
        let data = repo.blob(b"data").unwrap();
        let link = repo.blob(b"a/file").unwrap();
        for (path, oid, mode) in [
            ("a.b", data, 0o100644),
            ("a/file", data, 0o100755),
            ("link", link, 0o120000),
            ("vendor", commit, 0o160000),
        ] {
            let mut entry = index.get_path(Path::new("seed"), 0).unwrap();
            entry.path = path.as_bytes().to_vec();
            entry.id = oid;
            entry.mode = mode;
            index.add(&entry).unwrap();
        }
        index.remove_path(Path::new("seed")).unwrap();
        let expected = index.write_tree().unwrap();
        index.write().unwrap();
        let git = std::process::Command::new("git")
            .arg("-C")
            .arg(temp.path())
            .arg("write-tree")
            .output()
            .unwrap();
        assert!(
            git.status.success(),
            "{}",
            String::from_utf8_lossy(&git.stderr)
        );
        assert_eq!(
            String::from_utf8(git.stdout).unwrap().trim(),
            expected.to_string()
        );
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let actual = SyntheticTreeBuilder::build(
            &odb,
            None,
            &[
                TreeChange::UpsertBlob {
                    rel_path: "a.b".into(),
                    blob_oid: data,
                    mode: 0o100644,
                },
                TreeChange::UpsertBlob {
                    rel_path: "a/file".into(),
                    blob_oid: data,
                    mode: 0o100755,
                },
                TreeChange::UpsertBlob {
                    rel_path: "link".into(),
                    blob_oid: link,
                    mode: 0o120000,
                },
                TreeChange::UpsertBlob {
                    rel_path: "vendor".into(),
                    blob_oid: commit,
                    mode: 0o160000,
                },
            ],
        )
        .unwrap();
        assert_eq!(Oid::from(actual), expected);
    }

    #[test]
    fn saved_capture_matches_git_and_honors_excludes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        // A host's global core.autocrlf would change the bytes Git records,
        // which the size check rightly hashes; pin LF so the counts are exact.
        repo.config()
            .unwrap()
            .set_bool("core.autocrlf", false)
            .unwrap();
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/a"), b"first\n").unwrap();
        std::fs::write(root.join("b"), b"second\n").unwrap();
        std::fs::write(root.join(".gitignore"), b"ignored2\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("dir/a", root.join("link")).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        let expected = index.write_tree().unwrap();
        index.write().unwrap();
        // A repository at rest: the index written well after its entries.
        // Entries recorded within one timestamp tick of the index write are
        // racy and rightly hashed; a sleep before the write left that margin
        // to the host's clocks.
        let index_path = repo.path().join("index");
        std::fs::File::options()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(
                    std::time::SystemTime::now() + std::time::Duration::from_secs(10),
                ),
            )
            .unwrap();
        let sig = git2::Signature::now("test", "test@example.invalid").unwrap();
        repo.commit(
            Some("HEAD"),
            &sig,
            &sig,
            "test",
            &repo.find_tree(expected).unwrap(),
            &[],
        )
        .unwrap();
        std::fs::write(repo.path().join("info/exclude"), "ignored\n").unwrap();
        std::fs::write(root.join("ignored"), b"not captured").unwrap();
        std::fs::write(root.join("ignored2"), b"not captured either").unwrap();
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let first = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(Oid::from(first.tree_oid), expected);
        std::fs::write(root.join("dir/a"), b"modified\n").unwrap();
        let second = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        assert_ne!(first.tree_oid, second.tree_oid);
        assert!(second.stats.files_opened >= 1, "{:?}", second.stats);
        // The exact count needs what the clean-index shortcut requires:
        // sub-second change times and a trusted local file system. Elsewhere,
        // Windows included, every file is read and hashed.
        let entry = repo.index().unwrap().get_path(Path::new("b"), 0).unwrap();
        let trusted = content_digest::on_trusted_local_file_system(root);
        let context = format!(
            "stats={:?} index_written={:?} b.mtime={:?} b.ctime={:?} trusted={trusted}",
            second.stats,
            std::fs::metadata(&index_path).and_then(|metadata| metadata.modified()),
            entry.mtime,
            entry.ctime,
        );
        if cfg!(unix) && entry.ctime.nanoseconds() != 0 && trusted {
            // The edited file and the symlink, whose target text is always
            // read; not the clean `b` and `.gitignore`.
            assert_eq!(second.stats.files_opened, 2, "{context}");
            assert_eq!(second.stats.bytes_hashed, 9 + 5, "{context}");
        } else {
            // Every visible regular file is read; a Unix symlink adds its
            // target read.
            assert_eq!(
                second.stats.files_opened,
                3 + usize::from(cfg!(unix)),
                "{context}"
            );
            assert_eq!(
                second.stats.bytes_hashed,
                25 + 5 * u64::from(cfg!(unix)),
                "{context}"
            );
        }
    }

    #[test]
    fn saved_capture_cache_separates_roots_and_refreshes_changed_files() {
        let temp = tempfile::tempdir().unwrap();
        let first_root = temp.path().join("first");
        let second_root = temp.path().join("second");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        std::fs::write(first_root.join("source.rs"), b"first bytes\n").unwrap();
        std::fs::write(second_root.join("source.rs"), b"other bytes\n").unwrap();

        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let first = cache
            .capture(&first_root, &odb, u64::MAX)
            .expect("capture first root");
        let second = cache
            .capture(&second_root, &odb, u64::MAX)
            .expect("capture second root");
        assert_ne!(first.tree_oid, second.tree_oid);
        for (capture, expected) in [
            (&first, b"first bytes\n".as_slice()),
            (&second, b"other bytes\n".as_slice()),
        ] {
            odb.with_repository(|repo| {
                let tree = repo.find_tree(capture.tree_oid.into()).unwrap();
                let entry = tree.get_name("source.rs").unwrap();
                assert_eq!(repo.find_blob(entry.id()).unwrap().content(), expected);
            })
            .unwrap();
        }

        std::fs::write(first_root.join("source.rs"), b"fresh bytes\n").unwrap();
        let refreshed = cache
            .capture(&first_root, &odb, u64::MAX)
            .expect("recapture changed file");
        assert_ne!(first.tree_oid, refreshed.tree_oid);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(refreshed.tree_oid.into()).unwrap();
            let entry = tree.get_name("source.rs").unwrap();
            assert_eq!(
                repo.find_blob(entry.id()).unwrap().content(),
                b"fresh bytes\n"
            );
        })
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn saved_capture_cache_reuses_fifty_dirty_files_when_capturing_a_fifty_first() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        const DIRTY_FILES: usize = 50;
        const TRACKED_FILES: usize = 51;
        const INDEX_CONTENT: &[u8] = b"version one bytes\n";
        const DIRTY_CONTENT: &[u8] = b"version two bytes\n";
        const LAST_EDIT: &[u8] = b"version 003 bytes\n";
        assert_eq!(INDEX_CONTENT.len(), DIRTY_CONTENT.len());
        assert_eq!(INDEX_CONTENT.len(), LAST_EDIT.len());
        let repo = Repository::init(root).unwrap();
        let paths: Vec<_> = (0..TRACKED_FILES)
            .map(|index| {
                let path = root
                    .join(format!("dir-{}", index % 3))
                    .join(format!("file-{index:02}.rs"));
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, INDEX_CONTENT).unwrap();
                path
            })
            .collect();
        wait_until_after_file_timestamp(paths.last().unwrap());
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let tree_oid = index.write_tree().unwrap();
        let signature = git2::Signature::now("test", "test@example.invalid").unwrap();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "seed capture cache fixture",
            &repo.find_tree(tree_oid).unwrap(),
            &[],
        )
        .unwrap();
        drop(index);
        let index_path = repo.path().join("index");
        std::fs::File::options()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(
                    std::time::SystemTime::now() + std::time::Duration::from_secs(10),
                ),
            )
            .unwrap();
        drop(repo);
        for path in paths.iter().take(DIRTY_FILES) {
            std::fs::write(path, DIRTY_CONTENT).unwrap();
        }
        wait_until_after_file_timestamp(paths.get(DIRTY_FILES - 1).unwrap());

        let repo = Repository::open(root).unwrap();
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let trusted = content_digest::on_trusted_local_file_system(root);
        let mut cache = SavedDiskCaptureCache::default();
        let initial = cache.capture(root, &odb, u64::MAX).unwrap();
        let clean_entry = repo
            .index()
            .unwrap()
            .get_path(paths[DIRTY_FILES].strip_prefix(root).unwrap(), 0)
            .unwrap();
        if trusted && clean_entry.ctime.nanoseconds() != 0 {
            assert_eq!(initial.stats.files_opened, DIRTY_FILES);
            assert_eq!(
                initial.stats.bytes_hashed,
                (INDEX_CONTENT.len() * DIRTY_FILES) as u64
            );
        } else {
            assert!(initial.stats.files_opened >= DIRTY_FILES);
            assert!(initial.stats.bytes_hashed >= (INDEX_CONTENT.len() * DIRTY_FILES) as u64);
        }

        std::fs::write(paths.get(50).unwrap(), LAST_EDIT).unwrap();
        #[cfg(target_os = "linux")]
        let watch = if trusted {
            let untouched_dirty_paths: Vec<_> = paths.iter().take(DIRTY_FILES).cloned().collect();
            Some(watch_file_open_events(&untouched_dirty_paths))
        } else {
            None
        };
        let incremental = cache.capture(root, &odb, u64::MAX).unwrap();
        #[cfg(target_os = "linux")]
        if let Some(watch) = watch {
            assert_inotify_would_block(watch);
        }
        if trusted {
            assert_eq!(incremental.stats.files_opened, 1);
            assert_eq!(incremental.stats.bytes_hashed, LAST_EDIT.len() as u64);
        }
        assert_same_tree_as_fresh_capture(root, &odb, &incremental);
        odb.with_repository(|objects| {
            let tree = objects.find_tree(incremental.tree_oid.into()).unwrap();
            for path in &paths {
                let path = path.strip_prefix(root).unwrap();
                assert!(tree.get_path(path).is_ok(), "{}", path.display());
            }
            let edited_path = paths[50].strip_prefix(root).unwrap();
            let edited = tree.get_path(edited_path).unwrap();
            assert_eq!(objects.find_blob(edited.id()).unwrap().content(), LAST_EDIT);
            let unchanged_path = paths[0].strip_prefix(root).unwrap();
            let unchanged = tree.get_path(unchanged_path).unwrap();
            assert_eq!(
                objects.find_blob(unchanged.id()).unwrap().content(),
                DIRTY_CONTENT
            );
        })
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn saved_capture_cache_refreshes_same_second_same_size_edits() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("source.rs");
        std::fs::write(&path, b"first version\n").unwrap();
        wait_until_after_file_timestamp(&path);

        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let first = cache.capture(root, &odb, u64::MAX).unwrap();
        let original_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let replacement = b"other version\n";
        assert_eq!(replacement.len(), b"first version\n".len());
        std::fs::write(&path, replacement).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(original_mtime))
            .unwrap();

        let refreshed = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(refreshed.stats.files_opened, 1);
        assert_eq!(refreshed.stats.bytes_hashed, replacement.len() as u64);
        assert_ne!(first.tree_oid, refreshed.tree_oid);
        assert_same_tree_as_fresh_capture(root, &odb, &refreshed);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(refreshed.tree_oid.into()).unwrap();
            let entry = tree.get_name("source.rs").unwrap();
            assert_eq!(repo.find_blob(entry.id()).unwrap().content(), replacement);
        })
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn saved_capture_cache_refuses_unchanged_recent_ctime_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("recent.rs");
        let content = b"unchanged content\n";
        std::fs::write(&path, content).unwrap();
        let backdated = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(backdated))
            .unwrap();

        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let first = cache.capture(root, &odb, u64::MAX).unwrap();
        use std::os::unix::fs::MetadataExt;
        let ctime_second = std::fs::metadata(&path).unwrap().ctime() as u64;
        cache.started = Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(ctime_second));
        let second = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(second.stats.files_opened, 1);
        assert_eq!(second.stats.bytes_hashed, content.len() as u64);
        assert_eq!(first.tree_oid, second.tree_oid);
    }

    #[cfg(unix)]
    #[test]
    fn saved_capture_cache_tracks_executable_mode_changes() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("tool.sh");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        wait_until_after_file_timestamp(&path);
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let before = cache.capture(root, &odb, u64::MAX).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let after = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(after.stats.files_opened, 1);
        assert_eq!(after.stats.bytes_hashed, b"#!/bin/sh\n".len() as u64);
        assert_ne!(before.tree_oid, after.tree_oid);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(after.tree_oid.into()).unwrap();
            assert_eq!(tree.get_name("tool.sh").unwrap().filemode_raw(), 0o100755);
        })
        .unwrap();
        assert_same_tree_as_fresh_capture(root, &odb, &after);
    }

    #[cfg(unix)]
    #[test]
    fn saved_capture_cache_detects_regular_file_replaced_by_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("link");
        let _repo = Repository::init(root).unwrap();
        std::fs::write(&path, b"regular file").unwrap();
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let first = cache.capture(root, &odb, u64::MAX).unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink("second-target", &path).unwrap();

        let second = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(second.stats.files_opened, 1);
        assert_eq!(second.stats.bytes_hashed, b"second-target".len() as u64);
        assert_same_tree_as_fresh_capture(root, &odb, &second);
        assert_ne!(first.tree_oid, second.tree_oid);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(second.tree_oid.into()).unwrap();
            let link = tree.get_name("link").unwrap();
            assert_eq!(link.filemode_raw(), 0o120000);
            assert_eq!(
                repo.find_blob(link.id()).unwrap().content(),
                b"second-target"
            );
        })
        .unwrap();
    }

    #[test]
    fn saved_capture_cache_handles_file_directory_and_delete_transitions() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join("node"), b"file contents\n").unwrap();
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let file = cache.capture(root, &odb, u64::MAX).unwrap();

        std::fs::remove_file(root.join("node")).unwrap();
        std::fs::create_dir(root.join("node")).unwrap();
        std::fs::write(root.join("node/child.rs"), b"child contents\n").unwrap();
        let directory = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_same_tree_as_fresh_capture(root, &odb, &directory);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(directory.tree_oid.into()).unwrap();
            assert!(tree.get_path(Path::new("node/child.rs")).is_ok());
            assert!(tree.get_name("node").unwrap().kind() == Some(ObjectType::Tree));
        })
        .unwrap();

        std::fs::remove_file(root.join("node/child.rs")).unwrap();
        std::fs::remove_dir(root.join("node")).unwrap();
        std::fs::write(root.join("node"), b"replacement file\n").unwrap();
        let replaced = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_same_tree_as_fresh_capture(root, &odb, &replaced);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(replaced.tree_oid.into()).unwrap();
            assert!(tree.get_name("node").unwrap().kind() == Some(ObjectType::Blob));
            assert!(tree.get_path(Path::new("node/child.rs")).is_err());
        })
        .unwrap();

        std::fs::remove_file(root.join("node")).unwrap();
        let deleted = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_same_tree_as_fresh_capture(root, &odb, &deleted);
        odb.with_repository(|repo| {
            assert!(
                repo.find_tree(deleted.tree_oid.into())
                    .unwrap()
                    .get_name("node")
                    .is_none()
            );
        })
        .unwrap();
        assert_ne!(file.tree_oid, deleted.tree_oid);
    }

    #[test]
    fn saved_capture_cache_drops_newly_ignored_untracked_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let _repo = Repository::init(root).unwrap();
        std::fs::write(root.join("visible.txt"), b"visible\n").unwrap();
        std::fs::write(root.join("ignored.txt"), b"ignored\n").unwrap();
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        let before_ignore = cache.capture(root, &odb, u64::MAX).unwrap();
        odb.with_repository(|repo| {
            assert!(
                repo.find_tree(before_ignore.tree_oid.into())
                    .unwrap()
                    .get_name("ignored.txt")
                    .is_some()
            );
        })
        .unwrap();

        std::fs::write(root.join(".gitignore"), b"ignored.txt\n").unwrap();
        let after_ignore = cache.capture(root, &odb, u64::MAX).unwrap();
        assert_same_tree_as_fresh_capture(root, &odb, &after_ignore);
        odb.with_repository(|repo| {
            let tree = repo.find_tree(after_ignore.tree_oid.into()).unwrap();
            assert!(tree.get_name("ignored.txt").is_none());
            assert!(tree.get_name("visible.txt").is_some());
        })
        .unwrap();
    }

    #[test]
    fn saved_capture_cache_reloads_blob_from_replacement_odb() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let content = b"cached source\n";
        std::fs::write(root.join("source.rs"), content).unwrap();
        let odb_a = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let odb_b = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        #[cfg(unix)]
        wait_until_after_file_timestamp(&root.join("source.rs"));
        let first = cache.capture(root, &odb_a, u64::MAX).unwrap();
        let blob = Oid::hash_object(ObjectType::Blob, content).unwrap();
        assert!(
            odb_a
                .with_repository(|repo| repo.odb().unwrap().exists(blob))
                .unwrap()
        );
        assert!(
            !odb_b
                .with_repository(|repo| repo.odb().unwrap().exists(blob))
                .unwrap()
        );

        let second = cache.capture(root, &odb_b, u64::MAX).unwrap();
        assert_eq!(second.stats.files_opened, 1);
        assert_eq!(second.stats.bytes_hashed, content.len() as u64);
        assert_eq!(first.tree_oid, second.tree_oid);
        assert_same_tree_as_fresh_capture(root, &odb_b, &second);
        assert!(
            odb_b
                .with_repository(|repo| repo.odb().unwrap().exists(blob))
                .unwrap()
        );
    }

    #[test]
    fn saved_capture_cache_rechecks_tightened_source_limit() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let content = b"source larger than new limit\n";
        std::fs::write(root.join("source.rs"), content).unwrap();
        let odb = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let mut cache = SavedDiskCaptureCache::default();
        #[cfg(unix)]
        wait_until_after_file_timestamp(&root.join("source.rs"));
        let cached = cache.capture(root, &odb, content.len() as u64).unwrap();

        let error = match cache.capture(root, &odb, (content.len() - 1) as u64) {
            Ok(_) => panic!("the tightened limit applies to a cached source"),
            Err(error) => error,
        };
        let oversized = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<OversizedSourceFile>())
            .expect("capture error carries the oversized source path");
        assert_eq!(oversized.rel_path, Path::new("source.rs"));
        assert_ne!(
            cached.tree_oid,
            SyntheticTreeBuilder::build(&odb, None, &[]).unwrap()
        );
    }

    #[test]
    fn saved_capture_reads_present_and_omits_absent_skip_worktree_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        std::fs::write(root.join("sparse.rs"), b"fn sparse() {}\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("sparse.rs")).unwrap();
        index.write().unwrap();
        let mark = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["update-index", "--skip-worktree", "sparse.rs"])
            .output()
            .unwrap();
        assert!(
            mark.status.success(),
            "{}",
            String::from_utf8_lossy(&mark.stderr)
        );
        std::fs::remove_file(root.join("sparse.rs")).unwrap();
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let capture = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(
            capture.tree_oid,
            SyntheticTreeBuilder::build(&odb, None, &[]).unwrap()
        );
        assert_eq!(capture.stats.files_opened, 0);
        assert_eq!(capture.stats.bytes_hashed, 0);

        let edited = b"fn changed() {}\n";
        std::fs::write(root.join("sparse.rs"), edited).unwrap();
        let marked = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-v", "sparse.rs"])
            .output()
            .unwrap();
        assert!(marked.status.success());
        assert!(
            marked.stdout.starts_with(b"S "),
            "{}",
            String::from_utf8_lossy(&marked.stdout)
        );
        let capture = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        let expected =
            SyntheticTreeBuilder::build(&odb, None, &[put("sparse.rs", edited, 0o100644)]).unwrap();
        assert_eq!(capture.tree_oid, expected);
        assert_eq!(capture.stats.files_opened, 1);
    }

    #[test]
    fn saved_capture_includes_edited_materialized_submodule_and_nested_gitlink() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("parent");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let child = gitblob::test_repo::init_repo(&source);
        std::fs::write(source.join("tracked.ts"), b"export const value = 1;\n").unwrap();
        let child_commit = gitblob::test_repo::commit_all(&child, "child");
        let parent = gitblob::test_repo::init_repo(&root);
        let add = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["-c", "protocol.file.allow=always", "submodule", "add", "--"])
            .arg(&source)
            .arg("vendor/child")
            .output()
            .unwrap();
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        let checkout = root.join("vendor/child");
        let edited = b"export const value = 42;\n";
        std::fs::write(checkout.join("tracked.ts"), edited).unwrap();
        std::fs::write(checkout.join("extra.ts"), b"export const extra = true;\n").unwrap();
        std::fs::write(checkout.join(".gitmodules"), "[submodule \"missing\"]\n\tpath = nested/missing\n\turl = https://example.invalid/missing.git\n").unwrap();
        let nested_repo = Repository::open(&checkout).unwrap();
        let mut index = nested_repo.index().unwrap();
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
                id: child_commit,
                flags: 0,
                flags_extended: 0,
                path: b"nested/missing".to_vec(),
            })
            .unwrap();
        index.write().unwrap();

        let odb =
            RevisionObjectDatabase::new_ephemeral(&[parent.commondir().join("objects")]).unwrap();
        let capture = SavedDiskCapture::capture(&root, &odb, u64::MAX).unwrap();
        odb.with_repository(|repo| {
            let tree = repo.find_tree(capture.tree_oid.into()).unwrap();
            let file = tree.get_path(Path::new("vendor/child/tracked.ts")).unwrap();
            assert_eq!(repo.find_blob(file.id()).unwrap().content(), edited);
            assert!(tree.get_path(Path::new("vendor/child/extra.ts")).is_ok());
            let nested = tree
                .get_path(Path::new("vendor/child/nested/missing"))
                .unwrap();
            assert_eq!(nested.filemode_raw(), 0o160000);
            assert_eq!(nested.id(), child_commit);
        })
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#16449: git gc pruned objects a capture only borrowed from the checkout")]
    fn saved_capture_retains_objects_git_gc_does_not_protect() {
        use crate::revision_input::image::RevisionImageProject;
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        repo.config()
            .unwrap()
            .set_bool("core.autocrlf", false)
            .unwrap();
        let stable = "export const stable = 1;\n";
        let staged = "export const staged = 2;\n";
        let dirty = "export const dirty = 3;\n";
        std::fs::write(root.join("stable.ts"), stable).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("stable.ts")).unwrap();
        index.write().unwrap();
        let seed = index.write_tree().unwrap();
        let signature = git2::Signature::now("test", "test@example.invalid").unwrap();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "seed",
            &repo.find_tree(seed).unwrap(),
            &[],
        )
        .unwrap();
        // Release the cached index handle so the Git commands below rewrite
        // the on-disk index that the capture reads.
        drop(index);
        // Case (b): leave an unreachable loose blob that matches the file's
        // bytes on disk.
        std::fs::write(root.join("dirty.ts"), dirty).unwrap();
        run_git(root, &["add", "--", "dirty.ts"]);
        run_git(root, &["reset", "--", "dirty.ts"]);
        // Case (a): a newly staged file whose blob only the index references,
        // so Git does not protect it from a later re-stage.
        std::fs::write(root.join("staged.ts"), staged).unwrap();
        run_git(root, &["add", "--", "staged.ts"]);
        // A repository at rest: the index is written well after its entries,
        // so a committed, unmodified file is not racily clean. The staged
        // addition is dirty to `git status`, so only the committed file takes
        // the clean shortcut.
        let index_path = repo.path().join("index");
        std::fs::File::options()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(
                    std::time::SystemTime::now() + std::time::Duration::from_secs(10),
                ),
            )
            .unwrap();
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let capture = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        let staging = Repository::open(root).unwrap();
        let stable_entry = staging
            .index()
            .unwrap()
            .get_path(Path::new("stable.ts"), 0)
            .unwrap();
        // A staged addition is dirty to `git status`, so neither it nor the
        // untracked file takes the clean shortcut: both are opened and hashed,
        // and both borrow their existing blob from the checkout. The committed
        // file does take the shortcut, which is what makes the private-store
        // assertion below evidence that the pass walks the difference from
        // HEAD instead of copying the checkout's object database.
        let trusted = content_digest::on_trusted_local_file_system(root);
        if stable_entry.ctime.nanoseconds() != 0 && trusted {
            let context = format!(
                "stats={:?} index_written={:?} stable.ctime={:?} trusted={trusted}",
                capture.stats,
                std::fs::metadata(&index_path).and_then(|metadata| metadata.modified()),
                stable_entry.ctime,
            );
            assert_eq!(capture.stats.files_opened, 2, "{context}");
            assert_eq!(
                capture.stats.bytes_hashed,
                (dirty.len() + staged.len()) as u64,
                "{context}"
            );
        }
        let staged_oid = Oid::hash_object(ObjectType::Blob, staged.as_bytes()).unwrap();
        let dirty_oid = Oid::hash_object(ObjectType::Blob, dirty.as_bytes()).unwrap();
        let stable_oid = Oid::hash_object(ObjectType::Blob, stable.as_bytes()).unwrap();
        assert!(private_store_has(&odb, staged_oid));
        assert!(private_store_has(&odb, dirty_oid));
        // HEAD protects this blob, so the pass must not copy it. A pass that
        // copied the checkout's object database would retain it too.
        assert!(!private_store_has(&odb, stable_oid));
        // Drop every reference to the borrowed blobs, then let real Git prune
        // them from the checkout while the capture's image would be open.
        std::fs::write(root.join("staged.ts"), b"export const restaged = 4;\n").unwrap();
        run_git(root, &["add", "--", "staged.ts"]);
        run_git(root, &["gc", "--prune=now"]);
        let checkout = Repository::open(root).unwrap();
        assert!(
            !checkout.odb().unwrap().exists(staged_oid),
            "git gc must prune the unreachable staged blob"
        );
        assert!(
            !checkout.odb().unwrap().exists(dirty_oid),
            "git gc must prune the unreachable dirty blob"
        );
        let image = RevisionImageProject::from_tree(
            std::sync::Arc::new(odb),
            capture.tree_oid,
            root.to_path_buf(),
            TreeScope::Whole,
            HostExternalContext::default(),
            capture.omissions,
            None,
        )
        .unwrap();
        for (path, expected) in [
            ("staged.ts", staged),
            ("dirty.ts", dirty),
            ("stable.ts", stable),
        ] {
            let file = ProjectFile::new(root, path);
            assert_eq!(image.read_source(&file).unwrap(), expected, "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#16449: an unsafe ignored rule path aborted capture instead of being omitted")]
    fn saved_capture_omits_unsafe_ignored_rule_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        let weird = root.join("we\\ird");
        std::fs::create_dir(&weird).unwrap();
        std::fs::write(weird.join("visible.ts"), b"export const visible = 1;\n").unwrap();
        std::fs::write(weird.join(".bifrostignore"), b"ignored.ts\n").unwrap();
        std::fs::write(weird.join("ignored.ts"), b"export const ignored = 1;\n").unwrap();
        // A second unsafe directory has no rule file: probing it must not
        // record an omission for a path that does not exist.
        let plain = root.join("plain\\dir");
        std::fs::create_dir(&plain).unwrap();
        std::fs::write(plain.join("visible.ts"), b"export const visible = 2;\n").unwrap();
        // Git ignores the rule file, so capture only sees it through the live
        // matcher's candidate scan; the directory name is not a safe tree name.
        std::fs::write(repo.path().join("info/exclude"), b".bifrostignore\n").unwrap();
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let capture = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        assert!(
            capture.omissions.iter().any(|omission| {
                omission.path == Path::new("we\\ird/.bifrostignore")
                    && omission.reason == WorkspaceFileOmissionReason::Unknown
            }),
            "{:?}",
            capture.omissions
        );
        assert!(
            !capture
                .omissions
                .iter()
                .any(|omission| omission.path == Path::new("plain\\dir/.bifrostignore")),
            "{:?}",
            capture.omissions
        );
        // A Git-ignored rule file reaches capture only through the matcher's
        // candidate scan, and gets the same early size refusal there.
        std::fs::write(
            root.join(".bifrostignore"),
            b"generated/\nignored-output.ts\n",
        )
        .unwrap();
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let error = match SavedDiskCapture::capture(root, &odb, 8) {
            Ok(_) => panic!("an oversized ignored rule file must be refused"),
            Err(error) => error,
        };
        let oversized = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<OversizedSourceFile>())
            .expect("capture error carries the oversized rule file path");
        assert_eq!(oversized.rel_path, Path::new(".bifrostignore"));
    }

    #[cfg(unix)]
    #[test]
    fn saved_capture_matches_git_executable_bit() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = Repository::init(root).unwrap();
        for (name, mode) in [("group-only", 0o674), ("owner-only", 0o744)] {
            let path = root.join(name);
            std::fs::write(&path, name).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let add = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["add", "--", "group-only", "owner-only"])
            .output()
            .unwrap();
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        let git_tree = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .arg("write-tree")
            .output()
            .unwrap();
        assert!(
            git_tree.status.success(),
            "{}",
            String::from_utf8_lossy(&git_tree.stderr)
        );
        let expected = Oid::from_str(String::from_utf8(git_tree.stdout).unwrap().trim()).unwrap();
        let tree = repo.find_tree(expected).unwrap();
        assert_eq!(tree.get_name("group-only").unwrap().filemode(), 0o100644);
        assert_eq!(tree.get_name("owner-only").unwrap().filemode(), 0o100755);
        let odb =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let capture = SavedDiskCapture::capture(root, &odb, u64::MAX).unwrap();
        assert_eq!(Oid::from(capture.tree_oid), expected);
        assert_eq!(capture.stats.files_opened, 2);
    }
}
