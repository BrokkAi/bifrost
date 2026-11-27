//! Shared materialization and project reads for immutable revision images.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
use brokk_bifrost_core::analyzer::project::{
    AsProject, BifrostIgnoreMatcher, FileSetProject, ImmutableTreeIdentity, Project,
    ProjectViewStamp, SharedWorkspaceFileListing, WorkspaceFileOmission,
    WorkspaceFileOmissionReason,
};
use brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot;
use brokk_bifrost_core::profiling;
use git2::{FileMode, ObjectType, Oid, Repository, TreeWalkMode, TreeWalkResult};

use crate::analyzer::tree_sitter_analyzer::RevisionBlobIdentities;
use crate::analyzer::workspace::{
    SharedAnalyzerCache, WorkspaceAnalyzer, WorkspaceProjectionLease,
};

/// Where a revision image's root sits in the live working tree, which decides
/// whether each gitlink in the image is initialized (#3772).
#[derive(Clone, Copy, Debug)]
pub enum ImageCheckout<'a> {
    /// This live directory corresponds to the image root.
    At(&'a Path),
    /// The repository has no working tree, so no submodule is initialized.
    NoWorkingTree,
    /// The image root has no known place in the working tree, so whether a
    /// gitlink is initialized is unknown.
    Unplaced,
}

impl<'a> ImageCheckout<'a> {
    /// The checkout of an image whose root is `repo`'s working-tree root.
    pub fn of_root(repo: &'a Repository) -> Self {
        repo.workdir().map_or(Self::NoWorkingTree, Self::At)
    }
}

/// The revision tree a whole-tree image enumerated, and where its root sits in
/// the live working tree.
pub struct TreeInventory<'a> {
    pub tree: &'a git2::Tree<'a>,
    pub checkout: ImageCheckout<'a>,
}

/// The entries of `tree` that a revision image supplying `files` cannot
/// represent or leaves out, as listing omissions.
pub fn revision_tree_omissions(
    repo: &Repository,
    inventory: TreeInventory<'_>,
    files: &[PathBuf],
) -> Result<Vec<WorkspaceFileOmission>, String> {
    let TreeInventory { tree, checkout } = inventory;
    let supplied: HashSet<_> = files.iter().collect();
    let mut omissions = Vec::new();
    let mut gitlink_error = None;
    tree.walk(TreeWalkMode::PreOrder, |parent, entry| {
        let Some(name) = entry.name() else {
            omissions.push(WorkspaceFileOmission {
                path: PathBuf::from(parent),
                reason: WorkspaceFileOmissionReason::NonUtf8GitPath,
                bounded: None,
            });
            return TreeWalkResult::Skip;
        };
        if entry.kind() == Some(ObjectType::Tree) {
            return TreeWalkResult::Ok;
        }
        let path = PathBuf::from(format!("{parent}{name}"));
        let reason = if entry.filemode() == 0o120000 {
            brokk_bifrost_core::gitblob::resolve_git_tree_symlink(
                repo,
                tree,
                &format!("{parent}{name}"),
            )
            .omission_reason()
        } else if entry.kind() == Some(ObjectType::Commit) {
            // A gitlink (submodule). The working-tree listing never initializes
            // or fetches one, so an uninitialized gitlink contributes no source
            // there and the image omits nothing for it either. An initialized
            // child's files are source the image never supplies, and they can
            // be a whole crate, so what it omits is unknown.
            let uninitialized = match checkout {
                ImageCheckout::At(checkout) => {
                    brokk_bifrost_core::gitblob::gitlink_is_uninitialized(
                        checkout,
                        &path.to_string_lossy(),
                    )
                }
                ImageCheckout::NoWorkingTree => Ok(true),
                ImageCheckout::Unplaced => Ok(false),
            };
            match uninitialized {
                Ok(true) => return TreeWalkResult::Ok,
                Ok(false) => WorkspaceFileOmissionReason::Unknown,
                Err(error) => {
                    gitlink_error = Some(error);
                    return TreeWalkResult::Abort;
                }
            }
        } else if entry.kind() != Some(ObjectType::Blob) || !is_regular_file_mode(entry.filemode())
        {
            WorkspaceFileOmissionReason::NonRegular
        } else if supplied.contains(&path) {
            return TreeWalkResult::Ok;
        } else {
            // A regular blob the bounded image left out: its path and kind
            // are known, so only a consumer whose files could live there
            // (a Rust source or manifest for the Rust listing) loses it.
            WorkspaceFileOmissionReason::NotSupplied
        };
        omissions.push(WorkspaceFileOmission {
            path,
            reason,
            bounded: None,
        });
        TreeWalkResult::Ok
    })
    .map_err(|error| {
        let detail = gitlink_error.take().unwrap_or_else(|| error.to_string());
        format!("unable to inventory immutable revision tree: {detail}")
    })?;
    Ok(omissions)
}

/// Reads an immutable revision image's file bytes out of the repository's Git
/// object database.
///
/// The ecosystem-scoped export writes only the analyzers' configuration inputs
/// to disk (see `export_file_dependency_tree`), because a revision's source
/// blobs are already stored, deduplicated, in the repository the request names.
/// Inflating all of them per request is the cost this exists to remove: on a
/// warm shared cache almost none of them is ever read, since the parsed facts
/// they would produce are already published.
///
/// `git2::Repository` is `Send` but not `Sync`, so handles are pooled rather
/// than shared behind one lock: a reader borrows a handle, reads, and returns
/// it. The pool grows to the number of concurrent readers -- one per parse
/// worker at the peak -- and the lock is held only for the borrow and the
/// return, never for the object read.
pub struct RevisionObjectDatabase {
    git_dir: PathBuf,
    alternate_object_dirs: Vec<PathBuf>,
    idle: Mutex<Vec<Repository>>,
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
        }
    }

    /// Read one of the image's own blobs, so a handle that cannot see the
    /// revision's objects is reported here rather than as missing analysis.
    pub fn probe(&self, oid: Oid) -> Result<(), String> {
        self.read_blob(oid).map(|_| ())
    }

    fn read_blob(&self, oid: Oid) -> Result<Vec<u8>, String> {
        self.with_repository(|repo| {
            let odb = repo
                .odb()
                .map_err(|error| format!("unable to open revision object database: {error}"))?;
            odb.read(oid)
                .map(|object| object.data().to_vec())
                .map_err(|error| format!("unable to read revision blob {oid}: {error}"))
        })?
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
        self.idle
            .lock()
            .expect("revision object database mutex poisoned")
            .push(repo);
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

/// The [`Project`] an immutable revision image is analyzed through.
///
/// It names every analyzer-visible file of the revision, exactly as the plain
/// file set does, so absence still means absence and `analyzed_files` is
/// complete. Materialized files are read from the filesystem, falling back to
/// the object database if their private copy disappears; files represented only
/// by placeholders are read directly from the object database.
pub struct RevisionImageProject {
    view_stamp: brokk_bifrost_core::analyzer::project::ProjectViewStamp,
    project_reads: brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot,
    files: FileSetProject,
    omissions: Arc<Vec<WorkspaceFileOmission>>,
    objects: Arc<RevisionObjectDatabase>,
    blobs: Arc<RevisionBlobIdentities>,
    object_blobs: Arc<RevisionBlobIdentities>,
    /// The revision's own `.bifrostignore` rules, compiled on first use. The
    /// head applies the working tree's rules to its analyzable file set, so a
    /// revision analyzed for comparison against it must apply its own, or every
    /// finding in an ignored file looks repaired.
    bifrost_ignore: OnceLock<
        Result<BifrostIgnoreMatcher, brokk_bifrost_core::analyzer::project::IgnoreObservationError>,
    >,
}

impl Project for RevisionImageProject {
    fn retained_ignore_observation(
        &self,
    ) -> brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation {
        use brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation;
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

    fn ignore_rules_digest(&self) -> std::io::Result<[u8; 32]> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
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
        self.bifrost_ignore()?;
        Ok(files)
    }

    fn all_files_with_omissions(&self) -> std::io::Result<SharedWorkspaceFileListing> {
        // all_files_shared also publishes the revision's own ignore-rule receipt.
        let files = self.all_files_shared()?;
        Ok((files, Arc::clone(&self.omissions)))
    }

    /// The revision's analyzable files, less what its own `.bifrostignore`
    /// excludes, exactly as the working tree's project answers.
    fn analyzable_files(&self, language: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
        let _project_read = brokk_bifrost_core::analyzer::project_reads::listing_read(self);
        let files = self.files.analyzable_files(language)?;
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
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.ignore_rules(self.as_project()));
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
        let mut parts = Vec::new();
        for component in rel_path.components() {
            match component {
                std::path::Component::Normal(part) => {
                    let Some(s) = part.to_str() else {
                        return ProjectPathAbsence::PresentOrUnproven;
                    };
                    parts.push(s);
                }
                _ => return ProjectPathAbsence::PresentOrUnproven,
            }
        }
        if parts.is_empty() {
            return ProjectPathAbsence::PresentOrUnproven;
        }
        let slash_rel_path = parts.join("/");
        let target_key = brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&slash_rel_path);

        match self.is_bifrostignored(rel_path) {
            Ok(false) => {}
            Ok(true) | Err(_) => return ProjectPathAbsence::PresentOrUnproven,
        }

        let _path_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));

        let Ok(files) = self.files.all_files() else {
            return ProjectPathAbsence::PresentOrUnproven;
        };
        if files.iter().any(|file| {
            let file_rel = file.rel_path().to_string_lossy().replace('\\', "/");
            brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&file_rel) == target_key
        }) {
            return ProjectPathAbsence::PresentOrUnproven;
        }

        for omission in self.omissions.iter() {
            if omission.reason == WorkspaceFileOmissionReason::BoundedTree {
                let Some(resolver) = omission.bounded.as_ref().and_then(|b| b.resolver()) else {
                    return ProjectPathAbsence::PresentOrUnproven;
                };
                match resolver.omitted_files(&[slash_rel_path.as_str()]) {
                    Ok(found) if found.is_empty() => continue,
                    Ok(_) | Err(_) => return ProjectPathAbsence::PresentOrUnproven,
                }
            }
            if matches!(
                omission.reason,
                WorkspaceFileOmissionReason::Unknown | WorkspaceFileOmissionReason::NonUtf8GitPath
            ) {
                return ProjectPathAbsence::PresentOrUnproven;
            }
            let omission_rel = omission.path.to_string_lossy().replace('\\', "/");
            if omission_rel.is_empty() {
                return ProjectPathAbsence::PresentOrUnproven;
            }
            let omission_key =
                brokk_bifrost_rust::cargo_routes::rust_omission_path_key(&omission_rel);
            if Path::new(&target_key).starts_with(Path::new(&omission_key)) {
                return ProjectPathAbsence::PresentOrUnproven;
            }
        }

        ProjectPathAbsence::ProvenAbsent
    }

    fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
        let _project_read = self
            .project_read_slot()
            .map(|slot| slot.path(self.as_project(), rel_path));
        self.files.file_by_rel_path(rel_path)
    }

    fn persistence_root(&self) -> Option<&Path> {
        self.files.persistence_root()
    }

    fn read_source(&self, file: &ProjectFile) -> std::io::Result<String> {
        self.project_reads.source(
            self.as_project(),
            file,
            || match self.revision_bytes(file) {
                Some(bytes) => {
                    bytes.and_then(brokk_bifrost_core::analyzer::project::decode_source_bytes)
                }
                None => self.files.read_source(file).or_else(|error| {
                    self.fallback_revision_bytes(file)
                        .map(|bytes| {
                            bytes.and_then(
                                brokk_bifrost_core::analyzer::project::decode_source_bytes,
                            )
                        })
                        .unwrap_or(Err(error))
                }),
            },
            |source| {
                Some(
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                        .expect("hashing project source"),
                )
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
            || match self.revision_bytes(file) {
                Some(bytes) => {
                    let bytes = bytes?;
                    if bytes.len() > max_bytes {
                        return Ok(None);
                    }
                    brokk_bifrost_core::analyzer::project::decode_source_bytes(bytes).map(Some)
                }
                None => self
                    .files
                    .read_source_limited(file, max_bytes)
                    .or_else(|error| {
                        self.fallback_revision_bytes(file)
                            .map(|bytes| {
                                let bytes = bytes?;
                                if bytes.len() > max_bytes {
                                    return Ok(None);
                                }
                                brokk_bifrost_core::analyzer::project::decode_source_bytes(bytes)
                                    .map(Some)
                            })
                            .unwrap_or(Err(error))
                    }),
            },
            |source| {
                source.as_ref().map(|source| {
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                        .expect("hashing project source")
                })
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
            || match self.revision_bytes(file) {
                Some(bytes) => {
                    bytes.map(brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk)
                }
                None => self.files.read_file_snapshot(file),
            },
            |snapshot| Some(snapshot.oid()),
        )
    }
    fn read_source_snapshot(
        &self,
        file: &ProjectFile,
    ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot> {
        self.project_reads.source(
            self.as_project(),
            file,
            || match self.revision_bytes(file) {
                Some(bytes) => bytes.and_then(
                    brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk_bytes,
                ),
                None => self.files.read_source_snapshot(file),
            },
            |source| Some(source.oid()),
        )
    }

    fn read_source_snapshot_limited(
        &self,
        file: &ProjectFile,
        max_bytes: usize,
    ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>> {
        self.project_reads.source(self.as_project(), file, || {
        match self.revision_bytes(file) {
            Some(bytes) => {
                brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk_bytes_limited(
                    bytes?, max_bytes,
                )
            }
            None => self.files.read_source_snapshot_limited(file, max_bytes),
        }
        }, |source| source.as_ref().map(|source| source.oid()))
    }
}

impl RevisionImageProject {
    pub fn new(
        identity: &ImmutableTreeIdentity,
        files: FileSetProject,
        omissions: Arc<Vec<WorkspaceFileOmission>>,
        objects: Arc<RevisionObjectDatabase>,
        blobs: Arc<RevisionBlobIdentities>,
        object_blobs: Arc<RevisionBlobIdentities>,
    ) -> Self {
        Self {
            project_reads: ProjectReadSlot::default(),
            view_stamp: ProjectViewStamp::immutable_content(identity),
            files,
            omissions,
            objects,
            blobs,
            object_blobs,
            bifrost_ignore: OnceLock::new(),
        }
    }

    /// The revision's `.bifrostignore` rules, compiled once from the bytes the
    /// revision itself holds.
    ///
    /// The rules cannot come from the export directory: the file-dependency
    /// image writes every source it names as an empty placeholder (see
    /// `create_empty_source_files`), so a filesystem read would compile an
    /// empty rule set and ignore nothing. Every regular file of the revision is
    /// in the inventory, so an ignore file the revision commits is readable
    /// through the object database like any other.
    fn bifrost_ignore(&self) -> std::io::Result<&BifrostIgnoreMatcher> {
        use brokk_bifrost_core::analyzer::project::{
            IgnoreObservationError, IgnoreObservationOperation,
        };
        let observation = self.bifrost_ignore.get_or_init(|| {
            let root = self.files.root();
            let files = self.files.all_files().map_err(|cause| {
                IgnoreObservationError::new(root, IgnoreObservationOperation::Listing, cause)
            });
            let result = files.and_then(|files| {
                BifrostIgnoreMatcher::build_with(root, &files, |path| {
                    let rel_path = path.strip_prefix(root).expect(
                        "ignore-file candidates are the project root joined with a relative path",
                    );
                    let file = ProjectFile::new(root.to_path_buf(), rel_path.to_path_buf());
                    if self.blobs.oid_for(&file).is_some() {
                        self.read_source(&file).map(Some)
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

    /// `file`'s bytes as the revision holds them, or `None` for a file this
    /// image does not name -- whose disk read then fails, as it should.
    ///
    /// The inventory is consulted before the filesystem, never after. A source
    /// file's on-disk copy is an empty placeholder that exists only so module
    /// resolution can see the path (see `create_empty_source_files`), so
    /// reading disk first would hand every caller an empty file.
    fn revision_bytes(&self, file: &ProjectFile) -> Option<std::io::Result<Vec<u8>>> {
        self.revision_bytes_from(file, &self.object_blobs)
    }

    fn fallback_revision_bytes(&self, file: &ProjectFile) -> Option<std::io::Result<Vec<u8>>> {
        self.revision_bytes_from(file, &self.blobs)
    }

    fn revision_bytes_from(
        &self,
        file: &ProjectFile,
        identities: &RevisionBlobIdentities,
    ) -> Option<std::io::Result<Vec<u8>>> {
        let oid = identities.oid_for(file)?;
        Some(self.read_object_blob(file, oid))
    }

    fn read_object_blob(&self, file: &ProjectFile, oid: Oid) -> std::io::Result<Vec<u8>> {
        self.objects.read_blob(oid).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{}: {error}", file.rel_path().display()),
            )
        })
    }
}

pub struct RevisionTempDir {
    path: PathBuf,
}

impl RevisionTempDir {
    pub fn new(label: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        for attempt in 0..100 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default();
            let path = base.join(format!(
                "bifrost-analyze-{}-{nanos}-{attempt}-{label}",
                std::process::id()
            ));
            match create_private_dir(&path) {
                Ok(()) => {
                    set_private_dir_permissions(&path)?;
                    // Project roots are canonical (`FilesystemProject::new`), and
                    // tools such as `go list` report canonical directories. On
                    // macOS the temp directory is under the `/var` ->
                    // `/private/var` symlink, so an export rooted at the raw path
                    // fails to join with what those tools report.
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

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RevisionTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Export a complete immutable tree in one traversal.
///
/// The restricted exporter starts from a small path set, where a
/// `tree.get_path` per file is appropriate. A complete revision already has
/// the tree walk in hand. Turning every walked path back into a fresh tree
/// lookup, and re-running `mkdir` plus permission changes for each ancestor of
/// every file, made deep 10k-file repositories spend minutes before analysis
/// began. This walk reads each tree entry once and creates each directory once.
pub fn export_complete_tree(
    repo: &Repository,
    tree: &git2::Tree,
    root: &Path,
) -> Result<Vec<(PathBuf, Oid)>, String> {
    let _scope = brokk_bifrost_core::profiling::scope("RevisionImage::export_complete_tree");
    let mut entries = Vec::new();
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
        entries.push((rel, entry.id()));
        TreeWalkResult::Ok
    });
    if let Some(error) = failure {
        return Err(error);
    }
    walk.map_err(|error| format!("unable to walk immutable revision tree: {error}"))?;

    export_tree_entries(repo, root, entries, &[])
}

/// Export a tree-walk result while preserving lexical error reporting.
///
/// Keeping the one-pass walk separate from the selection predicate lets the
/// complete exporter and the ecosystem-scoped exporter share the same safe
/// path, directory, and blob handling without making the complete exporter
/// depend on a filter.
///
/// The entries are returned with their blob ids: the caller hands them to the
/// analyzer as the image's content identities, which is what keeps the
/// analyzer from re-hashing bytes this function just wrote.
pub fn export_tree_entries(
    repo: &Repository,
    root: &Path,
    entries: Vec<(PathBuf, Oid)>,
    alternate_object_dirs: &[PathBuf],
) -> Result<Vec<(PathBuf, Oid)>, String> {
    let mut created_dirs = HashSet::new();
    for (rel, _) in &entries {
        if let Some(parent) = root.join(rel).parent() {
            create_private_dirs_cached(root, parent, &mut created_dirs)?;
        }
    }

    // Git's batch protocol performs one pack traversal for the complete
    // object stream. Calling libgit2's `Odb::read` independently for tens of
    // thousands of blobs repeatedly re-enters pack lookup and delta setup;
    // on dotnet/runtime that object-read shape alone took about 71 seconds.
    // Keep the existing libgit2 implementation as a portable fallback. The
    // destination is a new private temp image, so removing a partial batch
    // before retrying cannot affect caller-owned files.
    if let Err(error) = export_tree_entries_with_git(repo, root, &entries, alternate_object_dirs) {
        profiling::note(format!(
            "bulk Git revision export unavailable; falling back to libgit2: {error}"
        ));
        for (rel, _) in &entries {
            let _ = fs::remove_file(root.join(rel));
        }
        export_tree_entries_with_libgit2(repo, root, &entries)?;
    }

    Ok(entries)
}

fn export_tree_entries_with_git(
    repo: &Repository,
    root: &Path,
    entries: &[(PathBuf, Oid)],
    alternate_object_dirs: &[PathBuf],
) -> Result<(), String> {
    let mut command = Command::new("git");
    command
        .arg("--git-dir")
        .arg(repo.path())
        .arg("cat-file")
        .arg("--batch")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !alternate_object_dirs.is_empty() {
        let joined = std::env::join_paths(alternate_object_dirs)
            .map_err(|error| format!("unable to encode trusted Git object directories: {error}"))?;
        command.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", joined);
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("unable to start `git cat-file --batch`: {error}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "bulk Git exporter has no stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "bulk Git exporter has no stdout".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "bulk Git exporter has no stderr".to_string())?;

    let mut requests = Vec::with_capacity(entries.len().saturating_mul(41));
    for (_, oid) in entries {
        writeln!(&mut requests, "{oid}")
            .map_err(|error| format!("unable to prepare bulk Git request: {error}"))?;
    }
    let request_writer = std::thread::spawn(move || {
        stdin
            .write_all(&requests)
            .map_err(|error| format!("unable to send bulk Git request: {error}"))
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut reader = stderr;
        reader
            .read_to_end(&mut bytes)
            .map(|_| String::from_utf8_lossy(&bytes).trim().to_string())
            .map_err(|error| format!("unable to read bulk Git diagnostics: {error}"))
    });

    let writer_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(16);
    let mut writers = Vec::with_capacity(writer_threads);
    for _ in 0..writer_threads {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<(PathBuf, Vec<u8>)>(2);
        let writer_root = root.to_path_buf();
        let handle = std::thread::spawn(move || -> Result<(), String> {
            while let Ok((rel, contents)) = receiver.recv() {
                write_private_file(&writer_root.join(rel), &contents)?;
            }
            Ok(())
        });
        writers.push((sender, handle));
    }

    let mut reader = BufReader::new(stdout);
    let export_result = (|| {
        for (index, (rel, expected_oid)) in entries.iter().enumerate() {
            let mut header = String::new();
            let bytes = reader.read_line(&mut header).map_err(|error| {
                format!(
                    "unable to read bulk Git header for `{}`: {error}",
                    rel.display()
                )
            })?;
            if bytes == 0 {
                return Err(format!(
                    "bulk Git output ended before blob `{}`",
                    rel.display()
                ));
            }
            let mut fields = header.split_ascii_whitespace();
            let actual_oid = fields.next().ok_or_else(|| {
                format!("bulk Git returned an empty header for `{}`", rel.display())
            })?;
            let kind = fields.next().ok_or_else(|| {
                format!("bulk Git omitted the object kind for `{}`", rel.display())
            })?;
            let size = fields
                .next()
                .ok_or_else(|| format!("bulk Git omitted the object size for `{}`", rel.display()))?
                .parse::<usize>()
                .map_err(|error| {
                    format!(
                        "bulk Git returned an invalid size for `{}`: {error}",
                        rel.display()
                    )
                })?;
            if fields.next().is_some() || actual_oid != expected_oid.to_string() || kind != "blob" {
                return Err(format!(
                    "bulk Git returned unexpected header {:?} for blob `{}` ({expected_oid})",
                    header.trim_end(),
                    rel.display()
                ));
            }

            let mut contents = vec![0; size];
            reader.read_exact(&mut contents).map_err(|error| {
                format!("unable to read bulk Git blob `{}`: {error}", rel.display())
            })?;
            let mut separator = [0_u8; 1];
            reader.read_exact(&mut separator).map_err(|error| {
                format!(
                    "unable to read bulk Git separator for `{}`: {error}",
                    rel.display()
                )
            })?;
            if separator != *b"\n" {
                return Err(format!(
                    "bulk Git returned an invalid blob separator for `{}`",
                    rel.display()
                ));
            }
            writers[index % writers.len()]
                .0
                .send((rel.clone(), contents))
                .map_err(|_| format!("bulk Git file writer stopped before `{}`", rel.display()))?;
        }
        Ok(())
    })();

    if export_result.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|error| format!("unable to wait for bulk Git exporter: {error}"))?;
    request_writer
        .join()
        .map_err(|_| "bulk Git request writer panicked".to_string())??;
    let diagnostics = stderr_reader
        .join()
        .map_err(|_| "bulk Git diagnostics reader panicked".to_string())??;
    let writer_handles = writers
        .into_iter()
        .map(|(sender, handle)| {
            drop(sender);
            handle
        })
        .collect::<Vec<_>>();
    let mut writer_result = Ok(());
    for handle in writer_handles {
        let result = handle
            .join()
            .map_err(|_| "bulk Git file writer panicked".to_string())?;
        if writer_result.is_ok() {
            writer_result = result;
        }
    }
    export_result?;
    writer_result?;
    if !status.success() {
        return Err(format!(
            "bulk Git exporter exited with {status}: {diagnostics}"
        ));
    }
    Ok(())
}

fn export_tree_entries_with_libgit2(
    repo: &Repository,
    root: &Path,
    entries: &[(PathBuf, Oid)],
) -> Result<(), String> {
    let odb = repo
        .odb()
        .map_err(|error| format!("unable to open repository object database: {error}"))?;
    for (rel, oid) in entries {
        let object = odb
            .read(*oid)
            .map_err(|error| format!("unable to read blob `{}`: {error}", rel.display()))?;
        write_private_file(&root.join(rel), object.data())?;
    }
    Ok(())
}

pub fn create_private_dirs_cached(
    root: &Path,
    parent: &Path,
    created_dirs: &mut HashSet<PathBuf>,
) -> Result<(), String> {
    let rel = parent.strip_prefix(root).map_err(|err| {
        format!(
            "unable to create directory outside revision root {}: {err}",
            parent.display()
        )
    })?;
    let mut current = root.to_path_buf();
    for component in rel.components() {
        current.push(component.as_os_str());
        if !created_dirs.insert(current.clone()) {
            continue;
        }
        match create_private_dir(&current) {
            Ok(()) => set_private_dir_permissions(&current)?,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                set_private_dir_permissions(&current)?
            }
            Err(err) => return Err(format!("unable to create {}: {err}", current.display())),
        }
    }
    Ok(())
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
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| format!("unable to write {}: {err}", path.display()))?;
    file.write_all(contents)
        .map_err(|err| format!("unable to write {}: {err}", path.display()))?;
    drop(file);
    set_private_file_permissions(path)
}

#[cfg(not(unix))]
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    fs::write(path, contents)
        .map_err(|err| format!("unable to write {}: {err}", path.display()))?;
    set_private_file_permissions(path)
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

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
        format!(
            "unable to set private permissions on {}: {err}",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

pub fn safe_tree_entry_path(name: &str) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if path.as_os_str().is_empty() {
        return Err("empty tree entry path".to_string());
    }
    if path
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        Ok(path.to_path_buf())
    } else {
        Err(format!("unsafe tree entry path `{name}`"))
    }
}

pub fn is_regular_file_mode(mode: i32) -> bool {
    mode == i32::from(FileMode::Blob)
        || mode == i32::from(FileMode::BlobGroupWritable)
        || mode == i32::from(FileMode::BlobExecutable)
}

pub fn build_with_revision_projection(
    root: &Path,
    cache: Option<&SharedAnalyzerCache>,
    build: impl FnOnce() -> Result<WorkspaceAnalyzer, crate::analyzer::store::StoreError>,
) -> Result<(WorkspaceAnalyzer, Option<WorkspaceProjectionLease>), crate::analyzer::store::StoreError>
{
    // Claimed before the build, so a build that fails partway still leaves no
    // workspace rows naming this image's root behind.
    let projection = cache.map(|cache| cache.claim_revision_workspace(root));
    let workspace = build()?;
    Ok((workspace, projection))
}
