//! Capability-rooted, bounded reads for explicitly named workspace documents.
//!
//! This module owns the filesystem authority boundary shared by query and
//! policy loading. A [`WorkspaceRoot`] opens the ambient workspace exactly
//! once; every later file or directory operation is relative to that retained
//! directory capability.

#[cfg(unix)]
use cap_fs_ext::OpenOptionsExt;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsMaybeDirExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, DirEntry, File, OpenOptions};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceFileFingerprint {
    Bytes {
        sha256: [u8; 32],
        identity: brokk_bifrost_core::content_digest::FileIdentity,
    },
    Absent,
    NotRegular,
    Symlink,
}

fn fingerprint_opened_file(
    file: File,
    relative_path: &Path,
    max_bytes: u64,
) -> Result<WorkspaceFileFingerprint, WorkspaceDocumentError> {
    let std_file = file.into_std();
    let metadata = std_file
        .metadata()
        .map_err(|source| WorkspaceDocumentError::ReadFile {
            path: relative_path.to_path_buf(),
            source,
        })?;
    if !metadata.is_file() {
        return Ok(WorkspaceFileFingerprint::NotRegular);
    }
    let identity =
        brokk_bifrost_core::content_digest::open_file_identity(&std_file).map_err(|source| {
            WorkspaceDocumentError::ReadFile {
                path: relative_path.to_path_buf(),
                source,
            }
        })?;
    let mut hasher = Sha256::new();
    let mut remaining = max_bytes.saturating_add(1);
    let mut buffer = [0; 64 * 1024];
    let mut reader = &std_file;
    while remaining > 0 {
        let to_read = buffer.len().min(remaining as usize);
        let count = reader.read(&mut buffer[..to_read]).map_err(|source| {
            WorkspaceDocumentError::ReadFile {
                path: relative_path.to_path_buf(),
                source,
            }
        })?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        remaining -= count as u64;
    }
    Ok(WorkspaceFileFingerprint::Bytes {
        sha256: hasher.finalize().into(),
        identity,
    })
}

/// One opened workspace directory capability.
enum DocumentOwnership {
    Static(std::sync::Arc<brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths>),
    Live(std::sync::Arc<dyn crate::analyzer::Project>),
    /// The root is not a source tree, so nothing in it is refused as
    /// analyzer-owned.
    NotSource,
}

pub struct WorkspaceRoot {
    display_path: PathBuf,
    source: RootSource,
}

enum RootSource {
    Disk(DiskRoot),
    /// A tree-backed project. Members, metadata and listings come from the
    /// project, never from `display_path` on disk; a tree symlink is refused.
    Tree(std::sync::Arc<dyn crate::analyzer::Project>),
}

struct DiskRoot {
    ownership: DocumentOwnership,
    contained: brokk_bifrost_core::contained_read::ContainedRoot,
    directory: Dir,
}

impl DiskRoot {
    /// `None` for a root that is not a source tree.
    fn current_owned_paths(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths>> {
        match &self.ownership {
            DocumentOwnership::Static(owned) => Some(owned.clone()),
            DocumentOwnership::Live(project) => Some(project.analyzer_owned_paths()),
            DocumentOwnership::NotSource => None,
        }
    }
}

impl WorkspaceRoot {
    /// Refuse a path in the analyzer-owned namespace with its class, and a path
    /// whose links leave the workspace as an escape. Never opens the target.
    /// A tree-backed root classifies lexically: the tree has no links to follow.
    fn refuse_analyzer_owned(&self, relative_path: &Path) -> Result<(), WorkspaceDocumentError> {
        let disk = match &self.source {
            RootSource::Disk(disk) => disk,
            RootSource::Tree(project) => {
                return match project
                    .analyzer_owned_paths()
                    .classify(&project.root().join(relative_path))
                {
                    None => Ok(()),
                    Some(class) => Err(WorkspaceDocumentError::AnalyzerOwned {
                        path: relative_path.to_path_buf(),
                        class,
                    }),
                };
            }
        };
        let Some(owned_paths) = disk.current_owned_paths() else {
            return Ok(());
        };
        match owned_paths.live_path_class_in_root(&disk.contained, relative_path) {
            Ok(None) => Ok(()),
            Ok(Some(class)) => Err(WorkspaceDocumentError::AnalyzerOwned {
                path: relative_path.to_path_buf(),
                class,
            }),
            Err(source) if brokk_bifrost_core::contained_read::refusal(&source).is_some() => {
                Err(WorkspaceDocumentError::PathEscapesWorkspace {
                    path: relative_path.to_path_buf(),
                })
            }
            Err(source) => Err(classify_capability_open_error(
                relative_path.to_path_buf(),
                source,
            )),
        }
    }

    pub fn fingerprint_workspace_file(
        &self,
        relative_path: &Path,
        max_bytes: u64,
    ) -> Result<WorkspaceFileFingerprint, WorkspaceDocumentError> {
        let relative_path = validate_workspace_relative_path(relative_path)?;
        self.refuse_analyzer_owned(&relative_path)?;
        let disk = match &self.source {
            RootSource::Disk(disk) => disk,
            RootSource::Tree(project) => {
                use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
                return match project.path_kind(&relative_path) {
                    WorkspacePathKind::Absent => Ok(WorkspaceFileFingerprint::Absent),
                    WorkspacePathKind::Directory | WorkspacePathKind::Other => {
                        Ok(WorkspaceFileFingerprint::NotRegular)
                    }
                    WorkspacePathKind::Refused => Ok(WorkspaceFileFingerprint::Symlink),
                    WorkspacePathKind::File | WorkspacePathKind::Indeterminate => {
                        Err(WorkspaceDocumentError::NoDiskIdentity {
                            path: relative_path,
                        })
                    }
                };
            }
        };
        let mut options = OpenOptions::new();
        options.read(true).maybe_dir(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK);
        let file = match disk.directory.open_with(&relative_path, &options) {
            Ok(file) => file,
            Err(source) => {
                let error = classify_capability_open_error(relative_path.clone(), source);
                if error.is_not_found() {
                    return Ok(WorkspaceFileFingerprint::Absent);
                }
                return Err(error);
            }
        };
        fingerprint_opened_file(file, &relative_path, max_bytes)
    }
    /// Open `path` as the sole ambient filesystem authority used by this root.
    pub fn open(path: &Path) -> Result<Self, WorkspaceDocumentError> {
        Self::open_with_owned(
            path,
            DocumentOwnership::Static(std::sync::Arc::new(
                brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths::lexical_namespace(
                    path,
                ),
            )),
        )
    }

    /// Open the directory that holds installed rule packs. Its files are not
    /// workspace source, and Bifrost downloads packs into its own cache, so the
    /// analyzer-owned namespace does not apply. Every other check does: a
    /// document must stay beneath the root and be a regular UTF-8 file with an
    /// allowed extension and size. Never use this for a directory to analyze.
    pub fn open_installed_packs(path: &Path) -> Result<Self, WorkspaceDocumentError> {
        Self::open_with_owned(path, DocumentOwnership::NotSource)
    }

    /// Reuse the live project's configured namespace without parsing config
    /// while acquiring the document capability (packs parsing uses this API).
    pub fn open_for_project(
        project: std::sync::Arc<dyn crate::analyzer::Project>,
    ) -> Result<Self, WorkspaceDocumentError> {
        if project.host_external_context().is_some() {
            return Ok(Self {
                display_path: project.root().to_path_buf(),
                source: RootSource::Tree(project),
            });
        }
        Self::open_with_owned(project.root(), DocumentOwnership::Live(project.clone()))
    }

    fn open_with_owned(
        path: &Path,
        ownership: DocumentOwnership,
    ) -> Result<Self, WorkspaceDocumentError> {
        let directory = Dir::open_ambient_dir(path, ambient_authority()).map_err(|source| {
            WorkspaceDocumentError::OpenWorkspace {
                path: path.to_path_buf(),
                source,
            }
        })?;
        let metadata =
            directory
                .dir_metadata()
                .map_err(|source| WorkspaceDocumentError::ReadDirectory {
                    path: PathBuf::new(),
                    source,
                })?;
        if !metadata.is_dir() {
            return Err(WorkspaceDocumentError::NotDirectory {
                path: path.to_path_buf(),
            });
        }
        Ok(Self {
            display_path: path.to_path_buf(),
            source: RootSource::Disk(DiskRoot {
                ownership,
                contained: brokk_bifrost_core::contained_read::ContainedRoot::open(path).map_err(
                    |source| WorkspaceDocumentError::OpenWorkspace {
                        path: path.to_path_buf(),
                        source,
                    },
                )?,
                directory,
            }),
        })
    }

    /// The root directory itself, for documents that sit directly under it.
    pub fn root_directory(&self) -> Result<WorkspaceDirectory, WorkspaceDocumentError> {
        let disk = match &self.source {
            RootSource::Disk(disk) => disk,
            RootSource::Tree(project) => {
                return Ok(WorkspaceDirectory {
                    relative_path: PathBuf::new(),
                    source: DirectorySource::Tree(std::sync::Arc::clone(project)),
                });
            }
        };
        let directory =
            disk.directory
                .try_clone()
                .map_err(|source| WorkspaceDocumentError::ReadDirectory {
                    path: PathBuf::new(),
                    source,
                })?;
        Ok(WorkspaceDirectory {
            relative_path: PathBuf::new(),
            source: DirectorySource::Disk(directory),
        })
    }

    /// Open a workspace-relative directory without intentionally traversing a
    /// symlink. Each component is looked up directly from its parent handle,
    /// classified without following links, and atomically opened no-follow;
    /// resolving an explicit path never scans unrelated siblings.
    pub fn open_directory(
        &self,
        relative_path: &Path,
    ) -> Result<WorkspaceDirectory, WorkspaceDocumentError> {
        let relative_path = validate_workspace_relative_path(relative_path)?;
        let disk = match &self.source {
            RootSource::Disk(disk) => disk,
            RootSource::Tree(project) => {
                use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
                return match project.observe_directory(&relative_path) {
                    WorkspacePathKind::Directory => Ok(WorkspaceDirectory {
                        relative_path,
                        source: DirectorySource::Tree(std::sync::Arc::clone(project)),
                    }),
                    WorkspacePathKind::Absent => Err(WorkspaceDocumentError::OpenDirectory {
                        path: relative_path,
                        source: io::Error::from(io::ErrorKind::NotFound),
                    }),
                    WorkspacePathKind::Indeterminate => {
                        Err(WorkspaceDocumentError::OpenDirectory {
                            path: relative_path,
                            source: io::Error::other(
                                "the pinned tree cannot say whether it exists",
                            ),
                        })
                    }
                    WorkspacePathKind::Refused => Err(WorkspaceDocumentError::SymlinkNotAllowed {
                        path: relative_path,
                    }),
                    WorkspacePathKind::File | WorkspacePathKind::Other => {
                        Err(WorkspaceDocumentError::NotDirectory {
                            path: relative_path,
                        })
                    }
                };
            }
        };
        let mut directory =
            disk.directory
                .try_clone()
                .map_err(|source| WorkspaceDocumentError::ReadDirectory {
                    path: relative_path.clone(),
                    source,
                })?;
        let mut traversed = PathBuf::new();

        for component in relative_path.components() {
            let Component::Normal(name) = component else {
                unreachable!("workspace-relative path validation removes other components");
            };
            traversed.push(name);
            let metadata = directory.symlink_metadata(name).map_err(|source| {
                WorkspaceDocumentError::OpenDirectory {
                    path: traversed.clone(),
                    source,
                }
            })?;
            if metadata.file_type().is_symlink() {
                return Err(WorkspaceDocumentError::SymlinkNotAllowed {
                    path: traversed.clone(),
                });
            }
            if !metadata.is_dir() {
                return Err(WorkspaceDocumentError::NotDirectory {
                    path: traversed.clone(),
                });
            }
            directory = directory.open_dir_nofollow(name).map_err(|source| {
                WorkspaceDocumentError::OpenDirectory {
                    path: traversed.clone(),
                    source,
                }
            })?;
        }

        Ok(WorkspaceDirectory {
            relative_path,
            source: DirectorySource::Disk(directory),
        })
    }
}

impl fmt::Debug for WorkspaceRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkspaceRoot")
            .field("display_path", &self.display_path)
            .finish_non_exhaustive()
    }
}

/// UTF-8 source read from one regular file under a [`WorkspaceRoot`].
#[derive(Debug)]
pub struct WorkspaceDocument {
    relative_path: PathBuf,
    source: String,
}

impl WorkspaceDocument {
    pub fn relative_path(&self) -> &Path {
        &self.relative_path
    }

    pub fn source(&self) -> &str {
        &self.source
    }
}

/// Open, classify, bounded-read, and UTF-8-decode one workspace document.
///
/// Metadata and bytes are both read from the same open file handle. The path
/// is never canonicalized and reopened.
pub fn read_workspace_document(
    root: &WorkspaceRoot,
    relative_path: &Path,
    allowed_extensions: &[&str],
    max_bytes: u64,
) -> Result<WorkspaceDocument, WorkspaceDocumentError> {
    let relative_path = validate_workspace_relative_path(relative_path)?;
    validate_extension(&relative_path, allowed_extensions)?;
    open_workspace_document(root, relative_path, max_bytes)
}

/// Read an optional workspace document, treating only a missing file as absent.
pub fn read_optional_workspace_document(
    root: &WorkspaceRoot,
    relative_path: &Path,
    allowed_extensions: &[&str],
    max_bytes: u64,
) -> Result<Option<WorkspaceDocument>, WorkspaceDocumentError> {
    match read_workspace_document(root, relative_path, allowed_extensions, max_bytes) {
        Ok(document) => Ok(Some(document)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

/// What a tree-backed project says about one document path.
enum TreeMember {
    Present(WorkspaceDocument),
    Absent,
    /// The tree cannot say (the capture omitted the path).
    Indeterminate,
}

/// Read one document from a tree-backed project, bounded like a disk document.
/// A directory or other non-regular member and a tree symlink are refused.
fn read_tree_member(
    project: &dyn crate::analyzer::Project,
    relative_path: PathBuf,
    max_bytes: u64,
) -> Result<TreeMember, WorkspaceDocumentError> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;

    let (file, kind) = project.lookup_literal(&relative_path);
    match kind {
        WorkspacePathKind::File => {
            let file = file.expect("a File observation names the file");
            let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            // The bounded source read decides the size before any allocation of
            // the blob; only then are the raw bytes read, so a document that
            // fits is validated as strict UTF-8 exactly as a disk document is
            // and a malformed byte is never replaced.
            match project.read_source_limited(&file, limit) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(WorkspaceDocumentError::TooLarge {
                        path: relative_path,
                        bytes: None,
                        max_bytes,
                    });
                }
                Err(source) => {
                    return Err(WorkspaceDocumentError::ReadFile {
                        path: relative_path,
                        source,
                    });
                }
            }
            let snapshot = project.read_file_snapshot(&file).map_err(|source| {
                WorkspaceDocumentError::ReadFile {
                    path: relative_path.clone(),
                    source,
                }
            })?;
            let source = String::from_utf8(snapshot.bytes().to_vec()).map_err(|source| {
                WorkspaceDocumentError::InvalidUtf8 {
                    path: relative_path.clone(),
                    source,
                }
            })?;
            Ok(TreeMember::Present(WorkspaceDocument {
                relative_path,
                source,
            }))
        }
        WorkspacePathKind::Directory | WorkspacePathKind::Other => {
            Err(WorkspaceDocumentError::NotRegularFile {
                path: relative_path,
            })
        }
        WorkspacePathKind::Refused => Err(WorkspaceDocumentError::SymlinkNotAllowed {
            path: relative_path,
        }),
        WorkspacePathKind::Absent => Ok(TreeMember::Absent),
        WorkspacePathKind::Indeterminate => Ok(TreeMember::Indeterminate),
    }
}

/// The directory name that holds a workspace's Bifrost configuration documents.
const CONFIG_DIRECTORY_NAME: &str = ".bifrost";

/// Read one optional configuration document (`.bifrost/packs.json` and its
/// peers) for `project`.
///
/// A live-disk project (`host_external_context()` is `None`) reads the document
/// beneath `project.root()` exactly as [`read_optional_workspace_document`]
/// does. A tree-backed project never reads its synthetic root. It reads the
/// document from the tree when the tree holds a regular file there; when the
/// tree has no answer (`Absent`, or `Indeterminate` because the capture omitted
/// the path) it reads the host's copy: `host_config_dir/<name>` when the host
/// names a configuration directory and `relative_path` is under `.bifrost`,
/// otherwise `host_root/<relative_path>`. A host that does not allow a
/// workspace fallback (`HostExternalContext::for_committed_revision`) has no
/// document beyond the tree: an absent tree member answers `Ok(None)` without
/// reading any host path, so a synthetic root is never probed. A host with no
/// root and no configuration directory, or whose directory does not exist, has
/// no document, so the answer is `Ok(None)`. Every other host error propagates:
/// the answer is never `Ok(None)` when the host holds the document.
pub fn read_project_config_document(
    project: &dyn crate::analyzer::Project,
    relative_path: &Path,
    allowed_extensions: &[&str],
    max_bytes: u64,
) -> Result<Option<WorkspaceDocument>, WorkspaceDocumentError> {
    let relative_path = validate_workspace_relative_path(relative_path)?;
    validate_extension(&relative_path, allowed_extensions)?;
    let Some(host) = project.host_external_context() else {
        let root = WorkspaceRoot::open(project.root())?;
        return read_optional_workspace_document(
            &root,
            &relative_path,
            allowed_extensions,
            max_bytes,
        );
    };

    match read_tree_member(project, relative_path.clone(), max_bytes)? {
        TreeMember::Present(document) => return Ok(Some(document)),
        TreeMember::Absent | TreeMember::Indeterminate => {}
    }
    if !host.allows_host_workspace_fallback() {
        return Ok(None);
    }

    let (host_directory, host_relative) = match (&host.host_config_dir, &host.host_root) {
        (Some(config_dir), _) if relative_path.starts_with(CONFIG_DIRECTORY_NAME) => (
            config_dir.as_path(),
            relative_path
                .strip_prefix(CONFIG_DIRECTORY_NAME)
                .expect("starts_with was just checked")
                .to_path_buf(),
        ),
        (_, Some(host_root)) => (host_root.as_path(), relative_path.clone()),
        (_, None) => return Ok(None),
    };
    if host_relative.as_os_str().is_empty() {
        return Err(WorkspaceDocumentError::NotRegularFile {
            path: relative_path,
        });
    }
    let root = match WorkspaceRoot::open(host_directory) {
        Ok(root) => root,
        Err(WorkspaceDocumentError::OpenWorkspace { source, .. })
            if source.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    read_optional_workspace_document(&root, &host_relative, allowed_extensions, max_bytes)
}

/// Write the shared diagnostic used by workspace documents with this wording.
pub fn fmt_json_decode_error(
    formatter: &mut fmt::Formatter<'_>,
    document: &str,
    message: &str,
    line: usize,
    column: usize,
) -> fmt::Result {
    write!(
        formatter,
        "{document} document is not valid JSON at line {line} column {column}: {message}"
    )
}

/// Open, classify, bounded-read, and UTF-8-decode one workspace document whose
/// name carries no extension.
///
/// A conventional dotfile such as `.nvmrc` is entirely a file stem, so
/// [`read_workspace_document`]'s extension allow-list can never admit it. Path
/// validation, the opened-handle regular-file check, and the byte bound are the
/// same ones every other explicitly named document goes through.
pub fn read_workspace_document_without_extension(
    root: &WorkspaceRoot,
    relative_path: &Path,
    max_bytes: u64,
) -> Result<WorkspaceDocument, WorkspaceDocumentError> {
    let relative_path = validate_workspace_relative_path(relative_path)?;
    open_workspace_document(root, relative_path, max_bytes)
}

fn open_workspace_document(
    root: &WorkspaceRoot,
    relative_path: PathBuf,
    max_bytes: u64,
) -> Result<WorkspaceDocument, WorkspaceDocumentError> {
    root.refuse_analyzer_owned(&relative_path)?;
    let disk = match &root.source {
        RootSource::Disk(disk) => disk,
        RootSource::Tree(project) => {
            return match read_tree_member(project.as_ref(), relative_path.clone(), max_bytes)? {
                TreeMember::Present(document) => Ok(document),
                TreeMember::Absent => Err(WorkspaceDocumentError::OpenFile {
                    path: relative_path,
                    source: io::Error::from(io::ErrorKind::NotFound),
                }),
                TreeMember::Indeterminate => Err(WorkspaceDocumentError::OpenFile {
                    path: relative_path,
                    source: io::Error::other("the pinned tree cannot say whether it exists"),
                }),
            };
        }
    };
    // Explicit files preserve the existing query behavior of accepting an
    // in-workspace symlink. `cap-std` resolves it beneath the retained root and
    // rejects a target that would escape. Match-directory traversal uses the
    // classified entry API below and never follows symlinks. Nonblocking mode
    // prevents an explicitly named or concurrently substituted FIFO from
    // stalling before the opened-handle regular-file check. `maybe_dir` lets
    // Windows open a directory handle so the same check can reject it as a
    // non-regular file, matching platforms where directories open normally.
    let mut options = OpenOptions::new();
    options.read(true).maybe_dir(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = disk
        .directory
        .open_with(&relative_path, &options)
        .map_err(|source| classify_capability_open_error(relative_path.clone(), source))?;
    read_opened_workspace_document(file, relative_path, max_bytes)
}

fn classify_capability_open_error(path: PathBuf, source: io::Error) -> WorkspaceDocumentError {
    // cap-primitives exposes an escape attempt as a synthetic PermissionDenied
    // error without an OS code. Translate that dependency boundary once so
    // downstream query/policy loaders never classify human-readable prose.
    if source.kind() == io::ErrorKind::PermissionDenied
        && source.raw_os_error().is_none()
        && source.to_string() == "a path led outside of the filesystem"
    {
        WorkspaceDocumentError::PathEscapesWorkspace { path }
    } else {
        WorkspaceDocumentError::OpenFile { path, source }
    }
}

/// One already-open directory used for handle-relative traversal.
pub struct WorkspaceDirectory {
    relative_path: PathBuf,
    source: DirectorySource,
}

enum DirectorySource {
    Disk(Dir),
    Tree(std::sync::Arc<dyn crate::analyzer::Project>),
}

impl WorkspaceDirectory {
    /// Read one file by native filesystem lookup without listing siblings or
    /// following links. The caller must supply a single filename component.
    /// Only an absent name at lookup returns `None`. Like directory traversal,
    /// this does not apply workspace source ownership rules: an installed pack
    /// may live inside the analyzer's own download cache.
    pub fn read_document(
        &self,
        name: &str,
        allowed_extensions: &[&str],
        max_bytes: u64,
    ) -> Result<Option<WorkspaceDocument>, WorkspaceDocumentError> {
        assert_eq!(
            Path::new(name).file_name(),
            Some(std::ffi::OsStr::new(name))
        );
        let path = self.relative_path.join(name);
        validate_extension(&path, allowed_extensions)?;
        match &self.source {
            DirectorySource::Disk(directory) => {
                let Some(kind) =
                    classify_disk_entry(directory, name, &path, cap_std::fs::FileType::unknown())?
                else {
                    return Ok(None);
                };
                require_document_file(kind, &path)?;
                read_disk_document(path, max_bytes, |options| {
                    directory.open_with(name, options)
                })
                .map(Some)
            }
            DirectorySource::Tree(project) => {
                match read_tree_member(project.as_ref(), path.clone(), max_bytes)? {
                    TreeMember::Present(document) => Ok(Some(document)),
                    TreeMember::Absent => Ok(None),
                    TreeMember::Indeterminate => Err(WorkspaceDocumentError::OpenFile {
                        path,
                        source: io::Error::other("the pinned tree cannot say whether it exists"),
                    }),
                }
            }
        }
    }

    /// List immediate entries, debiting every observed entry from the shared
    /// traversal budget, including entries that vanish before classification.
    /// `None` means the directory contained an entry beyond the budget.
    pub fn entries_within_budget(
        &self,
        remaining: &mut usize,
    ) -> Result<Option<Vec<WorkspaceDirectoryEntry>>, WorkspaceDocumentError> {
        self.entries_within_budget_with(remaining, classify_disk_entry)
    }

    fn entries_within_budget_with(
        &self,
        remaining: &mut usize,
        mut classify: impl FnMut(
            &Dir,
            &str,
            &Path,
            cap_std::fs::FileType,
        )
            -> Result<Option<WorkspaceDirectoryEntryKind>, WorkspaceDocumentError>,
    ) -> Result<Option<Vec<WorkspaceDirectoryEntry>>, WorkspaceDocumentError> {
        let directory = match &self.source {
            DirectorySource::Disk(directory) => directory,
            DirectorySource::Tree(project) => {
                return self.tree_entries_within_budget(project, remaining);
            }
        };
        let mut result = Vec::new();
        let entries =
            directory
                .entries()
                .map_err(|source| WorkspaceDocumentError::ReadDirectory {
                    path: self.relative_path.clone(),
                    source,
                })?;
        for entry in entries {
            let entry = entry.map_err(|source| WorkspaceDocumentError::ReadDirectory {
                path: self.relative_path.clone(),
                source,
            })?;
            if *remaining == 0 {
                return Ok(None);
            }
            *remaining -= 1;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| WorkspaceDocumentError::NonUtf8Path {
                    path: self.relative_path.clone(),
                })?;
            let relative_path = self.relative_path.join(name);
            let file_type =
                entry
                    .file_type()
                    .map_err(|source| WorkspaceDocumentError::ReadDirectoryEntry {
                        path: relative_path.clone(),
                        source,
                    })?;
            let Some(kind) = classify(directory, name, &relative_path, file_type)? else {
                continue;
            };
            result.push(WorkspaceDirectoryEntry {
                relative_path,
                entry: EntrySource::Disk(Box::new(entry)),
                kind,
            });
        }
        result.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        Ok(Some(result))
    }

    /// The tree's immediate members, classified without following links.
    fn tree_entries_within_budget(
        &self,
        project: &std::sync::Arc<dyn crate::analyzer::Project>,
        remaining: &mut usize,
    ) -> Result<Option<Vec<WorkspaceDirectoryEntry>>, WorkspaceDocumentError> {
        use brokk_bifrost_core::analyzer::project::DirectoryEntryKind;
        let entries = project
            .directory_entries(&self.relative_path)
            .map_err(|source| WorkspaceDocumentError::ReadDirectory {
                path: self.relative_path.clone(),
                source,
            })?;
        if entries.len() > *remaining {
            *remaining = 0;
            return Ok(None);
        }
        *remaining -= entries.len();
        // The project's listing is ordered by path.
        Ok(Some(
            entries
                .into_iter()
                .map(|(entry, kind)| {
                    let relative_path = entry.rel_path().to_path_buf();
                    let kind = match kind {
                        DirectoryEntryKind::File => WorkspaceDirectoryEntryKind::File,
                        DirectoryEntryKind::Directory => WorkspaceDirectoryEntryKind::Directory,
                        DirectoryEntryKind::Symlink => WorkspaceDirectoryEntryKind::Symlink,
                        DirectoryEntryKind::Gitlink
                        | DirectoryEntryKind::Other
                        | DirectoryEntryKind::Unknown => WorkspaceDirectoryEntryKind::Other,
                    };
                    WorkspaceDirectoryEntry {
                        relative_path,
                        entry: EntrySource::Tree(std::sync::Arc::clone(project)),
                        kind,
                    }
                })
                .collect(),
        ))
    }
}

fn entry_kind(file_type: cap_std::fs::FileType) -> WorkspaceDirectoryEntryKind {
    if file_type.is_symlink() {
        WorkspaceDirectoryEntryKind::Symlink
    } else if file_type.is_file() {
        WorkspaceDirectoryEntryKind::File
    } else if file_type.is_dir() {
        WorkspaceDirectoryEntryKind::Directory
    } else {
        WorkspaceDirectoryEntryKind::Other
    }
}

fn classify_disk_entry(
    directory: &Dir,
    name: &str,
    relative_path: &Path,
    file_type: cap_std::fs::FileType,
) -> Result<Option<WorkspaceDirectoryEntryKind>, WorkspaceDocumentError> {
    if file_type != cap_std::fs::FileType::unknown() {
        return Ok(Some(entry_kind(file_type)));
    }
    // cap-std may report an unknown dirent type without doing lstat. Resolve
    // it without following links and relative to the retained directory.
    let metadata = match directory.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(WorkspaceDocumentError::ReadDirectoryEntry {
                path: relative_path.to_path_buf(),
                source,
            });
        }
    };
    Ok(Some(entry_kind(metadata.file_type())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceDirectoryEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// A classified entry tied to the opened parent directory used to enumerate it.
pub struct WorkspaceDirectoryEntry {
    relative_path: PathBuf,
    entry: EntrySource,
    kind: WorkspaceDirectoryEntryKind,
}

enum EntrySource {
    // `cap_std::fs::DirEntry` is at least 600 bytes on Windows, while the
    // pointer-sized `Tree` variant makes the difference trip
    // `clippy::large_enum_variant` there. Box it to keep the enum small on
    // every platform without changing how entries are opened.
    Disk(Box<cap_std::fs::DirEntry>),
    Tree(std::sync::Arc<dyn crate::analyzer::Project>),
}

impl WorkspaceDirectoryEntry {
    pub fn fingerprint_file_nofollow(
        self,
        max_bytes: u64,
    ) -> Result<WorkspaceFileFingerprint, WorkspaceDocumentError> {
        match self.kind {
            WorkspaceDirectoryEntryKind::Symlink => return Ok(WorkspaceFileFingerprint::Symlink),
            WorkspaceDirectoryEntryKind::Directory | WorkspaceDirectoryEntryKind::Other => {
                return Ok(WorkspaceFileFingerprint::NotRegular);
            }
            WorkspaceDirectoryEntryKind::File => (),
        }
        let EntrySource::Disk(entry) = &self.entry else {
            return Err(WorkspaceDocumentError::NoDiskIdentity {
                path: self.relative_path,
            });
        };
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK);
        let file = match entry.open_with(&options) {
            Ok(file) => file,
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(WorkspaceFileFingerprint::Absent);
            }
            #[cfg(unix)]
            Err(source) if source.raw_os_error() == Some(libc::ELOOP) => {
                return Ok(WorkspaceFileFingerprint::Symlink);
            }
            Err(source) => {
                return Err(WorkspaceDocumentError::OpenFile {
                    path: self.relative_path,
                    source,
                });
            }
        };
        fingerprint_opened_file(file, &self.relative_path, max_bytes)
    }
    pub fn relative_path(&self) -> &Path {
        &self.relative_path
    }

    pub const fn kind(&self) -> WorkspaceDirectoryEntryKind {
        self.kind
    }

    pub fn open_directory(self) -> Result<WorkspaceDirectory, WorkspaceDocumentError> {
        if self.kind == WorkspaceDirectoryEntryKind::Symlink {
            return Err(WorkspaceDocumentError::SymlinkNotAllowed {
                path: self.relative_path,
            });
        }
        if self.kind != WorkspaceDirectoryEntryKind::Directory {
            return Err(WorkspaceDocumentError::NotDirectory {
                path: self.relative_path,
            });
        }
        let source = match &self.entry {
            EntrySource::Disk(entry) => DirectorySource::Disk(open_directory_entry_nofollow(
                entry,
                self.relative_path.clone(),
            )?),
            EntrySource::Tree(project) => DirectorySource::Tree(std::sync::Arc::clone(project)),
        };
        Ok(WorkspaceDirectory {
            relative_path: self.relative_path,
            source,
        })
    }

    pub fn read_document(
        self,
        allowed_extensions: &[&str],
        max_bytes: u64,
    ) -> Result<WorkspaceDocument, WorkspaceDocumentError> {
        validate_extension(&self.relative_path, allowed_extensions)?;
        require_document_file(self.kind, &self.relative_path)?;
        let entry = match &self.entry {
            EntrySource::Disk(entry) => entry,
            EntrySource::Tree(project) => {
                return match read_tree_member(
                    project.as_ref(),
                    self.relative_path.clone(),
                    max_bytes,
                )? {
                    TreeMember::Present(document) => Ok(document),
                    TreeMember::Absent | TreeMember::Indeterminate => {
                        Err(WorkspaceDocumentError::NotRegularFile {
                            path: self.relative_path,
                        })
                    }
                };
            }
        };
        read_disk_document(self.relative_path, max_bytes, |options| {
            entry.open_with(options)
        })
    }
}

fn require_document_file(
    kind: WorkspaceDirectoryEntryKind,
    path: &Path,
) -> Result<(), WorkspaceDocumentError> {
    match kind {
        WorkspaceDirectoryEntryKind::File => Ok(()),
        WorkspaceDirectoryEntryKind::Symlink => Err(WorkspaceDocumentError::SymlinkNotAllowed {
            path: path.to_path_buf(),
        }),
        WorkspaceDirectoryEntryKind::Directory | WorkspaceDirectoryEntryKind::Other => {
            Err(WorkspaceDocumentError::NotRegularFile {
                path: path.to_path_buf(),
            })
        }
    }
}

fn read_disk_document(
    path: PathBuf,
    max_bytes: u64,
    open: impl FnOnce(&OpenOptions) -> io::Result<File>,
) -> Result<WorkspaceDocument, WorkspaceDocumentError> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    // Refuse a replacement link and avoid blocking if a FIFO replaces the
    // file before the opened-handle regular-file check.
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = open(&options).map_err(|source| WorkspaceDocumentError::OpenFile {
        path: path.clone(),
        source,
    })?;
    read_opened_workspace_document(file, path, max_bytes)
}

/// Atomically refuse a symlink in the final directory-entry component, then
/// classify the object through the opened handle. This closes the
/// classify-then-open race inherent in `DirEntry::file_type` followed by the
/// default symlink-following `open_dir` operation.
fn open_directory_entry_nofollow(
    entry: &DirEntry,
    relative_path: PathBuf,
) -> Result<Dir, WorkspaceDocumentError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .follow(FollowSymlinks::No)
        .maybe_dir(true);
    // On Unix, require the kernel to open a directory rather than opening an
    // attacker-substituted FIFO/device and classifying it only afterwards.
    #[cfg(unix)]
    options.custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK);
    let file =
        entry
            .open_with(&options)
            .map_err(|source| WorkspaceDocumentError::OpenDirectory {
                path: relative_path.clone(),
                source,
            })?;
    let metadata =
        file.metadata()
            .map_err(|source| WorkspaceDocumentError::ReadDirectoryEntry {
                path: relative_path.clone(),
                source,
            })?;
    if !metadata.is_dir() {
        return Err(WorkspaceDocumentError::NotDirectory {
            path: relative_path,
        });
    }
    Ok(Dir::from_std_file(file.into_std()))
}

fn read_opened_workspace_document(
    file: File,
    relative_path: PathBuf,
    max_bytes: u64,
) -> Result<WorkspaceDocument, WorkspaceDocumentError> {
    let metadata = file
        .metadata()
        .map_err(|source| WorkspaceDocumentError::ReadFileMetadata {
            path: relative_path.clone(),
            source,
        })?;
    if !metadata.is_file() {
        return Err(WorkspaceDocumentError::NotRegularFile {
            path: relative_path,
        });
    }
    if metadata.len() > max_bytes {
        return Err(WorkspaceDocumentError::TooLarge {
            path: relative_path,
            bytes: Some(metadata.len()),
            max_bytes,
        });
    }

    let mut bytes = Vec::with_capacity(metadata.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| WorkspaceDocumentError::ReadFile {
            path: relative_path.clone(),
            source,
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(WorkspaceDocumentError::TooLarge {
            path: relative_path,
            bytes: None,
            max_bytes,
        });
    }
    let source =
        String::from_utf8(bytes).map_err(|source| WorkspaceDocumentError::InvalidUtf8 {
            path: relative_path.clone(),
            source,
        })?;
    Ok(WorkspaceDocument {
        relative_path,
        source,
    })
}

#[doc(hidden)]
pub fn validate_workspace_relative_path(
    relative_path: &Path,
) -> Result<PathBuf, WorkspaceDocumentError> {
    if relative_path.as_os_str().is_empty() {
        return Err(WorkspaceDocumentError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: WorkspacePathError::Empty,
        });
    }
    if let Some(raw) = relative_path.to_str()
        && has_portable_windows_path_prefix(raw)
    {
        return Err(WorkspaceDocumentError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: WorkspacePathError::AbsoluteOrPrefixed,
        });
    }

    let mut normalized = PathBuf::new();
    for component in relative_path.components() {
        match component {
            Component::Normal(component) => normalized.push(component),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(WorkspaceDocumentError::InvalidPath {
                    path: relative_path.to_path_buf(),
                    reason: WorkspacePathError::ParentComponent,
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceDocumentError::InvalidPath {
                    path: relative_path.to_path_buf(),
                    reason: WorkspacePathError::AbsoluteOrPrefixed,
                });
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(WorkspaceDocumentError::InvalidPath {
            path: relative_path.to_path_buf(),
            reason: WorkspacePathError::Empty,
        });
    }
    Ok(normalized)
}

pub use crate::analyzer::semantic::workspace_document::has_portable_windows_path_prefix;

fn validate_extension(
    relative_path: &Path,
    allowed_extensions: &[&str],
) -> Result<(), WorkspaceDocumentError> {
    let observed = relative_path
        .extension()
        .and_then(|extension| extension.to_str());
    if observed.is_some_and(|extension| allowed_extensions.contains(&extension)) {
        return Ok(());
    }
    Err(WorkspaceDocumentError::UnsupportedExtension {
        path: relative_path.to_path_buf(),
        observed: observed.map(str::to_owned),
        allowed: allowed_extensions
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspacePathError {
    Empty,
    AbsoluteOrPrefixed,
    ParentComponent,
}

impl fmt::Display for WorkspacePathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "path must not be empty",
            Self::AbsoluteOrPrefixed => "path must be workspace-relative",
            Self::ParentComponent => "path must not contain a parent component",
        })
    }
}

#[derive(Debug)]
pub enum WorkspaceDocumentError {
    OpenWorkspace {
        path: PathBuf,
        source: io::Error,
    },
    InvalidPath {
        path: PathBuf,
        reason: WorkspacePathError,
    },
    NonUtf8Path {
        path: PathBuf,
    },
    UnsupportedExtension {
        path: PathBuf,
        observed: Option<String>,
        allowed: Vec<String>,
    },
    OpenFile {
        path: PathBuf,
        source: io::Error,
    },
    PathEscapesWorkspace {
        path: PathBuf,
    },
    /// The path is in the analyzer-owned namespace (git metadata, generated
    /// state or a store file), whether or not it exists.
    AnalyzerOwned {
        path: PathBuf,
        class: brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPathClass,
    },
    ReadFileMetadata {
        path: PathBuf,
        source: io::Error,
    },
    NotRegularFile {
        path: PathBuf,
    },
    TooLarge {
        path: PathBuf,
        bytes: Option<u64>,
        max_bytes: u64,
    },
    ReadFile {
        path: PathBuf,
        source: io::Error,
    },
    InvalidUtf8 {
        path: PathBuf,
        source: std::string::FromUtf8Error,
    },
    OpenDirectory {
        path: PathBuf,
        source: io::Error,
    },
    ReadDirectory {
        path: PathBuf,
        source: io::Error,
    },
    ReadDirectoryEntry {
        path: PathBuf,
        source: io::Error,
    },
    NotDirectory {
        path: PathBuf,
    },
    SymlinkNotAllowed {
        path: PathBuf,
    },
    /// The root is a pinned tree, which has no on-disk file identity to
    /// fingerprint.
    NoDiskIdentity {
        path: PathBuf,
    },
}

impl WorkspaceDocumentError {
    /// Whether opening the requested workspace-relative file failed because it is absent.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::OpenFile { source, .. } if source.kind() == io::ErrorKind::NotFound
        )
    }

    pub fn path(&self) -> &Path {
        match self {
            Self::OpenWorkspace { path, .. }
            | Self::InvalidPath { path, .. }
            | Self::NonUtf8Path { path }
            | Self::UnsupportedExtension { path, .. }
            | Self::OpenFile { path, .. }
            | Self::PathEscapesWorkspace { path }
            | Self::AnalyzerOwned { path, .. }
            | Self::ReadFileMetadata { path, .. }
            | Self::NotRegularFile { path }
            | Self::TooLarge { path, .. }
            | Self::ReadFile { path, .. }
            | Self::InvalidUtf8 { path, .. }
            | Self::OpenDirectory { path, .. }
            | Self::ReadDirectory { path, .. }
            | Self::ReadDirectoryEntry { path, .. }
            | Self::NotDirectory { path }
            | Self::SymlinkNotAllowed { path }
            | Self::NoDiskIdentity { path } => path,
        }
    }
}

impl fmt::Display for WorkspaceDocumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenWorkspace { path, source } => {
                write!(
                    formatter,
                    "failed to open workspace `{}`: {source}",
                    path.display()
                )
            }
            Self::InvalidPath { path, reason } => {
                write!(
                    formatter,
                    "invalid workspace path `{}`: {reason}",
                    path.display()
                )
            }
            Self::NonUtf8Path { path } => write!(
                formatter,
                "workspace path under `{}` is not valid UTF-8",
                path.display()
            ),
            Self::UnsupportedExtension {
                path,
                observed,
                allowed,
            } => {
                let observed = observed
                    .as_deref()
                    .map_or_else(|| "<none>".to_string(), |value| format!(".{value}"));
                let allowed = allowed
                    .iter()
                    .map(|value| format!(".{value}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(
                    formatter,
                    "unsupported extension `{observed}` for `{}`; expected {allowed}",
                    path.display()
                )
            }
            Self::OpenFile { path, source } => {
                write!(formatter, "failed to open `{}`: {source}", path.display())
            }
            Self::PathEscapesWorkspace { path } => write!(
                formatter,
                "path `{}` resolves outside the workspace capability",
                path.display()
            ),
            Self::AnalyzerOwned { path, class } => write!(
                formatter,
                "`{}` is analyzer-owned ({class}); it is not workspace source",
                path.display()
            ),
            Self::ReadFileMetadata { path, source } => write!(
                formatter,
                "failed to read metadata for `{}`: {source}",
                path.display()
            ),
            Self::NotRegularFile { path } => {
                write!(formatter, "`{}` must be a regular file", path.display())
            }
            Self::TooLarge {
                path,
                bytes,
                max_bytes,
            } => match bytes {
                Some(bytes) => write!(
                    formatter,
                    "`{}` is too large: {bytes} bytes exceeds {max_bytes}",
                    path.display()
                ),
                None => write!(
                    formatter,
                    "`{}` is too large: more than {max_bytes} bytes",
                    path.display()
                ),
            },
            Self::ReadFile { path, source } => {
                write!(formatter, "failed to read `{}`: {source}", path.display())
            }
            Self::InvalidUtf8 { path, source } => write!(
                formatter,
                "`{}` must contain valid UTF-8: {source}",
                path.display()
            ),
            Self::OpenDirectory { path, source } => write!(
                formatter,
                "failed to open directory `{}`: {source}",
                path.display()
            ),
            Self::ReadDirectory { path, source } => write!(
                formatter,
                "failed to read directory `{}`: {source}",
                path.display()
            ),
            Self::ReadDirectoryEntry { path, source } => write!(
                formatter,
                "failed to inspect directory entry `{}`: {source}",
                path.display()
            ),
            Self::NotDirectory { path } => {
                write!(formatter, "`{}` must be a directory", path.display())
            }
            Self::SymlinkNotAllowed { path } => write!(
                formatter,
                "symbolic links are not allowed in directory traversal: `{}`",
                path.display()
            ),
            Self::NoDiskIdentity { path } => write!(
                formatter,
                "`{}` is a member of a pinned tree and has no on-disk file identity to fingerprint",
                path.display()
            ),
        }
    }
}

impl std::error::Error for WorkspaceDocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OpenWorkspace { source, .. }
            | Self::OpenFile { source, .. }
            | Self::ReadFileMetadata { source, .. }
            | Self::ReadFile { source, .. }
            | Self::OpenDirectory { source, .. }
            | Self::ReadDirectory { source, .. }
            | Self::ReadDirectoryEntry { source, .. } => Some(source),
            Self::InvalidUtf8 { source, .. } => Some(source),
            Self::InvalidPath { .. }
            | Self::NonUtf8Path { .. }
            | Self::UnsupportedExtension { .. }
            | Self::PathEscapesWorkspace { .. }
            | Self::AnalyzerOwned { .. }
            | Self::NotRegularFile { .. }
            | Self::TooLarge { .. }
            | Self::NotDirectory { .. }
            | Self::SymlinkNotAllowed { .. }
            | Self::NoDiskIdentity { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14410: an analyzer-owned document was indistinguishable from a permission error"
    )]
    fn analyzer_owned_documents_report_their_class_whether_or_not_they_exist() {
        use brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPathClass as Class;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap();
        std::fs::create_dir_all(path.join(".git")).unwrap();
        std::fs::write(path.join(".git/config.json"), "{}").unwrap();
        std::fs::create_dir_all(path.join(".bifrost")).unwrap();
        std::fs::write(path.join(".bifrost/bifrost_cache.db"), "").unwrap();
        std::fs::write(path.join("plain.json"), "{}").unwrap();
        let root = WorkspaceRoot::open(&path).unwrap();
        for (relative, class) in [
            (".git/config.json", Class::GitMetadata),
            (".bifrost/cache/never-created.json", Class::GeneratedState),
            (".bifrost/bifrost_cache.db", Class::StoreFile),
        ] {
            let error = read_workspace_document(&root, Path::new(relative), &["json", "db"], 1024)
                .unwrap_err();
            assert!(
                matches!(&error, WorkspaceDocumentError::AnalyzerOwned { class: found, .. } if *found == class),
                "{relative}: {error:?}"
            );
            assert!(!error.is_not_found(), "{relative}");
            assert_eq!(error.path(), Path::new(relative));
            assert!(error.to_string().contains(class.as_str()), "{error}");
            let error = root
                .fingerprint_workspace_file(Path::new(relative), 1024)
                .unwrap_err();
            assert!(
                matches!(&error, WorkspaceDocumentError::AnalyzerOwned { class: found, .. } if *found == class),
                "{relative}: {error:?}"
            );
        }
        assert!(read_workspace_document(&root, Path::new("plain.json"), &["json"], 1024).is_ok());
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: retained documents must use live ownership and held-root resolution"
    )]
    fn retained_document_ownership_and_root_handle() {
        use crate::analyzer::Project;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("workspace");
        for directory in ["cat_a", "cat_b", ".bifrost/cache"] {
            std::fs::create_dir_all(path.join(directory)).unwrap();
            std::fs::write(path.join(directory).join("doc.json"), "{}").unwrap();
        }
        std::os::unix::fs::symlink(".bifrost/cache/doc.json", path.join("alias.json")).unwrap();
        let project: std::sync::Arc<dyn Project> = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(&path).unwrap(),
        );
        project.configure_generated_directories(&[path.join("cat_a")]);
        let root = WorkspaceRoot::open_for_project(project.clone()).unwrap();
        for (old, new) in [("cat_a", "cat_b"), ("cat_b", "cat_a")] {
            assert!(
                read_workspace_document(&root, &Path::new(old).join("doc.json"), &["json"], 1024)
                    .is_err()
            );
            assert!(
                root.fingerprint_workspace_file(&Path::new(old).join("doc.json"), 1024)
                    .is_err()
            );
            assert!(
                read_workspace_document(&root, &Path::new(new).join("doc.json"), &["json"], 1024)
                    .is_ok()
            );
            assert!(
                root.fingerprint_workspace_file(&Path::new(new).join("doc.json"), 1024)
                    .is_ok()
            );
            project.configure_generated_directories(&[path.join("cat_b")]);
        }
        std::fs::rename(&path, temp.path().join("held")).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("alias.json"), "{}").unwrap();
        assert!(read_workspace_document(&root, Path::new("alias.json"), &["json"], 1024).is_err());
        assert!(
            root.fingerprint_workspace_file(Path::new("alias.json"), 1024)
                .is_err()
        );
    }

    #[cfg(unix)]
    use crate::test_support::create_fifo;
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(unix)]
    use std::sync::mpsc;
    #[cfg(unix)]
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    impl WorkspaceDirectory {
        fn entries_up_to(
            &self,
            mut maximum: usize,
        ) -> Result<Option<Vec<WorkspaceDirectoryEntry>>, WorkspaceDocumentError> {
            self.entries_within_budget(&mut maximum)
        }
    }

    #[cfg(unix)]
    #[test]
    fn named_document_distinguishes_absence_from_a_dangling_link_and_fifo() {
        let workspace = TempDir::new().unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.root_directory().unwrap();
        let read = || directory.read_document("models.json", &["json"], 64);
        assert!(read().unwrap().is_none());
        let path = workspace.path().join("models.json");
        symlink("absent.json", &path).unwrap();
        assert!(matches!(
            read(),
            Err(WorkspaceDocumentError::SymlinkNotAllowed { .. })
        ));
        fs::remove_file(&path).unwrap();
        create_fifo(&path);
        assert!(matches!(
            assert_fifo_operations_return_promptly(vec![path], read),
            Err(WorkspaceDocumentError::NotRegularFile { .. })
        ));
    }

    fn unknown_entry(directory: &WorkspaceDirectory, name: &str) -> WorkspaceDirectoryEntry {
        let mut remaining = usize::MAX;
        directory
            .entries_within_budget_with(&mut remaining, |disk, name, path, _| {
                classify_disk_entry(disk, name, path, cap_std::fs::FileType::unknown())
            })
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|entry| entry.relative_path() == Path::new(name))
            .unwrap()
    }

    #[cfg(unix)]
    fn assert_fifo_operations_return_promptly<T>(
        fifo_paths: Vec<PathBuf>,
        operation: impl FnOnce() -> T,
    ) -> T {
        let (done_tx, done_rx) = mpsc::channel();
        let fallback = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            let guards = fifo_paths
                .into_iter()
                .map(|path| {
                    fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(path)
                        .unwrap()
                })
                .collect::<Vec<_>>();
            done_rx.recv().unwrap();
            drop(guards);
        });

        let started = Instant::now();
        let result = operation();
        let elapsed = started.elapsed();
        done_tx.send(()).unwrap();
        fallback.join().unwrap();
        assert!(
            elapsed < Duration::from_secs(1),
            "special-file open blocked for {elapsed:?}"
        );
        result
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: workspace documents must refuse configured catalogs before opening targets"
    )]
    fn documents_refuse_catalogs_and_aliases_preserve_configuration() {
        use crate::analyzer::Project;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        std::fs::create_dir_all(path.join(".bifrost/policies")).unwrap();
        std::fs::create_dir(path.join("catalog")).unwrap();
        for relative in [
            "normal.rql",
            "normal.json",
            "catalog/private.rql",
            ".bifrost/policies/rule.rqlp",
            ".bifrost/packs.json",
        ] {
            std::fs::write(path.join(relative), "{}").unwrap();
        }
        std::os::unix::fs::symlink("catalog/private.rql", path.join("alias.rql")).unwrap();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(path).unwrap();
        project.configure_generated_directories(&[path.join("catalog")]);
        let project: std::sync::Arc<dyn Project> = std::sync::Arc::new(project);
        let root = WorkspaceRoot::open_for_project(project.clone()).unwrap();
        for relative in ["catalog/private.rql", "alias.rql"] {
            assert!(read_workspace_document(&root, Path::new(relative), &["rql"], 1024).is_err());
        }
        for relative in [
            "normal.rql",
            "normal.json",
            ".bifrost/policies/rule.rqlp",
            ".bifrost/packs.json",
        ] {
            assert!(
                read_workspace_document(&root, Path::new(relative), &["rql", "json", "rqlp"], 1024)
                    .is_ok()
            );
        }
        // Packs loading acquires raw lexical authority, avoiding a recursion
        // through the catalog whose location that document itself configures.
        project.configure_generated_directories(&[path.join(".bifrost")]);
        let raw = WorkspaceRoot::open(path).unwrap();
        assert!(
            read_workspace_document(&raw, Path::new(".bifrost/packs.json"), &["json"], 1024)
                .is_ok()
        );
    }

    #[test]
    fn bounded_read_preserves_unicode_paths_and_source() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("politiques-données")).unwrap();
        let source = "(policy :name \"Données privées π\")";
        fs::write(temp.path().join("politiques-données/entrée.rqlp"), source).unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();

        let document = read_workspace_document(
            &root,
            Path::new("politiques-données/entrée.rqlp"),
            &["rqlp"],
            128,
        )
        .unwrap();

        assert_eq!(
            document.relative_path(),
            Path::new("politiques-données/entrée.rqlp")
        );
        assert_eq!(document.source(), source);
    }

    #[test]
    fn bounded_workspace_reads_accept_exact_limits_and_reject_overflow() {
        let workspace = TempDir::new().unwrap();
        fs::create_dir(workspace.path().join("données")).unwrap();
        fs::write(workspace.path().join("données/entrée.rql"), "π").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();

        let exact =
            read_workspace_document(&root, Path::new("données/entrée.rql"), &["rql"], 2).unwrap();
        assert_eq!(exact.source(), "π");
        assert!(matches!(
            read_workspace_document(&root, Path::new("données/entrée.rql"), &["rql"], 1,),
            Err(WorkspaceDocumentError::TooLarge { bytes: Some(2), .. })
        ));

        let models = workspace.path().join("models");
        fs::create_dir(&models).unwrap();
        for name in ["a.rql", "b.rql", "c.rql", "d.rql"] {
            fs::write(models.join(name), "x").unwrap();
        }
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.open_directory(Path::new("models")).unwrap();
        assert!(directory.entries_up_to(0).unwrap().is_none());
        assert!(directory.entries_up_to(3).unwrap().is_none());
        assert_eq!(directory.entries_up_to(4).unwrap().unwrap().len(), 4);
    }

    #[test]
    #[hardwon("#14964: unknown directory entry types require no-follow metadata")]
    fn unknown_entry_type_uses_handle_relative_metadata() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("query.rql"), "(rule)").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.root_directory().unwrap();
        let DirectorySource::Disk(disk) = &directory.source else {
            panic!("filesystem root must have a disk directory");
        };

        // Force the same path taken when cap-std reports an unknown dirent,
        // regardless of the test filesystem's d_type support.
        let file = unknown_entry(&directory, "query.rql");
        assert_eq!(file.kind(), WorkspaceDirectoryEntryKind::File);
        assert_eq!(file.read_document(&["rql"], 64).unwrap().source(), "(rule)");
        let known_type = disk.symlink_metadata("query.rql").unwrap().file_type();
        assert_eq!(
            classify_disk_entry(disk, "missing", Path::new("missing"), known_type).unwrap(),
            Some(WorkspaceDirectoryEntryKind::File)
        );
        let nested = unknown_entry(&directory, "nested");
        assert_eq!(nested.kind(), WorkspaceDirectoryEntryKind::Directory);
        assert!(nested.open_directory().is_ok());
        assert_eq!(
            classify_disk_entry(
                disk,
                "missing",
                Path::new("missing"),
                cap_std::fs::FileType::unknown()
            )
            .unwrap(),
            None
        );

        let file = directory
            .entries_up_to(2)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|entry| entry.relative_path() == Path::new("query.rql"))
            .unwrap();
        assert_eq!(file.kind(), WorkspaceDirectoryEntryKind::File);
        assert_eq!(file.read_document(&["rql"], 64).unwrap().source(), "(rule)");
    }

    #[test]
    #[hardwon("#14964: vanished unknown dirents must not abort or bypass the entry budget")]
    fn vanished_unknown_entry_is_skipped_and_counts_toward_budget() {
        let workspace = TempDir::new().unwrap();
        for name in ["one.rql", "two.rql", "three.rql"] {
            fs::write(workspace.path().join(name), "(rule)").unwrap();
        }
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.root_directory().unwrap();
        let enumerate = |maximum| {
            let mut first = true;
            let mut remaining = maximum;
            directory.entries_within_budget_with(&mut remaining, |disk, name, path, file_type| {
                if first {
                    first = false;
                    // Deterministically model a dirent disappearing between
                    // readdir and the unknown-type metadata lookup.
                    classify_disk_entry(
                        disk,
                        "vanished.rql",
                        path,
                        cap_std::fs::FileType::unknown(),
                    )
                } else {
                    classify_disk_entry(disk, name, path, file_type)
                }
            })
        };
        assert!(enumerate(2).unwrap().is_none());
        let entries = enumerate(3).unwrap().unwrap();
        assert_eq!(entries.len(), 2);
        for entry in entries {
            assert_eq!(
                entry.read_document(&["rql"], 64).unwrap().source(),
                "(rule)"
            );
        }
        let mut remaining = 3;
        assert!(matches!(
            directory.entries_within_budget_with(&mut remaining, |_, _, path, _| {
                Err(WorkspaceDocumentError::ReadDirectoryEntry {
                    path: path.to_path_buf(),
                    source: io::Error::from(io::ErrorKind::PermissionDenied),
                })
            }),
            Err(WorkspaceDocumentError::ReadDirectoryEntry { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    #[hardwon("#14964: vanished dirents must consume the traversal-wide budget")]
    fn vanished_entry_consumes_budget_across_directory_listings() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("vanishing.rql"), "(rule)").unwrap();
        fs::create_dir(workspace.path().join("nested")).unwrap();
        fs::write(workspace.path().join("nested/child.rql"), "(child)").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.root_directory().unwrap();
        for (initial, child_fits) in [(2, false), (3, true)] {
            let mut remaining = initial;
            let entries = directory
                .entries_within_budget_with(&mut remaining, |disk, name, path, file_type| {
                    if name == "vanishing.rql" {
                        classify_disk_entry(
                            disk,
                            "already-vanished.rql",
                            path,
                            cap_std::fs::FileType::unknown(),
                        )
                    } else {
                        classify_disk_entry(disk, name, path, file_type)
                    }
                })
                .unwrap()
                .unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(remaining, initial - 2);
            let child = entries
                .into_iter()
                .next()
                .unwrap()
                .open_directory()
                .unwrap();
            let entries = child.entries_within_budget(&mut remaining).unwrap();
            assert_eq!(entries.is_some(), child_fits);
            if let Some(entries) = entries {
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    entries
                        .into_iter()
                        .next()
                        .unwrap()
                        .read_document(&["rql"], 64)
                        .unwrap()
                        .source(),
                    "(child)"
                );
            }
            assert_eq!(remaining, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14964: unknown symlinks and special files must not be followed")]
    fn unknown_entry_type_refuses_links_and_special_files() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("query.rql"), "(rule)").unwrap();
        symlink("query.rql", workspace.path().join("link.rql")).unwrap();
        symlink("missing.rql", workspace.path().join("broken.rql")).unwrap();
        create_fifo(&workspace.path().join("fifo.rql"));
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.root_directory().unwrap();
        let DirectorySource::Disk(disk) = &directory.source else {
            panic!("filesystem root must have a disk directory");
        };
        for name in ["link.rql", "broken.rql"] {
            let entry = unknown_entry(&directory, name);
            assert_eq!(entry.kind(), WorkspaceDirectoryEntryKind::Symlink);
            assert!(matches!(
                entry.read_document(&["rql"], 64),
                Err(WorkspaceDocumentError::SymlinkNotAllowed { .. })
            ));
        }
        assert_eq!(
            classify_disk_entry(
                disk,
                "fifo.rql",
                Path::new("fifo.rql"),
                cap_std::fs::FileType::unknown()
            )
            .unwrap(),
            Some(WorkspaceDirectoryEntryKind::Other)
        );
        let fifo_type = disk.symlink_metadata("fifo.rql").unwrap().file_type();
        assert_ne!(fifo_type, cap_std::fs::FileType::unknown());
        assert_eq!(
            classify_disk_entry(disk, "missing", Path::new("missing"), fifo_type).unwrap(),
            Some(WorkspaceDirectoryEntryKind::Other)
        );
        for entry in directory.entries_up_to(4).unwrap().unwrap() {
            if matches!(
                entry.relative_path().to_str(),
                Some("link.rql" | "broken.rql")
            ) {
                assert_eq!(entry.kind(), WorkspaceDirectoryEntryKind::Symlink);
                assert!(matches!(
                    entry.read_document(&["rql"], 64),
                    Err(WorkspaceDocumentError::SymlinkNotAllowed { .. })
                ));
            }
        }
    }

    #[test]
    fn optional_reads_keep_present_documents_and_distinguish_missing_files() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("present.rql"), "(rule)").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();

        let present =
            read_optional_workspace_document(&root, Path::new("present.rql"), &["rql"], 64)
                .unwrap()
                .unwrap();
        assert_eq!(present.source(), "(rule)");
        assert!(
            read_optional_workspace_document(&root, Path::new("missing.rql"), &["rql"], 64,)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn directory_entry_reads_enforce_byte_limit() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("query.rql"), "π").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();

        let read_at_limit = |limit| {
            root.root_directory()
                .unwrap()
                .entries_up_to(1)
                .unwrap()
                .unwrap()
                .pop()
                .unwrap()
                .read_document(&["rql"], limit)
        };
        assert!(matches!(
            read_at_limit(1),
            Err(WorkspaceDocumentError::TooLarge { .. })
        ));
        assert_eq!(read_at_limit(2).unwrap().source(), "π");
        assert_eq!(read_at_limit(3).unwrap().source(), "π");
    }

    #[test]
    #[hardwon("3fdaa7196951: maximum byte limit overflowed during bounded reads")]
    fn explicit_and_entry_reads_accept_the_maximum_byte_limit() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("query.rql"), "(rule π)").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let explicit =
            read_workspace_document(&root, Path::new("query.rql"), &["rql"], u64::MAX).unwrap();
        assert_eq!(explicit.source(), "(rule π)");

        let entry = root
            .root_directory()
            .unwrap()
            .entries_up_to(1)
            .unwrap()
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            entry.read_document(&["rql"], u64::MAX).unwrap().source(),
            "(rule π)"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_read_detects_proc_file_growth_beyond_metadata_size() {
        // procfs reports a zero length for a file whose read returns bytes,
        // so only the extra-byte probe can catch the overrun.
        let root = WorkspaceRoot::open(Path::new("/proc/self")).unwrap();
        assert_eq!(fs::metadata("/proc/self/cmdline").unwrap().len(), 0);

        assert!(matches!(
            read_workspace_document_without_extension(&root, Path::new("cmdline"), 1),
            Err(WorkspaceDocumentError::TooLarge { bytes: None, .. })
        ));
    }

    #[test]
    fn extension_allow_list_is_case_sensitive_for_all_readers() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("query.RQL"), "(rule)").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        assert!(matches!(
            read_workspace_document(&root, Path::new("query.RQL"), &["rql"], 64),
            Err(WorkspaceDocumentError::UnsupportedExtension { .. })
        ));
        let entry = root
            .root_directory()
            .unwrap()
            .entries_up_to(1)
            .unwrap()
            .unwrap()
            .pop()
            .unwrap();
        assert!(matches!(
            entry.read_document(&["rql"], 64),
            Err(WorkspaceDocumentError::UnsupportedExtension { .. })
        ));
        assert_eq!(
            read_workspace_document(&root, Path::new("query.RQL"), &["RQL"], 64)
                .unwrap()
                .source(),
            "(rule)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn optional_reads_propagate_permission_denied() {
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let workspace = TempDir::new().unwrap();
        let file = workspace.path().join("private.rql");
        fs::write(&file, "(rule)").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o0)).unwrap();
        let result =
            read_optional_workspace_document(&root, Path::new("private.rql"), &["rql"], 64);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

        assert!(matches!(
            result,
            Err(WorkspaceDocumentError::OpenFile { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn opened_directory_entries_remain_directories() {
        let workspace = TempDir::new().unwrap();
        fs::create_dir_all(workspace.path().join("models/nested")).unwrap();
        fs::write(workspace.path().join("models/nested/item.rql"), "x").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let entry = root
            .open_directory(Path::new("models"))
            .unwrap()
            .entries_up_to(2)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|entry| entry.relative_path() == Path::new("models/nested"))
            .unwrap();

        let directory = entry.open_directory().unwrap();
        assert_eq!(directory.entries_up_to(2).unwrap().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn explicit_directory_resolution_rejects_symlink_components() {
        let temp = TempDir::new().unwrap();
        fs::create_dir_all(temp.path().join("real/nested")).unwrap();
        symlink("real", temp.path().join("linked")).unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();

        let Err(error) = root.open_directory(Path::new("linked/nested")) else {
            panic!("symlinked directory component was accepted");
        };

        assert!(matches!(
            error,
            WorkspaceDocumentError::SymlinkNotAllowed { path }
                if path == Path::new("linked")
        ));
    }

    #[test]
    fn rejects_absolute_parent_wrong_kind_size_and_utf8() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join("directory.rql")).unwrap();
        fs::write(temp.path().join("large.rql"), b"12345").unwrap();
        fs::write(temp.path().join("binary.rql"), [0xff]).unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();

        assert!(matches!(
            read_workspace_document(&root, Path::new("/outside.rql"), &["rql"], 64),
            Err(WorkspaceDocumentError::InvalidPath { .. })
        ));
        assert!(matches!(
            read_workspace_document(&root, Path::new("../outside.rql"), &["rql"], 64),
            Err(WorkspaceDocumentError::InvalidPath { .. })
        ));
        assert!(matches!(
            read_workspace_document(&root, Path::new("directory.rql"), &["rql"], 64),
            Err(WorkspaceDocumentError::NotRegularFile { .. })
        ));
        assert!(matches!(
            read_workspace_document(&root, Path::new("large.rql"), &["rql"], 4),
            Err(WorkspaceDocumentError::TooLarge { .. })
        ));
        assert!(matches!(
            read_workspace_document(&root, Path::new("binary.rql"), &["rql"], 64),
            Err(WorkspaceDocumentError::InvalidUtf8 { .. })
        ));
    }

    #[test]
    fn directory_entries_are_sorted_by_workspace_path() {
        let workspace = TempDir::new().unwrap();
        fs::write(workspace.path().join("z.rql"), "z").unwrap();
        fs::create_dir(workspace.path().join("m-dir")).unwrap();
        fs::write(workspace.path().join("a.rql"), "a").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let paths = root
            .root_directory()
            .unwrap()
            .entries_up_to(3)
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|entry| entry.relative_path().to_path_buf())
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            [
                PathBuf::from("a.rql"),
                PathBuf::from("m-dir"),
                PathBuf::from("z.rql")
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn directory_entry_open_rejects_replacement_by_internal_symlink() {
        let workspace = TempDir::new().unwrap();
        fs::create_dir_all(workspace.path().join("models/nested")).unwrap();
        fs::create_dir(workspace.path().join("models/replacement")).unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let entry = root
            .open_directory(Path::new("models"))
            .unwrap()
            .entries_up_to(2)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|entry| entry.relative_path() == Path::new("models/nested"))
            .unwrap();
        fs::remove_dir(workspace.path().join("models/nested")).unwrap();
        symlink("replacement", workspace.path().join("models/nested")).unwrap();

        assert!(matches!(
            entry.open_directory(),
            Err(WorkspaceDocumentError::OpenDirectory { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_portable_windows_prefixes_on_unix() {
        let temp = TempDir::new().unwrap();
        let root = WorkspaceRoot::open(temp.path()).unwrap();

        for path in [
            "C:foo",
            r"C:\foo",
            r"\\server\share\foo",
            r"\\?\C:\foo",
            r"\\?\UNC\server\share\foo",
            r"\\.\pipe\foo",
        ] {
            assert!(
                matches!(
                    read_workspace_document(&root, Path::new(path), &["rql"], 64),
                    Err(WorkspaceDocumentError::InvalidPath {
                        reason: WorkspacePathError::AbsoluteOrPrefixed,
                        ..
                    })
                ),
                "portable prefix was not rejected: {path}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn accepts_internal_file_symlink_and_rejects_escape() {
        let workspace = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        fs::write(workspace.path().join("real.rql"), "(name \"A\")").unwrap();
        fs::write(outside.path().join("outside.rql"), "(name \"outside\")").unwrap();
        symlink("real.rql", workspace.path().join("internal-link.rql")).unwrap();
        symlink(
            outside.path().join("outside.rql"),
            workspace.path().join("outside-link.rql"),
        )
        .unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();

        assert_eq!(
            read_workspace_document(&root, Path::new("internal-link.rql"), &["rql"], 64)
                .unwrap()
                .source(),
            "(name \"A\")"
        );
        assert!(matches!(
            read_workspace_document(&root, Path::new("outside-link.rql"), &["rql"], 64),
            Err(WorkspaceDocumentError::PathEscapesWorkspace { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn explicit_file_fifo_is_rejected_without_blocking() {
        let workspace = TempDir::new().unwrap();
        let fifo_path = workspace.path().join("query.rql");
        create_fifo(&fifo_path);
        let root = WorkspaceRoot::open(workspace.path()).unwrap();

        let result = assert_fifo_operations_return_promptly(vec![fifo_path], || {
            read_workspace_document(&root, Path::new("query.rql"), &["rql"], 64)
        });
        assert!(matches!(
            result,
            Err(WorkspaceDocumentError::NotRegularFile { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn directory_entries_refuse_symlink_replacement_after_classification() {
        let workspace = TempDir::new().unwrap();
        fs::create_dir(workspace.path().join("models")).unwrap();
        fs::create_dir(workspace.path().join("models/nested")).unwrap();
        fs::write(workspace.path().join("models/endpoint.rqlp"), "endpoint").unwrap();
        fs::create_dir(workspace.path().join("replacement-directory")).unwrap();
        fs::write(workspace.path().join("replacement.rqlp"), "replacement").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.open_directory(Path::new("models")).unwrap();
        let mut entries = directory.entries_up_to(usize::MAX).unwrap().unwrap();
        let file = entries.remove(
            entries
                .iter()
                .position(|entry| entry.relative_path() == Path::new("models/endpoint.rqlp"))
                .unwrap(),
        );
        let nested = entries.remove(
            entries
                .iter()
                .position(|entry| entry.relative_path() == Path::new("models/nested"))
                .unwrap(),
        );

        fs::remove_file(workspace.path().join("models/endpoint.rqlp")).unwrap();
        symlink(
            "../replacement.rqlp",
            workspace.path().join("models/endpoint.rqlp"),
        )
        .unwrap();
        fs::remove_dir(workspace.path().join("models/nested")).unwrap();
        symlink(
            "../replacement-directory",
            workspace.path().join("models/nested"),
        )
        .unwrap();

        assert!(matches!(
            file.read_document(&["rqlp"], 64),
            Err(WorkspaceDocumentError::OpenFile { .. })
        ));
        assert!(matches!(
            nested.open_directory(),
            Err(WorkspaceDocumentError::OpenDirectory { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn directory_entries_reject_fifo_replacement_without_blocking() {
        let workspace = TempDir::new().unwrap();
        fs::create_dir(workspace.path().join("models")).unwrap();
        fs::create_dir(workspace.path().join("models/nested")).unwrap();
        fs::write(workspace.path().join("models/endpoint.rqlp"), "endpoint").unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        let directory = root.open_directory(Path::new("models")).unwrap();
        let mut entries = directory.entries_up_to(usize::MAX).unwrap().unwrap();
        let file = entries.remove(
            entries
                .iter()
                .position(|entry| entry.relative_path() == Path::new("models/endpoint.rqlp"))
                .unwrap(),
        );
        let nested = entries.remove(
            entries
                .iter()
                .position(|entry| entry.relative_path() == Path::new("models/nested"))
                .unwrap(),
        );

        let file_path = workspace.path().join("models/endpoint.rqlp");
        let directory_path = workspace.path().join("models/nested");
        fs::remove_file(&file_path).unwrap();
        fs::remove_dir(&directory_path).unwrap();
        create_fifo(&file_path);
        create_fifo(&directory_path);

        let (file_result, directory_result) =
            assert_fifo_operations_return_promptly(vec![file_path, directory_path], || {
                (file.read_document(&["rqlp"], 64), nested.open_directory())
            });
        assert!(matches!(
            file_result,
            Err(WorkspaceDocumentError::NotRegularFile { .. })
        ));
        assert!(matches!(
            directory_result,
            Err(WorkspaceDocumentError::OpenDirectory { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn fingerprint_workspace_paths_refuse_symlink_escapes() {
        let workspace = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        fs::create_dir_all(workspace.path().join(".bifrost")).unwrap();
        fs::write(outside.path().join("packs.json"), "{}").unwrap();
        symlink(
            outside.path().join("packs.json"),
            workspace.path().join(".bifrost/packs.json"),
        )
        .unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        assert!(matches!(
            root.fingerprint_workspace_file(Path::new(".bifrost/packs.json"), 1024),
            Err(WorkspaceDocumentError::PathEscapesWorkspace { .. })
        ));
        fs::remove_file(workspace.path().join(".bifrost/packs.json")).unwrap();
        fs::remove_dir(workspace.path().join(".bifrost")).unwrap();
        symlink(outside.path(), workspace.path().join(".bifrost")).unwrap();
        assert!(matches!(
            root.fingerprint_workspace_file(Path::new(".bifrost/packs.json"), 1024),
            Err(WorkspaceDocumentError::PathEscapesWorkspace { .. }
                | WorkspaceDocumentError::SymlinkNotAllowed { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn fingerprint_fifo_and_directory_entry_symlink_are_not_followed() {
        let workspace = TempDir::new().unwrap();
        fs::create_dir_all(workspace.path().join(".bifrost/semantic-models")).unwrap();
        let fifo = workspace.path().join("fifo");
        create_fifo(&fifo);
        fs::write(workspace.path().join("outside"), b"payload").unwrap();
        symlink(
            workspace.path().join("outside"),
            workspace.path().join(".bifrost/semantic-models/link"),
        )
        .unwrap();
        let root = WorkspaceRoot::open(workspace.path()).unwrap();
        assert_eq!(
            root.fingerprint_workspace_file(Path::new("fifo"), 1024)
                .unwrap(),
            WorkspaceFileFingerprint::NotRegular
        );
        let directory = root
            .open_directory(Path::new(".bifrost/semantic-models"))
            .unwrap();
        let entry = directory
            .entries_up_to(10)
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|entry| entry.relative_path() == Path::new(".bifrost/semantic-models/link"))
            .unwrap();
        assert_eq!(
            entry.fingerprint_file_nofollow(1024).unwrap(),
            WorkspaceFileFingerprint::Symlink
        );
    }
}
