//! Repository reads that stay within the checkout.
//!
//! Every read of a file inside an analyzed workspace goes through
//! [`ContainedRoot`]. A workspace-relative path is resolved beneath the root
//! directory at open time: a symbolic link or `..` component may move within
//! the workspace, but a path that would leave it is refused, and the refusal is
//! decided by the same system call that opens the file, so a concurrent writer
//! cannot swap a path component for a link between a check and the open.
//!
//! Linux uses `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_MAGICLINKS`,
//! and `RESOLVE_NO_XDEV`. Elsewhere `cap-std` resolves links relative to
//! retained directory handles.
//!
//! A refused path is reported as an [`io::Error`] whose payload is a
//! [`ContainedReadRefusal`]; [`refusal`] recognizes it. Callers record it as a
//! refusal rather than treating it as an absent file.
//!
//! The containment contract this module and its callers keep:
//! - No repository read opens or resolves a path outside the root it is
//!   resolved beneath: the checkout root of a single-root workspace. In a
//!   multi-root workspace each enrolled checkout holds its own capability.
//! - A refusal is reported as a typed reason, never as absence.
//! - A symlinked file is listed only when this reader accepts it.
//! - A directory below a root is derived from the root's held handle with
//!   [`ContainedRoot::open_child_dir`], one component at a time and never
//!   through a link, so a path that someone else can change is never reopened
//!   as a trusted anchor (#15530).
//!
//! Checkout-prefix enrollment and held directory walks refuse an unapproved
//! mount transition. Mounts inside the checkout are otherwise host
//! configuration, not repository content, and are crossed. Device-number
//! equality between a file and its parent
//! directory is NOT proof that both live on the same mount instance or that no
//! bind mount is involved: a same-device bind mount is indistinguishable from
//! an ordinary directory by device number, and the parent and file
//! observations are separate system calls that can race a remount between
//! them. Callers that use device numbers to decide whether metadata can be
//! trusted must therefore treat equality only as a necessary condition, never
//! as fencing. The portable component walk (macOS, Windows, Linux without
//! `openat2`) does not defend against a concurrent process renaming
//! already-opened directories out of the checkout.

use cap_std::fs::Dir;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Why a workspace-relative read was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainedReadRefusalCause {
    /// The path, or a link it passes through, resolves outside the workspace,
    /// or it names a coordinate the workspace does not hold.
    Containment,
    /// The requested lexical path contains a Windows reserved device name.
    WindowsReservedPath,
    /// The path cannot be represented by an exact portable workspace key.
    NonExactWorkspacePath,
    /// The path names an entry that an open which never follows links
    /// refused, wherever it points: a symbolic link, or on Windows any
    /// reparse point (a symbolic link, junction or volume mount point).
    UnfollowedLink,
    /// The path names a directory on a different mount than its parent, which
    /// a held directory walk does not cross.
    MountTransition,
}

/// A refused workspace-relative read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedReadRefusal {
    pub rel_path: PathBuf,
    pub cause: ContainedReadRefusalCause,
}

impl fmt::Display for ContainedReadRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = crate::path_utils::workspace_relative_slash_path(&self.rel_path);
        match self.cause {
            ContainedReadRefusalCause::Containment => write!(
                formatter,
                "{path} resolves outside the workspace; the read was refused"
            ),
            ContainedReadRefusalCause::WindowsReservedPath => write!(
                formatter,
                "{path} contains a reserved Windows device name; the read was refused"
            ),
            ContainedReadRefusalCause::NonExactWorkspacePath => write!(
                formatter,
                "{path} cannot be represented as an exact portable workspace key; the read was refused"
            ),
            #[cfg(not(windows))]
            ContainedReadRefusalCause::UnfollowedLink => write!(
                formatter,
                "{path} is a symbolic link, which this read does not follow; the read was refused"
            ),
            #[cfg(windows)]
            ContainedReadRefusalCause::UnfollowedLink => write!(
                formatter,
                "{path} is a reparse point (such as a symbolic link or junction), which this read does not follow; the read was refused"
            ),
            ContainedReadRefusalCause::MountTransition => write!(
                formatter,
                "{path} is on a different mount than its parent directory; the read was refused"
            ),
        }
    }
}

/// A contained open could not settle while a rename or mount raced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedReadTransient {
    pub rel_path: PathBuf,
}

impl fmt::Display for ContainedReadTransient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: a concurrent rename or mount kept the contained open from resolving; retry the read",
            self.rel_path.display()
        )
    }
}

impl std::error::Error for ContainedReadTransient {}

/// The transient contained-open failure an error carries, if any.
pub fn transient(error: &io::Error) -> Option<&ContainedReadTransient> {
    error.get_ref()?.downcast_ref::<ContainedReadTransient>()
}

impl std::error::Error for ContainedReadRefusal {}

/// The refusal an error carries, if the error is one.
pub fn refusal(error: &io::Error) -> Option<&ContainedReadRefusal> {
    error.get_ref()?.downcast_ref::<ContainedReadRefusal>()
}

/// A path that names a FIFO, socket, device or directory where a regular file
/// is read. The open never blocks waiting for a FIFO writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonRegularFile;

impl fmt::Display for NonRegularFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not a regular file")
    }
}

impl std::error::Error for NonRegularFile {}

impl NonRegularFile {
    pub fn error() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, NonRegularFile)
    }

    /// Whether `error` is this refusal.
    pub fn is(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<NonRegularFile>().is_some())
    }
}

/// Native directory and mount identity obtained from one opened handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DirectoryIdentity {
    volume: u64,
    file: u64,
    mount: u64,
}

/// What a failed identity match proves about a spelling under this parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentLookupPolicy {
    ExactSensitive,
    CaseFolding,
    Uncertain,
}

#[derive(Debug)]
pub enum ChildComponentProbe {
    Directory(ContainedRoot),
    NonDirectory { is_symlink: bool, is_regular: bool },
    Absent,
    Refused,
    Indeterminate(io::Error),
}

#[cfg(test)]
thread_local! {
    #[cfg(unix)]
    static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many reuse probes (a real open of the root) this thread has made.
    static PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times this thread has run [`ContainedRoot::open`].
#[cfg(all(test, unix))]
pub(crate) fn opens_on_this_thread() -> usize {
    OPENS.with(std::cell::Cell::get)
}

/// One opened workspace root. Paths are resolved beneath it.
#[derive(Debug)]
pub struct ContainedRoot {
    root: PathBuf,
    /// The canonical spelling of the root, taken once when the root was opened
    /// and derived from it for each child, so resolving a link never asks the
    /// filesystem about a path that someone else can change.
    canonical_root: Option<PathBuf>,
    dir: Dir,
    identity: DirectoryIdentity,
    lookup_policy: ParentLookupPolicy,
}

impl ContainedRoot {
    /// Open `root`, which the caller selected and therefore trusts, including
    /// any link in its own path.
    pub fn open(root: &Path) -> io::Result<Self> {
        Self::open_with(root, native::open_root)
    }

    /// Open a lookup-only root handle. The returned directory must not be listed.
    pub(crate) fn open_for_lookup(root: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let opener = native::open_root_lookup;
        #[cfg(not(unix))]
        let opener = native::open_root;
        Self::open_with(root, opener)
    }

    fn open_with(root: &Path, opener: fn(&Path) -> io::Result<Dir>) -> io::Result<Self> {
        #[cfg(all(test, unix))]
        OPENS.with(|count| count.set(count.get() + 1));
        let dir = opener(root)?;
        let canonical = std::fs::canonicalize(root).ok();
        // The path is looked up twice, so a path that was swapped between the
        // two lookups must not lend the held handle another directory's name:
        // keep the canonical spelling only when it names the opened directory.
        #[cfg(unix)]
        let canonical = {
            use cap_std::fs::MetadataExt;
            use std::os::unix::fs::MetadataExt as _;
            let opened = dir.dir_metadata()?;
            canonical.filter(|canonical| {
                std::fs::metadata(canonical)
                    .is_ok_and(|named| (named.dev(), named.ino()) == (opened.dev(), opened.ino()))
            })
        };
        Self::from_dir(root.to_path_buf(), canonical, dir)
    }

    fn from_dir(root: PathBuf, canonical_root: Option<PathBuf>, dir: Dir) -> io::Result<Self> {
        let (identity, lookup_policy) = native::directory_info(&dir)?;
        Ok(Self {
            root,
            canonical_root,
            dir,
            identity,
            lookup_policy,
        })
    }

    pub(crate) fn dir_file_identity(&self) -> io::Result<crate::content_digest::FileIdentity> {
        #[cfg(not(windows))]
        {
            crate::content_digest::cap_metadata_identity(&self.dir.dir_metadata()?)
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            crate::content_digest::open_handle_identity(self.dir.as_raw_handle())
        }
    }

    pub(crate) fn child_link_identity(
        &self,
        name: &OsStr,
    ) -> io::Result<crate::content_digest::FileIdentity> {
        #[cfg(not(windows))]
        {
            crate::content_digest::cap_metadata_identity(&self.symlink_metadata_at_component(name)?)
        }
        #[cfg(windows)]
        {
            use cap_std::fs::OpenOptionsExt;
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            };
            refuse_windows_reserved_path(Path::new(name))?;
            validate_component(name)?;
            let mut options = cap_std::fs::OpenOptions::new();
            options
                .access_mode(FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            let file = self.dir.open_with(name, &options)?;
            crate::content_digest::open_handle_identity(file.as_raw_handle())
        }
    }

    pub fn directory_identity(&self) -> DirectoryIdentity {
        self.identity
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn raw_fd_for_test(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.dir.as_raw_fd()
    }

    /// Whether a fresh [`ContainedRoot::open`] of the path this root was opened
    /// by would produce an equivalent root. A holder that reuses the root
    /// instead of reopening it per query asks this first and opens the path
    /// afresh when it answers `false`, which also yields whatever error the
    /// open itself reports.
    ///
    /// The check opens the configured path exactly as `open` does (the same
    /// flags, through the same function), so every permission check that
    /// applies to an open, from file modes to security modules, applies here
    /// by construction. It then compares the device, inode and mount of that
    /// open handle with the held ones (a replaced root, or another mount over
    /// the same directory, shows other files). Last it canonicalizes the
    /// configured path and requires the held spelling (a moved root, or a link
    /// that now points elsewhere, respells containment decisions) and that the
    /// spelling names the held device, inode and mount, as `open` does before
    /// it keeps a spelling: a directory replaced at the same pathname between
    /// the open and the canonicalization yields the same spelling for another
    /// inode, and is refused here. The handle is closed again. A replacement
    /// or retarget that lands after the last lookup is not seen, which is the
    /// window every `open` has before its result is used.
    ///
    /// Only Linux with a kernel that reports mount IDs through `statx`
    /// implements the check; elsewhere, and on older kernels, the answer is
    /// `false` without touching the filesystem, which costs the caller exactly
    /// the fresh open. The root must have been opened by
    /// [`ContainedRoot::open`], not derived from a parent.
    pub fn names_held_directory(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.names_held_directory_given(native::mount_ids_supported())
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    #[cfg(target_os = "linux")]
    fn names_held_directory_given(&self, mount_ids_supported: bool) -> bool {
        if !mount_ids_supported {
            return false;
        }
        let Some(held) = self.canonical_root.as_deref() else {
            return false;
        };
        let identity = Some((
            self.identity.volume,
            self.identity.file,
            self.identity.mount,
        ));
        native::open_identity(&self.root) == identity
            && std::fs::canonicalize(&self.root)
                .is_ok_and(|current| current == held && native::path_identity(&current) == identity)
    }

    /// Whether [`Self::names_held_directory`] can ever answer `true` for
    /// `root` on this platform and kernel, so a test asserts reuse only where
    /// it exists.
    #[cfg(test)]
    pub(crate) fn reuse_is_supported(root: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            native::open_identity(root).is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root;
            false
        }
    }

    pub fn lookup_policy(&self) -> ParentLookupPolicy {
        self.lookup_policy
    }

    /// The directory named by the single path component `name`, as a root of
    /// its own. The component is opened relative to this root's held handle
    /// and is never resolved through a link: a link there is refused whether
    /// or not its target is inside this root, and a non-directory is
    /// `NotADirectory`. Deriving a subroot from a retained parent this way
    /// never promotes a path that someone else can change to a trusted anchor,
    /// which [`ContainedRoot::open`] would.
    pub fn open_child_dir(&self, name: &OsStr) -> io::Result<Self> {
        #[cfg(windows)]
        refuse_windows_reserved_path(Path::new(name))?;
        validate_component(name)?;
        let dir = match native::open_child(&self.dir, name, self.lookup_policy) {
            Ok(dir) => dir,
            Err(error) if native::is_nofollow_link(&error) => {
                return Err(refuse_with(
                    Path::new(name),
                    ContainedReadRefusalCause::UnfollowedLink,
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotADirectory => {
                // On Linux, `openat` with `O_DIRECTORY | O_NOFOLLOW` reports
                // `ENOTDIR` rather than `ELOOP` for a symlink; distinguish a
                // symlink from an ordinary file so callers receive a typed
                // link refusal.
                if self
                    .symlink_metadata_at_component(name)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(refuse_with(
                        Path::new(name),
                        ContainedReadRefusalCause::UnfollowedLink,
                    ));
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let child = Self::from_dir(
            self.root.join(name),
            self.canonical_root.as_ref().map(|root| root.join(name)),
            dir,
        )?;
        if (child.identity.volume, child.identity.mount)
            != (self.identity.volume, self.identity.mount)
        {
            return Err(refuse_with(
                Path::new(name),
                ContainedReadRefusalCause::MountTransition,
            ));
        }
        Ok(child)
    }

    pub fn probe_child_component(&self, name: &OsStr) -> ChildComponentProbe {
        self.probe_child_component_inner(name, false)
    }

    /// Probe for lookup and metadata only. The returned directory must not be listed.
    pub(crate) fn probe_child_component_for_lookup(&self, name: &OsStr) -> ChildComponentProbe {
        self.probe_child_component_inner(name, true)
    }

    fn probe_child_component_inner(&self, name: &OsStr, lookup_only: bool) -> ChildComponentProbe {
        use ChildComponentProbe::*;
        #[cfg(windows)]
        if refuse_windows_reserved_path(Path::new(name)).is_err() {
            return Refused;
        }
        if let Err(error) = validate_component(name) {
            return Indeterminate(error);
        }
        #[cfg(unix)]
        let opened = if lookup_only {
            native::open_child_lookup(&self.dir, name, self.lookup_policy)
        } else {
            native::open_child(&self.dir, name, self.lookup_policy)
        };
        #[cfg(windows)]
        let opened = {
            let _ = lookup_only;
            native::open_child(&self.dir, name, self.lookup_policy)
        };
        match opened {
            Ok(dir) => match Self::from_dir(
                self.root.join(name),
                self.canonical_root.as_ref().map(|root| root.join(name)),
                dir,
            ) {
                Ok(child)
                    if (child.identity.volume, child.identity.mount)
                        == (self.identity.volume, self.identity.mount) =>
                {
                    Directory(child)
                }
                Ok(_) => Refused,
                Err(error) => Indeterminate(error),
            },
            Err(error)
                if refusal(&error).is_some_and(|detail| {
                    detail.cause != ContainedReadRefusalCause::UnfollowedLink
                }) =>
            {
                Refused
            }
            Err(error) if crate::path_utils::is_absent_entry_error(&error) => Absent,
            Err(error)
                if refusal(&error).is_some_and(|detail| {
                    detail.cause == ContainedReadRefusalCause::UnfollowedLink
                }) =>
            {
                match self.symlink_metadata_at_component(name) {
                    Ok(meta) if meta.file_type().is_symlink() => NonDirectory {
                        is_symlink: true,
                        is_regular: false,
                    },
                    Ok(_) => Refused,
                    Err(error) => Indeterminate(error),
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotADirectory
                    || native::is_nofollow_link(&error) =>
            {
                match self.symlink_metadata_at_component(name) {
                    Ok(meta) if !meta.is_dir() => NonDirectory {
                        is_symlink: meta.file_type().is_symlink(),
                        is_regular: meta.is_file(),
                    },
                    Ok(_) => Indeterminate(error),
                    Err(error) => Indeterminate(error),
                }
            }
            Err(error) => Indeterminate(error),
        }
    }

    pub fn symlink_metadata_at_component(&self, name: &OsStr) -> io::Result<cap_std::fs::Metadata> {
        #[cfg(windows)]
        refuse_windows_reserved_path(Path::new(name))?;
        validate_component(name)?;
        self.dir.symlink_metadata(name)
    }

    /// Open a lexical directory coordinate without following any component link.
    pub fn open_sub_dir(&self, rel_path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        refuse_windows_reserved_path(rel_path)?;
        let mut root = Self {
            root: self.root.clone(),
            canonical_root: self.canonical_root.clone(),
            dir: self.dir.try_clone()?,
            identity: self.identity,
            lookup_policy: self.lookup_policy,
        };
        for component in rel_path.components() {
            root = root.open_child_dir(component.as_os_str())?;
        }
        Ok(root)
    }

    pub fn read_dir_held(&self) -> io::Result<cap_std::fs::ReadDir> {
        self.dir.entries()
    }

    /// Open the regular file at `rel_path` for reading. The open is
    /// nonblocking, so a FIFO substituted at the path cannot stall it before
    /// the opened handle is checked; anything but a regular file is refused
    /// as [`NonRegularFile`].
    pub fn open_file(&self, rel_path: &Path) -> io::Result<File> {
        let opened = self.beneath(rel_path, |path| self.open_beneath_root(path));
        let file = match opened {
            Ok(file) => file,
            Err(error) => {
                // Sockets can fail during open. Classify only through the
                // same root, and preserve explicit containment refusals.
                if refusal(&error).is_none()
                    && transient(&error).is_none()
                    && self
                        .metadata(rel_path)
                        .is_ok_and(|metadata| !metadata.is_file())
                {
                    return Err(NonRegularFile::error());
                }
                return Err(error);
            }
        };
        if !file.metadata()?.is_file() {
            return Err(NonRegularFile::error());
        }
        Ok(file)
    }

    /// Open the regular file at `rel_path` for reading unless its identity is
    /// forbidden, returning `None` for a forbidden file without ever opening a
    /// data descriptor on it (Linux).
    ///
    /// Closing any descriptor on an inode releases every POSIX `fcntl` lock
    /// this process holds on it, and SQLite uses those locks (#13703), so a
    /// live store must not be opened and closed. The path is therefore pinned
    /// first with an `O_PATH` descriptor, which takes no lock part and whose
    /// close releases none. `is_forbidden_identity(dev, ino)` is asked about
    /// that pinned inode. Only an allowed file is reopened, through
    /// `/proc/self/fd/N` so the reopened inode is the pinned one even if the
    /// path is swapped meanwhile. Resolution, links, refusals and error kinds
    /// match [`Self::open_file`]. The `/proc` path is formatted from an
    /// owned descriptor number, never from repository input; when `/proc/self/fd`
    /// is unmounted or inaccessible (for example in a minimal chroot/container),
    /// this falls back to [`Self::open_file`] after the `O_PATH` identity veto
    /// rather than misreporting procfs absence as a missing working-tree file.
    #[cfg(target_os = "linux")]
    pub(crate) fn open_regular_file_if_allowed(
        &self,
        rel_path: &Path,
        is_forbidden_identity: impl Fn(u64, u64) -> bool,
    ) -> io::Result<Option<File>> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let pinned = self.beneath(rel_path, |path| {
            native::open_beneath(&self.dir, path, libc::O_PATH)
        })?;
        let pinned_metadata = pinned.metadata()?;
        if !pinned_metadata.is_file() {
            return Err(NonRegularFile::error());
        }
        let identity = (pinned_metadata.dev(), pinned_metadata.ino());
        if is_forbidden_identity(identity.0, identity.1) {
            return Ok(None);
        }
        #[cfg(test)]
        AFTER_PATH_PIN.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let reopen = {
            #[cfg(test)]
            let forced_no_procfs = WITHOUT_PROCFS.with(std::cell::Cell::get);
            #[cfg(not(test))]
            let forced_no_procfs = false;
            if forced_no_procfs {
                Err(io::Error::from(io::ErrorKind::NotFound))
            } else {
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
            }
        };
        let file = match reopen {
            Ok(file) => {
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    return Err(NonRegularFile::error());
                }
                assert_eq!(
                    (metadata.dev(), metadata.ino()),
                    identity,
                    "/proc/self/fd reopens the pinned inode"
                );
                file
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) || std::fs::metadata("/proc/self/fd").is_err() =>
            {
                // Reopening a live `O_PATH` fd via `/proc/self/fd/N` succeeds
                // even after unlink; `ENOENT`/`ENOTDIR` or an inaccessible
                // `/proc/self/fd` means procfs is unavailable, not that the
                // workspace file is absent. Fall back to the contained path
                // open after the `O_PATH` identity veto, matching non-Linux.
                drop(pinned);
                self.open_file(rel_path)?
            }
            Err(error) => return Err(error),
        };
        Ok(Some(file))
    }

    #[cfg(target_os = "linux")]
    fn open_beneath_root(&self, path: &Path) -> io::Result<File> {
        native::open_beneath(&self.dir, path, libc::O_RDONLY | libc::O_NONBLOCK)
    }

    #[cfg(not(target_os = "linux"))]
    fn open_beneath_root(&self, path: &Path) -> io::Result<File> {
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        self.dir
            .open_with(path, &options)
            .map(cap_std::fs::File::into_std)
    }

    #[cfg(target_os = "linux")]
    fn metadata_beneath_root(&self, path: &Path) -> io::Result<cap_std::fs::Metadata> {
        cap_std::fs::Metadata::from_file(&native::open_beneath(&self.dir, path, libc::O_PATH)?)
    }

    #[cfg(not(target_os = "linux"))]
    fn metadata_beneath_root(&self, path: &Path) -> io::Result<cap_std::fs::Metadata> {
        self.dir.metadata(path)
    }

    /// The whole content of the file at `rel_path`.
    pub fn read(&self, rel_path: &Path) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open_file(rel_path)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// The metadata of what `rel_path` names, following links that stay in
    /// the workspace.
    pub fn metadata(&self, rel_path: &Path) -> io::Result<cap_std::fs::Metadata> {
        if rel_path.as_os_str().is_empty() {
            return self.dir.dir_metadata();
        }
        // A link to the root itself respells to the empty path, which names
        // the root directory.
        self.beneath(rel_path, |path| {
            if path.as_os_str().is_empty() {
                self.dir.dir_metadata()
            } else {
                self.metadata_beneath_root(path)
            }
        })
    }

    /// Contained metadata without following a link in the final component.
    pub fn symlink_metadata(&self, rel_path: &Path) -> io::Result<cap_std::fs::Metadata> {
        #[cfg(windows)]
        refuse_windows_reserved_path(rel_path)?;
        let (parent, name) = entry_parts(rel_path)?;
        self.beneath(parent, |path| {
            self.link_metadata_beneath_root(&path.join(name))
        })
    }

    /// True when `rel_path` stays beneath the root and names a regular file
    /// rather than a symlink, directory, or missing entry.
    pub fn is_contained_regular_file(&self, rel_path: &Path) -> bool {
        self.symlink_metadata(rel_path)
            .is_ok_and(|metadata| !metadata.is_symlink() && metadata.is_file())
    }

    #[cfg(target_os = "linux")]
    fn link_metadata_beneath_root(&self, path: &Path) -> io::Result<cap_std::fs::Metadata> {
        cap_std::fs::Metadata::from_file(&native::open_beneath(
            &self.dir,
            path,
            libc::O_PATH | libc::O_NOFOLLOW,
        )?)
    }

    #[cfg(not(target_os = "linux"))]
    fn link_metadata_beneath_root(&self, path: &Path) -> io::Result<cap_std::fs::Metadata> {
        self.dir.symlink_metadata(path)
    }

    #[cfg(target_os = "linux")]
    fn read_link_beneath_root(&self, path: &Path) -> io::Result<PathBuf> {
        native::read_link(&self.dir, path)
    }

    #[cfg(not(target_os = "linux"))]
    fn read_link_beneath_root(&self, path: &Path) -> io::Result<PathBuf> {
        self.dir.read_link_contents(path)
    }

    /// Open the directory at `rel_path` beneath this root, so its callers can
    /// observe the directory itself (for example `fstatfs` on the opened
    /// handle) through the same containment as a file read. The empty path and
    /// `.` name the root directory. Device numbers read from the returned
    /// handle prove containment of the observation, not mount identity: see
    /// the module documentation for the bind-mount and race limits.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn open_dir(&self, rel_path: &Path) -> io::Result<Dir> {
        if rel_path.as_os_str().is_empty() || rel_path == Path::new(".") {
            return self.dir.try_clone();
        }
        self.beneath(rel_path, |path| {
            if path.as_os_str().is_empty() {
                self.dir.try_clone()
            } else {
                self.dir.open_dir(path)
            }
        })
    }

    /// The text of the link at `rel_path`, without following it. The text is
    /// not resolved or checked, so it can name a path outside the root.
    pub fn read_link(&self, rel_path: &Path) -> io::Result<PathBuf> {
        #[cfg(windows)]
        refuse_windows_reserved_path(rel_path)?;
        let (parent, name) = entry_parts(rel_path)?;
        self.beneath(parent, |path| self.read_link_beneath_root(&path.join(name)))
    }

    fn absolute_target_inside<'a>(&self, target: &'a Path) -> Option<&'a Path> {
        self.canonical_root
            .as_deref()
            .and_then(|root| target.strip_prefix(root).ok())
            .or_else(|| target.strip_prefix(&self.root).ok())
    }

    /// Prove that the first link hop is an absolute target outside both known
    /// spellings of this held root. Relative links can leave and re-enter it.
    pub fn proves_closed_refused_link(&self, rel_path: &Path) -> bool {
        self.canonical_root.is_some()
            && self.read_link(rel_path).is_ok_and(|target| {
                target.is_absolute() && self.absolute_target_inside(&target).is_none()
            })
    }

    /// The names and types of the entries of the directory at `rel_path`
    /// (empty for the root itself), listed through the held directory handle.
    /// A link in `rel_path` is followed only while it stays in the root. The
    /// type of a link entry is the link's own, so a listing never leads out.
    pub fn read_dir(&self, rel_path: &Path) -> io::Result<Vec<(OsString, cap_std::fs::FileType)>> {
        let listing = if rel_path.as_os_str().is_empty() {
            self.dir.entries()?
        } else {
            self.beneath(rel_path, |path| {
                if path.as_os_str().is_empty() {
                    self.dir.entries()
                } else {
                    self.dir.read_dir(path)
                }
            })?
        };
        listing
            .map(|entry| -> io::Result<_> {
                let entry = entry?;
                Ok((entry.file_name(), entry.file_type()?))
            })
            .collect()
    }

    /// The link-free spelling of `rel_path` beneath this root, resolved one
    /// component at a time through the held handle. A path that leaves the
    /// root is refused. A missing final component is kept.
    pub fn resolve_contained_path(&self, rel_path: &Path) -> io::Result<PathBuf> {
        #[cfg(windows)]
        refuse_windows_reserved_path(rel_path)?;
        self.respell(rel_path)?.ok_or_else(|| refuse(rel_path))
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    #[cfg(not(unix))]
    pub(crate) fn canonical_path(&self, rel_path: &Path) -> io::Result<PathBuf> {
        let canonical_root = self.canonical_root.clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the root had no canonical spelling when it was opened",
            )
        })?;
        let canonical_rel = self.beneath(rel_path, |path| self.dir.canonicalize(path))?;
        Ok(canonical_root.join(canonical_rel))
    }

    /// Run `operation` on `rel_path` beneath the root. Resolution beneath the
    /// root refuses a link with an absolute target, and one whose relative
    /// target passes through the root's parent, even when the target is back
    /// inside the workspace. For such a refusal, [`Self::respell`] resolves the
    /// path once, and when it stays inside the workspace `operation` runs
    /// again on that spelling, itself resolved beneath the root. Whatever is
    /// opened therefore always lies inside the workspace: a target that moves
    /// meanwhile is refused, not followed.
    fn beneath<T>(
        &self,
        rel_path: &Path,
        operation: impl Fn(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        #[cfg(windows)]
        refuse_windows_reserved_path(rel_path)?;
        let error = match operation(rel_path) {
            Ok(value) => return Ok(value),
            Err(error) => classify(error, rel_path),
        };
        if refusal(&error).is_none() {
            return Err(error);
        }
        match self.respell(rel_path)? {
            Some(inside) if inside != rel_path => match operation(&inside) {
                Ok(value) => Ok(value),
                Err(retry) if is_escape(&retry) || refusal(&retry).is_some() => Err(error),
                Err(retry) => Err(retry),
            },
            _ => Err(error),
        }
    }

    /// The link-free workspace-relative spelling of `rel_path`, resolving one
    /// component at a time through the retained root handle, or `None` when
    /// resolution leaves the workspace. Each component is examined with
    /// `lstat` and `readlink` beneath the root, so no path outside the
    /// workspace is ever touched: an absolute link target counts only when it
    /// names a path under the root, and is otherwise refused without being
    /// opened (on Windows, opening one could contact a network share). A
    /// missing final component is kept, so the caller's operation reports
    /// `NotFound` rather than a refusal.
    fn respell(&self, rel_path: &Path) -> io::Result<Option<PathBuf>> {
        enum Step {
            Parent,
            Name(std::ffi::OsString),
        }
        fn push(pending: &mut Vec<Step>, path: &Path) -> Option<()> {
            let mut steps = Vec::new();
            for component in path.components() {
                match component {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => steps.push(Step::Parent),
                    std::path::Component::Normal(name) => steps.push(Step::Name(name.to_owned())),
                    std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                        return None;
                    }
                }
            }
            pending.extend(steps.into_iter().rev());
            Some(())
        }
        // POSIX's limit on links followed in one resolution.
        const MAX_LINKS: usize = 40;
        let canonical_root = self.canonical_root.clone();
        let mut pending = Vec::new();
        if push(&mut pending, rel_path).is_none() {
            return Ok(None);
        }
        // A trailing separator or `.` makes the lookup require a directory,
        // which `components()` drops; the requirement is checked at the end.
        let mut require_dir = ends_with_directory_marker(rel_path);
        let mut resolved = PathBuf::new();
        let mut links = 0;
        // `..` at the root reaches the canonical root's parent. From there the
        // only step that returns, decided lexically, is the root's own name.
        let mut above_root = false;
        while let Some(step) = pending.pop() {
            let name = match step {
                Step::Parent if above_root => return Ok(None),
                Step::Parent => {
                    if !resolved.pop() {
                        above_root = true;
                    }
                    continue;
                }
                Step::Name(name) if above_root => {
                    if canonical_root.as_deref().and_then(Path::file_name) != Some(name.as_os_str())
                    {
                        return Ok(None);
                    }
                    above_root = false;
                    continue;
                }
                Step::Name(name) => name,
            };
            let candidate = resolved.join(&name);
            match self.link_metadata_beneath_root(&candidate) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    links += 1;
                    if links > MAX_LINKS {
                        return Ok(None);
                    }
                    let target = match self.read_link_beneath_root(&candidate) {
                        Ok(target) => target,
                        Err(error) if transient(&error).is_some() => return Err(error),
                        Err(_) => return Ok(None),
                    };
                    // Later steps already require a directory, so only a final
                    // link's marker adds the requirement.
                    if pending.is_empty() && ends_with_directory_marker(&target) {
                        require_dir = true;
                    }
                    if target.has_root() {
                        let Some(inside) = self.absolute_target_inside(&target) else {
                            return Ok(None);
                        };
                        resolved = PathBuf::new();
                        if push(&mut pending, inside).is_none() {
                            return Ok(None);
                        }
                    } else {
                        if push(&mut pending, &target).is_none() {
                            return Ok(None);
                        }
                    }
                }
                // A component that more steps follow must be a directory, as
                // in the original lookup: `file/..` is not `.`.
                Ok(metadata) if !pending.is_empty() && !metadata.is_dir() => return Ok(None),
                Ok(_) => resolved = candidate,
                // A missing component, final or not, leaves the path absent,
                // and so does a name the filesystem cannot represent.
                // The retry keeps every remaining step, so it opens the
                // intended path or fails, never a shorter one that appeared.
                Err(error) if crate::path_utils::is_absent_entry_error(&error) => {
                    let mut absent = candidate;
                    for step in pending.into_iter().rev() {
                        match step {
                            Step::Parent => absent.push(".."),
                            Step::Name(name) => absent.push(name),
                        }
                    }
                    if require_dir {
                        absent.push(".");
                    }
                    return Ok(Some(absent));
                }
                Err(error) if transient(&error).is_some() => return Err(error),
                Err(_) => return Ok(None),
            }
        }
        if above_root {
            return Ok(None);
        }
        if require_dir {
            // Preserve the directory requirement in the retry itself, even
            // if the final component changes between resolution and open.
            resolved.push(".");
        }
        Ok(Some(resolved))
    }
}

/// The parent and the final name of an entry path, or `InvalidInput` for a
/// path that names no entry (empty, or ending in `..`).
fn entry_parts(rel_path: &Path) -> io::Result<(&Path, &OsStr)> {
    match (rel_path.parent(), rel_path.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{rel_path:?} does not name an entry"),
        )),
    }
}

#[cfg(all(test, target_os = "linux"))]
type Openat2Fault = std::cell::RefCell<Option<(usize, usize, Vec<(Vec<u8>, libc::c_int)>)>>;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Runs between the identity check and the `/proc/self/fd` reopen.
    static AFTER_PATH_PIN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// Makes `openat2` appear unsupported.
    static WITHOUT_OPENAT2: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Injects EAGAIN and records attempts made by open_beneath.
    static OPENAT2_FAULT: Openat2Fault = const { std::cell::RefCell::new(None) };
    /// Counts fallback walks during a fault test.
    static FALLBACK_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Makes `/proc/self/fd` appear unmounted.
    static WITHOUT_PROCFS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `hook` once, between the identity check and the reopen.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn after_path_pin_once(hook: impl FnOnce() + 'static) {
    AFTER_PATH_PIN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

/// Whether `path` ends with a separator or a `.` component, both of which make
/// the lookup require a directory.
fn ends_with_directory_marker(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let separator = |byte: &u8| std::path::is_separator(char::from(*byte));
    bytes.last().is_some_and(separator)
        || (bytes.ends_with(b".") && (bytes.len() == 1 || separator(&bytes[bytes.len() - 2])))
}

/// `cap-std` reports an escape (`EXDEV` from `openat2`, or its own walk
/// leaving the root) as a `PermissionDenied` error that it constructs itself,
/// with no OS error code. Translate that dependency boundary here, once, so
/// no caller classifies its message.
fn is_escape(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
        && error.raw_os_error().is_none()
        && error.to_string() == "a path led outside of the filesystem"
}

fn classify(error: io::Error, rel_path: &Path) -> io::Error {
    if is_escape(&error) {
        return refuse(rel_path);
    }
    error
}

pub(crate) fn refuse(rel_path: &Path) -> io::Error {
    refuse_with(rel_path, ContainedReadRefusalCause::Containment)
}

/// Refuse a path that cannot be represented as an exact portable key.
pub fn refuse_non_exact_path(rel_path: &Path) -> io::Error {
    refuse_with(rel_path, ContainedReadRefusalCause::NonExactWorkspacePath)
}

fn refuse_with(rel_path: &Path, cause: ContainedReadRefusalCause) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        ContainedReadRefusal {
            rel_path: rel_path.to_path_buf(),
            cause,
        },
    )
}

/// Refuse reserved components in the requested relative lexical path.
///
/// This does not inspect link targets. cap-primitives 4.0.2 checks the
/// original leaf before its walk; it does not guarantee this check for a
/// leaf introduced by following a link.
#[cfg(windows)]
pub fn refuse_windows_reserved_path(rel_path: &Path) -> io::Result<()> {
    if rel_path.components().any(|component| {
        matches!(component, std::path::Component::Normal(name) if windows_reserved_component(name))
    }) {
        return Err(windows_reserved_error(rel_path));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn windows_reserved_error(rel_path: &Path) -> io::Error {
    refuse_with(rel_path, ContainedReadRefusalCause::WindowsReservedPath)
}

/// Whether a component is a Windows device spelling refused by cap-primitives
/// 4.0.2, or a console alias. This only classifies the supplied spelling.
#[cfg(any(windows, test))]
pub fn windows_reserved_component(name: &OsStr) -> bool {
    // Match cap's file_prefix: the first dot of a hidden name is not an
    // extension separator. Work on encoded bytes so a non-Unicode extension
    // does not hide a Unicode reserved prefix.
    let bytes = name.as_encoded_bytes();
    let end = bytes
        .get(1..)
        .and_then(|rest| rest.iter().position(|&byte| byte == b'.'))
        .map_or(bytes.len(), |index| index + 1);
    let Ok(stem) = std::str::from_utf8(&bytes[..end]) else {
        return false;
    };
    let stem = stem.trim_end().to_uppercase();
    let cap_device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|digit| {
                matches!(
                    digit,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            });
    let console_alias = matches!(stem.as_str(), "CONIN$" | "CONOUT$");
    cap_device || console_alias
}

/// Whether `bytes` contain a character Win32 and NTFS forbid in a file or
/// directory name: `<`, `>`, `:`, `"`, `|`, `?`, `*` or a control byte in
/// 0x01..=0x1F (0x00 is refused on every platform). Without this check a
/// `:` names an NTFS alternate data stream, as in `name::$DATA`, which is
/// the file's default stream under a spelling that path-based ignore rules
/// do not match.
///
/// Only the component validator, which guards opens on the filesystem,
/// applies it. Git tree and revision membership lookups by raw name do not:
/// a commit made on Unix may track `config?.json`, and its blob stays
/// readable by object ID.
fn windows_forbidden_component(bytes: &[u8]) -> bool {
    bytes.iter().any(|&byte| {
        matches!(byte, b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*') || (1..=0x1f).contains(&byte)
    })
}

pub(crate) fn validate_component(name: &OsStr) -> io::Result<()> {
    let mut components = Path::new(name).components();
    let bytes = name.as_encoded_bytes();
    if !matches!(components.next(), Some(std::path::Component::Normal(part)) if part == name)
        || components.next().is_some()
        || bytes.contains(&0)
        || cfg!(windows)
            && (windows_forbidden_component(bytes)
                || bytes.ends_with(b".")
                || bytes.ends_with(b" "))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid directory component",
        ));
    }
    #[cfg(windows)]
    if windows_reserved_component(name) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(())
}

/// The access mode of a lookup-only directory handle. Such a handle is only
/// searched with `openat` and examined with `fstat`, never listed or read, so
/// it needs no read permission and a search-only (`0111`) directory stays
/// traversable. Other Unix targets have no mount identity for a contained
/// root (`mount_and_policy`), so they keep the plain read mode.
#[cfg(target_os = "linux")]
pub(crate) const LOOKUP_DIRECTORY_ACCESS: libc::c_int = libc::O_PATH;
#[cfg(target_os = "macos")]
pub(crate) const LOOKUP_DIRECTORY_ACCESS: libc::c_int = libc::O_SEARCH;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(crate) const LOOKUP_DIRECTORY_ACCESS: libc::c_int = libc::O_RDONLY;

#[cfg(unix)]
mod native {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    #[cfg(target_os = "linux")]
    fn openat2_raw(dir: &Dir, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<File> {
        // SAFETY: open_how consists entirely of initialized integer fields.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = u64::try_from(flags | libc::O_CLOEXEC).expect("positive open flags");
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
        // SAFETY: the fd remains held and the kernel receives the name and the
        // fully initialized open_how of the stated size.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                name.as_ptr(),
                &how,
                std::mem::size_of_val(&how),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat2 returned a new owned fd.
        Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
    }

    /// Whether `openat2` is unavailable to this process: a kernel older than
    /// 5.6 answers ENOSYS, and a seccomp profile commonly fails the syscall
    /// with EPERM. The probe opens only the already-held root directory, so a
    /// genuine permission failure of the real open is never misread as a
    /// blocked syscall.
    #[cfg(target_os = "linux")]
    fn openat2_unavailable(dir: &Dir) -> bool {
        use std::sync::atomic::{AtomicU8, Ordering};
        const UNTESTED: u8 = 0;
        const AVAILABLE: u8 = 1;
        const BLOCKED: u8 = 2;
        static STATE: AtomicU8 = AtomicU8::new(UNTESTED);
        match STATE.load(Ordering::Relaxed) {
            AVAILABLE => false,
            BLOCKED => true,
            _ => {
                let blocked = match openat2_raw(dir, c".", libc::O_PATH) {
                    Ok(_) => false,
                    Err(error) => {
                        matches!(error.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EPERM))
                    }
                };
                STATE.store(if blocked { BLOCKED } else { AVAILABLE }, Ordering::Relaxed);
                blocked
            }
        }
    }

    // Sixteen attempts tolerate brief rename races while keeping persistent contention bounded.
    #[cfg(target_os = "linux")]
    pub(super) const OPENAT2_ATTEMPTS: usize = 16;

    #[cfg(target_os = "linux")]
    pub(super) fn open_beneath(dir: &Dir, path: &Path, flags: libc::c_int) -> io::Result<File> {
        #[cfg(test)]
        if super::WITHOUT_OPENAT2.with(std::cell::Cell::get) {
            return open_beneath_fallback(dir, path, flags);
        }
        if path.has_root() {
            return Err(refuse(path));
        }
        let name = if path.as_os_str().is_empty() {
            b".".as_slice()
        } else {
            path.as_os_str().as_bytes()
        };
        let name = std::ffi::CString::new(name)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut races = 0;
        loop {
            #[cfg(test)]
            let injected = super::OPENAT2_FAULT.with(|slot| {
                let mut slot = slot.borrow_mut();
                slot.as_mut().is_some_and(|(skip, remaining, attempts)| {
                    attempts.push((name.to_bytes().to_vec(), flags));
                    if *skip > 0 {
                        *skip -= 1;
                        false
                    } else if *remaining > 0 {
                        *remaining -= 1;
                        true
                    } else {
                        false
                    }
                })
            });
            #[cfg(not(test))]
            let injected = false;
            let result = if injected {
                Err(io::Error::from_raw_os_error(libc::EAGAIN))
            } else {
                openat2_raw(dir, &name, flags)
            };
            match result {
                Ok(file) => return Ok(file),
                Err(error) => match error.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => {
                        races += 1;
                        if races == OPENAT2_ATTEMPTS {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                ContainedReadTransient {
                                    rel_path: path.to_owned(),
                                },
                            ));
                        }
                        std::thread::yield_now();
                    }
                    Some(libc::EXDEV) => return Err(refuse(path)),
                    Some(libc::ENOSYS) => return open_beneath_fallback(dir, path, flags),
                    Some(libc::EPERM) if openat2_unavailable(dir) => {
                        return open_beneath_fallback(dir, path, flags);
                    }
                    _ => return Err(error),
                },
            }
        }
    }

    /// Contained resolution without `openat2`: a component-by-component
    /// `openat(O_NOFOLLOW | O_CLOEXEC)` walk from the held root, refusing
    /// `..`, link components, and mount crossings, so the result keeps the
    /// RESOLVE_BENEATH | RESOLVE_NO_XDEV contract. Preceding components are
    /// opened before any `..` is rejected so missing or non-directory prefixes
    /// keep their OS errors; link and `..` refusals delegate to `beneath`'s
    /// `respell`, which resolves contained links and `..` in POSIX order.
    #[cfg(target_os = "linux")]
    pub(super) fn open_beneath_fallback(
        dir: &Dir,
        path: &Path,
        flags: libc::c_int,
    ) -> io::Result<File> {
        #[cfg(test)]
        super::FALLBACK_COUNT.with(|count| count.set(count.get() + 1));
        if path.has_root() {
            return Err(refuse(path));
        }
        let root_mount = linux_mount_id(dir.as_raw_fd())?;
        let require_dir = ends_with_directory_marker(path);
        enum Step<'a> {
            Parent,
            Normal(&'a OsStr),
        }
        let mut steps = Vec::new();
        for component in path.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => steps.push(Step::Parent),
                std::path::Component::Normal(name) => steps.push(Step::Normal(name)),
                std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                    return Err(refuse(path));
                }
            }
        }
        let mut current = dir.try_clone()?.into_std_file();
        let mut parts = steps.iter().peekable();
        while let Some(step) = parts.next() {
            let name = match step {
                Step::Parent => return Err(refuse(path)),
                Step::Normal(name) => name,
            };
            let name = std::ffi::CString::new(name.as_bytes())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let leaf = parts.peek().is_none();
            let open_flags = if leaf {
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC
            } else {
                // O_PATH traverses search-only directories without opening
                // non-directory objects (such as FIFOs) and lets fstat distinguish
                // symlinks (refuse -> respell) from non-directories (ENOTDIR).
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC
            };
            // SAFETY: the parent fd remains held and the name is a terminated
            // single component.
            let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), open_flags) };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::ELOOP) {
                    // A link component is refused; the caller's respell
                    // resolves contained links cleanly.
                    return Err(refuse(path));
                }
                return Err(error);
            }
            // SAFETY: openat returned a new owned fd.
            let next = unsafe { File::from_raw_fd(fd) };
            if !leaf {
                let file_type = next.metadata()?.file_type();
                if file_type.is_symlink() {
                    return Err(refuse(path));
                }
                if !file_type.is_dir() {
                    return Err(io::Error::from(io::ErrorKind::NotADirectory));
                }
            } else if (flags & libc::O_NOFOLLOW) == 0 && next.metadata()?.file_type().is_symlink() {
                // O_PATH | O_NOFOLLOW opens a final link itself; with flags
                // that follow links, refuse so the caller respells a
                // contained link.
                return Err(refuse(path));
            }
            if linux_mount_id(next.as_raw_fd())? != root_mount {
                return Err(refuse(path));
            }
            current = next;
        }
        if require_dir && !current.metadata()?.is_dir() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory));
        }
        Ok(current)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn read_link(dir: &Dir, path: &Path) -> io::Result<PathBuf> {
        let handle = open_beneath(dir, path, libc::O_PATH | libc::O_NOFOLLOW)?;
        read_link_handle(&handle)
    }

    /// Force `read_link` through the component walk: the fallback opens the
    /// final link itself with `O_PATH | O_NOFOLLOW`, and the held fd answers
    /// the readlink. Test-only: production reaches the same walk through
    /// `open_beneath` when `openat2` is unavailable.
    #[cfg(all(target_os = "linux", test))]
    pub(super) fn read_link_fallback(dir: &Dir, path: &Path) -> io::Result<PathBuf> {
        let handle = open_beneath_fallback(dir, path, libc::O_PATH | libc::O_NOFOLLOW)?;
        read_link_handle(&handle)
    }

    #[cfg(target_os = "linux")]
    fn read_link_handle(handle: &File) -> io::Result<PathBuf> {
        use std::os::unix::ffi::OsStringExt;

        let mut target = vec![0_u8; 4096];
        // SAFETY: empty-name lookup reads the link represented by the held
        // O_PATH fd. The kernel can write at most target.len() bytes.
        let len = unsafe {
            libc::readlinkat(
                handle.as_raw_fd(),
                c"".as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = len as usize;
        if len == target.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        target.truncate(len);
        Ok(PathBuf::from(std::ffi::OsString::from_vec(target)))
    }

    pub(super) fn open_root(root: &Path) -> io::Result<Dir> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(root)?;
        Ok(Dir::from_std_file(file))
    }

    pub(super) fn open_root_lookup(root: &Path) -> io::Result<Dir> {
        let path = std::ffi::CString::new(root.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains interior NUL byte",
            )
        })?;
        // SAFETY: path is NUL-terminated and the returned descriptor is owned.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                LOOKUP_DIRECTORY_ACCESS | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: open returned a new, owned descriptor.
        Ok(Dir::from_std_file(unsafe { File::from_raw_fd(fd) }))
    }

    pub(super) fn open_child(dir: &Dir, name: &OsStr, _: ParentLookupPolicy) -> io::Result<Dir> {
        open_child_with_flags(dir, name, libc::O_RDONLY)
    }

    pub(super) fn open_child_lookup(
        dir: &Dir,
        name: &OsStr,
        _: ParentLookupPolicy,
    ) -> io::Result<Dir> {
        open_child_with_flags(dir, name, LOOKUP_DIRECTORY_ACCESS)
    }

    fn open_child_with_flags(dir: &Dir, name: &OsStr, flags: libc::c_int) -> io::Result<Dir> {
        let name = std::ffi::CString::new(name.as_bytes()).expect("validated component");
        // SAFETY: The parent remains held and the name is a terminated single component.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new, owned descriptor.
        Ok(Dir::from_std_file(unsafe { File::from_raw_fd(fd) }))
    }

    pub(super) fn is_nofollow_link(error: &io::Error) -> bool {
        error.raw_os_error() == Some(libc::ELOOP)
    }

    pub(super) fn directory_info(dir: &Dir) -> io::Result<(DirectoryIdentity, ParentLookupPolicy)> {
        let meta = dir.try_clone()?.into_std_file().metadata()?;
        let fd = dir.as_raw_fd();
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs writes the structure on success.
        let fs = unsafe {
            if libc::fstatfs(fd, fs.as_mut_ptr()) == -1 {
                return Err(io::Error::last_os_error());
            }
            fs.assume_init()
        };
        let (mount, policy) = mount_and_policy(fd, &fs)?;
        Ok((
            DirectoryIdentity {
                volume: meta.dev(),
                file: meta.ino(),
                mount,
            },
            policy,
        ))
    }

    /// The mount ID of the object held by `fd`, matching the `mnt_id` of
    /// `/proc/self/mountinfo`. `statx` answers without procfs on kernels 5.8
    /// and newer (`STATX_MNT_ID`); older kernels and filesystems that do not
    /// report a mount ID fall back to `/proc/self/fdinfo`.
    #[cfg(target_os = "linux")]
    pub(super) fn linux_mount_id(fd: std::os::fd::RawFd) -> io::Result<u64> {
        if let Some(mount) = statx_mount_id(fd) {
            return Ok(mount);
        }
        let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
        fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse::<u64>().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "directory mount ID unavailable")
            })
    }

    /// The device, inode and mount ID of the directory that opening `path`
    /// yields right now, in the terms of [`DirectoryIdentity`], or `None` when
    /// the open fails or the kernel reports no mount ID. The open is
    /// [`open_root`], the one [`ContainedRoot::open`] performs, and the handle
    /// is closed on return.
    #[cfg(target_os = "linux")]
    pub(super) fn open_identity(path: &Path) -> Option<(u64, u64, u64)> {
        #[cfg(test)]
        super::PROBES.with(|count| count.set(count.get() + 1));
        let dir = open_root(path).ok()?;
        statx_identity(dir.as_raw_fd(), c"", libc::AT_EMPTY_PATH)
    }

    /// The device, inode and mount ID that `path` names right now, following
    /// links, in the terms of [`DirectoryIdentity`].
    #[cfg(target_os = "linux")]
    pub(super) fn path_identity(path: &Path) -> Option<(u64, u64, u64)> {
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        statx_identity(libc::AT_FDCWD, &name, 0)
    }

    /// Whether the kernel reports mount IDs through `statx` (5.8 and newer),
    /// asked once per process.
    #[cfg(target_os = "linux")]
    pub(super) fn mount_ids_supported() -> bool {
        static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *SUPPORTED.get_or_init(|| statx_identity(libc::AT_FDCWD, c"/", 0).is_some())
    }

    #[cfg(target_os = "linux")]
    fn statx_identity(
        dirfd: std::os::fd::RawFd,
        name: &std::ffi::CStr,
        flags: libc::c_int,
    ) -> Option<(u64, u64, u64)> {
        // SAFETY: stx is valid writable storage of the syscall's stated size
        // and name is a terminated path.
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        let wanted = libc::STATX_INO | libc::STATX_MNT_ID;
        // SAFETY: as above. As in `statx_mount_id`, the call goes through
        // `syscall(2)` because glibc before 2.28 (the manylinux2014 build
        // image) has no `statx` wrapper, so a direct `libc::statx` call fails
        // to link there.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                dirfd,
                name.as_ptr(),
                flags,
                wanted,
                &mut stx,
            )
        };
        if rc != 0 || stx.stx_mask & wanted != wanted {
            return None;
        }
        Some((
            libc::makedev(stx.stx_dev_major, stx.stx_dev_minor),
            stx.stx_ino,
            stx.stx_mnt_id,
        ))
    }

    /// The mount ID reported by `statx`, or `None` when the kernel or the
    /// filesystem does not report one. The call goes through `syscall(2)`
    /// because glibc before 2.28 (the manylinux2014 build image) has no
    /// `statx` wrapper, so a direct `libc::statx` call fails to link there.
    #[cfg(target_os = "linux")]
    pub(super) fn statx_mount_id(fd: std::os::fd::RawFd) -> Option<u64> {
        // SAFETY: stx is valid writable storage of the syscall's stated size;
        // an empty path with AT_EMPTY_PATH names the held fd itself.
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_MNT_ID,
                &mut stx,
            )
        };
        if rc != 0 || stx.stx_mask & libc::STATX_MNT_ID == 0 {
            return None;
        }
        Some(stx.stx_mnt_id)
    }

    #[cfg(target_os = "linux")]
    fn mount_and_policy(
        fd: std::os::fd::RawFd,
        fs: &libc::statfs,
    ) -> io::Result<(u64, ParentLookupPolicy)> {
        use ParentLookupPolicy::*;
        let mount = linux_mount_id(fd)?;
        let policy = match fs.f_type as u32 {
            0xef53 | 0xf2f52010 => {
                // FS_IOC_GETFLAGS is _IOR('f', 1, long).
                let request = libc::_IOR::<libc::c_long>(b'f' as u32, 1);
                let mut flags: libc::c_long = 0;
                // SAFETY: flags points to storage of the ioctl's specified size.
                if unsafe { libc::ioctl(fd, request, &mut flags) } == -1 {
                    Uncertain
                } else if flags & 0x40000000 != 0 {
                    CaseFolding
                } else {
                    ExactSensitive
                }
            }
            0x01021994 | 0x9123683e | 0x858458f6 | 0x794c7630 => ExactSensitive,
            0x2fc12fc1 => std::fs::read_to_string("/proc/self/mountinfo")
                .ok()
                .and_then(|info| {
                    info.lines().find_map(|line| {
                        let (id, fields) = line.split_once(' ')?;
                        if id.parse::<u64>().ok()? != mount {
                            return None;
                        }
                        let (_, superblock) = fields.split_once(" - ")?;
                        let options = superblock.split_ascii_whitespace().nth(2)?;
                        if options.split(',').any(|option| option == "casesensitive") {
                            Some(ExactSensitive)
                        } else if options
                            .split(',')
                            .any(|option| matches!(option, "caseinsensitive" | "mixed"))
                        {
                            Some(CaseFolding)
                        } else {
                            Some(Uncertain)
                        }
                    })
                })
                .unwrap_or(Uncertain),
            _ => Uncertain,
        };
        Ok((mount, policy))
    }

    #[cfg(target_os = "macos")]
    fn mount_and_policy(
        fd: std::os::fd::RawFd,
        fs: &libc::statfs,
    ) -> io::Result<(u64, ParentLookupPolicy)> {
        // SAFETY: macOS fsid_t is two initialized 32-bit words.
        let mount = unsafe { std::mem::transmute::<libc::fsid_t, u64>(fs.f_fsid) };
        // A positive case-sensitivity result does not prove normalization behavior.
        let sensitive = unsafe { libc::fpathconf(fd, libc::_PC_CASE_SENSITIVE) };
        let policy = if sensitive == 0 {
            ParentLookupPolicy::CaseFolding
        } else {
            ParentLookupPolicy::Uncertain
        };
        Ok((mount, policy))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn mount_and_policy(
        _: std::os::fd::RawFd,
        _: &libc::statfs,
    ) -> io::Result<(u64, ParentLookupPolicy)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "directory mount identity unavailable",
        ))
    }
}

#[cfg(windows)]
#[path = "contained_read/windows.rs"]
mod native;

/// Open the file at `rel_path` beneath `root`.
pub fn open_file(root: &Path, rel_path: &Path) -> io::Result<File> {
    ContainedRoot::open(root)?.open_file(rel_path)
}

/// The whole content of the file at `rel_path` beneath `root`.
pub fn read(root: &Path, rel_path: &Path) -> io::Result<Vec<u8>> {
    ContainedRoot::open(root)?.read(rel_path)
}

/// The metadata of what `rel_path` names beneath `root`.
pub fn metadata(root: &Path, rel_path: &Path) -> io::Result<cap_std::fs::Metadata> {
    ContainedRoot::open(root)?.metadata(rel_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use brokk_bifrost_test_macros::hardwon;

    #[cfg(unix)]
    #[test]
    #[hardwon("#21975: relative links can re-enter a workspace and do not prove a closed prefix")]
    fn closed_refused_link_excludes_relative_reentry() {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir().unwrap();
        let workspace = parent.path().join("repo");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("file.js"), "source").unwrap();
        symlink("..", workspace.join("up")).unwrap();
        symlink(parent.path().join("outside"), workspace.join("outside")).unwrap();
        let root = ContainedRoot::open(&workspace).unwrap();
        assert!(!root.proves_closed_refused_link(Path::new("up")));
        assert!(
            root.metadata(Path::new("up/repo/file.js"))
                .unwrap()
                .is_file()
        );
        assert!(root.proves_closed_refused_link(Path::new("outside")));
        assert!(!root.proves_closed_refused_link(Path::new("file.js")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#16096: openat2 EAGAIN from a concurrent rename failed the contained open instead of retrying"
    )]
    fn openat2_eagain_retries_identical_arguments() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("file"), b"data").unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        OPENAT2_FAULT.with(|slot| *slot.borrow_mut() = Some((0, 3, Vec::new())));
        let result = root.open_file(Path::new("file"));
        let (_, _, attempts) = OPENAT2_FAULT.with(|slot| slot.borrow_mut().take().unwrap());
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(attempts.len(), 4);
        assert!(attempts.iter().all(|attempt| attempt == &attempts[0]));
        assert_eq!(attempts[0].0, b"file");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#16096: openat2 EAGAIN from a concurrent rename failed the contained open instead of retrying"
    )]
    fn openat2_eagain_exhaustion_is_transient_without_fallback() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("dir")).unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        FALLBACK_COUNT.with(|count| count.set(0));
        OPENAT2_FAULT
            .with(|slot| *slot.borrow_mut() = Some((0, native::OPENAT2_ATTEMPTS + 1, Vec::new())));
        let error = root.open_file(Path::new("dir")).unwrap_err();
        let (_, _, attempts) = OPENAT2_FAULT.with(|slot| slot.borrow_mut().take().unwrap());
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(transient(&error).unwrap().rel_path, Path::new("dir"));
        assert!(refusal(&error).is_none());
        assert!(!NonRegularFile::is(&error));
        assert_eq!(attempts.len(), native::OPENAT2_ATTEMPTS);
        assert!(attempts.iter().all(|attempt| attempt == &attempts[0]));
        assert_eq!(FALLBACK_COUNT.with(std::cell::Cell::get), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#16096: link respelling turned an exhausted openat2 retry into a containment refusal, which GC skipped as refused"
    )]
    fn respell_propagates_transient_from_metadata_and_readlink() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("target"), b"inside").unwrap();
        symlink(temp.path().join("target"), temp.path().join("link")).unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        for (resolve_only, skip) in [(false, 1), (false, 2), (true, 0), (true, 1)] {
            OPENAT2_FAULT.with(|slot| {
                *slot.borrow_mut() = Some((skip, native::OPENAT2_ATTEMPTS, Vec::new()))
            });
            let error = if resolve_only {
                root.resolve_contained_path(Path::new("link")).unwrap_err()
            } else {
                root.read(Path::new("link")).unwrap_err()
            };
            let (_, _, attempts) = OPENAT2_FAULT.with(|slot| slot.borrow_mut().take().unwrap());
            assert_eq!(attempts.len(), skip + native::OPENAT2_ATTEMPTS);
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            assert!(transient(&error).is_some(), "{error:?}");
            assert!(refusal(&error).is_none(), "{error:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[hardwon(
        "#16096: openat2 EAGAIN from a concurrent rename failed the contained open instead of retrying"
    )]
    fn openat2_concurrent_rename_stress() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, Ordering};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        std::fs::create_dir(path.join("dir")).unwrap();
        std::fs::write(path.join("dir/target"), b"inside").unwrap();
        symlink("dir/target", path.join("file-link")).unwrap();
        symlink("../file-link", path.join("dir/chained")).unwrap();
        std::fs::create_dir(path.join("moving")).unwrap();
        let root = ContainedRoot::open(path).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let renamer = scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    std::fs::rename(path.join("moving"), path.join("moved")).unwrap();
                    std::fs::rename(path.join("moved"), path.join("moving")).unwrap();
                }
            });
            let result = (0..5000).try_for_each(|_| match root.read(Path::new("dir/chained")) {
                Ok(bytes) if bytes == b"inside" => Ok(()),
                Err(error) if transient(&error).is_some() => Ok(()),
                other => Err(format!("unexpected read result: {other:?}")),
            });
            stop.store(true, Ordering::Relaxed);
            renamer.join().unwrap();
            result.unwrap();
        });
    }

    #[test]
    fn windows_device_classifier_matches_cap_stems_and_console_aliases() {
        for name in [
            "CON",
            "prn.txt",
            "aux  .txt",
            "nul\u{2003}.rs",
            "conin$",
            "ConOut$.log",
        ] {
            assert!(windows_reserved_component(OsStr::new(name)), "{name}");
        }
        for prefix in ["COM", "lpt"] {
            for digit in [
                "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³",
            ] {
                let name = format!("{prefix}{digit} .txt");
                assert!(windows_reserved_component(OsStr::new(&name)), "{name}");
            }
        }
        for name in [
            "", ".CON", ".CON.txt", "COM", "COM10", "LPT⁴", "console", "con x", "conin$x",
        ] {
            assert!(!windows_reserved_component(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn windows_reserved_reason_is_also_a_contained_read_refusal() {
        let path = Path::new("dir/COM0.txt");
        let error = windows_reserved_error(path);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let reason = refusal(&error).unwrap().clone();
        assert_eq!(reason.rel_path, path);
        assert_eq!(reason.cause, ContainedReadRefusalCause::WindowsReservedPath);
        assert!(reason.to_string().contains("reserved Windows device name"));
        assert_eq!(
            refusal(&refuse(path)).unwrap().cause,
            ContainedReadRefusalCause::Containment
        );
    }

    #[test]
    fn windows_forbidden_component_covers_the_win32_name_rules() {
        for bytes in [
            b"secret.json::$DATA".as_slice(),
            b"config?.json",
            b"a|b.json",
            b"a<b",
            b"a>b",
            b"a\"b",
            b"a*b",
            b"a\x01b",
            b"a\x1fb",
        ] {
            assert!(windows_forbidden_component(bytes), "{bytes:?}");
        }
        for bytes in [
            b"a.json".as_slice(),
            b"$DATA",
            "\u{4e2d}.rs".as_bytes(),
            b"a b",
            // DEL (0x7F) is allowed by Win32.
            b"a\x7fb",
        ] {
            assert!(!windows_forbidden_component(bytes), "{bytes:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_forbidden_component_names_are_refused_as_invalid_input() {
        let temp = tempfile::tempdir().unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        for name in ["secret.json::$DATA", "config?.json"] {
            let error = root
                .symlink_metadata_at_component(OsStr::new(name))
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_classifier_keeps_a_reserved_stem_with_a_non_unicode_extension() {
        use std::os::windows::ffi::OsStringExt;
        let name = OsString::from_wide(&[
            b'C' as u16,
            b'O' as u16,
            b'M' as u16,
            b'0' as u16,
            b'.' as u16,
            0xd800,
        ]);
        assert!(windows_reserved_component(&name));
    }

    #[cfg(windows)]
    #[test]
    fn requested_windows_reserved_paths_are_refused_and_missing_paths_stay_absent() {
        let temp = tempfile::tempdir().unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        std::fs::write(temp.path().join("ordinary.txt"), b"data").unwrap();
        assert_eq!(root.read(Path::new("ordinary.txt")).unwrap(), b"data");
        for spelling in ["COM0.txt", "dir/NUL.txt", "CONIN$/file", "aux  .txt"] {
            let path = Path::new(spelling);
            for error in [
                root.read(path).unwrap_err(),
                root.metadata(path).unwrap_err(),
                root.symlink_metadata(path).unwrap_err(),
                root.read_link(path).unwrap_err(),
                root.resolve_contained_path(path).unwrap_err(),
                root.read_dir(path).unwrap_err(),
                root.open_sub_dir(path).unwrap_err(),
            ] {
                assert_eq!(
                    refusal(&error).unwrap().cause,
                    ContainedReadRefusalCause::WindowsReservedPath,
                    "{spelling}: {error:?}"
                );
                assert_eq!(refusal(&error).unwrap().rel_path, path);
            }
        }
        let error = root.read(Path::new("missing.txt")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(refusal(&error).is_none());
        assert!(matches!(
            root.probe_child_component(OsStr::new("NUL")),
            ChildComponentProbe::Refused
        ));
        for error in [
            root.open_child_dir(OsStr::new("NUL")).unwrap_err(),
            root.symlink_metadata_at_component(OsStr::new("NUL"))
                .unwrap_err(),
        ] {
            assert_eq!(
                refusal(&error).unwrap().cause,
                ContainedReadRefusalCause::WindowsReservedPath
            );
        }
    }

    #[test]
    fn a_fresh_root_names_itself_only_where_the_check_is_supported() {
        let temp = tempfile::tempdir().unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        let supported = ContainedRoot::reuse_is_supported(temp.path());
        assert_eq!(root.names_held_directory(), supported);
        #[cfg(not(target_os = "linux"))]
        assert!(!supported, "only Linux implements the check");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unsupported_kernel_skips_the_probe_and_a_supported_one_makes_one() {
        let temp = tempfile::tempdir().unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        let probes = || PROBES.with(std::cell::Cell::get);
        let before = probes();
        assert!(!root.names_held_directory_given(false));
        assert_eq!(probes(), before, "no probe without mount ID support");
        if ContainedRoot::reuse_is_supported(temp.path()) {
            let before = probes();
            assert!(root.names_held_directory_given(true));
            assert_eq!(probes(), before + 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_mount_is_part_of_the_compared_identity() {
        let temp = tempfile::tempdir().unwrap();
        let root = ContainedRoot::open(temp.path()).unwrap();
        let identity = root.directory_identity();
        let Some(here) = native::open_identity(temp.path()) else {
            eprintln!("statx reports no mount ID on this kernel; reuse is unsupported");
            return;
        };
        assert_eq!(here, (identity.volume, identity.file, identity.mount));
        // A directory on another mount differs in the mount ID at least.
        let Ok(proc_root) = ContainedRoot::open(Path::new("/proc")) else {
            return;
        };
        let proc_identity = native::open_identity(Path::new("/proc")).unwrap();
        assert_ne!(proc_identity.2, identity.mount);
        assert_eq!(proc_identity.2, proc_root.directory_identity().mount);
    }

    #[test]
    fn a_parent_component_that_leaves_the_root_is_refused_on_every_platform() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("root");
        std::fs::create_dir_all(root.join("inner")).unwrap();
        std::fs::write(outer.path().join("secret"), b"outside").unwrap();
        std::fs::write(root.join("kept"), b"inside").unwrap();

        assert_eq!(read(&root, Path::new("inner/../kept")).unwrap(), b"inside");
        let error = read(&root, Path::new("../secret")).unwrap_err();
        assert_eq!(
            refusal(&error),
            Some(&ContainedReadRefusal {
                rel_path: PathBuf::from("../secret"),
                cause: ContainedReadRefusalCause::Containment,
            }),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#14723: a path component swapped for an outside symlink after the containment check was still opened"
    )]
    fn a_component_swapped_for_an_outside_link_between_check_and_open_is_refused() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("go.mod"), b"module outside\n").unwrap();
        let root = tempfile::tempdir().unwrap();
        let lib = root.path().join("lib");
        std::fs::create_dir(&lib).unwrap();
        std::fs::write(lib.join("go.mod"), b"module inside\n").unwrap();
        let reader = ContainedRoot::open(root.path()).unwrap();
        let rel = Path::new("lib/go.mod");

        // The check sees an in-workspace regular file.
        assert!(reader.metadata(rel).unwrap().is_file());
        // A concurrent writer replaces the directory with an outside link.
        std::fs::remove_dir_all(&lib).unwrap();
        symlink(outside.path(), &lib).unwrap();
        // The open itself decides containment, so the outside file is not read.
        for error in [
            reader.read(rel).unwrap_err(),
            reader.metadata(rel).unwrap_err(),
        ] {
            assert!(refusal(&error).is_some(), "{error:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14723: respelling an absolute link lost the trailing directory requirement")]
    fn directory_markers_require_a_directory_after_respelling() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, "data").unwrap();
        std::os::unix::fs::symlink(&file, root.path().join("absolute")).unwrap();

        for spelling in ["file/", "absolute/", "file/.", "absolute/."] {
            let path = Path::new(spelling);
            assert_eq!(
                read(root.path(), path).unwrap_err().kind(),
                io::ErrorKind::NotADirectory,
                "{spelling}"
            );
            assert_eq!(
                metadata(root.path(), path).unwrap_err().kind(),
                io::ErrorKind::NotADirectory,
                "{spelling}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_that_stay_inside_are_followed_and_links_that_leave_are_refused() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("id_rsa"), b"secret").unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        std::fs::create_dir(path.join("dir")).unwrap();
        std::fs::write(path.join("dir/target"), b"inside").unwrap();
        symlink("dir/target", path.join("file-link")).unwrap();
        symlink("dir", path.join("dir-link")).unwrap();
        // A chain: `dir/chained` resolves through `file-link`, both inside.
        symlink("../file-link", path.join("dir/chained")).unwrap();
        symlink(outside.path().join("id_rsa"), path.join("absolute-out")).unwrap();
        symlink("../outside-sibling", path.join("relative-out")).unwrap();
        symlink(outside.path(), path.join("dir-out")).unwrap();
        // Targets inside the workspace that resolution beneath the root alone
        // would refuse: an absolute target, and a relative one through the
        // root's parent.
        symlink(path.join("dir/target"), path.join("absolute-in")).unwrap();
        let root_name = path.file_name().unwrap().to_str().unwrap();
        symlink(format!("../{root_name}/dir/target"), path.join("parent-in")).unwrap();
        symlink(path.join("dir"), path.join("absolute-dir-in")).unwrap();

        for inside in [
            "file-link",
            "dir-link/target",
            "dir/chained",
            "absolute-in",
            "parent-in",
            "absolute-dir-in/target",
        ] {
            assert_eq!(
                read(path, Path::new(inside)).unwrap(),
                b"inside",
                "{inside}"
            );
        }
        for escaping in ["absolute-out", "relative-out", "dir-out/id_rsa"] {
            let error = read(path, Path::new(escaping)).unwrap_err();
            assert!(refusal(&error).is_some(), "{escaping}: {error:?}");
        }

        // A dangling link to a missing file inside the workspace is absent,
        // not refused, whether its target is relative or absolute.
        symlink("dir/missing", path.join("dangling-relative")).unwrap();
        symlink(path.join("dir/missing"), path.join("dangling-absolute")).unwrap();
        // A regular file followed by `..` is not a directory to leave.
        symlink(path.join("dir/target/../target"), path.join("file-dotdot")).unwrap();
        assert!(read(path, Path::new("file-dotdot")).is_err());
        // A trailing separator or `.` requires a directory, so a regular file
        // so named is not read.
        let mut slash = path.join("dir/target").into_os_string();
        slash.push("/");
        symlink(&slash, path.join("file-slash")).unwrap();
        symlink(path.join("dir/target/."), path.join("file-dot")).unwrap();
        for marked in ["file-slash", "file-dot"] {
            assert!(read(path, Path::new(marked)).is_err(), "{marked}");
        }
        // A directory link so marked still reaches the files below it.
        let mut dir_slash = path.join("dir").into_os_string();
        dir_slash.push("/");
        symlink(&dir_slash, path.join("dir-slash")).unwrap();
        symlink(path.join("dir/."), path.join("dir-dot")).unwrap();
        for marked in ["dir-slash/target", "dir-dot/target"] {
            assert_eq!(
                read(path, Path::new(marked)).unwrap(),
                b"inside",
                "{marked}"
            );
        }
        // An absolute link to the root itself is a directory.
        symlink(path, path.join("root-link")).unwrap();
        assert!(metadata(path, Path::new("root-link")).unwrap().is_dir());
        assert_eq!(
            read(path, Path::new("root-link/dir/target")).unwrap(),
            b"inside"
        );
        for marked in ["dir-slash", "dir-dot"] {
            assert!(
                metadata(path, Path::new(marked)).unwrap().is_dir(),
                "{marked}"
            );
        }
        // A missing directory on an in-workspace link's path is absent too.
        symlink(path.join("optional/config"), path.join("missing-parent")).unwrap();
        let error = read(path, Path::new("missing-parent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error:?}");
        for dangling in ["dangling-relative", "dangling-absolute"] {
            let error = read(path, Path::new(dangling)).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::NotFound,
                "{dangling}: {error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14267: a selected path replaced by a FIFO blocked the read waiting for a writer")]
    fn a_fifo_is_refused_without_blocking() {
        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("pipe.py");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        // A blocking open would wait here forever: no writer ever opens it.
        let error = read(root.path(), Path::new("pipe.py")).unwrap_err();
        assert!(NonRegularFile::is(&error), "{error:?}");
        std::fs::create_dir(root.path().join("dir")).unwrap();
        let error = read(root.path(), Path::new("dir")).unwrap_err();
        assert!(
            NonRegularFile::is(&error),
            "a directory is not a file: {error:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat_fallback_walk_keeps_containment_without_openat2() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"outside").unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        std::fs::create_dir_all(path.join("dir/nested")).unwrap();
        std::fs::write(path.join("file"), b"leaf").unwrap();
        std::fs::write(path.join("dir/sibling"), b"sibling").unwrap();
        std::fs::write(path.join("dir/nested/deep"), b"deep").unwrap();
        symlink("file", path.join("link")).unwrap();
        symlink("dir", path.join("dir-link")).unwrap();
        symlink("dir/nested", path.join("nested-link")).unwrap();
        symlink(outside.path().join("secret"), path.join("out")).unwrap();
        symlink(outside.path(), path.join("out-dir")).unwrap();
        symlink("../escaped", path.join("dotdot-out")).unwrap();

        let reader = ContainedRoot::open(path).unwrap();
        let dir = &reader.dir;
        let fallback_read = |rel: &Path| -> io::Result<Vec<u8>> {
            let mut opened = reader.beneath(rel, |path| {
                native::open_beneath_fallback(dir, path, libc::O_RDONLY)
            })?;
            let mut bytes = Vec::new();
            opened.read_to_end(&mut bytes)?;
            Ok(bytes)
        };

        // Ordinary and nested files open and read through the walk.
        assert_eq!(fallback_read(Path::new("file")).unwrap(), b"leaf");
        assert_eq!(
            fallback_read(Path::new("dir/nested/deep")).unwrap(),
            b"deep"
        );
        // Metadata of a file and of a link itself, as `metadata` and
        // `symlink_metadata` request them.
        let metadata = native::open_beneath_fallback(dir, Path::new("file"), libc::O_PATH).unwrap();
        assert!(metadata.metadata().unwrap().is_file());
        let link_metadata =
            native::open_beneath_fallback(dir, Path::new("link"), libc::O_PATH | libc::O_NOFOLLOW)
                .unwrap();
        assert!(link_metadata.metadata().unwrap().file_type().is_symlink());
        // A contained final link is refused by the walk and resolved by
        // respell, exactly as the openat2 path resolves it through beneath.
        assert_eq!(fallback_read(Path::new("link")).unwrap(), b"leaf");
        // A contained directory link as an intermediate component.
        assert_eq!(
            fallback_read(Path::new("dir-link/nested/deep")).unwrap(),
            b"deep"
        );
        // read_link reads the link target through the fallback walk.
        assert_eq!(
            native::read_link_fallback(dir, Path::new("link")).unwrap(),
            PathBuf::from("file")
        );
        assert_eq!(
            native::read_link_fallback(dir, Path::new("dir-link")).unwrap(),
            PathBuf::from("dir")
        );
        // An escaping link, an escaping link before `..`, and a `..` above the
        // root are refused.
        for escaping in ["out", "out-dir/../file", "dotdot-out", "../escaped"] {
            let error = fallback_read(Path::new(escaping)).unwrap_err();
            assert!(refusal(&error).is_some(), "{escaping}: {error:?}");
        }
        // Contained `..` follows POSIX link order (`nested-link -> dir/nested`,
        // so `nested-link/../sibling` resolves to `dir/sibling`, not `./sibling`).
        assert_eq!(
            fallback_read(Path::new("dir/nested/../sibling")).unwrap(),
            b"sibling"
        );
        assert_eq!(
            fallback_read(Path::new("nested-link/../sibling")).unwrap(),
            b"sibling"
        );
        // Missing or non-directory prefixes before `..` keep their OS errors
        // instead of lexically collapsing away.
        assert_eq!(
            fallback_read(Path::new("missing/../file"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            fallback_read(Path::new("file/../file")).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
        // A trailing directory marker still requires a directory.
        let error = fallback_read(Path::new("file/")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory, "{error:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_identity_prefers_statx_and_agrees_with_directory_identity() {
        use std::os::fd::AsRawFd;
        let root = tempfile::tempdir().unwrap();
        let reader = ContainedRoot::open(root.path()).unwrap();
        let fd = reader.dir.as_raw_fd();
        let mount = native::linux_mount_id(fd).unwrap();
        assert_eq!(mount, reader.directory_identity().mount);
        // On kernels reporting STATX_MNT_ID (>= 5.8) the statx answer is the
        // one directory_identity computed, with no procfs read involved.
        if let Some(statx_mount) = native::statx_mount_id(fd) {
            assert_eq!(statx_mount, mount);
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: a provider subroot opened through a link or a multi-component path escaped its parent"
    )]
    fn a_child_directory_opens_one_component_without_following_links() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("go.mod"), b"module outside\n").unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        std::fs::create_dir_all(path.join("a/b")).unwrap();
        std::fs::write(path.join("a/b/go.mod"), b"module inside\n").unwrap();
        std::fs::write(path.join("file"), b"data").unwrap();
        symlink(outside.path(), path.join("escape")).unwrap();
        symlink("a", path.join("inside-link")).unwrap();
        let parent = ContainedRoot::open(path).unwrap();

        let a = parent.open_child_dir(OsStr::new("a")).unwrap();
        let b = a.open_child_dir(OsStr::new("b")).unwrap();
        assert_eq!(b.read(Path::new("go.mod")).unwrap(), b"module inside\n");
        assert_eq!(
            b.read_dir(Path::new("")).unwrap()[0].0,
            OsString::from("go.mod")
        );
        // A subroot resolves beneath itself, not beneath its parent.
        assert!(refusal(&b.read(Path::new("../../file")).unwrap_err()).is_some());

        for link in ["escape", "inside-link"] {
            let error = parent.open_child_dir(OsStr::new(link)).err().unwrap();
            assert!(refusal(&error).is_some(), "{link}: {error:?}");
        }
        for spelling in ["a/b", "..", ".", "", "/abs"] {
            let error = parent.open_child_dir(OsStr::new(spelling)).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{spelling:?}");
        }
        let error = parent.open_child_dir(OsStr::new("file")).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
        let error = parent.open_child_dir(OsStr::new("missing")).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#16033: a no-follow open refusing an in-root link reported that the path resolves outside the workspace"
    )]
    fn a_refusal_names_its_reason() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("root");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(outer.path().join("secret"), b"outside").unwrap();
        symlink("a", root.join("inside-link")).unwrap();
        let parent = ContainedRoot::open(&root).unwrap();

        // The link stays in the root; the open refuses it only because it
        // never follows a link.
        assert!(parent.read_dir(Path::new("inside-link")).is_ok());
        let error = parent
            .open_child_dir(OsStr::new("inside-link"))
            .err()
            .unwrap();
        assert_eq!(
            refusal(&error).unwrap().to_string(),
            "inside-link is a symbolic link, which this read does not follow; the read was refused"
        );

        let error = parent.read(Path::new("../secret")).unwrap_err();
        assert_eq!(
            refusal(&error).unwrap().to_string(),
            "../secret resolves outside the workspace; the read was refused"
        );

        #[cfg(target_os = "linux")]
        if let Ok(host) = ContainedRoot::open(Path::new("/"))
            && let Some(proc_identity) = native::open_identity(Path::new("/proc"))
            && proc_identity.2 != host.directory_identity().mount
        {
            let error = host.open_child_dir(OsStr::new("proc")).err().unwrap();
            assert_eq!(
                refusal(&error).unwrap().to_string(),
                "proc is on a different mount than its parent directory; the read was refused"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: absolute links inside a symlinked host GOROOT or GOMODCACHE were refused as escapes"
    )]
    fn absolute_links_inside_a_symlinked_host_root_work_and_escaping_links_refuse() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"outside").unwrap();
        let installation = tempfile::tempdir().unwrap();
        let real = installation.path().join("go1.23");
        std::fs::create_dir_all(real.join("src/fmt")).unwrap();
        std::fs::write(real.join("src/fmt/print.go"), b"package fmt\n").unwrap();
        // The host selects `GOROOT=<installation>/go`, a link to the release.
        let host = installation.path().join("go");
        symlink(&real, &host).unwrap();
        // Absolute links inside the installation, spelled through the host
        // link and through its target.
        symlink(
            host.join("src/fmt/print.go"),
            real.join("src/via-host-link.go"),
        )
        .unwrap();
        symlink(
            real.canonicalize().unwrap().join("src/fmt/print.go"),
            real.join("src/via-target.go"),
        )
        .unwrap();
        symlink(outside.path().join("secret"), real.join("src/escape.go")).unwrap();

        let root = ContainedRoot::open(&host).unwrap();
        let src = root.open_child_dir(OsStr::new("src")).unwrap();
        for inside in ["via-host-link.go", "via-target.go", "fmt/print.go"] {
            assert_eq!(
                src.read(Path::new(inside)).unwrap(),
                b"package fmt\n",
                "{inside}"
            );
        }
        let error = src.read(Path::new("escape.go")).unwrap_err();
        assert!(refusal(&error).is_some(), "{error:?}");
        assert!(
            src.symlink_metadata(Path::new("escape.go"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            src.read_link(Path::new("escape.go")).unwrap(),
            outside.path().join("secret")
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#15530: resolving an absolute link canonicalized the held root's path again, so a swapped parent redirected it"
    )]
    fn link_resolution_uses_the_canonical_root_of_the_held_handle() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"outside").unwrap();
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let sub_path = base.join("sub");
        std::fs::create_dir(&sub_path).unwrap();
        std::fs::write(sub_path.join("inside.go"), b"inside").unwrap();
        symlink(
            outside.path().join("secret"),
            sub_path.join("link_outside.go"),
        )
        .unwrap();
        symlink(sub_path.join("inside.go"), sub_path.join("link_inside.go")).unwrap();
        let parent = ContainedRoot::open(&base).unwrap();
        let sub = parent.open_child_dir(OsStr::new("sub")).unwrap();
        assert_eq!(sub.read(Path::new("link_inside.go")).unwrap(), b"inside");

        // The ambient name now leads out; the held handle does not follow it.
        std::fs::rename(&sub_path, base.join("sub_moved")).unwrap();
        symlink(outside.path(), &sub_path).unwrap();
        assert_eq!(sub.read(Path::new("link_inside.go")).unwrap(), b"inside");
        let error = sub.read(Path::new("link_outside.go")).unwrap_err();
        assert!(refusal(&error).is_some(), "{error:?}");
        assert_eq!(
            sub.resolve_contained_path(Path::new("link_inside.go"))
                .unwrap(),
            PathBuf::from("inside.go")
        );
        assert!(
            sub.resolve_contained_path(Path::new("link_outside.go"))
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    mod pinned {
        use super::*;
        use brokk_bifrost_test_macros::hardwon;
        use std::os::unix::fs::symlink;

        /// Run the same open with `openat2` and with its component-walk
        /// replacement; both must agree.
        fn both(
            root: &Path,
            rel: &str,
            forbidden: impl Fn(u64, u64) -> bool + Copy,
        ) -> [io::Result<Option<File>>; 2] {
            let reader = ContainedRoot::open(root).unwrap();
            let first = reader.open_regular_file_if_allowed(Path::new(rel), forbidden);
            WITHOUT_OPENAT2.with(|flag| flag.set(true));
            let second = reader.open_regular_file_if_allowed(Path::new(rel), forbidden);
            WITHOUT_OPENAT2.with(|flag| flag.set(false));
            [first, second]
        }

        fn read_all(file: Option<File>) -> Vec<u8> {
            let mut bytes = Vec::new();
            file.unwrap().read_to_end(&mut bytes).unwrap();
            bytes
        }

        #[test]
        #[hardwon(
            "#15494: a pre-open identity check could be raced by a swap; the pinned inode is judged instead"
        )]
        fn a_pinned_regular_file_is_read_and_a_forbidden_identity_is_never_opened() {
            use std::os::unix::fs::MetadataExt;
            let root = tempfile::tempdir().unwrap();
            let path = root.path();
            std::fs::create_dir(path.join("dir")).unwrap();
            std::fs::write(path.join("dir/target"), b"inside").unwrap();
            let metadata = std::fs::metadata(path.join("dir/target")).unwrap();
            let identity = (metadata.dev(), metadata.ino());
            for spelling in ["dir/target", "dir/../dir/./target"] {
                for result in both(path, spelling, |_, _| false) {
                    assert_eq!(read_all(result.unwrap()), b"inside", "{spelling}");
                }
                for result in both(path, spelling, |dev, ino| (dev, ino) == identity) {
                    assert!(result.unwrap().is_none(), "{spelling}");
                }
            }
        }

        #[test]
        #[hardwon(
            "#15494: a path swapped for a live store after the check was opened and closed, releasing its locks"
        )]
        fn a_path_swapped_after_the_pin_still_reads_the_pinned_inode() {
            for without_openat2 in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let path = root.path();
                std::fs::write(path.join("source.rs"), b"original").unwrap();
                std::fs::write(path.join("replacement"), b"swapped").unwrap();
                let swap_from = path.join("replacement");
                let swap_to = path.join("source.rs");
                after_path_pin_once(move || std::fs::rename(swap_from, swap_to).unwrap());
                WITHOUT_OPENAT2.with(|flag| flag.set(without_openat2));
                let file = ContainedRoot::open(path)
                    .unwrap()
                    .open_regular_file_if_allowed(Path::new("source.rs"), |_, _| false)
                    .unwrap();
                WITHOUT_OPENAT2.with(|flag| flag.set(false));
                assert_eq!(
                    read_all(file),
                    b"original",
                    "without_openat2={without_openat2}"
                );
                assert_eq!(std::fs::read(path.join("source.rs")).unwrap(), b"swapped");
            }
        }

        #[test]
        fn links_inside_follow_and_links_outside_are_refused_on_both_paths() {
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("id_rsa"), b"secret").unwrap();
            let root = tempfile::tempdir().unwrap();
            let path = root.path();
            std::fs::create_dir(path.join("dir")).unwrap();
            std::fs::write(path.join("dir/target"), b"inside").unwrap();
            symlink("dir/target", path.join("relative-link")).unwrap();
            symlink("dir", path.join("dir-link")).unwrap();
            // An absolute link back into the root: `openat2` refuses it and
            // `respell` supplies the in-root spelling, without a data open.
            symlink(path.join("dir/target"), path.join("absolute-in")).unwrap();
            symlink(path.join("dir"), path.join("absolute-dir-in")).unwrap();
            symlink(outside.path().join("id_rsa"), path.join("absolute-out")).unwrap();
            symlink("../outside-sibling", path.join("relative-out")).unwrap();
            symlink(outside.path(), path.join("dir-out")).unwrap();
            for inside in [
                "relative-link",
                "dir-link/target",
                "absolute-in",
                "absolute-dir-in/target",
                "dir/../relative-link",
            ] {
                for result in both(path, inside, |_, _| false) {
                    assert_eq!(read_all(result.unwrap()), b"inside", "{inside}");
                }
            }
            for escaping in ["absolute-out", "relative-out", "dir-out/id_rsa", "../x"] {
                for result in both(path, escaping, |_, _| false) {
                    let error = result.unwrap_err();
                    assert!(refusal(&error).is_some(), "{escaping}: {error:?}");
                }
            }
        }

        #[test]
        fn error_kinds_match_open_file_on_both_paths() {
            let root = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let path = root.path();
            std::fs::create_dir(path.join("dir")).unwrap();
            std::fs::write(path.join("file"), b"data").unwrap();
            symlink("dir", path.join("dir-link")).unwrap();
            symlink(outside.path(), path.join("outside-dir-link")).unwrap();
            symlink("missing", path.join("dangling")).unwrap();
            symlink(path.join("missing"), path.join("dangling-absolute")).unwrap();
            symlink("dangling", path.join("loop-a")).unwrap();
            let fifo =
                std::ffi::CString::new(path.join("pipe").as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let reader = ContainedRoot::open(path).unwrap();
            for rel in [
                "missing",
                "dangling",
                "dangling-absolute",
                "loop-a",
                "dir/missing",
                "file/child",
                "file/",
                "dir",
                "dir-link/",
                "dir-link/.",
                "outside-dir-link/",
                "outside-dir-link/.",
                "pipe",
            ] {
                let expected = reader.open_file(Path::new(rel)).unwrap_err();
                for result in both(path, rel, |_, _| false) {
                    let error = result.unwrap_err();
                    assert_eq!(
                        error.kind(),
                        expected.kind(),
                        "{rel}: {error:?} vs {expected:?}"
                    );
                    assert_eq!(
                        NonRegularFile::is(&error),
                        NonRegularFile::is(&expected),
                        "{rel}"
                    );
                    assert_eq!(
                        refusal(&error).is_some(),
                        refusal(&expected).is_some(),
                        "{rel}"
                    );
                }
            }
            assert_eq!(
                reader
                    .open_file(Path::new("file/child"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotADirectory
            );
            assert_eq!(
                reader.open_file(Path::new("dangling")).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert!(NonRegularFile::is(
                &reader.open_file(Path::new("dir-link/")).unwrap_err()
            ));
            assert!(
                refusal(
                    &reader
                        .open_file(Path::new("outside-dir-link/"))
                        .unwrap_err()
                )
                .is_some()
            );
        }

        #[test]
        fn procfs_unavailable_falls_back_to_contained_open_after_identity_veto() {
            use std::os::unix::fs::MetadataExt;
            let root = tempfile::tempdir().unwrap();
            let path = root.path();
            std::fs::write(path.join("live.rs"), b"modified-on-disk").unwrap();
            let meta = std::fs::metadata(path.join("live.rs")).unwrap();
            let identity = (meta.dev(), meta.ino());
            let reader = ContainedRoot::open(path).unwrap();
            WITHOUT_PROCFS.with(|flag| flag.set(true));
            let opened = reader.open_regular_file_if_allowed(Path::new("live.rs"), |_, _| false);
            let vetoed = reader
                .open_regular_file_if_allowed(Path::new("live.rs"), |d, i| (d, i) == identity);
            let missing = reader.open_regular_file_if_allowed(Path::new("absent.rs"), |_, _| false);
            WITHOUT_PROCFS.with(|flag| flag.set(false));
            assert_eq!(read_all(opened.unwrap()), b"modified-on-disk");
            assert!(vetoed.unwrap().is_none());
            assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
        }
    }
}
