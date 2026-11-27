//! Repository reads that stay within the checkout.
//!
//! Every read of a file inside an analyzed workspace goes through
//! [`ContainedRoot`]. A workspace-relative path is resolved beneath the root
//! directory at open time: a symbolic link or `..` component may move within
//! the workspace, but a path that would leave it is refused, and the refusal is
//! decided by the same system call that opens the file, so a concurrent writer
//! cannot swap a path component for a link between a check and the open.
//!
//! `cap-std` supplies the resolution: `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_MAGICLINKS)` on Linux, and a component-by-component walk that
//! opens each component without following links, resolving each link it meets
//! against the retained directory handles, elsewhere (macOS, Windows, and
//! Linux kernels without `openat2`).
//!
//! A refused path is reported as an [`io::Error`] whose payload is a
//! [`ContainedReadRefusal`]; [`refusal`] recognizes it. Callers record it as a
//! refusal rather than treating it as an absent file.
//!
//! The containment contract this module and its callers keep:
//! - No repository read opens or resolves a path outside the root it is
//!   resolved beneath: the checkout root of a single-root workspace. In a
//!   multi-root workspace that root is the checkouts' common ancestor, not
//!   the owning checkout (#14869).
//! - A refusal is reported as a typed reason, never as absence.
//! - A symlinked file is listed only when this reader accepts it.
//! - A directory below a root is derived from the root's held handle with
//!   [`ContainedRoot::open_child_dir`], one component at a time and never
//!   through a link, so a path that someone else can change is never reopened
//!   as a trusted anchor (#15530).
//!
//! Mounts inside the checkout are host configuration, not repository content,
//! and are crossed. The portable component walk (macOS, Windows, Linux
//! without `openat2`) does not defend against a concurrent process renaming
//! already-opened directories out of the checkout.

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// A workspace-relative path whose resolution would leave the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedReadRefusal {
    pub rel_path: PathBuf,
}

impl fmt::Display for ContainedReadRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} resolves outside the workspace; the read was refused",
            crate::path_utils::workspace_relative_slash_path(&self.rel_path)
        )
    }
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

/// One opened workspace root. Paths are resolved beneath it.
pub struct ContainedRoot {
    root: PathBuf,
    /// The canonical spelling of the root, taken once when the root was opened
    /// and derived from it for each child, so resolving a link never asks the
    /// filesystem about a path that someone else can change.
    canonical_root: Option<PathBuf>,
    dir: Dir,
}

impl ContainedRoot {
    /// Open `root`, which the caller selected and therefore trusts, including
    /// any link in its own path.
    pub fn open(root: &Path) -> io::Result<Self> {
        let dir = Dir::open_ambient_dir(root, ambient_authority())?;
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
        Ok(Self {
            root: root.to_path_buf(),
            canonical_root: canonical,
            dir,
        })
    }

    /// Open the regular file at `rel_path` for reading. The open is
    /// nonblocking, so a FIFO substituted at the path cannot stall it before
    /// the opened handle is checked; anything but a regular file is refused
    /// as [`NonRegularFile`].
    pub fn open_file(&self, rel_path: &Path) -> io::Result<File> {
        let opened = self.beneath(rel_path, |path| {
            let mut options = cap_std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NONBLOCK);
            }
            self.dir.open_with(path, &options)
        });
        let file = match opened {
            Ok(file) => file.into_std(),
            Err(error) => {
                // Sockets can fail during open. Classify only through the
                // same root, and preserve explicit containment refusals.
                if refusal(&error).is_none()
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
                self.dir.metadata(path)
            }
        })
    }

    /// Contained metadata without following a link in the final component.
    pub fn symlink_metadata(&self, rel_path: &Path) -> io::Result<cap_std::fs::Metadata> {
        let (parent, name) = entry_parts(rel_path)?;
        self.beneath(parent, |path| self.dir.symlink_metadata(path.join(name)))
    }

    /// The text of the link at `rel_path`, without following it. The text is
    /// not resolved or checked, so it can name a path outside the root.
    pub fn read_link(&self, rel_path: &Path) -> io::Result<PathBuf> {
        let (parent, name) = entry_parts(rel_path)?;
        self.beneath(parent, |path| self.dir.read_link_contents(path.join(name)))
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

    /// The directory named by the single path component `name`, as a root of
    /// its own. The component is opened relative to this root's held handle
    /// and is never resolved through a link: a link there is refused whether
    /// or not its target is inside this root, and a non-directory is
    /// `NotADirectory`. Deriving a subroot from a retained parent this way
    /// never promotes a path that someone else can change to a trusted anchor,
    /// which [`ContainedRoot::open`] would.
    ///
    /// On Unix the opened directory is compared with the one `lstat` reported,
    /// so a component swapped for a link between the two is refused. The
    /// portable walk elsewhere keeps the module's documented limitation.
    pub fn open_child_dir(&self, name: &OsStr) -> io::Result<ContainedRoot> {
        let child = Path::new(name);
        let mut components = child.components();
        let single_normal_component = matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(only)), None) if only == name
        );
        if !single_normal_component {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name:?} is not a single normal path component"),
            ));
        }
        let refused = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                ContainedReadRefusal {
                    rel_path: child.to_path_buf(),
                },
            )
        };
        let before = self.dir.symlink_metadata(child)?;
        if before.file_type().is_symlink() {
            return Err(refused());
        }
        if !before.is_dir() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory));
        }
        let dir = self.dir.open_dir(child)?;
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt;
            let opened = dir.dir_metadata()?;
            if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
                return Err(refused());
            }
        }
        // The child is no link and the same directory the lstat saw, so its
        // canonical spelling is the parent's below it.
        Ok(ContainedRoot {
            root: self.root.join(child),
            canonical_root: self.canonical_root.as_ref().map(|root| root.join(child)),
            dir,
        })
    }

    /// The link-free spelling of `rel_path` beneath this root, resolved one
    /// component at a time through the held handle. A path that leaves the
    /// root is refused. A missing final component is kept.
    pub fn resolve_contained_path(&self, rel_path: &Path) -> io::Result<PathBuf> {
        self.respell(rel_path).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                ContainedReadRefusal {
                    rel_path: rel_path.to_path_buf(),
                },
            )
        })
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
        let error = match operation(rel_path) {
            Ok(value) => return Ok(value),
            Err(error) => classify(error, rel_path),
        };
        if refusal(&error).is_none() {
            return Err(error);
        }
        match self.respell(rel_path) {
            Some(inside) if inside != rel_path => match operation(&inside) {
                Ok(value) => Ok(value),
                Err(retry) if is_escape(&retry) => Err(error),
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
    fn respell(&self, rel_path: &Path) -> Option<PathBuf> {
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
        push(&mut pending, rel_path)?;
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
                Step::Parent if above_root => return None,
                Step::Parent => {
                    if !resolved.pop() {
                        above_root = true;
                    }
                    continue;
                }
                Step::Name(name) if above_root => {
                    (canonical_root.as_deref()?.file_name() == Some(name.as_os_str()))
                        .then_some(())?;
                    above_root = false;
                    continue;
                }
                Step::Name(name) => name,
            };
            let candidate = resolved.join(&name);
            match self.dir.symlink_metadata(&candidate) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    links += 1;
                    if links > MAX_LINKS {
                        return None;
                    }
                    let target = self.dir.read_link_contents(&candidate).ok()?;
                    // Later steps already require a directory, so only a final
                    // link's marker adds the requirement.
                    if pending.is_empty() && ends_with_directory_marker(&target) {
                        require_dir = true;
                    }
                    if target.has_root() {
                        let inside = canonical_root
                            .as_deref()
                            .and_then(|root| target.strip_prefix(root).ok())
                            .or_else(|| target.strip_prefix(&self.root).ok())?;
                        resolved = PathBuf::new();
                        push(&mut pending, inside)?;
                    } else {
                        push(&mut pending, &target)?;
                    }
                }
                // A component that more steps follow must be a directory, as
                // in the original lookup: `file/..` is not `.`.
                Ok(metadata) if !pending.is_empty() && !metadata.is_dir() => return None,
                Ok(_) => resolved = candidate,
                // A missing component, final or not, leaves the path absent.
                // The retry keeps every remaining step, so it opens the
                // intended path or fails, never a shorter one that appeared.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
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
                    return Some(absent);
                }
                Err(_) => return None,
            }
        }
        if above_root {
            return None;
        }
        if require_dir {
            // Preserve the directory requirement in the retry itself, even
            // if the final component changes between resolution and open.
            resolved.push(".");
        }
        Some(resolved)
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
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            ContainedReadRefusal {
                rel_path: rel_path.to_path_buf(),
            },
        );
    }
    error
}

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
                rel_path: PathBuf::from("../secret")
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
}
