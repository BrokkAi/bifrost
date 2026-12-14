use git2::Repository;
use std::path::{Component, Path, PathBuf};

pub fn parse_rev_path(input: &str) -> Option<(&str, &str)> {
    let (rev, path) = input.split_once(':')?;
    if rev.is_empty() || path.is_empty() {
        return None;
    }
    if crate::path_utils::is_windows_absolute_path(input) {
        return None;
    }
    // Git revisions never begin with a separator, so a rooted spelling is a
    // path: a Windows verbatim or UNC root (`\\?\C:\x`, `\\server\share`)
    // has its first colon inside the root, not after a revision.
    if rev.starts_with(['/', '\\']) {
        return None;
    }
    Some((rev, path))
}

pub fn resolve_git_file_path(path: &str, workspace_root: &Path) -> PathBuf {
    let path = path.trim();
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return normalize_path_lexically(PathBuf::from(home).join(rest));
    }

    let raw = Path::new(path);
    if raw.is_absolute() {
        normalize_path_lexically(raw.to_path_buf())
    } else {
        normalize_path_lexically(workspace_root.join(raw))
    }
}

fn normalize_path_lexically(path: PathBuf) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => {
                crate::path_normalization::push_literal_component(&mut normalized, part);
            }
            Component::RootDir | Component::Prefix(_) => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use git2::Signature;

    use super::{parse_rev_path, resolve_git_file_path};
    use crate::gitblob::test_repo::init_repo;

    fn commit(repo: &git2::Repository) -> String {
        let signature = Signature::now("T", "t@example.com").unwrap();
        crate::test_git_support::commit_all_with_deletions(repo, "fixture", &signature).to_string()
    }

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: historical lookup used live paths and confused missing objects with missing entries"
    )]
    fn pinned_revision_tree_keeps_modes_and_distinguishes_missing_objects() {
        use super::{
            PinnedRevisionTree, RevisionEntryMode, RevisionOdbError, RevisionPathDecision::*,
        };

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        write(root, "dir/live.rs", b"old");
        let first = commit(&repo);
        let previous = repo
            .find_commit(git2::Oid::from_str(&first).unwrap())
            .unwrap();
        let mut builder = repo.treebuilder(Some(&previous.tree().unwrap())).unwrap();
        let executable = repo.blob(b"historical executable").unwrap();
        let empty_tree = repo.treebuilder(None).unwrap().write().unwrap();
        let link = repo.blob(b"dir").unwrap();
        builder.insert("empty", empty_tree, 0o040000).unwrap();
        builder.insert("program", executable, 0o100755).unwrap();
        builder.insert("link", link, 0o120000).unwrap();
        builder.insert("foreign", previous.id(), 0o160000).unwrap();
        let signature = Signature::now("T", "t@example.com").unwrap();
        let tree = repo.find_tree(builder.write().unwrap()).unwrap();
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "modes",
            &tree,
            &[&previous],
        )
        .unwrap();
        let pinned = PinnedRevisionTree::open(root, "HEAD").unwrap();

        fs::rename(root.join("dir"), root.join("moved")).unwrap();
        std::os::unix::fs::symlink("moved", root.join("dir")).unwrap();
        commit(&repo);
        assert_ne!(
            repo.head().unwrap().peel_to_commit().unwrap().tree_id(),
            pinned.tree_id()
        );
        assert_eq!(
            pinned.lookup(Path::new("dir/live.rs")).unwrap(),
            File {
                oid: repo.blob(b"old").unwrap(),
                mode: RevisionEntryMode::Regular,
            }
        );
        assert_eq!(pinned.lookup(Path::new("moved/live.rs")).unwrap(), Absent);
        for path in ["link", "link/live.rs"] {
            assert_eq!(pinned.lookup(Path::new(path)).unwrap(), Refused);
        }
        for path in ["foreign", "foreign/live.rs"] {
            assert_eq!(pinned.lookup(Path::new(path)).unwrap(), Indeterminate);
        }
        assert_eq!(pinned.lookup(Path::new("empty")).unwrap(), Directory);
        assert!(pinned.lookup(Path::new("../dir/live.rs")).is_err());
        let inventory = pinned.inventory().unwrap();
        assert!(
            inventory
                .iter()
                .any(|entry| entry.path == b"empty" && entry.mode == RevisionEntryMode::Directory)
        );
        assert!(
            inventory
                .iter()
                .any(|entry| entry.path == b"link" && entry.mode == RevisionEntryMode::Symlink)
        );
        assert!(
            inventory
                .iter()
                .any(|entry| entry.path == b"foreign" && entry.mode == RevisionEntryMode::Gitlink)
        );
        assert_eq!(
            pinned.read_blob(Path::new("program"), executable).unwrap(),
            b"historical executable"
        );
        let missing = executable.to_string();
        fs::remove_file(
            repo.path()
                .join("objects")
                .join(&missing[..2])
                .join(&missing[2..]),
        )
        .unwrap();
        assert_eq!(
            pinned.lookup(Path::new("program")).unwrap(),
            File {
                oid: executable,
                mode: RevisionEntryMode::Executable
            }
        );
        let error = pinned
            .read_blob(Path::new("program"), executable)
            .unwrap_err();
        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        let error = error
            .get_ref()
            .unwrap()
            .downcast_ref::<RevisionOdbError>()
            .unwrap();
        assert_eq!(error.path, Path::new("program"));
        assert_eq!(error.operation, "load revision blob");
    }

    #[test]
    fn pinned_revision_tree_supports_a_subdirectory_workspace() {
        use super::{PinnedRevisionTree, RevisionEntryMode, RevisionPathDecision::*};

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = init_repo(root);
        write(root, "top.rs", b"top v1");
        // A revision before the workspace subdirectory existed.
        let first = commit(&repo);
        write(root, "packages/app/src/lib.rs", b"app lib");
        write(root, "packages/other/x.rs", b"other");
        write(root, "top.rs", b"top v2");
        commit(&repo);
        let subdir = root.join("packages/app");

        let pinned = PinnedRevisionTree::open(&subdir, "HEAD").unwrap();
        // Lookups resolve inside packages/app and read exact bytes.
        let decision = pinned.lookup(Path::new("src/lib.rs")).unwrap();
        let File { oid, mode } = decision else {
            panic!("src/lib.rs must be a file at HEAD: {decision:?}")
        };
        assert_eq!(mode, RevisionEntryMode::Regular);
        assert_eq!(
            pinned.read_blob(Path::new("src/lib.rs"), oid).unwrap(),
            b"app lib"
        );
        // The inventory holds only paths relative to packages/app.
        let inventory = pinned.inventory().unwrap();
        assert_eq!(
            inventory
                .iter()
                .map(|entry| entry.path.as_slice())
                .collect::<Vec<_>>(),
            vec![b"src".as_slice(), b"src/lib.rs".as_slice()]
        );
        // A `..` coordinate is invalid input, never a sibling lookup.
        let error = pinned.lookup(Path::new("../other/x.rs")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error:?}");
        // tree_id still names the commit's root tree.
        assert_eq!(
            pinned.tree_id(),
            repo.head().unwrap().peel_to_commit().unwrap().tree_id()
        );

        // At a revision before packages/app existed, the workspace opens but
        // every path is absent and the inventory is empty.
        let earlier = PinnedRevisionTree::open(&subdir, &first).unwrap();
        assert_eq!(earlier.lookup(Path::new("src/lib.rs")).unwrap(), Absent);
        assert_eq!(earlier.lookup(Path::new("src")).unwrap(), Absent);
        assert!(earlier.inventory().unwrap().is_empty());
        assert_eq!(
            earlier.lookup(Path::new("../top.rs")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    /// The `rev:path` selector split must leave Windows drive paths alone and
    /// cut at the first colon only, so a committed name containing `:` survives.
    #[test]
    fn parse_rev_path_splits_at_the_first_colon_and_spares_drive_paths() {
        assert_eq!(
            parse_rev_path("HEAD~2:src/lib.rs"),
            Some(("HEAD~2", "src/lib.rs"))
        );
        assert_eq!(
            parse_rev_path("main:dir/a:b.txt"),
            Some(("main", "dir/a:b.txt"))
        );
        // A one-letter revision with a drive-absolute path is a path.
        assert_eq!(parse_rev_path("C:\\src\\lib.rs"), None);
        assert_eq!(parse_rev_path("C:/src/lib.rs"), None);
        // A drive-relative spelling is not drive-absolute, so it is a selector.
        assert_eq!(parse_rev_path("C:lib.rs"), Some(("C", "lib.rs")));
        // Verbatim and UNC roots are paths whose first colon is in the root.
        for rooted in [
            r"\\?\C:\repo\.bifrost\cache\x.db",
            "//?/C:/repo/src/lib.rs",
            r"\\server\share\a:b.rs",
            "/repo/a:b.rs",
        ] {
            assert_eq!(parse_rev_path(rooted), None, "split {rooted:?}");
        }
        for malformed in ["", "HEAD", ":path", "HEAD:", ":"] {
            assert_eq!(parse_rev_path(malformed), None, "accepted {malformed:?}");
        }
    }

    #[test]
    fn resolve_git_file_path_anchors_trims_and_normalizes() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();

        assert_eq!(
            resolve_git_file_path("  a/./b/../c.rs\n", root),
            root.join("a").join("c.rs"),
        );
        // `..` past the workspace root leaves the root: this is a resolver for
        // caller-chosen files, not a sandbox.
        let outside = root.parent().unwrap().join("sibling.rs");
        assert_eq!(resolve_git_file_path("../sibling.rs", root), outside);

        let absolute = root.join("x").join("..").join("y.rs");
        assert_eq!(
            resolve_git_file_path(absolute.to_str().unwrap(), Path::new("/unused-root")),
            root.join("y.rs"),
        );

        if let Some(home) = std::env::var_os("HOME") {
            let resolved = resolve_git_file_path("~/q/../r.rs", root);
            assert!(resolved.is_absolute(), "{resolved:?}");
            assert!(resolved.ends_with("r.rs"), "{resolved:?}");
            assert!(
                !resolved.starts_with(root),
                "{resolved:?} was workspace-relative"
            );
            assert!(
                resolved.starts_with(super::normalize_path_lexically(PathBuf::from(home))),
                "{resolved:?} is not under HOME",
            );
        }
    }
}

/// Generative tests with independent oracles: a stack machine for lexical
/// normalization and the bytes the test itself committed for the reader.
#[cfg(test)]
mod git_file_properties {
    use std::path::{Component, PathBuf};

    use brokk_bifrost_test_macros::hardwon;
    use proptest::prelude::*;

    use super::{PinnedRevisionTree, RevisionPathDecision, normalize_path_lexically};

    fn join_tokens(root: &str, stack: &[String]) -> PathBuf {
        let mut path = PathBuf::from(root);
        path.extend(stack);
        path
    }

    /// Windows reserves DOS device names (`AUX`, `CON`, `NUL`, `PRN`,
    /// `COM1`-`COM9`, `LPT1`-`LPT9`) with any extension, and libgit2 rejects
    /// them while staging. A fixture that `commit_all` stages must not use one.
    fn is_windows_dos_device_stem(stem: &str) -> bool {
        let stem = stem.to_ascii_lowercase();
        matches!(stem.as_str(), "aux" | "con" | "nul" | "prn")
            || ["com", "lpt"].iter().any(|prefix| {
                stem.strip_prefix(prefix)
                    .is_some_and(|number| matches!(number.as_bytes(), [b'1'..=b'9']))
            })
    }

    #[test]
    #[hardwon(
        "#21131: a generated `aux.k` made Windows libgit2 reject the committed fixture as `invalid path`"
    )]
    fn windows_dos_device_stems_are_recognized() {
        for stem in ["aux", "con", "nul", "prn", "com1", "com9", "lpt1", "lpt9"] {
            assert!(is_windows_dos_device_stem(stem), "{stem}");
        }
        for stem in [
            "aux1", "com0", "com10", "lpt0", "lpt10", "conx", "xaux", "au",
        ] {
            assert!(!is_windows_dos_device_stem(stem), "{stem}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Lexical normalization against a stack machine: names push, `.` is
        /// skipped, and `..` pops, doing nothing at the root or on an empty
        /// relative path. The output is a fixed point holding no `.` or `..`.
        #[test]
        fn normalize_path_lexically_matches_a_stack_reference(
            anchored in any::<bool>(),
            tokens in prop::collection::vec(
                prop_oneof![
                    3 => "[a-z]{1,3}",
                    1 => Just(".".to_string()),
                    2 => Just("..".to_string()),
                ],
                0..10,
            ),
        ) {
            let mut stack: Vec<String> = Vec::new();
            for token in &tokens {
                match token.as_str() {
                    "." => {}
                    ".." => {
                        stack.pop();
                    }
                    name => stack.push(name.to_string()),
                }
            }
            let root = if anchored { "/" } else { "" };
            let input = join_tokens(root, &tokens);
            let normalized = normalize_path_lexically(input.clone());

            prop_assert_eq!(&normalized, &join_tokens(root, &stack), "input {:?}", input);
            prop_assert_eq!(normalize_path_lexically(normalized.clone()), normalized.clone());
            prop_assert!(
                normalized
                    .components()
                    .all(|c| !matches!(c, Component::CurDir | Component::ParentDir)),
                "dot component left in {normalized:?}",
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// Bytes committed to a real repository come back unchanged. Content is
        /// printable ASCII, newlines and NULs.
        #[test]
        fn pinned_tree_round_trips_committed_content(
            content in prop::collection::vec(
                prop_oneof![8 => 0x20u8..0x7f, 1 => Just(b'\n'), 1 => Just(0u8)],
                0..48,
            ),
            stem in "[a-z]{1,6}".prop_filter(
                "stem is a Windows DOS device name",
                |stem| !is_windows_dos_device_stem(stem),
            ),
            extension in "[a-z]{1,3}",
        ) {
            let name = format!("{stem}.{extension}");
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let repo = crate::gitblob::test_repo::init_repo(root);
            std::fs::write(root.join(&name), &content).unwrap();
            crate::gitblob::test_repo::commit_all(&repo, "fixture");

            let pinned = PinnedRevisionTree::open(root, "HEAD").unwrap();
            let path = std::path::Path::new(&name);
            let RevisionPathDecision::File { oid, .. } = pinned.lookup(path).unwrap() else {
                panic!("committed path must be a file");
            };
            prop_assert_eq!(pinned.read_blob(path, oid).unwrap(), content);
        }
    }
}

/// Raw tree mode evidence, including entries that cannot supply source bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevisionEntryMode {
    Regular,
    Executable,
    Directory,
    Symlink,
    Gitlink,
    Other(i32),
    Unknown(i32),
}

impl RevisionEntryMode {
    pub fn from_raw(mode: i32) -> Self {
        match mode {
            0o100644 | 0o100664 => Self::Regular,
            0o100755 => Self::Executable,
            0o040000 => Self::Directory,
            0o120000 => Self::Symlink,
            0o160000 => Self::Gitlink,
            0o010000 | 0o020000 | 0o060000 | 0o140000 => Self::Other(mode),
            other => Self::Unknown(other),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevisionPathDecision {
    File {
        oid: git2::Oid,
        mode: RevisionEntryMode,
    },
    Directory,
    Refused,
    Other,
    Indeterminate,
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionTreeEntry {
    /// Git coordinate, with raw name bytes and slash separators.
    pub path: Vec<u8>,
    pub mode: RevisionEntryMode,
    pub oid: git2::Oid,
}

#[derive(Debug)]
pub struct RevisionOdbError {
    pub operation: &'static str,
    pub path: PathBuf,
    pub cause: git2::Error,
}

impl std::fmt::Display for RevisionOdbError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} at {}: {}",
            self.operation,
            self.path.display(),
            self.cause
        )
    }
}

impl std::error::Error for RevisionOdbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

fn odb_error(operation: &'static str, path: &Path, cause: git2::Error) -> std::io::Error {
    std::io::Error::other(RevisionOdbError {
        operation,
        path: path.to_owned(),
        cause,
    })
}

/// A selected repository and its resolved immutable tree. Ref movement and
/// changes to worktree paths do not participate in lookup.
pub struct PinnedRevisionTree {
    repo: Repository,
    /// The commit's root tree; cache keying keeps naming it.
    commit_tree_id: git2::Oid,
    /// The tree naming the approved workspace root at the pinned revision:
    /// the commit's root tree, or the subtree beneath it when the workspace
    /// is a checkout subdirectory. `None` when that subdirectory did not
    /// exist at the revision, which lookup answers as absence.
    workspace_tree_id: Option<git2::Oid>,
}

impl PinnedRevisionTree {
    pub fn open(approved_workspace_root: &Path, revision: &str) -> std::io::Result<Self> {
        // Discovery starts from the host-approved workspace root, which may
        // be a subdirectory of the checkout.
        let repo = Repository::discover(approved_workspace_root).map_err(|cause| {
            odb_error(
                "discover approved repository",
                approved_workspace_root,
                cause,
            )
        })?;
        let workdir = repo.workdir().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "git repository has no working tree: {}",
                    repo.path().display()
                ),
            )
        })?;
        // Both anchors are host-approved; canonicalize both so the prefix
        // relation is decided on real paths, never on user suffixes.
        let canon_workdir = workdir.canonicalize()?;
        let canon_root = approved_workspace_root.canonicalize()?;
        let workspace_prefix = canon_root
            .strip_prefix(&canon_workdir)
            .map_err(|_| crate::contained_read::refuse(approved_workspace_root))?;
        let root_tree = repo
            .revparse_single(revision)
            .and_then(|object| object.peel_to_commit())
            .and_then(|commit| commit.tree())
            .map_err(|cause| odb_error("resolve revision tree", approved_workspace_root, cause))?;
        let commit_tree_id = root_tree.id();
        let mut workspace_tree_id = Some(commit_tree_id);
        // Walk the approved prefix down the pinned tree with exact names; an
        // empty prefix selects the commit's root tree itself.
        let mut tree = root_tree;
        for component in workspace_prefix.components() {
            let Component::Normal(name) = component else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid workspace coordinate",
                ));
            };
            #[cfg(unix)]
            let bytes = {
                use std::os::unix::ffi::OsStrExt;
                name.as_bytes()
            };
            #[cfg(not(unix))]
            let bytes = name.as_encoded_bytes();
            let Some(entry) = tree.get_name_bytes(bytes) else {
                // The workspace subdirectory did not exist at this
                // historical revision: every lookup is absent.
                workspace_tree_id = None;
                break;
            };
            let mode = RevisionEntryMode::from_raw(entry.filemode_raw());
            match mode {
                RevisionEntryMode::Directory => {
                    let id = entry.id();
                    drop(entry);
                    tree = repo
                        .find_tree(id)
                        .map_err(|cause| odb_error("load revision subtree", &canon_root, cause))?;
                    workspace_tree_id = Some(id);
                }
                // A non-directory entry means the subdirectory did not
                // exist as one at this revision: absence, not an error.
                RevisionEntryMode::Regular
                | RevisionEntryMode::Executable
                | RevisionEntryMode::Other(_) => {
                    workspace_tree_id = None;
                    break;
                }
                RevisionEntryMode::Symlink => {
                    return Err(crate::contained_read::refuse(approved_workspace_root));
                }
                RevisionEntryMode::Gitlink | RevisionEntryMode::Unknown(_) => {
                    return Err(odb_error(
                        "resolve workspace subtree",
                        approved_workspace_root,
                        git2::Error::from_str("workspace path crosses a gitlink or opaque entry"),
                    ));
                }
            }
        }
        drop(tree);
        Ok(Self {
            repo,
            commit_tree_id,
            workspace_tree_id,
        })
    }

    pub fn tree_id(&self) -> git2::Oid {
        self.commit_tree_id
    }

    pub fn lookup(&self, relative: &Path) -> std::io::Result<RevisionPathDecision> {
        use RevisionPathDecision::*;
        let mut parts = revision_components(relative)?.into_iter().peekable();
        let Some(tree_id) = self.workspace_tree_id else {
            return Ok(Absent);
        };
        let mut tree = self
            .repo
            .find_tree(tree_id)
            .map_err(|cause| odb_error("load revision tree", relative, cause))?;
        while let Some(part) = parts.next() {
            let Some(entry) = tree.get_name_bytes(part) else {
                return Ok(Absent);
            };
            let oid = entry.id();
            let mode = RevisionEntryMode::from_raw(entry.filemode_raw());
            drop(entry);
            let leaf = parts.peek().is_none();
            match mode {
                RevisionEntryMode::Directory => {
                    tree = self
                        .repo
                        .find_tree(oid)
                        .map_err(|cause| odb_error("load revision subtree", relative, cause))?;
                    if leaf {
                        return Ok(Directory);
                    }
                }
                RevisionEntryMode::Symlink => return Ok(Refused),
                RevisionEntryMode::Gitlink | RevisionEntryMode::Unknown(_) => {
                    return Ok(Indeterminate);
                }
                RevisionEntryMode::Regular | RevisionEntryMode::Executable => {
                    return Ok(if leaf { File { oid, mode } } else { Absent });
                }
                RevisionEntryMode::Other(_) => return Ok(if leaf { Other } else { Indeterminate }),
            }
        }
        Ok(Directory)
    }

    pub fn read_blob(&self, path: &Path, oid: git2::Oid) -> std::io::Result<Vec<u8>> {
        self.repo
            .find_blob(oid)
            .map(|blob| blob.content().to_vec())
            .map_err(|cause| odb_error("load revision blob", path, cause))
    }

    pub fn inventory(&self) -> std::io::Result<Vec<RevisionTreeEntry>> {
        let mut entries = Vec::new();
        let Some(tree_id) = self.workspace_tree_id else {
            return Ok(entries);
        };
        let mut pending = vec![(Vec::new(), tree_id)];
        while let Some((prefix, oid)) = pending.pop() {
            let diagnostic = PathBuf::from(String::from_utf8_lossy(&prefix).into_owned());
            let tree = self
                .repo
                .find_tree(oid)
                .map_err(|cause| odb_error("inventory revision subtree", &diagnostic, cause))?;
            for entry in tree.iter() {
                let mut path = prefix.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                path.extend_from_slice(entry.name_bytes());
                let mode = RevisionEntryMode::from_raw(entry.filemode_raw());
                let oid = entry.id();
                if mode == RevisionEntryMode::Directory {
                    pending.push((path.clone(), oid));
                }
                entries.push(RevisionTreeEntry { path, mode, oid });
            }
        }
        entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
        Ok(entries)
    }
}

fn revision_components(path: &Path) -> std::io::Result<Vec<&[u8]>> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid revision coordinate",
        )
    };
    let mut parts = Vec::new();
    for component in path.components() {
        let Component::Normal(part) = component else {
            return Err(invalid());
        };
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt;
            part.as_bytes()
        };
        #[cfg(not(unix))]
        let bytes = part.to_str().ok_or_else(invalid)?.as_bytes();
        if bytes.contains(&0) || cfg!(windows) && bytes.contains(&b':') {
            return Err(invalid());
        }
        parts.push(bytes);
    }
    Ok(parts)
}
