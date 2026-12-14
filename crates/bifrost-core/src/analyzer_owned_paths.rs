//! Workspace source exclusions for generated analyzer state.
use crate::{gitblob, path_normalization::NormalizePath};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[cfg(test)]
thread_local! {
    static DISCOVERIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Why the analyzer owns a path. Classes are coarse and ordered cheap-first:
/// a path in more than one class reports the first of `GitMetadata`,
/// `GeneratedState`, then `StoreFile` (legacy store names before the live
/// registry). Membership is exact; the label is advisory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerOwnedPathClass {
    /// A `.git` component.
    GitMetadata,
    /// A generated cache, pack catalog or open-pack cache directory.
    GeneratedState,
    /// A legacy `.bifrost/bifrost_cache.db*` file or a registered live store.
    StoreFile,
}

impl AnalyzerOwnedPathClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitMetadata => "git_metadata",
            Self::GeneratedState => "generated_state",
            Self::StoreFile => "store_file",
        }
    }
}

impl std::fmt::Display for AnalyzerOwnedPathClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A workspace-relative path in the analyzer-owned namespace. Carried in an
/// [`std::io::Error`] like [`crate::contained_read::ContainedReadRefusal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerOwnedRefusal {
    pub rel_path: PathBuf,
    pub class: AnalyzerOwnedPathClass,
}

impl AnalyzerOwnedRefusal {
    pub fn error(rel_path: &Path, class: AnalyzerOwnedPathClass) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            Self {
                rel_path: rel_path.to_path_buf(),
                class,
            },
        )
    }
}

impl std::fmt::Display for AnalyzerOwnedRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} is analyzer-owned ({}); it is not workspace source",
            crate::path_utils::workspace_relative_slash_path(&self.rel_path),
            self.class
        )
    }
}

impl std::error::Error for AnalyzerOwnedRefusal {}

/// The analyzer-owned refusal an error carries, if the error is one.
pub fn analyzer_owned_refusal(error: &std::io::Error) -> Option<&AnalyzerOwnedRefusal> {
    error.get_ref()?.downcast_ref::<AnalyzerOwnedRefusal>()
}

/// Immutable namespace snapshot. Classification never opens target files.
/// The live-store registry remains dynamic and may perform name-gated stats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyzerOwnedPaths {
    root: PathBuf,
    canonical_root: PathBuf,
    root_is_git_namespace: bool,
    cache_dirs: Vec<PathBuf>,
    legacy_dirs: Vec<PathBuf>,
}

impl AnalyzerOwnedPaths {
    /// Compatibility constructor: discovers the primary repository once.
    pub fn new(root: &Path) -> Self {
        #[cfg(test)]
        DISCOVERIES.with(|count| count.set(count.get() + 1));
        let default_root = gitblob::discover(root)
            .as_ref()
            .and_then(gitblob::primary_repo_root)
            .unwrap_or_else(|| root.to_path_buf());
        let mut owned = Self::lexical_namespace(root);
        owned.canonical_root = root
            .canonicalize()
            .unwrap_or_else(|_| root.to_path_buf())
            .normalize();
        owned.legacy_dirs[1] = owned.canonical_root.join(gitblob::PROJECT_DIR_NAME);
        owned.root_is_git_namespace |= git_namespace_component(&owned.canonical_root);
        // Rebase lexical defaults onto the live canonical root as well.
        let directories = std::mem::take(&mut owned.cache_dirs);
        for directory in directories {
            owned = owned.with_generated_directory(directory);
        }
        if let Some(directory) = gitblob::default_open_pack_cache_dir() {
            owned = owned.with_generated_directory(directory);
        }
        owned
            .with_cache_dir(gitblob::cache_dir_path(root))
            .with_generated_directory(
                default_root
                    .join(gitblob::PROJECT_DIR_NAME)
                    .join(gitblob::CACHE_SUBDIR_NAME),
            )
    }

    /// Historical/source-set admission must not consult current disk Git state.
    pub fn lexical_namespace(root: &Path) -> Self {
        let root = root.to_path_buf().normalize();
        let canonical_root = root.clone();
        let mut result = Self {
            legacy_dirs: vec![
                root.join(gitblob::PROJECT_DIR_NAME),
                canonical_root.join(gitblob::PROJECT_DIR_NAME),
            ],
            root_is_git_namespace: git_namespace_component(&root),
            root,
            canonical_root,
            cache_dirs: Vec::new(),
        };
        let local_cache = result
            .root
            .join(gitblob::PROJECT_DIR_NAME)
            .join(gitblob::CACHE_SUBDIR_NAME);
        result.cache_dirs.push(local_cache);
        if let Some(directory) = gitblob::default_open_pack_cache_dir() {
            let directory = directory.normalize();
            if relative_suffix(&result.root, &directory).is_some() {
                result.cache_dirs.push(result.root.clone());
            }
            if relative_suffix(&directory, &result.root).is_some() {
                result.cache_dirs.push(directory);
            }
        }
        result
    }

    pub fn with_cache_dir(self, directory: PathBuf) -> Self {
        self.with_generated_directory(directory)
    }

    pub fn with_generated_directory(mut self, directory: PathBuf) -> Self {
        add_directory_spellings(
            &mut self.cache_dirs,
            &self.root,
            &self.canonical_root,
            directory,
        );
        self.cache_dirs.sort_unstable_by(|left, right| {
            left.components()
                .count()
                .cmp(&right.components().count())
                .then_with(|| left.cmp(right))
        });
        let mut minimal: Vec<PathBuf> = Vec::new();
        for directory in std::mem::take(&mut self.cache_dirs) {
            if !minimal
                .iter()
                .any(|parent| relative_suffix(&directory, parent).is_some())
            {
                minimal.push(directory);
            }
        }
        self.cache_dirs = minimal;
        self
    }

    pub fn with_extra_directory(self, root: &Path, directory: PathBuf) -> Self {
        assert_eq!(
            self.root,
            root.to_path_buf().normalize(),
            "generated directory belongs to another workspace"
        );
        self.with_generated_directory(directory)
    }

    pub fn matches_workspace_path(&self, path: &Path, relative: &Path) -> bool {
        let path = path.to_path_buf().normalize();
        path_eq(&path, &self.root.join(relative))
            || path_eq(&path, &self.canonical_root.join(relative))
    }

    pub(crate) fn generated_directories(&self) -> &[PathBuf] {
        &self.cache_dirs
    }

    pub(crate) fn including_namespace(mut self, other: &Self) -> Self {
        for directory in &other.cache_dirs {
            self = self.with_generated_directory(directory.clone());
        }
        for directory in &other.legacy_dirs {
            if relative_suffix(directory, &self.root).is_some() {
                self.legacy_dirs.push(directory.clone());
            }
        }
        self.legacy_dirs.sort_unstable();
        self.legacy_dirs.dedup();
        self
    }

    /// Check caller-supplied relative spellings after non-opening containment.
    /// An invalid spelling counts as owned (fail closed).
    pub fn contains_resolved(&self, relative: &Path, resolved: &Path) -> bool {
        self.classify_resolved(relative, resolved)
            .map_or(true, |class| class.is_some())
    }

    /// Classify both spellings; an invalid spelling is an error, not a class,
    /// so an escape is never reported as ownership.
    pub fn classify_resolved(
        &self,
        relative: &Path,
        resolved: &Path,
    ) -> std::io::Result<Option<AnalyzerOwnedPathClass>> {
        // Reject an invalid spelling before Path::join can replace the
        // workspace root or lexical normalization can erase it.
        let valid = |path: &Path| {
            path.components().all(|part| {
                matches!(
                    part,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            })
        };
        if !valid(relative) || !valid(resolved) {
            return Err(invalid_relative_path());
        }
        Ok(self
            .classify(&self.root.join(relative))
            .or_else(|| self.classify(&self.root.join(resolved))))
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.classify(path).is_some()
    }

    /// The single ownership classifier: the first matching class in cheap-first
    /// order. It performs no I/O on `path`; only a registered live store name
    /// hit stats (see [`crate::cache_db::is_open_store_file`]).
    pub fn classify(&self, path: &Path) -> Option<AnalyzerOwnedPathClass> {
        let path = path.to_path_buf().normalize();
        let relative = relative_suffix(&path, &self.root)
            .or_else(|| relative_suffix(&path, &self.canonical_root));
        if relative
            .is_some_and(|relative| self.root_is_git_namespace || git_namespace_component(relative))
        {
            Some(AnalyzerOwnedPathClass::GitMetadata)
        } else if self
            .cache_dirs
            .iter()
            .any(|dir| relative_suffix(&path, dir).is_some())
        {
            Some(AnalyzerOwnedPathClass::GeneratedState)
        } else if path
            .parent()
            .is_some_and(|parent| self.legacy_dirs.iter().any(|dir| path_eq(parent, dir)))
            && path.file_name().is_some_and(legacy_name)
            || crate::cache_db::is_open_store_file(&path)
        {
            Some(AnalyzerOwnedPathClass::StoreFile)
        } else {
            None
        }
    }
}

fn invalid_relative_path() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "invalid workspace-relative path",
    )
}

fn git_namespace_component(path: &Path) -> bool {
    path.components()
        .any(|part| component_eq(part.as_os_str(), OsStr::new(".git")))
}

fn component_eq(left: &OsStr, right: &OsStr) -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        left.as_encoded_bytes()
            .eq_ignore_ascii_case(right.as_encoded_bytes())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        left == right
    }
}

fn relative_suffix<'a>(path: &'a Path, prefix: &Path) -> Option<&'a Path> {
    let mut remainder = path.components();
    for component in prefix.components() {
        if !component_eq(remainder.next()?.as_os_str(), component.as_os_str()) {
            return None;
        }
    }
    Some(remainder.as_path())
}

fn path_eq(left: &Path, right: &Path) -> bool {
    relative_suffix(left, right).is_some_and(|suffix| suffix.as_os_str().is_empty())
}

fn legacy_name(name: &OsStr) -> bool {
    crate::cache_db::STORE_FILE_SUFFIXES.iter().any(|suffix| {
        component_eq(
            name,
            OsStr::new(&format!(
                "{}{}",
                crate::cache_db::LEGACY_CACHE_DB_FILE_NAME,
                suffix
            )),
        )
    })
}

fn add_directory_spellings(
    owned_dirs: &mut Vec<PathBuf>,
    root: &Path,
    canonical_root: &Path,
    dir: PathBuf,
) {
    let dir = if dir.is_absolute() {
        dir
    } else {
        std::env::current_dir()
            .expect("workspace collection has a current directory")
            .join(dir)
    }
    .normalize();
    let canonical = dir.ancestors().find_map(|prefix| {
        prefix.canonicalize().ok().map(|canonical| {
            canonical
                .join(dir.strip_prefix(prefix).expect("ancestor prefix"))
                .normalize()
        })
    });
    // A directory that does not exist yet has no canonical form; rebasing it
    // onto the other root spelling covers the paths a walk or a watcher
    // reports once it is created.
    for spelling in [Some(dir), canonical].into_iter().flatten() {
        for (from, to) in [(root, canonical_root), (canonical_root, root)] {
            if relative_suffix(from, &spelling).is_some() {
                owned_dirs.push(root.to_path_buf());
                owned_dirs.push(canonical_root.to_path_buf());
            }
            if let Some(relative) = relative_suffix(&spelling, from) {
                owned_dirs.push(spelling.clone());
                owned_dirs.push(to.join(relative));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: generated cache aliases must cover existing parents of missing catalogs"
    )]
    fn missing_catalog_parent_and_external_alias_are_owned() {
        if let Some(cache) = gitblob::default_open_pack_cache_dir() {
            let nested = cache.join("selected-workspace");
            assert!(
                AnalyzerOwnedPaths::lexical_namespace(&nested).contains(&nested.join("file.rs"))
            );
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir_all(root.join("real_parent")).unwrap();
        std::os::unix::fs::symlink("real_parent", root.join("link_parent")).unwrap();
        let owned = AnalyzerOwnedPaths::new(&root)
            .with_generated_directory(root.join("link_parent/future_catalog"));
        assert!(owned.contains(&root.join("real_parent/future_catalog/file.rs")));
        let external = temp.path().join("external-cache");
        std::os::unix::fs::symlink(root.join("real_parent"), &external).unwrap();
        assert!(
            AnalyzerOwnedPaths::new(&root)
                .with_generated_directory(external)
                .contains(&root.join("real_parent/file.rs"))
        );
        assert!(
            AnalyzerOwnedPaths::lexical_namespace(&root)
                .with_generated_directory(temp.path().to_path_buf())
                .contains(&root.join("file.rs"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: generated state must not hide tracked configuration"
    )]
    fn namespace_preserves_tracked_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let owned = AnalyzerOwnedPaths::lexical_namespace(root)
            .with_cache_dir(root.join("custom-cache"))
            .with_generated_directory(root.join("catalog"));
        for (relative, class) in [
            (".git/config", AnalyzerOwnedPathClass::GitMetadata),
            ("nested/.git/HEAD", AnalyzerOwnedPathClass::GitMetadata),
            (
                ".bifrost/cache/a.rs",
                AnalyzerOwnedPathClass::GeneratedState,
            ),
            (
                ".bifrost/bifrost_cache.db",
                AnalyzerOwnedPathClass::StoreFile,
            ),
            (
                ".bifrost/bifrost_cache.db-wal",
                AnalyzerOwnedPathClass::StoreFile,
            ),
            (
                ".bifrost/bifrost_cache.db-shm",
                AnalyzerOwnedPathClass::StoreFile,
            ),
            (
                ".bifrost/bifrost_cache.db-journal",
                AnalyzerOwnedPathClass::StoreFile,
            ),
            ("custom-cache/x.rs", AnalyzerOwnedPathClass::GeneratedState),
            ("catalog/model.rs", AnalyzerOwnedPathClass::GeneratedState),
            // A never-created path in an owned namespace is still owned.
            (
                ".bifrost/cache/never/created.rs",
                AnalyzerOwnedPathClass::GeneratedState,
            ),
            // `.git` wins over a generated directory (cheap-first precedence).
            ("catalog/.git/config", AnalyzerOwnedPathClass::GitMetadata),
        ] {
            assert!(owned.contains(&root.join(relative)), "{relative}");
            assert_eq!(
                owned.classify(&root.join(relative)),
                Some(class),
                "{relative}"
            );
        }
        for relative in [
            ".github/workflows/ci.yml",
            ".bifrost/policies/rule.rqlp",
            ".bifrost/cachex/main.rs",
            "nested/.bifrost/policies/rule.rqlp",
            "catalogue/main.rs",
            "src/main.rs",
        ] {
            assert!(!owned.contains(&root.join(relative)), "{relative}");
            assert_eq!(owned.classify(&root.join(relative)), None, "{relative}");
        }
        assert!(!owned.contains(&root.parent().unwrap().join(".git/config")));
        for invalid in [Path::new("../escape.rs"), Path::new("src/../file.rs"), root] {
            assert!(owned.contains_resolved(invalid, Path::new("src/main.rs")));
            assert!(owned.contains_resolved(Path::new("src/main.rs"), invalid));
        }

        let git_root = root.join("nested/.git");
        assert!(
            AnalyzerOwnedPaths::lexical_namespace(&git_root).contains(&git_root.join("config"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: custom cache locations and selected subtrees lost generated namespace coverage"
    )]
    fn configured_cache_locations_and_selected_subtrees() {
        struct Restore(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for (key, value) in &self.0 {
                    unsafe {
                        match value {
                            Some(value) => std::env::set_var(key, value),
                            None => std::env::remove_var(key),
                        }
                    }
                }
            }
        }
        let _restore = Restore(
            [
                "BIFROST_CACHE_DIR",
                "BIFROST_CACHE_ROOT",
                "BIFROST_LAUNCHER_CACHE_DIR",
            ]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect(),
        );
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let _repo = crate::gitblob::test_repo::init_repo(&root);
        std::fs::create_dir_all(root.join("selected/src")).unwrap();
        for variable in ["BIFROST_CACHE_DIR", "BIFROST_CACHE_ROOT"] {
            unsafe {
                std::env::remove_var("BIFROST_CACHE_DIR");
                std::env::remove_var("BIFROST_CACHE_ROOT");
                std::env::set_var(variable, root.join("configured"));
                std::env::set_var("BIFROST_LAUNCHER_CACHE_DIR", root.join("launcher"));
            }
            let effective = gitblob::cache_dir_path(&root);
            let owned = AnalyzerOwnedPaths::new(&root);
            assert!(owned.contains(&effective.join("source.rs")));
            assert!(owned.contains(&root.join(".bifrost/cache/source.rs")));
            assert!(owned.contains(&root.join("launcher/open-pack-releases/source.rs")));
            let selected = AnalyzerOwnedPaths::new(&root.join("selected"));
            assert!(
                !selected.contains(&effective.join("source.rs")),
                "external primary cache is outside the selected root"
            );
            assert!(!selected.contains(&root.join(".git/config")));
            assert!(selected.contains(&root.join("selected/nested/.git/config")));
            assert!(!selected.contains(&root.join("selected/.bifrost/policies/rule.rqlp")));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: ownership prefix matching respects platform case rules"
    )]
    fn platform_component_matching() {
        assert!(component_eq(OsStr::new("cache"), OsStr::new("cache")));
        assert_eq!(
            component_eq(OsStr::new(".GiT"), OsStr::new(".git")),
            cfg!(any(windows, target_os = "macos"))
        );
        assert!(!component_eq(OsStr::new(".github"), OsStr::new(".git")));
    }

    #[cfg(windows)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: canonical Windows verbatim prefixes match normal roots"
    )]
    fn verbatim_windows_prefixes() {
        for (verbatim, normal) in [
            (r"\\?\C:\workspace\cache", r"C:\workspace\cache"),
            (r"\\?\UNC\server\share\cache", r"\\server\share\cache"),
        ] {
            assert_eq!(
                PathBuf::from(verbatim).normalize(),
                PathBuf::from(normal).normalize()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: non-opening resolution sees private targets through parent and multihop links"
    )]
    fn resolved_aliases_include_parent_directories() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for directory in [".git", ".bifrost/cache", "catalog"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
            std::fs::write(root.join(directory).join("config"), "private").unwrap();
        }
        symlink(".git", root.join("link_dir")).unwrap();
        symlink("link_dir/config", root.join("first.rs")).unwrap();
        symlink("first.rs", root.join("second.rs")).unwrap();
        symlink(root.join("catalog/config"), root.join("absolute.rs")).unwrap();
        symlink(".bifrost/cache/config", root.join("cache.rs")).unwrap();
        let owned = AnalyzerOwnedPaths::lexical_namespace(root)
            .with_generated_directory(root.join("catalog"));
        let contained = crate::contained_read::ContainedRoot::open(root).unwrap();
        for relative in [
            "link_dir/config",
            "first.rs",
            "second.rs",
            "absolute.rs",
            "cache.rs",
        ] {
            let relative = Path::new(relative);
            let resolved = contained.resolve_contained_path(relative).unwrap();
            assert!(
                owned.contains_resolved(relative, &resolved),
                "{relative:?} -> {resolved:?}"
            );
        }
        symlink("loop.rs", root.join("loop.rs")).unwrap();
        assert!(
            contained
                .resolve_contained_path(Path::new("loop.rs"))
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20711: a drive-shaped normal component reset lexical analyzer-owned normalization on Windows"
    )]
    fn normalize_relative_preserves_drive_shaped_components() {
        assert_eq!(
            crate::path_utils::workspace_relative_slash_path(
                &normalize_relative(Path::new(".bifrost/cache/a:b.db")).unwrap()
            ),
            ".bifrost/cache/a:b.db"
        );
        let root = crate::test_support::absolute_test_root("workspace");
        let owned = AnalyzerOwnedPaths::lexical_namespace(&root)
            .with_generated_directory(root.join(".bifrost/cache"));
        assert_eq!(
            owned.classify(&root.join(".bifrost/cache/a:b.db")),
            Some(AnalyzerOwnedPathClass::GeneratedState)
        );
    }
}

/// Normalize a user-selected relative path without erasing an escape.
pub fn normalize_relative(path: &Path) -> Option<PathBuf> {
    let mut relative = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(name) => {
                crate::path_normalization::push_literal_component(&mut relative, name);
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !relative.pop() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(relative)
}

impl AnalyzerOwnedPaths {
    /// Point admission may resolve links, but never opens their target files.
    /// Missing parent directories are safe for a new in-memory overlay.
    pub fn admits_live_path(&self, relative: &Path) -> bool {
        self.live_path_class(relative)
            .is_ok_and(|class| class.is_none())
    }

    /// Preserve containment errors for document readers with typed refusals.
    pub fn contains_live_path(&self, relative: &Path) -> std::io::Result<bool> {
        self.live_path_class(relative).map(|class| class.is_some())
    }

    pub fn contains_live_path_in_root(
        &self,
        root: &crate::contained_read::ContainedRoot,
        relative: &Path,
    ) -> std::io::Result<bool> {
        self.live_path_class_in_root(root, relative)
            .map(|class| class.is_some())
    }

    /// The class of a live path, following links beneath the workspace root
    /// without opening their targets. `Ok(None)` means admitted.
    pub fn live_path_class(
        &self,
        relative: &Path,
    ) -> std::io::Result<Option<AnalyzerOwnedPathClass>> {
        if let Some(class) = normalize_relative(relative)
            .and_then(|relative| self.classify(&self.root.join(relative)))
        {
            return Ok(Some(class));
        }
        let root = crate::contained_read::ContainedRoot::open(&self.root)?;
        self.live_path_class_in_root(&root, relative)
    }

    pub fn live_path_class_in_root(
        &self,
        root: &crate::contained_read::ContainedRoot,
        relative: &Path,
    ) -> std::io::Result<Option<AnalyzerOwnedPathClass>> {
        let relative = normalize_relative(relative).ok_or_else(invalid_relative_path)?;
        if let Some(class) = self.classify(&self.root.join(&relative)) {
            return Ok(Some(class));
        }
        #[cfg(test)]
        RESOLUTIONS.with(|count| count.set(count.get() + 1));
        let resolved = root.resolve_contained_path(&relative)?;
        self.classify_resolved(&relative, &resolved)
    }
}

#[cfg(test)]
mod lock_regressions {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: registered staging, lock and lease state is never workspace source"
    )]
    fn registered_state_remains_dynamic() {
        let temp = tempfile::tempdir().unwrap();
        // One expanded spelling for the namespace and the store path it
        // derives. Windows canonicalize returns a verbatim `\\?\` root while
        // the analyzer and the workspace listing use the normalized spelling.
        let root = temp.path().canonicalize().unwrap().normalize();
        let owned = AnalyzerOwnedPaths::lexical_namespace(&root);
        let db = root.join("registered.sqlite");
        let _connection = crate::cache_db::open_unified_connection(&db).unwrap();
        for suffix in [
            "",
            "-wal",
            "-shm",
            "-journal",
            ".initial-build.lock",
            ".summary-pass.lock",
        ] {
            let path = root.join(format!("registered.sqlite{suffix}"));
            if !path.exists() {
                std::fs::write(&path, []).unwrap();
            }
            assert!(owned.contains(&path), "{suffix}");
            assert_eq!(
                owned.classify(&path),
                Some(AnalyzerOwnedPathClass::StoreFile),
                "{suffix}"
            );
        }
        let staging = crate::cache_db::rust_summary_staging_directory(&db);
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(
            staging.join(crate::cache_db::RUST_SUMMARY_STAGING_MARKER),
            [],
        )
        .unwrap();
        let staged_file = staging.join("staged.sqlite");
        std::fs::write(&staged_file, []).unwrap();
        let staging_lock = crate::cache_db::rust_summary_staging_ownership_lock_path(&staging);
        std::fs::write(&staging_lock, []).unwrap();
        assert!(owned.contains(&staging), "marked staging dir");
        assert!(owned.contains(&staged_file), "file in marked staging dir");
        assert!(owned.contains(&staging_lock), "staging ownership lock");
        assert!(owned.contains(&crate::cache_leases::lease_dir(&db).join("owner")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: classification opened SQLite descriptors and dropped process locks"
    )]
    fn classification_preserves_cross_process_sqlite_lock() {
        use std::io::Read;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        const CHILD_DB: &str = "BIFROST_15649_LOCK_CHILD_DB";
        if let Some(db) = std::env::var_os(CHILD_DB) {
            let writer = rusqlite::Connection::open(db).unwrap();
            writer.busy_timeout(std::time::Duration::ZERO).unwrap();
            let error = writer.execute_batch("BEGIN IMMEDIATE").unwrap_err();
            assert!(
                matches!(error, rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::DatabaseBusy)
            );
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join(".bifrost")).unwrap();
        std::fs::create_dir_all(root.join("catalog")).unwrap();
        let db = root.join(".bifrost/bifrost_cache.db");
        // Use rollback-journal locking: closing any second descriptor to this
        // inode would release this process's POSIX reserved write lock.
        let catalog_db = root.join("catalog/catalog.sqlite");
        let catalog_writer = rusqlite::Connection::open(&catalog_db).unwrap();
        catalog_writer.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE proof(value); BEGIN IMMEDIATE; INSERT INTO proof VALUES (1);").unwrap();
        symlink(&catalog_db, root.join("catalog-alias.rs")).unwrap();
        let writer = rusqlite::Connection::open(&db).unwrap();
        writer.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE proof(value); BEGIN IMMEDIATE; INSERT INTO proof VALUES (1);").unwrap();
        for suffix in crate::cache_db::STORE_FILE_SUFFIXES {
            symlink(
                root.join(format!(".bifrost/bifrost_cache.db{suffix}")),
                root.join(format!("alias{suffix}.rs")),
            )
            .unwrap();
        }
        // IN_OPEN observes aliases by inode, without opening the database as
        // part of the oracle. The second writer runs after this observation.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0);
        let mut observer = unsafe { std::fs::File::from_raw_fd(fd) };
        let name = std::ffi::CString::new(db.as_os_str().as_bytes()).unwrap();
        assert!(
            unsafe { libc::inotify_add_watch(observer.as_raw_fd(), name.as_ptr(), libc::IN_OPEN) }
                >= 0
        );
        for _ in 0..32 {
            let owned =
                AnalyzerOwnedPaths::new(root).with_generated_directory(root.join("catalog"));
            for suffix in crate::cache_db::STORE_FILE_SUFFIXES {
                let relative = PathBuf::from(format!(".bifrost/bifrost_cache.db{suffix}"));
                assert!(owned.contains(&root.join(&relative)));
                assert!(!owned.admits_live_path(&relative));
                assert_eq!(
                    owned.live_path_class(&relative).unwrap(),
                    Some(AnalyzerOwnedPathClass::StoreFile)
                );
                let alias = PathBuf::from(format!("alias{suffix}.rs"));
                assert!(!owned.admits_live_path(&alias));
                assert_eq!(
                    owned.live_path_class(&alias).unwrap(),
                    Some(AnalyzerOwnedPathClass::StoreFile)
                );
            }
            assert!(!owned.admits_live_path(Path::new("catalog/source.rs")));
            assert!(!owned.admits_live_path(Path::new("catalog-alias.rs")));
            assert_eq!(
                owned
                    .live_path_class(Path::new("catalog-alias.rs"))
                    .unwrap(),
                Some(AnalyzerOwnedPathClass::GeneratedState)
            );
        }
        let mut buffer = [0u8; 4096];
        let error = observer.read(&mut buffer).unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::WouldBlock,
            "classification opened a database target"
        );
        for target in [&db, &catalog_db] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer_owned_paths::lock_regressions::classification_preserves_cross_process_sqlite_lock", "--nocapture"])
            .env(CHILD_DB, target).output().unwrap();
            assert!(
                output.status.success(),
                "second writer acquired the parent's lock: {output:?}"
            );
        }
        catalog_writer.execute_batch("ROLLBACK").unwrap();
        writer.execute_batch("ROLLBACK").unwrap();
    }
}

#[cfg(test)]
mod cost_regressions {
    use super::*;
    use crate::analyzer::project::{FilesystemProject, Project, WorkspaceFileListingCache};
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: historical source sets consulted disk Git when checking private names"
    )]
    fn source_sets_use_one_lexical_namespace_without_git_discovery() {
        let temp = tempfile::tempdir().unwrap();
        let before = DISCOVERIES.with(std::cell::Cell::get);
        let project = crate::analyzer::project::FileSetProject::new(
            temp.path(),
            [
                PathBuf::from(".git/config"),
                PathBuf::from(".bifrost/cache/source.rs"),
                PathBuf::from(".bifrost/policies/rule.rqlp"),
                PathBuf::from(".bifrost/cachex/main.rs"),
            ],
        );
        let snapshot = project.analyzer_owned_paths();
        for _ in 0..32 {
            assert!(Arc::ptr_eq(&snapshot, &project.analyzer_owned_paths()));
            assert!(project.file_by_rel_path(Path::new(".git/config")).is_none());
            assert!(
                project
                    .file_by_rel_path(Path::new(".bifrost/policies/rule.rqlp"))
                    .is_some()
            );
        }
        assert_eq!(project.all_files().unwrap().len(), 2);
        assert_eq!(DISCOVERIES.with(std::cell::Cell::get), before);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15649: ordinary walk entries and repeated classifier snapshots rediscovered Git or resolved every file"
    )]
    fn normal_walk_and_snapshots_have_no_per_entry_resolution_or_discovery() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        for index in 0..128 {
            std::fs::write(
                root.join(format!("src/source{index}.rs")),
                "fn source() {}\n",
            )
            .unwrap();
        }
        let cache = Arc::new(WorkspaceFileListingCache::new(root.clone()));
        let project = FilesystemProject::with_cached_listing(&root, cache.clone()).unwrap();
        let before = (
            DISCOVERIES.with(std::cell::Cell::get),
            RESOLUTIONS.with(std::cell::Cell::get),
        );
        cache.invalidate();
        assert_eq!(project.all_files().unwrap().len(), 128);
        let snapshot = project.analyzer_owned_paths();
        let walks = cache.walk_count();
        project.configure_generated_directories(&[root.join(".bifrost/cache/catalog")]);
        assert!(Arc::ptr_eq(&snapshot, &project.analyzer_owned_paths()));
        project.configure_generated_directories(&[root.parent().unwrap().join("external-catalog")]);
        assert!(Arc::ptr_eq(&snapshot, &project.analyzer_owned_paths()));
        assert_eq!(project.all_files().unwrap().len(), 128);
        assert_eq!(
            cache.walk_count(),
            walks,
            "unchanged ownership must not discard the listing"
        );
        for _ in 0..128 {
            assert!(Arc::ptr_eq(&snapshot, &project.analyzer_owned_paths()));
            assert!(!snapshot.contains(&root.join("src/source1.rs")));
        }
        let selected = crate::analyzer::project::FileSetProject::new(
            &root,
            (0..128).map(|index| PathBuf::from(format!("src/source{index}.rs"))),
        )
        .with_project_build(Arc::new(project));
        for _ in 0..16 {
            assert_eq!(selected.all_files().unwrap().len(), 128);
            assert_eq!(
                selected.all_files_with_omissions().unwrap().files().len(),
                128
            );
        }
        assert_eq!(cache.walk_count(), walks);
        assert_eq!(
            (
                DISCOVERIES.with(std::cell::Cell::get),
                RESOLUTIONS.with(std::cell::Cell::get)
            ),
            before
        );
    }
}
