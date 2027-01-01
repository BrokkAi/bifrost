//! Structured records returned by Go package discovery.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

use brokk_bifrost_core::analyzer::config::GoDependencyDiscoveryConfig;

/// The effective Go build selection shared by discovery, graph admission and
/// context identity. `host_goos` and `host_goarch` come from `go env` when it
/// is available, or from the current host for the pre-discovery fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildConfiguration {
    pub goos: String,
    pub goarch: String,
    pub cgo_enabled: bool,
    pub tags: Vec<String>,
}

pub fn selected_build_configuration(
    config: &GoDependencyDiscoveryConfig,
    host_goos: &str,
    host_goarch: &str,
) -> GoBuildConfiguration {
    GoBuildConfiguration {
        goos: config.goos.as_deref().unwrap_or(host_goos).to_owned(),
        goarch: config.goarch.as_deref().unwrap_or(host_goarch).to_owned(),
        cgo_enabled: false,
        tags: config.build_tags.clone(),
    }
}

pub fn host_build_configuration(config: &GoDependencyDiscoveryConfig) -> GoBuildConfiguration {
    let goos = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let goarch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    selected_build_configuration(config, goos, goarch)
}

/// One `go env -json` capture, taken in the hardened context discovery runs
/// `go list` in (the process environment is cleared, GOENV=off, GOFLAGS, GOPROXY
/// and the rest are pinned). Discovery and the build profile read this one
/// capture, so the profile covers what `go list` sees: the Go binary's own
/// defaults, the home-derived locations and every pinned value (#11607).
///
/// The named fields are the ones discovery itself uses. `settings` holds every
/// other key the Go command reported, so a key a newer Go adds is covered
/// without a list of names to keep in sync.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub struct GoEnvironment {
    pub goroot: PathBuf,
    pub gopath: PathBuf,
    pub gomodcache: PathBuf,
    pub goversion: String,
    pub gowork: String,
    pub goos: String,
    pub goarch: String,
    #[serde(flatten)]
    pub settings: BTreeMap<String, String>,
}

/// The `go env` keys whose values differ between two captures of the same
/// configuration, or between checkouts of the same tree, without changing what
/// `go list` reports. The build profile does not fold them; it folds every other
/// key (#11607).
///
/// - `GOGCCFLAGS` embeds the name of a temporary build directory that the Go
///   command creates for each invocation.
/// - `GOMOD` is the absolute path of the `go.mod` that governs the invocation's
///   directory, so it names the checkout. The domain's workspace-relative
///   directory and `go.work` path are in the profile separately.
///
/// `GOWORK` is the third checkout-dependent key. It is a named field of
/// [`GoEnvironment`], and the profile does not fold it for the same reason.
pub const PER_INVOCATION_GO_ENV_KEYS: &[&str] = &["GOGCCFLAGS", "GOMOD"];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GoModule {
    pub path: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub sum: String,
    #[serde(default)]
    pub dir: PathBuf,
    #[serde(default)]
    pub main: bool,
    #[serde(default)]
    pub go_mod: PathBuf,
    pub replace: Option<Box<GoModule>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GoPackageError {
    pub err: String,
    #[serde(default)]
    pub import_stack: Vec<String>,
    #[serde(default)]
    pub pos: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GoPackage {
    pub import_path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub dir: PathBuf,
    #[serde(default)]
    pub standard: bool,
    #[serde(default)]
    pub incomplete: bool,
    pub error: Option<GoPackageError>,
    pub module: Option<GoModule>,
    #[serde(default)]
    pub go_files: Vec<PathBuf>,
    #[serde(default)]
    pub cgo_files: Vec<PathBuf>,
    #[serde(default)]
    pub ignored_go_files: Vec<PathBuf>,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub import_map: BTreeMap<String, String>,
    #[serde(default)]
    pub for_test: String,
    #[serde(default)]
    pub test_go_files: Vec<PathBuf>,
    #[serde(default)]
    #[serde(rename = "XTestGoFiles")]
    pub x_test_go_files: Vec<PathBuf>,
    #[serde(default)]
    pub test_imports: Vec<String>,
    #[serde(default)]
    #[serde(rename = "XTestImports")]
    pub x_test_imports: Vec<String>,
    #[serde(default)]
    pub deps_errors: Vec<GoPackageError>,
    // Source categories other than Go and cgo files. Declared directly so
    // serde keeps skipping unused metadata such as Deps instead of buffering it.
    #[serde(default)]
    pub compiled_go_files: Vec<PathBuf>,
    #[serde(default, rename = "CFiles")]
    pub c_files: Vec<PathBuf>,
    #[serde(default, rename = "CXXFiles")]
    pub cxx_files: Vec<PathBuf>,
    #[serde(default, rename = "MFiles")]
    pub m_files: Vec<PathBuf>,
    #[serde(default, rename = "HFiles")]
    pub h_files: Vec<PathBuf>,
    #[serde(default, rename = "FFiles")]
    pub f_files: Vec<PathBuf>,
    #[serde(default, rename = "SFiles")]
    pub s_files: Vec<PathBuf>,
    #[serde(default, rename = "SwigFiles")]
    pub swig_files: Vec<PathBuf>,
    #[serde(default, rename = "SwigCXXFiles")]
    pub swig_cxx_files: Vec<PathBuf>,
    #[serde(default, rename = "SysoFiles")]
    pub syso_files: Vec<PathBuf>,
    #[serde(default)]
    pub embed_files: Vec<PathBuf>,
    #[serde(default)]
    pub test_embed_files: Vec<PathBuf>,
    #[serde(default, rename = "XTestEmbedFiles")]
    pub x_test_embed_files: Vec<PathBuf>,
    #[serde(default)]
    pub ignored_other_files: Vec<PathBuf>,
}

impl GoPackage {
    /// Whether cmd/go reported any source category other than Go and cgo files.
    pub fn has_other_sources(&self) -> bool {
        !self.compiled_go_files.is_empty()
            || !self.c_files.is_empty()
            || !self.cxx_files.is_empty()
            || !self.m_files.is_empty()
            || !self.h_files.is_empty()
            || !self.f_files.is_empty()
            || !self.s_files.is_empty()
            || !self.swig_files.is_empty()
            || !self.swig_cxx_files.is_empty()
            || !self.syso_files.is_empty()
            || !self.embed_files.is_empty()
            || !self.test_embed_files.is_empty()
            || !self.x_test_embed_files.is_empty()
            || !self.ignored_other_files.is_empty()
    }
}

/// One bounded discovery invocation's primary (CGO_ENABLED=0) Go tool records.
/// This is transient build input, not revision-selected authority or a cache.
/// ImportPath is an opaque tool identity, including test variant suffixes;
/// ForTest and ImportMap retain structured variant/provider relationships.
#[derive(Debug, Clone)]
pub struct GoPackageDiscovery {
    pub domain: GoDiscoveryDomain,
    pub input_digest: Option<[u8; 32]>,
    pub failure: Option<String>,
    pub packages: Vec<GoPackage>,
    pub environment: GoEnvironment,
    pub build_configuration: GoBuildConfiguration,
    pub workspace_patterns: Vec<String>,
    pub vendor: bool,
}

/// One invocation's identity and its selected workspace modules. Query-owned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoDiscoveryDomain {
    pub directory: String,
    /// Workspace-relative workfile; empty means GOWORK=off.
    pub gowork_path: String,
    pub modules: Vec<(String, String)>,
}

/// Whether the go command ignores modules and packages under this
/// workspace-relative directory: `vendor` and `testdata` trees, and
/// directories whose names begin with `_` or `.`.
pub fn go_tool_ignores_directory(directory: &std::path::Path) -> bool {
    directory.components().any(|component| match component {
        std::path::Component::Normal(name) => {
            let name = name.to_string_lossy();
            name == "vendor" || name == "testdata" || name.starts_with('_') || name.starts_with('.')
        }
        _ => false,
    })
}

/// The path syntax that Go's `path/filepath` follows on a host. The Windows
/// rules are compiled on every host, so tests run them everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoPathSyntax {
    Unix,
    Windows,
}

impl GoPathSyntax {
    const HOST: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };

    fn is_separator(self, character: char) -> bool {
        character == '/' || (self == Self::Windows && character == '\\')
    }

    /// Go's `filepath.IsAbs`. On Windows (`internal/filepathlite/path_windows.go`)
    /// that is a drive letter followed by a separator, any path that starts
    /// with two separators, and the NT form `\??\volume\rest`. Unlike
    /// `Path::is_absolute` it accepts any byte before the colon and an
    /// incomplete UNC prefix such as `\\host`.
    fn is_absolute(self, written: &str) -> bool {
        if self == Self::Unix {
            return written.starts_with('/');
        }
        let separator = |byte: &u8| *byte == b'/' || *byte == b'\\';
        match written.as_bytes() {
            [_, b':', rest @ ..] => rest.first().is_some_and(separator),
            [first, second, ..] if separator(first) && separator(second) => true,
            [first, b'?', b'?', fourth, volume_and_rest @ ..]
                if separator(first) && separator(fourth) =>
            {
                volume_and_rest.iter().any(separator)
            }
            _ => false,
        }
    }

    /// The elements of `path` after Go's `filepath.Clean`: no empty or `.`
    /// element, and each `..` cancels the element before it. A leading `..`
    /// stays, to apply to the directory that a relative path joins.
    fn elements(self, path: &str) -> Vec<&str> {
        let mut cleaned: Vec<&str> = Vec::new();
        for element in path.split(|character| self.is_separator(character)) {
            match element {
                "" | "." => {}
                ".." if cleaned.last().is_some_and(|last| *last != "..") => {
                    cleaned.pop();
                }
                _ => cleaned.push(element),
            }
        }
        cleaned
    }

    /// The server of a UNC path given without its leading separators, and
    /// what follows its share, when both server and share are present.
    fn split_unc(self, unc: &str) -> Option<(&str, &str)> {
        let (server, after) = unc.split_once(|character| self.is_separator(character))?;
        let share = after
            .find(|character| self.is_separator(character))
            .unwrap_or(after.len());
        (!server.is_empty() && share != 0).then(|| (server, &after[share..]))
    }

    /// How the go command reads a path written in a `go.mod` or `go.work`
    /// file, in this syntax.
    fn manifest_path(self, written: &str) -> GoManifestPath<'_> {
        // On Windows an element with a `:` that survives cleaning names an
        // alternate data stream, not a directory, and `Path` would read a
        // leading one as a drive.
        let names_stream = |elements: &[&str]| {
            self == Self::Windows && elements.iter().any(|element| element.contains(':'))
        };
        if !self.is_absolute(written) {
            let elements = self.elements(written);
            return if names_stream(&elements) {
                GoManifestPath::Unspellable
            } else {
                GoManifestPath::Relative(elements)
            };
        }
        if self == Self::Unix {
            return GoManifestPath::Absolute;
        }
        // The absolute forms that `Path` spells as Go reads them: a drive
        // letter with a root, `\\server\share` with either separator, and a
        // verbatim disk or UNC path that normalizing leaves unchanged.
        // Windows reads a verbatim path literally, so a `/`, a `.` or `..`
        // element, or an element ending in a dot or space (which Win32 trims
        // from an ordinary path) would mean something else once `Path`
        // normalizes it. Other device and NT namespace paths are not modeled.
        use brokk_bifrost_core::path_utils::{has_drive_letter_prefix, is_windows_absolute_path};
        let rest = if is_windows_absolute_path(written) {
            &written[2..]
        } else if let Some(verbatim) = written.strip_prefix(r"\\?\") {
            let rest = if has_drive_letter_prefix(verbatim) && verbatim[2..].starts_with('\\') {
                &verbatim[2..]
            } else if let Some(unc) = verbatim.strip_prefix(r"UNC\")
                && let Some((_, rest)) = self.split_unc(unc)
            {
                rest
            } else {
                return GoManifestPath::Unspellable;
            };
            if verbatim.contains('/') || rest.split('\\').any(|e| e.ends_with(['.', ' '])) {
                return GoManifestPath::Unspellable;
            }
            rest
        } else if let [first, second, ..] = written.as_bytes()
            && matches!(first, b'/' | b'\\')
            && matches!(second, b'/' | b'\\')
            && let Some((server, rest)) = self.split_unc(&written[2..])
            && !matches!(server, "?" | ".")
        {
            rest
        } else {
            return GoManifestPath::Unspellable;
        };
        if names_stream(&self.elements(rest)) {
            GoManifestPath::Unspellable
        } else {
            GoManifestPath::Absolute
        }
    }
}

/// How the go command reads a path written in a `go.mod` or `go.work` file.
#[derive(Debug, PartialEq, Eq)]
enum GoManifestPath<'a> {
    /// Go uses the path as written.
    Absolute,
    /// Go joins these cleaned elements, of which only leading ones can be
    /// `..`, to the directory that holds the file.
    Relative(Vec<&'a str>),
    /// Go reads no module there, or `Path` cannot spell the directory Go
    /// reads.
    Unspellable,
}

/// Whether Go's `filepath.IsAbs` on this host accepts a path written in a
/// `go.mod` or `go.work` file. The go command uses such a path as written and
/// joins any other path to the directory that holds the file.
pub fn go_path_is_absolute(written: &str) -> bool {
    GoPathSyntax::HOST.is_absolute(written)
}

/// The directory the go command reads for a path written in a `go.mod` or
/// `go.work` file in `directory`, lexically cleaned, or `None` when this
/// host's paths cannot spell it.
///
/// Go joins a path that [`go_path_is_absolute`] rejects to the directory and
/// cleans the result. On Windows that keeps `/local`, `\local` and `C:dir`
/// below the directory, where `Path::join` would replace the directory or its
/// root (#22631), so the elements are appended one by one. On Windows an
/// element with a `:` names an alternate data stream, not a directory, so Go
/// finds no module there; it is refused, which also keeps a later
/// `strip_prefix` from leaving a remainder that `Path::join` would read as a
/// drive. An absolute path that Go accepts but `Path` spells differently, such
/// as `\\host` or `\??\C:\x`, is refused as well.
pub fn go_manifest_target(directory: &std::path::Path, written: &str) -> Option<PathBuf> {
    use brokk_bifrost_core::path_normalization::{NormalizePath, push_literal_component};
    match GoPathSyntax::HOST.manifest_path(written) {
        // The guard keeps a gap between the two models of Windows paths a
        // refusal rather than a wrong directory.
        GoManifestPath::Absolute => {
            let target = std::path::Path::new(written);
            target
                .is_absolute()
                .then(|| target.to_path_buf().normalize())
        }
        GoManifestPath::Relative(elements) => {
            let mut target = directory.to_path_buf().normalize();
            for element in elements {
                if element == ".." {
                    target.pop();
                } else {
                    push_literal_component(&mut target, std::ffi::OsStr::new(element));
                }
            }
            Some(target)
        }
        GoManifestPath::Unspellable => None,
    }
}

/// Derive invocation domains from exact selected configuration snapshots.
pub fn go_discovery_domains(
    root: &std::path::Path,
    inputs: &[(PathBuf, String)],
) -> Result<Vec<GoDiscoveryDomain>, String> {
    use crate::build_files::{BuildFileLimits, GoDirective, parse_go_work};
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
    use std::collections::BTreeMap;
    use std::path::Path;
    let mut modules = Vec::new();
    let mut workfiles = BTreeMap::new();
    for (path, source) in inputs {
        let directory = path.parent().expect("configuration has a parent");
        if go_tool_ignores_directory(directory) {
            continue;
        }
        if path.file_name().is_some_and(|name| name == "go.mod") {
            if let Some(Some(module)) = crate::packages::parse_go_module_manifest(source) {
                modules.push((directory.to_path_buf(), module));
            }
        } else if path.file_name().is_some_and(|name| name == "go.work") {
            let document = parse_go_work(source, &BuildFileLimits::default(), || false);
            if !document.issues.is_empty() {
                return Err(format!(
                    "invalid Go workspace {path:?}: {:?}",
                    document.issues
                ));
            }
            let mut members = Vec::new();
            for entry in document.entries {
                if let GoDirective::Use(member) = entry.directive {
                    members.push(
                        go_manifest_target(&root.join(directory), &member.value).ok_or_else(
                            || {
                                format!(
                                    "Go workspace {path:?} uses {:?}, which this host cannot spell as a directory",
                                    member.value
                                )
                            },
                        )?,
                    );
                }
            }
            workfiles.insert(directory.to_path_buf(), (path.clone(), members));
        }
    }
    let mut domains = BTreeMap::<(String, String), GoDiscoveryDomain>::new();
    for (directory, module) in modules {
        let workspace = directory
            .ancestors()
            .find_map(|ancestor| workfiles.get(ancestor));
        let workspace =
            workspace.filter(|(_, members)| members.contains(&root.join(&directory).normalize()));
        let (invocation_dir, workfile) = if let Some((path, _)) = workspace {
            (path.parent().expect("workfile parent"), path.as_path())
        } else {
            (directory.as_path(), Path::new(""))
        };
        let key = (
            workspace_relative_slash_path(invocation_dir),
            workspace_relative_slash_path(workfile),
        );
        domains
            .entry(key.clone())
            .or_insert_with(|| GoDiscoveryDomain {
                directory: key.0,
                gowork_path: key.1,
                modules: Vec::new(),
            })
            .modules
            .push((workspace_relative_slash_path(&directory), module));
    }
    for domain in domains.values_mut() {
        domain.modules.sort();
    }
    Ok(domains.into_values().collect())
}

/// One local directory that a selected Go configuration file names for module
/// graph loading: the target of a local `replace`, or a `use` member of a
/// `go.work`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoLocalPathDirective {
    /// `replace` or `use`.
    pub directive: &'static str,
    /// The configuration file that names it, workspace-relative.
    pub file: PathBuf,
    /// The target exactly as the file writes it.
    pub written: String,
    /// The target joined to the file's directory under the checkout root and
    /// lexically normalized, as cmd/go does, so it is absolute when the root
    /// is. It is a spelling and no permission: nothing here has touched the
    /// path, and a consumer decides which authority, if any, may read it.
    pub target: PathBuf,
}

/// Every local directory that module graph loading for one domain reads from
/// the selected configuration, in file order (#11607, #15530).
///
/// A domain without a `go.work` takes `replace` only from the main module's
/// `go.mod`, and module graph loading reads the `go.mod` of each replacement
/// target even when no package is imported from it; the requirements in that
/// file can change which version of another module is selected. A domain with a
/// `go.work` takes the workspace's `use` members and `replace` directives, and
/// the `replace` directives of every member module's `go.mod`.
///
/// `inputs` are the selected configuration snapshots (workspace-relative path
/// and source) that `go_discovery_domains` takes. `Err` names a configuration
/// file that is not among them or cannot be parsed, or a domain that the
/// configuration does not define.
pub fn go_domain_local_path_directives(
    root: &std::path::Path,
    directory: &str,
    work: &str,
    inputs: &[(PathBuf, String)],
) -> Result<Vec<GoLocalPathDirective>, String> {
    let parse = |file: &std::path::Path| -> Result<Vec<GoLocalPathDirective>, String> {
        let (_, source) = inputs
            .iter()
            .find(|(path, _)| path == file)
            .ok_or_else(|| format!("{file:?} is not a selected configuration file"))?;
        go_file_local_path_directives(root, file, source)
    };
    if work.is_empty() {
        return parse(&std::path::Path::new(directory).join("go.mod"));
    }
    let domain = go_discovery_domains(root, inputs)?
        .into_iter()
        .find(|domain| domain.directory == directory && domain.gowork_path == work)
        .ok_or_else(|| format!("{directory:?} with {work:?} is not a selected Go domain"))?;
    // The go command reads the go.mod of every `use` member of the workspace
    // file, including a member that has a go.work of its own and so belongs
    // to another domain here. Those members join the domain's own modules.
    let mut directives = parse(std::path::Path::new(work))?;
    let mut manifests: Vec<PathBuf> = Vec::new();
    let mut note = |manifest: PathBuf| {
        if !manifests.contains(&manifest) {
            manifests.push(manifest);
        }
    };
    for directive in directives.iter().filter(|d| d.directive == "use") {
        if let Ok(member) = directive.target.strip_prefix(root) {
            let manifest = member.join("go.mod");
            if inputs.iter().any(|(path, _)| *path == manifest) {
                note(manifest);
            }
        }
    }
    for (module_directory, _) in &domain.modules {
        note(std::path::Path::new(module_directory).join("go.mod"));
    }
    for manifest in manifests {
        directives.extend(parse(&manifest)?);
    }
    Ok(directives)
}

/// Every local directory that one `go.mod` or `go.work` names. `file` is
/// relative to `root`. `Err` says why a name may be missing.
pub fn go_file_local_path_directives(
    root: &std::path::Path,
    file: &std::path::Path,
    source: &str,
) -> Result<Vec<GoLocalPathDirective>, String> {
    use crate::build_files::{BuildFileLimits, GoDirective, parse_go_local_paths};
    let entries = parse_go_local_paths(source, &BuildFileLimits::default(), || false)
        .map_err(|issues| format!("invalid Go build file {file:?}: {issues:?}"))?;
    let base = root.join(file.parent().expect("a configuration file has a parent"));
    entries
        .iter()
        .filter_map(|entry| {
            let (directive, written) = match &entry.directive {
                GoDirective::Replace {
                    source,
                    local: true,
                    ..
                } => ("replace", &source.value),
                GoDirective::Use(member) => ("use", &member.value),
                _ => return None,
            };
            let target = go_manifest_target(&base, written).ok_or_else(|| {
                format!(
                    "{directive} {written:?} in {file:?} names a path this host cannot spell as a directory"
                )
            });
            Some(target.map(|target| GoLocalPathDirective {
                directive,
                file: file.to_path_buf(),
                written: written.clone(),
                target,
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// The go command reads the go.mod of every `use` member of the workspace
    /// file, including one that has a go.work of its own and so is a member of
    /// another domain here.
    #[test]
    #[hardwon(
        "#15530: an outside replace in a member that has its own go.work was missed by the outer workspace domain"
    )]
    fn an_outer_workspace_checks_the_manifest_of_a_member_with_its_own_workspace() {
        let input = |path: &str, source: &str| (PathBuf::from(path), source.to_owned());
        let inputs = vec![
            input("go.work", "go 1.23\n\nuse (\n\t./a\n\t./nested\n)\n"),
            input("a/go.mod", "module example.com/a\n\ngo 1.23\n"),
            input(
                "nested/go.mod",
                "module example.com/nested\n\ngo 1.23\n\nreplace example.com/ext => ../../outside\n",
            ),
            input("nested/go.work", "go 1.23\n\nuse .\n"),
        ];
        let root = std::path::Path::new("/ws");
        let outer = go_domain_local_path_directives(root, "", "go.work", &inputs).unwrap();
        let replaces = outer
            .iter()
            .filter(|directive| directive.directive == "replace")
            .collect::<Vec<_>>();
        assert_eq!(replaces.len(), 1, "{outer:?}");
        assert_eq!(replaces[0].file, PathBuf::from("nested/go.mod"));
        assert_eq!(replaces[0].target, PathBuf::from("/outside"));
        // The member's own workspace still reads its own manifest.
        let nested =
            go_domain_local_path_directives(root, "nested", "nested/go.work", &inputs).unwrap();
        assert!(
            nested.iter().any(
                |directive| directive.file == std::path::Path::new("nested/go.mod")
                    && directive.directive == "replace"
            ),
            "{nested:?}"
        );
        // A manifest the checkout does not list is no manifest to read.
        let without_nested = inputs
            .iter()
            .filter(|(path, _)| path != std::path::Path::new("nested/go.mod"))
            .cloned()
            .collect::<Vec<_>>();
        assert!(go_domain_local_path_directives(root, "", "go.work", &without_nested).is_ok());
    }

    /// Go's `filepath.IsAbs`, with Go's own Windows table (`path_test.go`
    /// `winisabstests`) and the spellings where `Path::is_absolute` differs.
    #[test]
    fn absolute_paths_follow_go_in_each_syntax() {
        use GoPathSyntax::{Unix, Windows};
        let cases = [
            (
                Windows,
                true,
                &[
                    r"C:\",
                    r"c:\a\b",
                    "c:/a/b",
                    r"1:\x",
                    r"\\host\share",
                    r"\\host\share\",
                    r"\\host\share\foo",
                    "//host/share/foo/bar",
                    r"\\?\a\b\c",
                    r"\??\a\b\c",
                    r"\\host",
                    r"\\",
                    r"/\x",
                    r"\??\C:\",
                    "/??/C:/x",
                ][..],
            ),
            (
                Windows,
                false,
                &[
                    "",
                    r"c\",
                    "c::",
                    "c:",
                    "/",
                    r"\",
                    r"\Windows",
                    r"c:a\b",
                    "C:dir",
                    "./a",
                    "../a",
                    r"\??\vol",
                    r"\??\",
                    r"\??x\y",
                    "a/b",
                ][..],
            ),
            (Unix, true, &["/", "/a/../b", "//host/share"][..]),
            (
                Unix,
                false,
                &["", "a", "./a", r"\a", r"C:\a", r"\\host\share"][..],
            ),
        ];
        for (syntax, absolute, paths) in cases {
            for path in paths {
                assert_eq!(syntax.is_absolute(path), absolute, "{syntax:?} {path:?}");
            }
        }
    }

    /// The directory Go reads for each spelling, in both syntaxes, so the
    /// Windows rules run on every host.
    #[test]
    #[hardwon(
        "#22631: Path::join resolved Windows go.work `use /a` and go.mod `replace => /a` to the drive root, not below the file"
    )]
    fn manifest_paths_follow_go_in_each_syntax() {
        use GoManifestPath::{Absolute, Relative, Unspellable};
        use GoPathSyntax::{Unix, Windows};
        let cases = [
            (Windows, "/local", Relative(vec!["local"])),
            (Windows, r"\local", Relative(vec!["local"])),
            (Windows, r"./local//x/.", Relative(vec!["local", "x"])),
            (Windows, "", Relative(vec![])),
            (Windows, "../sibling", Relative(vec!["..", "sibling"])),
            (
                Windows,
                r"..\sibling/x",
                Relative(vec!["..", "sibling", "x"]),
            ),
            (Windows, "./a:b/../member", Relative(vec!["member"])),
            (Windows, "a/../../b/./c/..", Relative(vec!["..", "b"])),
            (Windows, "C:dir", Unspellable),
            (Windows, "C:", Unspellable),
            (Windows, r"a\..\C:", Unspellable),
            (Windows, r"C:\abs", Absolute),
            (Windows, "C:/abs/./x", Absolute),
            (Windows, r"C:\abs\b:c", Unspellable),
            (Windows, r"C:\abs\b:c\..\d", Absolute),
            (Windows, r"\\host\share", Absolute),
            (Windows, r"\\host\share/dir", Absolute),
            (Windows, r"\\host\share\b:c", Unspellable),
            (Windows, r"\\host", Unspellable),
            (Windows, r"\\host\", Unspellable),
            (Windows, "//host/share", Absolute),
            (Windows, r"/\host/share\m", Absolute),
            (Windows, r"\\?\C:\x", Absolute),
            (Windows, r"\\?\C:\repo\module", Absolute),
            (Windows, r"\\?\UNC\host\share\m", Absolute),
            (Windows, r"\\?\C:\repo/module", Unspellable),
            (Windows, r"\\?\C:\a\..\b", Unspellable),
            (Windows, r"\\?\C:\a.\b", Unspellable),
            (Windows, r"\\?\UNC\host", Unspellable),
            (Windows, r"\\?\Volume{0}\m", Unspellable),
            (Windows, "//?/C:/x", Unspellable),
            (Windows, r"\\.\pipe\x", Unspellable),
            (Windows, r"\??\C:\x", Unspellable),
            (Windows, r"1:\x", Unspellable),
            (Unix, "/local", Absolute),
            (Unix, r"\local", Relative(vec![r"\local"])),
            (Unix, "C:dir", Relative(vec!["C:dir"])),
            (Unix, r"C:\abs", Relative(vec![r"C:\abs"])),
            (Unix, r"\\host\share", Relative(vec![r"\\host\share"])),
            (
                Unix,
                "../sibling/b:c",
                Relative(vec!["..", "sibling", "b:c"]),
            ),
        ];
        for (syntax, written, expected) in cases {
            assert_eq!(
                syntax.manifest_path(written),
                expected,
                "{syntax:?} {written:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn manifest_targets_are_cleaned_below_the_file_directory() {
        let directory = std::path::Path::new("/ws/app");
        for (written, target) in [
            ("../x", "/ws/x"),
            ("./a/../b", "/ws/app/b"),
            ("/abs/./y/../z", "/abs/z"),
            (r"\local", r"/ws/app/\local"),
            ("C:dir", "/ws/app/C:dir"),
            ("../../../..", "/"),
        ] {
            assert_eq!(
                go_manifest_target(directory, written),
                Some(PathBuf::from(target)),
                "{written:?}"
            );
        }
    }

    /// On Windows Go's `filepath.Join` keeps a `use` or `replace` path that
    /// lacks a drive or a root below the workfile's directory, where
    /// `Path::join` replaces the directory or its root.
    #[cfg(windows)]
    #[test]
    #[hardwon(
        "#22631: Path::join resolved go.work `use /a` on Windows to the drive root, so the member left the workspace domain"
    )]
    fn windows_paths_without_a_drive_and_root_stay_below_the_workfile() {
        let input = |path: &str, source: &str| (PathBuf::from(path), source.to_owned());
        let workfile = concat!(
            "go 1.23\n\nuse (\n\t/a\n\t\\b\n\tC:\\elsewhere\n)\n\n",
            "replace example.com/ext => /ext\n",
        );
        let inputs = vec![
            input("go.work", workfile),
            input("a/go.mod", "module example.com/a\n\ngo 1.23\n"),
            input("b/go.mod", "module example.com/b\n\ngo 1.23\n"),
        ];
        for root in [r"C:\repo", r"\\?\C:\repo"] {
            let root = std::path::Path::new(root);
            let domains = go_discovery_domains(root, &inputs).unwrap();
            assert_eq!(
                domains,
                [GoDiscoveryDomain {
                    directory: String::new(),
                    gowork_path: "go.work".into(),
                    modules: vec![
                        ("a".into(), "example.com/a".into()),
                        ("b".into(), "example.com/b".into()),
                    ],
                }],
            );
            let targets =
                go_file_local_path_directives(root, std::path::Path::new("go.work"), workfile)
                    .unwrap()
                    .into_iter()
                    .map(|directive| directive.target)
                    .collect::<Vec<_>>();
            assert_eq!(
                targets,
                [r"C:\repo\a", r"C:\repo\b", r"C:\elsewhere", r"C:\repo\ext"].map(PathBuf::from),
            );
            // Go finds no module under an element with a colon, and `Path`
            // cannot spell an absolute path that only Go accepts.
            for unspellable in ["C:c", r"a\..\C:", r"\??\C:\x", r"1:\x"] {
                let workfile = format!("go 1.23\n\nuse {unspellable}\n");
                assert!(
                    go_discovery_domains(root, &[input("go.work", &workfile)]).is_err(),
                    "{unspellable:?}"
                );
                assert!(
                    go_file_local_path_directives(root, std::path::Path::new("go.work"), &workfile)
                        .is_err(),
                    "{unspellable:?}"
                );
            }
        }
    }
}
