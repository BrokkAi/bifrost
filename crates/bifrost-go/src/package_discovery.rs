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
            let members = document
                .entries
                .into_iter()
                .filter_map(|entry| match entry.directive {
                    GoDirective::Use(member) => {
                        Some(root.join(directory).join(member.value).normalize())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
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
    use crate::build_files::{BuildFileLimits, GoDirective, parse_go_mod, parse_go_work};
    use brokk_bifrost_core::path_normalization::NormalizePath;
    let parse = |file: &std::path::Path| -> Result<Vec<GoLocalPathDirective>, String> {
        let (_, source) = inputs
            .iter()
            .find(|(path, _)| path == file)
            .ok_or_else(|| format!("{file:?} is not a selected configuration file"))?;
        let limits = BuildFileLimits::default();
        let document = if file.file_name().is_some_and(|name| name == "go.work") {
            parse_go_work(source, &limits, || false)
        } else {
            parse_go_mod(source, &limits, || false)
        };
        if !document.issues.is_empty() {
            return Err(format!(
                "invalid Go build file {file:?}: {:?}",
                document.issues
            ));
        }
        let base = root.join(file.parent().expect("a configuration file has a parent"));
        Ok(document
            .entries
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
                Some(GoLocalPathDirective {
                    directive,
                    file: file.to_path_buf(),
                    written: written.clone(),
                    target: base.join(written).normalize(),
                })
            })
            .collect())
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
}
