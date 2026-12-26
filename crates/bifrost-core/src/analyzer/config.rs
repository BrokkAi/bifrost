use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use super::model::ProjectFile;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerConfig {
    pub parallelism: Option<usize>,
    pub retention_budget_bytes: Option<u64>,
    /// Which class-hierarchy expansions call dispatch may add beyond the
    /// callee the static types already name.
    pub dispatch_hierarchy_expansion: DispatchHierarchyExpansion,
    pub rust: RustAnalyzerConfig,
    pub jvm: JvmAnalyzerConfig,
    pub csharp: CSharpAnalyzerConfig,
    pub js_ts: JsTsAnalyzerConfig,
    pub go: GoAnalyzerConfig,
    pub python: PythonAnalyzerConfig,
    pub ruby: RubyAnalyzerConfig,
    pub php: PhpAnalyzerConfig,
}

/// Which class-hierarchy expansions call dispatch may add beyond the callee a
/// call's static types already name.
///
/// "Class-hierarchy expansion" means: after dispatch resolves a call to a
/// method declaration, also offer the workspace methods that implement or
/// override that declaration as further things the call could reach. Every
/// expansion here adds *candidates*, never proven call edges.
///
/// Two expansions exist, and only one of them is a policy question.
///
/// The declaration that has no body at all -- an interface method or an
/// abstract method -- is always expanded, and is not represented in this type.
/// Without expansion there is nothing to analyze at that call, so offering the
/// implementations cannot widen anything: it is the only way to name code that
/// runs.
///
/// The declaration that *does* have a body is the policy question, and it is
/// [`Self::concrete_overrides`]. A concrete method that subclasses override can
/// really dispatch to any of those overrides, but the callee the static types
/// name is already analyzable, so expanding strictly widens the candidate set
/// and can only add wrong answers as well as right ones. It is therefore off by
/// default, and enabling it is a measured decision rather than a default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchHierarchyExpansion {
    /// Offer the workspace overrides of a *concrete* resolved method as further
    /// dispatch candidates. Off by default.
    pub concrete_overrides: bool,
}

impl DispatchHierarchyExpansion {
    /// Every expansion that is a policy question turned off: exactly the
    /// behavior a build has when nothing opts in.
    pub const OFF: Self = Self {
        concrete_overrides: false,
    };

    /// Only the concrete-override expansion turned on.
    pub const CONCRETE_OVERRIDES: Self = Self {
        concrete_overrides: true,
    };

    /// The expansion a production analyzer starts from, read once from the
    /// process environment.
    ///
    /// `BIFROST_CHA_CONCRETE_OVERRIDES` set to anything turns the
    /// concrete-override expansion on. The value is read once because a corpus
    /// run constructs analyzers repeatedly and re-reading the environment would
    /// show up in the measurement the switch exists to take. Tests must set
    /// [`AnalyzerConfig::dispatch_hierarchy_expansion`] directly instead of
    /// setting the variable: test threads share one process environment.
    pub fn from_environment() -> Self {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let concrete_overrides =
            *ENABLED.get_or_init(|| std::env::var_os("BIFROST_CHA_CONCRETE_OVERRIDES").is_some());
        Self { concrete_overrides }
    }
}

/// Explicit, passive evidence for Composer dependency API-pack ingestion.
///
/// Bifrost reads the named metadata files and the installed package trees below
/// the approved vendor roots. It never runs Composer, a Composer script, a
/// Composer plugin, or any dependency code, and it never opens a network
/// connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhpAnalyzerConfig {
    pub dependency_api_evidence: Vec<PhpDependencyApiEvidence>,
}

/// One exact Composer install whose API surface a host approves for indexing.
///
/// Unlike Ruby, the host does not repeat the package list: `composer.lock` is
/// itself the exact package inventory, and `lockfile_sha256` pins the revision
/// this evidence describes. What the host must still state explicitly is where
/// installed package trees may be read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhpDependencyApiEvidence {
    /// `composer.lock`. Relative paths resolve against the project root.
    pub lockfile_path: PathBuf,
    /// Lowercase SHA-256 of the exact lockfile this evidence describes.
    pub lockfile_sha256: String,
    /// `vendor/composer/installed.json`, which records the install path and the
    /// autoload rules Composer actually wrote. Absent evidence falls back to
    /// the autoload block in `composer.lock` and the conventional
    /// `<vendor root>/<package name>` install path.
    pub installed_json_path: Option<PathBuf>,
    /// Lowercase SHA-256 of `installed_json_path` when that path is present.
    pub installed_json_sha256: Option<String>,
    /// The PHP runtime whose platform requirements the lock was solved for.
    pub php_version: String,
    /// Roots that contain the installed package trees. A package whose install
    /// directory escapes every approved root is not read.
    pub approved_vendor_roots: Vec<PathBuf>,
    /// Index `packages-dev` in addition to `packages`.
    pub include_dev_packages: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RubyAnalyzerConfig {
    /// Explicit, passive evidence for Ruby dependency API-pack ingestion.
    /// Bifrost reads these files but never invokes Ruby, Bundler, or gem hooks.
    pub dependency_api_evidence: Vec<RubyDependencyApiEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RubyDependencyApiEvidence {
    pub lockfile_path: PathBuf,
    pub lockfile_sha256: String,
    pub ruby_version: String,
    pub platform: String,
    /// Roots containing the exact archives listed in `gems`. Relative paths
    /// are resolved against the project root.
    pub approved_archive_roots: Vec<PathBuf>,
    pub gems: Vec<RubyGemApiArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RubyGemApiArtifact {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: Option<String>,
    pub gem_archive_path: PathBuf,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsTsAnalyzerConfig {
    pub dependency_discovery: JsTsDependencyDiscoveryConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsTsDependencyDiscoveryConfig {
    /// Exact npm lockfiles to inspect. Relative paths are resolved against the project root.
    pub lockfile_paths: Vec<PathBuf>,
    /// Installed package roots to approve. Relative paths are resolved against the project root.
    pub node_modules_roots: Vec<PathBuf>,
    /// Inspect root `package-lock.json` and `npm-shrinkwrap.json` after explicit lockfiles.
    pub discover_workspace_lockfiles: bool,
    pub max_lockfile_bytes: u64,
    pub max_package_manifest_bytes: u64,
}

impl Default for JsTsDependencyDiscoveryConfig {
    fn default() -> Self {
        Self {
            lockfile_paths: Vec::new(),
            node_modules_roots: Vec::new(),
            discover_workspace_lockfiles: true,
            max_lockfile_bytes: 32 * 1024 * 1024,
            max_package_manifest_bytes: 1024 * 1024,
        }
    }
}

/// Explicit, static Python-environment selection. Bifrost never discovers an
/// interpreter or a package cache implicitly: callers must name every root
/// whose files may participate in external API-pack discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PythonAnalyzerConfig {
    pub environment: Option<PythonEnvironmentConfig>,
    /// Explicit original-wheel to installed-tree bindings used to verify
    /// runtime Python artifacts without executing dependency code.
    pub runtime_environments: Vec<PythonRuntimeEnvironmentConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonRuntimeEnvironmentConfig {
    /// Workspace-relative path identifying the source tree bound to this
    /// installed runtime environment.
    pub source_root: PathBuf,
    pub artifacts: Vec<PythonRuntimeArtifactConfig>,
    /// Optional, explicitly declared filesystem-import environment. Its
    /// semantics describe the declared launch configuration; they do not
    /// attest to an arbitrary interpreter that may currently be running.
    #[serde(default)]
    pub declared_environment: Option<PythonDeclaredEnvironmentConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonRuntimeArtifactConfig {
    /// Workspace-relative path to the original wheel archive.
    pub archive_path: PathBuf,
    /// Workspace-relative root containing the installed wheel contents.
    pub installed_root: PathBuf,
}

/// RFC8785 canonicalization URI used for Python declared projectConfig values.
pub const PYTHON_DECLARED_PROJECT_CONFIG_CANONICALIZATION_URI: &str =
    "https://bifrost.brokk.ai/csmi/python/project-config/rfc8785-v1";

/// Host-bindable inputs for one declared Python filesystem-import contract.
/// Paths are workspace-relative host bindings. The portable projectConfig
/// digest uses IDs, roles, semantic values, and verified content digests, not
/// these paths.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonDeclaredEnvironmentConfig {
    /// Version of the producer which authored this declared descriptor.
    pub producer_version: String,
    /// Version of the declared resolver semantics, not the running runtime.
    pub resolver_version: String,
    pub interpreter: PythonDeclaredInterpreter,
    pub launch: PythonDeclaredLaunchSemantics,
    pub entry_point: PythonDeclaredEntryPoint,
    /// Ordered enabled-extra spellings used by the declaration.
    pub extras: Vec<String>,
    /// Exact content inputs used to declare launch and resolver semantics.
    pub config_inputs: Vec<PythonDeclaredConfigInput>,
    /// Import roots in declared resolver order.
    pub root_slots: Vec<PythonDeclaredRootSlot>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonDeclaredInterpreter {
    /// Workspace-relative path to the exact interpreter file whose bytes are
    /// identified by `sha256`.
    pub path: PathBuf,
    pub sha256: String,
    pub implementation: String,
    pub python_version: String,
    pub abi: String,
    pub platform: String,
}

/// Typed declared-launch settings. The producer rejects modes it cannot
/// support; this structure intentionally has no environment-trust Boolean.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonDeclaredLaunchSemantics {
    pub isolation: PythonDeclaredIsolationMode,
    pub site_startup: PythonDeclaredSiteStartupMode,
    pub environment: PythonDeclaredEnvironmentMode,
    pub import_path: PythonDeclaredImportPathMode,
    pub finder: PythonDeclaredFinderMode,
    pub editable_installs: PythonDeclaredEditableInstallMode,
    pub native_extensions: PythonDeclaredNativeExtensionMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredIsolationMode {
    Isolated,
    EnvironmentSensitive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredSiteStartupMode {
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredEnvironmentMode {
    Cleared,
    ExplicitInputs,
    Ambient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredImportPathMode {
    DeclaredRootsOnly,
    EnvironmentAugmented,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredFinderMode {
    StandardFilesystem,
    CustomHooks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredEditableInstallMode {
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredNativeExtensionMode {
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonDeclaredEntryPoint {
    pub mode: PythonDeclaredEntryMode,
    pub root_slot_id: String,
    /// Entry path relative to its declared root slot.
    pub relative_path: PathBuf,
    pub working_directory_root_slot_id: String,
    /// Working directory relative to its declared root slot.
    pub working_directory: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredEntryMode {
    Script,
    Module,
    CommandString,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonDeclaredConfigInput {
    /// Zero-based position in the exact producer-input list.
    pub ordinal: u32,
    pub input_id: String,
    pub role: PythonDeclaredConfigInputRole,
    /// Workspace-relative path to the exact bytes identified by `sha256`.
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredConfigInputRole {
    ResolverConfiguration,
    StartupConfiguration,
    EnvironmentConfiguration,
    ExtrasConfiguration,
    EntryConfiguration,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PythonDeclaredRootSlot {
    /// Zero-based position in the declared resolver search order.
    pub ordinal: u32,
    pub slot_id: String,
    pub role: PythonDeclaredRootRole,
    /// Workspace-relative host binding for this semantic root slot.
    pub path: PathBuf,
    /// Required exactly for installed-distribution roots.
    pub artifact_index: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonDeclaredRootRole {
    Source,
    StandardLibrary,
    InstalledDistribution,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonEnvironmentConfig {
    pub implementation: String,
    pub version: String,
    /// The interpreter's own `sys.platform` value, for example `linux`,
    /// `darwin`, or `win32`.
    ///
    /// This is the activation target for every pack the environment produces,
    /// and a stub's `sys.platform` guard names targets in the same vocabulary.
    /// A value from another vocabulary would compare against those guards as
    /// an ordinary mismatch and could hide a declaration the interpreter has,
    /// so hosts must report the interpreter's value and nothing else.
    pub platform: String,
    pub standard_library_root: PathBuf,
    pub bundled_stub_roots: Vec<PathBuf>,
    pub distribution_roots: Vec<PathBuf>,
    pub limits: PythonEnvironmentLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonEnvironmentLimits {
    pub max_directories: usize,
    pub max_distributions: usize,
    pub max_files_per_distribution: usize,
    pub max_metadata_bytes: u64,
    pub max_total_candidate_bytes: u64,
    pub max_diagnostics: usize,
    pub max_diagnostic_message_bytes: usize,
}

impl Default for PythonEnvironmentLimits {
    fn default() -> Self {
        Self {
            max_directories: 16_384,
            max_distributions: 4_096,
            max_files_per_distribution: 16_384,
            max_metadata_bytes: 1024 * 1024,
            max_total_candidate_bytes: 512 * 1024 * 1024,
            max_diagnostics: 256,
            max_diagnostic_message_bytes: 4 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RustAnalyzerConfig {
    /// Explicit, passive evidence bundles for dependency API-pack ingestion.
    /// Bifrost reads these files but never invokes Cargo or rustdoc.
    pub dependency_api_evidence: Vec<RustDependencyApiEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustDependencyApiEvidence {
    pub metadata_path: PathBuf,
    pub lockfile_path: PathBuf,
    pub target: String,
    pub configuration: String,
    pub selected_targets: Vec<RustSelectedTarget>,
    pub packages: Vec<RustPackageApiArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RustSelectedTarget {
    pub package_id: String,
    pub target_name: String,
    pub target_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPackageApiArtifact {
    pub package_id: String,
    pub crate_name: String,
    pub enabled_features: Vec<String>,
    pub rustdoc_json_path: PathBuf,
    pub rustdoc_toolchain: String,
    pub rustdoc_format_version: u32,
    /// Exact cfgs used for the final rustdoc invocation. `docsrs` is never
    /// inferred from the artifact's URL or from a MaD callable spelling.
    pub rustdoc_cfgs: Vec<String>,
    /// Required when the artifact's version or features differ from Cargo's
    /// resolved tuple. The resolved side is verified from Cargo evidence.
    pub approximation: Option<RustArtifactApproximationClaim>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustArtifactApproximationClaim {
    pub artifact_version: String,
    pub artifact_features: Vec<String>,
    pub artifact_cfgs: Vec<String>,
    pub docsrs_build: bool,
    pub artifact_sha256: String,
    /// Offline-generated disjoint version interval for this artifact shard.
    pub activation_version_requirement: String,
    pub selection_rule_id: String,
    pub selection_rule_version: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoAnalyzerConfig {
    pub dependency_discovery: GoDependencyDiscoveryConfig,
}

/// How a host uses the exact package graph reported by the Go toolchain.
///
/// Curated-pack evidence is intentionally distinct from full dependency-pack
/// production. The former needs only the exact reachable module coordinates
/// that can select an already installed reviewed pack; the latter reads every
/// reachable dependency source set and may generate a declaration pack for
/// each one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GoDependencyDiscoveryMode {
    /// Discover exact reachable modules for compatible installed-pack
    /// activation, without reading dependency sources or generating packs.
    #[default]
    CuratedPackEvidence,
    /// Do not invoke the Go toolchain or publish dependency evidence.
    Disabled,
    /// Discover exact reachable source sets and prepare dependency packs for
    /// the complete dependency surface.
    FullProduction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoDependencyDiscoveryConfig {
    /// Curated-pack discovery invokes the configured Go toolchain. Full
    /// production can additionally index a large local module graph.
    pub mode: GoDependencyDiscoveryMode,
    /// Go executable to use: an absolute path, or a bare name that is found on
    /// PATH. Discovery refuses any other relative path and reports itself
    /// incomplete, because the analyzed repository could supply that file.
    pub go_executable: Option<PathBuf>,
    /// Package patterns passed directly to `go list`.
    pub workspace_patterns: Vec<String>,
    pub gopath: Option<PathBuf>,
    pub gomodcache: Option<PathBuf>,
    pub goos: Option<String>,
    pub goarch: Option<String>,
    pub build_tags: Vec<String>,
    pub timeout: Duration,
}

impl Default for GoDependencyDiscoveryConfig {
    fn default() -> Self {
        Self {
            mode: GoDependencyDiscoveryMode::default(),
            go_executable: None,
            workspace_patterns: vec!["./...".to_owned()],
            gopath: None,
            gomodcache: None,
            goos: None,
            goarch: None,
            build_tags: Vec::new(),
            timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CSharpNativeTrial(bool);

impl CSharpNativeTrial {
    #[allow(non_upper_case_globals)]
    pub const Off: Self = Self(false);
    #[cfg(any(test, feature = "test-support"))]
    #[allow(non_upper_case_globals)]
    pub const On: Self = Self(true);

    pub const fn is_on(self) -> bool {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSharpAnalyzerConfig {
    /// Extra assemblies to index in addition to already-restored project assets.
    pub assembly_paths: Vec<PathBuf>,
    pub native_trial: CSharpNativeTrial,
}

impl Default for CSharpAnalyzerConfig {
    fn default() -> Self {
        Self {
            assembly_paths: Vec::new(),
            native_trial: {
                #[cfg(any(test, feature = "test-support"))]
                {
                    if std::env::var_os("BIFROST_TRIAL_NATIVE_CSHARP").is_some() {
                        CSharpNativeTrial::On
                    } else {
                        CSharpNativeTrial::Off
                    }
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    CSharpNativeTrial::Off
                }
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JvmAnalyzerConfig {
    /// Limit manifest discovery to the selected sources instead of their build.
    pub without_project_build: bool,
    pub external_dependencies: JvmExternalDependencies,
    pub dependency_discovery: JvmDependencyDiscoveryConfig,
    pub standard_library_discovery: JvmStandardLibraryDiscoveryConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JvmStandardLibraryDiscoveryConfig {
    /// Exact JDK homes to inspect before the process environment. Relative
    /// paths are resolved against the project root.
    pub jdk_homes: Vec<PathBuf>,
    /// Assign an exact JDK home to source trees that use it. A binding is
    /// required before a JDK-specific reviewed model can apply to a call in a
    /// mixed-toolchain workspace; the unscoped `jdk_homes` list only discovers
    /// candidates and does not select one for a source file.
    pub source_toolchains: Vec<JvmSourceToolchainBinding>,
    /// Inspect the process `JAVA_HOME` after configured homes. While `JAVA_HOME`
    /// is unset (not merely empty), use the JDK home of the first `java` on
    /// `PATH`. A set but empty `JAVA_HOME` disables both.
    pub discover_java_home: bool,
}

impl Default for JvmStandardLibraryDiscoveryConfig {
    fn default() -> Self {
        Self {
            jdk_homes: Vec::new(),
            source_toolchains: Vec::new(),
            discover_java_home: true,
        }
    }
}

/// A workspace-relative source tree and the JDK home used to compile it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JvmSourceToolchainBinding {
    source_root: PathBuf,
    jdk_home: PathBuf,
}

impl JvmSourceToolchainBinding {
    pub fn new(source_root: PathBuf, jdk_home: PathBuf) -> Self {
        assert!(
            !source_root.is_absolute(),
            "JVM source root must be relative"
        );
        assert!(
            !source_root
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::Prefix(_))),
            "JVM source root cannot leave the workspace"
        );
        assert!(!jdk_home.as_os_str().is_empty(), "JDK home must be named");
        Self {
            source_root,
            jdk_home,
        }
    }

    pub fn source_root(&self) -> &Path {
        &self.source_root
    }

    pub fn jdk_home(&self) -> &Path {
        &self.jdk_home
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JvmSourceToolchainSelectionOpen {
    MissingBinding,
    ConflictingBindings,
}

impl JvmStandardLibraryDiscoveryConfig {
    /// Select the deepest source-tree binding. Equally specific bindings to
    /// different homes are ambiguous, even if both homes report one version.
    pub fn selected_jdk_home_for_file(
        &self,
        file: &ProjectFile,
    ) -> Result<&Path, JvmSourceToolchainSelectionOpen> {
        let mut selected: Option<(&Path, usize)> = None;
        let mut conflict = false;
        for binding in &self.source_toolchains {
            let root = binding.source_root();
            if root != Path::new(".") && !file.rel_path().starts_with(root) {
                continue;
            }
            let depth = root
                .components()
                .filter(|part| *part != Component::CurDir)
                .count();
            match selected {
                Some((_, previous_depth)) if depth < previous_depth => {}
                Some((previous_home, previous_depth)) if depth == previous_depth => {
                    conflict |= previous_home != binding.jdk_home();
                }
                _ => {
                    selected = Some((binding.jdk_home(), depth));
                    conflict = false;
                }
            }
        }
        if conflict {
            return Err(JvmSourceToolchainSelectionOpen::ConflictingBindings);
        }
        selected
            .map(|(home, _)| home)
            .ok_or(JvmSourceToolchainSelectionOpen::MissingBinding)
    }
}

#[cfg(test)]
mod jvm_source_toolchain_tests {
    use super::{
        JvmSourceToolchainBinding, JvmSourceToolchainSelectionOpen,
        JvmStandardLibraryDiscoveryConfig,
    };
    use crate::analyzer::ProjectFile;
    use std::path::{Path, PathBuf};

    #[test]
    fn source_modules_select_their_own_jdk_and_conflicts_stay_open() {
        let java21 = JvmSourceToolchainBinding::new(
            PathBuf::from("module-21"),
            PathBuf::from("toolchains/jdk-21"),
        );
        let java22 = JvmSourceToolchainBinding::new(
            PathBuf::from("module-22"),
            PathBuf::from("toolchains/jdk-22"),
        );
        let nested = JvmSourceToolchainBinding::new(
            PathBuf::from("module-21/preview"),
            PathBuf::from("toolchains/jdk-22"),
        );
        let workspace = JvmStandardLibraryDiscoveryConfig {
            source_toolchains: vec![java21.clone(), java22.clone(), nested],
            ..Default::default()
        };
        let file = |relative| ProjectFile::new(std::env::temp_dir(), relative);
        assert_eq!(
            workspace.selected_jdk_home_for_file(&file("module-21/src/Main.java")),
            Ok(Path::new("toolchains/jdk-21"))
        );
        assert_eq!(
            workspace.selected_jdk_home_for_file(&file("module-22/src/Main.java")),
            Ok(Path::new("toolchains/jdk-22"))
        );
        assert_eq!(
            workspace.selected_jdk_home_for_file(&file("module-21/preview/src/Main.java")),
            Ok(Path::new("toolchains/jdk-22"))
        );
        assert_eq!(
            workspace.selected_jdk_home_for_file(&file("module-210/src/Main.java")),
            Err(JvmSourceToolchainSelectionOpen::MissingBinding)
        );
        let conflicting = JvmStandardLibraryDiscoveryConfig {
            source_toolchains: vec![
                java21,
                JvmSourceToolchainBinding::new(
                    PathBuf::from("module-21"),
                    PathBuf::from("toolchains/other-jdk-21"),
                ),
            ],
            ..Default::default()
        };
        assert_eq!(
            conflicting.selected_jdk_home_for_file(&file("module-21/src/Main.java")),
            Err(JvmSourceToolchainSelectionOpen::ConflictingBindings)
        );
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JvmExternalDependencies {
    pub artifact_paths: Vec<JvmExternalArtifact>,
    pub coordinates: Vec<JvmMavenCoordinate>,
    pub repository_roots: Vec<PathBuf>,
    pub gradle_cache_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum JvmDependencyDiscoveryMode {
    Disabled,
    #[default]
    Metadata,
    OfflineBuildTools,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JvmDependencyDiscoveryConfig {
    pub mode: JvmDependencyDiscoveryMode,
    pub maven_executable: Option<PathBuf>,
    pub gradle_executable: Option<PathBuf>,
    pub timeout: Duration,
}

impl Default for JvmDependencyDiscoveryConfig {
    fn default() -> Self {
        Self {
            mode: JvmDependencyDiscoveryMode::Metadata,
            maven_executable: None,
            gradle_executable: None,
            timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JvmExternalArtifact {
    pub artifact_path: PathBuf,
    pub source_artifact_path: Option<PathBuf>,
    /// Exact coordinate evidence when the path came from dependency metadata
    /// or an offline build-tool report. Explicit paths leave this unset.
    pub coordinate: Option<JvmMavenCoordinate>,
    pub origin: JvmExternalArtifactOrigin,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JvmExternalArtifactOrigin {
    #[default]
    Explicit,
    MavenReport,
    GradleReport,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JvmMavenCoordinate {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
}

impl JvmMavenCoordinate {
    pub fn new(
        group_id: impl Into<String>,
        artifact_id: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            artifact_id: artifact_id.into(),
            version: version.into(),
        }
    }
}

/// Default analyzer thread-pool size. Honors `BIFROST_PARALLELISM` (a positive integer)
/// so batch consumers running many analyzers concurrently can cap each pool and avoid
/// oversubscribing cores / exhausting the process thread budget; otherwise uses all cores.
///
/// Also used directly by dedicated build pools and selected-reader workers so
/// their widths honor the same setting as the global Rayon pool.
#[doc(hidden)]
pub fn default_parallelism() -> usize {
    if let Ok(raw) = std::env::var("BIFROST_PARALLELISM")
        && let Ok(value) = raw.trim().parse::<usize>()
        && value > 0
    {
        return value;
    }
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn limit_glibc_malloc_arenas(parallelism: usize) {
    const ARENA_CAP: libc::c_int = 32;

    if parallelism <= ARENA_CAP as usize {
        return;
    }

    // SAFETY: mallopt is glibc's process-wide, thread-safe allocator configuration
    // entrypoint. M_ARENA_MAX accepts a positive c_int and does not retain a pointer.
    let configured = unsafe { libc::mallopt(libc::M_ARENA_MAX, ARENA_CAP) };
    debug_assert_eq!(configured, 1, "glibc rejected M_ARENA_MAX={ARENA_CAP}");
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn limit_glibc_malloc_arenas(_parallelism: usize) {}

/// Configure process-wide parallelism before any analyzer worker pool starts.
///
/// This caps rayon's implicit global pool to [`default_parallelism`], so every unguarded
/// `.par_iter()` call across the analyzer honors `BIFROST_PARALLELISM` too, not just pools
/// (like [`crate::analyzer::pool_memo::dedicated_build_pool`]) that read it explicitly. On
/// glibc Linux hosts wider than 32 workers, it also caps malloc's arena count at 32. Without
/// that cap, glibc can grow one arena from each worker in the analyzer's intentionally
/// separate pools and serialize hundreds of threads in `mprotect`.
///
/// Idempotent and safe to call from every process entry point (CLI, MCP/LSP server, Python
/// module init): the first caller in the process wins, `rayon::ThreadPoolBuilder::build_global`
/// is deliberately allowed to fail on a repeat or already-initialized pool, and that failure is
/// not a caller-visible error -- a later entry point sharing the process is expected, not a bug.
pub fn ensure_global_rayon_pool() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        let parallelism = default_parallelism();
        limit_glibc_malloc_arenas(parallelism);
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(parallelism)
            .build_global();
    });
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            parallelism: Some(default_parallelism()),
            retention_budget_bytes: Some(1024 * 1024 * 1024),
            dispatch_hierarchy_expansion: DispatchHierarchyExpansion::from_environment(),
            rust: RustAnalyzerConfig::default(),
            jvm: JvmAnalyzerConfig::default(),
            csharp: CSharpAnalyzerConfig::default(),
            js_ts: JsTsAnalyzerConfig::default(),
            go: GoAnalyzerConfig::default(),
            python: PythonAnalyzerConfig::default(),
            ruby: RubyAnalyzerConfig::default(),
            php: PhpAnalyzerConfig::default(),
        }
    }
}

impl AnalyzerConfig {
    pub fn parallelism(&self) -> usize {
        self.parallelism.unwrap_or_else(default_parallelism)
    }

    pub fn retention_budget_bytes(&self) -> u64 {
        self.retention_budget_bytes.unwrap_or(1024 * 1024 * 1024)
    }

    // #9737 M1 part 2b: legacy cache constructors still size their local caps here.
    pub fn memo_cache_budget_bytes(&self) -> u64 {
        self.retention_budget_bytes() / 4
    }

    /// The names of the fields that can make analysis under `other` answer
    /// differently from analysis under `self`; empty when every answer agrees.
    ///
    /// `parallelism` and `retention_budget_bytes` only size worker pools,
    /// caches and construction budgets, so they never appear: they cannot
    /// change a complete answer, only whether a budget-bound query completes,
    /// which it reports as incomplete. Every other field selects dependencies,
    /// dispatch or per-language behavior and is compared whole, including its
    /// discovery timeouts and limits, which can cut discovery short. The
    /// destructure is exhaustive so a new field must be classified here.
    pub fn answer_field_differences(&self, other: &Self) -> Vec<&'static str> {
        let Self {
            parallelism: _,
            retention_budget_bytes: _,
            dispatch_hierarchy_expansion,
            rust,
            jvm,
            csharp,
            js_ts,
            go,
            python,
            ruby,
            php,
        } = self;
        [
            (
                "dispatch_hierarchy_expansion",
                *dispatch_hierarchy_expansion == other.dispatch_hierarchy_expansion,
            ),
            ("rust", *rust == other.rust),
            ("jvm", *jvm == other.jvm),
            ("csharp", *csharp == other.csharp),
            ("js_ts", *js_ts == other.js_ts),
            ("go", *go == other.go),
            ("python", *python == other.python),
            ("ruby", *ruby == other.ruby),
            ("php", *php == other.php),
        ]
        .into_iter()
        .filter_map(|(name, equal)| (!equal).then_some(name))
        .collect()
    }
}

#[cfg(test)]
mod answer_field_difference_tests {
    use super::AnalyzerConfig;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#16902: a different retention budget counted as an answer-affecting difference")]
    fn operational_fields_never_differ_in_answers() {
        let canonical = AnalyzerConfig::default();
        let resident = AnalyzerConfig {
            parallelism: Some(canonical.parallelism() + 1),
            retention_budget_bytes: Some(4 * 1024 * 1024 * 1024),
            ..AnalyzerConfig::default()
        };
        assert_eq!(
            resident.answer_field_differences(&canonical),
            Vec::<&str>::new()
        );
        let mut without_build = resident.clone();
        without_build.jvm.without_project_build = true;
        without_build.go.dependency_discovery.goos = Some("windows".to_owned());
        assert_eq!(
            without_build.answer_field_differences(&canonical),
            ["jvm", "go"]
        );
    }
}

#[cfg(test)]
mod csharp_trial_config_tests {
    use super::{CSharpAnalyzerConfig, CSharpNativeTrial};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#7314: per-call environment reads changed the C# trial route after construction")]
    fn native_trial_default_is_frozen_at_construction() {
        const CHILD: &str = "BIFROST_7314_CONFIG_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "analyzer::config::csharp_trial_config_tests::native_trial_default_is_frozen_at_construction",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("BIFROST_TRIAL_NATIVE_CSHARP")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
            return;
        }
        let off = CSharpAnalyzerConfig::default();
        assert_eq!(off.native_trial, CSharpNativeTrial::Off);
        // The child owns its environment and runs this test alone.
        unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_CSHARP", "") };
        let on = CSharpAnalyzerConfig::default();
        assert_eq!(on.native_trial, CSharpNativeTrial::On);
        assert_eq!(off.native_trial, CSharpNativeTrial::Off);
        unsafe { std::env::remove_var("BIFROST_TRIAL_NATIVE_CSHARP") };
        assert_eq!(on.native_trial, CSharpNativeTrial::On);
        assert_ne!(format!("{off:?}"), format!("{on:?}"));
    }
}
