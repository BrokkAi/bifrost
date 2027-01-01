//! Resolution of the non-relative module specifiers a JS/TS workspace writes:
//! `tsconfig.json` (and `jsconfig.json`) path aliases
//! (`compilerOptions.baseUrl` + `compilerOptions.paths`), and the names the
//! workspace's own npm packages carry.
//!
//! `scan_usages` and the JS/TS import graph follow *relative* specifiers (`./`, `../`)
//! out of the box, but real monorepos import almost everything through aliases like
//! `@/lib/foo` or `~/utils`. Without alias resolution those callers land in the
//! "external dependency, skip" bucket, so the graph systematically under-counts
//! production callers. This module maps an aliased specifier back to the candidate
//! files on disk, the way `tsserver` / the TS compiler
//! do: walk up to the governing config, follow `extends`, build the `baseUrl`/`paths`
//! map, and expand the specifier against it.
//!
//! Resolution is per *importing file* (a monorepo has several configs with different
//! alias maps), and matches modern TS semantics: child config wins on merge, `paths`
//! are resolved relative to `baseUrl` (or to the declaring config's directory when
//! `baseUrl` is absent), longest matching prefix wins, and a pattern may map to several
//! roots tried in order.
//!
//! An alias map does not cover a monorepo's other non-relative form: a bare
//! specifier that names one of the workspace's own packages
//! (`@tanstack/react-query`). That one is answered from
//! [`crate::workspace_packages`], whose index this resolver builds once, on
//! demand, from the workspace listing it was constructed over.

use crate::workspace_packages::WorkspacePackageIndex;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::cancellation::{CancellationToken, optional_is_cancelled};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_core::retention_budget::{
    Accounted, AllocationCharge, BudgetRegion, RetentionBudget, SelfCharged, SharedAllocation,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

/// Core-side authority names passed to the analysis-owned recording bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsTsReadAuthority {
    ModulePaths,
    IndeterminateModulePath,
    ModulePathObservation {
        language: brokk_bifrost_core::analyzer::Language,
        file: ProjectFile,
        kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    },
    CapturedFiles {
        files: Vec<JsTsFileEvidence>,
    },
    UnresolvedModulePaths {
        language: brokk_bifrost_core::analyzer::Language,
        paths: Vec<ProjectFile>,
    },
    ModulePathCandidates {
        file: ProjectFile,
        specifier: String,
        answer: Option<[u8; 32]>,
    },
    LibrarySelection {
        file: ProjectFile,
        answer: Option<[u8; 32]>,
    },
    WorkspacePackages {
        answer: [u8; 32],
    },
    ReceiverMembers,
    JsxPropsOwners,
    JsxComponentOwners,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JsTsFileEvidence {
    pub file: ProjectFile,
    pub state: JsTsFileState,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum JsTsFileState {
    Present([u8; 20]),
    PresentPath,
    Absent,
    Unavailable,
}

pub(crate) fn capture_config_snapshot(
    project: &dyn Project,
    file: &ProjectFile,
) -> (
    std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>,
    JsTsFileEvidence,
) {
    #[cfg(test)]
    CONFIG_READ_COUNTS.with_borrow_mut(|counts| {
        if let Some(counts) = counts {
            *counts.entry(file.rel_path().to_path_buf()).or_default() += 1;
        }
    });
    let result = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        project.read_source_snapshot_limited(file, MAX_CONFIG_BYTES as usize)
    });
    let state = match &result {
        Ok(Some(snapshot)) => {
            JsTsFileState::Present(snapshot.oid().as_bytes().try_into().expect("git object id"))
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
            ) =>
        {
            JsTsFileState::Absent
        }
        _ => JsTsFileState::Unavailable,
    };
    (
        result,
        JsTsFileEvidence {
            file: file.clone(),
            state,
        },
    )
}

thread_local! {
    static CONFIG_EVIDENCE: std::cell::RefCell<Vec<ConfigCapture>> = const { std::cell::RefCell::new(Vec::new()) };
    static PRECISE_CONFIG_BOUNDARIES: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

// A precise fact verifies its answer on the head. Its internal memo evidence is
// retained for later aggregate consumers, but must not enter the outer receipt.
fn with_precise_config_answer<T>(build: impl FnOnce() -> T) -> T {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            PRECISE_CONFIG_BOUNDARIES.with_borrow_mut(|boundaries| {
                boundaries.pop().expect("precise config boundary");
            });
        }
    }
    let depth = CONFIG_EVIDENCE.with_borrow(Vec::len);
    PRECISE_CONFIG_BOUNDARIES.with_borrow_mut(|boundaries| boundaries.push(depth));
    let _restore = Restore;
    brokk_bifrost_core::analyzer::project_reads::with_project_read_suppression(true, build)
}

/// One capture frame. Duplicates are dropped as they arrive, so a frame never
/// holds more than its distinct evidence; first-occurrence order is kept.
#[derive(Default)]
struct ConfigCapture {
    items: Vec<JsTsFileEvidence>,
    seen: HashSet<JsTsFileEvidence>,
}

impl ConfigCapture {
    fn extend(&mut self, files: &[JsTsFileEvidence]) {
        for item in files {
            if !self.seen.contains(item) {
                self.seen.insert(item.clone());
                self.items.push(item.clone());
            }
        }
    }
}

fn forward_config_evidence(files: &[JsTsFileEvidence]) {
    let boundary =
        PRECISE_CONFIG_BOUNDARIES.with_borrow(|boundaries| boundaries.last().copied().unwrap_or(0));
    CONFIG_EVIDENCE.with_borrow_mut(|stack| {
        for capture in stack.iter_mut().skip(boundary) {
            capture.extend(files);
        }
    });
}

fn config_evidence_bytes(files: &[JsTsFileEvidence]) -> usize {
    std::mem::size_of_val(files)
        + files
            .iter()
            .map(|item| {
                brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&item.file)
            })
            .sum::<usize>()
}

fn capture_config_evidence<T>(build: impl FnOnce() -> T) -> (T, Vec<JsTsFileEvidence>) {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            CONFIG_EVIDENCE.with_borrow_mut(|stack| stack.truncate(self.0));
        }
    }
    let depth = CONFIG_EVIDENCE.with_borrow_mut(|stack| {
        let depth = stack.len();
        stack.push(ConfigCapture::default());
        depth
    });
    let restore = Restore(depth);
    let result = build();
    let mut evidence =
        CONFIG_EVIDENCE.with_borrow_mut(|stack| stack.pop().expect("config capture").items);
    evidence.shrink_to_fit();
    drop(restore);
    (result, evidence)
}

/// Installed by an analyzer; paths include both successful and absent probes.
/// The callback owns attribution, so this crate never constructs a capability.
pub type JsTsConfigurationReadRecorder = Arc<dyn Fn(JsTsReadAuthority, &[PathBuf]) + Send + Sync>;
pub type JsTsCaptureIdentity = Arc<
    dyn Fn() -> Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity>
        + Send
        + Sync,
>;

/// Selected source membership from the analyzer's current workspace snapshot.
pub type JsTsSourceAdmission = Arc<dyn Fn(&ProjectFile) -> Option<bool> + Send + Sync>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsTsModulePathLookup {
    Kind(brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind),
    DelegateToProject,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModulePathOrigin {
    Listing,
    ConfigLiteral,
}
pub type JsTsModulePathAuthority = Arc<dyn Fn(&Path) -> JsTsModulePathLookup + Send + Sync>;

/// Config file names consulted when walking up from an importing file, in priority
/// order. `tsconfig.json` wins over `jsconfig.json` when both sit in the same directory.
const CONFIG_FILENAMES: [&str; 2] = ["tsconfig.json", "jsconfig.json"];

/// Guards against pathological / circular `extends` chains (per ancestor chain).
const MAX_EXTENDS_DEPTH: usize = 16;

/// Total config reads allowed while resolving one governing config's `extends` graph.
/// Each `extends` entry resolves as an independent chain (so diamonds resolve correctly,
/// matching `tsc`), which means a shared parent can be read more than once; this budget
/// keeps a hostile DAG from fanning out into exponential reads.
const MAX_CONFIG_READS: u32 = 256;

struct FillValue<T> {
    value: Arc<Accounted<T>>,
    observed: Option<brokk_bifrost_core::analyzer::store_error::StoreError>,
}
type PackagesWave = PoolSafeMemo<FillValue<WorkspacePackageIndex>>;
type AmbientWave = PoolSafeMemo<FillValue<AmbientModules>>;

fn is_ambient_source_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            brokk_bifrost_core::analyzer::Language::TypeScript
                .extensions()
                .contains(&extension)
        })
}

struct AmbientModules {
    names: HashSet<String>,
    patterns: Vec<String>,
    config_patterns: Vec<Pattern>,
    config_redirecting: bool,
    config_base_urls: Vec<PathBuf>,
    workspace_entries: HashSet<PathBuf>,
    paths: Vec<PathBuf>,
    files: Vec<JsTsFileEvidence>,
    config_files: Vec<JsTsFileEvidence>,
    listing: brokk_bifrost_core::analyzer::project_reads::PublishedInventoryReads,
    complete: bool,
    recorded_capture:
        Mutex<Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity>>,
}

impl AmbientModules {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.names.capacity() * (std::mem::size_of::<String>() + 32)
            + self.names.iter().map(String::capacity).sum::<usize>()
            + self.patterns.capacity() * std::mem::size_of::<String>()
            + self.patterns.iter().map(String::capacity).sum::<usize>()
            + self.config_patterns.capacity() * std::mem::size_of::<Pattern>()
            + self
                .config_patterns
                .iter()
                .map(|pattern| match pattern {
                    Pattern::Exact(value) => value.capacity(),
                    Pattern::Wildcard { prefix, suffix } => prefix.capacity() + suffix.capacity(),
                })
                .sum::<usize>()
            + self.config_base_urls.capacity() * std::mem::size_of::<PathBuf>()
            + self
                .config_base_urls
                .iter()
                .map(PathBuf::capacity)
                .sum::<usize>()
            + self.workspace_entries.capacity() * (std::mem::size_of::<PathBuf>() + 32)
            + self
                .workspace_entries
                .iter()
                .map(PathBuf::capacity)
                .sum::<usize>()
            + self.paths.capacity() * std::mem::size_of::<PathBuf>()
            + self.paths.iter().map(PathBuf::capacity).sum::<usize>()
            + config_evidence_bytes(&self.config_files)
            + self.files.capacity() * std::mem::size_of::<JsTsFileEvidence>()
            + self
                .files
                .iter()
                .map(|item| {
                    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&item.file)
                })
                .sum::<usize>()
    }
}

/// Resolves non-relative specifiers for one repository root, caching parsed configs
/// so the hot import-resolution loop parses each `tsconfig.json` at most once, and
/// caching the workspace package index so it reads each `package.json` at most once.
/// Cheap to construct (`new` just stores the project handle); all filesystem work is
/// lazy.
pub struct AliasResolver {
    root: PathBuf,
    configuration_read_recorder: Option<JsTsConfigurationReadRecorder>,
    read_capability: Option<brokk_bifrost_core::analyzer::project_reads::ReadCapability>,
    capture_identity: Option<JsTsCaptureIdentity>,
    source_admission: Option<JsTsSourceAdmission>,
    module_path_authority: Option<JsTsModulePathAuthority>,
    /// The workspace this resolver answers for. Held rather than listed eagerly so
    /// constructing a resolver never forces a workspace walk; the listing is the
    /// project's own cached one, so the index inherits its ignore rules.
    project: Arc<dyn Project>,
    /// `directory of importing file` → nearest governing config file (if any).
    nearest: BudgetRegion<PathBuf, SharedAllocation<Accounted<ConfigAnswer<Option<PathBuf>>>>>,
    /// `config file path` → its fully-resolved alias map (extends already followed).
    /// `None` means the file was unreadable/unparseable or declared no usable `paths`.
    maps: BudgetRegion<PathBuf, SharedAllocation<Accounted<ConfigAnswer<Option<AliasMap>>>>>,
    /// Same lifetime and growth as `maps`; contains config paths consulted by resolution.
    read_config_paths: Mutex<ConfigurationReads>,
    budget: RetentionBudget,
    /// The workspace's own npm packages, built on the first bare specifier that no
    /// alias claims.
    packages: BudgetRegion<u8, SharedAllocation<Accounted<WorkspacePackageIndex>>>,
    /// Coalesces concurrent cold builds of `packages` even when retention is refused.
    packages_wave: Mutex<Option<Weak<PackagesWave>>>,
    ambient: BudgetRegion<u8, SharedAllocation<Accounted<AmbientModules>>>,
    ambient_wave: Mutex<Option<Weak<AmbientWave>>>,
    #[cfg(any(test, feature = "test-support"))]
    package_builds: std::sync::atomic::AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    ambient_builds: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct ConfigurationReads {
    paths: HashSet<PathBuf>,
    path_bytes: usize,
    charged_bytes: usize,
    charges: Vec<AllocationCharge>,
}

impl Drop for AliasResolver {
    fn drop(&mut self) {
        self.nearest.invalidate_all();
        self.maps.invalidate_all();
        self.packages.invalidate_all();
        self.ambient.invalidate_all();
    }
}

/// Hard cap on a config file's size before we read it. Real `tsconfig.json`/`jsconfig.json`
/// files are a few KB; this only exists to stop a hostile repo from OOM-ing the analyzer
/// with a giant (or `extends`-reachable) config.
pub(crate) const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// The effective TypeScript standard-library selection for one source file.
///
/// The names are the canonical names used by TypeScript's `lib.*.d.ts` files:
/// `lib.es5.d.ts` is `es5`, and `lib.dom.d.ts` is `dom`.  A complete selection
/// is safe to turn into activation evidence.  An incomplete selection is not:
/// callers must leave every built-in library inactive rather than guessing
/// which declaration surface a malformed configuration intended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeScriptLibrarySelection {
    libraries: Vec<String>,
    explicit: bool,
    diagnostics: Vec<String>,
}

impl TypeScriptLibrarySelection {
    pub fn complete(libraries: Vec<String>, explicit: bool) -> Self {
        Self {
            libraries,
            explicit,
            diagnostics: Vec::new(),
        }
    }

    pub fn incomplete(diagnostic: impl Into<String>) -> Self {
        Self {
            libraries: Vec::new(),
            explicit: false,
            diagnostics: vec![diagnostic.into()],
        }
    }

    /// Canonical libraries selected by the effective configuration.
    pub fn libraries(&self) -> &[String] {
        &self.libraries
    }

    /// Whether `compilerOptions.lib` explicitly supplied the selection.
    pub fn is_explicit(&self) -> bool {
        self.explicit
    }

    /// A malformed or unsupported config cannot safely activate a library.
    pub fn is_complete(&self) -> bool {
        self.diagnostics.is_empty()
    }

    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }
}

/// Only a scalar acquisition status accompanies each already-cached answer.
/// It belongs to this derivation, never to the resolver's cumulative probe history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ConfigInputAvailability {
    Available,
    HostExternal,
    Unavailable,
}
impl ConfigInputAvailability {
    fn is_available(self) -> bool {
        self == Self::Available
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleResolutionMode {
    TwoPassNode10,
    PerBaseModern,
    UnsetOrIndirect,
    Unsupported,
}

#[derive(Clone)]
struct ConfigAnswer<T> {
    value: T,
    availability: ConfigInputAvailability,
    semantic_valid: bool,
    import_routing_valid: bool,
    explicit_module_resolution: Option<ModuleResolutionMode>,
    evidence: Vec<JsTsFileEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpmModuleOwnership {
    Workspace,
    External,
    Unknown,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportConfigState {
    Complete,
    Malformed,
    Unavailable,
}

/// A flattened alias map ready for matching. `base_dir` is the absolute directory that
/// `replacements` are joined against.
#[derive(Debug, Clone)]
struct AliasMap {
    base_dir: PathBuf,
    base_url: Option<PathBuf>,
    entries: Vec<AliasEntry>,
}

#[derive(Debug, Clone)]
struct AliasEntry {
    pattern: Pattern,
    replacements: Vec<String>,
}

#[derive(Debug, Clone)]
enum Pattern {
    /// `"@/env": [...]` — matches the specifier verbatim.
    Exact(String),
    /// `"@/*": [...]` — `prefix`/`suffix` are the text around the single `*`.
    Wildcard { prefix: String, suffix: String },
}

impl AliasResolver {
    pub fn project(&self) -> &dyn Project {
        self.project.as_ref()
    }

    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_budgeted(project, &RetentionBudget::retain_nothing())
    }

    pub fn new_budgeted(project: Arc<dyn Project>, budget: &RetentionBudget) -> Self {
        let root = project.root().to_path_buf();
        Self {
            root,
            configuration_read_recorder: None,
            read_capability: None,
            capture_identity: None,
            source_admission: None,
            module_path_authority: None,
            project,
            nearest: budget.region("jsts.alias.nearest", None),
            maps: budget.region("jsts.alias.maps", None),
            read_config_paths: Mutex::new(ConfigurationReads::default()),
            budget: budget.clone(),
            packages: budget.region("jsts.alias.packages", Some(1)),
            packages_wave: Mutex::new(None),
            ambient: budget.region("jsts.alias.ambient", Some(1)),
            ambient_wave: Mutex::new(None),
            #[cfg(any(test, feature = "test-support"))]
            package_builds: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            ambient_builds: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn inventory_build_counts_for_test(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering;
        (
            self.package_builds.load(Ordering::Relaxed),
            self.ambient_builds.load(Ordering::Relaxed),
        )
    }

    pub fn with_configuration_read_recorder_budgeted(
        project: Arc<dyn Project>,
        recorder: JsTsConfigurationReadRecorder,
        budget: &RetentionBudget,
    ) -> Self {
        Self::new_budgeted(project, budget).with_configuration_read_recorder(recorder)
    }

    /// Attach the analysis-owned bridge before publishing this resolver.
    pub fn with_configuration_read_recorder(
        mut self,
        recorder: JsTsConfigurationReadRecorder,
    ) -> Self {
        self.configuration_read_recorder = Some(recorder);
        self
    }

    pub fn with_read_capability(
        mut self,
        capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    ) -> Self {
        self.read_capability = Some(capability);
        self
    }

    pub(crate) fn retention_budget(&self) -> &RetentionBudget {
        &self.budget
    }

    pub(crate) fn has_read_capability(&self) -> bool {
        self.read_capability.is_some()
    }

    pub(crate) fn read_capability(
        &self,
    ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ReadCapability> {
        if PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty) {
            self.read_capability.as_ref()
        } else {
            None
        }
    }

    pub fn with_capture_identity(mut self, capture_identity: JsTsCaptureIdentity) -> Self {
        self.capture_identity = Some(capture_identity);
        self
    }

    pub fn with_source_admission(mut self, source_admission: JsTsSourceAdmission) -> Self {
        self.source_admission = Some(source_admission);
        self
    }

    pub fn with_module_path_authority(mut self, authority: JsTsModulePathAuthority) -> Self {
        self.module_path_authority = Some(authority);
        self
    }

    pub(crate) fn module_path_kind(&self, path: &Path) -> Option<JsTsModulePathLookup> {
        self.module_path_authority
            .as_ref()
            .map(|authority| authority(path))
    }

    /// The outer option says whether an analyzer installed a snapshot reader.
    pub(crate) fn source_admission(&self, file: &ProjectFile) -> Option<Option<bool>> {
        self.source_admission.as_ref().map(|read| read(file))
    }

    /// Cover a memo hit as well as a fresh core-side resolution operation.
    pub fn record_authority_read(&self, authority: JsTsReadAuthority) {
        if !PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty)
            && !matches!(
                authority,
                JsTsReadAuthority::ModulePathCandidates { .. }
                    | JsTsReadAuthority::LibrarySelection { .. }
                    | JsTsReadAuthority::WorkspacePackages { .. }
            )
        {
            return;
        }
        if let Some(recorder) = &self.configuration_read_recorder {
            recorder(authority, &[]);
        }
    }

    fn replay_config_evidence(&self, files: &[JsTsFileEvidence]) {
        forward_config_evidence(files);
        if !files.is_empty()
            && PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty)
            && let Some(recorder) = &self.configuration_read_recorder
        {
            recorder(
                JsTsReadAuthority::CapturedFiles {
                    files: files.to_vec(),
                },
                &[],
            );
        }
    }

    pub fn record_indeterminate_module_path(&self) {
        if let Some(recorder) = &self.configuration_read_recorder {
            recorder(JsTsReadAuthority::IndeterminateModulePath, &[]);
        }
    }

    pub(crate) fn record_module_path_observation(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        file: ProjectFile,
        kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    ) {
        if let Some(recorder) = &self.configuration_read_recorder {
            use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
            let authority = if kind == WorkspacePathKind::Absent {
                JsTsReadAuthority::UnresolvedModulePaths {
                    language,
                    paths: vec![file],
                }
            } else {
                JsTsReadAuthority::ModulePathObservation {
                    language,
                    file,
                    kind,
                }
            };
            recorder(authority, &[]);
        }
    }

    pub(crate) fn record_exact_module_path_kind(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        file: ProjectFile,
        kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    ) {
        if let Some(recorder) = &self.configuration_read_recorder {
            recorder(
                JsTsReadAuthority::ModulePathObservation {
                    language,
                    file,
                    kind,
                },
                &[],
            );
        }
    }

    /// Record file-set probes, retaining a single batch for absent paths.
    pub(crate) fn record_module_path_observations(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        observations: Vec<(
            ProjectFile,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        )>,
    ) {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        if !PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty) {
            return;
        }
        let mut absent = Vec::new();
        for (file, kind) in observations {
            if kind == WorkspacePathKind::Absent {
                absent.push(file);
            } else {
                self.record_module_path_observation(language, file, kind);
            }
        }
        self.record_unresolved_module_paths(language, absent);
    }

    /// Name the exact negative probes of a module-resolution answer.
    pub fn record_unresolved_module_paths(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        paths: Vec<ProjectFile>,
    ) {
        if !PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty) {
            return;
        }
        if let Some(recorder) = &self.configuration_read_recorder {
            recorder(
                JsTsReadAuthority::UnresolvedModulePaths { language, paths },
                &[],
            );
        }
    }

    fn include_configuration_reads(&self, reads: HashSet<PathBuf>) {
        if reads.is_empty() {
            return;
        }
        let mut all = self.read_config_paths.lock().unwrap();
        let mut inserted = false;
        for path in reads {
            let entry_bytes = path.capacity() * 2 + 64;
            if all.paths.insert(path) {
                inserted = true;
                all.path_bytes = all.path_bytes.saturating_add(entry_bytes);
            }
        }
        if !inserted {
            return;
        }
        let table_bytes = all.paths.capacity() * (std::mem::size_of::<PathBuf>() + 32);
        let required_bytes = table_bytes.saturating_add(all.path_bytes);
        let delta = required_bytes.saturating_sub(all.charged_bytes);
        if delta > 0 {
            let charge = AllocationCharge::acquire_required_with_control(&self.budget, delta);
            all.charged_bytes = all.charged_bytes.saturating_add(delta);
            all.charges.push(charge);
        }
    }

    /// Candidate base paths (relative to the repo root, no extension) for a non-relative
    /// `specifier` imported from `source_file`, in TS precedence order. Empty when the
    /// specifier matches no alias. Extension/index resolution is left to the caller so a
    /// single source of truth (`collect_candidate_paths`) decides what exists on disk.
    pub fn candidate_bases(&self, source_file: &ProjectFile, specifier: &str) -> Vec<PathBuf> {
        self.candidate_bases_with_availability(source_file, specifier)
            .0
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    pub fn import_config_state(&self, source_file: &ProjectFile) -> ImportConfigState {
        let nearest = self.nearest_config(source_file);
        if !nearest.availability.is_available() {
            return ImportConfigState::Unavailable;
        }
        let Some(path) = nearest.value else {
            return ImportConfigState::Complete;
        };
        let map = self.alias_map(&path);
        let ConfigAnswer {
            value: _,
            availability,
            semantic_valid: _,
            import_routing_valid,
            explicit_module_resolution: _,
            evidence: _,
        } = &**map;
        if !availability.is_available() {
            ImportConfigState::Unavailable
        } else if !*import_routing_valid {
            ImportConfigState::Malformed
        } else {
            ImportConfigState::Complete
        }
    }

    pub fn import_manifest_state(&self, source_file: &ProjectFile) -> ImportConfigState {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let (packages, _) = self.workspace_packages();
        if packages.declares_package("").is_none() {
            if packages
                .manifest_states
                .values()
                .any(|state| *state == ImportConfigState::Unavailable)
            {
                return ImportConfigState::Unavailable;
            }
            return if packages
                .manifest_states
                .values()
                .any(|state| *state == ImportConfigState::Malformed)
            {
                ImportConfigState::Malformed
            } else {
                ImportConfigState::Unavailable
            };
        }
        let Some(parent) = source_file.rel_path().parent() else {
            return ImportConfigState::Unavailable;
        };
        for directory in parent.ancestors() {
            let file = ProjectFile::new(&self.root, directory.join("package.json"));
            let kind = self.project.lookup_literal(file.rel_path()).1;
            self.record_exact_module_path_kind(source_file.language(), file.clone(), kind);
            match kind {
                WorkspacePathKind::Absent => continue,
                WorkspacePathKind::File => {
                    if let Some(state) = packages.manifest_states.get(file.rel_path()) {
                        return *state;
                    }
                    let (snapshot, evidence) =
                        capture_config_snapshot(self.project.as_ref(), &file);
                    self.replay_config_evidence(&[evidence]);
                    let Ok(Some(snapshot)) = snapshot else {
                        return ImportConfigState::Unavailable;
                    };
                    // This nearer scope was not in the indexed package inventory.
                    // Even a valid manifest can redirect the selected route.
                    let _manifest = crate::workspace_packages::decode_package_manifest(
                        snapshot.source().as_bytes(),
                        MAX_CONFIG_BYTES,
                    );
                    return ImportConfigState::Malformed;
                }
                _ => return ImportConfigState::Unavailable,
            }
        }
        ImportConfigState::Complete
    }

    /// Whether the effective config specifies moduleResolution, including extends.
    pub fn has_explicit_module_resolution(&self, source_file: &ProjectFile) -> Option<bool> {
        let nearest = self.nearest_config(source_file);
        if !nearest.availability.is_available() {
            return None;
        }
        let Some(path) = nearest.value else {
            return Some(false);
        };
        let map = self.alias_map(&path);
        let ConfigAnswer {
            value: _,
            availability,
            semantic_valid,
            import_routing_valid: _,
            explicit_module_resolution,
            evidence: _,
        } = &**map;
        if !availability.is_available() || !*semantic_valid {
            None
        } else {
            explicit_module_resolution.map(|mode| mode != ModuleResolutionMode::UnsetOrIndirect)
        }
    }

    pub(crate) fn module_resolution_mode(
        &self,
        file: &ProjectFile,
    ) -> Result<ModuleResolutionMode, ()> {
        let nearest = self.nearest_config(file);
        if !nearest.availability.is_available() {
            return Err(());
        }
        let Some(path) = nearest.value else {
            return Ok(ModuleResolutionMode::UnsetOrIndirect);
        };
        let map = self.alias_map(&path);
        let ConfigAnswer {
            value: _,
            availability,
            semantic_valid,
            import_routing_valid: _,
            explicit_module_resolution,
            evidence: _,
        } = &**map;
        if !availability.is_available() {
            return Err(());
        }
        if *explicit_module_resolution == Some(ModuleResolutionMode::Unsupported) {
            return Ok(ModuleResolutionMode::Unsupported);
        }
        if !*semantic_valid {
            return Ok(ModuleResolutionMode::UnsetOrIndirect);
        }
        Ok(explicit_module_resolution.unwrap_or(ModuleResolutionMode::UnsetOrIndirect))
    }

    /// Return an error when the configuration inputs for this lookup are unavailable.
    #[expect(
        clippy::result_unit_err,
        reason = "callers only distinguish unavailable inputs"
    )]
    pub fn try_candidate_bases(
        &self,
        source_file: &ProjectFile,
        specifier: &str,
    ) -> Result<Vec<PathBuf>, ()> {
        let (bases, availability) = self.candidate_bases_with_availability(source_file, specifier);
        if availability == ConfigInputAvailability::Unavailable {
            Err(())
        } else {
            Ok(bases.into_iter().map(|(path, _)| path).collect())
        }
    }

    pub(crate) fn candidate_bases_with_availability(
        &self,
        source_file: &ProjectFile,
        specifier: &str,
    ) -> (Vec<(PathBuf, ModulePathOrigin)>, ConfigInputAvailability) {
        let bases =
            with_precise_config_answer(|| self.candidate_bases_inner(source_file, specifier));
        self.record_authority_read(JsTsReadAuthority::ModulePathCandidates {
            file: source_file.clone(),
            specifier: specifier.to_owned(),
            answer: bases
                .availability
                .is_available()
                .then(|| module_path_candidates_answer(&bases.value)),
        });
        (bases.value, bases.availability)
    }

    /// Replay this exact alias question without any source-language scan.
    pub fn candidate_bases_fact_answer(
        &self,
        source_file: &ProjectFile,
        specifier: &str,
    ) -> Option<[u8; 32]> {
        let bases =
            with_precise_config_answer(|| self.candidate_bases_inner(source_file, specifier));
        bases
            .availability
            .is_available()
            .then(|| module_path_candidates_answer(&bases.value))
    }

    fn candidate_bases_inner(
        &self,
        source_file: &ProjectFile,
        specifier: &str,
    ) -> ConfigAnswer<Vec<(PathBuf, ModulePathOrigin)>> {
        let nearest = self.nearest_config(source_file);
        if nearest.availability == ConfigInputAvailability::Unavailable {
            return ConfigAnswer {
                value: Vec::new(),
                availability: nearest.availability,
                semantic_valid: true,
                import_routing_valid: true,
                explicit_module_resolution: None,
                evidence: Vec::new(),
            };
        }
        let Some(config_path) = nearest.value else {
            return ConfigAnswer {
                value: Vec::new(),
                availability: nearest.availability,
                semantic_valid: true,
                import_routing_valid: true,
                explicit_module_resolution: None,
                evidence: Vec::new(),
            };
        };
        let map = self.alias_map(&config_path);
        let availability = nearest.availability.max(map.availability);
        let value = map
            .value
            .as_ref()
            .map(|map| {
                let mut bases: Vec<_> = best_match_tagged(&map.entries, specifier)
                    .into_iter()
                    .flatten()
                    .map(|(replacement, origin)| {
                        (map.base_dir.join(replacement).normalize(), origin)
                    })
                    .collect();
                if let Some(base_url) = &map.base_url {
                    bases.push((
                        base_url.join(specifier).normalize(),
                        ModulePathOrigin::Listing,
                    ));
                }
                bases
                    .into_iter()
                    .filter_map(|(base, origin)| {
                        base.strip_prefix(&self.root)
                            .ok()
                            .map(|path| (path.to_path_buf(), origin))
                    })
                    .collect()
            })
            .unwrap_or_default();
        ConfigAnswer {
            value,
            availability,
            semantic_valid: true,
            import_routing_valid: true,
            explicit_module_resolution: None,
            evidence: Vec::new(),
        }
    }

    /// Classify a bare import only when workspace and config inputs exclude a
    /// local route. A matching paths pattern or baseUrl with no resolved file
    /// remains unknown, rather than becoming external by absence.
    pub fn npm_module_ownership(
        &self,
        source_file: &ProjectFile,
        specifier: &str,
        language: brokk_bifrost_core::analyzer::Language,
        cancellation: Option<&CancellationToken>,
    ) -> NpmModuleOwnership {
        let files = match crate::imports::try_resolve_js_ts_module_specifier(
            self.project.as_ref(),
            source_file,
            specifier,
            language,
            Some(self),
        ) {
            Ok(files) => files,
            Err(()) => return NpmModuleOwnership::Unknown,
        };
        // The absence of a config is itself an input to the external proof.
        self.record_authority_read(JsTsReadAuthority::ModulePaths);
        if !files.is_empty() {
            return NpmModuleOwnership::Workspace;
        }
        if specifier.starts_with('#') {
            return NpmModuleOwnership::Unknown;
        }
        let Some((package_name, _)) = crate::imports::npm_package_of_module_specifier(specifier)
        else {
            return NpmModuleOwnership::Unknown;
        };
        let (packages, _) = self.workspace_packages();
        match packages.declares_package(package_name) {
            Some(true) => return NpmModuleOwnership::Workspace,
            None => {
                self.replay_config_evidence(&packages.manifest_evidence);
                return NpmModuleOwnership::Unknown;
            }
            Some(false) => {}
        }
        let types_package = definitely_typed_package(package_name);
        if packages.declares_package(&types_package) != Some(false) {
            return NpmModuleOwnership::Unknown;
        }
        if !self.record_package_dependency_inputs(&packages)
            || packages.has_non_registry_dependency(package_name) != Some(false)
            || packages.has_non_registry_dependency(&types_package) != Some(false)
        {
            return NpmModuleOwnership::Unknown;
        }
        let nearest = self.nearest_config(source_file);
        if !nearest.availability.is_available() {
            return NpmModuleOwnership::Unknown;
        }
        if let Some(config) = nearest.value {
            let map = self.alias_map(&config);
            let ConfigAnswer {
                value,
                availability,
                semantic_valid,
                import_routing_valid: _,
                explicit_module_resolution: _,
                evidence: _,
            } = &**map;
            // This question also depends on malformed config and baseUrl, not
            // only on the projected alias candidate list.
            self.record_authority_read(JsTsReadAuthority::ModulePaths);
            if !availability.is_available()
                || !*semantic_valid
                || value
                    .as_ref()
                    .is_some_and(|map| best_match(&map.entries, specifier).is_some())
            {
                return NpmModuleOwnership::Unknown;
            }
        }
        let Some(ambient) = self.ambient_modules(cancellation) else {
            return NpmModuleOwnership::Cancelled;
        };
        if !ambient.complete
            || ambient.config_redirecting
            || ambient.config_patterns.iter().any(|pattern| {
                config_pattern_matches(pattern, specifier)
                    || config_pattern_matches(pattern, &types_package)
            })
            || ambient.config_base_urls.iter().any(|base| {
                base_url_can_resolve(&self.root, base, specifier, &ambient.workspace_entries)
                    || base_url_can_resolve(
                        &self.root,
                        base,
                        &types_package,
                        &ambient.workspace_entries,
                    )
            })
            || ambient.names.contains(specifier)
            || ambient
                .patterns
                .iter()
                .any(|pattern| ambient_module_matches(pattern, specifier))
        {
            NpmModuleOwnership::Unknown
        } else {
            NpmModuleOwnership::External
        }
    }

    /// Dependency ownership depends on all workspace manifests, even those
    /// without package names. Keep the old package answer digest unchanged and
    /// replay the existing listing and file receipts once per capture instead.
    fn record_package_dependency_inputs(&self, packages: &WorkspacePackageIndex) -> bool {
        forward_config_evidence(&packages.manifest_evidence);
        if !PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty) {
            return self
                .project
                .all_files_with_omissions()
                .is_ok_and(|listing| listing.omissions().is_empty());
        }
        let Some(recorder) = &self.configuration_read_recorder else {
            return true;
        };
        let current = self
            .capture_identity
            .as_ref()
            .and_then(|identity| identity());
        let mut recorded = packages.recorded_capture.lock().unwrap();
        if current.is_none() || *recorded != current {
            brokk_bifrost_core::analyzer::project_reads::replay_published_inventory_reads(
                &packages.listing,
            );
            match self.project.all_files_with_omissions() {
                Ok(listing) if listing.omissions().is_empty() => {}
                _ => return false,
            }
            self.replay_config_evidence(&packages.manifest_evidence);
            recorder(JsTsReadAuthority::ModulePaths, &[]);
            *recorded = current;
        }
        true
    }

    /// A package is external only if no workspace TypeScript source supplies an
    /// ambient declaration or augmentation. Cache one budgeted inventory per
    /// resolver and replay the existing source-and-files authority on every hit.
    fn ambient_modules(
        &self,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Arc<Accounted<AmbientModules>>> {
        let inventory = if let Some(hit) = self.ambient.get(&0).or_else(|| self.ambient.revive(&0))
        {
            Arc::clone(hit.arc())
        } else {
            let wave = {
                let mut slot = self.ambient_wave.lock().unwrap();
                if let Some(existing) = slot.as_ref().and_then(Weak::upgrade) {
                    existing
                } else {
                    let fresh = Arc::new(PoolSafeMemo::new());
                    *slot = Some(Arc::downgrade(&fresh));
                    fresh
                }
            };
            let build = || {
                if let Some(hit) = self.ambient.get(&0).or_else(|| self.ambient.revive(&0)) {
                    return Some(FillValue {
                        value: Arc::clone(hit.arc()),
                        observed: None,
                    });
                }
                #[cfg(any(test, feature = "test-support"))]
                self.ambient_builds
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let fill =
                    brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin(
                        self.project.selected_failure_counter(),
                    );
                let (listing, listing_receipt) =
                    brokk_bifrost_core::analyzer::project_reads::capture_published_inventory_reads(
                        || self.project.all_files_with_omissions(),
                    );
                let mut inventory = AmbientModules {
                    names: HashSet::default(),
                    patterns: Vec::new(),
                    config_patterns: Vec::new(),
                    config_redirecting: false,
                    config_base_urls: Vec::new(),
                    workspace_entries: HashSet::default(),
                    paths: Vec::new(),
                    files: Vec::new(),
                    config_files: Vec::new(),
                    listing: listing_receipt,
                    complete: true,
                    recorded_capture: Mutex::new(None),
                };
                match listing {
                    Ok(listing) => {
                        let (files, omissions, _) = listing.into_parts();
                        inventory.complete = omissions.is_empty();
                        let ts_files = files
                            .iter()
                            .filter(|file| is_ambient_source_path(file.rel_path()))
                            .collect::<Vec<_>>();
                        inventory.paths = ts_files
                            .iter()
                            .map(|file| file.abs_path().to_path_buf())
                            .collect();
                        for file in ts_files {
                            if optional_is_cancelled(cancellation) {
                                return None;
                            }
                            #[cfg(test)]
                            AMBIENT_SCAN_HOOK.with(|hook| {
                                if let Some(hook) = hook.borrow().as_ref() {
                                    hook();
                                }
                            });
                            let (snapshot, evidence) =
                                capture_config_snapshot(self.project.as_ref(), file);
                            inventory.files.push(evidence);
                            let Ok(Some(snapshot)) = snapshot else {
                                inventory.complete = false;
                                continue;
                            };
                            let source = snapshot.source();
                            let Some(tree) = crate::syntax::parse_js_ts_tree(
                                file,
                                source,
                                brokk_bifrost_core::analyzer::Language::TypeScript,
                            ) else {
                                inventory.complete = false;
                                continue;
                            };
                            if tree.root_node().has_error() {
                                inventory.complete = false;
                                continue;
                            }
                            let (names, complete) = crate::diagnostics::ambient_module_declarations(
                                tree.root_node(),
                                source,
                            );
                            for name in names {
                                if name.contains('*') {
                                    inventory.patterns.push(name);
                                } else {
                                    inventory.names.insert(name);
                                }
                            }
                            inventory.complete &= complete;
                        }
                        let mut config_reads = HashSet::default();
                        let (config_result, config_evidence) =
                            capture_config_evidence(|| -> Option<()> {
                                let reader = ConfigInputReader::new(self.project.as_ref());
                                for file in files
                                    .iter()
                                    .filter(|file| is_workspace_config(file.rel_path()))
                                {
                                    if optional_is_cancelled(cancellation) {
                                        return None;
                                    }
                                    let mut budget = MAX_CONFIG_READS;
                                    match resolve_effective(
                                        &file.abs_path(),
                                        &[],
                                        &mut budget,
                                        &reader,
                                        &mut config_reads,
                                    ) {
                                        Ok(config) if config.defects.is_empty() => {
                                            let EffectiveConfig {
                                                base_url: _,
                                                paths: _,
                                                module_resolution,
                                                module_implies_classic,
                                                import_paths_valid,
                                                import_base_url_valid,
                                                lib: _,
                                                target: _,
                                                proof_patterns,
                                                proof_base_urls,
                                                proof_redirecting,
                                                defects: _,
                                            } = config;
                                            let classic_resolution = match module_resolution
                                                .as_deref()
                                            {
                                                Some(mode) => !supported_module_resolution(mode),
                                                None => module_implies_classic.unwrap_or(false),
                                            };
                                            inventory.config_redirecting |= proof_redirecting
                                                || classic_resolution
                                                || import_paths_valid == Some(false)
                                                || import_base_url_valid == Some(false);
                                            inventory.config_patterns.extend(proof_patterns);
                                            inventory.config_base_urls.extend(proof_base_urls);
                                        }
                                        _ => inventory.complete = false,
                                    }
                                }
                                if !reader.availability().is_available() {
                                    inventory.complete = false;
                                }
                                Some(())
                            });
                        config_result?;
                        inventory.config_files = config_evidence;
                        inventory.paths.extend(config_reads);
                        if !inventory.config_base_urls.is_empty() {
                            for file in files.iter() {
                                if optional_is_cancelled(cancellation) {
                                    return None;
                                }
                                let mut current = Some(file.rel_path());
                                while let Some(path) = current {
                                    if !inventory.workspace_entries.insert(path.to_path_buf()) {
                                        break;
                                    }
                                    current = path.parent();
                                }
                            }
                        }
                        inventory.paths.sort();
                        inventory.paths.dedup();
                    }
                    Err(_) => inventory.complete = false,
                }
                if optional_is_cancelled(cancellation) {
                    return None;
                }
                let (retain, observed) = fill.finish();
                if observed.is_some() {
                    inventory.complete = false;
                }
                let bytes = inventory.retained_bytes() + 256;
                let inventory = Arc::new(Accounted::charged_with_bytes(
                    &self.budget,
                    inventory,
                    bytes,
                ));
                if retain && inventory.allocation_charge().is_charged() {
                    drop(
                        self.ambient
                            .insert_shared(0, SharedAllocation::new(Arc::clone(&inventory))),
                    );
                }
                Some(FillValue {
                    value: inventory,
                    observed,
                })
            };
            // A cancelled caller stops waiting on its own token; a
            // cancelled builder publishes nothing, so a live waiter in
            // this wave claims and runs the scan itself.
            let keep_going = || !optional_is_cancelled(cancellation);
            // Leave the slot to live waiters until the wave publishes.
            let built = wave.get_or_build_while(&keep_going, build, build)?;
            {
                let mut slot = self.ambient_wave.lock().unwrap();
                if slot
                    .as_ref()
                    .is_some_and(|current| Weak::ptr_eq(current, &Arc::downgrade(&wave)))
                {
                    *slot = None;
                }
            }
            if let Some(error) = &built.observed {
                brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::replay(
                    self.project.as_ref(),
                    error.clone(),
                );
            }
            Arc::clone(&built.value)
        };
        if optional_is_cancelled(cancellation) {
            return None;
        }
        brokk_bifrost_core::analyzer::project_reads::replay_published_inventory_reads(
            &inventory.listing,
        );
        forward_config_evidence(&inventory.files);
        forward_config_evidence(&inventory.config_files);
        if PRECISE_CONFIG_BOUNDARIES.with_borrow(Vec::is_empty)
            && let Some(recorder) = &self.configuration_read_recorder
        {
            let current = self
                .capture_identity
                .as_ref()
                .and_then(|identity| identity());
            let mut recorded = inventory.recorded_capture.lock().unwrap();
            // Only the same capture may reuse its own receipt. An unknown or
            // interleaved capture records again, so evidence is never omitted.
            if current.is_none() || *recorded != current {
                recorder(
                    JsTsReadAuthority::CapturedFiles {
                        files: inventory.files.clone(),
                    },
                    &[],
                );
                self.replay_config_evidence(&inventory.config_files);
                recorder(JsTsReadAuthority::ModulePaths, &[]);
                *recorded = current;
            }
        }
        Some(inventory)
    }

    /// Whether config resolution read or attempted to read this workspace file.
    pub fn read_config_path(&self, file: &ProjectFile) -> bool {
        let path = file.abs_path().normalize();
        self.read_config_paths.lock().unwrap().paths.contains(&path)
            || self
                .ambient
                .get(&0)
                .or_else(|| self.ambient.revive(&0))
                .is_some_and(|inventory| {
                    is_ambient_source_path(file.rel_path()) || inventory.paths.contains(&path)
                })
    }

    /// Candidate paths according to [`WorkspacePackageIndex::bases`].
    pub fn workspace_package_bases(
        &self,
        source_file: &ProjectFile,
        specifier: &str,
    ) -> Vec<PathBuf> {
        self.workspace_packages().0.bases(source_file, specifier)
    }

    pub(crate) fn workspace_package_bases_with_kinds(
        &self,
        source: &ProjectFile,
        specifier: &str,
    ) -> Vec<(
        PathBuf,
        crate::workspace_packages::PackageTargetKind,
        ModulePathOrigin,
    )> {
        self.workspace_packages()
            .0
            .bases_with_kinds(source, specifier)
    }

    pub(crate) fn workspace_package_is_earlier_fallback(
        &self,
        specifier: &str,
        earlier: &Path,
        later: &Path,
    ) -> bool {
        self.workspace_packages()
            .0
            .is_earlier_fallback(specifier, earlier, later)
    }

    /// Return the effective built-in TypeScript libraries for `source_file`.
    ///
    /// This deliberately shares the same nearest-config and JSONC/`extends`
    /// reader as path aliases.  A missing config means TypeScript's pinned
    /// default target (`ES5`); a malformed or unsupported config returns an
    /// incomplete selection with no libraries, so callers cannot activate an
    /// uncertain built-in surface.
    pub fn effective_library_selection(
        &self,
        source_file: &ProjectFile,
    ) -> TypeScriptLibrarySelection {
        let selection =
            with_precise_config_answer(|| self.effective_library_selection_inner(source_file));
        self.record_authority_read(JsTsReadAuthority::LibrarySelection {
            file: source_file.clone(),
            answer: selection
                .availability
                .is_available()
                .then(|| library_selection_answer(&selection.value)),
        });
        selection.value
    }

    /// Replay the library question under the resolver's fixed configuration bounds.
    pub fn library_selection_fact_answer(&self, source_file: &ProjectFile) -> Option<[u8; 32]> {
        let selection =
            with_precise_config_answer(|| self.effective_library_selection_inner(source_file));
        selection
            .availability
            .is_available()
            .then(|| library_selection_answer(&selection.value))
    }

    fn effective_library_selection_inner(
        &self,
        source_file: &ProjectFile,
    ) -> ConfigAnswer<TypeScriptLibrarySelection> {
        let nearest = self.nearest_config(source_file);
        if nearest.availability == ConfigInputAvailability::Unavailable {
            return ConfigAnswer {
                value: TypeScriptLibrarySelection::incomplete(concat!(
                    "governing tsconfig could not be determined because ",
                    "a candidate config is unavailable",
                )),
                availability: nearest.availability,
                semantic_valid: true,
                import_routing_valid: true,
                explicit_module_resolution: None,
                evidence: Vec::new(),
            };
        }
        let Some(config_path) = nearest.value else {
            return ConfigAnswer {
                value: TypeScriptLibrarySelection::incomplete(
                    "no governing tsconfig could be found for TypeScript library selection",
                ),
                availability: nearest.availability,
                semantic_valid: true,
                import_routing_valid: true,
                explicit_module_resolution: None,
                evidence: Vec::new(),
            };
        };
        let mut reads = HashSet::default();
        let ((value, availability), evidence) = capture_config_evidence(|| {
            let reader = ConfigInputReader::new(self.project.as_ref());
            let value = effective_library_selection_with_reader(&reader, &config_path, &mut reads);
            let availability = nearest.availability.max(reader.availability());
            (value, availability)
        });
        self.replay_config_evidence(&evidence);
        self.include_configuration_reads(reads);
        let value = if availability != ConfigInputAvailability::Unavailable {
            value
        } else {
            TypeScriptLibrarySelection::incomplete(
                "tsconfig chain has an unavailable configuration input",
            )
        };
        ConfigAnswer {
            value,
            availability,
            semantic_valid: true,
            import_routing_valid: true,
            explicit_module_resolution: None,
            evidence: Vec::new(),
        }
    }

    /// The workspace package index, built once per resolver on first use.
    fn workspace_packages(&self) -> (Arc<Accounted<WorkspacePackageIndex>>, bool) {
        let (index, tainted) =
            if let Some(hit) = self.packages.get(&0).or_else(|| self.packages.revive(&0)) {
                (Arc::clone(hit.arc()), false)
            } else {
                let wave = {
                    let mut slot = self.packages_wave.lock().unwrap();
                    if let Some(existing) = slot.as_ref().and_then(Weak::upgrade) {
                        existing
                    } else {
                        let fresh = Arc::new(PoolSafeMemo::new());
                        *slot = Some(Arc::downgrade(&fresh));
                        fresh
                    }
                };
                let build = || {
                    if let Some(hit) = self.packages.get(&0).or_else(|| self.packages.revive(&0)) {
                        return FillValue {
                            value: Arc::clone(hit.arc()),
                            observed: None,
                        };
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    self.package_builds
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let fill =
                    brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin(
                        self.project.selected_failure_counter(),
                    );
                    let mut reads = HashSet::default();
                    let (listing, listing_receipt) =
                    brokk_bifrost_core::analyzer::project_reads::capture_published_inventory_reads(
                        || self.project.all_files_with_omissions(),
                    );
                    let mut index = match listing {
                        Ok(listing) => {
                            let (files, omissions, _) = listing.into_parts();
                            let mut index = WorkspacePackageIndex::build_with_reads(
                                self.project.as_ref(),
                                &files,
                                &mut reads,
                            );
                            if !omissions.is_empty() {
                                index.mark_incomplete();
                            }
                            index
                        }
                        Err(_) => WorkspacePackageIndex::default(),
                    };
                    index.listing = listing_receipt;
                    self.include_configuration_reads(reads);
                    let (retain, observed) = fill.finish();
                    if observed.is_some() {
                        index.mark_incomplete();
                    }
                    let bytes = index.retained_bytes() + 256;
                    let index = Arc::new(Accounted::charged_with_bytes(&self.budget, index, bytes));
                    if retain && index.allocation_charge().is_charged() {
                        drop(
                            self.packages
                                .insert_shared(0, SharedAllocation::new(Arc::clone(&index))),
                        );
                    }
                    FillValue {
                        value: index,
                        observed,
                    }
                };
                let built = wave.get_or_build(build, build);
                {
                    let mut slot = self.packages_wave.lock().unwrap();
                    if slot
                        .as_ref()
                        .is_some_and(|current| Weak::ptr_eq(current, &Arc::downgrade(&wave)))
                    {
                        *slot = None;
                    }
                }
                if let Some(error) = &built.observed {
                    brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::replay(
                        self.project.as_ref(),
                        error.clone(),
                    );
                }
                (Arc::clone(&built.value), built.observed.is_some())
            };
        forward_config_evidence(&index.manifest_evidence);
        if !tainted {
            self.record_authority_read(JsTsReadAuthority::WorkspacePackages {
                answer: index.answer(),
            });
        }
        (index, tainted)
    }

    /// A store-failed fill cannot certify a workspace package authority.
    pub fn workspace_package_answer(&self) -> Option<[u8; 32]> {
        let (index, tainted) = self.workspace_packages();
        (!tainted).then(|| index.answer())
    }

    /// Nearest `tsconfig.json`/`jsconfig.json` governing `source_file`, walking up from
    /// the file's directory to the repo root. Cached per directory.
    fn nearest_config(&self, source_file: &ProjectFile) -> ConfigAnswer<Option<PathBuf>> {
        let dir = source_file.parent();
        if let Some(cached) = self.nearest.get(&dir).or_else(|| self.nearest.revive(&dir)) {
            let result = (**cached.arc()).clone();
            self.replay_config_evidence(&result.evidence);
            return result;
        }
        let mut reads = HashSet::default();
        let ((value, availability), evidence) = capture_config_evidence(|| {
            let reader = ConfigInputReader::new(self.project.as_ref());
            let value = self.find_config_from(&dir, &reader, &mut reads);
            if let Some(path) = &value {
                reader.validate_selected_file(path);
            }
            (value, reader.availability())
        });
        let resolved = ConfigAnswer {
            value,
            availability,
            semantic_valid: true,
            import_routing_valid: true,
            explicit_module_resolution: None,
            evidence,
        };
        self.replay_config_evidence(&resolved.evidence);
        self.include_configuration_reads(reads);
        let bytes = 256
            + resolved.value.as_ref().map_or(0, |p| p.capacity() * 2 + 64)
            + config_evidence_bytes(&resolved.evidence);
        let stored = Arc::new(Accounted::charged_with_bytes(
            &self.budget,
            resolved.clone(),
            bytes,
        ));
        drop(
            self.nearest
                .insert_shared(dir, SharedAllocation::new(stored)),
        );
        resolved
    }

    fn find_config_from(
        &self,
        start_rel_dir: &Path,
        reader: &ConfigInputReader<'_>,
        reads: &mut HashSet<PathBuf>,
    ) -> Option<PathBuf> {
        let mut current: Option<&Path> = Some(start_rel_dir);
        loop {
            let rel_dir = current.unwrap_or_else(|| Path::new(""));
            let abs_dir = self.root.join(rel_dir);
            for name in CONFIG_FILENAMES {
                let candidate = abs_dir.join(name).normalize();
                reads.insert(candidate.clone());
                match reader.probe_config_file(&candidate) {
                    ConfigFileProbe::Present => return Some(candidate),
                    ConfigFileProbe::Unavailable => return None,
                    ConfigFileProbe::Absent => {}
                }
            }
            let dir = current?;
            current = dir.parent();
        }
    }

    /// Fully-resolved alias map for a config file, following `extends`. Cached.
    fn alias_map(&self, config_path: &Path) -> Arc<Accounted<ConfigAnswer<Option<AliasMap>>>> {
        let key = config_path.to_path_buf();
        if let Some(cached) = self.maps.get(&key).or_else(|| self.maps.revive(&key)) {
            self.replay_config_evidence(&cached.arc().evidence);
            return Arc::clone(cached.arc());
        }
        let mut reads = HashSet::default();
        let (
            (
                (value, semantic_valid, import_routing_valid, explicit_module_resolution),
                availability,
            ),
            evidence,
        ) = capture_config_evidence(|| {
            let reader = ConfigInputReader::new(self.project.as_ref());
            let result = build_alias_map(config_path, &reader, &mut reads);
            let availability = reader.availability();
            (result, availability)
        });
        let bytes = value.as_ref().map_or(256, |map| {
            512 + map.base_dir.capacity() * 2
                + map.entries.capacity() * (std::mem::size_of::<AliasEntry>() + 32)
                + map
                    .entries
                    .iter()
                    .map(|entry| {
                        let pattern = match &entry.pattern {
                            Pattern::Exact(s) => s.capacity(),
                            Pattern::Wildcard { prefix, suffix } => {
                                prefix.capacity() + suffix.capacity()
                            }
                        };
                        pattern * 2
                            + 128
                            + entry.replacements.capacity() * std::mem::size_of::<String>()
                            + entry
                                .replacements
                                .iter()
                                .map(|s| s.capacity() * 2 + 64)
                                .sum::<usize>()
                    })
                    .sum::<usize>()
        });
        let bytes = bytes + config_evidence_bytes(&evidence);
        let resolved = Arc::new(Accounted::charged_with_bytes(
            &self.budget,
            ConfigAnswer {
                value,
                availability,
                semantic_valid,
                import_routing_valid,
                explicit_module_resolution,
                evidence,
            },
            bytes,
        ));
        self.replay_config_evidence(&resolved.evidence);
        self.include_configuration_reads(reads);
        if resolved.availability.is_available() {
            drop(
                self.maps
                    .insert_shared(key, SharedAllocation::new(Arc::clone(&resolved))),
            );
        }
        resolved
    }
}

/// Resolve a config path with the same bounded JSONC/`extends` reader used by
/// [`AliasResolver`]. This form is for activation/discovery code that already
/// has a config file path but does not own an `Arc<dyn Project>`.
#[cfg(test)]
pub fn effective_library_selection_for_config(
    config_path: &Path,
    root: &Path,
) -> TypeScriptLibrarySelection {
    let Ok(project) = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root) else {
        return TypeScriptLibrarySelection::incomplete(
            "TypeScript library selection root is not a readable directory",
        );
    };
    effective_library_selection_for_project_config_with_reads(
        &project,
        config_path,
        &mut HashSet::default(),
    )
}

/// Resolve library selection against the supplied workspace authority.
pub fn effective_library_selection_for_project_config_with_reads(
    project: &dyn Project,
    config_path: &Path,
    reads: &mut HashSet<PathBuf>,
) -> TypeScriptLibrarySelection {
    let reader = ConfigInputReader::new(project);
    effective_library_selection_with_reader(&reader, config_path, reads)
}

fn effective_library_selection_with_reader(
    reader: &ConfigInputReader<'_>,
    config_path: &Path,
    reads: &mut HashSet<PathBuf>,
) -> TypeScriptLibrarySelection {
    let config = config_path.to_path_buf().normalize();
    reads.insert(config.clone());
    if reader.probe_config_file(&config) != ConfigFileProbe::Present {
        reader.observe(ConfigInputAvailability::Unavailable);
        return TypeScriptLibrarySelection::incomplete(
            "TypeScript library config is not a regular file under the workspace root",
        );
    }
    let mut budget = MAX_CONFIG_READS;
    match resolve_effective(&config, &[], &mut budget, reader, reads) {
        Ok(effective) => effective.library_selection(),
        Err(refusal) => TypeScriptLibrarySelection::incomplete(refusal.diagnostic()),
    }
}

/// Pick the alias entry that best matches `specifier` and return its replacements. Exact
/// matches win over wildcards; among wildcards the longest matching prefix wins (TS
/// semantics). Wildcard replacements have their `*` substituted with the matched segment.
fn best_match(entries: &[AliasEntry], specifier: &str) -> Option<Vec<String>> {
    best_match_tagged(entries, specifier)
        .map(|values| values.into_iter().map(|(value, _)| value).collect())
}

fn best_match_tagged(
    entries: &[AliasEntry],
    specifier: &str,
) -> Option<Vec<(String, ModulePathOrigin)>> {
    let mut best: Option<(usize, &AliasEntry, Option<String>)> = None;
    for entry in entries {
        match &entry.pattern {
            Pattern::Exact(pattern) => {
                if pattern == specifier {
                    // Exact match is unbeatable; return immediately.
                    return Some(
                        entry
                            .replacements
                            .iter()
                            .map(|replacement| {
                                (
                                    replacement.clone(),
                                    if replacement.contains('*') {
                                        ModulePathOrigin::Listing
                                    } else {
                                        ModulePathOrigin::ConfigLiteral
                                    },
                                )
                            })
                            .collect(),
                    );
                }
            }
            Pattern::Wildcard { prefix, suffix } => {
                if wildcard_matches(prefix, suffix, specifier) {
                    let matched = &specifier[prefix.len()..specifier.len() - suffix.len()];
                    let score = prefix.len();
                    if best
                        .as_ref()
                        .is_none_or(|(best_score, _, _)| score > *best_score)
                    {
                        best = Some((score, entry, Some(matched.to_string())));
                    }
                }
            }
        }
    }

    let (_, entry, matched) = best?;
    let matched = matched.unwrap_or_default();
    Some(
        entry
            .replacements
            .iter()
            .map(|replacement| {
                (
                    replacement.replacen('*', &matched, 1),
                    if replacement.contains('*') {
                        ModulePathOrigin::Listing
                    } else {
                        ModulePathOrigin::ConfigLiteral
                    },
                )
            })
            .collect(),
    )
}

fn wildcard_matches(prefix: &str, suffix: &str, value: &str) -> bool {
    value.len() >= prefix.len() + suffix.len()
        && value.starts_with(prefix)
        && value.ends_with(suffix)
}

fn config_pattern_matches(pattern: &Pattern, specifier: &str) -> bool {
    match pattern {
        Pattern::Exact(value) => value == specifier,
        Pattern::Wildcard { prefix, suffix } => wildcard_matches(prefix, suffix, specifier),
    }
}

/// Paths consulted by workspace config `extends` chains, or all paths if the
/// chain cannot be enumerated safely.
pub enum WorkspaceConfigExtendsTargets {
    Paths(std::collections::BTreeSet<String>),
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceConfigScanCancelled;

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct WorkspaceConfigScanObserverState {
    count: std::cell::Cell<usize>,
    next: std::cell::RefCell<Option<Box<dyn FnOnce()>>>,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static WORKSPACE_CONFIG_SCAN_OBSERVER: std::cell::RefCell<Option<std::rc::Rc<WorkspaceConfigScanObserverState>>> = const { std::cell::RefCell::new(None) };
}

/// Observes scans on this thread; pre-cancelled requests and cache hits do not count.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct WorkspaceConfigScanObserver {
    state: std::rc::Rc<WorkspaceConfigScanObserverState>,
    previous: Option<std::rc::Rc<WorkspaceConfigScanObserverState>>,
}

#[cfg(any(test, feature = "test-support"))]
impl WorkspaceConfigScanObserver {
    pub fn new() -> Self {
        let state = std::rc::Rc::new(WorkspaceConfigScanObserverState::default());
        let previous = WORKSPACE_CONFIG_SCAN_OBSERVER
            .with_borrow_mut(|slot| slot.replace(std::rc::Rc::clone(&state)));
        Self { state, previous }
    }
    pub fn count(&self) -> usize {
        self.state.count.get()
    }
    pub fn on_next_scan(&self, hook: impl FnOnce() + 'static) {
        *self.state.next.borrow_mut() = Some(Box::new(hook));
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for WorkspaceConfigScanObserver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for WorkspaceConfigScanObserver {
    fn drop(&mut self) {
        WORKSPACE_CONFIG_SCAN_OBSERVER.with_borrow_mut(|slot| *slot = self.previous.take());
    }
}

#[cfg(any(test, feature = "test-support"))]
fn observe_workspace_config_scan() {
    let state = WORKSPACE_CONFIG_SCAN_OBSERVER.with_borrow(|slot| slot.clone());
    if let Some(state) = state {
        state.count.set(state.count.get() + 1);
        let hook = state.next.borrow_mut().take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

pub fn workspace_config_extends_targets(
    project: &dyn Project,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<WorkspaceConfigExtendsTargets, WorkspaceConfigScanCancelled> {
    let (targets, malformed) = workspace_config_input_targets(project, is_cancelled)?;
    Ok(if malformed {
        WorkspaceConfigExtendsTargets::All
    } else {
        targets
    })
}

/// Enumerate the inputs even for a readable malformed JSON config. The bytes of
/// that config certify the deterministic defect, unlike a transient read error.
pub fn workspace_config_admission_targets(
    project: &dyn Project,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<WorkspaceConfigExtendsTargets, WorkspaceConfigScanCancelled> {
    workspace_config_input_targets(project, is_cancelled).map(|(targets, _)| targets)
}

/// Literal paths named by workspace configurations and their extends inputs.
/// Returns None if the selected workspace cannot certify the inputs.
pub fn workspace_literal_config_targets(
    project: &dyn Project,
    configs: &std::collections::BTreeSet<String>,
    max_bytes: u64,
) -> Option<(
    std::collections::BTreeSet<PathBuf>,
    std::collections::BTreeSet<PathBuf>,
)> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let reader = ConfigInputReader::new(project);
    let root = project.root();
    let mut targets = std::collections::BTreeSet::new();
    let mut prefixes = std::collections::BTreeSet::new();
    let mut retained_bytes = 0_u64;
    for config in configs {
        let relative = Path::new(config);
        if reader.is_host_external(relative) {
            return None;
        }
        match project.lookup_literal(relative).1 {
            WorkspacePathKind::Absent | WorkspacePathKind::Directory => continue,
            WorkspacePathKind::File => {}
            _ => return None,
        }
        let absolute = root.join(relative).normalize();
        let mut budget = MAX_CONFIG_READS;
        let mut reads = HashSet::default();
        let effective = match resolve_effective(&absolute, &[], &mut budget, &reader, &mut reads) {
            Ok(value) => value,
            Err(ConfigRefusal::Malformed) => continue,
            Err(_) => return None,
        };
        let base_url = effective
            .base_url
            .map(|(dir, value)| dir.join(value).normalize());
        if let Some(base) = &base_url
            && let Ok(relative) = base.strip_prefix(root)
        {
            retained_bytes = retained_bytes
                .saturating_add(relative.as_os_str().len() as u64)
                .saturating_add(256);
            if retained_bytes > max_bytes {
                return None;
            }
            prefixes.insert(relative.to_path_buf());
        }
        if let Some((paths_dir, entries)) = effective.paths {
            let base = base_url.unwrap_or(paths_dir);
            for entry in entries {
                for replacement in entry.replacements {
                    if let Some((prefix, _)) = replacement.split_once('*') {
                        let absolute = base.join(prefix).normalize();
                        if let Ok(relative) = absolute.strip_prefix(root) {
                            retained_bytes = retained_bytes
                                .saturating_add(relative.as_os_str().len() as u64)
                                .saturating_add(256);
                            if retained_bytes > max_bytes {
                                return None;
                            }
                            prefixes.insert(relative.to_path_buf());
                        }
                        continue;
                    }
                    let absolute = base.join(replacement).normalize();
                    let Ok(relative) = absolute.strip_prefix(root) else {
                        continue;
                    };
                    if let Some(path) =
                        brokk_bifrost_core::analyzer_owned_paths::normalize_relative(relative)
                    {
                        retained_bytes = retained_bytes
                            .saturating_add(path.as_os_str().len() as u64)
                            .saturating_add(256);
                        if retained_bytes > max_bytes {
                            return None;
                        }
                        targets.insert(path);
                    }
                }
            }
        }
    }
    if !reader.availability().is_available() {
        return None;
    }
    Some((targets, prefixes))
}

fn workspace_config_input_targets(
    project: &dyn Project,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<(WorkspaceConfigExtendsTargets, bool), WorkspaceConfigScanCancelled> {
    use brokk_bifrost_core::analyzer::project_reads::{WorkspacePathKind, without_project_reads};
    if is_cancelled() {
        return Err(WorkspaceConfigScanCancelled);
    }
    // The caller's query receipt must not absorb this listing/reader evidence.
    with_precise_config_answer(|| {
        #[cfg(any(test, feature = "test-support"))]
        observe_workspace_config_scan();
        let Ok(files) = without_project_reads(|| project.all_files_shared()) else {
            return Ok((WorkspaceConfigExtendsTargets::All, false));
        };
        let root = project.root().to_path_buf().normalize();
        let mut seeds = std::collections::BTreeSet::new();
        let mut directories = HashSet::default();
        for file in files.iter() {
            if is_cancelled() {
                return Err(WorkspaceConfigScanCancelled);
            }
            if is_workspace_config(file.rel_path()) {
                seeds.insert(root.join(file.rel_path()).normalize());
            }
            if matches!(
                brokk_bifrost_core::analyzer::Language::from_path(file.rel_path()),
                brokk_bifrost_core::analyzer::Language::JavaScript
                    | brokk_bifrost_core::analyzer::Language::TypeScript
            ) && let Some(parent) = file.rel_path().parent()
            {
                directories.extend(parent.ancestors().map(Path::to_path_buf));
            }
        }
        for dir in directories {
            if is_cancelled() {
                return Err(WorkspaceConfigScanCancelled);
            }
            for name in CONFIG_FILENAMES {
                if is_cancelled() {
                    return Err(WorkspaceConfigScanCancelled);
                }
                let rel = dir.join(name);
                if !is_workspace_config(&rel) {
                    continue;
                }
                match without_project_reads(|| project.lookup_literal(&rel).1) {
                    WorkspacePathKind::File => {
                        seeds.insert(root.join(&rel).normalize());
                    }
                    WorkspacePathKind::Absent | WorkspacePathKind::Directory => {}
                    WorkspacePathKind::Other
                    | WorkspacePathKind::Refused
                    | WorkspacePathKind::Indeterminate => {
                        return Ok((WorkspaceConfigExtendsTargets::All, false));
                    }
                }
            }
        }
        let reader = ConfigInputReader::new(project);
        let mut reads = HashSet::default();
        let mut malformed = false;
        for seed in seeds {
            if is_cancelled() {
                return Err(WorkspaceConfigScanCancelled);
            }
            let mut budget = MAX_CONFIG_READS;
            match resolve_effective_cancellable(
                &seed,
                &[],
                &mut budget,
                &reader,
                &mut reads,
                is_cancelled,
            ) {
                Ok(config)
                    if config.defects.iter().all(|d| {
                        matches!(
                            d,
                            ConfigDefect::UnresolvedExtends
                                | ConfigDefect::UnresolvedExternalExtends
                                | ConfigDefect::MalformedCompilerOptions
                        )
                    }) => {}
                Ok(config)
                    if config.defects.iter().all(|d| {
                        matches!(
                            d,
                            ConfigDefect::UnresolvedExtends
                                | ConfigDefect::UnresolvedExternalExtends
                                | ConfigDefect::MalformedCompilerOptions
                                | ConfigDefect::NotAnObject
                                | ConfigDefect::MalformedExtends
                                | ConfigDefect::Parent(ConfigRefusal::Malformed)
                        )
                    }) =>
                {
                    malformed = true;
                }
                Err(ConfigRefusal::Malformed) => {
                    malformed = true;
                }
                Err(ConfigRefusal::Cancelled) => return Err(WorkspaceConfigScanCancelled),
                _ => return Ok((WorkspaceConfigExtendsTargets::All, false)),
            }
        }
        let paths = reads
            .into_iter()
            .filter_map(|path| {
                let normalized = path.normalize();
                let relative = normalized.strip_prefix(&root).ok()?;
                let relative =
                    brokk_bifrost_core::analyzer_owned_paths::normalize_relative(relative)?;
                Some(brokk_bifrost_core::path_utils::workspace_relative_slash_path(&relative))
            })
            .collect();
        if is_cancelled() {
            return Err(WorkspaceConfigScanCancelled);
        }
        Ok((WorkspaceConfigExtendsTargets::Paths(paths), malformed))
    })
}

pub fn is_workspace_config(path: &Path) -> bool {
    if path
        .components()
        .any(|part| part.as_os_str() == "node_modules")
    {
        return false;
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            (name.starts_with("tsconfig") || name.starts_with("jsconfig"))
                && name.ends_with(".json")
        })
}

fn base_url_can_resolve(
    root: &Path,
    base: &Path,
    specifier: &str,
    entries: &HashSet<PathBuf>,
) -> bool {
    let candidate = base.join(specifier).normalize();
    let Ok(relative) = candidate.strip_prefix(root) else {
        // A base outside the selected workspace cannot be excluded by its listing.
        return true;
    };
    if entries.contains(relative) {
        return true;
    }
    [
        ".ts", ".tsx", ".d.ts", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json",
    ]
    .into_iter()
    .any(|extension| {
        let mut path = relative.as_os_str().to_os_string();
        path.push(extension);
        entries.contains(&PathBuf::from(path))
    })
}

fn ambient_module_matches(pattern: &str, specifier: &str) -> bool {
    let Some((prefix, suffix)) = pattern.split_once('*') else {
        return pattern == specifier;
    };
    suffix.contains('*') || wildcard_matches(prefix, suffix, specifier)
}

/// Package coordinates are already parsed by the import binder; npm's
/// DefinitelyTyped convention flattens a scoped coordinate with `__`.
pub fn definitely_typed_package(package: &str) -> String {
    match package
        .strip_prefix('@')
        .and_then(|name| name.split_once('/'))
    {
        Some((scope, name)) => format!("@types/{scope}__{name}"),
        None => format!("@types/{package}"),
    }
}

/// Parse a config file and flatten its `extends` chain into a single alias map.
/// The reader bounds `extends` resolution to the workspace and its host inputs.
/// A refused config contributes no aliases, exactly like a config without
/// `paths`; ordinary module resolution applies to both.
fn build_alias_map(
    config_path: &Path,
    reader: &ConfigInputReader<'_>,
    reads: &mut HashSet<PathBuf>,
) -> (Option<AliasMap>, bool, bool, Option<ModuleResolutionMode>) {
    let mut budget = MAX_CONFIG_READS;
    let Ok(effective) = resolve_effective(config_path, &[], &mut budget, reader, reads) else {
        return (None, false, false, None);
    };
    let EffectiveConfig {
        base_url,
        paths,
        module_resolution,
        module_implies_classic: _,
        import_paths_valid,
        import_base_url_valid,
        lib: _,
        target: _,
        proof_patterns: _,
        proof_base_urls: _,
        proof_redirecting: _,
        defects,
    } = effective;
    let routing_options_valid = import_paths_valid != Some(false)
        && import_base_url_valid != Some(false)
        && module_resolution
            .as_deref()
            .is_none_or(supported_module_resolution);
    let import_routing_valid = routing_options_valid
        && defects
            .iter()
            .all(|defect| matches!(defect, ConfigDefect::UnresolvedExternalExtends));
    let semantic_valid = defects.is_empty() && routing_options_valid;
    let explicit_module_resolution = Some(
        match module_resolution
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("node" | "node10") => ModuleResolutionMode::TwoPassNode10,
            Some("node16" | "nodenext" | "bundler") => ModuleResolutionMode::PerBaseModern,
            Some(_) => ModuleResolutionMode::Unsupported,
            None => ModuleResolutionMode::UnsetOrIndirect,
        },
    );
    let base_url = base_url.map(|(dir, value)| dir.join(value).normalize());
    let (paths_dir, entries) = paths.unwrap_or_else(|| (PathBuf::new(), Vec::new()));
    if entries.is_empty() && base_url.is_none() {
        return (
            None,
            semantic_valid,
            import_routing_valid,
            explicit_module_resolution,
        );
    }
    let base_dir = base_url.clone().unwrap_or(paths_dir);
    (
        Some(AliasMap {
            base_dir,
            base_url,
            entries,
        }),
        semantic_valid,
        import_routing_valid,
        explicit_module_resolution,
    )
}

/// Why a config contributed nothing. Each kind has one fixed diagnostic with
/// no path in it, so certificates over the diagnostics hash the kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigRefusal {
    Cancelled,
    DepthLimit,
    Cycle,
    ReadBudget,
    TooLarge,
    Unreadable,
    Malformed,
}

impl ConfigRefusal {
    fn diagnostic(self) -> &'static str {
        match self {
            Self::Cancelled => "tsconfig scan was cancelled",
            Self::DepthLimit => "tsconfig extends chain exceeds the depth limit",
            Self::Cycle => "tsconfig extends chain contains a cycle",
            Self::ReadBudget => "tsconfig extends graph exceeds the configuration read limit",
            Self::TooLarge => "tsconfig exceeds the configuration size limit",
            Self::Unreadable => "tsconfig could not be read",
            Self::Malformed => "tsconfig is not valid JSONC",
        }
    }
}

/// Why a resolved config cannot select TypeScript libraries. Aliases from
/// the parts that did resolve still apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigDefect {
    /// An `extends` parent was refused.
    Parent(ConfigRefusal),
    NotAnObject,
    MalformedExtends,
    UnresolvedExtends,
    UnresolvedExternalExtends,
    MalformedCompilerOptions,
}

impl ConfigDefect {
    fn diagnostic(self) -> &'static str {
        match self {
            Self::Parent(refusal) => refusal.diagnostic(),
            Self::NotAnObject => "tsconfig root is not a JSON object",
            Self::MalformedExtends => {
                "tsconfig extends must be a nonempty string or an array of nonempty strings"
            }
            Self::UnresolvedExtends => {
                "tsconfig extends target is missing or outside the workspace"
            }
            Self::UnresolvedExternalExtends => {
                "tsconfig extends package is not installed in the workspace"
            }
            Self::MalformedCompilerOptions => {
                "tsconfig contains malformed or unsupported compilerOptions"
            }
        }
    }
}

/// `compilerOptions` values that survive the `extends` merge, each tagged with the
/// absolute directory of the config file that declared them (so relative `baseUrl`/`paths`
/// resolve against the right location).
#[derive(Default)]
struct EffectiveConfig {
    base_url: Option<(PathBuf, String)>,
    paths: Option<(PathBuf, Vec<AliasEntry>)>,
    module_resolution: Option<String>,
    module_implies_classic: Option<bool>,
    import_paths_valid: Option<bool>,
    import_base_url_valid: Option<bool>,
    lib: Option<LibrarySetting>,
    target: Option<TargetSetting>,
    proof_patterns: Vec<Pattern>,
    proof_base_urls: Vec<PathBuf>,
    proof_redirecting: bool,
    /// Every defect along the `extends` graph, in merge order.
    defects: Vec<ConfigDefect>,
}

#[derive(Debug, Clone)]
enum LibrarySetting {
    Explicit(Vec<String>),
    Invalid(String),
}

#[derive(Debug, Clone)]
enum TargetSetting {
    Target(String),
    Invalid(String),
}

impl EffectiveConfig {
    /// Overlay `later` on top of `self`, per-field, with `later` winning on conflict.
    /// Used to merge `extends` parents left-to-right (rightmost wins) and to apply the
    /// child config over its inherited base. Fields are independent: a `baseUrl` from one
    /// config and `paths` from another both survive, matching `tsc`.
    fn overlay(self, later: EffectiveConfig) -> EffectiveConfig {
        let EffectiveConfig {
            base_url,
            paths,
            module_resolution,
            module_implies_classic,
            import_paths_valid,
            import_base_url_valid,
            lib,
            target,
            mut proof_patterns,
            mut proof_base_urls,
            proof_redirecting,
            mut defects,
        } = self;
        let EffectiveConfig {
            base_url: later_base_url,
            paths: later_paths,
            module_resolution: later_module_resolution,
            module_implies_classic: later_module_implies_classic,
            import_paths_valid: later_paths_valid,
            import_base_url_valid: later_base_url_valid,
            lib: later_lib,
            target: later_target,
            proof_patterns: later_patterns,
            proof_base_urls: later_base_urls,
            proof_redirecting: later_redirecting,
            defects: later_defects,
        } = later;
        defects.extend(later_defects);
        proof_patterns.extend(later_patterns);
        proof_base_urls.extend(later_base_urls);
        EffectiveConfig {
            base_url: later_base_url.or(base_url),
            paths: later_paths.or(paths),
            module_resolution: later_module_resolution.or(module_resolution),
            module_implies_classic: later_module_implies_classic.or(module_implies_classic),
            import_paths_valid: later_paths_valid.or(import_paths_valid),
            import_base_url_valid: later_base_url_valid.or(import_base_url_valid),
            lib: later_lib.or(lib),
            target: later_target.or(target),
            proof_patterns,
            proof_base_urls,
            proof_redirecting: proof_redirecting || later_redirecting,
            defects,
        }
    }

    fn library_selection(self) -> TypeScriptLibrarySelection {
        let EffectiveConfig {
            base_url: _,
            paths: _,
            module_resolution: _,
            module_implies_classic: _,
            import_paths_valid: _,
            import_base_url_valid: _,
            lib,
            target,
            proof_patterns: _,
            proof_base_urls: _,
            proof_redirecting: _,
            defects,
        } = self;
        if !defects.is_empty() {
            let mut diagnostics = Vec::new();
            for defect in defects {
                let diagnostic = defect.diagnostic().to_owned();
                if !diagnostics.contains(&diagnostic) {
                    diagnostics.push(diagnostic);
                }
            }
            return TypeScriptLibrarySelection {
                libraries: Vec::new(),
                explicit: false,
                diagnostics,
            };
        }
        if let Some(lib) = lib {
            return match lib {
                LibrarySetting::Explicit(libraries) => {
                    TypeScriptLibrarySelection::complete(libraries, true)
                }
                LibrarySetting::Invalid(diagnostic) => {
                    TypeScriptLibrarySelection::incomplete(diagnostic)
                }
            };
        }
        let target = match target {
            Some(TargetSetting::Target(target)) => target,
            Some(TargetSetting::Invalid(diagnostic)) => {
                return TypeScriptLibrarySelection::incomplete(diagnostic);
            }
            None => "es5".to_owned(),
        };
        TypeScriptLibrarySelection::complete(default_libraries(&target), false)
    }
}

/// Resolve a config's effective `baseUrl`/`paths`, following `extends`. `ancestors` is the
/// chain of configs currently being resolved on this branch (for cycle detection only, so
/// sibling `extends` entries resolve independently and diamonds merge correctly). `budget`
/// is shared across the whole graph and bounds total reads.
fn resolve_effective(
    config_path: &Path,
    ancestors: &[PathBuf],
    budget: &mut u32,
    reader: &ConfigInputReader<'_>,
    reads: &mut HashSet<PathBuf>,
) -> Result<EffectiveConfig, ConfigRefusal> {
    resolve_effective_cancellable(config_path, ancestors, budget, reader, reads, &|| false)
}

fn resolve_effective_cancellable(
    config_path: &Path,
    ancestors: &[PathBuf],
    budget: &mut u32,
    reader: &ConfigInputReader<'_>,
    reads: &mut HashSet<PathBuf>,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<EffectiveConfig, ConfigRefusal> {
    if is_cancelled() {
        return Err(ConfigRefusal::Cancelled);
    }
    if ancestors.len() > MAX_EXTENDS_DEPTH {
        return Err(ConfigRefusal::DepthLimit);
    }
    if ancestors.iter().any(|seen| seen == config_path) {
        return Err(ConfigRefusal::Cycle);
    }
    if *budget == 0 {
        return Err(ConfigRefusal::ReadBudget);
    }
    *budget -= 1;
    reads.insert(config_path.to_path_buf().normalize());

    let text = reader.read(config_path)?;
    let value: serde_json::Value =
        serde_json::from_str(&strip_jsonc(&text)).map_err(|_| ConfigRefusal::Malformed)?;
    if !value.is_object() {
        return Ok(EffectiveConfig {
            defects: vec![ConfigDefect::NotAnObject],
            ..EffectiveConfig::default()
        });
    }
    let dir = config_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();

    let mut chain = ancestors.to_vec();
    chain.push(config_path.to_path_buf());

    // Fold every resolved `extends` parent left-to-right: TS merges all parents, not just
    // the first (rightmost wins on conflict). Each entry gets the same ancestor chain, so a
    // grandparent shared by two siblings (a diamond) contributes to both, like `tsc`.
    let mut inherited = EffectiveConfig::default();
    let extends = match value.get("extends") {
        None => Vec::new(),
        Some(value) => match extends_targets(value) {
            Ok(targets) => targets,
            Err(()) => {
                inherited.defects.push(ConfigDefect::MalformedExtends);
                Vec::new()
            }
        },
    };
    for target in extends {
        if is_cancelled() {
            return Err(ConfigRefusal::Cancelled);
        }
        let path = match resolve_extends_path(&dir, &target, reader, reads, is_cancelled) {
            Ok(Some(path)) => path,
            Ok(None) => {
                if is_cancelled() {
                    return Err(ConfigRefusal::Cancelled);
                }
                inherited.defects.push(if extends_target_is_local(&target) {
                    ConfigDefect::UnresolvedExtends
                } else {
                    ConfigDefect::UnresolvedExternalExtends
                });
                continue;
            }
            Err(ConfigRefusal::Cancelled) => return Err(ConfigRefusal::Cancelled),
            Err(refusal) => {
                inherited.defects.push(ConfigDefect::Parent(refusal));
                continue;
            }
        };
        match resolve_effective_cancellable(&path, &chain, budget, reader, reads, is_cancelled) {
            Ok(parent) => inherited = inherited.overlay(parent),
            Err(ConfigRefusal::Cancelled) => return Err(ConfigRefusal::Cancelled),
            Err(refusal) => inherited.defects.push(ConfigDefect::Parent(refusal)),
        }
    }

    let compiler_options_malformed = value
        .get("compilerOptions")
        .is_some_and(|options| !options.is_object());
    let compiler_options = value
        .get("compilerOptions")
        .filter(|options| options.is_object());

    let own_base_url = compiler_options
        .and_then(|opts| opts.get("baseUrl"))
        .and_then(serde_json::Value::as_str)
        .map(|value| (dir.clone(), value.to_string()));
    let proof_base_urls = own_base_url
        .as_ref()
        .map_or_else(Vec::new, |(dir, value)| vec![dir.join(value).normalize()]);

    let own_paths = compiler_options
        .and_then(|opts| opts.get("paths"))
        .and_then(parse_paths)
        .map(|entries| (dir.clone(), entries));
    let proof_patterns = own_paths.as_ref().map_or_else(Vec::new, |(_, entries)| {
        entries.iter().map(|entry| entry.pattern.clone()).collect()
    });
    let paths_malformed = compiler_options
        .and_then(|opts| opts.get("paths"))
        .is_some_and(|paths| {
            paths.as_object().is_none_or(|object| {
                object.iter().any(|(pattern, targets)| {
                    pattern.bytes().filter(|byte| *byte == b'*').count() > 1
                        || targets.as_array().is_none_or(|items| {
                            items.is_empty() || items.iter().any(|item| !item.is_string())
                        })
                })
            })
        });
    let proof_redirecting = config_can_redirect_bare_import(&value, compiler_options);

    let own_lib = compiler_options
        .and_then(|opts| opts.get("lib"))
        .map(|value| {
            parse_library_names(value).map_or_else(
                || {
                    LibrarySetting::Invalid(
                        "compilerOptions.lib must contain only supported library names".to_owned(),
                    )
                },
                LibrarySetting::Explicit,
            )
        });
    let own_target = compiler_options
        .and_then(|opts| opts.get("target"))
        .map(
            |value| match value.as_str().and_then(canonical_target_name) {
                Some(target) => TargetSetting::Target(target.to_owned()),
                None => TargetSetting::Invalid(
                    "compilerOptions.target must be a supported TypeScript target string"
                        .to_owned(),
                ),
            },
        );
    let own_compiler_options_malformed = compiler_options_malformed
        || compiler_options.is_some_and(|opts| {
            opts.get("lib").is_some_and(|value| {
                !value.is_array()
                    || value
                        .as_array()
                        .is_some_and(|items| items.iter().any(|item| item.as_str().is_none()))
            }) || opts
                .get("target")
                .is_some_and(|value| value.as_str().and_then(canonical_target_name).is_none())
        });

    // Child wins over everything it inherits; `paths` are replaced wholesale, not
    // deep-merged (TS semantics).
    let own = EffectiveConfig {
        base_url: own_base_url,
        paths: own_paths,
        module_resolution: compiler_options
            .and_then(|options| options.get("moduleResolution"))
            .map(|value| value.as_str().unwrap_or("").to_owned()),
        module_implies_classic: compiler_options
            .and_then(|options| options.get("module"))
            .map(|value| {
                value.as_str().is_none_or(|module| {
                    !matches!(
                        module.to_ascii_lowercase().as_str(),
                        "commonjs"
                            | "node16"
                            | "node18"
                            | "node20"
                            | "nodenext"
                            | "preserve"
                            | "none"
                    )
                })
            }),
        import_paths_valid: compiler_options
            .and_then(|opts| opts.get("paths"))
            .map(|_| !paths_malformed),
        import_base_url_valid: compiler_options
            .and_then(|opts| opts.get("baseUrl"))
            .map(serde_json::Value::is_string),
        lib: own_lib,
        target: own_target,
        proof_patterns,
        proof_base_urls,
        proof_redirecting,
        defects: if own_compiler_options_malformed {
            vec![ConfigDefect::MalformedCompilerOptions]
        } else {
            Vec::new()
        },
    };
    Ok(inherited.overlay(own))
}

/// Only options capable of redirecting the bare package away from its npm or
/// DefinitelyTyped location stop this proof. Package-internal export choices,
/// project output settings and the global `types` list do not do so.
fn supported_module_resolution(mode: &str) -> bool {
    matches!(
        mode.to_ascii_lowercase().as_str(),
        "node" | "node10" | "node16" | "nodenext" | "bundler"
    )
}

fn config_can_redirect_bare_import(
    _value: &serde_json::Value,
    options: Option<&serde_json::Value>,
) -> bool {
    let Some(options) = options else {
        return false;
    };
    let roots = options.get("typeRoots").is_some_and(|value| {
        value.as_array().is_none_or(|items| {
            items.len() != 1
                || items[0].as_str().is_none_or(|path| {
                    Path::new(path).to_path_buf().normalize() != Path::new("node_modules/@types")
                })
        })
    });
    let suffixes = options.get("moduleSuffixes").is_some_and(|value| {
        value
            .as_array()
            .is_none_or(|items| items.len() != 1 || items[0].as_str() != Some(""))
    });
    let flags = ["preserveSymlinks", "noResolve"].into_iter().any(|name| {
        options
            .get(name)
            .is_some_and(|value| value.as_bool() != Some(false))
    });
    roots || suffixes || flags
}

/// `extends` may be a single string or (TS 5.0+) an array of strings applied left to right
/// with later entries winning. Returned in source order; the caller folds them so the
/// rightmost wins on conflict.
fn extends_targets(value: &serde_json::Value) -> Result<Vec<String>, ()> {
    match value {
        serde_json::Value::String(single) if !single.trim().is_empty() => Ok(vec![single.clone()]),
        serde_json::Value::Array(items) => items
            .iter()
            .map(
                |item| match item.as_str().filter(|value| !value.trim().is_empty()) {
                    Some(value) => Ok(value.to_owned()),
                    None => Err(()),
                },
            )
            .collect(),
        _ => Err(()),
    }
}

/// Resolve an `extends` specifier to a config file path. Handles relative paths
/// (`"../tsconfig.base.json"`, with or without the `.json` suffix) and a best-effort
/// `node_modules` lookup for package specifiers (`"@repo/tsconfig/base.json"`). Every
/// candidate is contained to its authority root, and absolute specifiers are refused
/// outright — the analyzed repo is untrusted, so `extends` must never escape it.
fn resolve_extends_path(
    from_dir: &Path,
    specifier: &str,
    reader: &ConfigInputReader<'_>,
    reads: &mut HashSet<PathBuf>,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Option<PathBuf>, ConfigRefusal> {
    if Path::new(specifier).is_absolute() {
        return Ok(None);
    }
    if extends_target_is_local(specifier) {
        return existing_config_path(&from_dir.join(specifier), reader, reads);
    }
    // Bare/package specifier: search `node_modules` from this dir upward.
    let mut current = Some(from_dir);
    while let Some(dir) = current {
        if is_cancelled() {
            return Err(ConfigRefusal::Cancelled);
        }
        let base = dir.join("node_modules").join(specifier);
        if let Some(found) = existing_config_path(&base, reader, reads)? {
            return Ok(Some(found));
        }
        current = dir.parent();
    }
    Ok(None)
}

fn extends_target_is_local(specifier: &str) -> bool {
    Path::new(specifier).is_absolute() || specifier.starts_with('.')
}

/// Given a path that may omit the extension or point at a directory, return the concrete
/// config file: the path as-is, with `.json` appended, or `<path>/tsconfig.json`. Only
/// files whose symlink-resolved location stays under their authority root are returned, so a
/// malicious `extends` (`"../../../etc/passwd"`, or a repo symlink pointing out of tree)
/// can never be read.
fn existing_config_path(
    path: &Path,
    reader: &ConfigInputReader<'_>,
    reads: &mut HashSet<PathBuf>,
) -> Result<Option<PathBuf>, ConfigRefusal> {
    let direct = path.to_path_buf().normalize();
    let with_json = PathBuf::from(format!("{}.json", path.to_string_lossy())).normalize();
    let nested = path.join("tsconfig.json").normalize();
    for candidate in [direct, with_json, nested] {
        reads.insert(candidate.clone());
        match reader.probe_config_file(&candidate) {
            ConfigFileProbe::Present => return Ok(Some(candidate)),
            ConfigFileProbe::Unavailable => return Err(ConfigRefusal::Unreadable),
            ConfigFileProbe::Absent => {}
        }
    }
    Ok(None)
}

/// Reads logical workspace paths through Project. For tree projects, installed
/// node_modules are host inputs and only the explicit host root may supply them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfigFileProbe {
    Present,
    Absent,
    Unavailable,
}

struct ConfigInputReader<'a> {
    project: &'a dyn Project,
    seen: std::cell::Cell<ConfigInputAvailability>,
}

impl<'a> ConfigInputReader<'a> {
    fn new(project: &'a dyn Project) -> Self {
        Self {
            project,
            seen: std::cell::Cell::new(ConfigInputAvailability::Available),
        }
    }

    fn observe(&self, availability: ConfigInputAvailability) {
        self.seen.set(self.seen.get().max(availability));
    }

    fn availability(&self) -> ConfigInputAvailability {
        self.seen.get()
    }

    fn relative(&self, path: &Path) -> Option<PathBuf> {
        let normalized = path.to_path_buf().normalize();
        normalized
            .strip_prefix(self.project.root())
            .ok()
            .map(Path::to_path_buf)
    }

    fn is_host_external(&self, relative: &Path) -> bool {
        self.project.host_external_context().is_some()
            && relative
                .components()
                .any(|part| part.as_os_str() == "node_modules")
    }

    fn host_external_config_path(&self, relative: &Path) -> Option<PathBuf> {
        let host = self.project.host_external_context()?.host_root.as_ref()?;
        let root = host.canonicalize().ok()?;
        let path = host.join(relative).canonicalize().ok()?;
        (path.starts_with(root) && path.is_file()).then_some(path)
    }

    fn probe_config_file(&self, path: &Path) -> ConfigFileProbe {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let Some(relative) = self.relative(path) else {
            return ConfigFileProbe::Absent;
        };
        let file = ProjectFile::new(self.project.root(), &relative);
        if self.is_host_external(&relative) {
            self.observe(ConfigInputAvailability::HostExternal);
            forward_config_evidence(&[JsTsFileEvidence {
                file,
                state: JsTsFileState::Unavailable,
            }]);
            return if self.host_external_config_path(&relative).is_some() {
                ConfigFileProbe::Present
            } else {
                ConfigFileProbe::Absent
            };
        }
        // Record the actual probe, not a later snapshot of the same path.
        let kind = brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            self.project.lookup_literal(&relative).1
        });
        if CONFIG_EVIDENCE.with_borrow(|stack| !stack.is_empty()) {
            let evidence = match kind {
                WorkspacePathKind::File => JsTsFileEvidence {
                    file,
                    state: JsTsFileState::PresentPath,
                },
                WorkspacePathKind::Absent | WorkspacePathKind::Directory => JsTsFileEvidence {
                    file,
                    state: JsTsFileState::Absent,
                },
                _ => JsTsFileEvidence {
                    file,
                    state: JsTsFileState::Unavailable,
                },
            };
            forward_config_evidence(&[evidence]);
        }
        match kind {
            WorkspacePathKind::File => ConfigFileProbe::Present,
            WorkspacePathKind::Absent | WorkspacePathKind::Directory => ConfigFileProbe::Absent,
            WorkspacePathKind::Other
            | WorkspacePathKind::Refused
            | WorkspacePathKind::Indeterminate => {
                self.observe(ConfigInputAvailability::Unavailable);
                ConfigFileProbe::Unavailable
            }
        }
    }

    fn read_workspace_snapshot(
        &self,
        file: &ProjectFile,
    ) -> Result<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot, ConfigRefusal> {
        let (snapshot, mut evidence) = capture_config_snapshot(self.project, file);
        if !matches!(snapshot, Ok(Some(_))) {
            if matches!(evidence.state, JsTsFileState::Absent) {
                evidence.state = JsTsFileState::Unavailable;
            }
            forward_config_evidence(&[evidence]);
            self.observe(ConfigInputAvailability::Unavailable);
            return match snapshot {
                Ok(None) => Err(ConfigRefusal::TooLarge),
                Err(_) => Err(ConfigRefusal::Unreadable),
                Ok(Some(_)) => unreachable!(),
            };
        }
        forward_config_evidence(&[evidence]);
        Ok(snapshot
            .expect("snapshot was available")
            .expect("snapshot was present"))
    }

    fn validate_selected_file(&self, path: &Path) {
        let Some(relative) = self.relative(path) else {
            self.observe(ConfigInputAvailability::Unavailable);
            return;
        };
        if self.is_host_external(&relative) {
            self.observe(ConfigInputAvailability::HostExternal);
            return;
        }
        let file = ProjectFile::new(self.project.root(), relative);
        drop(self.read_workspace_snapshot(&file));
    }

    fn read(&self, path: &Path) -> Result<String, ConfigRefusal> {
        let Some(relative) = self.relative(path) else {
            self.observe(ConfigInputAvailability::Unavailable);
            return Err(ConfigRefusal::Unreadable);
        };
        let file = ProjectFile::new(self.project.root(), &relative);
        if self.is_host_external(&relative) {
            self.observe(ConfigInputAvailability::HostExternal);
            forward_config_evidence(&[JsTsFileEvidence {
                file,
                state: JsTsFileState::Unavailable,
            }]);
            return self.host_external_config_read(&relative);
        }
        self.read_workspace_snapshot(&file)
            .map(|snapshot| snapshot.source().to_owned())
    }

    fn host_external_config_read(&self, relative: &Path) -> Result<String, ConfigRefusal> {
        use std::io::Read;
        let path = self
            .host_external_config_path(relative)
            .ok_or(ConfigRefusal::Unreadable)?;
        let file = std::fs::File::open(path).map_err(|_| ConfigRefusal::Unreadable)?;
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigRefusal::Unreadable)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigRefusal::TooLarge);
        }
        String::from_utf8(bytes).map_err(|_| ConfigRefusal::Unreadable)
    }
}

fn parse_paths(value: &serde_json::Value) -> Option<Vec<AliasEntry>> {
    let object = value.as_object()?;
    let mut entries = Vec::with_capacity(object.len());
    for (pattern, replacements) in object {
        let replacements: Vec<String> = replacements
            .as_array()?
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect();
        if replacements.is_empty() {
            continue;
        }
        entries.push(AliasEntry {
            pattern: parse_pattern(pattern),
            replacements,
        });
    }
    (!entries.is_empty()).then_some(entries)
}

/// Normalize one `compilerOptions.lib` entry to the spelling used by a
/// `lib.<name>.d.ts` file.  TypeScript accepts both `ES2015` and `es6`; it
/// also accepts a path-like `lib.es2015.d.ts` spelling in a few tool versions,
/// so accepting that exact basename keeps the reader compatible without
/// treating arbitrary paths as declarations.
pub fn canonical_library_name(value: &str) -> Option<String> {
    let mut name = value.trim().to_ascii_lowercase();
    if let Some(stripped) = name.strip_prefix("lib.") {
        name = stripped.to_owned();
    }
    if let Some(stripped) = name.strip_suffix(".d.ts") {
        name = stripped.to_owned();
    }
    if name == "es6" {
        name = "es2015".to_owned();
    } else if name == "es7" {
        name = "es2016".to_owned();
    }
    let supported = matches!(
        name.as_str(),
        "es5"
            | "es2015"
            | "es2015.core"
            | "es2015.collection"
            | "es2015.generator"
            | "es2015.iterable"
            | "es2015.promise"
            | "es2015.proxy"
            | "es2015.reflect"
            | "es2015.symbol"
            | "es2015.symbol.wellknown"
            | "es2016"
            | "es2016.array.include"
            | "es2016.full"
            | "es2016.intl"
            | "es2017"
            | "es2017.arraybuffer"
            | "es2017.date"
            | "es2017.full"
            | "es2017.object"
            | "es2017.sharedmemory"
            | "es2017.string"
            | "es2017.intl"
            | "es2017.typedarrays"
            | "es2018"
            | "es2018.asyncgenerator"
            | "es2018.asynciterable"
            | "es2018.intl"
            | "es2018.promise"
            | "es2018.regexp"
            | "es2018.full"
            | "es2019"
            | "es2019.array"
            | "es2019.full"
            | "es2019.object"
            | "es2019.string"
            | "es2019.symbol"
            | "es2019.intl"
            | "es2020"
            | "es2020.bigint"
            | "es2020.date"
            | "es2020.promise"
            | "es2020.sharedmemory"
            | "es2020.string"
            | "es2020.symbol.wellknown"
            | "es2020.intl"
            | "es2020.number"
            | "es2020.full"
            | "es2021"
            | "es2021.full"
            | "es2021.promise"
            | "es2021.string"
            | "es2021.weakref"
            | "es2021.intl"
            | "es2022"
            | "es2022.array"
            | "es2022.error"
            | "es2022.object"
            | "es2022.regexp"
            | "es2022.string"
            | "es2022.full"
            | "es2022.intl"
            | "es2023"
            | "es2023.array"
            | "es2023.collection"
            | "es2023.full"
            | "es2023.intl"
            | "es2024"
            | "es2024.arraybuffer"
            | "es2024.collection"
            | "es2024.object"
            | "es2024.promise"
            | "es2024.regexp"
            | "es2024.sharedmemory"
            | "es2024.string"
            | "es2024.full"
            | "es2025"
            | "es2025.collection"
            | "es2025.float16"
            | "es2025.full"
            | "es2025.intl"
            | "es2025.iterator"
            | "es2025.promise"
            | "es2025.regexp"
            | "esnext"
            | "esnext.array"
            | "esnext.collection"
            | "esnext.date"
            | "esnext.intl"
            | "esnext.disposable"
            | "esnext.decorators"
            | "esnext.error"
            | "esnext.full"
            | "esnext.sharedmemory"
            | "esnext.temporal"
            | "esnext.typedarrays"
            | "dom"
            | "dom.asynciterable"
            | "dom.iterable"
            | "scripthost"
            | "webworker"
            | "webworker.asynciterable"
            | "webworker.importscripts"
            | "webworker.iterable"
            | "decorators"
            | "decorators.legacy"
    );
    supported.then_some(name)
}

fn parse_library_names(value: &serde_json::Value) -> Option<Vec<String>> {
    let items = value.as_array()?;
    let mut names = items
        .iter()
        .map(|item| item.as_str().and_then(canonical_library_name))
        .collect::<Option<Vec<_>>>()?;
    names.sort_unstable();
    names.dedup();
    Some(names)
}

fn canonical_target_name(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "es3" => Some("es3"),
        "es5" => Some("es5"),
        "es6" | "es2015" => Some("es2015"),
        "es7" | "es2016" => Some("es2016"),
        "es2017" => Some("es2017"),
        "es2018" => Some("es2018"),
        "es2019" => Some("es2019"),
        "es2020" => Some("es2020"),
        "es2021" => Some("es2021"),
        "es2022" => Some("es2022"),
        "es2023" => Some("es2023"),
        "es2024" => Some("es2024"),
        "es2025" => Some("es2025"),
        "esnext" | "latest" => Some("esnext"),
        _ => None,
    }
}

fn default_libraries(target: &str) -> Vec<String> {
    let mut libraries = vec!["dom".to_owned(), "scripthost".to_owned()];
    if target != "es3" {
        libraries.push(target.to_owned());
    } else {
        libraries.push("es5".to_owned());
    }
    if target != "es3" && target != "es5" {
        libraries.push("dom.iterable".to_owned());
    }
    libraries.sort_unstable();
    libraries.dedup();
    libraries
}

/// Expand selected aggregate libraries through the pinned TypeScript 7.0.2
/// triple-slash closure. This is the activation-side counterpart to the
/// producer's source-derived closure: the pack is fixed to this manifest, so
/// the mapping remains deterministic even when the workspace has no package
/// source tree available to the config reader.
pub fn typescript_library_activation_closure(selected: &[String]) -> Vec<String> {
    let mut closure = selected
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let mut stack = selected.to_vec();
    while let Some(name) = stack.pop() {
        for dependency in pinned_library_references(&name) {
            if canonical_library_name(dependency).is_some()
                && closure.insert((*dependency).to_owned())
            {
                stack.push((*dependency).to_owned());
            }
        }
    }
    closure.into_iter().collect()
}

fn pinned_library_references(name: &str) -> &'static [&'static str] {
    match name {
        "es5" => &["decorators", "decorators.legacy"],
        "es2015" => &[
            "es5",
            "es2015.core",
            "es2015.collection",
            "es2015.iterable",
            "es2015.generator",
            "es2015.promise",
            "es2015.proxy",
            "es2015.reflect",
            "es2015.symbol",
            "es2015.symbol.wellknown",
        ],
        "es2016" => &["es2015", "es2016.array.include", "es2016.intl"],
        "es2017" => &[
            "es2016",
            "es2017.arraybuffer",
            "es2017.date",
            "es2017.intl",
            "es2017.object",
            "es2017.sharedmemory",
            "es2017.string",
            "es2017.typedarrays",
        ],
        "es2018" => &[
            "es2017",
            "es2018.asyncgenerator",
            "es2018.asynciterable",
            "es2018.intl",
            "es2018.promise",
            "es2018.regexp",
        ],
        "es2019" => &[
            "es2018",
            "es2019.array",
            "es2019.object",
            "es2019.string",
            "es2019.symbol",
            "es2019.intl",
        ],
        "es2020" => &[
            "es2019",
            "es2020.bigint",
            "es2020.date",
            "es2020.number",
            "es2020.promise",
            "es2020.sharedmemory",
            "es2020.string",
            "es2020.symbol.wellknown",
            "es2020.intl",
        ],
        "es2021" => &[
            "es2020",
            "es2021.intl",
            "es2021.promise",
            "es2021.string",
            "es2021.weakref",
        ],
        "es2022" => &[
            "es2021",
            "es2022.array",
            "es2022.error",
            "es2022.intl",
            "es2022.object",
            "es2022.regexp",
            "es2022.string",
        ],
        "es2023" => &["es2022", "es2023.array", "es2023.collection", "es2023.intl"],
        "es2024" => &[
            "es2023",
            "es2024.arraybuffer",
            "es2024.collection",
            "es2024.object",
            "es2024.promise",
            "es2024.regexp",
            "es2024.sharedmemory",
            "es2024.string",
        ],
        "es2025" => &[
            "es2024",
            "es2025.collection",
            "es2025.float16",
            "es2025.intl",
            "es2025.iterator",
            "es2025.promise",
            "es2025.regexp",
        ],
        "esnext" => &[
            "es2025",
            "esnext.array",
            "esnext.collection",
            "esnext.date",
            "esnext.decorators",
            "esnext.disposable",
            "esnext.error",
            "esnext.intl",
            "esnext.sharedmemory",
            "esnext.temporal",
            "esnext.typedarrays",
        ],
        "dom" => &["es2015", "es2018.asynciterable"],
        "es2016.full" => &["es2016", "dom", "scripthost", "webworker"],
        "es2017.full" => &["es2017", "dom", "scripthost", "webworker"],
        "es2018.full" => &["es2018", "dom", "scripthost", "webworker"],
        "es2019.full" => &["es2019", "dom", "scripthost", "webworker"],
        "es2020.full" => &["es2020", "dom", "scripthost", "webworker"],
        "es2021.full" => &["es2021", "dom", "scripthost", "webworker"],
        "es2022.full" => &["es2022", "dom", "scripthost", "webworker"],
        "es2023.full" => &["es2023", "dom", "scripthost", "webworker"],
        "es2024.full" => &["es2024", "dom", "scripthost", "webworker"],
        "es2025.full" => &["es2025", "dom", "scripthost", "webworker"],
        "esnext.full" => &["esnext", "dom", "scripthost", "webworker"],
        _ => &[],
    }
}

fn parse_pattern(pattern: &str) -> Pattern {
    match pattern.split_once('*') {
        Some((prefix, suffix)) => Pattern::Wildcard {
            prefix: prefix.to_string(),
            suffix: suffix.to_string(),
        },
        None => Pattern::Exact(pattern.to_string()),
    }
}

/// Strip JSONC niceties (`//` and `/* */` comments, trailing commas) that `tsconfig.json`
/// permits but `serde_json` rejects. String contents are preserved verbatim.
///
/// Scans byte-by-byte: every delimiter it cares about (`/ " \ * \n`) is ASCII, and UTF-8
/// continuation bytes are all `>= 0x80`, so multibyte characters in comments or strings
/// pass through untouched.
fn strip_jsonc(input: &str) -> String {
    // Editors (notably VS Code on Windows) save `tsconfig.json` with a UTF-8 BOM, which
    // `serde_json` rejects; `tsc` strips it first, so we do too.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                // Preserve escaped character (incl. an escaped quote) verbatim.
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                out.push(b'"');
                i += 1;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    strip_trailing_commas(&out)
}

/// Remove commas that immediately precede a closing `}`/`]` (ignoring whitespace), which
/// `tsconfig` allows but `serde_json` does not. Runs after comment stripping. `input` is
/// the byte output of [`strip_jsonc`] (guaranteed valid UTF-8 since only whole bytes were
/// copied through).
fn strip_trailing_commas(input: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut in_string = false;
    for (i, &b) in input.iter().enumerate() {
        if in_string {
            out.push(b);
            if b == b'"' && !preceded_by_odd_backslashes(input, i) {
                in_string = false;
            }
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(b'"');
            continue;
        }
        if b == b',' {
            let next = input[i + 1..]
                .iter()
                .find(|c| !c.is_ascii_whitespace())
                .copied();
            if matches!(next, Some(b'}') | Some(b']')) {
                continue;
            }
        }
        out.push(b);
    }
    String::from_utf8(out).unwrap_or_default()
}

fn preceded_by_odd_backslashes(bytes: &[u8], index: usize) -> bool {
    let mut count = 0;
    let mut j = index;
    while j > 0 && bytes[j - 1] == b'\\' {
        count += 1;
        j -= 1;
    }
    count % 2 == 1
}

/// Ordered alias bases, before extension and index probing.
fn module_path_candidates_answer(bases: &[(PathBuf, ModulePathOrigin)]) -> [u8; 32] {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let mut hash = CanonicalHasher::new(b"js-ts-module-path-candidates-v1");
    hash.sequence("bases", bases, |hash, (path, origin)| {
        hash.value(brokk_bifrost_core::path_utils::workspace_relative_slash_path(path).as_bytes());
        hash.value(match origin {
            ModulePathOrigin::Listing => b"listing",
            ModulePathOrigin::ConfigLiteral => b"literal",
        });
    });
    hash.finish()
}

/// Effective library selection, including incomplete/negative answers.
fn library_selection_answer(selection: &TypeScriptLibrarySelection) -> [u8; 32] {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let TypeScriptLibrarySelection {
        libraries,
        explicit,
        diagnostics,
    } = selection;
    let mut hash = CanonicalHasher::new(b"js-ts-library-selection-v1");
    hash.value(&[u8::from(*explicit)]);
    hash.sequence("libraries", libraries, |hash, value| {
        hash.value(value.as_bytes())
    });
    hash.sequence("diagnostics", diagnostics, |hash, value| {
        hash.value(value.as_bytes())
    });
    hash.finish()
}
#[cfg(test)]
thread_local! {
    static CONFIG_READ_COUNTS: std::cell::RefCell<Option<std::collections::HashMap<PathBuf, usize>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static AMBIENT_SCAN_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18846: shared extends observations must not multiply retained evidence")]
    fn shared_extends_evidence_is_deduplicated() {
        let temp = tempfile::tempdir().unwrap();
        // `FilesystemProject` stores the canonical root. On macOS the temp
        // root spells `/var/...` while `canonicalize` yields `/private/var/...`,
        // so every path in this test goes through the canonical root. Normalize
        // the Windows verbatim spelling exactly as `FilesystemProject` does.
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(root.join("shared.json"), "{}").unwrap();
        for dir in ["one", "two", "three"] {
            std::fs::create_dir(root.join(dir)).unwrap();
            std::fs::write(
                root.join(dir).join("tsconfig.json"),
                r#"{"extends":"../shared.json"}"#,
            )
            .unwrap();
        }
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(&root).unwrap();
        let reader = ConfigInputReader::new(&project);
        let (_, evidence) = capture_config_evidence(|| {
            for dir in ["one", "two", "three"] {
                let mut reads = HashSet::default();
                let mut budget = MAX_CONFIG_READS;
                resolve_effective(
                    &root.join(dir).join("tsconfig.json"),
                    &[],
                    &mut budget,
                    &reader,
                    &mut reads,
                )
                .unwrap();
            }
        });
        let distinct = evidence.iter().collect::<HashSet<_>>();
        assert_eq!(evidence.len(), distinct.len());
        assert_eq!(
            evidence
                .iter()
                .filter(|item| item.file.rel_path() == Path::new("shared.json")
                    && matches!(item.state, JsTsFileState::Present(_)))
                .count(),
            1
        );
        let file = ProjectFile::new(&root, "shared.json");
        let (_, conflicting) = capture_config_evidence(|| {
            forward_config_evidence(&[
                JsTsFileEvidence {
                    file: file.clone(),
                    state: JsTsFileState::Absent,
                },
                JsTsFileEvidence {
                    file,
                    state: JsTsFileState::Unavailable,
                },
            ]);
        });
        assert_eq!(conflicting.len(), 2);
    }

    #[test]
    fn capture_frames_never_hold_duplicate_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let item = JsTsFileEvidence {
            file: ProjectFile::new(&root, "shared.json"),
            state: JsTsFileState::Absent,
        };
        let (_, evidence) = capture_config_evidence(|| {
            for _ in 0..3 {
                forward_config_evidence(std::slice::from_ref(&item));
                // The frame's high-water mark stays at the distinct count.
                CONFIG_EVIDENCE.with_borrow(|stack| {
                    assert_eq!(stack.last().unwrap().items, std::slice::from_ref(&item));
                });
            }
        });
        assert_eq!(evidence, [item]);
    }

    #[test]
    #[hardwon("#18846: config existence probes must not add content reads to extends resolution")]
    fn config_probes_do_not_reread_extends_chain() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"extends":"./shared.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("shared.json"),
            r#"{"compilerOptions":{"paths":{"lib":["./src"]}}}"#,
        )
        .unwrap();
        let project = Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap(),
        );
        let resolver = AliasResolver::new_budgeted(project, &RetentionBudget::for_tests());
        let source = ProjectFile::new(root.path(), "app.ts");
        CONFIG_READ_COUNTS.with_borrow_mut(|counts| *counts = Some(Default::default()));
        resolver.candidate_bases(&source, "lib");
        let counts = CONFIG_READ_COUNTS.with_borrow_mut(|counts| counts.take().unwrap());
        // The redundant availability pass no longer re-reads either file.
        assert_eq!(
            counts.get(Path::new("tsconfig.json")),
            Some(&2),
            "{counts:?}"
        );
        assert_eq!(counts.get(Path::new("shared.json")), Some(&1), "{counts:?}");
    }

    #[test]
    #[hardwon("#18846: a failed config observation must not poison later broad receipts")]
    fn config_unavailable_does_not_poison_later_authority() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("other")).unwrap();
        std::fs::create_dir_all(root.path().join("good")).unwrap();
        std::fs::write(root.path().join("other/tsconfig.json"), [0xff, 0]).unwrap();
        std::fs::write(
            root.path().join("good/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"library":["./missing"]}}}"#,
        )
        .unwrap();
        let project = Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap(),
        );
        let file = ProjectFile::new(project.root(), "other/app.ts");
        let good = ProjectFile::new(project.root(), "good/app.ts");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let budget = RetentionBudget::for_tests();
        let resolver = AliasResolver::new_budgeted(project, &budget)
            .with_configuration_read_recorder(Arc::new(move |authority, _| {
                if let JsTsReadAuthority::CapturedFiles { files } = authority {
                    recorded.lock().unwrap().extend(files);
                }
            }));
        assert!(!resolver.nearest_config(&file).availability.is_available());
        assert!(resolver.nearest.get(&file.parent()).is_some());
        seen.lock().unwrap().clear();
        assert!(!resolver.nearest_config(&file).availability.is_available());
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|item| item.state == JsTsFileState::Unavailable)
        );
        seen.lock().unwrap().clear();
        resolver.npm_module_ownership(
            &good,
            "library",
            brokk_bifrost_core::analyzer::Language::TypeScript,
            None,
        );
        let evidence = seen.lock().unwrap();
        assert!(
            evidence.iter().any(
                |item| item.file.rel_path() == Path::new("good/tsconfig.json")
                    && matches!(item.state, JsTsFileState::Present(_))
            ),
            "{evidence:?}"
        );
        assert!(
            evidence
                .iter()
                .all(|item| item.state != JsTsFileState::Unavailable),
            "{evidence:?}"
        );
    }

    #[test]
    #[hardwon("#18846: nested memo hits must forward their original config probes")]
    fn config_evidence_forwards_cached_nearest_into_enclosing_capture() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.js"), "export {};\n").unwrap();
        let project = Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap(),
        );
        let file = ProjectFile::new(project.root(), "app.js");
        let budget = RetentionBudget::for_tests();
        let resolver = AliasResolver::new_budgeted(project, &budget);
        assert!(resolver.nearest_config(&file).value.is_none());
        assert!(resolver.nearest.get(&file.parent()).is_some());
        std::fs::write(root.path().join("tsconfig.json"), "{}").unwrap();
        let (_, captured) = capture_config_evidence(|| resolver.nearest_config(&file));
        assert!(
            captured
                .iter()
                .any(|item| item.file.rel_path() == Path::new("tsconfig.json")
                    && item.state == JsTsFileState::Absent)
        );
        let (_, isolated) = capture_config_evidence(|| {
            with_precise_config_answer(|| resolver.nearest_config(&file))
        });
        assert!(isolated.is_empty());
        let nested_file = ProjectFile::new(root.path(), "child/app.js");
        let (_, isolated_build) = capture_config_evidence(|| {
            with_precise_config_answer(|| resolver.nearest_config(&nested_file))
        });
        assert!(isolated_build.is_empty());
        let (_, built_evidence) = capture_config_evidence(|| resolver.nearest_config(&nested_file));
        assert!(built_evidence.iter().any(|item| item.file.rel_path()
            == Path::new("child/tsconfig.json")
            && item.state == JsTsFileState::Absent));
        let fresh_project = Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap(),
        );
        let ambient_resolver = AliasResolver::new_budgeted(fresh_project, &budget);
        let inventory = ambient_resolver.ambient_modules(None).unwrap();
        assert!(
            inventory
                .config_files
                .iter()
                .any(|item| item.file.rel_path() == Path::new("tsconfig.json")
                    && matches!(item.state, JsTsFileState::Present(_)))
        );
        let (_, nested) = capture_config_evidence(|| ambient_resolver.ambient_modules(None));
        assert!(
            nested
                .iter()
                .any(|item| item.file.rel_path() == Path::new("tsconfig.json")
                    && matches!(item.state, JsTsFileState::Present(_)))
        );
    }

    #[test]
    #[hardwon("#17730: compiler options could redirect an npm typed parameter to workspace code")]
    fn bare_import_proof_rejects_only_redirecting_config_options() {
        for (text, expected) in [
            (r#"{"typeRoots":["./typings"]}"#, true),
            (r#"{"typeRoots":["./node_modules/@types"]}"#, false),
            (r#"{"moduleSuffixes":[".native",""]}"#, true),
            (r#"{"moduleSuffixes":[""]}"#, false),
            (r#"{"moduleResolution":"classic"}"#, false),
            (r#"{"module":"es2015"}"#, false),
            (r#"{"noResolve":true}"#, true),
            (r#"{"preserveSymlinks":true}"#, true),
            (
                r#"{"moduleResolution":"bundler","outDir":"dist","composite":true,"types":["node"],"customConditions":["browser"],"resolveJsonModule":true}"#,
                false,
            ),
        ] {
            let options: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                config_can_redirect_bare_import(&serde_json::Value::Null, Some(&options)),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#17730: scoped DefinitelyTyped workspace and alias overrides were mistaken for registry models"
    )]
    fn scoped_definitely_typed_workspace_or_alias_refuses_external_proof() {
        assert_eq!(definitely_typed_package("express"), "@types/express");
        assert_eq!(
            definitely_typed_package("@scope/name"),
            "@types/scope__name"
        );
        for manifest in [
            r#"{"name":"@types/scope__name"}"#,
            r#"{"dependencies":{"@types/scope__name":"npm:other@1.0.0"}}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("app.ts"), "export const x = 1;").unwrap();
            std::fs::write(dir.path().join("package.json"), manifest).unwrap();
            let project =
                brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path()).unwrap();
            let file = ProjectFile::new(project.root(), "app.ts");
            let resolver = AliasResolver::new(Arc::new(project));
            assert_eq!(
                resolver.npm_module_ownership(
                    &file,
                    "@scope/name",
                    brokk_bifrost_core::analyzer::Language::TypeScript,
                    None
                ),
                NpmModuleOwnership::Unknown
            );
        }
    }

    #[test]
    #[hardwon(
        "#18073: a cancelled query kept reading and parsing every workspace TS file in the cold ambient scan"
    )]
    fn cancelled_ambient_scan_stops_and_retry_builds_complete_inventory() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        for n in 0..4 {
            std::fs::write(
                dir.path().join(format!("{n}.ts")),
                format!("declare module \"pkg{n}\" {{}}"),
            )
            .unwrap();
        }
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path()).unwrap();
        let budget = RetentionBudget::for_tests();
        let records = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::clone(&records);
        let resolver = AliasResolver::new_budgeted(Arc::new(project), &budget)
            .with_configuration_read_recorder(Arc::new(move |authority, _| {
                if matches!(authority, JsTsReadAuthority::CapturedFiles { .. }) {
                    recorded.fetch_add(1, Ordering::SeqCst);
                }
            }));
        let token = CancellationToken::new();
        let trigger = token.clone();
        let scans = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&scans);
        AMBIENT_SCAN_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                trigger.cancel();
            }))
        });
        assert!(resolver.ambient_modules(Some(&token)).is_none());
        AMBIENT_SCAN_HOOK.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(scans.load(Ordering::SeqCst), 1);
        assert!(resolver.ambient.get(&0).is_none());
        assert_eq!(records.load(Ordering::SeqCst), 0);
        let inventory = resolver.ambient_modules(None).unwrap();
        assert!(inventory.complete);
        assert_eq!(inventory.names.len(), 4);
        assert_eq!(records.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[hardwon(
        "#17730: ambient inventory receipt was reread on every field and could not be skipped across captures"
    )]
    fn ambient_inventory_records_once_per_capture_and_again_for_new_or_unknown_captures() {
        use brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.ts"), "export const x = 1;").unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path()).unwrap();
        let budget = RetentionBudget::for_tests();
        let captures = Arc::new(AtomicU64::new(1));
        let records = Arc::new(AtomicUsize::new(0));
        let capture_reader = Arc::clone(&captures);
        let record_counter = Arc::clone(&records);
        let resolver = AliasResolver::new_budgeted(Arc::new(project), &budget)
            .with_capture_identity(Arc::new(move || {
                match capture_reader.load(Ordering::SeqCst) {
                    0 => None,
                    id => Some(CaptureIdentity(id)),
                }
            }))
            .with_configuration_read_recorder(Arc::new(move |authority, paths| {
                if let JsTsReadAuthority::CapturedFiles { files } = authority {
                    assert_eq!(files.len(), 1);
                    assert!(paths.is_empty());
                    record_counter.fetch_add(1, Ordering::SeqCst);
                }
            }));
        assert!(resolver.ambient_modules(None).unwrap().complete);
        assert!(resolver.ambient_modules(None).unwrap().complete);
        assert_eq!(records.load(Ordering::SeqCst), 1);
        captures.store(2, Ordering::SeqCst);
        resolver.ambient_modules(None).unwrap();
        assert_eq!(records.load(Ordering::SeqCst), 2);
        captures.store(0, Ordering::SeqCst);
        resolver.ambient_modules(None).unwrap();
        resolver.ambient_modules(None).unwrap();
        assert_eq!(records.load(Ordering::SeqCst), 4);
        captures.store(1, Ordering::SeqCst);
        resolver.ambient_modules(None).unwrap();
        assert_eq!(records.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn workspace_package_dependency_inputs_record_once_per_capture() {
        use brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity;
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","dependencies":{"react":"^18"}}"#,
        )
        .unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(dir.path()).unwrap();
        // The recorded dependency inputs are the package index's manifest
        // paths, which an analyzer supplies from its own listing. Name that
        // listing explicitly, as the workspace-package fixtures do, so the
        // recorder observes one manifest instead of an empty inventory.
        let files =
            std::collections::BTreeSet::from([brokk_bifrost_core::analyzer::ProjectFile::new(
                project.root(),
                "package.json",
            )]);
        let packages = WorkspacePackageIndex::build_with_reads(
            &project,
            &files,
            &mut std::collections::HashSet::default(),
        );
        let budget = RetentionBudget::for_tests();
        let captures = Arc::new(AtomicU64::new(1));
        let records = Arc::new(AtomicUsize::new(0));
        let capture_reader = Arc::clone(&captures);
        let record_counter = Arc::clone(&records);
        let resolver = AliasResolver::new_budgeted(Arc::new(project), &budget)
            .with_capture_identity(Arc::new(move || {
                match capture_reader.load(Ordering::SeqCst) {
                    0 => None,
                    id => Some(CaptureIdentity(id)),
                }
            }))
            .with_configuration_read_recorder(Arc::new(move |authority, paths| {
                if let JsTsReadAuthority::CapturedFiles { files } = authority {
                    assert_eq!(files.len(), 1);
                    assert!(paths.is_empty());
                    record_counter.fetch_add(1, Ordering::SeqCst);
                }
            }));
        assert!(resolver.record_package_dependency_inputs(&packages));
        assert!(resolver.record_package_dependency_inputs(&packages));
        assert_eq!(records.load(Ordering::SeqCst), 1);
        captures.store(2, Ordering::SeqCst);
        assert!(resolver.record_package_dependency_inputs(&packages));
        assert_eq!(records.load(Ordering::SeqCst), 2);
        captures.store(0, Ordering::SeqCst);
        assert!(resolver.record_package_dependency_inputs(&packages));
        assert!(resolver.record_package_dependency_inputs(&packages));
        assert_eq!(records.load(Ordering::SeqCst), 4);
        captures.store(1, Ordering::SeqCst);
        assert!(resolver.record_package_dependency_inputs(&packages));
        assert_eq!(records.load(Ordering::SeqCst), 5);
    }

    fn entry(pattern: &str, replacements: &[&str]) -> AliasEntry {
        AliasEntry {
            pattern: parse_pattern(pattern),
            replacements: replacements.iter().map(|r| r.to_string()).collect(),
        }
    }

    #[test]
    fn longest_prefix_wins() {
        let entries = vec![
            entry("@/*", &["src/*"]),
            entry("@/components/*", &["src/ui/components/*"]),
        ];
        assert_eq!(
            best_match(&entries, "@/components/button"),
            Some(vec!["src/ui/components/button".to_string()])
        );
    }

    #[test]
    fn exact_beats_wildcard() {
        let entries = vec![entry("@/*", &["src/*"]), entry("@/env", &["env.ts"])];
        assert_eq!(
            best_match(&entries, "@/env"),
            Some(vec!["env.ts".to_string()])
        );
    }

    #[test]
    fn multiple_roots_preserved_in_order() {
        let entries = vec![entry("@/*", &["src/*", "generated/*"])];
        assert_eq!(
            best_match(&entries, "@/foo"),
            Some(vec!["src/foo".to_string(), "generated/foo".to_string()])
        );
    }

    #[test]
    fn strips_line_and_block_comments_and_trailing_commas() {
        let raw = r#"{
            // a comment
            "compilerOptions": {
                /* block */ "baseUrl": ".",
                "paths": { "@/*": ["src/*"], },
            },
        }"#;
        let value: serde_json::Value = serde_json::from_str(&strip_jsonc(raw)).unwrap();
        assert_eq!(value["compilerOptions"]["baseUrl"], ".");
    }

    #[test]
    fn preserves_non_ascii_bytes() {
        // A unicode comment must not corrupt the following string values.
        let raw = "{\n // café — ünïcode ☕\n \"paths\": { \"@/*\": [\"src/ café/*\"] }\n}";
        let value: serde_json::Value = serde_json::from_str(&strip_jsonc(raw)).unwrap();
        assert_eq!(value["paths"]["@/*"][0], "src/ café/*");
    }

    #[test]
    fn preserves_comment_like_text_inside_strings() {
        let raw = r#"{ "paths": { "@/*": ["./not//a//comment/*"] } }"#;
        let value: serde_json::Value = serde_json::from_str(&strip_jsonc(raw)).unwrap();
        assert_eq!(value["paths"]["@/*"][0], "./not//a//comment/*");
    }

    #[test]
    fn strips_leading_utf8_bom() {
        // VS Code on Windows writes a BOM; serde_json would otherwise reject it.
        let raw = "\u{feff}{ \"compilerOptions\": { \"baseUrl\": \".\" } }";
        let value: serde_json::Value = serde_json::from_str(&strip_jsonc(raw)).unwrap();
        assert_eq!(value["compilerOptions"]["baseUrl"], ".");
    }

    fn resolver_for(root: &Path) -> AliasResolver {
        AliasResolver::new(Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root)
                .expect("temporary alias-resolution root is a directory"),
        ))
    }

    #[test]
    fn workspace_package_prefers_existing_types_before_foreign_source() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let temp = tempfile::tempdir().unwrap();
        // `FilesystemProject` stores the canonical root. On macOS the temp
        // root spells `/var/...` while `canonicalize` yields
        // `/private/var/...`, so spell every fixture and `ProjectFile` path
        // through the canonical, normalized root. `normalize` also covers the
        // Windows verbatim spelling.
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"local","module":"index.js","types":"index.d.ts","exports":{".":{"default":"./index.js","types":"./index.d.ts"}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("index.js"), "export const x = 1;").unwrap();
        std::fs::write(root.join("index.d.ts"), "export declare const x: number;").unwrap();
        std::fs::write(root.join("app.ts"), "import {x} from 'local'; x;").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let resolver = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.clone(), "app.ts");
        let target = ProjectFile::new(root.clone(), "index.d.ts");
        assert_eq!(
            resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "local",
                Language::TypeScript,
                Some(&resolver)
            ),
            std::slice::from_ref(&target)
        );
        assert_eq!(
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "local",
                Language::TypeScript,
                Some(&resolver)
            ),
            JsTsModuleResolution::Resolved(vec![target])
        );
    }

    #[test]
    fn legacy_root_modes_and_substituted_fallbacks() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        for mode in ["bundler", "node10", ""] {
            for indexed in [false, true] {
                let root = tempfile::tempdir().unwrap();
                std::fs::create_dir_all(root.path().join("runtime")).unwrap();
                std::fs::write(
                    root.path().join("package.json"),
                    r#"{"name":"pkg","main":"./runtime","module":"./source"}"#,
                )
                .unwrap();
                std::fs::write(
                    root.path().join("tsconfig.json"),
                    if mode.is_empty() {
                        "{}".to_owned()
                    } else {
                        format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#)
                    },
                )
                .unwrap();
                for file in ["runtime.js", "source.ts", "app.ts"] {
                    std::fs::write(root.path().join(file), "export {};").unwrap();
                }
                if indexed {
                    std::fs::write(root.path().join("runtime/index.ts"), "export {};").unwrap();
                }
                let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
                let aliases = AliasResolver::new(project.clone());
                let source = ProjectFile::new(root.path(), "app.ts");
                let answer = resolve_js_ts_binder_module(
                    project.as_ref(),
                    &source,
                    "pkg",
                    Language::TypeScript,
                    Some(&aliases),
                );
                if mode.is_empty() {
                    assert!(
                        matches!(answer, JsTsModuleResolution::Unanalyzed(ref t) if t.competing_source.is_some()),
                        "{indexed}: {answer:?}"
                    );
                } else {
                    let expected = if mode == "bundler" {
                        "runtime.js"
                    } else if indexed {
                        "runtime/index.ts"
                    } else {
                        "source.ts"
                    };
                    assert_eq!(
                        resolve_js_ts_module_specifier(
                            project.as_ref(),
                            &source,
                            "pkg",
                            Language::TypeScript,
                            Some(&aliases)
                        ),
                        vec![ProjectFile::new(root.path(), expected)],
                        "{mode} {indexed}: {answer:?}"
                    );
                }
            }
            for literal in [false, true] {
                let root = tempfile::tempdir().unwrap();
                std::fs::write(
                    root.path().join("package.json"),
                    r#"{"name":"pkg","exports":[{"default":"./first.js"},"./fallback.ts"]}"#,
                )
                .unwrap();
                std::fs::write(
                    root.path().join("tsconfig.json"),
                    if mode.is_empty() {
                        "{}".to_owned()
                    } else {
                        format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#)
                    },
                )
                .unwrap();
                for file in ["first.ts", "fallback.ts", "app.ts"] {
                    std::fs::write(root.path().join(file), "export {};").unwrap();
                }
                if literal {
                    std::fs::write(root.path().join("first.js"), "export {};").unwrap();
                }
                let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
                let aliases = AliasResolver::new(project.clone());
                let source = ProjectFile::new(root.path(), "app.ts");
                let answer = resolve_js_ts_binder_module(
                    project.as_ref(),
                    &source,
                    "pkg",
                    Language::TypeScript,
                    Some(&aliases),
                );
                assert!(
                    matches!(answer, JsTsModuleResolution::Resolved(ref f) if f[0].rel_path() == Path::new("first.ts"))
                        || matches!(answer, JsTsModuleResolution::Unanalyzed(ref t) if t.target.rel_path() == Path::new("first.ts") && t.competing_source.is_some()),
                    "{mode} {literal}: {answer:?}"
                );
            }
        }
    }

    #[test]
    fn node10_root_fallback_without_substituted_source() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
            try_resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for (file, content) in [
            (
                "package.json",
                r#"{"name":"pkg","exports":[{"default":"./first.js"},"./fallback.ts"]}"#,
            ),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"moduleResolution":"node10"}}"#,
            ),
            ("first.js", "export {};"),
            ("fallback.ts", "export {};"),
            ("app.ts", "export {};"),
        ] {
            std::fs::write(root.path().join(file), content).unwrap();
        }
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        let expected = vec![ProjectFile::new(root.path(), "fallback.ts")];
        assert_eq!(
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "pkg",
                Language::TypeScript,
                Some(&aliases)
            ),
            JsTsModuleResolution::Resolved(expected.clone())
        );
        assert_eq!(
            resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "pkg",
                Language::TypeScript,
                Some(&aliases)
            ),
            expected
        );
        assert!(
            try_resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "pkg",
                Language::TypeScript,
                Some(&aliases)
            )
            .is_ok()
        );
    }

    #[test]
    fn mapped_legacy_bases_and_conditional_declarations() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        for mode in ["bundler", "node10", ""] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join("pkgA/runtime")).unwrap();
            std::fs::create_dir_all(root.path().join("pkgB")).unwrap();
            for (name, content) in [
                ("package.json", r##"{"imports":{"#lib":["pkgA","pkgB"]}}"##),
                ("pkgA/package.json", r#"{"name":"pkgA","main":"./runtime"}"#),
                ("pkgB/package.json", r#"{"name":"pkgB","main":"./source"}"#),
                ("pkgA/runtime.js", "export {};"),
                ("pkgA/runtime/index.ts", "export {};"),
                ("pkgB/source.ts", "export {};"),
                ("app.ts", "export {};"),
            ] {
                std::fs::write(root.path().join(name), content).unwrap();
            }
            std::fs::write(
                root.path().join("tsconfig.json"),
                if mode.is_empty() {
                    "{}".to_owned()
                } else {
                    format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#)
                },
            )
            .unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "#lib",
                Language::TypeScript,
                Some(&aliases),
            );
            if mode.is_empty() {
                assert!(
                    matches!(answer, JsTsModuleResolution::Unanalyzed(ref t) if t.competing_source.is_some()),
                    "{answer:?}"
                );
            } else {
                let expected = if mode == "bundler" {
                    "pkgA/runtime.js"
                } else {
                    "pkgA/runtime/index.ts"
                };
                assert_eq!(
                    answer,
                    JsTsModuleResolution::Resolved(vec![ProjectFile::new(root.path(), expected)]),
                    "{mode}"
                );
            }
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"pkg","exports":{".":{"import":"./runtime.js","types":"./api.d.ts"}}}"#,
        )
        .unwrap();
        for file in ["runtime.js", "api.d.ts", "app.ts"] {
            std::fs::write(root.path().join(file), "export {};").unwrap();
        }
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &ProjectFile::new(root.path(), "app.ts"),
            "pkg",
            Language::TypeScript,
            Some(&aliases),
        );
        assert_eq!(
            answer,
            JsTsModuleResolution::Resolved(vec![ProjectFile::new(root.path(), "api.d.ts")])
        );
    }

    #[test]
    fn repeated_foreign_map_targets_resolve_once() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
            try_resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        for mode in ["bundler", "node10", ""] {
            for target in [
                r##"{"import":"./one.js","default":"./one.js"}"##,
                r##"["./one.js","./one.js"]"##,
                r##"["./one.js","./two.js"]"##,
            ] {
                let root = tempfile::tempdir().unwrap();
                std::fs::write(
                    root.path().join("tsconfig.json"),
                    if mode.is_empty() {
                        "{}".to_owned()
                    } else {
                        format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#)
                    },
                )
                .unwrap();
                std::fs::write(
                    root.path().join("package.json"),
                    format!(r##"{{"imports":{{"#lib":{target}}}}}"##),
                )
                .unwrap();
                for file in ["one.js", "two.js", "app.ts"] {
                    std::fs::write(root.path().join(file), "export {};").unwrap();
                }
                let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
                let aliases = AliasResolver::new(project.clone());
                let source = ProjectFile::new(root.path(), "app.ts");
                let expected = vec![ProjectFile::new(root.path(), "one.js")];
                assert_eq!(
                    resolve_js_ts_binder_module(
                        project.as_ref(),
                        &source,
                        "#lib",
                        Language::TypeScript,
                        Some(&aliases)
                    ),
                    JsTsModuleResolution::Resolved(expected.clone()),
                    "{mode}: {target}"
                );
                assert_eq!(
                    resolve_js_ts_module_specifier(
                        project.as_ref(),
                        &source,
                        "#lib",
                        Language::TypeScript,
                        Some(&aliases)
                    ),
                    expected,
                    "{mode}: {target}"
                );
                assert!(
                    try_resolve_js_ts_module_specifier(
                        project.as_ref(),
                        &source,
                        "#lib",
                        Language::TypeScript,
                        Some(&aliases)
                    )
                    .is_ok(),
                    "{mode}: {target}"
                );
            }
        }
    }

    #[test]
    fn package_file_precedes_index_and_runtime_substitutions_follow_mode() {
        use crate::imports::resolve_js_ts_module_specifier;
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        for mode in ["bundler", "node10"] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join("pkg/widget")).unwrap();
            std::fs::write(
                root.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#),
            )
            .unwrap();
            std::fs::write(
                root.path().join("pkg/package.json"),
                r#"{"name":"pkg","main":"./widget"}"#,
            )
            .unwrap();
            for name in [
                "pkg/widget.js",
                "pkg/widget/index.ts",
                "a.ts",
                "b.js",
                "c.jsx",
            ] {
                std::fs::write(root.path().join(name), "export {}; ").unwrap();
            }
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "main.ts");
            let resolve = |specifier, language| {
                resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    specifier,
                    language,
                    Some(&aliases),
                )
            };
            if mode == "bundler" {
                assert_eq!(
                    resolve("pkg", Language::TypeScript),
                    vec![ProjectFile::new(root.path(), "pkg/widget.js")]
                );
            }
            for (specifier, expected) in [
                ("./a.jsx", "a.ts"),
                ("./b.jsx", "b.js"),
                ("./c.js", "c.jsx"),
            ] {
                assert_eq!(
                    resolve(specifier, Language::TypeScript),
                    vec![ProjectFile::new(root.path(), expected)],
                    "{mode} {specifier}"
                );
            }
            assert!(resolve("./c.js", Language::JavaScript).is_empty());
            std::fs::write(root.path().join("pkg/widget.ts"), "export {}; ").unwrap();
            let updated = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let updated_aliases = AliasResolver::new(updated.clone());
            assert_eq!(
                resolve_js_ts_module_specifier(
                    updated.as_ref(),
                    &source,
                    "pkg",
                    Language::TypeScript,
                    Some(&updated_aliases)
                ),
                vec![ProjectFile::new(root.path(), "pkg/widget.ts")]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn node10_skips_refused_javascript_target_in_types_pass() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("first.js"), "export {}; ").unwrap();
        symlink(
            outside.path().join("first.js"),
            root.path().join("first.js"),
        )
        .unwrap();
        std::fs::write(root.path().join("second.ts"), "export {}; ").unwrap();
        std::fs::write(root.path().join("tsconfig.json"), r#"{"compilerOptions":{"moduleResolution":"node10","paths":{"@m":["first.js","second.ts"]}}}"#).unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "main.ts");
        let expected = vec![ProjectFile::new(root.path(), "second.ts")];
        assert_eq!(
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "@m",
                Language::TypeScript,
                Some(&aliases)
            ),
            JsTsModuleResolution::Resolved(expected.clone())
        );
        assert_eq!(
            resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "@m",
                Language::TypeScript,
                Some(&aliases)
            ),
            expected
        );
    }

    #[test]
    #[hardwon("#20012: moduleResolution changes cross-base module precedence")]
    fn module_resolution_modes_select_or_refuse_competing_targets() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
            try_resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for dir in ["first", "second", "both"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        for name in [
            "first/widget.js",
            "second/widget.ts",
            "both.js",
            "both/index.ts",
        ] {
            std::fs::write(root.path().join(name), "export {};\n").unwrap();
        }
        for (setting, expected) in [
            (r#""moduleResolution":"node""#, Some("second/widget.ts")),
            (r#""moduleResolution":"node10""#, Some("second/widget.ts")),
            (r#""moduleResolution":"bundler""#, Some("first/widget.js")),
            (r#""moduleResolution":"node16""#, Some("first/widget.js")),
            (r#""moduleResolution":"nodenext""#, Some("first/widget.js")),
            (r#""module":"commonjs""#, None),
            ("", None),
        ] {
            let comma = if setting.is_empty() { "" } else { "," };
            std::fs::write(root.path().join("tsconfig.json"), format!(r#"{{"compilerOptions":{{"paths":{{"@widget":["first/widget","second/widget"]}}{comma}{setting}}}}}"#)).unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "main.ts");
            let binder = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "@widget",
                Language::TypeScript,
                Some(&aliases),
            );
            let graph = resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "@widget",
                Language::TypeScript,
                Some(&aliases),
            );
            if let Some(path) = expected {
                let target = vec![ProjectFile::new(root.path(), path)];
                assert_eq!(
                    binder,
                    JsTsModuleResolution::Resolved(target.clone()),
                    "{setting}"
                );
                assert_eq!(graph, target, "{setting}");
                let both = if setting.contains("node10") || setting.contains("\"node\"") {
                    "both/index.ts"
                } else {
                    "both.js"
                };
                assert_eq!(
                    resolve_js_ts_module_specifier(
                        project.as_ref(),
                        &source,
                        "./both",
                        Language::TypeScript,
                        Some(&aliases)
                    ),
                    vec![ProjectFile::new(root.path(), both)],
                    "{setting}"
                );
            } else {
                assert!(
                    matches!(binder, JsTsModuleResolution::Unanalyzed(ref target) if target.competing_source.is_some()),
                    "{setting}: {binder:?}"
                );
                assert!(graph.is_empty());
                assert!(
                    try_resolve_js_ts_module_specifier(
                        project.as_ref(),
                        &source,
                        "@widget",
                        Language::TypeScript,
                        Some(&aliases)
                    )
                    .is_err()
                );
                assert!(
                    resolve_js_ts_module_specifier(
                        project.as_ref(),
                        &source,
                        "./both",
                        Language::TypeScript,
                        Some(&aliases)
                    )
                    .is_empty()
                );
            }
        }
    }

    #[test]
    #[hardwon("#20012: dotted basenames and file targets lost cross-language precedence")]
    fn dotted_basename_and_files_precede_directory_indexes() {
        use crate::imports::resolve_js_ts_module_specifier;
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for dir in ["type_dir", "js_dir"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        for name in [
            "app.component.js",
            "app.component.ts",
            "type_dir.js",
            "type_dir/index.ts",
            "js_dir.ts",
            "js_dir/index.js",
            "only.cjs",
            "only.mjs",
        ] {
            std::fs::write(root.path().join(name), "export {};\n").unwrap();
        }
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "main.ts");
        let resolve = |specifier, language| {
            resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                specifier,
                language,
                Some(&aliases),
            )
        };
        assert_eq!(
            resolve("./app.component", Language::TypeScript),
            vec![ProjectFile::new(root.path(), "app.component.ts")]
        );
        assert_eq!(
            resolve("./app.component", Language::JavaScript),
            vec![ProjectFile::new(root.path(), "app.component.js")]
        );
        assert_eq!(
            resolve("./type_dir", Language::TypeScript),
            vec![ProjectFile::new(root.path(), "type_dir.js")]
        );
        assert_eq!(
            resolve("./js_dir", Language::JavaScript),
            vec![ProjectFile::new(root.path(), "js_dir.ts")]
        );
        assert!(resolve("./only", Language::JavaScript).is_empty());
        assert_eq!(
            resolve("./only.cjs", Language::JavaScript),
            vec![ProjectFile::new(root.path(), "only.cjs")]
        );
        assert_eq!(
            resolve("./only.mjs", Language::JavaScript),
            vec![ProjectFile::new(root.path(), "only.mjs")]
        );
    }

    #[test]
    #[hardwon("#20012: cross-language module probes must follow per-base precedence")]
    fn cross_language_siblings_and_runtime_extensions() {
        use crate::imports::resolve_js_ts_module_specifier;
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for (name, text) in [
            ("item.js", "export const x = 1;"),
            ("item.ts", "export const x = 1;"),
            ("item.d.ts", "export declare const x: number;"),
            ("only.cjs", "module.exports = {};"),
            ("mapped.mts", "export {};"),
            ("mapped.cts", "export {};"),
        ] {
            std::fs::write(root.path().join(name), text).unwrap();
        }
        let project = FilesystemProject::new(root.path()).unwrap();
        let source = ProjectFile::new(root.path(), "main.ts");
        let resolve = |specifier, language| {
            resolve_js_ts_module_specifier(&project, &source, specifier, language, None)
        };
        assert_eq!(
            resolve("./item", Language::JavaScript),
            vec![ProjectFile::new(root.path(), "item.js")]
        );
        assert_eq!(
            resolve("./item", Language::TypeScript),
            vec![ProjectFile::new(root.path(), "item.ts")]
        );
        assert!(resolve("./only", Language::JavaScript).is_empty());
        assert_eq!(
            resolve("./only.cjs", Language::JavaScript),
            vec![ProjectFile::new(root.path(), "only.cjs")]
        );
        assert_eq!(
            resolve("./mapped.mjs", Language::TypeScript),
            vec![ProjectFile::new(root.path(), "mapped.mts")]
        );
        assert_eq!(
            resolve("./mapped.cjs", Language::TypeScript),
            vec![ProjectFile::new(root.path(), "mapped.cts")]
        );
        std::fs::remove_file(root.path().join("item.ts")).unwrap();
        let refreshed = FilesystemProject::new(root.path()).unwrap();
        assert_eq!(
            resolve_js_ts_module_specifier(
                &refreshed,
                &source,
                "./item",
                Language::TypeScript,
                None
            ),
            vec![ProjectFile::new(root.path(), "item.d.ts")]
        );
    }

    #[test]
    #[hardwon("#20012: ordered cross-language alias resolution skipped the earlier target")]
    fn ordered_cross_language_alias_and_extension_precedence() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("first")).unwrap();
        std::fs::create_dir_all(root.join("second")).unwrap();
        std::fs::write(root.join("first/widget.js"), "export const x = 1;").unwrap();
        std::fs::write(root.join("second/widget.ts"), "export const x = 2;").unwrap();
        for option in ["", ",\"allowJs\":true", ",\"allowJs\":false"] {
            std::fs::write(root.join("tsconfig.json"), format!(r#"{{"compilerOptions":{{"moduleResolution":"bundler","paths":{{"@widget":["first/widget","second/widget"]}}{option}}}}}"#)).unwrap();
            let project = Arc::new(FilesystemProject::new(root).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root, "main.ts");
            let expected = vec![ProjectFile::new(root, "first/widget.js")];
            assert_eq!(
                resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    "@widget",
                    Language::TypeScript,
                    Some(&aliases)
                ),
                expected
            );
            assert_eq!(
                resolve_js_ts_binder_module(
                    project.as_ref(),
                    &source,
                    "@widget",
                    Language::TypeScript,
                    Some(&aliases)
                ),
                JsTsModuleResolution::Resolved(expected)
            );
        }
        std::fs::write(
            root.join("first/widget.d.ts"),
            "export declare const x: number;",
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root, "main.ts");
        assert_eq!(
            resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "@widget",
                Language::TypeScript,
                Some(&aliases)
            ),
            vec![ProjectFile::new(root, "first/widget.d.ts")]
        );
    }

    #[test]
    fn package_map_explicit_foreign_target_is_not_a_dotted_basename() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for name in ["first.vue", "first.vue.ts", "fallback.ts"] {
            std::fs::write(root.path().join(name), "export {};\n").unwrap();
        }
        for (manifest, specifier) in [
            (
                r##"{"imports":{"#lib":["./first.vue","./fallback.ts"]}}"##,
                "#lib",
            ),
            (
                r##"{"name":"pkg","exports":{"./part":["./first.vue","./fallback.ts"]}}"##,
                "pkg/part",
            ),
            (
                r##"{"name":"pkg","exports":{".":["./first.vue","./fallback.ts"]}}"##,
                "pkg",
            ),
        ] {
            std::fs::write(root.path().join("package.json"), manifest).unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                specifier,
                Language::TypeScript,
                Some(&aliases),
            );
            assert!(
                matches!(&answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == Path::new("first.vue") && target.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new("fallback.ts"))),
                "{specifier}: {answer:?}"
            );
            assert!(
                resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&aliases)
                )
                .is_empty()
            );
        }
        std::fs::remove_file(root.path().join("first.vue")).unwrap();
        for field in ["main", "module"] {
            std::fs::write(
                root.path().join("package.json"),
                format!(r#"{{"name":"pkg","{field}":"./first.vue"}}"#),
            )
            .unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            assert_eq!(
                resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    "pkg",
                    Language::TypeScript,
                    Some(&aliases)
                ),
                vec![ProjectFile::new(root.path(), "first.vue.ts")]
            );
        }
    }

    #[test]
    fn audit_resolution_preserves_assets_competitors_and_boundaries() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
            try_resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("first.vue", "asset"),
            ("first.css", "asset"),
            ("first.js", "export {};"),
            ("second.js", "export {};"),
            ("fallback.js", "export {};"),
            ("app.component.ts", "export {};"),
        ] {
            std::fs::write(root.path().join(name), content).unwrap();
        }
        for mode in ["bundler", "node10", "unset"] {
            let options = if mode == "unset" {
                "{}".to_owned()
            } else {
                format!(r#"{{"moduleResolution":"{mode}"}}"#)
            };
            std::fs::write(
                root.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{options}}}"#),
            )
            .unwrap();
            for (target, asset) in [("first.vue", false), ("first.css", true)] {
                std::fs::write(root.path().join("package.json"), format!(r##"{{"name":"pkg","imports":{{"#lib":"./{target}"}},"exports":{{"./x":"./{target}"}}}}"##)).unwrap();
                let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
                let aliases = AliasResolver::new(project.clone());
                let source = ProjectFile::new(root.path(), "app.ts");
                for specifier in ["#lib", "pkg/x"] {
                    let answer = resolve_js_ts_binder_module(
                        project.as_ref(),
                        &source,
                        specifier,
                        Language::TypeScript,
                        Some(&aliases),
                    );
                    if asset {
                        assert!(
                            matches!(&answer, JsTsModuleResolution::Resolved(files) if files[0].rel_path() == Path::new(target)),
                            "{mode} {answer:?}"
                        );
                    } else {
                        assert!(
                            matches!(&answer, JsTsModuleResolution::Unanalyzed(item) if item.target.rel_path() == Path::new(target) && item.competing_source.is_none()),
                            "{mode} {answer:?}"
                        );
                    }
                    assert!(
                        resolve_js_ts_module_specifier(
                            project.as_ref(),
                            &source,
                            specifier,
                            Language::TypeScript,
                            Some(&aliases)
                        )
                        .is_empty()
                    );
                }
            }
        }
        std::fs::write(root.path().join("tsconfig.json"), r#"{"compilerOptions":{"moduleResolution":"node10","paths":{"@w":["first.vue","second"]}}}"#).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r##"{"name":"pkg","imports":{"#lib":["./first.vue","./fallback.js"]}}"##,
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        for (specifier, expected) in [("@w", "second.js"), ("#lib", "fallback.js")] {
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                specifier,
                Language::TypeScript,
                Some(&aliases),
            );
            assert!(
                matches!(&answer, JsTsModuleResolution::Unanalyzed(item) if item.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new(expected))),
                "{specifier} {answer:?}"
            );
        }
        assert!(
            resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "../../outside",
                Language::TypeScript,
                Some(&aliases)
            )
            .is_empty()
        );
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"moduleResolution":"classic"}}"#,
        )
        .unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        assert!(matches!(
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "./first.js",
                Language::TypeScript,
                Some(&aliases)
            ),
            JsTsModuleResolution::InventoryUnavailable
        ));
        assert!(
            try_resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "./first.js",
                Language::TypeScript,
                Some(&aliases)
            )
            .is_err()
        );
    }

    #[test]
    fn audit_package_order_and_indirect_classic_resolution() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for name in ["first.js", "second.vue", "first.vue", "app.component.ts"] {
            std::fs::write(root.path().join(name), "export {};\n").unwrap();
        }
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        for (manifest, expected_first) in [
            (
                r#"{"name":"pkg","exports":{".":["./first.js","./second.vue"]}}"#,
                true,
            ),
            (
                r#"{"name":"pkg","exports":{".":"./first.vue"},"main":"./app.component"}"#,
                false,
            ),
        ] {
            std::fs::write(root.path().join("package.json"), manifest).unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "pkg",
                Language::TypeScript,
                Some(&aliases),
            );
            if expected_first {
                assert!(
                    matches!(&answer, JsTsModuleResolution::Resolved(files) if files[0].rel_path() == Path::new("first.js")),
                    "{answer:?}"
                );
            } else {
                assert!(
                    matches!(&answer, JsTsModuleResolution::Unanalyzed(item) if item.target.rel_path() == Path::new("first.vue") && item.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new("app.component.ts"))),
                    "{answer:?}"
                );
            }
        }
        std::fs::write(root.path().join("package.json"), r#"{"name":"pkg","exports":{".":{"default":"./first.vue","types":"./app.component.ts"}}}"#).unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "pkg",
            Language::TypeScript,
            Some(&aliases),
        );
        assert!(
            matches!(&answer, JsTsModuleResolution::Resolved(files) if files[0].rel_path() == Path::new("app.component.ts")),
            "{answer:?}"
        );
        std::fs::write(root.path().join("tsconfig.json"), r#"{"compilerOptions":{"module":"amd","paths":{"@w":["first.js","app.component.ts"]}}}"#).unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "@w",
            Language::TypeScript,
            Some(&aliases),
        );
        assert!(
            !matches!(answer, JsTsModuleResolution::Resolved(_)),
            "{answer:?}"
        );
        std::fs::write(root.path().join("tsconfig.json"), r#"{"compilerOptions":{"paths":{"@mixed":["first.js","second.vue","app.component.ts"]}}}"#).unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "@mixed",
            Language::TypeScript,
            Some(&aliases),
        );
        assert!(
            matches!(answer, JsTsModuleResolution::InventoryUnavailable),
            "{answer:?}"
        );
        assert!(
            crate::imports::resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "@mixed",
                Language::TypeScript,
                Some(&aliases)
            )
            .is_empty()
        );
        assert!(
            crate::imports::try_resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "@mixed",
                Language::TypeScript,
                Some(&aliases)
            )
            .is_err()
        );
    }

    #[test]
    fn node10_filters_earlier_package_targets_by_probe_pass() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        for name in ["entry.js", "entry.ts", "entry.vue", "other.js"] {
            std::fs::write(root.path().join(name), "export {};\n").unwrap();
        }
        for (mode, first, expected) in [
            ("node10", "entry.js", "entry.ts"),
            ("node10", "entry.vue", "entry.vue"),
            ("bundler", "entry.js", "entry.ts"),
            ("node10", "other.js", "entry.ts"),
            ("bundler", "other.js", "other.js"),
        ] {
            std::fs::write(
                root.path().join("package.json"),
                format!(r##"{{"imports":{{"#lib":["./{first}","./entry.ts"]}}}}"##),
            )
            .unwrap();
            std::fs::write(
                root.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#),
            )
            .unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "#lib",
                Language::TypeScript,
                Some(&aliases),
            );
            if first == "entry.vue" || (first == "other.js" && mode == "bundler") {
                assert!(
                    matches!(&answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == Path::new(expected) && target.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new("entry.ts"))),
                    "{answer:?}"
                );
            } else {
                assert!(
                    matches!(&answer, JsTsModuleResolution::Resolved(files) if files.len() == 1 && files[0].rel_path() == Path::new(expected)),
                    "{mode}: {answer:?}"
                );
                assert_eq!(
                    resolve_js_ts_module_specifier(
                        project.as_ref(),
                        &source,
                        "#lib",
                        Language::TypeScript,
                        Some(&aliases)
                    ),
                    vec![ProjectFile::new(root.path(), expected)]
                );
            }
        }
    }

    #[test]
    fn same_package_base_occurrences_keep_their_target_kinds() {
        use crate::imports::resolve_js_ts_module_specifier;
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("packages/pkg")).unwrap();
        std::fs::write(
            root.path().join("packages/pkg/package.json"),
            r#"{"name":"pkg","main":"./widget.prod"}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("packages/pkg/widget.prod.ts"),
            "export {};\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        for (targets, expected) in [
            (r##"["pkg","./packages/pkg/widget.prod"]"##, true),
            (r##"["./packages/pkg/widget.prod","pkg"]"##, true),
            (r##"["./packages/pkg/widget.prod"]"##, false),
        ] {
            std::fs::write(
                root.path().join("package.json"),
                format!(r##"{{"imports":{{"#lib":{targets}}}}}"##),
            )
            .unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            let result = resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "#lib",
                Language::TypeScript,
                Some(&aliases),
            );
            if expected {
                assert_eq!(
                    result,
                    vec![ProjectFile::new(root.path(), "packages/pkg/widget.prod.ts")]
                );
            } else {
                assert!(result.is_empty(), "{result:?}");
            }
        }
        for manifest in [
            r#"{"name":"pkg","exports":"./widget.prod","main":"./widget.prod"}"#,
            r#"{"name":"pkg","exports":{".":{"types":"./widget.prod"}}}"#,
        ] {
            std::fs::write(root.path().join("packages/pkg/package.json"), manifest).unwrap();
            let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
            let aliases = AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            assert!(
                resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    "pkg",
                    Language::TypeScript,
                    Some(&aliases)
                )
                .is_empty(),
                "{manifest}"
            );
        }
    }

    #[test]
    fn package_import_alias_preserves_nested_package_target_kind() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("pkg")).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r##"{"imports":{"#lib":"pkg"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.path().join("pkg/package.json"),
            r#"{"name":"pkg","exports":"./first.vue"}"#,
        )
        .unwrap();
        std::fs::write(root.path().join("pkg/first.vue"), "export {};\n").unwrap();
        std::fs::write(root.path().join("pkg/first.vue.ts"), "export {};\n").unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "#lib",
            Language::TypeScript,
            Some(&aliases),
        );
        assert!(
            matches!(answer, JsTsModuleResolution::Unanalyzed(ref target) if target.target.rel_path() == Path::new("pkg/first.vue")),
            "{answer:?}"
        );
    }

    #[test]
    #[hardwon("#18928: an earlier foreign package-map target was hidden by a later source")]
    fn package_map_foreign_fallback_is_incomplete() {
        use crate::imports::{
            JsTsModuleResolution, resolve_js_ts_binder_module, resolve_js_ts_module_specifier,
        };
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(root.join("package.json"), r##"{"name":"local","imports":{"#lib":["./first.mjs","./fallback.ts"]},"exports":{"./feature":["./first.mjs","./fallback.ts"]}}"##).unwrap();
        std::fs::write(root.join("first.mjs"), "export const x = 1;").unwrap();
        std::fs::write(root.join("fallback.ts"), "export const x = 1;").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let resolver = AliasResolver::new(project.clone()).with_configuration_read_recorder(
            Arc::new(move |authority, _| recorded.lock().unwrap().push(authority)),
        );
        let source = ProjectFile::new(root.clone(), "app.ts");
        for specifier in ["#lib", "local/feature"] {
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                specifier,
                Language::TypeScript,
                Some(&resolver),
            );
            let JsTsModuleResolution::Unanalyzed(target) = answer else {
                panic!("expected incomplete, got {answer:?}");
            };
            assert_eq!(target.target.rel_path(), Path::new("first.mjs"));
            assert_eq!(
                target.competing_source.unwrap().rel_path(),
                Path::new("fallback.ts")
            );
            assert_eq!(
                resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&resolver)
                ),
                Vec::<ProjectFile>::new()
            );
        }
        assert!(calls.lock().unwrap().iter().any(|a| matches!(a, JsTsReadAuthority::ModulePathObservation { file, kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::File, .. } if file.rel_path() == Path::new("first.mjs"))));
        std::fs::remove_file(root.join("first.mjs")).unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let resolver = AliasResolver::new(project.clone()).with_configuration_read_recorder(
            Arc::new(move |authority, _| recorded.lock().unwrap().push(authority)),
        );
        assert_eq!(
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "#lib",
                Language::TypeScript,
                Some(&resolver)
            ),
            JsTsModuleResolution::Resolved(vec![ProjectFile::new(root.clone(), "fallback.ts")])
        );
        assert!(calls.lock().unwrap().iter().any(|a| matches!(a, JsTsReadAuthority::ModulePathObservation { file, kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Absent, .. } if file.rel_path() == Path::new("first.mjs"))));
    }

    #[test]
    #[hardwon(
        "#21769: a root fallback array nested under a condition let a later source hide an earlier foreign target"
    )]
    fn nested_conditional_root_fallback_competes_only_within_its_array() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(root.join("first.mjs"), "export const x = 1;").unwrap();
        std::fs::write(root.join("fallback.ts"), "export const x = 1;").unwrap();
        let source = ProjectFile::new(root.clone(), "app.ts");
        let resolve = |manifest: &str| {
            std::fs::write(root.join("package.json"), manifest).unwrap();
            let project = Arc::new(FilesystemProject::new(&root).unwrap());
            let aliases = AliasResolver::new(project.clone());
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "local",
                Language::TypeScript,
                Some(&aliases),
            )
        };
        // Condition keys are written in alphabetical order, which is also the
        // order the manifest reader visits them.
        let hidden = [
            r#"{"name":"local","exports":{".":{"import":["./first.mjs","./fallback.ts"]}}}"#,
            r#"{"name":"local","exports":{"import":["./first.mjs","./fallback.ts"]}}"#,
            r#"{"name":"local","exports":{".":{"node":{"import":["./first.mjs","./fallback.ts"]}}}}"#,
            r#"{"name":"local","exports":[{"import":["./first.mjs","./fallback.ts"]},"./late.ts"]}"#,
            // The array occurrence of `fallback.ts` is visited first at the best
            // rank, so it is the one selected.
            r#"{"name":"local","exports":{"browser":["./first.mjs","./fallback.ts"],"default":"./fallback.ts"}}"#,
            // A dropped occurrence of `first.mjs` still precedes the selected
            // `fallback.ts` in the `import` array.
            r#"{"name":"local","exports":{"browser":"./first.mjs","import":["./first.mjs","./fallback.ts"],"require":"./fallback.ts"}}"#,
        ]
        .into_iter()
        .map(|manifest| (manifest, resolve(manifest)))
        .filter(|(_, answer)| !matches!(answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == Path::new("first.mjs") && target.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new("fallback.ts"))))
        .collect::<Vec<_>>();
        assert!(hidden.is_empty(), "{hidden:#?}");
        let competing = [
            // `first.mjs` is first in a different condition's array, so it does
            // not precede `fallback.ts` even though its position there is lower.
            r#"{"name":"local","exports":{".":{"import":["./missing.ts","./fallback.ts"],"require":["./first.mjs","./other.ts"]}}}"#,
            r#"{"name":"local","exports":{"import":["./fallback.ts","./first.mjs"],"require":["./first.mjs","./fallback.ts"]}}"#,
            // The selected occurrence of `fallback.ts` is outside the array: a
            // better rank (`source`) or an earlier visit at the same rank
            // (`default`) drops the array occurrence.
            r#"{"name":"local","exports":{".":{"import":["./first.mjs","./fallback.ts"],"source":"./fallback.ts"}}}"#,
            r#"{"name":"local","exports":{"default":"./fallback.ts","import":["./first.mjs","./fallback.ts"]}}"#,
            r#"{"name":"local","exports":{"browser":"./first.mjs","default":"./fallback.ts","import":["./first.mjs","./fallback.ts"]}}"#,
        ]
        .into_iter()
        .map(|manifest| (manifest, resolve(manifest)))
        .filter(|(_, answer)| {
            answer
                != &JsTsModuleResolution::Resolved(vec![ProjectFile::new(
                    root.clone(),
                    "fallback.ts",
                )])
        })
        .collect::<Vec<_>>();
        assert!(competing.is_empty(), "{competing:#?}");
    }

    #[test]
    #[hardwon(
        "#21769: a set-aside foreign package hit reported fallback competition before a later source won"
    )]
    fn deferred_foreign_package_hit_competes_only_when_it_wins() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        for name in ["first.mjs", "second.mjs", "fallback.ts"] {
            std::fs::write(root.join(name), "export const x = 1;").unwrap();
        }
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"local","exports":{"browser":[{"types":"./first.mjs"},"./second.mjs"],"default":"./fallback.ts"}}"#,
        )
        .unwrap();
        let source = ProjectFile::new(root.clone(), "app.ts");
        let resolve = |mode: &str| {
            std::fs::write(
                root.join("tsconfig.json"),
                if mode.is_empty() {
                    "{}".to_owned()
                } else {
                    format!(r#"{{"compilerOptions":{{"moduleResolution":"{mode}"}}}}"#)
                },
            )
            .unwrap();
            let project = Arc::new(FilesystemProject::new(&root).unwrap());
            let aliases = AliasResolver::new(project.clone());
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "local",
                Language::TypeScript,
                Some(&aliases),
            )
        };
        let modes = ["bundler", "", "nodenext", "node10"];
        // `second.mjs` is set aside and the later source wins, so the earlier
        // `first.mjs` in its array does not compete.
        let wrong = modes
            .into_iter()
            .map(|mode| (mode, resolve(mode)))
            .filter(|(_, answer)| {
                answer
                    != &JsTsModuleResolution::Resolved(vec![ProjectFile::new(
                        root.clone(),
                        "fallback.ts",
                    )])
            })
            .collect::<Vec<_>>();
        assert!(wrong.is_empty(), "{wrong:#?}");
        // Without the source, `second.mjs` wins and `first.mjs` precedes it.
        std::fs::remove_file(root.join("fallback.ts")).unwrap();
        let wrong = modes
            .into_iter()
            .map(|mode| (mode, resolve(mode)))
            .filter(|(_, answer)| !matches!(answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == Path::new("first.mjs") && target.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new("second.mjs"))))
            .collect::<Vec<_>>();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    #[hardwon(
        "#21769: an earlier fallback that substituted to the selected file hid a distinct earlier alternative"
    )]
    fn self_matching_earlier_fallback_does_not_hide_a_distinct_one() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        // `./entry.mjs` names no file of its own; TypeScript substitutes the
        // selected `entry.mts` for it.
        std::fs::write(root.join("entry.mts"), "export const x = 1;").unwrap();
        std::fs::write(root.join("other.mjs"), "export const x = 1;").unwrap();
        let source = ProjectFile::new(root.clone(), "app.ts");
        let manifests = [
            r#"{"name":"local","exports":{"import":[{"types":"./entry.mjs"},{"types":"./other.mjs"},"./entry.mts"]}}"#,
            r#"{"name":"local","exports":[{"types":"./entry.mjs"},{"types":"./other.mjs"},"./entry.mts"]}"#,
        ];
        let resolve = |manifest: &str| {
            std::fs::write(root.join("package.json"), manifest).unwrap();
            let project = Arc::new(FilesystemProject::new(&root).unwrap());
            let aliases = AliasResolver::new(project.clone());
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "local",
                Language::TypeScript,
                Some(&aliases),
            )
        };
        let hidden = manifests
            .into_iter()
            .map(|manifest| (manifest, resolve(manifest)))
            .filter(|(_, answer)| !matches!(answer, JsTsModuleResolution::Unanalyzed(target) if target.target.rel_path() == Path::new("other.mjs") && target.competing_source.as_ref().is_some_and(|file| file.rel_path() == Path::new("entry.mts"))))
            .collect::<Vec<_>>();
        assert!(hidden.is_empty(), "{hidden:#?}");
        std::fs::remove_file(root.join("other.mjs")).unwrap();
        let wrong = manifests
            .into_iter()
            .map(|manifest| (manifest, resolve(manifest)))
            .filter(|(_, answer)| {
                answer
                    != &JsTsModuleResolution::Resolved(vec![ProjectFile::new(
                        root.clone(),
                        "entry.mts",
                    )])
            })
            .collect::<Vec<_>>();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn single_foreign_package_target_is_not_self_competing() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::write(
            root.join("package.json"),
            r##"{"imports":{"#lib":"./first.mjs"}}"##,
        )
        .unwrap();
        std::fs::write(root.join("first.mjs"), "export const x = 1;").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let resolver = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root, "app.ts");
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "#lib",
            Language::TypeScript,
            Some(&resolver),
        );
        assert!(
            matches!(answer, JsTsModuleResolution::Unanalyzed(ref target) if target.competing_source.is_none())
                || matches!(answer, JsTsModuleResolution::Resolved(ref targets) if targets.len() == 1 && targets[0].rel_path() == Path::new("first.mjs")),
            "{answer:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#19743: later refused package targets masked the selected exact target")]
    fn package_map_stops_after_first_exact_target() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("unused.vue"), "outside").unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r##"{"name":"local","imports":{"#widget":["./Widget.vue","./unused.vue"]}}"##,
        )
        .unwrap();
        std::fs::write(root.path().join("Widget.vue"), "widget").unwrap();
        std::fs::write(root.path().join("app.ts"), "export {};").unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let link = root.path().join("unused.vue");
        let outside_file = outside.path().join("unused.vue");
        let aliases = AliasResolver::new(project.clone()).with_configuration_read_recorder(
            Arc::new(move |authority, _| {
                if matches!(
                    authority,
                    JsTsReadAuthority::ModulePathObservation { .. }
                        | JsTsReadAuthority::UnresolvedModulePaths { .. }
                ) && !link.exists()
                {
                    symlink(&outside_file, &link).unwrap();
                }
                recorded.lock().unwrap().push(authority)
            }),
        );
        let source = ProjectFile::new(root.path(), "app.ts");
        let answer = resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "#widget",
            Language::TypeScript,
            Some(&aliases),
        );
        assert!(
            matches!(answer, JsTsModuleResolution::Unanalyzed(ref t) if t.target.rel_path() == Path::new("Widget.vue")),
            "{answer:?}"
        );
        assert!(!calls.lock().unwrap().iter().any(|a| matches!(a, JsTsReadAuthority::ModulePathObservation { file, .. } if file.rel_path() == Path::new("unused.vue"))));
    }

    #[test]
    #[hardwon(
        "#19743: earlier unsupported package targets and extensionless exact targets were skipped"
    )]
    fn package_map_unsupported_and_extensionless_targets() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("package.json"), r##"{"name":"local","imports":{"#widget":["./Widget.vue","./fallback.ts"],"#sole":"./Widget.vue","#entry":"./entry"}}"##).unwrap();
        for name in ["Widget.vue", "fallback.ts", "entry"] {
            std::fs::write(root.path().join(name), "export const x = 1;").unwrap();
        }
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        for (specifier, target) in [
            ("#widget", "Widget.vue"),
            ("#sole", "Widget.vue"),
            ("#entry", "entry"),
        ] {
            let answer = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                specifier,
                Language::TypeScript,
                Some(&aliases),
            );
            let JsTsModuleResolution::Unanalyzed(found) = answer else {
                panic!("{specifier}: {answer:?}")
            };
            assert_eq!(found.target.rel_path(), Path::new(target));
        }
    }

    #[test]
    #[hardwon("#19474: extensionless files were reported unresolved rather than unanalyzed")]
    fn extensionless_relative_preserves_source_and_directory_precedence() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir(root.join("pkg")).unwrap();
        for name in ["entry", "foo", "foo.ts", "pkg/index.ts"] {
            std::fs::write(root.join(name), "export const x = 1;").unwrap();
        }
        let project = FilesystemProject::new(&root).unwrap();
        let source = ProjectFile::new(root.clone(), "app.ts");
        let resolve =
            |s| resolve_js_ts_binder_module(&project, &source, s, Language::TypeScript, None);
        assert!(
            matches!(resolve("./entry"), JsTsModuleResolution::Unanalyzed(t) if t.target.rel_path() == Path::new("entry"))
        );
        for (s, target) in [("./foo", "foo.ts"), ("./pkg", "pkg/index.ts")] {
            assert_eq!(
                resolve(s),
                JsTsModuleResolution::Resolved(vec![ProjectFile::new(root.clone(), target)])
            );
        }
    }

    #[test]
    #[hardwon("#18928: package map redesign changed bare barriers and condition ranking")]
    fn package_map_preserves_bare_barrier_and_condition_rank() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use brokk_bifrost_core::analyzer::{Language, project::FilesystemProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir(root.join("pkg")).unwrap();
        std::fs::write(
            root.join("pkg/package.json"),
            r#"{"name":"pkg","exports":{"./feature":"./feature.ts"}}"#,
        )
        .unwrap();
        std::fs::write(root.join("package.json"), r##"{"name":"local","imports":{"#barrier":["pkg","./fallback.ts"],"#rank":{"source":["./missing.ts",{"default":"./dist.ts"}],"custom":"./src.ts"}}}"##).unwrap();
        for path in ["fallback.ts", "dist.ts", "src.ts"] {
            std::fs::write(root.join(path), "export const x = 1;").unwrap();
        }
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let resolver = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.clone(), "app.ts");
        let resolve = |specifier| {
            resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                specifier,
                Language::TypeScript,
                Some(&resolver),
            )
        };
        assert_eq!(resolve("#barrier"), JsTsModuleResolution::External);
        assert_eq!(
            resolve("#rank"),
            JsTsModuleResolution::Resolved(vec![ProjectFile::new(root.clone(), "src.ts")])
        );
    }

    #[test]
    fn refused_local_probe_cannot_certify_external_npm_ownership() {
        use brokk_bifrost_core::analyzer::{
            Language,
            project::{FilesystemProject, Project, ProjectSourceSnapshot},
            project_reads::WorkspacePathKind,
        };
        use std::{collections::BTreeSet, io};
        struct Refused(FilesystemProject);
        impl Project for Refused {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                if path == Path::new("express.ts") {
                    (None, WorkspacePathKind::Refused)
                } else {
                    self.0.lookup_literal(path)
                }
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> io::Result<Option<ProjectSourceSnapshot>> {
                self.0.read_source_snapshot_limited(file, max)
            }
        }
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"."}}"#,
        )
        .unwrap();
        std::fs::write(temp.path().join("express.tsx"), "export const x = 1;").unwrap();
        let project = Arc::new(Refused(FilesystemProject::new(temp.path()).unwrap()));
        let source = ProjectFile::new(temp.path(), "app.ts");
        let resolver = AliasResolver::new(project);
        assert_eq!(
            resolver.npm_module_ownership(&source, "express", Language::TypeScript, None),
            NpmModuleOwnership::Unknown
        );
    }

    #[test]
    fn root_fallback_origins_change_answers_without_changing_bases() {
        use crate::imports::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use crate::workspace_packages::WorkspacePackageIndex;
        use brokk_bifrost_core::analyzer::{
            Language,
            project::{FilesystemProject, Project},
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("first.mjs"), "export const x = 1;").unwrap();
        std::fs::write(root.join("fallback.ts"), "export const x = 1;").unwrap();
        let source = ProjectFile::new(&root, "app.ts");
        let mut answers = Vec::new();
        for (root_export, competing) in [
            (
                r#"{"browser":"./first.mjs","default":"./fallback.ts"}"#,
                false,
            ),
            (r#"["./first.mjs","./fallback.ts"]"#, true),
        ] {
            std::fs::write(
                root.join("package.json"),
                format!(r#"{{"name":"p","exports":{{".":{root_export}}}}}"#),
            )
            .unwrap();
            let project = Arc::new(FilesystemProject::new(&root).unwrap());
            let files = project.all_files().unwrap();
            let index = WorkspacePackageIndex::build_with_reads(
                project.as_ref(),
                &files,
                &mut Default::default(),
            );
            let bases = index.bases(&source, "p");
            let resolver = AliasResolver::new(project.clone());
            let result = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "p",
                Language::TypeScript,
                Some(&resolver),
            );
            assert_eq!(
                matches!(result, JsTsModuleResolution::Unanalyzed(_)),
                competing,
                "{result:?}"
            );
            answers.push((index.answer(), bases));
        }
        assert_eq!(answers[0].1, answers[1].1);
        assert_ne!(answers[0].0, answers[1].0);
        std::fs::write(root.join("index.js"), "export const x = 1;").unwrap();
        std::fs::write(root.join("index.d.ts"), "export declare const x: number;").unwrap();
        for exports in [
            r#"{".":[{"default":"./index.js","types":"./index.d.ts"}]}"#,
            r#"{".":[]}"#,
        ] {
            std::fs::write(root.join("package.json"), format!(r#"{{"name":"p","exports":{exports},"main":"./index.js","module":"./index.d.ts"}}"#)).unwrap();
            let project = Arc::new(FilesystemProject::new(&root).unwrap());
            let resolver = AliasResolver::new(project.clone());
            let result = resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "p",
                Language::TypeScript,
                Some(&resolver),
            );
            assert!(
                matches!(result, JsTsModuleResolution::Resolved(_)),
                "{exports}: {result:?}"
            );
        }
    }

    #[test]
    fn import_routing_defects_do_not_poison_library_selection() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let source = ProjectFile::new(root, "app.ts");
        for (options, expected) in [
            (
                r#"{"moduleResolution":"classic","lib":["es5"]}"#,
                ImportConfigState::Malformed,
            ),
            (
                r#"{"moduleResolution":"bogus","lib":["es5"]}"#,
                ImportConfigState::Malformed,
            ),
            (
                r#"{"moduleResolution":42,"lib":["es5"]}"#,
                ImportConfigState::Malformed,
            ),
            (
                r#"{"paths":{"@x":"./x"},"lib":["es5"]}"#,
                ImportConfigState::Malformed,
            ),
            (
                r#"{"baseUrl":42,"lib":["es5"]}"#,
                ImportConfigState::Malformed,
            ),
            (
                r#"{"moduleResolution":"bundler","lib":["es5"]}"#,
                ImportConfigState::Complete,
            ),
        ] {
            std::fs::write(
                root.join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{options}}}"#),
            )
            .unwrap();
            let resolver = resolver_for(root);
            let selection = resolver.effective_library_selection(&source);
            assert!(selection.is_complete(), "{options}: {selection:?}");
            assert_eq!(selection.libraries(), &["es5"]);
            assert_eq!(resolver.import_config_state(&source), expected, "{options}");
            if expected == ImportConfigState::Malformed {
                assert_eq!(
                    resolver.npm_module_ownership(
                        &source,
                        "express",
                        brokk_bifrost_core::analyzer::Language::TypeScript,
                        None
                    ),
                    NpmModuleOwnership::Unknown,
                    "{options}"
                );
            }
        }
        std::fs::write(
            root.join("base.json"),
            r#"{"compilerOptions":{"moduleResolution":"classic","lib":["es5"]}}"#,
        )
        .unwrap();
        std::fs::write(root.join("tsconfig.json"), r#"{"extends":"./base.json"}"#).unwrap();
        let inherited = resolver_for(root);
        assert_eq!(
            inherited.import_config_state(&source),
            ImportConfigState::Malformed
        );
        assert_eq!(
            inherited.effective_library_selection(&source).libraries(),
            &["es5"]
        );
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"./base.json","compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        let resolver = resolver_for(root);
        assert_eq!(
            resolver.import_config_state(&source),
            ImportConfigState::Complete
        );
        assert_eq!(
            resolver.effective_library_selection(&source).libraries(),
            &["es5"]
        );
        assert_eq!(
            resolver.npm_module_ownership(
                &source,
                "express",
                brokk_bifrost_core::analyzer::Language::TypeScript,
                None
            ),
            NpmModuleOwnership::External
        );
    }

    #[test]
    #[hardwon(
        "#21941: a missing external tsconfig package was treated as a malformed import-routing config"
    )]
    fn missing_external_extends_is_not_malformed_for_import_routing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let source = ProjectFile::new(root, "app.ts");
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"@sindresorhus/tsconfig"}"#,
        )
        .unwrap();
        let resolver = resolver_for(root);
        assert_eq!(
            resolver.import_config_state(&source),
            ImportConfigState::Complete
        );
        assert!(!resolver.effective_library_selection(&source).is_complete());
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"./missing.json"}"#,
        )
        .unwrap();
        let resolver = resolver_for(root);
        assert_eq!(
            resolver.import_config_state(&source),
            ImportConfigState::Malformed
        );
    }

    #[test]
    fn routing_proof_uses_effective_child_overrides() {
        use brokk_bifrost_core::analyzer::Language;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join("app.ts"), "export const x = 1;").unwrap();
        let source = ProjectFile::new(root, "app.ts");
        for (parent, child, redirecting) in [
            (
                "{}",
                r#"{"module":"ESNext","moduleResolution":"bundler"}"#,
                false,
            ),
            (
                r#"{"module":"ESNext"}"#,
                r#"{"moduleResolution":"bundler"}"#,
                false,
            ),
            (r#"{"module":"ESNext"}"#, "{}", true),
            (r#"{"paths":{"@x":"./x"}}"#, r#"{"paths":{}}"#, false),
            (r#"{"paths":{"@x":"./x"}}"#, "{}", true),
            (r#"{"baseUrl":42}"#, r#"{"baseUrl":"."}"#, false),
            (r#"{"baseUrl":42}"#, "{}", true),
        ] {
            std::fs::write(
                root.join("base.json"),
                format!(r#"{{"compilerOptions":{parent}}}"#),
            )
            .unwrap();
            std::fs::write(
                root.join("tsconfig.json"),
                format!(r#"{{"extends":"./base.json","compilerOptions":{child}}}"#),
            )
            .unwrap();
            let resolver = resolver_for(root);
            let inventory = resolver.ambient_modules(None).unwrap();
            assert!(inventory.complete);
            assert_eq!(
                inventory.config_redirecting, redirecting,
                "parent={parent} child={child}"
            );
            if !redirecting && child.contains("ESNext") {
                assert_eq!(
                    resolver.npm_module_ownership(&source, "express", Language::TypeScript, None),
                    NpmModuleOwnership::External
                );
            }
        }
    }

    fn deliver_in(root: &Path) -> ProjectFile {
        ProjectFile::new(root.to_path_buf(), PathBuf::from("src/app/deliver.ts"))
    }

    /// An out-of-root config whose alias maps *back into* the repo (`repo/src/*`). If
    /// `extends` wrongly followed it, `candidate_bases` would return a non-empty in-root
    /// base — so an empty result proves the out-of-root file was never read (not merely
    /// that its target landed outside root and got dropped by the later strip_prefix).
    const OUT_OF_ROOT_CONFIG: &str =
        r#"{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["repo/src/*"] } } }"#;

    #[test]
    fn extends_relative_traversal_out_of_root_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("repo");
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        // The escaping target sits beside the repo, reachable only via `../`.
        std::fs::write(base.path().join("secret.json"), OUT_OF_ROOT_CONFIG).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "extends": "../secret.json" }"#,
        )
        .unwrap();

        let bases = resolver_for(&root).candidate_bases(&deliver_in(&root), "@/lib/validate");
        assert!(
            bases.is_empty(),
            "extends must not escape the repo root via `../`, got {bases:?}"
        );
    }

    #[test]
    fn extends_absolute_path_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("repo");
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        let outside = base.path().join("secret.json");
        std::fs::write(&outside, OUT_OF_ROOT_CONFIG).unwrap();
        let config = format!(
            r#"{{ "extends": {} }}"#,
            serde_json::json!(outside.to_string_lossy())
        );
        std::fs::write(root.join("tsconfig.json"), config).unwrap();

        let bases = resolver_for(&root).candidate_bases(&deliver_in(&root), "@/lib/validate");
        assert!(
            bases.is_empty(),
            "absolute `extends` paths must be refused, got {bases:?}"
        );
    }

    #[test]
    fn oversized_config_is_skipped() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        let mut huge = String::from(
            r#"{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["src/*"] } }, "_pad": ""#,
        );
        huge.push_str(&"x".repeat((MAX_CONFIG_BYTES as usize) + 1));
        huge.push_str("\" }");
        std::fs::write(root.join("tsconfig.json"), huge).unwrap();

        let bases = resolver_for(root).candidate_bases(&deliver_in(root), "@/lib/validate");
        assert!(
            bases.is_empty(),
            "a config larger than the cap must be skipped, got {bases:?}"
        );
    }

    #[test]
    fn explicit_lib_wins_and_is_canonical() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "target": "ES2020", "lib": ["ES2015", "DOM"] } }"#,
        )
        .unwrap();
        let selection = resolver_for(root).effective_library_selection(&deliver_in(root));
        assert!(selection.is_complete(), "{selection:?}");
        assert!(selection.is_explicit());
        assert_eq!(selection.libraries(), ["dom", "es2015"]);
    }

    #[test]
    fn target_default_includes_dom_and_target_library() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "target": "ES2020" } }"#,
        )
        .unwrap();
        let selection = resolver_for(root).effective_library_selection(&deliver_in(root));
        assert!(selection.is_complete(), "{selection:?}");
        assert!(!selection.is_explicit());
        assert_eq!(
            selection.libraries(),
            ["dom", "dom.iterable", "es2020", "scripthost"]
        );
    }

    #[test]
    fn inherited_lib_is_used_and_malformed_lib_is_incomplete() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(
            root.join("base.json"),
            r#"{ "compilerOptions": { "lib": ["ES5", "DOM"] } }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "extends": "./base.json" }"#,
        )
        .unwrap();
        let resolver = resolver_for(root);
        let inherited = resolver.effective_library_selection(&deliver_in(root));
        assert_eq!(inherited.libraries(), ["dom", "es5"]);
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "lib": ["not-a-pinned-library"] } }"#,
        )
        .unwrap();
        let malformed = resolver.effective_library_selection(&deliver_in(root));
        assert!(!malformed.is_complete());
        assert!(malformed.libraries().is_empty());
    }

    #[test]
    #[hardwon("f2a0318baa11: malformed library and extends config was treated as complete")]
    fn malformed_shapes_and_missing_config_fail_closed() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let source = deliver_in(root);
        let resolver = resolver_for(root);
        let missing = resolver.effective_library_selection(&source);
        assert!(!missing.is_complete());
        std::fs::write(root.join("tsconfig.json"), r#"{"compilerOptions": []}"#).unwrap();
        let malformed_options = resolver_for(root).effective_library_selection(&source);
        assert!(!malformed_options.is_complete());
        assert!(
            malformed_options
                .diagnostics()
                .iter()
                .any(|d| d.contains("compilerOptions"))
        );
        std::fs::write(
            root.join("base.json"),
            r#"{"compilerOptions":{"lib":["es5"]}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":["./base.json",42]}"#,
        )
        .unwrap();
        let malformed_extends = resolver_for(root).effective_library_selection(&source);
        assert!(!malformed_extends.is_complete());
        assert!(canonical_library_name("es2015.full").is_none());
        assert!(canonical_library_name("esnext.iterator").is_none());
    }

    #[test]
    #[hardwon("f2a0318baa11: a config outside the project root supplied library facts")]
    fn config_outside_root_is_not_eligible_for_library_selection() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"lib":["dom"]}}"#,
        )
        .unwrap();
        let selection = effective_library_selection_for_config(
            &outside.path().join("tsconfig.json"),
            root.path(),
        );
        assert!(!selection.is_complete());
    }

    #[test]
    #[hardwon("f2a0318baa11: aggregate TypeScript libraries activated unrelated DOM facts")]
    fn aggregate_activation_closure_keeps_es_core_without_dom() {
        let es2015 = typescript_library_activation_closure(&["es2015".to_owned()]);
        assert!(es2015.contains(&"es5".to_owned()));
        assert!(es2015.contains(&"es2015.core".to_owned()));
        assert!(!es2015.contains(&"dom".to_owned()));
        let es2020 = typescript_library_activation_closure(&["es2020".to_owned()]);
        assert!(es2020.contains(&"es2019".to_owned()));
        assert!(es2020.contains(&"es2020.promise".to_owned()));
        assert!(!es2020.contains(&"dom".to_owned()));
    }
    #[test]
    fn jsonc_library_defaults_and_aliases_cross_the_reader_boundary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src/app")).unwrap();
        for (options, expected, explicit) in [
            (r#"{}"#, "es5", false),
            (r#"{"target":"ES6"}"#, "es2015", false),
            (r#"{"lib":["es6",],}"#, "es2015", true),
        ] {
            std::fs::write(
                dir.path().join("tsconfig.json"),
                format!(r#"{{"compilerOptions":{options}}}"#),
            )
            .unwrap();
            let selection =
                resolver_for(dir.path()).effective_library_selection(&deliver_in(dir.path()));
            assert!(selection.is_complete(), "{selection:?}");
            assert_eq!(selection.is_explicit(), explicit);
            assert!(
                selection.libraries().contains(&expected.to_owned()),
                "{selection:?}"
            );
            assert!(
                !selection.libraries().contains(&"es2016".to_owned()),
                "{selection:?}"
            );
        }
    }

    #[test]
    fn alias_candidates_keep_fallback_order_and_child_base_url() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(root.join("base.json"), r#"{"compilerOptions":{"baseUrl":"old","paths":{"@lib":["../../outside/lib","lib"],"@/*":["first/*"],"@/*.ts":["second/*"]}}}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"./base.json","compilerOptions":{"baseUrl":"new"}}"#,
        )
        .unwrap();
        let resolver = resolver_for(root);
        assert_eq!(
            resolver.candidate_bases(&deliver_in(root), "@lib"),
            [PathBuf::from("new/lib"), PathBuf::from("new/@lib")]
        );
        assert_eq!(
            resolver.candidate_bases(&deliver_in(root), "@/file.ts"),
            [
                PathBuf::from("new/first/file.ts"),
                PathBuf::from("new/@/file.ts")
            ]
        );
    }

    #[test]
    #[hardwon("#18300: a later alias fallback failed to record earlier missing paths")]
    fn successful_alias_fallback_records_earlier_probes() {
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        use std::sync::Mutex;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().normalize();
        std::fs::create_dir_all(root.join("actual")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["missing/*","actual/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("actual/value.ts"), "export const value = 1;").unwrap();
        std::fs::write(root.join("peer.tsx"), "export const peer = 1;").unwrap();
        std::fs::write(root.join("main.ts"), "import {value} from '@/value';").unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let receipts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&receipts);
        let resolver = AliasResolver::new(project.clone()).with_configuration_read_recorder(
            Arc::new(move |authority, _| {
                if let JsTsReadAuthority::UnresolvedModulePaths { paths, .. } = authority {
                    sink.lock().unwrap().extend(paths);
                }
            }),
        );
        let source = ProjectFile::new(root.clone(), "main.ts");
        let files = crate::imports::resolve_js_ts_module_specifier(
            project.as_ref(),
            &source,
            "@/value",
            Language::TypeScript,
            Some(&resolver),
        );
        assert_eq!(files.len(), 1);
        assert!(
            receipts
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.rel_path() == Path::new("missing/value.ts"))
        );
        receipts.lock().unwrap().clear();
        let result = crate::imports::resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "@/value",
            Language::TypeScript,
            Some(&resolver),
        );
        assert!(matches!(
            result,
            crate::imports::JsTsModuleResolution::Resolved(_)
        ));
        assert!(
            receipts
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.rel_path() == Path::new("missing/value.ts"))
        );
        receipts.lock().unwrap().clear();
        let files = crate::imports::resolve_js_ts_module_specifier(
            project.as_ref(),
            &source,
            "./peer.js",
            Language::TypeScript,
            Some(&resolver),
        );
        assert_eq!(files, [ProjectFile::new(root.clone(), "peer.tsx")]);
        assert!(
            receipts
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.rel_path() == Path::new("peer.ts"))
        );
        receipts.lock().unwrap().clear();
        let result = crate::imports::resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "./peer.js",
            Language::TypeScript,
            Some(&resolver),
        );
        assert!(matches!(
            result,
            crate::imports::JsTsModuleResolution::Resolved(_)
        ));
        assert!(
            receipts
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.rel_path() == Path::new("peer.ts"))
        );
    }

    #[test]
    fn extends_chain_accepts_exact_depth_limit() {
        let temp = tempfile::tempdir().unwrap();
        // The project canonicalizes its root, so the config path must be
        // spelled under that root to count as a workspace file.
        let dir = temp.path().canonicalize().unwrap().normalize();
        for depth in [15, 16, 17] {
            for index in 0..=depth {
                let config = if index == depth {
                    serde_json::json!({"compilerOptions":{"lib":["es2015"]}})
                } else {
                    serde_json::json!({"extends":format!("./{}.json",index+1)})
                };
                std::fs::write(dir.join(format!("{index}.json")), config.to_string()).unwrap();
            }
            let selection = effective_library_selection_for_config(&dir.join("0.json"), &dir);
            assert_eq!(
                selection.is_complete(),
                depth <= 16,
                "depth {depth}: {selection:?}"
            );
            if depth <= 16 {
                assert_eq!(selection.libraries(), ["es2015"]);
            }
        }
    }

    struct TreeProject {
        root: PathBuf,
        host: brokk_bifrost_core::analyzer::tree_identity::HostExternalContext,
        files: std::collections::BTreeMap<PathBuf, String>,
    }

    impl Project for TreeProject {
        fn root(&self) -> &Path {
            &self.root
        }
        fn host_external_context(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
            Some(&self.host)
        }
        fn analyzer_languages(
            &self,
        ) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::Language> {
            Default::default()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            Ok(self
                .files
                .keys()
                .map(|path| ProjectFile::new(&self.root, path))
                .collect())
        }
        fn analyzable_files(
            &self,
            _: brokk_bifrost_core::analyzer::Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.all_files()
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.files
                .contains_key(path)
                .then(|| ProjectFile::new(&self.root, path))
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
            if self
                .files
                .get(path)
                .is_some_and(|source| source == "<test-refused>")
            {
                return (None, WorkspacePathKind::Refused);
            }
            let file = self.file_by_rel_path(path);
            let kind = if file.is_some() {
                WorkspacePathKind::File
            } else {
                WorkspacePathKind::Absent
            };
            (file, kind)
        }
        fn read_source_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
        {
            let source = self
                .files
                .get(file.rel_path())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
            Ok((source.len() <= max).then(|| {
                brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot::disk(source.clone())
            }))
        }
    }

    type PackageWaveGate = Arc<(Mutex<(bool, bool)>, std::sync::Condvar)>;

    struct FaultProject {
        inner: TreeProject,
        counter: brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter,
        fail: std::sync::atomic::AtomicBool,
        failure_path: PathBuf,
        gate: Option<PackageWaveGate>,
    }

    impl Project for FaultProject {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn host_external_context(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
            self.inner.host_external_context()
        }
        fn analyzer_languages(
            &self,
        ) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: brokk_bifrost_core::analyzer::Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn all_files_with_omissions(
            &self,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
        {
            Ok(
                brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                    Arc::new(self.all_files()?),
                    Arc::new(Vec::new()),
                ),
            )
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            self.inner.lookup_literal(path)
        }
        fn selected_failure_counter(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::configuration::SelectedFailureCounter> {
            Some(&self.counter)
        }
        fn read_source_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
        {
            let failing = file.rel_path() == self.failure_path
                && self.fail.swap(false, std::sync::atomic::Ordering::SeqCst);
            if failing {
                self.counter.bump();
                if let Some(gate) = &self.gate {
                    let (lock, wake) = &**gate;
                    let mut state = lock.lock().unwrap();
                    state.0 = true;
                    wake.notify_all();
                    while !state.1 {
                        state = wake.wait(state).unwrap();
                    }
                }
                let error = brokk_bifrost_core::analyzer::store_error::StoreError::new(
                    "selected config failed",
                );
                brokk_bifrost_core::analyzer::configuration::observe_selected_store_failure(&error);
                return Err(std::io::Error::other(error));
            }
            self.inner.read_source_snapshot_limited(file, max)
        }
    }

    #[test]
    #[hardwon("#18442: successful reprobe laundered a failed ambient fill")]
    fn failed_fill_is_not_laundered_by_reprobe() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let project = Arc::new(FaultProject {
            inner: TreeProject {
                root: root.clone(),
                host: Default::default(),
                files: [(
                    PathBuf::from("tsconfig.json"),
                    r#"{"compilerOptions":{"paths":{"@/*":["src/*"]}}}"#.to_owned(),
                )]
                .into_iter()
                .collect(),
            },
            counter: Default::default(),
            fail: std::sync::atomic::AtomicBool::new(true),
            failure_path: PathBuf::from("tsconfig.json"),
            gate: None,
        });
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let resolver = AliasResolver::new_budgeted(project.clone(), &budget);
        assert!(
            !resolver
                .ambient_modules(None)
                .expect("ambient modules")
                .complete
        );
        assert!(
            resolver
                .ambient_modules(None)
                .expect("ambient modules")
                .complete
        );
    }

    #[test]
    #[hardwon("#18442: unresolved-probe receipt re-resolved after a failed package fill")]
    fn unresolved_probes_use_failed_package_selection() {
        use brokk_bifrost_core::analyzer::Language;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let project = Arc::new(FaultProject {
            inner: TreeProject {
                root: root.clone(),
                host: Default::default(),
                files: [
                    ("package.json", r#"{"name":"p","main":"src/index.ts"}"#),
                    ("src/app.ts", ""),
                    ("src/index.ts", "export const value = 1;"),
                ]
                .into_iter()
                .map(|(path, text)| (PathBuf::from(path), text.to_owned()))
                .collect(),
            },
            counter: Default::default(),
            fail: std::sync::atomic::AtomicBool::new(true),
            failure_path: PathBuf::from("package.json"),
            gate: None,
        });
        let captures = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&captures);
        let resolver = AliasResolver::new_budgeted(
            project.clone(),
            &RetentionBudget::for_test_capacity(1024 * 1024),
        )
        .with_configuration_read_recorder(Arc::new(move |authority, _| {
            if let JsTsReadAuthority::UnresolvedModulePaths { paths, .. } = authority {
                captured.lock().unwrap().push(paths);
            }
        }));
        let source = ProjectFile::new(&root, "src/app.ts");
        let resolve = || {
            crate::imports::resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "p",
                Language::TypeScript,
                Some(&resolver),
            )
        };
        assert!(resolve().is_empty());
        assert_eq!(*captures.lock().unwrap(), vec![Vec::<ProjectFile>::new()]);
        assert_eq!(resolve(), vec![ProjectFile::new(&root, "src/index.ts")]);
    }

    #[test]
    #[hardwon("#18442: wave replay must taint fills opened after the original failure")]
    fn package_wave_replays_failure_to_both_waiters() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new((Mutex::new((false, false)), std::sync::Condvar::new()));
        let project = Arc::new(FaultProject {
            inner: TreeProject {
                root: dir.path().to_path_buf(),
                host: Default::default(),
                files: [(
                    PathBuf::from("package.json"),
                    r#"{"name":"p","main":"src/index.ts"}"#.to_owned(),
                )]
                .into_iter()
                .collect(),
            },
            counter: Default::default(),
            fail: std::sync::atomic::AtomicBool::new(true),
            failure_path: PathBuf::from("package.json"),
            gate: Some(gate.clone()),
        });
        let resolver = Arc::new(AliasResolver::new_budgeted(
            project.clone(),
            &RetentionBudget::for_test_capacity(1024 * 1024),
        ));
        std::thread::scope(|scope| {
            let run = || {
                let outer =
                    brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin(
                        Some(&project.counter),
                    );
                let (_, tainted) = resolver.workspace_packages();
                let (retain, observed) = outer.finish();
                assert!(tainted);
                assert!(!retain);
                assert!(observed.is_some());
            };
            let first = scope.spawn(run);
            let (lock, wake) = &*gate;
            let mut state = lock.lock().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !state.0 {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    state.1 = true;
                    wake.notify_all();
                    drop(state);
                    panic!("injected package read was never reached");
                }
                state = wake.wait_timeout(state, remaining).unwrap().0;
            }
            drop(state);
            let counter = &project.counter;
            let second = scope.spawn(move || {
                let fill = brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin_parallel(Some(counter));
                run();
                assert!(!fill.finish(), "a fill joining an already failed wave must not retain");
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while resolver
                .packages_wave
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(|wave| wave.strong_count() < 2)
            {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::yield_now();
            }
            let mut state = lock.lock().unwrap();
            state.1 = true;
            wake.notify_all();
            drop(state);
            first.join().unwrap();
            second.join().unwrap();
        });
        assert!(!resolver.workspace_packages().1);
    }

    #[test]
    fn tree_workspace_config_manifest_and_module_use_project_contents() {
        use brokk_bifrost_core::analyzer::Language;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("synthetic");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"lib":["dom"]}}"#,
        )
        .unwrap();
        let project = Arc::new(TreeProject {
            root: root.clone(),
            host: Default::default(),
            files: [
                (
                    "tsconfig.json",
                    r#"{"extends":"./base.json","compilerOptions":{"paths":{"@/*":["src/*"]}}}"#,
                ),
                ("base.json", r#"{"compilerOptions":{"lib":["es2015"]}}"#),
                (
                    "package.json",
                    r#"{"name":"workspace-pkg","main":"src/target.ts"}"#,
                ),
                ("src/target.ts", "export const target = 1;"),
            ]
            .into_iter()
            .map(|(path, text)| (PathBuf::from(path), text.to_owned()))
            .collect(),
        });
        let resolver = AliasResolver::new(project.clone());
        let source = ProjectFile::new(&root, "src/app.ts");
        assert_eq!(
            resolver.effective_library_selection(&source).libraries(),
            ["es2015"]
        );
        assert_eq!(
            resolver.workspace_package_bases(&source, "workspace-pkg"),
            [PathBuf::from("src/target.ts")]
        );
        assert_eq!(
            crate::imports::resolve_js_ts_module_specifier(
                project.as_ref(),
                &source,
                "./target",
                Language::TypeScript,
                Some(&resolver)
            ),
            [ProjectFile::new(&root, "src/target.ts")]
        );
    }

    #[test]
    fn tree_extends_uses_only_explicit_host_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("synthetic");
        let host = dir.path().join("host");
        for base in [&root, &host] {
            std::fs::create_dir_all(base.join("node_modules/preset")).unwrap();
        }
        std::fs::write(
            root.join("node_modules/preset/tsconfig.json"),
            r#"{"compilerOptions":{"lib":["dom"]}}"#,
        )
        .unwrap();
        std::fs::write(
            host.join("node_modules/preset/tsconfig.json"),
            r#"{"compilerOptions":{"lib":["es2015"]}}"#,
        )
        .unwrap();
        let mut project = TreeProject {
            root: root.clone(),
            host: Default::default(),
            files: [(
                PathBuf::from("tsconfig.json"),
                r#"{"extends":"preset/tsconfig.json"}"#.to_owned(),
            )]
            .into_iter()
            .collect(),
        };
        let source = ProjectFile::new(&root, "src/app.ts");
        let resolver = AliasResolver::new(Arc::new(project));
        assert!(!resolver.effective_library_selection(&source).is_complete());
        project = TreeProject {
            root: root.clone(),
            host: brokk_bifrost_core::analyzer::tree_identity::HostExternalContext {
                host_root: Some(host),
                ..Default::default()
            },
            files: [(
                PathBuf::from("tsconfig.json"),
                r#"{"extends":"preset/tsconfig.json"}"#.to_owned(),
            )]
            .into_iter()
            .collect(),
        };
        let resolver = AliasResolver::new(Arc::new(project));
        assert_eq!(
            resolver.effective_library_selection(&source).libraries(),
            ["es2015"]
        );
        assert!(resolver.library_selection_fact_answer(&source).is_none());
    }

    #[test]
    #[hardwon("#20900: host config reads remain usable while workspace refusals dominate")]
    fn host_extends_is_usable_but_workspace_refusal_wins() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        let host = dir.path().join("host");
        std::fs::create_dir_all(host.join("node_modules/@tsconfig/base")).unwrap();
        std::fs::write(
            host.join("node_modules/@tsconfig/base/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();
        let source = ProjectFile::new(&root, "src/main.ts");
        for refused in [false, true] {
            let config = if refused {
                r#"{"extends":["@tsconfig/base/tsconfig.json","./blocked.json"]}"#
            } else {
                r#"{"extends":"@tsconfig/base/tsconfig.json"}"#
            };
            let project = TreeProject {
                root: root.clone(),
                host: brokk_bifrost_core::analyzer::tree_identity::HostExternalContext {
                    host_root: Some(host.clone()),
                    ..Default::default()
                },
                files: [
                    (PathBuf::from("tsconfig.json"), config.to_owned()),
                    (PathBuf::from("blocked.json"), "<test-refused>".to_owned()),
                ]
                .into_iter()
                .collect(),
            };
            let resolver = AliasResolver::new(Arc::new(project));
            for _ in 0..8 {
                assert_eq!(
                    resolver.try_candidate_bases(&source, "@/target").is_err(),
                    refused
                );
                assert!(
                    resolver
                        .candidate_bases_fact_answer(&source, "@/target")
                        .is_none()
                );
            }
        }
    }

    #[test]
    #[hardwon("#20900: config target scans stop when cancelled")]
    fn directory_link_config_scan_stops_mid_scan() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("main.ts"), "export {};").unwrap();
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(temp.path()).unwrap();
        let calls = AtomicUsize::new(0);
        let observer = WorkspaceConfigScanObserver::new();
        assert!(matches!(
            workspace_config_extends_targets(&project, &|| true),
            Err(WorkspaceConfigScanCancelled)
        ));
        assert_eq!(observer.count(), 0);
        assert!(matches!(
            workspace_config_extends_targets(&project, &|| calls.fetch_add(1, Ordering::SeqCst)
                >= 2),
            Err(WorkspaceConfigScanCancelled)
        ));
        assert_eq!(observer.count(), 1);
    }

    #[test]
    fn host_preset_alias_map_is_not_memoized() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("synthetic");
        let host = dir.path().join("host");
        std::fs::create_dir_all(host.join("node_modules/preset")).unwrap();
        let preset = host.join("node_modules/preset/tsconfig.json");
        std::fs::write(
            &preset,
            r#"{"compilerOptions":{"paths":{"@/*":["first/*"]}}}"#,
        )
        .unwrap();
        let project = TreeProject {
            root: root.clone(),
            host: brokk_bifrost_core::analyzer::tree_identity::HostExternalContext {
                host_root: Some(host),
                ..Default::default()
            },
            files: [(
                PathBuf::from("tsconfig.json"),
                r#"{"extends":"preset/tsconfig.json"}"#.to_owned(),
            )]
            .into_iter()
            .collect(),
        };
        let budget = RetentionBudget::for_tests();
        let resolver = AliasResolver::new_budgeted(Arc::new(project), &budget);
        let config = root.join("tsconfig.json");
        let first = resolver.alias_map(&config);
        assert!(!first.availability.is_available());
        assert!(first.value.is_some());
        assert!(resolver.maps.get(&config).is_none());
        std::fs::write(
            &preset,
            r#"{"compilerOptions":{"paths":{"@/*":["second/*"]}}}"#,
        )
        .unwrap();
        let second = resolver.alias_map(&config);
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(
            second.value.as_ref().unwrap().entries[0].replacements,
            ["second/*"]
        );
        assert!(resolver.maps.get(&config).is_none());
    }

    #[test]
    fn alias_cache_charges_and_releases_budget() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();
        let budget = RetentionBudget::for_tests();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(&root).unwrap();
        let resolver = AliasResolver::new_budgeted(Arc::new(project), &budget);
        let source = ProjectFile::new(&root, "src/app.ts");
        assert!(!resolver.candidate_bases(&source, "@/example").is_empty());
        assert!(budget.accounted_bytes() > 0);
        let held = resolver.alias_map(&root.join("tsconfig.json"));
        resolver.maps.invalidate_all();
        drop(resolver);
        assert!(budget.accounted_bytes() > 0);
        drop(held);
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    fn alias_cache_separates_tree_content_and_placement() {
        let root = brokk_bifrost_core::test_support::absolute_test_root("virtual/jsts-tree");
        let budget = RetentionBudget::for_tests();
        let make = |path: &str, target: &str| {
            let config = format!(r#"{{"compilerOptions":{{"paths":{{"@/*":["{target}/*"]}}}}}}"#);
            AliasResolver::new_budgeted(
                Arc::new(TreeProject {
                    root: root.clone(),
                    host: Default::default(),
                    files: [(PathBuf::from(path), config)].into_iter().collect(),
                }),
                &budget,
            )
        };
        let first = make("tsconfig.json", "one");
        let second = make("tsconfig.json", "two");
        let placed = make("nested/tsconfig.json", "one");
        let root_source = ProjectFile::new(&root, "app.ts");
        let nested_source = ProjectFile::new(&root, "nested/app.ts");
        assert_eq!(
            first.candidate_bases(&root_source, "@/file"),
            [PathBuf::from("one/file")]
        );
        assert_eq!(
            second.candidate_bases(&root_source, "@/file"),
            [PathBuf::from("two/file")]
        );
        assert_eq!(
            placed.candidate_bases(&nested_source, "@/file"),
            [PathBuf::from("nested/one/file")]
        );
        drop((first, second, placed));
        budget.run_pending_tasks();
        assert_eq!(budget.accounted_bytes(), 0);
    }

    struct UnavailableProject {
        root: PathBuf,
    }
    impl Project for UnavailableProject {
        fn root(&self) -> &Path {
            &self.root
        }
        fn analyzer_languages(
            &self,
        ) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::Language> {
            unimplemented!()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            Err(std::io::Error::other("inventory unavailable"))
        }
        fn analyzable_files(
            &self,
            _: brokk_bifrost_core::analyzer::Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            unimplemented!()
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            use brokk_bifrost_core::analyzer::project_reads::{
                WorkspacePathKind, workspace_path_kind,
            };
            (workspace_path_kind(&self.root, path) == WorkspacePathKind::File)
                .then(|| ProjectFile::new(&self.root, path))
        }
    }

    #[test]
    fn unavailable_inventory_and_delayed_root_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let resolver = AliasResolver::new(Arc::new(UnavailableProject { root: root.clone() }));
        assert!(
            resolver
                .workspace_package_bases(&ProjectFile::new(&root, "src/app.ts"), "not-present")
                .is_empty()
        );
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(dir.path().join("outside.json"), OUT_OF_ROOT_CONFIG).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"../outside.json"}"#,
        )
        .unwrap();
        assert!(
            resolver
                .candidate_bases(&deliver_in(&root), "@/lib")
                .is_empty()
        );
        assert!(
            !resolver
                .effective_library_selection(&deliver_in(&root))
                .is_complete()
        );
    }
    struct ConfigProbeProject {
        inner: TreeProject,
        fault: PathBuf,
        kind: brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    }

    impl Project for ConfigProbeProject {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn host_external_context(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
            self.inner.host_external_context()
        }
        fn analyzer_languages(
            &self,
        ) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: brokk_bifrost_core::analyzer::Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            if path == self.fault {
                (None, self.kind)
            } else {
                self.inner.lookup_literal(path)
            }
        }
        fn read_source_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
        {
            self.inner.read_source_snapshot_limited(file, max)
        }
    }

    #[test]
    #[hardwon("#22308: an unavailable nearer config must not select an ancestor")]
    fn unavailable_nearer_config_stops_ancestor_search() {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        for kind in [
            WorkspacePathKind::Indeterminate,
            WorkspacePathKind::Refused,
            WorkspacePathKind::Other,
        ] {
            let project = ConfigProbeProject {
                inner: TreeProject {
                    root: root.clone(),
                    host: Default::default(),
                    files: [(
                        PathBuf::from("tsconfig.json"),
                        r#"{"compilerOptions":{"lib":["es2015"],"paths":{"@/*":["src/*"]}}}"#
                            .into(),
                    )]
                    .into_iter()
                    .collect(),
                },
                fault: "sub/tsconfig.json".into(),
                kind,
            };
            let resolver = AliasResolver::new(Arc::new(project));
            let sub = ProjectFile::new(&root, "sub/app.ts");
            let good = ProjectFile::new(&root, "good/app.ts");
            assert!(resolver.candidate_bases(&sub, "@/x").is_empty());
            assert!(!resolver.effective_library_selection(&sub).is_complete());
            assert_eq!(
                resolver.import_config_state(&sub),
                ImportConfigState::Unavailable
            );
            assert_eq!(
                resolver.candidate_bases(&good, "@/x"),
                [PathBuf::from("src/x")]
            );
        }
    }

    #[test]
    #[hardwon("#22308: an unavailable extends candidate must not fall through to another spelling")]
    fn unavailable_extends_candidate_stops_fallback() {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        for kind in [WorkspacePathKind::Indeterminate, WorkspacePathKind::Refused] {
            let project = ConfigProbeProject {
                inner: TreeProject {
                    root: root.clone(),
                    host: Default::default(),
                    files: [
                        (
                            PathBuf::from("tsconfig.json"),
                            r#"{"extends":"./base"}"#.into(),
                        ),
                        (
                            PathBuf::from("base.json"),
                            r#"{"compilerOptions":{"lib":["es2015"]}}"#.into(),
                        ),
                        (PathBuf::from("base/tsconfig.json"), "{}".into()),
                    ]
                    .into_iter()
                    .collect(),
                },
                fault: "base".into(),
                kind,
            };
            let resolver = AliasResolver::new(Arc::new(project));
            let source = ProjectFile::new(&root, "app.ts");
            assert!(!resolver.effective_library_selection(&source).is_complete());
            assert_ne!(
                resolver.import_config_state(&source),
                ImportConfigState::Complete
            );
        }
    }
    #[test]
    #[hardwon(
        "#22308: transient unavailable nearest-config probe was downgraded to available \
         by second availability check"
    )]
    fn transient_unavailable_nearest_probe_stays_unavailable() {
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, ProjectSourceSnapshot};
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::collections::BTreeSet;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct TransientProject {
            inner: FilesystemProject,
            probes: AtomicUsize,
        }
        impl Project for TransientProject {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                if path == Path::new("sub/tsconfig.json")
                    && self.probes.fetch_add(1, Ordering::SeqCst) == 0
                {
                    (None, WorkspacePathKind::Indeterminate)
                } else {
                    self.inner.lookup_literal(path)
                }
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<ProjectSourceSnapshot>> {
                self.inner.read_source_snapshot_limited(file, max)
            }
        }
        for exists in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            std::fs::create_dir_all(root.join("sub")).unwrap();
            std::fs::write(
                root.join("tsconfig.json"),
                r#"{"compilerOptions":{"paths":{"@app/*":["src/*"]}}}"#,
            )
            .unwrap();
            std::fs::write(root.join("sub/app.ts"), "export {};\n").unwrap();
            if exists {
                std::fs::write(root.join("sub/tsconfig.json"), "{}\n").unwrap();
            }
            let project = Arc::new(TransientProject {
                inner: FilesystemProject::new(root).unwrap(),
                probes: AtomicUsize::new(0),
            });
            let file = ProjectFile::new(root, "sub/app.ts");
            let budget = RetentionBudget::for_test_capacity(1024 * 1024);
            let resolver = AliasResolver::new_budgeted(project.clone(), &budget);
            let (state, evidence) = capture_config_evidence(|| resolver.import_config_state(&file));
            assert_eq!(state, ImportConfigState::Unavailable, "exists={exists}");
            assert_eq!(
                resolver.import_config_state(&file),
                ImportConfigState::Unavailable
            );
            let (_, availability) = resolver.candidate_bases_with_availability(&file, "@app/util");
            assert!(!availability.is_available());
            assert!(!resolver.effective_library_selection(&file).is_complete());
            let observed: Vec<_> = evidence
                .iter()
                .filter(|e| e.file.rel_path() == Path::new("sub/tsconfig.json"))
                .map(|e| &e.state)
                .collect();
            assert!(!observed.is_empty(), "{evidence:?}");
            assert!(
                observed
                    .iter()
                    .all(|state| **state == JsTsFileState::Unavailable),
                "{evidence:?}"
            );
            assert_eq!(project.probes.load(Ordering::SeqCst), 1);
        }
    }
    struct TransientParentProject {
        inner: TreeProject,
        fault: PathBuf,
        fail_probe: std::sync::atomic::AtomicBool,
        fail_read: std::sync::atomic::AtomicBool,
        too_large: bool,
    }

    impl Project for TransientParentProject {
        fn root(&self) -> &Path {
            self.inner.root()
        }
        fn host_external_context(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
            self.inner.host_external_context()
        }
        fn analyzer_languages(
            &self,
        ) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: brokk_bifrost_core::analyzer::Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn lookup_literal(
            &self,
            path: &Path,
        ) -> (
            Option<ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            use std::sync::atomic::Ordering;
            if path == self.fault && self.fail_probe.swap(false, Ordering::SeqCst) {
                (
                    None,
                    brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind::Indeterminate,
                )
            } else {
                self.inner.lookup_literal(path)
            }
        }
        fn read_source_snapshot_limited(
            &self,
            file: &ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
        {
            use std::sync::atomic::Ordering;
            if file.rel_path() == self.fault && self.fail_read.swap(false, Ordering::SeqCst) {
                if self.too_large {
                    Ok(None)
                } else {
                    Err(std::io::ErrorKind::NotFound.into())
                }
            } else {
                self.inner.read_source_snapshot_limited(file, max)
            }
        }
    }

    fn transient_parent_project(
        root: &Path,
        probe: bool,
        present: bool,
        too_large: bool,
    ) -> Arc<TransientParentProject> {
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            PathBuf::from("tsconfig.json"),
            r#"{"extends":"./base","compilerOptions":{"paths":{"@/*":["src/*"]}}}"#.into(),
        );
        files.insert(PathBuf::from("base.json"), "{}".into());
        if present {
            files.insert(PathBuf::from("base"), "{}".into());
        }
        Arc::new(TransientParentProject {
            inner: TreeProject {
                root: root.to_path_buf(),
                host: Default::default(),
                files,
            },
            fault: if probe {
                "base".into()
            } else {
                "base.json".into()
            },
            fail_probe: std::sync::atomic::AtomicBool::new(probe),
            fail_read: std::sync::atomic::AtomicBool::new(!probe),
            too_large,
        })
    }

    #[test]
    #[hardwon("#22308: transient parent refusals must survive configuration scans")]
    fn transient_parent_refusals_keep_partial_aliases_uncached() {
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        for (probe, present, too_large) in [
            (true, false, false),
            (true, true, false),
            (false, false, false),
            (false, false, true),
        ] {
            let project = transient_parent_project(dir.path(), probe, present, too_large);
            let budget = RetentionBudget::for_tests();
            let resolver = AliasResolver::new_budgeted(project.clone(), &budget);
            let file = ProjectFile::new(dir.path(), "app.ts");
            let (bases, availability) = resolver.candidate_bases_with_availability(&file, "@/x");
            assert_eq!(bases[0].0, PathBuf::from("src/x"));
            assert!(!availability.is_available());
            assert!(
                resolver
                    .maps
                    .get(&dir.path().join("tsconfig.json"))
                    .is_none()
            );
            if probe {
                project.fail_probe.store(true, Ordering::SeqCst);
            } else {
                project.fail_read.store(true, Ordering::SeqCst);
            }
            assert!(resolver.candidate_bases_fact_answer(&file, "@/x").is_none());
            if probe {
                project.fail_probe.store(true, Ordering::SeqCst);
            } else {
                project.fail_read.store(true, Ordering::SeqCst);
            }
            assert_eq!(
                resolver.import_config_state(&file),
                ImportConfigState::Unavailable
            );
            let fresh = AliasResolver::new_budgeted(project.clone(), &budget);
            assert_eq!(
                fresh.import_config_state(&file),
                ImportConfigState::Complete
            );
        }
    }

    #[test]
    #[hardwon("#22308: literal targets must refuse unavailable config parents")]
    fn unavailable_parent_cannot_certify_literal_config_targets() {
        let dir = tempfile::tempdir().unwrap();
        let project = transient_parent_project(dir.path(), true, false, false);
        let configs = ["tsconfig.json".to_owned()].into_iter().collect();
        assert!(workspace_literal_config_targets(project.as_ref(), &configs, 1_000_000).is_none());
    }
}
