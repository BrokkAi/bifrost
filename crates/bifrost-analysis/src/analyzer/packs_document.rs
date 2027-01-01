//! The shared workspace pack-activation document (`.bifrost/packs.json`).
//!
//! One schema-versioned document names the semantic-pack catalog location and
//! the discovered dependency ecosystems the workspace activates. When the
//! document is absent, the host uses the ambient default of every ecosystem
//! serving a language present in the workspace. A present document with an
//! empty `ecosystems` list explicitly disables that dependency-pack route.
//! The CLI policy runner and the MCP host both read this one
//! document, so every entry point applies the same dependency-pack selection
//! (#1868). A host may separately request the reviewed shipped packs selected
//! by intrinsic language evidence.

mod selected_catalog;
pub(crate) use selected_catalog::SelectedCatalogSource;
pub use selected_catalog::{
    CompletedSelectedCatalogRefresh, InstalledSelectedCatalogRefresh,
    PreparedSelectedCatalogRefresh, SelectedCatalogRefresh, SelectedCatalogRefreshMetadata,
};

use crate::analyzer::semantic_model::catalog::ActivationPublicationReceipt;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use brokk_bifrost_core::analyzer::config::PythonRuntimeEnvironmentConfig;
use brokk_bifrost_js_ts::imports::node_builtin_module;
use semver::Version;
use serde::Deserialize;

use crate::analyzer::semantic_model::{
    ActivationInputs, CatalogCoordinate, CatalogError, CatalogOpenMode, CatalogOptions,
    DependencyPackLimits, PendingDependencyPackAcquisition, RegisteredWorkspaceSemanticModel,
    SEMANTIC_PACK_CACHE_ROOT_ENV, SemanticModelActivationControl, SemanticModelActivationEvidence,
    SemanticModelActivationRequest, SemanticModelControlAction, SemanticModelControlScope,
    SemanticModelPackSelector, SemanticModelRuntimeLimits, SemanticPackCatalog,
    WORKSPACE_SEMANTIC_MODEL_DIRECTORY, WorkspaceSemanticModelOptions,
    WorkspaceSemanticModelRegistration, WorkspaceSemanticModelRegistrationError,
    open_default_semantic_pack_catalog, register_project_semantic_models,
};
use crate::analyzer::{
    AnalyzerConfig, AnalyzerQueryScope, DependencyPackActivationOutcome, DependencyPackEcosystem,
    DependencyPackWorkspaceContext, Language, Project, QueryScope, WorkspaceAnalyzer,
};
use crate::gitblob::{CACHE_DIR_ENV, CACHE_ROOT_ENV};
use crate::workspace_document::{
    WorkspaceDocumentError, WorkspacePathError, WorkspaceRoot, fmt_json_decode_error,
    read_project_config_document, read_workspace_document,
    read_workspace_document_without_extension, validate_workspace_relative_path,
};

/// Conventional workspace-relative location of the pack-activation document.
pub const WORKSPACE_PACKS_DOCUMENT_PATH: &str = ".bifrost/packs.json";
/// Upper bound for the document itself.
pub const MAX_WORKSPACE_PACKS_DOCUMENT_BYTES: u64 = 256 * 1024;
/// Upper bound for the configured catalog path.
pub const MAX_WORKSPACE_PACKS_CATALOG_PATH_BYTES: usize = 1_024;

const WORKSPACE_PACKS_SCHEMA_VERSION: u32 = 1;
const MAX_JSON_ERROR_BYTES: usize = 512;

/// Release entries a workspace activation can reach (#6397 Part B).
/// Workspace-local and dependency-generated objects are outside this set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCoverage {
    WholeRelease,
    Covered(CoveredRelease),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoveredRelease {
    pub languages: BTreeSet<String>,
    pub pairs: BTreeSet<(String, String)>,
    pub productions: BTreeSet<String>,
}

impl ReleaseCoverage {
    pub fn covers_entry(&self, language: &str, ecosystem: &str) -> bool {
        match self {
            Self::WholeRelease => true,
            Self::Covered(covered) => {
                covered.languages.contains(language)
                    || covered
                        .pairs
                        .contains(&(language.to_owned(), ecosystem.to_owned()))
            }
        }
    }

    pub fn covers_production(&self, digest: &str, language: &str, ecosystem: &str) -> bool {
        match self {
            Self::WholeRelease => true,
            Self::Covered(covered) => {
                covered.productions.contains(digest) || self.covers_entry(language, ecosystem)
            }
        }
    }

    pub fn identity(&self) -> [u8; 32] {
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"bifrost-6397-release-coverage:v1",
        );
        match self {
            Self::WholeRelease => hash.field("kind", b"whole"),
            Self::Covered(covered) => {
                hash.field("kind", b"covered");
                let languages = covered.languages.iter().collect::<Vec<_>>();
                hash.sequence("languages", &languages, |hash, value| {
                    hash.value(value.as_bytes())
                });
                let pairs = covered.pairs.iter().collect::<Vec<_>>();
                hash.sequence("pairs", &pairs, |hash, (language, ecosystem)| {
                    hash.field("language", language.as_bytes());
                    hash.field("ecosystem", ecosystem.as_bytes());
                });
                let productions = covered.productions.iter().collect::<Vec<_>>();
                hash.sequence("productions", &productions, |hash, value| {
                    hash.value(value.as_bytes())
                });
            }
        }
        hash.finish()
    }

    /// Whether every release entry `other` reaches is reached here as well.
    pub fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::WholeRelease, _) => true,
            (Self::Covered(_), Self::WholeRelease) => false,
            (Self::Covered(outer), Self::Covered(inner)) => {
                inner.languages.is_subset(&outer.languages)
                    && inner
                        .pairs
                        .iter()
                        .all(|(language, ecosystem)| self.covers_entry(language, ecosystem))
                    && inner.productions.is_subset(&outer.productions)
            }
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Covered(left), Self::Covered(right)) => Self::Covered(CoveredRelease {
                languages: left.languages.union(&right.languages).cloned().collect(),
                pairs: left.pairs.union(&right.pairs).cloned().collect(),
                productions: left
                    .productions
                    .union(&right.productions)
                    .cloned()
                    .collect(),
            }),
            _ => Self::WholeRelease,
        }
    }
}

/// Project the same kept ecosystems used by activation into release membership.
pub fn release_coverage(
    languages: &BTreeSet<Language>,
    packs_config: Option<&WorkspacePacksConfig>,
    evidence: &[SemanticModelActivationEvidence],
) -> ReleaseCoverage {
    let covered_languages = kept_pack_ecosystems(languages, packs_config)
        .into_iter()
        .flat_map(|ecosystem| {
            ecosystem
                .languages()
                .iter()
                .map(|language| language.config_label().to_owned())
        })
        .collect::<BTreeSet<_>>();
    let pairs = evidence
        .iter()
        .filter(|item| !covered_languages.contains(&item.language))
        .map(|item| (item.language.clone(), item.ecosystem.clone()))
        .collect();
    ReleaseCoverage::Covered(CoveredRelease {
        languages: covered_languages,
        pairs,
        productions: BTreeSet::new(),
    })
}

/// One computed bootstrap input, shared through selection and session coverage.
#[derive(Debug)]
pub struct WorkspaceBootstrapSelection {
    pub coverage: ReleaseCoverage,
    pub evidence: Vec<SemanticModelActivationEvidence>,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}
impl PartialEq for WorkspaceBootstrapSelection {
    fn eq(&self, other: &Self) -> bool {
        self.coverage == other.coverage && self.evidence == other.evidence
    }
}
impl Eq for WorkspaceBootstrapSelection {}
impl WorkspaceBootstrapSelection {
    pub fn new(
        coverage: ReleaseCoverage,
        evidence: Vec<SemanticModelActivationEvidence>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> std::sync::Arc<Self> {
        let bytes = std::mem::size_of::<Self>()
            + format!("{coverage:?}{evidence:?}").len().saturating_mul(8);
        std::sync::Arc::new(Self {
            coverage,
            evidence,
            _charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required_with_control(
                budget, bytes,
            ),
        })
    }
}

pub fn workspace_bootstrap_evidence(
    workspace: &WorkspaceAnalyzer,
) -> Vec<SemanticModelActivationEvidence> {
    let mut evidence = intrinsic_language_evidence(workspace);
    evidence.extend(node_runtime_evidence(workspace));
    evidence.extend(python_process_input_evidence(workspace));
    evidence
}

pub fn workspace_release_coverage(
    workspace: &WorkspaceAnalyzer,
    config: Option<&WorkspacePacksConfig>,
    evidence: &[SemanticModelActivationEvidence],
) -> ReleaseCoverage {
    match workspace.analyzer().project().coverage() {
        crate::ProjectCoverage::Whole => {
            release_coverage(&workspace.analyzer().languages(), config, evidence)
        }
        crate::ProjectCoverage::Subset(_) => ReleaseCoverage::WholeRelease,
    }
}

/// Environment variable naming an explicit unpacked semantic-pack release
/// bundle root (`src/open_packs.rs::SEMANTIC_BUNDLE_ENV`).
const OPEN_SEMANTIC_PACK_BUNDLE_ENV: &str = "BIFROST_OPEN_SEMANTIC_PACK_BUNDLE";

/// Content-verified witness for the host's startup release bundle (#14481).
///
/// Captures both the `BIFROST_OPEN_SEMANTIC_PACK_BUNDLE` environment value and
/// a SHA-256 digest of `index.json` + `SHA256SUMS` under the resolved bundle
/// root (when any bundle is active). Constructed directly from the bytes
/// verified during bootstrap so an in-place replacement even between bootstrap
/// and registration/update-source setup invalidates policy handoff and
/// cross-generation update carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBundleWitness {
    env_value: Option<std::ffi::OsString>,
    bundle_root: Option<PathBuf>,
    content_digest: Option<[u8; 32]>,
}

impl ReleaseBundleWitness {
    fn digest_verified_files(index_bytes: &[u8], checksums_bytes: &[u8]) -> [u8; 32] {
        use sha2::Digest;

        let mut hasher = sha2::Sha256::new();
        hasher.update(b"bifrost.release-bundle-witness.v1\0");
        hasher.update((index_bytes.len() as u64).to_le_bytes());
        hasher.update(index_bytes);
        hasher.update((checksums_bytes.len() as u64).to_le_bytes());
        hasher.update(checksums_bytes);
        hasher.finalize().into()
    }

    /// Construct a witness directly from the `index.json` and `SHA256SUMS`
    /// bytes already verified during release-bundle bootstrap (#14481).
    pub fn from_verified_bytes(
        bundle_root: PathBuf,
        index_bytes: &[u8],
        checksums_bytes: &[u8],
    ) -> Self {
        let env_value = std::env::var_os(OPEN_SEMANTIC_PACK_BUNDLE_ENV);
        Self {
            env_value,
            bundle_root: Some(bundle_root),
            content_digest: Some(Self::digest_verified_files(index_bytes, checksums_bytes)),
        }
    }

    /// Re-observe the active release bundle directory on disk to compare
    /// against an earlier bootstrap-verified witness.
    pub fn capture(bundle_root: Option<&Path>) -> Option<Self> {
        let env_value = std::env::var_os(OPEN_SEMANTIC_PACK_BUNDLE_ENV);
        let effective_root = env_value
            .as_ref()
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| bundle_root.map(Path::to_path_buf));
        let Some(root) = effective_root else {
            return Some(Self {
                env_value,
                bundle_root: None,
                content_digest: None,
            });
        };
        let index_bytes = std::fs::read(root.join("index.json")).ok()?;
        let checksums_bytes = std::fs::read(root.join("SHA256SUMS")).ok()?;
        Some(Self {
            env_value,
            bundle_root: Some(root),
            content_digest: Some(Self::digest_verified_files(&index_bytes, &checksums_bytes)),
        })
    }
}

/// Result of running the host's semantic-model catalog bootstrap hook (#14481).
pub struct SemanticModelCatalogBootstrapOutcome {
    /// Exact startup release selection proved by the bootstrap hook.
    /// `Unscoped` means the host exercised no startup release selection
    /// authority (ambient catalog behavior); `Selected` (including empty)
    /// restricts startup `PreShipped` sources to those exact entries.
    pub release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    /// Content-verified witness for the release bundle bytes verified during
    /// bootstrap (when any bundle or explicit release selection ran), so warm
    /// policy/update reuse detects in-place replacement without a TOCTOU gap.
    pub release_bundle_witness: Option<ReleaseBundleWitness>,
    /// Catalog leases retaining the installed release manifests until
    /// activation publication completes.
    pub leases: Vec<crate::analyzer::semantic_model::CatalogLeaseToken>,
}

impl SemanticModelCatalogBootstrapOutcome {
    pub fn unscoped(leases: Vec<crate::analyzer::semantic_model::CatalogLeaseToken>) -> Self {
        Self {
            release_selection:
                crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            release_bundle_witness: None,
            leases,
        }
    }
}

/// Facade-owned registration hook for reviewed shipped semantic packs. It
/// returns the exact startup release selection and the leases that keep its
/// packs until activation returns.
pub type SemanticModelCatalogBootstrap = fn(
    &SemanticPackCatalog,
    &ReleaseCoverage,
)
    -> Result<SemanticModelCatalogBootstrapOutcome, String>;

static SEMANTIC_MODEL_CATALOG_BOOTSTRAP: OnceLock<SemanticModelCatalogBootstrap> = OnceLock::new();

/// Configure the downstream shipped-pack provider once for this process.
pub fn install_semantic_model_catalog_bootstrap(
    bootstrap: SemanticModelCatalogBootstrap,
) -> Result<(), &'static str> {
    SEMANTIC_MODEL_CATALOG_BOOTSTRAP
        .set(bootstrap)
        .map_err(|_| "semantic-model catalog bootstrap is already configured")
}

/// Whether the host currently selects its shipped-pack provider. This probe
/// performs no registration, acquisition, or catalog access, so update proofs
/// can assemble the same intrinsic evidence as activation.
pub fn semantic_model_catalog_bootstrap_configured() -> bool {
    SEMANTIC_MODEL_CATALOG_BOOTSTRAP.get().is_some()
}

/// Register reviewed shipped packs when the facade installed a provider;
/// `None` means no provider is installed.
pub fn bootstrap_semantic_model_catalog(
    catalog: &SemanticPackCatalog,
    coverage: &ReleaseCoverage,
) -> Result<Option<SemanticModelCatalogBootstrapOutcome>, String> {
    let Some(bootstrap) = SEMANTIC_MODEL_CATALOG_BOOTSTRAP.get().copied() else {
        return Ok(None);
    };
    catalog
        .with_shipped_bootstrap_scope(|| bootstrap(catalog, coverage))
        .map(Some)
}

/// Facade-owned probe that names the shipped-pack acquisition the bootstrap
/// would wait for, or `None` once registration can run without the network.
pub type ShippedSemanticPackPendingProbe = fn() -> Option<String>;

static SHIPPED_SEMANTIC_PACK_PENDING_PROBE: OnceLock<ShippedSemanticPackPendingProbe> =
    OnceLock::new();

/// Configure the shipped-pack pending probe once for this process.
pub fn install_shipped_semantic_pack_pending_probe(
    probe: ShippedSemanticPackPendingProbe,
) -> Result<(), &'static str> {
    SHIPPED_SEMANTIC_PACK_PENDING_PROBE
        .set(probe)
        .map_err(|_| "shipped semantic-pack pending probe is already configured")
}

/// Why [`bootstrap_semantic_model_catalog`] would block on a host acquisition
/// that is still running, for stages that must not wait on the network
/// (#11030). `None` means registration is local work.
pub fn shipped_semantic_packs_pending() -> Option<String> {
    SHIPPED_SEMANTIC_PACK_PENDING_PROBE
        .get()
        .and_then(|probe| probe())
}

/// The evidence that selects shipped packs for this workspace: intrinsic
/// language evidence, the Node runtime revision and the Python process-input
/// profile. Every route that activates shipped models assembles exactly this.
pub fn shipped_model_evidence(
    workspace: &WorkspaceAnalyzer,
) -> Vec<SemanticModelActivationEvidence> {
    let mut evidence = intrinsic_language_evidence(workspace);
    evidence.extend(node_runtime_evidence(workspace));
    evidence.extend(python_process_input_evidence(workspace));
    evidence
}

/// Intrinsic language evidence selects shipped language/runtime packs without
/// pretending that the workspace declared an external dependency.
pub fn intrinsic_language_evidence(
    workspace: &WorkspaceAnalyzer,
) -> Vec<SemanticModelActivationEvidence> {
    workspace
        .analyzer()
        .languages()
        .into_iter()
        .map(|language| SemanticModelActivationEvidence {
            authored_block: None,
            language: language.config_label().to_owned(),
            ecosystem: intrinsic_ecosystem(language).to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        })
        .collect()
}

fn intrinsic_ecosystem(language: Language) -> &'static str {
    match language {
        Language::Java | Language::Scala | Language::Kotlin => "maven",
        Language::Rust => "cargo",
        Language::Go => "go",
        Language::Python => "pypi",
        Language::Ruby => "rubygems",
        Language::JavaScript | Language::TypeScript => "npm",
        Language::CSharp => "nuget",
        Language::Cpp | Language::Php | Language::None => "language",
    }
}

/// SHA-256 of the RFC 8785 canonical JSON of the reviewed Python
/// process-input runtime profile the shipped pack pins.
const REVIEWED_PYTHON_PROCESS_INPUT_PROFILE_DIGEST: &str =
    "b95b6625659ac476f274bdb3a305f20f497727137dc85aa96e50a989d57d8afd";

/// Workspace evidence for the reviewed Python process-input contract.
///
/// The Node runtime-values packs pin one distribution, so a workspace has to
/// name that revision before its evidence exists. The Python contract is
/// different in kind: the standard-library reference specifies `os.environ` as
/// the process environment and `sys.argv` as the launch arguments for every
/// conforming implementation, on every platform, so the reviewed record names
/// no distribution at all. A workspace that contains Python states the profile
/// by containing Python, and the row below carries the profile configuration
/// and nothing else -- no package, no artifact digest -- because the reviewed
/// record makes no claim for either to bind.
pub fn python_process_input_evidence(
    workspace: &WorkspaceAnalyzer,
) -> Vec<SemanticModelActivationEvidence> {
    workspace
        .analyzer()
        .languages()
        .into_iter()
        .filter(|language| *language == Language::Python)
        .map(|language| SemanticModelActivationEvidence {
            authored_block: None,
            language: language.config_label().to_owned(),
            ecosystem: intrinsic_ecosystem(language).to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: Some(REVIEWED_PYTHON_PROCESS_INPUT_PROFILE_DIGEST.to_owned()),
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        })
        .collect()
}

/// Conventional workspace documents that pin the Node runtime revision.
const NODE_RUNTIME_DECLARATION_DOCUMENTS: [&str; 2] = [".nvmrc", ".node-version"];
/// Upper bound for one Node runtime declaration document. Real declarations are
/// a line or two; this only stops a hostile file from being read.
const MAX_NODE_RUNTIME_DECLARATION_BYTES: u64 = 1024 * 1024;

/// The one Node revision the shipped runtime-values packs review.
///
/// The reviewed packs embed the distribution-archive digest and the profile
/// configuration for exactly this revision, so a workspace declaration of any
/// other revision names no reviewed artifact and mints no evidence.
const REVIEWED_NODE_RUNTIME_VERSION: &str = "22.11.0";
/// SHA-256 of the reviewed Node distribution archive the shipped packs pin
/// (`node-v22.11.0.tar.gz`, per the Node runtime-values pack's README in
/// `BrokkAi/bifrost-packs`).
const REVIEWED_NODE_RUNTIME_ARTIFACT_DIGEST: &str =
    "24e5130fa7bc1eaab218a0c9cb05e03168fa381bb9e3babddc6a11f655799222";
/// SHA-256 of the RFC 8785 canonical JSON of the reviewed runtime profile the
/// shipped packs pin (Node linux/x64 main-realm CommonJS).
const REVIEWED_NODE_RUNTIME_PROFILE_DIGEST: &str =
    "70db7f8c799decb554bc25e8bf410079c8b377f2852ee2a982d56db40f054056";

/// Workspace evidence for the reviewed Node runtime the shipped runtime-values
/// packs model.
///
/// The shipped packs activate in-process with the exact Node artifact
/// coordinates, digest, and profile configuration their shard selector names
/// (#3329). Nothing on the workspace path minted those coordinates, so a
/// workspace running `bifrost` could enable a pack that decided perfectly
/// against a test fixture and never against the workspace (#3462).
///
/// A workspace that pins [`REVIEWED_NODE_RUNTIME_VERSION`] in its own manifest
/// or Node version document declares exactly that reviewed artifact, so this
/// route mints one evidence row per present JavaScript/TypeScript language. A
/// workspace that declares another revision, or nothing, mints no row and the
/// pack's selector stays unsatisfied with a reason naming what is missing.
/// All exact declarations must agree; conflicts emit a diagnostic and mint no
/// reviewed runtime evidence.
pub fn node_runtime_evidence(
    workspace: &WorkspaceAnalyzer,
) -> Vec<SemanticModelActivationEvidence> {
    let languages: Vec<Language> = workspace
        .analyzer()
        .languages()
        .into_iter()
        .filter(|language| matches!(language, Language::JavaScript | Language::TypeScript))
        .collect();
    if languages.is_empty() {
        return Vec::new();
    }
    if workspace_declared_node_version(workspace.analyzer().project().root()).as_deref()
        != Some(REVIEWED_NODE_RUNTIME_VERSION)
    {
        return Vec::new();
    }
    let artifact = format!("pkg:generic/nodejs.org/node@{REVIEWED_NODE_RUNTIME_VERSION}");
    languages
        .into_iter()
        .map(|language| SemanticModelActivationEvidence {
            authored_block: None,
            language: language.config_label().to_owned(),
            ecosystem: intrinsic_ecosystem(language).to_owned(),
            package: Some(CatalogCoordinate {
                name: artifact.clone(),
                version: None,
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: Some(REVIEWED_NODE_RUNTIME_PROFILE_DIGEST.to_owned()),
            production_input_digest: None,
verified_raw_artifacts: (Some(REVIEWED_NODE_RUNTIME_ARTIFACT_DIGEST.to_owned())).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        })
        .collect()
}

/// Files read per bulk import query while collecting Node built-in imports.
const NODE_BUILTIN_IMPORT_SCAN_BATCH: usize = 512;

/// The Node built-in modules the workspace's JavaScript and TypeScript files
/// import, each with its importing language (#3464).
///
/// A built-in such as `fs` is the Node runtime's standard library. No npm
/// dependency declares it, so dependency discovery never names it, and a
/// report would otherwise say nothing about why `readFileSync` resolves to no
/// declaration. The result is bounded by Node's fixed built-in list; files are
/// read in batches and only the module names are kept.
pub fn imported_node_builtin_modules(
    workspace: &WorkspaceAnalyzer,
) -> BTreeSet<(Language, &'static str)> {
    let analyzer = workspace.analyzer();
    let mut modules = BTreeSet::new();
    let Some(provider) = analyzer.import_analysis_provider() else {
        return modules;
    };
    let query_scope = AnalyzerQueryScope::new(analyzer);
    for language in analyzer
        .languages()
        .into_iter()
        .filter(|language| matches!(language, Language::JavaScript | Language::TypeScript))
    {
        for files in analyzer
            .analyzed_files_for_language(language)
            .chunks(NODE_BUILTIN_IMPORT_SCAN_BATCH)
        {
            let imports = provider.import_infos_for_files(files).unwrap_or_else(|| {
                files
                    .iter()
                    .map(|file| {
                        (
                            file.clone(),
                            provider.import_info_of(query_scope.token(), file),
                        )
                    })
                    .collect()
            });
            modules.extend(
                imports
                    .values()
                    .flatten()
                    .filter_map(|import| import.path.as_ref()?.segments.first())
                    .filter_map(|specifier| node_builtin_module(specifier))
                    .map(|module| (language, module)),
            );
        }
    }
    modules
}

/// The exact Node revision the workspace declares, when it declares one.
///
/// `package.json` `engines.node` and `volta.node` are read as JSON fields, and
/// the two conventional version documents as one line of text. Every exact
/// declaration must agree; conflicting revisions name no reviewed runtime.
/// An absent,
/// unreadable, or unparsable declaration names no revision: a workspace still
/// has to say which runtime it runs.
fn workspace_declared_node_version(workspace_root: &Path) -> Option<String> {
    let root = WorkspaceRoot::open(workspace_root).ok()?;
    let versions: BTreeSet<_> = package_manifest_node_versions(&root)
        .into_iter()
        .chain(
            NODE_RUNTIME_DECLARATION_DOCUMENTS
                .iter()
                .filter_map(|document| node_version_document(&root, Path::new(document))),
        )
        .collect();
    if versions.len() > 1 {
        eprintln!(
            "bifrost: conflicting exact Node runtime declarations in {}: {versions:?}; no reviewed runtime evidence",
            workspace_root.display()
        );
        return None;
    }
    versions.into_iter().next()
}

/// `engines.node` and `volta.node` from the workspace's root `package.json`.
fn package_manifest_node_versions(root: &WorkspaceRoot) -> Vec<String> {
    // An absent, unreadable, malformed, or oversized manifest declares no
    // revision, which is the same answer as a manifest without a Node pin: the
    // pack stays incompatible and the report names the evidence that is
    // missing. Only a declaration can change the decision, so a read failure
    // cannot silently activate anything.
    let Ok(document) = read_workspace_document(
        root,
        Path::new("package.json"),
        &["json"],
        MAX_NODE_RUNTIME_DECLARATION_BYTES,
    ) else {
        return Vec::new();
    };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(document.source()) else {
        return Vec::new();
    };
    [["engines", "node"], ["volta", "node"]]
        .into_iter()
        .filter_map(|[container, member]| {
            manifest
                .get(container)?
                .get(member)?
                .as_str()
                .and_then(exact_node_version)
        })
        .collect()
}

/// The revision one `.nvmrc` or `.node-version` document names.
fn node_version_document(root: &WorkspaceRoot, relative_path: &Path) -> Option<String> {
    let document = read_workspace_document_without_extension(
        root,
        relative_path,
        MAX_NODE_RUNTIME_DECLARATION_BYTES,
    )
    .ok()?;
    exact_node_version(document.source())
}

/// The revision a declaration names, when it names one exact revision.
///
/// Both `.nvmrc` and `.node-version` conventionally accept one optional leading
/// `v`. A range, a partial version, or any other text names no reviewed
/// artifact.
fn exact_node_version(declaration: &str) -> Option<String> {
    let trimmed = declaration.trim();
    let version = trimmed.strip_prefix('v').unwrap_or(trimmed);
    (!version.is_empty()
        && version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.'))
    .then(|| version.to_owned())
}

/// The normalized pack-activation configuration for one workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePacksConfig {
    schema_version: u32,
    catalog: Option<PathBuf>,
    ecosystems: Vec<DependencyPackEcosystem>,
    enable: Vec<String>,
    python_runtime_environments: Vec<PythonRuntimeEnvironmentConfig>,
}

impl WorkspacePacksConfig {
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Workspace-relative semantic-pack catalog root, when configured.
    /// When absent, activation uses the default versioned cache catalog for a
    /// persisted analyzer or an explicit cache relocation, and an ephemeral
    /// catalog otherwise.
    pub fn catalog(&self) -> Option<&Path> {
        self.catalog.as_deref()
    }

    /// The configured ecosystems, sorted and free of duplicates. An empty
    /// list explicitly disables ambient dependency-pack activation.
    pub fn ecosystems(&self) -> &[DependencyPackEcosystem] {
        &self.ecosystems
    }

    /// Pack ids the workspace opts into activating. A pack that sets
    /// `safety.review_required = true` stays selected but inactive until its id
    /// is named here (#1937).
    pub fn enable(&self) -> &[String] {
        &self.enable
    }

    pub fn python_runtime_environments(&self) -> &[PythonRuntimeEnvironmentConfig] {
        &self.python_runtime_environments
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePacksDocument {
    schema_version: u64,
    #[serde(default)]
    catalog: Option<String>,
    ecosystems: Vec<String>,
    #[serde(default)]
    enable: Vec<String>,
    #[serde(default)]
    python_runtime_environments: Vec<PythonRuntimeEnvironmentConfig>,
}

/// Parse and validate one pack-activation document from its JSON source.
pub fn parse_workspace_packs_config(
    source: &str,
) -> Result<WorkspacePacksConfig, WorkspacePacksDocumentError> {
    let wire: WirePacksDocument =
        serde_json::from_str(source).map_err(|error| WorkspacePacksDocumentError::JsonDecode {
            message: bounded_error_message(&error),
            line: error.line(),
            column: error.column(),
        })?;
    normalize_packs_document(wire).map_err(WorkspacePacksDocumentError::Validation)
}

fn normalize_packs_document(
    wire: WirePacksDocument,
) -> Result<WorkspacePacksConfig, WorkspacePacksValidationError> {
    if wire.schema_version != u64::from(WORKSPACE_PACKS_SCHEMA_VERSION) {
        return Err(WorkspacePacksValidationError::UnsupportedSchemaVersion {
            observed: wire.schema_version,
        });
    }
    let catalog = match wire.catalog {
        Some(raw) => {
            if raw.len() > MAX_WORKSPACE_PACKS_CATALOG_PATH_BYTES {
                return Err(WorkspacePacksValidationError::CatalogPathTooLong {
                    max_bytes: MAX_WORKSPACE_PACKS_CATALOG_PATH_BYTES,
                });
            }
            let validated = validate_workspace_relative_path(Path::new(&raw)).map_err(|error| {
                WorkspacePacksValidationError::InvalidCatalogPath {
                    reason: match error {
                        WorkspaceDocumentError::InvalidPath { reason, .. } => reason,
                        // validate_workspace_relative_path only reports
                        // InvalidPath; other variants cannot occur here.
                        _ => WorkspacePathError::Empty,
                    },
                }
            })?;
            Some(validated)
        }
        None => None,
    };
    let mut ecosystems = Vec::with_capacity(wire.ecosystems.len());
    for label in &wire.ecosystems {
        let Some(ecosystem) = DependencyPackEcosystem::from_label(label) else {
            return Err(WorkspacePacksValidationError::UnknownEcosystem {
                label: label.clone(),
            });
        };
        if ecosystems.contains(&ecosystem) {
            return Err(WorkspacePacksValidationError::DuplicateEcosystem { ecosystem });
        }
        ecosystems.push(ecosystem);
    }
    ecosystems.sort();
    let mut python_runtime_environments = wire.python_runtime_environments;
    for environment in &mut python_runtime_environments {
        // A component-normalized current directory explicitly covers the workspace.
        if environment
            .source_root
            .components()
            .all(|component| matches!(component, std::path::Component::CurDir))
            && !environment.source_root.as_os_str().is_empty()
        {
            environment.source_root = PathBuf::from(".");
        } else {
            environment.source_root = normalize_python_runtime_path(&environment.source_root)?;
        }
        for artifact in &mut environment.artifacts {
            artifact.archive_path = normalize_python_runtime_path(&artifact.archive_path)?;
            artifact.installed_root = normalize_python_runtime_path(&artifact.installed_root)?;
        }
    }
    Ok(WorkspacePacksConfig {
        schema_version: WORKSPACE_PACKS_SCHEMA_VERSION,
        catalog,
        ecosystems,
        enable: wire.enable,
        python_runtime_environments,
    })
}

fn normalize_python_runtime_path(path: &Path) -> Result<PathBuf, WorkspacePacksValidationError> {
    validate_workspace_relative_path(path).map_err(|error| {
        let WorkspaceDocumentError::InvalidPath { reason, .. } = error else {
            unreachable!("path validation only reports invalid paths");
        };
        WorkspacePacksValidationError::InvalidPythonRuntimePath {
            path: path.to_path_buf(),
            reason,
        }
    })
}

/// Load the conventional document beneath an opened workspace root.
/// An absent document returns `Ok(None)` so hosts can distinguish the ambient
/// default from an explicitly configured document.
pub fn load_workspace_packs_config(
    root: &WorkspaceRoot,
) -> Result<Option<WorkspacePacksConfig>, WorkspacePacksLoadError> {
    let document = match read_workspace_document(
        root,
        Path::new(WORKSPACE_PACKS_DOCUMENT_PATH),
        &["json"],
        MAX_WORKSPACE_PACKS_DOCUMENT_BYTES,
    ) {
        Ok(document) => document,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => return Err(WorkspacePacksLoadError::Workspace(error)),
    };
    parse_workspace_packs_config(document.source())
        .map(Some)
        .map_err(WorkspacePacksLoadError::Document)
}

/// Load the conventional document through `project`: the live root for a
/// live-disk project, the tree and then the host's untracked copy for a
/// tree-backed one (see [`read_project_config_document`]).
pub fn load_workspace_packs_config_for_project(
    project: &dyn Project,
) -> Result<Option<WorkspacePacksConfig>, WorkspacePacksLoadError> {
    let document = match read_project_config_document(
        project,
        Path::new(WORKSPACE_PACKS_DOCUMENT_PATH),
        &["json"],
        MAX_WORKSPACE_PACKS_DOCUMENT_BYTES,
    ) {
        Ok(Some(document)) => document,
        Ok(None) => return Ok(None),
        Err(error) => return Err(WorkspacePacksLoadError::Workspace(error)),
    };
    parse_workspace_packs_config(document.source())
        .map(Some)
        .map_err(WorkspacePacksLoadError::Document)
}

/// Load the conventional document for `catalog_root`, routing through `project`
/// when `catalog_root` is `project`'s own root so tree-backed projects do not
/// read from a synthetic disk path.
pub(crate) fn load_workspace_packs_config_for_catalog_root(
    project: &dyn Project,
    catalog_root: &Path,
) -> Result<Option<WorkspacePacksConfig>, WorkspacePacksLoadError> {
    if catalog_root == project.root() {
        load_workspace_packs_config_for_project(project)
    } else {
        load_workspace_packs_config_at(catalog_root)
    }
}

/// Open `workspace_root` and load the conventional document beneath it.
pub fn load_workspace_packs_config_at(
    workspace_root: &Path,
) -> Result<Option<WorkspacePacksConfig>, WorkspacePacksLoadError> {
    let root = WorkspaceRoot::open(workspace_root).map_err(WorkspacePacksLoadError::Workspace)?;
    load_workspace_packs_config(&root)
}

fn bounded_error_message(error: &serde_json::Error) -> Box<str> {
    let message = error.to_string();
    if message.len() <= MAX_JSON_ERROR_BYTES {
        return message.into_boxed_str();
    }
    let mut end = MAX_JSON_ERROR_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].into()
}

/// The outcome of one workspace activation transaction.
#[derive(Debug)]
pub struct WorkspacePacksActivation {
    /// The exact source-selection read captured by the completing producer.
    pub activation_read: crate::analyzer::semantic_model::SemanticModelActivationRead,
    /// The document ecosystems that serve a language present in this
    /// workspace, in `DependencyPackEcosystem::ALL` order.
    pub ecosystems: Vec<DependencyPackEcosystem>,
    /// The reviewed workspace-local models this transaction registered, in
    /// discovery order. Empty when the workspace-local route did not run or
    /// `.bifrost/semantic-models/` is absent.
    pub workspace_models: Vec<RegisteredWorkspaceSemanticModel>,
    pub registration_evidence: Vec<SemanticModelActivationEvidence>,
    pub release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    pub release_bundle_witness: Option<ReleaseBundleWitness>,
    pub outcome: DependencyPackActivationOutcome,
}

/// Where one activation transaction reads its semantic sources from.
///
/// The two roots are separate on purpose. A diff-base run activates against an
/// exported base tree, so its reviewed models come from that tree, while the
/// catalog stays machine-local infrastructure beneath the head workspace.
#[derive(Debug, Clone, Copy)]
pub struct WorkspaceActivationSources<'a> {
    /// The root a document-configured catalog path resolves beneath.
    pub catalog_root: &'a Path,
    /// The root `.bifrost/semantic-models/` is discovered beneath. `None`
    /// leaves the reviewed workspace-local route out of the transaction.
    pub workspace_model_root: Option<&'a Path>,
    /// The pack-activation document, when the workspace has one.
    pub config: Option<&'a WorkspacePacksConfig>,
    /// Include reviewed shipped packs selected by intrinsic language evidence.
    pub intrinsic_shipped_models: bool,
}

/// Why one activation transaction could not be built.
#[derive(Debug)]
pub enum WorkspaceActivationError {
    Catalog(CatalogError),
    /// The facade's reviewed shipped-pack provider failed registration.
    ShippedModels(String),
    /// The reviewed workspace-local route refused to contribute its models.
    WorkspaceModels(WorkspaceSemanticModelRegistrationError),
    /// A thread that already holds the workspace's activation owner tried to
    /// enter it again. The request fails closed: nothing is published and the
    /// previous publication stays. It is never a deadlock or a panic, which
    /// could poison mutexes other requests share (#14705).
    Reentry {
        entry: &'static str,
    },
    /// The host's currentness probe could not say what the activation would
    /// read. Unknown is refused, never treated as current (#10979 B6).
    CurrentnessUnknown(String),
}

impl fmt::Display for WorkspaceActivationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Catalog(error) => error.fmt(formatter),
            Self::ShippedModels(error) => error.fmt(formatter),
            Self::WorkspaceModels(error) => error.fmt(formatter),
            Self::Reentry { entry } => write!(
                formatter,
                "semantic-pack activation re-entered from inside its own commit at {entry}"
            ),
            Self::CurrentnessUnknown(reason) => write!(
                formatter,
                "semantic-pack activation refused: the host's source currentness is unknown: {reason}"
            ),
        }
    }
}

impl std::error::Error for WorkspaceActivationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Catalog(error) => Some(error),
            Self::ShippedModels(_) => None,
            Self::WorkspaceModels(error) => Some(error),
            Self::Reentry { .. } | Self::CurrentnessUnknown(_) => None,
        }
    }
}

impl From<CatalogError> for WorkspaceActivationError {
    fn from(error: CatalogError) -> Self {
        Self::Catalog(error)
    }
}

/// Activate the whole explicitly selected legacy local catalog. This route
/// never discovers dependencies or carries a preceding workspace model set.
/// The request contains caller evidence and controls; local and intrinsic
/// evidence is recomputed for this transaction only.
pub fn activate_legacy_workspace_semantic_sources_in_catalog<'a>(
    workspace: impl Into<super::workspace::SemanticModelActivationTransaction<'a>>,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    request: &SemanticModelActivationRequest,
) -> Result<WorkspacePacksActivation, WorkspaceActivationError> {
    activate_legacy_workspace_semantic_sources_in_catalog_with_bootstrap(
        workspace,
        catalog,
        sources,
        request,
        |catalog| {
            Ok(
                match bootstrap_semantic_model_catalog(catalog, &ReleaseCoverage::WholeRelease)? {
                    Some(outcome) => (
                        true,
                        outcome.release_selection,
                        outcome.release_bundle_witness,
                        outcome.leases,
                    ),
                    None => (
                        false,
                        crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
                        None,
                        vec![],
                    ),
                },
            )
        },
    )
}

/// The same local transaction with the host's bootstrap operation supplied.
/// Bootstrap returns its leases to this owner, which releases them on every
/// registration, selection and acquisition exit.
pub fn activate_legacy_workspace_semantic_sources_in_catalog_with_bootstrap<'a>(
    workspace: impl Into<super::workspace::SemanticModelActivationTransaction<'a>>,
    catalog: &SemanticPackCatalog,
    mut sources: WorkspaceActivationSources<'_>,
    explicit_request: &SemanticModelActivationRequest,
    bootstrap: impl FnOnce(
        &SemanticPackCatalog,
    ) -> Result<
        (
            bool,
            crate::analyzer::semantic_model::SemanticModelReleaseSelection,
            Option<ReleaseBundleWitness>,
            Vec<crate::analyzer::semantic_model::CatalogLeaseToken>,
        ),
        String,
    >,
) -> Result<WorkspacePacksActivation, WorkspaceActivationError> {
    let transaction = workspace.into();
    transaction.begin_selection();
    let result = (|| {
        if sources.config.is_some()
            || load_workspace_packs_config_for_catalog_root(
                transaction.workspace().analyzer().project(),
                sources.catalog_root,
            )
            .map_err(|error| WorkspaceActivationError::ShippedModels(error.to_string()))?
            .is_some()
        {
            return Err(WorkspaceActivationError::ShippedModels(
                "workspace packs document cannot be combined with legacy semantic-pack environment configuration".into(),
            ));
        }
        // Intent is independent of bootstrap and local-model validity. Failed
        // initial activation must still be repairable on this selected source.
        transaction.record_explicit_workspace_selection(
            catalog,
            sources,
            &explicit_request.evidence,
            explicit_request,
        )?;
        let (shipped, release_selection, release_bundle_witness, leases) =
            bootstrap(catalog).map_err(WorkspaceActivationError::ShippedModels)?;
        sources.intrinsic_shipped_models = shipped;
        let acquired = (|| {
            let registration = match sources.workspace_model_root.and_then(|model_root| {
                workspace_model_source(transaction.workspace().analyzer().project(), model_root)
                    .map(|source| (model_root, source))
            }) {
                Some((_, WorkspaceModelSource::Tree(project))) => register_project_semantic_models(
                    project,
                    catalog,
                    WorkspaceSemanticModelOptions::default(),
                )
                .map_err(WorkspaceActivationError::WorkspaceModels)?,
                Some((model_root, WorkspaceModelSource::Disk(disk_root))) => {
                    crate::analyzer::semantic_model::authoring::register_workspace_semantic_models_for_root(
                        disk_root,
                        model_root,
                        catalog,
                        WorkspaceSemanticModelOptions::default(),
                    )
                    .map_err(WorkspaceActivationError::WorkspaceModels)?
                }
                None => WorkspaceSemanticModelRegistration::default(),
            };
            transaction.retain_catalog_prelude(
                &registration.evidence,
                release_selection.clone(),
                release_bundle_witness.clone(),
            )?;
            let mut request = explicit_request.clone();
            request.release_selection = release_selection.clone();
            if shipped {
                request
                    .evidence
                    .extend(workspace_bootstrap_evidence(transaction.workspace()));
            }
            request.evidence.extend_from_slice(&registration.evidence);
            request.evidence.sort();
            request.evidence.dedup();
            let outcome = transaction.acquire_active_semantic_models_validated(
                catalog,
                &request,
                &transaction.cancellation(),
                |outcome| {
                    if let crate::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready {
                        active,
                        ..
                    } = outcome
                        && let Some(inactive) =
                            crate::analyzer::semantic_model::workspace_semantic_models_not_active(
                                &registration.models,
                                active,
                            )
                            .first()
                    {
                        return Err(WorkspaceActivationError::ShippedModels(format!(
                            "workspace semantic model {} did not activate: {:?}",
                            inactive.model.path,
                            active.activation_report(),
                        )));
                    }
                    Ok(())
                },
            )?;
            Ok::<_, WorkspaceActivationError>((registration, outcome))
        })();
        catalog.release_leases(&leases)?;
        let (registration, outcome) = acquired?;
        Ok(WorkspacePacksActivation {
            activation_read: transaction.read(),
            ecosystems: vec![],
            workspace_models: registration.models,
            registration_evidence: registration.evidence,
            release_selection,
            release_bundle_witness,
            outcome: DependencyPackActivationOutcome {
                ecosystems: vec![],
                runtime: Some(outcome),
                diagnostic_refresh_required: false,
            },
        })
    })();
    if let Err(error) = &result {
        transaction.setup_failed(error);
    }
    result
}

/// Activate the document's configured ecosystems on `workspace` (#1868).
///
/// The catalog opens read-write at the document's configured location, so
/// locally generated packs persist across runs; an unconfigured catalog uses
/// the repository-local generated cache. Ecosystems that serve no language
/// present in the workspace are skipped: naming one is configuration, not
/// proof the workspace uses it.
/// Returns `Ok(None)` when no configured ecosystem is relevant.
///
/// This is the document route alone. Use
/// [`activate_workspace_semantic_sources`] to join the reviewed
/// `.bifrost/semantic-models/` route into the same transaction.
pub fn activate_workspace_packs(
    workspace: &WorkspaceAnalyzer,
    analyzer_config: &AnalyzerConfig,
    workspace_root: &Path,
    config: &WorkspacePacksConfig,
    cancellation: &crate::CancellationToken,
) -> Result<Option<WorkspacePacksActivation>, CatalogError> {
    match activate_workspace_semantic_sources(
        workspace,
        analyzer_config,
        WorkspaceActivationSources {
            catalog_root: workspace_root,
            workspace_model_root: None,
            config: Some(config),
            intrinsic_shipped_models: false,
        },
        cancellation,
    ) {
        Ok(activation) => Ok(activation),
        Err(WorkspaceActivationError::Catalog(error)) => Err(error),
        // Unreachable: the shipped-model route is switched off above.
        Err(WorkspaceActivationError::ShippedModels(error)) => Err(CatalogError::Integrity(error)),
        // Unreachable: the reviewed workspace-local route is switched off
        // above, and it is the only producer of this variant.
        Err(WorkspaceActivationError::WorkspaceModels(error)) => {
            Err(CatalogError::Integrity(error.to_string()))
        }
        Err(
            error @ (WorkspaceActivationError::Reentry { .. }
            | WorkspaceActivationError::CurrentnessUnknown(_)),
        ) => Err(CatalogError::Integrity(error.to_string())),
    }
}

/// One catalog owned by the host build context, shared across its generations.
/// Every activation of the workspace, the session's and run_policy's, reads
/// through this one handle, so both see the same catalog content identity
/// (#14705).
pub(crate) struct WorkspaceActivationCatalog {
    source: WorkspaceCatalogSource,
    catalog: Arc<SemanticPackCatalog>,
    database_path: PathBuf,
    database: same_file::Handle,
    /// The sources of the session's last successful Full activation in this
    /// catalog, so run_policy on the same workspace runs that same activation.
    registered: Option<RegisteredActivationSources>,
    /// Content-verified release-bundle witness observed when `registered` was
    /// recorded, so changing the env var or replacing the unpacked bundle in
    /// place invalidates reuse (#14481).
    registered_bundle_witness: Option<ReleaseBundleWitness>,
}

/// The sources a session's Full activation used. run_policy runs the same
/// activation with them when its own sources would be equal, so both reach one
/// activation key and one retained activation (#14705).
#[derive(Clone, Debug)]
pub struct RegisteredActivationSources {
    pub catalog_root: PathBuf,
    pub config: Option<Arc<WorkspacePacksConfig>>,
    pub workspace_model_root: Option<PathBuf>,
    pub additional_evidence: Vec<SemanticModelActivationEvidence>,
    pub release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    pub release_bundle_witness: Option<ReleaseBundleWitness>,
}

/// What selects a workspace's catalog: the root it resolves against, the
/// packs document's configured catalog, and the cache-root environment.
type WorkspaceCatalogSource = (PathBuf, Option<PathBuf>, Vec<Option<std::ffi::OsString>>);

fn workspace_catalog_source(
    catalog_root: &Path,
    config: Option<&WorkspacePacksConfig>,
) -> WorkspaceCatalogSource {
    (
        catalog_root.to_path_buf(),
        config
            .and_then(WorkspacePacksConfig::catalog)
            .map(Path::to_path_buf),
        [SEMANTIC_PACK_CACHE_ROOT_ENV, CACHE_DIR_ENV, CACHE_ROOT_ENV]
            .into_iter()
            .map(std::env::var_os)
            .collect(),
    )
}

/// The owner's catalog handle for `catalog_root` and `config`, opened when the
/// slot is empty, names another source, or its database file was replaced.
fn owned_catalog_matches_file(owned: &WorkspaceActivationCatalog) -> bool {
    same_file::Handle::from_path(&owned.database_path)
        .is_ok_and(|database| database == owned.database)
}

/// Where a document-configured catalog lives. A tree-backed project's `root()`
/// is a synthetic spelling that names no directory, so a catalog configured
/// beneath it resolves against the host's root; a tree with no host root has
/// nowhere to put one, and that is refused rather than opened at the synthetic
/// path. A catalog root that is not the project's own (a diff-base export, for
/// example) is a plain directory.
fn explicit_catalog_path(
    workspace: &WorkspaceAnalyzer,
    catalog_root: &Path,
    relative: &Path,
) -> Result<PathBuf, CatalogError> {
    let project = workspace.analyzer().project();
    match project.host_external_context() {
        Some(host) if catalog_root == project.root() => host
            .host_root
            .as_deref()
            .map(|host_root| host_root.join(relative))
            .ok_or_else(|| CatalogError::Io {
                operation: "resolve the configured catalog",
                source: std::io::Error::other(format!(
                    "the tree-backed project has no host root to resolve the configured catalog `{}` against",
                    relative.display()
                )),
            }),
        _ => Ok(catalog_root.join(relative)),
    }
}

/// Open the catalog configured by `config` (resolving against the host root for
/// tree-backed projects), or the ambient workspace catalog when `config` does
/// not name one.
pub fn open_workspace_semantic_pack_catalog(
    workspace: &WorkspaceAnalyzer,
    catalog_root: &Path,
    config: Option<&WorkspacePacksConfig>,
    mode: CatalogOpenMode,
    options: CatalogOptions,
) -> Result<SemanticPackCatalog, CatalogError> {
    match config.and_then(WorkspacePacksConfig::catalog) {
        Some(relative) => SemanticPackCatalog::open(
            &explicit_catalog_path(workspace, catalog_root, relative)?,
            mode,
            options,
        ),
        None => open_ambient_semantic_pack_catalog(workspace, catalog_root, options),
    }
}

fn owned_catalog(
    owned: &mut Option<WorkspaceActivationCatalog>,
    workspace: &WorkspaceAnalyzer,
    catalog_root: &Path,
    config: Option<&WorkspacePacksConfig>,
) -> Result<Arc<SemanticPackCatalog>, CatalogError> {
    let source = workspace_catalog_source(catalog_root, config);
    if owned
        .as_ref()
        .is_none_or(|owned| owned.source != source || !owned_catalog_matches_file(owned))
    {
        // A path and data_version identify changes within one opened database,
        // not replacement of that file. Close the old owner before reopening.
        *owned = None;
        let _scope = crate::profiling::scope("semantic_pack.open_catalog");
        let catalog = open_workspace_semantic_pack_catalog(
            workspace,
            catalog_root,
            config,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )?;
        // The primary catalog file is native-path capable; Connection::path()
        // exposes only UTF-8 and cannot represent every supported root.
        let database_path = catalog.root().join("catalog.db");
        let database =
            same_file::Handle::from_path(&database_path).map_err(|source| CatalogError::Io {
                operation: "identify activation catalog database",
                source,
            })?;
        *owned = Some(WorkspaceActivationCatalog {
            source,
            catalog: Arc::new(catalog),
            database_path,
            database,
            registered: None,
            registered_bundle_witness: None,
        });
    }
    Ok(Arc::clone(
        &owned
            .as_ref()
            .expect("initialized activation catalog")
            .catalog,
    ))
}

/// The workspace's one activation catalog handle for `catalog_root` and
/// `config`. A workspace without a build context has no owner and gets a
/// handle of its own.
pub fn workspace_activation_catalog(
    workspace: &WorkspaceAnalyzer,
    catalog_root: &Path,
    config: Option<&WorkspacePacksConfig>,
) -> Result<Arc<SemanticPackCatalog>, WorkspaceActivationError> {
    let _entry = OwnerEntry::enter("workspace_activation_catalog")?;
    let local = std::sync::Mutex::new(None);
    let owner = workspace.activation_catalog_owner().unwrap_or(&local);
    let mut owned = owner
        .lock()
        .expect("workspace activation catalog mutex poisoned");
    Ok(owned_catalog(&mut owned, workspace, catalog_root, config)?)
}

/// The host's probe of whether the source image an activation reads is still
/// the one the host serves (#10979 B6). The owner observes it at entry and
/// again just before publication, and refuses to publish on any difference;
/// an activation is reused only under an equal witness. `observe` takes only
/// the host's own source locks, which are leaves of the activation lock order
/// (DESIGN 8.11.1), and never re-enters activation.
pub trait ActivationCurrentness: Send + Sync {
    /// The witnessed source image, `Ok(None)` when this host has no source
    /// image to witness, or `Err` when it cannot tell.
    fn observe(&self) -> Result<Option<CurrentnessWitness>, CurrentnessUnknown>;
}

/// An opaque witness of the host's source image. A known-empty image is a real
/// witness, distinct from `None`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CurrentnessWitness(pub String);

/// Why the host could not observe its source image.
#[derive(Clone, Debug)]
pub struct CurrentnessUnknown(pub String);

/// A host with no source image of its own to witness. Until the B6 provider is
/// wired, every activation uses it, which keeps behavior unchanged.
pub struct PassThroughCurrentness;

impl ActivationCurrentness for PassThroughCurrentness {
    fn observe(&self) -> Result<Option<CurrentnessWitness>, CurrentnessUnknown> {
        Ok(None)
    }
}

/// The probe and the witness this thread's owned activation entered with.
type ActivationCurrentnessEntry = (Arc<dyn ActivationCurrentness>, Option<CurrentnessWitness>);

std::thread_local! {
    /// Whether this thread holds a workspace activation owner.
    static IN_ACTIVATION_OWNER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The probe and the witness this thread's owned activation entered with.
    static ACTIVATION_CURRENTNESS: std::cell::RefCell<Option<ActivationCurrentnessEntry>> =
        const { std::cell::RefCell::new(None) };
}

/// The witness this thread's owned activation entered with. `None` outside an
/// owned activation and for a host with nothing to witness. It is part of the
/// activation key, so a retained activation is reused only under an equal
/// witness.
pub(crate) fn activation_currentness_witness() -> Option<CurrentnessWitness> {
    ACTIVATION_CURRENTNESS
        .with_borrow(|current| current.as_ref().and_then(|(_, witness)| witness.clone()))
}

/// Observe the host again just before publication. False when the witness
/// differs from the entry witness or cannot be observed, so the activation
/// publishes nothing and the previous publication stays.
pub(crate) fn activation_currentness_unchanged() -> bool {
    let current = ACTIVATION_CURRENTNESS.with_borrow(|current| current.clone());
    match current {
        None => true,
        Some((probe, entered)) => probe.observe().is_ok_and(|observed| observed == entered),
    }
}

/// Proof that this thread entered the activation owner, released on drop.
/// Entering again on the same thread is refused before any lock is taken, so a
/// re-entry can never self-deadlock on the owner's `std::sync::Mutex`.
struct OwnerEntry;

impl OwnerEntry {
    fn enter(entry: &'static str) -> Result<Self, WorkspaceActivationError> {
        Self::enter_observing(entry, Arc::new(PassThroughCurrentness))
    }

    /// Enter the owner and observe the host's currentness once, before any
    /// lock is taken. Unknown is refused.
    fn enter_observing(
        entry: &'static str,
        currentness: Arc<dyn ActivationCurrentness>,
    ) -> Result<Self, WorkspaceActivationError> {
        if IN_ACTIVATION_OWNER.replace(true) {
            return Err(WorkspaceActivationError::Reentry { entry });
        }
        let guard = Self;
        let witness = currentness
            .observe()
            .map_err(|unknown| WorkspaceActivationError::CurrentnessUnknown(unknown.0))?;
        ACTIVATION_CURRENTNESS.set(Some((currentness, witness)));
        Ok(guard)
    }
}

impl Drop for OwnerEntry {
    fn drop(&mut self) {
        ACTIVATION_CURRENTNESS.set(None);
        IN_ACTIVATION_OWNER.set(false);
    }
}

/// Run `activate` while holding the workspace's activation owner, so the
/// session's and run_policy's activations of one workspace never interleave.
/// run_policy's activation holds the same owner.
pub fn with_workspace_activation_lock<T>(
    workspace: &WorkspaceAnalyzer,
    currentness: Arc<dyn ActivationCurrentness>,
    activate: impl FnOnce() -> Result<T, WorkspaceActivationError>,
) -> Result<T, WorkspaceActivationError> {
    let _entry = OwnerEntry::enter_observing("with_workspace_activation_lock", currentness)?;
    let local = std::sync::Mutex::new(None);
    let owner = workspace.activation_catalog_owner().unwrap_or(&local);
    let _owned = owner
        .lock()
        .expect("workspace activation catalog mutex poisoned");
    activate()
}

/// Record the sources of a successful session Full activation with the owner,
/// for the catalog it was opened against.
pub fn register_workspace_activation_sources(
    workspace: &WorkspaceAnalyzer,
    registered: RegisteredActivationSources,
) -> Result<(), WorkspaceActivationError> {
    let _entry = OwnerEntry::enter("register_workspace_activation_sources")?;
    let Some(owner) = workspace.activation_catalog_owner() else {
        return Ok(());
    };
    let mut owned = owner
        .lock()
        .expect("workspace activation catalog mutex poisoned");
    let source = workspace_catalog_source(&registered.catalog_root, registered.config.as_deref());
    if let Some(owned) = owned.as_mut()
        && owned.source == source
        && owned_catalog_matches_file(owned)
    {
        owned.registered_bundle_witness = registered
            .release_bundle_witness
            .clone()
            .or_else(|| ReleaseBundleWitness::capture(None));
        owned.registered = Some(registered);
    }
    Ok(())
}

/// Drop any registered Full activation handoff if a subsequent Subset refresh
/// observed a different release selection or bundle witness (#14481).
pub fn invalidate_registered_workspace_activation_sources_if_release_changed(
    workspace: &WorkspaceAnalyzer,
    release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    release_bundle_witness: Option<&ReleaseBundleWitness>,
) -> Result<(), WorkspaceActivationError> {
    let _entry =
        OwnerEntry::enter("invalidate_registered_workspace_activation_sources_if_release_changed")?;
    let Some(owner) = workspace.activation_catalog_owner() else {
        return Ok(());
    };
    let mut owned = owner
        .lock()
        .expect("workspace activation catalog mutex poisoned");
    if let Some(owned) = owned.as_mut()
        && let Some(registered) = owned.registered.as_ref()
    {
        let current_witness = release_bundle_witness.cloned().or_else(|| {
            ReleaseBundleWitness::capture(
                owned
                    .registered_bundle_witness
                    .as_ref()
                    .and_then(|witness| witness.bundle_root.as_deref()),
            )
        });
        if registered.release_selection != *release_selection
            || current_witness.is_none()
            || current_witness != owned.registered_bundle_witness
        {
            owned.registered = None;
            owned.registered_bundle_witness = None;
        }
    }
    Ok(())
}

/// Where one activation reads the reviewed `.bifrost/semantic-models/` from.
enum WorkspaceModelSource<'a> {
    /// The tree-backed project's own members, read through the project.
    Tree(&'a dyn Project),
    /// A directory on disk: `<root>/.bifrost/semantic-models`.
    Disk(&'a Path),
}

/// The source of the reviewed workspace-local models for `model_root`, or
/// `None` when no such directory exists. Presence of the directory is the whole
/// opt-in, and asking costs one stat or one tree lookup.
///
/// A tree-backed project's own root is answered from the tree first, so a
/// directory on the ambient disk at the synthetic root spelling can never stand
/// in for it. When the tree has no answer, or is a subset view that cannot list
/// the directory, the host's own checkout (`host_root`) is the only other place
/// the models can live -- and only when the host allows a workspace fallback
/// (`HostExternalContext::allows_host_workspace_fallback`). A committed revision
/// image is tree-only: an absent directory has no models, and a subset view
/// stays on the tree so discovery reports it incomplete instead of certifying a
/// listing it cannot see. Any other root (a diff-base export, for example) is a
/// plain directory on disk. `host_config_dir` relocates configuration documents
/// only; it does not move this directory.
fn workspace_model_source<'a>(
    project: &'a dyn Project,
    model_root: &'a Path,
) -> Option<WorkspaceModelSource<'a>> {
    use brokk_bifrost_core::analyzer::project::ProjectBuildAuthority;
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;

    let disk = |root: &'a Path| {
        std::fs::symlink_metadata(root.join(WORKSPACE_SEMANTIC_MODEL_DIRECTORY))
            .is_ok()
            .then_some(WorkspaceModelSource::Disk(root))
    };
    // An explicit-source scoped image narrows source enumeration to selected
    // files while retaining the full pinned revision as build authority, so
    // model discovery consults that full project rather than the source subset.
    let model_project = match project.build_authority() {
        ProjectBuildAuthority::Full { project: full, .. } => full,
        _ => project,
    };
    let Some(host) = model_project.host_external_context() else {
        return disk(model_root);
    };
    if model_root != model_project.root() {
        return disk(model_root);
    }
    match model_project.observe_directory(Path::new(WORKSPACE_SEMANTIC_MODEL_DIRECTORY)) {
        WorkspacePathKind::Absent => {
            if host.allows_host_workspace_fallback() {
                host.host_root.as_deref().and_then(disk)
            } else {
                None
            }
        }
        WorkspacePathKind::Indeterminate => {
            if host.allows_host_workspace_fallback() {
                host.host_root.as_deref().and_then(disk)
            } else {
                // Preserve the tree as the discovery source so its incomplete
                // observation becomes the existing directory-unreadable
                // diagnostic instead of silently disabling workspace models.
                Some(WorkspaceModelSource::Tree(model_project))
            }
        }
        WorkspacePathKind::Directory
        | WorkspacePathKind::File
        | WorkspacePathKind::Other
        | WorkspacePathKind::Refused => {
            // A subset view lists only the files it admits, so its listing of
            // the models directory proves nothing: the host's own checkout is
            // the route as before. A tree-only host must not take that route;
            // with no host route the tree source stays, and discovery reports
            // that it cannot see the directory.
            if host.allows_host_workspace_fallback()
                && model_project.coverage().subset().is_some()
                && let Some(host_disk) = host.host_root.as_deref().and_then(disk)
            {
                return Some(host_disk);
            }
            Some(WorkspaceModelSource::Tree(model_project))
        }
    }
}

/// Whether activation can discover workspace-local semantic models.
pub fn workspace_models_present(project: &dyn Project) -> bool {
    workspace_model_source(project, project.root()).is_some()
}

/// The workspace-model root an activation actually uses: the root, when the
/// reviewed models' directory exists.
fn effective_workspace_model_root<'a>(
    workspace: &'a WorkspaceAnalyzer,
    root: Option<&'a Path>,
) -> Option<&'a Path> {
    root.filter(|root| workspace_model_source(workspace.analyzer().project(), root).is_some())
}

/// run_policy's activation of a workspace whose session registered its Full
/// activation sources: when run_policy's own sources would be equal (the same
/// catalog source, an equal packs document, and the same effective
/// workspace-model root), it runs the session's activation with the session's
/// evidence, so both share one key and one retained activation. Returns
/// `None` when there is no registration or the sources differ; the caller then
/// activates on its own, as before, and a profiling note names the reason.
pub fn activate_registered_workspace_sources(
    workspace: &WorkspaceAnalyzer,
    analyzer_config: &AnalyzerConfig,
    catalog_root: &Path,
    config: Option<&WorkspacePacksConfig>,
    workspace_model_root: Option<&Path>,
    currentness: Arc<dyn ActivationCurrentness>,
    cancellation: &crate::CancellationToken,
) -> Option<Result<Option<WorkspacePacksActivation>, WorkspaceActivationError>> {
    let _entry =
        match OwnerEntry::enter_observing("activate_registered_workspace_sources", currentness) {
            Ok(entry) => entry,
            Err(error) => return Some(Err(error)),
        };
    let owner = workspace.activation_catalog_owner()?;
    let mut owned = owner
        .lock()
        .expect("workspace activation catalog mutex poisoned");
    let source = workspace_catalog_source(catalog_root, config);
    let Some(owned_catalog) = owned.as_ref() else {
        crate::profiling::note("semantic_pack.policy_owner_activation skipped=no_catalog");
        return None;
    };
    if !owned_catalog_matches_file(owned_catalog) {
        *owned = None;
        crate::profiling::note(
            "semantic_pack.policy_owner_activation skipped=differs:catalog_database_replaced",
        );
        return None;
    }
    let Some(registered) = owned_catalog.registered.as_ref() else {
        crate::profiling::note("semantic_pack.policy_owner_activation skipped=no_registration");
        return None;
    };
    // run_policy's own route would add this generation's shipped-model
    // evidence (when a provider is installed). The registration holds the
    // evidence of the session's last Full activation, which an update that
    // added a language or changed a runtime input has made stale until the
    // session's refresh registers again.
    let shipped_evidence = |evidence: &[SemanticModelActivationEvidence]| {
        let mut evidence = evidence.to_vec();
        evidence.sort();
        evidence.dedup();
        evidence
    };
    let current_shipped = if semantic_model_catalog_bootstrap_configured() {
        shipped_model_evidence(workspace)
    } else {
        Vec::new()
    };
    let current_bundle_witness = ReleaseBundleWitness::capture(
        owned_catalog
            .registered_bundle_witness
            .as_ref()
            .and_then(|witness| witness.bundle_root.as_deref()),
    );
    let mismatch = if owned_catalog.source != source {
        Some("catalog_source")
    } else if current_bundle_witness.is_none()
        || current_bundle_witness != owned_catalog.registered_bundle_witness
    {
        Some("release_bundle_witness")
    } else if registered.config.as_deref() != config {
        Some("packs_document")
    } else if effective_workspace_model_root(workspace, registered.workspace_model_root.as_deref())
        != effective_workspace_model_root(workspace, workspace_model_root)
    {
        Some("workspace_model_root")
    } else if shipped_evidence(&registered.additional_evidence)
        != shipped_evidence(&current_shipped)
    {
        Some("shipped_model_evidence")
    } else {
        None
    };
    if let Some(mismatch) = mismatch {
        crate::profiling::note_with(|| {
            format!("semantic_pack.policy_owner_activation skipped=differs:{mismatch}")
        });
        return None;
    }
    let catalog = Arc::clone(&owned_catalog.catalog);
    let registered = registered.clone();
    crate::profiling::note("semantic_pack.policy_owner_activation used=session_sources");
    let sources = WorkspaceActivationSources {
        catalog_root: &registered.catalog_root,
        workspace_model_root: registered.workspace_model_root.as_deref(),
        config: registered.config.as_deref(),
        intrinsic_shipped_models: false,
    };
    if cancellation.is_cancelled() {
        return Some(Err(CatalogError::Cancelled.into()));
    }
    let activation = match workspace.begin_semantic_model_activation_cancellable(
        None,
        Some(cancellation),
        || {},
    ) {
        Ok(activation) => activation,
        Err(error) => return Some(Err(error.into())),
    };
    if let Some(selected) = workspace
        .analyzer()
        .snapshot_caches()
        .and_then(|c| c.semantic_models().selected_catalog_source())
        .filter(|selected| selected.matches_catalog(&catalog))
    {
        activation.begin_selection();
        let result = catalog
            .with_activation_publication(|receipt| {
                activation
                    .remember_catalog_source(selected)
                    .map_err(WorkspaceActivationError::from)
                    .and_then(|()| {
                        activate_selected_workspace_semantic_sources_in_catalog_with_handoff_owned(
                            receipt,
                            workspace,
                            &activation,
                            analyzer_config,
                            &catalog,
                            sources,
                            &registered.additional_evidence,
                            &registered.release_selection,
                            cancellation,
                            &DependencyPackEcosystem::ALL,
                            None,
                        )
                    })
            })
            .map_err(WorkspaceActivationError::from)
            .and_then(|result| result);
        if let Err(error) = &result {
            activation.setup_failed(error);
        }
        return Some(result);
    }
    Some(
        activate_selected_workspace_semantic_sources_in_catalog_for_release(
            &activation,
            analyzer_config,
            &catalog,
            sources,
            &registered.additional_evidence,
            &registered.release_selection,
            cancellation,
            &DependencyPackEcosystem::ALL,
            None,
        ),
    )
}

/// Activate every semantic source selected for one workspace, as one transaction.
///
/// The dependency, reviewed workspace-local, and reviewed intrinsic routes feed
/// one activation request, because they have to: the resolver publishes exactly
/// one active model set onto an analyzer, so running the routes separately would
/// leave later routes overwriting earlier ones.
///
/// - The pack-activation document names the dependency ecosystems and the
///   catalog, and its `enable` list supplies the review controls. It may also
///   enable a reviewed workspace-local pack by id. An absent document selects
///   every ecosystem serving a language present in the workspace; an empty
///   configured list selects none.
/// - `.bifrost/semantic-models/` supplies the reviewed models the repository
///   checked in beside its policies. Their presence is the opt-in; an absent
///   directory contributes nothing.
///
/// Returns `Ok(None)` when none of the selected routes contributes anything.
pub fn activate_workspace_semantic_sources(
    workspace: &WorkspaceAnalyzer,
    analyzer_config: &AnalyzerConfig,
    sources: WorkspaceActivationSources<'_>,
    cancellation: &crate::CancellationToken,
) -> Result<Option<WorkspacePacksActivation>, WorkspaceActivationError> {
    let ecosystems = workspace_pack_ecosystems(workspace, sources.config);
    let workspace_models_present =
        effective_workspace_model_root(workspace, sources.workspace_model_root).is_some();
    if ecosystems.is_empty() && !workspace_models_present && !sources.intrinsic_shipped_models {
        return Ok(None);
    }
    let _entry = OwnerEntry::enter("activate_workspace_semantic_sources")?;
    let local = std::sync::Mutex::new(None);
    let owner = workspace.activation_catalog_owner().unwrap_or(&local);
    // Serialize activation through the host-owned catalog. Its SQLite connection
    // is also shared behind Arc<Mutex<Connection>>, so individual SQL operations
    // are serialized, not pooled. External writers remain independent; the
    // activation identity checks data_version before and after publication.
    let mut owned = owner
        .lock()
        .expect("workspace activation catalog mutex poisoned");
    let catalog = owned_catalog(&mut owned, workspace, sources.catalog_root, sources.config)?;
    activate_workspace_semantic_sources_in_catalog(
        workspace,
        analyzer_config,
        &catalog,
        sources,
        &[],
        cancellation,
    )
}

/// Open the omitted semantic-pack catalog using the analyzer's actual
/// persistence decision.
///
/// An explicitly ephemeral analyzer must not leave generated state in the
/// checkout merely because semantic-pack bootstrap needs a writable catalog.
/// Explicit cache relocation is still an opt-in to durable reuse, and a
/// persisted analyzer keeps the ordinary versioned catalog beside its store.
pub fn open_ambient_semantic_pack_catalog(
    workspace: &WorkspaceAnalyzer,
    workspace_root: &Path,
    options: CatalogOptions,
) -> Result<SemanticPackCatalog, CatalogError> {
    let persistent_cache_requested = [SEMANTIC_PACK_CACHE_ROOT_ENV, CACHE_DIR_ENV, CACHE_ROOT_ENV]
        .into_iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    // A tree-backed project's `root()` is a synthetic spelling, not a cache
    // namespace: its catalog lives beside its persistence root, and one with
    // no persistence root has no durable catalog.
    let project = workspace.analyzer().project();
    let catalog_root = if project.host_external_context().is_some() {
        project.persistence_root()
    } else {
        Some(workspace_root)
    };
    let catalog = match catalog_root {
        Some(root) if workspace.persisted_store_path().is_some() || persistent_cache_requested => {
            open_default_semantic_pack_catalog(root, options)?
        }
        _ => SemanticPackCatalog::open_ephemeral(options)?,
    };
    Ok(catalog)
}

// Workspace construction can deliberately disable dependency discovery for a
// lightweight host phase. Activation has its own discovery settings; retain
// those while carrying the source bindings loaded from the workspace document.
fn activation_config_with_source_toolchains<'a>(
    workspace: &WorkspaceAnalyzer,
    activation_config: &'a AnalyzerConfig,
    packs_config: Option<&WorkspacePacksConfig>,
) -> Cow<'a, AnalyzerConfig> {
    let bindings = workspace
        .config()
        .map(|config| {
            config
                .jvm
                .standard_library_discovery
                .source_toolchains
                .as_slice()
        })
        .unwrap_or_default();
    let python_bindings = packs_config
        .map(WorkspacePacksConfig::python_runtime_environments)
        .unwrap_or_default();
    if bindings.iter().all(|binding| {
        activation_config
            .jvm
            .standard_library_discovery
            .source_toolchains
            .contains(binding)
    }) && python_bindings.iter().all(|binding| {
        activation_config
            .python
            .runtime_environments
            .contains(binding)
    }) {
        return Cow::Borrowed(activation_config);
    }
    let mut config = activation_config.clone();
    let merged = &mut config.jvm.standard_library_discovery.source_toolchains;
    for binding in bindings {
        if !merged.contains(binding) {
            merged.push(binding.clone());
        }
    }
    for binding in python_bindings {
        if !config.python.runtime_environments.contains(binding) {
            config.python.runtime_environments.push(binding.clone());
        }
    }
    Cow::Owned(config)
}

/// Activate all semantic sources against a caller-opened catalog.
///
/// Hosts that own a reviewed catalog bootstrap can register it before calling
/// this function and supply bounded intrinsic or host-derived evidence. The
/// catalog, workspace-local models, and dependency ecosystems still publish
/// through one activation request and one analyzer overlay.
pub fn activate_workspace_semantic_sources_in_catalog(
    workspace: &WorkspaceAnalyzer,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    cancellation: &crate::CancellationToken,
) -> Result<Option<WorkspacePacksActivation>, WorkspaceActivationError> {
    activate_selected_workspace_semantic_sources_in_catalog(
        workspace,
        analyzer_config,
        catalog,
        sources,
        additional_evidence,
        cancellation,
        &DependencyPackEcosystem::ALL,
    )
}

/// Activate only the configured dependency ecosystems named by the host.
/// The selection is data, so an empty selection performs no dependency discovery.
pub fn activate_selected_workspace_semantic_sources_in_catalog(
    workspace: &WorkspaceAnalyzer,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
) -> Result<Option<WorkspacePacksActivation>, WorkspaceActivationError> {
    if cancellation.is_cancelled() {
        return Err(CatalogError::Cancelled.into());
    }
    let transaction =
        workspace.begin_semantic_model_activation_cancellable(None, Some(cancellation), || {})?;
    activate_selected_workspace_semantic_sources_in_catalog_with_handoff(
        &transaction,
        analyzer_config,
        catalog,
        sources,
        additional_evidence,
        cancellation,
        selected_ecosystems,
        None,
    )
}

/// Activate only the configured dependency ecosystems named by the host,
/// optionally reusing verified discovery receipts handed over from the
/// installed stage of the same warm.
#[allow(clippy::too_many_arguments)]
pub fn activate_selected_workspace_semantic_sources_in_catalog_with_handoff<'a>(
    workspace: impl Into<super::workspace::SemanticModelActivationTransaction<'a>>,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
    discovery_handoff: Option<super::workspace::StagedDependencyDiscoveryHandoff>,
) -> Result<Option<WorkspacePacksActivation>, WorkspaceActivationError> {
    activate_selected_workspace_semantic_sources_in_catalog_for_release(
        workspace,
        analyzer_config,
        catalog,
        sources,
        additional_evidence,
        &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        cancellation,
        selected_ecosystems,
        discovery_handoff,
    )
}

/// Activate only the configured dependency ecosystems named by the host,
/// carrying an explicit host startup release selection from an earlier
/// bootstrap call alongside any staged discovery handoff (#14481).
#[allow(clippy::too_many_arguments)]
pub fn activate_selected_workspace_semantic_sources_in_catalog_for_release<'a>(
    workspace: impl Into<super::workspace::SemanticModelActivationTransaction<'a>>,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    explicit_release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
    discovery_handoff: Option<super::workspace::StagedDependencyDiscoveryHandoff>,
) -> Result<Option<WorkspacePacksActivation>, WorkspaceActivationError> {
    if cancellation.is_cancelled() {
        return Err(CatalogError::Cancelled.into());
    }
    let activation = workspace.into();
    let workspace = activation.workspace();
    let result = with_workspace_publication_retry(
        &activation,
        catalog,
        cancellation,
        selected_ecosystems,
        discovery_handoff,
        |receipt, discovery_handoff| {
            activation
                .ensure_workspace_source(
                    catalog,
                    analyzer_config,
                    sources,
                    additional_evidence,
                    explicit_release_selection,
                    selected_ecosystems,
                    workspace_publication_kind(selected_ecosystems),
                )
                .map_err(WorkspaceActivationError::from)
                .and_then(|()| {
                    activation.with_workspace_operation(
                        |analyzer_config, sources, additional_evidence| {
                            activate_selected_workspace_semantic_sources_in_catalog_with_handoff_owned(
                                receipt,
                                workspace,
                                &activation,
                                analyzer_config,
                                catalog,
                                sources,
                                additional_evidence,
                                explicit_release_selection,
                                cancellation,
                                selected_ecosystems,
                                discovery_handoff,
                            )
                        },
                    )
                })
        },
    );
    if let Err(error) = &result {
        activation.setup_failed(error);
    }
    result
}

// Replay only whole selections. The handoff is an optional discovery cache:
// consume it once, then use normal discovery under each fresh receipt.
// Finish each attempt (including lease release) before opening another receipt.
fn with_workspace_publication_retry<T>(
    activation: &super::workspace::SemanticModelActivationTransaction<'_>,
    catalog: &SemanticPackCatalog,
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
    discovery_handoff: Option<super::workspace::StagedDependencyDiscoveryHandoff>,
    mut operation: impl FnMut(
        &ActivationPublicationReceipt<'_>,
        Option<super::workspace::StagedDependencyDiscoveryHandoff>,
    ) -> Result<T, WorkspaceActivationError>,
) -> Result<T, WorkspaceActivationError> {
    let source = activation.staged_catalog_source();
    let capability = activation.staged_catalog_capability();
    let can_retry = workspace_publication_kind(selected_ecosystems)
        == super::workspace::DependencyPackPublicationKind::Full;
    let mut discovery_handoff = discovery_handoff;
    let mut attempt = 0;
    loop {
        if cancellation.is_cancelled() || activation.cancellation().is_cancelled() {
            break Err(CatalogError::Cancelled.into());
        }
        activation.begin_selection();
        let result = (|| {
            if attempt > 0 {
                if let Some(source) = &source {
                    activation.remember_catalog_source(Arc::clone(source))?;
                }
                if let Some(capability) = &capability {
                    activation.retain_catalog_capability(Arc::clone(capability))?;
                }
            }
            catalog.with_activation_publication(|receipt| {
                operation(receipt, discovery_handoff.take())
            })?
        })();
        if result.is_err()
            && (cancellation.is_cancelled() || activation.cancellation().is_cancelled())
        {
            break Err(CatalogError::Cancelled.into());
        }
        if matches!(
            &result,
            Err(WorkspaceActivationError::Catalog(
                CatalogError::ConcurrentCatalogChange
            ))
        ) && can_retry
            && attempt < 2
        {
            attempt += 1;
            if !activation.restore_committed_selection() {
                break Err(CatalogError::Cancelled.into());
            }
            continue;
        }
        break result;
    }
}

fn workspace_publication_kind(
    selected: &[DependencyPackEcosystem],
) -> super::workspace::DependencyPackPublicationKind {
    if DependencyPackEcosystem::ALL
        .iter()
        .all(|ecosystem| selected.contains(ecosystem))
    {
        super::workspace::DependencyPackPublicationKind::Full
    } else {
        super::workspace::DependencyPackPublicationKind::Subset
    }
}

#[allow(clippy::too_many_arguments)]
fn activate_selected_workspace_semantic_sources_in_catalog_with_handoff_owned(
    receipt: &ActivationPublicationReceipt<'_>,
    workspace: &WorkspaceAnalyzer,
    transaction: &super::workspace::SemanticModelActivationTransaction<'_>,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    explicit_release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
    discovery_handoff: Option<super::workspace::StagedDependencyDiscoveryHandoff>,
) -> Result<Option<WorkspacePacksActivation>, WorkspaceActivationError> {
    let publication_kind = workspace_publication_kind(selected_ecosystems);
    let bootstrap = sources
        .intrinsic_shipped_models
        .then(|| transaction.bootstrap_selection(sources.config));
    let coverage = bootstrap
        .as_ref()
        .map_or(&ReleaseCoverage::WholeRelease, |b| &b.coverage);

    let before = catalog.cache_identity()?;
    let eligible = transaction.selected_source_ecosystems(selected_ecosystems)?;
    let effective_config =
        activation_config_with_source_toolchains(workspace, analyzer_config, sources.config);
    let prelude = workspace_activation_prelude(
        workspace,
        catalog,
        &sources,
        additional_evidence,
        explicit_release_selection,
        coverage,
        bootstrap.as_ref().map(|b| b.evidence.as_slice()),
        &eligible,
    )?;
    let prelude = match prelude {
        Some(prelude) => prelude,
        None => {
            #[cfg(test)]
            if let Some(caches) = workspace.analyzer().snapshot_caches() {
                caches
                    .semantic_models()
                    .observe_acquisition("empty prelude");
            }
            if cancellation.is_cancelled() {
                return Err(CatalogError::Cancelled.into());
            }

            // The empty prelude covers discovery and pack inputs. Declared
            // runtime providers are verified separately in the shared tail.
            if publication_kind == super::workspace::DependencyPackPublicationKind::Full
                && !transaction.needs_python_runtime_publication(&effective_config)
            {
                super::semantic_model::runtime::selected_catalog_read(
                    receipt,
                    workspace.analyzer(),
                    catalog,
                )?;
                transaction.select_no_models(cancellation)?;
                return Ok(None);
            }
            let (evidence, controls) = assemble_workspace_activation_evidence(
                workspace,
                &sources,
                additional_evidence,
                &[],
                false,
            );
            WorkspaceActivationPrelude {
                ecosystems: vec![],
                workspace_models: vec![],
                registration_evidence: vec![],
                evidence,
                controls,
                release_selection: explicit_release_selection.clone(),
                release_bundle_witness: None,
                leases: vec![],
            }
        }
    };
    let WorkspaceActivationPrelude {
        ecosystems,
        workspace_models,
        registration_evidence,
        evidence,
        controls,
        release_selection,
        release_bundle_witness,
        leases,
    } = prelude;
    with_released_activation_leases(catalog, &leases, || {
        transaction.retain_catalog_prelude(
            &registration_evidence,
            release_selection.clone(),
            release_bundle_witness.clone(),
        )?;
        let fresh_request =
            transaction.selection_request(evidence, controls, release_selection.clone());
        let activation = merge_carried_activation_request(
            workspace,
            fresh_request.clone().into(),
            selected_ecosystems,
        );
        // An empty ecosystem list still resolves: the dependency loop simply has
        // nothing to discover, and the request's workspace evidence is what
        // selects. That keeps one code path for all routes.
        let outcome = transaction.activate_dependency_packs_with_inputs_in_publication(
            receipt,
            &effective_config,
            &ecosystems,
            DependencyPackWorkspaceContext {
                catalog,
                persistence: None,
                activation: &activation.request,
                limits: DependencyPackLimits::default(),
                cancellation,
            },
            Some(&activation),
            publication_kind,
            discovery_handoff,
            Some(&fresh_request),
        )?;
        let after = catalog.cache_identity()?;
        if before.sqlite_data_version != after.sqlite_data_version
            && let Some(caches) = workspace.analyzer().snapshot_caches()
        {
            // Include prelude registration/selection reads in the external-writer
            // check, not only dependency discovery and runtime publication.
            caches.semantic_models().clear_dependency_activation();
        }
        Ok(Some(WorkspacePacksActivation {
            activation_read: transaction.read(),
            ecosystems,
            workspace_models,
            registration_evidence,
            release_selection,
            release_bundle_witness,
            outcome,
        }))
    })
}

/// Keep verified siblings in a scoped activation while taking global settings
/// from the current configuration. The update already removed stale entries.
fn merge_carried_activation_request(
    workspace: &WorkspaceAnalyzer,
    mut fresh: ActivationInputs,
    selected: &[DependencyPackEcosystem],
) -> ActivationInputs {
    if DependencyPackEcosystem::ALL
        .iter()
        .all(|ecosystem| selected.contains(ecosystem))
    {
        return fresh;
    }
    let source = workspace
        .analyzer()
        .snapshot_caches()
        .and_then(|caches| caches.semantic_models().operation_catalog_source());
    let survives = |language: &str, ecosystem: &str| {
        DependencyPackEcosystem::from_activation_evidence(language, ecosystem).is_none_or(
            |ecosystem| {
                source
                    .as_ref()
                    .is_none_or(|source| source.retains_dependency_ecosystem(ecosystem))
            },
        )
    };
    if let Some(mut carried) = workspace.carried_activation_inputs() {
        carried.request.evidence.retain(|entry| {
            survives(&entry.language, &entry.ecosystem)
                && !selected.iter().any(|ecosystem| {
                    DependencyPackEcosystem::from_activation_evidence(
                        &entry.language,
                        &entry.ecosystem,
                    ) == Some(*ecosystem)
                })
        });
        carried
            .request
            .approximate_standard_libraries
            .retain(|entry| {
                survives(&entry.language, &entry.ecosystem)
                    && !selected.iter().any(|ecosystem| {
                        DependencyPackEcosystem::from_activation_evidence(
                            &entry.language,
                            &entry.ecosystem,
                        ) == Some(*ecosystem)
                    })
            });
        fresh.request.evidence.extend(carried.request.evidence);
        fresh
            .request
            .approximate_standard_libraries
            .extend(carried.request.approximate_standard_libraries);
        if !selected.contains(&DependencyPackEcosystem::Cargo) {
            fresh.rust_cargo_graph = carried.rust_cargo_graph;
        }
    }
    fresh
}

/// The outcome of the installed-pack stage of one workspace activation
/// transaction: the published interim activation plus every dependency whose
/// exact acquisition remains for the full stage.
#[derive(Debug)]
pub struct InstalledWorkspacePacksActivation {
    pub activation: WorkspacePacksActivation,
    pub pending: Vec<PendingDependencyPackAcquisition>,
    pub discovery_handoff: Option<super::workspace::StagedDependencyDiscoveryHandoff>,
}

/// The installed-pack stage of [`activate_workspace_semantic_sources_in_catalog`]
/// (issue #3401, the #3372 family): the same catalog bootstrap, workspace-local
/// registration, and dependency discovery, but dependency preparation resolves
/// only against packs already installed in the catalog -- nothing is fetched,
/// verified, extracted, read as a dependency artifact, or generated from a
/// local toolchain. Dependencies that stage cannot settle come back in
/// `pending`; running the full transaction afterwards reproduces exactly the
/// activation the un-staged path would have published.
pub fn activate_installed_workspace_semantic_sources_in_catalog(
    workspace: &WorkspaceAnalyzer,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    cancellation: &crate::CancellationToken,
) -> Result<Option<InstalledWorkspacePacksActivation>, WorkspaceActivationError> {
    if cancellation.is_cancelled() {
        return Err(CatalogError::Cancelled.into());
    }
    let transaction =
        workspace.begin_semantic_model_activation_cancellable(None, Some(cancellation), || {})?;
    activate_selected_installed_workspace_semantic_sources_in_catalog(
        &transaction,
        analyzer_config,
        catalog,
        sources,
        additional_evidence,
        cancellation,
        &DependencyPackEcosystem::ALL,
    )
}

pub fn activate_selected_installed_workspace_semantic_sources_in_catalog<'a>(
    workspace: impl Into<super::workspace::SemanticModelActivationTransaction<'a>>,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
) -> Result<Option<InstalledWorkspacePacksActivation>, WorkspaceActivationError> {
    activate_selected_installed_workspace_semantic_sources_in_catalog_for_release(
        workspace,
        analyzer_config,
        catalog,
        sources,
        additional_evidence,
        &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        cancellation,
        selected_ecosystems,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn activate_selected_installed_workspace_semantic_sources_in_catalog_for_release<'a>(
    workspace: impl Into<super::workspace::SemanticModelActivationTransaction<'a>>,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    explicit_release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
) -> Result<Option<InstalledWorkspacePacksActivation>, WorkspaceActivationError> {
    if cancellation.is_cancelled() {
        return Err(CatalogError::Cancelled.into());
    }
    let activation = workspace.into();
    let workspace = activation.workspace();
    let result = with_workspace_publication_retry(
        &activation,
        catalog,
        cancellation,
        selected_ecosystems,
        None,
        |receipt, _| {
            activation
                .ensure_workspace_source(
                    catalog,
                    analyzer_config,
                    sources,
                    additional_evidence,
                    explicit_release_selection,
                    selected_ecosystems,
                    workspace_publication_kind(selected_ecosystems),
                )
                .map_err(WorkspaceActivationError::from)
                .and_then(|()| {
                    activation.with_workspace_operation(
                        |analyzer_config, sources, additional_evidence| {
                            activate_selected_installed_workspace_semantic_sources_in_catalog_owned(
                                receipt,
                                workspace,
                                &activation,
                                analyzer_config,
                                catalog,
                                sources,
                                additional_evidence,
                                explicit_release_selection,
                                cancellation,
                                selected_ecosystems,
                            )
                        },
                    )
                })
        },
    );
    if let Err(error) = &result {
        activation.setup_failed(error);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn activate_selected_installed_workspace_semantic_sources_in_catalog_owned(
    receipt: &ActivationPublicationReceipt<'_>,
    workspace: &WorkspaceAnalyzer,
    transaction: &super::workspace::SemanticModelActivationTransaction<'_>,
    analyzer_config: &AnalyzerConfig,
    catalog: &SemanticPackCatalog,
    sources: WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    explicit_release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    cancellation: &crate::CancellationToken,
    selected_ecosystems: &[DependencyPackEcosystem],
) -> Result<Option<InstalledWorkspacePacksActivation>, WorkspaceActivationError> {
    let publication_kind = workspace_publication_kind(selected_ecosystems);
    let bootstrap = sources
        .intrinsic_shipped_models
        .then(|| transaction.bootstrap_selection(sources.config));
    let coverage = bootstrap
        .as_ref()
        .map_or(&ReleaseCoverage::WholeRelease, |b| &b.coverage);

    let eligible = transaction.selected_source_ecosystems(selected_ecosystems)?;
    let effective_config =
        activation_config_with_source_toolchains(workspace, analyzer_config, sources.config);
    let prelude = workspace_activation_prelude(
        workspace,
        catalog,
        &sources,
        additional_evidence,
        explicit_release_selection,
        coverage,
        bootstrap.as_ref().map(|b| b.evidence.as_slice()),
        &eligible,
    )?;
    let prelude = match prelude {
        Some(prelude) => prelude,
        None => {
            #[cfg(test)]
            if let Some(caches) = workspace.analyzer().snapshot_caches() {
                caches
                    .semantic_models()
                    .observe_acquisition("empty prelude");
            }
            if cancellation.is_cancelled() {
                return Err(CatalogError::Cancelled.into());
            }

            if publication_kind == super::workspace::DependencyPackPublicationKind::Full
                && !transaction.needs_python_runtime_publication(&effective_config)
            {
                super::semantic_model::runtime::selected_catalog_read(
                    receipt,
                    workspace.analyzer(),
                    catalog,
                )?;
                transaction.select_no_models(cancellation)?;
                return Ok(None);
            }
            let (evidence, controls) = assemble_workspace_activation_evidence(
                workspace,
                &sources,
                additional_evidence,
                &[],
                false,
            );
            WorkspaceActivationPrelude {
                ecosystems: vec![],
                workspace_models: vec![],
                registration_evidence: vec![],
                evidence,
                controls,
                release_selection: explicit_release_selection.clone(),
                release_bundle_witness: None,
                leases: vec![],
            }
        }
    };
    let WorkspaceActivationPrelude {
        ecosystems,
        workspace_models,
        registration_evidence,
        evidence,
        controls,
        release_selection,
        release_bundle_witness,
        leases,
    } = prelude;
    with_released_activation_leases(catalog, &leases, || {
        transaction.retain_catalog_prelude(
            &registration_evidence,
            release_selection.clone(),
            release_bundle_witness.clone(),
        )?;
        let activation = merge_carried_activation_request(
            workspace,
            transaction
                .selection_request(evidence, controls, release_selection.clone())
                .into(),
            selected_ecosystems,
        );
        let installed = match transaction
            .activate_installed_dependency_packs_with_inputs_in_publication(
                receipt,
                &effective_config,
                &ecosystems,
                DependencyPackWorkspaceContext {
                    catalog,
                    persistence: None,
                    activation: &activation.request,
                    limits: DependencyPackLimits::default(),
                    cancellation,
                },
                Some(&activation),
                publication_kind,
            ) {
            Ok(installed) => installed,
            // Only a whole selection is replayed by the caller; a subset
            // keeps the refusal call-local with its ecosystem outcomes.
            Err(refusal)
                if publication_kind == super::workspace::DependencyPackPublicationKind::Full =>
            {
                return Err(WorkspaceActivationError::Catalog(refusal.error));
            }
            Err(refusal) => {
                transaction.installed_refusal_outcome(activation.request.limits, refusal)
            }
        };
        Ok(Some(InstalledWorkspacePacksActivation {
            activation: WorkspacePacksActivation {
                activation_read: transaction.read(),
                ecosystems,
                workspace_models,
                registration_evidence,
                release_selection,
                release_bundle_witness,
                outcome: installed.outcome,
            },
            pending: installed.pending,
            discovery_handoff: installed.discovery_handoff,
        }))
    })
}

/// Bootstrap leases protect preparation only. Release them on every Result
/// exit, including revision refusal and failures while checking catalog state.
fn with_released_activation_leases<T>(
    catalog: &SemanticPackCatalog,
    leases: &[crate::analyzer::semantic_model::CatalogLeaseToken],
    operation: impl FnOnce() -> Result<T, WorkspaceActivationError>,
) -> Result<T, WorkspaceActivationError> {
    let result = operation();
    catalog.release_leases(leases)?;
    result
}

/// The sources every workspace activation transaction assembles the same way:
/// the selected ecosystems, the registered workspace-local models, and the
/// activation request's evidence and controls. `None` is the shared early
/// return of both transaction kinds: no selected route contributes anything.
struct WorkspaceActivationPrelude {
    ecosystems: Vec<DependencyPackEcosystem>,
    workspace_models: Vec<RegisteredWorkspaceSemanticModel>,
    registration_evidence: Vec<SemanticModelActivationEvidence>,
    evidence: Vec<SemanticModelActivationEvidence>,
    controls: Vec<SemanticModelActivationControl>,
    release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    release_bundle_witness: Option<ReleaseBundleWitness>,
    leases: Vec<crate::analyzer::semantic_model::CatalogLeaseToken>,
}

pub(crate) fn semantic_model_activation_request(
    workspace: &WorkspaceAnalyzer,
    evidence: Vec<SemanticModelActivationEvidence>,
    controls: Vec<SemanticModelActivationControl>,
    release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
) -> SemanticModelActivationRequest {
    SemanticModelActivationRequest {
        host_activation: workspace
            .analyzer()
            .host_activation_context()
            .unwrap_or_else(
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none,
        ),
        release_selection,
        approximate_standard_libraries: Vec::new(),
        bifrost_version: Version::parse(env!("CARGO_PKG_VERSION"))
            .expect("package version must be semver"),
        evidence,
        controls,
        limits: SemanticModelRuntimeLimits::default(),
    }
}

#[allow(clippy::too_many_arguments)]
fn workspace_activation_prelude(
    workspace: &WorkspaceAnalyzer,
    catalog: &SemanticPackCatalog,
    sources: &WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    explicit_release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    coverage: &ReleaseCoverage,
    bootstrap_evidence: Option<&[SemanticModelActivationEvidence]>,
    selected_ecosystems: &[DependencyPackEcosystem],
) -> Result<Option<WorkspaceActivationPrelude>, WorkspaceActivationError> {
    let languages = workspace.analyzer().languages();
    let ecosystems = selected_ecosystems
        .iter()
        .copied()
        .filter(|ecosystem| {
            ecosystem
                .languages()
                .iter()
                .any(|language| languages.contains(language))
        })
        .collect::<Vec<_>>();
    // Does this workspace opt into the reviewed route at all? Presence of the
    // directory is the whole opt-in, and asking costs one stat. Discovery
    // asks again and properly, rejecting a symlink or a non-directory; an
    // absent directory reaches the same answer either way, so nothing is
    // weakened by asking early. What it buys is not opening a catalog for a
    // workspace that has nothing to put in one.
    let workspace_model_root =
        effective_workspace_model_root(workspace, sources.workspace_model_root);
    // Nothing to publish when the caller selected no dependency, workspace,
    // host-evidence, or intrinsic route.
    if ecosystems.is_empty()
        && workspace_model_root.is_none()
        && additional_evidence.is_empty()
        && !sources.intrinsic_shipped_models
    {
        return Ok(None);
    }
    let (shipped_models, release_selection, release_bundle_witness, leases) = {
        let _scope = crate::profiling::scope("semantic_pack.bootstrap_shipped_models");
        if sources.intrinsic_shipped_models {
            // The leases stay held until activation returns; the callers of
            // this prelude release them on success and on error.
            match bootstrap_semantic_model_catalog(catalog, coverage)
                .map_err(WorkspaceActivationError::ShippedModels)?
            {
                Some(outcome) => (
                    true,
                    outcome.release_selection,
                    outcome.release_bundle_witness,
                    outcome.leases,
                ),
                None => (
                    false,
                    crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
                    None,
                    Vec::new(),
                ),
            }
        } else {
            (false, explicit_release_selection.clone(), None, Vec::new())
        }
    };
    // The reviewed workspace-local models join the same catalog handle and the
    // same evidence, before the dependency route resolves. A discovery,
    // compile, or registration failure aborts the transaction: a checked-in
    // model that quietly fails to load would decide verdicts by its absence
    // (#2493).
    let registration = match workspace_model_root.and_then(|model_root| {
        workspace_model_source(workspace.analyzer().project(), model_root)
            .map(|source| (model_root, source))
    }) {
        Some((_, WorkspaceModelSource::Tree(project))) => register_project_semantic_models(
            project,
            catalog,
            WorkspaceSemanticModelOptions::default(),
        ),
        Some((model_root, WorkspaceModelSource::Disk(disk_root))) => {
            crate::analyzer::semantic_model::authoring::register_workspace_semantic_models_for_root(
                disk_root,
                model_root,
                catalog,
                WorkspaceSemanticModelOptions::default(),
            )
        }
        None => Ok(WorkspaceSemanticModelRegistration::default()),
    };
    let registration = match registration {
        Ok(registration) => registration,
        Err(error) => {
            catalog
                .release_leases(&leases)
                .map_err(WorkspaceActivationError::Catalog)?;
            return Err(WorkspaceActivationError::WorkspaceModels(error));
        }
    };
    if ecosystems.is_empty()
        && registration.models.is_empty()
        && additional_evidence.is_empty()
        && !shipped_models
    {
        catalog
            .release_leases(&leases)
            .map_err(WorkspaceActivationError::Catalog)?;
        return Ok(None);
    }
    let mut selected_evidence = additional_evidence.to_vec();
    if shipped_models {
        selected_evidence.extend_from_slice(bootstrap_evidence.unwrap_or(&[]));
    }
    let (evidence, controls) = assemble_workspace_activation_evidence(
        workspace,
        sources,
        &selected_evidence,
        &registration.evidence,
        false,
    );
    Ok(Some(WorkspaceActivationPrelude {
        ecosystems,
        workspace_models: registration.models,
        registration_evidence: registration.evidence,
        evidence,
        controls,
        release_selection,
        release_bundle_witness,
        leases,
    }))
}

/// Resolve the dependency ecosystems one host will attempt for this analyzer.
///
/// Keeping this projection beside the activation transaction lets hosts
/// retain an exact attempted set even when catalog opening or activation fails.
pub fn workspace_pack_ecosystems(
    workspace: &WorkspaceAnalyzer,
    config: Option<&WorkspacePacksConfig>,
) -> Vec<DependencyPackEcosystem> {
    kept_pack_ecosystems(&workspace.analyzer().languages(), config)
}

fn kept_pack_ecosystems(
    languages: &BTreeSet<Language>,
    config: Option<&WorkspacePacksConfig>,
) -> Vec<DependencyPackEcosystem> {
    config
        .map(|config| config.ecosystems().to_vec())
        .unwrap_or_else(|| DependencyPackEcosystem::ALL.to_vec())
        .into_iter()
        .filter(|ecosystem| {
            ecosystem
                .languages()
                .iter()
                .any(|language| languages.contains(language))
        })
        .collect()
}

#[derive(Debug)]
pub enum WorkspacePacksLoadError {
    Workspace(WorkspaceDocumentError),
    Document(WorkspacePacksDocumentError),
}

impl fmt::Display for WorkspacePacksLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace(error) => error.fmt(formatter),
            Self::Document(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for WorkspacePacksLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Workspace(error) => Some(error),
            Self::Document(error) => Some(error),
        }
    }
}

#[derive(Debug)]
pub enum WorkspacePacksDocumentError {
    JsonDecode {
        message: Box<str>,
        line: usize,
        column: usize,
    },
    Validation(WorkspacePacksValidationError),
}

impl fmt::Display for WorkspacePacksDocumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonDecode {
                message,
                line,
                column,
            } => fmt_json_decode_error(formatter, "packs", message, *line, *column),
            Self::Validation(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for WorkspacePacksDocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JsonDecode { .. } => None,
            Self::Validation(error) => Some(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspacePacksValidationError {
    UnsupportedSchemaVersion {
        observed: u64,
    },
    UnknownEcosystem {
        label: String,
    },
    DuplicateEcosystem {
        ecosystem: DependencyPackEcosystem,
    },
    CatalogPathTooLong {
        max_bytes: usize,
    },
    InvalidCatalogPath {
        reason: WorkspacePathError,
    },
    InvalidPythonRuntimePath {
        path: PathBuf,
        reason: WorkspacePathError,
    },
}

impl fmt::Display for WorkspacePacksValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { observed } => write!(
                formatter,
                "packs document schema_version {observed} is not supported; expected {WORKSPACE_PACKS_SCHEMA_VERSION}"
            ),
            Self::UnknownEcosystem { label } => {
                let known = DependencyPackEcosystem::ALL
                    .iter()
                    .map(|ecosystem| ecosystem.label())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(
                    formatter,
                    "packs document names unknown ecosystem {label:?}; known ecosystems: {known}"
                )
            }
            Self::DuplicateEcosystem { ecosystem } => write!(
                formatter,
                "packs document names ecosystem {:?} more than once",
                ecosystem.label()
            ),
            Self::CatalogPathTooLong { max_bytes } => write!(
                formatter,
                "packs document catalog path exceeds {max_bytes} bytes"
            ),
            Self::InvalidPythonRuntimePath { path, reason } => write!(
                formatter,
                "packs document Python runtime path {path:?} is invalid: {reason}"
            ),
            Self::InvalidCatalogPath { reason } => {
                write!(
                    formatter,
                    "packs document catalog path is invalid: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for WorkspacePacksValidationError {}

/// Assemble request values without acquiring packs, registering models, or writing the catalog.
fn assemble_workspace_activation_evidence(
    workspace: &WorkspaceAnalyzer,
    sources: &WorkspaceActivationSources<'_>,
    additional_evidence: &[SemanticModelActivationEvidence],
    registration_evidence: &[SemanticModelActivationEvidence],
    shipped_models: bool,
) -> (
    Vec<SemanticModelActivationEvidence>,
    Vec<SemanticModelActivationControl>,
) {
    // A pack declaring `safety.review_required` needs an explicit compatible
    // `Enable` control keyed by pack id --
    // matching evidence alone leaves it selected but inactive
    // (`ReviewRequired`). The document's `enable` list is that control,
    // matching the in-process control build in `owasp_benchmark.rs` (#1937).
    // A reviewed workspace-local pack id is nameable there too.
    let controls = sources
        .config
        .map(WorkspacePacksConfig::enable)
        .unwrap_or_default()
        .iter()
        .map(|pack_id| SemanticModelActivationControl {
            scope: SemanticModelControlScope::Workspace,
            action: SemanticModelControlAction::Enable,
            selector: SemanticModelPackSelector {
                pack_id: pack_id.clone(),
                version: None,
                manifest_digest: None,
            },
        })
        .collect();
    let mut evidence = additional_evidence.to_vec();
    if sources.workspace_model_root.is_some() {
        evidence.extend_from_slice(registration_evidence);
    }
    if shipped_models {
        evidence.extend(shipped_model_evidence(workspace));
    }
    (evidence, controls)
}

/// Fresh host inputs for an update. Registration evidence is usable only after
/// the owner proves no model file changed since the successful publication.
#[derive(Clone, Copy)]
pub struct WorkspaceUpdateActivationContext<'a> {
    pub config: &'a AnalyzerConfig,
    pub sources: WorkspaceActivationSources<'a>,
    pub additional_evidence: &'a [SemanticModelActivationEvidence],
    pub registration_evidence: &'a [SemanticModelActivationEvidence],
    pub release_selection: &'a crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    pub catalog: &'a SemanticPackCatalog,
    pub persistence:
        Option<crate::analyzer::semantic_model::SemanticModelActivationPersistence<'a>>,
    pub cancellation: &'a crate::CancellationToken,
}

impl WorkspaceUpdateActivationContext<'_> {
    /// Fresh caller intent, before registration and discovery add derived
    /// evidence to the aggregate request. Use the same slice projection as
    /// initial source selection. Only the committed question scope is reused;
    /// every slot's configuration and caller evidence come from fresh inputs.
    pub(crate) fn prospective_dependency_slices(
        &self,
        workspace: &WorkspaceAnalyzer,
        questions: &[DependencyPackEcosystem],
    ) -> Vec<super::semantic_model::runtime::SelectedDependencyActivationInputs> {
        let shipped =
            self.sources.intrinsic_shipped_models && semantic_model_catalog_bootstrap_configured();
        let (evidence, controls) = assemble_workspace_activation_evidence(
            workspace,
            &self.sources,
            self.additional_evidence,
            &[],
            shipped,
        );
        let request = semantic_model_activation_request(
            workspace,
            evidence,
            controls,
            self.release_selection.clone(),
        );
        selected_catalog::workspace_dependency_slices(
            &self.activation_config(workspace),
            questions,
            &request,
            None,
        )
    }

    /// The inputs a Full activation of `workspace` starts from before
    /// discovery, as `activate_selected_workspace_semantic_sources_in_catalog_with_handoff`
    /// assembles them.
    pub(crate) fn pre_discovery_inputs(&self, workspace: &WorkspaceAnalyzer) -> ActivationInputs {
        let (evidence, controls) = assemble_workspace_activation_evidence(
            workspace,
            &self.sources,
            self.additional_evidence,
            self.registration_evidence,
            self.sources.intrinsic_shipped_models,
        );
        ActivationInputs::from(semantic_model_activation_request(
            workspace,
            evidence,
            controls,
            self.release_selection.clone(),
        ))
    }

    pub(crate) fn prospective_inputs(
        &self,
        workspace: &WorkspaceAnalyzer,
        prepared_dependencies: &[SemanticModelActivationEvidence],
    ) -> ActivationInputs {
        let mut activation = self.pre_discovery_inputs(workspace);
        if let Some(verified) = workspace.carried_activation_inputs() {
            let ecosystems = workspace_pack_ecosystems(workspace, self.sources.config);
            activation.request.evidence.extend(
                prepared_dependencies
                    .iter()
                    .filter(|entry| {
                        ecosystems
                            .iter()
                            .any(|ecosystem| entry.ecosystem == ecosystem.label())
                    })
                    .cloned(),
            );
            activation.request.approximate_standard_libraries =
                verified.request.approximate_standard_libraries;
            activation.rust_cargo_graph = verified.rust_cargo_graph;
        }
        activation.finalize_request();
        activation
    }

    pub(crate) fn activation_config<'a>(
        &'a self,
        workspace: &WorkspaceAnalyzer,
    ) -> Cow<'a, AnalyzerConfig> {
        activation_config_with_source_toolchains(workspace, self.config, self.sources.config)
    }
}

/// Host-owned catalog capability and compiled registration proof. Fresh host
/// selection/configuration/evidence are supplied separately for every update.
pub struct WorkspaceActivationUpdateSource {
    catalog: std::sync::Arc<SemanticPackCatalog>,
    registration_evidence: Vec<SemanticModelActivationEvidence>,
    release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    bundle_witness: Option<ReleaseBundleWitness>,
    configured_catalog: Option<PathBuf>,
    database: std::sync::Arc<same_file::Handle>,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

impl fmt::Debug for WorkspaceActivationUpdateSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkspaceActivationUpdateSource")
            .field("configured_catalog", &self.configured_catalog)
            .finish_non_exhaustive()
    }
}

impl WorkspaceActivationUpdateSource {
    pub fn new(
        catalog: std::sync::Arc<SemanticPackCatalog>,
        registration_evidence: Vec<SemanticModelActivationEvidence>,
        config: Option<&WorkspacePacksConfig>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, CatalogError> {
        Self::new_with_release_selection(
            catalog,
            registration_evidence,
            crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            None,
            config,
            budget,
        )
    }

    pub fn new_with_release_selection(
        catalog: std::sync::Arc<SemanticPackCatalog>,
        registration_evidence: Vec<SemanticModelActivationEvidence>,
        release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
        release_bundle_witness: Option<ReleaseBundleWitness>,
        config: Option<&WorkspacePacksConfig>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, CatalogError> {
        let bundle_witness = release_bundle_witness.or_else(|| ReleaseBundleWitness::capture(None));
        let charge = brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
            budget,
            std::mem::size_of::<Self>()
                + format!("{registration_evidence:?}").len().saturating_mul(8)
                + format!("{release_selection:?}").len().saturating_mul(8)
                + format!("{bundle_witness:?}").len().saturating_mul(8),
        );
        let database =
            same_file::Handle::from_path(catalog.root().join("catalog.db")).map_err(|source| {
                CatalogError::Io {
                    operation: "identify update catalog database",
                    source,
                }
            })?;
        Ok(Self {
            catalog,
            registration_evidence,
            release_selection,
            bundle_witness,
            database: std::sync::Arc::new(database),
            _charge: charge,
            configured_catalog: config
                .and_then(WorkspacePacksConfig::catalog)
                .map(Path::to_path_buf),
        })
    }

    pub(crate) fn with_activation_prelude(
        &self,
        registration_evidence: Vec<SemanticModelActivationEvidence>,
        release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
        bundle_witness: Option<ReleaseBundleWitness>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        let bundle_witness = bundle_witness
            .or_else(|| self.bundle_witness.clone())
            .or_else(|| ReleaseBundleWitness::capture(None));
        let bytes = std::mem::size_of::<Self>()
            + format!("{registration_evidence:?}").len().saturating_mul(8)
            + format!("{release_selection:?}").len().saturating_mul(8)
            + format!("{bundle_witness:?}").len().saturating_mul(8);
        Self {
            catalog: std::sync::Arc::clone(&self.catalog),
            registration_evidence,
            release_selection,
            bundle_witness,
            configured_catalog: self.configured_catalog.clone(),
            database: std::sync::Arc::clone(&self.database),
            _charge: brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                budget, bytes,
            ),
        }
    }

    pub fn context<'a>(
        &'a self,
        config: &'a AnalyzerConfig,
        sources: WorkspaceActivationSources<'a>,
        additional_evidence: &'a [SemanticModelActivationEvidence],
        cancellation: &'a crate::CancellationToken,
    ) -> Option<WorkspaceUpdateActivationContext<'a>> {
        let current_bundle_witness = ReleaseBundleWitness::capture(
            self.bundle_witness
                .as_ref()
                .and_then(|witness| witness.bundle_root.as_deref()),
        );
        if sources.config.and_then(WorkspacePacksConfig::catalog)
            != self.configured_catalog.as_deref()
            || current_bundle_witness.is_none()
            || current_bundle_witness != self.bundle_witness
            || !same_file::Handle::from_path(self.catalog.root().join("catalog.db"))
                .is_ok_and(|database| database == *self.database)
            || self
                .catalog
                .verify_selected_release_entries_available(&self.release_selection)
                .is_err()
        {
            return None;
        }
        Some(WorkspaceUpdateActivationContext {
            config,
            sources,
            additional_evidence,
            registration_evidence: &self.registration_evidence,
            release_selection: &self.release_selection,
            catalog: &self.catalog,
            persistence: None,
            cancellation,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    #[test]
    fn tree_only_indeterminate_model_directory_keeps_incomplete_diagnostic() {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::tree_identity::{
            HostExternalContext, HostWorkspaceFallback,
        };

        struct IndeterminateTree {
            root: PathBuf,
            host: HostExternalContext,
        }
        impl crate::Project for IndeterminateTree {
            fn root(&self) -> &Path {
                &self.root
            }

            fn host_external_context(&self) -> Option<&HostExternalContext> {
                Some(&self.host)
            }

            fn analyzer_languages(&self) -> BTreeSet<Language> {
                BTreeSet::from([Language::Rust])
            }

            fn all_files(&self) -> std::io::Result<BTreeSet<crate::ProjectFile>> {
                Ok(BTreeSet::new())
            }

            fn analyzable_files(
                &self,
                _: Language,
            ) -> std::io::Result<BTreeSet<crate::ProjectFile>> {
                Ok(BTreeSet::new())
            }

            fn file_by_rel_path(&self, _: &Path) -> Option<crate::ProjectFile> {
                None
            }

            fn observe_directory(&self, _: &Path) -> WorkspacePathKind {
                WorkspacePathKind::Indeterminate
            }
        }

        let project = IndeterminateTree {
            root: PathBuf::from("/synthetic/tree-only-project"),
            host: HostExternalContext {
                workspace_fallback: HostWorkspaceFallback::TreeOnly,
                ..HostExternalContext::default()
            },
        };
        let source = workspace_model_source(&project, project.root())
            .expect("an indeterminate tree must be retained for discovery");
        let WorkspaceModelSource::Tree(source_project) = source else {
            panic!("tree-only project must use its tree for model discovery");
        };

        let report =
            crate::analyzer::semantic_model::authoring::discover_workspace_semantic_models_in_project(
                source_project,
                WorkspaceSemanticModelOptions::default(),
            );
        assert!(report.enabled);
        assert!(!report.complete);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "workspace.directory_unreadable"
                && diagnostic.path == WORKSPACE_SEMANTIC_MODEL_DIRECTORY
        }));
    }

    // The analysis-only test binary deliberately links no language adapters.
    // This fake supplies only the languages/configuration the pack boundary reads.
    #[derive(Clone)]
    pub(crate) struct CatalogWorkspace {
        pub(crate) project: std::sync::Arc<dyn crate::Project>,
        pub(crate) language: Language,
        pub(crate) index:
            Option<std::sync::Arc<dyn crate::analyzer::read_verification::WorkspaceFactIndex>>,
        pub(crate) definitions: Vec<crate::CodeUnit>,
        pub(crate) complete_symbol_index: bool,
    }
    impl crate::analyzer::CodeUnitIndex for CatalogWorkspace {
        fn project(&self) -> &dyn crate::Project {
            self.project.as_ref()
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([self.language])
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
            Box::new(self.definitions.iter().cloned())
        }
        fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
            let fq_name = fq_name.to_owned();
            Box::new(
                self.definitions
                    .iter()
                    .filter(move |unit| unit.fq_name() == fq_name)
                    .cloned(),
            )
        }
        fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<crate::CodeUnit> {
            self.definitions
                .iter()
                .filter(|unit| unit.fq_name() == identifier)
                .cloned()
                .collect()
        }
        fn has_complete_symbol_lookup_index(&self) -> bool {
            self.complete_symbol_index
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<crate::CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(
            &self,
            _: &crate::ProjectFile,
            _: &crate::Range,
        ) -> Option<crate::CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &crate::ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<crate::CodeUnit> {
            unimplemented!()
        }
        fn get_skeleton(&self, _: &crate::CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &crate::CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &crate::CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }
    impl crate::analyzer::IAnalyzer for CatalogWorkspace {
        fn workspace_fact_indexes(
            &self,
        ) -> Vec<&dyn crate::analyzer::read_verification::WorkspaceFactIndex> {
            self.index.iter().map(|index| index.as_ref()).collect()
        }
        fn update_with_listing(
            &self,
            _: &BTreeSet<crate::ProjectFile>,
            _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            self.clone()
        }
        fn update_all(&self) -> Self {
            self.clone()
        }
        fn is_access_expression(&self, _: &crate::ProjectFile, _: usize, _: usize) -> bool {
            unimplemented!()
        }
        fn find_nearest_declaration(
            &self,
            _: &crate::ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            unimplemented!()
        }
    }
    impl crate::analyzer::semantic::ProgramSemanticsProvider for CatalogWorkspace {
        fn current_artifact_source(
            &self,
            _: &crate::ProjectFile,
            _: usize,
        ) -> Result<
            crate::analyzer::semantic::SemanticArtifactSourceOutcome<
                crate::analyzer::semantic::SemanticArtifactSourceSnapshot,
            >,
            crate::analyzer::semantic::SemanticProviderError,
        > {
            unimplemented!()
        }
        fn materialize(
            &self,
            _: &crate::ProjectFile,
            _: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        ) -> Result<
            crate::analyzer::semantic::SemanticOutcome<
                std::sync::Arc<crate::analyzer::semantic::SemanticArtifact>,
            >,
            crate::analyzer::semantic::SemanticProviderError,
        > {
            unimplemented!()
        }
    }
    impl crate::analyzer::multi_analyzer::LanguageAnalyzer for CatalogWorkspace {
        fn analyzer(&self) -> &dyn crate::analyzer::IAnalyzer {
            self
        }
        fn program_semantics_provider(
            &self,
        ) -> &dyn crate::analyzer::semantic::ProgramSemanticsProvider {
            self
        }
        fn import_analysis_provider(&self) -> Option<&dyn crate::analyzer::ImportAnalysisProvider> {
            None
        }
        fn type_hierarchy_provider(&self) -> Option<&dyn crate::analyzer::TypeHierarchyProvider> {
            None
        }
        fn type_alias_provider(&self) -> Option<&dyn crate::analyzer::TypeAliasProvider> {
            None
        }
        fn test_detection_provider(&self) -> Option<&dyn crate::analyzer::TestDetectionProvider> {
            None
        }
        fn update(
            &self,
            _: &BTreeSet<crate::ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn update_all_with_progress(
            &self,
            _: Option<crate::analyzer::BuildProgress>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn update_all_with_membership(
            &self,
            _: Option<crate::analyzer::BuildProgress>,
            _: std::sync::Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn with_generation_membership(
            &self,
            _: std::sync::Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn clone_box(&self) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
    }
    pub(crate) fn workspace_at(root: &Path, config: AnalyzerConfig) -> WorkspaceAnalyzer {
        use crate::analyzer::multi_analyzer::{
            AnalyzerDelegate, MultiAnalyzer, WorkspaceBuildContext,
        };
        let project: std::sync::Arc<dyn crate::Project> = std::sync::Arc::new(
            crate::TestProject::from_root_with_inferred_languages(root).unwrap(),
        );
        let delegates = project
            .analyzer_languages()
            .into_iter()
            .map(|language| {
                (
                    language,
                    AnalyzerDelegate::new(CatalogWorkspace {
                        project: project.clone(),
                        language,
                        index: None,
                        definitions: Vec::new(),
                        complete_symbol_index: false,
                    }),
                )
            })
            .collect();
        let mut store =
            crate::analyzer::tree_sitter_analyzer::ephemeral_store_context(project.as_ref())
                .unwrap();
        // A built workspace always carries the membership its build observed.
        store.membership = Some(
            crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::capture(
                project.as_ref(),
                store.store.retention_budget(),
            ),
        );
        let context = std::sync::Arc::new(WorkspaceBuildContext::new(project, config, store, None));
        WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new_for_workspace(
            delegates, context,
        )))
    }

    #[test]
    #[hardwon(
        "#14377: a cancelled workspace call returned the owner's previous Ready read instead of its own refusal"
    )]
    fn cancelled_workspace_call_returns_local_refusal_and_keeps_ready_owner() {
        use crate::analyzer::semantic_model::{
            SemanticModelOverlayStatus, SemanticModelRuntimeOutcome,
        };
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let root = TempDir::new().unwrap();
        fs::write(root.path().join("main.rs"), "fn main() {}\n").unwrap();
        let config = AnalyzerConfig::default();
        let workspace = workspace_at(root.path(), config.clone());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let packs =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let sources = WorkspaceActivationSources {
            catalog_root: root.path(),
            workspace_model_root: None,
            config: Some(&packs),
            intrinsic_shipped_models: true,
        };
        let initial = activate_workspace_semantic_sources_in_catalog(
            &workspace,
            &config,
            &catalog,
            sources,
            &[],
            &crate::CancellationToken::default(),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            initial.outcome.runtime,
            Some(SemanticModelRuntimeOutcome::Ready { .. })
        ));
        assert!(matches!(
            workspace
                .current_semantic_model_activation_read()
                .unwrap()
                .status(),
            SemanticModelOverlayStatus::Ready
        ));
        let mut cancellations = 0;
        for checkpoint in 1..=16 {
            let before = workspace.current_semantic_model_activation_read().unwrap();
            let token = crate::CancellationToken::cancel_after_checks_for_test(checkpoint);
            match activate_workspace_semantic_sources_in_catalog(
                &workspace,
                &config,
                &catalog,
                sources,
                &[],
                &token,
            ) {
                Ok(Some(activation))
                    if matches!(
                        activation.outcome.runtime,
                        Some(SemanticModelRuntimeOutcome::Cancelled(_))
                    ) =>
                {
                    cancellations += 1;
                    assert!(matches!(
                        activation.activation_read.status(),
                        SemanticModelOverlayStatus::Unavailable { .. }
                    ));
                    assert!(!activation.activation_read.same_activation(&before));
                    assert!(before.same_activation(
                        &workspace.current_semantic_model_activation_read().unwrap()
                    ));
                }
                Err(WorkspaceActivationError::Catalog(CatalogError::Cancelled)) => {
                    assert!(before.same_activation(
                        &workspace.current_semantic_model_activation_read().unwrap()
                    ));
                }
                Ok(_) => {}
                Err(error) => panic!("unexpected setup refusal: {error}"),
            }
        }
        assert!(
            cancellations > 0,
            "exercise a cancelled runtime result, not just pre-entry refusals"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: an already cancelled empty selection cleared a previous publication"
    )]
    fn cancelled_empty_full_and_installed_selection_preserve_previous_read() {
        use crate::CancellationToken;
        use crate::analyzer::semantic_model::{HostActivationContext, SemanticModelRuntimeOutcome};
        let workspace = WorkspaceAnalyzer::Multi(Box::default());
        let catalog = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 3),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let transaction = workspace.begin_semantic_model_activation();
        assert!(matches!(
            transaction.acquire_active_semantic_models(
                &catalog,
                None,
                &request,
                &CancellationToken::default()
            ),
            SemanticModelRuntimeOutcome::Ready { .. }
        ));
        drop(transaction);
        let before = workspace.current_semantic_model_activation_read().unwrap();
        let root = tempfile::tempdir().unwrap();
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let sources = WorkspaceActivationSources {
            catalog_root: root.path(),
            workspace_model_root: None,
            config: Some(&config),
            intrinsic_shipped_models: false,
        };
        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        assert!(
            activate_workspace_semantic_sources_in_catalog(
                &workspace,
                &AnalyzerConfig::default(),
                &catalog,
                sources,
                &[],
                &cancelled
            )
            .is_err()
        );
        assert!(
            before.same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
        assert!(
            activate_installed_workspace_semantic_sources_in_catalog(
                &workspace,
                &AnalyzerConfig::default(),
                &catalog,
                sources,
                &[],
                &cancelled
            )
            .is_err()
        );
        assert!(
            before.same_activation(&workspace.current_semantic_model_activation_read().unwrap())
        );
    }

    #[test]
    #[hardwon(
        "97a35feae74c: quicksilver round 12 on brokk-bifrost-analysis: conflicting Node pins claimed a reviewed runtime"
    )]
    fn node_runtime_declarations_must_agree_across_all_documents() {
        for (engines, volta, nvmrc, node_version, expected) in [
            (Some("22.11.0"), Some("20.11.0"), None, None, false),
            (Some("20.11.0"), Some("22.11.0"), None, None, false),
            (Some("22.11.0"), None, Some("20.11.0"), None, false),
            (None, None, Some("22.11.0"), Some("20.11.0"), false),
            (
                Some("22.11.0"),
                Some("v22.11.0"),
                Some("22.11.0"),
                Some("v22.11.0"),
                true,
            ),
            (None, None, None, Some("22.11.0"), true),
        ] {
            let temp = TempDir::new().unwrap();
            fs::write(temp.path().join("app.js"), "const value = 1;").unwrap();
            fs::write(temp.path().join("app.ts"), "const value: number = 1;").unwrap();
            fs::write(
                temp.path().join("package.json"),
                serde_json::json!({
                    "engines": {"node": engines}, "volta": {"node": volta}
                })
                .to_string(),
            )
            .unwrap();
            for (path, version) in [(".nvmrc", nvmrc), (".node-version", node_version)] {
                if let Some(version) = version {
                    fs::write(temp.path().join(path), version).unwrap();
                }
            }
            let workspace = workspace_at(temp.path(), AnalyzerConfig::default());
            let evidence = node_runtime_evidence(&workspace);
            assert_eq!(
                evidence
                    .iter()
                    .map(|row| row.language.as_str())
                    .collect::<BTreeSet<_>>(),
                if expected {
                    BTreeSet::from(["javascript", "typescript"])
                } else {
                    BTreeSet::new()
                },
                "engines={engines:?}, volta={volta:?}, nvmrc={nvmrc:?}, node-version={node_version:?}"
            );
        }
    }

    // Synthetic engine-only catalog fixtures, not product pack content.
    /// How many times the test bootstrap ran for each catalog in this process.
    static INTRINSIC_BOOTSTRAPS: OnceLock<
        std::sync::Mutex<std::collections::HashMap<PathBuf, usize>>,
    > = OnceLock::new();

    fn intrinsic_bootstraps_for(catalog: &SemanticPackCatalog) -> usize {
        INTRINSIC_BOOTSTRAPS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(catalog.root())
            .copied()
            .unwrap_or(0)
    }

    fn record_intrinsic_bootstrap(catalog: &SemanticPackCatalog) {
        let mut counts = INTRINSIC_BOOTSTRAPS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *counts.entry(catalog.root().to_owned()).or_default() += 1;
    }

    pub(crate) fn bootstrap_intrinsic_fixtures(
        catalog: &SemanticPackCatalog,
        _coverage: &ReleaseCoverage,
    ) -> Result<SemanticModelCatalogBootstrapOutcome, String> {
        record_intrinsic_bootstrap(catalog);
        use crate::analyzer::semantic_model::dependency::test_support::{
            compiled_pack, install_fixture_pack,
        };
        let mut leases = Vec::new();
        for (language, ecosystem) in [("rust", "cargo"), ("python", "pypi")] {
            let source = serde_json::json!({
                "schema_version": 2,
                "pack_id": format!("test.intrinsic-{language}"), "version": "1.0.0",
                "producer": {"name": "engine-test", "version": "1.0.0"},
                "language": language, "ecosystem": ecosystem,
                "compatibility": {"bifrost": ">=0.8.0, <1.0.0"},
                "provenance": {"source": "synthetic engine integration fixture"},
                "license": "Apache-2.0", "completeness": "complete",
                "safety": {"generated_code_only": false, "review_required": false},
                "shards": [{"id": "declarations", "activation": [{}], "payload": {
                    "kind": "declaration_facts", "types": [{
                        "id": "test.type", "name": "IntrinsicFixture", "type_kind": "class",
                        "visibility": "public", "type_parameters": [], "hierarchy": [],
                        "aliases": [], "extension_surfaces": [],
                        "locator": {"kind": "artifact", "path": "fixture", "symbol": "IntrinsicFixture"}
                    }], "members": [], "relations": []
                }}]
            });
            let pack = compiled_pack(&source.to_string());
            install_fixture_pack(catalog, &pack)?;
            leases.push(
                catalog
                    .lease(
                        &pack.manifest.content_sha256,
                        "intrinsic-test",
                        std::time::Duration::from_secs(60),
                    )
                    .map_err(|error| error.to_string())?
                    .into_token(pack.manifest.content_sha256.clone()),
            );
        }
        Ok(SemanticModelCatalogBootstrapOutcome::unscoped(leases))
    }

    #[test]
    #[hardwon("#6397: intrinsic leases ended before workspace activation returned")]
    fn intrinsic_catalog_selection_is_multilingual_and_document_route_is_opt_in() {
        use crate::analyzer::semantic_model::{
            SemanticModelActivationStatus, SemanticModelRuntimeOutcome,
        };
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        for files in [
            [("app.rs", "fn main() {}"), ("app.py", "pass")],
            [("app.py", "pass"), ("app.rs", "fn main() {}")],
        ] {
            let temp = TempDir::new().unwrap();
            for (path, source) in files {
                fs::write(temp.path().join(path), source).unwrap();
            }
            let workspace = workspace_at(temp.path(), AnalyzerConfig::default());
            let cancellation = crate::CancellationToken::new();
            assert!(
                activate_workspace_packs(
                    &workspace,
                    &AnalyzerConfig::default(),
                    temp.path(),
                    &config,
                    &cancellation
                )
                .unwrap()
                .is_none()
            );
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let result = activate_workspace_semantic_sources_in_catalog(
                &workspace,
                &AnalyzerConfig::default(),
                &catalog,
                WorkspaceActivationSources {
                    catalog_root: temp.path(),
                    workspace_model_root: None,
                    config: Some(&config),
                    intrinsic_shipped_models: true,
                },
                &[],
                &cancellation,
            )
            .unwrap()
            .unwrap();
            let connection = rusqlite::Connection::open(catalog.root().join("catalog.db")).unwrap();
            let held: i64 = connection
                .query_row(
                    "SELECT count(*) FROM catalog_leases WHERE owner = 'intrinsic-test'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            // A retained activation keeps leases of its own; only the
            // bootstrap's leases must end with the activation.
            assert_eq!(held, 0, "activation must release intrinsic leases");
            let Some(SemanticModelRuntimeOutcome::Ready { active, .. }) = result.outcome.runtime
            else {
                panic!("{result:?}");
            };
            let selected = active
                .activation_report()
                .explanations
                .iter()
                .filter(|entry| entry.status == SemanticModelActivationStatus::Active)
                .filter_map(|entry| entry.pack_id.as_deref())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                selected,
                BTreeSet::from(["test.intrinsic-python", "test.intrinsic-rust"])
            );
        }
    }

    #[test]
    #[hardwon(
        "#14705: run_policy on a host session re-activated on every check, keyed on its own catalog handle and request"
    )]
    fn policy_activation_on_a_registered_session_reuses_the_session_activation() {
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();

        // The session: the workspace's one catalog handle, its own bootstrap
        // evidence, a Full activation under the owner, then registration.
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let before_bootstrap = intrinsic_bootstraps_for(&catalog);
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let after_bootstrap = intrinsic_bootstraps_for(&catalog);
        assert_eq!(
            after_bootstrap,
            before_bootstrap + 1,
            "the catalog-keyed counter records its explicit initial bootstrap"
        );
        let mut evidence = intrinsic_language_evidence(&workspace);
        evidence.extend(node_runtime_evidence(&workspace));
        evidence.extend(python_process_input_evidence(&workspace));
        let session =
            with_workspace_activation_lock(&workspace, Arc::new(PassThroughCurrentness), || {
                activate_selected_workspace_semantic_sources_in_catalog(
                    &workspace,
                    &AnalyzerConfig::default(),
                    &catalog,
                    WorkspaceActivationSources {
                        catalog_root: &root,
                        workspace_model_root: None,
                        config: Some(&config),
                        intrinsic_shipped_models: false,
                    },
                    &evidence,
                    &cancellation,
                    &DependencyPackEcosystem::ALL,
                )
            })
            .unwrap()
            .unwrap();
        catalog.release_leases(&leases).unwrap();
        assert!(session.outcome.complete(), "{session:?}");
        register_workspace_activation_sources(
            &workspace,
            RegisteredActivationSources {
                catalog_root: root.clone(),
                config: Some(Arc::new(config.clone())),
                workspace_model_root: None,
                additional_evidence: evidence,
                release_selection: Default::default(),
                release_bundle_witness: None,
            },
        )
        .unwrap();
        let session_snapshot = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .expect("the session published models");

        // run_policy: its own sources equal the session's, so it runs the
        // session's activation, which reuses the retained one and republishes
        // the same snapshot instead of activating again. It never repeats the
        // shipped-pack bootstrap, which its own route runs on every call.
        let bootstraps = intrinsic_bootstraps_for(&catalog);
        assert!(
            bootstraps > 0,
            "the positive control must observe this catalog's initial bootstrap"
        );
        for _ in 0..2 {
            let policy = activate_registered_workspace_sources(
                &workspace,
                &AnalyzerConfig::default(),
                &root,
                Some(&config),
                Some(&root),
                Arc::new(PassThroughCurrentness),
                &cancellation,
            )
            .expect("the registered session sources are used")
            .unwrap()
            .unwrap();
            assert!(policy.outcome.complete(), "{policy:?}");
            let published = workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .expect("models stay published");
            assert!(
                Arc::ptr_eq(&session_snapshot, &published),
                "run_policy reused the session's activation"
            );
        }
        assert_eq!(
            intrinsic_bootstraps_for(&catalog),
            bootstraps,
            "run_policy on the session's sources runs no bootstrap"
        );

        // A source edit carries the activation to the next generation. Both
        // generations stay alive, and they share one retained activation, so
        // the binding holds one charge and one set of leases (#14705).
        let retained = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .retained_activation()
            .expect("the session's activation is retained");
        let update = WorkspaceActivationUpdateSource::new(
            Arc::clone(&catalog),
            session.registration_evidence.clone(),
            Some(&config),
            workspace.retention_budget(),
        )
        .unwrap();
        fs::write(root.join("app.rs"), "fn main() { let _edited = 1; }").unwrap();
        let next = workspace.update_with_activation_context(
            &BTreeSet::from([crate::analyzer::ProjectFile::new(root.clone(), "app.rs")]),
            // As the MCP session's update does: the shipped-model evidence the
            // session passed explicitly comes from the bootstrap flag here.
            update.context(
                &AnalyzerConfig::default(),
                WorkspaceActivationSources {
                    catalog_root: &root,
                    workspace_model_root: None,
                    config: Some(&config),
                    intrinsic_shipped_models: semantic_model_catalog_bootstrap_configured(),
                },
                &[],
                &cancellation,
            ),
        );
        let carried = next
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .retained_activation()
            .expect("the carry keeps the retained activation");
        assert!(
            Arc::ptr_eq(&retained, &carried),
            "the next generation shares the retained activation"
        );
    }

    #[test]
    fn retained_leases_renew_without_moving_identity_and_a_lost_lease_reactivates() {
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let evidence = intrinsic_language_evidence(&workspace);
        let activate = || {
            with_workspace_activation_lock(&workspace, Arc::new(PassThroughCurrentness), || {
                activate_selected_workspace_semantic_sources_in_catalog(
                    &workspace,
                    &AnalyzerConfig::default(),
                    &catalog,
                    WorkspaceActivationSources {
                        catalog_root: &root,
                        workspace_model_root: None,
                        config: Some(&config),
                        intrinsic_shipped_models: false,
                    },
                    &evidence,
                    &cancellation,
                    &DependencyPackEcosystem::ALL,
                )
            })
            .unwrap()
            .unwrap()
        };
        let snapshot = || {
            workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .expect("models are published")
        };
        let retained = || {
            workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models()
                .retained_activation()
                .expect("the activation is retained")
        };
        let epoch = || -> i64 {
            catalog
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT mutation_epoch FROM catalog_semantic_state WHERE singleton = 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let cold = activate();
        catalog.release_leases(&leases).unwrap();
        let first = snapshot();
        let identity = catalog.content_identity().unwrap();
        let before = epoch();

        // A due renewal is bookkeeping: the epoch and the content identity do
        // not move, and the reuse still hits.
        retained().make_renewal_due();
        activate();
        assert_eq!(epoch(), before, "renewing a lease moves no content epoch");
        assert_eq!(catalog.content_identity().unwrap(), identity);
        assert!(
            Arc::ptr_eq(&first, &snapshot()),
            "the renewed activation is reused"
        );

        // The leases expired and GC pruned them: the next reuse cannot renew,
        // misses, and activates again with the same answers as cold.
        retained().make_renewal_due();
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM catalog_leases WHERE owner = 'retained-activation'",
                [],
            )
            .unwrap();
        let again = activate();
        let reactivated = snapshot();
        assert!(
            !Arc::ptr_eq(&first, &reactivated),
            "a lost lease makes the next reuse miss and re-activate"
        );
        assert_eq!(
            reactivated.active_models().active_model_set_hash,
            first.active_models().active_model_set_hash,
            "the re-activation answers as the cold activation did"
        );
        assert_eq!(
            format!("{:?}", again.outcome.ecosystems),
            format!("{:?}", cold.outcome.ecosystems)
        );
    }

    /// A probe that answers from a script, one observation per call.
    struct ScriptedCurrentness(
        std::sync::Mutex<
            std::collections::VecDeque<Result<Option<CurrentnessWitness>, CurrentnessUnknown>>,
        >,
    );

    impl ActivationCurrentness for ScriptedCurrentness {
        fn observe(&self) -> Result<Option<CurrentnessWitness>, CurrentnessUnknown> {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .expect("the script covers every observation")
        }
    }

    #[test]
    fn unknown_currentness_is_refused_and_a_moved_source_image_publishes_nothing() {
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let evidence = intrinsic_language_evidence(&workspace);
        let activate = |currentness: Arc<dyn ActivationCurrentness>| {
            with_workspace_activation_lock(&workspace, currentness, || {
                activate_selected_workspace_semantic_sources_in_catalog(
                    &workspace,
                    &AnalyzerConfig::default(),
                    &catalog,
                    WorkspaceActivationSources {
                        catalog_root: &root,
                        workspace_model_root: None,
                        config: Some(&config),
                        intrinsic_shipped_models: false,
                    },
                    &evidence,
                    &cancellation,
                    &DependencyPackEcosystem::ALL,
                )
            })
        };
        let first = activate(Arc::new(PassThroughCurrentness)).unwrap().unwrap();
        assert!(first.outcome.complete(), "{first:?}");
        let published = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .expect("the first activation published");

        // Unknown at entry: refused before anything runs.
        let unknown = activate(Arc::new(ScriptedCurrentness(std::sync::Mutex::new(
            [Err(CurrentnessUnknown("overlay capture failed".to_owned()))].into(),
        ))));
        assert!(
            matches!(
                unknown,
                Err(WorkspaceActivationError::CurrentnessUnknown(_))
            ),
            "{unknown:?}"
        );

        // The source image moves between entry and publication: the
        // activation publishes nothing and the previous publication stays.
        let witness = |value: &str| Ok(Some(CurrentnessWitness(value.to_owned())));
        let moved = activate(Arc::new(ScriptedCurrentness(std::sync::Mutex::new(
            [witness("before"), witness("after"), witness("after")].into(),
        ))))
        .unwrap()
        .unwrap();
        assert!(
            !matches!(
                moved.outcome.runtime,
                Some(crate::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready { .. })
            ),
            "{:?}",
            moved.outcome.runtime
        );
        assert!(Arc::ptr_eq(
            &published,
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .expect("the previous publication stays"),
        ));
        catalog.release_leases(&leases).unwrap();
    }

    /// run_policy uses the session's registered activation only while its
    /// shipped-model evidence is what run_policy's own route would assemble
    /// now. A runtime input that changed since registration (here `.nvmrc`
    /// pinning the reviewed Node release) adds evidence the registration
    /// lacks, so run_policy runs its own activation.
    #[test]
    #[hardwon(
        "#14705: run_policy reused a session registration whose shipped-model evidence was stale, missing packs its own route selects"
    )]
    fn a_registration_with_stale_shipped_evidence_is_not_reused() {
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.ts"), "export const value = 1;\n").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let evidence = shipped_model_evidence(&workspace);
        with_workspace_activation_lock(&workspace, Arc::new(PassThroughCurrentness), || {
            activate_selected_workspace_semantic_sources_in_catalog(
                &workspace,
                &AnalyzerConfig::default(),
                &catalog,
                WorkspaceActivationSources {
                    catalog_root: &root,
                    workspace_model_root: None,
                    config: Some(&config),
                    intrinsic_shipped_models: false,
                },
                &evidence,
                &cancellation,
                &DependencyPackEcosystem::ALL,
            )
        })
        .unwrap()
        .unwrap();
        catalog.release_leases(&leases).unwrap();
        register_workspace_activation_sources(
            &workspace,
            RegisteredActivationSources {
                catalog_root: root.clone(),
                config: Some(Arc::new(config.clone())),
                workspace_model_root: None,
                additional_evidence: evidence,
                release_selection: Default::default(),
                release_bundle_witness: None,
            },
        )
        .unwrap();
        let registered = || {
            activate_registered_workspace_sources(
                &workspace,
                &AnalyzerConfig::default(),
                &root,
                Some(&config),
                Some(&root),
                Arc::new(PassThroughCurrentness),
                &cancellation,
            )
        };
        assert!(
            registered().is_some(),
            "current evidence reuses the session's sources"
        );

        fs::write(
            root.join(".nvmrc"),
            format!("{REVIEWED_NODE_RUNTIME_VERSION}\n"),
        )
        .unwrap();
        assert!(
            !node_runtime_evidence(&workspace).is_empty(),
            "the fixture adds evidence"
        );
        assert!(
            registered().is_none(),
            "stale shipped-model evidence falls back to run_policy's own route"
        );
    }

    #[test]
    #[hardwon(
        "#14705: registered activation reuse bypassed catalog file-identity validation when catalog.db was replaced at the same path"
    )]
    fn a_replaced_catalog_database_is_not_reused_through_registered_sources() {
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"catalog":"cat","ecosystems":[]}"#)
                .unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();

        let original_catalog =
            workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let original_id = original_catalog.content_identity().unwrap().catalog_id;
        let evidence = shipped_model_evidence(&workspace);
        register_workspace_activation_sources(
            &workspace,
            RegisteredActivationSources {
                catalog_root: root.clone(),
                config: Some(Arc::new(config.clone())),
                workspace_model_root: Some(root.clone()),
                additional_evidence: evidence,
                release_selection: Default::default(),
                release_bundle_witness: None,
            },
        )
        .unwrap();

        let registered = || {
            activate_registered_workspace_sources(
                &workspace,
                &AnalyzerConfig::default(),
                &root,
                Some(&config),
                Some(&root),
                Arc::new(PassThroughCurrentness),
                &cancellation,
            )
        };
        assert!(
            registered().is_some(),
            "registered sources reuse while catalog.db file identity matches"
        );

        // Build a fresh catalog in a sibling directory, then atomically replace
        // `cat/` at the same path so the database file identity and catalog_id change.
        let replacement_dir = root.join("cat-replacement");
        let replacement_catalog = SemanticPackCatalog::open(
            &replacement_dir,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let replacement_id = replacement_catalog.content_identity().unwrap().catalog_id;
        assert_ne!(replacement_id, original_id);
        drop(replacement_catalog);
        drop(original_catalog);

        let old_dir = root.join("cat-old");
        let moved = fs::rename(root.join("cat"), &old_dir);
        if cfg!(windows) {
            // The registered sources hold `cat/catalog.db` open, and Windows
            // refuses to rename a directory with an open file, so the catalog
            // cannot be replaced at the same path while it is registered.
            assert_eq!(
                moved.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            return;
        }
        moved.unwrap();
        fs::rename(&replacement_dir, root.join("cat")).unwrap();

        assert!(
            registered().is_none(),
            "replaced catalog database must fall back instead of reusing the stale handle"
        );
        let reopened = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        assert_eq!(
            reopened.content_identity().unwrap().catalog_id,
            replacement_id,
            "owner must reopen the replacement catalog database"
        );
    }

    /// A host whose source image is `entry` when the activation enters, and
    /// `current` at every later observation.
    struct MovedCurrentness {
        entry: std::sync::Mutex<Option<String>>,
        current: String,
    }

    impl ActivationCurrentness for MovedCurrentness {
        fn observe(&self) -> Result<Option<CurrentnessWitness>, CurrentnessUnknown> {
            let entry = self.entry.lock().unwrap().take();
            Ok(Some(CurrentnessWitness(
                entry.unwrap_or_else(|| self.current.clone()),
            )))
        }
    }

    /// Both reuse tiers re-observe the source image before republishing. A
    /// key that matched at entry does not republish an image that moved
    /// afterwards.
    #[test]
    #[hardwon(
        "#14705: the Tier 1 and Tier 2 republish paths did not re-observe the source image, so an image that moved after entry was republished"
    )]
    fn reuse_republishes_nothing_when_the_source_image_moves_after_entry() {
        use crate::analyzer::semantic_model::runtime::activation_reuse_counts;
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let evidence = intrinsic_language_evidence(&workspace);
        let activate = |entry: &str, current: &str| {
            with_workspace_activation_lock(
                &workspace,
                Arc::new(MovedCurrentness {
                    entry: std::sync::Mutex::new(Some(entry.to_owned())),
                    current: current.to_owned(),
                }),
                || {
                    activate_selected_workspace_semantic_sources_in_catalog(
                        &workspace,
                        &AnalyzerConfig::default(),
                        &catalog,
                        WorkspaceActivationSources {
                            catalog_root: &root,
                            workspace_model_root: None,
                            config: Some(&config),
                            intrinsic_shipped_models: false,
                        },
                        &evidence,
                        &cancellation,
                        &DependencyPackEcosystem::ALL,
                    )
                },
            )
            .unwrap()
            .unwrap()
        };
        let first = activate("a", "a");
        assert!(first.outcome.complete(), "{first:?}");
        let published = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .expect("the first activation published");

        // Unmoved: the retained activation replays.
        let before = activation_reuse_counts(workspace.analyzer().project().root());
        activate("a", "a");
        assert_eq!(
            activation_reuse_counts(workspace.analyzer().project().root()).0,
            before.0 + 1
        );

        // The key matches at entry, then the image moves: neither tier
        // republishes, acquisition publishes nothing, and the previous
        // publication stays.
        let before = activation_reuse_counts(workspace.analyzer().project().root());
        let moved = activate("a", "b");
        assert_eq!(
            activation_reuse_counts(workspace.analyzer().project().root()),
            before,
            "{moved:?}"
        );
        assert!(
            !matches!(
                moved.outcome.runtime,
                Some(crate::analyzer::semantic_model::SemanticModelRuntimeOutcome::Ready { .. })
            ),
            "{:?}",
            moved.outcome.runtime
        );
        assert!(Arc::ptr_eq(
            &published,
            &workspace
                .analyzer()
                .active_semantic_model_snapshot()
                .expect("the previous publication stays"),
        ));
        catalog.release_leases(&leases).unwrap();
    }

    #[test]
    fn reentering_the_activation_owner_is_a_typed_error_not_a_deadlock() {
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let sources = WorkspaceActivationSources {
            catalog_root: &root,
            workspace_model_root: Some(&root),
            config: Some(&config),
            intrinsic_shipped_models: true,
        };
        let nested =
            with_workspace_activation_lock(&workspace, Arc::new(PassThroughCurrentness), || {
                Ok((
                    activate_workspace_semantic_sources(
                        &workspace,
                        &AnalyzerConfig::default(),
                        sources,
                        &cancellation,
                    ),
                    workspace_activation_catalog(&workspace, &root, Some(&config)),
                ))
            })
            .unwrap();
        assert!(
            matches!(nested.0, Err(WorkspaceActivationError::Reentry { .. })),
            "{:?}",
            nested.0
        );
        assert!(
            matches!(nested.1, Err(WorkspaceActivationError::Reentry { .. })),
            "{:?}",
            nested.1.map(|_| ())
        );
        // The refused re-entry poisoned nothing: the owner still serves.
        workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
    }

    #[test]
    fn two_generations_share_one_retention_charge_and_small_budget_refuses_retention() {
        use crate::analyzer::semantic_model::runtime::retained_activation_refusals;
        use brokk_bifrost_core::retention_budget::AllocationCharge;

        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let evidence = intrinsic_language_evidence(&workspace);
        let activate = |ws: &WorkspaceAnalyzer, cat: &Arc<SemanticPackCatalog>| {
            with_workspace_activation_lock(ws, Arc::new(PassThroughCurrentness), || {
                activate_selected_workspace_semantic_sources_in_catalog(
                    ws,
                    &AnalyzerConfig::default(),
                    cat,
                    WorkspaceActivationSources {
                        catalog_root: &root,
                        workspace_model_root: None,
                        config: Some(&config),
                        intrinsic_shipped_models: false,
                    },
                    &evidence,
                    &cancellation,
                    &DependencyPackEcosystem::ALL,
                )
            })
            .unwrap()
            .unwrap()
        };

        // (a) Two generations alive at once hold one retained-activation charge,
        // and replacing the retained activation drops the previous charge.
        let first = activate(&workspace, &catalog);
        assert!(first.outcome.complete(), "{first:?}");
        let retained_first = workspace
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .retained_activation()
            .expect("first activation is retained");
        let update = WorkspaceActivationUpdateSource::new(
            Arc::clone(&catalog),
            first.registration_evidence.clone(),
            Some(&config),
            workspace.retention_budget(),
        )
        .unwrap();
        fs::write(root.join("app.rs"), "fn main() { let _v = 1; }").unwrap();
        let next = workspace.update_with_activation_context(
            &BTreeSet::from([crate::analyzer::ProjectFile::new(root.clone(), "app.rs")]),
            update.context(
                &AnalyzerConfig::default(),
                WorkspaceActivationSources {
                    catalog_root: &root,
                    workspace_model_root: None,
                    config: Some(&config),
                    intrinsic_shipped_models: false,
                },
                &evidence,
                &cancellation,
            ),
        );
        drop(update);
        let retained_next = next
            .analyzer()
            .snapshot_caches()
            .unwrap()
            .semantic_models()
            .retained_activation()
            .expect("second generation keeps the retained activation");
        assert!(
            Arc::ptr_eq(&retained_first, &retained_next),
            "two live generations must share one retained activation and one charge"
        );
        // Drop local handles and the superseded generation, force a replacement
        // via a catalog content-epoch change, and verify the old retained
        // activation (and its charge) is dropped.
        let weak_first = Arc::downgrade(&retained_first);
        let accounted_before_replace = next.retention_budget().accounted_bytes();
        drop(retained_first);
        drop(retained_next);
        drop(workspace);
        catalog
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1",
                [],
            )
            .unwrap();
        activate(&next, &catalog);
        assert!(
            weak_first.upgrade().is_none(),
            "replacing the retained activation must drop the previous one and its charge"
        );
        assert!(
            next.retention_budget().accounted_bytes() <= accounted_before_replace + 4096,
            "replacing the retained activation must not accumulate charges"
        );
        catalog.release_leases(&leases).unwrap();

        // (b) Small/full budget refuses retention and increments the refusal counter.
        let small_workspace = workspace_at(&root, AnalyzerConfig::default());
        let small_catalog =
            workspace_activation_catalog(&small_workspace, &root, Some(&config)).unwrap();
        let small_leases =
            bootstrap_semantic_model_catalog(&small_catalog, &ReleaseCoverage::WholeRelease)
                .unwrap()
                .unwrap()
                .leases;
        let _fill = AllocationCharge::acquire_required(
            small_workspace.retention_budget(),
            usize::try_from(small_workspace.retention_budget().capacity_bytes()).unwrap(),
        );
        let refusals_before = retained_activation_refusals();
        activate(&small_workspace, &small_catalog);
        assert!(
            retained_activation_refusals() > refusals_before,
            "a full budget must record a retention refusal"
        );
        assert!(
            small_workspace
                .analyzer()
                .snapshot_caches()
                .unwrap()
                .semantic_models()
                .retained_activation()
                .is_none(),
            "a refused activation must retain nothing"
        );
        small_catalog.release_leases(&small_leases).unwrap();
    }

    #[test]
    fn concurrent_activation_blocks_on_owner_mutex_and_reuses_published_activation() {
        use crate::analyzer::semantic_model::runtime::activation_reuse_counts;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        struct BlockingPublicationCurrentness {
            calls: AtomicUsize,
            entered: std::sync::Mutex<Option<mpsc::Sender<()>>>,
            release: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
        }

        impl ActivationCurrentness for BlockingPublicationCurrentness {
            fn observe(&self) -> Result<Option<CurrentnessWitness>, CurrentnessUnknown> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                if call == 1 {
                    if let Some(tx) = self.entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.release.lock().unwrap().take() {
                        rx.recv_timeout(Duration::from_secs(60))
                            .expect("watchdog: release signal never arrived");
                    }
                }
                Ok(None)
            }
        }

        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = Arc::new(workspace_at(&root, AnalyzerConfig::default()));
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        let evidence = intrinsic_language_evidence(&workspace);

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let currentness_a: Arc<dyn ActivationCurrentness> =
            Arc::new(BlockingPublicationCurrentness {
                calls: AtomicUsize::new(0),
                entered: std::sync::Mutex::new(Some(entered_tx)),
                release: std::sync::Mutex::new(Some(release_rx)),
            });

        let (done_a_tx, done_a_rx) = mpsc::channel();
        let ws_a = Arc::clone(&workspace);
        let cat_a = Arc::clone(&catalog);
        let root_a = root.clone();
        let cfg_a = config.clone();
        let ev_a = evidence.clone();
        let handle_a = std::thread::spawn(move || {
            let cancellation = crate::CancellationToken::new();
            let outcome = with_workspace_activation_lock(&ws_a, currentness_a, || {
                activate_selected_workspace_semantic_sources_in_catalog(
                    &ws_a,
                    &AnalyzerConfig::default(),
                    &cat_a,
                    WorkspaceActivationSources {
                        catalog_root: &root_a,
                        workspace_model_root: None,
                        config: Some(&cfg_a),
                        intrinsic_shipped_models: false,
                    },
                    &ev_a,
                    &cancellation,
                    &DependencyPackEcosystem::ALL,
                )
            })
            .unwrap()
            .unwrap();
            let _ = done_a_tx.send(outcome.outcome.complete());
        });

        entered_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("watchdog: thread A never reached publication commit");

        let (done_b_tx, done_b_rx) = mpsc::channel();
        let ws_b = Arc::clone(&workspace);
        let cat_b = Arc::clone(&catalog);
        let root_b = root.clone();
        let cfg_b = config.clone();
        let ev_b = evidence.clone();
        let handle_b = std::thread::spawn(move || {
            let cancellation = crate::CancellationToken::new();
            let before = activation_reuse_counts(ws_b.analyzer().project().root());
            let outcome =
                with_workspace_activation_lock(&ws_b, Arc::new(PassThroughCurrentness), || {
                    activate_selected_workspace_semantic_sources_in_catalog(
                        &ws_b,
                        &AnalyzerConfig::default(),
                        &cat_b,
                        WorkspaceActivationSources {
                            catalog_root: &root_b,
                            workspace_model_root: None,
                            config: Some(&cfg_b),
                            intrinsic_shipped_models: false,
                        },
                        &ev_b,
                        &cancellation,
                        &DependencyPackEcosystem::ALL,
                    )
                })
                .unwrap()
                .unwrap();
            let after = activation_reuse_counts(ws_b.analyzer().project().root());
            let _ = done_b_tx.send((outcome.outcome.complete(), after.0 > before.0));
        });

        std::thread::sleep(Duration::from_millis(50));
        release_tx.send(()).unwrap();

        assert!(
            done_a_rx
                .recv_timeout(Duration::from_secs(60))
                .expect("watchdog: thread A did not finish"),
            "thread A activation must complete"
        );
        let (b_complete, b_reused) = done_b_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("watchdog: thread B did not finish");
        assert!(b_complete, "thread B activation must complete");
        assert!(b_reused, "thread B must reuse thread A's activation");
        handle_a.join().unwrap();
        handle_b.join().unwrap();
        catalog.release_leases(&leases).unwrap();
    }

    #[test]
    fn concurrent_catalog_lease_writer_completes_cleanly_during_activation() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let root = temp.path().canonicalize().unwrap();
        let workspace = workspace_at(&root, AnalyzerConfig::default());
        let cancellation = crate::CancellationToken::new();
        let catalog = workspace_activation_catalog(&workspace, &root, Some(&config)).unwrap();
        let leases = bootstrap_semantic_model_catalog(&catalog, &ReleaseCoverage::WholeRelease)
            .unwrap()
            .unwrap()
            .leases;
        assert!(!leases.is_empty(), "bootstrap must install a leasable pack");
        let target_digest: String = catalog
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT manifest_digest FROM catalog_packs WHERE state = 'verified' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let evidence = intrinsic_language_evidence(&workspace);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = Arc::clone(&stop);
        let writer_catalog = Arc::clone(&catalog);
        let (writer_done_tx, writer_done_rx) = mpsc::channel();
        let writer = std::thread::spawn(move || {
            let mut cycles = 0usize;
            while !stop_writer.load(Ordering::Relaxed) || cycles < 3 {
                let lease = writer_catalog
                    .lease(
                        &target_digest,
                        "t10d-concurrent-writer",
                        Duration::from_secs(60),
                    )
                    .unwrap();
                let token = lease.into_token(target_digest.clone());
                assert!(
                    writer_catalog
                        .renew_leases(std::slice::from_ref(&token), Duration::from_secs(120))
                        .unwrap()
                );
                writer_catalog
                    .release_leases(std::slice::from_ref(&token))
                    .unwrap();
                cycles += 1;
            }
            let _ = writer_done_tx.send(cycles);
        });

        let activate = || {
            with_workspace_activation_lock(&workspace, Arc::new(PassThroughCurrentness), || {
                activate_selected_workspace_semantic_sources_in_catalog(
                    &workspace,
                    &AnalyzerConfig::default(),
                    &catalog,
                    WorkspaceActivationSources {
                        catalog_root: &root,
                        workspace_model_root: None,
                        config: Some(&config),
                        intrinsic_shipped_models: false,
                    },
                    &evidence,
                    &cancellation,
                    &DependencyPackEcosystem::ALL,
                )
            })
            .unwrap()
            .unwrap()
        };

        let first = activate();
        assert!(first.outcome.complete(), "{first:?}");
        let snap_first = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .expect("first activation published");
        let second = activate();
        assert!(second.outcome.complete(), "{second:?}");
        let snap_second = workspace
            .analyzer()
            .active_semantic_model_snapshot()
            .expect("second activation published");
        assert!(
            Arc::ptr_eq(&snap_first, &snap_second),
            "concurrent lease writes must not break activation reuse"
        );

        stop.store(true, Ordering::Relaxed);
        let cycles = writer_done_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("watchdog: concurrent lease writer did not finish");
        assert!(cycles >= 3);
        writer.join().unwrap();
        catalog.release_leases(&leases).unwrap();
    }

    #[test]
    #[hardwon("#6397: intrinsic leases ended in the activation prelude")]
    fn intrinsic_leases_span_prelude_and_release_on_error() {
        let _ = install_semantic_model_catalog_bootstrap(bootstrap_intrinsic_fixtures);
        let config =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":[]}"#).unwrap();
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("app.rs"), "fn main() {}").unwrap();
        let workspace = workspace_at(temp.path(), AnalyzerConfig::default());
        let catalog = std::sync::Arc::new(
            SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap(),
        );
        let sources = WorkspaceActivationSources {
            catalog_root: temp.path(),
            workspace_model_root: None,
            config: Some(&config),
            intrinsic_shipped_models: true,
        };
        let prelude = workspace_activation_prelude(
            &workspace,
            &catalog,
            &sources,
            &[],
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            &ReleaseCoverage::WholeRelease,
            None,
            &workspace_pack_ecosystems(&workspace, sources.config),
        )
        .unwrap()
        .unwrap();
        let connection = rusqlite::Connection::open(catalog.root().join("catalog.db")).unwrap();
        let count = || -> i64 {
            connection
                .query_row("SELECT count(*) FROM catalog_leases", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(count(), 2, "prelude must retain intrinsic leases");
        let transaction = workspace.begin_semantic_model_activation();
        transaction
            .record_default_workspace_selection(&catalog, &AnalyzerConfig::default(), sources)
            .unwrap();
        transaction
            .retain_catalog_capability(std::sync::Arc::new(
                WorkspaceActivationUpdateSource::new(
                    std::sync::Arc::clone(&catalog),
                    vec![],
                    Some(&config),
                    workspace.retention_budget(),
                )
                .unwrap(),
            ))
            .unwrap();
        transaction
            .record_semantic_model_activation_failure("committed repairable selection".into());
        workspace.retire_semantic_model_activation();
        let refused = with_released_activation_leases(&catalog, &prelude.leases, || {
            transaction.retain_catalog_prelude(
                &prelude.registration_evidence,
                prelude.release_selection.clone(),
                prelude.release_bundle_witness.clone(),
            )?;
            Ok(())
        });
        assert!(matches!(
            refused,
            Err(WorkspaceActivationError::Catalog(CatalogError::Cancelled))
        ));
        assert_eq!(
            count(),
            0,
            "revision refusal after prelude must release intrinsic leases"
        );
        drop(transaction);

        fs::create_dir_all(temp.path().join(".bifrost")).unwrap();
        fs::write(
            temp.path().join(WORKSPACE_SEMANTIC_MODEL_DIRECTORY),
            "not a directory",
        )
        .unwrap();
        let sources = WorkspaceActivationSources {
            workspace_model_root: Some(temp.path()),
            ..sources
        };
        let error = workspace_activation_prelude(
            &workspace,
            &catalog,
            &sources,
            &[],
            &crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
            &ReleaseCoverage::WholeRelease,
            None,
            &workspace_pack_ecosystems(&workspace, sources.config),
        )
        .err()
        .expect("invalid model root must fail");
        assert!(
            matches!(error, WorkspaceActivationError::WorkspaceModels(_)),
            "{error}"
        );
        assert_eq!(count(), 0, "failed prelude must release intrinsic leases");
    }

    #[test]
    fn source_toolchain_activation_preserves_partially_premerged_bindings() {
        use brokk_bifrost_core::analyzer::config::JvmSourceToolchainBinding;
        let temp = TempDir::new().unwrap();
        fs::write(temp.path().join("App.java"), "class App {}").unwrap();
        let bindings = [
            JvmSourceToolchainBinding::new(PathBuf::from("old"), PathBuf::from("jdk21")),
            JvmSourceToolchainBinding::new(PathBuf::from("new"), PathBuf::from("jdk22")),
        ];
        for bindings in [bindings.to_vec(), bindings.into_iter().rev().collect()] {
            let mut full = AnalyzerConfig::default();
            full.jvm.standard_library_discovery.source_toolchains = bindings;
            let workspace = workspace_at(temp.path(), full.clone());
            let mut partial = full.clone();
            partial
                .jvm
                .standard_library_discovery
                .source_toolchains
                .truncate(1);
            let merged = activation_config_with_source_toolchains(&workspace, &partial, None);
            // Independent source selection is the consumer of the preserved
            // bindings; either source tree must still select its own JDK.
            for (path, expected) in [("old/App.java", "jdk21"), ("new/App.java", "jdk22")] {
                let file = crate::ProjectFile::new(temp.path().to_path_buf(), path);
                assert_eq!(
                    merged
                        .jvm
                        .standard_library_discovery
                        .selected_jdk_home_for_file(&file),
                    Ok(Path::new(expected))
                );
                assert_eq!(
                    merged
                        .jvm
                        .standard_library_discovery
                        .selected_jdk_home_for_file(&file),
                    full.jvm
                        .standard_library_discovery
                        .selected_jdk_home_for_file(&file)
                );
            }
        }
    }

    #[test]
    fn python_runtime_scopes_accept_root_and_reject_portable_path_escapes() {
        let source = |scope: &str| {
            serde_json::json!({
            "schema_version": 1,
            "ecosystems": ["python"],
            "python_runtime_environments": [{
                "source_root": scope,
                "artifacts": [{ "archive_path": "wheels/example.whl", "installed_root": "venv/site-packages" }]
            }]
        }).to_string()
        };
        let config = parse_workspace_packs_config(&source(".")).unwrap();
        assert_eq!(
            config.python_runtime_environments()[0].source_root,
            PathBuf::from(".")
        );
        for scope in [
            "../outside",
            "./../outside",
            "/absolute",
            "C:outside",
            "C:\\outside",
            "\\server\\share",
            "",
        ] {
            let error = parse_workspace_packs_config(&source(scope)).unwrap_err();
            assert!(
                matches!(error, WorkspacePacksDocumentError::Validation(
                WorkspacePacksValidationError::InvalidPythonRuntimePath { ref path, .. }
            ) if path == Path::new(scope)),
                "{error:?}"
            );
        }
        for (scope, expected) in [
            ("src/./application", "src/application"),
            ("./src", "src"),
            ("./src/./application", "src/application"),
        ] {
            let config = parse_workspace_packs_config(&source(scope)).unwrap();
            let canonical = parse_workspace_packs_config(&source(expected)).unwrap();
            assert_eq!(
                config.python_runtime_environments()[0].source_root,
                PathBuf::from(expected)
            );
            assert_eq!(
                config.python_runtime_environments(),
                canonical.python_runtime_environments()
            );
        }
    }

    #[test]
    fn a_valid_document_normalizes_sorted_deduplicated_ecosystems() {
        let config = parse_workspace_packs_config(
            r#"{
                "schema_version": 1,
                "catalog": ".bifrost/packs-catalog",
                "ecosystems": ["python", "jvm"]
            }"#,
        )
        .unwrap();
        assert_eq!(config.schema_version(), 1);
        assert_eq!(config.catalog(), Some(Path::new(".bifrost/packs-catalog")));
        assert_eq!(
            config.ecosystems(),
            [
                DependencyPackEcosystem::Jvm,
                DependencyPackEcosystem::Python
            ]
        );
        assert!(config.enable().is_empty());
    }

    #[test]
    #[hardwon(
        "#1937: authored enable controls were ignored, so review-required packs could not activate"
    )]
    fn a_document_that_names_enable_entries_exposes_them_in_order() {
        let config = parse_workspace_packs_config(
            r#"{
                "schema_version": 1,
                "ecosystems": ["jvm"],
                "enable": ["acme.sanitizers", "acme.frameworks"]
            }"#,
        )
        .unwrap();
        assert_eq!(config.enable(), ["acme.sanitizers", "acme.frameworks"]);
    }

    #[test]
    #[hardwon(
        "#1937: packs documents without enable must allow review-required activation to be opted in"
    )]
    fn a_document_that_omits_enable_still_parses_with_an_empty_list() {
        let config =
            parse_workspace_packs_config(r#"{ "schema_version": 1, "ecosystems": ["jvm"] }"#)
                .unwrap();
        assert!(config.enable().is_empty());
    }

    #[test]
    fn obsolete_review_receipts_require_explicit_configuration_migration() {
        let mut document = serde_json::json!({
            "schema_version": 1,
            "catalog": ".bifrost/packs-catalog",
            "ecosystems": ["jvm"],
            "enable": ["acme.sanitizers"],
            "accept_reviews": [{
                "pack_id": "acme.sanitizers",
                "manifest_digest": "11".repeat(32)
            }]
        });
        let error = parse_workspace_packs_config(&document.to_string()).unwrap_err();
        assert!(
            matches!(&error, WorkspacePacksDocumentError::JsonDecode { message, .. }
                if message.contains("unknown field `accept_reviews`")),
            "an old receipt must not be silently reinterpreted: {error}"
        );

        document.as_object_mut().unwrap().remove("accept_reviews");
        let config = parse_workspace_packs_config(&document.to_string()).unwrap();
        assert_eq!(config.catalog(), Some(Path::new(".bifrost/packs-catalog")));
        assert_eq!(config.ecosystems(), [DependencyPackEcosystem::Jvm]);
        assert_eq!(config.enable(), ["acme.sanitizers"]);
    }
    #[test]
    fn every_ecosystem_label_round_trips_through_the_document() {
        for ecosystem in DependencyPackEcosystem::ALL {
            let source = format!(
                r#"{{ "schema_version": 1, "ecosystems": ["{}"] }}"#,
                ecosystem.label()
            );
            let config = parse_workspace_packs_config(&source).unwrap();
            assert_eq!(config.ecosystems(), [ecosystem]);
            assert_eq!(config.catalog(), None);
        }
    }

    #[test]
    fn malformed_documents_report_typed_errors() {
        for (source, expected_line, expected_column) in [
            ("{ not json", 1, 3),
            ("{\n\"schema_version\":1,\n\"ecosystems\": ?\n}", 3, 15),
        ] {
            let error = parse_workspace_packs_config(source).unwrap_err();
            assert!(
                matches!(error, WorkspacePacksDocumentError::JsonDecode {line, column, ..}
                if (line, column) == (expected_line, expected_column)),
                "{error:?}"
            );
        }
        assert!(matches!(
            parse_workspace_packs_config(r#"{ "schema_version": 2, "ecosystems": ["jvm"] }"#),
            Err(WorkspacePacksDocumentError::Validation(
                WorkspacePacksValidationError::UnsupportedSchemaVersion { observed: 2 }
            ))
        ));
        assert!(matches!(
            parse_workspace_packs_config(r#"{ "schema_version": 1, "ecosystems": [] }"#),
            Ok(config) if config.ecosystems().is_empty()
        ));
        assert!(matches!(
            parse_workspace_packs_config(r#"{ "schema_version": 1, "ecosystems": ["jdk"] }"#),
            Err(WorkspacePacksDocumentError::Validation(
                WorkspacePacksValidationError::UnknownEcosystem { .. }
            ))
        ));
        assert!(matches!(
            parse_workspace_packs_config(
                r#"{ "schema_version": 1, "ecosystems": ["jvm", "jvm"] }"#
            ),
            Err(WorkspacePacksDocumentError::Validation(
                WorkspacePacksValidationError::DuplicateEcosystem {
                    ecosystem: DependencyPackEcosystem::Jvm
                }
            ))
        ));
        assert!(matches!(
            parse_workspace_packs_config(
                r#"{ "schema_version": 1, "ecosystems": ["jvm"], "unknown": true }"#
            ),
            Err(WorkspacePacksDocumentError::JsonDecode { .. })
        ));
        assert!(matches!(
            parse_workspace_packs_config(
                r#"{ "schema_version": 1, "catalog": "../outside", "ecosystems": ["jvm"] }"#
            ),
            Err(WorkspacePacksDocumentError::Validation(
                WorkspacePacksValidationError::InvalidCatalogPath {
                    reason: WorkspacePathError::ParentComponent
                }
            ))
        ));
    }

    #[test]
    fn the_conventional_document_loads_from_the_workspace_root() {
        let temp = TempDir::new().unwrap();
        fs::create_dir(temp.path().join(".bifrost")).unwrap();
        fs::write(
            temp.path().join(WORKSPACE_PACKS_DOCUMENT_PATH),
            r#"{ "schema_version": 1, "ecosystems": ["cargo"] }"#,
        )
        .unwrap();
        let config = load_workspace_packs_config_at(temp.path())
            .unwrap()
            .expect("document present");
        assert_eq!(config.ecosystems(), [DependencyPackEcosystem::Cargo]);
    }
}

#[cfg(test)]
mod bootstrap_capture_tests {
    use super::*;
    use crate::analyzer::{MultiAnalyzer, capture_query_reads};

    #[test]
    fn bootstrap_handle_selection_has_no_workspace_input() {
        let analyzer = MultiAnalyzer::default();
        let before = SEMANTIC_MODEL_CATALOG_BOOTSTRAP
            .get()
            .map(|hook| *hook as usize);
        let (_, reads) = capture_query_reads(&analyzer, || {
            assert_eq!(
                before,
                SEMANTIC_MODEL_CATALOG_BOOTSTRAP
                    .get()
                    .map(|hook| *hook as usize)
            );
        });
        assert!(reads.keys().is_empty());
    }
}

#[cfg(test)]
mod release_coverage_tests {
    use super::*;

    #[test]
    fn release_coverage_identity_and_union() {
        let mut left = CoveredRelease::default();
        left.languages
            .extend(["java".to_owned(), "rust".to_owned()]);
        left.pairs.extend([
            ("python".to_owned(), "pypi".to_owned()),
            ("go".to_owned(), "go".to_owned()),
        ]);
        let mut reverse = CoveredRelease::default();
        reverse
            .languages
            .extend(["rust".to_owned(), "java".to_owned()]);
        reverse.pairs.extend([
            ("go".to_owned(), "go".to_owned()),
            ("python".to_owned(), "pypi".to_owned()),
        ]);
        assert_eq!(
            ReleaseCoverage::Covered(left.clone()).identity(),
            ReleaseCoverage::Covered(reverse).identity()
        );
        let original = ReleaseCoverage::Covered(left.clone()).identity();
        left.productions.insert("a".to_owned());
        assert_ne!(original, ReleaseCoverage::Covered(left.clone()).identity());
        assert!(ReleaseCoverage::Covered(left.clone()).covers_production("a", "other", "other"));
        assert_eq!(
            ReleaseCoverage::Covered(left).union(&ReleaseCoverage::WholeRelease),
            ReleaseCoverage::WholeRelease
        );
    }
}
