//! Reproducible, content-addressed release bundles for pinned API packs.
//!
//! The pinned-spec schema is ecosystem neutral. One spec kind exists for each
//! producer family that can consume one pinned exact artifact today: the JVM
//! source archives, Java class JARs, TypeScript declaration files, .NET
//! assemblies, rustdoc JSON documents, Python stub trees, npm packages, Go
//! modules, Ruby gem archives, Composer packages, and PHP declaration stub
//! trees. A spec that names an unknown family fails parsing, it is never
//! skipped.
//!
//! Four of those families -- npm, Go, Ruby, Composer -- have no on-disk
//! installed layout to derive their structure from when a pinned spec is
//! authored, unlike a workspace dependency adapter, which learns that
//! structure from a lockfile or `go list`. Their pinned kinds name the
//! structure explicitly instead: `NpmPackage` and `GoModule` name each
//! declaration file's or source file's owning module/package, and
//! `ComposerPackage` names each autoload rule's admitted files. `RubyGemArchive`
//! needs none of this: a `.gem` file is already the exact artifact its
//! dependency adapter reads, so it is promoted unchanged.
//!
//! Existing pinned specs continue to parse as schema version 1. Version 2 adds
//! an optional exact per-shard activation map for authored semantic models;
//! generated pack inputs retain their existing fields and meaning.
//!
//! Extraction rejects are a structured burn-down artifact: `rejects.json`
//! lists every rejected entry with its reject reason, is content-addressed by
//! `SHA256SUMS`, and is validated by `verify` so pack completeness converges
//! release over release.

use brokk_bifrost_csharp_analysis::CSharpAssemblyPackProducer;
use brokk_bifrost_ruby_analysis::RubyGemArchivePackProducer;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
use brokk_bifrost_analysis::analyzer::FileSetProject;
use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic_model::GoPinnedPackage as AnalysisGoPinnedPackage;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchDisposition;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    AcquisitionReceiptRelease, AcquisitionReceiptSource, ActivationSelector, ArtifactEncoding,
    ArtifactProducerLimits, ArtifactProduction, ArtifactProductionRequest,
    AuthoredSemanticModelPack, CatalogCoordinate, CatalogLeaseToken, CatalogOptions, Compatibility,
    CompiledPackManifest, CompiledSemanticModelPack, CompilerOptions, Completeness, DecodeLimits,
    DependencyArtifactRole, DependencyPackAdapter, DependencyPackLimits, DurablePackSource,
    DurablePackSourceKind, ExactArtifact, ExactDependencyArtifact, ExpectedReleaseInstall,
    ExternalArtifactKind, GENERATED_PRODUCTION_CACHE_VERSION, GeneratedProductionKey,
    PackExtractionAccounting, ProcedureSummaryMemberKey, ProducerDiagnostic,
    ProducerDiagnosticSeverity, Provenance, ResolvedActiveSemanticModels, ReuseDecision,
    SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS, Safety, SemanticModelActivationControl,
    SemanticModelActivationEvidence, SemanticModelActivationRequest, SemanticModelControlAction,
    SemanticModelControlScope, SemanticModelPackSelector, SemanticModelResolutionOutcome,
    SemanticModelRuntimeOutcome, SemanticPackCatalog, acquire_active_semantic_models,
    compile_exact_dependency_production, compile_pack, decode_manifest, lowest_schema_version,
    read_exact_artifact, read_exact_source_set, resolve_active_semantic_models,
    verify_recorded_generated_production_digest,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    PackExtractionGap, PackExtractionSourceEntry,
};
use brokk_bifrost_analysis::analyzer::store::active_models::{
    ActivatedSemanticModelRecord, SemanticModelMatch,
};
use brokk_bifrost_jvm_analysis::analyzer::JavaJarPackProducer;
use brokk_bifrost_jvm_analysis::analyzer::JdkSourceArchiveLayout;
use brokk_bifrost_jvm_analysis::analyzer::JdkSourceArchivePackProducer;
use brokk_bifrost_jvm_analysis::analyzer::JdkVersion;
use brokk_bifrost_jvm_analysis::analyzer::JvmDependencyPackAdapter;
use brokk_bifrost_jvm_analysis::analyzer::KotlinSourceJarPackProducer;
use brokk_bifrost_jvm_analysis::analyzer::ScalaSourceJarPackProducer;

use brokk_bifrost_go_analysis::GoModulePackProducer;
use brokk_bifrost_js_ts_analysis::TypeScriptDeclarationPackProducer;
use brokk_bifrost_php_analysis::analyzer::php::{
    ComposerPackagePackProducer, ComposerPinnedAutoloadRule, PhpDeclarationStubPackProducer,
};
use brokk_bifrost_python_analysis::PythonArtifactPackProducer;
use brokk_bifrost_rust_analysis::RustdocJsonPackProducer;
use semver::{Op, Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, tempdir};

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::{NameSelector, VersionConstraint};

#[cfg(feature = "download")]
use brokk_bifrost_analysis::analyzer::semantic_model::AcquisitionReceiptRequest;

pub const PACK_SPEC_SCHEMA_VERSION: u32 = 3;
/// Schema 5 transports verified consumed slots for generated productions.
/// Schema 4 added the `rule` and `runtime_exposure` measurement lookups
/// (#8324). Readers that know only schema 3 reject them, so a packs release
/// declares the schema in its `release_index` axis and older engines skip it.
pub const RELEASE_BUNDLE_SCHEMA_VERSION: u32 = 5;
/// Schema 3 bundles are schema 4 bundles without the new lookup kinds.
pub const READABLE_RELEASE_BUNDLE_SCHEMA_VERSIONS: &[u32] = &[3, 4, RELEASE_BUNDLE_SCHEMA_VERSION];

fn current_release_generator() -> ReleaseGenerator {
    ReleaseGenerator {
        name: "brokk-bifrost-semantic-packs".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// Bounds for pinned source-set inputs, matching the workspace dependency
/// scanner's `DependencyPackLimits` defaults.
const MAX_SOURCE_SET_FILES: usize = 100_000;
// Twice the downloaded archive's entire extracted-byte allowance. Local
// bundles may be larger, so leave substantial room for existing indexes.
const MAX_RELEASE_INDEX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_SOURCE_SET_PATH_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedPackSpec {
    pub schema_version: u32,
    pub pack_id: String,
    pub pack_version: String,
    pub ecosystem: String,
    pub kind: PinnedPackKind,
    pub artifact: PinnedArtifact,
    pub compatibility: Compatibility,
    pub activation: Vec<ActivationSelector>,
    pub provenance: Provenance,
    pub license: String,
    pub safety: Safety,
    pub notices: Vec<String>,
    pub measurement_activation: ActivationSelector,
    pub measurement_queries: Vec<PinnedLookupQuery>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedShardActivationPin {
    pub shard_id: String,
    pub activation: Vec<ActivationSelector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PinnedLookupQuery {
    Type {
        name: String,
    },
    Member {
        owner: String,
        name: String,
    },
    Procedure {
        language: String,
        owner: String,
        name: String,
        has_receiver: bool,
        parameter_count: u32,
    },
    /// A generator rule by id, for authored models whose shards carry only
    /// rules.
    Rule {
        id: String,
    },
    /// A runtime-global exposure by `exposureId`, for authored models whose
    /// shards carry only runtime values.
    RuntimeExposure {
        exposure_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "artifact_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PinnedPackKind {
    JdkSourceZip {
        layout: PinnedJdkSourceLayout,
    },
    KotlinSourceJar,
    ScalaSourceJar,
    JavaSourceJar,
    JavaClassJar,
    TypeScriptDeclarationFile,
    TypeScriptLibrarySet {
        manifest: String,
        libraries: Vec<PinnedTypeScriptLibrary>,
    },
    DotNetAssembly,
    RustdocJson,
    RustdocJsonSet {
        crates: Vec<PinnedRustdocCrate>,
    },
    /// One pinned Python stub tree. The generate artifact argument names the
    /// tree root directory; `stubs` lists seed `.pyi` files relative to that
    /// root. Generation discovers their local import closure and pins the
    /// canonical source-set digest over all loaded paths and bytes.
    PythonStub {
        stubs: Vec<String>,
    },
    /// One exact, reviewed semantic-model source. Unlike the artifact-backed
    /// producer families, this input is already an authored pack and must be
    /// compiled directly without being classified as generated declarations.
    AuthoredSemanticModel {
        #[serde(
            default,
            deserialize_with = "deserialize_present_shard_activation_pins",
            skip_serializing_if = "Option::is_none"
        )]
        shard_activation_pins: Option<Vec<PinnedShardActivationPin>>,
    },
    /// One pinned npm package: its manifest plus the pinned TypeScript
    /// declaration files that make up its public surface. `manifest` names
    /// the pinned `package.json` path; each entry in `declarations` names its
    /// own importable module explicitly, mirroring how npm's subpath exports
    /// work, since a pinned tree has no installed `node_modules` layout to
    /// derive that mapping from.
    NpmPackage {
        manifest: String,
        declarations: Vec<PinnedNpmDeclaration>,
    },
    /// One pinned Go module's exact `.go` source set, grouped into the
    /// packages the spec names explicitly. There is no `go list` invocation
    /// available to derive package boundaries from a bare source tree, so the
    /// spec names each package's import path, declared name, and files the
    /// same way `PythonStub` names its files.
    GoModule {
        packages: Vec<PinnedGoPackage>,
    },
    /// One pinned `.gem` archive, read and projected exactly as the Ruby
    /// dependency adapter projects an installed gem: RBS is authoritative
    /// where present, Sorbet RBI and plain Ruby fill the remainder.
    RubyGemArchive,
    /// One pinned Composer package's exact PHP source set, grouped into the
    /// autoload rules the spec names explicitly. There is no installed vendor
    /// tree available to derive PSR-4/classmap/files rules from, so the spec
    /// names each rule and the files it admits directly.
    ComposerPackage {
        rules: Vec<PinnedComposerAutoloadRule>,
    },
    /// One pinned tree of plain PHP declaration stubs: PHP source that states
    /// the runtime's own classes, interfaces, constants and functions with
    /// native signatures and empty bodies. `stubs` lists the pinned `.php`
    /// files relative to the tree root, and the pinned artifact digest is the
    /// canonical source-set digest over those paths and bytes, exactly as
    /// `PythonStub` pins a typeshed slice.
    ///
    /// This is not `ComposerPackage` with different files. A Composer package
    /// is code that runs and autoloads under rules the spec must name; a stub
    /// tree describes code no file in any workspace contains, so it carries no
    /// autoload rules and its declarations take the `php` runtime ecosystem.
    PhpDeclarationStub {
        stubs: Vec<String>,
    },
}

fn deserialize_present_shard_activation_pins<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<PinnedShardActivationPin>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<PinnedShardActivationPin>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedNpmDeclaration {
    pub module: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedTypeScriptLibrary {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedRustdocCrate {
    #[serde(default)]
    pub origin: brokk_bifrost_analysis::analyzer::semantic_model::model::RustdocOrigin,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedGoPackage {
    pub import_path: String,
    pub name: String,
    pub files: Vec<String>,
}

/// `namespace_prefix` is Bifrost's canonical dotted namespace form (e.g.
/// `Vendor.Widget`, not `Vendor\Widget\`), matching how the pack's declared
/// type names are stored and how a measurement query names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum PinnedComposerAutoloadRule {
    Psr4 {
        namespace_prefix: String,
        files: Vec<String>,
    },
    Classmap {
        files: Vec<String>,
    },
    Files {
        files: Vec<String>,
    },
}

impl PinnedComposerAutoloadRule {
    fn files(&self) -> &[String] {
        match self {
            Self::Psr4 { files, .. } | Self::Classmap { files } | Self::Files { files } => files,
        }
    }

    fn to_producer_rule(&self) -> ComposerPinnedAutoloadRule {
        match self {
            Self::Psr4 {
                namespace_prefix,
                files,
            } => ComposerPinnedAutoloadRule::Psr4 {
                namespace_prefix: namespace_prefix.clone(),
                files: files.clone(),
            },
            Self::Classmap { files } => ComposerPinnedAutoloadRule::Classmap {
                files: files.clone(),
            },
            Self::Files { files } => ComposerPinnedAutoloadRule::Files {
                files: files.clone(),
            },
        }
    }
}

impl PinnedPackKind {
    fn artifact_kind(&self) -> Option<ExternalArtifactKind> {
        Some(match self {
            Self::JdkSourceZip { .. } => ExternalArtifactKind::JdkSourceZip,
            Self::KotlinSourceJar => ExternalArtifactKind::KotlinSourceJar,
            Self::ScalaSourceJar => ExternalArtifactKind::ScalaSourceJar,
            Self::JavaSourceJar => ExternalArtifactKind::JavaSourceJar,
            Self::JavaClassJar => ExternalArtifactKind::JavaClassJar,
            Self::TypeScriptDeclarationFile => ExternalArtifactKind::TypeScriptDeclarationFile,
            Self::TypeScriptLibrarySet { .. } => ExternalArtifactKind::TypeScriptLibrarySet,
            Self::DotNetAssembly => ExternalArtifactKind::DotNetAssembly,
            Self::RustdocJson => ExternalArtifactKind::RustdocJson,
            Self::RustdocJsonSet { .. } => ExternalArtifactKind::RustdocJsonSet,
            Self::PythonStub { .. } => ExternalArtifactKind::PythonStub,
            Self::NpmPackage { .. } => ExternalArtifactKind::NpmPackageManifest,
            Self::GoModule { .. } => ExternalArtifactKind::GoSourceSet,
            Self::RubyGemArchive => ExternalArtifactKind::RubyGemArchive,
            Self::ComposerPackage { .. } => ExternalArtifactKind::ComposerPackageSourceSet,
            Self::PhpDeclarationStub { .. } => ExternalArtifactKind::PhpDeclarationStub,
            Self::AuthoredSemanticModel { .. } => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinnedJdkSourceLayout {
    ModulePrefixed,
    Flat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedArtifact {
    pub file_name: String,
    pub sha256: String,
    pub url: Option<String>,
    pub container: Option<PinnedArtifactContainer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedArtifactContainer {
    pub file_name: String,
    pub sha256: String,
    pub url: String,
    pub artifact_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBundleIndex {
    pub schema_version: u32,
    pub generator: ReleaseGenerator,
    pub packs: Vec<ReleasePack>,
    /// Exact dependency productions are separate from curated release packs.
    /// The latter are selected by their reviewed upstream identity; these
    /// entries are selected by the runtime generated-production key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generated_productions: Vec<ReleaseGeneratedProduction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseGenerator {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePack {
    pub pack_id: String,
    pub pack_version: String,
    pub language: String,
    pub ecosystem: String,
    pub artifact: PinnedArtifact,
    pub artifact_bytes: u64,
    pub manifest: ReleaseAsset,
    pub manifest_semantic_sha256: String,
    pub manifest_content_sha256: String,
    pub completeness: Completeness,
    pub compatibility: Compatibility,
    pub provenance: Provenance,
    pub license: String,
    pub notices: Vec<ReleaseNotice>,
    pub shards: Vec<ReleaseShard>,
    /// Receipt from the artifact producer for this exact compiled pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_report:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport>,
}

fn use_typed_receipt(manifest: &CompiledPackManifest, report_present: bool) -> bool {
    manifest.schema_version >= 48 && (report_present || (manifest.extraction.is_some()
        && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
            &manifest.language, manifest.schema_version)))
}

fn release_error_count(rejects: &[ReleaseReject]) -> u64 {
    u64::try_from(
        rejects
            .iter()
            .filter(|r| {
                r.severity == ReleaseRejectSeverity::Error
                    || matches!(
                        r.code.as_str(),
                        "scala.extraction.duplicate_declaration"
                            | "scala.extraction.source_ambiguous"
                    )
            })
            .count(),
    )
    .unwrap_or(u64::MAX)
}

fn decide_release_pack(
    validated: &brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
    report: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport,
    >,
    rejects: &[ReleaseReject],
    suppressed: u64,
) -> Result<PackExtractionAccounting, BundleError> {
    brokk_bifrost_analysis::analyzer::semantic_model::dependency::decide_release_pack_admission(
        &validated.validated().manifest,
        Some(validated),
        report,
        Some(&extraction_accounting(rejects, suppressed)),
        release_error_count(rejects),
        suppressed,
    )
    .map(|decision| decision.expect("decoded pack has a final admission decision"))
    .map_err(|error| BundleError::new(error.to_string()))
}

impl ReleaseGeneratedProduction {
    fn install_in(
        &self,
        catalog: &SemanticPackCatalog,
        key: &GeneratedProductionKey,
        pack: &CompiledSemanticModelPack,
        source: &DurablePackSource,
        extraction: &PackExtractionAccounting,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::GeneratedInstallOutcome,
        brokk_bifrost_analysis::analyzer::semantic_model::CatalogError,
    > {
        if use_typed_receipt(&pack.manifest, self.loss_report.is_some()) {
            let fallback = Default::default();
            let report = self.loss_report.as_ref().unwrap_or(&fallback);
            let errors = release_error_count(&self.rejects);
            return match self.input_slots.as_deref() {
                Some(slots) => catalog.install_release_generated_typed(
                    key,
                    pack,
                    source,
                    report,
                    errors,
                    self.suppressed_rejects,
                    slots,
                ),
                None => catalog.install_legacy_release_generated_typed(
                    key,
                    pack,
                    source,
                    report,
                    errors,
                    self.suppressed_rejects,
                ),
            };
        }
        match self.input_slots.as_deref() {
            Some(slots) => catalog.install_release_generated(key, pack, source, extraction, slots),
            None => catalog.install_legacy_release_generated(key, pack, source, extraction),
        }
    }
}

/// One exact dependency production emitted by the runtime adapter during
/// release qualification. This is intentionally separate from [`ReleasePack`]
/// so a curated pack can retain its upstream producer identity and exhaustive
/// extraction report without being mistaken for a generated cache entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseGeneratedProduction {
    /// The curated release recipe that supplied the exact artifact bytes.
    pub source_pack_id: String,
    pub source_pack_version: String,
    pub artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_slots:
        Option<Vec<brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact>>,
    pub input_digest: String,
    pub producer_name: String,
    pub producer_version: String,
    pub schema_version: u32,
    pub cache_version: u32,
    pub production_digest: String,
    pub pack_id: String,
    pub pack_version: String,
    pub language: String,
    pub ecosystem: String,
    pub manifest: ReleaseAsset,
    pub manifest_semantic_sha256: String,
    pub manifest_content_sha256: String,
    pub completeness: Completeness,
    pub shards: Vec<ReleaseShard>,
    pub rejects: Vec<ReleaseReject>,
    pub suppressed_rejects: u64,
    /// Explicit producer loss accounting for generated semantic schema 48 and later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_report:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAsset {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseNotice {
    pub source_path: String,
    pub asset: ReleaseAsset,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseShard {
    pub shard_id: String,
    pub asset: ReleaseAsset,
    pub encoding: ArtifactEncoding,
    pub raw_bytes: u64,
    pub records: u64,
    pub semantic_sha256: String,
    pub content_sha256: String,
}

/// The structured extraction burn-down artifact stored as `rejects.json`.
///
/// One entry exists for every producer diagnostic recorded while extracting a
/// pinned artifact, so a partial pack names exactly which inputs it dropped
/// and why. The file is deterministic for the same pinned inputs and is part
/// of the checksummed release inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBundleRejects {
    pub schema_version: u32,
    pub generator: ReleaseGenerator,
    pub packs: Vec<ReleasePackRejects>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePackRejects {
    pub pack_id: String,
    pub pack_version: String,
    pub completeness: Completeness,
    pub rejects: Vec<ReleaseReject>,
    pub suppressed_rejects: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseReject {
    pub severity: ReleaseRejectSeverity,
    pub code: String,
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseRejectSeverity {
    Warning,
    Error,
}

impl Display for ReleaseRejectSeverity {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Warning => "warning",
            Self::Error => "error",
        })
    }
}

/// One verified release bundle: the canonical index and the structured
/// extraction burn-down report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBundle {
    pub index: ReleaseBundleIndex,
    pub rejects: ReleaseBundleRejects,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeneratedProductionReuse {
    Eligible,
    StaleCache { recorded: u32, current: u32 },
    StaleSchema { recorded: u32, current: u32 },
}

pub(crate) struct VerifiedReleaseBundle {
    bundle: ReleaseBundle,
    generated_reuse: Vec<GeneratedProductionReuse>,
    curated_packs: Vec<CompiledSemanticModelPack>,
    curated_witnesses:
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack>,
    generated_witnesses: Vec<
        Option<brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack>,
    >,
    /// One entry per indexed generated production. `Some` exactly where the
    /// matching `generated_reuse` entry is `Eligible`: a production this build
    /// will not install is verified from the index and never decoded.
    generated_packs: Vec<Option<CompiledSemanticModelPack>>,
}

impl std::fmt::Debug for VerifiedReleaseBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedReleaseBundle")
            .field("bundle", &self.bundle)
            .finish_non_exhaustive()
    }
}

struct VerifiedBundleHeader {
    index: ReleaseBundleIndex,
    generated_reuse: Vec<GeneratedProductionReuse>,
    rejects: ReleaseBundleRejects,
}

struct VerifiedStartupBundle {
    header: VerifiedBundleHeader,
    curated_manifests: Vec<(CompiledPackManifest, Vec<u8>)>,
    checksum_text: String,
    witness: brokk_bifrost_analysis::analyzer::packs_document::ReleaseBundleWitness,
}

/// Verify the startup envelope and assets consumed by installation. Reused
/// shards are not consumed, so corruption in their bundle files is not detected.
/// Stored objects are independently verified on every read.
fn verify_release_bundle_for_startup(
    output_root: &Path,
    current_cache_version: u32,
) -> Result<VerifiedStartupBundle, BundleError> {
    let (index, index_bytes) =
        read_release_bundle_index_and_bytes(output_root, READABLE_RELEASE_BUNDLE_SCHEMA_VERSIONS)?;
    let generated_reuse =
        generated_production_reuse(&index.generated_productions, current_cache_version)?;
    let checksum_text = verify_selected_checksums(output_root, &index, &index_bytes)?;
    let witness =
        brokk_bifrost_analysis::analyzer::packs_document::ReleaseBundleWitness::from_verified_bytes(
            output_root.to_path_buf(),
            &index_bytes,
            checksum_text.as_bytes(),
        );
    let rejects = verify_rejects(output_root, &index)?;
    let measurements_path = safe_asset_path(output_root, Path::new("measurements.json"))?;
    verify_measurements(&measurements_path, &index)?;
    let mut curated_manifests = Vec::with_capacity(index.packs.len());
    for pack in &index.packs {
        let (manifest, bytes) = read_compiled_manifest(output_root, &pack.pack_id, &pack.manifest)?;
        verify_release_pack_metadata(output_root, pack, &manifest)?;
        verify_indexed_shards(&pack.pack_id, &manifest, &pack.shards)?;
        curated_manifests.push((manifest, bytes));
    }
    for generated in &index.generated_productions {
        verify_generated_production_identity(&index, generated)?;
    }
    Ok(VerifiedStartupBundle {
        header: VerifiedBundleHeader {
            index,
            generated_reuse,
            rejects,
        },
        curated_manifests,
        checksum_text,
        witness,
    })
}

/// Acquisition verified the whole release envelope, but decoded only packs
/// that can satisfy this exact request. It cannot be passed to the exhaustive
/// release installer or used as a proof for another request.
#[cfg(feature = "download")]
pub(crate) struct VerifiedAcquisitionBundle {
    bundle: ReleaseBundle,
    request: AcquisitionReceiptRequest,
    curated_packs: Vec<(usize, CompiledSemanticModelPack)>,
    generated_packs: Vec<(usize, CompiledSemanticModelPack)>,
    curated_witnesses:
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack>,
    generated_witnesses:
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack>,
}

#[cfg(feature = "download")]
impl std::fmt::Debug for VerifiedAcquisitionBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedAcquisitionBundle")
            .field("bundle", &self.bundle)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "download")]
#[derive(Debug)]
pub(crate) enum AcquisitionInstallationProof {
    Complete {
        request: AcquisitionReceiptRequest,
        sources: Vec<AcquisitionReceiptSource>,
    },
    EmptySlice {
        request: AcquisitionReceiptRequest,
    },
}

#[cfg(feature = "download")]
impl AcquisitionInstallationProof {
    pub(crate) fn request(&self) -> &AcquisitionReceiptRequest {
        match self {
            Self::Complete { request, .. } | Self::EmptySlice { request } => request,
        }
    }

    pub(crate) fn sources(&self) -> Option<&[AcquisitionReceiptSource]> {
        match self {
            Self::Complete { sources, .. } => Some(sources),
            Self::EmptySlice { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBundleMeasurements {
    pub schema_version: u32,
    pub generator: ReleaseGenerator,
    pub packs: Vec<ReleasePackMeasurement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePackMeasurement {
    pub pack_id: String,
    pub pack_version: String,
    pub generation_millis: u64,
    pub artifact_bytes: u64,
    pub manifest_bytes: u64,
    pub stored_shard_bytes: u64,
    pub raw_shard_bytes: u64,
    pub shard_count: u64,
    pub record_count: u64,
    pub completeness: Completeness,
    pub activation_micros: u64,
    pub activation_selection_nanos: u64,
    pub cold_decode_hydration_nanos: u64,
    pub matcher_construction_nanos: u64,
    pub activation_catalog_sql_statements: u64,
    pub activation_candidate_count: u64,
    pub matcher_index_entries: u64,
    pub retained_model_bytes: u64,
    pub overlay_publication_nanos: u64,
    pub retained_overlay_bytes: u64,
    pub lookups: Vec<ReleaseLookupMeasurement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseLookupMeasurement {
    pub query: PinnedLookupQuery,
    pub cold_nanos: u64,
    pub warm_nanos: u64,
    pub records: u64,
}

#[cfg(test)]
pub(crate) fn jdk_generated_bundle_input(
    fixture_root: &Path,
    version: &str,
    activation_requirement: &str,
) -> (BundleInput, String) {
    let artifact_path = fixture_root.join("src.zip");
    crate::zip_test_support::write_zip_unwrap(
        &artifact_path,
        &[
            (
                "java.base/module-info.java",
                "module java.base { exports java.lang; }",
            ),
            (
                "java.base/java/lang/Object.java",
                "package java.lang; public class Object { public int hashCode() { return 0; } }",
            ),
        ],
        zip::write::SimpleFileOptions::default(),
    );
    fs::write(fixture_root.join("NOTICE.txt"), "fixture notice\n").unwrap();
    let (artifact_sha256, _) = sha256_file(&artifact_path).unwrap();
    let activation = ActivationSelector {
        production_input_digest: None,
        package: None,
        module: None,
        toolchain: Some(NameSelector {
            name: "jdk".to_owned(),
            version: Some(activation_requirement.to_owned()),
        }),
        targets: vec!["jvm".to_owned()],
        configurations: Vec::new(),
        artifact_sha256: None,
    };
    let measurement_activation = ActivationSelector {
        production_input_digest: None,
        package: None,
        module: Some(NameSelector {
            name: "java.base".to_owned(),
            version: None,
        }),
        toolchain: Some(NameSelector {
            name: "jdk".to_owned(),
            version: Some(format!("={version}")),
        }),
        targets: vec!["jvm".to_owned()],
        configurations: Vec::new(),
        artifact_sha256: None,
    };
    let pinned = PinnedPackSpec {
        schema_version: PACK_SPEC_SCHEMA_VERSION,
        pack_id: "bifrost.jdk".to_owned(),
        pack_version: version.to_owned(),
        ecosystem: "jdk".to_owned(),
        kind: PinnedPackKind::JdkSourceZip {
            layout: PinnedJdkSourceLayout::ModulePrefixed,
        },
        artifact: PinnedArtifact {
            file_name: "src.zip".to_owned(),
            sha256: artifact_sha256.clone(),
            url: Some("https://example.invalid/src.zip".to_owned()),
            container: None,
        },
        compatibility: Compatibility {
            bifrost: None,
            toolchains: vec![VersionConstraint {
                name: "jdk".to_owned(),
                requirement: format!("={version}"),
            }],
        },
        activation: vec![activation],
        provenance: Provenance {
            rust_artifact_approximation: None,
            source: "fixture".to_owned(),
            revision: Some("fixture-v1".to_owned()),
        },
        license: "GPL-2.0-only WITH Classpath-exception-2.0".to_owned(),
        safety: Safety {
            generated_code_only: false,
            review_required: false,
        },
        notices: vec!["NOTICE.txt".to_owned()],
        measurement_activation,
        measurement_queries: vec![PinnedLookupQuery::Type {
            name: "java.lang.Object".to_owned(),
        }],
    };
    let spec_path = fixture_root.join("temurin-jdk.json");
    fs::write(&spec_path, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
    (
        BundleInput {
            spec_path,
            artifact_path,
        },
        artifact_sha256,
    )
}

struct RuntimeMeasurement {
    activation_micros: u64,
    activation_selection_nanos: u64,
    cold_decode_hydration_nanos: u64,
    matcher_construction_nanos: u64,
    activation_catalog_sql_statements: u64,
    activation_candidate_count: u64,
    matcher_index_entries: u64,
    retained_model_bytes: u64,
    overlay_publication_nanos: u64,
    retained_overlay_bytes: u64,
    lookups: Vec<ReleaseLookupMeasurement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleInput {
    pub spec_path: PathBuf,
    pub artifact_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePackInstallation {
    pub diagnostics:
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::catalog::UnresolvedSummaryCallee>,
    pub pack_id: String,
    pub pack_version: String,
    pub manifest_digest: String,
    pub source: DurablePackSource,
    pub generated_production_digest: Option<String>,
}

impl ReleasePackInstallation {
    pub fn selected_release_entry(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::semantic_model::SelectedReleasePackEntry {
        brokk_bifrost_analysis::analyzer::semantic_model::SelectedReleasePackEntry {
            pack_id: self.pack_id.clone(),
            pack_version: self.pack_version.clone(),
            manifest_digest: self.manifest_digest.clone(),
            source_kind: self.source.kind.as_str().to_owned(),
            source_id: self.source.source_id.clone(),
            generated_production_digest: self.generated_production_digest.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BundleInstallationProof {
    pub installations: Vec<ReleasePackInstallation>,
    pub sources: Vec<AcquisitionReceiptSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    Message(String),
    LookupIncomplete {
        query: PinnedLookupQuery,
        reason: String,
    },
    GeneratedExtractionInputMismatch {
        production_digest: String,
    },
    UnsupportedSchema {
        found: u32,
        readable: Vec<u32>,
    },
}

impl BundleError {
    fn new(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

impl Display for BundleError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(message) => crate::fmt_string_error(message, formatter),
            Self::LookupIncomplete { query, reason } => {
                write!(
                    formatter,
                    "representative lookup incomplete: {query:?}: {reason}"
                )
            }
            Self::GeneratedExtractionInputMismatch { production_digest } => write!(
                formatter,
                "generated extraction input mismatch for production {production_digest}"
            ),
            Self::UnsupportedSchema { found, readable } => write!(
                formatter,
                "unsupported release bundle schema {found}; readable {readable:?}"
            ),
        }
    }
}

impl Error for BundleError {}

pub fn generate_release_bundle(
    output_root: &Path,
    inputs: &[BundleInput],
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<ReleaseBundle, BundleError> {
    if inputs.is_empty() {
        return Err(BundleError::new(
            "at least one spec/artifact pair is required",
        ));
    }
    fs::create_dir_all(output_root)
        .map_err(|error| BundleError::new(format!("create {}: {error}", output_root.display())))?;
    let specs = inputs
        .iter()
        .map(|input| read_and_validate_spec(&input.spec_path))
        .collect::<Result<Vec<_>, BundleError>>()?;
    validate_rust_codeql_stdlib_coupling(&specs)?;
    assert_eq!(
        inputs.len(),
        specs.len(),
        "each release input must have one parsed spec"
    );
    let generator = current_release_generator();
    let mut packs = Vec::with_capacity(inputs.len());
    let mut measurements = Vec::with_capacity(inputs.len());
    let mut rejects = Vec::with_capacity(inputs.len());
    for (input, spec) in inputs.iter().zip(&specs) {
        let (pack, measurement, pack_rejects) =
            generate_one(output_root, input, spec, retention_budget)?;
        packs.push(pack);
        measurements.push(measurement);
        rejects.push(pack_rejects);
    }
    packs.sort_unstable_by(|left, right| {
        (&left.pack_id, &left.pack_version).cmp(&(&right.pack_id, &right.pack_version))
    });
    measurements.sort_unstable_by(|left, right| {
        (&left.pack_id, &left.pack_version).cmp(&(&right.pack_id, &right.pack_version))
    });
    rejects.sort_unstable_by(|left, right| {
        (&left.pack_id, &left.pack_version).cmp(&(&right.pack_id, &right.pack_version))
    });
    for pair in packs.windows(2) {
        if pair[0].pack_id == pair[1].pack_id && pair[0].pack_version == pair[1].pack_version {
            return Err(BundleError::new(format!(
                "duplicate release pack {}@{}",
                pair[0].pack_id, pair[0].pack_version
            )));
        }
    }
    let generated_productions =
        generate_generated_productions(output_root, inputs, &specs, &packs)?;
    let index = ReleaseBundleIndex {
        schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
        generator: generator.clone(),
        packs,
        generated_productions,
    };
    write_new_or_identical(output_root, Path::new("index.json"), &json_bytes(&index)?)?;
    let rejects = ReleaseBundleRejects {
        schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
        generator: generator.clone(),
        packs: rejects,
    };
    write_new_or_identical(
        output_root,
        Path::new("rejects.json"),
        &json_bytes(&rejects)?,
    )?;
    let measurements = ReleaseBundleMeasurements {
        schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
        generator,
        packs: measurements,
    };
    write_replace(
        output_root,
        Path::new("measurements.json"),
        &json_bytes(&measurements)?,
    )?;
    write_checksums(output_root, &index)?;
    verify_release_bundle_for_generation(output_root, GENERATED_PRODUCTION_CACHE_VERSION)
}

/// The CodeQL Rust summary pack carries no declarations. Its proof is the
/// bundled pinned stdlib source set, named exactly in producer provenance.
/// Keep this check at release generation so an independently authored summary
/// artifact cannot silently pair with another stdlib document set.
// This module also builds without release-tooling, when summary_foundry is
// absent. The independent release gate pins the same CodeQL revision.
const RUST_CODEQL_COMMIT: &str = "1be292a1e54696ca543b4ad0f9b4537b9687caa7";

fn validate_rust_codeql_stdlib_coupling(specs: &[PinnedPackSpec]) -> Result<(), BundleError> {
    let Some(summary) = specs
        .iter()
        .find(|spec| spec.pack_id == "codeql.rust-stdlib.summaries")
    else {
        return Ok(());
    };
    if !matches!(summary.kind, PinnedPackKind::AuthoredSemanticModel { .. }) {
        return Err(BundleError::new(
            "CodeQL Rust summaries must be an authored summary-only pack",
        ));
    }
    let stdlib = specs
        .iter()
        .find(|spec| spec.pack_id == "bifrost.rust-stdlib")
        .ok_or_else(|| {
            BundleError::new("CodeQL Rust summaries require bundled bifrost.rust-stdlib")
        })?;
    if !matches!(stdlib.kind, PinnedPackKind::RustdocJsonSet { .. }) {
        return Err(BundleError::new(
            "CodeQL Rust summaries require the pinned rustdoc source set",
        ));
    }
    let expected = format!(
        "https://github.com/github/codeql (MIT); stdlib {}@{} source-set {}",
        stdlib.pack_id, stdlib.pack_version, stdlib.artifact.sha256,
    );
    if summary.provenance.source != expected
        || summary.provenance.revision.as_deref() != Some(RUST_CODEQL_COMMIT)
        || summary.activation != stdlib.activation
        || summary.compatibility != stdlib.compatibility
    {
        return Err(BundleError::new(
            "CodeQL Rust summary provenance, activation or compatibility differs from bundled stdlib authority",
        ));
    }
    // Authored shards may override the top-level activation. The authored-pack
    // reader proves that each shard repeats its pin, so every pin must also
    // repeat the stdlib source set's selector before release generation.
    if let PinnedPackKind::AuthoredSemanticModel {
        shard_activation_pins: Some(pins),
    } = &summary.kind
        && pins.iter().any(|pin| pin.activation != stdlib.activation)
    {
        return Err(BundleError::new(
            "CodeQL Rust summary shard activation differs from bundled stdlib authority",
        ));
    }
    Ok(())
}

fn read_and_validate_spec(spec_path: &Path) -> Result<PinnedPackSpec, BundleError> {
    let spec_bytes = fs::read(spec_path)
        .map_err(|error| BundleError::new(format!("read spec {}: {error}", spec_path.display())))?;
    let spec: PinnedPackSpec = serde_json::from_slice(&spec_bytes).map_err(|error| {
        BundleError::new(format!("parse spec {}: {error}", spec_path.display()))
    })?;
    validate_spec(&spec, spec_path)?;
    Ok(spec)
}

fn generate_one(
    output_root: &Path,
    input: &BundleInput,
    spec: &PinnedPackSpec,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<(ReleasePack, ReleasePackMeasurement, ReleasePackRejects), BundleError> {
    if !matches!(&spec.kind, PinnedPackKind::AuthoredSemanticModel { .. })
        && spec.compatibility.bifrost.is_some()
    {
        return Err(BundleError::new(format!(
            "generated pack spec {} targets native schema 8 and must omit compatibility.bifrost; remove the engine-version gate instead of stripping it during production",
            input.spec_path.display()
        )));
    }
    // A release bundle is the durable extraction-accounting boundary. Retain
    // the interactive safety bound, but size it to the already-bounded source
    // set so every rejected declaration can be named in `rejects.json`.
    let producer_limits = ArtifactProducerLimits {
        max_diagnostics: MAX_SOURCE_SET_FILES,
        ..ArtifactProducerLimits::default()
    };
    let artifact = read_pinned_artifact(spec, &input.artifact_path, &producer_limits)?;
    if artifact.sha256() != spec.artifact.sha256 {
        return Err(BundleError::new(format!(
            "artifact {} SHA-256 {} does not match pinned {}",
            input.artifact_path.display(),
            artifact.sha256(),
            spec.artifact.sha256
        )));
    }
    if input
        .artifact_path
        .file_name()
        .and_then(|name| name.to_str())
        != Some(spec.artifact.file_name.as_str())
    {
        return Err(BundleError::new(format!(
            "artifact file name must be pinned as {}",
            spec.artifact.file_name
        )));
    }

    let started = Instant::now();
    let cancellation = CancellationToken::default();
    let compiler_options = CompilerOptions::default();
    let (authored, diagnostics, suppressed_rejects, loss_report) = match &spec.kind {
        PinnedPackKind::AuthoredSemanticModel { .. } => (
            read_authored_semantic_model(spec, &artifact, &input.spec_path)?,
            Vec::new(),
            0_u64,
            None,
        ),
        _ => {
            let request = ArtifactProductionRequest {
                path: input.artifact_path.clone(),
                artifact_kind: spec
                    .kind
                    .artifact_kind()
                    .expect("generated release pack kind has an artifact kind"),
                pack_id: spec.pack_id.clone(),
                pack_version: spec.pack_version.clone(),
                ecosystem: spec.ecosystem.clone(),
                compatibility: spec.compatibility.clone(),
                activation: spec.activation.clone(),
                provenance: spec.provenance.clone(),
                license: spec.license.clone(),
                safety: spec.safety.clone(),
            };
            let verified = verify_pinned_sysroot(spec, input, &artifact, &producer_limits)?;
            let production = if let (Some(verified), PinnedPackKind::RustdocJsonSet { crates }) =
                (&verified, &spec.kind)
            {
                let crates = crates
                    .iter()
                    .map(|c| (c.name.clone(), c.path.clone()))
                    .collect::<Vec<_>>();
                RustdocJsonPackProducer.produce_verified_source_set(
                    &request,
                    &producer_limits,
                    Some(&cancellation),
                    &artifact,
                    &crates,
                    verified,
                )
            } else {
                produce_pinned_pack(
                    &spec.kind,
                    &request,
                    &producer_limits,
                    &cancellation,
                    &artifact,
                )
            };
            let mut authored = production.pack.ok_or_else(|| {
                BundleError::new(format!(
                    "pack production failed: {}",
                    render_diagnostics(&production.diagnostics)
                ))
            })?;
            if production.artifact_sha256.as_deref() != Some(spec.artifact.sha256.as_str()) {
                return Err(BundleError::new(
                    "producer did not retain the pinned artifact identity",
                ));
            }
            // A release pack declares the lowest version its content needs,
            // so older engines can still select it (#6251). Compilation below
            // validates again at the lowered version. Extracted JVM packs keep
            // the receipt-capable floor even if no record needs its new fields.
            // Authored packs keep the version their author chose.
            let receipt_floor = if authored.extraction.is_some()
                && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
                    &authored.language, authored.schema_version,
                ) {
                brokk_bifrost_analysis::analyzer::semantic_model::model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION
            } else {
                0
            };
            authored.schema_version = lowest_schema_version(&authored, &compiler_options)
                .map_err(|diagnostics| {
                    BundleError::new(format!("pack compilation failed: {diagnostics:#?}"))
                })?
                .max(receipt_floor);
            (
                authored,
                production.diagnostics,
                production
                    .suppressed_diagnostics
                    .total()
                    .try_into()
                    .unwrap_or(u64::MAX),
                Some(production.loss_report),
            )
        }
    };
    let compiled = compile_pack(&authored, &compiler_options)
        .and_then(|compiled| {
            if matches!(&spec.kind, PinnedPackKind::PythonStub { .. }) {
                compiled.with_source_set_inputs(&artifact, &compiler_options)
            } else {
                Ok(compiled)
            }
        })
        .map_err(|diagnostics| {
            BundleError::new(format!("pack compilation failed: {diagnostics:#?}"))
        })?;
    let elapsed = started.elapsed();
    let runtime_measurement = measure_runtime(spec, &compiled, &cancellation, retention_budget)?;

    let (manifest, manifest_semantic_sha256, manifest_content_sha256, shards) =
        write_compiled_assets(output_root, &compiled)?;
    let notices = copy_notices(output_root, &input.spec_path, &spec.notices)?;
    let measurement = measurement(
        spec,
        artifact.bytes().len() as u64,
        &compiled,
        elapsed.as_millis().try_into().unwrap_or(u64::MAX),
        runtime_measurement,
    );
    let pack_rejects = ReleasePackRejects {
        pack_id: spec.pack_id.clone(),
        pack_version: spec.pack_version.clone(),
        completeness: compiled.manifest.completeness,
        rejects: diagnostics
            .iter()
            .map(|diagnostic| ReleaseReject {
                severity: match diagnostic.severity {
                    ProducerDiagnosticSeverity::Warning => ReleaseRejectSeverity::Warning,
                    ProducerDiagnosticSeverity::Error => ReleaseRejectSeverity::Error,
                },
                code: diagnostic.code.clone(),
                location: diagnostic.location.clone(),
                source_entry: diagnostic.source_entry.as_deref().map(str::to_owned),
                declaration: diagnostic.declaration.clone(),
                message: diagnostic.message.clone(),
            })
            .collect(),
        suppressed_rejects,
    };
    Ok((
        ReleasePack {
            pack_id: spec.pack_id.clone(),
            pack_version: spec.pack_version.clone(),
            language: compiled.manifest.language.clone(),
            ecosystem: spec.ecosystem.clone(),
            artifact: spec.artifact.clone(),
            artifact_bytes: artifact.bytes().len() as u64,
            manifest,
            manifest_semantic_sha256,
            manifest_content_sha256,
            completeness: compiled.manifest.completeness,
            compatibility: spec.compatibility.clone(),
            provenance: spec.provenance.clone(),
            license: spec.license.clone(),
            notices,
            shards,
            loss_report: if compiled.manifest.extraction.is_some()
                && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
                    &compiled.manifest.language, compiled.manifest.schema_version,
                ) { loss_report } else { None },
        },
        measurement,
        pack_rejects,
    ))
}

fn read_authored_semantic_model(
    spec: &PinnedPackSpec,
    artifact: &ExactArtifact,
    spec_path: &Path,
) -> Result<AuthoredSemanticModelPack, BundleError> {
    let authored: AuthoredSemanticModelPack = serde_json::from_slice(artifact.bytes())
        .map_err(|error| BundleError::new(format!("parse authored semantic model: {error}")))?;
    if authored.pack_id != spec.pack_id || authored.version != spec.pack_version {
        return Err(BundleError::new(format!(
            "authored semantic model identity {}@{} does not match spec {}@{}",
            authored.pack_id, authored.version, spec.pack_id, spec.pack_version
        )));
    }
    if authored.ecosystem != spec.ecosystem
        || authored.compatibility != spec.compatibility
        || authored.provenance != spec.provenance
        || authored.license != spec.license
        || authored.safety != spec.safety
    {
        return Err(BundleError::new(
            "authored semantic model metadata does not match its pinned spec",
        ));
    }
    match &spec.kind {
        PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } => {
            if spec.schema_version < 2 {
                return Err(BundleError::new(
                    "per-shard activation pins require pinned spec schema version 2",
                ));
            }
            validate_pinned_shard_activation_pins(pins, spec_path)?;
            validate_authored_shard_activation_pins(&authored, pins)?;
        }
        PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: None,
        } => {
            if authored.shards.is_empty()
                || authored
                    .shards
                    .iter()
                    .any(|shard| shard.activation != spec.activation)
            {
                return Err(BundleError::new(
                    "authored semantic model shards must repeat the pinned activation exactly",
                ));
            }
        }
        _ => unreachable!("authored semantic model reader requires an authored pack spec"),
    }
    Ok(authored)
}

fn validate_authored_shard_activation_pins(
    authored: &AuthoredSemanticModelPack,
    pins: &[PinnedShardActivationPin],
) -> Result<(), BundleError> {
    if authored.shards.is_empty() {
        return Err(BundleError::new(
            "authored semantic model must contain at least one shard",
        ));
    }

    let mut pinned_activations = HashMap::new();
    for pin in pins {
        assert!(
            pinned_activations
                .insert(pin.shard_id.as_str(), pin.activation.as_slice())
                .is_none(),
            "validated pin list has unique shard IDs"
        );
    }

    let mut authored_ids = HashSet::new();
    for shard in &authored.shards {
        if shard.id.trim().is_empty() {
            return Err(BundleError::new(
                "authored semantic model has an empty shard ID",
            ));
        }
        if !authored_ids.insert(shard.id.as_str()) {
            return Err(BundleError::new(format!(
                "authored semantic model repeats shard ID {}",
                shard.id
            )));
        }
        let Some(pinned_activation) = pinned_activations.get(shard.id.as_str()) else {
            return Err(BundleError::new(format!(
                "authored shard {} has no activation pin",
                shard.id
            )));
        };
        if shard.activation.as_slice() != *pinned_activation {
            return Err(BundleError::new(format!(
                "authored shard {} activation does not match its exact pinned selectors",
                shard.id
            )));
        }
    }

    if let Some(extra_shard_id) = pinned_activations
        .keys()
        .find(|shard_id| !authored_ids.contains(*shard_id))
    {
        return Err(BundleError::new(format!(
            "activation pin {} does not name an authored shard",
            extra_shard_id
        )));
    }

    Ok(())
}

fn generate_generated_productions(
    output_root: &Path,
    inputs: &[BundleInput],
    specs: &[PinnedPackSpec],
    curated_packs: &[ReleasePack],
) -> Result<Vec<ReleaseGeneratedProduction>, BundleError> {
    assert_eq!(
        inputs.len(),
        specs.len(),
        "each release input must have one parsed spec"
    );
    let mut generated = Vec::new();
    for (input, spec) in inputs.iter().zip(specs) {
        // Authored semantic-model inputs are curated packs, never derived
        // productions. Keep them out of this separate generated index even
        // when a future generated producer family is added beside them.
        if matches!(&spec.kind, PinnedPackKind::AuthoredSemanticModel { .. }) {
            continue;
        }
        if !matches!(&spec.kind, PinnedPackKind::JdkSourceZip { .. }) {
            continue;
        }
        let curated = curated_packs
            .iter()
            .find(|pack| pack.pack_id == spec.pack_id && pack.pack_version == spec.pack_version)
            .ok_or_else(|| {
                BundleError::new(format!(
                    "generated JDK production has no curated source pack {}@{}",
                    spec.pack_id, spec.pack_version
                ))
            })?;
        generated.push(generate_jdk_production(output_root, input, spec, curated)?);
    }
    generated.sort_unstable_by(|left, right| {
        left.production_digest
            .cmp(&right.production_digest)
            .then_with(|| left.source_pack_id.cmp(&right.source_pack_id))
            .then_with(|| left.source_pack_version.cmp(&right.source_pack_version))
    });
    Ok(generated)
}

fn generate_jdk_production(
    output_root: &Path,
    input: &BundleInput,
    spec: &PinnedPackSpec,
    curated: &ReleasePack,
) -> Result<ReleaseGeneratedProduction, BundleError> {
    let version = exact_jdk_version(spec)?;
    // `read_exact_artifact` reports at most one diagnostic (a hard read
    // failure), so it never feeds the bounded-diagnostics accounting below;
    // the interactive default is fine here.
    let artifact_limits = ArtifactProducerLimits::default();
    let artifact = read_exact_artifact(&input.artifact_path, &artifact_limits)
        .map_err(|diagnostic| BundleError::new(render_diagnostics(&[diagnostic])))?;
    if artifact.sha256() != spec.artifact.sha256 || artifact.sha256() != curated.artifact.sha256 {
        return Err(BundleError::new(format!(
            "generated JDK artifact {} does not match curated pinned digest",
            input.artifact_path.display()
        )));
    }
    let dependency =
        JvmDependencyPackAdapter::jdk_source_dependency(version, input.artifact_path.clone());
    let exact = ExactDependencyArtifact::from_exact(
        DependencyArtifactRole::Sources,
        ExternalArtifactKind::JdkSourceZip,
        None,
        artifact,
    );
    // Keep release diagnostics useful for the full extraction burn-down.
    // The structured loss report, not this display cap, determines JVM
    // receipt accounting and must agree with the runtime default profile.
    let limits = DependencyPackLimits {
        max_diagnostics: MAX_SOURCE_SET_FILES,
        producer: ArtifactProducerLimits {
            max_diagnostics: MAX_SOURCE_SET_FILES,
            ..ArtifactProducerLimits::default()
        },
        ..DependencyPackLimits::default()
    };
    let cancellation = CancellationToken::default();
    let input_slots =
        brokk_bifrost_analysis::analyzer::semantic_model::dependency::verified_raw_slots(
            std::slice::from_ref(&exact),
        );
    let production = compile_exact_dependency_production(
        &JvmDependencyPackAdapter,
        &dependency,
        &[exact],
        &limits,
        Some(&cancellation),
    )
    .map_err(|error| {
        BundleError::new(format!(
            "compile generated JDK production for {}@{}: {error:?}",
            spec.pack_id, spec.pack_version
        ))
    })?;
    let (manifest, manifest_semantic_sha256, manifest_content_sha256, shards) =
        write_compiled_assets(output_root, &production.compiled)?;
    let rejects = production
        .diagnostics
        .iter()
        .map(release_reject)
        .collect::<Vec<_>>();
    Ok(ReleaseGeneratedProduction {
        source_pack_id: curated.pack_id.clone(),
        source_pack_version: curated.pack_version.clone(),
        artifact_sha256: spec.artifact.sha256.clone(),
        input_slots: Some(input_slots),
        input_digest: production.key.input_digest().to_owned(),
        producer_name: production.key.producer_name().to_owned(),
        producer_version: production.key.producer_version().to_owned(),
        schema_version: production.key.schema_version(),
        cache_version: GENERATED_PRODUCTION_CACHE_VERSION,
        production_digest: production.key.production_digest().to_owned(),
        pack_id: production.compiled.manifest.pack_id.clone(),
        pack_version: production.compiled.manifest.version.clone(),
        language: production.compiled.manifest.language.clone(),
        ecosystem: production.compiled.manifest.ecosystem.clone(),
        manifest,
        manifest_semantic_sha256,
        manifest_content_sha256,
        completeness: production.completeness,
        loss_report: (production.key.schema_version() >= 48)
            .then(|| production.loss_report.clone()),
        shards,
        rejects,
        suppressed_rejects: production
            .suppressed_diagnostics
            .total()
            .try_into()
            .unwrap_or(u64::MAX),
    })
}

fn exact_jdk_version(spec: &PinnedPackSpec) -> Result<JdkVersion, BundleError> {
    let selector = spec
        .measurement_activation
        .toolchain
        .as_ref()
        .ok_or_else(|| {
            BundleError::new(format!(
                "JDK spec {}@{} requires an exact toolchain selector",
                spec.pack_id, spec.pack_version
            ))
        })?;
    let requirement = selector.version.as_deref().ok_or_else(|| {
        BundleError::new(format!(
            "JDK spec {}@{} requires an exact toolchain version",
            spec.pack_id, spec.pack_version
        ))
    })?;
    let version = requirement.strip_prefix('=').ok_or_else(|| {
        BundleError::new(format!(
            "JDK spec {}@{} toolchain selector must be exact",
            spec.pack_id, spec.pack_version
        ))
    })?;
    JdkVersion::parse(version).map_err(|error| {
        BundleError::new(format!(
            "JDK spec {}@{} has invalid toolchain version {version:?}: {error}",
            spec.pack_id, spec.pack_version
        ))
    })
}

fn write_compiled_assets(
    output_root: &Path,
    compiled: &CompiledSemanticModelPack,
) -> Result<(ReleaseAsset, String, String, Vec<ReleaseShard>), BundleError> {
    let manifest_sha256 = sha256_bytes(&compiled.manifest_bytes);
    let manifest_path = format!("manifests/{manifest_sha256}.json");
    write_content_addressed(output_root, &manifest_path, &compiled.manifest_bytes)?;
    let mut shards = compiled
        .shards
        .iter()
        .map(|shard| {
            let path = format!("shards/{}.bin", shard.descriptor.stored_sha256);
            write_content_addressed(output_root, &path, &shard.bytes)?;
            Ok(ReleaseShard {
                shard_id: shard.descriptor.shard_id.clone(),
                asset: ReleaseAsset {
                    path,
                    sha256: shard.descriptor.stored_sha256.clone(),
                    bytes: shard.descriptor.stored_size,
                },
                encoding: shard.descriptor.encoding,
                raw_bytes: shard.descriptor.raw_size,
                records: shard.descriptor.record_count,
                semantic_sha256: shard.descriptor.semantic_sha256.clone(),
                content_sha256: shard.descriptor.content_sha256.clone(),
            })
        })
        .collect::<Result<Vec<_>, BundleError>>()?;
    shards.sort_unstable_by(|left, right| left.shard_id.cmp(&right.shard_id));
    Ok((
        ReleaseAsset {
            path: manifest_path,
            sha256: manifest_sha256,
            bytes: compiled.manifest_bytes.len().try_into().unwrap_or(u64::MAX),
        },
        compiled.manifest.semantic_sha256.clone(),
        compiled.manifest.content_sha256.clone(),
        shards,
    ))
}

fn release_reject(diagnostic: &ProducerDiagnostic) -> ReleaseReject {
    ReleaseReject {
        severity: match diagnostic.severity {
            ProducerDiagnosticSeverity::Warning => ReleaseRejectSeverity::Warning,
            ProducerDiagnosticSeverity::Error => ReleaseRejectSeverity::Error,
        },
        code: diagnostic.code.clone(),
        location: diagnostic.location.clone(),
        source_entry: diagnostic.source_entry.as_deref().map(str::to_owned),
        declaration: diagnostic.declaration.clone(),
        message: diagnostic.message.clone(),
    }
}

/// Read the pinned input exactly as the spec kind defines it: a single
/// artifact file for archive and document kinds, or a canonical source set
/// for tree kinds.
fn read_pinned_artifact(
    spec: &PinnedPackSpec,
    artifact_path: &Path,
    limits: &ArtifactProducerLimits,
) -> Result<ExactArtifact, BundleError> {
    match &spec.kind {
        PinnedPackKind::PythonStub { stubs } => {
            let relative_paths = stubs.iter().map(PathBuf::from).collect::<Vec<_>>();
            PythonArtifactPackProducer.read_stub_source_closure(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
                None,
            )
        }
        PinnedPackKind::NpmPackage {
            manifest,
            declarations,
        } => {
            let mut relative_paths = vec![PathBuf::from(manifest)];
            relative_paths.extend(
                declarations
                    .iter()
                    .map(|declaration| PathBuf::from(&declaration.path)),
            );
            read_exact_source_set(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
            )
        }
        PinnedPackKind::TypeScriptLibrarySet {
            manifest,
            libraries,
        } => {
            let mut relative_paths = vec![PathBuf::from(manifest)];
            relative_paths.extend(libraries.iter().map(|library| PathBuf::from(&library.path)));
            read_exact_source_set(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
            )
        }
        PinnedPackKind::GoModule { packages } => {
            let relative_paths = packages
                .iter()
                .flat_map(|package| package.files.iter().map(PathBuf::from))
                .collect::<Vec<_>>();
            read_exact_source_set(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
            )
        }
        PinnedPackKind::ComposerPackage { rules } => {
            let relative_paths = rules
                .iter()
                .flat_map(|rule| rule.files().iter().map(PathBuf::from))
                .collect::<Vec<_>>();
            read_exact_source_set(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
            )
        }
        PinnedPackKind::PhpDeclarationStub { stubs } => {
            let relative_paths = stubs.iter().map(PathBuf::from).collect::<Vec<_>>();
            read_exact_source_set(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
            )
        }
        PinnedPackKind::RustdocJsonSet { crates } => {
            let relative_paths = crates
                .iter()
                .map(|crate_spec| PathBuf::from(&crate_spec.path))
                .collect::<Vec<_>>();
            read_exact_source_set(
                artifact_path,
                &relative_paths,
                MAX_SOURCE_SET_FILES,
                MAX_SOURCE_SET_PATH_DEPTH,
                limits,
            )
        }
        _ => read_exact_artifact(artifact_path, limits),
    }
    .map_err(|diagnostic| BundleError::new(render_diagnostics(&[diagnostic])))
}

fn verify_pinned_sysroot(
    spec: &PinnedPackSpec,
    input: &BundleInput,
    artifact: &ExactArtifact,
    limits: &ArtifactProducerLimits,
) -> Result<
    Option<brokk_bifrost_rust_analysis::analyzer::rust::VerifiedSysrootDocuments>,
    BundleError,
> {
    use brokk_bifrost_analysis::analyzer::semantic_model::model::RustdocOrigin;
    let PinnedPackKind::RustdocJsonSet { crates } = &spec.kind else {
        return Ok(None);
    };
    // Legacy pins cannot grant authority, even if origin was explicitly supplied.
    if spec.schema_version < 3 {
        return Ok(None);
    }
    let pins = crates
        .iter()
        .filter_map(|c| match &c.origin {
            RustdocOrigin::Dependency => None,
            RustdocOrigin::ToolchainSysroot { provenance } => {
                Some((c.path.clone(), provenance.clone()))
            }
        })
        .collect::<Vec<_>>();
    if pins.is_empty() {
        return Ok(None);
    }
    let container = spec
        .artifact
        .container
        .as_ref()
        .ok_or_else(|| BundleError::new("sysroot pins require a pinned archive container"))?;
    if pins
        .iter()
        .any(|(_, pin)| pin.archive_sha256 != container.sha256)
    {
        return Err(BundleError::new(
            "sysroot origin must match pinned container digest",
        ));
    }
    let archive_path = input
        .artifact_path
        .parent()
        .ok_or_else(|| BundleError::new("artifact requires a parent directory"))?
        .join(&container.file_name);
    let archive_file = fs::File::open(&archive_path).map_err(|e| {
        BundleError::new(format!(
            "read sysroot archive {}: {e}",
            archive_path.display()
        ))
    })?;
    let mut archive = Vec::new();
    archive_file
        .take(limits.max_artifact_bytes.saturating_add(1))
        .read_to_end(&mut archive)
        .map_err(|e| {
            BundleError::new(format!(
                "read sysroot archive {}: {e}",
                archive_path.display()
            ))
        })?;
    if archive.len() as u64 > limits.max_artifact_bytes {
        return Err(BundleError::new(format!(
            "sysroot archive exceeds byte limit: {} bytes",
            archive.len()
        )));
    }
    brokk_bifrost_rust_analysis::analyzer::rust::VerifiedSysrootDocuments::verify(
        &archive, artifact, &pins, limits,
    )
    .map(Some)
    .map_err(BundleError::new)
}

fn produce_pinned_pack(
    kind: &PinnedPackKind,
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    cancellation: &CancellationToken,
    artifact: &ExactArtifact,
) -> ArtifactProduction {
    let cancellation = Some(cancellation);
    match kind {
        PinnedPackKind::JdkSourceZip { layout } => {
            JdkSourceArchivePackProducer::new(match *layout {
                PinnedJdkSourceLayout::ModulePrefixed => JdkSourceArchiveLayout::ModulePrefixed,
                PinnedJdkSourceLayout::Flat => JdkSourceArchiveLayout::Flat,
            })
            .produce_loaded_artifact(request, limits, cancellation, artifact)
        }
        PinnedPackKind::KotlinSourceJar => KotlinSourceJarPackProducer.produce_loaded_artifact(
            request,
            limits,
            cancellation,
            artifact,
        ),
        PinnedPackKind::ScalaSourceJar => ScalaSourceJarPackProducer.produce_loaded_artifact(
            request,
            limits,
            cancellation,
            artifact,
        ),
        PinnedPackKind::JavaSourceJar | PinnedPackKind::JavaClassJar => {
            JavaJarPackProducer.produce_loaded_artifact(request, limits, cancellation, artifact)
        }
        PinnedPackKind::TypeScriptDeclarationFile => TypeScriptDeclarationPackProducer
            .produce_loaded_artifact(request, limits, cancellation, artifact),
        PinnedPackKind::TypeScriptLibrarySet {
            manifest,
            libraries,
        } => {
            let libraries = libraries
                .iter()
                .map(|library| (library.name.clone(), library.path.clone()))
                .collect::<Vec<_>>();
            TypeScriptDeclarationPackProducer.produce_loaded_library_set(
                request,
                limits,
                cancellation,
                artifact,
                manifest,
                &libraries,
            )
        }
        PinnedPackKind::DotNetAssembly => CSharpAssemblyPackProducer.produce_loaded_artifact(
            request,
            limits,
            cancellation,
            artifact,
        ),
        PinnedPackKind::RustdocJson => {
            RustdocJsonPackProducer.produce_loaded_artifact(request, limits, cancellation, artifact)
        }
        PinnedPackKind::RustdocJsonSet { crates } => {
            let crates = crates
                .iter()
                .map(|crate_spec| (crate_spec.name.clone(), crate_spec.path.clone()))
                .collect::<Vec<_>>();
            RustdocJsonPackProducer.produce_loaded_source_set(
                request,
                limits,
                cancellation,
                artifact,
                &crates,
            )
        }
        PinnedPackKind::PythonStub { .. } => PythonArtifactPackProducer.produce_loaded_source_set(
            request,
            limits,
            cancellation,
            artifact,
        ),
        PinnedPackKind::NpmPackage {
            manifest,
            declarations,
        } => {
            let declarations = declarations
                .iter()
                .map(|declaration| (declaration.module.clone(), declaration.path.clone()))
                .collect::<Vec<_>>();
            TypeScriptDeclarationPackProducer.produce_loaded_source_set(
                request,
                limits,
                cancellation,
                artifact,
                manifest,
                &declarations,
            )
        }
        PinnedPackKind::GoModule { packages } => {
            let packages = packages
                .iter()
                .map(|package| AnalysisGoPinnedPackage {
                    import_path: package.import_path.clone(),
                    name: package.name.clone(),
                    files: package.files.clone(),
                })
                .collect::<Vec<_>>();
            GoModulePackProducer.produce_loaded_source_set(
                request,
                limits,
                cancellation,
                artifact,
                &packages,
            )
        }
        PinnedPackKind::RubyGemArchive => RubyGemArchivePackProducer.produce_loaded_artifact(
            request,
            limits,
            cancellation,
            artifact,
        ),
        PinnedPackKind::ComposerPackage { rules } => {
            let rules = rules
                .iter()
                .map(PinnedComposerAutoloadRule::to_producer_rule)
                .collect::<Vec<_>>();
            ComposerPackagePackProducer.produce_loaded_source_set(
                request,
                limits,
                cancellation,
                artifact,
                &rules,
            )
        }
        PinnedPackKind::PhpDeclarationStub { stubs } => PhpDeclarationStubPackProducer
            .produce_loaded_source_set(request, limits, cancellation, artifact, stubs),
        PinnedPackKind::AuthoredSemanticModel { .. } => ArtifactProduction::failed(
            ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Error,
                source_entry: None,
                code: "artifact.authored_semantic_model".to_owned(),
                location: None,
                declaration: None,
                message: "authored semantic models must bypass generated artifact production"
                    .to_owned(),
            },
            limits,
        ),
    }
}

/// A pinned spec states the compatible range its extracted API surface serves,
/// not the exact build it was extracted from (#3465). The range must be
/// bounded above: an open requirement such as `>=21.0.0` would let a pack
/// extracted from one API surface answer for every later surface, which is the
/// silent wrong-version activation #1884 exists to prevent. The exact build
/// stays recorded as the pack's own version and pinned artifact digests.
fn validate_bounded_requirement(
    spec_path: &Path,
    axis: &str,
    name: &str,
    requirement: &str,
) -> Result<(), BundleError> {
    let parsed = VersionReq::parse(requirement).map_err(|error| {
        BundleError::new(format!(
            "spec {} {axis} {name} requirement {requirement} is not a semantic-version requirement: {error}",
            spec_path.display()
        ))
    })?;
    if parsed
        .comparators
        .iter()
        .all(|comparator| matches!(comparator.op, Op::Greater | Op::GreaterEq))
    {
        return Err(BundleError::new(format!(
            "spec {} {axis} {name} requirement {requirement} has no upper bound; a pinned pack must name the API surface its extraction serves",
            spec_path.display()
        )));
    }
    Ok(())
}

fn validate_activation_selector_requirements(
    selector: &ActivationSelector,
    spec_path: &Path,
) -> Result<(), BundleError> {
    for (axis, coordinate) in [
        ("package", selector.package.as_ref()),
        ("module", selector.module.as_ref()),
        ("toolchain", selector.toolchain.as_ref()),
    ] {
        let Some(coordinate) = coordinate else {
            continue;
        };
        if let Some(requirement) = &coordinate.version {
            validate_bounded_requirement(spec_path, axis, &coordinate.name, requirement)?;
        }
    }
    Ok(())
}

fn validate_pinned_shard_activation_pins(
    pins: &[PinnedShardActivationPin],
    spec_path: &Path,
) -> Result<(), BundleError> {
    if pins.is_empty() {
        return Err(BundleError::new(format!(
            "spec {} must list at least one pinned authored shard activation",
            spec_path.display()
        )));
    }

    let mut shard_ids = HashSet::new();
    for pin in pins {
        if pin.shard_id.trim().is_empty() {
            return Err(BundleError::new(format!(
                "spec {} pins an authored shard with an empty ID",
                spec_path.display()
            )));
        }
        if !shard_ids.insert(pin.shard_id.as_str()) {
            return Err(BundleError::new(format!(
                "spec {} pins authored shard ID {} more than once",
                spec_path.display(),
                pin.shard_id
            )));
        }
        if pin.activation.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} gives authored shard {} no activation selectors",
                spec_path.display(),
                pin.shard_id
            )));
        }
        for selector in &pin.activation {
            validate_activation_selector_requirements(selector, spec_path)?;
        }
    }
    Ok(())
}

fn validate_spec(spec: &PinnedPackSpec, spec_path: &Path) -> Result<(), BundleError> {
    // #10189: distribution waits for per-lookup OPEN in Match and Assertion.
    // This also rejects a pinned imported MaD pack before content generation.
    if spec.provenance.is_close_match_approximation() {
        return Err(BundleError::new(format!(
            "spec {} cannot distribute an approximate Rust dependency artifact until causal attribution is available for every consuming family (#10189, #10198, #10212)",
            spec_path.display()
        )));
    }
    if !matches!(spec.schema_version, 1 | 2 | PACK_SPEC_SCHEMA_VERSION) {
        return Err(BundleError::new(format!(
            "spec {} has unsupported schema version {}",
            spec_path.display(),
            spec.schema_version
        )));
    }
    if spec.schema_version == 1
        && matches!(
            &spec.kind,
            PinnedPackKind::AuthoredSemanticModel {
                shard_activation_pins: Some(_)
            }
        )
    {
        return Err(BundleError::new(format!(
            "spec {} schema version 1 does not support authored shard activation pins",
            spec_path.display()
        )));
    }
    if spec.pack_id.is_empty() || spec.pack_version.is_empty() || spec.activation.is_empty() {
        return Err(BundleError::new(format!(
            "spec {} requires pack identity and activation selectors",
            spec_path.display()
        )));
    }
    if spec.license.trim().is_empty() || spec.license == "NOASSERTION" {
        return Err(BundleError::new(format!(
            "spec {} must name the upstream license as an SPDX expression",
            spec_path.display()
        )));
    }
    if spec.provenance.source.trim().is_empty() {
        return Err(BundleError::new(format!(
            "spec {} must name its upstream provenance source",
            spec_path.display()
        )));
    }
    if spec.notices.is_empty() {
        return Err(BundleError::new(format!(
            "spec {} must name at least one license or notice file",
            spec_path.display()
        )));
    }
    for constraint in &spec.compatibility.toolchains {
        validate_bounded_requirement(
            spec_path,
            "toolchain",
            &constraint.name,
            &constraint.requirement,
        )?;
    }
    for selector in &spec.activation {
        validate_activation_selector_requirements(selector, spec_path)?;
    }
    if let PinnedPackKind::PythonStub { stubs } = &spec.kind {
        if stubs.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned stub file",
                spec_path.display()
            )));
        }
        for stub in stubs {
            let stub_path = Path::new(stub);
            require_safe_relative(stub_path)?;
            if stub_path
                .extension()
                .and_then(|extension| extension.to_str())
                != Some("pyi")
            {
                return Err(BundleError::new(format!(
                    "spec {} pins non-stub source {stub}; every pinned stub must be a .pyi file",
                    spec_path.display()
                )));
            }
        }
    }
    if matches!(&spec.kind, PinnedPackKind::AuthoredSemanticModel { .. })
        && Path::new(&spec.artifact.file_name)
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("json")
    {
        return Err(BundleError::new(format!(
            "spec {} authored semantic model artifact must be a .json file",
            spec_path.display()
        )));
    }
    if let PinnedPackKind::NpmPackage {
        manifest,
        declarations,
    } = &spec.kind
    {
        require_safe_relative(Path::new(manifest))?;
        if declarations.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned npm declaration file",
                spec_path.display()
            )));
        }
        for declaration in declarations {
            if declaration.module.trim().is_empty() {
                return Err(BundleError::new(format!(
                    "spec {} pins declaration {} with no importable module name",
                    spec_path.display(),
                    declaration.path
                )));
            }
            let declaration_path = Path::new(&declaration.path);
            require_safe_relative(declaration_path)?;
            if !declaration.path.ends_with(".d.ts") {
                return Err(BundleError::new(format!(
                    "spec {} pins non-declaration source {}; every pinned npm declaration must be a .d.ts file",
                    spec_path.display(),
                    declaration.path
                )));
            }
        }
    }
    if let PinnedPackKind::TypeScriptLibrarySet {
        manifest,
        libraries,
    } = &spec.kind
    {
        require_safe_relative(Path::new(manifest))?;
        if libraries.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned TypeScript library file",
                spec_path.display()
            )));
        }
        let mut names = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for library in libraries {
            if library.name.trim().is_empty()
                || !library
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.')
            {
                return Err(BundleError::new(format!(
                    "spec {} pins a TypeScript library with a non-canonical name {}",
                    spec_path.display(),
                    library.name
                )));
            }
            if !names.insert(library.name.clone()) {
                return Err(BundleError::new(format!(
                    "spec {} lists duplicate TypeScript library name {}",
                    spec_path.display(),
                    library.name
                )));
            }
            let library_path = Path::new(&library.path);
            require_safe_relative(library_path)?;
            if !paths.insert(library.path.clone()) {
                return Err(BundleError::new(format!(
                    "spec {} lists duplicate TypeScript library path {}",
                    spec_path.display(),
                    library.path
                )));
            }
            let canonical_name = library_path
                .parent()
                .filter(|parent| *parent == Path::new("lib"))
                .and_then(|_| library_path.file_name())
                .and_then(|file_name| file_name.to_str())
                .and_then(|file_name| file_name.strip_prefix("lib."))
                .and_then(|file_name| file_name.strip_suffix(".d.ts"));
            if canonical_name != Some(library.name.as_str()) {
                return Err(BundleError::new(format!(
                    "spec {} TypeScript library {} does not match its canonical path {}",
                    spec_path.display(),
                    library.name,
                    library.path
                )));
            }
        }
    }
    if let PinnedPackKind::GoModule { packages } = &spec.kind {
        if packages.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned Go package",
                spec_path.display()
            )));
        }
        for package in packages {
            if package.import_path.trim().is_empty() || package.name.trim().is_empty() {
                return Err(BundleError::new(format!(
                    "spec {} pins a Go package with no import path or declared name",
                    spec_path.display()
                )));
            }
            if package.files.is_empty() {
                return Err(BundleError::new(format!(
                    "spec {} pins Go package {} with no files",
                    spec_path.display(),
                    package.import_path
                )));
            }
            for file in &package.files {
                let file_path = Path::new(file);
                require_safe_relative(file_path)?;
                if file_path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    != Some("go")
                {
                    return Err(BundleError::new(format!(
                        "spec {} pins non-Go source {file} in package {}; every pinned file must be a .go file",
                        spec_path.display(),
                        package.import_path
                    )));
                }
            }
        }
    }
    if let PinnedPackKind::ComposerPackage { rules } = &spec.kind {
        if rules.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned Composer autoload rule",
                spec_path.display()
            )));
        }
        for rule in rules {
            if rule.files().is_empty() {
                return Err(BundleError::new(format!(
                    "spec {} pins a Composer autoload rule with no files",
                    spec_path.display()
                )));
            }
            for file in rule.files() {
                let file_path = Path::new(file);
                require_safe_relative(file_path)?;
                if file_path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    != Some("php")
                {
                    return Err(BundleError::new(format!(
                        "spec {} pins non-PHP source {file}; every pinned Composer file must be a .php file",
                        spec_path.display()
                    )));
                }
            }
        }
    }
    if let PinnedPackKind::PhpDeclarationStub { stubs } = &spec.kind {
        if stubs.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned PHP stub file",
                spec_path.display()
            )));
        }
        let mut paths = BTreeSet::new();
        for stub in stubs {
            let stub_path = Path::new(stub);
            require_safe_relative(stub_path)?;
            if stub_path
                .extension()
                .and_then(|extension| extension.to_str())
                != Some("php")
            {
                return Err(BundleError::new(format!(
                    "spec {} pins non-stub source {stub}; every pinned PHP stub must be a .php file",
                    spec_path.display()
                )));
            }
            if !paths.insert(stub.clone()) {
                return Err(BundleError::new(format!(
                    "spec {} lists duplicate PHP stub path {stub}",
                    spec_path.display()
                )));
            }
        }
    }
    if let PinnedPackKind::RustdocJsonSet { crates } = &spec.kind {
        if crates.is_empty() {
            return Err(BundleError::new(format!(
                "spec {} must list at least one pinned rustdoc JSON crate",
                spec_path.display()
            )));
        }
        for crate_spec in crates {
            if crate_spec.name.trim().is_empty() {
                return Err(BundleError::new(format!(
                    "spec {} pins a rustdoc JSON crate with no crate name",
                    spec_path.display()
                )));
            }
            let crate_path = Path::new(&crate_spec.path);
            require_safe_relative(crate_path)?;
            if !crate_spec.path.ends_with(".json") {
                return Err(BundleError::new(format!(
                    "spec {} pins non-JSON rustdoc source {}; every pinned crate must be a .json file",
                    spec_path.display(),
                    crate_spec.path
                )));
            }
        }
    }
    if spec.measurement_queries.is_empty() {
        return Err(BundleError::new(format!(
            "spec {} must name at least one representative lookup",
            spec_path.display()
        )));
    }
    validate_sha256("artifact", &spec.artifact.sha256)?;
    let artifact_name = Path::new(&spec.artifact.file_name);
    if artifact_name.file_name().and_then(|name| name.to_str())
        != Some(spec.artifact.file_name.as_str())
    {
        return Err(BundleError::new(
            "artifact file_name must be one path component",
        ));
    }
    if spec.artifact.url.is_none() && spec.artifact.container.is_none() {
        return Err(BundleError::new(
            "artifact requires a direct URL or pinned container",
        ));
    }
    if let Some(container) = &spec.artifact.container {
        validate_sha256("artifact container", &container.sha256)?;
        if container.url.is_empty() || container.artifact_path.is_empty() {
            return Err(BundleError::new(
                "artifact container metadata must be complete",
            ));
        }
    }
    let mut notice_paths = BTreeSet::new();
    for notice in &spec.notices {
        require_safe_relative(Path::new(notice))?;
        if !notice_paths.insert(notice) {
            return Err(BundleError::new(format!(
                "spec {} lists duplicate notice source path {notice}",
                spec_path.display()
            )));
        }
    }
    for selector in [
        spec.measurement_activation.package.as_ref(),
        spec.measurement_activation.module.as_ref(),
        spec.measurement_activation.toolchain.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(requirement) = &selector.version
            && requirement
                .strip_prefix('=')
                .and_then(|version| Version::parse(version).ok())
                .is_none()
        {
            return Err(BundleError::new(format!(
                "measurement selector {} requires an exact semantic version",
                selector.name
            )));
        }
    }
    Ok(())
}

fn copy_notices(
    output_root: &Path,
    spec_path: &Path,
    notices: &[String],
) -> Result<Vec<ReleaseNotice>, BundleError> {
    let spec_root = fs::canonicalize(spec_path.parent().unwrap_or_else(|| Path::new(".")))
        .map_err(|error| BundleError::new(format!("resolve spec directory: {error}")))?;
    let mut result = Vec::with_capacity(notices.len());
    for source_path in notices {
        let unresolved = spec_root.join(source_path);
        let metadata = fs::symlink_metadata(&unresolved)
            .map_err(|error| BundleError::new(format!("inspect notice {source_path}: {error}")))?;
        if metadata.file_type().is_symlink() {
            return Err(BundleError::new(format!(
                "notice {source_path} must not be a symbolic link"
            )));
        }
        let resolved = fs::canonicalize(&unresolved)
            .map_err(|error| BundleError::new(format!("resolve notice {source_path}: {error}")))?;
        if !resolved.starts_with(&spec_root) {
            return Err(BundleError::new(format!(
                "notice {source_path} resolves outside its spec directory"
            )));
        }
        let bytes = fs::read(&resolved)
            .map_err(|error| BundleError::new(format!("read notice {source_path}: {error}")))?;
        let sha256 = sha256_bytes(&bytes);
        let path = format!("notices/{sha256}.txt");
        write_content_addressed(output_root, &path, &bytes)?;
        result.push(ReleaseNotice {
            source_path: source_path.clone(),
            asset: ReleaseAsset {
                path,
                sha256,
                bytes: bytes.len().try_into().unwrap_or(u64::MAX),
            },
        });
    }
    result.sort_unstable_by(|left, right| left.source_path.cmp(&right.source_path));
    Ok(result)
}

fn measurement(
    spec: &PinnedPackSpec,
    artifact_bytes: u64,
    compiled: &CompiledSemanticModelPack,
    generation_millis: u64,
    runtime: RuntimeMeasurement,
) -> ReleasePackMeasurement {
    ReleasePackMeasurement {
        pack_id: spec.pack_id.clone(),
        pack_version: spec.pack_version.clone(),
        generation_millis,
        artifact_bytes,
        manifest_bytes: compiled.manifest_bytes.len().try_into().unwrap_or(u64::MAX),
        stored_shard_bytes: compiled
            .shards
            .iter()
            .map(|shard| shard.descriptor.stored_size)
            .sum(),
        raw_shard_bytes: compiled
            .shards
            .iter()
            .map(|shard| shard.descriptor.raw_size)
            .sum(),
        shard_count: compiled.shards.len().try_into().unwrap_or(u64::MAX),
        record_count: compiled
            .shards
            .iter()
            .map(|shard| shard.descriptor.record_count)
            .sum(),
        completeness: compiled.manifest.completeness,
        activation_micros: runtime.activation_micros,
        activation_selection_nanos: runtime.activation_selection_nanos,
        cold_decode_hydration_nanos: runtime.cold_decode_hydration_nanos,
        matcher_construction_nanos: runtime.matcher_construction_nanos,
        activation_catalog_sql_statements: runtime.activation_catalog_sql_statements,
        activation_candidate_count: runtime.activation_candidate_count,
        matcher_index_entries: runtime.matcher_index_entries,
        retained_model_bytes: runtime.retained_model_bytes,
        overlay_publication_nanos: runtime.overlay_publication_nanos,
        retained_overlay_bytes: runtime.retained_overlay_bytes,
        lookups: runtime.lookups,
    }
}

fn measure_runtime(
    spec: &PinnedPackSpec,
    compiled: &CompiledSemanticModelPack,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<RuntimeMeasurement, BundleError> {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
        .map_err(|error| BundleError::new(format!("open measurement catalog: {error}")))?;
    catalog
        .install(
            compiled,
            &DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!("release:{}@{}", spec.pack_id, spec.pack_version),
            },
        )
        .map_err(|error| BundleError::new(format!("install measurement pack: {error}")))?;
    let selector = &spec.measurement_activation;
    let target_evidence = if selector.targets.is_empty() {
        vec![None]
    } else {
        selector.targets.iter().cloned().map(Some).collect()
    };
    let configuration_evidence = if selector.configurations.is_empty() {
        vec![None]
    } else {
        selector.configurations.iter().cloned().map(Some).collect()
    };
    let evidence = target_evidence
        .into_iter()
        .flat_map(|target| {
            configuration_evidence
                .iter()
                .cloned()
                .map(move |configuration| (target.clone(), configuration))
        })
        .map(|(target, configuration)| SemanticModelActivationEvidence {
            authored_block: None,
            language: compiled.manifest.language.clone(),
            ecosystem: compiled.manifest.ecosystem.clone(),
            package: selector.package.as_ref().map(catalog_coordinate),
            module: selector.module.as_ref().map(catalog_coordinate),
            toolchain: selector.toolchain.as_ref().map(catalog_coordinate),
            target,
            configuration,
            production_input_digest: None,
verified_raw_artifacts: (Some(
                selector
                    .artifact_sha256
                    .clone()
                    .unwrap_or_else(|| spec.artifact.sha256.clone()),
            )).into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        })
        .collect();
    let request = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation:
            brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
        approximate_standard_libraries: Vec::new(),
        bifrost_version: env!("CARGO_PKG_VERSION")
            .parse()
            .expect("crate package version is valid semver"),
        evidence,
        controls: vec![SemanticModelActivationControl {
            scope: SemanticModelControlScope::Workspace,
            action: SemanticModelControlAction::Enable,
            selector: SemanticModelPackSelector {
                pack_id: spec.pack_id.clone(),
                version: Some(
                    VersionReq::parse(&format!("={}", spec.pack_version)).map_err(|error| {
                        BundleError::new(format!(
                            "invalid pinned pack version {}: {error}",
                            spec.pack_version
                        ))
                    })?,
                ),
                manifest_digest: Some(compiled.manifest.content_sha256.clone()),
            },
        }],
        limits: Default::default(),
    };
    let started = Instant::now();
    let resolved = resolve_active_semantic_models(&catalog, &request, cancellation);
    let activation_micros = started.elapsed().as_micros().try_into().unwrap_or(u64::MAX);
    let active = match &resolved {
        SemanticModelResolutionOutcome::Ready(active) => active,
        SemanticModelResolutionOutcome::Incomplete {
            usable: Some(active),
            ..
        } => active,
        outcome => {
            return Err(BundleError::new(format!(
                "measurement activation did not produce a usable model: {outcome:?}"
            )));
        }
    };
    let lookups = spec
        .measurement_queries
        .iter()
        .map(|query| measure_lookup(active, query))
        .collect::<Result<Vec<_>, BundleError>>()?;
    let report = active.activation_report();
    let overlay_measurement =
        measure_overlay_publication(&catalog, &request, cancellation, retention_budget)?;
    Ok(RuntimeMeasurement {
        activation_micros,
        activation_selection_nanos: report.phase_measurements.selection_nanos,
        cold_decode_hydration_nanos: report.phase_measurements.decode_hydration_nanos,
        matcher_construction_nanos: report.phase_measurements.matcher_construction_nanos,
        activation_catalog_sql_statements: report.phase_measurements.catalog_sql_statements,
        activation_candidate_count: report.catalog_candidates.try_into().unwrap_or(u64::MAX),
        matcher_index_entries: report.index_entries.try_into().unwrap_or(u64::MAX),
        retained_model_bytes: active.retained_bytes(),
        overlay_publication_nanos: overlay_measurement.publication_nanos,
        retained_overlay_bytes: overlay_measurement.retained_bytes,
        lookups,
    })
}

fn measure_overlay_publication(
    catalog: &SemanticPackCatalog,
    request: &SemanticModelActivationRequest,
    cancellation: &CancellationToken,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<
    brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayMeasurement,
    BundleError,
> {
    let language_label = request
        .evidence
        .first()
        .map(|evidence| evidence.language.as_str())
        .ok_or_else(|| BundleError::new("measurement activation has no language evidence"))?;
    let language = Language::from_config_label(language_label).ok_or_else(|| {
        BundleError::new(format!(
            "measurement activation uses unsupported language {language_label}"
        ))
    })?;
    let root = tempdir()
        .map_err(|error| BundleError::new(format!("create overlay measurement root: {error}")))?;
    let extension = language.extensions().first().ok_or_else(|| {
        BundleError::new(format!(
            "measurement activation language {language_label} has no source extension"
        ))
    })?;
    let measurement_source = PathBuf::from(format!("measurement.{extension}"));
    fs::write(root.path().join(&measurement_source), b"")
        .map_err(|error| BundleError::new(format!("write overlay measurement source: {error}")))?;
    let project = Arc::new(FileSetProject::new(
        root.path().to_path_buf(),
        [measurement_source],
    ));
    let analyzer = WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
        project,
        AnalyzerConfig::default(),
        retention_budget,
    )
    .map_err(|error| BundleError::new(format!("build overlay measurement analyzer: {error}")))?;
    let outcome =
        acquire_active_semantic_models(analyzer.analyzer(), catalog, None, request, cancellation);
    let SemanticModelRuntimeOutcome::Ready { snapshot, .. } = outcome else {
        return Err(BundleError::new(format!(
            "overlay measurement activation did not produce a ready model: {outcome:?}"
        )));
    };
    snapshot.overlay_measurement().ok_or_else(|| {
        BundleError::new("overlay measurement activation did not publish an overlay")
    })
}

fn catalog_coordinate(
    selector: &brokk_bifrost_analysis::analyzer::semantic_model::NameSelector,
) -> CatalogCoordinate {
    CatalogCoordinate {
        name: selector.name.clone(),
        version: selector.version.as_deref().map(|requirement| {
            Version::parse(
                requirement
                    .strip_prefix('=')
                    .expect("measurement selector version is exact"),
            )
            .expect("measurement selector version was validated")
        }),
    }
}

fn measure_lookup(
    active: &ResolvedActiveSemanticModels,
    query: &PinnedLookupQuery,
) -> Result<ReleaseLookupMeasurement, BundleError> {
    let started = Instant::now();
    let records = lookup_record_count(active, query)?;
    let cold_nanos = started.elapsed().as_nanos().try_into().unwrap_or(u64::MAX);
    let started = Instant::now();
    let warm_records = lookup_record_count(active, query)?;
    let warm_nanos = started.elapsed().as_nanos().try_into().unwrap_or(u64::MAX);
    assert_eq!(
        records, warm_records,
        "semantic-model lookup changed between runs"
    );
    if records == 0 {
        return Err(BundleError::new(format!(
            "representative lookup did not resolve any records: {query:?}"
        )));
    }
    Ok(ReleaseLookupMeasurement {
        query: query.clone(),
        cold_nanos,
        warm_nanos,
        records,
    })
}

fn lookup_record_count(
    active: &ResolvedActiveSemanticModels,
    query: &PinnedLookupQuery,
) -> Result<u64, BundleError> {
    // Verification activates the bundle with one reader and no request, so
    // no question has an open JVM-family part and a count is never partial.
    fn complete(disposition: SemanticModelMatchDisposition) {
        assert!(
            !matches!(disposition, SemanticModelMatchDisposition::Open(_)),
            "a release bundle's single reader never reports an open part"
        );
    }
    fn records<T>(matched: SemanticModelMatch<T>) -> Vec<ActivatedSemanticModelRecord<T>> {
        complete(matched.disposition);
        matched.records
    }
    let count = match query {
        PinnedLookupQuery::Type { name } => records(active.types_named(name)).len(),
        PinnedLookupQuery::Member { owner, name } => records(active.types_named(owner))
            .iter()
            .map(|owner| records(active.members_named(&owner.record.id, name)).len())
            .sum(),
        PinnedLookupQuery::Procedure {
            language,
            owner,
            name,
            has_receiver,
            parameter_count,
        } => {
            let key = ProcedureSummaryMemberKey::new(
                language,
                owner,
                name,
                *has_receiver,
                *parameter_count,
            );
            if language == "ruby" {
                active
                    .procedure_summary_declarations_for_member(key)
                    .map_err(|open| BundleError::LookupIncomplete {
                        query: query.clone(),
                        reason: open.reason.to_owned(),
                    })?
                    .len()
            } else {
                let matched = active.procedure_summaries_for_member(key);
                complete(matched.disposition);
                matched.records.len()
            }
        }
        PinnedLookupQuery::Rule { id } => records(active.rules_with_id(id)).len(),
        PinnedLookupQuery::RuntimeExposure { exposure_id } => {
            let values = active.runtime_values();
            assert!(
                values.jvm_open.is_none(),
                "a release bundle's single reader never reports an open part"
            );
            values.rows
        }
        .into_iter()
        .map(|(payload, _)| {
            payload
                .exposures
                .iter()
                .filter(|exposure| exposure.exposure_id == *exposure_id)
                .count()
        })
        .sum(),
    };
    Ok(count.try_into().unwrap_or(u64::MAX))
}

/// Installer approval uses full distribution verification, accepting released
/// generator versions as installation does. It also verifies stale generated
/// manifests rather than allowing their source labels to mint publication proof.
#[cfg(feature = "download")]
pub(crate) fn verify_release_bundle_for_approval(
    output_root: &Path,
) -> Result<ReleaseBundle, BundleError> {
    let verified =
        verify_release_bundle_for_cache_version(output_root, GENERATED_PRODUCTION_CACHE_VERSION)?;
    for (generated, decoded) in verified
        .bundle
        .index
        .generated_productions
        .iter()
        .zip(&verified.generated_packs)
    {
        if decoded.is_none() {
            let (_compiled, validated) = verify_generated_production_pack(output_root, generated)?;
            decide_release_pack(
                &validated,
                generated.loss_report.as_ref(),
                &generated.rejects,
                generated.suppressed_rejects,
            )?;
        }
    }
    Ok(verified.bundle)
}

pub fn verify_release_bundle(output_root: &Path) -> Result<ReleaseBundle, BundleError> {
    verify_release_bundle_for_generation(output_root, GENERATED_PRODUCTION_CACHE_VERSION)
}

#[cfg(test)]
pub(crate) fn verify_release_bundle_for_install(
    output_root: &Path,
) -> Result<VerifiedReleaseBundle, BundleError> {
    verify_release_bundle_for_cache_version(output_root, GENERATED_PRODUCTION_CACHE_VERSION)
}

/// Verify the complete release, including every listed asset checksum. Callers
/// requiring full distribution integrity use this rather than startup verification.
fn verify_release_bundle_for_cache_version(
    output_root: &Path,
    current_cache_version: u32,
) -> Result<VerifiedReleaseBundle, BundleError> {
    let VerifiedBundleHeader {
        index,
        generated_reuse,
        rejects,
    } = verify_release_bundle_header(output_root, current_cache_version)?;
    let mut curated_packs = Vec::with_capacity(index.packs.len());
    let mut curated_witnesses = Vec::with_capacity(index.packs.len());
    let mut generated_witnesses = Vec::with_capacity(index.generated_productions.len());
    for (pack, rejects) in index.packs.iter().zip(&rejects.packs) {
        let (compiled, validated) =
            read_compiled_pack(output_root, &pack.pack_id, &pack.manifest, &pack.shards)?;
        verify_release_pack_metadata(output_root, pack, &compiled.manifest)?;
        decide_release_pack(
            &validated,
            pack.loss_report.as_ref(),
            &rejects.rejects,
            rejects.suppressed_rejects,
        )?;
        curated_packs.push(compiled);
        curated_witnesses.push(validated);
    }
    let mut generated_packs = Vec::with_capacity(index.generated_productions.len());
    for (generated, reuse) in index.generated_productions.iter().zip(&generated_reuse) {
        verify_generated_production_identity(&index, generated)?;
        // A production this build will not install is never decoded. Its bytes
        // keep their whole-bundle checksum coverage, and the decode cost
        // leaves the first request's critical path (#3364).
        generated_packs.push(if *reuse == GeneratedProductionReuse::Eligible {
            let (compiled, validated) = verify_generated_production_pack(output_root, generated)?;
            decide_release_pack(
                &validated,
                generated.loss_report.as_ref(),
                &generated.rejects,
                generated.suppressed_rejects,
            )?;
            generated_witnesses.push(Some(validated));
            Some(compiled)
        } else {
            generated_witnesses.push(None);
            None
        });
    }
    Ok(VerifiedReleaseBundle {
        bundle: ReleaseBundle { index, rejects },
        generated_reuse,
        curated_witnesses,
        generated_witnesses,
        curated_packs,
        generated_packs,
    })
}

enum ReleaseSelection<'a> {
    #[cfg(feature = "download")]
    Acquisition(&'a AcquisitionReceiptRequest),
    Startup(&'a brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage),
}

fn release_entry_selected(
    selection: ReleaseSelection<'_>,
    language: &str,
    ecosystem: &str,
    production_digest: Option<&str>,
) -> bool {
    match selection {
        ReleaseSelection::Startup(coverage) => match production_digest {
            Some(digest) => coverage.covers_production(digest, language, ecosystem),
            None => coverage.covers_entry(language, ecosystem),
        },
        #[cfg(feature = "download")]
        ReleaseSelection::Acquisition(AcquisitionReceiptRequest::DeclaredPack(query)) => {
            language == query.language && ecosystem == query.ecosystem
        }
        #[cfg(feature = "download")]
        ReleaseSelection::Acquisition(AcquisitionReceiptRequest::GeneratedProduction(key)) => {
            production_digest == Some(key.production_digest())
        }
    }
}

#[cfg(feature = "download")]
pub(crate) fn verify_release_bundle_for_acquisition(
    output_root: &Path,
    request: &AcquisitionReceiptRequest,
) -> Result<VerifiedAcquisitionBundle, BundleError> {
    let VerifiedBundleHeader {
        index,
        generated_reuse,
        rejects,
    } = verify_release_bundle_header(output_root, GENERATED_PRODUCTION_CACHE_VERSION)?;

    let mut curated_packs = Vec::new();
    let mut curated_witnesses = Vec::new();
    let mut generated_witnesses = Vec::new();
    for (position, pack) in index.packs.iter().enumerate() {
        let (manifest, manifest_bytes) =
            read_compiled_manifest(output_root, &pack.pack_id, &pack.manifest)?;
        verify_release_pack_metadata(output_root, pack, &manifest)?;
        verify_indexed_shards(&pack.pack_id, &manifest, &pack.shards)?;
        if release_entry_selected(
            ReleaseSelection::Acquisition(request),
            &manifest.language,
            &manifest.ecosystem,
            None,
        ) {
            let (compiled, validated) = read_compiled_pack_from_manifest(
                output_root,
                &pack.pack_id,
                manifest,
                manifest_bytes,
                &pack.shards,
            )?;
            let pack_rejects = &rejects.packs[position];
            decide_release_pack(
                &validated,
                pack.loss_report.as_ref(),
                &pack_rejects.rejects,
                pack_rejects.suppressed_rejects,
            )?;
            curated_packs.push((position, compiled));
            curated_witnesses.push(validated);
        }
    }

    let mut generated_packs = Vec::new();
    for (position, (generated, reuse)) in index
        .generated_productions
        .iter()
        .zip(generated_reuse)
        .enumerate()
    {
        verify_generated_production_identity(&index, generated)?;
        if reuse != GeneratedProductionReuse::Eligible {
            continue;
        }
        let (manifest, manifest_bytes) =
            read_compiled_manifest(output_root, &generated.pack_id, &generated.manifest)?;
        verify_generated_manifest_metadata(generated, &manifest)?;
        verify_indexed_shards(&generated.pack_id, &manifest, &generated.shards)?;
        let selected = release_entry_selected(
            ReleaseSelection::Acquisition(request),
            &manifest.language,
            &manifest.ecosystem,
            Some(&generated.production_digest),
        );
        if selected {
            let (compiled, validated) = read_compiled_pack_from_manifest(
                output_root,
                &generated.pack_id,
                manifest,
                manifest_bytes,
                &generated.shards,
            )?;
            decide_release_pack(
                &validated,
                generated.loss_report.as_ref(),
                &generated.rejects,
                generated.suppressed_rejects,
            )?;
            generated_packs.push((position, compiled));
            generated_witnesses.push(validated);
        }
    }
    Ok(VerifiedAcquisitionBundle {
        bundle: ReleaseBundle { index, rejects },
        request: request.clone(),
        curated_witnesses,
        generated_witnesses,
        curated_packs,
        generated_packs,
    })
}

fn verify_release_pack_metadata(
    output_root: &Path,
    pack: &ReleasePack,
    manifest: &CompiledPackManifest,
) -> Result<(), BundleError> {
    if manifest.provenance.is_close_match_approximation() {
        return Err(BundleError::new(format!(
            "release pack {}@{} cannot distribute an approximate Rust dependency artifact until causal attribution is available for every consuming family (#10189, #10198, #10212)",
            pack.pack_id, pack.pack_version
        )));
    }
    if manifest.pack_id != pack.pack_id
        || manifest.version != pack.pack_version
        || manifest.semantic_sha256 != pack.manifest_semantic_sha256
        || manifest.content_sha256 != pack.manifest_content_sha256
        || manifest.shards.len() != pack.shards.len()
        || manifest.language != pack.language
        || manifest.ecosystem != pack.ecosystem
        || manifest.completeness != pack.completeness
        || manifest.compatibility != pack.compatibility
        || manifest.provenance != pack.provenance
        || manifest.license != pack.license
        || manifest
            .source_inputs
            .as_ref()
            .is_some_and(|inputs| inputs.sha256 != pack.artifact.sha256)
    {
        return Err(BundleError::new(format!(
            "release index metadata does not match manifest for {}@{}",
            pack.pack_id, pack.pack_version
        )));
    }
    if pack.notices.is_empty() {
        return Err(BundleError::new(format!(
            "release pack {}@{} must include at least one license or notice asset",
            pack.pack_id, pack.pack_version
        )));
    }
    validate_release_notices(&pack.notices)?;
    for notice in &pack.notices {
        verify_asset(output_root, &notice.asset)?;
    }
    Ok(())
}

/// Read `index.json` and run the index-level gates: bundle schema, generator
/// identity, and pack and generated-production uniqueness.
fn check_bundle_schema(found: u32, readable: &[u32]) -> Result<(), BundleError> {
    if !readable.contains(&found) {
        return Err(BundleError::UnsupportedSchema {
            found,
            readable: readable.to_vec(),
        });
    }
    Ok(())
}

fn read_release_bundle_index(output_root: &Path) -> Result<ReleaseBundleIndex, BundleError> {
    read_release_bundle_index_with_schemas(output_root, READABLE_RELEASE_BUNDLE_SCHEMA_VERSIONS)
}

fn read_release_bundle_index_with_schemas(
    output_root: &Path,
    readable: &[u32],
) -> Result<ReleaseBundleIndex, BundleError> {
    read_release_bundle_index_and_bytes(output_root, readable).map(|(index, _)| index)
}

fn read_release_bundle_index_and_bytes(
    output_root: &Path,
    readable: &[u32],
) -> Result<(ReleaseBundleIndex, Vec<u8>), BundleError> {
    let index_path = safe_asset_path(output_root, Path::new("index.json"))?;
    let index_file = File::open(&index_path)
        .map_err(|error| BundleError::new(format!("read {}: {error}", index_path.display())))?;
    let index_bytes = read_bounded_release_index(index_file, MAX_RELEASE_INDEX_BYTES)
        .map_err(|error| BundleError::new(format!("read {}: {error}", index_path.display())))?;
    let index: ReleaseBundleIndex = serde_json::from_slice(&index_bytes)
        .map_err(|error| BundleError::new(format!("parse {}: {error}", index_path.display())))?;
    check_bundle_schema(index.schema_version, readable)?;
    ensure_unique_pack_identities(&index.packs)?;
    ensure_unique_generated_productions(&index.generated_productions)?;
    Ok((index, index_bytes))
}

fn read_bounded_release_index(reader: impl Read, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let max_read = limit.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "index size limit overflow",
        )
    })?;
    reader.take(max_read).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "release index exceeds size limit",
        ));
    }
    Ok(bytes)
}

/// Decide from the index alone whether each generated production can be
/// installed by this build. Currentness belongs to the producer: the JDK
/// source recipe is the only release recipe that emits generated productions
/// (`generate_jdk_production`), and its producer is the JVM dependency
/// adapter, so an entry is current when it carries that adapter's production
/// schema and this build's cache version. A schema this build cannot decode
/// is a hard error; a decodable but stale entry is reported for the caller to
/// skip.
fn generated_production_reuse(
    generated_productions: &[ReleaseGeneratedProduction],
    current_cache_version: u32,
) -> Result<Vec<GeneratedProductionReuse>, BundleError> {
    let current_schema = JvmDependencyPackAdapter.production_schema_version();
    generated_productions
        .iter()
        .map(|generated| {
            if !SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS.contains(&generated.schema_version) {
                return Err(BundleError::new(format!(
                    "unsupported generated production semantic schema {}",
                    generated.schema_version
                )));
            }
            Ok(if generated.schema_version != current_schema {
                GeneratedProductionReuse::StaleSchema {
                    recorded: generated.schema_version,
                    current: current_schema,
                }
            } else if generated.cache_version == current_cache_version {
                GeneratedProductionReuse::Eligible
            } else {
                GeneratedProductionReuse::StaleCache {
                    recorded: generated.cache_version,
                    current: current_cache_version,
                }
            })
        })
        .collect()
}

fn verify_release_bundle_header(
    output_root: &Path,
    current_cache_version: u32,
) -> Result<VerifiedBundleHeader, BundleError> {
    assert!(
        current_cache_version > 0,
        "generated cache version is nonzero"
    );
    let index = read_release_bundle_index(output_root)?;
    // This compatibility decision and the shared integrity gates run before
    // any manifest or shard decode (#3364).
    let generated_reuse =
        generated_production_reuse(&index.generated_productions, current_cache_version)?;
    verify_checksums(output_root, &index)?;
    let rejects = verify_rejects(output_root, &index)?;
    let measurements_path = safe_asset_path(output_root, Path::new("measurements.json"))?;
    verify_measurements(&measurements_path, &index)?;
    Ok(VerifiedBundleHeader {
        index,
        generated_reuse,
        rejects,
    })
}

fn verify_release_bundle_for_generation(
    output_root: &Path,
    current_cache_version: u32,
) -> Result<ReleaseBundle, BundleError> {
    // Generation and merge consume only bundles this build generated, with
    // generated productions current for it. The gate reads the index alone
    // and runs before any asset, so an incompatible bundle is rejected
    // without the checksum pass or any manifest and shard decode (#3364).
    ensure_bundle_is_current(output_root, current_cache_version)?;
    Ok(verify_release_bundle_for_cache_version(output_root, current_cache_version)?.bundle)
}

/// Reject a bundle that another generator produced or whose generated
/// productions are not current for this build, reading only `index.json`.
///
/// Only publication (`verify`, generation and merge) requires this. Install
/// and acquisition admit a bundle from any generator: the index format,
/// each curated pack's schema version and the per-entry generated-production
/// staleness decide what this build can use, so a pack release is not
/// confined to the engine that generated it (#6251).
fn ensure_bundle_is_current(
    output_root: &Path,
    current_cache_version: u32,
) -> Result<(), BundleError> {
    let index = read_release_bundle_index(output_root)?;
    if index.generator != current_release_generator() {
        return Err(BundleError::new(format!(
            "release bundle generator {:?} is not the current generator {:?}",
            index.generator,
            current_release_generator()
        )));
    }
    for reuse in generated_production_reuse(&index.generated_productions, current_cache_version)? {
        match reuse {
            GeneratedProductionReuse::Eligible => {}
            GeneratedProductionReuse::StaleCache { recorded, current } => {
                return Err(BundleError::new(format!(
                    "generated production cache version {recorded} is not current {current}"
                )));
            }
            GeneratedProductionReuse::StaleSchema { recorded, current } => {
                return Err(BundleError::new(format!(
                    "generated production schema version {recorded} is not current {current}"
                )));
            }
        }
    }
    Ok(())
}

/// Merge independently generated, fully verified release bundles into one
/// deterministic bundle. Every source bundle is verified before any output is
/// written; content-addressed assets may be shared only when their bytes are
/// identical.
pub fn merge_release_bundles(
    output_root: &Path,
    input_roots: &[PathBuf],
) -> Result<ReleaseBundle, BundleError> {
    merge_release_bundles_for_cache_version(
        output_root,
        input_roots,
        GENERATED_PRODUCTION_CACHE_VERSION,
    )
}

fn merge_release_bundles_for_cache_version(
    output_root: &Path,
    input_roots: &[PathBuf],
    current_cache_version: u32,
) -> Result<ReleaseBundle, BundleError> {
    if input_roots.is_empty() {
        return Err(BundleError::new(
            "at least one input release bundle is required",
        ));
    }
    let generator = current_release_generator();
    let mut packs = Vec::new();
    let mut generated_productions = Vec::new();
    let mut rejects = Vec::new();
    let mut measurements = Vec::new();
    let mut assets = BTreeMap::<String, Vec<u8>>::new();
    let mut identities = BTreeSet::new();
    let mut generated_identities = BTreeSet::new();

    // Verify every input before touching the output. The output must be a new
    // or empty directory, so a stale or source bundle file can never be
    // retained accidentally.
    let bundles = input_roots
        .iter()
        .map(|input_root| verify_release_bundle_for_generation(input_root, current_cache_version))
        .collect::<Result<Vec<_>, _>>()?;
    prepare_merge_output(output_root, input_roots)?;
    for (input_root, bundle) in input_roots.iter().zip(bundles) {
        let input_measurements =
            read_measurements(&input_root.join("measurements.json"), &bundle.index)?;
        for pack in &bundle.index.packs {
            let identity = (pack.pack_id.clone(), pack.pack_version.clone());
            if !identities.insert(identity.clone()) {
                return Err(BundleError::new(format!(
                    "duplicate release pack {}@{} across input bundles",
                    identity.0, identity.1
                )));
            }
            collect_asset(input_root, &mut assets, &pack.manifest)?;
            for shard in &pack.shards {
                collect_asset(input_root, &mut assets, &shard.asset)?;
            }
            for notice in &pack.notices {
                collect_asset(input_root, &mut assets, &notice.asset)?;
            }
        }
        for generated in &bundle.index.generated_productions {
            if !generated_identities.insert(generated.production_digest.clone()) {
                return Err(BundleError::new(format!(
                    "duplicate generated production {} across input bundles",
                    generated.production_digest
                )));
            }
            collect_asset(input_root, &mut assets, &generated.manifest)?;
            for shard in &generated.shards {
                collect_asset(input_root, &mut assets, &shard.asset)?;
            }
        }
        packs.extend(bundle.index.packs);
        generated_productions.extend(bundle.index.generated_productions);
        rejects.extend(bundle.rejects.packs);
        measurements.extend(input_measurements.packs);
    }

    packs.sort_unstable_by(|left, right| {
        (&left.pack_id, &left.pack_version).cmp(&(&right.pack_id, &right.pack_version))
    });
    generated_productions.sort_unstable_by(|left, right| {
        left.production_digest
            .cmp(&right.production_digest)
            .then_with(|| left.pack_id.cmp(&right.pack_id))
            .then_with(|| left.pack_version.cmp(&right.pack_version))
    });
    rejects.sort_unstable_by(|left, right| {
        (&left.pack_id, &left.pack_version).cmp(&(&right.pack_id, &right.pack_version))
    });
    measurements.sort_unstable_by(|left, right| {
        (&left.pack_id, &left.pack_version).cmp(&(&right.pack_id, &right.pack_version))
    });
    for pack in &mut packs {
        pack.shards
            .sort_unstable_by(|left, right| left.shard_id.cmp(&right.shard_id));
        pack.notices
            .sort_unstable_by(|left, right| left.source_path.cmp(&right.source_path));
    }

    let index = ReleaseBundleIndex {
        schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
        generator: generator.clone(),
        packs,
        generated_productions,
    };
    let rejects = ReleaseBundleRejects {
        schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
        generator: generator.clone(),
        packs: rejects,
    };
    let measurements = ReleaseBundleMeasurements {
        schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
        generator,
        packs: measurements,
    };

    fs::create_dir_all(output_root)
        .map_err(|error| BundleError::new(format!("create {}: {error}", output_root.display())))?;
    for (path, bytes) in assets {
        write_content_addressed(output_root, &path, &bytes)?;
    }
    write_new_or_identical(output_root, Path::new("index.json"), &json_bytes(&index)?)?;
    write_new_or_identical(
        output_root,
        Path::new("rejects.json"),
        &json_bytes(&rejects)?,
    )?;
    write_new_or_identical(
        output_root,
        Path::new("measurements.json"),
        &json_bytes(&measurements)?,
    )?;
    write_checksums(output_root, &index)?;
    verify_release_bundle_for_generation(output_root, current_cache_version)
}

fn collect_asset(
    input_root: &Path,
    assets: &mut BTreeMap<String, Vec<u8>>,
    asset: &ReleaseAsset,
) -> Result<(), BundleError> {
    let bytes = verify_asset(input_root, asset)?;
    if let Some(existing) = assets.get(&asset.path) {
        if existing != &bytes {
            return Err(BundleError::new(format!(
                "conflicting bytes for release asset {}",
                asset.path
            )));
        }
    } else {
        assets.insert(asset.path.clone(), bytes);
    }
    Ok(())
}

fn prepare_merge_output(output_root: &Path, input_roots: &[PathBuf]) -> Result<(), BundleError> {
    reject_symlink_components(output_root, None)?;
    let metadata = match fs::symlink_metadata(output_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(BundleError::new(format!(
                "inspect merge output {}: {error}",
                output_root.display()
            )));
        }
    };
    if !metadata.is_dir() {
        return Err(BundleError::new(format!(
            "merge output {} must be a directory",
            output_root.display()
        )));
    }
    if fs::read_dir(output_root)
        .map_err(|error| BundleError::new(format!("read merge output: {error}")))?
        .next()
        .is_some()
    {
        return Err(BundleError::new(
            "merge output must be a new or empty directory",
        ));
    }
    let output = fs::canonicalize(output_root)
        .map_err(|error| BundleError::new(format!("resolve merge output: {error}")))?;
    for input_root in input_roots {
        let input = fs::canonicalize(input_root).map_err(|error| {
            BundleError::new(format!(
                "resolve input bundle {}: {error}",
                input_root.display()
            ))
        })?;
        if input == output {
            return Err(BundleError::new(
                "merge output must not be one of the input bundle directories",
            ));
        }
    }
    Ok(())
}

fn validate_release_notices(notices: &[ReleaseNotice]) -> Result<(), BundleError> {
    let mut seen = BTreeSet::new();
    for pair in notices.windows(2) {
        if pair[0].source_path >= pair[1].source_path {
            return Err(BundleError::new(
                "release notice source paths must be unique and in canonical order",
            ));
        }
    }
    for notice in notices {
        require_safe_relative(Path::new(&notice.source_path))?;
        if !seen.insert(&notice.source_path) {
            return Err(BundleError::new(format!(
                "release notice source path is duplicated: {}",
                notice.source_path
            )));
        }
    }
    Ok(())
}

fn ensure_unique_pack_identities(packs: &[ReleasePack]) -> Result<(), BundleError> {
    let mut identities = BTreeSet::new();
    for pack in packs {
        let identity = (pack.pack_id.clone(), pack.pack_version.clone());
        if !identities.insert(identity.clone()) {
            return Err(BundleError::new(format!(
                "duplicate release pack {}@{}",
                identity.0, identity.1
            )));
        }
    }
    Ok(())
}

fn ensure_unique_generated_productions(
    productions: &[ReleaseGeneratedProduction],
) -> Result<(), BundleError> {
    let mut identities = BTreeSet::new();
    for production in productions {
        if !identities.insert(&production.production_digest) {
            return Err(BundleError::new(format!(
                "duplicate generated production {}",
                production.production_digest
            )));
        }
    }
    Ok(())
}

/// Verify a generated production from the index alone: identity fields,
/// digest binding to the production key, curated-source binding, and the
/// extraction accounting gates. Reads no bundle asset.
fn verify_generated_production_identity(
    index: &ReleaseBundleIndex,
    generated: &ReleaseGeneratedProduction,
) -> Result<(), BundleError> {
    match (&generated.input_slots, index.schema_version) {
        (Some(slots), 5..) if !slots.is_empty() && slots.windows(2).all(|p| p[0] < p[1]) => {}
        (None, 3 | 4) => {}
        _ => {
            return Err(BundleError::GeneratedExtractionInputMismatch {
                production_digest: generated.production_digest.clone(),
            });
        }
    }
    validate_sha256("generated artifact", &generated.artifact_sha256)?;
    validate_sha256("generated input digest", &generated.input_digest)?;
    validate_sha256("generated production digest", &generated.production_digest)?;
    if generated.producer_name.is_empty()
        || generated.producer_version.is_empty()
        || generated.schema_version == 0
        || generated.cache_version == 0
    {
        return Err(BundleError::new(
            "generated production identity metadata must be non-empty",
        ));
    }
    if !verify_recorded_generated_production_digest(
        &generated.production_digest,
        &generated.input_digest,
        &generated.producer_name,
        &generated.producer_version,
        generated.schema_version,
        generated.cache_version,
    )
    .map_err(|error| BundleError::new(format!("invalid generated production identity: {error}")))?
    {
        return Err(BundleError::new(
            "generated production digest does not match its key fields",
        ));
    }
    let source = index
        .packs
        .iter()
        .find(|pack| {
            pack.pack_id == generated.source_pack_id
                && pack.pack_version == generated.source_pack_version
        })
        .ok_or_else(|| {
            BundleError::new(format!(
                "generated production references missing curated pack {}@{}",
                generated.source_pack_id, generated.source_pack_version
            ))
        })?;
    if source.language != "java"
        || source.ecosystem != "jdk"
        || source.artifact.sha256 != generated.artifact_sha256
    {
        return Err(BundleError::new(
            "generated production does not bind the curated JDK artifact",
        ));
    }
    validate_release_reject_subjects(
        &generated.pack_id,
        &generated.pack_version,
        &generated.rejects,
    )?;
    if let Some(report) = &generated.loss_report {
        validate_loss_report(report)?;
    }
    Ok(())
}

/// Decode a generated production's compiled pack and cross-check it against
/// its index entry.
fn verify_generated_production_pack(
    output_root: &Path,
    generated: &ReleaseGeneratedProduction,
) -> Result<
    (
        CompiledSemanticModelPack,
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
    ),
    BundleError,
> {
    let (compiled, validated) = read_compiled_pack(
        output_root,
        &generated.pack_id,
        &generated.manifest,
        &generated.shards,
    )?;
    verify_generated_manifest_metadata(generated, &compiled.manifest)?;
    Ok((compiled, validated))
}

fn verify_generated_manifest_metadata(
    generated: &ReleaseGeneratedProduction,
    manifest: &CompiledPackManifest,
) -> Result<(), BundleError> {
    // A schema-48 JVM generated receipt is meaningful only for an actual
    // artifact extraction, including legacy v4 indexes without input slots.
    if manifest.extraction.is_none()
        && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
            &generated.language, generated.schema_version,
        )
    {
        return Err(BundleError::GeneratedExtractionInputMismatch {
            production_digest: generated.production_digest.clone(),
        });
    }
    if let Some(slots) = &generated.input_slots {
        let valid = manifest.extraction.as_ref().is_some_and(|extraction| {
            let expected = <brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtractionExt>::from_verified_slots(extraction.kind,slots);
            extraction.inputs == expected.inputs
        });
        if !valid {
            return Err(BundleError::GeneratedExtractionInputMismatch {
                production_digest: generated.production_digest.clone(),
            });
        }
    }
    if manifest.pack_id != generated.pack_id
        || manifest.version != generated.pack_version
        || manifest.language != generated.language
        || manifest.ecosystem != generated.ecosystem
        || manifest.semantic_sha256 != generated.manifest_semantic_sha256
        || manifest.content_sha256 != generated.manifest_content_sha256
        || manifest.completeness != generated.completeness
        || !manifest.matches_generated_identity(
            &generated.producer_name,
            &generated.producer_version,
            generated.schema_version,
        )
    {
        return Err(BundleError::new(
            "generated production index metadata does not match its manifest",
        ));
    }
    Ok(())
}

/// Read and cross-check the structured extraction burn-down report.
///
/// The report is a mandatory release asset: a bundle without it, or with
/// packs that do not match the index exactly, fails verification.
fn verify_rejects(
    output_root: &Path,
    index: &ReleaseBundleIndex,
) -> Result<ReleaseBundleRejects, BundleError> {
    let rejects_path = safe_asset_path(output_root, Path::new("rejects.json"))?;
    let rejects_bytes = fs::read(&rejects_path)
        .map_err(|error| BundleError::new(format!("read {}: {error}", rejects_path.display())))?;
    let rejects: ReleaseBundleRejects = serde_json::from_slice(&rejects_bytes)
        .map_err(|error| BundleError::new(format!("parse {}: {error}", rejects_path.display())))?;
    if rejects.schema_version != index.schema_version {
        return Err(BundleError::new(format!(
            "unsupported release rejects schema {}",
            rejects.schema_version
        )));
    }
    if rejects.generator != index.generator
        || rejects.packs.len() != index.packs.len()
        || rejects
            .packs
            .iter()
            .zip(&index.packs)
            .any(|(rejects, pack)| {
                rejects.pack_id != pack.pack_id
                    || rejects.pack_version != pack.pack_version
                    || rejects.completeness != pack.completeness
            })
    {
        return Err(BundleError::new(
            "release rejects do not match the indexed packs",
        ));
    }
    for (pack, pack_rejects) in index.packs.iter().zip(&rejects.packs) {
        if let Some(report) = &pack.loss_report {
            validate_loss_report(report)?;
        }
        validate_release_reject_subjects(&pack.pack_id, &pack.pack_version, &pack_rejects.rejects)?;
    }
    Ok(rejects)
}

fn validate_release_reject_subjects(
    pack_id: &str,
    pack_version: &str,
    rejects: &[ReleaseReject],
) -> Result<(), BundleError> {
    for reject in rejects {
        if reject.declaration.is_some() && reject.source_entry.is_some() {
            return Err(BundleError::new(format!(
                "release pack {pack_id}@{pack_version} reject {} has both declaration and \
                 source-entry identities",
                reject.code
            )));
        }
        if let Some(source_entry) = &reject.source_entry {
            require_canonical_source_entry(source_entry)?;
        }
    }
    Ok(())
}

fn require_canonical_source_entry(source_entry: &str) -> Result<(), BundleError> {
    if source_entry.contains('\\')
        || source_entry.as_bytes().get(1) == Some(&b':')
        || require_safe_relative(Path::new(source_entry)).is_err()
    {
        return Err(BundleError::new(format!(
            "release reject source entry must be a canonical slash-separated relative path: \
             {source_entry}"
        )));
    }
    Ok(())
}

fn validate_loss_report(
    report: &brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport,
) -> Result<(), BundleError> {
    use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss;
    if report.losses.len() > MAX_SOURCE_SET_FILES {
        return Err(BundleError::new(
            "producer loss report exceeds release limit",
        ));
    }
    for loss in &report.losses {
        let (subject, reason) = match loss {
            ProductionLoss::VerifiedDeclaration { key, reason } => (key.as_str(), reason.as_str()),
            ProductionLoss::MissingEntry {
                source_entry,
                reason,
            } => {
                require_canonical_source_entry(source_entry)?;
                (source_entry.as_str(), reason.as_str())
            }
            ProductionLoss::Unscoped => continue,
        };
        if subject.is_empty() || subject.len() > 4096 || reason.is_empty() || reason.len() > 4096 {
            return Err(BundleError::new(
                "invalid producer loss report subject or reason",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn loss_report_extraction_accounting(
    report: &brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport,
    rejects: &[ReleaseReject],
    suppressed: u64,
    completeness: Completeness,
    structured_jvm: bool,
) -> PackExtractionAccounting {
    if structured_jvm {
        return brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(report, completeness);
    }
    let errors = rejects
        .iter()
        .filter(|r| r.severity == ReleaseRejectSeverity::Error)
        .count();
    brokk_bifrost_analysis::analyzer::semantic_model::dependency::loss_report_accounting(
        report,
        u64::try_from(errors).unwrap_or(u64::MAX),
        suppressed,
        completeness,
    )
}

#[cfg(test)]
fn curated_extraction_accounting(
    pack: &ReleasePack,
    rejects: &ReleasePackRejects,
    manifest: &CompiledPackManifest,
) -> PackExtractionAccounting {
    let diagnostic = extraction_accounting(&rejects.rejects, rejects.suppressed_rejects);
    if manifest.schema_version < 48 {
        return diagnostic;
    }
    let required = manifest.extraction.is_some()
        && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
            &manifest.language, manifest.schema_version,
        );
    if !required && pack.loss_report.is_none() {
        return diagnostic;
    }
    pack.loss_report
        .as_ref()
        .map(|report| {
            loss_report_extraction_accounting(
                report,
                &rejects.rejects,
                rejects.suppressed_rejects,
                pack.completeness,
                required,
            )
        })
        .unwrap_or_else(|| {
            if required {
                brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(
                    &Default::default(), pack.completeness,
                )
            } else {
                diagnostic
            }
        })
}

// Only the JVM schema 48 contract mandates a receipt; other producers may
// opt in by providing one. Historical diagnostic accounting remains readable.
#[cfg(test)]
fn generated_requires_loss_accounting(generated: &ReleaseGeneratedProduction) -> bool {
    generated.schema_version >= 48
        && (generated.loss_report.is_some()
            || (generated.schema_version >= 48
                && matches!(generated.language.as_str(), "java" | "kotlin" | "scala")))
}

#[cfg(test)]
fn generated_extraction_accounting(
    generated: &ReleaseGeneratedProduction,
) -> PackExtractionAccounting {
    let diagnostic = extraction_accounting(&generated.rejects, generated.suppressed_rejects);
    if !generated_requires_loss_accounting(generated) {
        return diagnostic;
    }
    generated
        .loss_report
        .as_ref()
        .map(|report| {
            loss_report_extraction_accounting(
                report,
                &generated.rejects,
                generated.suppressed_rejects,
                generated.completeness,
                brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
                    &generated.language, generated.schema_version,
                ),
            )
        })
        .unwrap_or_else(|| {
            if brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
                &generated.language, generated.schema_version,
            ) {
                brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(
                    &Default::default(), generated.completeness,
                )
            } else {
                diagnostic
            }
        })
}

fn extraction_accounting(
    rejects: &[ReleaseReject],
    suppressed_rejects: u64,
) -> PackExtractionAccounting {
    PackExtractionAccounting {
        reject_count: rejects.len().try_into().unwrap_or(u64::MAX),
        suppressed_reject_count: suppressed_rejects,
        error_reject_count: release_error_count(rejects),
        gaps: rejects
            .iter()
            .filter_map(|reject| {
                reject
                    .declaration
                    .as_ref()
                    .map(|declaration| PackExtractionGap {
                        declaration: declaration.clone(),
                        reason: format!("{}: {}", reject.code, reject.message),
                    })
            })
            .collect(),
        source_entries: rejects
            .iter()
            .filter_map(|reject| {
                reject
                    .source_entry
                    .as_ref()
                    .map(|source_entry| PackExtractionSourceEntry {
                        source_entry: source_entry.clone(),
                        reason: format!("{}: {}", reject.code, reject.message),
                    })
            })
            .collect(),
    }
}

/// Verify a downloaded release bundle, install every curated pack, and install
/// only generated productions that match the current runtime cache identity.
///
/// Download policy remains outside ordinary analysis. Once a caller has
/// selected and unpacked a bundle, this provides the explicit bridge into the
/// durable catalog used by normal semantic-model activation.
pub fn install_release_bundle(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
) -> Result<Vec<ReleasePackInstallation>, BundleError> {
    install_release_bundle_for_cache_version(
        bundle_root,
        catalog,
        GENERATED_PRODUCTION_CACHE_VERSION,
        None,
    )
    .map(|proof| proof.installations)
}

/// Install or exactly reuse the startup release, returning owned leases for
/// the caller to retain through activation publication.
#[cfg(feature = "download")]
pub fn install_release_bundle_with_leases(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
    coverage: &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage,
) -> Result<(Vec<ReleasePackInstallation>, Vec<CatalogLeaseToken>), BundleError> {
    let (installations, tokens, _witness) =
        install_release_bundle_with_leases_and_witness(bundle_root, catalog, coverage)?;
    Ok((installations, tokens))
}

/// Install or exactly reuse the startup release, returning owned leases and
/// the content-verified bundle witness bound to the exact `index.json` and
/// `SHA256SUMS` bytes verified during bootstrap (#14481).
#[cfg(feature = "download")]
pub fn install_release_bundle_with_leases_and_witness(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
    coverage: &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage,
) -> Result<
    (
        Vec<ReleasePackInstallation>,
        Vec<CatalogLeaseToken>,
        brokk_bifrost_analysis::analyzer::packs_document::ReleaseBundleWitness,
    ),
    BundleError,
> {
    let (proof, tokens, witness) = install_startup_bundle(
        bundle_root,
        catalog,
        GENERATED_PRODUCTION_CACHE_VERSION,
        coverage,
    )?;
    Ok((proof.installations, tokens, witness))
}

#[cfg(all(test, feature = "download"))]
pub(crate) fn install_release_bundle_with_proof(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
    release: &AcquisitionReceiptRelease,
) -> Result<BundleInstallationProof, BundleError> {
    install_release_bundle_for_cache_version(
        bundle_root,
        catalog,
        GENERATED_PRODUCTION_CACHE_VERSION,
        Some(release),
    )
}

fn install_release_bundle_for_cache_version(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
    current_cache_version: u32,
    receipt_release: Option<&AcquisitionReceiptRelease>,
) -> Result<BundleInstallationProof, BundleError> {
    let verified = {
        let _scope = brokk_bifrost_analysis::profiling::scope(
            "semantic_pack.release_bundle.verify_for_install",
        );
        verify_release_bundle_for_cache_version(bundle_root, current_cache_version)?
    };
    install_verified_release_bundle(verified, catalog, receipt_release)
}

#[cfg(test)]
thread_local! {
    static STARTUP_CURATED_SHARD_DECODES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn install_startup_bundle(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
    current_cache_version: u32,
    coverage: &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage,
) -> Result<
    (
        BundleInstallationProof,
        Vec<CatalogLeaseToken>,
        brokk_bifrost_analysis::analyzer::packs_document::ReleaseBundleWitness,
    ),
    BundleError,
> {
    let verified = {
        let _scope =
            brokk_bifrost_analysis::profiling::scope("semantic_pack.release_bundle.verify_startup");
        verify_release_bundle_for_startup(bundle_root, current_cache_version)?
    };
    let VerifiedStartupBundle {
        header,
        curated_manifests,
        checksum_text,
        witness,
    } = verified;
    let VerifiedBundleHeader {
        index,
        generated_reuse,
        rejects,
    } = header;
    let checksums = checksum_text
        .lines()
        .map(|line| {
            let (digest, path) = line.split_once("  ").expect("verified SHA256SUMS line");
            (path.to_owned(), digest.to_owned())
        })
        .collect::<HashMap<_, _>>();
    enum StartupPreflight {
        Reusable(brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseReuseInspection),
        Validated(
            CompiledSemanticModelPack,
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
        ),
    }
    // Check the selected entries without publishing or leasing anything. Reuse
    // the catalog's exact-read path before consulting distribution shard bytes.
    let preflight = |pack_id: &str,
                     manifest: &CompiledPackManifest,
                     manifest_bytes: &[u8],
                     manifest_object_digest: &str,
                     shards: &[ReleaseShard],
                     source: &DurablePackSource,
                     allow_catalog: bool,
                     report: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport,
    >,
                     rejects: &[ReleaseReject],
                     suppressed: u64|
     -> Result<_, BundleError> {
        let audit = extraction_accounting(rejects, suppressed);
        let decision = brokk_bifrost_analysis::analyzer::semantic_model::dependency::decide_release_pack_admission(
            manifest, None, report, Some(&audit), release_error_count(rejects), suppressed,
        ).map_err(|error| BundleError::new(error.to_string()))?;
        if decision.is_some() {
            return Ok(None);
        }
        if allow_catalog {
            let shard_digests = manifest
                .shards
                .iter()
                .map(|descriptor| {
                    shards
                        .iter()
                        .find(|shard| shard.shard_id == descriptor.shard_id)
                        .expect("verified index has every manifest shard")
                        .asset
                        .sha256
                        .clone()
                })
                .collect::<Vec<_>>();
            let expected = ExpectedReleaseInstall {
                manifest,
                manifest_bytes,
                manifest_object_digest,
                shard_digests: &shard_digests,
            };
            if let Some(inspection) = catalog
                .inspect_release_reuse(
                    &expected,
                    source,
                    report,
                    &audit,
                    release_error_count(rejects),
                    suppressed,
                )
                .map_err(|error| BundleError::new(error.to_string()))?
            {
                return Ok(Some(StartupPreflight::Reusable(inspection)));
            }
        }
        for shard in shards {
            if checksums.get(&shard.asset.path) != Some(&shard.asset.sha256) {
                return Err(BundleError::new(format!(
                    "checksum for {} does not match SHA256SUMS",
                    shard.asset.path
                )));
            }
        }
        let (pack, witness) = read_compiled_pack_from_manifest(
            bundle_root,
            pack_id,
            manifest.clone(),
            manifest_bytes.to_vec(),
            shards,
        )?;
        decide_release_pack(&witness, report, rejects, suppressed)?;
        Ok(Some(StartupPreflight::Validated(pack, witness)))
    };
    let mut curated_preflight = Vec::with_capacity(index.packs.len());
    for ((pack, rejects), (manifest, manifest_bytes)) in index
        .packs
        .iter()
        .zip(&rejects.packs)
        .zip(&curated_manifests)
    {
        if !release_entry_selected(
            ReleaseSelection::Startup(coverage),
            &manifest.language,
            &manifest.ecosystem,
            None,
        ) {
            curated_preflight.push(None);
            continue;
        }
        let source = DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "release:{}@{}:{}",
                pack.pack_id, pack.pack_version, pack.manifest.sha256
            ),
        };
        let checked = preflight(
            &pack.pack_id,
            manifest,
            manifest_bytes,
            &pack.manifest.sha256,
            &pack.shards,
            &source,
            true,
            pack.loss_report.as_ref(),
            &rejects.rejects,
            rejects.suppressed_rejects,
        )?;
        #[cfg(test)]
        if matches!(checked, Some(StartupPreflight::Validated(..))) {
            STARTUP_CURATED_SHARD_DECODES
                .with(|count| count.set(count.get() + pack.shards.len() as u64));
        }
        curated_preflight.push(checked);
    }
    let mut generated_preflight = Vec::with_capacity(index.generated_productions.len());
    for (generated, reuse) in index.generated_productions.iter().zip(&generated_reuse) {
        if *reuse != GeneratedProductionReuse::Eligible {
            generated_preflight.push(None);
            continue;
        }
        let (manifest, bytes) =
            read_compiled_manifest(bundle_root, &generated.pack_id, &generated.manifest)?;
        verify_generated_manifest_metadata(generated, &manifest)?;
        verify_indexed_shards(&generated.pack_id, &manifest, &generated.shards)?;
        if !release_entry_selected(
            ReleaseSelection::Startup(coverage),
            &manifest.language,
            &manifest.ecosystem,
            Some(&generated.production_digest),
        ) {
            generated_preflight.push(None);
            continue;
        }
        let key = GeneratedProductionKey::new(
            generated.input_digest.clone(),
            generated.producer_name.clone(),
            generated.producer_version.clone(),
            generated.schema_version,
        )
        .map_err(|error| BundleError::new(format!("invalid generated production key: {error}")))?;
        let source = DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "release-generated:{}@{}:{}",
                generated.source_pack_id,
                generated.source_pack_version,
                generated.production_digest
            ),
        };
        let mapping = catalog
            .generated_production(&key)
            .map_err(|error| BundleError::new(error.to_string()))?
            .is_some_and(|production| production.manifest_digest == manifest.content_sha256);
        let check_inputs = manifest.extraction.is_some() && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(&manifest.language, manifest.schema_version);
        let matches = if mapping && check_inputs {
            match generated.input_slots.as_deref() {
                Some(slots) => catalog
                    .generated_inputs_match(&key, slots)
                    .map_err(|error| BundleError::new(error.to_string()))?,
                None => true,
            }
        } else {
            mapping
        };
        generated_preflight.push(preflight(
            &generated.pack_id,
            &manifest,
            &bytes,
            &generated.manifest.sha256,
            &generated.shards,
            &source,
            matches,
            generated.loss_report.as_ref(),
            &generated.rejects,
            generated.suppressed_rejects,
        )?);
    }
    let mut leases = Vec::new();
    let install = (|| -> Result<BundleInstallationProof, BundleError> {
        let mut installed =
            Vec::with_capacity(index.packs.len() + index.generated_productions.len());
        for (((pack, rejects), (manifest, manifest_bytes)), prevalidated) in index
            .packs
            .iter()
            .zip(&rejects.packs)
            .zip(curated_manifests)
            .zip(curated_preflight)
        {
            if !release_entry_selected(
                ReleaseSelection::Startup(coverage),
                &manifest.language,
                &manifest.ecosystem,
                None,
            ) {
                continue;
            }
            let source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id, pack.pack_version, pack.manifest.sha256
                ),
            };
            let shard_digests = manifest
                .shards
                .iter()
                .map(|descriptor| {
                    pack.shards
                        .iter()
                        .find(|shard| shard.shard_id == descriptor.shard_id)
                        .expect("verified index has every manifest shard")
                        .asset
                        .sha256
                        .clone()
                })
                .collect::<Vec<_>>();
            let expected = ExpectedReleaseInstall {
                manifest: &manifest,
                manifest_bytes: &manifest_bytes,
                manifest_object_digest: &pack.manifest.sha256,
                shard_digests: &shard_digests,
            };
            let fallback = Default::default();
            let report = pack.loss_report.as_ref().unwrap_or(&fallback);
            let extraction = extraction_accounting(&rejects.rejects, rejects.suppressed_rejects);
            let typed = use_typed_receipt(&manifest, pack.loss_report.is_some());
            let decision = (if let Some(StartupPreflight::Reusable(inspection)) = &prevalidated {
                catalog.finish_release_reuse(inspection)
            } else if typed {
                catalog.exact_release_install_reusable_typed(
                    &expected,
                    &source,
                    report,
                    release_error_count(&rejects.rejects),
                    rejects.suppressed_rejects,
                )
            } else {
                catalog.exact_release_install_reusable(&expected, &source, &extraction)
            })
            .map_err(|error| {
                BundleError::new(format!(
                    "check {}@{}: {error}",
                    pack.pack_id, pack.pack_version
                ))
            })?;
            let manifest_digest = match decision {
                ReuseDecision::Reusable { lease } | ReuseDecision::Repaired { lease, .. } => {
                    leases.push(lease.into_token(manifest.content_sha256.clone()));
                    manifest.content_sha256.clone()
                }
                ReuseDecision::Install | ReuseDecision::StaleOrUnavailable => {
                    let _scope = brokk_bifrost_analysis::profiling::scope(
                        "semantic_pack.release_bundle.read_decode_install",
                    );
                    for shard in &pack.shards {
                        if checksums.get(&shard.asset.path) != Some(&shard.asset.sha256) {
                            return Err(BundleError::new(format!(
                                "checksum for {} does not match SHA256SUMS",
                                shard.asset.path
                            )));
                        }
                    }
                    let digest = if let Some(StartupPreflight::Validated(compiled, witness)) = prevalidated {
                        let evidence = brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseAdmissionEvidence {
                            witness: &witness, report: pack.loss_report.as_ref(), diagnostic_audit: &extraction,
                            error_count: release_error_count(&rejects.rejects), suppressed_count: rejects.suppressed_rejects,
                        };
                        catalog.install_admitted_release(&compiled, &source, &evidence, None)
                            .map(|(installed, _)| installed.manifest_digest)
                    } else {
                        let compiled = read_unvalidated_pack_from_manifest(bundle_root, &pack.pack_id, manifest.clone(), manifest_bytes.clone(), &pack.shards)?;
                        #[cfg(test)]
                        STARTUP_CURATED_SHARD_DECODES.with(|count| count.set(count.get() + pack.shards.len() as u64));
                        (if typed {
                            catalog.install_release_typed(&compiled, &source, report, release_error_count(&rejects.rejects), rejects.suppressed_rejects)
                        } else {
                            catalog.install_release(&compiled, &source, &extraction)
                        }).map(|installed| installed.manifest_digest)
                    }.map_err(|error| BundleError::new(format!("install {}@{}: {error}", pack.pack_id, pack.pack_version)))?;
                    leases.push(
                        catalog
                            .lease(&digest, "release-bootstrap", Duration::from_secs(300))
                            .map_err(|error| BundleError::new(error.to_string()))?
                            .into_token(digest.clone()),
                    );
                    digest
                }
            };
            installed.push(ReleasePackInstallation {
                diagnostics: Vec::new(),
                pack_id: pack.pack_id.clone(),
                pack_version: pack.pack_version.clone(),
                manifest_digest,
                source,
                generated_production_digest: None,
            });
        }
        // Keep the existing generated-production path in this bounded prototype.
        for ((generated, reuse), prevalidated) in index
            .generated_productions
            .iter()
            .zip(generated_reuse)
            .zip(generated_preflight)
        {
            if reuse != GeneratedProductionReuse::Eligible {
                continue;
            }
            if checksums.get(&generated.manifest.path) != Some(&generated.manifest.sha256) {
                return Err(BundleError::new(format!(
                    "checksum for {} does not match SHA256SUMS",
                    generated.manifest.path
                )));
            }
            let (manifest, manifest_bytes) =
                read_compiled_manifest(bundle_root, &generated.pack_id, &generated.manifest)?;
            verify_generated_manifest_metadata(generated, &manifest)?;
            verify_indexed_shards(&generated.pack_id, &manifest, &generated.shards)?;
            if !release_entry_selected(
                ReleaseSelection::Startup(coverage),
                &manifest.language,
                &manifest.ecosystem,
                Some(&generated.production_digest),
            ) {
                continue;
            }
            let key = GeneratedProductionKey::new(
                generated.input_digest.clone(),
                generated.producer_name.clone(),
                generated.producer_version.clone(),
                generated.schema_version,
            )
            .map_err(|error| {
                BundleError::new(format!("invalid generated production key: {error}"))
            })?;
            let source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release-generated:{}@{}:{}",
                    generated.source_pack_id,
                    generated.source_pack_version,
                    generated.production_digest
                ),
            };
            let shard_digests = manifest
                .shards
                .iter()
                .map(|descriptor| {
                    generated
                        .shards
                        .iter()
                        .find(|shard| shard.shard_id == descriptor.shard_id)
                        .expect("verified generated index has every manifest shard")
                        .asset
                        .sha256
                        .clone()
                })
                .collect::<Vec<_>>();
            let expected = ExpectedReleaseInstall {
                manifest: &manifest,
                manifest_bytes: &manifest_bytes,
                manifest_object_digest: &generated.manifest.sha256,
                shard_digests: &shard_digests,
            };
            let mapping_matches = catalog
                .generated_production(&key)
                .map_err(|error| BundleError::new(error.to_string()))?
                .is_some_and(|production| production.manifest_digest == manifest.content_sha256);
            let check_inputs = manifest.extraction.is_some()
                && brokk_bifrost_analysis::analyzer::semantic_model::producer::generated_requires_loss_receipt(
                    &manifest.language, manifest.schema_version,
                );
            let inputs_match = if mapping_matches && check_inputs {
                match generated.input_slots.as_deref() {
                    Some(slots) => catalog
                        .generated_inputs_match(&key, slots)
                        .map_err(|error| BundleError::new(error.to_string()))?,
                    // Older bundle indexes carry no slots to compare.
                    None => true,
                }
            } else {
                mapping_matches
            };
            if mapping_matches && inputs_match {
                let fallback = Default::default();
                let report = generated.loss_report.as_ref().unwrap_or(&fallback);
                let extraction =
                    extraction_accounting(&generated.rejects, generated.suppressed_rejects);
                let result = if let Some(StartupPreflight::Reusable(inspection)) = &prevalidated {
                    catalog.finish_release_reuse(inspection)
                } else if use_typed_receipt(&manifest, generated.loss_report.is_some()) {
                    catalog.exact_release_install_reusable_typed(
                        &expected,
                        &source,
                        report,
                        release_error_count(&generated.rejects),
                        generated.suppressed_rejects,
                    )
                } else {
                    catalog.exact_release_install_reusable(&expected, &source, &extraction)
                };
                match result.map_err(|error| BundleError::new(error.to_string()))? {
                    ReuseDecision::Reusable { lease } | ReuseDecision::Repaired { lease, .. } => {
                        // Recheck after acquiring the GC lease. Scoped input
                        // writers only fill missing matching rows; the lease
                        // does not freeze arbitrary database writes.
                        let slots_after_lease =
                            match (check_inputs, generated.input_slots.as_deref()) {
                                (true, Some(slots)) => catalog.generated_inputs_match(&key, slots),
                                _ => Ok(true),
                            };
                        match slots_after_lease {
                            Ok(true) => {
                                leases.push(lease.into_token(manifest.content_sha256.clone()));
                                installed.push(ReleasePackInstallation {
                                    diagnostics: Vec::new(),
                                    pack_id: generated.pack_id.clone(),
                                    pack_version: generated.pack_version.clone(),
                                    manifest_digest: manifest.content_sha256,
                                    source,
                                    generated_production_digest: Some(
                                        generated.production_digest.clone(),
                                    ),
                                });
                                continue;
                            }
                            Ok(false) => lease
                                .release()
                                .map_err(|error| BundleError::new(error.to_string()))?,
                            Err(error) => {
                                lease.release().map_err(|release_error| {
                                    BundleError::new(format!(
                                        "{error}; release reuse lease: {release_error}"
                                    ))
                                })?;
                                return Err(BundleError::new(error.to_string()));
                            }
                        }
                    }
                    ReuseDecision::Install | ReuseDecision::StaleOrUnavailable => {}
                }
            }
            for shard in &generated.shards {
                if checksums.get(&shard.asset.path) != Some(&shard.asset.sha256) {
                    return Err(BundleError::new(format!(
                        "checksum for {} does not match SHA256SUMS",
                        shard.asset.path
                    )));
                }
            }

            let installation = if let Some(StartupPreflight::Validated(compiled, witness)) = prevalidated {
                let extraction = extraction_accounting(&generated.rejects, generated.suppressed_rejects);
                let evidence = brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseAdmissionEvidence {
                    witness: &witness, report: generated.loss_report.as_ref(), diagnostic_audit: &extraction,
                    error_count: release_error_count(&generated.rejects), suppressed_count: generated.suppressed_rejects,
                };
                catalog.install_admitted_generated_release(&key, &compiled, &source, &evidence, generated.input_slots.as_deref(), None).map(|(install, _)| install)
            } else {
                let compiled = read_unvalidated_pack_from_manifest(bundle_root, &generated.pack_id, manifest.clone(), manifest_bytes.clone(), &generated.shards)?;
                generated.install_in(catalog, &key, &compiled, &source, &extraction_accounting(&generated.rejects, generated.suppressed_rejects))
            }.map_err(|error| BundleError::new(format!("install generated {}@{}: {error}", generated.pack_id, generated.pack_version)))?;
            leases.push(
                catalog
                    .lease(
                        &installation.install.manifest_digest,
                        "release-bootstrap",
                        Duration::from_secs(300),
                    )
                    .map_err(|error| BundleError::new(error.to_string()))?
                    .into_token(installation.install.manifest_digest.clone()),
            );
            installed.push(ReleasePackInstallation {
                diagnostics: installation.install.diagnostics,
                pack_id: generated.pack_id.clone(),
                pack_version: generated.pack_version.clone(),
                manifest_digest: installation.install.manifest_digest,
                source,
                generated_production_digest: Some(generated.production_digest.clone()),
            });
        }
        Ok(BundleInstallationProof {
            installations: installed,
            sources: Vec::new(),
        })
    })();
    match install {
        Ok(proof) => Ok((proof, leases, witness)),
        Err(error) => match catalog.release_leases(&leases) {
            Ok(()) => Err(error),
            Err(release_error) => Err(BundleError::new(format!(
                "{error}; release bootstrap leases: {release_error}"
            ))),
        },
    }
}

#[cfg(feature = "download")]
pub(crate) fn install_acquisition_bundle(
    bundle_root: &Path,
    catalog: &SemanticPackCatalog,
    release: &AcquisitionReceiptRelease,
    request: &AcquisitionReceiptRequest,
) -> Result<AcquisitionInstallationProof, BundleError> {
    let verified = {
        let _scope = brokk_bifrost_analysis::profiling::scope(
            "semantic_pack.release_bundle.verify_for_acquisition",
        );
        verify_release_bundle_for_acquisition(bundle_root, request)?
    };
    install_verified_acquisition_bundle(verified, catalog, release)
}

#[cfg(feature = "download")]
fn curated_pack_satisfies_acquisition_request(
    witness: &brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
    request: &AcquisitionReceiptRequest,
) -> bool {
    let AcquisitionReceiptRequest::DeclaredPack(query) = request else {
        return false;
    };
    if !matches!(
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::manifest_compatible(
            &witness.validated().manifest,
            query,
        ),
        Ok(true)
    ) {
        return false;
    }
    witness.validated().shards.iter().any(|shard| {
        shard.selectors.iter().any(|selector| {
            matches!(
                brokk_bifrost_analysis::analyzer::semantic_model::catalog::selector_matches(
                    selector, query,
                ),
                Ok(true)
            ) && (brokk_bifrost_analysis::analyzer::semantic_model::catalog::selector_binds_exact_coordinate(
                selector, query,
            ) || (query.production_input_digest.is_some()
                && selector.production_input_digest == query.production_input_digest))
        })
    })
}

#[cfg(feature = "download")]
fn generated_pack_satisfies_acquisition_request(
    key: &GeneratedProductionKey,
    witness: &brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
    request: &AcquisitionReceiptRequest,
) -> bool {
    match request {
        AcquisitionReceiptRequest::GeneratedProduction(requested_key) => key == requested_key,
        AcquisitionReceiptRequest::DeclaredPack(_) => {
            curated_pack_satisfies_acquisition_request(witness, request)
        }
    }
}

#[cfg(feature = "download")]
pub(crate) fn install_verified_acquisition_bundle(
    verified: VerifiedAcquisitionBundle,
    catalog: &SemanticPackCatalog,
    release: &AcquisitionReceiptRelease,
) -> Result<AcquisitionInstallationProof, BundleError> {
    let VerifiedAcquisitionBundle {
        bundle,
        request,
        curated_packs,
        generated_packs,
        curated_witnesses,
        generated_witnesses,
    } = verified;
    if curated_packs.is_empty() && generated_packs.is_empty() {
        return Ok(AcquisitionInstallationProof::EmptySlice { request });
    }
    let _scope = brokk_bifrost_analysis::profiling::scope(
        "semantic_pack.release_bundle.install_acquisition",
    );
    let mut sources = Vec::new();
    for ((position, compiled), witness) in curated_packs.into_iter().zip(curated_witnesses) {
        let pack = &bundle.index.packs[position];
        let rejects = &bundle.rejects.packs[position];
        // Grant the independent-acquisition source prefix ONLY to curated packs
        // that actually satisfy the declared dependency request (#14481). Other
        // packs in the same language/ecosystem slice keep the standard `release:`
        // prefix so acquiring dependency Y cannot leave an exempt bypass for an
        // unrelated pack X.
        let source_prefix = if curated_pack_satisfies_acquisition_request(&witness, &request) {
            brokk_bifrost_analysis::analyzer::semantic_model::ACQUIRED_RELEASE_SOURCE_PREFIX
        } else {
            "release:"
        };
        let source = DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "{}{}@{}:{}",
                source_prefix, pack.pack_id, pack.pack_version, pack.manifest.sha256
            ),
        };
        let extraction = extraction_accounting(&rejects.rejects, rejects.suppressed_rejects);
        let evidence =
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseAdmissionEvidence {
                witness: &witness,
                report: pack.loss_report.as_ref(),
                diagnostic_audit: &extraction,
                error_count: release_error_count(&rejects.rejects),
                suppressed_count: rejects.suppressed_rejects,
            };
        let (_, proof) = catalog
            .install_admitted_release(&compiled, &source, &evidence, Some(release))
            .map_err(|error| {
                BundleError::new(format!(
                    "install {}@{}: {error}",
                    pack.pack_id, pack.pack_version
                ))
            })?;
        let proof = proof.expect("receipt install returns a proof");
        sources.push(proof);
    }
    for ((position, compiled), witness) in generated_packs.into_iter().zip(generated_witnesses) {
        let generated = &bundle.index.generated_productions[position];
        let key = GeneratedProductionKey::new(
            generated.input_digest.clone(),
            generated.producer_name.clone(),
            generated.producer_version.clone(),
            generated.schema_version,
        )
        .map_err(|error| BundleError::new(format!("invalid generated production key: {error}")))?;
        // Grant the independent-acquisition generated prefix ONLY to generated
        // packs that actually satisfy the acquisition request (#14481). Other
        // generated packs in the same language/ecosystem slice keep the
        // standard `release-generated:` prefix so acquiring dependency Y cannot
        // leave an exempt bypass for an unrelated generated pack X.
        let source_prefix = if generated_pack_satisfies_acquisition_request(
            &key, &witness, &request,
        ) {
            brokk_bifrost_analysis::analyzer::semantic_model::ACQUIRED_RELEASE_GENERATED_SOURCE_PREFIX
        } else {
            "release-generated:"
        };
        let source = DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "{}{}@{}:{}",
                source_prefix,
                generated.source_pack_id,
                generated.source_pack_version,
                generated.production_digest
            ),
        };
        let extraction = extraction_accounting(&generated.rejects, generated.suppressed_rejects);
        let evidence =
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseAdmissionEvidence {
                witness: &witness,
                report: generated.loss_report.as_ref(),
                diagnostic_audit: &extraction,
                error_count: release_error_count(&generated.rejects),
                suppressed_count: generated.suppressed_rejects,
            };
        let (_, proof) = catalog
            .install_admitted_generated_release(
                &key,
                &compiled,
                &source,
                &evidence,
                generated.input_slots.as_deref(),
                Some(release),
            )
            .map_err(|error| {
                BundleError::new(format!(
                    "install generated {}@{}: {error}",
                    generated.pack_id, generated.pack_version
                ))
            })?;
        sources.extend(proof);
    }
    assert!(
        !sources.is_empty(),
        "selected acquisition has receipt sources"
    );
    Ok(AcquisitionInstallationProof::Complete { request, sources })
}

fn install_verified_release_bundle(
    verified: VerifiedReleaseBundle,
    catalog: &SemanticPackCatalog,
    receipt_release: Option<&AcquisitionReceiptRelease>,
) -> Result<BundleInstallationProof, BundleError> {
    let VerifiedReleaseBundle {
        bundle,
        generated_reuse,
        curated_packs,
        generated_packs,
        curated_witnesses,
        generated_witnesses,
    } = verified;
    let _install_scope =
        brokk_bifrost_analysis::profiling::scope("semantic_pack.release_bundle.decode_and_install");
    let installed = bundle
        .index
        .packs
        .iter()
        .zip(&bundle.rejects.packs)
        .zip(curated_packs)
        .zip(curated_witnesses)
        .map(|(((pack, rejects), compiled), witness)| {
            let source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id, pack.pack_version, pack.manifest.sha256
                ),
            };
            let extraction = extraction_accounting(&rejects.rejects, rejects.suppressed_rejects);
            let evidence = brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseAdmissionEvidence {
                witness: &witness, report: pack.loss_report.as_ref(), diagnostic_audit: &extraction,
                error_count: release_error_count(&rejects.rejects), suppressed_count: rejects.suppressed_rejects,
            };
            let (installed, proof) = catalog.install_admitted_release(&compiled, &source, &evidence, receipt_release)
                .map_err(|error| BundleError::new(format!("install {}@{}: {error}", pack.pack_id, pack.pack_version)))?;
            Ok((
                ReleasePackInstallation {
                    diagnostics: installed.diagnostics,
                    pack_id: pack.pack_id.clone(),
                    pack_version: pack.pack_version.clone(),
                    manifest_digest: installed.manifest_digest,
                    source,
                    generated_production_digest: None,
                },
                proof,
            ))
        })
        .collect::<Result<Vec<_>, BundleError>>()?;
    let (mut installed, sources): (Vec<_>, Vec<_>) = installed.into_iter().unzip();
    let mut sources = sources.into_iter().flatten().collect::<Vec<_>>();
    for (((generated, reuse), compiled), witness) in bundle
        .index
        .generated_productions
        .iter()
        .zip(generated_reuse)
        .zip(generated_packs)
        .zip(generated_witnesses)
    {
        if reuse != GeneratedProductionReuse::Eligible {
            continue;
        }
        let Some(compiled) = compiled else {
            unreachable!("an eligible generated production is always decoded");
        };
        let key = GeneratedProductionKey::new(
            generated.input_digest.clone(),
            generated.producer_name.clone(),
            generated.producer_version.clone(),
            generated.schema_version,
        )
        .map_err(|error| BundleError::new(format!("invalid generated production key: {error}")))?;
        let source = DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "release-generated:{}@{}:{}",
                generated.source_pack_id,
                generated.source_pack_version,
                generated.production_digest
            ),
        };
        let witness = witness.expect("eligible generated production has admission witness");
        let extraction = extraction_accounting(&generated.rejects, generated.suppressed_rejects);
        let evidence =
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::ReleaseAdmissionEvidence {
                witness: &witness,
                report: generated.loss_report.as_ref(),
                diagnostic_audit: &extraction,
                error_count: release_error_count(&generated.rejects),
                suppressed_count: generated.suppressed_rejects,
            };
        let (installation, generated_sources) = catalog
            .install_admitted_generated_release(
                &key,
                &compiled,
                &source,
                &evidence,
                generated.input_slots.as_deref(),
                receipt_release,
            )
            .map_err(|error| {
                BundleError::new(format!(
                    "install generated {}@{}: {error}",
                    generated.pack_id, generated.pack_version
                ))
            })?;
        let manifest_digest = installation.install.manifest_digest.clone();
        installed.push(ReleasePackInstallation {
            diagnostics: installation.install.diagnostics,
            pack_id: generated.pack_id.clone(),
            pack_version: generated.pack_version.clone(),
            manifest_digest: manifest_digest.clone(),
            source,
            generated_production_digest: Some(generated.production_digest.clone()),
        });
        sources.extend(generated_sources);
    }
    Ok(BundleInstallationProof {
        installations: installed,
        sources,
    })
}

fn read_compiled_pack(
    bundle_root: &Path,
    pack_id: &str,
    manifest_asset: &ReleaseAsset,
    indexed_shards: &[ReleaseShard],
) -> Result<
    (
        CompiledSemanticModelPack,
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
    ),
    BundleError,
> {
    let (manifest, manifest_bytes) = read_compiled_manifest(bundle_root, pack_id, manifest_asset)?;
    read_compiled_pack_from_manifest(
        bundle_root,
        pack_id,
        manifest,
        manifest_bytes,
        indexed_shards,
    )
}

fn read_compiled_manifest(
    bundle_root: &Path,
    pack_id: &str,
    manifest_asset: &ReleaseAsset,
) -> Result<(CompiledPackManifest, Vec<u8>), BundleError> {
    let manifest_bytes = verify_asset(bundle_root, manifest_asset)?;
    let limits = DecodeLimits::default();
    let manifest = decode_manifest(&manifest_bytes, &limits)
        .map_err(|error| BundleError::new(format!("decode manifest for {pack_id}: {error}")))?;
    Ok((manifest, manifest_bytes))
}

/// Read and digest-check every shard asset without decoding it. The catalog
/// install validates (decodes) each shard once, so an installer that calls this
/// does not decode the shards a second time beforehand.
fn read_unvalidated_pack_from_manifest(
    bundle_root: &Path,
    pack_id: &str,
    manifest: CompiledPackManifest,
    manifest_bytes: Vec<u8>,
    indexed_shards: &[ReleaseShard],
) -> Result<CompiledSemanticModelPack, BundleError> {
    verify_indexed_shards(pack_id, &manifest, indexed_shards)?;
    let shards = manifest
        .shards
        .iter()
        .map(|descriptor| {
            let indexed = indexed_shards
                .iter()
                .find(|shard| shard.shard_id == descriptor.shard_id)
                .expect("validated shard index contains every manifest shard");
            let bytes = verify_asset(bundle_root, &indexed.asset)?;
            Ok(
                brokk_bifrost_analysis::analyzer::semantic_model::CompiledShardArtifact {
                    descriptor: descriptor.clone(),
                    bytes,
                },
            )
        })
        .collect::<Result<Vec<_>, BundleError>>()?;
    Ok(CompiledSemanticModelPack {
        manifest,
        manifest_bytes,
        shards,
    })
}

fn read_compiled_pack_from_manifest(
    bundle_root: &Path,
    pack_id: &str,
    manifest: CompiledPackManifest,
    manifest_bytes: Vec<u8>,
    indexed_shards: &[ReleaseShard],
) -> Result<
    (
        CompiledSemanticModelPack,
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::AdmissionValidatedPack,
    ),
    BundleError,
> {
    let pack = read_unvalidated_pack_from_manifest(
        bundle_root,
        pack_id,
        manifest,
        manifest_bytes,
        indexed_shards,
    )?;
    // The catalog boundary validates shard-local evidence and whole-pack
    // invariants together, including alias edges across shard boundaries.
    let validated =
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::validate_pack_for_admission(
            &pack,
            &DecodeLimits::default(),
        )
        .map_err(|error| BundleError::new(format!("validate compiled pack {pack_id}: {error}")))?;
    Ok((pack, validated))
}

fn verify_indexed_shards(
    pack_id: &str,
    manifest: &CompiledPackManifest,
    indexed_shards: &[ReleaseShard],
) -> Result<(), BundleError> {
    if indexed_shards.len() != manifest.shards.len() {
        return Err(BundleError::new(format!(
            "indexed shard count does not match manifest for {pack_id}"
        )));
    }
    let mut indexed_ids = BTreeSet::new();
    for descriptor in &manifest.shards {
        let indexed = indexed_shards
            .iter()
            .find(|shard| shard.shard_id == descriptor.shard_id)
            .ok_or_else(|| {
                BundleError::new(format!("missing indexed shard {}", descriptor.shard_id))
            })?;
        if !indexed_ids.insert(indexed.shard_id.as_str()) {
            return Err(BundleError::new(format!(
                "duplicate indexed shard {} for {pack_id}",
                indexed.shard_id
            )));
        }
        if indexed.encoding != descriptor.encoding
            || indexed.raw_bytes != descriptor.raw_size
            || indexed.records != descriptor.record_count
            || indexed.semantic_sha256 != descriptor.semantic_sha256
            || indexed.content_sha256 != descriptor.content_sha256
            || indexed.asset.sha256 != descriptor.stored_sha256
            || indexed.asset.bytes != descriptor.stored_size
        {
            return Err(BundleError::new(format!(
                "indexed shard metadata does not match {} for {pack_id}",
                descriptor.shard_id
            )));
        }
    }
    Ok(())
}

fn verify_checksums(output_root: &Path, index: &ReleaseBundleIndex) -> Result<(), BundleError> {
    let checksum_path = safe_asset_path(output_root, Path::new("SHA256SUMS"))?;
    let checksum_text = fs::read_to_string(&checksum_path)
        .map_err(|error| BundleError::new(format!("read {}: {error}", checksum_path.display())))?;
    let mut actual_paths = Vec::new();
    for (line_number, line) in checksum_text.lines().enumerate() {
        let (sha256, path) = line.split_once("  ").ok_or_else(|| {
            BundleError::new(format!("invalid SHA256SUMS line {}", line_number + 1))
        })?;
        validate_sha256("checksum", sha256)?;
        let asset_path = safe_asset_path(output_root, Path::new(path))?;
        let (actual_sha256, _) = sha256_file(&asset_path)?;
        if actual_sha256 != sha256 {
            return Err(BundleError::new(format!(
                "checksum for {path} does not match SHA256SUMS"
            )));
        }
        actual_paths.push(path.to_owned());
    }
    let expected_paths = release_asset_paths(index);
    if actual_paths != expected_paths {
        return Err(BundleError::new(
            "SHA256SUMS does not list the release assets exactly once in canonical order",
        ));
    }
    Ok(())
}

/// Check `SHA256SUMS` against the index for the assets that startup consumes.
///
/// `index.json` and `rejects.json` are hashed here. A manifest or notice is
/// hashed once, by `verify_asset` when it is read (`read_compiled_manifest`,
/// `verify_release_pack_metadata`), against the digest the index declares. Here
/// its `SHA256SUMS` line must equal that declared digest, so file == index ==
/// `SHA256SUMS` holds without hashing the file twice.
///
/// The bundle lives in the user's cache, which is one trust domain: these checks
/// catch corruption, not tampering by someone who can write the cache.
fn verify_selected_checksums(
    output_root: &Path,
    index: &ReleaseBundleIndex,
    index_bytes: &[u8],
) -> Result<String, BundleError> {
    let checksum_path = safe_asset_path(output_root, Path::new("SHA256SUMS"))?;
    let checksum_text = fs::read_to_string(&checksum_path)
        .map_err(|error| BundleError::new(format!("read {}: {error}", checksum_path.display())))?;
    let expected_paths = release_asset_paths(index);
    let mut actual_paths = Vec::new();
    let declared_assets = index
        .packs
        .iter()
        .flat_map(|pack| {
            std::iter::once(&pack.manifest).chain(pack.notices.iter().map(|notice| &notice.asset))
        })
        .map(|asset| (asset.path.as_str(), asset))
        .collect::<HashMap<_, _>>();
    let mut hashed_bytes = 0u64;
    for (line_number, line) in checksum_text.lines().enumerate() {
        let (sha256, path) = line.split_once("  ").ok_or_else(|| {
            BundleError::new(format!("invalid SHA256SUMS line {}", line_number + 1))
        })?;
        validate_sha256("checksum", sha256)?;
        let asset_path = safe_asset_path(output_root, Path::new(path))?;
        let actual_sha256 = match path {
            "index.json" => {
                hashed_bytes += index_bytes.len() as u64;
                Some(sha256_bytes(index_bytes))
            }
            "rejects.json" => {
                let (actual_sha256, bytes) = sha256_file(&asset_path)?;
                hashed_bytes += bytes;
                Some(actual_sha256)
            }
            _ => declared_assets.get(path).map(|asset| asset.sha256.clone()),
        };
        if actual_sha256.is_some_and(|actual| actual != sha256) {
            return Err(BundleError::new(format!(
                "checksum for {path} does not match SHA256SUMS"
            )));
        }
        actual_paths.push(path.to_owned());
    }
    if actual_paths != expected_paths {
        return Err(BundleError::new(
            "SHA256SUMS does not list the release assets exactly once in canonical order",
        ));
    }
    if std::env::var_os("BIFROST_TIMING").is_some() {
        let manifest_notice_bytes = index
            .packs
            .iter()
            .map(|pack| {
                pack.manifest.bytes
                    + pack
                        .notices
                        .iter()
                        .map(|notice| notice.asset.bytes)
                        .sum::<u64>()
            })
            .sum::<u64>();
        eprintln!(
            "6397-m0 bundle_hashed_bytes={} header_hashed_bytes={} manifest_notice_rehash_bytes=0",
            hashed_bytes + manifest_notice_bytes,
            hashed_bytes,
        );
    }
    Ok(checksum_text)
}

fn verify_asset(output_root: &Path, asset: &ReleaseAsset) -> Result<Vec<u8>, BundleError> {
    let relative = Path::new(&asset.path);
    let path = safe_asset_path(output_root, relative)?;
    let bytes = fs::read(path)
        .map_err(|error| BundleError::new(format!("read asset {}: {error}", asset.path)))?;
    if bytes.len() as u64 != asset.bytes || sha256_bytes(&bytes) != asset.sha256 {
        return Err(BundleError::new(format!(
            "asset {} does not match its declared digest and size",
            asset.path
        )));
    }
    Ok(bytes)
}

fn verify_measurements(
    measurements_path: &Path,
    index: &ReleaseBundleIndex,
) -> Result<(), BundleError> {
    read_measurements(measurements_path, index).map(|_| ())
}

fn read_measurements(
    measurements_path: &Path,
    index: &ReleaseBundleIndex,
) -> Result<ReleaseBundleMeasurements, BundleError> {
    let root = measurements_path.parent().ok_or_else(|| {
        BundleError::new(format!(
            "measurements path has no root: {}",
            measurements_path.display()
        ))
    })?;
    let relative = measurements_path.file_name().ok_or_else(|| {
        BundleError::new(format!(
            "measurements path has no file name: {}",
            measurements_path.display()
        ))
    })?;
    let safe_path = safe_asset_path(root, Path::new(relative))?;
    let measurements_bytes = fs::read(&safe_path).map_err(|error| {
        BundleError::new(format!("read {}: {error}", measurements_path.display()))
    })?;
    let measurements: ReleaseBundleMeasurements = serde_json::from_slice(&measurements_bytes)
        .map_err(|error| {
            BundleError::new(format!("parse {}: {error}", measurements_path.display()))
        })?;
    if measurements.schema_version != index.schema_version {
        return Err(BundleError::new(format!(
            "unsupported release measurements schema {}",
            measurements.schema_version
        )));
    }
    if measurements.generator != index.generator
        || measurements.packs.len() != index.packs.len()
        || measurements
            .packs
            .iter()
            .zip(&index.packs)
            .any(|(measurement, pack)| {
                measurement.pack_id != pack.pack_id
                    || measurement.pack_version != pack.pack_version
                    || measurement.artifact_bytes != pack.artifact_bytes
                    || measurement.manifest_bytes != pack.manifest.bytes
                    || measurement.stored_shard_bytes
                        != pack
                            .shards
                            .iter()
                            .map(|shard| shard.asset.bytes)
                            .sum::<u64>()
                    || measurement.raw_shard_bytes
                        != pack.shards.iter().map(|shard| shard.raw_bytes).sum::<u64>()
                    || measurement.shard_count
                        != u64::try_from(pack.shards.len()).unwrap_or(u64::MAX)
                    || measurement.record_count
                        != pack.shards.iter().map(|shard| shard.records).sum::<u64>()
                    || measurement.completeness != pack.completeness
                    || measurement.retained_overlay_bytes == 0
                    || measurement.lookups.is_empty()
                    || measurement.lookups.iter().any(|lookup| lookup.records == 0)
                    || measurement
                        .lookups
                        .iter()
                        .enumerate()
                        .any(|(index, lookup)| {
                            measurement.lookups[index + 1..]
                                .iter()
                                .any(|other| other.query == lookup.query)
                        })
            })
    {
        return Err(BundleError::new(
            "release measurements do not match the indexed packs",
        ));
    }
    Ok(measurements)
}

fn write_content_addressed(
    output_root: &Path,
    relative: &str,
    bytes: &[u8],
) -> Result<(), BundleError> {
    let path = Path::new(relative);
    write_new_or_identical(output_root, path, bytes)
}

fn write_new_or_identical(
    output_root: &Path,
    relative: &Path,
    bytes: &[u8],
) -> Result<(), BundleError> {
    let path = safe_asset_path(output_root, relative)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(BundleError::new(format!(
                "refusing symbolic-link release asset {}",
                path.display()
            )));
        }
        Ok(_) => {
            let existing = fs::read(&path).map_err(|error| {
                BundleError::new(format!("read existing {}: {error}", path.display()))
            })?;
            return if existing == bytes {
                Ok(())
            } else {
                Err(BundleError::new(format!(
                    "refusing to overwrite non-identical release asset {}",
                    path.display()
                )))
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(BundleError::new(format!(
                "inspect release asset {}: {error}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| BundleError::new(format!("create {}: {error}", parent.display())))?;
        let root = fs::canonicalize(output_root).map_err(|error| {
            BundleError::new(format!(
                "resolve output root {}: {error}",
                output_root.display()
            ))
        })?;
        let resolved_parent = fs::canonicalize(parent).map_err(|error| {
            BundleError::new(format!(
                "resolve output directory {}: {error}",
                parent.display()
            ))
        })?;
        if !resolved_parent.starts_with(root) {
            return Err(BundleError::new(format!(
                "release asset parent resolves outside the output root: {}",
                parent.display()
            )));
        }
        let mut temporary = NamedTempFile::new_in(parent).map_err(|error| {
            BundleError::new(format!(
                "create temporary asset in {}: {error}",
                parent.display()
            ))
        })?;
        temporary
            .write_all(bytes)
            .map_err(|error| BundleError::new(format!("write temporary asset: {error}")))?;
        temporary
            .as_file()
            .sync_all()
            .map_err(|error| BundleError::new(format!("sync temporary asset: {error}")))?;
        temporary.persist_noclobber(&path).map_err(|error| {
            BundleError::new(format!(
                "publish release asset {}: {}",
                path.display(),
                error.error
            ))
        })?;
    }
    Ok(())
}

fn write_replace(output_root: &Path, relative: &Path, bytes: &[u8]) -> Result<(), BundleError> {
    let path = safe_asset_path(output_root, relative)?;
    let parent = path.parent().expect("relative output has a parent");
    let mut temporary = NamedTempFile::new_in(parent).map_err(|error| {
        BundleError::new(format!(
            "create temporary observation in {}: {error}",
            parent.display()
        ))
    })?;
    temporary
        .write_all(bytes)
        .map_err(|error| BundleError::new(format!("write temporary observation: {error}")))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| BundleError::new(format!("sync temporary observation: {error}")))?;
    temporary.persist(&path).map_err(|error| {
        BundleError::new(format!(
            "publish observation {}: {}",
            path.display(),
            error.error
        ))
    })?;
    Ok(())
}

fn write_checksums(output_root: &Path, index: &ReleaseBundleIndex) -> Result<(), BundleError> {
    let paths = release_asset_paths(index);
    let mut output = String::new();
    for path in paths {
        let asset_path = safe_asset_path(output_root, Path::new(&path))?;
        let (sha256, _) = sha256_file(&asset_path)?;
        output.push_str(&sha256);
        output.push_str("  ");
        output.push_str(&path);
        output.push('\n');
    }
    write_new_or_identical(output_root, Path::new("SHA256SUMS"), output.as_bytes())
}

fn release_asset_paths(index: &ReleaseBundleIndex) -> Vec<String> {
    // Measurements are required and structurally verified, but intentionally
    // remain outside the reproducibility checksum because they contain wall-
    // clock observations from each generation run.
    let mut paths = vec!["index.json".to_owned(), "rejects.json".to_owned()];
    for pack in &index.packs {
        paths.push(pack.manifest.path.clone());
        paths.extend(pack.shards.iter().map(|shard| shard.asset.path.clone()));
        paths.extend(pack.notices.iter().map(|notice| notice.asset.path.clone()));
    }
    for generated in &index.generated_productions {
        paths.push(generated.manifest.path.clone());
        paths.extend(
            generated
                .shards
                .iter()
                .map(|shard| shard.asset.path.clone()),
        );
    }
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn require_safe_relative(path: &Path) -> Result<(), BundleError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(BundleError::new(format!(
            "release paths must be relative and contain no traversal: {}",
            path.display()
        )));
    }
    Ok(())
}

fn safe_asset_path(root: &Path, relative: &Path) -> Result<PathBuf, BundleError> {
    require_safe_relative(relative)?;
    reject_symlink_components(root, Some(relative))?;
    let path = root.join(relative);
    if path.exists() {
        let resolved_root = fs::canonicalize(root).map_err(|error| {
            BundleError::new(format!(
                "resolve release output root {}: {error}",
                root.display()
            ))
        })?;
        let resolved_path = fs::canonicalize(&path).map_err(|error| {
            BundleError::new(format!("resolve release asset {}: {error}", path.display()))
        })?;
        if !resolved_path.starts_with(&resolved_root) {
            return Err(BundleError::new(format!(
                "release asset resolves outside the output root: {}",
                path.display()
            )));
        }
    }
    Ok(path)
}

fn reject_symlink_components(root: &Path, relative: Option<&Path>) -> Result<(), BundleError> {
    if let Ok(metadata) = fs::symlink_metadata(root)
        && metadata.file_type().is_symlink()
    {
        return Err(BundleError::new(format!(
            "refusing symbolic-link release output root {}",
            root.display()
        )));
    }
    let Some(relative) = relative else {
        return Ok(());
    };
    let mut path = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(component) = component else {
            unreachable!("require_safe_relative validates release paths first")
        };
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(BundleError::new(format!(
                    "refusing symbolic-link release asset component {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(BundleError::new(format!(
                    "inspect release asset component {}: {error}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_sha256(label: &str, value: &str) -> Result<(), BundleError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BundleError::new(format!(
            "{label} SHA-256 must be 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<(String, u64), BundleError> {
    let mut file = File::open(path)
        .map_err(|error| BundleError::new(format!("open {}: {error}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| BundleError::new(format!("read {}: {error}", path.display())))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes = bytes.saturating_add(read as u64);
    }
    Ok((
        brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &hasher.finalize().into(),
        ),
        bytes,
    ))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    brokk_bifrost_analysis::analyzer::semantic_model::csmi::sha256_hex(bytes)
}

fn json_bytes(value: &impl Serialize) -> Result<Vec<u8>, BundleError> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|error| BundleError::new(format!("serialize release metadata: {error}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn render_diagnostics(diagnostics: &[ProducerDiagnostic]) -> String {
    diagnostics
        .iter()
        .map(|diagnostic| format!("{}: {}", diagnostic.code, diagnostic.message))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;
    #[cfg(feature = "download")]
    use brokk_bifrost_analysis::analyzer::semantic_model::CatalogOpenMode;
    use brokk_bifrost_analysis::analyzer::semantic_model::decode_validated_shard_for_manifest;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        NameSelector, SEMANTIC_MODEL_SCHEMA_VERSION, VersionConstraint,
    };
    use brokk_bifrost_analysis::test_support::ruby_gem_archive;
    use brokk_bifrost_analysis::test_support::write_zip;
    use brokk_bifrost_test_macros::hardwon;
    use tempfile::tempdir;

    fn hydration_fixture() -> CompiledSemanticModelPack {
        let authored: AuthoredSemanticModelPack = serde_json::from_value(serde_json::json!({
            "schema_version":32,"pack_id":"test.hydration","version":"1.0.0",
            "producer":{"name":"test","version":"1.0.0"},"language":"java","ecosystem":"maven",
            "compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"MIT",
            "completeness":"partial","safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"a","activation":[{"targets":["test"]}],"payload":{"kind":"declaration_facts","types":[{"id":"type.a","name":"A","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"test","symbol":"A"}}],"members":[],"relations":[]}},
                      {"id":"b","activation":[{"targets":["test"]}],"payload":{"kind":"declaration_facts","types":[{"id":"type.b","name":"B","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"test","symbol":"B"}}],"members":[],"relations":[]}}]
        })).unwrap();
        compile_pack(&authored, &CompilerOptions::default()).unwrap()
    }

    #[test]
    fn admission_distinguishes_conclusive_empty_and_distinct_losses() {
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::decide_release_pack_admission;
        use brokk_bifrost_analysis::analyzer::semantic_model::producer::{
            ProductionLoss, ProductionLossReport, VerifiedDeclarationLossKey,
        };
        let mut manifest = hydration_fixture().manifest;
        manifest.schema_version = 48;
        manifest.completeness = Completeness::Complete;
        let mut report = ProductionLossReport {
            exhaustive: true,
            losses: vec![],
        };
        let decide = |manifest: &_, report: &_| {
            decide_release_pack_admission(manifest, None, Some(report), None, 0, 0)
        };
        assert!(decide(&manifest, &report).unwrap().is_some());
        report.exhaustive = false;
        assert!(decide(&manifest, &report).unwrap().is_none());
        report.exhaustive = true;
        manifest.completeness = Completeness::Partial;
        assert!(decide(&manifest, &report).unwrap().is_none());
        report.losses.push(ProductionLoss::VerifiedDeclaration {
            key: VerifiedDeclarationLossKey::new("example.Owner".into()),
            reason: "unsupported bound".into(),
        });
        report.losses.push(ProductionLoss::VerifiedDeclaration {
            key: VerifiedDeclarationLossKey::new("example.Owner".into()),
            reason: "unsupported hierarchy".into(),
        });
        assert!(decide(&manifest, &report).unwrap().is_some());
    }

    #[test]
    #[hardwon(
        "#20684: pack audit refused the released v0.23.0 jdk and rust-stdlib bundles on legitimate repeated loss rows"
    )]
    fn admission_counts_repeated_loss_occurrences() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
            PackExtractionAccounting, PackExtractionGap, PackExtractionSourceEntry,
            admit_certified_hydration, validate_pack,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::decide_release_pack_admission;

        let pack = hydration_fixture();
        let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
        let witness = admit_certified_hydration(
            &pack.manifest_bytes,
            &pack.manifest,
            validated.shards,
            &DecodeLimits::default(),
        )
        .unwrap();
        let gap = PackExtractionGap {
            declaration: "example.Owner".into(),
            reason: "unsupported".into(),
        };
        let entry = PackExtractionSourceEntry {
            source_entry: "example/Owner.java".into(),
            reason: "unreadable".into(),
        };
        let mut audit = PackExtractionAccounting {
            reject_count: 4,
            suppressed_reject_count: 0,
            error_reject_count: 0,
            gaps: vec![gap.clone(), gap],
            source_entries: vec![entry.clone(), entry],
        };
        let decide = |audit: &_| {
            decide_release_pack_admission(&pack.manifest, Some(&witness), None, Some(audit), 0, 0)
        };
        assert_eq!(decide(&audit).unwrap(), Some(audit.clone()));
        audit.reject_count += 1;
        assert!(decide(&audit).is_err());
    }

    #[test]
    fn certified_admission_rejects_missing_shard() {
        let pack = hydration_fixture();
        let mut validated =
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::validate_pack(
                &pack,
                &DecodeLimits::default(),
            )
            .unwrap();
        validated.shards.pop();
        assert!(matches!(
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::admit_certified_hydration(
                &pack.manifest_bytes,
                &pack.manifest,
                validated.shards,
                &DecodeLimits::default()
            ),
            Err(
                brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogError::Integrity(
                    _
                )
            )
        ));
    }

    #[test]
    fn certified_admission_rejects_mismatched_digest() {
        let pack = hydration_fixture();
        let mut validated =
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::validate_pack(
                &pack,
                &DecodeLimits::default(),
            )
            .unwrap();
        validated.shards[0].bytes[0] ^= 1;
        assert!(matches!(
            brokk_bifrost_analysis::analyzer::semantic_model::catalog::admit_certified_hydration(
                &pack.manifest_bytes,
                &pack.manifest,
                validated.shards,
                &DecodeLimits::default()
            ),
            Err(
                brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogError::Integrity(
                    _
                )
            )
        ));
    }

    #[test]
    #[hardwon(
        "#17742: Ruby release measurement confused declaration enumeration with call binding"
    )]
    fn ruby_representative_lookup_counts_both_member_domains() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{SourceFormat, compile_source};
        let parameter = |name: &str| serde_json::json!({"name": name, "type": {"kind": "named", "name": "untyped"}});
        let member = |id: &str, is_static: bool, symbol: &str| {
            serde_json::json!({
                "id": id, "owner": "type.mustache", "name": "render", "member_kind": "method",
                "visibility": "public", "is_static": is_static, "callable_family_complete": true,
                "signature": {"parameters": [parameter("data"), parameter("ctx")]},
                "locator": {"kind": "artifact", "path": "mustache.rb", "symbol": symbol}
            })
        };
        let summary = |id: &str, symbol: &str| {
            serde_json::json!({
                "id": id, "target": {"path": "mustache.rb", "symbol": symbol, "has_receiver": true, "parameter_count": 2},
                "completeness": "complete", "transfers": [], "effects": []
            })
        };
        let original = serde_json::json!({
            "schema_version": 49, "pack_id": "test.ruby.release-domains", "version": "0.1.0",
            "producer": {"name": "test", "version": "0.1.0"}, "language": "ruby", "ecosystem": "rubygems",
            "compatibility": {"toolchains": []}, "provenance": {"source": "synthetic test"},
            "license": "NOASSERTION", "completeness": "complete", "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "declarations", "activation": [{}], "payload": {"kind": "declaration_facts",
                "types": [{"id": "type.mustache", "name": "Mustache", "type_kind": "class", "visibility": "public",
                    "locator": {"kind": "artifact", "path": "mustache.rb", "symbol": "Mustache"}}],
                "members": [member("m.mustache-class-render", true, "Mustache::render"),
                    member("m.mustache-instance-render", false, "Mustache#render")]}},
                {"id": "summaries", "activation": [{}], "payload": {"kind": "procedure_summaries", "summaries": [
                    summary("summary.mustache-class-render", "Mustache::render"),
                    summary("summary.mustache-instance-render", "Mustache#render")]}}]
        });
        for (domain, legacy, expected) in [
            (Some(true), false, 1),
            (Some(false), false, 1),
            (None, false, 2),
            (Some(true), true, 1),
        ] {
            let mut source = original.clone();
            if legacy {
                source["schema_version"] = 48.into();
            }
            source["shards"][0]["payload"]["members"]
                .as_array_mut()
                .unwrap()
                .retain(|member| {
                    member["name"] != "render"
                        || domain.is_none_or(|domain| member["is_static"] == domain)
                });
            let summaries = source["shards"][1]["payload"]["summaries"]
                .as_array_mut()
                .unwrap();
            summaries.retain(|summary| match summary["id"].as_str().unwrap() {
                "summary.mustache-instance-render" => domain != Some(true),
                "summary.mustache-class-render" => domain != Some(false),
                _ => true,
            });
            if legacy {
                let summary = summaries
                    .iter_mut()
                    .find(|summary| summary["id"] == "summary.mustache-class-render")
                    .unwrap();
                summary["target"]["symbol"] = "Mustache.render".into();
            }
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            catalog
                .install(
                    &pack,
                    &DurablePackSource {
                        kind: DurablePackSourceKind::PreShipped,
                        source_id: "test:ruby-lookup".into(),
                    },
                )
                .unwrap();
            let mut request = package_activation_request(
                "ruby", "rubygems", "mustache", "ruby", "1.0.0", None, None,
            );
            request.controls.push(SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: pack.manifest.pack_id.clone(),
                    version: None,
                    manifest_digest: Some(pack.manifest.content_sha256.clone()),
                },
            });
            let SemanticModelResolutionOutcome::Ready(active) =
                resolve_active_semantic_models(&catalog, &request, &CancellationToken::default())
            else {
                panic!("fixture must activate: {domain:?} {legacy}");
            };
            let query = PinnedLookupQuery::Procedure {
                language: "ruby".into(),
                owner: "Mustache".into(),
                name: "render".into(),
                has_receiver: true,
                parameter_count: 2,
            };
            let measurement = measure_lookup(&active, &query).expect("complete declaration probe");
            assert_eq!(measurement.records, expected, "{domain:?} {legacy}");
        }
    }

    #[cfg(feature = "download")]
    #[test]
    fn scoped_release_activation_matches_whole_release_golden() {
        use brokk_bifrost_analysis::analyzer::Language;
        use brokk_bifrost_analysis::analyzer::packs_document::{
            ReleaseCoverage, parse_workspace_packs_config, release_coverage,
        };

        // All inputs are test-only: the JDK source archive is made by the
        // existing fixture builder, and the npm and Ruby artifacts below are
        // minimal API examples from this module's producer tests.
        let fixture = tempdir().unwrap();
        let (jdk, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let npm_root = fixture.path().join("widget");
        fs::create_dir_all(&npm_root).unwrap();
        fs::write(
            npm_root.join("package.json"),
            r#"{"name":"widget","version":"1.2.3","types":"index.d.ts"}"#,
        )
        .unwrap();
        fs::write(
            npm_root.join("index.d.ts"),
            "export declare class Widget { render(width: number): string; }\n",
        )
        .unwrap();
        let npm_sha = read_exact_source_set(
            &npm_root,
            &[PathBuf::from("package.json"), PathBuf::from("index.d.ts")],
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let npm_spec = fixture.path().join("widget.json");
        let npm = pinned_spec(
            "widget-npm-fixture",
            "1.2.3",
            "npm",
            PinnedPackKind::NpmPackage {
                manifest: "package.json".to_owned(),
                declarations: vec![PinnedNpmDeclaration {
                    module: "widget".to_owned(),
                    path: "index.d.ts".to_owned(),
                }],
            },
            PinnedArtifact {
                file_name: "widget".to_owned(),
                sha256: npm_sha.clone(),
                url: Some("https://example.invalid/widget.tgz".to_owned()),
                container: None,
            },
            "node",
            "widget",
            vec![PinnedLookupQuery::Type {
                name: "widget.Widget".to_owned(),
            }],
        );
        fs::write(&npm_spec, serde_json::to_vec(&npm).unwrap()).unwrap();
        let ruby_artifact = fixture.path().join("unused.gem");
        fs::write(
            &ruby_artifact,
            ruby_gem_archive(&[("sig/unused.rbs", b"class Unused\nend\n")]),
        )
        .unwrap();
        let (ruby_sha, _) = sha256_file(&ruby_artifact).unwrap();
        let ruby_spec = fixture.path().join("unused.json");
        let ruby = pinned_spec(
            "unused-ruby-fixture",
            "1.2.3",
            "rubygems",
            PinnedPackKind::RubyGemArchive,
            PinnedArtifact {
                file_name: "unused.gem".to_owned(),
                sha256: ruby_sha,
                url: Some("https://example.invalid/unused.gem".to_owned()),
                container: None,
            },
            "ruby",
            "unused",
            vec![PinnedLookupQuery::Type {
                name: "Unused".to_owned(),
            }],
        );
        fs::write(&ruby_spec, serde_json::to_vec(&ruby).unwrap()).unwrap();
        let bundle = fixture.path().join("bundle");
        generate_release_bundle(
            &bundle,
            &[
                jdk,
                BundleInput {
                    spec_path: npm_spec,
                    artifact_path: npm_root,
                },
                BundleInput {
                    spec_path: ruby_spec,
                    artifact_path: ruby_artifact,
                },
            ],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        let workspace = fixture.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        fs::write(
            workspace.join("Main.java"),
            "class Main { Object value; }\n",
        )
        .unwrap();
        fs::write(
            workspace.join("main.ts"),
            "import { Widget } from 'widget';\nlet value: Widget;\n",
        )
        .unwrap();
        let languages = fs::read_dir(&workspace)
            .unwrap()
            .map(|entry| Language::from_path(&entry.unwrap().path()))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            languages,
            BTreeSet::from([Language::Java, Language::TypeScript])
        );
        let narrowed =
            parse_workspace_packs_config(r#"{"schema_version":1,"ecosystems":["jvm"]}"#).unwrap();
        let evidence = vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "typescript".to_owned(),
            ecosystem: "npm".to_owned(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }];
        let scoped = release_coverage(&languages, Some(&narrowed), &evidence);
        assert!(scoped.covers_entry("java", "jdk"));
        assert!(scoped.covers_entry("typescript", "npm"));
        assert!(!scoped.covers_entry("ruby", "rubygems"));

        let render = |coverage: &ReleaseCoverage| {
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (installed, leases) =
                install_release_bundle_with_leases(&bundle, &catalog, coverage).unwrap();
            let mut request = package_activation_request(
                "typescript",
                "npm",
                "widget",
                "node",
                "1.2.3",
                None,
                Some(npm_sha.clone()),
            );
            request.evidence.push(SemanticModelActivationEvidence {
                authored_block: None,
                language: "java".to_owned(),
                ecosystem: "jdk".to_owned(),
                package: None,
                module: None,
                toolchain: Some(CatalogCoordinate {
                    name: "jdk".to_owned(),
                    version: Some(Version::parse("21.0.8").unwrap()),
                }),
                target: Some("jvm".to_owned()),
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            });
            let SemanticModelResolutionOutcome::Ready(models) =
                resolve_active_semantic_models(&catalog, &request, &CancellationToken::default())
            else {
                panic!("fixture TypeScript model must activate");
            };
            let mut active = models
                .shards
                .iter()
                .map(|shard| format!("{}@{}", shard.manifest.pack_id, shard.manifest.version))
                .collect::<Vec<_>>();
            active.sort();
            active.dedup();
            let count = models.types_named("widget.Widget").records.len();
            catalog.release_leases(&leases).unwrap();
            (
                installed.len(),
                format!(
                    "active packs: {}\nwidget.Widget types: {count}\n",
                    active.join(", ")
                ),
            )
        };
        let (whole_count, whole) = render(&ReleaseCoverage::WholeRelease);
        let (scoped_count, scoped_answer) = render(&scoped);
        assert!(scoped_count < whole_count);
        assert_eq!(whole, scoped_answer);
        assert_eq!(
            include_str!("../testdata/scoped-release-parity/expected.txt"),
            scoped_answer
        );
    }

    #[cfg(feature = "download")]
    #[test]
    fn scoped_release_installs_only_selected_entries() {
        use brokk_bifrost_analysis::analyzer::packs_document::{CoveredRelease, ReleaseCoverage};
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle = fixture.path().join("bundle");
        let release = generate_release_bundle(
            &bundle,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let manifest = read_compiled_manifest(
            &bundle,
            &release.index.packs[0].pack_id,
            &release.index.packs[0].manifest,
        )
        .unwrap()
        .0;
        let generated = &release.index.generated_productions[0];
        let mut selected = CoveredRelease::default();
        selected.languages.insert(manifest.language.clone());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let coverage = ReleaseCoverage::Covered(CoveredRelease::default());
        STARTUP_CURATED_SHARD_DECODES.with(|count| count.set(0));
        let (none, leases) =
            install_release_bundle_with_leases(&bundle, &catalog, &coverage).unwrap();
        assert!(none.is_empty());
        assert!(leases.is_empty());
        STARTUP_CURATED_SHARD_DECODES.with(|count| assert_eq!(count.get(), 0));
        let (all, leases) = install_release_bundle_with_leases(
            &bundle,
            &catalog,
            &ReleaseCoverage::Covered(selected.clone()),
        )
        .unwrap();
        assert_eq!(all.len(), 2);
        catalog.release_leases(&leases).unwrap();
        let (whole, leases) =
            install_release_bundle_with_leases(&bundle, &catalog, &ReleaseCoverage::WholeRelease)
                .unwrap();
        assert_eq!(whole, all);
        catalog.release_leases(&leases).unwrap();

        let other = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut by_digest = CoveredRelease::default();
        by_digest
            .productions
            .insert(generated.production_digest.clone());
        let (only_generated, leases) = install_release_bundle_with_leases(
            &bundle,
            &other,
            &ReleaseCoverage::Covered(by_digest),
        )
        .unwrap();
        assert_eq!(only_generated.len(), 1);
        assert_eq!(only_generated[0].pack_id, generated.pack_id);
        other.release_leases(&leases).unwrap();

        let pair_catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let mut by_pair = CoveredRelease::default();
        by_pair
            .pairs
            .insert((manifest.language.clone(), manifest.ecosystem.clone()));
        let (pair, leases) = install_release_bundle_with_leases(
            &bundle,
            &pair_catalog,
            &ReleaseCoverage::Covered(by_pair),
        )
        .unwrap();
        assert_eq!(pair.len(), 2);
        pair_catalog.release_leases(&leases).unwrap();
    }

    #[cfg(feature = "download")]
    #[test]
    fn scoped_release_growth_reuses_existing_entry() {
        use brokk_bifrost_analysis::analyzer::packs_document::{CoveredRelease, ReleaseCoverage};
        let fixture = tempdir().unwrap();
        let (jdk, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let python_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/authored-model");
        let python = BundleInput {
            spec_path: python_root.join("unittest-assertions-2026.9.7.spec.json"),
            artifact_path: python_root.join("unittest-assertions-2026.9.7.json"),
        };
        let bundle = fixture.path().join("bundle");
        let release = generate_release_bundle(
            &bundle,
            &[jdk, python],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(release.index.packs.len(), 2);
        let catalog_root = fixture.path().join("catalog");
        let mut selected = CoveredRelease::default();
        selected.languages.insert("java".to_owned());
        let first = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (initial, leases) = install_release_bundle_with_leases(
            &bundle,
            &first,
            &ReleaseCoverage::Covered(selected.clone()),
        )
        .unwrap();
        assert_eq!(initial.len(), 2);
        first.release_leases(&leases).unwrap();
        drop(first);
        let guard = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
        for (position, pack) in initial.iter().enumerate() {
            for table in [
                "catalog_pack_shards",
                "catalog_semantic_rows_indexed_shards",
                "catalog_selectors",
                "catalog_selector_targets",
                "catalog_selector_configurations",
                "catalog_routing_keys",
            ] {
                for (operation, row) in [("INSERT", "NEW"), ("UPDATE", "OLD"), ("DELETE", "OLD")] {
                    guard.execute_batch(&format!(
                        "CREATE TRIGGER guard_{table}_{operation}_{position} BEFORE {operation} ON {table} \
                         WHEN {row}.manifest_digest = '{}' BEGIN SELECT RAISE(ABORT, 'reused pack install write'); END;",
                        pack.manifest_digest,
                    )).unwrap();
                }
            }
        }
        selected.languages.insert("python".to_owned());
        let second = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        STARTUP_CURATED_SHARD_DECODES.with(|count| count.set(0));
        let (grown, leases) = install_release_bundle_with_leases(
            &bundle,
            &second,
            &ReleaseCoverage::Covered(selected),
        )
        .unwrap();
        assert_eq!(grown.len(), 3);
        assert!(initial.iter().all(|entry| grown.contains(entry)));
        assert_eq!(second.shard_validation_count(), 0);
        STARTUP_CURATED_SHARD_DECODES.with(|count| assert_eq!(count.get(), 1));
        second.release_leases(&leases).unwrap();
    }

    #[cfg(feature = "download")]
    mod changed_release_controls {
        use super::*;
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::ExpectedReleaseInstall;

        #[test]
        fn changed_release_metadata_refuses_exact_reuse() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            let release = generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (_, leases) = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            catalog.release_leases(&leases).unwrap();
            let pack = &release.index.packs[0];
            let manifest_bytes = fs::read(bundle.join(&pack.manifest.path)).unwrap();
            let manifest = decode_manifest(&manifest_bytes, &DecodeLimits::default()).unwrap();
            let shard_digests = manifest
                .shards
                .iter()
                .map(|descriptor| {
                    pack.shards
                        .iter()
                        .find(|shard| shard.shard_id == descriptor.shard_id)
                        .unwrap()
                        .asset
                        .sha256
                        .clone()
                })
                .collect::<Vec<_>>();
            let expected = ExpectedReleaseInstall {
                manifest: &manifest,
                manifest_bytes: &manifest_bytes,
                manifest_object_digest: &pack.manifest.sha256,
                shard_digests: &shard_digests,
            };
            let source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id, pack.pack_version, pack.manifest.sha256
                ),
            };
            let report = pack
                .loss_report
                .as_ref()
                .expect("verified v48 producer report");
            assert!(report.exhaustive, "fixture must carry a complete receipt");
            let rejects = &release.rejects.packs[0];
            assert!(
                matches!(
                    catalog
                        .exact_release_install_reusable(
                            &expected,
                            &source,
                            &extraction_accounting(&[], 0)
                        )
                        .unwrap(),
                    ReuseDecision::Install
                ),
                "bare accounting cannot certify a v48 receipt"
            );
            match catalog
                .exact_release_install_reusable_typed(
                    &expected,
                    &source,
                    report,
                    release_error_count(&rejects.rejects),
                    rejects.suppressed_rejects,
                )
                .unwrap()
            {
                ReuseDecision::Reusable { lease } => lease.release().unwrap(),
                _ => panic!("unchanged pack should be reusable"),
            }
            let changed_manifest = ExpectedReleaseInstall {
                manifest_object_digest: &"0".repeat(64),
                ..expected
            };
            assert!(matches!(
                catalog
                    .exact_release_install_reusable_typed(
                        &changed_manifest,
                        &source,
                        report,
                        release_error_count(&rejects.rejects),
                        rejects.suppressed_rejects
                    )
                    .unwrap(),
                ReuseDecision::Install
            ));
            let changed_rejects = rejects.suppressed_rejects + 1;
            match catalog
                .exact_release_install_reusable_typed(
                    &expected,
                    &source,
                    report,
                    release_error_count(&rejects.rejects),
                    changed_rejects,
                )
                .unwrap()
            {
                ReuseDecision::Reusable { lease } => lease.release().unwrap(),
                _ => panic!("display suppression must not change a structured JVM receipt"),
            }
            // Equal loss counts do not make different declaration receipts equivalent.
            let independent =
                SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let (compiled, _) =
                read_compiled_pack(&bundle, &pack.pack_id, &pack.manifest, &pack.shards).unwrap();
            let report_with_loss = brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport {
                exhaustive: true,
                losses: vec![brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss::VerifiedDeclaration {
                    key: brokk_bifrost_analysis::analyzer::semantic_model::producer::VerifiedDeclarationLossKey::new("fixture.First".to_owned()),
                    reason: "producer loss".to_owned(),
                }],
            };
            independent
                .install_release_typed(&compiled, &source, &report_with_loss, 0, 0)
                .unwrap();
            match independent
                .exact_release_install_reusable_typed(&expected, &source, &report_with_loss, 0, 0)
                .unwrap()
            {
                ReuseDecision::Reusable { lease } => lease.release().unwrap(),
                _ => panic!("identical declaration receipt should be reusable"),
            }
            let mut changed_subject = report_with_loss.clone();
            changed_subject.losses[0] = brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss::VerifiedDeclaration {
                key: brokk_bifrost_analysis::analyzer::semantic_model::producer::VerifiedDeclarationLossKey::new("fixture.Second".to_owned()),
                reason: "producer loss".to_owned(),
            };
            assert_eq!(changed_subject.losses.len(), report_with_loss.losses.len());
            assert!(matches!(
                independent
                    .exact_release_install_reusable_typed(
                        &expected,
                        &source,
                        &changed_subject,
                        0,
                        0
                    )
                    .unwrap(),
                ReuseDecision::Install
            ));
            let changed_index_source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id,
                    pack.pack_version,
                    "0".repeat(64)
                ),
            };
            assert!(matches!(
                catalog
                    .exact_release_install_reusable_typed(
                        &expected,
                        &changed_index_source,
                        report,
                        release_error_count(&rejects.rejects),
                        rejects.suppressed_rejects
                    )
                    .unwrap(),
                ReuseDecision::Install
            ));
            let missing_report = Default::default();
            assert!(matches!(
                catalog
                    .exact_release_install_reusable_typed(
                        &expected,
                        &source,
                        &missing_report,
                        release_error_count(&rejects.rejects),
                        rejects.suppressed_rejects
                    )
                    .unwrap(),
                ReuseDecision::Install
            ));
            assert!(catalog.sql_statement_count() > 0);
            assert!(catalog.object_read_count() > 0);
        }

        #[test]
        #[hardwon(
            "#14415: oversized cached manifests and shards blocked verified bundle reinstall"
        )]
        fn corrupt_stored_object_refuses_reuse() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            let release = generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog_root = fixture.path().join("catalog");
            let first = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (_, leases) = install_release_bundle_with_leases(
                &bundle,
                &first,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            first.release_leases(&leases).unwrap();
            drop(first);

            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let relative: String = connection.query_row("SELECT o.relative_path FROM catalog_pack_shards s JOIN catalog_objects o ON o.stored_digest=s.stored_digest WHERE s.manifest_digest=?1 LIMIT 1", [&release.index.packs[0].manifest_content_sha256], |row| row.get(0)).unwrap();
            fs::write(catalog_root.join(&relative), b"corrupt stored shard").unwrap();
            drop(connection);
            let second = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let pack = &release.index.packs[0];
            let manifest_bytes = fs::read(bundle.join(&pack.manifest.path)).unwrap();
            let manifest = decode_manifest(&manifest_bytes, &DecodeLimits::default()).unwrap();
            let shard_digests = manifest
                .shards
                .iter()
                .map(|descriptor| {
                    pack.shards
                        .iter()
                        .find(|shard| shard.shard_id == descriptor.shard_id)
                        .unwrap()
                        .asset
                        .sha256
                        .clone()
                })
                .collect::<Vec<_>>();
            let expected = ExpectedReleaseInstall {
                manifest: &manifest,
                manifest_bytes: &manifest_bytes,
                manifest_object_digest: &pack.manifest.sha256,
                shard_digests: &shard_digests,
            };
            let source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id, pack.pack_version, pack.manifest.sha256
                ),
            };
            assert!(matches!(
                second
                    .exact_release_install_reusable_typed(
                        &expected,
                        &source,
                        pack.loss_report.as_ref().expect("typed receipt"),
                        release_error_count(&release.rejects.packs[0].rejects),
                        release.rejects.packs[0].suppressed_rejects,
                    )
                    .unwrap(),
                ReuseDecision::Install
            ));
            let result = install_release_bundle_with_leases(
                &bundle,
                &second,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            );
            let (_, leases) = result.unwrap();
            second.release_leases(&leases).unwrap();
            assert!(second.object_read_count() > 0);
            drop(second);

            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let manifest_relative: String = connection.query_row(
                "SELECT o.relative_path FROM catalog_packs p JOIN catalog_objects o ON o.stored_digest=p.manifest_object_digest WHERE p.manifest_digest=?1",
                [&pack.manifest_content_sha256], |row| row.get(0),
            ).unwrap();
            drop(connection);
            for relative in [relative, manifest_relative] {
                let path = catalog_root.join(relative);
                let original = fs::read(&path).unwrap();
                let mut enlarged = original.clone();
                enlarged.extend_from_slice(b"unexpected trailing object bytes");
                fs::write(&path, enlarged).unwrap();
                let catalog = SemanticPackCatalog::open(
                    &catalog_root,
                    CatalogOpenMode::ReadWrite,
                    CatalogOptions::default(),
                )
                .unwrap();
                let (_, leases) = install_release_bundle_with_leases(
                    &bundle,
                    &catalog,
                    &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
                ).expect("verified bundle must replace oversized cached objects");
                catalog.release_leases(&leases).unwrap();
                assert_eq!(fs::read(&path).unwrap(), original);
                let connection =
                    rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
                let quarantined: i64 = connection
                    .query_row(
                        "SELECT count(*) FROM catalog_packs WHERE state='quarantined'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(quarantined, 0);
            }
        }

        #[test]
        fn malformed_stale_generated_identity_fails_startup() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            let mut release = generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            release.index.generated_productions[0].cache_version += 1;
            release.index.generated_productions[0].production_digest = "0".repeat(64);
            fs::write(
                bundle.join("index.json"),
                json_bytes(&release.index).unwrap(),
            )
            .unwrap();
            fs::remove_file(bundle.join("SHA256SUMS")).unwrap();
            write_checksums(&bundle, &release.index).unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let error = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .err()
            .expect("malformed stale identity must fail");
            assert!(error.to_string().contains("production digest"), "{error}");
        }

        #[test]
        fn missing_certificate_and_marker_have_exact_repair_counts() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            let release = generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog_root = fixture.path().join("catalog");
            let first = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (_, leases) = install_release_bundle_with_leases(
                &bundle,
                &first,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            first.release_leases(&leases).unwrap();
            drop(first);
            let pack = &release.index.packs[0];
            let manifest_bytes = fs::read(bundle.join(&pack.manifest.path)).unwrap();
            let manifest = decode_manifest(&manifest_bytes, &DecodeLimits::default()).unwrap();
            let shard_digests = manifest
                .shards
                .iter()
                .map(|descriptor| {
                    pack.shards
                        .iter()
                        .find(|shard| shard.shard_id == descriptor.shard_id)
                        .unwrap()
                        .asset
                        .sha256
                        .clone()
                })
                .collect::<Vec<_>>();
            let expected = ExpectedReleaseInstall {
                manifest: &manifest,
                manifest_bytes: &manifest_bytes,
                manifest_object_digest: &pack.manifest.sha256,
                shard_digests: &shard_digests,
            };
            let source = DurablePackSource {
                kind: DurablePackSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id, pack.pack_version, pack.manifest.sha256
                ),
            };
            let report = pack.loss_report.as_ref().expect("typed receipt");
            let rejects = &release.rejects.packs[0];
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            assert_eq!(connection.execute("DELETE FROM catalog_shard_validations WHERE (manifest_digest, shard_id, validation_version) = (SELECT manifest_digest, shard_id, validation_version FROM catalog_shard_validations WHERE manifest_digest=?1 LIMIT 1)", [&manifest.content_sha256]).unwrap(), 1);
            assert_eq!(connection.execute("DELETE FROM catalog_semantic_rows_indexed_shards WHERE rowid=(SELECT rowid FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 LIMIT 1)", [&manifest.content_sha256]).unwrap(), 1);
            drop(connection);
            let repairing = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            match repairing
                .exact_release_install_reusable_typed(
                    &expected,
                    &source,
                    report,
                    release_error_count(&rejects.rejects),
                    rejects.suppressed_rejects,
                )
                .unwrap()
            {
                ReuseDecision::Repaired {
                    lease,
                    decoded: 1,
                    reconciled: 1,
                } => lease.release().unwrap(),
                _ => panic!("expected exactly one decoded certificate and reconciled marker"),
            }
            drop(repairing);
            let repeat = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            match repeat
                .exact_release_install_reusable_typed(
                    &expected,
                    &source,
                    report,
                    release_error_count(&rejects.rejects),
                    rejects.suppressed_rejects,
                )
                .unwrap()
            {
                ReuseDecision::Reusable { lease } => lease.release().unwrap(),
                _ => panic!("repair must make the next handle reusable"),
            }
            assert_eq!(repeat.shard_validation_count(), 0);
        }

        /// Install the generated bundle into an on-disk catalog and return what an
        /// `exact_release_install_reusable` call needs for its curated pack.
        struct ReusableFixture {
            _fixture: tempfile::TempDir,
            bundle: PathBuf,
            catalog_root: PathBuf,
            release: ReleaseBundle,
            manifest: CompiledPackManifest,
            manifest_bytes: Vec<u8>,
            shard_digests: Vec<String>,
            source: DurablePackSource,
        }

        impl ReusableFixture {
            fn installed() -> Self {
                let fixture = tempdir().unwrap();
                let (input, _) =
                    jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
                let bundle = fixture.path().join("bundle");
                let release = generate_release_bundle(
                    &bundle,
                    &[input],
                    &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
                )
                .unwrap();
                let catalog_root = fixture.path().join("catalog");
                let catalog = SemanticPackCatalog::open(
                    &catalog_root,
                    CatalogOpenMode::ReadWrite,
                    CatalogOptions::default(),
                )
                .unwrap();
                let (_, leases) = install_release_bundle_with_leases(
                    &bundle,
                    &catalog,
                    &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
                )
                .unwrap();
                catalog.release_leases(&leases).unwrap();
                drop(catalog);
                let pack = &release.index.packs[0];
                let manifest_bytes = fs::read(bundle.join(&pack.manifest.path)).unwrap();
                let manifest = decode_manifest(&manifest_bytes, &DecodeLimits::default()).unwrap();
                let shard_digests = manifest
                    .shards
                    .iter()
                    .map(|descriptor| {
                        pack.shards
                            .iter()
                            .find(|shard| shard.shard_id == descriptor.shard_id)
                            .unwrap()
                            .asset
                            .sha256
                            .clone()
                    })
                    .collect();
                let source = DurablePackSource {
                    kind: DurablePackSourceKind::PreShipped,
                    source_id: format!(
                        "release:{}@{}:{}",
                        pack.pack_id, pack.pack_version, pack.manifest.sha256
                    ),
                };
                Self {
                    _fixture: fixture,
                    bundle,
                    catalog_root,
                    release,
                    manifest,
                    manifest_bytes,
                    shard_digests,
                    source,
                }
            }

            fn open(&self) -> SemanticPackCatalog {
                self.open_with(CatalogOptions::default())
            }

            fn open_with(&self, options: CatalogOptions) -> SemanticPackCatalog {
                SemanticPackCatalog::open(&self.catalog_root, CatalogOpenMode::ReadWrite, options)
                    .unwrap()
            }

            /// Run a statement that damages the curated pack's rows. `{manifest}` is
            /// its manifest digest; the bundle's other pack must stay untouched.
            fn sql(&self, statement: &str) {
                let statement = statement.replace("{manifest}", &self.manifest.content_sha256);
                let statement = statement.as_str();
                let connection =
                    rusqlite::Connection::open(self.catalog_root.join("catalog.db")).unwrap();
                assert!(
                    connection.execute(statement, []).unwrap() > 0,
                    "{statement}"
                );
            }

            /// Run the exact-reuse check on a fresh handle. Returns the decision
            /// kind, the number of shard decodes and the number of stored object reads.
            fn reuse(&self) -> (&'static str, u64, u64) {
                self.reuse_with(CatalogOptions::default()).unwrap()
            }

            fn reuse_with(
                &self,
                options: CatalogOptions,
            ) -> Result<
                (&'static str, u64, u64),
                brokk_bifrost_analysis::analyzer::semantic_model::CatalogError,
            > {
                use brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count;
                let pack = &self.release.index.packs[0];
                let expected = ExpectedReleaseInstall {
                    manifest: &self.manifest,
                    manifest_bytes: &self.manifest_bytes,
                    manifest_object_digest: &pack.manifest.sha256,
                    shard_digests: &self.shard_digests,
                };
                let catalog = self.open_with(options);
                let before = thread_shard_wire_read_count();
                let rejects = &self.release.rejects.packs[0];
                let decision = catalog.exact_release_install_reusable_typed(
                    &expected,
                    &self.source,
                    pack.loss_report.as_ref().expect("typed receipt"),
                    release_error_count(&rejects.rejects),
                    rejects.suppressed_rejects,
                )?;
                let decodes = thread_shard_wire_read_count() - before;
                let kind = match decision {
                    ReuseDecision::Reusable { lease } => {
                        lease.release().unwrap();
                        "reusable"
                    }
                    ReuseDecision::Repaired { lease, .. } => {
                        lease.release().unwrap();
                        "repaired"
                    }
                    ReuseDecision::Install => "install",
                    ReuseDecision::StaleOrUnavailable => "stale",
                };
                Ok((kind, decodes, catalog.object_read_count()))
            }
        }

        /// A complete exhaustive zero receipt can reuse certified rows.
        /// Selector rows that disagree with each other, and a marker or certificate
        /// that is missing, never reuse silently: the decision is Install, or a
        /// repair that decodes the shard again.
        #[test]
        fn certified_reuse_reads_rows_and_row_damage_forces_install() {
            let fixture = ReusableFixture::installed();
            assert_eq!(fixture.manifest.completeness, Completeness::Complete);
            let shards = fixture.manifest.shards.len() as u64;
            assert_eq!(fixture.reuse(), ("reusable", 0, shards));

            // A selector row that no longer parses.
            fixture.sql("UPDATE catalog_selectors SET selector_json = x'00' WHERE rowid = (SELECT min(rowid) FROM catalog_selectors WHERE manifest_digest = '{manifest}')");
            assert_eq!(fixture.reuse().0, "install");

            // Heal by installing the bundle again, then damage the typed columns
            // that must agree with the stored selector JSON.
            let heal = |fixture: &ReusableFixture| {
                let catalog = fixture.open();
                let (_, leases) = install_release_bundle_with_leases(
                    &fixture.bundle,
                    &catalog,
                    &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
                )
                .unwrap();
                catalog.release_leases(&leases).unwrap();
                assert_eq!(fixture.reuse(), ("reusable", 0, shards));
            };
            heal(&fixture);
            fixture.sql("UPDATE catalog_selectors SET package_name = 'mismatched-package' WHERE rowid = (SELECT min(rowid) FROM catalog_selectors WHERE manifest_digest = '{manifest}')");
            assert_eq!(fixture.reuse().0, "install");
            heal(&fixture);
            fixture.sql("DELETE FROM catalog_selectors WHERE manifest_digest = '{manifest}' AND selector_ordinal = 0");
            assert_eq!(fixture.reuse().0, "install");
            heal(&fixture);

            // A missing marker sends the shard through decoding and reconciliation.
            fixture.sql("DELETE FROM catalog_semantic_rows_indexed_shards WHERE rowid = (SELECT min(rowid) FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest = '{manifest}')");
            let (kind, decodes, _) = fixture.reuse();
            assert_eq!((kind, decodes), ("repaired", 1));
            assert_eq!(fixture.reuse(), ("reusable", 0, shards));
        }

        #[test]
        fn preflight_inspection_defers_certificate_repair_and_lease() {
            let fixture = ReusableFixture::installed();
            fixture
                .sql("DELETE FROM catalog_shard_validations WHERE manifest_digest = '{manifest}'");
            let pack = &fixture.release.index.packs[0];
            let rejects = &fixture.release.rejects.packs[0];
            let expected = ExpectedReleaseInstall {
                manifest: &fixture.manifest,
                manifest_bytes: &fixture.manifest_bytes,
                manifest_object_digest: &pack.manifest.sha256,
                shard_digests: &fixture.shard_digests,
            };
            let audit = extraction_accounting(&rejects.rejects, rejects.suppressed_rejects);
            let catalog = fixture.open();
            let inspection = catalog
                .inspect_release_reuse(
                    &expected,
                    &fixture.source,
                    pack.loss_report.as_ref(),
                    &audit,
                    release_error_count(&rejects.rejects),
                    rejects.suppressed_rejects,
                )
                .unwrap()
                .expect("installed pack remains reusable");
            assert!(
                catalog.shard_validation_count() > 0,
                "inspection must validate the missing certificate"
            );
            let connection =
                rusqlite::Connection::open(fixture.catalog_root.join("catalog.db")).unwrap();
            let certificate_count: i64 = connection
                .query_row(
                    "SELECT count(*) FROM catalog_shard_validations WHERE manifest_digest = ?1",
                    [&fixture.manifest.content_sha256],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                certificate_count, 0,
                "inspection cannot publish certificate repairs"
            );
            let leases: i64 = connection
                .query_row("SELECT count(*) FROM catalog_leases", [], |row| row.get(0))
                .unwrap();
            assert_eq!(leases, 0, "inspection cannot acquire a lease");
            let decision = catalog.finish_release_reuse(&inspection).unwrap();
            match decision {
                ReuseDecision::Repaired { lease, .. } => lease.release().unwrap(),
                _ => panic!("finishing inspection must repair before leasing"),
            }
        }

        #[test]
        fn ambiguous_stored_accounting_runs_decoded_decision() {
            use brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count;
            let fixture = ReusableFixture::installed();
            let pack = &fixture.release.index.packs[0];
            let mut report = pack.loss_report.clone().unwrap();
            report.exhaustive = false;
            let expected = ExpectedReleaseInstall {
                manifest: &fixture.manifest,
                manifest_bytes: &fixture.manifest_bytes,
                manifest_object_digest: &pack.manifest.sha256,
                shard_digests: &fixture.shard_digests,
            };
            let catalog = fixture.open();
            let before = thread_shard_wire_read_count();
            let result = catalog.exact_release_install_reusable_typed(
                &expected,
                &fixture.source,
                &report,
                0,
                0,
            );
            assert!(matches!(result, Ok(ReuseDecision::Install)));
            assert!(thread_shard_wire_read_count() > before);
        }

        /// A certificate was earned under the limits of its time. A catalog reopened
        /// with tighter descriptor limits must refuse a certified shard that exceeds
        /// them, as every shard read does, instead of reusing it from rows.
        #[test]
        fn certified_reuse_applies_the_current_decode_limits() {
            let fixture = ReusableFixture::installed();
            assert_eq!(fixture.reuse().0, "reusable");
            let largest = |size: fn(
                &brokk_bifrost_analysis::analyzer::semantic_model::CompiledShardDescriptor,
            ) -> u64| {
                fixture.manifest.shards.iter().map(size).max().unwrap() as usize
            };
            let tighter: [fn(&mut DecodeLimits, usize); 3] = [
                |limits, bytes| limits.max_stored_shard_bytes = bytes,
                |limits, bytes| limits.max_raw_shard_bytes = bytes,
                |limits, count| limits.max_records_per_shard = count,
            ];
            let sizes = [
                largest(|shard| shard.stored_size),
                largest(|shard| shard.raw_size),
                largest(|shard| shard.record_count),
            ];
            for (set, size) in tighter.into_iter().zip(sizes) {
                assert!(size > 0);
                let mut limits = DecodeLimits::default();
                set(&mut limits, size - 1);
                let error = fixture
                    .reuse_with(CatalogOptions {
                        decode_limits: limits,
                    })
                    .unwrap_err();
                assert!(error.to_string().contains("limit"), "{error}");
            }
            assert_eq!(fixture.reuse().0, "reusable");
        }

        /// The first install decodes each shard for admission and catalog installation.
        #[test]
        fn first_install_decodes_for_admission_and_installation() {
            use brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count;
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog_root = fixture.path().join("catalog");
            let catalog = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let before = thread_shard_wire_read_count();
            let (_, leases) = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            let decodes = thread_shard_wire_read_count() - before;
            catalog.release_leases(&leases).unwrap();
            drop(catalog);
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let shards: u64 = connection
                .query_row("SELECT count(*) FROM catalog_pack_shards", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert!(shards > 0);
            // #20684: admission and the catalog install each validate once.
            assert_eq!(decodes, 2 * shards);
        }

        /// Startup hashes a manifest or notice once, against the index, and still
        /// requires its `SHA256SUMS` line to agree with the index.
        #[test]
        fn startup_requires_manifest_and_notice_checksum_lines_to_match_the_index() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            let release = generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let pack = &release.index.packs[0];
            let checksums_path = bundle.join("SHA256SUMS");
            let original = fs::read_to_string(&checksums_path).unwrap();
            for asset in [&pack.manifest, &pack.notices[0].asset] {
                let bad = original.replace(
                    &format!("{}  {}", asset.sha256, asset.path),
                    &format!("{}  {}", "0".repeat(64), asset.path),
                );
                assert_ne!(bad, original);
                fs::write(&checksums_path, bad).unwrap();
                let catalog =
                    SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
                let error = install_release_bundle_with_leases(
                    &bundle,
                    &catalog,
                    &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
                )
                .err()
                .expect("a SHA256SUMS line that disagrees with the index must fail");
                assert!(
                    error.to_string().contains("does not match SHA256SUMS"),
                    "{error}"
                );
                fs::write(&checksums_path, &original).unwrap();
            }
            let manifest_path = bundle.join(&pack.manifest.path);
            let manifest = fs::read(&manifest_path).unwrap();
            fs::write(&manifest_path, b"corrupt manifest").unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let error = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .err()
            .expect("a corrupt manifest must fail");
            assert!(
                error
                    .to_string()
                    .contains("does not match its declared digest and size"),
                "{error}"
            );
            fs::write(manifest_path, manifest).unwrap();
        }
    }

    #[cfg(feature = "download")]
    mod changed_startup_controls {
        use super::*;

        fn refresh_checksums(root: &Path, index: &ReleaseBundleIndex) {
            fs::remove_file(root.join("SHA256SUMS")).unwrap();
            write_checksums(root, index).unwrap();
        }

        fn publish_index(root: &Path, index: &ReleaseBundleIndex) {
            fs::write(root.join("index.json"), json_bytes(index).unwrap()).unwrap();
            refresh_checksums(root, index);
        }

        fn copy_bundle(source: &Path, destination: &Path) {
            fs::create_dir_all(destination).unwrap();
            let mut pending = vec![(source.to_path_buf(), destination.to_path_buf())];
            while let Some((from, to)) = pending.pop() {
                for entry in fs::read_dir(from).unwrap() {
                    let entry = entry.unwrap();
                    let target = to.join(entry.file_name());
                    if entry.file_type().unwrap().is_dir() {
                        fs::create_dir_all(&target).unwrap();
                        pending.push((entry.path(), target));
                    } else {
                        fs::copy(entry.path(), target).unwrap();
                    }
                }
            }
        }

        fn install(root: &Path, database: &Path) -> (Vec<ReleasePackInstallation>, u64, u64, u64) {
            let before = STARTUP_CURATED_SHARD_DECODES.with(std::cell::Cell::get);
            let catalog = SemanticPackCatalog::open(
                database,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (installed, leases) = install_release_bundle_with_leases(
                root,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            let counts = (
                STARTUP_CURATED_SHARD_DECODES.with(std::cell::Cell::get) - before,
                catalog.sql_statement_count(),
                catalog.object_read_count(),
            );
            catalog.release_leases(&leases).unwrap();
            (installed, counts.0, counts.1, counts.2)
        }

        #[test]
        fn scoped_and_empty_startup_never_open_unselected_shards() {
            use brokk_bifrost_analysis::analyzer::packs_document::{
                CoveredRelease, ReleaseCoverage,
            };
            let fixture = tempdir().unwrap();
            let (jdk, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let python_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/authored-model");
            let python = BundleInput {
                spec_path: python_root.join("unittest-assertions-2026.9.7.spec.json"),
                artifact_path: python_root.join("unittest-assertions-2026.9.7.json"),
            };
            let root = fixture.path().join("bundle");
            let mut release = generate_release_bundle(
                &root,
                &[jdk, python],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let jdk_pack = release
                .index
                .packs
                .iter_mut()
                .find(|pack| pack.language == "java")
                .unwrap();
            jdk_pack.loss_report = None;
            let jdk_shards = jdk_pack
                .shards
                .iter()
                .map(|s| s.asset.path.clone())
                .collect::<Vec<_>>();
            let generated = &mut release.index.generated_productions[0];
            generated.loss_report = None;
            let generated_shards = generated
                .shards
                .iter()
                .map(|s| s.asset.path.clone())
                .collect::<Vec<_>>();
            publish_index(&root, &release.index);
            for shard in jdk_shards.iter().chain(&generated_shards) {
                fs::remove_file(root.join(shard)).unwrap();
            }
            let python_shards = release
                .index
                .packs
                .iter()
                .find(|pack| pack.language == "python")
                .unwrap()
                .shards
                .iter()
                .map(|shard| {
                    let path = root.join(&shard.asset.path);
                    let bytes = fs::read(&path).unwrap();
                    fs::remove_file(&path).unwrap();
                    (path, bytes)
                })
                .collect::<Vec<_>>();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let before = brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count();
            let (none, leases) = install_release_bundle_with_leases(
                &root,
                &catalog,
                &ReleaseCoverage::Covered(CoveredRelease::default()),
            )
            .unwrap();
            assert!(none.is_empty());
            assert!(leases.is_empty());
            assert_eq!(brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count() - before, 0);
            for (path, bytes) in python_shards {
                fs::write(path, bytes).unwrap();
            }
            let mut selected = CoveredRelease::default();
            selected.languages.insert("python".to_owned());
            let (installed, leases) = install_release_bundle_with_leases(
                &root,
                &catalog,
                &ReleaseCoverage::Covered(selected),
            )
            .unwrap();
            assert!(!installed.is_empty());
            assert!(installed.iter().all(|item| item.pack_id != "bifrost.jdk"));
            catalog.release_leases(&leases).unwrap();
        }

        #[test]
        fn legacy_zero_audit_reuses_catalog_when_distribution_shard_is_corrupt() {
            let fixture = tempdir().unwrap();
            let python_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/authored-model");
            let input = BundleInput {
                spec_path: python_root.join("unittest-assertions-2026.9.7.spec.json"),
                artifact_path: python_root.join("unittest-assertions-2026.9.7.json"),
            };
            let root = fixture.path().join("bundle");
            let release = generate_release_bundle(
                &root,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            assert_eq!(release.index.packs.len(), 1);
            assert!(release.index.packs[0].loss_report.is_none());
            let database = fixture.path().join("catalog");
            let (first, _, _, _) = install(&root, &database);
            assert_eq!(first.len(), 1);
            fs::write(
                root.join(&release.index.packs[0].shards[0].asset.path),
                b"corrupt unused shard",
            )
            .unwrap();
            let (second, distribution_decodes, _, _) = install(&root, &database);
            assert_eq!(first, second);
            assert_eq!(distribution_decodes, 0);
        }

        #[test]
        fn complete_zero_loss_reuses_without_decoding() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let root = fixture.path().join("bundle");
            let database = fixture.path().join("catalog");
            let release = generate_release_bundle(
                &root,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            assert!(release.index.packs.iter().all(|pack| {
                pack.completeness == Completeness::Complete
                    && pack
                        .loss_report
                        .as_ref()
                        .is_some_and(|r| r.exhaustive && r.losses.is_empty())
            }));
            let (first, _, _, _) = install(&root, &database);
            let before = brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count();
            let (second, _, _, _) = install(&root, &database);
            assert_eq!(first, second);
            assert_eq!(brokk_bifrost_analysis::analyzer::semantic_model::artifact::thread_shard_wire_read_count() - before, 0);
        }

        #[test]
        fn later_invalid_pack_does_not_install_earlier_pack() {
            use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss;
            let fixture = tempdir().unwrap();
            let first_dir = fixture.path().join("first");
            let second_dir = fixture.path().join("second");
            fs::create_dir_all(&first_dir).unwrap();
            fs::create_dir_all(&second_dir).unwrap();
            let (first, _) = jdk_generated_bundle_input(&first_dir, "21.0.8", ">=21.0.0, <22.0.0");
            let (second, _) =
                jdk_generated_bundle_input(&second_dir, "22.0.1", ">=22.0.0, <23.0.0");
            let root = fixture.path().join("bundle");
            let mut release = generate_release_bundle(
                &root,
                &[first, second],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            assert_eq!(release.index.packs.len(), 2);
            release.index.packs[1]
                .loss_report
                .as_mut()
                .unwrap()
                .losses
                .push(ProductionLoss::Unscoped);
            publish_index(&root, &release.index);
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            assert!(install_release_bundle_with_leases(&root, &catalog, &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease).is_err());
            assert!(
                catalog
                    .inventory_bounded(usize::MAX)
                    .unwrap()
                    .packs
                    .is_empty()
            );
        }

        fn shard_keys(database: &Path, manifest_digest: &str) -> Vec<i64> {
            let connection = rusqlite::Connection::open(database.join("catalog.db")).unwrap();
            let mut statement = connection
                .prepare("SELECT shard_key FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest = ?1 ORDER BY shard_id")
                .unwrap();
            statement
                .query_map([manifest_digest], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        }

        fn activated_digests(database: &Path, version: &str, artifact_sha256: &str) -> Vec<String> {
            let catalog = SemanticPackCatalog::open(
                database,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let request = SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "java".to_owned(),
                    ecosystem: "jdk".to_owned(),
                    package: None,
                    module: Some(CatalogCoordinate {
                        name: "java.base".to_owned(),
                        version: None,
                    }),
                    toolchain: Some(CatalogCoordinate {
                        name: "jdk".to_owned(),
                        version: Some(Version::parse(version).unwrap()),
                    }),
                    target: Some("jvm".to_owned()),
                    configuration: None,
                    production_input_digest: None,
verified_raw_artifacts: (Some(artifact_sha256.to_owned())).into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
                }],
                controls: Vec::new(),
                limits: Default::default(),
            };
            let SemanticModelResolutionOutcome::Ready(active) =
                resolve_active_semantic_models(&catalog, &request, &CancellationToken::default())
            else {
                panic!("{version}: activation was not ready");
            };
            let mut digests = active
                .shards()
                .iter()
                .map(|shard| shard.manifest.content_sha256.clone())
                .collect::<Vec<_>>();
            digests.sort();
            digests
        }

        #[test]
        fn changed_release_startup_reuses_unchanged_pack() {
            let fixture = tempdir().unwrap();
            let left = fixture.path().join("left");
            let right = fixture.path().join("right");
            fs::create_dir_all(&left).unwrap();
            fs::create_dir_all(&right).unwrap();
            let (left_input, _) = jdk_generated_bundle_input(&left, "21.0.8", ">=21.0.0, <22.0.0");
            let (right_input, _) =
                jdk_generated_bundle_input(&right, "21.0.9", ">=21.0.0, <22.0.0");
            let inputs = [left_input.clone(), right_input];
            let baseline = fixture.path().join("baseline");
            let release = generate_release_bundle(
                &baseline,
                &inputs,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            assert_eq!(release.index.packs.len(), 2);

            // Case 1: change one artifact, preserving its pack coordinate.
            let changed_input_root = fixture.path().join("changed-input");
            fs::create_dir_all(&changed_input_root).unwrap();
            let (changed_input, _) =
                jdk_generated_bundle_input(&changed_input_root, "21.0.8", ">=21.0.0, <22.0.0");
            crate::zip_test_support::write_zip_unwrap(
                &changed_input.artifact_path,
                &[
                    (
                        "java.base/module-info.java",
                        "module java.base { exports java.lang; }",
                    ),
                    (
                        "java.base/java/lang/Object.java",
                        "package java.lang; public class Object { public int hashCode() { return 1; } }",
                    ),
                ],
                zip::write::SimpleFileOptions::default(),
            );
            let (digest, _) = sha256_file(&changed_input.artifact_path).unwrap();
            let mut spec: PinnedPackSpec =
                serde_json::from_slice(&fs::read(&changed_input.spec_path).unwrap()).unwrap();
            spec.artifact.sha256 = digest;
            fs::write(&changed_input.spec_path, json_bytes(&spec).unwrap()).unwrap();
            let changed = fixture.path().join("changed");
            let changed_release = generate_release_bundle(
                &changed,
                &[changed_input.clone(), inputs[1].clone()],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            assert_ne!(
                release.index.packs[0].manifest.sha256,
                changed_release.index.packs[0].manifest.sha256
            );
            assert_eq!(
                release.index.packs[1].manifest.sha256,
                changed_release.index.packs[1].manifest.sha256
            );

            for (case, root) in [
                ("manifest", &changed),
                ("rejects", &baseline),
                ("receipt", &baseline),
                ("distribution", &baseline),
            ] {
                let db = fixture.path().join(format!("catalog-{case}"));
                let (first, _, _, _) = install(&baseline, &db);
                let unchanged_activation =
                    activated_digests(&db, "21.0.9", &release.index.packs[1].artifact.sha256);
                let before = first
                    .iter()
                    .map(|pack| shard_keys(&db, &pack.manifest_digest))
                    .collect::<Vec<_>>();
                assert!(before.iter().all(|keys| !keys.is_empty()));
                let guard = rusqlite::Connection::open(db.join("catalog.db")).unwrap();
                let protected = if matches!(case, "distribution" | "rejects") {
                    &first[..]
                } else {
                    &first[1..]
                };
                for pack in protected {
                    for table in [
                        "catalog_pack_shards",
                        "catalog_semantic_rows_indexed_shards",
                        "catalog_selectors",
                        "catalog_selector_targets",
                        "catalog_selector_configurations",
                        "catalog_routing_keys",
                    ] {
                        for (operation, row) in
                            [("INSERT", "NEW"), ("UPDATE", "OLD"), ("DELETE", "OLD")]
                        {
                            guard.execute_batch(&format!(
                                "CREATE TRIGGER guard_{table}_{operation}_{} BEFORE {operation} ON {table}
                                 WHEN {row}.manifest_digest = '{}' BEGIN SELECT RAISE(ABORT, 'reused pack install write'); END;",
                                pack.manifest_digest, pack.manifest_digest
                            )).unwrap();
                        }
                    }
                }
                let scenario = fixture.path().join(format!("case-{case}"));
                copy_bundle(root, &scenario);
                if case == "rejects" {
                    let mut rejects = release.rejects.clone();
                    rejects.packs[0].suppressed_rejects += 1;
                    fs::write(scenario.join("rejects.json"), json_bytes(&rejects).unwrap())
                        .unwrap();
                    refresh_checksums(&scenario, &release.index);
                }
                if case == "receipt" {
                    let mut index = release.index.clone();
                    let report = index.packs[0]
                        .loss_report
                        .as_mut()
                        .expect("JDK producer report");
                    assert!(report.exhaustive);
                    report.exhaustive = false;
                    publish_index(&scenario, &index);
                    let catalog = SemanticPackCatalog::open(
                        &db,
                        CatalogOpenMode::ReadWrite,
                        CatalogOptions::default(),
                    )
                    .unwrap();
                    let original = catalog
                        .extraction_accounting(&first[0].manifest_digest)
                        .unwrap();
                    let error = install_release_bundle_with_leases(
                        &scenario, &catalog,
                        &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
                    ).err().expect("different structured receipt for the same manifest must fail");
                    assert!(
                        error.to_string().contains("not activation-ready"),
                        "{error}"
                    );
                    assert_eq!(
                        catalog
                            .extraction_accounting(&first[0].manifest_digest)
                            .unwrap(),
                        original
                    );
                    assert_eq!(shard_keys(&db, &first[1].manifest_digest), before[1]);
                    continue;
                }
                if case == "distribution" {
                    let mut index = release.index.clone();
                    index.packs[0].artifact.url =
                        Some("https://example.invalid/mirror.zip".to_owned());
                    publish_index(&scenario, &index);
                }
                let (second, decodes, statements, reads) = install(&scenario, &db);
                assert!(statements > 0 && reads > 0, "{case}: counters did not run");
                if matches!(case, "distribution" | "rejects") {
                    assert_eq!(second, first);
                    assert_eq!(decodes, 0);
                    if case == "rejects" {
                        let catalog = SemanticPackCatalog::open(
                            &db,
                            CatalogOpenMode::ReadWrite,
                            CatalogOptions::default(),
                        )
                        .unwrap();
                        let accounting = catalog
                            .extraction_accounting(&second[0].manifest_digest)
                            .unwrap()
                            .unwrap();
                        let expected = brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(
                            release.index.packs[0].loss_report.as_ref().unwrap(), release.index.packs[0].completeness,
                        );
                        assert_eq!(accounting, expected);
                    }
                    for (pack, keys) in second.iter().zip(&before) {
                        assert_eq!(&shard_keys(&db, &pack.manifest_digest), keys);
                    }
                } else {
                    assert_eq!(second[1], first[1], "{case}: unchanged pack changed");
                    assert_eq!(
                        shard_keys(&db, &second[1].manifest_digest),
                        before[1],
                        "{case}: unchanged pack was reinstalled"
                    );
                    assert_ne!(
                        shard_keys(&db, &second[0].manifest_digest),
                        before[0],
                        "{case}: changed pack was wrongly reused"
                    );
                    assert_eq!(
                        decodes,
                        release.index.packs[0].shards.len() as u64,
                        "{case}: decoded the wrong set of curated packs"
                    );
                    let fresh_db = fixture.path().join(format!("fresh-{case}"));
                    let (fresh, _, _, _) = install(&scenario, &fresh_db);
                    assert_eq!(second, fresh, "{case}: changed install differs from fresh");
                    // #9564 tracks activation when an earlier release source still exists.
                    let changed_artifact_sha256 = if case == "manifest" {
                        &changed_release.index.packs[0].artifact.sha256
                    } else {
                        &release.index.packs[0].artifact.sha256
                    };
                    assert!(
                        activated_digests(&db, "21.0.8", changed_artifact_sha256)
                            .contains(&second[0].manifest_digest),
                        "{case}: changed manifest is not activated"
                    );
                    assert_eq!(
                        activated_digests(&db, "21.0.9", &release.index.packs[1].artifact.sha256),
                        unchanged_activation,
                        "{case}: unchanged pack activation changed"
                    );
                }
            }

            // Case 3b: semantic index metadata must agree with the same manifest.
            let mut incompatible = release.index.clone();
            incompatible.packs[0].manifest_semantic_sha256 = "0".repeat(64);
            let invalid = fixture.path().join("invalid");
            copy_bundle(&baseline, &invalid);
            publish_index(&invalid, &incompatible);
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let error = install_release_bundle_with_leases(
                &invalid,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .err()
            .expect("semantic metadata mismatch must fail");
            assert!(
                error
                    .to_string()
                    .contains("release index metadata does not match manifest"),
                "{error}"
            );
            assert_eq!(catalog.shard_validation_count(), 0);
        }
    }

    fn selector(package: &str, toolchain: &str, version: &str) -> ActivationSelector {
        ActivationSelector {
            production_input_digest: None,
            package: Some(NameSelector {
                name: package.to_owned(),
                version: Some(format!("={version}")),
            }),
            module: None,
            toolchain: Some(NameSelector {
                name: toolchain.to_owned(),
                version: Some(format!("={version}")),
            }),
            targets: Vec::new(),
            configurations: Vec::new(),
            artifact_sha256: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pinned_spec(
        pack_id: &str,
        version: &str,
        ecosystem: &str,
        kind: PinnedPackKind,
        artifact: PinnedArtifact,
        toolchain: &str,
        package: &str,
        measurement_queries: Vec<PinnedLookupQuery>,
    ) -> PinnedPackSpec {
        PinnedPackSpec {
            schema_version: PACK_SPEC_SCHEMA_VERSION,
            pack_id: pack_id.to_owned(),
            pack_version: version.to_owned(),
            ecosystem: ecosystem.to_owned(),
            kind,
            artifact,
            compatibility: Compatibility {
                bifrost: None,
                toolchains: vec![VersionConstraint {
                    name: toolchain.to_owned(),
                    requirement: format!("={version}"),
                }],
            },
            activation: vec![selector(package, toolchain, version)],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "fixture".to_owned(),
                revision: Some("fixture-v1".to_owned()),
            },
            license: "Apache-2.0".to_owned(),
            safety: Safety {
                generated_code_only: false,
                review_required: false,
            },
            notices: vec!["NOTICE.txt".to_owned()],
            measurement_activation: selector(package, toolchain, version),
            measurement_queries,
        }
    }

    #[test]
    fn v2_rustdoc_pins_have_no_sysroot_authority() {
        use brokk_bifrost_analysis::analyzer::semantic_model::model::RustdocOrigin;
        let crate_pin: PinnedRustdocCrate =
            serde_json::from_value(serde_json::json!({"name":"core", "path":"core.json"})).unwrap();
        assert_eq!(crate_pin.origin, RustdocOrigin::Dependency);
        let mut spec = pinned_spec(
            "fixture.std",
            "1.0.0",
            "cargo",
            PinnedPackKind::RustdocJsonSet {
                crates: vec![crate_pin],
            },
            PinnedArtifact {
                file_name: "stdlib".into(),
                sha256: "a".repeat(64),
                url: None,
                container: None,
            },
            "rust",
            "core",
            Vec::new(),
        );
        spec.schema_version = 2;
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("core.json"), b"{}").unwrap();
        let limits = ArtifactProducerLimits::default();
        let artifact =
            read_exact_source_set(dir.path(), &[PathBuf::from("core.json")], 1, 8, &limits)
                .unwrap();
        let input = BundleInput {
            spec_path: dir.path().join("pin.json"),
            artifact_path: dir.path().to_owned(),
        };
        assert!(
            verify_pinned_sysroot(&spec, &input, &artifact, &limits)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12357: an oversized sysroot archive was read whole before its size check"
    )]
    fn oversized_sysroot_archive_is_refused_through_a_bounded_read() {
        use brokk_bifrost_analysis::analyzer::semantic_model::model::{
            RustSysrootProvenance, RustToolchainChannel, RustToolchainIdentity, RustdocComponent,
            RustdocOrigin,
        };
        let digest = "b".repeat(64);
        let crate_pin = PinnedRustdocCrate {
            origin: RustdocOrigin::ToolchainSysroot {
                provenance: RustSysrootProvenance {
                    toolchain: RustToolchainIdentity {
                        release: "1.0.0".into(),
                        channel: RustToolchainChannel::Stable,
                        date: "2026-08-23".into(),
                        commit: "0".repeat(40),
                    },
                    component: RustdocComponent::RustDocsJsonPreview,
                    target: "x86_64-unknown-linux-gnu".into(),
                    archive_sha256: digest.clone(),
                    archive_member: "dist/rust-docs-json-preview/share/doc/rust/json/core.json"
                        .into(),
                },
            },
            name: "core".into(),
            path: "core.json".into(),
        };
        let spec = pinned_spec(
            "fixture.std",
            "1.0.0",
            "cargo",
            PinnedPackKind::RustdocJsonSet {
                crates: vec![crate_pin],
            },
            PinnedArtifact {
                file_name: "stdlib".into(),
                sha256: "a".repeat(64),
                url: None,
                container: Some(PinnedArtifactContainer {
                    file_name: "rust-docs-json.tar.xz".into(),
                    sha256: digest,
                    url: "https://example.invalid/rust-docs-json.tar.xz".into(),
                    artifact_path: "dist".into(),
                }),
            },
            "rust",
            "core",
            Vec::new(),
        );
        assert_eq!(spec.schema_version, 3);
        let dir = tempfile::tempdir().unwrap();
        let stdlib = dir.path().join("stdlib");
        fs::create_dir(&stdlib).unwrap();
        fs::write(stdlib.join("core.json"), b"{}").unwrap();
        let artifact = read_exact_source_set(
            &stdlib,
            &[PathBuf::from("core.json")],
            1,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        fs::write(dir.path().join("rust-docs-json.tar.xz"), vec![0_u8; 4096]).unwrap();
        let input = BundleInput {
            spec_path: dir.path().join("pin.json"),
            artifact_path: stdlib,
        };
        let limits = ArtifactProducerLimits {
            max_artifact_bytes: 1024,
            ..ArtifactProducerLimits::default()
        };
        let Err(error) = verify_pinned_sysroot(&spec, &input, &artifact, &limits) else {
            panic!("an archive over the byte limit must be refused");
        };
        let error = error.to_string();
        // limit + 1 bytes shows the read stopped at the bound instead of
        // loading the whole 4096-byte file.
        assert!(
            error.contains("sysroot archive exceeds byte limit: 1025 bytes"),
            "{error}"
        );
    }

    #[test]
    fn codeql_rust_summary_release_requires_matching_stdlib_source_set() {
        let mut stdlib = pinned_spec(
            "bifrost.rust-stdlib",
            "1.100.0-nightly",
            "cargo",
            PinnedPackKind::RustdocJsonSet {
                crates: vec![PinnedRustdocCrate {
                    origin: Default::default(),
                    name: "std".into(),
                    path: "std.json".into(),
                }],
            },
            PinnedArtifact {
                file_name: "stdlib".into(),
                sha256: "a".repeat(64),
                url: None,
                container: None,
            },
            "rust",
            "stdlib",
            Vec::new(),
        );
        let mut summary = stdlib.clone();
        summary.pack_id = "codeql.rust-stdlib.summaries".into();
        summary.kind = PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: None,
        };
        summary.provenance.source = format!(
            "https://github.com/github/codeql (MIT); stdlib {}@{} source-set {}",
            stdlib.pack_id, stdlib.pack_version, stdlib.artifact.sha256
        );
        summary.provenance.revision = Some(RUST_CODEQL_COMMIT.into());
        assert!(validate_rust_codeql_stdlib_coupling(&[summary.clone(), stdlib.clone()]).is_ok());
        summary.kind = PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(vec![PinnedShardActivationPin {
                shard_id: "summary".into(),
                activation: stdlib.activation.clone(),
            }]),
        };
        assert!(validate_rust_codeql_stdlib_coupling(&[summary.clone(), stdlib.clone()]).is_ok());
        if let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut summary.kind
        {
            pins[0].activation.clear();
        }
        assert!(validate_rust_codeql_stdlib_coupling(&[summary.clone(), stdlib.clone()]).is_err());
        summary.kind = PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: None,
        };
        stdlib.artifact.sha256 = "b".repeat(64);
        assert!(validate_rust_codeql_stdlib_coupling(&[summary.clone(), stdlib]).is_err());
        assert!(validate_rust_codeql_stdlib_coupling(&[summary]).is_err());
    }

    fn authored_spec(
        schema_version: u32,
        shard_activation_pins: Option<Vec<PinnedShardActivationPin>>,
    ) -> PinnedPackSpec {
        let mut spec = pinned_spec(
            "fixture.typescript-authored",
            "1.0.0",
            "npm",
            PinnedPackKind::AuthoredSemanticModel {
                shard_activation_pins,
            },
            PinnedArtifact {
                file_name: "authored-model.json".to_owned(),
                sha256: "a".repeat(64),
                url: Some("https://example.invalid/authored-model.json".to_owned()),
                container: None,
            },
            "node",
            "typescript",
            vec![PinnedLookupQuery::Type {
                name: "FixtureTypeEs5".to_owned(),
            }],
        );
        spec.schema_version = schema_version;
        spec
    }

    fn authored_pin_fixture() -> (PinnedPackSpec, Vec<(String, Vec<ActivationSelector>)>) {
        let typescript_selector = |configurations: &[&str]| {
            let mut activation = selector("typescript", "node", "5.0.0");
            activation.toolchain.as_mut().unwrap().version = Some("=20.0.0".to_owned());
            activation.configurations = configurations
                .iter()
                .map(|value| (*value).to_owned())
                .collect();
            activation
        };
        let es5 = typescript_selector(&["es5", "es2019"]);
        let es2019 = typescript_selector(&["es2019"]);
        let shards = vec![
            ("lib.es5-and-es2019".to_owned(), vec![es5]),
            ("lib.es2019-only".to_owned(), vec![es2019]),
        ];
        let pins = shards
            .iter()
            .map(|(shard_id, activation)| PinnedShardActivationPin {
                shard_id: shard_id.clone(),
                activation: activation.clone(),
            })
            .collect();
        let mut spec = authored_spec(2, Some(pins));
        spec.compatibility.toolchains[0].requirement = ">=18.0.0, <24.0.0".to_owned();
        let mut global = typescript_selector(&["es5", "es2019"]);
        global.package.as_mut().unwrap().version = Some(">=4.0.0, <6.0.0".to_owned());
        global.toolchain.as_mut().unwrap().version = Some(">=18.0.0, <24.0.0".to_owned());
        spec.activation = vec![global];
        spec.measurement_activation = shards[0].1[0].clone();
        (spec, shards)
    }

    fn synthetic_authored_model_bytes(
        spec: &PinnedPackSpec,
        shards: &[(String, Vec<ActivationSelector>)],
    ) -> Vec<u8> {
        let shards = shards
            .iter()
            .enumerate()
            .map(|(index, (id, activation))| {
                let type_name = if index == 0 {
                    "FixtureTypeEs5"
                } else {
                    "FixtureTypeEs2019"
                };
                serde_json::json!({
                    "id": id,
                    "activation": activation,
                    "payload": {
                        "kind": "declaration_facts",
                        "types": [{
                            "id": format!("fixture.{index}"),
                            "name": type_name,
                            "type_kind": "class",
                            "visibility": "public",
                            "locator": {
                                "kind": "artifact",
                                "path": "index.d.ts",
                                "symbol": type_name,
                            },
                        }],
                        "members": [],
                        "relations": [],
                    },
                })
            })
            .collect::<Vec<_>>();
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": SEMANTIC_MODEL_SCHEMA_VERSION,
            "pack_id": spec.pack_id,
            "version": spec.pack_version,
            "producer": { "name": "release-bundle-test", "version": "1.0.0" },
            "language": "typescript",
            "ecosystem": spec.ecosystem,
            "compatibility": spec.compatibility,
            "provenance": spec.provenance,
            "license": spec.license,
            "completeness": "partial",
            "safety": spec.safety,
            "shards": shards,
        }))
        .unwrap()
    }

    fn read_synthetic_authored_model(
        spec: &PinnedPackSpec,
        shards: &[(String, Vec<ActivationSelector>)],
    ) -> Result<AuthoredSemanticModelPack, BundleError> {
        let fixture = tempdir().unwrap();
        let artifact_path = fixture.path().join("authored-model.json");
        fs::write(&artifact_path, synthetic_authored_model_bytes(spec, shards)).unwrap();
        let artifact =
            read_exact_artifact(&artifact_path, &ArtifactProducerLimits::default()).unwrap();
        read_authored_semantic_model(spec, &artifact, &fixture.path().join("synthetic.spec.json"))
    }

    fn authored_pins(kind: &PinnedPackKind) -> &[PinnedShardActivationPin] {
        match kind {
            PinnedPackKind::AuthoredSemanticModel {
                shard_activation_pins: Some(pins),
            } => pins,
            _ => panic!("fixture must carry authored shard activation pins"),
        }
    }

    fn assert_deterministic_and_installable(
        first: &Path,
        second: &Path,
        first_bundle: &ReleaseBundle,
        second_bundle: &ReleaseBundle,
    ) {
        assert_eq!(first_bundle, second_bundle);
        for asset in ["index.json", "rejects.json", "SHA256SUMS"] {
            assert_eq!(
                fs::read(first.join(asset)).unwrap(),
                fs::read(second.join(asset)).unwrap(),
                "{asset} must be deterministic"
            );
        }
        for pack in &first_bundle.index.packs {
            assert_eq!(
                fs::read(first.join(&pack.manifest.path)).unwrap(),
                fs::read(second.join(&pack.manifest.path)).unwrap()
            );
            for shard in &pack.shards {
                assert_eq!(
                    fs::read(first.join(&shard.asset.path)).unwrap(),
                    fs::read(second.join(&shard.asset.path)).unwrap()
                );
            }
        }
        for generated in &first_bundle.index.generated_productions {
            assert_eq!(
                fs::read(first.join(&generated.manifest.path)).unwrap(),
                fs::read(second.join(&generated.manifest.path)).unwrap()
            );
            for shard in &generated.shards {
                assert_eq!(
                    fs::read(first.join(&shard.asset.path)).unwrap(),
                    fs::read(second.join(&shard.asset.path)).unwrap()
                );
            }
        }
        assert_eq!(&verify_release_bundle(first).unwrap(), first_bundle);
    }

    #[test]
    fn authored_spec_v1_and_unpinned_v2_keep_the_exact_legacy_guard() {
        let legacy_kind: PinnedPackKind =
            serde_json::from_str(r#"{"artifact_kind":"authored_semantic_model"}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&legacy_kind).unwrap(),
            r#"{"artifact_kind":"authored_semantic_model"}"#
        );

        for schema_version in [1, 2] {
            let spec = authored_spec(schema_version, None);
            let shards = vec![
                ("legacy-one".to_owned(), spec.activation.clone()),
                ("legacy-two".to_owned(), spec.activation.clone()),
            ];
            validate_spec(&spec, Path::new("legacy.spec.json")).unwrap();
            assert!(read_synthetic_authored_model(&spec, &shards).is_ok());

            let mut mismatch = shards.clone();
            mismatch[1].1[0].configurations.push("changed".to_owned());
            assert!(
                read_synthetic_authored_model(&spec, &mismatch)
                    .unwrap_err()
                    .to_string()
                    .contains("repeat the pinned activation exactly")
            );
        }
    }

    #[cfg(feature = "download")]
    #[test]
    #[hardwon("#20684: Complete packs must not bypass release admission audit")]
    fn unaudited_complete_release_is_refused_at_every_exit() {
        use brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage;
        use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport;
        let (mut spec, shards) = authored_pin_fixture();
        let fixture = tempdir().unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "synthetic test notice\n").unwrap();
        let mut artifact: serde_json::Value =
            serde_json::from_slice(&synthetic_authored_model_bytes(&spec, &shards)).unwrap();
        artifact["schema_version"] = serde_json::json!(48);
        artifact["completeness"] = serde_json::json!("complete");
        let artifact = serde_json::to_vec_pretty(&artifact).unwrap();
        spec.artifact.sha256 = sha256_bytes(&artifact);
        let artifact_path = fixture.path().join(&spec.artifact.file_name);
        fs::write(&artifact_path, &artifact).unwrap();
        let spec_path = fixture.path().join("authored-model.spec.json");
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();
        let root = fixture.path().join("bundle");
        let mut bundle = generate_release_bundle(
            &root,
            &[BundleInput {
                spec_path,
                artifact_path,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        bundle.index.packs[0].loss_report = Some(ProductionLossReport {
            exhaustive: true,
            losses: Vec::new(),
        });
        rewrite_test_bundle_headers(&root, &bundle.index);
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        assert!(
            verify_release_bundle(&root).is_ok(),
            "audited Complete control"
        );
        install_release_bundle(&root, &catalog).unwrap();
        let (_, leases) =
            install_release_bundle_with_leases(&root, &catalog, &ReleaseCoverage::WholeRelease)
                .unwrap();
        catalog.release_leases(&leases).unwrap();

        bundle.index.packs[0].loss_report = Some(ProductionLossReport::default());
        rewrite_test_bundle_headers(&root, &bundle.index);
        let release = AcquisitionReceiptRelease {
            repository: "fixture".into(),
            tag: "v0".into(),
            archive_name: "fixture.tar.gz".into(),
            archive_digest: "0".repeat(64),
            bundle_schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
            bundle_generator_name: current_release_generator().name,
            bundle_generator_version: env!("CARGO_PKG_VERSION").into(),
            semantic_schema_version: SEMANTIC_MODEL_SCHEMA_VERSION,
            generated_cache_version: GENERATED_PRODUCTION_CACHE_VERSION,
            client_epoch: 3,
        };
        let query = brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackSelectorQuery {
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
            language: "typescript".into(),
            ecosystem: "npm".into(),
            package: Some(CatalogCoordinate {
                name: "typescript".into(),
                version: Some(Version::parse("5.0.0").unwrap()),
            }),
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: "node".into(),
                version: Some(Version::parse("20.0.0").unwrap()),
            }),
            target: None,
            configuration: Some("es5".into()),
            artifact_sha256: None,
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
        };
        let acquisition = AcquisitionReceiptRequest::declared(&query);
        let fresh = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        assert!(verify_release_bundle(&root).is_err(), "verify");
        assert!(install_release_bundle(&root, &fresh).is_err(), "install");
        assert!(
            install_release_bundle_with_leases(&root, &catalog, &ReleaseCoverage::WholeRelease,)
                .is_err(),
            "startup reuse"
        );
        assert!(
            install_release_bundle_for_cache_version(
                &root,
                &fresh,
                GENERATED_PRODUCTION_CACHE_VERSION,
                Some(&release),
            )
            .is_err(),
            "receipt"
        );
        assert!(
            install_acquisition_bundle(&root, &fresh, &release, &acquisition).is_err(),
            "acquisition"
        );
    }

    #[test]
    fn authored_v2_pins_compile_generate_verify_and_preserve_shard_selectors() {
        let (mut spec, shards) = authored_pin_fixture();
        validate_spec(&spec, Path::new("authored-model.spec.json")).unwrap();
        let artifact_bytes = synthetic_authored_model_bytes(&spec, &shards);
        spec.artifact.sha256 = sha256_bytes(&artifact_bytes);

        let fixture = tempdir().unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "synthetic test notice\n").unwrap();
        let artifact_path = fixture.path().join(&spec.artifact.file_name);
        fs::write(&artifact_path, &artifact_bytes).unwrap();
        let spec_path = fixture.path().join("authored-model.spec.json");
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();
        let bundle_path = fixture.path().join("bundle");
        let input = BundleInput {
            spec_path,
            artifact_path,
        };

        let bundle = generate_release_bundle(
            &bundle_path,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(bundle.index.packs.len(), 1);
        assert_eq!(bundle.index.packs[0].shards.len(), 2);
        assert_eq!(verify_release_bundle(&bundle_path).unwrap(), bundle);

        let measurements: ReleaseBundleMeasurements =
            serde_json::from_slice(&fs::read(bundle_path.join("measurements.json")).unwrap())
                .unwrap();
        assert_eq!(measurements.packs[0].lookups[0].records, 1);

        let indexed_pack = &bundle.index.packs[0];
        let manifest_bytes = fs::read(bundle_path.join(&indexed_pack.manifest.path)).unwrap();
        let limits = DecodeLimits::default();
        let manifest = decode_manifest(&manifest_bytes, &limits).unwrap();
        for descriptor in &manifest.shards {
            let indexed_shard = indexed_pack
                .shards
                .iter()
                .find(|shard| shard.shard_id == descriptor.shard_id)
                .unwrap();
            let shard_bytes = fs::read(bundle_path.join(&indexed_shard.asset.path)).unwrap();
            let decoded =
                decode_validated_shard_for_manifest(&manifest, descriptor, &shard_bytes, &limits)
                    .unwrap();
            let decoded_value = serde_json::to_value(decoded).unwrap();
            let decoded_activation: Vec<ActivationSelector> =
                serde_json::from_value(decoded_value["activation"].clone()).unwrap();
            let mut expected_activation = authored_pins(&spec.kind)
                .iter()
                .find(|pin| pin.shard_id == descriptor.shard_id)
                .unwrap()
                .activation
                .clone();
            // Input pins compare the authored vectors exactly. The existing
            // compiler subsequently canonicalizes unordered configuration
            // names; state this fixture's complete expected output directly.
            expected_activation[0].configurations = match descriptor.shard_id.as_str() {
                "lib.es5-and-es2019" => vec!["es2019".to_owned(), "es5".to_owned()],
                "lib.es2019-only" => vec!["es2019".to_owned()],
                other => panic!("unexpected authored fixture shard {other}"),
            };
            assert_eq!(decoded_activation, expected_activation);
        }
    }

    #[test]
    fn authored_v2_pins_require_a_complete_exact_shard_map() {
        let (base_spec, base_shards) = authored_pin_fixture();

        let mut missing = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut missing.kind
        else {
            unreachable!()
        };
        pins.pop();
        assert!(read_synthetic_authored_model(&missing, &base_shards).is_err());

        let mut extra = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut extra.kind
        else {
            unreachable!()
        };
        pins.push(PinnedShardActivationPin {
            shard_id: "extra-shard".to_owned(),
            activation: base_shards[0].1.clone(),
        });
        assert!(read_synthetic_authored_model(&extra, &base_shards).is_err());

        let mut duplicate_pin = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut duplicate_pin.kind
        else {
            unreachable!()
        };
        pins.push(pins[0].clone());
        assert!(read_synthetic_authored_model(&duplicate_pin, &base_shards).is_err());

        let mut duplicate_shard = base_shards.clone();
        duplicate_shard[1].0 = duplicate_shard[0].0.clone();
        assert!(read_synthetic_authored_model(&base_spec, &duplicate_shard).is_err());

        let mut empty_pin_id = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut empty_pin_id.kind
        else {
            unreachable!()
        };
        pins[0].shard_id.clear();
        assert!(read_synthetic_authored_model(&empty_pin_id, &base_shards).is_err());

        let mut empty_shard_id = base_shards.clone();
        empty_shard_id[0].0.clear();
        assert!(read_synthetic_authored_model(&base_spec, &empty_shard_id).is_err());

        let mut empty_pin_list = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut empty_pin_list.kind
        else {
            unreachable!()
        };
        pins.clear();
        assert!(read_synthetic_authored_model(&empty_pin_list, &base_shards).is_err());

        let mut empty_pin_selectors = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut empty_pin_selectors.kind
        else {
            unreachable!()
        };
        pins[0].activation.clear();
        assert!(read_synthetic_authored_model(&empty_pin_selectors, &base_shards).is_err());

        let mut changed_config = base_shards.clone();
        changed_config[0].1[0]
            .configurations
            .push("es2022".to_owned());
        assert!(read_synthetic_authored_model(&base_spec, &changed_config).is_err());

        let mut reordered_config = base_shards.clone();
        reordered_config[0].1[0].configurations.reverse();
        assert!(read_synthetic_authored_model(&base_spec, &reordered_config).is_err());

        let mut changed_artifact_coordinate = base_shards.clone();
        changed_artifact_coordinate[0].1[0].artifact_sha256 = Some("b".repeat(64));
        assert!(read_synthetic_authored_model(&base_spec, &changed_artifact_coordinate).is_err());

        let mut changed_pin = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut changed_pin.kind
        else {
            unreachable!()
        };
        pins[0].activation[0].package.as_mut().unwrap().name = "other-package".to_owned();
        assert!(read_synthetic_authored_model(&changed_pin, &base_shards).is_err());

        let mut unbounded = base_spec.clone();
        let PinnedPackKind::AuthoredSemanticModel {
            shard_activation_pins: Some(pins),
        } = &mut unbounded.kind
        else {
            unreachable!()
        };
        pins[0].activation[0].package.as_mut().unwrap().version = Some(">=5.0.0".to_owned());
        assert!(
            read_synthetic_authored_model(&unbounded, &base_shards)
                .unwrap_err()
                .to_string()
                .contains("has no upper bound")
        );
    }

    #[test]
    fn authored_pin_schema_versions_and_closed_serde_shape_are_enforced() {
        let (base_spec, _) = authored_pin_fixture();
        let mut schema_one = base_spec.clone();
        schema_one.schema_version = 1;
        assert!(
            validate_spec(&schema_one, Path::new("schema-one.spec.json"))
                .unwrap_err()
                .to_string()
                .contains("schema version 1")
        );

        let mut unknown_version = base_spec.clone();
        unknown_version.schema_version = PACK_SPEC_SCHEMA_VERSION + 1;
        assert!(
            validate_spec(&unknown_version, Path::new("unknown.spec.json"))
                .unwrap_err()
                .to_string()
                .contains("unsupported schema version 4")
        );

        assert!(
            serde_json::from_str::<PinnedPackKind>(
                r#"{"artifact_kind":"authored_semantic_model","shard_activation_pins":null}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<PinnedPackKind>(
            r#"{"artifact_kind":"authored_semantic_model","shard_activation_pins":[{"shard_id":"x","activation":[],"unknown":true}]}"#
        )
        .is_err());
    }

    #[test]
    fn authored_python_assertion_pack_is_pinned_and_override_closed() {
        let spec: PinnedPackSpec = serde_json::from_str(include_str!(
            "../testdata/authored-model/unittest-assertions-2026.9.7.spec.json"
        ))
        .unwrap();
        let source = include_bytes!("../testdata/authored-model/unittest-assertions-2026.9.7.json");
        assert_eq!(sha256_bytes(source), spec.artifact.sha256);
        let fixture = tempdir().unwrap();
        let artifact_path = fixture.path().join(&spec.artifact.file_name);
        fs::write(&artifact_path, source).unwrap();
        let artifact =
            read_exact_artifact(&artifact_path, &ArtifactProducerLimits::default()).unwrap();
        let authored = read_authored_semantic_model(
            &spec,
            &artifact,
            Path::new("unittest-assertions-2026.9.7.spec.json"),
        )
        .unwrap();
        let summaries = match &authored.shards[0].payload {
            AuthoredPayload::ProcedureSummaries { summaries } => summaries,
            _ => panic!("assertion pack must carry procedure summaries"),
        };
        assert_eq!(summaries.len(), 3);
        assert_eq!(
            summaries
                .iter()
                .map(|summary| summary.target.parameter_count)
                .collect::<Vec<_>>(),
            vec![2, 3, 1]
        );
        assert_eq!(
            spec.activation[0]
                .toolchain
                .as_ref()
                .unwrap()
                .version
                .as_deref(),
            Some(">=3.10.0, <3.15.0")
        );
        assert_eq!(
            spec.measurement_activation
                .toolchain
                .as_ref()
                .unwrap()
                .version
                .as_deref(),
            Some("=3.13.5")
        );
        assert!(summaries.iter().all(|summary| !summary.covers_overrides));
        let decorator = summaries
            .iter()
            .find(|summary| summary.id == "dataclasses.dataclass-identity")
            .expect("assertion pack must carry dataclass identity contract");
        assert_eq!(decorator.target.path, "dataclasses.pyi");
        assert_eq!(decorator.target.symbol, "dataclasses.dataclass(args)");
        assert!(!decorator.target.has_receiver);
        assert!(decorator.target.variadic);
        assert_eq!(decorator.target.parameter_count, 1);
        let identity = decorator
            .class_decorator_identity
            .as_ref()
            .expect("dataclass summary must carry decorator identity");
        assert!(identity.direct);
        let keywords = identity
            .factory_keywords
            .as_ref()
            .expect("dataclass summary must carry factory keywords");
        assert!(keywords.iter().any(|keyword| {
            keyword.name == "frozen" && keyword.allowed_values == vec![false, true]
        }));
        assert!(
            keywords.iter().any(|keyword| {
                keyword.name == "slots" && keyword.allowed_values == vec![false]
            })
        );
        assert!(keywords.iter().any(|keyword| {
            keyword.name == "weakref_slot" && keyword.allowed_values == vec![false]
        }));
        let assertion_summaries = summaries
            .iter()
            .filter(|summary| summary.target.path == "unittest/case.pyi")
            .collect::<Vec<_>>();
        assert_eq!(assertion_summaries.len(), 2);
        assert!(assertion_summaries.iter().all(|summary| {
            summary
                .normal_return_type_refinements
                .iter()
                .any(|refinement| {
                    refinement.parameter_ordinal == 0
                        && refinement.class_parameter_ordinal == 1
                        && refinement.required_receiver_members == vec!["fail".to_owned()]
                })
        }));
        compile_pack(&authored, &CompilerOptions::default()).unwrap();

        let mut tampered: PinnedPackSpec = spec.clone();
        tampered.provenance.revision = Some("v3.13.4".to_owned());
        let error = read_authored_semantic_model(
            &tampered,
            &artifact,
            Path::new("unittest-assertions-2026.9.7.spec.json"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("metadata"));
    }

    #[test]
    #[hardwon("#3543: release measurement ignored the selector's pinned artifact digest")]
    fn authored_model_measurement_uses_external_artifact_pin() {
        let mut spec: PinnedPackSpec = serde_json::from_str(include_str!(
            "../testdata/authored-model/unittest-assertions-2026.9.7.spec.json"
        ))
        .unwrap();
        let mut authored: AuthoredSemanticModelPack = serde_json::from_slice(include_bytes!(
            "../testdata/authored-model/unittest-assertions-2026.9.7.json"
        ))
        .unwrap();
        let external_artifact_sha256 = "a".repeat(64);
        spec.activation[0].artifact_sha256 = Some(external_artifact_sha256.clone());
        spec.measurement_activation.artifact_sha256 = Some(external_artifact_sha256.clone());
        for shard in &mut authored.shards {
            shard.activation = spec.activation.clone();
        }
        let authored_bytes = serde_json::to_vec_pretty(&authored).unwrap();
        spec.artifact.file_name = "external-artifact-model.json".to_owned();
        spec.artifact.sha256 = sha256_bytes(&authored_bytes);
        spec.notices = vec!["NOTICE.txt".to_owned()];
        assert_ne!(spec.artifact.sha256, external_artifact_sha256);

        let fixture = tempdir().unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let artifact_path = fixture.path().join(&spec.artifact.file_name);
        fs::write(&artifact_path, authored_bytes).unwrap();
        let spec_path = fixture.path().join("external-artifact-model.spec.json");
        fs::write(&spec_path, serde_json::to_vec_pretty(&spec).unwrap()).unwrap();

        let bundle = generate_release_bundle(
            &fixture.path().join("bundle"),
            &[BundleInput {
                spec_path,
                artifact_path,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(bundle.index.packs.len(), 1);
        let measurements: ReleaseBundleMeasurements = serde_json::from_slice(
            &fs::read(fixture.path().join("bundle/measurements.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(measurements.packs.len(), 1);
        assert!(
            measurements.packs[0]
                .lookups
                .iter()
                .all(|lookup| lookup.records > 0)
        );
    }

    #[cfg(feature = "download")]
    #[test]
    fn startup_generated_reuse_checks_verified_input_slots() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle_root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &bundle_root,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let generated = &bundle.index.generated_productions[0];
        let expected_slots = generated.input_slots.as_ref().unwrap();
        assert_eq!(expected_slots.len(), 1);
        let key = GeneratedProductionKey::new(
            &generated.input_digest,
            &generated.producer_name,
            &generated.producer_version,
            generated.schema_version,
        )
        .unwrap();
        for case in ["exact", "missing", "digest", "count", "ordinal"] {
            let catalog_root = fixture.path().join(case);
            let catalog = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (_, leases) = install_release_bundle_with_leases(
                &bundle_root,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            catalog.release_leases(&leases).unwrap();
            drop(catalog);
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let sql = match case {
                "missing" => {
                    Some("DELETE FROM catalog_production_inputs WHERE production_digest=?1")
                }
                "digest" => Some(
                    "UPDATE catalog_production_inputs SET sha256=zeroblob(32) WHERE production_digest=?1",
                ),
                "count" => Some(
                    "UPDATE catalog_production_inputs SET slot_count=2 WHERE production_digest=?1",
                ),
                "ordinal" => Some(
                    "UPDATE catalog_production_inputs SET ordinal=1, slot_count=2 WHERE production_digest=?1",
                ),
                "exact" => None,
                _ => unreachable!(),
            };
            if let Some(sql) = sql {
                assert_eq!(
                    connection.execute(sql, [key.production_digest()]).unwrap(),
                    1
                );
            }
            drop(connection);
            let catalog = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let result = install_release_bundle_with_leases(
                &bundle_root,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            );
            if case == "exact" || case == "missing" {
                let (_, leases) = result.unwrap();
                catalog.release_leases(&leases).unwrap();
                assert_eq!(
                    catalog.generated_input_slots(&key).unwrap().as_ref(),
                    Some(expected_slots)
                );
            } else {
                let Err(error) = result else {
                    panic!("contradictory stored slots must fail");
                };
                assert!(error.to_string().contains("input"), "{case}: {error}");
            }
        }
    }

    #[cfg(feature = "download")]
    #[test]
    #[hardwon(
        "#6397: repeat release installation replaced shard rows and cascaded semantic publication"
    )]
    fn startup_release_reuse_preserves_curated_and_generated_publication() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle = fixture.path().join("bundle");
        generate_release_bundle(
            &bundle,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let catalog_root = fixture.path().join("catalog");
        let first_catalog = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (first, leases) = install_release_bundle_with_leases(
            &bundle,
            &first_catalog,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        assert_eq!(first.len(), 2);
        first_catalog.release_leases(&leases).unwrap();
        drop(first_catalog);

        let keys = || {
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let mut statement = connection
                .prepare(
                    "SELECT manifest_digest, shard_id, shard_key
                 FROM catalog_semantic_rows_indexed_shards
                 ORDER BY manifest_digest, shard_id",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let original_keys = keys();
        assert!(!original_keys.is_empty());
        let second_catalog = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (second, leases) = install_release_bundle_with_leases(
            &bundle,
            &second_catalog,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(second_catalog.shard_validation_count(), 0);
        second_catalog.release_leases(&leases).unwrap();
        assert_eq!(keys(), original_keys);
    }

    #[cfg(feature = "download")]
    mod review_fix_controls {
        use super::*;
        use brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage;

        #[test]
        #[hardwon("#6397: typed shard corruption survived release reinstall")]
        fn typed_shard_corruption_refuses_reinstall() {
            for column in ["record_count", "content_digest"] {
                let fixture = tempdir().unwrap();
                let (input, _) =
                    jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
                let bundle = fixture.path().join("bundle");
                generate_release_bundle(
                    &bundle,
                    &[input],
                    &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
                )
                .unwrap();
                let catalog_root = fixture.path().join("catalog");
                let catalog = SemanticPackCatalog::open(
                    &catalog_root,
                    CatalogOpenMode::ReadWrite,
                    CatalogOptions::default(),
                )
                .unwrap();
                let (_, leases) = install_release_bundle_with_leases(
                    &bundle,
                    &catalog,
                    &ReleaseCoverage::WholeRelease,
                )
                .unwrap();
                catalog.release_leases(&leases).unwrap();
                let connection =
                    rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
                let value = if column == "record_count" {
                    "999999".to_owned()
                } else {
                    format!("'{}'", "0".repeat(64))
                };
                connection.execute_batch(&format!(
                    "UPDATE catalog_pack_shards SET {column} = {value} WHERE rowid = (SELECT rowid FROM catalog_pack_shards LIMIT 1)"
                )).unwrap();
                let error = install_release_bundle_with_leases(
                    &bundle,
                    &catalog,
                    &ReleaseCoverage::WholeRelease,
                )
                .err()
                .expect("corrupt typed shard must fail");
                assert!(
                    error.to_string().contains("differs from release manifest"),
                    "{error}"
                );
            }
        }

        const PUBLICATION_TABLES: &[&str] = &[
            "catalog_packs",
            "catalog_pack_shards",
            "catalog_semantic_rows_indexed_shards",
            "catalog_selectors",
            "catalog_selector_targets",
            "catalog_selector_configurations",
            "catalog_routing_keys",
            "catalog_sources",
        ];

        fn guard_publication(connection: &rusqlite::Connection) {
            for table in PUBLICATION_TABLES {
                for operation in ["INSERT", "UPDATE", "DELETE"] {
                    connection.execute_batch(&format!(
                        "CREATE TRIGGER guard_{table}_{operation} BEFORE {operation} ON {table} \
                         BEGIN SELECT RAISE(ABORT, 'repeat publication write'); END"
                    )).unwrap();
                }
            }
        }

        #[test]
        #[hardwon("#6397: a failed multi-pack bootstrap left earlier pack leases until expiry")]
        fn failed_second_pack_releases_first_lease() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            let release = generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let shard = &release.index.generated_productions[0].shards[0];
            let checksums_path = bundle.join("SHA256SUMS");
            let original = fs::read_to_string(&checksums_path).unwrap();
            let bad = original.replace(
                &format!("{}  {}", shard.asset.sha256, shard.asset.path),
                &format!("{}  {}", "0".repeat(64), shard.asset.path),
            );
            assert_ne!(bad, original);
            fs::write(checksums_path, bad).unwrap();
            let catalog_root = fixture.path().join("catalog");
            let catalog = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let error = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .err()
            .expect("wrong checksum must fail");
            assert!(
                error.to_string().contains("does not match SHA256SUMS"),
                "{error}"
            );
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let packs: i64 = connection
                .query_row("SELECT count(*) FROM catalog_packs", [], |row| row.get(0))
                .unwrap();
            assert!(
                packs > 0,
                "the first pack must have installed before the failure"
            );
            let leases: i64 = connection
                .query_row("SELECT count(*) FROM catalog_leases", [], |row| row.get(0))
                .unwrap();
            assert_eq!(leases, 0);
        }

        #[test]
        fn fresh_handle_repeat_has_no_publication_writes_or_curated_decodes() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog_root = fixture.path().join("catalog");
            let first = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (_, leases) = install_release_bundle_with_leases(
                &bundle,
                &first,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            first.release_leases(&leases).unwrap();
            drop(first);
            let guard = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            guard_publication(&guard);
            let repeat = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            STARTUP_CURATED_SHARD_DECODES.with(|count| count.set(0));
            let (_, leases) = install_release_bundle_with_leases(
                &bundle,
                &repeat,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            assert_eq!(STARTUP_CURATED_SHARD_DECODES.with(|count| count.get()), 0);
            repeat.release_leases(&leases).unwrap();
        }
    }

    #[cfg(feature = "download")]
    mod race_controls {
        use super::*;
        use std::sync::{Arc, Barrier};

        fn audit_publication(root: &std::path::Path) {
            let connection = rusqlite::Connection::open(root.join("catalog.db")).unwrap();
            connection.execute_batch("CREATE TABLE publication_audit(table_name TEXT NOT NULL, operation TEXT NOT NULL)").unwrap();
            for table in [
                "catalog_packs",
                "catalog_pack_shards",
                "catalog_semantic_rows_indexed_shards",
                "catalog_selectors",
                "catalog_selector_targets",
                "catalog_selector_configurations",
                "catalog_routing_keys",
                "catalog_sources",
            ] {
                for operation in ["INSERT", "UPDATE", "DELETE"] {
                    connection
                        .execute_batch(&format!(
                            "CREATE TRIGGER audit_{table}_{operation} AFTER {operation} ON {table} \
                         BEGIN INSERT INTO publication_audit VALUES ('{table}', '{operation}'); END"
                        ))
                        .unwrap();
                }
            }
        }

        fn publication_writes(root: &std::path::Path) -> Vec<(String, String, i64)> {
            let connection = rusqlite::Connection::open(root.join("catalog.db")).unwrap();
            let mut statement = connection.prepare("SELECT table_name, operation, count(*) FROM publication_audit GROUP BY table_name, operation ORDER BY table_name, operation").unwrap();
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        }

        fn prepared_release() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog_root = fixture.path().join("catalog");
            (fixture, bundle, catalog_root)
        }

        fn curated_member(
            install: &ReleasePackInstallation,
            release: &ReleaseBundle,
        ) -> brokk_bifrost_analysis::analyzer::store::SemanticPackActiveReference {
            use brokk_bifrost_analysis::analyzer::store::{
                SemanticPackActivationSourceKind, SemanticPackActiveReference,
            };
            let pack = &release.index.packs[0];
            SemanticPackActiveReference {
                manifest_digest: install.manifest_digest.clone(),
                source_kind: SemanticPackActivationSourceKind::PreShipped,
                source_id: format!(
                    "release:{}@{}:{}",
                    pack.pack_id, pack.pack_version, pack.manifest.sha256
                ),
                workspace_produced: false,
            }
        }

        #[test]
        fn quarantined_pack_cannot_activate_and_retry_redecides() {
            let (fixture, bundle, catalog_root) = prepared_release();
            let release = verify_release_bundle(&bundle).unwrap();
            let catalog = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (installed, leases) = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            let member = curated_member(&installed[0], &release);
            let store =
                brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                    &fixture.path().join("store.db"),
                )
                .unwrap();
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            connection
                .execute(
                    "UPDATE catalog_packs SET state='quarantined' WHERE manifest_digest=?1",
                    [&member.manifest_digest],
                )
                .unwrap();
            assert!(matches!(catalog.replace_workspace_active_set("race-a", &store, std::slice::from_ref(&member)), Err(brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogError::Unavailable)));
            assert!(store.semantic_pack_active_set().unwrap().is_none());
            let current: i64 = connection
                .query_row(
                    "SELECT count(*) FROM catalog_activations WHERE scope_id='race-a'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(current, 0);
            catalog.release_leases(&leases).unwrap();
            let (retried, leases) = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            assert_eq!(retried[0].manifest_digest, member.manifest_digest);
            catalog
                .replace_workspace_active_set("race-a", &store, &[member])
                .unwrap();
            assert!(store.semantic_pack_active_set().unwrap().is_some());
            catalog.release_leases(&leases).unwrap();
        }

        #[test]
        fn store_publication_failure_is_reconciled_before_ready() {
            let (fixture, bundle, catalog_root) = prepared_release();
            let release = verify_release_bundle(&bundle).unwrap();
            let catalog = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            let (installed, leases) = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            let member = curated_member(&installed[0], &release);
            let store_path = fixture.path().join("store.db");
            let store =
                brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                    &store_path,
                )
                .unwrap();
            let store_connection = rusqlite::Connection::open(&store_path).unwrap();
            store_connection.execute_batch("CREATE TRIGGER fail_active_member BEFORE INSERT ON semantic_pack_active_members BEGIN SELECT RAISE(ABORT, 'race-b injected store failure'); END;").unwrap();
            assert!(matches!(catalog.replace_workspace_active_set("race-b", &store, &[member]), Err(brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogError::Integrity(_))));
            assert!(store.semantic_pack_active_set().unwrap().is_none());
            catalog
                .reconcile_workspace_active_set("race-b", &store)
                .unwrap();
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let current: i64 = connection
                .query_row(
                    "SELECT count(*) FROM catalog_activations WHERE scope_id='race-b'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(current, 0);
            catalog.release_leases(&leases).unwrap();
        }

        #[test]
        fn simultaneous_release_install_reuses_one_publication() {
            let fixture = tempdir().unwrap();
            let (input, _) =
                jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
            let bundle = fixture.path().join("bundle");
            generate_release_bundle(
                &bundle,
                &[input],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let catalog_root = fixture.path().join("catalog");
            let setup = SemanticPackCatalog::open(
                &catalog_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            drop(setup);
            audit_publication(&catalog_root);
            let barrier = Arc::new(Barrier::new(2));
            let workers = (0..2)
                .map(|_| {
                    let bundle = bundle.clone();
                    let catalog_root = catalog_root.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let catalog = SemanticPackCatalog::open(
                            &catalog_root,
                            CatalogOpenMode::ReadWrite,
                            CatalogOptions::default(),
                        )
                        .unwrap();
                        barrier.wait();
                        let result = install_release_bundle_with_leases(&bundle, &catalog, &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease).unwrap();
                        catalog.release_leases(&result.1).unwrap();
                        result.0
                    })
                })
                .collect::<Vec<_>>();
            let results = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(results[0], results[1]);
            let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
            let count: i64 = connection
                .query_row("SELECT count(*) FROM catalog_leases", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 0);
            let reservations: i64 = connection
                .query_row(
                    "SELECT count(*) FROM catalog_install_object_reservations",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(reservations, 0);
            let packs: i64 = connection
                .query_row("SELECT count(*) FROM catalog_packs", [], |row| row.get(0))
                .unwrap();
            assert_eq!(packs, results[0].len() as i64);
            let rows = |root: &std::path::Path| {
                let connection = rusqlite::Connection::open(root.join("catalog.db")).unwrap();
                let mut statement = connection.prepare("SELECT manifest_digest, shard_id, shard_key FROM catalog_semantic_rows_indexed_shards ORDER BY manifest_digest, shard_id").unwrap();
                statement
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap()
            };
            let single_root = fixture.path().join("single-catalog");
            let single = SemanticPackCatalog::open(
                &single_root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            audit_publication(&single_root);
            let (baseline, leases) = install_release_bundle_with_leases(
                &bundle,
                &single,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .unwrap();
            single.release_leases(&leases).unwrap();
            assert_eq!(results[0], baseline);
            assert_eq!(rows(&catalog_root), rows(&single_root));
            let concurrent_writes = publication_writes(&catalog_root);
            let single_writes = publication_writes(&single_root);
            assert!(!single_writes.is_empty());
            assert_eq!(
                concurrent_writes, single_writes,
                "only one worker may publish each row"
            );
        }
    }

    #[cfg(feature = "download")]
    #[test]
    fn startup_rejects_wrong_consumed_shard_checksums_and_corrupt_assets() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle = fixture.path().join("bundle");
        let release = generate_release_bundle(
            &bundle,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        for shard in [
            &release.index.packs[0].shards[0],
            &release.index.generated_productions[0].shards[0],
        ] {
            let checksums_path = bundle.join("SHA256SUMS");
            let original = fs::read_to_string(&checksums_path).unwrap();
            let bad = original.replace(
                &format!("{}  {}", shard.asset.sha256, shard.asset.path),
                &format!("{}  {}", "0".repeat(64), shard.asset.path),
            );
            assert_ne!(bad, original);
            fs::write(&checksums_path, bad).unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let error = install_release_bundle_with_leases(
                &bundle,
                &catalog,
                &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
            )
            .err()
            .expect("wrong checksum must fail");
            assert!(
                error.to_string().contains("does not match SHA256SUMS"),
                "{error}"
            );
            fs::write(checksums_path, original).unwrap();
        }

        let shard = &release.index.packs[0].shards[0];
        let asset = bundle.join(&shard.asset.path);
        let original = fs::read(&asset).unwrap();
        fs::write(&asset, b"corrupt shard").unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let error = install_release_bundle_with_leases(
            &bundle,
            &catalog,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .err()
        .expect("corrupt consumed asset must fail");
        assert!(
            error
                .to_string()
                .contains("does not match its declared digest and size"),
            "{error}"
        );
        fs::write(asset, original).unwrap();
    }

    #[cfg(feature = "download")]
    #[test]
    fn startup_reuse_does_not_read_unconsumed_bundle_shard() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle = fixture.path().join("bundle");
        let release = generate_release_bundle(
            &bundle,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let catalog_root = fixture.path().join("catalog");
        let first = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (installed, leases) = install_release_bundle_with_leases(
            &bundle,
            &first,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        first.release_leases(&leases).unwrap();
        drop(first);

        let shard = &release.index.packs[0].shards[0];
        fs::write(bundle.join(&shard.asset.path), b"corrupt unconsumed shard").unwrap();
        let second = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (reused, leases) = install_release_bundle_with_leases(
            &bundle,
            &second,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        assert_eq!(reused, installed);
        assert_eq!(second.shard_validation_count(), 0);
        second.release_leases(&leases).unwrap();
    }

    #[cfg(feature = "download")]
    #[test]
    fn startup_repairs_missing_certificate_and_publication_marker() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle = fixture.path().join("bundle");
        generate_release_bundle(
            &bundle,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let catalog_root = fixture.path().join("catalog");
        let first = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (_, leases) = install_release_bundle_with_leases(
            &bundle,
            &first,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        first.release_leases(&leases).unwrap();
        drop(first);

        let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
        assert_eq!(connection.execute("DELETE FROM catalog_shard_validations WHERE (manifest_digest, shard_id, validation_version) = (SELECT manifest_digest, shard_id, validation_version FROM catalog_shard_validations LIMIT 1)", []).unwrap(), 1);
        assert_eq!(connection.execute("DELETE FROM catalog_semantic_rows_indexed_shards WHERE rowid = (SELECT rowid FROM catalog_semantic_rows_indexed_shards LIMIT 1)", []).unwrap(), 1);
        drop(connection);

        let repairing = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (_, leases) = install_release_bundle_with_leases(
            &bundle,
            &repairing,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        assert!(repairing.shard_validation_count() > 0);
        repairing.release_leases(&leases).unwrap();
        drop(repairing);
        let connection = rusqlite::Connection::open(catalog_root.join("catalog.db")).unwrap();
        let missing: i64 = connection.query_row("SELECT count(*) FROM catalog_pack_shards AS s LEFT JOIN catalog_semantic_rows_indexed_shards AS m ON m.manifest_digest=s.manifest_digest AND m.shard_id=s.shard_id WHERE m.shard_id IS NULL", [], |row| row.get(0)).unwrap();
        assert_eq!(missing, 0);
        drop(connection);

        let repeat = SemanticPackCatalog::open(
            &catalog_root,
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let (_, leases) = install_release_bundle_with_leases(
            &bundle,
            &repeat,
            &brokk_bifrost_analysis::analyzer::packs_document::ReleaseCoverage::WholeRelease,
        )
        .unwrap();
        assert_eq!(repeat.shard_validation_count(), 0);
        repeat.release_leases(&leases).unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11374: release-generated productions omitted consumed input slots and could never be reused"
    )]
    fn generated_release_slots_v5_and_legacy_v4_regeneration() {
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::{
            DependencyPackPreparationStatus, DependencyPreparationFailureCause,
            prepare_dependency_semantic_packs,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::runtime::strict_activation_match;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogOpenMode, model::SemanticPackOrigin,
        };
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let bundle_root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &bundle_root,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let generated = &bundle.index.generated_productions[0];
        let slots = generated.input_slots.as_ref().unwrap();
        let verified = verify_release_bundle_for_install(&bundle_root).unwrap();
        let compiled = verified.generated_packs[0].as_ref().unwrap();
        // Even a v4 index without slots must bind a schema-48 JVM receipt to
        // an extracted manifest. Older schema manifests keep their behavior.
        let mut v4_entry = generated.clone();
        v4_entry.input_slots = None;
        assert!(verify_generated_manifest_metadata(&v4_entry, &compiled.manifest).is_ok());
        let mut missing_extraction = compiled.manifest.clone();
        missing_extraction.extraction = None;
        assert!(matches!(
            verify_generated_manifest_metadata(&v4_entry, &missing_extraction),
            Err(BundleError::GeneratedExtractionInputMismatch { .. })
        ));
        v4_entry.schema_version = 47;
        missing_extraction.schema_version = 47;
        assert!(verify_generated_manifest_metadata(&v4_entry, &missing_extraction).is_ok());
        let validated = brokk_bifrost_analysis::analyzer::semantic_model::catalog::validate_pack(
            compiled,
            &DecodeLimits::default(),
        )
        .unwrap();
        let key = GeneratedProductionKey::new(
            &generated.input_digest,
            &generated.producer_name,
            &generated.producer_version,
            generated.schema_version,
        )
        .unwrap();
        assert!(matches!(
            read_release_bundle_index_with_schemas(&bundle_root, &[3, 4]),
            Err(BundleError::UnsupportedSchema { found: 5, .. })
        ));
        let root = fixture.path().join("v5-catalog");
        let dependency = JvmDependencyPackAdapter::jdk_source_dependency(
            JdkVersion::parse("21.0.8").unwrap(),
            input.artifact_path.clone(),
        );
        let alias = "e".repeat(64);
        {
            let catalog = SemanticPackCatalog::open(
                &root,
                CatalogOpenMode::ReadWrite,
                CatalogOptions::default(),
            )
            .unwrap();
            install_release_bundle(&bundle_root, &catalog).unwrap();
            assert_eq!(
                catalog.generated_input_slots(&key).unwrap().as_ref(),
                Some(slots)
            );
            catalog
                .install_generated_source_identity(&alias, &key)
                .unwrap();
        }
        let catalog =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadOnly, CatalogOptions::default())
                .unwrap();
        let production = catalog
            .generated_production_by_source_identity(
                &alias,
                &compiled.manifest.producer,
                compiled.manifest.schema_version,
            )
            .unwrap()
            .unwrap();
        let restored = catalog
            .generated_input_slots(&production.key)
            .unwrap()
            .unwrap();
        assert_eq!(&restored, slots);
        let mut evidence = dependency.evidence.clone();
        evidence.verified_raw_artifacts = restored.clone();
        evidence.production_input_digest = Some(key.input_digest().into());
        let matches = |evidence: &SemanticModelActivationEvidence| {
            strict_activation_match(
                &compiled.manifest,
                &validated.shards[0].selectors,
                std::slice::from_ref(evidence),
                &Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                SemanticPackOrigin::Generated,
            )
            .is_some()
        };
        assert!(matches(&evidence));
        drop(catalog);
        // Re-create an old transport, preserving every compiled asset unchanged.
        let mut old = bundle.index.clone();
        old.schema_version = 4;
        old.generated_productions[0].input_slots = None;
        rewrite_test_bundle_headers(&bundle_root, &old);
        let curated = &old.packs[0];
        let curated_source = DurablePackSource {
            kind: DurablePackSourceKind::PreShipped,
            source_id: format!(
                "release:{}@{}:{}",
                curated.pack_id, curated.pack_version, curated.manifest.sha256
            ),
        };
        let legacy = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        install_release_bundle(&bundle_root, &legacy).unwrap();
        assert!(legacy.generated_input_slots(&key).unwrap().is_none());
        assert!(legacy.generated_production(&key).unwrap().is_none());
        assert!(
            legacy.durable_source_present(&curated_source).unwrap(),
            "old authored release still installs"
        );
        // Exercise the generated acceleration independently of the curated provider.
        legacy.remove_source(&curated_source).unwrap();
        let prepared = prepare_dependency_semantic_packs(
            &legacy,
            &JvmDependencyPackAdapter,
            std::slice::from_ref(&dependency),
            &DependencyPackLimits::default(),
            None,
        );
        assert!(prepared.failures.is_empty(), "{prepared:#?}");
        assert_eq!(prepared.packs.len(), 1, "{prepared:#?}");
        assert_eq!(
            prepared.packs[0].status,
            DependencyPackPreparationStatus::Generated
        );
        assert_eq!(prepared.packs[0].evidence.verified_raw_artifacts, restored);
        assert_eq!(prepared.packs[0].production.key, key);
        assert_eq!(matches(&prepared.packs[0].evidence), matches(&evidence));
        assert_eq!(
            legacy.generated_input_slots(&key).unwrap().as_ref(),
            Some(slots)
        );
        let absent = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        install_release_bundle(&bundle_root, &absent).unwrap();
        absent.remove_source(&curated_source).unwrap();
        fs::remove_file(&input.artifact_path).unwrap();
        let unavailable = prepare_dependency_semantic_packs(
            &absent,
            &JvmDependencyPackAdapter,
            std::slice::from_ref(&dependency),
            &DependencyPackLimits::default(),
            None,
        );
        assert!(unavailable.packs.is_empty());
        assert_eq!(unavailable.failures.len(), 1, "{unavailable:#?}");
        assert_eq!(
            unavailable.failures[0].cause,
            DependencyPreparationFailureCause::Rejected
        );
        assert!(
            unavailable
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "artifact.metadata"),
            "{unavailable:#?}"
        );
        // A checksum-consistent lie about consumed bytes is rejected by validation.
        let mut bad = bundle.index.clone();
        bad.generated_productions[0].input_slots.as_mut().unwrap()[0].sha256[0] ^= 1;
        rewrite_test_bundle_headers(&bundle_root, &bad);
        assert!(matches!(
            verify_release_bundle_for_install(&bundle_root),
            Err(BundleError::GeneratedExtractionInputMismatch { .. })
        ));
    }

    fn rewrite_test_bundle_headers(root: &Path, index: &ReleaseBundleIndex) {
        fs::write(root.join("index.json"), json_bytes(index).unwrap()).unwrap();
        for name in ["rejects.json", "measurements.json"] {
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(root.join(name)).unwrap()).unwrap();
            value["schema_version"] = serde_json::json!(index.schema_version);
            fs::write(root.join(name), json_bytes(&value).unwrap()).unwrap();
        }
        fs::remove_file(root.join("SHA256SUMS")).unwrap();
        write_checksums(root, index).unwrap();
    }

    #[test]
    #[hardwon(
        "#12385: release bundles rejected fresh JVM productions minted at the producer's schema"
    )]
    fn jdk_generated_production_is_deterministic_verifiable_and_installable() {
        let fixture = tempdir().unwrap();
        let version = "21.0.8";
        let (input, artifact_sha256) =
            jdk_generated_bundle_input(fixture.path(), version, ">=21.0.0, <22.0.0");
        let pinned = read_and_validate_spec(&input.spec_path).unwrap();
        let artifact_path = input.artifact_path.clone();
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        let measurements: ReleaseBundleMeasurements =
            serde_json::from_slice(&fs::read(first.join("measurements.json")).unwrap()).unwrap();
        assert!(measurements.packs[0].overlay_publication_nanos > 0);
        assert!(measurements.packs[0].retained_overlay_bytes > 0);

        let generated = first_bundle
            .index
            .generated_productions
            .first()
            .expect("pinned JDK must have one generated production");
        assert_eq!(generated.source_pack_id, "bifrost.jdk");
        assert_eq!(generated.source_pack_version, version);
        // Release qualification retains a larger display budget for the
        // extraction burn-down; semantic closure comes from the typed report.
        let generated_accounting =
            extraction_accounting(&generated.rejects, generated.suppressed_rejects);
        assert_eq!(generated_accounting.suppressed_reject_count, 0);
        assert_eq!(
            generated_accounting.gaps.len() as u64,
            generated_accounting.reject_count
        );
        let key = GeneratedProductionKey::new(
            generated.input_digest.clone(),
            generated.producer_name.clone(),
            generated.producer_version.clone(),
            generated.schema_version,
        )
        .unwrap();
        assert_eq!(key.production_digest(), generated.production_digest);

        // The release path and the runtime JDK path must use the same
        // dependency identity and exact compiler seam, or a release asset
        // would never satisfy a local generated lookup.
        let runtime_dependency = JvmDependencyPackAdapter::jdk_source_dependency(
            JdkVersion::parse(version).unwrap(),
            artifact_path.clone(),
        );
        let runtime_artifact =
            read_exact_artifact(&artifact_path, &ArtifactProducerLimits::default()).unwrap();
        let runtime_production = compile_exact_dependency_production(
            &JvmDependencyPackAdapter,
            &runtime_dependency,
            &[ExactDependencyArtifact::from_exact(
                DependencyArtifactRole::Sources,
                ExternalArtifactKind::JdkSourceZip,
                None,
                runtime_artifact,
            )],
            &DependencyPackLimits::default(),
            Some(&CancellationToken::default()),
        )
        .unwrap();
        assert_eq!(
            runtime_production.key.production_digest(),
            generated.production_digest
        );

        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle(&first, &catalog).unwrap();
        assert_eq!(
            installed.len(),
            2,
            "curated and generated JDK packs install"
        );
        assert!(catalog.generated_production(&key).unwrap().is_some());
        assert_eq!(
            generated.schema_version,
            JvmDependencyPackAdapter.production_schema_version()
        );
        assert!(generated.schema_version > SEMANTIC_MODEL_SCHEMA_VERSION);
        let prepared =
            brokk_bifrost_analysis::analyzer::semantic_model::prepare_dependency_semantic_packs(
                &catalog,
                &JvmDependencyPackAdapter,
                std::slice::from_ref(&runtime_dependency),
                &DependencyPackLimits::default(),
                None,
            );
        assert!(prepared.complete, "{prepared:#?}");
        assert_eq!(prepared.packs.len(), 1, "{prepared:#?}");
        assert_eq!(prepared.packs[0].status,
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackPreparationStatus::Reused);

        // Model this honestly generated bundle as a prior release relative to
        // a subsequent runtime cache epoch. Its recorded digest remains bound
        // to the epoch that generated it; only reuse eligibility changes. The
        // curated pack remains installable, while the stale generated
        // acceleration must create no catalog, source, candidate, or active
        // shard.
        let future_cache_version = GENERATED_PRODUCTION_CACHE_VERSION + 1;
        let verified =
            verify_release_bundle_for_cache_version(&first, future_cache_version).unwrap();
        assert_eq!(
            verified.generated_reuse,
            vec![GeneratedProductionReuse::StaleCache {
                recorded: GENERATED_PRODUCTION_CACHE_VERSION,
                current: future_cache_version,
            }]
        );
        assert!(
            verify_release_bundle_for_generation(&first, future_cache_version)
                .unwrap_err()
                .to_string()
                .contains("is not current")
        );
        let stale_catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle_for_cache_version(
            &first,
            &stale_catalog,
            future_cache_version,
            None,
        )
        .unwrap();
        assert_eq!(
            installed.installations.len(),
            1,
            "only the curated JDK pack installs"
        );
        assert!(stale_catalog.generated_production(&key).unwrap().is_none());
        let generated_manifest_digest = generated.manifest_content_sha256.clone();
        assert!(
            stale_catalog
                .inventory_bounded(usize::MAX)
                .unwrap()
                .packs
                .iter()
                .all(|pack| pack.manifest_content_sha256 != generated_manifest_digest),
            "stale generated pack must not have a catalog row"
        );
        assert!(
            !stale_catalog
                .durable_source_present(&DurablePackSource {
                    kind: DurablePackSourceKind::PreShipped,
                    source_id: format!(
                        "release-generated:{}@{}:{}",
                        generated.source_pack_id,
                        generated.source_pack_version,
                        generated.production_digest
                    ),
                })
                .unwrap()
        );
        let query = brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackSelectorQuery {
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
            language: "java".to_owned(),
            ecosystem: "jdk".to_owned(),
            package: None,
            module: Some(CatalogCoordinate {
                name: "java.base".to_owned(),
                version: None,
            }),
            toolchain: Some(CatalogCoordinate {
                name: "jdk".to_owned(),
                version: Some(Version::parse(version).unwrap()),
            }),
            target: None,
            configuration: None,
            artifact_sha256: Some(artifact_sha256.clone()),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
        };
        #[cfg(feature = "download")]
        {
            use brokk_bifrost_analysis::analyzer::semantic_model::AcquisitionReceiptLookup;

            let mut absent_query = query.clone();
            absent_query.toolchain.as_mut().unwrap().version =
                Some(Version::parse("17.0.10").unwrap());
            let request = AcquisitionReceiptRequest::declared(&absent_query);
            let mut verified = verify_release_bundle_for_acquisition(&first, &request).unwrap();
            assert_eq!(verified.curated_packs.len(), 1);
            assert_eq!(verified.generated_packs.len(), 1);
            verified.generated_packs[0].1.shards[0].bytes[0] ^= 1;
            let release = AcquisitionReceiptRelease {
                repository: "fixture".to_owned(),
                tag: "v0".to_owned(),
                archive_name: "fixture.tar.gz".to_owned(),
                archive_digest: "0".repeat(64),
                bundle_schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
                bundle_generator_name: current_release_generator().name,
                bundle_generator_version: env!("CARGO_PKG_VERSION").to_owned(),
                semantic_schema_version: SEMANTIC_MODEL_SCHEMA_VERSION,
                generated_cache_version: GENERATED_PRODUCTION_CACHE_VERSION,
                client_epoch: 3,
            };
            let partial_catalog =
                SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            let error = install_verified_acquisition_bundle(verified, &partial_catalog, &release)
                .unwrap_err();
            assert!(error.to_string().contains("install generated"), "{error}");
            assert!(
                partial_catalog
                    .candidates(&absent_query)
                    .unwrap()
                    .is_empty()
            );
            assert!(
                !partial_catalog
                    .inventory_bounded(usize::MAX)
                    .unwrap()
                    .packs
                    .is_empty()
            );
            assert_eq!(
                partial_catalog
                    .acquisition_receipt_lookup(&request, &release)
                    .unwrap(),
                AcquisitionReceiptLookup::ReceiptMiss,
                "a partial installation cannot certify absence"
            );
        }
        assert!(
            stale_catalog
                .candidates(&query)
                .unwrap()
                .iter()
                .all(|candidate| candidate.manifest_digest() != generated_manifest_digest),
            "ordinary candidates must not contain the stale generated pack"
        );
        let SemanticModelResolutionOutcome::Ready(active) = resolve_active_semantic_models(
            &stale_catalog,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: query.language.clone(),
                    ecosystem: query.ecosystem.clone(),
                    package: query.package.clone(),
                    module: query.module.clone(),
                    toolchain: query.toolchain.clone(),
                    target: query.target.clone(),
                    configuration: query.configuration.clone(),
                    production_input_digest: None,
verified_raw_artifacts: (query.artifact_sha256.clone()).into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
                }],
                controls: Vec::new(),
                limits: Default::default(),
            },
            &CancellationToken::default(),
        ) else {
            panic!("the curated JDK pack must remain activation-ready");
        };
        assert!(
            active
                .shards()
                .iter()
                .all(|shard| shard.manifest.content_sha256 != generated_manifest_digest),
            "activation must not select the stale generated pack"
        );

        let stale_merge = fixture.path().join("stale-merge");
        let error = merge_release_bundles_for_cache_version(
            &stale_merge,
            std::slice::from_ref(&first),
            future_cache_version,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("is not current"), "{error}");
        assert!(
            !stale_merge.exists(),
            "strict merge must reject stale input before creating output"
        );

        let mut incompatible_schema = first_bundle.index.clone();
        incompatible_schema.generated_productions[0].schema_version = u32::MAX;
        fs::write(
            first.join("index.json"),
            json_bytes(&incompatible_schema).unwrap(),
        )
        .unwrap();
        fs::remove_file(first.join("SHA256SUMS")).unwrap();
        write_checksums(&first, &incompatible_schema).unwrap();
        let error = verify_release_bundle_for_cache_version(&first, future_cache_version)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported generated production semantic schema"),
            "{error}"
        );
        fs::write(
            first.join("index.json"),
            json_bytes(&first_bundle.index).unwrap(),
        )
        .unwrap();
        fs::remove_file(first.join("SHA256SUMS")).unwrap();
        write_checksums(&first, &first_bundle.index).unwrap();

        // Compile an actually readable schema-2 pack, rather than changing an
        // index field without updating its bytes. It is trustworthy input but
        // cannot serve as current generated output, even at the same epoch.
        let request = ArtifactProductionRequest {
            path: artifact_path.clone(),
            artifact_kind: ExternalArtifactKind::JdkSourceZip,
            pack_id: generated.pack_id.clone(),
            pack_version: generated.pack_version.clone(),
            ecosystem: generated.ecosystem.clone(),
            compatibility: pinned.compatibility.clone(),
            activation: pinned.activation.clone(),
            provenance: pinned.provenance.clone(),
            license: pinned.license.clone(),
            safety: pinned.safety.clone(),
        };
        let exact =
            read_exact_artifact(&artifact_path, &ArtifactProducerLimits::default()).unwrap();
        let mut authored = produce_pinned_pack(
            &pinned.kind,
            &request,
            &ArtifactProducerLimits::default(),
            &CancellationToken::default(),
            &exact,
        )
        .pack
        .unwrap();
        authored.schema_version = 2;
        authored.producer.name = generated.producer_name.clone();
        authored.producer.version = generated.producer_version.clone();
        // Schema 2 predates positive callable-surface coverage claims. Preserve
        // the validator's rejection for the near miss, then remove those
        // current-schema claims to model a genuine schema-2 pack.
        assert!(
            compile_pack(&authored, &CompilerOptions::default())
                .unwrap_err()
                .iter()
                .any(|diagnostic| diagnostic.code == "schema.callable_surface_version")
        );
        let mut legacy_authored = authored;
        legacy_authored.extraction = None; // Schema 2 predates extraction authority.
        // Reconstruct the schema-2 producer contract explicitly: unlike the
        // schema-8 pinned request above, a legacy native pack requires an
        // engine range. This synthetic downgrade is only used to prove stale
        // generated output remains ineligible under the current cache epoch.
        legacy_authored.compatibility.bifrost = Some(format!("={}", env!("CARGO_PKG_VERSION")));
        let mut downgraded_callable_surfaces = 0;
        for shard in &mut legacy_authored.shards {
            if let AuthoredPayload::DeclarationFacts { types, .. } = &mut shard.payload {
                for fact in types {
                    if fact.callable_surface_complete {
                        downgraded_callable_surfaces += 1;
                    }
                    fact.callable_surface_complete = false;
                    // Schema 2 predates class finality (43).
                    fact.is_final = None;
                }
            }
        }
        assert!(downgraded_callable_surfaces > 0);
        let compiled = compile_pack(&legacy_authored, &CompilerOptions::default()).unwrap();
        let (manifest, semantic_digest, content_digest, shards) =
            write_compiled_assets(&first, &compiled).unwrap();
        let mut old_schema = first_bundle.index.clone();
        let old_generated = &mut old_schema.generated_productions[0];
        old_generated.schema_version = 2;
        old_generated.manifest = manifest;
        old_generated.manifest_semantic_sha256 = semantic_digest;
        old_generated.manifest_content_sha256 = content_digest;
        old_generated.shards = shards;
        old_generated.completeness = compiled.manifest.completeness;
        old_generated.production_digest = GeneratedProductionKey::new(
            old_generated.input_digest.clone(),
            old_generated.producer_name.clone(),
            old_generated.producer_version.clone(),
            2,
        )
        .unwrap()
        .production_digest()
        .to_owned();
        fs::write(first.join("index.json"), json_bytes(&old_schema).unwrap()).unwrap();
        fs::remove_file(first.join("SHA256SUMS")).unwrap();
        write_checksums(&first, &old_schema).unwrap();
        let verified = verify_release_bundle_for_install(&first).unwrap();
        assert_eq!(
            verified.generated_reuse,
            vec![GeneratedProductionReuse::StaleSchema {
                recorded: 2,
                current: generated.schema_version,
            }]
        );
        assert!(
            verify_release_bundle(&first)
                .unwrap_err()
                .to_string()
                .contains("schema version 2 is not current")
        );
        // Installation consumes the checked bytes. Replacing a file after
        // verification cannot change what enters the catalog.
        let curated_manifest = &first_bundle.index.packs[0].manifest.path;
        fs::write(first.join(curated_manifest), b"replaced").unwrap();
        let schema_catalog =
            SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let proof = install_verified_release_bundle(verified, &schema_catalog, None).unwrap();
        assert_eq!(proof.installations.len(), 1);
        assert!(schema_catalog.generated_production(&key).unwrap().is_none());
        assert_eq!(
            schema_catalog
                .inventory_bounded(usize::MAX)
                .unwrap()
                .packs
                .len(),
            1
        );
        // Restore the original index and manifest for the corruption check.
        fs::copy(second.join(curated_manifest), first.join(curated_manifest)).unwrap();
        fs::write(
            first.join("index.json"),
            json_bytes(&first_bundle.index).unwrap(),
        )
        .unwrap();
        fs::remove_file(first.join("SHA256SUMS")).unwrap();
        write_checksums(&first, &first_bundle.index).unwrap();

        fs::OpenOptions::new()
            .append(true)
            .open(first.join(&generated.manifest.path))
            .unwrap()
            .write_all(b"tampered")
            .unwrap();
        fs::remove_file(first.join("SHA256SUMS")).unwrap();
        write_checksums(&first, &first_bundle.index).unwrap();
        // A stale production is not decoded (#3364), and the rewrite above made
        // the tampered bytes self-consistent with SHA256SUMS, so a future-epoch
        // verification accepts the bundle and reports the entry stale: release
        // integrity is the checksum pass, and this build installs nothing from
        // the entry. At the current epoch the production is eligible, its bytes
        // are decoded, and the index's declared digest catches the replacement.
        let verified =
            verify_release_bundle_for_cache_version(&first, future_cache_version).unwrap();
        assert_eq!(
            verified.generated_reuse,
            vec![GeneratedProductionReuse::StaleCache {
                recorded: GENERATED_PRODUCTION_CACHE_VERSION,
                current: future_cache_version,
            }]
        );
        let error =
            verify_release_bundle_for_cache_version(&first, GENERATED_PRODUCTION_CACHE_VERSION)
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("does not match its declared digest and size"),
            "{error}"
        );
    }

    #[test]
    fn release_index_read_is_bounded_before_json_decode() {
        assert_eq!(
            read_bounded_release_index(&b"1234"[..], 4).unwrap(),
            b"1234"
        );
        let error = read_bounded_release_index(&b"12345"[..], 4).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("size limit"));
        assert!(read_bounded_release_index(&b""[..], u64::MAX).is_err());
    }

    #[test]
    fn generated_release_accounting_requires_schema_48_producer_receipt() {
        let (_directory, root) = index_only_bundle(47, GENERATED_PRODUCTION_CACHE_VERSION);
        let mut index: ReleaseBundleIndex =
            serde_json::from_slice(&fs::read(root.join("index.json")).unwrap()).unwrap();
        let generated = &mut index.generated_productions[0];
        generated.rejects.push(ReleaseReject {
            severity: ReleaseRejectSeverity::Warning,
            code: "fixture.warning".to_owned(),
            location: None,
            source_entry: None,
            declaration: Some("display.only".to_owned()),
            message: "warning".to_owned(),
        });
        let old = generated_extraction_accounting(generated);
        assert_eq!(old.gaps[0].declaration, "display.only");
        assert!(old.warning_only_and_fully_accounted());
        let old_bytes = serde_json::to_vec(generated).unwrap();
        assert!(!String::from_utf8_lossy(&old_bytes).contains("loss_report"));
        let old_round_trip: ReleaseGeneratedProduction =
            serde_json::from_slice(&old_bytes).unwrap();
        assert_eq!(generated_extraction_accounting(&old_round_trip), old);

        generated.schema_version = 48;
        generated.language = "python".to_owned();
        assert_eq!(generated_extraction_accounting(generated), old);
        generated.language = "java".to_owned();
        let missing = generated_extraction_accounting(generated);
        assert!(missing.gaps.is_empty());
        assert!(!missing.warning_only_and_fully_accounted());
        generated.loss_report = Some(brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLossReport {
            exhaustive: true,
            losses: vec![brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss::VerifiedDeclaration {
                key: brokk_bifrost_analysis::analyzer::semantic_model::producer::VerifiedDeclarationLossKey::new("verified.key".to_owned()),
                reason: "producer evidence".to_owned(),
            }],
        });
        let bytes = serde_json::to_vec(generated).unwrap();
        let round_trip: ReleaseGeneratedProduction = serde_json::from_slice(&bytes).unwrap();
        let actual = generated_extraction_accounting(&round_trip);
        assert!(actual.warning_only_and_fully_accounted());
        assert_eq!(actual.gaps[0].declaration, "verified.key");
        generated.suppressed_rejects = 1;
        assert_eq!(generated_extraction_accounting(generated), actual);
        generated.language = "python".to_owned();
        assert!(!generated_extraction_accounting(generated).warning_only_and_fully_accounted());
        generated.suppressed_rejects = 0;
        assert_eq!(generated_extraction_accounting(generated), actual);
    }

    #[test]
    fn public_java_binary_release_preserves_default_producer_receipt() {
        use brokk_bifrost_jvm_analysis::analyzer::jvm::external::{
            TestClassAccess, TestClassFile, TestClassMethod, test_class_file_bytes_with_access,
        };

        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("public.jar");
        let mut jar = zip::ZipWriter::new(File::create(&artifact).unwrap());
        jar.start_file(
            "ServiceInterface.class",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        let interface = TestClassFile {
            internal_name: "ServiceInterface",
            super_internal_name: "java/lang/Object",
            methods: &[TestClassMethod {
                name: "processData",
                descriptor: "(Ljava/lang/String;)V",
                is_static: false,
            }],
            private_nested: false,
        };
        jar.write_all(&test_class_file_bytes_with_access(
            &interface,
            TestClassAccess {
                class: 0x0601,      // public abstract interface
                methods: &[0x0401], // public abstract method
                interfaces: &[],
            },
        ))
        .unwrap();
        jar.finish().unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (sha256, _) = sha256_file(&artifact).unwrap();
        let pinned = pinned_spec(
            "fixture.public-java",
            "1.0.0",
            "maven",
            PinnedPackKind::JavaClassJar,
            PinnedArtifact {
                file_name: "public.jar".into(),
                sha256,
                url: Some("https://example.invalid/public.jar".into()),
                container: None,
            },
            "java",
            "fixture:public",
            vec![PinnedLookupQuery::Type {
                name: "ServiceInterface".into(),
            }],
        );
        let spec_path = fixture.path().join("public.json");
        fs::write(&spec_path, json_bytes(&pinned).unwrap()).unwrap();
        let local = JvmDependencyPackAdapter::read_jar_declarations(&artifact).unwrap();
        assert!(
            local.loss_report.exhaustive,
            "public binary producer must establish closure"
        );
        assert!(local.loss_report.losses.is_empty());
        assert!(local.diagnostics.is_empty());
        assert_eq!(local.suppressed_diagnostics.total(), 0);
        assert_eq!(local.completeness, Completeness::Complete);
        let authored = local.pack.as_ref().unwrap();
        assert_eq!(authored.schema_version, 48);
        // The offline dependency request has an unconstrained `jvm` selector;
        // declare it on the validation copy so schema lowering can inspect the
        // records without changing the default production or its receipt.
        let mut validation_pack = authored.clone();
        validation_pack
            .compatibility
            .toolchains
            .push(VersionConstraint {
                name: "jvm".to_owned(),
                requirement: "*".to_owned(),
            });
        assert!(
            lowest_schema_version(&validation_pack, &CompilerOptions::default()).unwrap() < 48,
            "fixture must not require schema 48 from hidden hierarchy records"
        );
        let expected =
            brokk_bifrost_analysis::analyzer::semantic_model::dependency::loss_report_accounting(
                &local.loss_report,
                u64::try_from(
                    local
                        .diagnostics
                        .iter()
                        .filter(|d| d.severity == ProducerDiagnosticSeverity::Error)
                        .count(),
                )
                .unwrap(),
                u64::try_from(local.suppressed_diagnostics.total()).unwrap(),
                local.completeness,
            );
        let root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &root,
            &[BundleInput {
                spec_path,
                artifact_path: artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let pack = &bundle.index.packs[0];
        let manifest = read_compiled_manifest(&root, &pack.pack_id, &pack.manifest)
            .unwrap()
            .0;
        assert_eq!(manifest.schema_version, 48);
        assert_eq!(pack.loss_report.as_ref(), Some(&local.loss_report));
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle(&root, &catalog).unwrap();
        assert_eq!(installed.len(), 1);
        let observed = catalog
            .extraction_accounting(&installed[0].manifest_digest)
            .unwrap()
            .unwrap();
        assert_eq!(observed, expected);
        assert_eq!(
            observed.warning_only_and_fully_accounted(),
            local.loss_report.exhaustive,
            "release must retain the default producer's closure decision"
        );
    }

    #[test]
    fn jdk_release_reuses_runtime_production_across_diagnostic_display_limits() {
        use brokk_bifrost_analysis::analyzer::semantic_model::dependency::{
            DependencyPackPreparationStatus, generated_loss_accounting,
            prepare_dependency_semantic_packs,
        };
        let fixture = tempdir().unwrap();
        let version = "21.0.8";
        let (input, _) = jdk_generated_bundle_input(fixture.path(), version, ">=21.0.0, <22.0.0");
        let mut source = String::from("package java.lang; public class Api {");
        for index in 0..300 {
            source.push_str(&format!(
                " public Missing broken{index}() {{ return null; }}"
            ));
        }
        source.push('}');
        write_zip(
            &input.artifact_path,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                ("java.base/java/lang/Api.java", &source),
            ],
        );
        let mut spec: PinnedPackSpec =
            serde_json::from_slice(&fs::read(&input.spec_path).unwrap()).unwrap();
        spec.artifact.sha256 = sha256_file(&input.artifact_path).unwrap().0;
        fs::write(&input.spec_path, json_bytes(&spec).unwrap()).unwrap();
        let dependency = JvmDependencyPackAdapter::jdk_source_dependency(
            JdkVersion::parse(version).unwrap(),
            input.artifact_path.clone(),
        );
        let artifact =
            read_exact_artifact(&input.artifact_path, &ArtifactProducerLimits::default()).unwrap();
        let exact = ExactDependencyArtifact::from_exact(
            DependencyArtifactRole::Sources,
            ExternalArtifactKind::JdkSourceZip,
            None,
            artifact,
        );
        let runtime_limits = DependencyPackLimits::default();
        let release_limits = DependencyPackLimits {
            max_diagnostics: MAX_SOURCE_SET_FILES,
            producer: ArtifactProducerLimits {
                max_diagnostics: MAX_SOURCE_SET_FILES,
                ..ArtifactProducerLimits::default()
            },
            ..DependencyPackLimits::default()
        };
        let low = compile_exact_dependency_production(
            &JvmDependencyPackAdapter,
            &dependency,
            std::slice::from_ref(&exact),
            &runtime_limits,
            None,
        )
        .unwrap();
        let high = compile_exact_dependency_production(
            &JvmDependencyPackAdapter,
            &dependency,
            std::slice::from_ref(&exact),
            &release_limits,
            None,
        )
        .unwrap();
        assert!(
            low.suppressed_diagnostics.total() > 0,
            "fixture must exceed the runtime display cap"
        );
        assert_eq!(high.suppressed_diagnostics.total(), 0);
        assert!(low.loss_report.exhaustive, "{:?}", low.loss_report);
        assert!(low.loss_report.losses.len() > runtime_limits.producer.max_diagnostics);
        assert_eq!(low.loss_report, high.loss_report);
        assert_eq!(low.completeness, high.completeness);
        assert_eq!(low.key, high.key);
        assert_eq!(low.compiled.manifest_bytes, high.compiled.manifest_bytes);
        assert_eq!(low.compiled.shards, high.compiled.shards);
        assert_eq!(
            generated_loss_accounting(&low),
            generated_loss_accounting(&high)
        );

        let root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &root,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(bundle.rejects.packs[0].suppressed_rejects, 0);
        assert!(bundle.rejects.packs[0].rejects.len() > runtime_limits.producer.max_diagnostics);
        assert_eq!(
            bundle.index.packs[0].loss_report.as_ref(),
            Some(&high.loss_report)
        );
        let generated = &bundle.index.generated_productions[0];
        assert_eq!(generated.production_digest, low.key.production_digest());
        assert_eq!(generated.loss_report.as_ref(), Some(&low.loss_report));
        let verified = verify_release_bundle_for_install(&root).unwrap();
        let from_release = verified.generated_packs[0].as_ref().unwrap();
        assert_eq!(from_release.manifest_bytes, low.compiled.manifest_bytes);
        assert_eq!(from_release.shards, low.compiled.shards);
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        install_release_bundle(&root, &catalog).unwrap();
        let prepared = prepare_dependency_semantic_packs(
            &catalog,
            &JvmDependencyPackAdapter,
            std::slice::from_ref(&dependency),
            &runtime_limits,
            None,
        );
        assert!(prepared.failures.is_empty(), "{prepared:#?}");
        assert_eq!(prepared.packs.len(), 1, "{prepared:#?}");
        assert_eq!(
            prepared.packs[0].status,
            DependencyPackPreparationStatus::Reused
        );
        assert_eq!(
            catalog
                .extraction_accounting(&prepared.packs[0].production.manifest_digest)
                .unwrap(),
            Some(generated_loss_accounting(&low))
        );

        // Retained errors must be rejected even when the ledger is exhaustive.
        let mut displayed = bundle.clone();
        displayed.rejects.packs[0].rejects[0].severity = ReleaseRejectSeverity::Error;
        displayed.rejects.packs[0].suppressed_rejects = 1;
        displayed.index.generated_productions[0].rejects[0].severity = ReleaseRejectSeverity::Error;
        displayed.index.generated_productions[0].suppressed_rejects = 1;
        fs::write(
            root.join("rejects.json"),
            json_bytes(&displayed.rejects).unwrap(),
        )
        .unwrap();
        rewrite_test_bundle_headers(&root, &displayed.index);
        assert!(verify_release_bundle_for_install(&root).is_err());
        displayed.rejects.packs[0].rejects[0].severity = ReleaseRejectSeverity::Warning;
        fs::write(
            root.join("rejects.json"),
            json_bytes(&displayed.rejects).unwrap(),
        )
        .unwrap();
        rewrite_test_bundle_headers(&root, &displayed.index);
        assert!(verify_release_bundle_for_install(&root).is_err());
        displayed.index.generated_productions[0].rejects[0].severity =
            ReleaseRejectSeverity::Warning;
        fs::write(
            root.join("rejects.json"),
            json_bytes(&displayed.rejects).unwrap(),
        )
        .unwrap();
        rewrite_test_bundle_headers(&root, &displayed.index);
        assert!(verify_release_bundle_for_install(&root).is_ok());
        let displayed_catalog =
            SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let displayed_installs = install_release_bundle(&root, &displayed_catalog).unwrap();
        let generated_install = displayed_installs
            .iter()
            .find(|item| item.generated_production_digest.is_some())
            .unwrap();
        assert_eq!(
            displayed_catalog
                .extraction_accounting(&generated_install.manifest_digest)
                .unwrap(),
            Some(generated_loss_accounting(&low))
        );
        let report = displayed.index.packs[0].loss_report.as_mut().unwrap();
        report.exhaustive = false;
        report.losses.push(
            brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss::Unscoped,
        );
        rewrite_test_bundle_headers(&root, &displayed.index);
        let error = verify_release_bundle_for_install(&root).unwrap_err();
        assert!(
            error.to_string().contains("not activation-ready"),
            "{error}"
        );
    }

    #[test]
    fn real_jdk_errors_stay_open_across_display_limits_and_release_refuses() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        write_zip(
            &input.artifact_path,
            &[
                ("java.base/module-info.java", "not a module"),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
            ],
        );
        let mut spec: PinnedPackSpec =
            serde_json::from_slice(&fs::read(&input.spec_path).unwrap()).unwrap();
        spec.artifact.sha256 = sha256_file(&input.artifact_path).unwrap().0;
        fs::write(&input.spec_path, json_bytes(&spec).unwrap()).unwrap();
        let request = ArtifactProductionRequest {
            path: input.artifact_path.clone(),
            artifact_kind: ExternalArtifactKind::JdkSourceZip,
            pack_id: spec.pack_id.clone(),
            pack_version: spec.pack_version.clone(),
            ecosystem: spec.ecosystem.clone(),
            compatibility: spec.compatibility.clone(),
            activation: spec.activation.clone(),
            provenance: spec.provenance.clone(),
            license: spec.license.clone(),
            safety: spec.safety.clone(),
        };
        // A deliberately zero display cap exercises suppression with one real
        // module-descriptor error; release qualification retains that error.
        let low_limits = ArtifactProducerLimits {
            max_diagnostics: 0,
            ..ArtifactProducerLimits::default()
        };
        let high_limits = ArtifactProducerLimits {
            max_diagnostics: MAX_SOURCE_SET_FILES,
            ..low_limits
        };
        let artifact = read_exact_artifact(&input.artifact_path, &low_limits).unwrap();
        let cancellation = CancellationToken::default();
        let low = produce_pinned_pack(&spec.kind, &request, &low_limits, &cancellation, &artifact);
        let high =
            produce_pinned_pack(&spec.kind, &request, &high_limits, &cancellation, &artifact);
        assert!(low.pack.is_none() && high.pack.is_none());
        assert!(low.diagnostics.is_empty());
        assert!(low.suppressed_diagnostics.errors > 0);
        assert!(high.diagnostics.iter().any(|d| {
            d.severity == ProducerDiagnosticSeverity::Error && d.code == "jdk.module_info.parse"
        }));
        assert_eq!(high.suppressed_diagnostics.total(), 0);
        assert!(high.diagnostics.len() > low_limits.max_diagnostics);
        assert!(!low.loss_report.exhaustive);
        assert_eq!(low.loss_report, high.loss_report);
        let low_receipt = brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(&low.loss_report, low.completeness);
        let high_receipt = brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(&high.loss_report, high.completeness);
        assert_eq!(low_receipt, high_receipt);
        assert!(!low_receipt.warning_only_and_fully_accounted());
        let error = generate_release_bundle(
            &fixture.path().join("bundle"),
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("pack production failed"),
            "{error}"
        );
    }

    #[test]
    fn curated_and_generated_jdk_receipts_never_trust_diagnostic_labels() {
        use brokk_bifrost_analysis::analyzer::semantic_model::producer::{
            ProductionLoss, ProductionLossReport,
        };
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        let root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &root,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let mut pack = bundle.index.packs[0].clone();
        let mut manifest = read_compiled_manifest(&root, &pack.pack_id, &pack.manifest)
            .unwrap()
            .0;
        assert!(manifest.extraction.is_some());
        manifest.schema_version = 48;
        let mut rejects = bundle.rejects.packs[0].clone();
        rejects.rejects = vec![ReleaseReject {
            severity: ReleaseRejectSeverity::Warning,
            code: "fixture".to_owned(),
            location: None,
            source_entry: None,
            declaration: Some("mislabel".to_owned()),
            message: "diagnostic".to_owned(),
        }];
        rejects.suppressed_rejects = 0;
        let report = ProductionLossReport {
            exhaustive: true,
            losses: vec![ProductionLoss::Unscoped],
        };
        pack.loss_report = Some(report.clone());
        let unscoped = curated_extraction_accounting(&pack, &rejects, &manifest);
        assert!(unscoped.gaps.is_empty());
        assert!(!unscoped.warning_only_and_fully_accounted());
        pack.loss_report = None;
        assert!(
            !curated_extraction_accounting(&pack, &rejects, &manifest)
                .warning_only_and_fully_accounted()
        );
        manifest.schema_version = 47;
        assert_eq!(
            curated_extraction_accounting(&pack, &rejects, &manifest).gaps[0].declaration,
            "mislabel"
        );
        manifest.schema_version = 48;
        manifest.extraction = None;
        assert_eq!(
            curated_extraction_accounting(&pack, &rejects, &manifest).gaps[0].declaration,
            "mislabel"
        );
        let mut generated = bundle.index.generated_productions[0].clone();
        generated.rejects = rejects.rejects;
        generated.loss_report = Some(report);
        assert!(!generated_extraction_accounting(&generated).warning_only_and_fully_accounted());
        generated.loss_report = None;
        assert!(!generated_extraction_accounting(&generated).warning_only_and_fully_accounted());
    }

    #[test]
    #[hardwon(
        "#17104: release verification skipped partial accounting for packs with non-structured or missing receipts"
    )]
    fn partial_jdk_release_without_receipt_is_not_activation_ready() {
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        write_zip(
            &input.artifact_path,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object {}",
                ),
                (
                    "java.base/java/lang/Api.java",
                    "package java.lang; public class Api { public Missing broken() { return null; } }",
                ),
            ],
        );
        let mut spec: PinnedPackSpec =
            serde_json::from_slice(&fs::read(&input.spec_path).unwrap()).unwrap();
        spec.artifact.sha256 = sha256_file(&input.artifact_path).unwrap().0;
        fs::write(&input.spec_path, json_bytes(&spec).unwrap()).unwrap();
        let root = fixture.path().join("bundle");
        let mut bundle = generate_release_bundle(
            &root,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(bundle.index.packs[0].completeness, Completeness::Partial);
        assert!(bundle.index.packs[0].loss_report.is_some());
        assert!(!bundle.rejects.packs[0].rejects.is_empty());
        assert!(
            extraction_accounting(
                &bundle.rejects.packs[0].rejects,
                bundle.rejects.packs[0].suppressed_rejects,
            )
            .warning_only_and_fully_accounted(),
            "the old verifier would have accepted the display diagnostics"
        );
        assert!(verify_release_bundle(&root).is_ok());

        bundle.index.packs[0].loss_report = None;
        rewrite_test_bundle_headers(&root, &bundle.index);
        let error = verify_release_bundle(&root).unwrap_err().to_string();
        assert!(error.contains("not activation-ready"), "{error}");
    }

    #[test]
    fn jdk_release_installs_separate_producer_receipts_without_trusting_labels() {
        use brokk_bifrost_analysis::analyzer::semantic_model::producer::{
            ProductionLoss, ProductionLossReport,
        };
        let fixture = tempdir().unwrap();
        let (input, _) = jdk_generated_bundle_input(fixture.path(), "21.0.8", ">=21.0.0, <22.0.0");
        crate::zip_test_support::write_zip_unwrap(
            &input.artifact_path,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object extends impl.Hidden {}",
                ),
                (
                    "java.base/impl/Hidden.java",
                    "package impl; public class Hidden { public int method() { return 1; } }",
                ),
            ],
            zip::write::SimpleFileOptions::default(),
        );
        let mut spec: PinnedPackSpec =
            serde_json::from_slice(&fs::read(&input.spec_path).unwrap()).unwrap();
        spec.artifact.sha256 = sha256_file(&input.artifact_path).unwrap().0;
        fs::write(&input.spec_path, json_bytes(&spec).unwrap()).unwrap();
        let root = fixture.path().join("bundle");
        let mut bundle = generate_release_bundle(
            &root,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let curated_manifest = read_compiled_manifest(
            &root,
            &bundle.index.packs[0].pack_id,
            &bundle.index.packs[0].manifest,
        )
        .unwrap()
        .0;
        assert_eq!(curated_manifest.schema_version, 48);
        assert!(bundle.index.packs[0].loss_report.is_some());
        assert!(bundle.index.generated_productions[0].loss_report.is_some());
        // #20684: Complete packs must pass the same audit; retain an audited
        // positive control before replacing the two producer receipts.
        let audited_catalog =
            SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle(&root, &audited_catalog).unwrap();
        assert_eq!(installed.len(), 2);
        let warning = ReleaseReject {
            severity: ReleaseRejectSeverity::Warning,
            code: "fixture".into(),
            location: None,
            source_entry: None,
            declaration: Some("mislabel".into()),
            message: "display".into(),
        };
        bundle.rejects.packs[0].rejects = vec![warning.clone()];
        bundle.index.generated_productions[0].rejects = vec![warning];
        let unscoped = ProductionLossReport {
            exhaustive: true,
            losses: vec![ProductionLoss::Unscoped],
        };
        for missing in [false, true] {
            bundle.index.packs[0].loss_report = (!missing).then(|| unscoped.clone());
            bundle.index.generated_productions[0].loss_report =
                (!missing).then(|| unscoped.clone());
            fs::write(
                root.join("rejects.json"),
                json_bytes(&bundle.rejects).unwrap(),
            )
            .unwrap();
            rewrite_test_bundle_headers(&root, &bundle.index);
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            assert!(install_release_bundle(&root, &catalog).is_err());
            let default_report = ProductionLossReport::default();
            for report in [
                bundle.index.packs[0].loss_report.as_ref(),
                bundle.index.generated_productions[0].loss_report.as_ref(),
            ] {
                let accounting = brokk_bifrost_analysis::analyzer::semantic_model::dependency::structured_loss_report_accounting(
                    report.unwrap_or(&default_report), Completeness::Complete,
                );
                assert!(accounting.gaps.is_empty());
                assert!(!accounting.warning_only_and_fully_accounted());
            }
        }
    }

    /// A bundle directory holding nothing but `index.json`. An incompatible
    /// generated production must be reported from the index alone; before the
    /// currency gate ran beside the index-level checks, this same input failed
    /// on the missing `SHA256SUMS` instead of naming the recorded version
    /// (#3364).
    fn index_only_bundle(schema_version: u32, cache_version: u32) -> (tempfile::TempDir, PathBuf) {
        let directory = tempdir().unwrap();
        let index = ReleaseBundleIndex {
            schema_version: RELEASE_BUNDLE_SCHEMA_VERSION,
            generator: current_release_generator(),
            packs: Vec::new(),
            generated_productions: vec![ReleaseGeneratedProduction {
                source_pack_id: "bifrost.jdk".to_owned(),
                source_pack_version: "21.0.8".to_owned(),
                artifact_sha256: "a".repeat(64),
                input_slots: None,
                input_digest: "b".repeat(64),
                producer_name: "fixture-producer".to_owned(),
                producer_version: "1.0.0".to_owned(),
                schema_version,
                cache_version,
                production_digest: "c".repeat(64),
                pack_id: "bifrost.jdk.generated".to_owned(),
                pack_version: "21.0.8".to_owned(),
                language: "java".to_owned(),
                ecosystem: "jdk".to_owned(),
                manifest: ReleaseAsset {
                    path: "manifests/fixture.json".to_owned(),
                    sha256: "d".repeat(64),
                    bytes: 1,
                },
                manifest_semantic_sha256: "e".repeat(64),
                manifest_content_sha256: "f".repeat(64),
                completeness: Completeness::Complete,
                shards: Vec::new(),
                rejects: Vec::new(),
                suppressed_rejects: 0,
                loss_report: None,
            }],
        };
        let root = directory.path().join("bifrost-semantic-packs");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("index.json"), json_bytes(&index).unwrap()).unwrap();
        (directory, root)
    }

    #[test]
    #[hardwon("#3364: incompatible generated schemas must fail before any release asset is read")]
    fn an_undecodable_generated_schema_is_reported_before_any_asset_is_read() {
        let (_guard, root) = index_only_bundle(u32::MAX, GENERATED_PRODUCTION_CACHE_VERSION);
        let error = verify_release_bundle_for_install(&root)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported generated production semantic schema"),
            "{error}"
        );
    }

    #[test]
    #[hardwon("#3364: stale generated productions must be rejected before asset reads")]
    fn a_stale_generated_production_is_reported_before_any_asset_is_read() {
        let (_guard, root) = index_only_bundle(
            JvmDependencyPackAdapter.production_schema_version(),
            GENERATED_PRODUCTION_CACHE_VERSION - 1,
        );
        let error = verify_release_bundle(&root).unwrap_err().to_string();
        assert!(
            error.contains("generated production cache version")
                && error.contains("is not current"),
            "{error}"
        );
    }

    /// A stale generated production is classified from the index and never
    /// decoded: its bytes keep their checksum coverage, but the manifest and
    /// shard decode leaves the acquisition path (#3364). Before the
    /// index-level currency gate, the same bundle paid that decode and then
    /// failed the manifest cross-check.
    #[test]
    #[hardwon("#3364: verification must not decode stale generated artifacts")]
    fn a_stale_generated_production_is_not_decoded_during_verification() {
        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("src.zip");
        write_zip(
            &artifact,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object { public int hashCode() { return 0; } }",
                ),
            ],
        );
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let version = "21.0.8";
        let activation = ActivationSelector {
            production_input_digest: None,
            package: None,
            module: None,
            toolchain: Some(NameSelector {
                name: "jdk".to_owned(),
                version: Some(format!("={version}")),
            }),
            targets: vec!["jvm".to_owned()],
            configurations: Vec::new(),
            artifact_sha256: None,
        };
        let pinned = PinnedPackSpec {
            schema_version: PACK_SPEC_SCHEMA_VERSION,
            pack_id: "bifrost.jdk".to_owned(),
            pack_version: version.to_owned(),
            ecosystem: "jdk".to_owned(),
            kind: PinnedPackKind::JdkSourceZip {
                layout: PinnedJdkSourceLayout::ModulePrefixed,
            },
            artifact: PinnedArtifact {
                file_name: "src.zip".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/src.zip".to_owned()),
                container: None,
            },
            compatibility: Compatibility {
                bifrost: None,
                toolchains: vec![VersionConstraint {
                    name: "jdk".to_owned(),
                    requirement: format!("={version}"),
                }],
            },
            activation: vec![activation.clone()],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "fixture".to_owned(),
                revision: Some("fixture-v1".to_owned()),
            },
            license: "GPL-2.0-only WITH Classpath-exception-2.0".to_owned(),
            safety: Safety {
                generated_code_only: false,
                review_required: false,
            },
            notices: vec!["NOTICE.txt".to_owned()],
            measurement_activation: ActivationSelector {
                production_input_digest: None,
                module: Some(NameSelector {
                    name: "java.base".to_owned(),
                    version: None,
                }),
                ..activation
            },
            measurement_queries: vec![PinnedLookupQuery::Type {
                name: "java.lang.Object".to_owned(),
            }],
        };
        let spec = fixture.path().join("temurin-jdk.json");
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &root,
            &[BundleInput {
                spec_path: spec,
                artifact_path: artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let original = &bundle.index.generated_productions[0];
        let current_key = GeneratedProductionKey::new(
            original.input_digest.clone(),
            original.producer_name.clone(),
            original.producer_version.clone(),
            original.schema_version,
        )
        .unwrap();
        let stale_schema = *SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS
            .iter()
            .filter(|schema| **schema < original.schema_version)
            .max()
            .expect("a supported schema version must precede the current one");

        // Move only the index to the stale schema, digest consistent, bytes
        // unchanged: the compiled pack still records the current schema.
        let mut stale = bundle.index.clone();
        let entry = &mut stale.generated_productions[0];
        entry.schema_version = stale_schema;
        entry.production_digest = GeneratedProductionKey::new(
            entry.input_digest.clone(),
            entry.producer_name.clone(),
            entry.producer_version.clone(),
            stale_schema,
        )
        .unwrap()
        .production_digest()
        .to_owned();
        fs::write(root.join("index.json"), json_bytes(&stale).unwrap()).unwrap();
        fs::remove_file(root.join("SHA256SUMS")).unwrap();
        write_checksums(&root, &stale).unwrap();

        let verified = verify_release_bundle_for_install(&root).unwrap();
        assert_eq!(
            verified.generated_reuse,
            vec![GeneratedProductionReuse::StaleSchema {
                recorded: stale_schema,
                current: original.schema_version,
            }]
        );
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let proof = install_verified_release_bundle(verified, &catalog, None).unwrap();
        assert_eq!(
            proof.installations.len(),
            1,
            "only the curated pack installs from a stale generated bundle"
        );
        assert!(
            catalog
                .generated_production(&current_key)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            catalog.inventory_bounded(usize::MAX).unwrap().packs.len(),
            1
        );
        let dependency = JvmDependencyPackAdapter::jdk_source_dependency(
            JdkVersion::parse(version).unwrap(),
            fixture.path().join("src.zip"),
        );
        let prepared =
            brokk_bifrost_analysis::analyzer::semantic_model::prepare_dependency_semantic_packs(
                &catalog,
                &JvmDependencyPackAdapter,
                &[dependency],
                &DependencyPackLimits::default(),
                None,
            );
        assert!(prepared.complete, "{prepared:#?}");
        assert_eq!(prepared.packs.len(), 1, "{prepared:#?}");
        assert_eq!(prepared.packs[0].status,
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackPreparationStatus::Generated);
        assert_eq!(
            prepared.packs[0].production.key.schema_version(),
            original.schema_version
        );
    }

    #[test]
    #[hardwon(
        "#2756+#2761+243a9c9ad553: rejected source entries must remain fully accounted before a curated pack activates"
    )]
    fn partial_curated_pack_with_an_unnamed_reject_fails_the_activability_gate() {
        // A warning that the JDK source producer cannot attach an accountable
        // declaration or source-entry identity
        // to (an archive entry that is skipped for being oversized, not for
        // naming a specific type) is a real, non-error reject with no gap.
        // That is exactly the shape #2756 shipped silently: completeness is
        // Partial, nothing is an error-grade reject, but the accounting is
        // not fully named. This must fail the bundle build, not just log a
        // reject count. 8 MiB + 1 matches the JVM producer's fixed
        // per-source-file bound (`MAX_SOURCE_ENTRY_BYTES` in
        // crates/bifrost-analysis/src/analyzer/jvm/java_artifact.rs).
        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("src.zip");
        let oversized_source = " ".repeat(8 * 1024 * 1024 + 1);
        write_zip(
            &artifact,
            &[
                (
                    "java.base/module-info.java",
                    "module java.base { exports java.lang; }",
                ),
                (
                    "java.base/java/lang/Object.java",
                    "package java.lang; public class Object { public int hashCode() { return 0; } }",
                ),
                ("java.base/java/lang/Oversized.java", &oversized_source),
            ],
        );
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let version = "21.0.9";
        let activation = ActivationSelector {
            production_input_digest: None,
            package: None,
            module: None,
            toolchain: Some(NameSelector {
                name: "jdk".to_owned(),
                version: Some(format!("={version}")),
            }),
            targets: vec!["jvm".to_owned()],
            configurations: Vec::new(),
            artifact_sha256: None,
        };
        let spec = fixture.path().join("temurin-jdk.json");
        let pinned = PinnedPackSpec {
            schema_version: PACK_SPEC_SCHEMA_VERSION,
            pack_id: "bifrost.jdk".to_owned(),
            pack_version: version.to_owned(),
            ecosystem: "jdk".to_owned(),
            kind: PinnedPackKind::JdkSourceZip {
                layout: PinnedJdkSourceLayout::ModulePrefixed,
            },
            artifact: PinnedArtifact {
                file_name: "src.zip".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/src.zip".to_owned()),
                container: None,
            },
            compatibility: Compatibility {
                bifrost: None,
                toolchains: vec![VersionConstraint {
                    name: "jdk".to_owned(),
                    requirement: format!("={version}"),
                }],
            },
            activation: vec![activation.clone()],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "fixture".to_owned(),
                revision: Some("fixture-v1".to_owned()),
            },
            license: "GPL-2.0-only WITH Classpath-exception-2.0".to_owned(),
            safety: Safety {
                generated_code_only: false,
                review_required: false,
            },
            notices: vec!["NOTICE.txt".to_owned()],
            measurement_activation: ActivationSelector {
                production_input_digest: None,
                module: Some(NameSelector {
                    name: "java.base".to_owned(),
                    version: None,
                }),
                ..activation
            },
            measurement_queries: vec![PinnedLookupQuery::Type {
                name: "java.lang.Object".to_owned(),
            }],
        };
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: artifact,
        };
        // Inspect the actual curated attempt independently: the full bundle
        // also generates a JDK dependency production, which may fail first.
        let curated_root = fixture.path().join("curated");
        fs::create_dir_all(&curated_root).unwrap();
        let (curated, _, rejects) = generate_one(
            &curated_root,
            &input,
            &pinned,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let manifest = read_compiled_manifest(&curated_root, &curated.pack_id, &curated.manifest)
            .unwrap()
            .0;
        assert_eq!(manifest.schema_version, 48);
        assert_eq!(curated.completeness, Completeness::Partial);
        assert!(!rejects.rejects.is_empty());
        assert_eq!(rejects.suppressed_rejects, 0);
        let report = curated.loss_report.as_ref().expect("JDK producer receipt");
        assert!(!report.exhaustive);
        assert!(report.losses.iter().any(|loss| matches!(
            loss,
            brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss::Unscoped
        )));
        let accounting = curated_extraction_accounting(&curated, &rejects, &manifest);
        assert!(!accounting.warning_only_and_fully_accounted());
        assert!(accounting.gaps.is_empty());
        assert!(accounting.source_entries.is_empty());

        let output = fixture.path().join("bundle");
        let error = generate_release_bundle(
            &output,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .expect_err("an unaccounted partial JDK production must fail the bundle gate");
        let message = error.to_string();
        assert!(message.contains("not activation-ready"), "{message}");
        assert!(
            message.contains("suppressed_reject_count=0")
                && message.contains("declaration_gaps=0")
                && message.contains("source_entries=0"),
            "{message}"
        );
    }

    #[test]
    fn release_bundle_is_deterministic_and_verifiable() {
        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("scala-library-sources.jar");
        write_zip(
            &artifact,
            &[(
                "scala/Core.scala",
                "package scala\ntrait Any\nobject Predef { def identity[A](value: A): A = value }\n",
            )],
        );
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let spec = fixture.path().join("scala.json");
        let pinned = pinned_spec(
            "scala-library-fixture",
            "2.13.16",
            "maven",
            PinnedPackKind::ScalaSourceJar,
            PinnedArtifact {
                file_name: "scala-library-sources.jar".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/scala-library-sources.jar".to_owned()),
                container: None,
            },
            "scala",
            "org.scala-lang:scala-library",
            vec![PinnedLookupQuery::Type {
                name: "scala.Any".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: artifact,
        };
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        assert_eq!(first_bundle.rejects.packs.len(), 1);
        assert!(first_bundle.rejects.packs[0].rejects.is_empty());
        assert_eq!(first_bundle.rejects.packs[0].suppressed_rejects, 0);
        assert_installed_bundle_resolves_type(
            &first,
            package_activation_request(
                "scala",
                "maven",
                "org.scala-lang:scala-library",
                "scala",
                "2.13.16",
                Some("jvm"),
                Some(first_bundle.index.packs[0].artifact.sha256.clone()),
            ),
            "scala.Any",
        );
        fs::write(first.join("SHA256SUMS"), "invalid\n").unwrap();
        assert!(verify_release_bundle(&first).is_err());
    }

    /// A pack release must outlive the engine that generated it. Install
    /// admits a bundle by its index format and each pack's schema version;
    /// only publication (`verify`, generation and merge) requires this build's
    /// generator.
    #[test]
    #[hardwon("#6251: a bundle from one engine's generator was rejected by every other engine")]
    fn bundle_from_another_generator_installs_but_is_not_published() {
        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("scala-library-sources.jar");
        write_zip(
            &artifact,
            &[(
                "scala/Core.scala",
                "package scala\ntrait Any\nobject Predef { def identity[A](value: A): A = value }\n",
            )],
        );
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let spec = fixture.path().join("scala.json");
        let pinned = pinned_spec(
            "scala-library-fixture",
            "2.13.16",
            "maven",
            PinnedPackKind::ScalaSourceJar,
            PinnedArtifact {
                file_name: "scala-library-sources.jar".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/scala-library-sources.jar".to_owned()),
                container: None,
            },
            "scala",
            "org.scala-lang:scala-library",
            vec![PinnedLookupQuery::Type {
                name: "scala.Any".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let root = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &root,
            &[BundleInput {
                spec_path: spec,
                artifact_path: artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let pack = &bundle.index.packs[0];
        let (manifest, _) = read_compiled_manifest(&root, &pack.pack_id, &pack.manifest).unwrap();
        assert_eq!(
            manifest.schema_version, 48,
            "extracted JVM release retains the receipt-capable schema floor"
        );
        assert!(manifest.extraction.is_some());

        // Restamp the bundle as another engine's output, keeping it
        // internally consistent and checksummed.
        let other = ReleaseGenerator {
            name: current_release_generator().name,
            version: "0.0.1".to_owned(),
        };
        let mut index = bundle.index.clone();
        index.generator = other.clone();
        let mut rejects = bundle.rejects.clone();
        rejects.generator = other.clone();
        let mut measurements: ReleaseBundleMeasurements =
            serde_json::from_slice(&fs::read(root.join("measurements.json")).unwrap()).unwrap();
        measurements.generator = other;
        fs::write(root.join("index.json"), json_bytes(&index).unwrap()).unwrap();
        fs::write(root.join("rejects.json"), json_bytes(&rejects).unwrap()).unwrap();
        fs::write(
            root.join("measurements.json"),
            json_bytes(&measurements).unwrap(),
        )
        .unwrap();
        fs::remove_file(root.join("SHA256SUMS")).unwrap();
        write_checksums(&root, &index).unwrap();

        assert_installed_bundle_resolves_type(
            &root,
            package_activation_request(
                "scala",
                "maven",
                "org.scala-lang:scala-library",
                "scala",
                "2.13.16",
                Some("jvm"),
                Some(pack.artifact.sha256.clone()),
            ),
            "scala.Any",
        );
        let error = verify_release_bundle(&root).unwrap_err().to_string();
        assert!(error.contains("is not the current generator"), "{error}");
        let merged = fixture.path().join("merged");
        let error = merge_release_bundles(&merged, &[root])
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not the current generator"), "{error}");
    }

    #[test]
    fn python_stub_tree_bundle_round_trips_through_generate_verify_install() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("stubs");
        fs::create_dir_all(root.join("collections")).unwrap();
        fs::write(
            root.join("builtins.pyi"),
            "class object: ...\ndef len(sized: object) -> int: ...\n",
        )
        .unwrap();
        fs::write(
            root.join("collections/__init__.pyi"),
            "from . import abc\nclass deque: ...\n",
        )
        .unwrap();
        fs::write(
            root.join("collections/abc.pyi"),
            "class Iterable: ...\nclass Iterator(Iterable): ...\n",
        )
        .unwrap();
        fs::write(
            fixture.path().join("NOTICE.txt"),
            "typeshed fixture notice\n",
        )
        .unwrap();
        let stubs = vec![
            "builtins.pyi".to_owned(),
            "collections/__init__.pyi".to_owned(),
            "collections/abc.pyi".to_owned(),
        ];
        let relative_paths = stubs.iter().map(PathBuf::from).collect::<Vec<_>>();
        let artifact_sha256 = read_exact_source_set(
            &root,
            &relative_paths,
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let spec = fixture.path().join("python-stubs.json");
        let pinned = pinned_spec(
            "python-stubs-fixture",
            "1.0.0",
            "pypi",
            PinnedPackKind::PythonStub { stubs },
            PinnedArtifact {
                file_name: "stubs".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/typeshed-fixture".to_owned()),
                container: None,
            },
            "python",
            "typeshed-fixture",
            vec![
                PinnedLookupQuery::Type {
                    name: "collections.abc.Iterable".to_owned(),
                },
                PinnedLookupQuery::Member {
                    owner: "builtins".to_owned(),
                    name: "len".to_owned(),
                },
            ],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: root,
        };
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        let pack = &first_bundle.index.packs[0];
        assert_eq!(pack.language, "python");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert!(!pack.notices.is_empty());
        assert_eq!(first_bundle.rejects.packs[0].rejects, Vec::new());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle(&first, &catalog).unwrap();
        assert_eq!(installed.len(), 1);
        let SemanticModelResolutionOutcome::Ready(active) = resolve_active_semantic_models(
            &catalog,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "python".to_owned(),
                    ecosystem: "pypi".to_owned(),
                    package: Some(CatalogCoordinate {
                        name: "typeshed-fixture".to_owned(),
                        version: Some(Version::parse("1.0.0").unwrap()),
                    }),
                    module: None,
                    toolchain: Some(CatalogCoordinate {
                        name: "python".to_owned(),
                        version: Some(Version::parse("1.0.0").unwrap()),
                    }),
                    target: None,
                    configuration: None,
                    production_input_digest: None,
verified_raw_artifacts: (Some(artifact_sha256)).into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::PythonSource, &sha256)).collect(),
                }],
                controls: Vec::new(),
                limits: Default::default(),
            },
            &CancellationToken::default(),
        ) else {
            panic!("installed Python stub pack must resolve through normal activation");
        };
        assert_eq!(
            active.types_named("collections.abc.Iterable").records.len(),
            1
        );
        assert_eq!(active.types_named("collections.deque").records.len(), 1);
    }

    #[test]
    fn typescript_library_set_authoring_uses_manifest_and_library_mapping() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("typescript-7.0.2");
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"typescript","version":"7.0.2","license":"Apache-2.0"}"#,
        )
        .unwrap();
        fs::write(
            root.join("lib/lib.es5.d.ts"),
            "interface Array<T> { length: number; }\n",
        )
        .unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let libraries = vec![PinnedTypeScriptLibrary {
            name: "es5".to_owned(),
            path: "lib/lib.es5.d.ts".to_owned(),
        }];
        let artifact = read_exact_source_set(
            &root,
            &[
                PathBuf::from("package.json"),
                PathBuf::from("lib/lib.es5.d.ts"),
            ],
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let pinned = pinned_spec(
            "typescript-library-fixture",
            "7.0.2",
            "npm",
            PinnedPackKind::TypeScriptLibrarySet {
                manifest: "package.json".to_owned(),
                libraries,
            },
            PinnedArtifact {
                file_name: "typescript-7.0.2".to_owned(),
                sha256: artifact.sha256().to_owned(),
                url: Some("https://example.invalid/typescript-7.0.2".to_owned()),
                container: None,
            },
            "typescript",
            "typescript",
            vec![PinnedLookupQuery::Type {
                name: "Array".to_owned(),
            }],
        );
        let request = ArtifactProductionRequest {
            path: root,
            artifact_kind: pinned
                .kind
                .artifact_kind()
                .expect("fixture pack kind has an artifact producer"),
            pack_id: pinned.pack_id,
            pack_version: pinned.pack_version,
            ecosystem: pinned.ecosystem,
            compatibility: pinned.compatibility,
            activation: pinned.activation,
            provenance: pinned.provenance,
            license: pinned.license,
            safety: pinned.safety,
        };
        let production = produce_pinned_pack(
            &pinned.kind,
            &request,
            &ArtifactProducerLimits::default(),
            &CancellationToken::default(),
            &artifact,
        );
        assert_eq!(production.completeness, Completeness::Complete);
        assert!(production.diagnostics.is_empty());
        let pack = production.pack.expect("TypeScript library pack");
        assert_eq!(pack.language, "typescript");
        assert_eq!(pack.shards.len(), 1);
        assert_eq!(pack.shards[0].id, "declarations.typescript.lib.es5");
    }

    #[test]
    #[hardwon(
        "2788d5cb274e: the release measurement selector must activate every selected configuration shard"
    )]
    fn reviewed_typescript_measurement_enables_all_selected_configuration_shards() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("typescript-7.0.2");
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"typescript","version":"7.0.2","license":"Apache-2.0"}"#,
        )
        .unwrap();
        fs::write(
            root.join("lib/lib.es2020.d.ts"),
            "interface Promise<T> { then(): void; }\n",
        )
        .unwrap();
        fs::write(
            root.join("lib/lib.dom.d.ts"),
            "interface Document { title: string; }\n",
        )
        .unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let relative_paths = [
            PathBuf::from("package.json"),
            PathBuf::from("lib/lib.es2020.d.ts"),
            PathBuf::from("lib/lib.dom.d.ts"),
        ];
        let artifact_sha256 = read_exact_source_set(
            &root,
            &relative_paths,
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let mut pinned = pinned_spec(
            "typescript-measurement-fixture",
            "7.0.2",
            "npm",
            PinnedPackKind::TypeScriptLibrarySet {
                manifest: "package.json".to_owned(),
                libraries: vec![
                    PinnedTypeScriptLibrary {
                        name: "es2020".to_owned(),
                        path: "lib/lib.es2020.d.ts".to_owned(),
                    },
                    PinnedTypeScriptLibrary {
                        name: "dom".to_owned(),
                        path: "lib/lib.dom.d.ts".to_owned(),
                    },
                ],
            },
            PinnedArtifact {
                file_name: "typescript-7.0.2".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/typescript-7.0.2".to_owned()),
                container: None,
            },
            "typescript",
            "typescript",
            vec![
                PinnedLookupQuery::Type {
                    name: "Promise".to_owned(),
                },
                PinnedLookupQuery::Type {
                    name: "Document".to_owned(),
                },
            ],
        );
        pinned.safety.review_required = true;
        pinned.activation[0].configurations = vec![
            "typescript-lib:es2020".to_owned(),
            "typescript-lib:dom".to_owned(),
        ];
        pinned.measurement_activation.configurations = vec![
            "typescript-lib:es2020".to_owned(),
            "typescript-lib:dom".to_owned(),
        ];
        let spec = fixture.path().join("typescript.json");
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let bundle = generate_release_bundle(
            &fixture.path().join("bundle"),
            &[BundleInput {
                spec_path: spec,
                artifact_path: root,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_eq!(bundle.index.packs.len(), 1);
        let measurements = serde_json::from_slice::<ReleaseBundleMeasurements>(
            &fs::read(fixture.path().join("bundle/measurements.json")).unwrap(),
        )
        .unwrap();
        let measurements = &measurements.packs[0];
        assert_eq!(measurements.lookups.len(), 2);
        assert!(measurements.lookups.iter().all(|lookup| lookup.records > 0));
    }

    #[test]
    fn typescript_library_set_validation_requires_canonical_unique_names_and_paths() {
        let fixture = tempdir().unwrap();
        let artifact = PinnedArtifact {
            file_name: "typescript.tgz".to_owned(),
            sha256: "a".repeat(64),
            url: Some("https://example.invalid/typescript.tgz".to_owned()),
            container: None,
        };
        let make_spec = |libraries| {
            pinned_spec(
                "typescript-validation",
                "7.0.2",
                "npm",
                PinnedPackKind::TypeScriptLibrarySet {
                    manifest: "package.json".to_owned(),
                    libraries,
                },
                artifact.clone(),
                "typescript",
                "typescript",
                vec![PinnedLookupQuery::Type {
                    name: "Array".to_owned(),
                }],
            )
        };
        let error = validate_spec(
            &make_spec(vec![PinnedTypeScriptLibrary {
                name: "ES5".to_owned(),
                path: "lib/lib.es5.d.ts".to_owned(),
            }]),
            fixture.path().join("uppercase.json").as_path(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("non-canonical name"), "{error}");

        let error = validate_spec(
            &make_spec(vec![PinnedTypeScriptLibrary {
                name: "dom".to_owned(),
                path: "lib/lib.es5.d.ts".to_owned(),
            }]),
            fixture.path().join("mismatch.json").as_path(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("does not match"), "{error}");

        let duplicate = PinnedTypeScriptLibrary {
            name: "es5".to_owned(),
            path: "lib/lib.es5.d.ts".to_owned(),
        };
        let error = validate_spec(
            &make_spec(vec![duplicate.clone(), duplicate]),
            fixture.path().join("duplicate.json").as_path(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("duplicate TypeScript library"),
            "{error}"
        );
    }

    fn assert_installed_bundle_resolves_type(
        output_root: &Path,
        request: SemanticModelActivationRequest,
        type_name: &str,
    ) {
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle(output_root, &catalog).unwrap();
        assert_eq!(installed.len(), 1);
        let SemanticModelResolutionOutcome::Ready(active) =
            resolve_active_semantic_models(&catalog, &request, &CancellationToken::default())
        else {
            panic!("installed release pack must resolve through normal activation");
        };
        assert_eq!(active.types_named(type_name).records.len(), 1);
    }

    fn package_activation_request(
        language: &str,
        ecosystem: &str,
        package: &str,
        toolchain: &str,
        version: &str,
        target: Option<&str>,
        artifact_sha256: Option<String>,
    ) -> SemanticModelActivationRequest {
        let version = Version::parse(version).unwrap();
        SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: language.to_owned(),
                ecosystem: ecosystem.to_owned(),
                package: Some(CatalogCoordinate {
                    name: package.to_owned(),
                    version: Some(version.clone()),
                }),
                module: None,
                toolchain: Some(CatalogCoordinate {
                    name: toolchain.to_owned(),
                    version: Some(version),
                }),
                target: target.map(str::to_owned),
                configuration: None,
                production_input_digest: None, verified_raw_artifacts: artifact_sha256.into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
            }],
            controls: Vec::new(),
            limits: Default::default(),
        }
    }

    #[test]
    fn rustdoc_json_set_authoring_routes_to_source_set_producer() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("rustdoc");
        fs::create_dir_all(&root).unwrap();
        // This is intentionally the smallest malformed document: the
        // source-set producer must report a rustdoc parse diagnostic rather
        // than the old authoring.unsupported_artifact_kind placeholder.
        fs::write(root.join("core.json"), r#"{"format_version":60}"#).unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let crates = vec![PinnedRustdocCrate {
            origin: Default::default(),
            name: "core".to_owned(),
            path: "core.json".to_owned(),
        }];
        let artifact_sha256 = read_exact_source_set(
            &root,
            &[PathBuf::from("core.json")],
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let spec = fixture.path().join("rustdoc.json");
        let pinned = pinned_spec(
            "rustdoc-json-fixture",
            "1.100.0-nightly",
            "cargo",
            PinnedPackKind::RustdocJsonSet { crates },
            PinnedArtifact {
                file_name: "rustdoc".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/rustdoc".to_owned()),
                container: None,
            },
            "rust",
            "rust",
            vec![PinnedLookupQuery::Type {
                name: "core.Option".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let error = generate_release_bundle(
            &fixture.path().join("bundle"),
            &[BundleInput {
                spec_path: spec,
                artifact_path: root,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("unsupported_artifact_kind"));
        assert!(error.to_string().contains("rust.rustdoc"), "{error}");
    }

    #[test]
    fn ruby_gem_archive_bundle_round_trips_through_generate_verify_install() {
        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("widget-1.2.3.gem");
        fs::write(
            &artifact,
            ruby_gem_archive(&[(
                "sig/widget.rbs",
                b"class Widget\n  def call: (String value) -> Integer\nend",
            )]),
        )
        .unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let spec = fixture.path().join("widget.json");
        let pinned = pinned_spec(
            "widget-gem-fixture",
            "1.2.3",
            "rubygems",
            PinnedPackKind::RubyGemArchive,
            PinnedArtifact {
                file_name: "widget-1.2.3.gem".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/widget-1.2.3.gem".to_owned()),
                container: None,
            },
            "ruby",
            "widget",
            vec![PinnedLookupQuery::Type {
                name: "Widget".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: artifact,
        };
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        let pack = &first_bundle.index.packs[0];
        assert_eq!(pack.language, "ruby");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert_installed_bundle_resolves_type(
            &first,
            package_activation_request(
                "ruby",
                "rubygems",
                "widget",
                "ruby",
                "1.2.3",
                Some("ruby"),
                Some(first_bundle.index.packs[0].artifact.sha256.clone()),
            ),
            "Widget",
        );
    }

    #[test]
    fn npm_package_bundle_round_trips_through_generate_verify_install() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("widget");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("package.json"),
            r#"{"name":"widget","version":"1.2.3","types":"index.d.ts"}"#,
        )
        .unwrap();
        fs::write(
            root.join("index.d.ts"),
            "export declare class Widget {\n  render(width: number): string;\n}\n",
        )
        .unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let relative_paths = vec![PathBuf::from("package.json"), PathBuf::from("index.d.ts")];
        let artifact_sha256 = read_exact_source_set(
            &root,
            &relative_paths,
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let spec = fixture.path().join("widget.json");
        let pinned = pinned_spec(
            "widget-npm-fixture",
            "1.2.3",
            "npm",
            PinnedPackKind::NpmPackage {
                manifest: "package.json".to_owned(),
                declarations: vec![PinnedNpmDeclaration {
                    module: "widget".to_owned(),
                    path: "index.d.ts".to_owned(),
                }],
            },
            PinnedArtifact {
                file_name: "widget".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/widget-1.2.3.tgz".to_owned()),
                container: None,
            },
            "node",
            "widget",
            vec![PinnedLookupQuery::Member {
                owner: "widget.Widget".to_owned(),
                name: "render".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: root,
        };
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        let pack = &first_bundle.index.packs[0];
        assert_eq!(pack.language, "typescript");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert_installed_bundle_resolves_type(
            &first,
            package_activation_request(
                "typescript",
                "npm",
                "widget",
                "node",
                "1.2.3",
                None,
                Some(artifact_sha256),
            ),
            "widget.Widget",
        );
    }

    #[test]
    fn go_module_bundle_round_trips_through_generate_verify_install() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("widget-src");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("widget.go"),
            "package widget\n\ntype Widget struct {\n\tLabel string\n}\n\nfunc (w Widget) Render(width int) string { return w.Label }\n",
        )
        .unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let relative_paths = vec![PathBuf::from("widget.go")];
        let artifact_sha256 = read_exact_source_set(
            &root,
            &relative_paths,
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let spec = fixture.path().join("widget.json");
        let pinned = pinned_spec(
            "widget-go-fixture",
            "1.2.3",
            "go",
            PinnedPackKind::GoModule {
                packages: vec![PinnedGoPackage {
                    import_path: "example.com/widget".to_owned(),
                    name: "widget".to_owned(),
                    files: vec!["widget.go".to_owned()],
                }],
            },
            PinnedArtifact {
                file_name: "widget-src".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/example.com/widget/@v/v1.2.3.zip".to_owned()),
                container: None,
            },
            "go",
            "example.com/widget",
            vec![PinnedLookupQuery::Member {
                owner: "example.com/widget.Widget".to_owned(),
                name: "Render".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: root,
        };
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        let pack = &first_bundle.index.packs[0];
        assert_eq!(pack.language, "go");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert_installed_bundle_resolves_type(
            &first,
            package_activation_request(
                "go",
                "go",
                "example.com/widget",
                "go",
                "1.2.3",
                None,
                Some(artifact_sha256),
            ),
            "example.com/widget.Widget",
        );
    }

    #[test]
    fn composer_package_bundle_round_trips_through_generate_verify_install() {
        let fixture = tempdir().unwrap();
        let root = fixture.path().join("widget-src");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("Widget.php"),
            "<?php\nnamespace Vendor\\Widget;\n\nclass Widget {\n    public function render(int $width): string { return 'ok'; }\n}\n",
        )
        .unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let relative_paths = vec![PathBuf::from("Widget.php")];
        let artifact_sha256 = read_exact_source_set(
            &root,
            &relative_paths,
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let spec = fixture.path().join("widget.json");
        let pinned = pinned_spec(
            "widget-composer-fixture",
            "1.2.3",
            "composer",
            PinnedPackKind::ComposerPackage {
                rules: vec![PinnedComposerAutoloadRule::Psr4 {
                    namespace_prefix: "Vendor.Widget".to_owned(),
                    files: vec!["Widget.php".to_owned()],
                }],
            },
            PinnedArtifact {
                file_name: "widget-src".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/vendor-widget-1.2.3.zip".to_owned()),
                container: None,
            },
            "php",
            "vendor/widget",
            vec![PinnedLookupQuery::Member {
                owner: "Vendor.Widget.Widget".to_owned(),
                name: "render".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let input = BundleInput {
            spec_path: spec,
            artifact_path: root,
        };
        let first = fixture.path().join("first");
        let second = fixture.path().join("second");
        let first_bundle = generate_release_bundle(
            &first,
            std::slice::from_ref(&input),
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let second_bundle = generate_release_bundle(
            &second,
            &[input],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_deterministic_and_installable(&first, &second, &first_bundle, &second_bundle);
        let pack = &first_bundle.index.packs[0];
        assert_eq!(pack.language, "php");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert_installed_bundle_resolves_type(
            &first,
            package_activation_request(
                "php",
                "composer",
                "vendor/widget",
                "php",
                "1.2.3",
                None,
                Some(artifact_sha256),
            ),
            "Vendor.Widget.Widget",
        );
    }

    #[test]
    #[hardwon("#2761: accountable Kotlin source rejects must not leave the pack inactive")]
    fn kotlin_source_entry_reject_verifies_installs_and_activates() {
        let fixture = tempdir().unwrap();
        let artifact = fixture.path().join("kotlin-fixture-sources.jar");
        write_zip(
            &artifact,
            &[
                ("kotlin/Bad.kt", "class {{{ fun ]] broken"),
                ("kotlin/Good.kt", "package fixture\nclass Good\n"),
            ],
        );
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let spec = fixture.path().join("kotlin.json");
        let pinned = pinned_spec(
            "kotlin-fixture",
            "2.2.20",
            "maven",
            PinnedPackKind::KotlinSourceJar,
            PinnedArtifact {
                file_name: "kotlin-fixture-sources.jar".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/kotlin-fixture-sources.jar".to_owned()),
                container: None,
            },
            "kotlin",
            "org.jetbrains.kotlin:kotlin-stdlib",
            vec![PinnedLookupQuery::Type {
                name: "fixture.Good".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let output = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &output,
            &[BundleInput {
                spec_path: spec,
                artifact_path: artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        let pack_rejects = &bundle.rejects.packs[0];
        assert_eq!(pack_rejects.completeness, Completeness::Partial);
        assert_eq!(
            pack_rejects.rejects,
            vec![ReleaseReject {
                severity: ReleaseRejectSeverity::Warning,
                code: "kotlin.source.parse".to_owned(),
                location: Some("kotlin/Bad.kt".to_owned()),
                source_entry: Some("kotlin/Bad.kt".to_owned()),
                declaration: None,
                message: "Kotlin source entry contains syntax unsupported by the pinned parser"
                    .to_owned(),
            }]
        );
        assert_eq!(pack_rejects.suppressed_rejects, 0);
        assert_eq!(verify_release_bundle(&output).unwrap(), bundle);

        let accounting =
            extraction_accounting(&pack_rejects.rejects, pack_rejects.suppressed_rejects);
        assert!(accounting.warning_only_and_fully_accounted());
        assert!(accounting.gaps.is_empty());
        assert_eq!(accounting.source_entries.len(), 1);
        assert_eq!(accounting.source_entries[0].source_entry, "kotlin/Bad.kt");

        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let first_install = install_release_bundle(&output, &catalog).unwrap();
        let second_install = install_release_bundle(&output, &catalog).unwrap();
        assert_eq!(first_install, second_install);
        assert_eq!(first_install.len(), 1);
        assert_eq!(
            catalog
                .extraction_accounting(&first_install[0].manifest_digest)
                .unwrap(),
            Some(accounting)
        );

        let SemanticModelResolutionOutcome::Ready(active) = resolve_active_semantic_models(
            &catalog,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "kotlin".to_owned(),
                    ecosystem: "maven".to_owned(),
                    package: Some(CatalogCoordinate {
                        name: "org.jetbrains.kotlin:kotlin-stdlib".to_owned(),
                        version: Some(Version::parse("2.2.20").unwrap()),
                    }),
                    module: None,
                    toolchain: Some(CatalogCoordinate {
                        name: "kotlin".to_owned(),
                        version: Some(Version::parse("2.2.20").unwrap()),
                    }),
                    target: None,
                    configuration: None,
                    production_input_digest: None,
verified_raw_artifacts: (Some(artifact_sha256)).into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::KotlinSourceJar, &sha256)).collect(),
                }],
                controls: Vec::new(),
                limits: Default::default(),
            },
            &CancellationToken::default(),
        ) else {
            panic!("source-entry-accounted Kotlin release pack must activate");
        };
        assert_eq!(active.types_named("fixture.Good").records.len(), 1);
        assert!(active.extraction_gaps().is_empty());
        assert!(active.gapped("kotlin/Bad.kt").is_none());

        let mut old_schema = bundle.rejects.clone();
        old_schema.schema_version = 2;
        fs::write(
            output.join("rejects.json"),
            json_bytes(&old_schema).unwrap(),
        )
        .unwrap();
        fs::remove_file(output.join("SHA256SUMS")).unwrap();
        write_checksums(&output, &bundle.index).unwrap();
        let error = verify_release_bundle(&output).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported release rejects schema 2"),
            "{error}"
        );

        let mut anonymous = bundle.rejects.clone();
        anonymous.packs[0].rejects[0].source_entry = None;
        fs::write(output.join("rejects.json"), json_bytes(&anonymous).unwrap()).unwrap();
        fs::remove_file(output.join("SHA256SUMS")).unwrap();
        write_checksums(&output, &bundle.index).unwrap();
        let error = verify_release_bundle(&output).unwrap_err();
        assert!(
            error.to_string().contains("not activation-ready")
                && error.to_string().contains("source_entries=0"),
            "{error}"
        );

        let mut suppressed = bundle.rejects.clone();
        suppressed.packs[0].suppressed_rejects = 1;
        fs::write(
            output.join("rejects.json"),
            json_bytes(&suppressed).unwrap(),
        )
        .unwrap();
        fs::remove_file(output.join("SHA256SUMS")).unwrap();
        write_checksums(&output, &bundle.index).unwrap();
        let error = verify_release_bundle(&output).unwrap_err();
        assert!(
            error.to_string().contains("not activation-ready")
                && error.to_string().contains("suppressed_reject_count=1"),
            "{error}"
        );

        let mut multiply_accounted = bundle.rejects.clone();
        multiply_accounted.packs[0].rejects[0].declaration =
            Some("fixture.NotARealDeclaration".to_owned());
        fs::write(
            output.join("rejects.json"),
            json_bytes(&multiply_accounted).unwrap(),
        )
        .unwrap();
        fs::remove_file(output.join("SHA256SUMS")).unwrap();
        write_checksums(&output, &bundle.index).unwrap();
        let error = verify_release_bundle(&output).unwrap_err();
        assert!(error.to_string().contains("both declaration"), "{error}");

        // The burn-down report is part of the checksummed inventory: dropping
        // one reject from it must fail verification.
        let mut tampered: ReleaseBundleRejects =
            serde_json::from_slice(&fs::read(output.join("rejects.json")).unwrap()).unwrap();
        tampered.packs[0].rejects.clear();
        fs::write(output.join("rejects.json"), json_bytes(&tampered).unwrap()).unwrap();
        assert!(verify_release_bundle(&output).is_err());
    }

    #[test]
    #[hardwon(
        "#4709: declaration-labeled Scala warnings do not account for an unscoped schema-48 loss"
    )]
    fn scala_repeated_parameter_list_loss_refuses_release_despite_scoped_warnings() {
        let fixture = tempdir().unwrap();
        let artifact = fixture
            .path()
            .join("scala-repeated-parameter-lists-sources.jar");
        write_zip(
            &artifact,
            &[(
                "sample/RepeatedLists.scala",
                r#"package sample
trait RepeatedLists {
  def ordinaryAfter(values: String*)(suffix: String): String = suffix
  def contextualAfter(values: String*)(implicit suffix: String): String = suffix
  def finalVararg(values: String*): String = ""
  def ordinary(value: String, suffix: String): String = value
}
"#,
            )],
        );
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let spec = fixture.path().join("scala-repeated-parameter-lists.json");
        let mut pinned = pinned_spec(
            "scala-repeated-parameter-lists-fixture",
            "2.13.16",
            "maven",
            PinnedPackKind::ScalaSourceJar,
            PinnedArtifact {
                file_name: "scala-repeated-parameter-lists-sources.jar".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/scala-repeated-parameter-lists.jar".to_owned()),
                container: None,
            },
            "scala",
            "org.scala-lang:scala-library",
            vec![PinnedLookupQuery::Type {
                name: "sample.RepeatedLists".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let request = ArtifactProductionRequest {
            path: artifact.clone(),
            artifact_kind: ExternalArtifactKind::ScalaSourceJar,
            pack_id: pinned.pack_id.clone(),
            pack_version: pinned.pack_version.clone(),
            ecosystem: pinned.ecosystem.clone(),
            compatibility: pinned.compatibility.clone(),
            activation: pinned.activation.clone(),
            provenance: pinned.provenance.clone(),
            license: pinned.license.clone(),
            safety: pinned.safety.clone(),
        };
        let limits = ArtifactProducerLimits::default();
        let exact = read_exact_artifact(&artifact, &limits).unwrap();
        let cancellation = CancellationToken::default();
        let production =
            produce_pinned_pack(&pinned.kind, &request, &limits, &cancellation, &exact);
        let quiet = produce_pinned_pack(
            &pinned.kind,
            &request,
            &ArtifactProducerLimits {
                max_diagnostics: 0,
                ..limits
            },
            &cancellation,
            &exact,
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        assert!(production.loss_report.losses.contains(
            &brokk_bifrost_analysis::analyzer::semantic_model::producer::ProductionLoss::Unscoped
        ));
        assert_eq!(production.loss_report, quiet.loss_report);
        assert_eq!(production.completeness, quiet.completeness);
        assert_eq!(
            format!("{:?}", production.pack),
            format!("{:?}", quiet.pack)
        );
        assert!(quiet.diagnostics.is_empty());
        assert_eq!(quiet.suppressed_diagnostics.total(), 2);
        let rejects = production
            .diagnostics
            .iter()
            .map(release_reject)
            .collect::<Vec<_>>();
        assert_eq!(rejects.len(), 2);
        for declaration in [
            "sample.RepeatedLists.ordinaryAfter",
            "sample.RepeatedLists.contextualAfter",
        ] {
            let reject = rejects
                .iter()
                .find(|reject| reject.declaration.as_deref() == Some(declaration))
                .expect("repeated parameter-list warning");
            assert_eq!(reject.severity, ReleaseRejectSeverity::Warning);
            assert_eq!(reject.code, "scala.signature.repeated_parameter_list");
            assert_eq!(
                reject.location.as_deref(),
                Some("sample/RepeatedLists.scala")
            );
            assert!(reject.source_entry.is_none());
            assert!(
                reject
                    .message
                    .contains("flat external signature cannot represent")
            );
        }
        // Display labels alone used to look fully accounted, but the actual
        // schema-48 producer receipt does not certify either warning's scope.
        let diagnostic_only = extraction_accounting(&rejects, 0);
        assert!(diagnostic_only.warning_only_and_fully_accounted());
        assert_eq!(diagnostic_only.gaps.len(), 2);
        assert!(diagnostic_only.source_entries.is_empty());
        let output = fixture.path().join("bundle");
        let error = generate_release_bundle(
            &output,
            &[BundleInput {
                spec_path: spec.clone(),
                artifact_path: artifact.clone(),
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("not activation-ready"),
            "{error}"
        );
        assert!(error.to_string().contains("declaration_gaps=0"), "{error}");
        assert!(error.to_string().contains("source_entries=0"), "{error}");
        // Generation writes the actual assets before its verification gate.
        // Read that rejected bundle's own manifest, receipt and display rows.
        let rejected_index: ReleaseBundleIndex =
            serde_json::from_slice(&fs::read(output.join("index.json")).unwrap()).unwrap();
        let rejected: ReleaseBundleRejects =
            serde_json::from_slice(&fs::read(output.join("rejects.json")).unwrap()).unwrap();
        let rejected_pack = &rejected_index.packs[0];
        assert_eq!(rejected_pack.completeness, Completeness::Partial);
        assert_eq!(
            rejected_pack.loss_report.as_ref(),
            Some(&production.loss_report)
        );
        assert_eq!(rejected.packs[0].rejects, rejects);
        let rejected_manifest =
            read_compiled_manifest(&output, &rejected_pack.pack_id, &rejected_pack.manifest)
                .unwrap()
                .0;
        assert!(rejected_manifest.schema_version >= 48);
        let accounting =
            curated_extraction_accounting(rejected_pack, &rejected.packs[0], &rejected_manifest);
        assert!(accounting.gaps.is_empty());
        assert!(accounting.source_entries.is_empty());
        assert!(!accounting.warning_only_and_fully_accounted());

        // A separately produced loss-free Scala artifact still passes the
        // actual release verifier with its own exhaustive receipt.
        write_zip(
            &artifact,
            &[(
                "sample/RepeatedLists.scala",
                "package sample\ntrait RepeatedLists { def ordinary(value: String): String }\n",
            )],
        );
        pinned.artifact.sha256 = sha256_file(&artifact).unwrap().0;
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let clean_output = fixture.path().join("clean-bundle");
        let bundle = generate_release_bundle(
            &clean_output,
            &[BundleInput {
                spec_path: spec,
                artifact_path: artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let pack = &bundle.index.packs[0];
        assert_eq!(pack.completeness, Completeness::Complete);
        let clean_report = pack.loss_report.as_ref().expect("schema-48 Scala receipt");
        assert!(clean_report.exhaustive && clean_report.losses.is_empty());
        let manifest = read_compiled_manifest(&clean_output, &pack.pack_id, &pack.manifest)
            .unwrap()
            .0;
        assert!(manifest.schema_version >= 48);
        assert_eq!(verify_release_bundle(&clean_output).unwrap(), bundle);
    }

    #[test]
    #[hardwon(
        "#4709: recoverable PHP syntax rejects must name their source entry before activation"
    )]
    fn php_stub_source_entry_reject_verifies_installs_and_activates() {
        let fixture = tempdir().unwrap();
        let source_root = fixture.path().join("php-stubs");
        fs::create_dir_all(&source_root).unwrap();
        fs::write(
            source_root.join("Malformed.php"),
            "<?php\nclass Incomplete { public function broken( { }\n",
        )
        .unwrap();
        fs::write(source_root.join("Good.php"), "<?php\nclass Good {}\n").unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let stubs = vec!["Malformed.php".to_owned(), "Good.php".to_owned()];
        let artifact_sha256 = read_exact_source_set(
            &source_root,
            &stubs.iter().map(PathBuf::from).collect::<Vec<_>>(),
            MAX_SOURCE_SET_FILES,
            MAX_SOURCE_SET_PATH_DEPTH,
            &ArtifactProducerLimits::default(),
        )
        .unwrap()
        .sha256()
        .to_owned();
        let spec = fixture.path().join("php-builtin.json");
        let pinned = pinned_spec(
            "php-builtin-fixture",
            "8.3.0",
            "php",
            PinnedPackKind::PhpDeclarationStub { stubs },
            PinnedArtifact {
                file_name: "php-stubs".to_owned(),
                sha256: artifact_sha256.clone(),
                url: Some("https://example.invalid/php-stubs".to_owned()),
                container: None,
            },
            "php",
            "php",
            vec![PinnedLookupQuery::Type {
                name: "Good".to_owned(),
            }],
        );
        fs::write(&spec, serde_json::to_vec_pretty(&pinned).unwrap()).unwrap();
        let output = fixture.path().join("bundle");
        let bundle = generate_release_bundle(
            &output,
            &[BundleInput {
                spec_path: spec,
                artifact_path: source_root,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        let pack_rejects = &bundle.rejects.packs[0];
        assert_eq!(pack_rejects.completeness, Completeness::Partial);
        assert_eq!(
            pack_rejects.rejects,
            vec![ReleaseReject {
                severity: ReleaseRejectSeverity::Warning,
                code: "php.source.syntax".to_owned(),
                location: Some(format!("php-stub+sha256:{artifact_sha256}!/Malformed.php")),
                source_entry: Some("Malformed.php".to_owned()),
                declaration: None,
                message: "PHP declaration source contains syntax errors".to_owned(),
            }]
        );
        assert_eq!(pack_rejects.suppressed_rejects, 0);
        assert_eq!(verify_release_bundle(&output).unwrap(), bundle);

        let accounting = extraction_accounting(&pack_rejects.rejects, 0);
        assert!(accounting.warning_only_and_fully_accounted());
        assert!(accounting.gaps.is_empty());
        assert_eq!(accounting.source_entries.len(), 1);
        assert_eq!(accounting.source_entries[0].source_entry, "Malformed.php");

        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        let installed = install_release_bundle(&output, &catalog).unwrap();
        assert_eq!(installed.len(), 1);
        assert_eq!(
            catalog
                .extraction_accounting(&installed[0].manifest_digest)
                .unwrap(),
            Some(accounting)
        );
        let SemanticModelResolutionOutcome::Ready(active) = resolve_active_semantic_models(
            &catalog,
            &package_activation_request("php", "php", "php", "php", "8.3.0", None, None),
            &CancellationToken::default(),
        ) else {
            panic!("source-entry-accounted PHP stub pack must activate");
        };
        assert_eq!(active.types_named("Good").records.len(), 1);
        assert!(active.extraction_gaps().is_empty());
        assert!(active.gapped("Malformed.php").is_none());

        let mut anonymous = bundle.rejects.clone();
        anonymous.packs[0].rejects[0].source_entry = None;
        fs::write(output.join("rejects.json"), json_bytes(&anonymous).unwrap()).unwrap();
        fs::remove_file(output.join("SHA256SUMS")).unwrap();
        write_checksums(&output, &bundle.index).unwrap();
        let error = verify_release_bundle(&output).unwrap_err();
        assert!(
            error.to_string().contains("not activation-ready")
                && error.to_string().contains("source_entries=0"),
            "{error}"
        );
    }

    #[test]
    fn verifier_rejects_tampered_content_addressed_asset() {
        let fixture = tempdir().unwrap();
        let asset = ReleaseAsset {
            path: "notices/example.txt".to_owned(),
            sha256: sha256_bytes(b"expected"),
            bytes: 8,
        };
        fs::create_dir_all(fixture.path().join("notices")).unwrap();
        fs::write(fixture.path().join(&asset.path), b"tampered").unwrap();
        assert!(verify_asset(fixture.path(), &asset).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn verifier_rejects_symlink_asset_components() {
        use std::os::unix::fs::symlink;

        let fixture = tempdir().unwrap();
        let outside = fixture.path().join("outside.txt");
        fs::write(&outside, b"expected").unwrap();
        fs::create_dir_all(fixture.path().join("notices")).unwrap();
        symlink(&outside, fixture.path().join("notices/example.txt")).unwrap();
        let asset = ReleaseAsset {
            path: "notices/example.txt".to_owned(),
            sha256: sha256_bytes(b"expected"),
            bytes: 8,
        };
        let error = verify_asset(fixture.path(), &asset).unwrap_err();
        assert!(error.to_string().contains("symbolic-link"), "{error}");

        fs::remove_file(fixture.path().join("notices/example.txt")).unwrap();
        fs::remove_dir(fixture.path().join("notices")).unwrap();
        symlink(
            fixture.path().join("outside-dir"),
            fixture.path().join("notices"),
        )
        .unwrap();
        let error = verify_asset(fixture.path(), &asset).unwrap_err();
        assert!(error.to_string().contains("symbolic-link"), "{error}");
    }

    #[test]
    fn merge_release_bundles_is_sorted_deterministic_and_fail_closed() {
        let fixture = tempdir().unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();

        let scala_artifact = fixture.path().join("scala.jar");
        write_zip(
            &scala_artifact,
            &[("scala/Core.scala", "package scala\ntrait Any\n")],
        );
        let (scala_sha256, _) = sha256_file(&scala_artifact).unwrap();
        let scala_spec = fixture.path().join("scala.json");
        fs::write(
            &scala_spec,
            serde_json::to_vec_pretty(&pinned_spec(
                "scala-merge-fixture",
                "2.13.16",
                "maven",
                PinnedPackKind::ScalaSourceJar,
                PinnedArtifact {
                    file_name: "scala.jar".to_owned(),
                    sha256: scala_sha256,
                    url: Some("https://example.invalid/scala.jar".to_owned()),
                    container: None,
                },
                "scala",
                "org.scala-lang:scala-library",
                vec![PinnedLookupQuery::Type {
                    name: "scala.Any".to_owned(),
                }],
            ))
            .unwrap(),
        )
        .unwrap();

        let java_artifact = fixture.path().join("java.jar");
        write_zip(
            &java_artifact,
            &[(
                "fixture/Widget.java",
                "package fixture; public class Widget {}\n",
            )],
        );
        let (java_sha256, _) = sha256_file(&java_artifact).unwrap();
        let java_spec = fixture.path().join("java.json");
        fs::write(
            &java_spec,
            serde_json::to_vec_pretty(&pinned_spec(
                "java-merge-fixture",
                "1.0.0",
                "maven",
                PinnedPackKind::JavaSourceJar,
                PinnedArtifact {
                    file_name: "java.jar".to_owned(),
                    sha256: java_sha256,
                    url: Some("https://example.invalid/java.jar".to_owned()),
                    container: None,
                },
                "jdk",
                "fixture:java",
                vec![PinnedLookupQuery::Type {
                    name: "fixture.Widget".to_owned(),
                }],
            ))
            .unwrap(),
        )
        .unwrap();

        let scala_bundle = fixture.path().join("scala-bundle");
        generate_release_bundle(
            &scala_bundle,
            &[BundleInput {
                spec_path: scala_spec,
                artifact_path: scala_artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let java_bundle = fixture.path().join("java-bundle");
        generate_release_bundle(
            &java_bundle,
            &[BundleInput {
                spec_path: java_spec,
                artifact_path: java_artifact,
            }],
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();

        let merged = fixture.path().join("merged");
        let merged_bundle =
            merge_release_bundles(&merged, &[java_bundle.clone(), scala_bundle.clone()]).unwrap();
        assert_eq!(
            merged_bundle
                .index
                .packs
                .iter()
                .map(|pack| pack.pack_id.as_str())
                .collect::<Vec<_>>(),
            ["java-merge-fixture", "scala-merge-fixture"]
        );
        let measurements: ReleaseBundleMeasurements =
            serde_json::from_slice(&fs::read(merged.join("measurements.json")).unwrap()).unwrap();
        assert_eq!(
            measurements
                .packs
                .iter()
                .map(|pack| pack.pack_id.as_str())
                .collect::<Vec<_>>(),
            ["java-merge-fixture", "scala-merge-fixture"]
        );
        assert_eq!(verify_release_bundle(&merged).unwrap(), merged_bundle);

        let stale = fixture.path().join("stale");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("old.txt"), b"stale").unwrap();
        let error = merge_release_bundles(&stale, &[java_bundle.clone(), scala_bundle.clone()])
            .unwrap_err();
        assert!(error.to_string().contains("new or empty"), "{error}");

        let mut empty_measurements: ReleaseBundleMeasurements =
            serde_json::from_slice(&fs::read(merged.join("measurements.json")).unwrap()).unwrap();
        empty_measurements.packs[0].lookups.clear();
        fs::write(
            merged.join("measurements.json"),
            json_bytes(&empty_measurements).unwrap(),
        )
        .unwrap();
        let error = verify_release_bundle(&merged).unwrap_err();
        assert!(error.to_string().contains("measurements"), "{error}");

        let repeat = fixture.path().join("merged-repeat");
        merge_release_bundles(&repeat, &[scala_bundle.clone(), java_bundle.clone()]).unwrap();
        assert_eq!(
            fs::read(merged.join("index.json")).unwrap(),
            fs::read(repeat.join("index.json")).unwrap()
        );
        assert_eq!(
            fs::read(merged.join("rejects.json")).unwrap(),
            fs::read(repeat.join("rejects.json")).unwrap()
        );
        assert_eq!(
            fs::read(merged.join("SHA256SUMS")).unwrap(),
            fs::read(repeat.join("SHA256SUMS")).unwrap()
        );

        let duplicate = fixture.path().join("duplicate");
        let error =
            merge_release_bundles(&duplicate, &[scala_bundle.clone(), scala_bundle.clone()])
                .unwrap_err();
        assert!(
            error.to_string().contains("duplicate release pack"),
            "{error}"
        );

        fs::remove_file(java_bundle.join("measurements.json")).unwrap();
        assert!(verify_release_bundle(&java_bundle).is_err());
        fs::write(scala_bundle.join("SHA256SUMS"), b"tampered\n").unwrap();
        assert!(verify_release_bundle(&scala_bundle).is_err());
    }

    #[test]
    fn approximate_rust_dependency_spec_is_held_before_distribution() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            RustArtifactApproximation, RustArtifactMismatchKind,
        };
        let mut spec = pinned_spec(
            "fixture",
            "1.0.0",
            "cargo",
            PinnedPackKind::ScalaSourceJar,
            PinnedArtifact {
                file_name: "artifact.jar".to_owned(),
                sha256: "a".repeat(64),
                url: None,
                container: None,
            },
            "rust",
            "sqlx",
            vec![PinnedLookupQuery::Type {
                name: "sqlx::Query".to_owned(),
            }],
        );
        spec.provenance.rust_artifact_approximation = Some(RustArtifactApproximation {
            built_from_version: "0.8.1".to_owned(),
            built_from_features: Vec::new(),
            built_from_cfgs: Vec::new(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
            format_version: 61,
            toolchain: "nightly".to_owned(),
            docsrs_build: true,
            original_sha256: "a".repeat(64),
            produced_sha256: "b".repeat(64),
            activation_version_requirement: ">=0.8.1,<0.9.0".to_owned(),
            mismatch_kinds: vec![RustArtifactMismatchKind::VersionNearby],
            selection_rule_id: "cargo-compatible-nearest".to_owned(),
            selection_rule_version: 1,
        });
        let error = validate_spec(&spec, Path::new("sqlx-approximate.json")).unwrap_err();
        assert!(
            error.to_string().contains("#10189, #10198, #10212"),
            "{error}"
        );
    }

    #[test]
    fn spec_validation_rejects_unknown_family_and_missing_or_placeholder_license() {
        let fixture = tempdir().unwrap();
        fs::write(fixture.path().join("NOTICE.txt"), "fixture notice\n").unwrap();
        let artifact = fixture.path().join("artifact.jar");
        write_zip(
            &artifact,
            &[("scala/Core.scala", "package scala\ntrait Any\n")],
        );
        let (artifact_sha256, _) = sha256_file(&artifact).unwrap();
        let valid = pinned_spec(
            "fixture",
            "1.0.0",
            "maven",
            PinnedPackKind::ScalaSourceJar,
            PinnedArtifact {
                file_name: "artifact.jar".to_owned(),
                sha256: artifact_sha256,
                url: Some("https://example.invalid/artifact.jar".to_owned()),
                container: None,
            },
            "scala",
            "org.scala-lang:scala-library",
            vec![PinnedLookupQuery::Type {
                name: "scala.Any".to_owned(),
            }],
        );
        let generate_with = |name: &str, spec_json: &serde_json::Value| {
            let spec_path = fixture.path().join(name);
            fs::write(&spec_path, serde_json::to_vec_pretty(spec_json).unwrap()).unwrap();
            generate_release_bundle(
                &fixture.path().join("out").join(name),
                &[BundleInput {
                    spec_path,
                    artifact_path: artifact.clone(),
                }],
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            )
        };
        let valid_json = serde_json::to_value(&valid).unwrap();

        let mut pinned_engine_gate = valid_json.clone();
        pinned_engine_gate["compatibility"]["bifrost"] = serde_json::json!("=0.12.0");
        let error = generate_with("engine-gated-generated.json", &pinned_engine_gate).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must omit compatibility.bifrost"),
            "{error}"
        );

        let mut unknown_family = valid_json.clone();
        unknown_family["kind"] = serde_json::json!({ "artifact_kind": "nuget_package" });
        let error = generate_with("unknown-family.json", &unknown_family).unwrap_err();
        assert!(error.to_string().contains("parse spec"), "{error}");

        let mut missing_license = valid_json.clone();
        missing_license
            .as_object_mut()
            .unwrap()
            .remove("license")
            .unwrap();
        let error = generate_with("missing-license.json", &missing_license).unwrap_err();
        assert!(error.to_string().contains("license"), "{error}");

        let mut placeholder_license = valid_json.clone();
        placeholder_license["license"] = serde_json::json!("NOASSERTION");
        let error = generate_with("placeholder-license.json", &placeholder_license).unwrap_err();
        assert!(error.to_string().contains("SPDX"), "{error}");

        let mut empty_provenance = valid_json.clone();
        empty_provenance["provenance"]["source"] = serde_json::json!("");
        let error = generate_with("empty-provenance.json", &empty_provenance).unwrap_err();
        assert!(error.to_string().contains("provenance"), "{error}");

        let mut empty_stubs = valid_json.clone();
        empty_stubs["kind"] = serde_json::json!({ "artifact_kind": "python_stub", "stubs": [] });
        let error = generate_with("empty-stubs.json", &empty_stubs).unwrap_err();
        assert!(error.to_string().contains("stub"), "{error}");

        let mut non_stub_source = valid_json.clone();
        non_stub_source["kind"] = serde_json::json!({
            "artifact_kind": "python_stub",
            "stubs": ["module.py"]
        });
        let error = generate_with("non-stub-source.json", &non_stub_source).unwrap_err();
        assert!(error.to_string().contains(".pyi"), "{error}");
    }

    #[test]
    fn release_notice_validation_rejects_unsafe_duplicate_and_unsorted_sources() {
        let asset = ReleaseAsset {
            path: "notices/example.txt".to_owned(),
            sha256: sha256_bytes(b"notice"),
            bytes: 6,
        };
        let notice = |source_path: &str| ReleaseNotice {
            source_path: source_path.to_owned(),
            asset: asset.clone(),
        };
        assert!(validate_release_notices(&[notice("../NOTICE.txt")]).is_err());
        assert!(validate_release_notices(&[notice("z.txt"), notice("a.txt")]).is_err());
        assert!(validate_release_notices(&[notice("NOTICE.txt"), notice("NOTICE.txt")]).is_err());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "39f8b66779f6: release verification accepted alias cycles across shards"
    )]
    fn release_pack_reader_rejects_cross_shard_alias_cycles() {
        use brokk_bifrost_analysis::analyzer::semantic_model::artifact::{
            canonical_json, compiled_from_wire, content_digest, manifest_content_digest,
            manifest_semantic_digest, payload_inventory, read_shard_wire, semantic_digest,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            AuthoredPayload, CompiledPayload, CompressionPolicy, TypeRef,
        };
        let mut authored: AuthoredSemanticModelPack = serde_json::from_value(serde_json::json!({
            "schema_version":32,"pack_id":"test.aliases","version":"1.0.0",
            "producer":{"name":"test-only","version":"1.0.0"},"language":"java","ecosystem":"maven",
            "compatibility":{"toolchains":[]},"provenance":{"source":"test-only aliases"},
            "license":"NOASSERTION","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"aliases.0","activation":[{"targets":["test-only"]}],"payload":{"kind":"declaration_facts","types":[{
                "id":"alias.0","name":"example.First","type_kind":"type_alias","visibility":"public",
                "alias_target":{"kind":"named","name":"java.lang.String"},
                "locator":{"kind":"artifact","path":"test-only","symbol":"example.First"}
            }],"members":[],"relations":[]}}]
        })).unwrap();
        let mut second = authored.shards[0].clone();
        second.id = "aliases.1".into();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut second.payload else {
            unreachable!()
        };
        types[0].id = "alias.1".into();
        types[0].name = "example.Second".into();
        authored.shards.push(second);
        let mut pack = compile_pack(
            &authored,
            &CompilerOptions {
                compression: CompressionPolicy::AlwaysRaw,
                ..CompilerOptions::default()
            },
        )
        .unwrap();
        let root = tempdir().unwrap();
        let mut indexed = Vec::new();
        let mut hydrated = Vec::new();
        for (index, artifact) in pack.shards.iter_mut().enumerate() {
            let (wire, _) = read_shard_wire(
                &artifact.descriptor,
                &artifact.bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            let mut shard = compiled_from_wire(wire);
            let CompiledPayload::DeclarationFacts { types, .. } = &mut shard.payload else {
                unreachable!()
            };
            Arc::make_mut(&mut types[0]).alias_target = Some(TypeRef::Declared {
                id: format!("alias.{}", 1 - index),
                arguments: vec![],
                nullable: false,
            });
            artifact.bytes = canonical_json(&shard).unwrap();
            let descriptor = &mut artifact.descriptor;
            descriptor.referenced_ids = payload_inventory(&shard.payload).1;
            descriptor.raw_size = artifact.bytes.len() as u64;
            descriptor.stored_size = descriptor.raw_size;
            descriptor.content_sha256 = content_digest(&artifact.bytes);
            descriptor.stored_sha256 = descriptor.content_sha256.clone();
            descriptor.semantic_sha256 = semantic_digest(&shard).unwrap();
            hydrated.push(
                brokk_bifrost_analysis::analyzer::semantic_model::catalog::ValidatedShard {
                    diagnostics: Vec::new(),
                    descriptor: descriptor.clone(),
                    bytes: artifact.bytes.clone(),
                    selectors: shard.activation().to_vec(),
                    decoded: shard,
                    census: Default::default(),
                },
            );
            let path = format!("shard-{index}.json");
            fs::write(root.path().join(&path), &artifact.bytes).unwrap();
            indexed.push(ReleaseShard {
                shard_id: descriptor.shard_id.clone(),
                asset: ReleaseAsset {
                    path,
                    sha256: descriptor.stored_sha256.clone(),
                    bytes: descriptor.stored_size,
                },
                encoding: descriptor.encoding,
                raw_bytes: descriptor.raw_size,
                records: descriptor.record_count,
                semantic_sha256: descriptor.semantic_sha256.clone(),
                content_sha256: descriptor.content_sha256.clone(),
            });
        }
        pack.manifest.shards = pack
            .shards
            .iter()
            .map(|shard| shard.descriptor.clone())
            .collect();
        pack.manifest.semantic_sha256 = manifest_semantic_digest(&pack.manifest).unwrap();
        pack.manifest.content_sha256 = manifest_content_digest(&pack.manifest).unwrap();
        let bytes = canonical_json(&pack.manifest).unwrap();
        let invariant_error = match brokk_bifrost_analysis::analyzer::semantic_model::catalog::admit_certified_hydration(&bytes, &pack.manifest, hydrated, &DecodeLimits::default()) {
            Ok(_) => panic!("cross-shard alias cycle must fail certified hydration"), Err(error) => error,
        };
        assert!(
            invariant_error
                .to_string()
                .contains("declaration.alias_target_cycle")
        );
        let error = match read_compiled_pack_from_manifest(
            root.path(),
            "test.aliases",
            pack.manifest,
            bytes,
            &indexed,
        ) {
            Ok(_) => panic!("invalid aliases must fail"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("declaration.alias_target_cycle"),
            "{error}"
        );
    }
}
