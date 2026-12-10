//! The PHP external-pack producers.
//!
//! Two producers live here and share one tree-sitter PHP declaration walk
//! (`super::source_artifact::project_php_source`).
//!
//! [`PhpDependencyPackAdapter`] and [`ComposerPackagePackProducer`] read a
//! Composer package's real sources. Discovery hands the adapter one exact
//! source set per autoload rule; the adapter parses each PHP file and merges
//! the declarations into one pack for the package.
//!
//! [`PhpDeclarationStubPackProducer`] reads a pinned tree of plain PHP
//! declaration stubs describing the PHP runtime itself. Its declarations take
//! the `php` ecosystem rather than the `composer` one, so a builtin class and
//! a vendor class of the same name stay distinct identities.

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::dependency_support::append_producer_diagnostics as append_diagnostics;

use brokk_bifrost_analysis::analyzer::dependency_support::dependency_locator_path as locator_path;

use brokk_bifrost_analysis::analyzer::dependency_support::failed_dependency_pack_production as failed;

use brokk_bifrost_analysis::analyzer::semantic_model::ActivationSelector;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyArtifactRole;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::ExactDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::NameSelector;

use brokk_bifrost_analysis::analyzer::semantic_model::Producer;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency;

use brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION;

use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_core::hash::HashMap;

use crate::analyzer::php::source_artifact::COMPOSER_ECOSYSTEM;

use crate::analyzer::php::source_artifact::PhpAutoloadRule;

use crate::analyzer::php::source_artifact::PhpDeclarationMarker;

use crate::analyzer::php::source_artifact::PhpDeclarationNote;

use crate::analyzer::php::source_artifact::PhpProjectionOrigin;

use crate::analyzer::php::source_artifact::PhpSourceProjection;

use crate::analyzer::php::source_artifact::is_php_entry;

use crate::analyzer::php::source_artifact::project_php_source;

const PHP_PACK_PRODUCER_VERSION: u32 = 2;

fn php_pack_producer_version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{}+php-pack-{PHP_PACK_PRODUCER_VERSION}",
            env!("CARGO_PKG_VERSION")
        )
    });
    VERSION.as_str()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PhpDependencyPackAdapter;

impl DependencyPackAdapter for PhpDependencyPackAdapter {
    fn adapter_name(&self) -> &str {
        "bifrost-php-dependency"
    }

    fn adapter_version(&self) -> &str {
        php_pack_producer_version()
    }

    fn producer(&self) -> Producer {
        Producer {
            name: "bifrost-composer-package".to_owned(),
            version: self.adapter_version().to_owned(),
        }
        .with_dependency_revision()
    }

    fn can_produce(&self, dependency: &ResolvedDependency) -> bool {
        dependency.evidence.language == "php"
            && dependency.evidence.ecosystem == COMPOSER_ECOSYSTEM
            && dependency
                .artifacts
                .iter()
                .any(|artifact| artifact.kind == ExternalArtifactKind::ComposerPackageSourceSet)
    }

    fn produce(
        &self,
        dependency: &ResolvedDependency,
        artifacts: &[ExactDependencyArtifact],
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> DependencyPackProduction {
        if artifacts.is_empty() {
            return failed(
                "composer.artifact_count",
                "Composer production requires at least one package source set",
            );
        }
        if artifacts
            .iter()
            .any(|artifact| artifact.kind() != ExternalArtifactKind::ComposerPackageSourceSet)
        {
            return failed(
                "composer.artifact_kind",
                "Composer production requires Composer package source sets",
            );
        }

        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut types: HashMap<String, TypeFact> = HashMap::default();
        let mut type_names: HashMap<String, (String, String, usize, usize)> = HashMap::default();
        let mut members: HashMap<String, MemberFact> = HashMap::default();
        let mut complete = true;

        for artifact in artifacts {
            // The autoload rule survives as the artifact's own shape: a module
            // identity is the PSR-4 prefix, a runtime role is `files`
            // autoloading, and anything else is a classmap rule.
            let rule = match (artifact.module(), artifact.role()) {
                (Some(prefix), _) => PhpAutoloadRule::Psr4 {
                    namespace_prefix: prefix,
                },
                (None, DependencyArtifactRole::Runtime) => PhpAutoloadRule::Files,
                (None, _) => PhpAutoloadRule::Classmap,
            };
            for entry in artifact.source_entries() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    diagnostics.error(
                        "composer.projection.cancelled",
                        None,
                        "Composer declaration projection was cancelled",
                    );
                    complete = false;
                    break;
                }
                if !is_php_entry(entry.relative_path()) {
                    continue;
                }
                let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                    diagnostics.error(
                        "composer.source.encoding",
                        Some(entry.relative_path().to_owned()),
                        "PHP source entry is not valid UTF-8",
                    );
                    complete = false;
                    continue;
                };
                let projection = project_php_source(
                    artifact.sha256(),
                    entry.relative_path(),
                    source,
                    rule,
                    PhpProjectionOrigin::composer(),
                    limits,
                    cancellation,
                );
                let _notes = merge_projection(
                    projection,
                    &mut types,
                    &mut members,
                    &mut type_names,
                    &mut diagnostics,
                    &mut complete,
                    |fact, _, _| Some(fact),
                );
                if types.len().saturating_add(members.len()) >= limits.max_records {
                    diagnostics.error(
                        "limit.records",
                        Some(entry.relative_path().to_owned()),
                        format!(
                            "Composer declarations exceed the {} record limit",
                            limits.max_records
                        ),
                    );
                    complete = false;
                    break;
                }
            }
        }

        if types.is_empty() && members.is_empty() {
            diagnostics.error(
                "composer.package.no_declarations",
                None,
                "Composer package autoloads no projectable PHP declarations",
            );
            complete = false;
        }
        if complete
            && diagnostics.is_empty()
            && !link_member_types(&types, &mut members, cancellation)
        {
            diagnostics.error(
                "composer.projection.cancelled",
                None,
                "PHP declaration projection was cancelled",
            );
            complete = false;
        }
        let completeness = if complete && diagnostics.is_empty() {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let mut types = types.into_values().collect::<Vec<_>>();
        let mut members = members.into_values().collect::<Vec<_>>();
        types.sort_by(|left, right| left.id.cmp(&right.id));
        members.sort_by(|left, right| left.id.cmp(&right.id));

        let activation = vec![ActivationSelector {
            production_input_digest: None,
            package: dependency
                .evidence
                .package
                .as_ref()
                .map(|coordinate| NameSelector {
                    name: coordinate.name.clone(),
                    version: coordinate
                        .version
                        .as_ref()
                        .map(|version| format!("={version}")),
                }),
            module: None,
            toolchain: None,
            targets: Vec::new(),
            configurations: dependency
                .evidence
                .configuration
                .clone()
                .into_iter()
                .collect(),
            artifact_sha256: None,
        }];
        let source = dependency
            .provenance
            .iter()
            .find(|entry| entry.key == "composer.dist_url" || entry.key == "composer.source_url")
            .map(|entry| entry.value.clone())
            .unwrap_or_else(|| "exact Composer package".to_owned());
        let revision = dependency
            .provenance
            .iter()
            .find(|entry| {
                entry.key == "composer.dist_reference" || entry.key == "composer.source_reference"
            })
            .map(|entry| entry.value.clone());

        DependencyPackProduction {
            loss_report: Default::default(),
            pack: (!types.is_empty() || !members.is_empty()).then(|| AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_verified_slots(
                    ExternalArtifactKind::ComposerPackageSourceSet, &brokk_bifrost_analysis::analyzer::semantic_model::dependency::verified_raw_slots(artifacts))),
                schema_version: SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: "bifrost.external.php".to_owned(),
                version: php_pack_producer_version().to_owned(),
                producer: self.producer(),
                language: "php".to_owned(),
                ecosystem: COMPOSER_ECOSYSTEM.to_owned(),
                compatibility: Compatibility {
                    bifrost: None,
                    toolchains: Vec::new(),
                },
                provenance: Provenance { rust_artifact_approximation: None, source, revision },
                license: "NOASSERTION".to_owned(),
                completeness,
                safety: Safety {
                    generated_code_only: false,
                    review_required: false,
                },
                carried_sources: Vec::new(),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards: vec![AuthoredShard {
                    id: "declarations.php.external".to_owned(),
                    activation,
                    payload: AuthoredPayload::DeclarationFacts {
assembly_identity: None,
type_forwards: Vec::new(),
                        types,
                        members,
                        relations: Vec::new(),
                    },
                    runtime_values: None,
                    runtime_contracts: None,
                    collection_flows: None,
                    deferred_yields: None,
                    conditional_type_refinements: None,
                    callable_values: None,
                    macro_effects: None,
                }],
            }),
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

/// One Composer autoload rule as a pinned release spec declares it.
///
/// A workspace dependency learns its autoload rules from an installed
/// package's `composer.lock`/`installed.json` autoload block. A pinned spec
/// names the rule and the files it admits explicitly instead, exactly as the
/// pinned Go module names its packages: the structure is spec-authored, not
/// derived from an on-disk vendor tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComposerPinnedAutoloadRule {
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

impl ComposerPinnedAutoloadRule {
    fn files(&self) -> &[String] {
        match self {
            Self::Psr4 { files, .. } | Self::Classmap { files } | Self::Files { files } => files,
        }
    }

    fn autoload_rule(&self) -> PhpAutoloadRule<'_> {
        match self {
            Self::Psr4 {
                namespace_prefix, ..
            } => PhpAutoloadRule::Psr4 { namespace_prefix },
            Self::Classmap { .. } => PhpAutoloadRule::Classmap,
            Self::Files { .. } => PhpAutoloadRule::Files,
        }
    }
}

/// Produce one pack from a pinned exact source set of Composer package
/// sources, grouped into autoload rules the spec names explicitly.
#[derive(Debug, Clone, Copy, Default)]
pub struct ComposerPackagePackProducer;

impl ComposerPackagePackProducer {
    pub fn produce_loaded_source_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        rules: &[ComposerPinnedAutoloadRule],
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::ComposerPackageSourceSet {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "Composer package producer requires a Composer source-set artifact"
                        .to_owned(),
                },
                limits,
            );
        }
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut types: HashMap<String, TypeFact> = HashMap::default();
        let mut type_names: HashMap<String, (String, String, usize, usize)> = HashMap::default();
        let mut members: HashMap<String, MemberFact> = HashMap::default();
        let mut complete = true;

        for rule in rules {
            let autoload_rule = rule.autoload_rule();
            for path in rule.files() {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    diagnostics.error(
                        "composer.projection.cancelled",
                        None,
                        "Composer declaration projection was cancelled",
                    );
                    complete = false;
                    break;
                }
                let Some(entry) = artifact
                    .source_entries()
                    .iter()
                    .find(|entry| entry.relative_path() == path)
                else {
                    diagnostics.error(
                        "composer.declarations.missing",
                        Some(path.clone()),
                        "pinned Composer source set does not contain its declared file",
                    );
                    complete = false;
                    continue;
                };
                if !is_php_entry(entry.relative_path()) {
                    continue;
                }
                let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                    diagnostics.error(
                        "composer.source.encoding",
                        Some(path.clone()),
                        "PHP source entry is not valid UTF-8",
                    );
                    complete = false;
                    continue;
                };
                let projection = project_php_source(
                    artifact.sha256(),
                    entry.relative_path(),
                    source,
                    autoload_rule,
                    PhpProjectionOrigin::composer(),
                    limits,
                    cancellation,
                );
                let _notes = merge_projection(
                    projection,
                    &mut types,
                    &mut members,
                    &mut type_names,
                    &mut diagnostics,
                    &mut complete,
                    |fact, _, _| Some(fact),
                );
                if types.len().saturating_add(members.len()) >= limits.max_records {
                    diagnostics.error(
                        "limit.records",
                        Some(path.clone()),
                        format!(
                            "Composer declarations exceed the {} record limit",
                            limits.max_records
                        ),
                    );
                    complete = false;
                    break;
                }
            }
        }

        if types.is_empty() && members.is_empty() {
            diagnostics.error(
                "composer.package.no_declarations",
                None,
                "Composer package autoloads no projectable PHP declarations",
            );
            complete = false;
        }
        if complete
            && diagnostics.is_empty()
            && !link_member_types(&types, &mut members, cancellation)
        {
            diagnostics.error(
                "composer.projection.cancelled",
                None,
                "PHP declaration projection was cancelled",
            );
            complete = false;
        }
        let completeness = if complete && diagnostics.is_empty() {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let mut types = types.into_values().collect::<Vec<_>>();
        let mut members = members.into_values().collect::<Vec<_>>();
        types.sort_by(|left, right| left.id.cmp(&right.id));
        members.sort_by(|left, right| left.id.cmp(&right.id));

        let mut activation = request.activation.clone();
        for selector in &mut activation {
            selector.artifact_sha256 = Some(artifact.sha256().to_owned());
        }
        ArtifactProduction {
            loss_report: Default::default(),
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: (!types.is_empty() || !members.is_empty()).then(|| AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(request.artifact_kind, artifact)),
schema_version: SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: request.pack_id.clone(),
                version: request.pack_version.clone(),
                producer: Producer {
                    name: "bifrost-composer-package".to_owned(),
                    version: php_pack_producer_version().to_owned(),
                },
                language: "php".to_owned(),
                ecosystem: request.ecosystem.clone(),
                compatibility: request.compatibility.clone(),
                provenance: request.provenance.clone(),
                license: request.license.clone(),
                completeness,
                safety: request.safety.clone(),
                carried_sources: Vec::new(),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards: vec![AuthoredShard {
                    id: "declarations.php.external".to_owned(),
                    activation,
                    payload: AuthoredPayload::DeclarationFacts {
assembly_identity: None,
type_forwards: Vec::new(),
                        types,
                        members,
                        relations: Vec::new(),
                    },
                    runtime_values: None,
                    runtime_contracts: None,
                    collection_flows: None,
                    deferred_yields: None,
                    conditional_type_refinements: None,
                    callable_values: None,
                    macro_effects: None,
                }],
            }),
            completeness,
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

/// The prefix `phpstorm-stubs` gives a function whose real name is a PHP
/// reserved word, which no PHP program can call under the stubbed spelling.
const PHP_STUB_RESERVED_PREFIX: &str = "PS_UNRESERVE_PREFIX_";

/// The stub attribute that states a declaration's type depends on the runtime
/// version. This producer publishes the natively written type and reports the
/// declaration as read incompletely.
const PHP_STUB_LANGUAGE_LEVEL_ATTRIBUTE: &str = "LanguageLevelTypeAware";

/// The stub attribute that states a declaration or parameter exists only for
/// some runtime versions. This producer evaluates no such window.
const PHP_STUB_AVAILABILITY_ATTRIBUTE: &str = "PhpStormStubsElementAvailable";

/// Produce one pack from a pinned exact source set of plain PHP declaration
/// stubs: PHP source that states the runtime's classes, interfaces, traits,
/// enums, constants and functions with native signatures and empty bodies.
///
/// This is not the Composer producer with a different input. A Composer
/// package's sources are the code that runs; a stub tree is a description of
/// code that is not in any file the workspace can index, so its declarations
/// take the `php` runtime ecosystem rather than the `composer` one, and the
/// producer must account for everything the stub dialect states that a plain
/// PHP declaration walk cannot model.
#[derive(Debug, Clone, Copy, Default)]
pub struct PhpDeclarationStubPackProducer;

impl PhpDeclarationStubPackProducer {
    pub fn produce_loaded_source_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        stubs: &[String],
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::PhpDeclarationStub {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message:
                        "PHP declaration-stub producer requires a PHP stub source-set artifact"
                            .to_owned(),
                },
                limits,
            );
        }
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut types: HashMap<String, TypeFact> = HashMap::default();
        let mut type_names: HashMap<String, (String, String, usize, usize)> = HashMap::default();
        let mut members: HashMap<String, MemberFact> = HashMap::default();
        let mut complete = true;

        for path in stubs {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                diagnostics.error(
                    "php.stub.projection.cancelled",
                    None,
                    "PHP declaration-stub projection was cancelled",
                );
                complete = false;
                break;
            }
            let Some(entry) = artifact
                .source_entries()
                .iter()
                .find(|entry| entry.relative_path() == path)
            else {
                diagnostics.error(
                    "php.stub.declarations.missing",
                    Some(path.clone()),
                    "pinned PHP stub source set does not contain its declared file",
                );
                complete = false;
                continue;
            };
            if !is_php_entry(entry.relative_path()) {
                diagnostics.error(
                    "php.stub.declarations.not_php",
                    Some(path.clone()),
                    "pinned PHP stub source set names a file that is not PHP source",
                );
                complete = false;
                continue;
            }
            let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                diagnostics.error(
                    "php.stub.source.encoding",
                    Some(path.clone()),
                    "PHP stub source entry is not valid UTF-8",
                );
                complete = false;
                continue;
            };
            // A stub tree has no autoload rules: nothing installs it, and its
            // paths carry no PSR-4 promise, so the classmap rule -- "whatever
            // this file declares" -- is the only honest reading.
            let projection = project_php_source(
                artifact.sha256(),
                entry.relative_path(),
                source,
                PhpAutoloadRule::Classmap,
                PhpProjectionOrigin::php_runtime_stub(),
                limits,
                cancellation,
            );
            let mut dropped = Vec::new();
            let notes = merge_projection(
                projection,
                &mut types,
                &mut members,
                &mut type_names,
                &mut diagnostics,
                &mut complete,
                |fact, diagnostics, complete| {
                    // A reserved-word stub names a construct PHP parses as
                    // syntax, not a callable any program can name.
                    if fact.name.starts_with(PHP_STUB_RESERVED_PREFIX) {
                        diagnostics.warning_for_declaration(
                            "php.stub.reserved_prefix",
                            Some(path.clone()),
                            fact.id.clone(),
                            format!(
                                "PHP stub function {} names a reserved construct and is not published",
                                fact.name
                            ),
                        );
                        *complete = false;
                        dropped.push(fact.id.clone());
                        None
                    } else {
                        let mut fact = fact;
                        // PHP cannot overload or redeclare a function, and a
                        // stub describes the runtime that defines it, so one
                        // builtin function is its whole callable family. A
                        // workspace function of the same name in a namespace
                        // has a different owner, so this claim does not stop
                        // an unqualified call there from binding to it.
                        fact.callable_family_complete = fact.member_kind == MemberKind::Function;
                        Some(fact)
                    }
                },
            );
            for note in notes {
                if dropped.contains(&note.declaration) {
                    continue;
                }
                let (code, message) = match &note.marker {
                    PhpDeclarationMarker::Attribute(name)
                        if terminal_attribute_name(name) == PHP_STUB_LANGUAGE_LEVEL_ATTRIBUTE =>
                    {
                        (
                            "php.stub.language_level_type",
                            "PHP stub declaration states a version-dependent type this producer \
                             publishes as written"
                                .to_owned(),
                        )
                    }
                    PhpDeclarationMarker::Attribute(name)
                        if terminal_attribute_name(name) == PHP_STUB_AVAILABILITY_ATTRIBUTE =>
                    {
                        (
                            "php.stub.element_availability",
                            "PHP stub declaration states an availability window this producer \
                             does not evaluate"
                                .to_owned(),
                        )
                    }
                    // Every other attribute (`Pure`, `Deprecated`, `ArrayShape`,
                    // `TentativeType`) leaves the declaration's identity and
                    // signature exactly as written, so it needs no marker.
                    PhpDeclarationMarker::Attribute(_) => continue,
                    PhpDeclarationMarker::DuplicateParameterName(parameter) => (
                        "php.stub.version_variant_parameter",
                        format!(
                            "PHP stub callable states parameter {parameter} more than once for \
                             different runtime versions; the projection keeps the first spelling"
                        ),
                    ),
                    PhpDeclarationMarker::DocblockOnlyMembers => (
                        "php.stub.docblock_only_member",
                        "PHP stub type states members only in its docblock; the published surface \
                         is not all of it"
                            .to_owned(),
                    ),
                };
                diagnostics.warning_for_declaration(
                    code,
                    Some(path.clone()),
                    note.declaration.clone(),
                    message,
                );
                complete = false;
            }
            if types.len().saturating_add(members.len()) >= limits.max_records {
                diagnostics.error(
                    "limit.records",
                    Some(path.clone()),
                    format!(
                        "PHP stub declarations exceed the {} record limit",
                        limits.max_records
                    ),
                );
                complete = false;
                break;
            }
        }

        if types.is_empty() && members.is_empty() {
            diagnostics.error(
                "php.stub.no_declarations",
                None,
                "pinned PHP stub source set declares nothing projectable",
            );
            complete = false;
        }
        if complete
            && diagnostics.is_empty()
            && !link_member_types(&types, &mut members, cancellation)
        {
            diagnostics.error(
                "php.stub.projection.cancelled",
                None,
                "PHP declaration projection was cancelled",
            );
            complete = false;
        }
        let completeness = if complete && diagnostics.is_empty() {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let mut types = types.into_values().collect::<Vec<_>>();
        let mut members = members.into_values().collect::<Vec<_>>();
        types.sort_by(|left, right| left.id.cmp(&right.id));
        members.sort_by(|left, right| left.id.cmp(&right.id));

        // A source-set digest proves the exact model input, not an installed
        // PHP dependency, so the caller's activation selector is kept as
        // written. Stamping the stub tree's digest here would pin activation
        // to evidence naming that digest, which a workspace never publishes:
        // the runtime dependency a workspace declares is artifact-less. The
        // Composer producer above stamps its digest precisely because there
        // the artifact really is installed in the analyzed workspace.
        let activation = request.activation.clone();
        ArtifactProduction {
            loss_report: Default::default(),
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: (!types.is_empty() || !members.is_empty()).then(|| AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(request.artifact_kind, artifact)),
schema_version: SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: request.pack_id.clone(),
                version: request.pack_version.clone(),
                producer: Producer {
                    name: "bifrost-php-declaration-stub".to_owned(),
                    version: php_pack_producer_version().to_owned(),
                },
                language: "php".to_owned(),
                ecosystem: request.ecosystem.clone(),
                compatibility: request.compatibility.clone(),
                provenance: request.provenance.clone(),
                license: request.license.clone(),
                completeness,
                safety: request.safety.clone(),
                carried_sources: Vec::new(),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards: vec![AuthoredShard {
                    id: "declarations.php.builtin".to_owned(),
                    activation,
                    payload: AuthoredPayload::DeclarationFacts {
assembly_identity: None,
type_forwards: Vec::new(),
                        types,
                        members,
                        relations: Vec::new(),
                    },
                    runtime_values: None,
                    runtime_contracts: None,
                    collection_flows: None,
                    deferred_yields: None,
                    conditional_type_refinements: None,
                    callable_values: None,
                    macro_effects: None,
                }],
            }),
            completeness,
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

/// The last segment of a resolved attribute identity.
///
/// The projection resolves an attribute name through the file's `use`
/// bindings and stores it in Bifrost's dotted qualified form, so a plain
/// import and an aliased one both produce
/// `JetBrains.PhpStorm.Internal.PhpStormStubsElementAvailable`. The terminal
/// segment is the attribute's own name, which is what the rules above match.
fn terminal_attribute_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

fn link_member_types(
    types: &HashMap<String, TypeFact>,
    members: &mut HashMap<String, MemberFact>,
    cancellation: Option<&CancellationToken>,
) -> bool {
    link_member_types_while(types, members, || {
        !cancellation.is_some_and(CancellationToken::is_cancelled)
    })
}

fn link_member_types_while(
    types: &HashMap<String, TypeFact>,
    members: &mut HashMap<String, MemberFact>,
    mut keep_going: impl FnMut() -> bool,
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::{TypeKind, TypeRef};
    if !keep_going() {
        return false;
    }
    let mut names: HashMap<String, Option<String>> = HashMap::default();
    for fact in types
        .values()
        .filter(|fact| fact.type_kind != TypeKind::Module)
    {
        if !keep_going() {
            return false;
        }
        names
            .entry(fact.name.to_ascii_lowercase())
            .and_modify(|entry| *entry = None)
            .or_insert_with(|| Some(fact.id.clone()));
    }
    let mut staged = Vec::new();
    for (key, fact) in members.iter() {
        if !keep_going() {
            return false;
        }
        if let Some(signature) = &fact.signature {
            let mut linked = signature.clone();
            let mut changed = false;
            for ty in linked
                .parameters
                .iter_mut()
                .map(|p| &mut p.r#type)
                .chain(linked.returns.iter_mut())
            {
                if let TypeRef::Named {
                    name,
                    arguments,
                    nullable,
                } = ty
                    && let Some(Some(id)) = names.get(&name.to_ascii_lowercase())
                {
                    *ty = TypeRef::Declared {
                        id: id.clone(),
                        arguments: std::mem::take(arguments),
                        nullable: *nullable,
                    };
                    changed = true;
                }
            }
            if changed {
                staged.push((key.clone(), linked));
            }
        }
    }
    if !keep_going() {
        return false;
    }
    for (key, signature) in staged {
        members
            .get_mut(&key)
            .expect("member remains present during linking")
            .signature = Some(signature);
    }
    true
}

fn merge_projection(
    projection: PhpSourceProjection,
    types: &mut HashMap<String, TypeFact>,
    members: &mut HashMap<String, MemberFact>,
    type_names: &mut HashMap<String, (String, String, usize, usize)>,
    diagnostics: &mut BoundedProducerDiagnostics,
    complete: &mut bool,
    mut include_member: impl FnMut(
        MemberFact,
        &mut BoundedProducerDiagnostics,
        &mut bool,
    ) -> Option<MemberFact>,
) -> Vec<PhpDeclarationNote> {
    *complete &= projection.complete && projection.suppressed_diagnostics.total() == 0;
    append_diagnostics(diagnostics, projection.diagnostics);
    assert_eq!(projection.types.len(), projection.type_occurrences.len());
    for (fact, occurrence) in projection
        .types
        .into_iter()
        .zip(projection.type_occurrences)
    {
        if fact.type_kind != brokk_bifrost_analysis::analyzer::semantic_model::TypeKind::Module {
            let key = fact.name.to_ascii_lowercase();
            let occurrence = occurrence.expect("declaration has a source occurrence");
            if let Some(first) = type_names.get(&key) {
                if first != &occurrence {
                    diagnostics.warning("composer.declaration.conflict", Some(locator_path(&fact.locator).to_owned()),
                    format!("Composer package declares {} more than once; the first declaration came from source content {} at {} bytes {}..{}", fact.name, first.0, first.1, first.2, first.3));
                    *complete = false;
                }
            } else {
                type_names.insert(key, occurrence);
            }
        }
        types.entry(fact.id.clone()).or_insert(fact);
    }
    for fact in projection.members {
        if let Some(fact) = include_member(fact, diagnostics, complete) {
            members.entry(fact.id.clone()).or_insert(fact);
        }
    }
    projection.notes
}

#[cfg(test)]
pub(crate) mod fixture {
    use std::fs;
    use std::path::PathBuf;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::sha256_hex;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::config::PhpAnalyzerConfig;

    use brokk_bifrost_core::analyzer::config::PhpDependencyApiEvidence;

    use brokk_bifrost_core::analyzer::project::TestProject;

    /// One Composer package to install into a fixture vendor tree.
    pub(crate) struct PackageSpec<'a> {
        pub name: &'a str,
        pub version: &'a str,
        pub reference: &'a str,
        pub autoload: &'a str,
        pub files: &'a [(&'a str, &'a str)],
    }

    /// An installed Composer vendor tree with a matching lock and installed.json.
    pub(crate) struct VendorFixture {
        pub _temp: tempfile::TempDir,
        pub root: PathBuf,
        pub project: TestProject,
        pub config: PhpAnalyzerConfig,
    }

    impl VendorFixture {
        pub(crate) fn new(packages: &[PackageSpec<'_>]) -> Self {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("project");
            fs::create_dir_all(root.join("vendor/composer")).unwrap();
            let package_metadata = packages
                .iter()
                .map(
                    |package| brokk_bifrost_analysis::test_support::ComposerPackageMetadata {
                        name: package.name,
                        version: package.version,
                        reference: package.reference.to_owned(),
                        autoload: package.autoload,
                    },
                )
                .collect::<Vec<_>>();
            for package in packages {
                let install_dir = root.join("vendor").join(package.name);
                for (path, source) in package.files {
                    let absolute = install_dir.join(path);
                    fs::create_dir_all(absolute.parent().unwrap()).unwrap();
                    fs::write(absolute, source).unwrap();
                }
            }
            let (lockfile, installed_json) =
                brokk_bifrost_analysis::test_support::composer_fixture_metadata(&package_metadata);
            fs::write(root.join("composer.lock"), &lockfile).unwrap();
            fs::write(root.join("vendor/composer/installed.json"), &installed_json).unwrap();
            fs::write(root.join("main.php"), "<?php\n").unwrap();

            let project = TestProject::new(&root, Language::Php);
            let config = PhpAnalyzerConfig {
                dependency_api_evidence: vec![PhpDependencyApiEvidence {
                    lockfile_path: PathBuf::from("composer.lock"),
                    lockfile_sha256: sha256_hex(lockfile.as_bytes()),
                    installed_json_path: Some(PathBuf::from("vendor/composer/installed.json")),
                    installed_json_sha256: Some(sha256_hex(installed_json.as_bytes())),
                    php_version: "8.3.0".to_owned(),
                    approved_vendor_roots: vec![PathBuf::from("vendor")],
                    include_dev_packages: false,
                }],
            };
            Self {
                _temp: temp,
                root,
                project,
                config,
            }
        }
    }

    pub(crate) const WIDGET_PSR4: &str = r#"<?php
namespace Vendor\Widget;

use Vendor\Widget\Contracts\Renderable;

abstract class Widget implements Renderable {
    public const MODE = 'fast';
    protected string $label;
    public function __construct(string $label) { $this->label = $label; }
    public function render(int $width): string { return $this->label; }
    private function hidden(): void {}
    public static function create(string $label): static { return new static($label); }
}
"#;

    pub(crate) const RENDERABLE_PSR4: &str = r#"<?php
namespace Vendor\Widget\Contracts;

interface Renderable {
    public function render(int $width): string;
}
"#;

    pub(crate) const LEGACY_CLASSMAP: &str = r#"<?php
class Vendor_Widget_Legacy {
    public function legacyCall(): void {}
}
"#;

    pub(crate) const HELPERS_FILES: &str = r#"<?php
namespace Vendor\Widget;

function widget_render(Widget $widget): string { return $widget->render(10); }
"#;

    pub(crate) fn widget_package() -> PackageSpec<'static> {
        PackageSpec {
            name: "vendor/widget",
            version: "1.2.3",
            reference: "ref-widget",
            autoload: r#"{"psr-4":{"Vendor\\Widget\\":"src/"},"classmap":["legacy/"],"files":["helpers.php"]}"#,
            files: &[
                ("src/Widget.php", WIDGET_PSR4),
                ("src/Contracts/Renderable.php", RENDERABLE_PSR4),
                ("helpers.php", HELPERS_FILES),
                ("legacy/Vendor_Widget_Legacy.php", LEGACY_CLASSMAP),
            ],
        }
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::php::external::fixture::PackageSpec;

    use crate::analyzer::php::external::fixture::VendorFixture;

    use crate::analyzer::php::external::fixture::widget_package;

    use crate::analyzer::php::external::*;

    use brokk_bifrost_core::analyzer::project::Project;

    use crate::analyzer::php::resolve_php_semantic_pack_dependencies;

    use brokk_bifrost_analysis::analyzer::semantic_model::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::prepare_discovered_dependency_semantic_packs;

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "847cee536608: quicksilver round 9 on brokk-bifrost-php: projected mixed-case PHP constructors were classified as methods"
    )]
    fn composer_projection_classifies_mixed_case_constructor_names() {
        let projection = crate::analyzer::php::source_artifact::project_php_source(
            "artifact",
            "src/Thing.php",
            "<?php namespace Vendor\\Thing; class Thing { public function __Construct() {} }",
            crate::analyzer::php::source_artifact::PhpAutoloadRule::Classmap,
            crate::analyzer::php::source_artifact::PhpProjectionOrigin::composer(),
            &ArtifactProducerLimits::default(),
            None,
        );

        assert_eq!(projection.members.len(), 1);
        assert_eq!(projection.members[0].name, "__Construct");
        assert_eq!(projection.members[0].member_kind, MemberKind::Constructor);
    }

    #[test]
    fn composer_discovery_binds_lockfile_vendor_roots_and_autoload_rules() {
        let fixture = VendorFixture::new(&[widget_package()]);
        let limits = DependencyPackLimits::default();

        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );

        assert!(discovery.complete, "{:#?}", discovery.diagnostics);
        assert_eq!(discovery.dependencies.len(), 1);
        let dependency = &discovery.dependencies[0];
        assert_eq!(dependency.evidence.language, "php");
        assert_eq!(dependency.evidence.ecosystem, "composer");
        assert_eq!(
            dependency.evidence.package.as_ref().unwrap().name,
            "vendor/widget"
        );
        assert_eq!(dependency.evidence.configuration.as_deref(), Some("8.3.0"));
        // One artifact per autoload rule: PSR-4, then classmap, then files.
        assert_eq!(dependency.artifacts.len(), 3, "{:#?}", dependency.artifacts);
        assert_eq!(
            dependency.artifacts[0].module.as_deref(),
            Some("Vendor.Widget")
        );
        assert_eq!(
            dependency.artifacts[0].role,
            DependencyArtifactRole::Declarations
        );
        assert_eq!(
            dependency.artifacts[2].role,
            DependencyArtifactRole::Runtime
        );
        assert!(
            dependency
                .provenance
                .iter()
                .any(|entry| entry.key == "composer.dist_reference" && entry.value == "ref-widget"),
            "{:#?}",
            dependency.provenance
        );
    }

    #[test]
    fn dependency_files_are_read_through_the_pack_pipeline_not_the_workspace() {
        // The acceptance criterion is that indexing a dependency never grows the
        // ordinary workspace file set: vendor sources reach the analyzer as pack
        // facts, not as ProjectFiles.
        let fixture = VendorFixture::new(&[widget_package()]);
        let limits = DependencyPackLimits::default();
        let files_before = fixture.project.all_files().unwrap();
        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();

        let prepared = prepare_discovered_dependency_semantic_packs(
            &catalog,
            &PhpDependencyPackAdapter,
            discovery,
            &limits,
            None,
        );

        assert!(prepared.complete, "{:#?}", prepared.diagnostics);
        assert_eq!(fixture.project.all_files().unwrap(), files_before);
    }

    #[test]
    fn exact_composer_package_produces_a_complete_reusable_pack() {
        let fixture = VendorFixture::new(&[widget_package()]);
        let limits = DependencyPackLimits::default();
        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();

        let prepared = prepare_discovered_dependency_semantic_packs(
            &catalog,
            &PhpDependencyPackAdapter,
            discovery,
            &limits,
            None,
        );

        assert!(prepared.complete, "{:#?}", prepared.diagnostics);
        assert_eq!(prepared.packs.len(), 1);
        assert_eq!(prepared.packs[0].completeness, Completeness::Complete);
    }

    #[test]
    fn a_psr4_path_mismatch_keeps_the_package_surface_partial() {
        // `Vendor\Widget\Widget` must autoload from `src/Widget.php`. Declaring
        // it in `src/Wrong.php` is a real Composer autoload failure, so the
        // package surface must not claim to be complete.
        let package = PackageSpec {
            name: "vendor/widget",
            version: "1.2.3",
            reference: "ref-widget",
            autoload: r#"{"psr-4":{"Vendor\\Widget\\":"src/"}}"#,
            files: &[(
                "src/Wrong.php",
                crate::analyzer::php::external::fixture::WIDGET_PSR4,
            )],
        };
        let fixture = VendorFixture::new(&[package]);
        let limits = DependencyPackLimits::default();
        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();

        let prepared = prepare_discovered_dependency_semantic_packs(
            &catalog,
            &PhpDependencyPackAdapter,
            discovery,
            &limits,
            None,
        );

        assert!(
            prepared
                .packs
                .iter()
                .all(|pack| pack.completeness == Completeness::Partial)
                || !prepared.complete,
            "{:#?}",
            prepared.diagnostics
        );
    }

    #[test]
    fn a_package_installed_outside_every_approved_root_is_rejected() {
        let mut fixture = VendorFixture::new(&[widget_package()]);
        fixture.config.dependency_api_evidence[0].approved_vendor_roots =
            vec![fixture.root.join("vendor/composer")];
        let limits = DependencyPackLimits::default();

        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );

        assert!(!discovery.complete);
        assert!(
            discovery
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "composer.package.outside_roots"),
            "{:#?}",
            discovery.diagnostics
        );
    }

    #[test]
    fn a_changed_lockfile_digest_rejects_the_evidence() {
        let mut fixture = VendorFixture::new(&[widget_package()]);
        fixture.config.dependency_api_evidence[0].lockfile_sha256 = "0".repeat(64);
        let limits = DependencyPackLimits::default();

        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );

        assert!(!discovery.complete);
        assert_eq!(
            discovery.diagnostics[0].code,
            "composer.evidence.lockfile_digest_mismatch"
        );
    }
}

/// Milestone 1 of issue #2374: the PHP declaration-stub producer.
///
/// Every test writes small stub files into a temporary tree, reads them with
/// the shared exact-source-set reader, and asserts on the facts the producer
/// publishes. Nothing here activates a pack; that is Milestone 3's subject.
#[cfg(test)]
mod declaration_stub_tests {

    use crate::analyzer::php::external::*;

    use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

    use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

    use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

    use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

    use brokk_bifrost_analysis::analyzer::semantic_model::identity::TypeIdentity;

    use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

    use brokk_bifrost_analysis::analyzer::semantic_model::producer::read_exact_source_set;

    use brokk_bifrost_analysis::analyzer::semantic_model::identity::type_declaration_id;
    use brokk_bifrost_test_macros::hardwon;
    use std::path::PathBuf;

    struct StubTree {
        _temp: tempfile::TempDir,
        artifact: ExactArtifact,
        stubs: Vec<String>,
    }

    fn stub_tree(files: &[(&str, &str)]) -> StubTree {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("stubs");
        let mut stubs = Vec::new();
        for (path, source) in files {
            let absolute = root.join(path);
            std::fs::create_dir_all(absolute.parent().unwrap()).unwrap();
            std::fs::write(absolute, source).unwrap();
            stubs.push((*path).to_owned());
        }
        let relative = stubs.iter().map(PathBuf::from).collect::<Vec<_>>();
        let artifact = read_exact_source_set(
            &root,
            &relative,
            1_000,
            32,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        StubTree {
            _temp: temp,
            artifact,
            stubs,
        }
    }

    fn stub_request() -> ArtifactProductionRequest {
        ArtifactProductionRequest {
            path: PathBuf::from("stubs"),
            artifact_kind: ExternalArtifactKind::PhpDeclarationStub,
            pack_id: "test.php-builtin".to_owned(),
            pack_version: "1.0.0".to_owned(),
            ecosystem: "php".to_owned(),
            compatibility: Compatibility {
                bifrost: None,
                toolchains: Vec::new(),
            },
            activation: vec![ActivationSelector {
                production_input_digest: None,
                package: None,
                module: None,
                toolchain: None,
                targets: Vec::new(),
                configurations: Vec::new(),
                artifact_sha256: None,
            }],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "test".to_owned(),
                revision: None,
            },
            license: "Apache-2.0".to_owned(),
            safety: Safety {
                generated_code_only: false,
                review_required: false,
            },
        }
    }

    struct Produced {
        types: Vec<TypeFact>,
        members: Vec<MemberFact>,
        diagnostics: Vec<ProducerDiagnostic>,
        completeness: Completeness,
    }

    impl Produced {
        fn type_named(&self, name: &str) -> &TypeFact {
            self.types
                .iter()
                .find(|fact| fact.name == name)
                .unwrap_or_else(|| panic!("no type named {name} in {:#?}", self.types))
        }

        fn member_named(&self, owner: &str, name: &str) -> &MemberFact {
            let owner_id = &self.type_named(owner).id;
            self.members
                .iter()
                .find(|fact| &fact.owner == owner_id && fact.name == name)
                .unwrap_or_else(|| panic!("no member {owner}::{name} in {:#?}", self.members))
        }

        fn codes(&self) -> Vec<&str> {
            self.diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect()
        }
    }

    fn produce(files: &[(&str, &str)]) -> Produced {
        let tree = stub_tree(files);
        let production = PhpDeclarationStubPackProducer.produce_loaded_source_set(
            &stub_request(),
            &ArtifactProducerLimits::default(),
            None,
            &tree.artifact,
            &tree.stubs,
        );
        let pack = production
            .pack
            .as_ref()
            .unwrap_or_else(|| panic!("no pack produced: {:#?}", production.diagnostics));
        assert_eq!(pack.language, "php");
        assert_eq!(pack.shards.len(), 1, "{:#?}", pack.shards);
        assert_eq!(pack.shards[0].id, "declarations.php.builtin");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("stub production must publish declaration facts");
        };
        Produced {
            types: types.clone(),
            members: members.clone(),
            diagnostics: production.diagnostics.clone(),
            completeness: production.completeness,
        }
    }

    #[test]
    fn signature_types_link_and_diagnostics_follow_member_identity() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let produced = produce(&[(
            "types.php",
            r#"<?php
            class Base {}
            class Widget extends Base {
                #[LanguageLevelTypeAware] public function make(): self {}
                public function base(): parent {}
                public function maybe(): Widget|null {}
                public function pair(Widget|Base $x): Widget|Base {}
                public function late(): static {}
                public Widget|Base $property;
            }
            trait T { public function method(): self {} }
        "#,
        )]);
        assert_eq!(produced.completeness, Completeness::Partial);
        let result = |owner, name| {
            produced
                .member_named(owner, name)
                .signature
                .as_ref()
                .unwrap()
        };
        assert!(
            matches!(result("Widget", "make").returns.as_ref(), Some(TypeRef::Named { name, nullable: false, .. }) if name == "Widget")
        );
        assert!(
            matches!(result("Widget", "base").returns.as_ref(), Some(TypeRef::Named { name, nullable: false, .. }) if name == "Base")
        );
        assert!(
            matches!(result("Widget", "maybe").returns.as_ref(), Some(TypeRef::Named { name, nullable: true, .. }) if name == "Widget")
        );
        for (owner, name) in [
            ("Widget", "pair"),
            ("Widget", "late"),
            ("Widget", "property"),
            ("T", "method"),
        ] {
            assert_eq!(
                result(owner, name).returns,
                Some(TypeRef::Unknown),
                "{owner}::{name}"
            );
        }
        assert_eq!(
            result("Widget", "pair").parameters[0].r#type,
            TypeRef::Unknown
        );
        let make = produced.member_named("Widget", "make");
        assert!(
            produced
                .diagnostics
                .iter()
                .any(|d| d.code == "php.stub.language_level_type"
                    && d.declaration.as_deref() == Some(&make.id))
        );
    }

    #[test]
    fn composer_signature_shapes_are_faithful() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let tree = stub_tree(&[(
            "types.php",
            r#"<?php
            namespace Pkg;
            class Base {}
            class Other {}
            class Widget extends Base {
                function named(): Widget {}
                function thisClass(): self {}
                function base(): parent {}
                function late(): static {}
                function optional(): ?Widget {}
                function nullable(): Widget|null {}
                function commented(): Widget /* c */ | null {}
                function nullableFirst(): null|Widget {}
                function pair(Widget|Other $x): Widget|Other {}
                function falsable(): Widget|false {}
                function intersection(): Widget&Countable {}
                function dnf(): (Widget&Countable)|Other {}
                function dnfNull(): (Widget&Countable)|null {}
                function builtin(): int {}
                function outside(): \Outside\Pkg\Thing {}
                public Widget|Other $p;
                function nested() { return new class { function inner(): self {} function innerBase(): parent {} }; }
            }
            class RelativeChild extends namespace\Base {
                function parentType(): parent {}
            }
            trait T { function method(): self {} }
        "#,
        )]);
        let mut request = stub_request();
        request.artifact_kind = ExternalArtifactKind::ComposerPackageSourceSet;
        request.ecosystem = "composer".to_owned();
        let production = ComposerPackagePackProducer.produce_loaded_source_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &tree.artifact,
            &[ComposerPinnedAutoloadRule::Classmap {
                files: tree.stubs.clone(),
            }],
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:#?}",
            production.diagnostics
        );
        let pack = production.pack.expect("Composer package");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declaration facts")
        };
        let id = |name: &str| &types.iter().find(|t| t.name == name).unwrap().id;
        let ret = |owner: &str, name: &str| {
            &members
                .iter()
                .find(|m| &m.owner == id(owner) && m.name == name)
                .unwrap()
                .signature
                .as_ref()
                .unwrap()
                .returns
        };
        for name in ["named", "thisClass"] {
            assert!(
                matches!(ret("Pkg.Widget", name), Some(TypeRef::Declared { id: found, nullable: false, .. }) if found == id("Pkg.Widget")),
                "{name}"
            );
        }
        assert!(
            matches!(ret("Pkg.Widget", "base"), Some(TypeRef::Declared { id: found, nullable: false, .. }) if found == id("Pkg.Base"))
        );
        for name in ["optional", "nullable", "commented", "nullableFirst"] {
            assert!(
                matches!(ret("Pkg.Widget", name), Some(TypeRef::Declared { id: found, nullable: true, .. }) if found == id("Pkg.Widget")),
                "{name}"
            );
        }
        for name in [
            "late",
            "pair",
            "falsable",
            "intersection",
            "dnf",
            "dnfNull",
            "p",
        ] {
            assert_eq!(*ret("Pkg.Widget", name), Some(TypeRef::Unknown), "{name}");
        }
        assert!(
            matches!(ret("Pkg.RelativeChild", "parentType"), Some(TypeRef::Declared { id: found, nullable: false, .. }) if found == id("Pkg.Base"))
        );
        let child = types
            .iter()
            .find(|ty| ty.name == "Pkg.RelativeChild")
            .unwrap();
        assert!(child.hierarchy.iter().any(
            |entry| matches!(&entry.target, TypeRef::Named { name, .. } if name == "Pkg.Base")
        ));
        assert_eq!(*ret("Pkg.T", "method"), Some(TypeRef::Unknown));
        assert!(
            matches!(ret("Pkg.Widget", "builtin"), Some(TypeRef::Named { name, .. }) if name == "int")
        );
        assert!(
            matches!(ret("Pkg.Widget", "outside"), Some(TypeRef::Named { name, .. }) if name == "Outside.Pkg.Thing")
        );
        let pair = members.iter().find(|m| m.name == "pair").unwrap();
        assert_eq!(
            pair.signature.as_ref().unwrap().parameters[0].r#type,
            TypeRef::Unknown
        );
        assert!(
            !members
                .iter()
                .any(|m| m.name == "inner" || m.name == "innerBase")
        );
    }

    #[test]
    #[hardwon("#18035: the same Composer file under two rules is one declaration")]
    fn overlapping_composer_rules_link_types() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let tree = stub_tree(&[(
            "src/Widget.php",
            "<?php namespace Pkg; class Widget { function make(): Widget {} }",
        )]);
        let mut request = stub_request();
        request.artifact_kind = ExternalArtifactKind::ComposerPackageSourceSet;
        request.ecosystem = "composer".to_owned();
        let production = ComposerPackagePackProducer.produce_loaded_source_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &tree.artifact,
            &[
                ComposerPinnedAutoloadRule::Psr4 {
                    namespace_prefix: "Pkg".to_owned(),
                    files: tree.stubs.clone(),
                },
                ComposerPinnedAutoloadRule::Classmap {
                    files: tree.stubs.clone(),
                },
            ],
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:#?}",
            production.diagnostics
        );
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declaration facts")
        };
        let widget = types.iter().find(|ty| ty.name == "Pkg.Widget").unwrap();
        let make = members.iter().find(|member| member.name == "make").unwrap();
        assert!(
            matches!(make.signature.as_ref().unwrap().returns.as_ref(), Some(TypeRef::Declared { id, .. }) if id == &widget.id)
        );
    }

    #[test]
    fn conflicting_composer_type_is_not_linked() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let duplicate = produce(&[(
            "duplicate.php",
            "<?php class Widget {} class Widget {} class Factory { function make(): Widget {} }",
        )]);
        assert_eq!(duplicate.completeness, Completeness::Partial);
        assert!(duplicate.codes().contains(&"composer.declaration.conflict"));
        assert!(matches!(
            duplicate
                .member_named("Factory", "make")
                .signature
                .as_ref()
                .unwrap()
                .returns,
            Some(TypeRef::Named { .. })
        ));

        let tree = stub_tree(&[
            (
                "one.php",
                "<?php class Factory { function make(): Widget {} } class Widget {}",
            ),
            ("two.php", "<?php class Factory {}"),
        ]);
        let mut request = stub_request();
        request.artifact_kind = ExternalArtifactKind::ComposerPackageSourceSet;
        request.ecosystem = "composer".to_owned();
        let owner_conflict = ComposerPackagePackProducer.produce_loaded_source_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &tree.artifact,
            &[ComposerPinnedAutoloadRule::Classmap {
                files: tree.stubs.clone(),
            }],
        );
        assert_eq!(owner_conflict.completeness, Completeness::Partial);
        assert!(
            owner_conflict
                .diagnostics
                .iter()
                .any(|d| d.code == "composer.declaration.conflict")
        );
        let pack = owner_conflict.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("declaration facts")
        };
        let make = members.iter().find(|m| m.name == "make").unwrap();
        assert!(matches!(
            make.signature.as_ref().unwrap().returns,
            Some(TypeRef::Named { .. })
        ));

        for second in ["Widget", "widget"] {
            let tree = stub_tree(&[
                ("one.php", "<?php namespace Pkg; class Widget {}"),
                (
                    "two.php",
                    &format!("<?php namespace Pkg; class {second} {{}} // distinct source bytes"),
                ),
                (
                    "factory.php",
                    "<?php namespace Pkg; class Factory { function make(): Widget {} }",
                ),
            ]);
            let mut request = stub_request();
            request.artifact_kind = ExternalArtifactKind::ComposerPackageSourceSet;
            request.ecosystem = "composer".to_owned();
            let production = ComposerPackagePackProducer.produce_loaded_source_set(
                &request,
                &ArtifactProducerLimits::default(),
                None,
                &tree.artifact,
                &[ComposerPinnedAutoloadRule::Classmap {
                    files: tree.stubs.clone(),
                }],
            );
            assert!(
                production
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "composer.declaration.conflict"),
                "{:#?}",
                production.diagnostics
            );
            assert_eq!(production.completeness, Completeness::Partial);
            let pack = production.pack.unwrap();
            let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
                panic!("declaration facts")
            };
            let make = members.iter().find(|m| m.name == "make").unwrap();
            assert!(
                matches!(make.signature.as_ref().unwrap().returns.as_ref(), Some(TypeRef::Named { name, nullable: false, .. }) if name == "Pkg.Widget")
            );
        }
    }

    #[test]
    #[hardwon("#18035: same-path PHP projections deduplicate while distinct paths conflict")]
    fn composer_occurrence_identity_includes_entry_path() {
        use crate::analyzer::php::external::fixture::PackageSpec;
        use crate::analyzer::php::external::fixture::VendorFixture;
        use crate::analyzer::php::resolve_php_semantic_pack_dependencies;
        use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        use brokk_bifrost_analysis::analyzer::semantic_model::producer::read_exact_source_set;

        let package = PackageSpec {
            name: "vendor/widget",
            version: "1.2.3",
            reference: "ref-widget",
            autoload: r#"{"classmap":["src/"]}"#,
            files: &[("src/Widget.php", "<?php namespace Pkg; class Widget {}")],
        };
        let fixture = VendorFixture::new(&[package]);
        let limits = DependencyPackLimits::default();
        let discovery = resolve_php_semantic_pack_dependencies(
            &fixture.config,
            &fixture.project,
            &limits,
            None,
        );
        let mut dependency = discovery.dependencies.into_iter().next().unwrap();

        let mut exact_artifacts = Vec::new();
        for include_factory in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let source_dir = root.path().join("src");
            std::fs::create_dir_all(&source_dir).unwrap();
            std::fs::write(
                source_dir.join("Widget.php"),
                "<?php namespace Pkg; class Widget {}",
            )
            .unwrap();
            let mut paths = vec![PathBuf::from("src/Widget.php")];
            if include_factory {
                std::fs::write(
                    source_dir.join("Factory.php"),
                    "<?php namespace Pkg; class Factory { function make(): Widget {} }",
                )
                .unwrap();
                paths.push(PathBuf::from("src/Factory.php"));
            }
            let artifact = read_exact_source_set(
                root.path(),
                &paths,
                1_000,
                32,
                &ArtifactProducerLimits::default(),
            )
            .unwrap();
            exact_artifacts.push(ExactDependencyArtifact::from_exact(
                DependencyArtifactRole::Declarations,
                ExternalArtifactKind::ComposerPackageSourceSet,
                None,
                artifact,
            ));
        }
        assert_ne!(
            exact_artifacts[0].sha256(),
            exact_artifacts[1].sha256(),
            "the two source set artifacts must have different identities"
        );
        dependency.artifacts.clear();
        let production = PhpDependencyPackAdapter.produce(
            &dependency,
            &exact_artifacts,
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production.pack.unwrap();
        assert_eq!(pack.completeness, Completeness::Complete);
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|d| d.code == "composer.declaration.conflict")
        );
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("declaration facts")
        };
        let make = members.iter().find(|member| member.name == "make").unwrap();
        assert!(matches!(
            make.signature.as_ref().unwrap().returns.as_ref(),
            Some(TypeRef::Declared { .. })
        ));

        let root = tempfile::tempdir().unwrap();
        let identical_widget = "<?php namespace Pkg; class Widget {}";
        for (path, source) in [
            ("src/Widget.php", identical_widget),
            ("lib/Widget.php", identical_widget),
            (
                "src/Factory.php",
                "<?php namespace Pkg; class Factory { function make(): Widget {} }",
            ),
        ] {
            let full_path = root.path().join(path);
            std::fs::create_dir_all(full_path.parent().unwrap()).unwrap();
            std::fs::write(full_path, source).unwrap();
        }
        let artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("src/Widget.php"),
                PathBuf::from("lib/Widget.php"),
                PathBuf::from("src/Factory.php"),
            ],
            1_000,
            32,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let duplicate_path_artifact = ExactDependencyArtifact::from_exact(
            DependencyArtifactRole::Declarations,
            ExternalArtifactKind::ComposerPackageSourceSet,
            None,
            artifact,
        );
        let production = PhpDependencyPackAdapter.produce(
            &dependency,
            &[duplicate_path_artifact],
            &ArtifactProducerLimits::default(),
            None,
        );
        assert_eq!(
            production.pack.as_ref().unwrap().completeness,
            Completeness::Partial
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code == "composer.declaration.conflict")
        );
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("declaration facts")
        };
        let make = members.iter().find(|member| member.name == "make").unwrap();
        assert!(matches!(
            make.signature.as_ref().unwrap().returns.as_ref(),
            Some(TypeRef::Named { .. })
        ));

        let mut conflicting_artifacts = Vec::new();
        for (widget_source, include_factory) in [
            (
                "<?php namespace Pkg; class Widget { function alpha(): void {} }",
                true,
            ),
            (
                "<?php namespace Pkg; class Widget { function bravo(): void {} }",
                false,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let source_dir = root.path().join("src");
            std::fs::create_dir_all(&source_dir).unwrap();
            std::fs::write(source_dir.join("Widget.php"), widget_source).unwrap();
            let mut paths = vec![PathBuf::from("src/Widget.php")];
            if include_factory {
                std::fs::write(
                    source_dir.join("Factory.php"),
                    "<?php namespace Pkg; class Factory { function make(): Widget {} }",
                )
                .unwrap();
                paths.push(PathBuf::from("src/Factory.php"));
            }
            let artifact = read_exact_source_set(
                root.path(),
                &paths,
                1_000,
                32,
                &ArtifactProducerLimits::default(),
            )
            .unwrap();
            conflicting_artifacts.push(ExactDependencyArtifact::from_exact(
                DependencyArtifactRole::Declarations,
                ExternalArtifactKind::ComposerPackageSourceSet,
                None,
                artifact,
            ));
        }
        assert_ne!(
            conflicting_artifacts[0].sha256(),
            conflicting_artifacts[1].sha256()
        );
        let production = PhpDependencyPackAdapter.produce(
            &dependency,
            &conflicting_artifacts,
            &ArtifactProducerLimits::default(),
            None,
        );
        assert_eq!(
            production.pack.as_ref().unwrap().completeness,
            Completeness::Partial
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code == "composer.declaration.conflict")
        );
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("declaration facts")
        };
        let make = members.iter().find(|member| member.name == "make").unwrap();
        assert!(matches!(
            make.signature.as_ref().unwrap().returns.as_ref(),
            Some(TypeRef::Named { .. })
        ));
    }

    #[test]
    fn stub_member_identity_survives_linking_and_unknown_types() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(!link_member_types(
            &HashMap::default(),
            &mut HashMap::default(),
            Some(&cancelled),
        ));
        let source = "<?php class Factory { function f(A|B $x) {} function f(C|D $x) {} function make(): Foo {} }";
        let without = produce(&[("factory.php", source)]);
        let with = produce(&[("factory.php", source), ("foo.php", "<?php class Foo {}")]);
        let types: HashMap<_, _> = with
            .types
            .iter()
            .map(|fact| (fact.id.clone(), fact.clone()))
            .collect();
        let mut members: HashMap<_, _> = without
            .members
            .iter()
            .map(|fact| (fact.id.clone(), fact.clone()))
            .collect();
        // More than one linkable member ensures cancellation can interrupt after a rewrite was staged.
        let make = members
            .values()
            .find(|fact| fact.name == "make")
            .unwrap()
            .clone();
        for index in 0..8 {
            let mut copy = make.clone();
            copy.id = format!("copy{index}");
            members.insert(copy.id.clone(), copy);
        }
        let type_count = types
            .values()
            .filter(|fact| {
                fact.type_kind != brokk_bifrost_analysis::analyzer::semantic_model::TypeKind::Module
            })
            .count();
        let mut checks = 0;
        assert!(!link_member_types_while(&types, &mut members, || {
            checks += 1;
            checks < type_count + without.members.len() + 8 + 2
        }));
        assert!(
            members
                .values()
                .filter(|fact| fact.name == "make")
                .all(|fact| matches!(
                    fact.signature.as_ref().unwrap().returns,
                    Some(TypeRef::Named { .. })
                ))
        );
        let tree = stub_tree(&[("factory.php", source)]);
        let production = PhpDeclarationStubPackProducer.produce_loaded_source_set(
            &stub_request(),
            &ArtifactProducerLimits::default(),
            Some(&cancelled),
            &tree.artifact,
            &tree.stubs,
        );
        assert_ne!(production.completeness, Completeness::Complete);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code.contains("cancelled"))
        );
        let fs = with
            .members
            .iter()
            .filter(|m| m.name == "f")
            .collect::<Vec<_>>();
        assert_eq!(fs.len(), 2);
        assert_ne!(fs[0].id, fs[1].id);
        assert!(
            fs.iter()
                .all(|m| m.signature.as_ref().unwrap().parameters[0].r#type == TypeRef::Unknown)
        );
        let before = without.members.iter().find(|m| m.name == "make").unwrap();
        let after = with.members.iter().find(|m| m.name == "make").unwrap();
        assert_eq!(before.id, after.id);
        assert!(matches!(
            after.signature.as_ref().unwrap().returns,
            Some(TypeRef::Declared { .. })
        ));
    }

    const PDO_STUB: &str = r#"<?php

namespace {
    class PDO
    {
        public const PARAM_INT = 1;

        public function prepare(string $query, array $options = []): PDOStatement|false {}

        public function beginTransaction(): bool {}
    }
}
"#;

    /// A global class publishes under its bare name, with no namespace prefix,
    /// and its members hang off that identity.
    #[test]
    fn a_global_class_publishes_its_bare_name_with_members_and_constants() {
        let produced = produce(&[("PDO/PDO.php", PDO_STUB)]);

        let pdo = produced.type_named("PDO");
        assert_eq!(pdo.type_kind, TypeKind::Class);
        assert_eq!(
            pdo.id,
            type_declaration_id(TypeIdentity {
                ecosystem: "php",
                name: "PDO",
            }),
            "a builtin identity takes the php runtime ecosystem, not composer"
        );

        let prepare = produced.member_named("PDO", "prepare");
        assert_eq!(prepare.member_kind, MemberKind::Method);
        assert!(
            !prepare.callable_family_complete,
            "a stub method makes no claim about overrides or other owners"
        );
        let signature = prepare
            .signature
            .as_ref()
            .expect("a method has a signature");
        assert_eq!(signature.parameters.len(), 2);
        assert_eq!(signature.parameters[0].name.as_deref(), Some("query"));
        assert!(signature.parameters[1].optional);
        assert!(signature.returns.is_some());

        let constant = produced.member_named("PDO", "PARAM_INT");
        assert_eq!(constant.member_kind, MemberKind::Constant);
        assert!(constant.is_static);
    }

    /// A global function is a member of the global-namespace scaffold, which
    /// is the same owner a Composer `files` helper takes, so one owner-scoped
    /// query answers for both.
    #[test]
    fn a_global_function_publishes_on_the_global_namespace_scaffold() {
        let produced = produce(&[(
            "standard/standard_1.php",
            "<?php\nfunction substr(string $string, int $offset, ?int $length = null) {}\n",
        )]);

        let scaffold =
            produced.type_named(crate::analyzer::php::source_artifact::PHP_GLOBAL_NAMESPACE);
        assert_eq!(scaffold.type_kind, TypeKind::Module);
        let substr = produced.member_named(
            crate::analyzer::php::source_artifact::PHP_GLOBAL_NAMESPACE,
            "substr",
        );
        assert_eq!(substr.member_kind, MemberKind::Function);
        assert!(
            substr.callable_family_complete,
            "PHP cannot overload or redeclare a function, so a builtin is its whole family"
        );
        assert_eq!(
            substr.signature.as_ref().unwrap().parameters.len(),
            3,
            "{substr:#?}"
        );
    }

    /// `extends` and `implements` become hierarchy facts in declaration order.
    #[test]
    fn stub_inheritance_publishes_extends_and_implements_in_declaration_order() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{HierarchyKind, TypeRef};

        let produced = produce(&[(
            "PDO/PDO.php",
            r#"<?php

namespace {
    class PDOException extends RuntimeException implements Throwable
    {
    }
}
"#,
        )]);

        let exception = produced.type_named("PDOException");
        let targets = exception
            .hierarchy
            .iter()
            .map(|fact| {
                let TypeRef::Named { name, .. } = &fact.target else {
                    panic!("a PHP base is always a named type: {fact:#?}");
                };
                (fact.hierarchy_kind, name.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            targets,
            vec![
                (HierarchyKind::Extends, "RuntimeException"),
                (HierarchyKind::Implements, "Throwable"),
            ]
        );
    }

    /// Each braced namespace carries its own import table into declaration-pack
    /// projection. The same local alias can therefore name different bases in
    /// sibling namespaces, while a namespace with no import sees neither.
    #[test]
    #[hardwon("#3026: imports in braced namespaces lost their namespace scope")]
    fn stub_projection_keeps_braced_namespace_aliases_scoped() {
        use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

        let produced = produce(&[(
            "scoped/Aliases.php",
            r#"<?php

namespace First {
    use Vendor\One\Base as ImportedBase;
    class Child extends ImportedBase {}
}

namespace Second {
    use Vendor\Two\Base as ImportedBase;
    class Child extends ImportedBase {}
}

namespace Third {
    class Child extends ImportedBase {}
}
"#,
        )]);

        let hierarchy_target = |name: &str| {
            let fact = produced.type_named(name);
            assert_eq!(fact.hierarchy.len(), 1, "{fact:#?}");
            let TypeRef::Named { name, .. } = &fact.hierarchy[0].target else {
                panic!("a PHP base is always a named type: {fact:#?}");
            };
            name.as_str()
        };

        assert_eq!(hierarchy_target("First.Child"), "Vendor.One.Base");
        assert_eq!(hierarchy_target("Second.Child"), "Vendor.Two.Base");
        assert_eq!(hierarchy_target("Third.Child"), "Third.ImportedBase");
    }

    /// Everything the stub dialect states that this producer does not model is
    /// reported, and the production is `Partial` because of it. A reserved-word
    /// stub is the one case that is dropped rather than published, because no
    /// PHP program can name it.
    #[test]
    fn stub_features_the_producer_does_not_model_are_reported_as_incompleteness() {
        let produced = produce(&[(
            "stubs/markers.php",
            r#"<?php

namespace {
    use JetBrains\PhpStorm\Internal\LanguageLevelTypeAware;
    use JetBrains\PhpStorm\Internal\PhpStormStubsElementAvailable;

    /**
     * @method string magicCall(int $times)
     */
    class Marked
    {
        #[LanguageLevelTypeAware(['8.1' => 'array|null'], default: '')]
        public $errorInfo;

        public function guarded(
            #[PhpStormStubsElementAvailable(from: '8.0')] int $flags = 0
        ): void {}
    }

    function PS_UNRESERVE_PREFIX_list($var1, ...$_) {}

    function hex2bin(string $string): string|false {}
}
"#,
        )]);

        assert_eq!(produced.completeness, Completeness::Partial);
        let mut codes = produced.codes();
        codes.sort_unstable();
        assert_eq!(
            codes,
            vec![
                "php.stub.docblock_only_member",
                "php.stub.element_availability",
                "php.stub.language_level_type",
                "php.stub.reserved_prefix",
            ],
            "{:#?}",
            produced.diagnostics
        );

        // The three surfaces that are read incompletely are still published;
        // the fictional name is not.
        produced.type_named("Marked");
        produced.member_named("Marked", "errorInfo");
        produced.member_named("Marked", "guarded");
        produced.member_named(
            crate::analyzer::php::source_artifact::PHP_GLOBAL_NAMESPACE,
            "hex2bin",
        );
        assert!(
            !produced
                .members
                .iter()
                .any(|member| member.name.starts_with("PS_UNRESERVE_PREFIX_")),
            "{:#?}",
            produced.members
        );
    }

    #[test]
    #[hardwon(
        "#4709: PHP syntax warnings dropped their source entry, so php-builtin failed activation readiness"
    )]
    fn recoverable_stub_syntax_warning_names_its_exact_source_entry() {
        let tree = stub_tree(&[
            (
                "Malformed.php",
                "<?php\nclass Incomplete { public function broken( { }\n",
            ),
            ("Good.php", "<?php\nclass Good {}\n"),
        ]);
        let artifact_sha256 = tree.artifact.sha256().to_owned();
        let production = PhpDeclarationStubPackProducer.produce_loaded_source_set(
            &stub_request(),
            &ArtifactProducerLimits::default(),
            None,
            &tree.artifact,
            &tree.stubs,
        );

        assert_eq!(production.completeness, Completeness::Partial);
        let pack = production.pack.expect("recoverable syntax keeps the pack");
        assert_eq!(pack.completeness, Completeness::Partial);
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("PHP stub production must publish declaration facts");
        };
        assert!(types.iter().any(|fact| fact.name == "Good"));

        let syntax_warning = production
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "php.source.syntax")
            .expect("recoverable syntax must remain a diagnostic");
        assert_eq!(syntax_warning.severity, ProducerDiagnosticSeverity::Warning);
        assert_eq!(
            syntax_warning.source_entry.as_deref(),
            Some("Malformed.php")
        );
        let expected_location = format!("php-stub+sha256:{artifact_sha256}!/Malformed.php");
        assert_eq!(
            syntax_warning.location.as_deref(),
            Some(expected_location.as_str())
        );
    }

    /// The producer refuses an artifact of any other kind rather than reading
    /// it with the wrong dialect.
    #[test]
    fn the_stub_producer_refuses_a_non_stub_artifact_kind() {
        let tree = stub_tree(&[("PDO/PDO.php", PDO_STUB)]);
        let mut request = stub_request();
        request.artifact_kind = ExternalArtifactKind::ComposerPackageSourceSet;

        let production = PhpDeclarationStubPackProducer.produce_loaded_source_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &tree.artifact,
            &tree.stubs,
        );

        assert!(production.pack.is_none());
        assert_eq!(
            production
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect::<Vec<_>>(),
            vec!["artifact.kind"]
        );
    }
}
