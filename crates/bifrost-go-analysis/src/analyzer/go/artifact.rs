use brokk_bifrost_go::packages::GO_MODULE_SCOPE_SEGMENT;

use brokk_bifrost_go::declarations::determine_go_package_name;

use brokk_bifrost_go::declarations::go_identifier_is_exported;

use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;
use brokk_bifrost_go::declarations::go_node_text;

use brokk_bifrost_go::declarations::go_structured_type_identity;

use brokk_bifrost_go::declarations::is_predeclared_go_type;

use crate::analyzer::go::dependency_discovery::DiscoveredGoPackage;

pub use brokk_bifrost_analysis::analyzer::semantic_model::GoPinnedPackage;
use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::semantic_model::ActivationSelector;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::ChannelDirection;

use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::EmbeddedTypeFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::ExactDependencyArtifact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyFact;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Locator;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::MemberIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use brokk_bifrost_analysis::analyzer::semantic_model::Producer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

use brokk_bifrost_analysis::analyzer::semantic_model::ReceiverFact;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency;

use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::StructuredTypeExpression;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeParameterConstraint;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::VersionConstraint;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_analysis::analyzer::semantic_model::go_method_signatures_match;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::member_declaration_id;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::type_declaration_id;

use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

use brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_go::{declarations::go_parameter_syntax, syntax::last_named_child};
use tree_sitter::{Node, Tree};

#[derive(Debug, Clone, Copy, Default)]
pub struct GoDependencyPackAdapter;

impl DependencyPackAdapter for GoDependencyPackAdapter {
    fn adapter_name(&self) -> &str {
        "bifrost-go-dependency"
    }

    fn adapter_version(&self) -> &str {
        go_pack_producer_version()
    }

    fn producer(&self) -> Producer {
        (Producer {
            name: self.adapter_name().to_owned(),
            version: self.adapter_version().to_owned(),
        })
        .with_dependency_revision()
    }

    fn can_produce(&self, dependency: &ResolvedDependency) -> bool {
        dependency.has_language_artifact("go", ExternalArtifactKind::GoSourceSet)
    }

    fn produce(
        &self,
        dependency: &ResolvedDependency,
        artifacts: &[ExactDependencyArtifact],
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> DependencyPackProduction {
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let go_artifacts = artifacts
            .iter()
            .filter(|artifact| artifact.kind() == ExternalArtifactKind::GoSourceSet)
            .collect::<Vec<_>>();
        if go_artifacts.len() != 1 {
            diagnostics.error(
                "go.artifact_count",
                None,
                "Go dependency production requires exactly one exact source set",
            );
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return DependencyPackProduction {
                loss_report: Default::default(),
                pack: None,
                diagnostics,
                suppressed_diagnostics,
            };
        }
        let packages = match dependency
            .provenance
            .iter()
            .find(|entry| entry.key == "go.packages")
            .map(|entry| serde_json::from_str::<Vec<DiscoveredGoPackage>>(&entry.value))
        {
            Some(Ok(packages)) if !packages.is_empty() => packages,
            Some(Ok(_)) | None => {
                diagnostics.error(
                    "go.package_metadata_missing",
                    None,
                    "Go dependency has no selected package metadata",
                );
                let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
                return DependencyPackProduction {
                    loss_report: Default::default(),
                    pack: None,
                    diagnostics,
                    suppressed_diagnostics,
                };
            }
            Some(Err(error)) => {
                diagnostics.error(
                    "go.package_metadata_invalid",
                    None,
                    format!("Go package metadata is invalid: {error}"),
                );
                let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
                return DependencyPackProduction {
                    loss_report: Default::default(),
                    pack: None,
                    diagnostics,
                    suppressed_diagnostics,
                };
            }
        };
        let artifact = go_artifacts[0];
        let import_names = dependency
            .provenance
            .iter()
            .find(|entry| entry.key == "go.import_names")
            .and_then(|entry| serde_json::from_str::<HashMap<String, String>>(&entry.value).ok())
            .unwrap_or_default();
        let facts = produce_go_facts(
            &packages,
            &import_names,
            artifact
                .source_entries()
                .iter()
                .map(|entry| (entry.relative_path(), entry.bytes())),
            limits,
            cancellation,
            &mut diagnostics,
        );
        let Some((types, members)) = facts else {
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return DependencyPackProduction {
                loss_report: Default::default(),
                pack: None,
                diagnostics,
                suppressed_diagnostics,
            };
        };
        let request = production_request(dependency);
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let completeness = if diagnostics.is_empty() && suppressed_diagnostics.total() == 0 {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        DependencyPackProduction {
            loss_report: Default::default(),
            pack: Some(AuthoredSemanticModelPack {
                extraction: Some(brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction::source_set(brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionKind::GoSourceSet, artifact.sha256())),
schema_version:
                    brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: request.pack_id,
                version: request.version,
                producer: self.producer(),
                language: "go".to_owned(),
                ecosystem: dependency.evidence.ecosystem.clone(),
                compatibility: request.compatibility,
                provenance: Provenance { rust_artifact_approximation: None,
                    source: format!("exact local Go dependency sha256:{}", artifact.sha256()),
                    revision: None,
                },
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
                    id: "declarations.external".to_owned(),
                    activation: request.activation,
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

/// Produce one pack from a pinned exact source set of `.go` files, grouped
/// into packages the spec names explicitly.
#[derive(Debug, Clone, Copy, Default)]
pub struct GoModulePackProducer;

/// Bump when generated Go pack content changes for unchanged inputs.
// #8264: package-local types take precedence over predeclared spellings.
// #7509: an exported package type retains its package Module record.
// #22949: a type implements an interface through its pointer-receiver methods.
const GO_PACK_PRODUCER_VERSION: u32 = 4;

fn go_pack_producer_version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{}+go-pack-{GO_PACK_PRODUCER_VERSION}",
            env!("CARGO_PKG_VERSION")
        )
    });
    VERSION.as_str()
}

impl GoModulePackProducer {
    pub fn produce_loaded_source_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        packages: &[GoPinnedPackage],
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::GoSourceSet {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "Go module producer requires a Go source-set artifact".to_owned(),
                },
                limits,
            );
        }
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let discovered = packages
            .iter()
            .map(|package| DiscoveredGoPackage {
                import_path: package.import_path.clone(),
                name: package.name.clone(),
                directory: String::new(),
                files: package.files.clone(),
                ignored_go_files: Vec::new(),
                cgo_files: Vec::new(),
            })
            .collect::<Vec<_>>();
        let facts = produce_go_facts(
            &discovered,
            &HashMap::default(),
            artifact
                .source_entries()
                .iter()
                .map(|entry| (entry.relative_path(), entry.bytes())),
            limits,
            cancellation,
            &mut diagnostics,
        );
        let Some((types, members)) = facts else {
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return ArtifactProduction {
                loss_report: Default::default(),
                artifact_sha256: Some(artifact.sha256().to_owned()),
                pack: None,
                completeness: Completeness::Partial,
                diagnostics,
                suppressed_diagnostics,
            };
        };
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let completeness = if diagnostics.is_empty() && suppressed_diagnostics.total() == 0 {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        let mut activation = request.activation.clone();
        for selector in &mut activation {
            selector.artifact_sha256 = Some(artifact.sha256().to_owned());
        }
        ArtifactProduction {
            loss_report: Default::default(),
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: Some(AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(request.artifact_kind, artifact)),
schema_version:
                    brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: request.pack_id.clone(),
                version: request.pack_version.clone(),
                producer: Producer {
                    name: "bifrost-go-module".to_owned(),
                    version: go_pack_producer_version().to_owned(),
                },
                language: "go".to_owned(),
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
                    id: "declarations.external".to_owned(),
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

struct ProductionRequest {
    pack_id: String,
    version: String,
    compatibility: Compatibility,
    activation: Vec<ActivationSelector>,
}

fn production_request(dependency: &ResolvedDependency) -> ProductionRequest {
    ProductionRequest {
        pack_id: "bifrost.external.go".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        compatibility: Compatibility {
            bifrost: None,
            toolchains: dependency
                .evidence
                .toolchain
                .as_ref()
                .map(|coordinate| VersionConstraint {
                    name: coordinate.name.clone(),
                    requirement: coordinate
                        .version
                        .as_ref()
                        .map(|version| format!("={version}"))
                        .unwrap_or_else(|| "*".to_owned()),
                })
                .into_iter()
                .collect(),
        },
        activation: vec![
            brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::activation_selector_for_evidence(&dependency.evidence),
        ],
    }
}

struct ParsedSource {
    import_path: String,
    path: String,
    source: String,
    tree: Tree,
}

fn produce_go_facts<'a>(
    packages: &[DiscoveredGoPackage],
    import_names: &HashMap<String, String>,
    entries: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<(Vec<TypeFact>, Vec<MemberFact>)> {
    let entries = entries.into_iter().collect::<HashMap<_, _>>();
    let mut parsed_sources = Vec::new();
    for package in packages {
        // A package whose surface the toolchain reported but this producer
        // does not model keeps the pack explicitly partial. Both conditions
        // hide exported declarations: cgo files declare Go surface this
        // producer cannot parse, and a build constraint excluded the ignored
        // files from this target's build. Absence proofs read the resulting
        // completeness, so a member miss against such a package is suppressed
        // rather than reported (#1623). Test files never contribute exported
        // API, so an excluded `_test.go` does not reduce the surface.
        let constrained = package
            .ignored_go_files
            .iter()
            .filter(|path| !path.ends_with("_test.go"))
            .chain(package.cgo_files.iter())
            .cloned()
            .collect::<Vec<_>>();
        if !constrained.is_empty() {
            diagnostics.warning(
                "go.constrained_surface",
                Some(package.import_path.clone()),
                format!(
                    "Go package {} has sources this producer does not model, so its exported surface is explicitly partial: {constrained:?}",
                    package.import_path
                ),
            );
        }
        for path in &package.files {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                diagnostics.error(
                    "artifact.cancelled",
                    Some(path.clone()),
                    "Go dependency production was cancelled",
                );
                return None;
            }
            let Some(bytes) = entries.get(path.as_str()) else {
                diagnostics.error(
                    "go.source_missing",
                    Some(path.clone()),
                    "selected Go source was not retained in the exact artifact",
                );
                continue;
            };
            let Ok(source) = std::str::from_utf8(bytes) else {
                diagnostics.error(
                    "go.source_encoding",
                    Some(path.clone()),
                    "selected Go source is not valid UTF-8",
                );
                continue;
            };
            let tree = brokk_bifrost_go::parse::parse_go_with_cancellation(source, cancellation);
            let Some(tree) = tree else {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    diagnostics.error(
                        "artifact.cancelled",
                        Some(path.clone()),
                        "Go dependency production was cancelled",
                    );
                    return None;
                }
                diagnostics.error(
                    "go.source_parse",
                    Some(path.clone()),
                    "selected Go source could not be parsed",
                );
                continue;
            };
            if tree.root_node().has_error() {
                diagnostics.error(
                    "go.source_parse",
                    Some(path.clone()),
                    "selected Go source contains malformed or unsupported syntax",
                );
                continue;
            }
            if has_go_generated_directive(tree.root_node(), source) {
                diagnostics.warning(
                    "go.generated_surface",
                    Some(path.clone()),
                    "selected Go source is generated; exported coverage is retained but explicitly partial",
                );
            }
            let declared_name = determine_go_package_name(tree.root_node(), source);
            if !package.name.is_empty() && declared_name != package.name {
                diagnostics.error(
                    "go.package_name_mismatch",
                    Some(path.clone()),
                    format!(
                        "selected Go package {} declared package {declared_name:?}, expected {:?}",
                        package.import_path, package.name
                    ),
                );
                continue;
            }
            parsed_sources.push(ParsedSource {
                import_path: package.import_path.clone(),
                path: path.clone(),
                source: source.to_owned(),
                tree,
            });
        }
    }
    parsed_sources.sort_by(|left, right| {
        (&left.import_path, &left.path).cmp(&(&right.import_path, &right.path))
    });
    let type_ids = collect_type_ids(&parsed_sources);
    let mut package_names = import_names.clone();
    package_names.extend(
        packages
            .iter()
            .filter(|package| !package.name.is_empty())
            .map(|package| (package.import_path.clone(), package.name.clone())),
    );
    let mut type_drafts = module_type_drafts(packages, &parsed_sources);
    if type_drafts.len() > limits.max_records {
        type_drafts.truncate(limits.max_records);
        diagnostics.warning(
            "limit.records",
            None,
            format!(
                "Go producer retained at most {} type drafts before surface filtering",
                limits.max_records
            ),
        );
    }
    let mut member_drafts = Vec::new();
    for parsed in &parsed_sources {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.error(
                "artifact.cancelled",
                Some(parsed.path.clone()),
                "Go dependency production was cancelled",
            );
            return None;
        }
        collect_source_drafts(
            parsed,
            &package_names,
            &type_ids,
            limits,
            diagnostics,
            &mut type_drafts,
            &mut member_drafts,
        );
    }
    augment_go_api_surface(&mut type_drafts, &mut member_drafts, limits, diagnostics);
    Some(finish_facts(
        type_drafts,
        member_drafts,
        limits,
        diagnostics,
    ))
}

fn has_go_generated_directive(root: Node<'_>, source: &str) -> bool {
    let mut generated = false;
    walk_named_tree_preorder(root, true, |node| {
        if node.kind() == "comment" {
            let comment = go_node_text(node, source).trim();
            if comment.starts_with("// Code generated ") && comment.ends_with(" DO NOT EDIT.") {
                generated = true;
                return WalkControl::Break;
            }
        }
        WalkControl::Continue
    });
    generated
}

fn interface_has_explicit_type_terms(root: Node<'_>) -> bool {
    let mut has_type_terms = false;
    walk_named_tree_preorder(root, true, |node| {
        if matches!(node.kind(), "negated_type" | "union_type") {
            has_type_terms = true;
            return WalkControl::Break;
        }
        WalkControl::Continue
    });
    has_type_terms
}

fn augment_go_api_surface(
    types: &mut [TypeDraft],
    members: &mut Vec<MemberDraft>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
) {
    let type_index = types
        .iter()
        .enumerate()
        .map(|(index, draft)| (draft.fact.id.clone(), index))
        .collect::<HashMap<_, _>>();
    let direct_members = members.iter().cloned().fold(
        HashMap::<String, Vec<MemberDraft>>::default(),
        |mut by_owner, member| {
            by_owner
                .entry(member.fact.owner.clone())
                .or_default()
                .push(member);
            by_owner
        },
    );

    for draft in types.iter_mut().filter(|draft| draft.exported) {
        if draft.fact.type_kind != TypeKind::Interface {
            continue;
        }
        draft
            .fact
            .hierarchy
            .extend(
                draft
                    .fact
                    .embedded_types
                    .iter()
                    .map(|embedded| HierarchyFact {
                        hierarchy_kind: HierarchyKind::UsesTrait,
                        target: embedded.target.clone(),
                        declaration_ordinal: None,
                    }),
            );
    }

    const MAX_GO_PROMOTION_TRAVERSAL_STEPS: usize = 2_000_000;
    let exported_type_ids = types
        .iter()
        .filter(|draft| draft.exported)
        .map(|draft| draft.fact.id.clone())
        .collect::<Vec<_>>();
    let mut traversal_steps = 0usize;
    'owners: for owner_id in exported_type_ids {
        if members.len() >= limits.max_records {
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "Go producer retained at most {} member drafts before surface filtering",
                    limits.max_records
                ),
            );
            break;
        }
        let Some(owner_index) = type_index.get(&owner_id).copied() else {
            continue;
        };
        let direct_names = direct_members
            .get(&owner_id)
            .into_iter()
            .flatten()
            .map(|member| member.fact.name.clone())
            .collect::<HashSet<_>>();
        let mut resolved_names = direct_names;
        let mut current = HashMap::<(String, bool), u8>::default();
        for embedded in &types[owner_index].fact.embedded_types {
            if let Some(target) = declared_type_id(&embedded.target) {
                current
                    .entry((target.to_owned(), embedded.pointer))
                    .and_modify(|count| *count = 2)
                    .or_insert(1);
            }
        }
        let mut seen_depth = HashMap::<(String, bool), usize>::default();
        seen_depth.insert((owner_id.clone(), false), 0);
        let mut depth = 1usize;
        while !current.is_empty() {
            let mut candidates = HashMap::<String, (Option<MemberDraft>, u8)>::default();
            let mut next = HashMap::<(String, bool), u8>::default();
            for ((type_id, pointer_available), multiplicity) in current {
                traversal_steps = traversal_steps.saturating_add(1);
                if traversal_steps > MAX_GO_PROMOTION_TRAVERSAL_STEPS {
                    diagnostics.warning(
                        "go.promotion_relation_limit",
                        None,
                        format!(
                            "Go promotion discovery exceeded {MAX_GO_PROMOTION_TRAVERSAL_STEPS} traversal steps"
                        ),
                    );
                    break 'owners;
                }
                if let Some(type_members) = direct_members.get(&type_id) {
                    for member in type_members.iter().filter(|member| {
                        member.fact.visibility == Visibility::Public
                            && !resolved_names.contains(&member.fact.name)
                    }) {
                        let mut promoted = member.clone();
                        if promoted
                            .fact
                            .receiver
                            .is_some_and(|receiver| receiver.pointer)
                            && pointer_available
                        {
                            promoted.fact.receiver = Some(ReceiverFact { pointer: false });
                        }
                        let entry = candidates
                            .entry(promoted.fact.name.clone())
                            .or_insert((None, 0));
                        entry.1 = entry.1.saturating_add(multiplicity).min(2);
                        if entry.1 == 1 {
                            entry.0 = Some(promoted);
                        } else {
                            entry.0 = None;
                        }
                    }
                }
                if let Some(type_index) = type_index.get(&type_id).copied() {
                    for embedded in &types[type_index].fact.embedded_types {
                        if let Some(target) = declared_type_id(&embedded.target) {
                            let state = (target.to_owned(), pointer_available || embedded.pointer);
                            match seen_depth.get(&state).copied() {
                                Some(previous) if previous < depth + 1 => continue,
                                Some(_) => {}
                                None => {
                                    seen_depth.insert(state.clone(), depth + 1);
                                }
                            }
                            next.entry(state)
                                .and_modify(|count| {
                                    *count = count.saturating_add(multiplicity).min(2)
                                })
                                .or_insert(multiplicity);
                        }
                    }
                }
            }
            let mut names = candidates.into_iter().collect::<Vec<_>>();
            names.sort_by(|left, right| left.0.cmp(&right.0));
            for (name, (promoted, multiplicity)) in names {
                resolved_names.insert(name);
                if multiplicity != 1 {
                    continue;
                }
                let mut promoted = promoted.expect("unique promoted member has a candidate");
                promoted.fact.owner = owner_id.clone();
                let (parameter_types, parameter_variadics, generic_arity, return_type) =
                    member_identity_signature_parts(promoted.fact.signature.as_ref());
                promoted.fact.id = member_declaration_id(MemberIdentity {
                    owner_id: &owner_id,
                    kind: promoted.fact.member_kind,
                    is_static: promoted.fact.is_static,
                    parameter_arity: parameter_types.len(),
                    name: &promoted.fact.name,
                    generic_arity,
                    parameter_types: &parameter_types,
                    parameter_variadics: &parameter_variadics,
                    extension_receiver: None,
                    method_type_parameters: &[],
                    type_parameter_bounds: &[],
                    return_type,
                });
                members.push(promoted);
                if members.len() >= limits.max_records {
                    break;
                }
            }
            current = next;
            depth += 1;
        }
    }

    add_go_interface_relations(types, members, diagnostics);
}

fn add_go_interface_relations(
    types: &mut [TypeDraft],
    members: &[MemberDraft],
    diagnostics: &mut BoundedProducerDiagnostics,
) {
    const MAX_STRUCTURAL_SATISFACTION_PAIRS: usize = 2_000_000;

    let methods_by_owner = members
        .iter()
        .filter(|member| {
            member.fact.member_kind == MemberKind::Method
                && member.fact.visibility == Visibility::Public
                && member.surface
        })
        .fold(
            HashMap::<String, Vec<&MemberFact>>::default(),
            |mut grouped, member| {
                grouped
                    .entry(member.fact.owner.clone())
                    .or_default()
                    .push(&member.fact);
                grouped
            },
        );
    let interfaces = types
        .iter()
        .enumerate()
        .filter(|(_, draft)| draft.exported && draft.fact.type_kind == TypeKind::Interface)
        .filter_map(|(index, draft)| {
            if draft.fact.has_explicit_type_terms {
                return None;
            }
            let methods = methods_by_owner.get(&draft.fact.id)?;
            (!methods.is_empty()).then_some((index, methods.as_slice()))
        })
        .collect::<Vec<_>>();
    let candidates = types
        .iter()
        .enumerate()
        .filter(|(_, draft)| {
            draft.exported
                && !matches!(draft.fact.type_kind, TypeKind::Module | TypeKind::TypeAlias)
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if interfaces.len().saturating_mul(candidates.len()) > MAX_STRUCTURAL_SATISFACTION_PAIRS {
        diagnostics.warning(
            "go.interface_relation_limit",
            None,
            format!(
                "Go structural interface discovery exceeded {MAX_STRUCTURAL_SATISFACTION_PAIRS} candidate pairs"
            ),
        );
        return;
    }
    let mut relations = Vec::new();
    for candidate_index in candidates {
        let candidate = &types[candidate_index];
        let candidate_methods = methods_by_owner
            .get(&candidate.fact.id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for (interface_index, required_methods) in &interfaces {
            if candidate_index == *interface_index
                || !required_methods.iter().all(|required| {
                    // `T` implements an interface when `T` or `*T` does, so
                    // pointer-receiver methods count.
                    candidate_methods.iter().any(|candidate| {
                        go_method_signatures_match(
                            &candidate.name,
                            candidate.signature.as_ref(),
                            &required.name,
                            required.signature.as_ref(),
                        )
                    })
                })
            {
                continue;
            }
            relations.push((candidate_index, types[*interface_index].fact.id.clone()));
        }
    }
    for (candidate_index, interface_id) in relations {
        types[candidate_index].fact.hierarchy.push(HierarchyFact {
            hierarchy_kind: HierarchyKind::Implements,
            target: TypeRef::Declared {
                id: interface_id,
                arguments: Vec::new(),
                nullable: false,
            },
            declaration_ordinal: None,
        });
    }
}

fn declared_type_id(reference: &TypeRef) -> Option<&str> {
    match reference {
        TypeRef::Declared { id, .. } => Some(id),
        TypeRef::Pointer { element } => declared_type_id(element),
        _ => None,
    }
}

fn collect_type_ids(parsed_sources: &[ParsedSource]) -> HashMap<String, String> {
    let mut type_ids = HashMap::default();
    for source in parsed_sources {
        for node in top_level_type_specs(source.tree.root_node()) {
            let Some(name_node) = node.child_by_field_name("name") else {
                continue;
            };
            let name = go_node_text(name_node, &source.source).trim();
            if name.is_empty() {
                continue;
            }
            let fq_name = format!("{}.{}", source.import_path, name);
            type_ids.entry(fq_name.clone()).or_insert_with(|| {
                type_declaration_id(TypeIdentity {
                    ecosystem: "go",
                    name: &fq_name,
                })
            });
        }
    }
    type_ids
}

fn top_level_type_specs(root: Node<'_>) -> Vec<Node<'_>> {
    let mut specs = Vec::new();
    let mut cursor = root.walk();
    for declaration in root.named_children(&mut cursor) {
        if declaration.kind() != "type_declaration" {
            continue;
        }
        specs.extend(top_level_specs(declaration));
    }
    specs
}

#[derive(Clone)]
struct TypeDraft {
    fact: TypeFact,
    import_path: String,
    exported: bool,
    scaffold: bool,
    referenced_type_ids: Vec<String>,
}

#[derive(Clone)]
struct MemberDraft {
    fact: MemberFact,
    surface: bool,
    referenced_type_ids: Vec<String>,
}

fn module_type_drafts(
    packages: &[DiscoveredGoPackage],
    parsed_sources: &[ParsedSource],
) -> Vec<TypeDraft> {
    packages
        .iter()
        .flat_map(|package| {
            let path = parsed_sources
                .iter()
                .find(|source| source.import_path == package.import_path)
                .map(|source| source.path.clone())
                .unwrap_or_else(|| package.directory.clone());
            [
                package.import_path.clone(),
                format!("{}.{}", package.import_path, GO_MODULE_SCOPE_SEGMENT),
            ]
            .into_iter()
            .map(move |name| {
                let aliases = (name == package.import_path && !package.name.is_empty())
                    .then(|| package.name.clone())
                    .into_iter()
                    .collect();
                TypeDraft {
                    import_path: package.import_path.clone(),
                    fact: TypeFact {
                        type_parameter_kinds: Vec::new(),
                        alias_target: None,
                        tuple_fields: None,
                        implemented_traits_complete: false,
                        generic_trait_impls_complete: false,
                        jvm_inventory: None,
                        jvm_hierarchy_only: None,
                        type_parameter_defaults: Vec::new(),
                        implemented_traits: Vec::new(),
                        generic_trait_impls: Vec::new(),
                        runtime_bases: None,
                        ambient_use: None,
                        id: type_declaration_id(TypeIdentity {
                            ecosystem: "go",
                            name: &name,
                        }),
                        name: name.clone(),
                        type_kind: TypeKind::Module,
                        visibility: Visibility::Package,
                        is_abstract: false,
                        is_final: None,
                        is_sealed: false,
                        callable_surface_complete: false,
                        has_explicit_type_terms: false,
                        type_parameters: Vec::new(),
                        type_parameter_constraints: Vec::new(),
                        enclosing_type_parameters: Vec::new(),
                        declaration_type_parameter_bounds: None,
                        underlying_type: None,
                        value_semantics: None,
                        embedded_types: Vec::new(),
                        hierarchy: Vec::new(),
                        aliases,
                        extension_surfaces: Vec::new(),
                        rust_stability: None,
                        guard: None,
                        locator: Locator::artifact(&path, &name),
                    },
                    exported: false,
                    scaffold: true,
                    referenced_type_ids: Vec::new(),
                }
            })
        })
        .collect()
}

fn collect_source_drafts(
    parsed: &ParsedSource,
    package_names: &HashMap<String, String>,
    type_ids: &HashMap<String, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    types: &mut Vec<TypeDraft>,
    members: &mut Vec<MemberDraft>,
) {
    let imports = import_bindings(parsed.tree.root_node(), &parsed.source, package_names);
    let mut cursor = parsed.tree.root_node().walk();
    for declaration in parsed.tree.root_node().named_children(&mut cursor) {
        match declaration.kind() {
            "type_declaration" => {
                for spec in top_level_specs(declaration) {
                    collect_type_draft(
                        parsed,
                        spec,
                        &imports,
                        type_ids,
                        limits,
                        diagnostics,
                        types,
                        members,
                    );
                }
            }
            "function_declaration" => collect_callable_draft(
                parsed,
                declaration,
                &imports,
                type_ids,
                limits,
                diagnostics,
                None,
                false,
                &[],
                members,
            ),
            "method_declaration" => {
                let Some((receiver_name, pointer, receiver_type_parameters)) =
                    method_receiver(declaration, &parsed.source)
                else {
                    diagnostics.warning(
                        "go.receiver_unsupported",
                        Some(parsed.path.clone()),
                        "Go method receiver could not be resolved to a named type",
                    );
                    continue;
                };
                collect_callable_draft(
                    parsed,
                    declaration,
                    &imports,
                    type_ids,
                    limits,
                    diagnostics,
                    Some(receiver_name),
                    pointer,
                    &receiver_type_parameters,
                    members,
                );
            }
            "var_declaration" => collect_value_drafts(
                parsed,
                declaration,
                MemberKind::Field,
                &imports,
                type_ids,
                limits,
                diagnostics,
                members,
            ),
            "const_declaration" => collect_value_drafts(
                parsed,
                declaration,
                MemberKind::Constant,
                &imports,
                type_ids,
                limits,
                diagnostics,
                members,
            ),
            _ => {}
        }
    }
}

fn import_bindings(
    root: Node<'_>,
    source: &str,
    package_names: &HashMap<String, String>,
) -> HashMap<String, String> {
    crate::analyzer::go::go_import_binding_pairs(root, source, |path| {
        package_names.get(path).cloned()
    })
    .into_iter()
    .collect()
}

fn top_level_specs(declaration: Node<'_>) -> Vec<Node<'_>> {
    let mut specs = Vec::new();
    walk_named_tree_preorder(declaration, false, |node| {
        if matches!(node.kind(), "type_spec" | "type_alias") {
            specs.push(node);
            WalkControl::SkipChildren
        } else {
            WalkControl::Continue
        }
    });
    specs
}

#[allow(clippy::too_many_arguments)]
fn collect_type_draft(
    parsed: &ParsedSource,
    node: Node<'_>,
    imports: &HashMap<String, String>,
    type_ids: &HashMap<String, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    types: &mut Vec<TypeDraft>,
    members: &mut Vec<MemberDraft>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = go_node_text(name_node, &parsed.source).trim();
    let Some(type_node) = node.child_by_field_name("type") else {
        diagnostics.warning(
            "go.type_unsupported",
            Some(parsed.path.clone()),
            format!("Go type {name} has no structured type node"),
        );
        return;
    };
    let canonical_name = format!("{}.{}", parsed.import_path, name);
    let Some(type_id) = type_ids.get(&canonical_name).cloned() else {
        return;
    };
    let alias_name = format!(
        "{}.{}.{}",
        parsed.import_path, GO_MODULE_SCOPE_SEGMENT, name
    );
    let (type_parameters, type_parameter_constraints) = type_parameters(
        node,
        &parsed.source,
        &parsed.import_path,
        imports,
        type_ids,
        limits,
        diagnostics,
        &parsed.path,
    );
    let type_parameter_names = type_parameters.iter().cloned().collect::<HashSet<_>>();
    let context = TypeContext {
        package: &parsed.import_path,
        imports,
        type_ids,
        type_parameters: &type_parameter_names,
    };
    let underlying_type = structured_expression(
        type_node,
        &parsed.source,
        &context,
        limits,
        diagnostics,
        &parsed.path,
    );
    let embedded_types = brokk_bifrost_go::declarations::go_embedded_type_nodes(type_node)
        .into_iter()
        .filter_map(|embedded| {
            let target = nominal_type_ref(embedded, &parsed.source, &context)?;
            Some(EmbeddedTypeFact {
                target,
                pointer: embedded_type_is_pointer(embedded),
            })
        })
        .collect::<Vec<_>>();
    let mut referenced_type_ids = underlying_type
        .as_ref()
        .map(|expression| declared_type_ids(&expression.referenced_types))
        .unwrap_or_default();
    referenced_type_ids.extend(declared_type_ids(
        &type_parameter_constraints
            .iter()
            .flat_map(|constraint| constraint.constraint.referenced_types.iter().cloned())
            .collect::<Vec<_>>(),
    ));
    referenced_type_ids.extend(declared_type_ids(
        &embedded_types
            .iter()
            .map(|embedded| embedded.target.clone())
            .collect::<Vec<_>>(),
    ));
    referenced_type_ids.sort();
    referenced_type_ids.dedup();
    let type_kind = match (node.kind(), type_node.kind()) {
        ("type_alias", _) => TypeKind::TypeAlias,
        (_, "struct_type") => TypeKind::Struct,
        (_, "interface_type") => TypeKind::Interface,
        _ => TypeKind::Class,
    };
    let exported = go_identifier_is_exported(name);
    if types.len() >= limits.max_records {
        diagnostics.warning(
            "limit.records",
            Some(parsed.path.clone()),
            format!(
                "Go producer retained at most {} type drafts before surface filtering",
                limits.max_records
            ),
        );
        return;
    }
    types.push(TypeDraft {
        import_path: parsed.import_path.clone(),
        fact: TypeFact {
            type_parameter_kinds: Vec::new(),
            alias_target: None,
            tuple_fields: None,
            implemented_traits_complete: false,
            generic_trait_impls_complete: false,
            jvm_inventory: None,
            jvm_hierarchy_only: None,
            type_parameter_defaults: Vec::new(),
            implemented_traits: Vec::new(),
            generic_trait_impls: Vec::new(),
            runtime_bases: None,
            ambient_use: None,
            id: type_id.clone(),
            name: canonical_name.clone(),
            type_kind,
            visibility: if exported {
                Visibility::Public
            } else {
                Visibility::Private
            },
            is_abstract: type_kind == TypeKind::Interface,
            is_final: None,
            is_sealed: false,
            callable_surface_complete: false,
            has_explicit_type_terms: type_kind == TypeKind::Interface
                && interface_has_explicit_type_terms(type_node),
            type_parameters,
            type_parameter_constraints,
            enclosing_type_parameters: Vec::new(),
            declaration_type_parameter_bounds: None,
            underlying_type,
            value_semantics: None,
            embedded_types,
            hierarchy: Vec::<HierarchyFact>::new(),
            aliases: (type_kind == TypeKind::TypeAlias)
                .then_some(alias_name)
                .into_iter()
                .collect(),
            extension_surfaces: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: Locator::artifact(&parsed.path, &canonical_name),
        },
        exported,
        scaffold: false,
        referenced_type_ids,
    });
    match type_node.kind() {
        "struct_type" => collect_struct_members(
            parsed,
            type_node,
            &canonical_name,
            &type_id,
            &context,
            limits,
            diagnostics,
            members,
        ),
        "interface_type" => collect_interface_members(
            parsed,
            type_node,
            &canonical_name,
            &type_id,
            &context,
            limits,
            diagnostics,
            members,
        ),
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_struct_members(
    parsed: &ParsedSource,
    node: Node<'_>,
    owner_name: &str,
    owner_id: &str,
    context: &TypeContext<'_>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    members: &mut Vec<MemberDraft>,
) {
    let mut cursor = node.walk();
    let Some(fields) = node
        .named_children(&mut cursor)
        .find(|child| child.kind() == "field_declaration_list")
    else {
        return;
    };
    let mut cursor = fields.walk();
    for field in fields
        .named_children(&mut cursor)
        .filter(|field| field.kind() == "field_declaration")
    {
        let Some(type_node) = field.child_by_field_name("type") else {
            continue;
        };
        let type_ref = type_ref(
            type_node,
            &parsed.source,
            context,
            limits.max_signature_depth,
        )
        .unwrap_or_else(|| rendered_type_ref(type_node, &parsed.source));
        let mut name_cursor = field.walk();
        let names = field
            .named_children(&mut name_cursor)
            .filter(|child| child.kind() == "field_identifier")
            .map(|child| go_node_text(child, &parsed.source).trim().to_owned())
            .collect::<Vec<_>>();
        let names = if names.is_empty() {
            nominal_type_name(type_node, &parsed.source)
                .into_iter()
                .collect()
        } else {
            names
        };
        for name in names {
            let exported = go_identifier_is_exported(&name);
            push_member(
                owner_id,
                name.clone(),
                MemberKind::Field,
                false,
                false,
                if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                },
                exported,
                Some(Signature {
                    bounds: None,
                    type_parameters: Vec::new(),
                    parameters: Vec::new(),
                    returns: Some(type_ref.clone()),
                }),
                None,
                Locator::artifact(&parsed.path, format!("{owner_name}.{name}")),
                limits,
                diagnostics,
                members,
            );
        }
        if type_ref_depth(&type_ref) > limits.max_signature_depth {
            diagnostics.warning(
                "limit.signature_depth",
                Some(parsed.path.clone()),
                format!("Go field on {owner_name} exceeded the signature depth limit"),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_interface_members(
    parsed: &ParsedSource,
    node: Node<'_>,
    owner_name: &str,
    owner_id: &str,
    context: &TypeContext<'_>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    members: &mut Vec<MemberDraft>,
) {
    walk_named_tree_preorder(node, false, |candidate| {
        if candidate.kind() != "method_elem" {
            return WalkControl::Continue;
        }
        let Some(name_node) = candidate.child_by_field_name("name") else {
            return WalkControl::SkipChildren;
        };
        let name = go_node_text(name_node, &parsed.source).trim().to_owned();
        let signature = callable_signature(
            candidate,
            &parsed.source,
            context,
            limits,
            diagnostics,
            &parsed.path,
        );
        let exported = go_identifier_is_exported(&name);
        push_member(
            owner_id,
            name.clone(),
            MemberKind::Method,
            false,
            true,
            if exported {
                Visibility::Public
            } else {
                Visibility::Package
            },
            true,
            Some(signature),
            None,
            Locator::artifact(&parsed.path, format!("{owner_name}.{name}")),
            limits,
            diagnostics,
            members,
        );
        WalkControl::SkipChildren
    });
}

#[allow(clippy::too_many_arguments)]
fn collect_callable_draft(
    parsed: &ParsedSource,
    node: Node<'_>,
    imports: &HashMap<String, String>,
    type_ids: &HashMap<String, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    receiver_name: Option<String>,
    receiver_pointer: bool,
    receiver_type_parameters: &[String],
    members: &mut Vec<MemberDraft>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = go_node_text(name_node, &parsed.source).trim().to_owned();
    if name.is_empty() {
        return;
    }
    let (owner_name, member_kind, is_static, receiver) = match receiver_name {
        Some(receiver_name) => (
            format!("{}.{}", parsed.import_path, receiver_name),
            MemberKind::Method,
            false,
            Some(ReceiverFact {
                pointer: receiver_pointer,
            }),
        ),
        None => (parsed.import_path.clone(), MemberKind::Function, true, None),
    };
    let owner_id = type_declaration_id(TypeIdentity {
        ecosystem: "go",
        name: &owner_name,
    });
    if member_kind == MemberKind::Method && !type_ids.contains_key(&owner_name) {
        diagnostics.warning(
            "go.receiver_owner_missing",
            Some(parsed.path.clone()),
            format!("Go method {} has no selected receiver type", name),
        );
        return;
    }
    let callable_type_parameters = type_parameter_names(node, &parsed.source);
    let type_parameters = callable_type_parameters
        .iter()
        .chain(receiver_type_parameters)
        .cloned()
        .collect::<HashSet<_>>();
    let context = TypeContext {
        package: &parsed.import_path,
        imports,
        type_ids,
        type_parameters: &type_parameters,
    };
    let signature = callable_signature(
        node,
        &parsed.source,
        &context,
        limits,
        diagnostics,
        &parsed.path,
    );
    let exported = go_identifier_is_exported(&name);
    push_member(
        &owner_id,
        name.clone(),
        member_kind,
        is_static,
        false,
        if exported {
            Visibility::Public
        } else {
            Visibility::Private
        },
        exported,
        Some(signature),
        receiver,
        Locator::artifact(&parsed.path, format!("{owner_name}.{name}")),
        limits,
        diagnostics,
        members,
    );
}

#[allow(clippy::too_many_arguments)]
fn collect_value_drafts(
    parsed: &ParsedSource,
    declaration: Node<'_>,
    member_kind: MemberKind,
    imports: &HashMap<String, String>,
    type_ids: &HashMap<String, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    members: &mut Vec<MemberDraft>,
) {
    let spec_kind = if member_kind == MemberKind::Constant {
        "const_spec"
    } else {
        "var_spec"
    };
    let owner_name = format!("{}.{}", parsed.import_path, GO_MODULE_SCOPE_SEGMENT);
    let owner_id = type_declaration_id(TypeIdentity {
        ecosystem: "go",
        name: &owner_name,
    });
    let type_parameters = HashSet::default();
    let context = TypeContext {
        package: &parsed.import_path,
        imports,
        type_ids,
        type_parameters: &type_parameters,
    };
    walk_named_tree_preorder(declaration, false, |spec| {
        if spec.kind() != spec_kind {
            return WalkControl::Continue;
        }
        let signature = spec.child_by_field_name("type").map(|type_node| Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: Some(
                type_ref(
                    type_node,
                    &parsed.source,
                    &context,
                    limits.max_signature_depth,
                )
                .unwrap_or_else(|| rendered_type_ref(type_node, &parsed.source)),
            ),
        });
        let mut cursor = spec.walk();
        for name_node in spec
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "identifier")
        {
            let name = go_node_text(name_node, &parsed.source).trim().to_owned();
            if name.is_empty() {
                continue;
            }
            let exported = go_identifier_is_exported(&name);
            push_member(
                &owner_id,
                name.clone(),
                member_kind,
                true,
                false,
                if exported {
                    Visibility::Public
                } else {
                    Visibility::Private
                },
                exported,
                signature.clone(),
                None,
                Locator::artifact(&parsed.path, format!("{owner_name}.{name}")),
                limits,
                diagnostics,
                members,
            );
        }
        WalkControl::SkipChildren
    });
}

#[allow(clippy::too_many_arguments)]
fn push_member(
    owner_id: &str,
    name: String,
    member_kind: MemberKind,
    is_static: bool,
    is_abstract: bool,
    visibility: Visibility,
    surface: bool,
    signature: Option<Signature>,
    receiver: Option<ReceiverFact>,
    locator: Locator,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    members: &mut Vec<MemberDraft>,
) {
    if members.len() >= limits.max_records {
        diagnostics.warning(
            "limit.records",
            None,
            format!(
                "Go producer retained at most {} member drafts before surface filtering",
                limits.max_records
            ),
        );
        return;
    }
    let (parameter_types, parameter_variadics, generic_arity, return_type) =
        member_identity_signature_parts(signature.as_ref());
    let id = member_declaration_id(MemberIdentity {
        owner_id,
        kind: member_kind,
        is_static,
        parameter_arity: parameter_types.len(),
        name: &name,
        generic_arity,
        parameter_types: &parameter_types,
        parameter_variadics: &parameter_variadics,
        extension_receiver: None,
        method_type_parameters: &[],
        type_parameter_bounds: &[],
        return_type,
    });
    let referenced_type_ids = signature
        .as_ref()
        .map(|signature| {
            let mut refs = signature
                .parameters
                .iter()
                .map(|parameter| parameter.r#type.clone())
                .collect::<Vec<_>>();
            refs.extend(signature.returns.clone());
            declared_type_ids(&refs)
        })
        .unwrap_or_default();
    members.push(MemberDraft {
        fact: MemberFact {
            target_independent: None,
            inherent_impl_self_arguments: None,
            inherent_impl_bounds: None,
            implemented_trait: None,
            self_form: None,
            non_overridable: None,
            ambient_use: None,
            value_type: None,
            proxied_type: None,
            id,
            owner: owner_id.to_owned(),
            name,
            member_kind,
            visibility,
            is_static,
            is_abstract,
            is_virtual: is_abstract,
            implicit_operation: None,
            explicit_operation: None,
            callable_family_complete: false,
            exact_return_classes: Vec::new(),
            signature,
            receiver,
            extension_receiver: None,
            extension_receiver_constraints: Vec::new(),
            aliases: Vec::new(),
            rust_stability: None,
            guard: None,
            locator,
        },
        surface,
        referenced_type_ids,
    });
}

fn member_identity_signature_parts(
    signature: Option<&Signature>,
) -> (Vec<TypeRef>, Vec<bool>, usize, Option<&TypeRef>) {
    let Some(signature) = signature else {
        return (Vec::new(), Vec::new(), 0, None);
    };
    (
        signature
            .parameters
            .iter()
            .map(|parameter| parameter.r#type.clone())
            .collect(),
        signature
            .parameters
            .iter()
            .map(|parameter| parameter.variadic)
            .collect(),
        signature.type_parameters.len(),
        signature.returns.as_ref(),
    )
}

fn callable_signature(
    node: Node<'_>,
    source: &str,
    context: &TypeContext<'_>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    path: &str,
) -> Signature {
    let type_parameters = type_parameter_names(node, source);
    let parameters = node
        .child_by_field_name("parameters")
        .map(|parameters| {
            callable_parameters(parameters, source, context, limits, diagnostics, path)
        })
        .unwrap_or_default();
    let returns = node.child_by_field_name("result").and_then(|result| {
        if result.kind() == "parameter_list" {
            let results = callable_parameters(result, source, context, limits, diagnostics, path)
                .into_iter()
                .map(|parameter| parameter.r#type)
                .collect::<Vec<_>>();
            match results.len() {
                0 => None,
                1 => results.into_iter().next(),
                _ => Some(TypeRef::Tuple { elements: results }),
            }
        } else {
            type_ref(result, source, context, limits.max_signature_depth).or_else(|| {
                diagnostics.warning(
                    "go.signature_type_unsupported",
                    Some(path.to_owned()),
                    format!(
                        "unsupported Go result type {}",
                        go_node_text(result, source).trim()
                    ),
                );
                Some(rendered_type_ref(result, source))
            })
        }
    });
    Signature {
        bounds: None,
        type_parameters,
        parameters,
        returns,
    }
}

fn callable_parameters(
    parameters: Node<'_>,
    source: &str,
    context: &TypeContext<'_>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    path: &str,
) -> Vec<Parameter> {
    let mut result = Vec::new();
    for parameter in go_parameter_syntax(parameters) {
        let Some(type_node) = parameter.type_node else {
            continue;
        };
        let variadic = parameter.variadic;
        let parameter_type = type_ref(type_node, source, context, limits.max_signature_depth)
            .unwrap_or_else(|| {
                diagnostics.warning(
                    "go.signature_type_unsupported",
                    Some(path.to_owned()),
                    format!(
                        "unsupported Go parameter type {}",
                        go_node_text(type_node, source).trim()
                    ),
                );
                rendered_type_ref(type_node, source)
            });
        let names = parameter
            .name_nodes
            .into_iter()
            .map(|child| go_node_text(child, source).trim().to_owned())
            .collect::<Vec<_>>();
        if names.is_empty() {
            result.push(Parameter {
                name: None,
                r#type: parameter_type,
                optional: false,
                variadic,
                role: None,
                passing_mode: Default::default(),
            });
        } else {
            result.extend(names.into_iter().map(|name| Parameter {
                name: Some(name),
                r#type: parameter_type.clone(),
                optional: false,
                variadic,
                role: None,
                passing_mode: Default::default(),
            }));
        }
    }
    result
}

struct TypeContext<'a> {
    package: &'a str,
    imports: &'a HashMap<String, String>,
    type_ids: &'a HashMap<String, String>,
    type_parameters: &'a HashSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn type_parameters(
    node: Node<'_>,
    source: &str,
    package: &str,
    imports: &HashMap<String, String>,
    type_ids: &HashMap<String, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    path: &str,
) -> (Vec<String>, Vec<TypeParameterConstraint>) {
    let names = type_parameter_names(node, source);
    let name_set = names.iter().cloned().collect::<HashSet<_>>();
    let context = TypeContext {
        package,
        imports,
        type_ids,
        type_parameters: &name_set,
    };
    let Some(list) = type_parameter_list(node) else {
        return (names, Vec::new());
    };
    let mut constraints = Vec::new();
    let mut cursor = list.walk();
    for declaration in list
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "type_parameter_declaration")
    {
        let Some(constraint_node) = type_parameter_constraint_node(declaration) else {
            continue;
        };
        let parameter_names = type_parameter_identifier_nodes(declaration, Some(constraint_node))
            .map(|child| go_node_text(child, source).trim().to_owned())
            .collect::<Vec<_>>();
        let Some(constraint) =
            structured_expression(constraint_node, source, &context, limits, diagnostics, path)
        else {
            continue;
        };
        constraints.extend(
            parameter_names
                .into_iter()
                .map(|parameter| TypeParameterConstraint {
                    parameter,
                    constraint: constraint.clone(),
                }),
        );
    }
    (names, constraints)
}

fn type_parameter_names(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(list) = type_parameter_list(node) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut cursor = list.walk();
    for declaration in list
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "type_parameter_declaration")
    {
        let constraint = type_parameter_constraint_node(declaration);
        names.extend(
            type_parameter_identifier_nodes(declaration, constraint)
                .map(|child| go_node_text(child, source).trim().to_owned())
                .filter(|name| !name.is_empty()),
        );
    }
    names
}

fn type_parameter_identifier_nodes<'tree>(
    declaration: Node<'tree>,
    constraint: Option<Node<'tree>>,
) -> impl Iterator<Item = Node<'tree>> {
    named_children_iter(declaration).filter(move |child| {
        child.kind() == "identifier"
            && constraint.is_none_or(|constraint| child.id() != constraint.id())
    })
}

fn type_parameter_constraint_node(declaration: Node<'_>) -> Option<Node<'_>> {
    declaration.child_by_field_name("type")
}

fn type_parameter_list(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("type_parameters").or_else(|| {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .find(|child| child.kind() == "type_parameter_list")
    })
}

fn structured_expression(
    node: Node<'_>,
    source: &str,
    context: &TypeContext<'_>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    path: &str,
) -> Option<StructuredTypeExpression> {
    let display = go_node_text(node, source).trim().to_owned();
    if display.is_empty() {
        return None;
    }
    if go_structured_type_identity(node, source).is_none()
        && !matches!(
            node.kind(),
            "struct_type"
                | "interface_type"
                | "function_type"
                | "channel_type"
                | "type_constraint"
                | "type_elem"
                | "union_type"
        )
    {
        diagnostics.warning(
            "go.type_expression_partial",
            Some(path.to_owned()),
            format!("Go type expression {display} is retained only as rendered AST text"),
        );
    }
    let referenced_types = referenced_type_refs(node, source, context, limits.max_signature_depth);
    Some(StructuredTypeExpression {
        display,
        referenced_types,
    })
}

enum TypeFrame<'tree> {
    Visit(Node<'tree>, usize),
    Pointer,
    Slice,
    FixedArray {
        length: String,
    },
    Map,
    Channel {
        direction: ChannelDirection,
    },
    Generic {
        argument_count: usize,
    },
    Function {
        parameters: Vec<(Option<String>, bool)>,
        result_count: usize,
    },
}

fn type_ref(
    node: Node<'_>,
    source: &str,
    context: &TypeContext<'_>,
    max_depth: usize,
) -> Option<TypeRef> {
    let mut frames = vec![TypeFrame::Visit(node, 0)];
    let mut values = Vec::new();
    while let Some(frame) = frames.pop() {
        match frame {
            TypeFrame::Visit(node, depth) => {
                if depth > max_depth {
                    return None;
                }
                match node.kind() {
                    "type_identifier" | "identifier" => {
                        let name = go_node_text(node, source).trim();
                        values.push(resolve_nominal(&[name], context)?);
                    }
                    "qualified_type" => {
                        let package = node.child_by_field_name("package")?;
                        let name = node.child_by_field_name("name")?;
                        values.push(resolve_nominal(
                            &[
                                go_node_text(package, source).trim(),
                                go_node_text(name, source).trim(),
                            ],
                            context,
                        )?);
                    }
                    "pointer_type" => {
                        frames.push(TypeFrame::Pointer);
                        frames.push(TypeFrame::Visit(
                            brokk_bifrost_core::analyzer::structural::adapter_helpers::
                                child_by_field_or_first_named_child(node, "type")?,
                            depth + 1,
                        ));
                    }
                    "array_type" | "implicit_length_array_type" => {
                        let length = node
                            .child_by_field_name("length")
                            .map(|length| go_node_text(length, source).trim().to_owned())
                            .filter(|length| !length.is_empty())
                            .unwrap_or_else(|| "...".to_owned());
                        frames.push(TypeFrame::FixedArray { length });
                        frames.push(TypeFrame::Visit(
                            node.child_by_field_name("element")
                                .or_else(|| last_named_child(node))?,
                            depth + 1,
                        ));
                    }
                    "slice_type" => {
                        frames.push(TypeFrame::Slice);
                        frames.push(TypeFrame::Visit(
                            node.child_by_field_name("element")
                                .or_else(|| last_named_child(node))?,
                            depth + 1,
                        ));
                    }
                    "map_type" => {
                        let key = node.child_by_field_name("key")?;
                        let value = node.child_by_field_name("value")?;
                        frames.push(TypeFrame::Map);
                        frames.push(TypeFrame::Visit(value, depth + 1));
                        frames.push(TypeFrame::Visit(key, depth + 1));
                    }
                    "channel_type" => {
                        let element = node
                            .child_by_field_name("value")
                            .or_else(|| node.child_by_field_name("type"))
                            .or_else(|| last_named_child(node))?;
                        frames.push(TypeFrame::Channel {
                            direction: channel_direction(node),
                        });
                        frames.push(TypeFrame::Visit(element, depth + 1));
                    }
                    "generic_type" => {
                        let base = node
                            .child_by_field_name("type")
                            .or_else(|| node.child_by_field_name("name"))
                            .or_else(|| node.named_child(0))?;
                        let arguments =
                            node.child_by_field_name("type_arguments").or_else(|| {
                                let mut cursor = node.walk();
                                node.named_children(&mut cursor)
                                    .find(|child| child.kind() == "type_arguments")
                            })?;
                        let arguments =
                            brokk_bifrost_go::declarations::go_type_argument_nodes(arguments);
                        frames.push(TypeFrame::Generic {
                            argument_count: arguments.len(),
                        });
                        for argument in arguments.into_iter().rev() {
                            frames.push(TypeFrame::Visit(argument, depth + 1));
                        }
                        frames.push(TypeFrame::Visit(base, depth + 1));
                    }
                    "function_type" => {
                        let (parameter_nodes, parameters) = function_type_parameters(
                            node.child_by_field_name("parameters"),
                            source,
                        );
                        let result_nodes =
                            function_type_results(node.child_by_field_name("result"), source);
                        frames.push(TypeFrame::Function {
                            parameters,
                            result_count: result_nodes.len(),
                        });
                        for result in result_nodes.into_iter().rev() {
                            frames.push(TypeFrame::Visit(result, depth + 1));
                        }
                        for parameter in parameter_nodes.into_iter().rev() {
                            frames.push(TypeFrame::Visit(parameter, depth + 1));
                        }
                    }
                    "parenthesized_type" => {
                        frames.push(TypeFrame::Visit(
                            brokk_bifrost_core::analyzer::structural::adapter_helpers::
                                child_by_field_or_first_named_child(node, "type")?,
                            depth + 1,
                        ));
                    }
                    _ => values.push(rendered_type_ref(node, source)),
                }
            }
            TypeFrame::Pointer => {
                let element = values.pop()?;
                values.push(TypeRef::Pointer {
                    element: Box::new(element),
                });
            }
            TypeFrame::Slice => {
                let element = values.pop()?;
                values.push(TypeRef::Slice {
                    element: Box::new(element),
                });
            }
            TypeFrame::FixedArray { length } => {
                let element = values.pop()?;
                values.push(TypeRef::FixedArray {
                    element: Box::new(element),
                    length,
                });
            }
            TypeFrame::Map => {
                let value = values.pop()?;
                let key = values.pop()?;
                values.push(TypeRef::Map {
                    key: Box::new(key),
                    value: Box::new(value),
                });
            }
            TypeFrame::Channel { direction } => {
                let element = values.pop()?;
                values.push(TypeRef::Channel {
                    element: Box::new(element),
                    direction,
                });
            }
            TypeFrame::Generic { argument_count } => {
                if values.len() < argument_count + 1 {
                    return None;
                }
                let arguments = values.split_off(values.len() - argument_count);
                let base = values.pop()?;
                values.push(match base {
                    TypeRef::Named { name, nullable, .. } => TypeRef::Named {
                        name,
                        arguments,
                        nullable,
                    },
                    TypeRef::Declared { id, nullable, .. } => TypeRef::Declared {
                        id,
                        arguments,
                        nullable,
                    },
                    _ => return None,
                });
            }
            TypeFrame::Function {
                parameters,
                result_count,
            } => {
                if values.len() < parameters.len() + result_count {
                    return None;
                }
                let results = values.split_off(values.len() - result_count);
                let parameter_types = values.split_off(values.len() - parameters.len());
                let parameters = parameters
                    .into_iter()
                    .zip(parameter_types)
                    .map(|((name, variadic), r#type)| Parameter {
                        name,
                        r#type,
                        optional: false,
                        variadic,
                        role: None,
                        passing_mode: Default::default(),
                    })
                    .collect();
                let result = match results.len() {
                    0 => None,
                    1 => results.into_iter().next().map(Box::new),
                    _ => Some(Box::new(TypeRef::Tuple { elements: results })),
                };
                values.push(TypeRef::Function { parameters, result });
            }
        }
    }
    (values.len() == 1).then(|| values.pop()).flatten()
}

fn function_type_parameters<'tree>(
    parameters: Option<Node<'tree>>,
    source: &str,
) -> (Vec<Node<'tree>>, Vec<(Option<String>, bool)>) {
    let Some(parameters) = parameters else {
        return (Vec::new(), Vec::new());
    };
    let mut type_nodes = Vec::new();
    let mut metadata = Vec::new();
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor).filter(|parameter| {
        matches!(
            parameter.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        )
    }) {
        let Some(type_node) = parameter.child_by_field_name("type").or_else(|| {
            let mut cursor = parameter.walk();
            parameter.named_children(&mut cursor).last()
        }) else {
            continue;
        };
        let variadic = parameter.kind() == "variadic_parameter_declaration";
        let mut name_cursor = parameter.walk();
        let names = parameter
            .named_children(&mut name_cursor)
            .filter(|child| child.kind() == "identifier" && child.id() != type_node.id())
            .map(|child| go_node_text(child, source).trim().to_owned())
            .collect::<Vec<_>>();
        if names.is_empty() {
            type_nodes.push(type_node);
            metadata.push((None, variadic));
        } else {
            for name in names {
                type_nodes.push(type_node);
                metadata.push((Some(name), variadic));
            }
        }
    }
    (type_nodes, metadata)
}

fn function_type_results<'tree>(result: Option<Node<'tree>>, source: &str) -> Vec<Node<'tree>> {
    let Some(result) = result else {
        return Vec::new();
    };
    if result.kind() != "parameter_list" {
        return vec![result];
    }
    function_type_parameters(Some(result), source).0
}

fn resolve_nominal(path: &[&str], context: &TypeContext<'_>) -> Option<TypeRef> {
    let first = *path.first()?;
    if path.len() == 1 && context.type_parameters.contains(first) {
        return Some(TypeRef::TypeParameter {
            name: first.to_owned(),
        });
    }
    let name = if path.len() == 1 {
        let local_name = format!("{}.{}", context.package, first);
        if context.type_ids.contains_key(&local_name) || !is_predeclared_go_type(first) {
            local_name
        } else {
            first.to_owned()
        }
    } else {
        let package = context
            .imports
            .get(first)
            .map(String::as_str)
            .unwrap_or(first);
        format!("{package}.{}", path[1..].join("."))
    };
    match context.type_ids.get(&name) {
        Some(id) => Some(TypeRef::Declared {
            id: id.clone(),
            arguments: Vec::new(),
            nullable: false,
        }),
        None if path.len() > 1 => Some(TypeRef::Named {
            name,
            arguments: Vec::new(),
            nullable: false,
        }),
        None => Some(TypeRef::Named {
            name,
            arguments: Vec::new(),
            nullable: false,
        }),
    }
}

fn nominal_type_ref(node: Node<'_>, source: &str, context: &TypeContext<'_>) -> Option<TypeRef> {
    let identity = go_structured_type_identity(node, source)?;
    let path = identity.nominal_name()?.path();
    let path = path.iter().map(String::as_str).collect::<Vec<_>>();
    resolve_nominal(&path, context)
}

fn nominal_type_name(node: Node<'_>, source: &str) -> Option<String> {
    go_structured_type_identity(node, source)?
        .nominal_name()?
        .path()
        .last()
        .cloned()
}

fn referenced_type_refs(
    node: Node<'_>,
    source: &str,
    context: &TypeContext<'_>,
    _max_depth: usize,
) -> Vec<TypeRef> {
    let mut references = Vec::new();
    walk_named_tree_preorder(node, true, |candidate| match candidate.kind() {
        "qualified_type" => {
            if let Some(reference) = nominal_type_ref(candidate, source, context)
                && !references.contains(&reference)
            {
                references.push(reference);
            }
            WalkControl::SkipChildren
        }
        "type_identifier" => {
            if let Some(reference) = nominal_type_ref(candidate, source, context)
                && !references.contains(&reference)
            {
                references.push(reference);
            }
            WalkControl::SkipChildren
        }
        _ => WalkControl::Continue,
    });
    references
}

fn rendered_type_ref(node: Node<'_>, source: &str) -> TypeRef {
    let name = go_node_text(node, source).trim();
    assert!(
        !is_predeclared_go_type(name),
        "rendered fallback {name:?} at {:?} must not be a bare predeclared Go type: consumers trust these Named terms as universe identities",
        node.range()
    );
    TypeRef::Named {
        name: name.to_owned(),
        arguments: Vec::new(),
        nullable: false,
    }
}

fn channel_direction(node: Node<'_>) -> ChannelDirection {
    let arrow_index = (0..node.child_count())
        .find(|index| node.child(*index).is_some_and(|child| child.kind() == "<-"));
    match arrow_index {
        None => ChannelDirection::Bidirectional,
        Some(0) => ChannelDirection::Receive,
        Some(_) => ChannelDirection::Send,
    }
}

pub(crate) fn method_receiver(node: Node<'_>, source: &str) -> Option<(String, bool, Vec<String>)> {
    let receiver = node.child_by_field_name("receiver")?;
    let mut cursor = receiver.walk();
    let parameter = receiver
        .named_children(&mut cursor)
        .find(|child| child.kind() == "parameter_declaration")?;
    let type_node = parameter
        .child_by_field_name("type")
        .or_else(|| last_named_child(parameter))?;
    let identity = go_structured_type_identity(type_node, source)?;
    let name = identity.nominal_name()?.path().last()?.clone();
    let mut type_parameters = Vec::new();
    walk_named_tree_preorder(type_node, true, |candidate| {
        if candidate.kind() != "type_arguments" {
            return WalkControl::Continue;
        }
        walk_named_tree_preorder(candidate, false, |argument| {
            if argument.kind() == "type_identifier" {
                type_parameters.push(go_node_text(argument, source).trim().to_owned());
                WalkControl::SkipChildren
            } else {
                WalkControl::Continue
            }
        });
        WalkControl::SkipChildren
    });
    Some((name, identity.is_pointer(), type_parameters))
}

fn embedded_type_is_pointer(node: Node<'_>) -> bool {
    if node.kind() == "pointer_type" {
        return true;
    }
    node.parent()
        .filter(|parent| parent.kind() == "field_declaration")
        .is_some_and(|field| {
            (0..field.child_count()).any(|index| {
                field
                    .child(index)
                    .is_some_and(|child| !child.is_named() && child.kind() == "*")
            })
        })
}

fn declared_type_ids(types: &[TypeRef]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    brokk_bifrost_semantic::analyzer::semantic::common::visit_declared_type_refs(types, |id| {
        if !ids.iter().any(|existing| existing.as_str() == id) {
            ids.push(id.to_owned());
        }
    });
    ids.sort();
    ids
}

fn type_ref_depth(reference: &TypeRef) -> usize {
    let mut maximum = 0usize;
    let mut pending = vec![(reference, 1usize)];
    while let Some((reference, depth)) = pending.pop() {
        maximum = maximum.max(depth);
        match reference {
            TypeRef::Projection {
                owner,
                trait_type,
                arguments,
                ..
            } => {
                pending.push((owner, depth + 1));
                pending.extend(trait_type.as_deref().map(|ty| (ty, depth + 1)));
                pending.extend(arguments.iter().map(|ty| (ty, depth + 1)));
            }
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments.iter().map(|argument| (argument, depth + 1)));
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::FixedArray { element, .. }
            | TypeRef::Channel { element, .. } => {
                pending.push((element, depth + 1));
            }
            TypeRef::Map { key, value } => {
                pending.push((key, depth + 1));
                pending.push((value, depth + 1));
            }
            TypeRef::Wildcard { bound, .. } => {
                pending.extend(bound.as_deref().map(|bound| (bound, depth + 1)));
            }
            TypeRef::Tuple { elements } => {
                pending.extend(elements.iter().map(|element| (element, depth + 1)));
            }
            TypeRef::Function { parameters, result } => {
                pending.extend(
                    parameters
                        .iter()
                        .map(|parameter| (&parameter.r#type, depth + 1)),
                );
                pending.extend(result.as_deref().map(|result| (result, depth + 1)));
            }
            TypeRef::Unknown | TypeRef::TypeParameter { .. } => {}
        }
    }
    maximum
}

fn finish_facts(
    mut type_drafts: Vec<TypeDraft>,
    mut member_drafts: Vec<MemberDraft>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    type_drafts.sort_by(|left, right| {
        left.fact
            .name
            .cmp(&right.fact.name)
            .then_with(|| left.fact.id.cmp(&right.fact.id))
    });
    type_drafts.dedup_by(|left, right| left.fact.id == right.fact.id);
    member_drafts.sort_by(|left, right| {
        (&left.fact.owner, &left.fact.name, &left.fact.id).cmp(&(
            &right.fact.owner,
            &right.fact.name,
            &right.fact.id,
        ))
    });
    member_drafts.dedup_by(|left, right| left.fact.id == right.fact.id);

    let type_index = type_drafts
        .iter()
        .enumerate()
        .map(|(index, draft)| (draft.fact.id.clone(), index))
        .collect::<HashMap<_, _>>();
    let mut retained = type_drafts
        .iter()
        .filter(|draft| draft.exported)
        .map(|draft| draft.fact.id.clone())
        .collect::<HashSet<_>>();
    for member in &member_drafts {
        if !member.surface {
            continue;
        }
        if type_index
            .get(&member.fact.owner)
            .is_some_and(|index| type_drafts[*index].scaffold)
        {
            retained.insert(member.fact.owner.clone());
        }
    }
    // An exported top-level type is part of its package's own surface even
    // when that package publishes no package-level functions or variables.
    // Only the package's own Module record counts; the synthetic module-scope
    // record shares this import path but has a different identity.
    let modules = type_drafts
        .iter()
        .filter(|draft| {
            draft.scaffold
                && draft.fact.type_kind == TypeKind::Module
                && draft.fact.name == draft.import_path
        })
        .map(|draft| (draft.import_path.as_str(), draft.fact.id.as_str()))
        .collect::<HashMap<_, _>>();
    for draft in type_drafts
        .iter()
        .filter(|draft| draft.exported && !draft.scaffold)
    {
        if let Some(module) = modules.get(draft.import_path.as_str()) {
            retained.insert((*module).to_owned());
        }
    }
    let member_references_by_owner = member_drafts.iter().filter(|member| member.surface).fold(
        HashMap::<String, Vec<String>>::default(),
        |mut grouped, member| {
            grouped
                .entry(member.fact.owner.clone())
                .or_default()
                .extend(member.referenced_type_ids.iter().cloned());
            grouped
        },
    );
    let mut pending = retained.iter().cloned().collect::<Vec<_>>();
    while let Some(type_id) = pending.pop() {
        let Some(index) = type_index.get(&type_id) else {
            continue;
        };
        for referenced in &type_drafts[*index].referenced_type_ids {
            if retained.insert(referenced.clone()) {
                pending.push(referenced.clone());
            }
        }
        if let Some(references) = member_references_by_owner.get(&type_id) {
            for referenced in references {
                if retained.insert(referenced.clone()) {
                    pending.push(referenced.clone());
                }
            }
        }
    }
    let mut types = type_drafts
        .into_iter()
        .filter(|draft| retained.contains(&draft.fact.id))
        .map(|draft| draft.fact)
        .collect::<Vec<_>>();
    let retained_owners = types
        .iter()
        .map(|fact| fact.id.clone())
        .collect::<HashSet<_>>();
    let mut members = member_drafts
        .into_iter()
        .filter(|draft| draft.surface && retained_owners.contains(&draft.fact.owner))
        .map(|draft| draft.fact)
        .collect::<Vec<_>>();

    let total = types.len().saturating_add(members.len());
    if total > limits.max_records {
        diagnostics.warning(
            "limit.records",
            None,
            format!(
                "Go producer stopped after {} declaration records",
                limits.max_records
            ),
        );
        if types.len() > limits.max_records {
            types.truncate(limits.max_records);
            members.clear();
        } else {
            members.truncate(limits.max_records - types.len());
        }
    }
    let retained_owners = types
        .iter()
        .map(|fact| fact.id.as_str())
        .collect::<HashSet<_>>();
    members.retain(|member| retained_owners.contains(member.owner.as_str()));
    (types, members)
}

#[cfg(test)]
mod tests {

    use crate::analyzer::go::artifact::*;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::NameSelector;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnostic;

    use brokk_bifrost_analysis::analyzer::semantic_model::SuppressedDiagnostics;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::compile_pack;
    use brokk_bifrost_test_macros::hardwon;

    fn package(files: &[&str]) -> DiscoveredGoPackage {
        DiscoveredGoPackage {
            import_path: "example.com/dep/api".to_owned(),
            name: "api".to_owned(),
            directory: "api".to_owned(),
            files: files.iter().map(|file| format!("api/{file}")).collect(),
            ignored_go_files: Vec::new(),
            cgo_files: Vec::new(),
        }
    }

    fn facts(source: &str) -> (Vec<TypeFact>, Vec<MemberFact>, Vec<ProducerDiagnostic>) {
        let packages = vec![package(&["api.go"])];
        let entries = [("api/api.go", source.as_bytes())];
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let facts = produce_go_facts(
            &packages,
            &HashMap::default(),
            entries,
            &limits,
            None,
            &mut diagnostics,
        )
        .unwrap();
        let (diagnostics, suppressed) = diagnostics.finish();
        assert_eq!(suppressed, SuppressedDiagnostics::default());
        (facts.0, facts.1, diagnostics)
    }

    #[test]
    fn exported_type_retains_own_package_module_without_package_members() {
        let (types, members, diagnostics) =
            facts("package api\ntype Public struct{}\ntype private struct{}\n");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(members.is_empty());
        assert!(types.iter().any(|ty| {
            ty.name == "example.com/dep/api"
                && ty.type_kind == TypeKind::Module
                && ty.aliases == ["api"]
        }));
        let (private_only, _, diagnostics) = facts("package api\ntype private struct{}\n");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(
            !private_only
                .iter()
                .any(|ty| ty.name == "example.com/dep/api")
        );
    }

    #[test]
    #[hardwon("#8264: package-local error and int were encoded as predeclared results")]
    fn producer_predeclared_names_respect_package_shadowing() {
        let (types, members, diagnostics) = facts(
            "package api\ntype error int\ntype int uint\nfunc F() error { return 0 }\nfunc G() int { return 0 }\n",
        );
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        for (callable, local) in [("F", "error"), ("G", "int")] {
            let id = &types
                .iter()
                .find(|ty| ty.name == format!("example.com/dep/api.{local}"))
                .unwrap()
                .id;
            let member = members
                .iter()
                .find(|member| member.name == callable)
                .unwrap();
            assert_eq!(
                member.signature.as_ref().unwrap().returns,
                Some(TypeRef::Declared {
                    id: id.clone(),
                    arguments: Vec::new(),
                    nullable: false
                })
            );
        }
    }

    #[test]
    #[hardwon("5c5d4e214494: Go member IDs distinguish variadic from fixed parameters")]
    fn producer_member_identity_distinguishes_variadic_shape() {
        let (_, fixed, fixed_diagnostics) = facts("package api\nfunc Call(value any) {}\n");
        let (_, variadic, variadic_diagnostics) =
            facts("package api\nfunc Call(value ...any) {}\n");
        assert!(fixed_diagnostics.is_empty(), "{fixed_diagnostics:#?}");
        assert!(variadic_diagnostics.is_empty(), "{variadic_diagnostics:#?}");

        let [fixed] = fixed.as_slice() else {
            panic!("one fixed declaration: {fixed:#?}");
        };
        let [variadic] = variadic.as_slice() else {
            panic!("one variadic declaration: {variadic:#?}");
        };
        let fixed_parameter = &fixed
            .signature
            .as_ref()
            .expect("fixed signature")
            .parameters[0];
        let variadic_parameter = &variadic
            .signature
            .as_ref()
            .expect("variadic signature")
            .parameters[0];
        assert_eq!(fixed_parameter.r#type, variadic_parameter.r#type);
        assert!(!fixed_parameter.variadic);
        assert!(variadic_parameter.variadic);
        assert_ne!(fixed.id, variadic.id);
    }

    #[test]
    #[hardwon(
        "#7627: type_elem-wrapped generic arguments rendered as named text in generated Go packs"
    )]
    fn producer_generic_arguments_ignore_comments() {
        let source = r#"package api
type Box[T any] struct { Value T }
type Local struct{}
func Map[T any](value Box[int]) Box[T] { return Box[T]{} }
func Sorted[E any](seq Box[E]) []E { return nil }
func Pointers(seq Box[*Local]) {}
func Declared(seq Box[Local]) {}
func Slices(seq Box[[]byte]) {}
"#;
        let (plain_types, plain, plain_diagnostics) = facts(source);
        let (commented_types, commented, commented_diagnostics) =
            facts(&source.replace("Box[int]", "Box[/* c */ int]"));
        assert!(plain_diagnostics.is_empty(), "{plain_diagnostics:#?}");
        assert!(
            commented_diagnostics.is_empty(),
            "{commented_diagnostics:#?}"
        );
        assert_eq!(plain_types, commented_types);
        let box_id = &plain_types
            .iter()
            .find(|fact| fact.name == "example.com/dep/api.Box")
            .unwrap()
            .id;
        let local_id = &plain_types
            .iter()
            .find(|fact| fact.name == "example.com/dep/api.Local")
            .unwrap()
            .id;
        let local = TypeRef::Declared {
            id: local_id.clone(),
            arguments: Vec::new(),
            nullable: false,
        };
        // These four argument shapes mirror the standard-library iterator
        // signatures affected by flattening type_elem before type lowering.
        for (name, argument) in [
            (
                "Sorted",
                TypeRef::TypeParameter {
                    name: "E".to_owned(),
                },
            ),
            (
                "Pointers",
                TypeRef::Pointer {
                    element: Box::new(local.clone()),
                },
            ),
            ("Declared", local),
            (
                "Slices",
                TypeRef::Slice {
                    element: Box::new(TypeRef::Named {
                        name: "byte".to_owned(),
                        arguments: Vec::new(),
                        nullable: false,
                    }),
                },
            ),
        ] {
            let parameter = TypeRef::Declared {
                id: box_id.clone(),
                arguments: vec![argument],
                nullable: false,
            };
            let returns = (name == "Sorted").then(|| TypeRef::Slice {
                element: Box::new(TypeRef::TypeParameter {
                    name: "E".to_owned(),
                }),
            });
            for members in [&plain, &commented] {
                let member = members.iter().find(|member| member.name == name).unwrap();
                let signature = member.signature.as_ref().unwrap();
                assert_eq!(signature.parameters.len(), 1, "{name}: {signature:?}");
                assert_eq!(signature.parameters[0].r#type, parameter, "{name}");
                assert_eq!(signature.returns, returns, "{name}");
                let expected_id = member_declaration_id(MemberIdentity {
                    owner_id: &member.owner,
                    kind: MemberKind::Function,
                    is_static: true,
                    name,
                    generic_arity: usize::from(name == "Sorted"),
                    parameter_arity: 1,
                    parameter_types: std::slice::from_ref(&parameter),
                    parameter_variadics: &[false],
                    extension_receiver: None,
                    method_type_parameters: &[],
                    type_parameter_bounds: &[],
                    return_type: returns.as_ref(),
                });
                assert_eq!(member.id, expected_id, "{name}");
            }
        }
        let plain = plain.iter().find(|member| member.name == "Map").unwrap();
        let commented = commented
            .iter()
            .find(|member| member.name == "Map")
            .unwrap();
        assert_eq!(plain.signature, commented.signature);
        assert_eq!(plain.id, commented.id);
        let parameter = &commented.signature.as_ref().unwrap().parameters[0].r#type;
        let TypeRef::Declared { arguments, .. } = parameter else {
            panic!("Map parameter must name the generated Box declaration: {parameter:?}");
        };
        assert_eq!(arguments.len(), 1, "{arguments:?}");
        assert!(
            matches!(&arguments[0], TypeRef::Named { name, arguments, .. }
            if name == "int" && arguments.is_empty()),
            "{arguments:?}"
        );
        eprintln!("plain member: {plain:?}\ncommented member: {commented:?}");
    }

    #[test]
    fn producer_preserves_exported_generics_embedding_and_receivers() {
        let (types, members, diagnostics) = facts(
            r#"
package api

type Constraint interface { ~int | ~string }
type hidden struct{}
func (hidden) Promoted(value string) int { return 0 }

type Box[T Constraint] struct {
    hidden
    Value T
    private int
}

func (Box[T]) Read(value T) T { return value }
func (*Box[T]) Write(value T) {}
func Exported(value Box[int]) Box[string] { return Box[string]{} }
var PublicValue Box[int]
const PublicConstant = 1
var privateValue int
"#,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        let box_type = types
            .iter()
            .find(|fact| fact.name == "example.com/dep/api.Box")
            .unwrap();
        assert_eq!(box_type.type_parameters, ["T"]);
        assert_eq!(box_type.type_parameter_constraints.len(), 1);
        assert_eq!(box_type.embedded_types.len(), 1);
        assert!(
            types
                .iter()
                .any(|fact| fact.name == "example.com/dep/api.hidden")
        );
        assert!(
            members
                .iter()
                .any(|member| member.name == "Promoted" && member.owner == box_type.id)
        );
        assert!(members.iter().any(|member| {
            member.name == "Write" && member.receiver == Some(ReceiverFact { pointer: true })
        }));
        let read = members.iter().find(|member| member.name == "Read").unwrap();
        assert!(
            matches!(
                read.signature.as_ref().unwrap().parameters[0].r#type,
                TypeRef::TypeParameter { ref name } if name == "T"
            ),
            "{:#?}",
            read.signature
        );
        assert!(!members.iter().any(|member| member.name == "privateValue"));
        assert!(members.iter().any(|member| member.name == "PublicConstant"));
        let pack = AuthoredSemanticModelPack {
            extraction: None,
            schema_version:
                brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
            pack_id: "bifrost.test.go".to_owned(),
            version: "1.0.0".to_owned(),
            producer: Producer {
                name: "test".to_owned(),
                version: "1.0.0".to_owned(),
            },
            language: "go".to_owned(),
            ecosystem: "go-module".to_owned(),
            compatibility: Compatibility {
                bifrost: None,
                toolchains: Vec::new(),
            },
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "test".to_owned(),
                revision: None,
            },
            license: "NOASSERTION".to_owned(),
            completeness: Completeness::Complete,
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
                id: "go".to_owned(),
                activation: vec![ActivationSelector {
                    production_input_digest: None,
                    package: None,
                    module: Some(NameSelector {
                        name: "example.com/dep".to_owned(),
                        version: Some("=1.0.0".to_owned()),
                    }),
                    toolchain: None,
                    targets: Vec::new(),
                    configurations: Vec::new(),
                    artifact_sha256: None,
                }],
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
        };
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
    }

    #[test]
    fn producer_marks_cgo_and_build_constrained_sources_as_partial_coverage() {
        let constrained = |ignored: &[&str], cgo: &[&str]| {
            let mut package = package(&["api.go"]);
            package.ignored_go_files = ignored.iter().map(|file| file.to_string()).collect();
            package.cgo_files = cgo.iter().map(|file| file.to_string()).collect();
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            produce_go_facts(
                &[package],
                &HashMap::default(),
                [(
                    "api/api.go",
                    b"package api\ntype Exported struct{}\n".as_slice(),
                )],
                &limits,
                None,
                &mut diagnostics,
            )
            .unwrap();
            diagnostics.finish().0
        };
        // Both conditions hide exported declarations from the produced pack,
        // so its completeness must stay partial and a member miss against it
        // must be suppressed rather than reported (#1623).
        for (ignored, cgo) in [
            (&["api/linux.go"][..], &[][..]),
            (&[][..], &["api/bridge.go"][..]),
        ] {
            let diagnostics = constrained(ignored, cgo);
            assert!(
                diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "go.constrained_surface"),
                "{diagnostics:#?}"
            );
        }
        // An excluded test file never contributed exported API, so it does not
        // reduce the surface and must leave the pack complete.
        assert!(constrained(&["api/api_test.go"], &[]).is_empty());
    }

    #[test]
    fn producer_resolves_imported_declared_package_names() {
        let packages = vec![
            DiscoveredGoPackage {
                import_path: "example.com/dep/presentation".to_owned(),
                name: "views".to_owned(),
                directory: "presentation".to_owned(),
                files: vec!["presentation/view.go".to_owned()],
                ignored_go_files: Vec::new(),
                cgo_files: Vec::new(),
            },
            DiscoveredGoPackage {
                import_path: "example.com/dep/api".to_owned(),
                name: "api".to_owned(),
                directory: "api".to_owned(),
                files: vec!["api/api.go".to_owned()],
                ignored_go_files: Vec::new(),
                cgo_files: Vec::new(),
            },
        ];
        let entries = [
            (
                "presentation/view.go",
                b"package views\ntype Widget struct{}\n".as_slice(),
            ),
            (
                "api/api.go",
                b"package api\nimport \"example.com/dep/presentation\"\nfunc Exported(value views.Widget) views.Widget { return value }\n".as_slice(),
            ),
        ];
        let import_names = HashMap::from_iter([(
            "example.com/dep/presentation".to_owned(),
            "views".to_owned(),
        )]);
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let (types, members) = produce_go_facts(
            &packages,
            &import_names,
            entries,
            &limits,
            None,
            &mut diagnostics,
        )
        .unwrap();
        assert!(diagnostics.finish().0.is_empty());
        let widget = types
            .iter()
            .find(|fact| fact.name == "example.com/dep/presentation.Widget")
            .unwrap();
        let exported = members
            .iter()
            .find(|member| member.name == "Exported")
            .unwrap();
        assert!(matches!(
            exported.signature.as_ref().unwrap().parameters[0].r#type,
            TypeRef::Declared { ref id, .. } if id == &widget.id
        ));
    }

    #[test]
    fn producer_applies_go_promotion_depth_ambiguity_and_pointer_rules() {
        let (types, members, diagnostics) = facts(
            r#"
package api

type hidden struct{}
func (hidden) Promoted() {}

type A struct { hidden }
type B struct { hidden }
type Root struct { A; B }

type PointerOnly struct{}
func (*PointerOnly) Touch() {}
type PointerBox struct { *PointerOnly }
type ValueBox struct { PointerOnly }
"#,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        let owner = |name: &str| {
            types
                .iter()
                .find(|fact| fact.name == format!("example.com/dep/api.{name}"))
                .unwrap()
                .id
                .clone()
        };
        assert!(
            !members
                .iter()
                .any(|member| { member.owner == owner("Root") && member.name == "Promoted" })
        );
        assert!(members.iter().any(|member| {
            member.owner == owner("PointerBox")
                && member.name == "Touch"
                && member.receiver == Some(ReceiverFact { pointer: false })
        }));
        assert!(members.iter().any(|member| {
            member.owner == owner("ValueBox")
                && member.name == "Touch"
                && member.receiver == Some(ReceiverFact { pointer: true })
        }));
    }

    #[test]
    #[hardwon("#22949: Go pack producer dropped implements edges for pointer-receiver method sets")]
    fn producer_derives_structural_interface_relations_from_pointer_method_sets() {
        let (types, _, diagnostics) = facts(
            r#"
package api
type Reader interface { Read() int }
type Constraint interface { ~int | ~string; Read() int }
type Good struct{}
func (Good) Read() int { return 0 }
type PointerOnly struct{}
func (*PointerOnly) Read() int { return 0 }
type WrongResult struct{}
func (WrongResult) Read() string { return "" }
"#,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        let reader = types
            .iter()
            .find(|fact| fact.name.ends_with(".Reader"))
            .unwrap();
        let implements_reader = |name: &str| {
            types
                .iter()
                .find(|fact| fact.name.ends_with(&format!(".{name}")))
                .unwrap()
                .hierarchy
                .iter()
                .any(|relation| {
                    relation.hierarchy_kind == HierarchyKind::Implements
                        && declared_type_id(&relation.target) == Some(reader.id.as_str())
                })
        };
        assert!(implements_reader("Good"));
        assert!(implements_reader("PointerOnly"));
        assert!(!implements_reader("WrongResult"));
        let constraint = types
            .iter()
            .find(|fact| fact.name.ends_with(".Constraint"))
            .unwrap();
        assert!(constraint.has_explicit_type_terms);
        assert!(
            !types
                .iter()
                .find(|fact| fact.name.ends_with(".Good"))
                .unwrap()
                .hierarchy
                .iter()
                .any(|relation| {
                    relation.hierarchy_kind == HierarchyKind::Implements
                        && declared_type_id(&relation.target) == Some(constraint.id.as_str())
                })
        );
    }

    #[test]
    #[hardwon("#4271: unknown Go method signatures falsely proved interface satisfaction")]
    fn unknown_go_method_signatures_do_not_prove_interface_satisfaction() {
        let (types, members, diagnostics) = facts(
            r#"
package api
type Reader interface { Read() int }
type Unknown struct{}
func (Unknown) Read() int { return 0 }
"#,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        let reader_id = types
            .iter()
            .find(|fact| fact.name.ends_with(".Reader"))
            .unwrap()
            .id
            .clone();
        let unknown_id = types
            .iter()
            .find(|fact| fact.name.ends_with(".Unknown"))
            .unwrap()
            .id
            .clone();
        let mut types = types
            .into_iter()
            .map(|fact| {
                let exported = fact.visibility == Visibility::Public;
                TypeDraft {
                    import_path: "example.com/dep/api".to_owned(),
                    fact,
                    exported,
                    scaffold: false,
                    referenced_type_ids: Vec::new(),
                }
            })
            .collect::<Vec<_>>();
        let mut members = members
            .into_iter()
            .map(|fact| {
                let surface = fact.visibility == Visibility::Public;
                MemberDraft {
                    fact,
                    surface,
                    referenced_type_ids: Vec::new(),
                }
            })
            .collect::<Vec<_>>();

        types
            .iter_mut()
            .find(|draft| draft.fact.id == unknown_id)
            .unwrap()
            .fact
            .hierarchy
            .retain(|relation| {
                relation.hierarchy_kind != HierarchyKind::Implements
                    || declared_type_id(&relation.target) != Some(reader_id.as_str())
            });
        let mut unknown_signatures = 0;
        for member in &mut members {
            if member.fact.name == "Read"
                && (member.fact.owner == unknown_id || member.fact.owner == reader_id)
            {
                member.fact.signature = None;
                unknown_signatures += 1;
            }
        }
        assert_eq!(
            unknown_signatures, 2,
            "candidate and interface methods selected"
        );

        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        add_go_interface_relations(&mut types, &members, &mut diagnostics);

        let unknown = types
            .iter()
            .find(|draft| draft.fact.id == unknown_id)
            .unwrap();
        assert!(
            !unknown.fact.hierarchy.iter().any(|relation| {
                relation.hierarchy_kind == HierarchyKind::Implements
                    && declared_type_id(&relation.target) == Some(reader_id.as_str())
            }),
            "an unknown method signature cannot prove that Unknown implements Reader"
        );
    }

    #[test]
    fn unknown_types_do_not_prove_go_interface_method_equivalence() {
        let (types, members, diagnostics) = facts(
            r#"
package api
type Reader interface { Read(value any) any }
type Good struct{}
func (Good) Read(value any) any { return nil }
"#,
        );
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        let member = |owner_name: &str| {
            let owner_id = types
                .iter()
                .find(|fact| fact.name.ends_with(owner_name))
                .unwrap()
                .id
                .as_str();
            members
                .iter()
                .find(|member| member.owner == owner_id && member.name == "Read")
                .unwrap()
                .clone()
        };
        let candidate = member(".Good");
        let required = member(".Reader");
        assert!(go_method_signatures_match(
            &candidate.name,
            candidate.signature.as_ref(),
            &required.name,
            required.signature.as_ref(),
        ));

        let mut unknown_candidate = candidate.clone();
        let mut unknown_required = required.clone();
        for fact in [&mut unknown_candidate, &mut unknown_required] {
            fact.signature.as_mut().unwrap().parameters[0].r#type = TypeRef::Unknown;
        }
        assert!(!go_method_signatures_match(
            &unknown_candidate.name,
            unknown_candidate.signature.as_ref(),
            &unknown_required.name,
            unknown_required.signature.as_ref(),
        ));

        let nested_unknown = || TypeRef::Array {
            element: Box::new(TypeRef::Unknown),
        };
        unknown_candidate.signature.as_mut().unwrap().parameters[0].r#type = nested_unknown();
        unknown_required.signature.as_mut().unwrap().parameters[0].r#type = nested_unknown();
        assert!(!go_method_signatures_match(
            &unknown_candidate.name,
            unknown_candidate.signature.as_ref(),
            &unknown_required.name,
            unknown_required.signature.as_ref(),
        ));
    }
}
