use brokk_bifrost_semantic_model::analyzer::semantic_model::model::{
    AssociatedTypeBinding, DeclarationTypeParameterBounds, GenericParameterDefault,
    GenericTraitBound, GenericTraitImplFact, GuardVersion, ImplementedTraitFact, RustSelfForm,
    RustSelfPattern, RustStability,
};
use std::collections::{HashMap as RandomHashMap, HashSet as RandomHashSet, VecDeque};

use rustdoc_types::{
    Crate as RustdocCrate, GenericArg, GenericArgs, GenericBound, Generics, Id, Item, ItemEnum,
    Path as RustdocPath, StructKind, Term, Type, VariantKind, Visibility as RustVisibility,
    WherePredicate,
};
use serde::Deserialize;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;

use brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes;
#[cfg(test)]
use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowBoundaryRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowEntryComponent;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowKind;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowPayload;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowShape;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiCollectionFlowTransfer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiInputBoundaryRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiInputLocation;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiInputParameterRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiInputPhase;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiInputReceiverRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiOutputBoundaryRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiOutputLocation;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiOutputPhase;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiOutputReceiverRoot;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiParameterRootRole;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiProjectionStep;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiReceiverRootRole;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

use crate::analyzer::semantic_model::AuthoredPayload;

use crate::analyzer::semantic_model::AuthoredSemanticModelPack;

use crate::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use crate::analyzer::semantic_model::CollectionFlowFact;

use crate::analyzer::semantic_model::CollectionFlowsPayload;

use crate::analyzer::semantic_model::Completeness;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use crate::analyzer::semantic_model::HierarchyFact;

use crate::analyzer::semantic_model::HierarchyKind;

use crate::analyzer::semantic_model::Locator;

use crate::analyzer::semantic_model::MemberFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::MemberIdentity;

use crate::analyzer::semantic_model::MemberKind;

use crate::analyzer::semantic_model::Parameter;

use crate::analyzer::semantic_model::Producer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use crate::analyzer::semantic_model::ReceiverFact;

use crate::analyzer::semantic_model::RelationFact;

use crate::analyzer::semantic_model::RelationKind;
use crate::analyzer::semantic_model::{RustExternalReexport, RustExternalReexportTarget};
use brokk_bifrost_semantic_model::analyzer::semantic_model::model::RustReexportTargetNamespace;

use crate::analyzer::semantic_model::Signature;

use crate::analyzer::semantic_model::SuppressedDiagnostics;

use crate::analyzer::semantic_model::TypeFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::TypeIdentity;

use crate::analyzer::semantic_model::TypeKind;

use crate::analyzer::semantic_model::TypeRef;

use crate::analyzer::semantic_model::TypeRefReferenceKind;

use crate::analyzer::semantic_model::Visibility;

use crate::analyzer::semantic_model::WildcardVariance;

use crate::analyzer::semantic_model::admit_into_full_diagnostics;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::member_declaration_id;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact_while;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::type_declaration_id;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

const ARTIFACT_LOCATOR_PATH: &str = "rustdoc/api.json";
pub(super) const RUSTDOC_FORMAT_VERSION: u32 = 61;
const RUSTDOC_PRODUCER_CONTRACT: &str = "rustdoc-json-pack-producer/1";
/// The highest authored schema this Rustdoc producer may write. Structural
/// Declaration parameter bounds require schema 50, above the earlier claims.
/// Every generated pack is raised to this maximum, which also discharges the
/// older conditional trait-Self schema raise without another uncancellable walk.
pub(crate) const RUSTDOC_PACK_MAX_SCHEMA_VERSION: u32 =
    brokk_bifrost_semantic_model::analyzer::semantic_model::model::DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION;

fn assert_pack_schema_within_producer_max(pack: Option<&AuthoredSemanticModelPack>) {
    if let Some(pack) = pack {
        assert!(
            pack.schema_version <= RUSTDOC_PACK_MAX_SCHEMA_VERSION,
            "Rustdoc producer wrote schema {} above its maximum {}",
            pack.schema_version,
            RUSTDOC_PACK_MAX_SCHEMA_VERSION
        );
    }
}

// Update this list when this producer begins consuming a converted field. The
// conversion certificate is refused before the rustdoc-types parser runs.
const CONVERTED_FIELDS_CONSUMED: &[&str] = &[];
#[cfg(test)]
mod conversion_contract {
    include!("rustdoc_conversion_contract.rs");
}
const RUST_STD_CRATE_NAME: &str = "std";
const RUST_STD_HASHMAP_NAME: &str = "std.collections.HashMap";
const MAX_MODEL_NAME_BYTES: usize = 16 * 1024;
const MAX_TOTAL_MODEL_NAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct RustdocJsonPackProducer;

#[derive(Debug, Deserialize)]
struct RustdocVersionEnvelope {
    format_version: u32,
    #[serde(rename = "_bifrost_conversion")]
    conversion: Option<RustdocConversionCertificate>,
}

#[derive(Debug, Deserialize)]
struct RustdocConversionCertificate {
    producer_contract: String,
    uncertified_fields: Vec<String>,
}

fn validate_conversion_certificate(
    certificate: Option<&RustdocConversionCertificate>,
    producer_contract: &str,
    consumed: &[&str],
) -> Result<(), &'static str> {
    let Some(certificate) = certificate else {
        return Ok(());
    };
    if certificate.producer_contract != producer_contract {
        return Err("converted rustdoc artifact targets a different producer contract");
    }
    if certificate
        .uncertified_fields
        .iter()
        .any(|field| consumed.contains(&field.as_str()))
    {
        return Err(
            "converted rustdoc artifact has an uncertified field consumed by this producer",
        );
    }
    Ok(())
}

brokk_bifrost_semantic_model::implement_external_artifact_pack_producer!(
    RustdocJsonPackProducer,
    produce
);

impl RustdocJsonPackProducer {
    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::RustdocJson {
            return failed_artifact_production(
                "rust.rustdoc.wrong_artifact_kind",
                "Rust rustdoc producer requires a rustdoc_json artifact",
                limits,
            );
        }
        let artifact = match read_exact_artifact_while(&request.path, limits, || {
            cancellation.is_some_and(CancellationToken::is_cancelled)
        }) {
            Ok(artifact) => artifact,
            Err(diagnostic) => return ArtifactProduction::failed(diagnostic, limits),
        };
        self.produce_loaded_artifact(request, limits, cancellation, &artifact)
    }
}

impl RustdocJsonPackProducer {
    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::RustdocJson {
            return failed_artifact_production(
                "rust.rustdoc.wrong_artifact_kind",
                "Rust rustdoc producer requires a rustdoc_json artifact",
                limits,
            );
        }
        if artifact.bytes().len() as u64 > limits.max_artifact_bytes {
            return failed_artifact_production(
                "limit.artifact_bytes",
                format!("exact artifact exceeds {} bytes", limits.max_artifact_bytes),
                limits,
            );
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return failed_artifact_production(
                "artifact.cancelled",
                "rustdoc artifact production was cancelled",
                limits,
            );
        }
        produce_loaded_document(request, limits, cancellation, artifact)
    }

    /// Produce one declaration pack from an explicitly named set of rustdoc
    /// JSON documents. The source-set reader has already authenticated the
    /// paths and bytes; this method only decodes the retained entries and
    /// combines their typed facts. `crates` is `(crate name, relative path)`
    /// in the pinned source-set specification.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_verified_source_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        crates: &[(String, String)],
        verified: &super::rustdoc_sysroot::VerifiedSysrootDocuments,
    ) -> ArtifactProduction {
        if verified.source_digest != artifact.sha256() {
            return failed_artifact_production(
                "rust.rustdoc.sysroot_input_mismatch",
                "verified sysroot receipt belongs to another source set",
                limits,
            );
        }
        for receipt in &verified.receipts {
            let toolchain = &receipt.provenance.toolchain;
            let Ok(version) = semver::Version::parse(&toolchain.release) else {
                return failed_artifact_production(
                    "rust.rustdoc.sysroot_toolchain",
                    "invalid sysroot release",
                    limits,
                );
            };
            let requirements = request
                .compatibility
                .toolchains
                .iter()
                .filter(|c| c.name == "rust")
                .map(|c| c.requirement.as_str())
                .chain(
                    request
                        .activation
                        .iter()
                        .filter_map(|s| s.toolchain.as_ref())
                        .filter(|s| s.name == "rust")
                        .filter_map(|s| s.version.as_deref()),
                );
            if requirements
                .into_iter()
                .any(|r| !semver::VersionReq::parse(r).is_ok_and(|r| r.matches(&version)))
                || request.activation.iter().any(|s| {
                    !s.targets.is_empty() && !s.targets.contains(&receipt.provenance.target)
                })
            {
                return failed_artifact_production(
                    "rust.rustdoc.sysroot_toolchain",
                    "sysroot conflicts with selected toolchain or target",
                    limits,
                );
            }
        }
        let baseline =
            self.produce_loaded_source_set(request, limits, cancellation, artifact, crates);
        let Some(pack) = &baseline.pack else {
            return baseline;
        };
        let emitted = pack
            .shards
            .iter()
            .filter_map(|s| match &s.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => Some(types.iter()),
                _ => None,
            })
            .flatten()
            .map(|ty| (ty.name.clone(), ty.id.clone()))
            .collect::<RandomHashMap<_, _>>();
        let owner_names = emitted
            .iter()
            .map(|(name, id)| (id.as_str(), name.as_str()))
            .collect::<RandomHashMap<_, _>>();
        let mut emitted_members = RandomHashMap::new();
        for shard in &pack.shards {
            if let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload {
                for member in members {
                    if let Some(owner) = owner_names.get(member.owner.as_str()) {
                        let kind = if member.member_kind == MemberKind::Method {
                            MemberKind::Function
                        } else {
                            member.member_kind
                        };
                        let key = (format!("{owner}.{}", member.name), kind as u8);
                        emitted_members
                            .entry(key)
                            .or_insert_with(|| member.id.clone());
                    }
                }
            }
        }
        let mut documents = RandomHashMap::new();
        // A token may cover extra captured inputs. An unselected compiler
        // document cannot lend authority to a selected dependency of that name.
        for receipt in &verified.receipts {
            let Some((expected_crate, _)) = crates.iter().find(|(_, path)| path == &receipt.path)
            else {
                continue;
            };
            let Some(entry) = artifact
                .source_entries()
                .iter()
                .find(|s| s.relative_path() == receipt.path)
            else {
                continue;
            };
            let Ok(document) = decode_rustdoc_json_document(request, entry.bytes()) else {
                continue;
            };
            if validated_document_root(request, &document, Some(expected_crate)).is_err() {
                continue;
            }
            documents.insert(receipt.path.clone(), document);
        }
        // Index each defining document once. A duplicate canonical path/kind
        // remains ambiguous even if only one duplicate was emitted.
        let definitions = documents
            .iter()
            .map(|(path, document)| {
                let root = &document.index[&document.root];
                let mut index = RandomHashMap::new();
                for (id, summary) in &document.paths {
                    if summary.crate_id != root.crate_id
                        || !document
                            .index
                            .get(id)
                            .is_some_and(|item| item.crate_id == root.crate_id)
                    {
                        continue;
                    }
                    let key = (summary.path.clone(), summary.kind);
                    let name = summary.path.join(".");
                    let item = &document.index[id];
                    let declared = if let Some(kind) = member_kind(&item.inner) {
                        emitted_members.get(&(name, kind as u8))
                    } else {
                        emitted.get(&name)
                    }
                    .cloned()
                    .map(|declared| (declared, *id));
                    match index.entry(key) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert(declared);
                        }
                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                            entry.insert(None);
                        }
                    }
                }
                (path.clone(), index)
            })
            .collect::<RandomHashMap<_, _>>();
        let mut links = SourceSetLinks::default();
        for source in &verified.receipts {
            let Some(document) = documents.get(&source.path) else {
                continue;
            };
            let mut resolved = HashMap::default();
            for (id, summary) in &document.paths {
                let Some(external) = document.external_crates.get(&summary.crate_id) else {
                    continue;
                };
                if !matches!(
                    external.name.as_str(),
                    "core" | "alloc" | "std" | "proc_macro" | "test"
                ) {
                    continue;
                }
                let candidates = verified
                    .receipts
                    .iter()
                    .filter(|target| {
                        target.provenance.toolchain == source.provenance.toolchain
                            && target.provenance.component == source.provenance.component
                            && target.provenance.target == source.provenance.target
                            && target.provenance.archive_sha256 == source.provenance.archive_sha256
                            && documents.get(&target.path).is_some_and(|doc| {
                                doc.index
                                    .get(&doc.root)
                                    .and_then(|item| item.name.as_deref())
                                    == Some(external.name.as_str())
                            })
                    })
                    .collect::<Vec<_>>();
                let [target] = candidates.as_slice() else {
                    continue;
                };
                if let Some(Some(declared)) =
                    definitions[&target.path].get(&(summary.path.clone(), summary.kind))
                {
                    resolved.insert(
                        *id,
                        ProvenRustdocItem {
                            declaration_id: declared.0.clone(),
                            source_path: target.path.clone(),
                            item_id: declared.1,
                        },
                    );
                }
            }
            links
                .proven_sysroot_ids
                .insert(source.path.clone(), resolved);
        }
        let mut result = self.produce_source_set_with_links(
            request,
            limits,
            cancellation,
            artifact,
            crates,
            links,
        );
        if let Some(pack) = &mut result.pack {
            let final_ids = pack
                .shards
                .iter()
                .filter_map(|s| match &s.payload {
                    AuthoredPayload::DeclarationFacts { types, .. } => {
                        Some(types.iter().map(|ty| ty.id.as_str()))
                    }
                    _ => None,
                })
                .flatten()
                .collect::<RandomHashSet<_>>();
            if emitted.values().any(|id| !final_ids.contains(id.as_str())) {
                return failed_artifact_production(
                    "rust.rustdoc.sysroot_declaration_limit",
                    "sysroot correspondence target was discarded by production limits",
                    limits,
                );
            }
            pack.schema_version = RUSTDOC_PACK_MAX_SCHEMA_VERSION;
            if let Some(extraction) = &mut pack.extraction {
                extraction.verified_sysroot = verified
                    .receipts
                    .iter()
                    .filter(|receipt| documents.contains_key(&receipt.path))
                    .cloned()
                    .collect();
            }
        }
        result
    }

    pub fn produce_loaded_source_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        crates: &[(String, String)],
    ) -> ArtifactProduction {
        self.produce_source_set_with_links(
            request,
            limits,
            cancellation,
            artifact,
            crates,
            SourceSetLinks::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn produce_source_set_with_links(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        crates: &[(String, String)],
        mut links: SourceSetLinks,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::RustdocJsonSet {
            return failed_artifact_production(
                "rust.rustdoc.wrong_artifact_kind",
                "Rust rustdoc source-set producer requires a rustdoc_json_set artifact",
                limits,
            );
        }
        if crates.is_empty() {
            return failed_artifact_production(
                "rust.rustdoc.empty_source_set",
                "Rust rustdoc source set must contain at least one crate",
                limits,
            );
        }
        if artifact.bytes().len() as u64 > limits.max_artifact_bytes {
            return failed_artifact_production(
                "limit.artifact_bytes",
                format!("exact artifact exceeds {} bytes", limits.max_artifact_bytes),
                limits,
            );
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return failed_artifact_production(
                "artifact.cancelled",
                "rustdoc source-set production was cancelled",
                limits,
            );
        }

        let mut ordered = crates.to_vec();
        ordered.sort();
        if ordered.windows(2).any(|entries| {
            entries[0] == entries[1] || entries[0].0 == entries[1].0 || entries[0].1 == entries[1].1
        }) {
            return failed_artifact_production(
                "rust.rustdoc.duplicate_source",
                "Rust rustdoc source set contains a duplicate crate name or source path",
                limits,
            );
        }
        let entries = artifact
            .source_entries()
            .iter()
            .map(|entry| (entry.relative_path().to_owned(), entry.bytes()))
            .collect::<RandomHashMap<_, _>>();
        let mut productions = Vec::with_capacity(ordered.len());
        // Index only declaration binders before projecting cross-document impls.
        // This request-local metadata is bounded by the authenticated source set;
        // the join still decides whether an owner was actually emitted.
        for (crate_name, path) in &ordered {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return failed_artifact_production(
                    "artifact.cancelled",
                    "rustdoc source-set production was cancelled",
                    limits,
                );
            }
            if let Some(bytes) = entries.get(path)
                && let Ok(document) = decode_rustdoc_json_document(request, bytes)
            {
                let Ok(root) = validated_document_root(request, &document, Some(crate_name)) else {
                    continue;
                };
                let names = match item_names(&document, root, cancellation) {
                    Ok(names) => names,
                    Err(NameIndexError::Cancelled) => {
                        return failed_artifact_production(
                            "artifact.cancelled",
                            "rustdoc source-set production was cancelled",
                            limits,
                        );
                    }
                    Err(NameIndexError::Limit) => continue,
                };
                for (id, item) in &document.index {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return failed_artifact_production(
                            "artifact.cancelled",
                            "rustdoc source-set production was cancelled",
                            limits,
                        );
                    }
                    if item.crate_id != root.crate_id {
                        continue;
                    }
                    let generics = match &item.inner {
                        ItemEnum::Struct(item) => &item.generics,
                        ItemEnum::Enum(item) => &item.generics,
                        ItemEnum::Union(item) => &item.generics,
                        _ => continue,
                    };
                    if let Some(name) = names.get(id) {
                        links
                            .owner_parameters
                            .insert(name.clone(), generic_names(generics));
                    }
                }
            }
        }
        for (crate_name, path) in &ordered {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return failed_artifact_production(
                    "artifact.cancelled",
                    "rustdoc source-set production was cancelled",
                    limits,
                );
            }
            let Some(bytes) = entries.get(path) else {
                return failed_artifact_production(
                    "rust.rustdoc.source_missing",
                    format!("rustdoc source set does not contain {path}"),
                    limits,
                );
            };
            let consumed = productions
                .iter()
                .map(production_record_count)
                .sum::<usize>();
            let remaining = limits.max_records.saturating_sub(consumed);
            let mut production = produce_loaded_json_document(
                request,
                limits,
                cancellation,
                artifact.sha256(),
                Some(crate_name),
                Some(path),
                bytes,
                &mut links,
            );
            if production_record_count(&production) > remaining {
                links.declarations_interrupted = DeclarationInterruptions::Global;
            }
            limit_production_records(&mut production, remaining, limits);
            for diagnostic in &mut production.diagnostics {
                if diagnostic.severity == ProducerDiagnosticSeverity::Warning
                    && diagnostic.declaration.is_none()
                    && diagnostic.source_entry.is_none()
                {
                    diagnostic.source_entry = Some(path.clone().into_boxed_str());
                }
            }
            productions.push(production);
        }
        merge_source_set_productions(
            request,
            limits,
            artifact.sha256(),
            productions,
            &links,
            cancellation,
        )
    }
}

fn produce_loaded_document(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    artifact: &ExactArtifact,
) -> ArtifactProduction {
    let mut links = SourceSetLinks::default();
    let mut production = produce_loaded_json_document(
        request,
        limits,
        cancellation,
        artifact.sha256(),
        None,
        None,
        artifact.bytes(),
        &mut links,
    );
    if let Some(pack) = production.pack.as_mut() {
        let Ok(certificates) = links.rust_stability_graph.evaluate(cancellation) else {
            return cancelled_stability_production(limits);
        };
        for shard in &mut pack.shards {
            if let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut shard.payload
                && assign_stability_certificates(
                    types,
                    members,
                    &certificates,
                    &links.rust_stability_graph,
                    cancellation,
                )
                .is_err()
            {
                return cancelled_stability_production(limits);
            }
        }
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return cancelled_stability_production(limits);
    }
    production
}

fn decode_rustdoc_json_document(
    request: &ArtifactProductionRequest,
    bytes: &[u8],
) -> Result<RustdocCrate, (&'static str, String)> {
    let envelope: RustdocVersionEnvelope = serde_json::from_slice(bytes).map_err(|error| {
        (
            "rust.rustdoc.invalid_json",
            format!("could not decode rustdoc JSON version: {error}"),
        )
    })?;
    if envelope.format_version != RUSTDOC_FORMAT_VERSION {
        return Err((
            "rust.rustdoc.unsupported_version",
            format!(
                "rustdoc JSON format {} is unsupported; this producer accepts {}",
                envelope.format_version, RUSTDOC_FORMAT_VERSION
            ),
        ));
    }
    validate_conversion_certificate(
        envelope.conversion.as_ref(),
        RUSTDOC_PRODUCER_CONTRACT,
        CONVERTED_FIELDS_CONSUMED,
    )
    .map_err(|message| ("rust.rustdoc.uncertified_conversion", message.to_owned()))?;
    let mut document: RustdocCrate = serde_json::from_slice(bytes).map_err(|error| {
        (
            "rust.rustdoc.invalid_json",
            format!(
                "could not decode rustdoc JSON format {}: {error}",
                RUSTDOC_FORMAT_VERSION
            ),
        )
    })?;
    // Converted legacy documents cannot certify stability, even if supplied
    // bytes contain a value. Native format 61 alone owns this typed field.
    if envelope.conversion.is_some() {
        for item in document.index.values_mut() {
            item.stability = None;
        }
    }
    let requested_versions = request
        .activation
        .iter()
        .filter_map(|selector| selector.package.as_ref())
        .filter_map(|package| package.version.as_deref())
        .map(|version| version.strip_prefix('=').unwrap_or(version))
        .collect::<RandomHashSet<_>>();
    let version_mismatch =
        if let Some(approximation) = &request.provenance.rust_artifact_approximation {
            document.crate_version.as_deref() != Some(approximation.built_from_version.as_str())
                || requested_versions.len() != 1
                || !requested_versions.contains(
                    approximation
                        .activation_version_requirement
                        .strip_prefix('=')
                        .unwrap_or(&approximation.activation_version_requirement),
                )
        } else {
            requested_versions.len() > 1
                || requested_versions
                    .iter()
                    .next()
                    .is_some_and(|expected| document.crate_version.as_deref() != Some(*expected))
        };
    if version_mismatch {
        return Err((
            "rust.rustdoc.crate_version_mismatch",
            format!(
                "rustdoc crate version {:?} does not match requested package versions {:?}",
                document.crate_version, requested_versions
            ),
        ));
    }
    if request.activation.iter().any(|selector| {
        !selector.targets.is_empty() && !selector.targets.contains(&document.target.triple)
    }) {
        return Err((
            "rust.rustdoc.target_mismatch",
            format!(
                "rustdoc target {} does not match requested activation targets",
                document.target.triple
            ),
        ));
    }
    Ok(document)
}

#[allow(clippy::too_many_arguments)]
fn produce_loaded_json_document(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    artifact_sha256: &str,
    expected_crate: Option<&str>,
    source_relative_path: Option<&str>,
    bytes: &[u8],
    links: &mut SourceSetLinks,
) -> ArtifactProduction {
    let document = match decode_rustdoc_json_document(request, bytes) {
        Ok(document) => document,
        Err((code, message)) => return failed_artifact_production(code, message, limits),
    };
    let document_limits = ArtifactProducerLimits {
        max_records: limits.max_records.max(document.index.len()),
        ..*limits
    };
    collect_cross_document_reexports(&document, source_relative_path, links);
    let mut production = produce_document(
        request,
        &document_limits,
        artifact_sha256,
        &document,
        cancellation,
        expected_crate,
        source_relative_path,
        links,
    );
    if source_relative_path.is_none()
        && let Some(pack) = production.pack.as_mut()
    {
        for shard in &mut pack.shards {
            if let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut shard.payload {
                retain_available_alias_targets(types);
                retain_available_inherent_impl_headers(types, members);
                if types.iter().any(|ty| ty.alias_target.is_some()) {
                    pack.schema_version = pack.schema_version.max(brokk_bifrost_semantic_model::analyzer::semantic_model::ALIAS_TARGET_MIN_SCHEMA_VERSION);
                }
            }
        }
    }
    let mut reexports_limited = false;
    let mut reexports_unsupported = false;
    if source_relative_path.is_none()
        && let Some(pack) = production.pack.as_mut()
    {
        let Ok((routes, limited, unsupported_named, unsupported_glob)) =
            collect_external_reexports_status(&document, limits.max_records, cancellation)
        else {
            return failed_artifact_production(
                "artifact.cancelled",
                "rustdoc re-export collection was cancelled",
                limits,
            );
        };
        pack.rust_external_reexports = routes;
        if limited || unsupported_named {
            // Missing routes affect only the facade join, not retained declarations.
            pack.rust_external_reexports_truncated = true;
        }
        pack.rust_external_reexports_glob_incomplete = unsupported_glob;
        reexports_limited = limited;
        reexports_unsupported = unsupported_named || unsupported_glob;
        if !pack.rust_external_reexports.is_empty()
            || pack.rust_external_reexports_truncated
            || pack.rust_external_reexports_glob_incomplete
        {
            pack.schema_version = pack.schema_version.max(
                brokk_bifrost_semantic_model::analyzer::semantic_model::RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION);
        }
    }
    // The generic producer treats every warning as a declaration gap. These
    // two warnings describe only routes that the schema-29 carrier records as
    // incomplete; retained declarations remain complete. Other warnings and
    // suppressed diagnostics still keep the pack Partial.
    if source_relative_path.is_none()
        && production.pack.as_ref().is_some_and(|pack| {
            !pack.rust_external_reexports.is_empty()
                || pack.rust_external_reexports_truncated
                || pack.rust_external_reexports_glob_incomplete
        })
        && production.suppressed_diagnostics.total() == 0
        && production.diagnostics.iter().all(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "rust.rustdoc.glob_reexport_unexpanded"
                    | "rust.rustdoc.reexport_target_unavailable"
            )
        })
    {
        production.completeness = Completeness::Complete;
        if let Some(pack) = production.pack.as_mut() {
            pack.completeness = Completeness::Complete;
        }
    }
    if reexports_limited {
        push_limit_warning(
            &mut production,
            limits,
            "limit.rust_external_reexports",
            format!(
                "rustdoc re-export extraction stopped after {} routes; routes beyond the limit are missing evidence, not absent",
                limits.max_records
            ),
        );
    }
    if reexports_unsupported {
        push_limit_warning(
            &mut production,
            limits,
            "rust.external_reexports.unsupported_surface",
            "public local module aliases or unsupported glob targets leave Rust facade routes incomplete; missing routes are missing evidence, not absence".to_owned(),
        );
    }
    if let Some(pack) = production.pack.as_mut() {
        pack.schema_version = RUSTDOC_PACK_MAX_SCHEMA_VERSION;
    }
    assert_pack_schema_within_producer_max(production.pack.as_ref());
    production
}

/// Preserve only root-reachable Rustdoc edges. Item IDs and external crate IDs
/// remain document-local until activation joins the selected Cargo graph.
///
/// The flags report a route limit hit and an unsupported public alias or glob.
/// Either makes a missing route missing evidence rather than absence.
fn collect_external_reexports_status(
    document: &RustdocCrate,
    max_records: usize,
    cancellation: Option<&CancellationToken>,
) -> Result<(Vec<RustExternalReexport>, bool, bool, bool), ()> {
    collect_external_reexports_status_with_probe(document, max_records, cancellation, || {})
}

fn collect_external_reexports_status_with_probe(
    document: &RustdocCrate,
    max_records: usize,
    cancellation: Option<&CancellationToken>,
    mut visit: impl FnMut(),
) -> Result<(Vec<RustExternalReexport>, bool, bool, bool), ()> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return Err(());
    }
    let Some(root) = document.index.get(&document.root) else {
        return Ok((Vec::new(), false, false, false));
    };
    let mut ordered = document.index.values().collect::<Vec<_>>();
    ordered.sort_by_key(|item| item.id);
    let Some(parents) = parent_index(&ordered, cancellation) else {
        return Err(());
    };
    let mut result = Vec::new();
    let mut unsupported_named = false;
    let mut unsupported_glob = false;
    let mut retained_competitors = 0usize;
    for item in ordered {
        visit();
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(());
        }
        // One record past the limit proves the limit was exceeded.
        if result.len() > max_records {
            break;
        }
        let path = match public_module_item_path(document, &parents, item.id) {
            Ok(Some(path)) => path,
            Ok(None) => continue,
            Err(()) => {
                if matches!(&item.inner, ItemEnum::Use(import) if import.is_glob) {
                    unsupported_glob = true;
                } else {
                    unsupported_named = true;
                }
                continue;
            }
        };
        match &item.inner {
            ItemEnum::Use(import) => {
                let Some(target_id) = import.id else {
                    if import.is_glob {
                        unsupported_glob = true;
                    } else {
                        unsupported_named = true;
                    }
                    continue;
                };
                let target = rust_external_target(document, root.crate_id, target_id);
                if import.is_glob {
                    let Some(target) = target else {
                        unsupported_glob = true;
                        continue;
                    };
                    let Some(summary) = document.paths.get(&target_id) else {
                        unsupported_glob = true;
                        continue;
                    };
                    if summary.kind != rustdoc_types::ItemKind::Module {
                        unsupported_glob = true;
                        continue;
                    }
                    let Some(parent_id) = parents.get(&item.id) else {
                        unsupported_glob = true;
                        continue;
                    };
                    let Some(parent) = document.index.get(parent_id) else {
                        unsupported_glob = true;
                        continue;
                    };
                    let ItemEnum::Module(module) = &parent.inner else {
                        unsupported_glob = true;
                        continue;
                    };
                    let mut explicit_competitors = Vec::new();
                    let mut glob_competitors = Vec::new();
                    let mut unresolved_glob_competitor = false;
                    for sibling_id in &module.items {
                        if *sibling_id == item.id {
                            continue;
                        }
                        let Some(sibling) = document.index.get(sibling_id) else {
                            continue;
                        };
                        retained_competitors = retained_competitors.saturating_add(1);
                        if retained_competitors > max_records {
                            unsupported_glob = true;
                            unresolved_glob_competitor = true;
                            break;
                        }
                        match &sibling.inner {
                            ItemEnum::Use(other) if other.is_glob => {
                                if let Some(id) = other.id
                                    && let Some(target) =
                                        rust_external_target(document, root.crate_id, id)
                                {
                                    glob_competitors.push(target);
                                } else {
                                    unresolved_glob_competitor = true;
                                }
                            }
                            _ => {
                                if let Some(name) = match &sibling.inner {
                                    ItemEnum::Use(import) => Some(&import.name),
                                    _ => sibling.name.as_ref(),
                                } {
                                    explicit_competitors.push(name.clone());
                                }
                            }
                        }
                    }
                    explicit_competitors.sort();
                    explicit_competitors.dedup();
                    glob_competitors
                        .sort_by(|a, b| a.path.cmp(&b.path).then(a.item_id.cmp(&b.item_id)));
                    result.push(RustExternalReexport::GlobUse {
                        facade_module_path: brokk_bifrost_analysis::analyzer::semantic_model::rust_qualified_path::RustQualifiedPath::parse(&path)
                            .and_then(|segments| segments.parent_and_member().map(|(parent, _)| parent))
                            .unwrap_or_else(|| path.clone()),
                        use_item_id: item.id.0,
                        target_module: target,
                        explicit_competitors,
                        glob_competitors,
                        unresolved_glob_competitor,
                    });
                } else {
                    if let Some(target) = target {
                        result.push(RustExternalReexport::ExplicitUse {
                            facade_path: path,
                            use_item_id: item.id.0,
                            target,
                        });
                    } else if !document.index.get(&target_id).is_some_and(|local| {
                        local.crate_id == root.crate_id
                            && !matches!(&local.inner, ItemEnum::Module(_) | ItemEnum::Use(_))
                    }) {
                        unsupported_named = true;
                    }
                }
            }
            _ if item.crate_id != root.crate_id => {
                if let Some(original) = rust_external_target(document, root.crate_id, item.id) {
                    result.push(RustExternalReexport::InlinedItem {
                        facade_path: path,
                        local_item_id: item.id.0,
                        original,
                    });
                } else {
                    unsupported_named = true;
                }
            }
            _ => {}
        }
    }
    let limited = result.len() > max_records;
    result.truncate(max_records);
    Ok((result, limited, unsupported_named, unsupported_glob))
}

#[cfg(test)]
pub(crate) fn collect_external_reexports(
    document: &RustdocCrate,
    max_records: usize,
) -> (Vec<RustExternalReexport>, bool, bool) {
    let (routes, limited, named, glob) =
        collect_external_reexports_status(document, max_records, None)
            .expect("uncancelled test collection");
    (routes, limited, named || glob)
}

fn rust_external_target(
    document: &RustdocCrate,
    root_crate_id: u32,
    item_id: Id,
) -> Option<RustExternalReexportTarget> {
    let summary = document.paths.get(&item_id)?;
    if summary.crate_id == root_crate_id || summary.path.len() > 64 {
        return None;
    }
    let external = document.external_crates.get(&summary.crate_id)?;
    if summary.path.first()? != &external.name
        || summary
            .path
            .iter()
            .any(|part| part.is_empty() || part.len() > MAX_MODEL_NAME_BYTES)
    {
        return None;
    }
    // External summaries prove only these four namespaces. External Struct
    // hides its field shape (plain vs unit/tuple), so Struct, Union,
    // TypeAlias, Constant, Static, Macro and all other kinds stay unmapped.
    // An exact item in `index` can refine Struct using its own inner kind.
    let namespace = document
        .index
        .get(&item_id)
        .and_then(|item| match &item.inner {
            ItemEnum::Struct(value) => Some(match value.kind {
                StructKind::Unit | StructKind::Tuple(_) => RustReexportTargetNamespace::Both,
                StructKind::Plain { .. } => RustReexportTargetNamespace::TypeOrModule,
            }),
            _ => None,
        })
        .or(match summary.kind {
            rustdoc_types::ItemKind::Function => Some(RustReexportTargetNamespace::Value),
            rustdoc_types::ItemKind::Module
            | rustdoc_types::ItemKind::Enum
            | rustdoc_types::ItemKind::Trait => Some(RustReexportTargetNamespace::TypeOrModule),
            _ => None,
        });
    Some(RustExternalReexportTarget {
        namespace,
        external_crate_id: summary.crate_id,
        external_crate_name: external.name.clone(),
        item_id: item_id.0,
        path: summary.path.clone(),
    })
}

fn public_module_item_path(
    document: &RustdocCrate,
    parents: &HashMap<Id, Id>,
    item_id: Id,
) -> Result<Option<String>, ()> {
    let mut parts = Vec::new();
    let mut current = item_id;
    let mut visited = HashSet::default();
    while visited.insert(current) {
        if parts.len() >= 64 {
            return Err(());
        }
        let Some(item) = document.index.get(&current) else {
            return Ok(None);
        };
        if current != document.root && !matches!(item.visibility, RustVisibility::Public) {
            return Ok(None);
        }
        if current != item_id
            && current != document.root
            && !matches!(item.inner, ItemEnum::Module(_))
        {
            return Ok(None);
        }
        let name = match &item.inner {
            ItemEnum::Use(import) => import.name.clone(),
            _ => match &item.name {
                Some(name) => name.clone(),
                None => return Ok(None),
            },
        };
        parts.push(name);
        if current == document.root {
            parts.reverse();
            return if parts.iter().map(String::len).sum::<usize>() < MAX_MODEL_NAME_BYTES {
                Ok(Some(parts.join(".")))
            } else {
                Err(())
            };
        }
        let Some(parent) = parents.get(&current) else {
            return Ok(None);
        };
        current = *parent;
    }
    Ok(None)
}

fn limit_production_records(
    production: &mut ArtifactProduction,
    max_records: usize,
    limits: &ArtifactProducerLimits,
) {
    let Some(pack) = production.pack.as_mut() else {
        return;
    };
    let Some(shard) = pack.shards.first_mut() else {
        return;
    };
    let AuthoredPayload::DeclarationFacts {
        types,
        members,
        relations,
        ..
    } = &mut shard.payload
    else {
        return;
    };
    let original_count = types.len() + members.len() + relations.len();
    if original_count <= max_records {
        return;
    }
    types.truncate(max_records);
    let remaining = max_records.saturating_sub(types.len());
    members.truncate(remaining);
    let remaining = remaining.saturating_sub(members.len());
    relations.truncate(remaining);
    retain_available_inherent_impl_headers(types, members);
    production.completeness = Completeness::Partial;
    push_limit_warning(
        production,
        limits,
        "limit.records",
        format!("source set stopped after {max_records} aggregate records"),
    );
}

fn push_limit_warning(
    production: &mut ArtifactProduction,
    limits: &ArtifactProducerLimits,
    code: &str,
    message: String,
) {
    let diagnostic = ProducerDiagnostic {
        severity: ProducerDiagnosticSeverity::Warning,
        source_entry: None,
        code: code.to_owned(),
        location: None,
        declaration: None,
        message,
    };
    if production.diagnostics.len() < limits.max_diagnostics
        || admit_into_full_diagnostics(
            &mut production.diagnostics,
            &mut production.suppressed_diagnostics,
            diagnostic.severity == ProducerDiagnosticSeverity::Warning,
            |retained| retained.severity == ProducerDiagnosticSeverity::Warning,
        )
    {
        production.diagnostics.push(diagnostic);
    }
}

fn production_record_count(production: &ArtifactProduction) -> usize {
    production
        .pack
        .as_ref()
        .and_then(|pack| pack.shards.first())
        .and_then(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts {
                types,
                members,
                relations,
                ..
            } => Some(types.len() + members.len() + relations.len()),
            _ => None,
        })
        .unwrap_or_default()
}

fn union_facts<T: PartialEq>(target: &mut Vec<T>, source: Vec<T>) {
    for value in source {
        if !target.contains(&value) {
            target.push(value);
        }
    }
}

// Transient presentation identity: unlike a member ID, this does not depend
// on the precision of the per-document signature projection.
#[derive(PartialEq, Eq, Hash)]
struct ImplMemberKey {
    owner: String,
    name: String,
    kind: u8,
    implementation: String,
}

enum ImplMemberOrigin {
    Local,
    NewlyDeferred,
}

struct ImplMemberPresentation {
    key: ImplMemberKey,
    origin: ImplMemberOrigin,
}

type ModuleFunctionRoute = (String, String);
type ExportLocation = (Option<Box<str>>, String);

/// Extraction gaps keep implementation inventories open. Callable-family
/// certification can exclude an unknown self only by its complete trait item
/// names, never by the self type's spelling or an assumed defining owner.
#[derive(Default)]
enum DeclarationInterruptions {
    #[default]
    Clear,
    TraitCallableNames(RandomHashSet<String>),
    Global,
}

impl DeclarationInterruptions {
    fn any(&self) -> bool {
        !matches!(self, Self::Clear)
    }

    fn blocks_callable_name(&self, name: &str) -> bool {
        match self {
            Self::Clear => false,
            Self::TraitCallableNames(names) => names.contains(name),
            Self::Global => true,
        }
    }

    fn interrupt_impl(&mut self, implementation: &rustdoc_types::Impl, document: &RustdocCrate) {
        // Rust permits an impl to supply only its trait's own items. Missing
        // definitions or item rows cannot bound that set, so they stay global.
        let names = if implementation.blanket_impl.is_none() {
            complete_trait_callable_names(implementation, document)
        } else {
            // Presentation copies are handled before this classifier. An
            // unsupported blanket that reaches it has no bounded owner set.
            None
        };
        match (self, names) {
            (Self::Global, _) => {}
            (current, None) => *current = Self::Global,
            (Self::TraitCallableNames(existing), Some(names)) => existing.extend(names),
            (current @ Self::Clear, Some(names)) => *current = Self::TraitCallableNames(names),
        }
    }
}

// Both global and owner-local interruptions use this one inventory proof.
fn complete_trait_callable_names(
    implementation: &rustdoc_types::Impl,
    document: &RustdocCrate,
) -> Option<RandomHashSet<String>> {
    let path = implementation.trait_.as_ref()?;
    normalized_path(path, document)?;
    let ItemEnum::Trait(trait_) = &document.index.get(&path.id)?.inner else {
        return None;
    };
    let names = callable_item_names(&trait_.items, document)?;
    let mut implemented = callable_item_names(&implementation.items, document)?;
    implemented.extend(implementation.provided_trait_methods.iter().cloned());
    // A stripped definition cannot bound either explicit required items or
    // inherited provided names. Unknown trait arguments do not change names.
    implemented.is_subset(&names).then_some(names)
}

// Primitive presentation groups can contain many unrelated structural self
// types. Only a nominal declaration, or the exact scalar primitive itself,
// proves one owner. Never infer this from the assigned presentation name.
fn impl_proves_single_owner(
    implementation: &rustdoc_types::Impl,
    document: &RustdocCrate,
    owner: &str,
) -> bool {
    match &implementation.for_ {
        Type::ResolvedPath(path) => {
            matches!(
                document.index.get(&path.id).map(|item| &item.inner),
                Some(ItemEnum::Struct(_) | ItemEnum::Enum(_) | ItemEnum::Union(_))
            ) && normalized_path(path, document).as_deref() == Some(owner)
        }
        Type::Primitive(name) => {
            (super::call_conversion::primitive_for_spelling(name).is_some()
                || matches!(name.as_str(), "f16" | "f128"))
                && owner.strip_prefix("core.primitive.") == Some(name.as_str())
        }
        _ => false,
    }
}

fn callable_item_names(items: &[Id], document: &RustdocCrate) -> Option<RandomHashSet<String>> {
    let mut names = RandomHashSet::default();
    for id in items {
        let item = document.index.get(id)?;
        match &item.inner {
            ItemEnum::Function(_) => {
                names.insert(item.name.clone()?);
            }
            ItemEnum::AssocConst { .. } | ItemEnum::AssocType { .. } => {}
            // An unexpanded macro cannot establish an exhaustive callable set.
            _ => return None,
        }
    }
    Some(names)
}

struct ProvenRustdocItem {
    declaration_id: String,
    source_path: String,
    item_id: Id,
}

#[derive(Default)]
struct SourceSetLinks {
    rust_stability_graph: RustStabilityGraph,
    proven_sysroot_ids: RandomHashMap<String, HashMap<Id, ProvenRustdocItem>>,
    owner_parameters: RandomHashMap<String, Vec<String>>,
    impl_member_presentations: RandomHashMap<String, RandomHashMap<String, ImplMemberPresentation>>,
    reexports: Vec<CrossDocumentReexport>,
    private_modules: RandomHashSet<String>,
    generic_trait_impls: Vec<(String, GenericTraitImplFact)>,
    concrete_trait_impls: Vec<(String, ImplementedTraitFact)>,
    callable_impl_members: RandomHashSet<String>,
    // Free functions whose parent item is a module, and the (module id, name)
    // pairs where any same-named declaration reported a decoding diagnostic.
    callable_module_members: RandomHashSet<String>,
    incomplete_module_functions: RandomHashSet<(String, String)>,
    incomplete_module_exports: RandomHashSet<String>,
    pending_module_exports: Vec<(ExportLocation, ModuleFunctionRoute)>,
    incomplete_callable_owner_refs: Vec<TypeRef>,
    incomplete_owner_callable_names: RandomHashMap<String, RandomHashSet<String>>,
    pending_external_members: Vec<(String, ProducerDiagnostic)>,
    declarations_interrupted: DeclarationInterruptions,
    incomplete_implementation_owners: RandomHashSet<String>,
    incomplete_implementation_owner_ids: RandomHashSet<String>,
    unknown_trait_implementations: bool,
    unknown_implementation_owners: bool,
    incomplete_generic_traits: RandomHashSet<String>,
    auto_traits: RandomHashSet<String>,
}

// Like the JVM producer's selective certification, decoding failures block an
// owner's families without making unrelated owners incomplete. Source-set
// trait membership is checked after all documents have been joined.
//
// A module-owned free function is certified by the same flag. Rust has no
// overloading, but one module and name can still hold several declarations
// when joined documents carry cfg alternatives, so the family is every
// declaration of that name in the module whatever its arity. It is complete
// only when every one of them decoded without a diagnostic; one undecoded
// alternative leaves all of them uncertified. A diagnostic blocks only the
// function it names: a module's other functions are unrelated declarations.
fn certify_callable_families(
    types: &[TypeFact],
    members: &mut [MemberFact],
    links: &SourceSetLinks,
    resolved_exports: &RandomHashSet<ExportLocation>,
) {
    let owners = types
        .iter()
        .filter(|ty| {
            !matches!(
                ty.type_kind,
                TypeKind::Module | TypeKind::Trait | TypeKind::TypeAlias
            )
        })
        .map(|ty| (&ty.id, &ty.name))
        .collect::<RandomHashMap<_, _>>();
    let module_ids = types
        .iter()
        .filter(|ty| ty.type_kind == TypeKind::Module)
        .map(|ty| ty.id.as_str())
        .collect::<RandomHashSet<_>>();
    let module_routes = types
        .iter()
        .filter(|ty| ty.type_kind == TypeKind::Module)
        .flat_map(|ty| {
            std::iter::once(&ty.name)
                .chain(ty.aliases.iter())
                .map(move |name| (name.as_str(), &ty.id))
        })
        .collect::<RandomHashMap<_, _>>();
    // Routes of one declaration share one legacy certificate. Propagate
    // decode/enumeration gaps across the route graph before certifying any
    // competing declaration at the same public spelling.
    let mut incomplete_functions = links.incomplete_module_functions.clone();
    incomplete_functions.extend(
        links
            .pending_module_exports
            .iter()
            .filter(|(location, _)| !resolved_exports.contains(location))
            .map(|(_, route)| route.clone()),
    );
    let mut edges: RandomHashMap<ModuleFunctionRoute, Vec<ModuleFunctionRoute>> =
        RandomHashMap::default();
    for member in members
        .iter()
        .filter(|member| links.callable_module_members.contains(&member.id))
    {
        let defining = (member.owner.clone(), member.name.clone());
        edges.entry(defining.clone()).or_default();
        for (id, name) in member.aliases.iter().filter_map(|alias| {
            let (owner, name) = alias.rsplit_once('.')?;
            Some((module_routes.get(owner)?, name))
        }) {
            let alias = ((*id).clone(), name.to_owned());
            edges
                .entry(defining.clone())
                .or_default()
                .push(alias.clone());
            edges.entry(alias).or_default().push(defining.clone());
        }
    }
    incomplete_functions.extend(
        edges
            .keys()
            .filter(|(owner, _)| links.incomplete_module_exports.contains(owner))
            .cloned(),
    );
    let mut pending = incomplete_functions.iter().cloned().collect::<Vec<_>>();
    while let Some(route) = pending.pop() {
        for next in edges.get(&route).into_iter().flatten() {
            if incomplete_functions.insert(next.clone()) {
                pending.push(next.clone());
            }
        }
    }
    let trait_ids = types
        .iter()
        .filter(|ty| ty.type_kind == TypeKind::Trait)
        .map(|ty| ty.id.as_str())
        .collect::<RandomHashSet<_>>();
    let trait_names = types
        .iter()
        .filter(|ty| ty.type_kind == TypeKind::Trait)
        .map(|ty| ty.name.as_str())
        .collect::<RandomHashSet<_>>();
    let family_key = |member: &MemberFact| {
        // Serialization is only a transient key for a structured self pattern,
        // never a source-text interpretation or a persisted database value.
        (
            member.owner.clone(),
            member.name.clone(),
            member.is_static,
            serde_json::to_string(&member.self_form).expect("serializable Rust self form"),
            // Module functions of one name form a single family at any arity.
            (!links.callable_module_members.contains(&member.id))
                .then(|| {
                    member
                        .signature
                        .as_ref()
                        .map(|signature| signature.parameters.len())
                })
                .flatten(),
        )
    };
    let incomplete_ids = links
        .incomplete_callable_owner_refs
        .iter()
        .filter_map(|owner| match owner {
            TypeRef::Declared { id, .. } => Some(id.as_str()),
            _ => None,
        })
        .collect::<RandomHashSet<_>>();
    let incomplete_names = links
        .incomplete_callable_owner_refs
        .iter()
        .filter_map(|owner| match owner {
            TypeRef::Named { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect::<RandomHashSet<_>>();
    let mut families = RandomHashMap::new();
    for member in members.iter() {
        let eligible_impl_member = links.callable_impl_members.contains(&member.id)
            && owners.get(&member.owner).is_some_and(|name| {
                !incomplete_ids.contains(member.owner.as_str())
                    && !incomplete_names.contains(name.as_str())
                    && !links
                        .incomplete_owner_callable_names
                        .get(name.as_str())
                        .is_some_and(|names| names.contains(&member.name))
            })
            && member
                .implemented_trait
                .as_ref()
                .is_none_or(|trait_| match trait_ {
                    TypeRef::Declared { id, .. } => trait_ids.contains(id.as_str()),
                    TypeRef::Named { name, .. } => trait_names.contains(name.as_str()),
                    _ => false,
                });
        let eligible_module_function = links.callable_module_members.contains(&member.id)
            && module_ids.contains(member.owner.as_str())
            && !incomplete_functions.contains(&(member.owner.clone(), member.name.clone()));
        let eligible = !links
            .declarations_interrupted
            .blocks_callable_name(&member.name)
            && (eligible_impl_member || eligible_module_function);
        families
            .entry(family_key(member))
            .and_modify(|complete| *complete &= eligible)
            .or_insert(eligible);
    }
    for member in members {
        member.callable_family_complete = families[&family_key(member)];
    }
}

struct CrossDocumentReexport {
    source_entry: Option<Box<str>>,
    location: String,
    target: String,
    alias: String,
    module: bool,
}

fn collect_cross_document_reexports(
    document: &RustdocCrate,
    source_relative_path: Option<&str>,
    links: &mut SourceSetLinks,
) {
    let Some(root) = document.index.get(&document.root) else {
        return;
    };
    let Ok(names) = item_names(document, root, None) else {
        return;
    };
    let mut items = document.index.values().collect::<Vec<_>>();
    items.sort_by_key(|item| item.id);
    let Some(parents) = parent_index(&items, None) else {
        return;
    };
    let Some(visible) = visible_items(document, &items, &parents, None) else {
        return;
    };
    for item in items {
        if item.crate_id == root.crate_id
            && item.id != document.root
            && matches!(item.inner, ItemEnum::Module(_))
            && !matches!(item.visibility, RustVisibility::Public)
            && let Some(name) = names.get(&item.id)
        {
            links.private_modules.insert(name.clone());
        }
        let ItemEnum::Use(import) = &item.inner else {
            continue;
        };
        if import.is_glob || !visible.contains(&item.id) {
            continue;
        }
        let Some(id) = import.id else { continue };
        if document.index.contains_key(&id) {
            continue;
        }
        let Some(summary) = document.paths.get(&id) else {
            continue;
        };
        let Some(external) = document.external_crates.get(&summary.crate_id) else {
            continue;
        };
        // Crate ids and item ids are document-local. Join by the external
        // crate summary and path segments, never the rendered Use.source.
        if summary.path.first() != Some(&external.name) {
            continue;
        }
        let Some(parent) = parents.get(&item.id).and_then(|id| names.get(id)) else {
            continue;
        };
        links.reexports.push(CrossDocumentReexport {
            source_entry: source_relative_path.map(Into::into),
            location: format!("item.{}", item.id.0),
            target: summary.path.join("."),
            alias: format!("{parent}.{}", import.name),
            module: summary.kind == rustdoc_types::ItemKind::Module,
        });
    }
}

fn reexport_alias(
    export: &CrossDocumentReexport,
    name: &str,
    private_modules: &RandomHashSet<String>,
) -> Option<String> {
    if name == export.target {
        return Some(export.alias.clone());
    }
    if !export.module {
        return None;
    }
    let tail = name
        .strip_prefix(&export.target)
        .filter(|tail| tail.starts_with('.'))?;
    // A public item can have a canonical identity under a private module.
    // Only its actual public reexport route is an exported descendant.
    // Check visibility after prefix selection so unrelated records stay cheap.
    if private_modules.iter().any(|module| {
        module
            .strip_prefix(&export.target)
            .is_some_and(|tail| tail.starts_with('.'))
            && (name == module
                || name
                    .strip_prefix(module)
                    .is_some_and(|tail| tail.starts_with('.')))
    }) {
        return None;
    }
    Some(format!("{}{tail}", export.alias))
}

fn apply_cross_document_reexports(
    exports: &[CrossDocumentReexport],
    types: &mut [TypeFact],
    members: &mut [MemberFact],
    private_modules: &RandomHashSet<String>,
) -> RandomHashSet<usize> {
    let mut resolved = RandomHashSet::new();
    let owners = types
        .iter()
        .map(|fact| {
            (
                fact.id.clone(),
                std::iter::once(&fact.name)
                    .chain(&fact.aliases)
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<RandomHashMap<_, _>>();
    let nominal_aliases = types
        .iter()
        .filter(|fact| fact.type_kind != TypeKind::Module && !fact.aliases.is_empty())
        .map(|fact| (fact.name.clone(), fact.aliases.clone()))
        .collect::<Vec<_>>();
    // Match the defining document's names and local aliases. Cross-document
    // rule order must not invent transitive aliases or expand alias cycles.
    for fact in types.iter_mut() {
        let mut names = std::iter::once(&fact.name)
            .chain(&fact.aliases)
            .cloned()
            .collect::<Vec<_>>();
        // Associated type declarations inherit their nominal owner's public
        // routes just as methods do; their canonical owner can be private.
        for (owner, aliases) in &nominal_aliases {
            if let Some(tail) = fact
                .name
                .strip_prefix(owner)
                .filter(|tail| tail.starts_with('.'))
            {
                names.extend(aliases.iter().map(|alias| format!("{alias}{tail}")));
            }
        }
        let mut aliases = Vec::new();
        for (index, export) in exports.iter().enumerate() {
            for name in &names {
                if let Some(alias) = reexport_alias(export, name, private_modules) {
                    aliases.push(alias);
                    resolved.insert(index);
                }
            }
        }
        union_facts(&mut fact.aliases, aliases);
    }
    for fact in members.iter_mut() {
        if let Some(owners) = owners.get(&fact.owner) {
            let names = owners
                .iter()
                .map(|owner| format!("{owner}.{}", fact.name))
                .collect::<Vec<_>>();
            let mut aliases = Vec::new();
            for (index, export) in exports.iter().enumerate() {
                for name in names.iter().chain(&fact.aliases) {
                    if let Some(alias) = reexport_alias(export, name, private_modules) {
                        aliases.push(alias);
                        resolved.insert(index);
                    }
                }
            }
            union_facts(&mut fact.aliases, aliases);
        }
    }
    resolved
}

// Alias claims must not inherit the lossy signature converter's fallbacks.
// Recursion is bounded by the producer's signature-depth limit.
fn exact_alias_target(
    ty: &Type,
    parameters: &[String],
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    depth: usize,
) -> Option<TypeRef> {
    if depth >= limits.max_signature_depth {
        return None;
    }
    let convert = |ty: &Type| exact_alias_target(ty, parameters, type_ids, limits, depth + 1);
    Some(match ty {
        Type::Generic(name) if parameters.contains(name) => {
            TypeRef::TypeParameter { name: name.clone() }
        }
        Type::Primitive(name) => TypeRef::named(name),
        Type::Tuple(elements) => TypeRef::Tuple {
            elements: elements.iter().map(convert).collect::<Option<_>>()?,
        },
        Type::BorrowedRef {
            type_,
            is_mutable: false,
            ..
        } => TypeRef::ByRef {
            element: Box::new(convert(type_)?),
            reference_kind: TypeRefReferenceKind::Lvalue,
        },
        Type::Slice(element) => TypeRef::Slice {
            element: Box::new(convert(element)?),
        },
        Type::ResolvedPath(path) => {
            let arguments = match path.args.as_deref() {
                None => Vec::new(),
                Some(GenericArgs::AngleBracketed { args, constraints })
                    if constraints.is_empty() =>
                {
                    let mut arguments = Vec::new();
                    for arg in args {
                        match arg {
                            GenericArg::Type(ty) => arguments.push(convert(ty)?),
                            GenericArg::Lifetime(_) => {}
                            _ => return None,
                        }
                    }
                    arguments
                }
                _ => return None,
            };
            TypeRef::Declared {
                id: type_ids.get(&path.id)?.clone(),
                arguments,
                nullable: false,
            }
        }
        _ => return None,
    })
}

// An external rustdoc path alone does not establish that a declaration exists
// in this production. Delay this check until the source-set join is complete.
fn retain_available_alias_targets(types: &mut [TypeFact]) {
    let ids: RandomHashSet<_> = types.iter().map(|ty| ty.id.clone()).collect();
    let names: RandomHashSet<_> = types.iter().map(|ty| ty.name.clone()).collect();
    for ty in types {
        for entry in ty.declaration_type_parameter_bounds.iter_mut().flatten() {
            if let Some(bounds) = &entry.bounds {
                let roots = bounds.iter().flat_map(|bound| {
                    std::iter::once(&bound.bound.trait_type).chain(
                        bound
                            .bound
                            .associated_types
                            .iter()
                            .map(|binding| &binding.r#type),
                    )
                });
                let mut available = true;
                brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(roots, |ty| {
                    if let TypeRef::Declared { id, .. } = ty {
                        available &= ids.contains(id);
                    }
                });
                if !available {
                    entry.bounds = None;
                }
            }
        }
        let mut pending = ty.alias_target.iter().collect::<Vec<_>>();
        let mut available = true;
        while let Some(target) = pending.pop() {
            match target {
                TypeRef::Declared { id, arguments, .. } => {
                    available &= ids.contains(id);
                    pending.extend(arguments);
                }
                TypeRef::Named {
                    name, arguments, ..
                } => {
                    available &= names.contains(name)
                        || super::call_conversion::primitive_for_spelling(name).is_some()
                        || matches!(name.as_str(), "f16" | "f128");
                    pending.extend(arguments);
                }
                TypeRef::Tuple { elements } => pending.extend(elements),
                TypeRef::ByRef { element, .. } | TypeRef::Slice { element } => {
                    pending.push(element)
                }
                TypeRef::TypeParameter { .. } => {}
                _ => available = false,
            }
        }
        if !available {
            ty.alias_target = None;
        }
    }
}

fn retain_available_inherent_impl_headers(types: &[TypeFact], members: &mut [MemberFact]) {
    let type_by_id: RandomHashMap<&str, &TypeFact> =
        types.iter().map(|ty| (ty.id.as_str(), ty)).collect();
    for member in members {
        if member.inherent_impl_self_arguments.is_some() || member.inherent_impl_bounds.is_some() {
            let Some(owner) = type_by_id.get(member.owner.as_str()).copied() else {
                member.inherent_impl_self_arguments = None;
                member.inherent_impl_bounds = None;
                continue;
            };
            if matches!(
                owner.type_kind,
                TypeKind::Trait | TypeKind::Module | TypeKind::TypeAlias
            ) || (!owner.type_parameters.is_empty()
                && member
                    .inherent_impl_self_arguments
                    .as_ref()
                    .is_none_or(|args| args.len() != owner.type_parameters.len()))
                || (owner.type_parameters.is_empty()
                    && member
                        .inherent_impl_self_arguments
                        .as_ref()
                        .is_some_and(|args| !args.is_empty()))
            {
                member.inherent_impl_self_arguments = None;
                member.inherent_impl_bounds = None;
                continue;
            }
        }
        let mut self_args_available = true;
        if let Some(arguments) = &member.inherent_impl_self_arguments {
            brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(arguments, |ty| {
                if let TypeRef::Declared { id, .. } = ty {
                    self_args_available &= type_by_id.contains_key(id.as_str());
                }
            });
        }
        if !self_args_available {
            member.inherent_impl_self_arguments = None;
            member.inherent_impl_bounds = None;
            continue;
        }
        if let Some(bounds) = &member.inherent_impl_bounds {
            let mut bounds_available = true;
            let roots = bounds.iter().flat_map(|bound| {
                std::iter::once(&bound.subject)
                    .chain(std::iter::once(&bound.bound.trait_type))
                    .chain(
                        bound
                            .bound
                            .associated_types
                            .iter()
                            .map(|binding| &binding.r#type),
                    )
            });
            brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(roots, |ty| {
                if let TypeRef::Declared { id, .. } = ty {
                    bounds_available &= type_by_id.contains_key(id.as_str());
                }
            });
            if !bounds_available {
                member.inherent_impl_bounds = None;
            }
        }
    }
}

struct ExtractedInherentImplHeader {
    self_arguments: Option<Vec<TypeRef>>,
    bounds: Option<Vec<GenericTraitBound>>,
    unrepresentable_zero_param_conditions: bool,
}

fn is_sized_trait_ref(ty: &TypeRef, type_id_by_name: &RandomHashMap<String, String>) -> bool {
    match ty {
        TypeRef::Named {
            name,
            arguments,
            nullable: false,
        } => arguments.is_empty() && name == "core.marker.Sized",
        TypeRef::Declared {
            id,
            arguments,
            nullable: false,
        } => arguments.is_empty() && type_id_by_name.get("core.marker.Sized") == Some(id),
        _ => false,
    }
}

fn trait_bound_equivalent(
    left: &GenericTraitBound,
    right: &GenericTraitBound,
    type_id_by_name: &RandomHashMap<String, String>,
) -> bool {
    if left.maybe != right.maybe || left.subject != right.subject {
        return false;
    }
    if left.bound.is_negative != right.bound.is_negative
        || left.bound.self_pattern != right.bound.self_pattern
        || left.bound.bounds != right.bound.bounds
        || left.bound.associated_types != right.bound.associated_types
    {
        return false;
    }
    let mut has_erased_or_unknown = false;
    let roots = [left, right].into_iter().flat_map(|bound| {
        std::iter::once(&bound.subject)
            .chain(std::iter::once(&bound.bound.trait_type))
            .chain(
                bound
                    .bound
                    .associated_types
                    .iter()
                    .map(|binding| &binding.r#type),
            )
    });
    brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(roots, |ty| {
        if ty.contains_unknown() || ty.contains_erased_rust_type_equality() {
            has_erased_or_unknown = true;
        }
    });
    if has_erased_or_unknown {
        return false;
    }
    left.bound.trait_type == right.bound.trait_type
        || (is_sized_trait_ref(&left.bound.trait_type, type_id_by_name)
            && is_sized_trait_ref(&right.bound.trait_type, type_id_by_name))
}

fn inherent_bounds_reviewed(bounds: &[GenericTraitBound], bound_impl_params: &[String]) -> bool {
    let mut reviewed = true;
    let roots = bounds.iter().flat_map(|bound| {
        std::iter::once(&bound.subject)
            .chain(std::iter::once(&bound.bound.trait_type))
            .chain(
                bound
                    .bound
                    .associated_types
                    .iter()
                    .map(|binding| &binding.r#type),
            )
    });
    brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(roots, |ty| {
        reviewed &= match ty {
            TypeRef::Unknown | TypeRef::Wildcard { .. } | TypeRef::Array { .. } => false,
            TypeRef::TypeParameter { name } => name == "Self" || bound_impl_params.contains(name),
            _ => true,
        };
    });
    reviewed
}

#[allow(clippy::too_many_arguments)]
fn extract_inherent_impl_header(
    member_kind: MemberKind,
    trait_implementation: Option<&rustdoc_types::Impl>,
    implementation: Option<&rustdoc_types::Impl>,
    owner_name: &str,
    owner_item: Option<&Item>,
    owner_type_fact: Option<&TypeFact>,
    owner_parameters: &[String],
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    type_id_by_name: &RandomHashMap<String, String>,
    limits: &ArtifactProducerLimits,
) -> ExtractedInherentImplHeader {
    let empty = ExtractedInherentImplHeader {
        self_arguments: None,
        bounds: None,
        unrepresentable_zero_param_conditions: false,
    };
    if trait_implementation.is_some()
        || !matches!(
            member_kind,
            MemberKind::Constructor | MemberKind::Method | MemberKind::Function
        )
    {
        return empty;
    }
    let Some(implementation) = implementation else {
        return empty;
    };
    if implementation.is_negative || implementation.blanket_impl.is_some() {
        return empty;
    }
    let expected_arity = if let Some(owner_fact) = owner_type_fact {
        owner_fact.type_parameters.len()
    } else if owner_name == "core.primitive.slice" {
        1
    } else if owner_name == "core.primitive.array" {
        2
    } else {
        owner_parameters.len()
    };
    let mut scratch_diagnostics = BoundedProducerDiagnostics::new(limits);
    if expected_arity == 0 {
        let has_conditions = implementation.generics.params.iter().any(|param| {
            !matches!(
                &param.kind,
                rustdoc_types::GenericParamDefKind::Lifetime { outlives } if outlives.is_empty()
            )
        }) || !implementation.generics.where_predicates.is_empty();
        if !has_conditions {
            return ExtractedInherentImplHeader {
                self_arguments: None,
                bounds: Some(Vec::new()),
                unrepresentable_zero_param_conditions: false,
            };
        }
        if !inherent_conditions_supported(&implementation.generics) {
            return ExtractedInherentImplHeader {
                self_arguments: None,
                bounds: None,
                unrepresentable_zero_param_conditions: true,
            };
        }
        let mut bounds = generic_trait_bounds(
            &implementation.generics,
            document,
            type_ids,
            limits,
            &mut scratch_diagnostics,
        );
        bounds.retain(|bound| !bound.maybe);
        if inherent_bounds_reviewed(&bounds, &[]) {
            return ExtractedInherentImplHeader {
                self_arguments: None,
                bounds: Some(bounds),
                unrepresentable_zero_param_conditions: false,
            };
        }
        return ExtractedInherentImplHeader {
            self_arguments: None,
            bounds: None,
            unrepresentable_zero_param_conditions: true,
        };
    }

    let raw_args = match &implementation.for_ {
        Type::Slice(inner) if expected_arity == 1 => Some(vec![contract_type_ref(
            inner,
            document,
            type_ids,
            limits,
            &mut scratch_diagnostics,
            0,
        )]),
        Type::Array { type_, len } if expected_arity == 2 => implementation
            .generics
            .params
            .iter()
            .any(|param| {
                param.name == *len
                    && matches!(param.kind, rustdoc_types::GenericParamDefKind::Const { .. })
            })
            .then(|| {
                vec![
                    contract_type_ref(
                        type_,
                        document,
                        type_ids,
                        limits,
                        &mut scratch_diagnostics,
                        0,
                    ),
                    TypeRef::TypeParameter { name: len.clone() },
                ]
            }),
        Type::ResolvedPath(path) => match path.args.as_deref() {
            None => Some(Vec::new()),
            Some(GenericArgs::AngleBracketed { args, constraints }) if constraints.is_empty() => {
                let mut extracted = Vec::new();
                let mut ok = true;
                for arg in args {
                    match arg {
                        GenericArg::Lifetime(_) => {}
                        GenericArg::Type(ty) => extracted.push(contract_type_ref(
                            ty,
                            document,
                            type_ids,
                            limits,
                            &mut scratch_diagnostics,
                            0,
                        )),
                        GenericArg::Const(_) | GenericArg::Infer => {
                            ok = false;
                            break;
                        }
                    }
                }
                ok.then_some(extracted)
            }
            _ => None,
        },
        _ => None,
    };
    let Some(mut self_arguments) = raw_args else {
        return empty;
    };
    if self_arguments.len() < expected_arity {
        let Some(owner_fact) = owner_type_fact else {
            return empty;
        };
        if super::trait_applicability::complete_type_arguments(owner_fact, &mut self_arguments)
            .is_none()
        {
            return empty;
        }
    }
    if self_arguments.len() != expected_arity {
        return empty;
    }
    let impl_params = generic_names(&implementation.generics);
    let mut args_valid = true;
    let mut bound_impl_params = Vec::new();
    brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(&self_arguments, |ty| {
        match ty {
            TypeRef::Unknown | TypeRef::Wildcard { .. } | TypeRef::Array { .. } => {
                args_valid = false;
            }
            TypeRef::TypeParameter { name } => {
                if impl_params.contains(name) {
                    if !bound_impl_params.contains(name) {
                        bound_impl_params.push(name.clone());
                    }
                } else {
                    args_valid = false;
                }
            }
            _ => {}
        }
    });
    if !args_valid {
        return empty;
    }
    if !inherent_conditions_supported(&implementation.generics) {
        return ExtractedInherentImplHeader {
            self_arguments: Some(self_arguments),
            bounds: None,
            unrepresentable_zero_param_conditions: false,
        };
    }
    let mut bounds = generic_trait_bounds(
        &implementation.generics,
        document,
        type_ids,
        limits,
        &mut scratch_diagnostics,
    );
    bounds.retain(|bound| !bound.maybe);
    let mut owner_wf_bounds = Vec::new();
    if (owner_name == "core.primitive.slice" && self_arguments.len() == 1)
        || (owner_name == "core.primitive.array" && self_arguments.len() == 2)
    {
        owner_wf_bounds.push(GenericTraitBound {
            subject: self_arguments[0].clone(),
            bound: ImplementedTraitFact {
                rust_stability: None,
                is_negative: false,
                type_parameters: Vec::new(),
                self_pattern: None,
                bounds: Vec::new(),
                associated_types: Vec::new(),
                trait_type: TypeRef::named("core.marker.Sized"),
            },
            maybe: false,
        });
    } else if let (Some(owner_item), Some(owner_fact)) = (owner_item, owner_type_fact)
        && owner_fact.type_parameters.len() == self_arguments.len()
    {
        let owner_generics = match &owner_item.inner {
            ItemEnum::Struct(item) => Some(&item.generics),
            ItemEnum::Enum(item) => Some(&item.generics),
            ItemEnum::Union(item) => Some(&item.generics),
            _ => None,
        };
        if let Some(owner_generics) = owner_generics {
            let owner_subst = owner_fact
                .type_parameters
                .iter()
                .cloned()
                .zip(self_arguments.iter().cloned())
                .collect::<std::collections::HashMap<_, _>>();
            for owner_bound in generic_trait_bounds(
                owner_generics,
                document,
                type_ids,
                limits,
                &mut scratch_diagnostics,
            ) {
                if owner_bound.maybe
                    || owner_bound.bound.is_negative
                    || owner_bound.bound.self_pattern.is_some()
                    || !owner_bound.bound.bounds.is_empty()
                {
                    continue;
                }
                let Some(subject) =
                    super::trait_applicability::substitute(&owner_bound.subject, &owner_subst, 16)
                else {
                    continue;
                };
                let Some(trait_type) = super::trait_applicability::substitute(
                    &owner_bound.bound.trait_type,
                    &owner_subst,
                    16,
                ) else {
                    continue;
                };
                let mut associated_types =
                    Vec::with_capacity(owner_bound.bound.associated_types.len());
                let mut assocs_ok = true;
                for assoc in &owner_bound.bound.associated_types {
                    let Some(assoc_ty) =
                        super::trait_applicability::substitute(&assoc.r#type, &owner_subst, 16)
                    else {
                        assocs_ok = false;
                        break;
                    };
                    associated_types.push(AssociatedTypeBinding {
                        name: assoc.name.clone(),
                        r#type: assoc_ty,
                    });
                }
                if assocs_ok {
                    owner_wf_bounds.push(GenericTraitBound {
                        subject,
                        bound: ImplementedTraitFact {
                            rust_stability: None,
                            is_negative: false,
                            type_parameters: Vec::new(),
                            self_pattern: None,
                            bounds: Vec::new(),
                            trait_type,
                            associated_types,
                        },
                        maybe: false,
                    });
                }
            }
        }
    }
    bounds.retain(|bound| {
        !owner_wf_bounds
            .iter()
            .any(|wf| trait_bound_equivalent(wf, bound, type_id_by_name))
    });
    let bounds = inherent_bounds_reviewed(&bounds, &bound_impl_params).then_some(bounds);
    ExtractedInherentImplHeader {
        self_arguments: Some(self_arguments),
        bounds,
        unrepresentable_zero_param_conditions: false,
    }
}

// Contract conversion preserves binders nested inside constructors. Existing
// callable signature projection remains conservative about enclosing binders.
fn contract_path_type_ref(
    path: &rustdoc_types::Path,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    depth: usize,
) -> TypeRef {
    if depth >= limits.max_signature_depth {
        diagnostics.warning(
            "limit.signature_depth",
            None,
            "Rust contract type exceeded signature depth",
        );
        return TypeRef::Unknown;
    }
    let Some(id) = type_ids.get(&path.id) else {
        return TypeRef::Unknown;
    };
    let arguments = match path.args.as_deref() {
        Some(GenericArgs::AngleBracketed { args, .. }) => args
            .iter()
            .filter_map(|arg| match arg {
                GenericArg::Type(ty) => Some(contract_type_ref(
                    ty,
                    document,
                    type_ids,
                    limits,
                    diagnostics,
                    depth + 1,
                )),
                GenericArg::Const(_) => Some(TypeRef::Unknown),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    TypeRef::Declared {
        id: id.clone(),
        arguments,
        nullable: false,
    }
}

fn contract_type_ref(
    ty: &Type,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    depth: usize,
) -> TypeRef {
    if depth >= limits.max_signature_depth {
        diagnostics.warning(
            "limit.signature_depth",
            None,
            "Rust contract type exceeded signature depth",
        );
        return TypeRef::Unknown;
    }
    match ty {
        Type::Generic(name) => TypeRef::TypeParameter { name: name.clone() },
        Type::ResolvedPath(path) => {
            contract_path_type_ref(path, document, type_ids, limits, diagnostics, depth)
        }
        Type::Slice(element) => TypeRef::Slice {
            element: Box::new(contract_type_ref(
                element,
                document,
                type_ids,
                limits,
                diagnostics,
                depth + 1,
            )),
        },
        Type::Array { type_, len } => TypeRef::FixedArray {
            element: Box::new(contract_type_ref(
                type_,
                document,
                type_ids,
                limits,
                diagnostics,
                depth + 1,
            )),
            length: len.clone(),
        },
        Type::BorrowedRef { type_, .. } => TypeRef::ByRef {
            element: Box::new(contract_type_ref(
                type_,
                document,
                type_ids,
                limits,
                diagnostics,
                depth + 1,
            )),
            reference_kind: TypeRefReferenceKind::Lvalue,
        },
        Type::RawPointer { type_, .. } => TypeRef::Pointer {
            element: Box::new(contract_type_ref(
                type_,
                document,
                type_ids,
                limits,
                diagnostics,
                depth + 1,
            )),
        },
        Type::Tuple(elements) => TypeRef::Tuple {
            elements: elements
                .iter()
                .map(|ty| contract_type_ref(ty, document, type_ids, limits, diagnostics, depth + 1))
                .collect(),
        },
        Type::QualifiedPath {
            name,
            args,
            self_type,
            trait_,
        } => qualified_projection(name, args.as_deref(), self_type, trait_.as_ref(), |ty| {
            contract_type_ref(ty, document, type_ids, limits, diagnostics, depth + 1)
        }),
        Type::Infer | Type::DynTrait(_) | Type::ImplTrait(_) => TypeRef::Unknown,
        Type::Primitive(name) => TypeRef::named(name),
        Type::Pat { type_, .. } => {
            contract_type_ref(type_, document, type_ids, limits, diagnostics, depth + 1)
        }
        Type::FunctionPointer(pointer) => function_pointer_type_ref(pointer, |ty| {
            contract_type_ref(ty, document, type_ids, limits, diagnostics, depth + 1)
        }),
    }
}

fn function_pointer_type_ref(
    pointer: &rustdoc_types::FunctionPointer,
    mut project: impl FnMut(&Type) -> TypeRef,
) -> TypeRef {
    TypeRef::Function {
        parameters: pointer
            .sig
            .inputs
            .iter()
            .map(|(name, ty)| Parameter {
                name: rust_parameter_name(name),
                r#type: project(ty),
                optional: false,
                variadic: false,
                role: None,
                passing_mode: Default::default(),
            })
            .collect(),
        result: pointer.sig.output.as_ref().map(|ty| Box::new(project(ty))),
    }
}

// Both contract facts and callable signatures retain the same projection shape,
// while their recursive conversion applies the appropriate binder scope.
fn qualified_projection(
    name: &str,
    args: Option<&GenericArgs>,
    self_type: &Type,
    trait_type: Option<&RustdocPath>,
    mut project: impl FnMut(&Type) -> TypeRef,
) -> TypeRef {
    TypeRef::Projection {
        owner: Box::new(project(self_type)),
        trait_type: trait_type.map(|path| Box::new(project(&Type::ResolvedPath(path.clone())))),
        name: name.to_owned(),
        arguments: if let Some(GenericArgs::AngleBracketed { args, .. }) = args {
            args.iter()
                .filter_map(|arg| match arg {
                    GenericArg::Type(ty) => Some(project(ty)),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        },
    }
}

/// The impl binders whose self type applies them directly to an owner
/// parameter, as (impl binder, owner parameter). Impl binders are local to an
/// impl, so equal spelling proves nothing: `impl<T> Foo<Option<T>>` binds no
/// parameter of `Foo<T>`. A binder applied to two parameters names neither and
/// is returned in the second list. An impl that rustdoc only displays under a
/// primitive, as `From<[(K, V); N]> for HashMap<K, V>` under `array`, has
/// another self type and binds nothing of that owner.
fn impl_owner_binders<'a>(
    implementation: &'a rustdoc_types::Impl,
    owner_name: &str,
    owner_parameters: &'a [String],
    document: &RustdocCrate,
) -> (Vec<(&'a str, &'a str)>, Vec<&'a str>) {
    if resolved_type_name(&implementation.for_, document).as_deref() != Some(owner_name) {
        return (Vec::new(), Vec::new());
    }
    let applied: Vec<(&str, &str)> = match &implementation.for_ {
        Type::ResolvedPath(path) => match path.args.as_deref() {
            Some(GenericArgs::AngleBracketed { args, .. }) => args
                .iter()
                .filter(|arg| !matches!(arg, GenericArg::Lifetime(_)))
                .zip(owner_parameters)
                .filter_map(|(argument, parameter)| match argument {
                    GenericArg::Type(Type::Generic(name)) => {
                        Some((name.as_str(), parameter.as_str()))
                    }
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        },
        Type::Slice(element) | Type::Array { type_: element, .. } => {
            match (element.as_ref(), owner_parameters.first()) {
                (Type::Generic(name), Some(parameter)) => vec![(name, parameter)],
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    };
    let mut seen: RandomHashSet<&str> = RandomHashSet::default();
    let mut repeated: Vec<&str> = applied
        .iter()
        .filter_map(|&(binder, _)| (!seen.insert(binder)).then_some(binder))
        .collect();
    repeated.sort_unstable();
    repeated.dedup();
    let binders = applied
        .into_iter()
        .filter(|(binder, _)| !repeated.contains(binder))
        .collect();
    (binders, repeated)
}

// Transport the impl binders onto the owner's; independent ones stay unknown.
fn bind_concrete_implementation(fact: &mut ImplementedTraitFact, binders: &[(&str, &str)]) {
    let mut binders: RandomHashMap<String, String> = binders
        .iter()
        .map(|&(binder, parameter)| (binder.to_owned(), parameter.to_owned()))
        .collect();
    binders.insert("Self".to_owned(), "Self".to_owned());
    let mut pending = vec![&mut fact.trait_type];
    pending.extend(
        fact.associated_types
            .iter_mut()
            .map(|binding| &mut binding.r#type),
    );
    while let Some(ty) = pending.pop() {
        match ty {
            TypeRef::TypeParameter { name } => {
                if let Some(parameter) = binders.get(name) {
                    name.clone_from(parameter);
                } else {
                    *ty = TypeRef::Unknown;
                }
            }
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments)
            }
            TypeRef::Projection {
                owner,
                trait_type,
                arguments,
                ..
            } => {
                pending.push(owner);
                pending.extend(trait_type.iter_mut().map(Box::as_mut));
                pending.extend(arguments);
            }
            TypeRef::Array { element }
            | TypeRef::Slice { element }
            | TypeRef::FixedArray { element, .. }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Channel { element, .. } => pending.push(element),
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Map { key, value } => {
                pending.push(key);
                pending.push(value);
            }
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.iter_mut().map(Box::as_mut)),
            TypeRef::Function { parameters, result } => {
                pending.extend(parameters.iter_mut().map(|parameter| &mut parameter.r#type));
                pending.extend(result.iter_mut().map(Box::as_mut));
            }
            TypeRef::Unknown => {}
        }
    }
}

fn implemented_trait_fact(
    implementation: &rustdoc_types::Impl,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> ImplementedTraitFact {
    let trait_ = implementation.trait_.as_ref().expect("trait impl");
    let trait_type = contract_type_ref(
        &Type::ResolvedPath(trait_.clone()),
        document,
        type_ids,
        limits,
        diagnostics,
        0,
    );
    let mut associated_types = implementation
        .items
        .iter()
        .filter_map(|id| {
            let item = document.index.get(id)?;
            let ItemEnum::AssocType {
                type_: Some(ty), ..
            } = &item.inner
            else {
                return None;
            };
            Some(AssociatedTypeBinding {
                name: item.name.clone()?,
                r#type: contract_type_ref(ty, document, type_ids, limits, diagnostics, 0),
            })
        })
        .collect::<Vec<_>>();
    associated_types.sort_by(|a, b| a.name.cmp(&b.name));
    ImplementedTraitFact {
        rust_stability: None,
        is_negative: false,
        type_parameters: Vec::new(),
        self_pattern: None,
        bounds: Vec::new(),
        trait_type,
        associated_types,
    }
}

fn project_generic_trait_bound(
    subject: &Type,
    bound: &GenericBound,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<GenericTraitBound> {
    let GenericBound::TraitBound {
        trait_, modifier, ..
    } = bound
    else {
        return None;
    };
    let mut trait_type = contract_path_type_ref(trait_, document, type_ids, limits, diagnostics, 0);
    let associated_types = match trait_.args.as_deref() {
        Some(GenericArgs::AngleBracketed { constraints, .. }) => constraints
            .iter()
            .filter_map(|constraint| {
                if let rustdoc_types::AssocItemConstraintKind::Equality(Term::Type(ty)) =
                    &constraint.binding
                {
                    Some(AssociatedTypeBinding {
                        name: constraint.name.clone(),
                        r#type: contract_type_ref(ty, document, type_ids, limits, diagnostics, 0),
                    })
                } else {
                    None
                }
            })
            .collect(),
        // Fn sugar: `F: FnMut(A, B) -> R` is `FnMut<(A, B)>` with
        // `Output = R`; a missing `-> R` is the empty tuple. Today the
        // only caller is impl conditions, which
        // `implementation_conditions_supported` keeps unreviewed, so this
        // encoding is read by nothing yet; its consumer is D1b
        // (`Signature.bounds`, #12733).
        Some(GenericArgs::Parenthesized { inputs, output }) => {
            let mut project =
                |ty: &Type| contract_type_ref(ty, document, type_ids, limits, diagnostics, 0);
            let elements = inputs.iter().map(&mut project).collect();
            let output = output.as_ref().map_or(
                TypeRef::Tuple {
                    elements: Vec::new(),
                },
                &mut project,
            );
            if let TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } =
                &mut trait_type
            {
                *arguments = vec![TypeRef::Tuple { elements }];
            }
            vec![AssociatedTypeBinding {
                name: "Output".to_owned(),
                r#type: output,
            }]
        }
        _ => Vec::new(),
    };
    Some(GenericTraitBound {
        subject: contract_type_ref(subject, document, type_ids, limits, diagnostics, 0),
        bound: ImplementedTraitFact {
            rust_stability: None,
            is_negative: false,
            type_parameters: Vec::new(),
            self_pattern: None,
            bounds: Vec::new(),
            trait_type,
            associated_types,
        },
        maybe: *modifier == rustdoc_types::TraitBoundModifier::Maybe,
    })
}

fn generic_trait_bounds(
    generics: &Generics,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Vec<GenericTraitBound> {
    let mut bounds = Vec::new();
    let mut add = |subject: &Type, constraints: &[GenericBound]| {
        for bound in constraints {
            if let Some(bound) =
                project_generic_trait_bound(subject, bound, document, type_ids, limits, diagnostics)
            {
                bounds.push(bound);
            }
        }
    };
    for parameter in &generics.params {
        if let rustdoc_types::GenericParamDefKind::Type { bounds, .. } = &parameter.kind {
            add(&Type::Generic(parameter.name.clone()), bounds);
        }
    }
    for predicate in &generics.where_predicates {
        if let WherePredicate::BoundPredicate { type_, bounds, .. } = predicate {
            add(type_, bounds);
        }
    }
    // Rust's implicit Sized bound is a condition too. Without it a negative
    // blanket over T would incorrectly apply to an unsized receiver. A written
    // ?Sized (inline or where-clause) relaxes the default.
    for parameter in &generics.params {
        if !matches!(
            parameter.kind,
            rustdoc_types::GenericParamDefKind::Type { .. }
        ) {
            continue;
        }
        let subject = TypeRef::TypeParameter {
            name: parameter.name.clone(),
        };
        let has_sized_bound = |bounds: &[GenericBound]| {
            bounds.iter().any(|bound| {
                matches!(bound, GenericBound::TraitBound { trait_, .. }
                if normalized_path(trait_, document).as_deref() == Some("core.marker.Sized"))
            })
        };
        let inline_sized = matches!(&parameter.kind,
            rustdoc_types::GenericParamDefKind::Type { bounds, .. } if has_sized_bound(bounds));
        let where_sized = generics.where_predicates.iter().any(|predicate|
            matches!(predicate, WherePredicate::BoundPredicate { type_: Type::Generic(name), bounds, .. }
                if name == &parameter.name && has_sized_bound(bounds)));
        if inline_sized || where_sized {
            continue;
        }
        bounds.push(GenericTraitBound {
            subject,
            bound: ImplementedTraitFact {
                rust_stability: None,
                is_negative: false,
                type_parameters: Vec::new(),
                self_pattern: None,
                bounds: Vec::new(),
                associated_types: Vec::new(),
                trait_type: TypeRef::named("core.marker.Sized"),
            },
            maybe: false,
        });
    }
    bounds
}

/// Whether `id` names a trait (not a trait alias or other item) in this
/// document's own index or its cross-crate path summary. Declaration bounds
/// record only trait predicates; anything else leaves the parameter unknown.
fn rustdoc_id_names_trait(document: &RustdocCrate, id: &Id) -> bool {
    match document.index.get(id) {
        Some(item) => matches!(item.inner, ItemEnum::Trait(_)),
        None => document
            .paths
            .get(id)
            .is_some_and(|summary| summary.kind == rustdoc_types::ItemKind::Trait),
    }
}

// Contract types omit lifetime arguments. Inspect the original rustdoc shape
// before conversion, including nested paths and associated type values.
fn declaration_bound_arguments_exact(
    args: &GenericArgs,
    cancellation: Option<&CancellationToken>,
) -> bool {
    enum Pending<'a> {
        Args(&'a GenericArgs, bool),
        Type(&'a Type),
    }
    let mut pending = vec![Pending::Args(args, true)];
    while let Some(next) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        match next {
            Pending::Args(GenericArgs::AngleBracketed { args, constraints }, top) => {
                if !top && !constraints.is_empty() {
                    return false;
                }
                for arg in args {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return false;
                    }
                    match arg {
                        GenericArg::Type(ty) => pending.push(Pending::Type(ty)),
                        GenericArg::Lifetime(_) | GenericArg::Const(_) | GenericArg::Infer => {
                            return false;
                        }
                    }
                }
                for constraint in constraints {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return false;
                    }
                    if !constraint.args.as_deref().is_none_or(|args| matches!(args,
                        GenericArgs::AngleBracketed { args, constraints } if args.is_empty() && constraints.is_empty())) {
                        return false;
                    }
                    match &constraint.binding {
                        rustdoc_types::AssocItemConstraintKind::Equality(Term::Type(ty)) => {
                            pending.push(Pending::Type(ty))
                        }
                        _ => return false,
                    }
                }
            }
            Pending::Args(GenericArgs::Parenthesized { inputs, output }, true) => {
                pending.extend(inputs.iter().map(Pending::Type));
                pending.extend(output.iter().map(Pending::Type));
            }
            Pending::Args(GenericArgs::Parenthesized { .. }, false) => return false,
            Pending::Args(GenericArgs::ReturnTypeNotation, _) => return false,
            Pending::Type(Type::ResolvedPath(path)) => {
                if let Some(args) = path.args.as_deref() {
                    pending.push(Pending::Args(args, false));
                }
            }
            Pending::Type(Type::Slice(inner) | Type::Array { type_: inner, .. }) => {
                pending.push(Pending::Type(inner))
            }
            Pending::Type(Type::Tuple(elements)) => {
                pending.extend(elements.iter().map(Pending::Type))
            }
            Pending::Type(Type::Generic(_) | Type::Primitive(_)) => {}
            // All remaining forms are already inexact in contract_type_ref,
            // including references whose lifetime or mutability is erased.
            Pending::Type(_) => return false,
        }
    }
    true
}

fn declaration_parameter_bounds(
    generics: &Generics,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<DeclarationTypeParameterBounds>> {
    let mut predicates: HashMap<&str, Vec<&WherePredicate>> = HashMap::default();
    for predicate in &generics.where_predicates {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let name = match predicate {
            WherePredicate::BoundPredicate {
                type_: Type::Generic(name),
                ..
            }
            | WherePredicate::EqPredicate {
                lhs: Type::Generic(name),
                ..
            } => name,
            _ => continue,
        };
        predicates.entry(name.as_str()).or_default().push(predicate);
    }
    let parameter_names: RandomHashSet<_> = generic_parameters(generics)
        .filter(|p| matches!(p.kind, rustdoc_types::GenericParamDefKind::Type { .. }))
        .map(|p| p.name.as_str())
        .collect();
    let mut result = Vec::new();
    for parameter in generic_parameters(generics) {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let rustdoc_types::GenericParamDefKind::Type { bounds: inline, .. } = &parameter.kind
        else {
            continue;
        };
        let subject = Type::Generic(parameter.name.clone());
        let mut projected = Vec::new();
        let mut exact = true;
        let mut project = |bounds: &[GenericBound]| {
            for bound in bounds {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return false;
                }
                match bound {
                    GenericBound::Outlives(_) => continue,
                    GenericBound::TraitBound {
                        trait_,
                        generic_params,
                        modifier,
                    } => {
                        if !generic_params.is_empty()
                            || *modifier == rustdoc_types::TraitBoundModifier::MaybeConst
                            || !type_ids.contains_key(&trait_.id)
                            || !rustdoc_id_names_trait(document, &trait_.id)
                            || trait_.args.as_deref().is_some_and(|args| {
                                !declaration_bound_arguments_exact(args, cancellation)
                            })
                        {
                            return false;
                        }
                    }
                    _ => return false,
                }
                let Some(bound) = project_generic_trait_bound(
                    &subject,
                    bound,
                    document,
                    type_ids,
                    limits,
                    diagnostics,
                ) else {
                    unreachable!()
                };
                let roots = std::iter::once(&bound.bound.trait_type).chain(
                    bound
                        .bound
                        .associated_types
                        .iter()
                        .map(|binding| &binding.r#type),
                );
                let mut bound_exact = roots
                    .clone()
                    .all(|ty| !ty.contains_unknown() && !ty.contains_erased_rust_type_equality());
                brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(roots, |ty| {
                    if cancellation.is_some_and(CancellationToken::is_cancelled)
                        || matches!(ty, TypeRef::Named { name, .. } if name == "_")
                        || matches!(ty, TypeRef::TypeParameter { name } if !parameter_names.contains(name.as_str()))
                    {
                        bound_exact = false;
                    }
                });
                if !bound_exact {
                    return false;
                }
                projected.push(bound);
            }
            true
        };
        exact &= project(inline);
        if let Some(where_predicates) = predicates.get(parameter.name.as_str()) {
            for predicate in where_predicates {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return None;
                }
                match predicate {
                    WherePredicate::BoundPredicate {
                        bounds,
                        generic_params,
                        ..
                    } => {
                        exact &= generic_params.is_empty() && project(bounds);
                    }
                    WherePredicate::EqPredicate { .. } => exact = false,
                    _ => unreachable!(),
                }
            }
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        result.push(DeclarationTypeParameterBounds {
            parameter: parameter.name.clone(),
            bounds: exact.then_some(projected),
        });
    }
    Some(result)
}

fn implementation_conditions_supported(generics: &Generics) -> bool {
    let supported_bounds = |bounds: &[GenericBound]| {
        bounds.iter().all(|bound| match bound {
            GenericBound::TraitBound {
                trait_,
                generic_params,
                modifier,
            } => {
                generic_params.is_empty()
                    && *modifier != rustdoc_types::TraitBoundModifier::MaybeConst
                    && match trait_.args.as_deref() {
                        Some(GenericArgs::AngleBracketed { constraints, .. }) => {
                            constraints.iter().all(|constraint| {
                                constraint.args.as_deref().is_none_or(|args| {
                                    matches!(
                                        args,
                                        GenericArgs::AngleBracketed { args, constraints }
                                            if args.is_empty() && constraints.is_empty()
                                    )
                                }) && matches!(
                                    constraint.binding,
                                    rustdoc_types::AssocItemConstraintKind::Equality(Term::Type(_))
                                )
                            })
                        }
                        // Fn sugar stays unreviewed: `ModelApplicability::positive_bounds`
                        // checks only that a type implements the bound's trait owner,
                        // not the bound's type arguments or associated `Output`, so an
                        // impl requiring `F: Fn(u8) -> u8` would apply to an `F`
                        // implementing `Fn(String) -> String`. Reviewed impls must
                        // fail closed until applicability checks the full bound.
                        Some(
                            GenericArgs::ReturnTypeNotation | GenericArgs::Parenthesized { .. },
                        ) => false,
                        _ => true,
                    }
            }
            _ => false,
        })
    };
    generics.params.iter().all(|param| match &param.kind {
        rustdoc_types::GenericParamDefKind::Type { bounds, .. } => supported_bounds(bounds),
        rustdoc_types::GenericParamDefKind::Lifetime { outlives } => outlives.is_empty(),
        _ => true,
    }) && generics
        .where_predicates
        .iter()
        .all(|predicate| match predicate {
            WherePredicate::BoundPredicate {
                bounds,
                generic_params,
                ..
            } => generic_params.is_empty() && supported_bounds(bounds),
            WherePredicate::LifetimePredicate { .. } => false,
            WherePredicate::EqPredicate { .. } => false,
        })
}

/// Inherent candidate probing in rustc erases lifetimes/regions (`T: 'a`,
/// `'a: 'b`) and treats `~const Trait` identically to `Trait` during candidate
/// selection; `evaluate_trait_bound` also checks parenthesized `Fn` sugar
/// arguments and `Output` bindings in full.
fn inherent_conditions_supported(generics: &Generics) -> bool {
    let supported_bounds = |bounds: &[GenericBound]| {
        bounds.iter().all(|bound| match bound {
            GenericBound::TraitBound {
                trait_,
                generic_params,
                ..
            } => {
                generic_params.is_empty()
                    && match trait_.args.as_deref() {
                        Some(GenericArgs::AngleBracketed { constraints, .. }) => {
                            constraints.iter().all(|constraint| {
                                constraint.args.as_deref().is_none_or(|args| {
                                    matches!(
                                        args,
                                        GenericArgs::AngleBracketed { args, constraints }
                                            if args.is_empty() && constraints.is_empty()
                                    )
                                }) && matches!(
                                    constraint.binding,
                                    rustdoc_types::AssocItemConstraintKind::Equality(Term::Type(_))
                                )
                            })
                        }
                        Some(GenericArgs::ReturnTypeNotation) => false,
                        Some(GenericArgs::Parenthesized { .. }) | None => true,
                    }
            }
            GenericBound::Outlives(_) => true,
            _ => false,
        })
    };
    generics.params.iter().all(|param| match &param.kind {
        rustdoc_types::GenericParamDefKind::Type { bounds, .. } => supported_bounds(bounds),
        rustdoc_types::GenericParamDefKind::Lifetime { .. } => true,
        _ => true,
    }) && generics
        .where_predicates
        .iter()
        .all(|predicate| match predicate {
            WherePredicate::BoundPredicate {
                bounds,
                generic_params,
                ..
            } => generic_params.is_empty() && supported_bounds(bounds),
            WherePredicate::LifetimePredicate { .. } => true,
            WherePredicate::EqPredicate { .. } => false,
        })
}

fn self_pattern(
    ty: &Type,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    depth: usize,
) -> Option<RustSelfPattern> {
    if depth >= limits.max_signature_depth {
        return None;
    }
    match ty {
        Type::Generic(name) => Some(RustSelfPattern::Parameter { name: name.clone() }),
        Type::BorrowedRef {
            is_mutable, type_, ..
        } => Some(RustSelfPattern::Reference {
            mutable: *is_mutable,
            inner: Box::new(self_pattern(
                type_,
                document,
                type_ids,
                limits,
                diagnostics,
                depth + 1,
            )?),
        }),
        Type::ResolvedPath(path) => {
            let owner = type_ids
                .get(&path.id)
                .map_or(TypeRef::Unknown, |id| TypeRef::Declared {
                    id: id.clone(),
                    arguments: Vec::new(),
                    nullable: false,
                });
            let arguments =
                if let Some(GenericArgs::AngleBracketed { args, .. }) = path.args.as_deref() {
                    args.iter()
                        .filter_map(|arg| match arg {
                            GenericArg::Type(ty) => Some(self_pattern(
                                ty,
                                document,
                                type_ids,
                                limits,
                                diagnostics,
                                depth + 1,
                            )),
                            _ => None,
                        })
                        .collect::<Option<Vec<_>>>()?
                } else {
                    Vec::new()
                };
            Some(RustSelfPattern::Constructor { owner, arguments })
        }
        Type::Slice(_)
        | Type::Array { .. }
        | Type::Tuple(_)
        | Type::Primitive(_)
        | Type::RawPointer { .. } => Some(RustSelfPattern::Constructor {
            owner: contract_type_ref(ty, document, type_ids, limits, diagnostics, depth),
            arguments: Vec::new(),
        }),
        _ => None,
    }
}

fn cancelled_stability_production(limits: &ArtifactProducerLimits) -> ArtifactProduction {
    failed_artifact_production(
        "artifact.cancelled",
        "rustdoc stability production was cancelled",
        limits,
    )
}

fn assign_stability_certificates(
    types: &mut [TypeFact],
    members: &mut [MemberFact],
    certificates: &RandomHashMap<&str, RustStability>,
    graph: &RustStabilityGraph,
    cancellation: Option<&CancellationToken>,
) -> Result<(), ()> {
    for fact in types {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(());
        }
        for implementation in &mut fact.implemented_traits {
            if let Some(pattern) = implementation.self_pattern.clone() {
                graph.assign_implementation(&pattern, implementation, certificates);
            }
        }
        for implementation in &mut fact.generic_trait_impls {
            graph.assign_generic_implementation(implementation, certificates);
        }
        fact.rust_stability = Some(
            certificates
                .get(fact.id.as_str())
                .cloned()
                .unwrap_or(RustStability::Uncertified),
        );
    }
    for fact in members {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(());
        }
        fact.rust_stability = Some(
            certificates
                .get(fact.id.as_str())
                .cloned()
                .unwrap_or(RustStability::Uncertified),
        );
    }
    Ok(())
}

fn merge_source_set_productions(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    artifact_sha256: &str,
    productions: Vec<ArtifactProduction>,
    links: &SourceSetLinks,
    cancellation: Option<&CancellationToken>,
) -> ArtifactProduction {
    let mut diagnostics = Vec::new();
    let mut suppressed_diagnostics = SuppressedDiagnostics::default();
    let mut types = Vec::new();
    let mut members = Vec::new();
    let mut relations = Vec::new();
    let mut completeness = Completeness::Complete;
    let mut all_documents_decoded = true;
    let Ok(certificates) = links.rust_stability_graph.evaluate(cancellation) else {
        return cancelled_stability_production(limits);
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return cancelled_stability_production(limits);
    }
    for production in productions {
        completeness = if production.completeness == Completeness::Complete {
            completeness
        } else {
            Completeness::Partial
        };
        for diagnostic in production.diagnostics {
            if diagnostics.len() < limits.max_diagnostics
                || admit_into_full_diagnostics(
                    &mut diagnostics,
                    &mut suppressed_diagnostics,
                    diagnostic.severity == ProducerDiagnosticSeverity::Warning,
                    |retained: &ProducerDiagnostic| {
                        retained.severity == ProducerDiagnosticSeverity::Warning
                    },
                )
            {
                diagnostics.push(diagnostic);
            }
        }
        suppressed_diagnostics += production.suppressed_diagnostics;
        let Some(pack) = production.pack else {
            all_documents_decoded = false;
            continue;
        };
        let Some(shard) = pack.shards.into_iter().next() else {
            completeness = Completeness::Partial;
            continue;
        };
        let AuthoredPayload::DeclarationFacts {
            types: shard_types,
            members: shard_members,
            relations: shard_relations,
            ..
        } = shard.payload
        else {
            completeness = Completeness::Partial;
            continue;
        };
        let mut shard_types = shard_types;
        let mut shard_members = shard_members;
        if assign_stability_certificates(
            &mut shard_types,
            &mut shard_members,
            &certificates,
            &links.rust_stability_graph,
            cancellation,
        )
        .is_err()
        {
            return cancelled_stability_production(limits);
        }
        types.extend(shard_types);
        members.extend(shard_members);
        relations.extend(shard_relations);
    }
    if types.is_empty() {
        if diagnostics.len() < limits.max_diagnostics
            || admit_into_full_diagnostics(
                &mut diagnostics,
                &mut suppressed_diagnostics,
                false,
                |retained: &ProducerDiagnostic| {
                    retained.severity == ProducerDiagnosticSeverity::Warning
                },
            )
        {
            diagnostics.push(ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Error,
                source_entry: None,
                code: "rust.rustdoc.no_external_declarations".to_owned(),
                location: None,
                declaration: None,
                message: "rustdoc source set contains no externally visible Rust declarations"
                    .to_owned(),
            });
        }
        completeness = Completeness::Partial;
    }
    let mut merged_types: Vec<TypeFact> = Vec::new();
    let mut type_positions = RandomHashMap::new();
    for fact in types {
        if let Some(&position) = type_positions.get(&fact.id) {
            let existing: &mut TypeFact = &mut merged_types[position];
            existing.rust_stability = Some(alternative_stability(
                existing
                    .rust_stability
                    .take()
                    .unwrap_or(RustStability::Uncertified),
                fact.rust_stability.unwrap_or(RustStability::Uncertified),
            ));
            union_facts(&mut existing.aliases, fact.aliases);
            union_facts(&mut existing.hierarchy, fact.hierarchy);
            union_facts(&mut existing.implemented_traits, fact.implemented_traits);
            union_facts(&mut existing.generic_trait_impls, fact.generic_trait_impls);
        } else {
            type_positions.insert(fact.id.clone(), merged_types.len());
            merged_types.push(fact);
        }
    }
    // An external impl can precede its defining document. Missing
    // definitions still produce diagnostics and never leave dangling facts.
    let owner_ids = merged_types
        .iter()
        .map(|ty| (ty.name.as_str(), ty.id.as_str()))
        .collect::<RandomHashMap<_, _>>();
    let mut missing_external_members: RandomHashSet<&String> = RandomHashSet::default();
    for (member_id, diagnostic) in &links.pending_external_members {
        if !owner_ids.contains_key(diagnostic.declaration.as_deref().expect("external owner")) {
            missing_external_members.insert(member_id);
            if diagnostics.len() < limits.max_diagnostics
                || admit_into_full_diagnostics(
                    &mut diagnostics,
                    &mut suppressed_diagnostics,
                    true,
                    |retained: &ProducerDiagnostic| {
                        retained.severity == ProducerDiagnosticSeverity::Warning
                    },
                )
            {
                diagnostics.push(diagnostic.clone());
            }
        }
    }
    members.retain(|member| !missing_external_members.contains(&member.id));
    relations.retain(|relation| !missing_external_members.contains(&relation.from));
    // A new external presentation may project renamed impl binders more
    // precisely than an existing local presentation. Preserve the local ID,
    // signature and locator instead of publishing a duplicate callable.
    let presentation = |member: &MemberFact| {
        let Locator::Artifact { path, .. } = &member.locator else {
            return None;
        };
        links
            .impl_member_presentations
            .get(path)
            .and_then(|document| document.get(&member.id))
    };
    let mut local_presentations: RandomHashMap<&ImplMemberKey, usize> = RandomHashMap::default();
    for (index, member) in members.iter().enumerate() {
        if let Some(presentation) = presentation(member)
            && matches!(presentation.origin, ImplMemberOrigin::Local)
        {
            local_presentations
                .entry(&presentation.key)
                .or_insert(index);
        }
    }
    let duplicates = members
        .iter()
        .enumerate()
        .filter_map(|(index, member)| {
            let presentation = presentation(member)?;
            if !matches!(presentation.origin, ImplMemberOrigin::NewlyDeferred) {
                return None;
            }
            local_presentations
                .get(&presentation.key)
                .map(|local| (index, *local))
        })
        .collect::<Vec<_>>();
    let mut dropped_presentations: RandomHashMap<String, RandomHashSet<String>> =
        RandomHashMap::default();
    let mut dropped_member_ids: RandomHashSet<String> = RandomHashSet::default();
    for (duplicate, local) in duplicates {
        let Locator::Artifact { path, .. } = &members[duplicate].locator else {
            unreachable!("impl presentation has an artifact locator")
        };
        dropped_presentations
            .entry(path.clone())
            .or_default()
            .insert(members[duplicate].id.clone());
        dropped_member_ids.insert(members[duplicate].id.clone());
        members[local].rust_stability = Some(alternative_stability(
            members[local]
                .rust_stability
                .take()
                .unwrap_or(RustStability::Uncertified),
            members[duplicate]
                .rust_stability
                .clone()
                .unwrap_or(RustStability::Uncertified),
        ));
        let aliases = std::mem::take(&mut members[duplicate].aliases);
        union_facts(&mut members[local].aliases, aliases);
    }
    members.retain(|member| match &member.locator {
        Locator::Artifact { path, .. } => !dropped_presentations
            .get(path)
            .is_some_and(|ids| ids.contains(&member.id)),
        _ => true,
    });
    let retained_member_ids = members
        .iter()
        .map(|member| member.id.as_str())
        .collect::<RandomHashSet<_>>();
    // Identical IDs retain the usual relation union. Differing projection IDs
    // must not leave relations whose source is the discarded external copy.
    relations.retain(|relation| {
        !dropped_member_ids.contains(&relation.from)
            || retained_member_ids.contains(relation.from.as_str())
    });
    let mut types = merged_types;
    let resolved_reexports = apply_cross_document_reexports(
        &links.reexports,
        &mut types,
        &mut members,
        &links.private_modules,
    );
    let resolved_locations = resolved_reexports
        .into_iter()
        .map(|index| {
            let export = &links.reexports[index];
            (export.source_entry.clone(), export.location.clone())
        })
        .collect::<RandomHashSet<_>>();
    diagnostics.retain(|diagnostic| {
        diagnostic.code != "rust.rustdoc.reexport_target_unavailable"
            || diagnostic.location.as_ref().is_none_or(|location| {
                !resolved_locations.contains(&(diagnostic.source_entry.clone(), location.clone()))
            })
    });
    for (owner, fact) in &links.generic_trait_impls {
        if let Some(trait_) = types.iter_mut().find(|ty| &ty.name == owner) {
            let mut fact = fact.clone();
            links
                .rust_stability_graph
                .assign_generic_implementation(&mut fact, &certificates);
            union_facts(&mut trait_.generic_trait_impls, vec![fact]);
        }
    }
    for (owner, fact) in &links.concrete_trait_impls {
        if let Some(ty) = types.iter_mut().find(|ty| &ty.name == owner) {
            let mut fact = fact.clone();
            if let Some(pattern) = fact.self_pattern.clone() {
                links.rust_stability_graph.assign_implementation(
                    &pattern,
                    &mut fact,
                    &certificates,
                );
            }
            union_facts(&mut ty.implemented_traits, vec![fact]);
        }
    }
    let mut merged_members: Vec<MemberFact> = Vec::new();
    let mut member_positions = RandomHashMap::new();
    for fact in members {
        if let Some(&position) = member_positions.get(&fact.id) {
            let existing: &mut MemberFact = &mut merged_members[position];
            existing.rust_stability = Some(alternative_stability(
                existing
                    .rust_stability
                    .take()
                    .unwrap_or(RustStability::Uncertified),
                fact.rust_stability.unwrap_or(RustStability::Uncertified),
            ));
            if existing.inherent_impl_self_arguments != fact.inherent_impl_self_arguments
                || existing.inherent_impl_bounds != fact.inherent_impl_bounds
            {
                existing.inherent_impl_self_arguments = None;
                existing.inherent_impl_bounds = None;
            }
            union_facts(&mut existing.aliases, fact.aliases);
        } else {
            member_positions.insert(fact.id.clone(), merged_members.len());
            merged_members.push(fact);
        }
    }
    let mut members = merged_members;
    if all_documents_decoded {
        certify_callable_families(&types, &mut members, links, &resolved_locations);
        if !links.declarations_interrupted.any() {
            for ty in &mut types {
                ty.implemented_traits_complete =
                    !matches!(
                        ty.type_kind,
                        TypeKind::Module | TypeKind::Trait | TypeKind::TypeAlias
                    ) && !links.incomplete_implementation_owners.contains(&ty.name)
                        && !links.unknown_implementation_owners
                        && !links.incomplete_implementation_owner_ids.contains(&ty.id);
                ty.generic_trait_impls_complete = ty.type_kind == TypeKind::Trait
                    && !links.unknown_trait_implementations
                    && !links.incomplete_generic_traits.contains(&ty.name)
                    && !links.auto_traits.contains(&ty.name);
            }
        }
    } else {
        for member in &mut members {
            member.callable_family_complete = false;
        }
    }
    let mut seen_relation_ids: RandomHashSet<String> = RandomHashSet::default();
    relations.retain(|fact| seen_relation_ids.insert(fact.id.clone()));
    retain_available_alias_targets(&mut types);
    retain_available_inherent_impl_headers(&types, &mut members);
    types.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
    members.sort_by(|left, right| {
        left.owner
            .cmp(&right.owner)
            .then(left.name.cmp(&right.name))
            .then(left.id.cmp(&right.id))
    });
    relations.sort_by(|left, right| {
        (&left.from, &left.to, left.relation_kind as u8, &left.id).cmp(&(
            &right.from,
            &right.to,
            right.relation_kind as u8,
            &right.id,
        ))
    });
    if diagnostics.is_empty()
        && suppressed_diagnostics.total() == 0
        && completeness == Completeness::Complete
    {
        completeness = Completeness::Complete;
    } else {
        completeness = Completeness::Partial;
    }
    // The source-set digest identifies extraction inputs, not the installed
    // toolchain. Applicability remains the caller's authored selectors.
    let activation = request.activation.clone();
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return cancelled_stability_production(limits);
    }
    let pack = (!types.is_empty()).then(|| AuthoredSemanticModelPack {
        extraction: Some(
            brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction::source_set(
                request.artifact_kind,
                artifact_sha256,
            ),
        ),
        schema_version: RUSTDOC_PACK_MAX_SCHEMA_VERSION,
        pack_id: request.pack_id.clone(),
        version: request.pack_version.clone(),
        producer: Producer {
            name: "bifrost-rustdoc-json".to_owned(),
            version: super::external::RUST_PACK_PRODUCER_VERSION.to_owned(),
        },
        language: "rust".to_owned(),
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
        shards: source_set_declaration_shards(
            types,
            members,
            relations,
            activation,
            &links.private_modules,
        ),
    });
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return cancelled_stability_production(limits);
    }
    assert_pack_schema_within_producer_max(pack.as_ref());
    ArtifactProduction {
        loss_report: Default::default(),
        artifact_sha256: Some(artifact_sha256.to_owned()),
        pack,
        completeness,
        diagnostics,
        suppressed_diagnostics,
    }
}

// Join and certify the whole source set first, then partition by canonical
// owner module and pack modules in canonical order. Identical activation
// selects every shard together; pack-wide
// reference validation permits the cross-crate links. Keep the compiler and
// decoder's per-shard allocation/decompression caps and pack-wide caps intact.
fn source_set_declaration_shards(
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    relations: Vec<RelationFact>,
    activation: Vec<crate::analyzer::semantic_model::ActivationSelector>,
    private_modules: &RandomHashSet<String>,
) -> Vec<AuthoredShard> {
    // Both public and private modules can own exported declarations. The
    // primitive namespace is canonical across core/alloc/std documents.
    let mut modules = private_modules.clone();
    modules.extend(
        types
            .iter()
            .filter(|ty| ty.type_kind == TypeKind::Module)
            .map(|ty| ty.name.clone()),
    );
    modules.insert("core.primitive".to_owned());
    let owner_module = |name: &str| {
        let mut segments = name.split('.');
        let crate_name = segments.next().expect("canonical owner crate");
        let Some(module) = segments.next() else {
            return crate_name.to_owned();
        };
        let module = format!("{crate_name}.{module}");
        if modules.contains(&module) {
            module
        } else {
            crate_name.to_owned()
        }
    };
    let mut partitions = types
        .iter()
        .map(|fact| owner_module(&fact.name))
        .collect::<Vec<_>>();
    partitions.sort_unstable();
    partitions.dedup();
    let mut shards = partitions
        .iter()
        .map(|name| AuthoredShard {
            id: format!("declarations.rust.external.{name}"),
            activation: activation.clone(),
            payload: AuthoredPayload::DeclarationFacts {
                assembly_identity: None,
                type_forwards: Vec::new(),
                types: Vec::new(),
                members: Vec::new(),
                relations: Vec::new(),
            },
            runtime_values: None,
            runtime_contracts: None,
            collection_flows: None,
            deferred_yields: None,
            conditional_type_refinements: None,
            callable_values: None,
            macro_effects: None,
        })
        .collect::<Vec<_>>();
    // Generation-local inventory: member owners and relation sources are
    // guaranteed to be declarations produced in this source set.
    let mut declaration_shards = RandomHashMap::new();
    for fact in types {
        let position = partitions.binary_search(&owner_module(&fact.name)).unwrap();
        declaration_shards.insert(fact.id.clone(), position);
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut shards[position].payload else {
            unreachable!("source-set shards contain declaration facts")
        };
        types.push(fact);
    }
    for fact in members {
        let position = declaration_shards[&fact.owner];
        declaration_shards.insert(fact.id.clone(), position);
        let AuthoredPayload::DeclarationFacts { members, .. } = &mut shards[position].payload
        else {
            unreachable!("source-set shards contain declaration facts")
        };
        members.push(fact);
    }
    for fact in relations {
        let position = declaration_shards[&fact.from];
        let AuthoredPayload::DeclarationFacts { relations, .. } = &mut shards[position].payload
        else {
            unreachable!("source-set shards contain declaration facts")
        };
        relations.push(fact);
    }
    // First-fit in canonical module order avoids a shard per module while
    // preserving each module as one unit. Reserve 10% of the hard raw cap for
    // the compiled envelope and growth in future nightly inputs. Authored
    // declaration facts use the same wire shapes as compiled facts; counting
    // each module's full shard also conservatively repeats its array/envelope
    // overhead. The compiler still enforces the unchanged hard limit (including
    // when one indivisible module alone outgrows this packing target).
    let target_bytes =
        crate::analyzer::semantic_model::DecodeLimits::default().max_raw_shard_bytes * 9 / 10;
    let mut packed: Vec<AuthoredShard> = Vec::new();
    let mut sizes = Vec::new();
    for shard in shards {
        let bytes = serde_json::to_vec(&shard)
            .expect("typed declaration shard is JSON serializable")
            .len();
        let Some(position) = sizes.iter().position(|size| size + bytes <= target_bytes) else {
            sizes.push(bytes);
            packed.push(shard);
            continue;
        };
        sizes[position] += bytes;
        let AuthoredPayload::DeclarationFacts {
            types,
            members,
            relations,
            ..
        } = &mut packed[position].payload
        else {
            unreachable!("source-set shards contain declaration facts")
        };
        let AuthoredPayload::DeclarationFacts {
            types: module_types,
            members: module_members,
            relations: module_relations,
            ..
        } = shard.payload
        else {
            unreachable!("source-set shards contain declaration facts")
        };
        types.extend(module_types);
        members.extend(module_members);
        relations.extend(module_relations);
    }
    packed
}

fn validated_document_root<'a>(
    request: &ArtifactProductionRequest,
    document: &'a RustdocCrate,
    expected_crate: Option<&str>,
) -> Result<&'a Item, (&'static str, String)> {
    let root = document.index.get(&document.root).ok_or_else(|| {
        (
            "rust.rustdoc.missing_root",
            "rustdoc JSON root item is absent from the item index".to_owned(),
        )
    })?;
    if !matches!(root.inner, ItemEnum::Module(_)) {
        return Err((
            "rust.rustdoc.invalid_root",
            "rustdoc JSON root item is not a module".to_owned(),
        ));
    }
    let mut requested_crates = request
        .activation
        .iter()
        .filter_map(|selector| selector.module.as_ref())
        .map(|module| module.name.replace('-', "_"))
        .collect::<RandomHashSet<_>>();
    if let Some(expected_crate) = expected_crate {
        requested_crates.insert(expected_crate.replace('-', "_"));
    }
    let root_name = root
        .name
        .as_deref()
        .map(|name| name.replace('-', "_"))
        .or_else(|| {
            document
                .paths
                .get(&document.root)
                .and_then(|summary| summary.path.first())
                .map(|name| name.replace('-', "_"))
        });
    if requested_crates.len() > 1
        || root_name
            .as_ref()
            .is_none_or(|name| !requested_crates.is_empty() && !requested_crates.contains(name))
    {
        return Err((
            "rust.rustdoc.crate_name_mismatch",
            format!(
                "rustdoc root crate {root_name:?} does not match requested modules {requested_crates:?}"
            ),
        ));
    }
    Ok(root)
}

#[allow(clippy::too_many_arguments)]
fn produce_document(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    artifact_sha256: &str,
    document: &RustdocCrate,
    cancellation: Option<&CancellationToken>,
    expected_crate: Option<&str>,
    source_relative_path: Option<&str>,
    links: &mut SourceSetLinks,
) -> ArtifactProduction {
    let decode_veto_start = links.incomplete_callable_owner_refs.len();
    let mut diagnostics = BoundedProducerDiagnostics::new(limits);
    let root = match validated_document_root(request, document, expected_crate) {
        Ok(root) => root,
        Err((code, message)) => {
            diagnostics.error(code, None, message);
            return finish(
                request,
                artifact_sha256,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                diagnostics,
            );
        }
    };
    if document.index.len() > limits.max_records {
        diagnostics.error(
            "limit.input_items",
            None,
            format!(
                "rustdoc item index contains {} items, exceeding the {} item processing limit",
                document.index.len(),
                limits.max_records
            ),
        );
        return finish(
            request,
            artifact_sha256,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            diagnostics,
        );
    }

    let mut ordered_items = document.index.values().collect::<Vec<_>>();
    ordered_items.sort_by_key(|item| item.id);
    let Some(parents) = parent_index(&ordered_items, cancellation) else {
        diagnostics.error(
            "artifact.cancelled",
            None,
            "rustdoc artifact production was cancelled",
        );
        return finish(
            request,
            artifact_sha256,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            diagnostics,
        );
    };
    if links
        .rust_stability_graph
        .add_document(
            document,
            source_relative_path,
            &ordered_items,
            &parents,
            source_relative_path.and_then(|path| links.proven_sysroot_ids.get(path)),
            cancellation,
        )
        .is_err()
    {
        return cancelled_stability_production(limits);
    }
    let mut names = match item_names(document, root, cancellation) {
        Ok(names) => names,
        Err(NameIndexError::Cancelled) => {
            diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            return finish(
                request,
                artifact_sha256,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                diagnostics,
            );
        }
        Err(NameIndexError::Limit) => {
            diagnostics.error(
                "limit.derived_names",
                None,
                format!(
                    "rustdoc declaration names exceed the {} byte per-name or {} byte aggregate limit",
                    MAX_MODEL_NAME_BYTES, MAX_TOTAL_MODEL_NAME_BYTES
                ),
            );
            return finish(
                request,
                artifact_sha256,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                diagnostics,
            );
        }
    };
    for item in &ordered_items {
        if let ItemEnum::Primitive(primitive) = &item.inner {
            let name = format!("core.primitive.{}", primitive.name);
            names.insert(item.id, name.clone());
            // Rustdoc also lists here every impl whose trait arguments mention
            // the primitive, such as `From<[T; N]> for Vec<T>` under `array`.
            // Only an impl whose self type is this primitive belongs to it.
            for implementation in &primitive.impls {
                if document
                    .index
                    .get(implementation)
                    .and_then(|item| match &item.inner {
                        ItemEnum::Impl(implementation) => {
                            rustdoc_self_primitive(&implementation.for_)
                        }
                        _ => None,
                    })
                    == Some(primitive.name.as_str())
                {
                    names.insert(*implementation, name.clone());
                }
            }
        }
    }
    let Some(visible) = visible_items(document, &ordered_items, &parents, cancellation) else {
        diagnostics.error(
            "artifact.cancelled",
            None,
            "rustdoc artifact production was cancelled",
        );
        return finish(
            request,
            artifact_sha256,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            diagnostics,
        );
    };

    // A public function, constant, static or macro can be defined in a private
    // module and reach the public API only through a re-export (`std::io::stdin`
    // is defined in the private `std::io::stdio`). The member keeps its
    // defining-module identity, so that module must be an emitted declaration
    // for the member to have an owner; the re-export then adds the public alias.
    let defining_modules =
        reexported_member_modules(&ordered_items, root, &parents, document, &visible, &names);

    let mut type_ids = HashMap::default();
    for item in &ordered_items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            return finish(
                request,
                artifact_sha256,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                diagnostics,
            );
        }
        if item.crate_id == root.crate_id
            && (visible.contains(&item.id) || defining_modules.contains(&item.id))
            && is_type_item(&item.inner)
        {
            let Some(name) = names.get(&item.id) else {
                diagnostics.warning(
                    "rust.rustdoc.missing_item_path",
                    Some(format!("item.{}", item.id.0)),
                    "externally visible type has no stable rustdoc path",
                );
                continue;
            };
            type_ids.insert(
                item.id,
                if matches!(item.inner, ItemEnum::Primitive(_)) {
                    name.clone()
                } else {
                    type_declaration_id(TypeIdentity {
                        ecosystem: "cargo",
                        name,
                    })
                },
            );
        }
    }

    let mut types = Vec::new();
    let mut members = Vec::new();
    let mut relations = RelationCollector::new(limits.max_records);
    let mut type_position = HashMap::default();
    let type_id_by_name = names
        .iter()
        .filter_map(|(item, name)| type_ids.get(item).map(|id| (name.clone(), id.clone())))
        .collect::<RandomHashMap<_, _>>();
    let type_item_by_name = names
        .iter()
        .filter(|(item, _)| type_ids.contains_key(item))
        .map(|(item, name)| (name.clone(), *item))
        .collect::<RandomHashMap<_, _>>();

    // This is a structured join inside a proven crate, not the global
    // spelling lookup removed by #12073. Only verified referring documents
    // can obtain IDs, and target IDs must survive final production limits.
    if let Some(proven) = source_relative_path.and_then(|path| links.proven_sysroot_ids.get(path)) {
        for (id, declared) in proven {
            type_ids
                .entry(*id)
                .or_insert_with(|| declared.declaration_id.clone());
        }
    }

    for item in &ordered_items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            break;
        }
        if item.crate_id != root.crate_id
            || !(visible.contains(&item.id) || defining_modules.contains(&item.id))
            || !is_type_item(&item.inner)
        {
            continue;
        }
        if types.len().saturating_add(members.len()) >= limits.max_records {
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    limits.max_records
                ),
            );
            break;
        }
        let (Some(name), Some(id)) = (names.get(&item.id), type_ids.get(&item.id)) else {
            continue;
        };
        let (type_kind, generics, hierarchy) =
            type_shape(item, document, &type_ids, limits, &mut diagnostics);
        let parameter_inventory = type_fact_parameter_inventory(item, generics);
        let Some(mut declaration_bounds) = declaration_parameter_bounds(
            generics,
            document,
            &type_ids,
            limits,
            &mut diagnostics,
            cancellation,
        ) else {
            diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            break;
        };
        // Rust does not enforce bounds written on an ordinary type alias
        // (`type A<T: Clone> = Vec<T>` admits `A<NonClone>`), so they are not
        // facts about the aliased type; leave every alias parameter unknown.
        if type_kind == TypeKind::TypeAlias {
            for entry in &mut declaration_bounds {
                entry.bounds = None;
            }
        }
        let impl_ids: &[Id] = match &item.inner {
            ItemEnum::Struct(ty) => &ty.impls,
            ItemEnum::Union(ty) => &ty.impls,
            ItemEnum::Enum(ty) => &ty.impls,
            ItemEnum::Trait(ty) => &ty.implementations,
            ItemEnum::Primitive(ty) => &ty.impls,
            _ => &[],
        };
        if impl_ids.iter().any(|id| {
            !matches!(
                document.index.get(id).map(|item| &item.inner),
                Some(ItemEnum::Impl(_))
            )
        }) {
            if type_kind == TypeKind::Trait {
                links.incomplete_generic_traits.insert(name.clone());
            } else {
                links.incomplete_implementation_owners.insert(name.clone());
            }
        }
        if matches!(&item.inner, ItemEnum::Trait(ty) if ty.is_auto) || name == "core.marker.Sized" {
            links.auto_traits.insert(name.clone());
        }
        type_position.insert(item.id, types.len());
        types.push(TypeFact {
            type_parameter_kinds: parameter_inventory.iter().map(|(_, kind)| *kind).collect(),
            alias_target: if let ItemEnum::TypeAlias(alias) = &item.inner {
                exact_alias_target(
                    &alias.type_,
                    &generic_names(&alias.generics),
                    &type_ids,
                    limits,
                    0,
                )
            } else {
                None
            },
            tuple_fields: None,
            implemented_traits_complete: false,
            generic_trait_impls_complete: false,
            jvm_inventory: None,
            jvm_hierarchy_only: None,
            type_parameter_defaults: generic_parameters(generics)
                .map(|param| match &param.kind {
                    rustdoc_types::GenericParamDefKind::Type { default, .. } => {
                        default.as_ref().map(|ty| GenericParameterDefault::Type {
                            r#type: contract_type_ref(
                                ty,
                                document,
                                &type_ids,
                                limits,
                                &mut diagnostics,
                                0,
                            ),
                        })
                    }
                    rustdoc_types::GenericParamDefKind::Const { default, .. } => default
                        .as_ref()
                        .map(|value| GenericParameterDefault::Const {
                            value: value.clone(),
                        }),
                    _ => None,
                })
                .collect(),
            implemented_traits: Vec::new(),
            generic_trait_impls: Vec::new(),
            runtime_bases: None,
            ambient_use: None,
            id: id.clone(),
            name: name.clone(),
            type_kind,
            visibility: semantic_visibility(&item.visibility),
            is_abstract: matches!(item.inner, ItemEnum::Trait(_)),
            is_final: None,
            is_sealed: false,
            callable_surface_complete: false,
            has_explicit_type_terms: false,
            type_parameters: parameter_inventory
                .iter()
                .map(|(name, _)| name.clone())
                .collect(),
            type_parameter_constraints: Vec::new(),
            enclosing_type_parameters: Vec::new(),
            declaration_type_parameter_bounds: Some(declaration_bounds),
            underlying_type: None,
            value_semantics: None,
            embedded_types: Vec::new(),
            hierarchy,
            aliases: if let ItemEnum::Primitive(primitive) = &item.inner {
                vec![format!("std.primitive.{}", primitive.name)]
            } else {
                Vec::new()
            },
            extension_surfaces: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: Locator::artifact(source_relative_path.unwrap_or(ARTIFACT_LOCATOR_PATH), name),
        });
        let stability_node = links
            .rust_stability_graph
            .item(source_relative_path, item.id);
        links
            .rust_stability_graph
            .declarations
            .entry(id.clone())
            .or_default()
            .push(stability_node);
        push_generic_relations(id, generics, document, &type_ids, &mut relations);
        if let ItemEnum::TypeAlias(alias) = &item.inner {
            push_type_relations(id, &alias.type_, document, &type_ids, &mut relations);
        }
        if let ItemEnum::AssocType {
            type_: Some(default),
            ..
        } = &item.inner
        {
            push_type_relations(id, default, document, &type_ids, &mut relations);
        }
    }

    let projection = RustdocProjectionIndex {
        source: source_relative_path,
        document,
        visible: &visible,
        parents: &parents,
        names: &names,
        type_ids: &type_ids,
        type_position: &type_position,
        type_item_by_name: &type_item_by_name,
    };
    let mut hierarchy_seen = types
        .iter()
        .map(|fact| fact.hierarchy.iter().cloned().collect::<RandomHashSet<_>>())
        .collect::<Vec<_>>();
    apply_impl_hierarchy(
        &ordered_items,
        &projection,
        &mut types,
        limits,
        &mut diagnostics,
        cancellation,
        &mut hierarchy_seen,
        links,
    );

    let mut member_position = HashMap::default();
    let mut impl_identities: HashMap<Id, Option<String>> = HashMap::default();
    let mut inherent_member_entries = Vec::new();
    for item in &ordered_items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            break;
        }
        if item.crate_id != root.crate_id
            || !visible.contains(&item.id)
            || is_type_item(&item.inner)
        {
            continue;
        }
        if parents.get(&item.id).and_then(|parent| document.index.get(parent)).is_some_and(|parent| matches!(&parent.inner, ItemEnum::Impl(implementation) if implementation.is_negative)) {
            continue;
        }
        let Some(mut member_kind) = member_kind(&item.inner) else {
            continue;
        };
        if types.len().saturating_add(members.len()) >= limits.max_records {
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    limits.max_records
                ),
            );
            break;
        }
        let Some(owner_name) = owner_name(item.id, &parents, document, &names) else {
            diagnostics.warning(
                "rust.rustdoc.missing_member_owner",
                Some(format!("item.{}", item.id.0)),
                "externally visible member has no representable declaration owner",
            );
            continue;
        };
        if member_kind == MemberKind::Function
            && parents
                .get(&item.id)
                .and_then(|parent| document.index.get(parent))
                .is_some_and(|parent| !matches!(parent.inner, ItemEnum::Module(_)))
        {
            member_kind = MemberKind::Method;
        }
        let external_extension = source_relative_path.is_some()
            && parents
                .get(&item.id)
                .and_then(|parent| document.index.get(parent))
                .is_some_and(|parent| matches!(&parent.inner, ItemEnum::Impl(_)));
        let owner_item_id = if let Some(id) = type_id_by_name.get(&owner_name) {
            id.clone()
        } else if external_extension {
            // Resolve external impl owners only after all documents are joined.
            // The member keeps the identity and locator of its impl document.
            if owner_name.starts_with("core.primitive.") {
                owner_name.clone()
            } else {
                type_declaration_id(TypeIdentity {
                    ecosystem: "cargo",
                    name: &owner_name,
                })
            }
        } else {
            diagnostics.warning(
                "rust.rustdoc.missing_member_owner",
                Some(format!("item.{}", item.id.0)),
                format!("member owner {owner_name} is not an emitted declaration"),
            );
            continue;
        };
        let Some(name) = item.name.as_deref() else {
            continue;
        };
        let has_receiver = matches!(&item.inner, ItemEnum::Function(function)
        if function.sig.inputs.iter().any(|(name, _)| {
            name == "self" || name.ends_with(" self")
        }));
        let diagnostics_before = diagnostics.total();
        let implementation = parents
            .get(&item.id)
            .and_then(|parent| document.index.get(parent))
            .and_then(|parent| match &parent.inner {
                ItemEnum::Impl(implementation) => Some(implementation),
                _ => None,
            });
        let external_owner = !type_id_by_name.contains_key(&owner_name);
        let owner_parameters = links
            .owner_parameters
            .get(&owner_name)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let canonical_owner = match implementation.map(|implementation| &implementation.for_) {
            Some(Type::ResolvedPath(path)) if external_owner => {
                Some((path.id, owner_item_id.as_str()))
            }
            _ => None,
        };
        let owner_type_parameters = type_item_by_name
            .get(&owner_name)
            .and_then(|owner| type_position.get(owner))
            .map(|position| types[*position].type_parameters.as_slice())
            .unwrap_or(owner_parameters);
        let callable_type_parameters = match &item.inner {
            ItemEnum::Function(function) => generic_names(&function.generics),
            _ => Vec::new(),
        };
        let in_trait = parents
            .get(&item.id)
            .and_then(|parent| document.index.get(parent))
            .is_some_and(|parent| matches!(parent.inner, ItemEnum::Trait(_)));
        let (binders, repeated) = implementation
            .map(|implementation| {
                impl_owner_binders(implementation, &owner_name, owner_type_parameters, document)
            })
            .unwrap_or_default();
        let mut scope = GenericScope::signature();
        if let Some(implementation) = implementation {
            let impl_parameters = generic_names(&implementation.generics);
            // The owner's spelling must not capture a method generic. An inherent
            // member also records its impl's own binders
            // (`inherent_impl_self_arguments`), and call-argument inference reads
            // the signature against them, so there it must not capture those.
            let (captured, transported): (Vec<_>, Vec<_>) =
                binders.iter().copied().partition(|(binder, parameter)| {
                    callable_type_parameters
                        .iter()
                        .any(|name| name == parameter)
                        || (implementation.trait_.is_none()
                            && binder != parameter
                            && impl_parameters.iter().any(|name| name == parameter))
                });
            for (binder, parameter) in transported {
                scope.bind(
                    binder,
                    TypeRef::TypeParameter {
                        name: parameter.to_owned(),
                    },
                );
            }
            // A refused binder is a typed Unknown in the signature. The callable
            // itself is recorded, so a local owner's families stay complete; an
            // owner joined from another document keeps the stricter veto.
            if external_owner && !repeated.is_empty() {
                diagnostics.warning(
                    "rust.rustdoc.impl_binder_ambiguous",
                    Some(format!("item.{}", item.id.0)),
                    format!("impl binders map to multiple owner parameters: {repeated:?}"),
                );
            }
            if external_owner && !captured.is_empty() {
                diagnostics.warning(
                    "rust.rustdoc.impl_binder_shadowed",
                    Some(format!("item.{}", item.id.0)),
                    "impl binder cannot be transported without capturing another parameter",
                );
            }
        } else {
            scope.declare(owner_type_parameters);
        }
        // `Self` is the implemented type in an impl and stays the trait's own
        // `Self` parameter in a trait declaration.
        if in_trait {
            scope.declare(&["Self".to_owned()]);
        } else if let Some(implementation) = implementation {
            let self_type = RustdocTypeProjection {
                document,
                type_ids: &type_ids,
                canonical_owner,
                scope: &scope,
                limits,
            }
            .project(&implementation.for_, &mut diagnostics, 0);
            scope.bind("Self", self_type);
        }
        scope.declare(&callable_type_parameters);
        let projection = RustdocTypeProjection {
            document,
            type_ids: &type_ids,
            canonical_owner,
            scope: &scope,
            limits,
        };
        let mut signature = member_signature(item, &projection, &mut diagnostics);
        if has_receiver
            && let ItemEnum::Function(function) = &item.inner
            && let Some(signature) = signature.as_mut()
        {
            let mut raw_inputs = function.sig.inputs.iter();
            signature.parameters.retain(|_| {
                raw_inputs
                    .next()
                    .is_some_and(|(name, _)| !(name == "self" || name.ends_with(" self")))
            });
        }
        let is_static = !has_receiver;
        let parameter_types = signature
            .as_ref()
            .map(|signature| {
                signature
                    .parameters
                    .iter()
                    .map(|parameter| parameter.r#type.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let trait_implementation = parents
            .get(&item.id)
            .and_then(|id| document.index.get(id))
            .and_then(|parent| {
                if let ItemEnum::Impl(implementation) = &parent.inner {
                    implementation.trait_.as_ref().map(|_| implementation)
                } else {
                    None
                }
            });
        let implementation_identity = implementation
            .filter(|implementation| {
                implementation.trait_.is_some()
                    || (source_relative_path.is_some()
                        && matches!(implementation.for_, Type::ResolvedPath(_)))
            })
            .map(|implementation| {
                impl_identities
                    .entry(parents[&item.id])
                    .or_insert_with(|| trait_impl_identity(implementation, document))
                    .clone()
            });
        if implementation_identity
            .as_ref()
            .is_some_and(Option::is_none)
        {
            links.declarations_interrupted.interrupt_impl(
                implementation.expect("implementation identity has an impl"),
                document,
            );
            diagnostics.warning(
                "rust.rustdoc.missing_impl_path",
                Some(format!("item.{}", item.id.0)),
                "implementation identity contains a path without a structured summary",
            );
            continue;
        }
        let implementation_identity = implementation_identity.flatten();
        let mut member_id = member_declaration_id(MemberIdentity {
            owner_id: &owner_item_id,
            kind: member_kind,
            is_static,
            parameter_arity: parameter_types.len(),
            name,
            generic_arity: signature
                .as_ref()
                .map_or(0, |signature| signature.type_parameters.len()),
            parameter_types: &parameter_types,
            parameter_variadics: &[],
            extension_receiver: None,
            method_type_parameters: &[],
            type_parameter_bounds: &[],
            return_type: signature
                .as_ref()
                .and_then(|signature| signature.returns.as_ref()),
        });
        if trait_implementation.is_some() {
            member_id.push_str(&format!(
                ".trait.{}",
                implementation_identity
                    .as_ref()
                    .expect("trait impl identity")
            ));
        }
        let is_inherent_impl_member = trait_implementation.is_none() && implementation.is_some();
        let inherent_impl_identity = if is_inherent_impl_member {
            implementation_identity.clone().or_else(|| {
                let implementation = implementation.expect("inherent impl");
                impl_identities
                    .entry(parents[&item.id])
                    .or_insert_with(|| trait_impl_identity(implementation, document))
                    .clone()
            })
        } else {
            None
        };
        let mut impl_presentation = if let (Some(source), Some(implementation), Some(identity)) = (
            source_relative_path,
            implementation,
            implementation_identity,
        ) && matches!(implementation.for_, Type::ResolvedPath(_))
        {
            // Primitive extensions predate this deferral and keep their existing
            // merge behavior. Only newly deferred resolved-path owners fold.
            Some((
                source.to_owned(),
                ImplMemberPresentation {
                    key: ImplMemberKey {
                        owner: owner_item_id.clone(),
                        name: name.to_owned(),
                        kind: member_kind as u8,
                        implementation: identity,
                    },
                    origin: if external_owner {
                        ImplMemberOrigin::NewlyDeferred
                    } else {
                        ImplMemberOrigin::Local
                    },
                },
            ))
        } else {
            None
        };
        if !is_inherent_impl_member && let Some((source, presentation)) = impl_presentation.take() {
            links
                .impl_member_presentations
                .entry(source)
                .or_default()
                .entry(member_id.clone())
                .or_insert(presentation);
        }
        let path = names
            .get(&item.id)
            .cloned()
            .unwrap_or_else(|| format!("{owner_name}.{name}"));
        if !is_inherent_impl_member {
            if let Some(signature) = signature.as_ref() {
                for parameter in &signature.parameters {
                    push_type_ref_relations(&member_id, &parameter.r#type, &mut relations);
                }
                if let Some(returns) = &signature.returns {
                    push_type_ref_relations(&member_id, returns, &mut relations);
                }
            }
            if let ItemEnum::Function(function) = &item.inner {
                push_generic_relations(
                    &member_id,
                    &function.generics,
                    document,
                    &type_ids,
                    &mut relations,
                );
            }
        }
        let is_callable_impl_member = member_kind == MemberKind::Method
            && parents
                .get(&item.id)
                .and_then(|id| document.index.get(id))
                .is_some_and(|parent| {
                    matches!(
                        &parent.inner,
                        ItemEnum::Impl(implementation)
                            if implementation.blanket_impl.is_none() && !implementation.is_negative
                    )
                });
        if !is_inherent_impl_member && is_callable_impl_member {
            links.callable_impl_members.insert(member_id.clone());
        }
        let module_function = member_kind == MemberKind::Function
            && parents
                .get(&item.id)
                .and_then(|id| document.index.get(id))
                .is_some_and(|parent| matches!(parent.inner, ItemEnum::Module(_)));
        if module_function {
            links.callable_module_members.insert(member_id.clone());
        }
        let mut pending_external_diag =
            if external_extension && !type_id_by_name.contains_key(&owner_name) {
                Some(ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Warning,
                    source_entry: None,
                    code: "rust.rustdoc.missing_member_owner".into(),
                    location: Some(format!("item.{}", item.id.0)),
                    declaration: Some(owner_name.clone()),
                    message: format!("member owner {owner_name} is not an emitted declaration"),
                })
            } else {
                None
            };
        if !is_inherent_impl_member && let Some(diag) = pending_external_diag.take() {
            links
                .pending_external_members
                .push((member_id.clone(), diag));
        }
        let owner_item_ref = type_item_by_name
            .get(&owner_name)
            .and_then(|owner| document.index.get(owner));
        let owner_type_fact_ref = type_item_by_name
            .get(&owner_name)
            .and_then(|owner| type_position.get(owner))
            .map(|position| &types[*position]);
        let inherent_header = extract_inherent_impl_header(
            member_kind,
            trait_implementation,
            implementation,
            &owner_name,
            owner_item_ref,
            owner_type_fact_ref,
            owner_parameters,
            document,
            &type_ids,
            &type_id_by_name,
            limits,
        );
        if inherent_header.unrepresentable_zero_param_conditions {
            links
                .incomplete_owner_callable_names
                .entry(owner_name.clone())
                .or_default()
                .insert(name.to_owned());
        }
        member_position.insert(item.id, members.len());
        members.push(MemberFact {
            target_independent: None,
            inherent_impl_self_arguments: inherent_header.self_arguments,
            inherent_impl_bounds: inherent_header.bounds,
            implemented_trait: trait_implementation.map(|implementation| {
                let mut fact = ImplementedTraitFact {
                    rust_stability: None,
                    is_negative: false,
                    type_parameters: Vec::new(),
                    self_pattern: None,
                    bounds: Vec::new(),
                    trait_type: contract_type_ref(
                        &Type::ResolvedPath(
                            implementation.trait_.as_ref().expect("trait impl").clone(),
                        ),
                        document,
                        &type_ids,
                        limits,
                        &mut diagnostics,
                        0,
                    ),
                    associated_types: Vec::new(),
                };
                bind_concrete_implementation(&mut fact, &binders);
                fact.trait_type
            }),
            self_form: if let ItemEnum::Function(function) = &item.inner {
                function
                    .sig
                    .inputs
                    .first()
                    .filter(|(name, _)| name == "self")
                    .and_then(|(_, ty)| match ty {
                        Type::Generic(name) if name == "Self" => Some(RustSelfForm::Value),
                        Type::BorrowedRef {
                            is_mutable, type_, ..
                        } if matches!(type_.as_ref(), Type::Generic(name) if name == "Self") => {
                            Some(if *is_mutable {
                                RustSelfForm::Mutable
                            } else {
                                RustSelfForm::Shared
                            })
                        }
                        _ => self_pattern(ty, document, &type_ids, limits, &mut diagnostics, 0)
                            .map(|pattern| RustSelfForm::Other { pattern }),
                    })
            } else {
                None
            },
            non_overridable: None,
            ambient_use: None,
            value_type: None,
            proxied_type: None,
            id: member_id.clone(),
            owner: owner_item_id,
            name: name.to_owned(),
            member_kind,
            visibility: semantic_visibility(&item.visibility),
            is_static,
            is_abstract: matches!(&item.inner, ItemEnum::Function(function) if !function.has_body),
            is_virtual: false,
            implicit_operation: None,
            explicit_operation: None,
            callable_family_complete: false,
            exact_return_classes: Vec::new(),
            signature,
            receiver: has_receiver.then_some(ReceiverFact { pointer: false }),
            extension_receiver: None,
            extension_receiver_constraints: Vec::new(),
            aliases: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: Locator::artifact(
                source_relative_path.unwrap_or(ARTIFACT_LOCATOR_PATH),
                format!("{path}#{member_id}"),
            ),
        });
        let stability_node = links
            .rust_stability_graph
            .item(source_relative_path, item.id);
        if is_inherent_impl_member {
            inherent_member_entries.push((
                members.len() - 1,
                item.id,
                inherent_impl_identity,
                stability_node,
                is_callable_impl_member,
                pending_external_diag,
                impl_presentation,
            ));
        } else {
            links
                .rust_stability_graph
                .declarations
                .entry(member_id.clone())
                .or_default()
                .push(stability_node);
        }
        if diagnostics.total() != diagnostics_before && module_function {
            let declared = members.last().expect("member was just pushed");
            links
                .incomplete_module_functions
                .insert((declared.owner.clone(), declared.name.clone()));
        } else if diagnostics.total() != diagnostics_before {
            links.incomplete_callable_owner_refs.push(TypeRef::Named {
                name: owner_name,
                arguments: Vec::new(),
                nullable: false,
            });
        }
    }

    // Disambiguate inherent impl members only when two or more distinct
    // inherent impls share the same base signature member ID (e.g. disjoint
    // `impl Wrapper<u8> { fn run(&self) }` and `impl Wrapper<u16> { fn run(&self) }`).
    // Non-colliding inherent impls (including defaulted-allocator impls like
    // `impl<T> Vec<T>`) keep their existing base member IDs unchanged.
    let mut inherent_identities_by_base: RandomHashMap<String, RandomHashSet<String>> =
        RandomHashMap::default();
    for (member_index, _, impl_identity, _, _, _, _) in &inherent_member_entries {
        if let Some(identity) = impl_identity {
            inherent_identities_by_base
                .entry(members[*member_index].id.clone())
                .or_default()
                .insert(identity.clone());
        }
    }
    for (
        member_index,
        item_id,
        impl_identity,
        stability_node,
        is_callable_impl_member,
        pending_external_diag,
        impl_presentation,
    ) in inherent_member_entries
    {
        let base_id = members[member_index].id.clone();
        let colliding = inherent_identities_by_base
            .get(&base_id)
            .is_some_and(|identities| identities.len() > 1);
        if colliding && let Some(identity) = impl_identity {
            let new_id = format!("{base_id}.impl.{identity}");
            let member = &mut members[member_index];
            member.id = new_id.clone();
            if let Locator::Artifact { symbol, .. } = &mut member.locator
                && let Some(prefix) = symbol.strip_suffix(&format!("#{base_id}"))
            {
                *symbol = format!("{prefix}#{new_id}");
            }
        }
        let final_id = members[member_index].id.clone();
        if let Some(signature) = members[member_index].signature.as_ref() {
            for parameter in &signature.parameters {
                push_type_ref_relations(&final_id, &parameter.r#type, &mut relations);
            }
            if let Some(returns) = &signature.returns {
                push_type_ref_relations(&final_id, returns, &mut relations);
            }
        }
        if let Some(ItemEnum::Function(function)) =
            document.index.get(&item_id).map(|item| &item.inner)
        {
            push_generic_relations(
                &final_id,
                &function.generics,
                document,
                &type_ids,
                &mut relations,
            );
        }
        if is_callable_impl_member {
            links.callable_impl_members.insert(final_id.clone());
        }
        if let Some(diag) = pending_external_diag {
            links
                .pending_external_members
                .push((final_id.clone(), diag));
        }
        if let Some((source, presentation)) = impl_presentation {
            links
                .impl_member_presentations
                .entry(source)
                .or_default()
                .entry(final_id.clone())
                .or_insert(presentation);
        }
        links
            .rust_stability_graph
            .declarations
            .entry(final_id)
            .or_default()
            .push(stability_node);
    }

    let mut type_aliases_seen = types
        .iter()
        .map(|fact| fact.aliases.iter().cloned().collect::<RandomHashSet<_>>())
        .collect::<Vec<_>>();
    let mut member_aliases_seen = members
        .iter()
        .map(|fact| fact.aliases.iter().cloned().collect::<RandomHashSet<_>>())
        .collect::<Vec<_>>();
    apply_reexports(
        &ordered_items,
        &projection,
        cancellation,
        &mut ReexportProjection {
            member_position: &member_position,
            types: &mut types,
            members: &mut members,
            diagnostics: &mut diagnostics,
            type_aliases_seen: &mut type_aliases_seen,
            member_aliases_seen: &mut member_aliases_seen,
        },
    );
    // Retain enumeration gaps independently of bounded diagnostics. A glob
    // can introduce any name; an unavailable explicit export blocks its name.
    // Keep this veto across document joins, which may otherwise discard a
    // same-id alternative before final family certification.
    for item in &ordered_items {
        let ItemEnum::Use(import) = &item.inner else {
            continue;
        };
        if !visible.contains(&item.id) {
            continue;
        }
        let Some(owner) = parents
            .get(&item.id)
            .and_then(|parent| names.get(parent))
            .and_then(|name| type_id_by_name.get(name))
        else {
            continue;
        };
        if import.is_glob {
            links.incomplete_module_exports.insert(owner.clone());
        } else if import.id.is_none_or(|target| {
            !projection.type_position.contains_key(&target)
                && !member_position.contains_key(&target)
        }) {
            links.pending_module_exports.push((
                (
                    source_relative_path.map(Into::into),
                    format!("item.{}", item.id.0),
                ),
                (owner.clone(), import.name.clone()),
            ));
        }
    }
    types.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
    members.sort_by(|left, right| {
        left.owner
            .cmp(&right.owner)
            .then(left.name.cmp(&right.name))
            .then(left.id.cmp(&right.id))
    });
    let remaining_records = limits
        .max_records
        .saturating_sub(types.len().saturating_add(members.len()));
    let (relations, relations_limited) = relations.finish(remaining_records);
    if relations_limited {
        diagnostics.warning(
            "limit.records",
            None,
            format!(
                "producer stopped after {} total records",
                limits.max_records
            ),
        );
    }
    if relations_limited
        || types.len().saturating_add(members.len()) >= limits.max_records
        || cancellation.is_some_and(CancellationToken::is_cancelled)
    {
        links.declarations_interrupted = DeclarationInterruptions::Global;
    }
    // Resolve local decode vetoes in the document that reported them. External
    // references remain pending until the joined source set supplies the owner.
    for owner in &mut links.incomplete_callable_owner_refs[decode_veto_start..] {
        if let TypeRef::Named { name, .. } = owner
            && let Some(id) = type_id_by_name.get(name)
        {
            *owner = TypeRef::Declared {
                id: id.clone(),
                arguments: Vec::new(),
                nullable: false,
            };
        }
    }
    certify_callable_families(&types, &mut members, links, &RandomHashSet::default());
    finish(
        request,
        artifact_sha256,
        types,
        members,
        relations,
        diagnostics,
    )
}

/// Private modules that directly define a visible non-type item.
///
/// Rustdoc marks such an item visible only through a public `use` of it, so
/// its parent module is not itself public API. Returning those parents lets
/// the producer declare them as owners without making their other children
/// visible or treating their own `use` items as exports.
fn reexported_member_modules(
    items: &[&Item],
    root: &Item,
    parents: &HashMap<Id, Id>,
    document: &RustdocCrate,
    visible: &HashSet<Id>,
    names: &HashMap<Id, String>,
) -> HashSet<Id> {
    let mut modules = HashSet::default();
    for item in items {
        if item.crate_id != root.crate_id
            || !visible.contains(&item.id)
            || is_type_item(&item.inner)
            || member_kind(&item.inner).is_none()
        {
            continue;
        }
        let Some(parent) = parents.get(&item.id) else {
            continue;
        };
        if !visible.contains(parent)
            && names.contains_key(parent)
            && document
                .index
                .get(parent)
                .is_some_and(|item| matches!(item.inner, ItemEnum::Module(_)))
        {
            modules.insert(*parent);
        }
    }
    modules
}

fn parent_index(
    items: &[&Item],
    cancellation: Option<&CancellationToken>,
) -> Option<HashMap<Id, Id>> {
    let mut parents = HashMap::default();
    for item in items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        for child in child_ids(&item.inner) {
            parents.entry(child).or_insert(item.id);
        }
    }
    Some(parents)
}

#[derive(Debug, Clone, Copy)]
enum NameIndexError {
    Cancelled,
    Limit,
}

fn item_names(
    document: &RustdocCrate,
    root: &Item,
    cancellation: Option<&CancellationToken>,
) -> Result<HashMap<Id, String>, NameIndexError> {
    let mut names = HashMap::default();
    let mut total_name_bytes = 0_usize;
    for (id, summary) in &document.paths {
        let name_bytes = summary
            .path
            .iter()
            .map(String::len)
            .sum::<usize>()
            .saturating_add(summary.path.len().saturating_sub(1));
        if name_bytes > MAX_MODEL_NAME_BYTES
            || total_name_bytes.saturating_add(name_bytes) > MAX_TOTAL_MODEL_NAME_BYTES
        {
            return Err(NameIndexError::Limit);
        }
        let name = summary.path.join(".");
        total_name_bytes = total_name_bytes.saturating_add(name.len());
        names.insert(*id, name);
    }
    if !names.contains_key(&root.id) {
        let root_name = root
            .name
            .clone()
            .unwrap_or_else(|| "crate".to_owned())
            .replace('-', "_");
        insert_bounded_name(&mut names, root.id, root_name, &mut total_name_bytes)?;
    }

    let mut stack = vec![root.id];
    let mut visited = HashSet::default();
    while let Some(parent_id) = stack.pop() {
        if !visited.insert(parent_id) {
            continue;
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(NameIndexError::Cancelled);
        }
        let Some(parent) = document.index.get(&parent_id) else {
            continue;
        };
        let parent_name = names.get(&parent_id).cloned();
        for child_id in child_ids(&parent.inner) {
            if !names.contains_key(&child_id)
                && let Some(child) = document.index.get(&child_id)
            {
                let derived = match &child.inner {
                    ItemEnum::Impl(implementation) => {
                        resolved_type_name(&implementation.for_, document)
                    }
                    _ => parent_name
                        .as_ref()
                        .zip(child.name.as_ref())
                        .map(|(parent, name)| bounded_child_name(parent, name))
                        .transpose()?,
                };
                if let Some(name) = derived {
                    insert_bounded_name(&mut names, child_id, name, &mut total_name_bytes)?;
                }
            }
            stack.push(child_id);
        }
    }
    Ok(names)
}

fn bounded_child_name(parent: &str, child: &str) -> Result<String, NameIndexError> {
    let length = parent.len().saturating_add(1).saturating_add(child.len());
    if length > MAX_MODEL_NAME_BYTES {
        return Err(NameIndexError::Limit);
    }
    Ok(format!("{parent}.{child}"))
}

fn insert_bounded_name(
    names: &mut HashMap<Id, String>,
    id: Id,
    name: String,
    total_name_bytes: &mut usize,
) -> Result<(), NameIndexError> {
    if name.len() > MAX_MODEL_NAME_BYTES
        || total_name_bytes.saturating_add(name.len()) > MAX_TOTAL_MODEL_NAME_BYTES
    {
        return Err(NameIndexError::Limit);
    }
    *total_name_bytes = total_name_bytes.saturating_add(name.len());
    names.insert(id, name);
    Ok(())
}

fn public_structural_child(parent: &Item, child: &Item) -> bool {
    matches!(child.visibility, RustVisibility::Public)
        || matches!(parent.inner, ItemEnum::Trait(_) | ItemEnum::Enum(_))
        || matches!(&parent.inner, ItemEnum::Impl(implementation) if implementation.trait_.is_some())
        || matches!(child.inner, ItemEnum::Impl(_))
}

fn visible_items(
    document: &RustdocCrate,
    items: &[&Item],
    parents: &HashMap<Id, Id>,
    cancellation: Option<&CancellationToken>,
) -> Option<HashSet<Id>> {
    let mut visible = HashSet::default();
    let mut queue = VecDeque::from([document.root]);
    while let Some(id) = queue.pop_front() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if !visible.insert(id) {
            continue;
        }
        let Some(item) = document.index.get(&id) else {
            continue;
        };
        for child in child_ids(&item.inner) {
            let Some(child_item) = document.index.get(&child) else {
                continue;
            };
            if public_structural_child(item, child_item) {
                queue.push_back(child);
            }
            if let ItemEnum::Use(import) = &child_item.inner
                && matches!(child_item.visibility, RustVisibility::Public)
                && let Some(target) = import.id
            {
                queue.push_back(target);
            }
        }
    }
    for item in items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if item.crate_id == document.index[&document.root].crate_id
            && matches!(item.visibility, RustVisibility::Public)
            && parents.get(&item.id).is_none()
            && document.paths.contains_key(&item.id)
        {
            visible.insert(item.id);
        }
    }
    Some(visible)
}

fn restrict_stability(left: RustStability, right: RustStability) -> RustStability {
    match (left, right) {
        (RustStability::Uncertified, _) | (_, RustStability::Uncertified) => {
            RustStability::Uncertified
        }
        (RustStability::Unstable { features: mut a }, RustStability::Unstable { features: b }) => {
            a.extend(b);
            a.sort();
            a.dedup();
            RustStability::unstable(a)
        }
        (u @ RustStability::Unstable { .. }, _) | (_, u @ RustStability::Unstable { .. }) => u,
        (RustStability::Stable { since: a }, RustStability::Stable { since: b }) => {
            RustStability::Stable { since: a.max(b) }
        }
    }
}

/// Prefer a usable route; a later or unstable alias cannot weaken another route.
fn alternative_stability(left: RustStability, right: RustStability) -> RustStability {
    match (left, right) {
        (RustStability::Stable { since: a }, RustStability::Stable { since: b }) => {
            RustStability::Stable { since: a.min(b) }
        }
        (stable @ RustStability::Stable { .. }, _) | (_, stable @ RustStability::Stable { .. }) => {
            stable
        }
        (RustStability::Uncertified, _) | (_, RustStability::Uncertified) => {
            RustStability::Uncertified
        }
        (RustStability::Unstable { features: a }, RustStability::Unstable { features: b }) => {
            let chosen = if (a.len(), &a) <= (b.len(), &b) { a } else { b };
            RustStability::unstable(chosen)
        }
    }
}

enum StabilityReference {
    Item(usize),
    Proven {
        source: String,
        item: Id,
        member: Option<String>,
    },
    Missing,
}

struct StabilityNode {
    source: usize,
    identity: StabilityReference,
    local: RustStability,
    root: bool,
    routes: Vec<StabilityReference>,
    constraints: Vec<StabilityReference>,
}

/// This graph lives for one artifact/source-set production query. Foreign
/// references retain exact source/item coordinates from verified sysroot proofs.
#[derive(Default)]
struct RustStabilityGraph {
    nodes: Vec<StabilityNode>,
    documents: RandomHashMap<String, StabilityDocument>,
    uses: Vec<(StabilityReference, usize)>,
    declarations: RandomHashMap<String, Vec<usize>>,
    // Exact structured fact/pattern keys keep delayed assignment private to this query.
    implementations: RandomHashMap<(RustSelfPattern, ImplementedTraitFact), String>,
}

struct StabilityDocument {
    items: HashMap<Id, usize>,
    trait_members: HashMap<Id, RandomHashMap<String, Option<usize>>>,
}

fn item_stability(item: &Item) -> RustStability {
    match item.stability.as_deref() {
        Some(rustdoc_types::Stability {
            feature,
            level: rustdoc_types::StabilityLevel::Unstable,
        }) => RustStability::unstable(vec![feature.clone()]),
        Some(rustdoc_types::Stability {
            level: rustdoc_types::StabilityLevel::Stable { since: Some(since) },
            ..
        }) => semver::Version::parse(since)
            .ok()
            .filter(|version| version.pre.is_empty() && version.build.is_empty())
            .map_or(RustStability::Uncertified, |version| {
                RustStability::Stable {
                    since: GuardVersion::of(&version),
                }
            }),
        _ => RustStability::Uncertified,
    }
}

impl RustStabilityGraph {
    fn generic_implementation_key(fact: &GenericTraitImplFact) -> ImplementedTraitFact {
        let mut key = fact.implementation.clone();
        key.type_parameters = fact.type_parameters.clone();
        key.self_pattern = Some(fact.self_pattern.clone());
        key.bounds = fact.bounds.clone();
        key
    }

    fn assign_generic_implementation(
        &self,
        fact: &mut GenericTraitImplFact,
        certificates: &RandomHashMap<&str, RustStability>,
    ) {
        let mut key = Self::generic_implementation_key(fact);
        self.assign_implementation(&fact.self_pattern, &mut key, certificates);
        fact.implementation.rust_stability = key.rust_stability;
    }

    fn record_implementation(
        &mut self,
        source: Option<&str>,
        item: Id,
        pattern: &RustSelfPattern,
        fact: &ImplementedTraitFact,
    ) {
        let node = self.item(source, item);
        let next = self.implementations.len();
        let id = self
            .implementations
            .entry((pattern.clone(), fact.clone()))
            .or_insert_with(|| format!("rustdoc-impl-certificate:{next}"));
        self.declarations.entry(id.clone()).or_default().push(node);
    }

    fn assign_implementation(
        &self,
        pattern: &RustSelfPattern,
        fact: &mut ImplementedTraitFact,
        certificates: &RandomHashMap<&str, RustStability>,
    ) {
        let mut key = (pattern.clone(), fact.clone());
        key.1.rust_stability = None;
        fact.rust_stability = Some(
            self.implementations
                .get(&key)
                .and_then(|id| {
                    let nodes = &self.declarations[id];
                    if nodes.len() > 1 {
                        // Projection can erase distinct impls. Alternatives must
                        // not let one impl's stability vouch for another.
                        let identity = self.resolve(&self.nodes[nodes[0]].identity);
                        if identity.is_none()
                            || nodes
                                .iter()
                                .any(|node| self.resolve(&self.nodes[*node].identity) != identity)
                        {
                            return None;
                        }
                    }
                    certificates.get(id.as_str())
                })
                .cloned()
                .unwrap_or(RustStability::Uncertified),
        );
    }

    fn add_document(
        &mut self,
        document: &RustdocCrate,
        source: Option<&str>,
        items: &[&Item],
        parents: &HashMap<Id, Id>,
        proven: Option<&HashMap<Id, ProvenRustdocItem>>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), ()> {
        let source_index = self.documents.len();
        let mut trait_members: HashMap<Id, RandomHashMap<String, Option<usize>>> =
            HashMap::default();
        let mut ids = HashMap::default();
        for (offset, item) in items.iter().enumerate() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            ids.insert(item.id, self.nodes.len() + offset);
        }
        let foreign_reference = |id: Id| {
            proven.and_then(|proven| proven.get(&id)).map_or(
                StabilityReference::Missing,
                |target| StabilityReference::Proven {
                    source: target.source_path.clone(),
                    item: target.item_id,
                    member: None,
                },
            )
        };
        let root_crate_id = document.index[&document.root].crate_id;
        let reference = |id: Id| {
            // Inlined foreign items are presentations, not defining-document
            // authority. Their IDs require the same verified correspondence as
            // foreign references absent from this document's index.
            if document
                .index
                .get(&id)
                .is_some_and(|item| item.crate_id == root_crate_id)
            {
                ids.get(&id).map_or(StabilityReference::Missing, |index| {
                    StabilityReference::Item(*index)
                })
            } else {
                foreign_reference(id)
            }
        };
        for item in items {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            let index = ids[&item.id];
            let parent = parents.get(&item.id).and_then(|id| document.index.get(id));
            let mut routes = Vec::new();
            if let Some(parent) = parent
                && public_structural_child(parent, item)
            {
                routes.push(reference(parent.id));
            }
            // Only an unannotated inherent impl adds no gate of its own.
            // A trait impl may have been added after both its trait and Self type.
            let optional_impl = matches!(&item.inner, ItemEnum::Impl(i) if i.trait_.is_none())
                && item.stability.is_none();
            let mut local = if optional_impl {
                RustStability::Stable {
                    since: GuardVersion::new(0, 0, 0),
                }
            } else {
                item_stability(item)
            };
            let mut constraints = Vec::new();
            if let ItemEnum::Impl(implementation) = &item.inner {
                if let Some(trait_) = &implementation.trait_ {
                    constraints.push(reference(trait_.id));
                }
                let mut self_type = &implementation.for_;
                while let Type::BorrowedRef { type_, .. } = self_type {
                    self_type = type_;
                }
                match self_type {
                    Type::ResolvedPath(path) => constraints.push(reference(path.id)),
                    Type::Primitive(_) => {
                        if let Some(trait_) = &implementation.trait_
                            && parent.is_some_and(|parent| {
                                matches!(parent.inner, ItemEnum::Primitive(_))
                            })
                        {
                            // The primitive display owner is not a Self-type
                            // constraint; the trait supplies this rooted route.
                            routes.clear();
                            routes.push(reference(trait_.id));
                        }
                    }
                    Type::Generic(name)
                        if implementation.generics.params.iter().any(|parameter| {
                            parameter.name == *name
                                && matches!(
                                    parameter.kind,
                                    rustdoc_types::GenericParamDefKind::Type { .. }
                                )
                        }) => {}
                    _ => local = restrict_stability(local, RustStability::Uncertified),
                }
            }
            if let Some(Item {
                inner: ItemEnum::Impl(implementation),
                ..
            }) = parent
                && let Some(trait_) = &implementation.trait_
            {
                let name = item.name.as_ref();
                if let Some(Item {
                    inner: ItemEnum::Trait(trait_item),
                    crate_id,
                    ..
                }) = document.index.get(&trait_.id)
                    && *crate_id == root_crate_id
                {
                    let matching = trait_item
                        .items
                        .iter()
                        .filter(|id| {
                            document.index.get(id).and_then(|item| item.name.as_ref()) == name
                        })
                        .copied()
                        .collect::<Vec<_>>();
                    if matching.is_empty() {
                        constraints.push(StabilityReference::Missing);
                    }
                    constraints.extend(matching.into_iter().map(reference));
                } else if let Some(name) = name {
                    let member = match foreign_reference(trait_.id) {
                        StabilityReference::Proven { source, item, .. } => {
                            StabilityReference::Proven {
                                source,
                                item,
                                member: Some(name.clone()),
                            }
                        }
                        _ => StabilityReference::Missing,
                    };
                    constraints.push(member);
                } else {
                    constraints.push(StabilityReference::Missing);
                }
            }
            let identity = if item.crate_id != document.index[&document.root].crate_id {
                // A proven foreign definition supplies another route. Foreign
                // constraints also resolve through that defining document.
                let target = foreign_reference(item.id);
                if matches!(target, StabilityReference::Proven { .. }) {
                    self.uses.push((target, index));
                }
                foreign_reference(item.id)
            } else {
                StabilityReference::Item(index)
            };
            if let Some(parent) = parent
                && matches!(parent.inner, ItemEnum::Trait(_))
                && let Some(name) = &item.name
            {
                trait_members
                    .entry(parent.id)
                    .or_default()
                    .entry(name.clone())
                    .and_modify(|member| *member = None)
                    .or_insert(Some(index));
            }
            if let ItemEnum::Use(import) = &item.inner
                && matches!(item.visibility, RustVisibility::Public)
                && let Some(target) = import.id
            {
                self.uses.push((reference(target), index));
            }
            self.nodes.push(StabilityNode {
                source: source_index,
                identity,
                local,
                root: item.id == document.root,
                routes,
                constraints,
            });
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(());
        }
        self.documents.insert(
            source.unwrap_or_default().to_owned(),
            StabilityDocument {
                items: ids,
                trait_members,
            },
        );
        Ok(())
    }

    fn item(&self, source: Option<&str>, id: Id) -> usize {
        self.documents[source.unwrap_or_default()].items[&id]
    }

    fn resolve(&self, reference: &StabilityReference) -> Option<usize> {
        match reference {
            StabilityReference::Item(index) => Some(*index),
            StabilityReference::Proven {
                source,
                item,
                member,
            } => {
                let document = self.documents.get(source)?;
                if let Some(name) = member {
                    document
                        .trait_members
                        .get(item)?
                        .get(name)
                        .copied()
                        .flatten()
                } else {
                    document.items.get(item).copied()
                }
            }
            StabilityReference::Missing => None,
        }
    }

    fn declaration_certificates(
        &self,
        certificates: &[Option<RustStability>],
        cancellation: Option<&CancellationToken>,
    ) -> Result<RandomHashMap<&str, RustStability>, ()> {
        let mut declarations = RandomHashMap::with_capacity(self.declarations.len());
        for (id, nodes) in &self.declarations {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            let first = nodes.first().expect("declaration has graph nodes");
            let identity = self.resolve(&self.nodes[*first].identity);
            let cross_document = nodes
                .iter()
                .any(|node| self.nodes[*node].source != self.nodes[*first].source);
            let certificate = if cross_document
                && (identity.is_none()
                    || nodes
                        .iter()
                        .any(|node| self.resolve(&self.nodes[*node].identity) != identity))
            {
                RustStability::Uncertified
            } else {
                nodes
                    .iter()
                    .map(|index| {
                        certificates[*index]
                            .clone()
                            .unwrap_or(RustStability::Uncertified)
                    })
                    .reduce(alternative_stability)
                    .expect("declaration has graph nodes")
            };
            declarations.insert(id.as_str(), certificate);
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(());
        }
        Ok(declarations)
    }

    fn evaluate(
        &self,
        cancellation: Option<&CancellationToken>,
    ) -> Result<RandomHashMap<&str, RustStability>, ()> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(());
        }
        let mut routes = Vec::with_capacity(self.nodes.len());
        let mut constraints = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            routes.push(
                node.routes
                    .iter()
                    .filter_map(|route| self.resolve(route))
                    .collect::<Vec<_>>(),
            );
            constraints.push(
                node.constraints
                    .iter()
                    .map(|constraint| self.resolve(constraint))
                    .collect::<Vec<_>>(),
            );
        }
        for (target, use_) in &self.uses {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            if let Some(index) = self.resolve(target) {
                routes[index].push(*use_);
            } else {
                // Missing/ambiguous correspondence is a constraint on the
                // referring route, never an alternative for an arbitrary item.
                constraints[*use_].push(None);
            }
        }
        let mut dependents = vec![Vec::new(); self.nodes.len()];
        for index in 0..self.nodes.len() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            for dependency in routes[index]
                .iter()
                .chain(constraints[index].iter().flatten())
            {
                dependents[*dependency].push(index);
            }
        }
        let mut certificates: Vec<Option<RustStability>> = vec![None; self.nodes.len()];
        let mut queue = (0..self.nodes.len()).collect::<VecDeque<_>>();
        let mut queued = vec![true; self.nodes.len()];
        let mut updates = vec![0; self.nodes.len()];
        while let Some(index) = queue.pop_front() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(());
            }
            queued[index] = false;
            let route = if self.nodes[index].root {
                Some(RustStability::Stable {
                    since: GuardVersion::new(0, 0, 0),
                })
            } else {
                routes[index]
                    .iter()
                    .filter_map(|parent| certificates[*parent].clone())
                    .reduce(alternative_stability)
            };
            let mut next =
                route.map(|route| restrict_stability(self.nodes[index].local.clone(), route));
            for constraint in &constraints[index] {
                let value = constraint.map_or(Some(RustStability::Uncertified), |dependency| {
                    certificates[dependency].clone()
                });
                next = next
                    .zip(value)
                    .map(|(left, right)| restrict_stability(left, right));
            }
            if certificates[index] != next {
                updates[index] += 1;
                // No route enumeration: one monotone certificate per node.
                // 1024 improvements allow far more release bounds than std has;
                // pathological cycles/inputs fail closed for this production query.
                if updates[index] > 1024 {
                    certificates.fill(None);
                    return self.declaration_certificates(&certificates, cancellation);
                }
                certificates[index] = next;
                for dependent in &dependents[index] {
                    if !queued[*dependent] {
                        queued[*dependent] = true;
                        queue.push_back(*dependent);
                    }
                }
            }
        }
        self.declaration_certificates(&certificates, cancellation)
    }
}

fn child_ids(inner: &ItemEnum) -> Vec<Id> {
    match inner {
        ItemEnum::Module(module) => module.items.clone(),
        ItemEnum::Struct(structure) => {
            let mut ids = match &structure.kind {
                StructKind::Unit => Vec::new(),
                StructKind::Tuple(fields) => fields.iter().flatten().copied().collect(),
                StructKind::Plain { fields, .. } => fields.clone(),
            };
            ids.extend(structure.impls.iter().copied());
            ids
        }
        ItemEnum::Union(union) => union.fields.iter().chain(&union.impls).copied().collect(),
        ItemEnum::Enum(enumeration) => enumeration
            .variants
            .iter()
            .chain(&enumeration.impls)
            .copied()
            .collect(),
        ItemEnum::Trait(trait_) => trait_
            .items
            .iter()
            .chain(&trait_.implementations)
            .copied()
            .collect(),
        ItemEnum::Impl(implementation) => implementation.items.clone(),
        ItemEnum::Primitive(primitive) => primitive.impls.clone(),
        _ => Vec::new(),
    }
}

fn is_type_item(inner: &ItemEnum) -> bool {
    matches!(
        inner,
        ItemEnum::Module(_)
            | ItemEnum::Struct(_)
            | ItemEnum::Union(_)
            | ItemEnum::Enum(_)
            | ItemEnum::Trait(_)
            | ItemEnum::TraitAlias(_)
            | ItemEnum::TypeAlias(_)
            | ItemEnum::AssocType { .. }
            | ItemEnum::Primitive(_)
    )
}

fn type_shape<'a>(
    item: &'a Item,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> (TypeKind, &'a Generics, Vec<HierarchyFact>) {
    let (kind, generics, bounds) = match &item.inner {
        ItemEnum::Module(_) => (TypeKind::Module, empty_generics(), &[][..]),
        ItemEnum::Primitive(_) => (TypeKind::Struct, empty_generics(), &[][..]),
        ItemEnum::Struct(structure) => (TypeKind::Struct, &structure.generics, &[][..]),
        ItemEnum::Union(union) => (TypeKind::Union, &union.generics, &[][..]),
        ItemEnum::Enum(enumeration) => (TypeKind::Enum, &enumeration.generics, &[][..]),
        ItemEnum::Trait(trait_) => (TypeKind::Trait, &trait_.generics, trait_.bounds.as_slice()),
        ItemEnum::TraitAlias(alias) => (
            TypeKind::TypeAlias,
            &alias.generics,
            alias.params.as_slice(),
        ),
        ItemEnum::TypeAlias(alias) => (TypeKind::TypeAlias, &alias.generics, &[][..]),
        ItemEnum::AssocType {
            generics, bounds, ..
        } => (TypeKind::TypeAlias, generics, bounds.as_slice()),
        _ => unreachable!("type_shape is called only for type items"),
    };
    let mut scope = GenericScope::hierarchy();
    scope.declare(&generic_names(generics));
    let projection = RustdocTypeProjection {
        document,
        type_ids,
        canonical_owner: None,
        scope: &scope,
        limits,
    };
    let hierarchy = bounds
        .iter()
        .filter_map(|bound| match bound {
            GenericBound::TraitBound { trait_, .. } => {
                let target = projection.path(trait_, diagnostics, 0);
                nominal_hierarchy_fact(HierarchyKind::Extends, target, item.id, diagnostics)
            }
            _ => None,
        })
        .collect();
    (kind, generics, hierarchy)
}

fn nominal_hierarchy_fact(
    hierarchy_kind: HierarchyKind,
    mut target: TypeRef,
    item: Id,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<HierarchyFact> {
    if !matches!(target, TypeRef::Named { .. } | TypeRef::Declared { .. }) {
        diagnostics.warning(
            "rust.rustdoc.nonconcrete_hierarchy_unprojected",
            Some(format!("item.{}", item.0)),
            format!("hierarchy {hierarchy_kind:?} requires a named target: {target:?}"),
        );
        return None;
    }
    // Keep the nominal edge without claiming to solve its projected arguments.
    // Signatures and implementation contracts retain their projections.
    let mut pending = vec![&mut target];
    while let Some(reference) = pending.pop() {
        match reference {
            TypeRef::Projection { .. } => {
                *reference = TypeRef::Wildcard {
                    variance: WildcardVariance::Any,
                    bound: None,
                };
            }
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments);
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::FixedArray { element, .. }
            | TypeRef::Channel { element, .. } => pending.push(element),
            TypeRef::Map { key, value } => {
                pending.push(key);
                pending.push(value);
            }
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref_mut()),
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Function { parameters, result } => {
                pending.extend(parameters.iter_mut().map(|parameter| &mut parameter.r#type));
                pending.extend(result.as_deref_mut());
            }
            TypeRef::TypeParameter { .. } | TypeRef::Unknown => {}
        }
    }
    // The compiled hierarchy contract forbids Unknown anywhere in a target,
    // including arguments of an otherwise known nominal root (#12213).
    if target.contains_unknown() {
        diagnostics.warning(
            "rust.rustdoc.nonconcrete_hierarchy_unprojected",
            Some(format!("item.{}", item.0)),
            format!("hierarchy {hierarchy_kind:?} has unknown type arguments: {target:?}"),
        );
        return None;
    }
    Some(HierarchyFact {
        hierarchy_kind,
        target,
        declaration_ordinal: None,
    })
}

fn empty_generics() -> &'static Generics {
    static EMPTY: std::sync::OnceLock<Generics> = std::sync::OnceLock::new();
    EMPTY.get_or_init(|| Generics {
        params: Vec::new(),
        where_predicates: Vec::new(),
    })
}

fn generic_parameters(
    generics: &Generics,
) -> impl Iterator<Item = &rustdoc_types::GenericParamDef> {
    generics.params.iter().filter(|parameter| {
        matches!(
            parameter.kind,
            rustdoc_types::GenericParamDefKind::Type {
                is_synthetic: false,
                ..
            } | rustdoc_types::GenericParamDefKind::Const { .. }
        )
    })
}

fn type_fact_parameter_inventory(
    item: &Item,
    generics: &Generics,
) -> Vec<(
    String,
    brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind,
)> {
    use brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind;
    if let ItemEnum::Primitive(primitive) = &item.inner {
        return match primitive.name.as_str() {
            "slice" => vec![("T".into(), GenericParameterKind::Type)],
            "array" => vec![
                ("T".into(), GenericParameterKind::Type),
                ("N".into(), GenericParameterKind::Const),
            ],
            _ => Vec::new(),
        };
    }
    generic_parameters(generics)
        .map(|parameter| {
            let kind = match parameter.kind {
                rustdoc_types::GenericParamDefKind::Type { .. } => GenericParameterKind::Type,
                rustdoc_types::GenericParamDefKind::Const { .. } => GenericParameterKind::Const,
                rustdoc_types::GenericParamDefKind::Lifetime { .. } => {
                    GenericParameterKind::Unknown
                }
            };
            (parameter.name.clone(), kind)
        })
        .collect()
}

fn generic_names(generics: &Generics) -> Vec<String> {
    generic_parameters(generics)
        .map(|parameter| parameter.name.clone())
        .collect()
}

fn rust_parameter_name(name: &str) -> Option<String> {
    let mut characters = name.chars();
    let first = characters.next()?;
    if name == "_" || !(first == '_' || first.is_alphabetic()) {
        return None;
    }
    characters
        .all(|character| character == '_' || character.is_alphanumeric())
        .then(|| name.to_owned())
}

fn member_kind(inner: &ItemEnum) -> Option<MemberKind> {
    match inner {
        ItemEnum::Function(_) => Some(MemberKind::Function),
        ItemEnum::StructField(_) => Some(MemberKind::Field),
        ItemEnum::Variant(_) => Some(MemberKind::Constant),
        ItemEnum::Constant { .. } | ItemEnum::AssocConst { .. } => Some(MemberKind::Constant),
        ItemEnum::Static(_) => Some(MemberKind::Static),
        ItemEnum::Macro(_) | ItemEnum::ProcMacro(_) => Some(MemberKind::Macro),
        _ => None,
    }
}

fn member_signature(
    item: &Item,
    projection: &RustdocTypeProjection<'_>,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<Signature> {
    let (parameters, returns, type_parameters) = match &item.inner {
        ItemEnum::Function(function) => (
            function
                .sig
                .inputs
                .iter()
                .map(|(name, ty)| Parameter {
                    name: rust_parameter_name(name),
                    r#type: projection.project(ty, diagnostics, 0),
                    optional: false,
                    variadic: false,
                    role: None,
                    passing_mode: Default::default(),
                })
                .collect(),
            function
                .sig
                .output
                .as_ref()
                .map(|ty| projection.project(ty, diagnostics, 0)),
            generic_names(&function.generics),
        ),
        ItemEnum::StructField(ty)
        | ItemEnum::Constant { type_: ty, .. }
        | ItemEnum::AssocConst { type_: ty, .. } => (
            Vec::new(),
            Some(projection.project(ty, diagnostics, 0)),
            Vec::new(),
        ),
        ItemEnum::Static(static_) => (
            Vec::new(),
            Some(projection.project(&static_.type_, diagnostics, 0)),
            Vec::new(),
        ),
        ItemEnum::Variant(variant) => {
            let fields = match &variant.kind {
                VariantKind::Plain => Vec::new(),
                VariantKind::Tuple(fields) => fields.iter().flatten().copied().collect(),
                VariantKind::Struct { fields, .. } => fields.clone(),
            };
            let parameters = fields
                .iter()
                .enumerate()
                .filter_map(|(index, id)| {
                    projection
                        .document
                        .index
                        .get(id)
                        .map(|field| (index, field))
                })
                .filter_map(|(index, field)| match &field.inner {
                    ItemEnum::StructField(ty) => Some(Parameter {
                        name: field.name.clone().or_else(|| Some(index.to_string())),
                        r#type: projection.project(ty, diagnostics, 0),
                        optional: false,
                        variadic: false,
                        role: None,
                        passing_mode: Default::default(),
                    }),
                    _ => None,
                })
                .collect();
            (parameters, None, Vec::new())
        }
        ItemEnum::Macro(_) | ItemEnum::ProcMacro(_) => return None,
        _ => return None,
    };
    Some(Signature {
        bounds: None,
        type_parameters,
        parameters,
        returns,
    })
}

/// What each generic name written at a projection site denotes.
struct GenericScope {
    denotes: RandomHashMap<String, TypeRef>,
    /// Every name the site's declaration cannot express.
    unnamed: TypeRef,
}

impl GenericScope {
    /// In a signature or contract, a generic the owner cannot name is missing
    /// information. It is typed Unknown, never a known any-type (#13396).
    fn signature() -> Self {
        Self {
            denotes: RandomHashMap::default(),
            unnamed: TypeRef::Unknown,
        }
    }

    /// A nominal edge holds whatever its arguments are, so a generic the owner
    /// cannot name erases like a projected argument and keeps the edge (#13408).
    fn hierarchy() -> Self {
        Self {
            denotes: RandomHashMap::default(),
            unnamed: TypeRef::Wildcard {
                variance: WildcardVariance::Any,
                bound: None,
            },
        }
    }

    /// Bind `name`, shadowing any enclosing binder of the same spelling.
    fn bind(&mut self, name: &str, denotes: TypeRef) {
        self.denotes.insert(name.to_owned(), denotes);
    }

    fn declare(&mut self, names: &[String]) {
        for name in names {
            self.bind(name, TypeRef::TypeParameter { name: name.clone() });
        }
    }

    fn resolve(&self, name: &str) -> TypeRef {
        self.denotes.get(name).unwrap_or(&self.unnamed).clone()
    }
}

struct RustdocTypeProjection<'a> {
    document: &'a RustdocCrate,
    type_ids: &'a HashMap<Id, String>,
    canonical_owner: Option<(Id, &'a str)>,
    scope: &'a GenericScope,
    limits: &'a ArtifactProducerLimits,
}

impl RustdocTypeProjection<'_> {
    fn project(
        &self,
        ty: &Type,
        diagnostics: &mut BoundedProducerDiagnostics,
        depth: usize,
    ) -> TypeRef {
        if depth >= self.limits.max_signature_depth {
            diagnostics.warning(
                "limit.signature_depth",
                None,
                format!(
                    "Rust signature exceeded depth {}",
                    self.limits.max_signature_depth
                ),
            );
            return TypeRef::named("_");
        }
        let next = depth + 1;
        match ty {
            Type::ResolvedPath(path) => self.path(path, diagnostics, next),
            Type::Generic(name) => self.scope.resolve(name),
            Type::Primitive(name) => TypeRef::named(name),
            Type::Tuple(elements) if elements.is_empty() => TypeRef::Wildcard {
                variance: WildcardVariance::Any,
                bound: None,
            },
            Type::Tuple(elements) => TypeRef::Tuple {
                elements: elements
                    .iter()
                    .map(|element| self.project(element, diagnostics, next))
                    .collect(),
            },
            Type::Slice(element) | Type::Array { type_: element, .. } => TypeRef::Array {
                element: Box::new(self.project(element, diagnostics, next)),
            },
            Type::RawPointer { type_, .. } | Type::BorrowedRef { type_, .. } => TypeRef::ByRef {
                element: Box::new(self.project(type_, diagnostics, next)),
                reference_kind: TypeRefReferenceKind::Lvalue,
            },
            Type::FunctionPointer(pointer) => {
                function_pointer_type_ref(pointer, |ty| self.project(ty, diagnostics, next))
            }
            Type::Pat { type_, .. } => self.project(type_, diagnostics, next),
            Type::QualifiedPath {
                name,
                args,
                self_type,
                trait_,
            } => qualified_projection(name, args.as_deref(), self_type, trait_.as_ref(), |ty| {
                self.project(ty, diagnostics, next)
            }),
            // Existential and trait-object bounds have no structured signature
            // representation. Preserve their uncertainty explicitly.
            Type::DynTrait(_) | Type::ImplTrait(_) => TypeRef::Wildcard {
                variance: WildcardVariance::Any,
                bound: None,
            },
            Type::Infer => TypeRef::named("_"),
        }
    }
    fn path(
        &self,
        path: &RustdocPath,
        diagnostics: &mut BoundedProducerDiagnostics,
        depth: usize,
    ) -> TypeRef {
        let arguments = path
            .args
            .as_deref()
            .map(|args| self.arguments(args, diagnostics, depth))
            .unwrap_or_default();
        if let Some(id) = self
            .canonical_owner
            .filter(|(owner, _)| *owner == path.id)
            .map(|(_, id)| id)
            .or_else(|| self.type_ids.get(&path.id).map(String::as_str))
        {
            TypeRef::Declared {
                id: id.to_owned(),
                arguments,
                nullable: false,
            }
        } else {
            TypeRef::Unknown
        }
    }

    fn arguments(
        &self,
        args: &GenericArgs,
        diagnostics: &mut BoundedProducerDiagnostics,
        depth: usize,
    ) -> Vec<TypeRef> {
        match args {
            GenericArgs::AngleBracketed { args, .. } => args
                .iter()
                .filter_map(|argument| match argument {
                    GenericArg::Type(ty) => Some(self.project(ty, diagnostics, depth)),
                    _ => None,
                })
                .collect(),
            GenericArgs::Parenthesized { inputs, output } => {
                let mut types = inputs
                    .iter()
                    .map(|ty| self.project(ty, diagnostics, depth))
                    .collect::<Vec<_>>();
                if let Some(output) = output {
                    types.push(self.project(output, diagnostics, depth));
                }
                types
            }
            GenericArgs::ReturnTypeNotation => Vec::new(),
        }
    }
}

fn normalized_path(path: &RustdocPath, document: &RustdocCrate) -> Option<String> {
    document
        .paths
        .get(&path.id)
        .map(|summary| summary.path.join("."))
}

fn resolved_type_name(ty: &Type, document: &RustdocCrate) -> Option<String> {
    match ty {
        Type::ResolvedPath(path) => normalized_path(path, document),
        Type::Primitive(name) => Some(format!("core.primitive.{name}")),
        Type::Slice(_) => Some("core.primitive.slice".to_owned()),
        Type::Array { .. } => Some("core.primitive.array".to_owned()),
        _ => None,
    }
}

/// The primitive page rustdoc files an impl under for its own self type. A
/// reference is filed under its referent's primitive, and a reference to a
/// generic under `reference`. A named type, a generic, `dyn`, a projection or a
/// reference to one of them has no primitive self type.
fn rustdoc_self_primitive(mut ty: &Type) -> Option<&str> {
    loop {
        return match ty {
            Type::Primitive(name) => Some(name),
            Type::Slice(_) => Some("slice"),
            Type::Array { .. } => Some("array"),
            Type::Tuple(elements) if elements.is_empty() => Some("unit"),
            Type::Tuple(_) => Some("tuple"),
            Type::RawPointer { .. } => Some("pointer"),
            Type::FunctionPointer(_) => Some("fn"),
            Type::BorrowedRef { type_, .. } => match type_.as_ref() {
                Type::Generic(_) => Some("reference"),
                referent => {
                    ty = referent;
                    continue;
                }
            },
            _ => None,
        };
    }
}

fn owner_name(
    id: Id,
    parents: &HashMap<Id, Id>,
    document: &RustdocCrate,
    names: &HashMap<Id, String>,
) -> Option<String> {
    let parent = *parents.get(&id)?;
    let item = document.index.get(&parent)?;
    match &item.inner {
        ItemEnum::Impl(implementation) => names
            .get(&parent)
            .cloned()
            .or_else(|| resolved_type_name(&implementation.for_, document)),
        _ => names.get(&parent).cloned(),
    }
}

// Impl identity must retain trait arguments and the structured self pattern:
// Extend<T> and Extend<&T> can have otherwise identical method signatures.
fn trait_impl_identity(
    implementation: &rustdoc_types::Impl,
    document: &RustdocCrate,
) -> Option<String> {
    let mut contract = serde_json::to_value((
        &implementation.for_,
        &implementation.trait_,
        &implementation.generics,
    ))
    .expect("rustdoc impl contract is JSON serializable");
    let mut pending = vec![&mut contract];
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(id) = fields.get("id").and_then(serde_json::Value::as_u64)
                    && let Some(path) = fields.get("path").and_then(serde_json::Value::as_str)
                {
                    // These are structured rustdoc Path objects, not source
                    // text. Their Id is local to one JSON document.
                    let path = RustdocPath {
                        path: path.to_owned(),
                        id: Id(u32::try_from(id).expect("rustdoc IDs are u32")),
                        args: None,
                    };
                    fields.insert(
                        "path".to_owned(),
                        serde_json::Value::String(normalized_path(&path, document)?),
                    );
                    fields.remove("id");
                }
                pending.extend(fields.values_mut());
            }
            serde_json::Value::Array(values) => pending.extend(values),
            _ => {}
        }
    }
    Some(lower_hex_string(&sha256_bytes(
        &serde_json::to_vec(&contract).expect("normalized impl contract is JSON serializable"),
    )))
}

fn semantic_visibility(visibility: &RustVisibility) -> Visibility {
    match visibility {
        RustVisibility::Public => Visibility::Public,
        RustVisibility::Crate => Visibility::Internal,
        RustVisibility::Restricted { .. } => Visibility::Package,
        RustVisibility::Default => Visibility::Public,
    }
}

struct RustdocProjectionIndex<'a> {
    source: Option<&'a str>,
    document: &'a RustdocCrate,
    visible: &'a HashSet<Id>,
    parents: &'a HashMap<Id, Id>,
    names: &'a HashMap<Id, String>,
    type_ids: &'a HashMap<Id, String>,
    type_position: &'a HashMap<Id, usize>,
    type_item_by_name: &'a RandomHashMap<String, Id>,
}

#[allow(clippy::too_many_arguments)]
fn apply_impl_hierarchy(
    items: &[&Item],
    projection: &RustdocProjectionIndex<'_>,
    types: &mut [TypeFact],
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    cancellation: Option<&CancellationToken>,
    hierarchy_seen: &mut [RandomHashSet<HierarchyFact>],
    links: &mut SourceSetLinks,
) {
    for item in items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            return;
        }
        let ItemEnum::Impl(implementation) = &item.inner else {
            continue;
        };
        if !projection.visible.contains(&item.id) {
            continue;
        }
        if matches!(&implementation.for_, Type::ResolvedPath(path)
            if normalized_path(path, projection.document).is_none())
        {
            links
                .declarations_interrupted
                .interrupt_impl(implementation, projection.document);
        }
        let diagnostics_before = diagnostics.total();
        project_impl_hierarchy(
            item,
            implementation,
            projection,
            types,
            limits,
            diagnostics,
            hierarchy_seen,
        );
        if diagnostics.total() != diagnostics_before
            && implementation.blanket_impl.is_none()
            && let Some(owner) = projection
                .names
                .get(&item.id)
                .cloned()
                .or_else(|| resolved_type_name(&implementation.for_, projection.document))
        {
            links.incomplete_implementation_owners.insert(owner.clone());
            // Keep the broad implementation inventory open, but a complete
            // local trait definition bounds which callable names this one
            // nominal owner can gain. Other decode vetoes remain owner-wide.
            let names = impl_proves_single_owner(implementation, projection.document, &owner)
                .then(|| complete_trait_callable_names(implementation, projection.document))
                .flatten();
            if let Some(names) = names {
                links
                    .incomplete_owner_callable_names
                    .entry(owner)
                    .or_default()
                    .extend(names);
            } else {
                links.incomplete_callable_owner_refs.push(TypeRef::Named {
                    name: owner,
                    arguments: Vec::new(),
                    nullable: false,
                });
            }
        }
        project_impl_contract(
            item,
            implementation,
            projection,
            types,
            limits,
            diagnostics,
            links,
        );
    }
}

fn compiler_derived_trait_impl(
    implementation: &rustdoc_types::Impl,
    document: &RustdocCrate,
) -> bool {
    // Rustdoc never emits positive `impl Sized`, and emits a synthetic negative
    // `impl !Sized` on every unconditionally unsized struct (even with private
    // fields). Retain that negative impl when its self-type has no unprojected
    // generic parameters so consumers can distinguish sized 0-parameter structs
    // from DSTs like `CStr`, `OsStr`, and `Path` (#14450).
    if implementation.is_negative
        && implementation.generics.params.iter().all(|param| {
            matches!(
                param.kind,
                rustdoc_types::GenericParamDefKind::Lifetime { .. }
            )
        })
        && implementation.trait_.as_ref().is_some_and(|trait_| {
            matches!(
                normalized_path(trait_, document).as_deref(),
                Some("core.marker.Sized" | "std.marker.Sized")
            )
        })
    {
        return false;
    }
    implementation.is_synthetic
        || implementation.trait_.as_ref().is_some_and(|trait_| {
            matches!(document.index.get(&trait_.id).map(|item| &item.inner),
            Some(ItemEnum::Trait(ty)) if ty.is_auto)
                || matches!(
                    normalized_path(trait_, document).as_deref(),
                    Some(
                        "core.marker.Send"
                            | "core.marker.Sync"
                            | "core.marker.Unpin"
                            | "core.marker.Sized"
                    )
                )
        })
}

#[allow(clippy::too_many_arguments)]
fn project_impl_hierarchy(
    item: &Item,
    implementation: &rustdoc_types::Impl,
    projection: &RustdocProjectionIndex<'_>,
    types: &mut [TypeFact],
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    hierarchy_seen: &mut [RandomHashSet<HierarchyFact>],
) {
    // Rustdoc repeats blanket impls on each displayed receiver. Their `for_`
    // is instantiated for that receiver, but their binders still belong to
    // the original blanket impl. Only the trait-owned impl is evidence.
    if implementation.blanket_impl.is_some() {
        diagnostics.warning(
            "rust.rustdoc.blanket_impl_unprojected",
            Some(format!("item.{}", item.id.0)),
            "blanket implementation presentation copy was not projected",
        );
        return;
    }
    if compiler_derived_trait_impl(implementation, projection.document) {
        return;
    }
    for id in &implementation.items {
        if !projection.document.index.contains_key(id) {
            diagnostics.warning(
                "rust.rustdoc.impl_item_unavailable",
                Some(format!("item.{}", item.id.0)),
                format!(
                    "implementation item {} is absent from the rustdoc index",
                    id.0
                ),
            );
        }
    }
    if implementation.is_negative {
        return;
    }
    let Some(owner_name) = projection
        .names
        .get(&item.id)
        .cloned()
        .or_else(|| resolved_type_name(&implementation.for_, projection.document))
    else {
        diagnostics.warning(
            "rust.rustdoc.nonconcrete_impl_unprojected",
            Some(format!("item.{}", item.id.0)),
            "implementation target has no concrete rustdoc declaration owner",
        );
        return;
    };
    let Some(owner_item) = projection.type_item_by_name.get(&owner_name).copied() else {
        return;
    };
    let Some(trait_) = &implementation.trait_ else {
        return;
    };
    let position = projection.type_position[&owner_item];
    let mut scope = GenericScope::hierarchy();
    let (binders, _) = impl_owner_binders(
        implementation,
        &owner_name,
        &types[position].type_parameters,
        projection.document,
    );
    for (binder, parameter) in binders {
        scope.bind(
            binder,
            TypeRef::TypeParameter {
                name: parameter.to_owned(),
            },
        );
    }
    let target = RustdocTypeProjection {
        document: projection.document,
        type_ids: projection.type_ids,
        canonical_owner: None,
        scope: &scope,
        limits,
    }
    .path(trait_, diagnostics, 0);
    let Some(hierarchy) =
        nominal_hierarchy_fact(HierarchyKind::Implements, target, item.id, diagnostics)
    else {
        return;
    };
    if hierarchy_seen[position].insert(hierarchy.clone()) {
        types[position].hierarchy.push(hierarchy);
    }
}

fn project_impl_contract(
    item: &Item,
    implementation: &rustdoc_types::Impl,
    projection: &RustdocProjectionIndex<'_>,
    types: &mut [TypeFact],
    limits: &ArtifactProducerLimits,
    diagnostics: &mut BoundedProducerDiagnostics,
    links: &mut SourceSetLinks,
) {
    if implementation.blanket_impl.is_some() {
        return;
    }
    if let Some(trait_) = &implementation.trait_ {
        let Some(trait_name) = normalized_path(trait_, projection.document) else {
            links.declarations_interrupted = DeclarationInterruptions::Global;
            diagnostics.warning(
                "rust.rustdoc.missing_trait_path",
                Some(format!("item.{}", item.id.0)),
                "implementation trait has no structured rustdoc summary",
            );
            return;
        };
        if compiler_derived_trait_impl(implementation, projection.document) {
            links.auto_traits.insert(trait_name.clone());
            // Rustdoc's conditional and generic synthetic impls do not prove a
            // fact about every instantiation of their displayed owner. Only a
            // fully concrete impl with a proven trait identity can be retained.
            // The self type must be a bare path: contract types erase lifetime
            // arguments, so `impl Unpin for Wrapper<'static>` would otherwise
            // read as a fact about every `Wrapper<'a>`.
            if !implementation.generics.params.is_empty()
                || !implementation.generics.where_predicates.is_empty()
                || !projection.type_ids.contains_key(&trait_.id)
                || !matches!(&implementation.for_, Type::ResolvedPath(path)
                    if path.args.is_none() && projection.type_ids.contains_key(&path.id))
            {
                return;
            }
        }
        let owner_name = projection
            .names
            .get(&item.id)
            .cloned()
            .or_else(|| resolved_type_name(&implementation.for_, projection.document));
        let mut implementation_fact = implemented_trait_fact(
            implementation,
            projection.document,
            projection.type_ids,
            limits,
            diagnostics,
        );
        implementation_fact.is_negative = implementation.is_negative;
        if implementation_fact.trait_type == TypeRef::Unknown
            && implementation.is_negative
            && implementation.is_synthetic
            && matches!(
                trait_name.as_str(),
                "core.marker.Sized" | "std.marker.Sized"
            )
        {
            implementation_fact.trait_type = TypeRef::named("core.marker.Sized");
        }
        let parameters = generic_names(&implementation.generics);
        let mut bounds = generic_trait_bounds(
            &implementation.generics,
            projection.document,
            projection.type_ids,
            limits,
            diagnostics,
        );
        let self_type = contract_type_ref(
            &implementation.for_,
            projection.document,
            projection.type_ids,
            limits,
            diagnostics,
            0,
        );
        if compiler_derived_trait_impl(implementation, projection.document) {
            let mut concrete = true;
            brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(
                [&self_type, &implementation_fact.trait_type],
                |ty| {
                    concrete &= !matches!(
                        ty,
                        TypeRef::Unknown | TypeRef::TypeParameter { .. } | TypeRef::Wildcard { .. }
                    )
                },
            );
            if !concrete {
                return;
            }
        }
        // An erased self owner can correspond to any declaration. Preserve both
        // open inventories and a trait-owned rule even for a non-generic impl
        // whose external path summary supplies a spelling.
        let mut unknown_self = false;
        brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs([&self_type], |ty| {
            unknown_self |= matches!(ty, TypeRef::Unknown)
        });
        if unknown_self {
            links.unknown_implementation_owners = true;
            links.incomplete_generic_traits.insert(trait_name.clone());
        }
        if implementation_fact.trait_type == TypeRef::Unknown {
            // An unproven trait may be any trait, including one reached through
            // a different re-export path. Only declaration IDs can localize the
            // owning inventory; an unproven self type leaves every owner open.
            links.unknown_trait_implementations = true;
            if let TypeRef::Declared { id, .. } = &self_type {
                links.incomplete_implementation_owner_ids.insert(id.clone());
            } else {
                links.unknown_implementation_owners = true;
            }
        }
        // Unsupported predicates and erased types cannot justify negative
        // evidence or a closed inventory. Keep other owners independently usable.
        let mut reviewed = implementation_conditions_supported(&implementation.generics);
        let roots = std::iter::once(&self_type)
            .chain(std::iter::once(&implementation_fact.trait_type))
            .chain(
                implementation_fact
                    .associated_types
                    .iter()
                    .map(|binding| &binding.r#type),
            )
            .chain(bounds.iter().flat_map(|bound| {
                std::iter::once(&bound.subject)
                    .chain(std::iter::once(&bound.bound.trait_type))
                    .chain(
                        bound
                            .bound
                            .associated_types
                            .iter()
                            .map(|binding| &binding.r#type),
                    )
            }));
        brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(roots, |ty| {
            reviewed &= match ty {
                TypeRef::Unknown => false,
                TypeRef::TypeParameter { name } => parameters.contains(name) || name == "Self",
                _ => true,
            };
        });
        let mut conditions_reviewed = true;
        brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(
            bounds
                .iter()
                .flat_map(|bound| [&bound.subject, &bound.bound.trait_type]),
            |ty| {
                conditions_reviewed &=
                    !matches!(ty, TypeRef::ByRef { .. } | TypeRef::Pointer { .. })
            },
        );
        reviewed &= conditions_reviewed;
        let mut pattern = self_pattern(
            &implementation.for_,
            projection.document,
            projection.type_ids,
            limits,
            diagnostics,
            0,
        );
        let mut pattern_reviewed = pattern.is_some();
        if let Some(pattern) = &pattern {
            let mut pending = vec![pattern];
            while let Some(pattern) = pending.pop() {
                match pattern {
                    RustSelfPattern::Reference { inner, .. } => pending.push(inner),
                    RustSelfPattern::Constructor { owner, arguments } => {
                        brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(
                            [owner],
                            |ty| {
                                pattern_reviewed &= match ty {
                                    TypeRef::Unknown
                                    | TypeRef::ByRef { .. }
                                    | TypeRef::Pointer { .. } => false,
                                    TypeRef::TypeParameter { name } => {
                                        parameters.contains(name) || name == "Self"
                                    }
                                    _ => true,
                                }
                            },
                        );
                        pending.extend(arguments);
                    }
                    RustSelfPattern::Parameter { name } => {
                        pattern_reviewed &= parameters.contains(name) || name == "Self"
                    }
                }
            }
        }
        if compiler_derived_trait_impl(implementation, projection.document)
            && (!reviewed || !pattern_reviewed)
        {
            return;
        }
        if !reviewed || !pattern_reviewed {
            // Retain this implementation as open applicability evidence.
            // Unknown is not an impossible condition, including for negatives.
            if !pattern_reviewed {
                pattern = Some(RustSelfPattern::Constructor {
                    owner: TypeRef::Unknown,
                    arguments: Vec::new(),
                });
            }
            bounds = vec![GenericTraitBound {
                subject: TypeRef::Unknown,
                bound: ImplementedTraitFact {
                    rust_stability: None,
                    is_negative: false,
                    type_parameters: Vec::new(),
                    self_pattern: None,
                    bounds: Vec::new(),
                    trait_type: TypeRef::Unknown,
                    associated_types: Vec::new(),
                },
                maybe: false,
            }];
            for binding in &mut implementation_fact.associated_types {
                binding.r#type = TypeRef::Unknown;
            }
            // A known nominal trait keeps its identity when only its arguments
            // cannot be represented. Erase arguments rather than its owner.
            if let TypeRef::Declared { arguments, .. } | TypeRef::Named { arguments, .. } =
                &mut implementation_fact.trait_type
            {
                arguments
                    .iter_mut()
                    .for_each(|argument| *argument = TypeRef::Unknown);
            }
            diagnostics.warning("rust.rustdoc.impl_conditions_unreviewed",
                Some(format!("item.{}", item.id.0)),
                "implementation retained with unknown applicability: unsupported types or predicates");
        }
        // Lifetime-only and non-nominal targets still need a trait-owned
        // rule when no concrete declaration can carry their applicability.
        let needs_rule =
            unknown_self || !implementation.generics.params.is_empty() || owner_name.is_none();
        let mut concrete = implementation_fact.clone();
        concrete.type_parameters = parameters.clone();
        concrete.self_pattern = pattern.clone();
        concrete.bounds = bounds.clone();
        if let Some(pattern) = &concrete.self_pattern {
            links.rust_stability_graph.record_implementation(
                projection.source,
                item.id,
                pattern,
                &concrete,
            );
        }
        if let Some(owner_item) = owner_name
            .as_ref()
            .and_then(|name| projection.type_item_by_name.get(name))
        {
            let position = projection.type_position[owner_item];
            union_facts(&mut types[position].implemented_traits, vec![concrete]);
        } else if let Some(owner) = owner_name {
            // A source-set trait can implement a type defined by another
            // document. Its defining type need not be repeated locally.
            links.concrete_trait_impls.push((owner, concrete));
        }
        if needs_rule && implementation_fact.trait_type != TypeRef::Unknown {
            let fact = GenericTraitImplFact {
                type_parameters: parameters,
                self_pattern: pattern.expect("reviewed generic self pattern"),
                bounds,
                implementation: implementation_fact,
            };
            links.rust_stability_graph.record_implementation(
                projection.source,
                item.id,
                &fact.self_pattern,
                &RustStabilityGraph::generic_implementation_key(&fact),
            );
            if let Some(position) = projection.type_position.get(&trait_.id) {
                union_facts(&mut types[*position].generic_trait_impls, vec![fact]);
            } else {
                links.generic_trait_impls.push((trait_name, fact));
            }
        }
    }
}

fn push_generic_relations(
    from: &str,
    generics: &Generics,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    relations: &mut RelationCollector,
) {
    for predicate in &generics.where_predicates {
        if relations.is_full() {
            return;
        }
        match predicate {
            WherePredicate::BoundPredicate { type_, bounds, .. } => {
                push_raw_type_relations(from, type_, document, type_ids, relations);
                for bound in bounds {
                    push_bound_relations(from, bound, document, type_ids, relations);
                }
            }
            WherePredicate::EqPredicate { lhs, rhs } => {
                push_raw_type_relations(from, lhs, document, type_ids, relations);
                if let Term::Type(rhs) = rhs {
                    push_raw_type_relations(from, rhs, document, type_ids, relations);
                }
            }
            WherePredicate::LifetimePredicate { .. } => {}
        }
    }
    for param in &generics.params {
        if relations.is_full() {
            return;
        }
        if let rustdoc_types::GenericParamDefKind::Type {
            bounds, default, ..
        } = &param.kind
        {
            for bound in bounds {
                push_bound_relations(from, bound, document, type_ids, relations);
            }
            if let Some(default) = default {
                push_raw_type_relations(from, default, document, type_ids, relations);
            }
        }
    }
}

fn push_bound_relations(
    from: &str,
    bound: &GenericBound,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    relations: &mut RelationCollector,
) {
    if let GenericBound::TraitBound { trait_, .. } = bound
        && let Some(to) = type_ids.get(&trait_.id)
    {
        push_relation(from, to, relations);
    }
    let _ = document;
}

fn push_type_relations(
    from: &str,
    ty: &Type,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    relations: &mut RelationCollector,
) {
    push_raw_type_relations(from, ty, document, type_ids, relations);
}

fn push_raw_type_relations(
    from: &str,
    ty: &Type,
    document: &RustdocCrate,
    type_ids: &HashMap<Id, String>,
    relations: &mut RelationCollector,
) {
    let mut stack = vec![ty];
    while let Some(current) = stack.pop() {
        if relations.is_full() {
            return;
        }
        match current {
            Type::ResolvedPath(path) => {
                if let Some(to) = type_ids.get(&path.id) {
                    push_relation(from, to, relations);
                }
                if let Some(args) = path.args.as_deref() {
                    push_generic_arg_types(args, &mut stack);
                }
            }
            Type::Tuple(types) => stack.extend(types),
            Type::Slice(type_)
            | Type::Array { type_, .. }
            | Type::Pat { type_, .. }
            | Type::RawPointer { type_, .. }
            | Type::BorrowedRef { type_, .. } => stack.push(type_),
            Type::FunctionPointer(pointer) => {
                stack.extend(pointer.sig.inputs.iter().map(|(_, ty)| ty));
                if let Some(output) = &pointer.sig.output {
                    stack.push(output);
                }
            }
            Type::QualifiedPath {
                self_type, trait_, ..
            } => {
                stack.push(self_type);
                if let Some(trait_) = trait_
                    && let Some(to) = type_ids.get(&trait_.id)
                {
                    push_relation(from, to, relations);
                }
            }
            Type::DynTrait(dyn_trait) => {
                for trait_ in &dyn_trait.traits {
                    if let Some(to) = type_ids.get(&trait_.trait_.id) {
                        push_relation(from, to, relations);
                    }
                }
            }
            Type::ImplTrait(bounds) => {
                for bound in bounds {
                    push_bound_relations(from, bound, document, type_ids, relations);
                }
            }
            Type::Generic(_) | Type::Primitive(_) | Type::Infer => {}
        }
    }
}

fn push_generic_arg_types<'a>(args: &'a GenericArgs, stack: &mut Vec<&'a Type>) {
    match args {
        GenericArgs::AngleBracketed { args, .. } => {
            stack.extend(args.iter().filter_map(|argument| match argument {
                GenericArg::Type(ty) => Some(ty),
                _ => None,
            }));
        }
        GenericArgs::Parenthesized { inputs, output } => {
            stack.extend(inputs);
            if let Some(output) = output {
                stack.push(output);
            }
        }
        GenericArgs::ReturnTypeNotation => {}
    }
}

fn push_type_ref_relations(from: &str, ty: &TypeRef, relations: &mut RelationCollector) {
    let mut stack = vec![ty];
    while let Some(current) = stack.pop() {
        if relations.is_full() {
            return;
        }
        match current {
            TypeRef::Projection {
                owner,
                trait_type,
                arguments,
                ..
            } => {
                stack.push(owner);
                stack.extend(trait_type.as_deref());
                stack.extend(arguments);
            }
            TypeRef::Declared { id, arguments, .. } => {
                push_relation(from, id, relations);
                stack.extend(arguments);
            }
            TypeRef::Named { arguments, .. } => stack.extend(arguments),
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::FixedArray { element, .. }
            | TypeRef::Channel { element, .. }
            | TypeRef::Wildcard {
                bound: Some(element),
                ..
            } => stack.push(element),
            TypeRef::Map { key, value } => {
                stack.push(key);
                stack.push(value);
            }
            TypeRef::Tuple { elements } => stack.extend(elements),
            TypeRef::Function { parameters, result } => {
                stack.extend(parameters.iter().map(|parameter| &parameter.r#type));
                stack.extend(result.as_deref());
            }
            TypeRef::Unknown
            | TypeRef::TypeParameter { .. }
            | TypeRef::Wildcard { bound: None, .. } => {}
        }
    }
}

fn push_relation(from: &str, to: &str, relations: &mut RelationCollector) {
    let mut bytes = Vec::with_capacity(from.len() + to.len() + 1);
    bytes.extend_from_slice(from.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(to.as_bytes());
    relations.push(RelationFact {
        id: format!("relation.{}", lower_hex_string(&sha256_bytes(&bytes))),
        relation_kind: RelationKind::References,
        from: from.to_owned(),
        to: to.to_owned(),
    });
}

struct RelationCollector {
    relations: Vec<RelationFact>,
    ids: RandomHashSet<String>,
    max_records: usize,
    limited: bool,
}

impl RelationCollector {
    fn new(max_records: usize) -> Self {
        Self {
            relations: Vec::new(),
            ids: RandomHashSet::new(),
            max_records,
            limited: false,
        }
    }

    fn push(&mut self, relation: RelationFact) {
        if self.ids.contains(&relation.id) {
            return;
        }
        if self.relations.len() >= self.max_records {
            self.limited = true;
            return;
        }
        self.ids.insert(relation.id.clone());
        self.relations.push(relation);
    }

    fn is_full(&self) -> bool {
        self.relations.len() >= self.max_records
    }

    fn finish(mut self, max_records: usize) -> (Vec<RelationFact>, bool) {
        self.relations.sort_by(|left, right| left.id.cmp(&right.id));
        let limited = self.limited || self.relations.len() > max_records;
        self.relations.truncate(max_records);
        (self.relations, limited)
    }
}

struct ReexportProjection<'a> {
    member_position: &'a HashMap<Id, usize>,
    types: &'a mut [TypeFact],
    members: &'a mut [MemberFact],
    diagnostics: &'a mut BoundedProducerDiagnostics,
    type_aliases_seen: &'a mut [RandomHashSet<String>],
    member_aliases_seen: &'a mut [RandomHashSet<String>],
}

fn apply_reexports(
    items: &[&Item],
    projection: &RustdocProjectionIndex<'_>,
    cancellation: Option<&CancellationToken>,
    reexports: &mut ReexportProjection<'_>,
) {
    for item in items {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            reexports.diagnostics.error(
                "artifact.cancelled",
                None,
                "rustdoc artifact production was cancelled",
            );
            return;
        }
        let ItemEnum::Use(import) = &item.inner else {
            continue;
        };
        if !projection.visible.contains(&item.id) {
            continue;
        }
        if import.is_glob {
            reexports.diagnostics.warning(
                "rust.rustdoc.glob_reexport_unexpanded",
                Some(format!("item.{}", item.id.0)),
                "glob re-export cannot be mapped to exact aliases from this rustdoc record",
            );
            continue;
        }
        let Some(target) = import.id else {
            reexports.diagnostics.warning(
                "rust.rustdoc.reexport_target_unavailable",
                Some(format!("item.{}", item.id.0)),
                "public re-export target is absent from rustdoc JSON",
            );
            continue;
        };
        let Some(parent_name) = projection
            .parents
            .get(&item.id)
            .and_then(|parent| projection.names.get(parent))
        else {
            continue;
        };
        let alias = format!("{parent_name}.{}", import.name);
        if let Some(position) = projection.type_position.get(&target) {
            if reexports.type_aliases_seen[*position].insert(alias.clone()) {
                reexports.types[*position].aliases.push(alias);
            }
            continue;
        }
        let Some(position) = reexports.member_position.get(&target) else {
            reexports.diagnostics.warning(
                "rust.rustdoc.reexport_target_unavailable",
                Some(format!("item.{}", item.id.0)),
                "public re-export target has no emitted declaration fact",
            );
            continue;
        };
        let member = &mut reexports.members[*position];
        if reexports.member_aliases_seen[*position].insert(alias.clone()) {
            member.aliases.push(alias);
        }
    }
}

fn finish(
    request: &ArtifactProductionRequest,
    artifact_sha256: &str,
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    relations: Vec<RelationFact>,
    mut diagnostics: BoundedProducerDiagnostics,
) -> ArtifactProduction {
    if types.is_empty() {
        diagnostics.error(
            "rust.rustdoc.no_external_declarations",
            None,
            "rustdoc JSON contains no externally visible Rust declarations",
        );
    }
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    let shards = if types.is_empty() {
        Vec::new()
    } else {
        let collection_flows = collection_flow_facts(&types, &members);
        vec![AuthoredShard {
            id: "declarations.rust.external".to_owned(),
            activation: request.activation.clone(),
            payload: AuthoredPayload::DeclarationFacts {
                assembly_identity: None,
                type_forwards: Vec::new(),
                types,
                members,
                relations,
            },
            runtime_values: None,
            runtime_contracts: None,
            collection_flows,
            deferred_yields: None,
            conditional_type_refinements: None,
            callable_values: None,
            macro_effects: None,
        }]
    };
    let mut production =
        brokk_bifrost_semantic_model::analyzer::semantic_model::producer::finish_authored_pack_production(
            request,
            artifact_sha256,
            "bifrost-rustdoc-json",
            "rust",
            diagnostics,
            suppressed_diagnostics,
            shards,
        );
    if let Some(pack) = &mut production.pack {
        pack.producer.version = super::external::RUST_PACK_PRODUCER_VERSION.to_owned();
    }
    production
}

fn collection_flow_facts(
    types: &[TypeFact],
    members: &[MemberFact],
) -> Option<CollectionFlowsPayload> {
    let map = types.iter().find(|fact| {
        fact.name == RUST_STD_HASHMAP_NAME
            && fact.type_kind == TypeKind::Struct
            && fact.type_parameters.as_slice() == ["K", "V"]
    })?;
    let keyed_shape = CsmiCollectionFlowShape::Keyed {
        key: Box::new(
            brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::collection_value_shape(
                "type-parameter.K",
            ),
        ),
        value: Box::new(
            brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::collection_value_shape(
                "type-parameter.V",
            ),
        ),
        entry_components: Some(vec![
            CsmiCollectionFlowEntryComponent::Key,
            CsmiCollectionFlowEntryComponent::Value,
        ]),
    };
    let mut flows = Vec::new();
    for member in members.iter().filter(|member| {
        member.owner == map.id
            && member.member_kind == MemberKind::Method
            && !member.is_static
            && member.signature.is_some()
    }) {
        let signature = member.signature.as_ref()?;
        let arguments = &signature.parameters;
        let payload = match member.name.as_str() {
            "insert"
                if arguments.len() == 2
                    && arguments[0].r#type.is_type_parameter("K")
                    && arguments[1].r#type.is_type_parameter("V") =>
            {
                hashmap_insert_flow(member, keyed_shape.clone())
            }
            _ => continue,
        };
        flows.push(CollectionFlowFact {
            callable: member.id.clone(),
            payload,
            coverage: Some(Completeness::Complete),
            provenance: vec![format!(
                "rustdoc:{RUST_STD_CRATE_NAME}:{RUST_STD_HASHMAP_NAME}"
            )],
        });
    }
    flows.sort_unstable_by(|left, right| left.callable.cmp(&right.callable));
    (!flows.is_empty()).then_some(CollectionFlowsPayload { flows })
}

fn input_receiver_root() -> CsmiInputBoundaryRoot {
    CsmiInputBoundaryRoot::Receiver(CsmiInputReceiverRoot {
        phase: CsmiInputPhase::Input,
        role: CsmiReceiverRootRole::Receiver,
    })
}

fn output_receiver_root() -> CsmiOutputBoundaryRoot {
    CsmiOutputBoundaryRoot::Receiver(CsmiOutputReceiverRoot {
        phase: CsmiOutputPhase::Output,
        role: CsmiReceiverRootRole::Receiver,
    })
}

fn input_parameter(position: u32) -> CsmiInputBoundaryRoot {
    CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot {
        phase: CsmiInputPhase::Input,
        role: CsmiParameterRootRole::Parameter,
        position,
    })
}

fn hashmap_insert_flow(
    member: &MemberFact,
    receiver_shape: CsmiCollectionFlowShape,
) -> CsmiCollectionFlowPayload {
    let key_position = 0;
    let mut value_projection =
        brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::entry_parameter_projection(
            key_position,
        );
    value_projection.steps.push(CsmiProjectionStep {
        kind: "entry-value".to_owned(),
        args: None,
    });
    CsmiCollectionFlowPayload {
        kind: CsmiCollectionFlowKind::CollectionFlow,
        callable: member.id.clone(),
        receiver_substitution: None,
        roots: vec![
            CsmiCollectionFlowRoot {
                root: CsmiCollectionFlowBoundaryRoot::Input(input_receiver_root()),
                shape: receiver_shape.clone(),
            },
            CsmiCollectionFlowRoot {
                root: CsmiCollectionFlowBoundaryRoot::Input(input_parameter(0)),
                shape: brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::collection_value_shape(
                    "type-parameter.K",
                ),
            },
            CsmiCollectionFlowRoot {
                root: CsmiCollectionFlowBoundaryRoot::Input(input_parameter(1)),
                shape: brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::collection_value_shape(
                    "type-parameter.V",
                ),
            },
            CsmiCollectionFlowRoot {
                root: CsmiCollectionFlowBoundaryRoot::Output(output_receiver_root()),
                shape: receiver_shape,
            },
        ],
        transfers: vec![
            CsmiCollectionFlowTransfer {
                source: CsmiInputLocation {
                    root: input_parameter(0),
                    projection: None,
                },
                destination: CsmiOutputLocation {
                    root: output_receiver_root(),
                    projection: Some(
                        brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::entry_parameter_projection(
                            key_position,
                        ),
                    ),
                },
            },
            CsmiCollectionFlowTransfer {
                source: CsmiInputLocation {
                    root: input_parameter(1),
                    projection: None,
                },
                destination: CsmiOutputLocation {
                    root: output_receiver_root(),
                    projection: Some(value_projection),
                },
            },
        ],
        invocations: Vec::new(),
        sequence_effect: None,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::path::Path;

    use crate::analyzer::rust::test_support::rustdoc_item as item;

    use crate::analyzer::rust::rustdoc_artifact::*;

    #[test]
    fn uncertified_fields_are_not_read_by_current_producer() {
        let source = include_str!("rustdoc_artifact.rs");
        let production = source
            .split_once("#[cfg(test)]\npub(super) mod tests")
            .unwrap()
            .0;
        let external = include_str!("external.rs");
        for (field, field_read, _, _) in conversion_contract::UNCERTIFIED_FIELD_READS {
            if *field == "Item::stability" {
                assert!(
                    !external.contains(field_read),
                    "undeclared stability read in external producer"
                );
                assert!(production.contains("if envelope.conversion.is_some()"));
                // Declared native Item reads; route evaluation uses the typed graph.
                let guarded_reads = [("item.stability", 3)];
                for (read, count) in guarded_reads {
                    assert_eq!(
                        production.matches(read).count(),
                        count,
                        "undeclared read of {read}"
                    );
                }
                assert_eq!(production.matches(".stability").count(), 3);
                continue;
            }
            assert!(
                !production.contains(field_read),
                "new read of {field_read} needs a contract update"
            );
            assert!(
                !external.contains(field_read),
                "new read of {field_read} needs a contract update"
            );
        }
    }

    #[test]
    fn uncertified_field_is_refused_if_future_producer_reads_it() {
        let marker = RustdocConversionCertificate {
            producer_contract: RUSTDOC_PRODUCER_CONTRACT.to_owned(),
            uncertified_fields: vec!["Item::stability".to_owned()],
        };
        assert!(
            validate_conversion_certificate(
                Some(&marker),
                RUSTDOC_PRODUCER_CONTRACT,
                &["Item::stability"]
            )
            .is_err()
        );
        assert!(
            validate_conversion_certificate(Some(&marker), "rustdoc-json-pack-producer/2", &[])
                .is_err()
        );
        assert!(
            validate_conversion_certificate(Some(&marker), RUSTDOC_PRODUCER_CONTRACT, &[]).is_ok()
        );
    }

    use rustdoc_types::{
        Abi, Function, FunctionHeader, FunctionSignature, GenericParamDef, GenericParamDefKind,
        Impl, ItemKind, ItemSummary, Module, Struct, Target, Trait, TraitBoundModifier, Use,
    };
    use std::fs;

    use crate::analyzer::semantic_model::ActivationSelector;

    use crate::analyzer::semantic_model::Compatibility;

    use crate::analyzer::semantic_model::CompilerOptions;

    use crate::analyzer::semantic_model::NameSelector;

    use crate::analyzer::semantic_model::Provenance;

    use crate::analyzer::semantic_model::Safety;

    use crate::analyzer::semantic_model::compile_pack;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_source_set;

    #[test]
    fn facade_fixture_documents_decode_as_rustdoc_format_61() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rustdoc-facade");
        for name in [
            "core-v1.json",
            "core-v2.json",
            "facade-public.json",
            "facade-missing.json",
            "facade-private.json",
            "facade-shadowed.json",
            "facade-glob.json",
            "facade-two-globs.json",
            "facade-inlined.json",
            "facade-private-module.json",
            "cycle-a.json",
            "cycle-b.json",
        ] {
            let bytes = fs::read(root.join(name)).expect("synthetic rustdoc fixture exists");
            let document: RustdocCrate =
                serde_json::from_slice(&bytes).expect("fixture obeys rustdoc format 61");
            assert_eq!(document.format_version, 61, "{name}");
            assert!(document.index.contains_key(&document.root), "{name}");
        }
    }

    #[test]
    fn facade_fixture_edges_require_structured_targets_and_public_modules() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rustdoc-facade");
        let edges = |name: &str| {
            let document: RustdocCrate =
                serde_json::from_slice(&fs::read(root.join(name)).unwrap()).unwrap();
            let (routes, limited, unsupported) = collect_external_reexports(&document, 100);
            assert!(!limited, "{name}");
            assert!(!unsupported, "{name}");
            routes
        };
        assert!(matches!(
            edges("facade-public.json").as_slice(),
            [RustExternalReexport::ExplicitUse { target, .. }]
                if target.item_id == 100
                    && target.path.iter().map(String::as_str).eq(["sqlx_core", "query", "query"])
        ));
        assert!(matches!(
            edges("facade-glob.json").as_slice(),
            [RustExternalReexport::GlobUse { target_module, .. }]
                if target_module.path.iter().map(String::as_str).eq(["sqlx_core", "query"])
        ));
        assert!(matches!(
            edges("facade-inlined.json").as_slice(),
            [RustExternalReexport::InlinedItem { original, .. }]
                if original.path.iter().map(String::as_str).eq(["sqlx_core", "query", "query"])
        ));
        assert!(matches!(
            edges("facade-two-globs.json").as_slice(),
            [RustExternalReexport::GlobUse { glob_competitors, .. },
             RustExternalReexport::GlobUse { .. }]
                if glob_competitors.len() == 1
        ));
        assert!(matches!(
            edges("facade-shadowed.json").as_slice(),
            [RustExternalReexport::GlobUse { explicit_competitors, .. }]
                if explicit_competitors.iter().map(String::as_str).eq(["query"])
        ));
        for name in [
            "facade-missing.json",
            "facade-private.json",
            "facade-private-module.json",
        ] {
            assert!(edges(name).is_empty(), "{name}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: unresolved named and invalid external targets make facade routes incomplete"
    )]
    fn invalid_named_and_inlined_reexports_are_incomplete() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rustdoc-facade");
        for (fixture, item_id, target_id) in [
            ("facade-public.json", "1", "100"),
            ("facade-inlined.json", "1", "1"),
        ] {
            let original: serde_json::Value =
                serde_json::from_slice(&fs::read(root.join(fixture)).unwrap()).unwrap();
            for path in [
                serde_json::json!(["wrong", "query"]),
                serde_json::json!(["sqlx_core", ""]),
                serde_json::json!(["sqlx_core", "x".repeat(MAX_MODEL_NAME_BYTES + 1)]),
                serde_json::json!(vec!["sqlx_core"; 65]),
            ] {
                let mut json = original.clone();
                json["paths"][target_id]["path"] = path;
                let document: RustdocCrate = serde_json::from_value(json).unwrap();
                let (_, _, unsupported) = collect_external_reexports(&document, 100);
                assert!(unsupported, "{fixture}");
            }
            let mut json = original.clone();
            json["paths"].as_object_mut().unwrap().remove(target_id);
            let document: RustdocCrate = serde_json::from_value(json).unwrap();
            assert!(collect_external_reexports(&document, 100).2, "{fixture}");
            if fixture == "facade-public.json" {
                let mut json = original.clone();
                json["index"][item_id]["inner"]["use"]["id"] = serde_json::Value::Null;
                let document: RustdocCrate = serde_json::from_value(json).unwrap();
                assert!(collect_external_reexports(&document, 100).2);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: a local non-module Use is already an ordinary declaration alias"
    )]
    fn local_item_reexport_does_not_truncate_facade() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-public.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        let mut local_module = json["index"]["0"].clone();
        local_module["id"] = serde_json::json!(3);
        local_module["name"] = serde_json::json!("error");
        local_module["inner"]["module"]["is_crate"] = serde_json::json!(false);
        local_module["inner"]["module"]["items"] = serde_json::json!([2]);
        json["index"]["3"] = local_module;
        let mut local_type = json["index"]["0"].clone();
        local_type["id"] = serde_json::json!(2);
        local_type["name"] = serde_json::json!("Error");
        local_type["inner"] = serde_json::json!({"struct": {
            "kind": "unit", "generics": {"params":[], "where_predicates":[]}, "impls":[]
        }});
        json["index"]["2"] = local_type;
        json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 3]);
        json["index"]["1"]["inner"]["use"]["name"] = serde_json::json!("Error");
        json["index"]["1"]["inner"]["use"]["id"] = serde_json::json!(2);
        json["paths"].as_object_mut().unwrap().remove("100");
        let temp = tempfile::NamedTempFile::new().unwrap();
        fs::write(temp.path(), serde_json::to_vec(&json).unwrap()).unwrap();
        let mut request = request(temp.path().to_path_buf());
        request.activation[0].package = Some(NameSelector {
            name: "sqlx".to_owned(),
            version: Some("=1.0.0".to_owned()),
        });
        let product = RustdocJsonPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default());
        assert_eq!(product.completeness, Completeness::Complete);
        let pack = product.pack.unwrap();
        assert!(!pack.rust_external_reexports_truncated);
        assert!(pack.shards.iter().any(|shard| {
            let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload else {
                return false;
            };
            types.iter().any(|fact| {
                fact.name == "sqlx.error.Error"
                    && fact.aliases.iter().any(|alias| alias == "sqlx.Error")
            })
        }));
        let document: RustdocCrate = serde_json::from_value(json).unwrap();
        let (routes, limited, unsupported) = collect_external_reexports(&document, 100);
        assert!(routes.is_empty());
        assert!(!limited && !unsupported);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: many glob competitors consume one bounded carrier budget"
    )]
    fn glob_competitor_overflow_marks_surface_incomplete() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-glob.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        for id in 2..20 {
            let mut item = json["index"]["1"].clone();
            item["id"] = serde_json::json!(id);
            item["inner"]["use"]["id"] = serde_json::json!(100 + id);
            json["index"][id.to_string()] = item;
            json["paths"][(100 + id).to_string()] = serde_json::json!({
                "crate_id": 1, "path": ["sqlx_core", format!("module{id}")], "kind": "module"
            });
            json["index"]["0"]["inner"]["module"]["items"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!(id));
        }
        let document: RustdocCrate = serde_json::from_value(json).unwrap();
        let (_, _, unsupported) = collect_external_reexports(&document, 4);
        assert!(unsupported);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: public facade paths beyond 64 modules are incomplete, not absent"
    )]
    fn deep_public_reexport_path_marks_surface_incomplete() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-public.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([2]);
        for id in 2..68 {
            let mut module = json["index"]["0"].clone();
            module["id"] = serde_json::json!(id);
            module["name"] = serde_json::json!(format!("m{id}"));
            module["inner"]["module"]["is_crate"] = serde_json::json!(false);
            module["inner"]["module"]["items"] =
                serde_json::json!([if id == 67 { 1 } else { id + 1 }]);
            json["index"][id.to_string()] = module;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("deep-route.json");
        fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        let document: RustdocCrate = serde_json::from_value(json).unwrap();
        let (routes, _, unsupported) = collect_external_reexports(&document, 100);
        assert!(routes.is_empty());
        assert!(unsupported);
        let mut request = request(path);
        request.activation[0].package = Some(NameSelector {
            name: "sqlx".to_owned(),
            version: Some("=1.0.0".to_owned()),
        });
        let product = RustdocJsonPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default());
        let pack = product.pack.expect("deep route keeps declarations");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert!(pack.rust_external_reexports_truncated);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: the external reexport limit counts routes, not later items"
    )]
    fn external_reexport_limit_is_exact_and_reports_truncation() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-two-globs.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // An orphan item with the highest id: it is scanned after both routes
        // but is not reachable from the root module, so it yields no route.
        let mut orphan = json["index"]["2"].clone();
        orphan["id"] = 3.into();
        json["index"]["3"] = orphan;
        let document: RustdocCrate = serde_json::from_value(json).unwrap();
        assert_eq!(document.index.len(), 4);
        let (all, limited, unsupported) = collect_external_reexports(&document, 100);
        assert!(!limited);
        assert!(!unsupported);
        assert_eq!(all.len(), 2);
        // Reaching the limit exactly is not truncation, even though the scan
        // continues past the last route over unrelated items.
        let (exact, limited, unsupported) = collect_external_reexports(&document, 2);
        assert!(!limited);
        assert!(!unsupported);
        assert_eq!(exact, all);
        // One route over the limit keeps the first route and reports the cut.
        let (over, limited, _) = collect_external_reexports(&document, 1);
        assert!(limited);
        assert_eq!(over.as_slice(), &all[..1]);
        let (none, limited, _) = collect_external_reexports(&document, 0);
        assert!(limited);
        assert!(none.is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: local module glob leaves declarations complete without adding aliases"
    )]
    fn local_module_glob_preserves_complete_declarations() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/core-v1.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        let mut local_glob: serde_json::Value = serde_json::from_slice(
            &fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/rustdoc-facade/facade-public.json"),
            )
            .unwrap(),
        )
        .unwrap();
        local_glob = local_glob["index"]["1"].clone();
        local_glob["id"] = serde_json::json!(3);
        local_glob["inner"]["use"]["name"] = serde_json::json!("*");
        local_glob["inner"]["use"]["id"] = serde_json::json!(1);
        local_glob["inner"]["use"]["is_glob"] = serde_json::json!(true);
        json["index"]["3"] = local_glob;
        json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 3]);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("local-glob.json");
        fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        let mut request = request(path);
        request.activation[0].package = Some(NameSelector {
            name: "sqlx_core".to_owned(),
            version: Some("=1.0.0".to_owned()),
        });
        let product = RustdocJsonPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default());
        let pack = product.pack.expect("complete local glob pack");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert!(!pack.rust_external_reexports_truncated);
        assert!(pack.rust_external_reexports_glob_incomplete);
        let aliases = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members
                    .iter()
                    .flat_map(|member| member.aliases.iter())
                    .cloned()
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect::<Vec<_>>();
        assert!(
            !aliases.contains(&"sqlx_core.query".to_owned()),
            "{aliases:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: local error glob abstains without partializing declarations"
    )]
    fn local_error_glob_does_not_publish_root_error_alias() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/core-v1.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        json["index"]["1"]["name"] = serde_json::json!("error");
        json["index"]["2"]["name"] = serde_json::json!("Error");
        json["index"]["2"]["inner"] = serde_json::json!({"struct": {
            "kind":"unit", "generics":{"params":[],"where_predicates":[]}, "impls":[]
        }});
        json["paths"]["1"]["path"] = serde_json::json!(["sqlx_core", "error"]);
        json["paths"]["2"] = serde_json::json!({"crate_id":0,
            "path":["sqlx_core","error","Error"],"kind":"struct"});
        let facade: serde_json::Value = serde_json::from_slice(
            &fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/rustdoc-facade/facade-public.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let mut glob = facade["index"]["1"].clone();
        glob["id"] = serde_json::json!(3);
        glob["inner"]["use"]["id"] = serde_json::json!(1);
        glob["inner"]["use"]["name"] = serde_json::json!("*");
        glob["inner"]["use"]["is_glob"] = serde_json::json!(true);
        json["index"]["3"] = glob;
        json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 3]);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("error-glob.json");
        fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        let mut request = request(path);
        request.activation[0].package = Some(NameSelector {
            name: "sqlx_core".to_owned(),
            version: Some("=1.0.0".to_owned()),
        });
        let pack = RustdocJsonPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default())
            .pack
            .expect("error glob pack");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert!(!pack.rust_external_reexports_truncated);
        assert!(pack.rust_external_reexports_glob_incomplete);
        let aliases = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types
                    .iter()
                    .flat_map(|ty| ty.aliases.iter())
                    .cloned()
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect::<Vec<_>>();
        assert!(
            !aliases.contains(&"sqlx_core.Error".to_owned()),
            "{aliases:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: truncated external reexports retain a typed schema-29 marker"
    )]
    fn truncated_external_reexports_only_mark_route_surface_incomplete() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-two-globs.json");
        let produce = |max_records: usize| {
            let mut request = request(path.clone());
            request.activation[0].package = Some(NameSelector {
                name: "sqlx".to_owned(),
                version: Some("=1.0.0".to_owned()),
            });
            RustdocJsonPackProducer.produce_exact_artifact(
                &request,
                &ArtifactProducerLimits {
                    max_records,
                    ..ArtifactProducerLimits::default()
                },
            )
        };
        for max_records in [100, 2] {
            let product = produce(max_records);
            let pack = product
                .pack
                .unwrap_or_else(|| panic!("{:#?}", product.diagnostics));
            assert_eq!(pack.rust_external_reexports.len(), 2, "{max_records}");
            assert!(!pack.rust_external_reexports_truncated);
            assert!(
                product
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.code != "limit.rust_external_reexports"),
                "{max_records}"
            );
        }
        let product = produce(1);
        assert_eq!(product.completeness, Completeness::Complete);
        assert!(
            product
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.rust_external_reexports"),
            "{:#?}",
            product.diagnostics
        );
        let pack = product.pack.expect("truncated routes still publish a pack");
        assert_eq!(pack.completeness, Completeness::Complete);
        assert_eq!(pack.rust_external_reexports.len(), 1);
        assert!(pack.rust_external_reexports_truncated);
        let zero = produce(0)
            .pack
            .expect("zero retained routes still publish a pack");
        assert!(zero.rust_external_reexports.is_empty());
        assert!(zero.rust_external_reexports_truncated);
        assert_eq!(zero.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: reexport namespace comes only from structured target kind"
    )]
    fn external_target_namespace_is_structured_or_unknown() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-public.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        for (kind, expected) in [
            ("function", Some(RustReexportTargetNamespace::Value)),
            ("module", Some(RustReexportTargetNamespace::TypeOrModule)),
            ("struct", None),
        ] {
            json["paths"]["100"]["kind"] = serde_json::json!(kind);
            let document: RustdocCrate = serde_json::from_value(json.clone()).unwrap();
            let route = collect_external_reexports(&document, 100).0.remove(0);
            assert_eq!(route.target().namespace, expected, "{kind}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#10258: native Rustdoc Use items have null outer names")]
    fn native_use_names_preserve_explicit_and_glob_reexports() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let native: RustdocCrate = serde_json::from_slice(
            &fs::read(root.join("rustdoc-converter-inline/native-61.json")).unwrap(),
        )
        .unwrap();
        assert!(
            collect_external_reexports(&native, 100)
                .0
                .iter()
                .any(|edge| matches!(
                    edge, RustExternalReexport::ExplicitUse { facade_path, .. }
                        if facade_path.ends_with(".Debug")
                ))
        );
        let mut glob: RustdocCrate = serde_json::from_slice(
            &fs::read(root.join("rustdoc-facade/facade-glob.json")).unwrap(),
        )
        .unwrap();
        for item in glob.index.values_mut() {
            if matches!(item.inner, ItemEnum::Use(_)) {
                item.name = None;
            }
        }
        assert!(
            matches!(collect_external_reexports(&glob, 100).0.as_slice(),
                [RustExternalReexport::GlobUse { facade_module_path, .. }] if facade_module_path == "sqlx"
            )
        );
    }

    #[test]
    fn facade_reexports_require_schema_29_on_write_and_read() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rustdoc-facade/facade-public.json");
        let mut request = request(path);
        request.activation[0].package = Some(NameSelector {
            name: "sqlx".to_owned(),
            version: Some("=1.0.0".to_owned()),
        });
        let product = RustdocJsonPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default());
        let pack = product
            .pack
            .unwrap_or_else(|| panic!("{:#?}", product.diagnostics));
        assert_eq!(pack.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
        assert!(!pack.rust_external_reexports.is_empty());
        let mut old = pack.clone();
        old.schema_version = 28;
        assert!(
            compile_pack(&old, &CompilerOptions::default())
                .unwrap_err()
                .iter()
                .any(|diagnostic| diagnostic.code == "rust_external_reexports.schema_version")
        );
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let mut old_manifest: serde_json::Value =
            serde_json::from_slice(&compiled.manifest_bytes).unwrap();
        old_manifest["schema_version"] = serde_json::json!(28);
        assert!(
            brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_manifest(
                &serde_json::to_vec(&old_manifest).unwrap(),
                &brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::DecodeLimits::default(
                ),
            )
            .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "68437a4a94ff: alias targets erased mutable reference types"
    )]
    fn alias_targets_are_exact_and_survive_validator_roundtrip() {
        let mut doc = document(false);
        let parameter = GenericParamDef {
            name: "T".into(),
            kind: GenericParamDefKind::Type {
                bounds: vec![],
                default: Some(Type::Primitive("u8".into())),
                is_synthetic: false,
            },
        };
        let aliases = [
            (
                100,
                "Defaulted",
                Type::Tuple(vec![
                    Type::Generic("T".into()),
                    Type::ResolvedPath(path(1, "widget::Widget")),
                ]),
            ),
            (
                101,
                "Nested",
                Type::ResolvedPath(RustdocPath {
                    args: Some(Box::new(GenericArgs::AngleBracketed {
                        args: vec![GenericArg::Type(Type::Generic("T".into()))],
                        constraints: vec![],
                    })),
                    ..path(100, "widget::Defaulted")
                }),
            ),
            (
                102,
                "Projection",
                Type::QualifiedPath {
                    name: "Item".into(),
                    args: None,
                    self_type: Box::new(Type::Generic("T".into())),
                    trait_: None,
                },
            ),
            (
                103,
                "Absent",
                Type::ResolvedPath(path(999, "missing::Type")),
            ),
            (
                104,
                "Reference",
                Type::BorrowedRef {
                    lifetime: None,
                    is_mutable: false,
                    type_: Box::new(Type::Generic("T".into())),
                },
            ),
        ];
        let aliases = aliases.into_iter().chain([
            (105, "Opaque", Type::ImplTrait(vec![])),
            (
                106,
                "ConstArray",
                Type::Array {
                    type_: Box::new(Type::Primitive("u8".into())),
                    len: "N".into(),
                },
            ),
            (107, "Unbound", Type::Generic("Outside".into())),
            (
                108,
                "MutableReference",
                Type::BorrowedRef {
                    lifetime: None,
                    is_mutable: true,
                    type_: Box::new(Type::Generic("T".into())),
                },
            ),
            (
                109,
                "NestedMutableReference",
                Type::Tuple(vec![Type::BorrowedRef {
                    lifetime: None,
                    is_mutable: true,
                    type_: Box::new(Type::Generic("T".into())),
                }]),
            ),
        ]);
        for (id, name, type_) in aliases {
            doc.index.insert(
                Id(id),
                item(
                    id,
                    Some(name),
                    RustVisibility::Public,
                    ItemEnum::TypeAlias(rustdoc_types::TypeAlias {
                        type_,
                        generics: Generics {
                            params: vec![parameter.clone()],
                            where_predicates: vec![],
                        },
                    }),
                ),
            );
            doc.paths.insert(
                Id(id),
                ItemSummary {
                    crate_id: 0,
                    path: vec!["widget".into(), name.into()],
                    kind: ItemKind::TypeAlias,
                },
            );
            let ItemEnum::Module(root) = &mut doc.index.get_mut(&Id(0)).unwrap().inner else {
                unreachable!()
            };
            root.items.push(Id(id));
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&doc).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production.pack.unwrap();
        assert_eq!(pack.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            unreachable!()
        };
        let fact = |name: &str| {
            types
                .iter()
                .find(|ty| ty.name == format!("widget.{name}"))
                .unwrap()
        };
        assert!(matches!(
            fact("Defaulted").alias_target,
            Some(TypeRef::Tuple { .. })
        ));
        assert!(fact("Defaulted").type_parameter_defaults[0].is_some());
        assert!(matches!(
            fact("Nested").alias_target,
            Some(TypeRef::Declared { .. })
        ));
        assert!(matches!(
            fact("Reference").alias_target,
            Some(TypeRef::ByRef { .. })
        ));
        assert!(fact("Projection").alias_target.is_none());
        assert!(fact("Absent").alias_target.is_none());
        for name in [
            "Opaque",
            "ConstArray",
            "Unbound",
            "MutableReference",
            "NestedMutableReference",
        ] {
            assert!(fact(name).alias_target.is_none(), "{name}");
        }
        let decoded = serde_json::from_slice(&serde_json::to_vec(&pack).unwrap()).unwrap();
        compile_pack(&decoded, &CompilerOptions::default()).unwrap();
    }

    #[test]
    fn io_result_alias_target_requires_cross_document_owner() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rustdoc-contract");
        let root = tempfile::tempdir().unwrap();
        for name in ["core", "std"] {
            fs::copy(
                fixture.join(format!("{name}.json")),
                root.path().join(format!("{name}.json")),
            )
            .unwrap();
        }
        let binder = |name: &str| GenericParamDef {
            name: name.into(),
            kind: GenericParamDefKind::Type {
                bounds: vec![],
                default: None,
                is_synthetic: false,
            },
        };
        let core_path = root.path().join("core.json");
        let mut core: RustdocCrate =
            serde_json::from_slice(&fs::read(&core_path).unwrap()).unwrap();
        core.index.insert(
            Id(100),
            item(
                100,
                Some("Result"),
                RustVisibility::Public,
                ItemEnum::Enum(rustdoc_types::Enum {
                    generics: Generics {
                        params: vec![binder("T"), binder("E")],
                        where_predicates: vec![],
                    },
                    has_stripped_variants: false,
                    variants: vec![],
                    impls: vec![],
                }),
            ),
        );
        core.paths.insert(
            Id(100),
            ItemSummary {
                crate_id: 0,
                path: vec!["core".into(), "result".into(), "Result".into()],
                kind: ItemKind::Enum,
            },
        );
        let ItemEnum::Module(module) = &mut core.index.get_mut(&core.root).unwrap().inner else {
            unreachable!()
        };
        module.items.push(Id(100));
        fs::write(&core_path, serde_json::to_vec(&core).unwrap()).unwrap();
        let std_path = root.path().join("std.json");
        let mut doc: RustdocCrate = serde_json::from_slice(&fs::read(&std_path).unwrap()).unwrap();
        doc.index.insert(
            Id(100),
            item(
                100,
                Some("Result"),
                RustVisibility::Public,
                ItemEnum::TypeAlias(rustdoc_types::TypeAlias {
                    type_: Type::ResolvedPath(RustdocPath {
                        args: Some(Box::new(GenericArgs::AngleBracketed {
                            args: vec![
                                GenericArg::Type(Type::Generic("T".into())),
                                GenericArg::Type(Type::ResolvedPath(path(102, "std::io::Error"))),
                            ],
                            constraints: vec![],
                        })),
                        ..path(101, "core::result::Result")
                    }),
                    generics: Generics {
                        params: vec![binder("T")],
                        where_predicates: vec![],
                    },
                }),
            ),
        );
        doc.paths.insert(
            Id(100),
            ItemSummary {
                crate_id: 0,
                path: vec!["std".into(), "io".into(), "Result".into()],
                kind: ItemKind::TypeAlias,
            },
        );
        doc.paths.insert(
            Id(101),
            ItemSummary {
                crate_id: 1,
                path: vec!["core".into(), "result".into(), "Result".into()],
                kind: ItemKind::Enum,
            },
        );
        doc.index.insert(
            Id(102),
            item(
                102,
                Some("Error"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: generics(),
                    impls: vec![],
                }),
            ),
        );
        doc.paths.insert(
            Id(102),
            ItemSummary {
                crate_id: 0,
                path: vec!["std".into(), "io".into(), "Error".into()],
                kind: ItemKind::Struct,
            },
        );
        let ItemEnum::Module(module) = &mut doc.index.get_mut(&doc.root).unwrap().inner else {
            unreachable!()
        };
        module.items.extend([Id(100), Id(102)]);
        fs::write(&std_path, serde_json::to_vec(&doc).unwrap()).unwrap();
        for include_core in [true, false] {
            let crates = if include_core {
                vec![
                    ("core".into(), "core.json".into()),
                    ("std".into(), "std.json".into()),
                ]
            } else {
                vec![("std".into(), "std.json".into())]
            };
            let paths = crates
                .iter()
                .map(|(_, path): &(String, String)| std::path::PathBuf::from(path))
                .collect::<Vec<_>>();
            let limits = ArtifactProducerLimits::default();
            let artifact = read_exact_source_set(root.path(), &paths, 3, 8, &limits).unwrap();
            let mut request = request(root.path().to_path_buf());
            request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
            request.activation[0].package = None;
            let pack = RustdocJsonPackProducer
                .produce_loaded_source_set(&request, &limits, None, &artifact, &crates)
                .pack
                .unwrap();
            let alias = pack
                .shards
                .iter()
                .find_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, .. } => {
                        types.iter().find(|ty| ty.name == "std.io.Result")
                    }
                    _ => None,
                })
                .unwrap();
            // #12213: selected source files do not prove dependency correspondence.
            assert!(alias.alias_target.is_none());
            assert_eq!(pack.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
            if include_core {
                compile_pack(&pack, &CompilerOptions::default()).unwrap();
            }
        }
    }

    fn generics() -> Generics {
        Generics {
            params: Vec::new(),
            where_predicates: Vec::new(),
        }
    }

    fn path(id: u32, path: &str) -> RustdocPath {
        RustdocPath {
            path: path.to_owned(),
            id: Id(id),
            args: None,
        }
    }

    fn function(inputs: Vec<(String, Type)>, output: Option<Type>, generics: Generics) -> Function {
        Function {
            sig: FunctionSignature {
                inputs,
                output,
                is_c_variadic: false,
            },
            generics,
            header: FunctionHeader {
                is_const: false,
                is_unsafe: false,
                is_async: false,
                abi: Abi::Rust,
            },
            has_body: true,
            default_unstable: None,
        }
    }

    fn typed_path(id: Id, path: &str, arguments: Vec<Type>) -> Type {
        Type::ResolvedPath(RustdocPath {
            path: path.to_owned(),
            id,
            args: Some(Box::new(GenericArgs::AngleBracketed {
                args: arguments.into_iter().map(GenericArg::Type).collect(),
                constraints: Vec::new(),
            })),
        })
    }

    fn rust_generic(name: &str) -> GenericParamDef {
        GenericParamDef {
            name: name.to_owned(),
            kind: GenericParamDefKind::Type {
                bounds: Vec::new(),
                default: None,
                is_synthetic: false,
            },
        }
    }

    fn hashmap_document(crate_name: &str) -> RustdocCrate {
        let key = Type::Generic("K".to_owned());
        let value = Type::Generic("V".to_owned());
        let mut index = std::collections::HashMap::new();
        index.insert(
            Id(0),
            item(
                0,
                Some(crate_name),
                RustVisibility::Default,
                ItemEnum::Module(Module {
                    is_crate: true,
                    items: vec![Id(1)],
                    is_stripped: false,
                }),
            ),
        );
        index.insert(
            Id(1),
            item(
                1,
                Some("HashMap"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: Generics {
                        params: vec![rust_generic("K"), rust_generic("V")],
                        where_predicates: Vec::new(),
                    },
                    impls: vec![Id(2)],
                }),
            ),
        );
        index.insert(
            Id(2),
            item(
                2,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: Generics {
                        params: vec![rust_generic("K"), rust_generic("V")],
                        where_predicates: Vec::new(),
                    },
                    provided_trait_methods: Vec::new(),
                    trait_: None,
                    for_: typed_path(
                        Id(1),
                        &format!("{crate_name}::collections::HashMap"),
                        vec![key.clone(), value.clone()],
                    ),
                    items: vec![Id(3), Id(4), Id(5)],
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: None,
                }),
            ),
        );
        index.insert(
            Id(3),
            item(
                3,
                Some("insert"),
                RustVisibility::Public,
                ItemEnum::Function(function(
                    vec![
                        ("self".to_owned(), Type::Generic("Self".to_owned())),
                        ("key".to_owned(), key.clone()),
                        ("value".to_owned(), value.clone()),
                    ],
                    Some(typed_path(
                        Id(100),
                        &format!("{crate_name}::option::Option"),
                        vec![value.clone()],
                    )),
                    generics(),
                )),
            ),
        );
        index.insert(
            Id(4),
            item(
                4,
                Some("get"),
                RustVisibility::Public,
                ItemEnum::Function(function(
                    vec![
                        ("self".to_owned(), Type::Generic("Self".to_owned())),
                        (
                            "key".to_owned(),
                            Type::BorrowedRef {
                                lifetime: None,
                                is_mutable: false,
                                type_: Box::new(key.clone()),
                            },
                        ),
                    ],
                    Some(typed_path(
                        Id(100),
                        &format!("{crate_name}::option::Option"),
                        vec![Type::BorrowedRef {
                            lifetime: None,
                            is_mutable: false,
                            type_: Box::new(value.clone()),
                        }],
                    )),
                    generics(),
                )),
            ),
        );
        index.insert(
            Id(5),
            item(
                5,
                Some("get_mut"),
                RustVisibility::Public,
                ItemEnum::Function(function(
                    vec![
                        ("self".to_owned(), Type::Generic("Self".to_owned())),
                        (
                            "key".to_owned(),
                            Type::BorrowedRef {
                                lifetime: None,
                                is_mutable: false,
                                type_: Box::new(key),
                            },
                        ),
                    ],
                    Some(typed_path(
                        Id(100),
                        &format!("{crate_name}::option::Option"),
                        vec![Type::BorrowedRef {
                            lifetime: None,
                            is_mutable: true,
                            type_: Box::new(value),
                        }],
                    )),
                    generics(),
                )),
            ),
        );
        let paths = [1, 3, 4, 5]
            .into_iter()
            .zip([
                &format!("{crate_name}::collections::HashMap"),
                &format!("{crate_name}::collections::HashMap::insert"),
                &format!("{crate_name}::collections::HashMap::get"),
                &format!("{crate_name}::collections::HashMap::get_mut"),
            ])
            .map(|(id, item_path)| {
                let kind = if id == 1 {
                    ItemKind::Struct
                } else {
                    ItemKind::Function
                };
                (
                    Id(id),
                    ItemSummary {
                        crate_id: 0,
                        path: item_path.split("::").map(str::to_owned).collect(),
                        kind,
                    },
                )
            })
            .collect();
        RustdocCrate {
            root: Id(0),
            crate_version: Some("1.0.0".to_owned()),
            includes_private: false,
            index,
            paths,
            external_crates: std::collections::HashMap::new(),
            target: Target {
                triple: "x86_64-unknown-linux-gnu".to_owned(),
                target_features: Vec::new(),
            },
            format_version: RUSTDOC_FORMAT_VERSION,
        }
    }

    fn hashmap_request(path: std::path::PathBuf, crate_name: &str) -> ArtifactProductionRequest {
        let mut request = request(path);
        request.pack_id = format!("cargo.{crate_name}");
        request.activation[0].package = Some(NameSelector {
            name: crate_name.to_owned(),
            version: Some("=1.0.0".to_owned()),
        });
        request
    }

    fn hashmap_production() -> ArtifactProduction {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&hashmap_document("std")).unwrap(),
        )
        .unwrap();
        RustdocJsonPackProducer.produce(
            &hashmap_request(file.path().to_path_buf(), "std"),
            &ArtifactProducerLimits::default(),
            None,
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12734: erased impl identities shared stability; borrowed Self lost constraints"
    )]
    fn native_artifact_effective_stability() {
        // The fixture crosses the real JSON decoder and authored model boundary.
        // It uses the format-61 typed fixture, serialized to an artifact on disk.
        let stable = serde_json::json!({"feature":"base", "level":{"stable":{"since":"1.0.0"}}});
        let unstable = serde_json::json!({"feature":"experimental", "level":"unstable"});
        for case in 0..21 {
            let mut json = serde_json::to_value(hashmap_document("std")).unwrap();
            for item in json["index"].as_object_mut().unwrap().values_mut() {
                item["stability"] = stable.clone();
            }
            let expected = match case {
                0 | 7 | 9 | 18 | 19 => RustStability::Stable {
                    since: GuardVersion::new(1, 0, 0),
                },
                1 | 3 | 6 | 11 | 13 | 16 => RustStability::Uncertified,
                2 | 8 | 10 | 12 | 20 => RustStability::unstable(vec!["experimental".into()]),
                4 => RustStability::Stable {
                    since: GuardVersion::new(1, 75, 0),
                },
                5 => RustStability::Stable {
                    since: GuardVersion::new(1, 0, 0),
                },
                17 => RustStability::Stable {
                    since: GuardVersion::new(1, 90, 0),
                },
                14 => RustStability::unstable(vec!["a".into(), "b".into()]),
                15 => RustStability::unstable(vec!["a".into()]),
                _ => unreachable!(),
            };
            match case {
                1 => {
                    json["index"]["3"]["stability"] =
                        serde_json::json!({"feature":"base", "level":{"stable":{"since":null}}})
                }
                2 => json["index"]["3"]["stability"] = unstable.clone(),
                3 => json["index"]["3"]["stability"] = serde_json::Value::Null,
                4 => {
                    json["index"]["2"]["stability"]["level"]["stable"]["since"] =
                        serde_json::json!("1.75.0")
                }
                5 => json["index"]["2"]["stability"] = serde_json::Value::Null,
                6 | 8 | 12 | 13 | 17 | 18 | 19 | 20 => {
                    if case == 6 {
                        json["index"]["2"]["stability"] = serde_json::Value::Null;
                    }
                    json["index"]["2"]["inner"]["impl"]["trait"] =
                        serde_json::json!({"path":"std::Example", "id":20, "args":null});
                    let mut trait_item = json["index"]["1"].clone();
                    trait_item["id"] = serde_json::json!(20);
                    trait_item["name"] = serde_json::json!("Example");
                    trait_item["inner"] = serde_json::json!({"trait":{
                        "is_auto":false,"is_unsafe":false,"is_dyn_compatible":true,
                        "items":[21],"generics":{"params":[],"where_predicates":[]},
                        "bounds":[],"implementations":[2]
                    }});
                    let mut member = json["index"]["3"].clone();
                    member["id"] = serde_json::json!(21);
                    json["paths"]["20"] =
                        serde_json::json!({"crate_id":0,"path":["std","Example"],"kind":"trait"});
                    if matches!(case, 6 | 12 | 13) {
                        json["index"]["1"]["stability"]["level"]["stable"]["since"] =
                            serde_json::json!("1.75.0");
                    }
                    if case == 17 {
                        json["index"]["1"]["stability"]["level"]["stable"]["since"] =
                            serde_json::json!("1.75.0");
                        json["index"]["2"]["stability"]["level"]["stable"]["since"] =
                            serde_json::json!("1.90.0");
                    }
                    if case == 12 {
                        trait_item["stability"] = unstable.clone();
                    }
                    json["index"]["20"] = trait_item;
                    json["index"]["21"] = member;
                    json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 20]);
                    if case == 13 {
                        // A matching foreign path without correspondence is no proof.
                        json["index"].as_object_mut().unwrap().remove("20");
                        json["index"].as_object_mut().unwrap().remove("21");
                        json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1]);
                        json["paths"]["20"]["crate_id"] = serde_json::json!(1);
                    }
                    if case == 19 {
                        json["index"]["2"]["inner"]["impl"]["generics"] = serde_json::json!({
                            "params":[{"name":"T","kind":{"type":{
                                "bounds":[{"trait_bound":{"trait":{"path":"std::Example","id":20,"args":null},"generic_params":[],"modifier":"none"}}],
                                "default":null,"is_synthetic":false
                            }}}],"where_predicates":[]
                        });
                        let reference = serde_json::json!({"borrowed_ref":{"lifetime":null,"is_mutable":false,"type":{"generic":"T"}}});
                        json["index"]["2"]["inner"]["impl"]["for"] = reference;
                        json["index"]["1"]["inner"]["struct"]["impls"] = serde_json::json!([]);
                        for id in ["3", "21"] {
                            json["index"][id]["inner"]["function"]["sig"]["inputs"] =
                                serde_json::json!([]);
                            json["index"][id]["inner"]["function"]["sig"]["output"] =
                                serde_json::Value::Null;
                        }
                    }
                    if case == 20 {
                        // Root through the stable trait; only inner Self adds a gate.
                        json["index"]["1"]["inner"]["struct"]["impls"] = serde_json::json!([]);
                        let inner = json["index"]["2"]["inner"]["impl"]["for"].clone();
                        json["index"]["2"]["inner"]["impl"]["for"] = serde_json::json!({"borrowed_ref":{"lifetime":null,"is_mutable":false,"type":inner}});
                        json["index"]["1"]["stability"] = unstable.clone();
                    }
                    if case == 18 {
                        // Different predicates erase to the same unknown bound.
                        json["index"]["2"]["inner"]["impl"]["generics"]["where_predicates"] = serde_json::json!([
                            {"eq_predicate":{"lhs":{"primitive":"u8"},"rhs":{"type":{"primitive":"u16"}}}}
                        ]);
                        let mut other = json["index"]["2"].clone();
                        other["id"] = serde_json::json!(22);
                        other["stability"] = unstable.clone();
                        other["inner"]["impl"]["items"] = serde_json::json!([]);
                        other["inner"]["impl"]["generics"]["where_predicates"][0]["eq_predicate"]
                            ["rhs"]["type"]["primitive"] = serde_json::json!("u32");
                        json["index"]["22"] = other;
                        json["index"]["1"]["inner"]["struct"]["impls"] = serde_json::json!([2, 22]);
                        json["index"]["20"]["inner"]["trait"]["implementations"] =
                            serde_json::json!([2, 22]);
                    }
                    if case == 8 {
                        // Trait id 1 wins parent_index over Self type id 40.
                        // Both list impl 2; its stable member must still see
                        // the implementing type's explicit instability.
                        let mut self_type = json["index"]["1"].take();
                        self_type["id"] = serde_json::json!(40);
                        self_type["stability"] = unstable.clone();
                        let mut trait_item = json["index"]["20"].take();
                        trait_item["id"] = serde_json::json!(1);
                        json["index"]["1"] = trait_item;
                        json["index"]["40"] = self_type;
                        json["index"].as_object_mut().unwrap().remove("20");
                        json["paths"]["40"] = json["paths"]["1"].take();
                        json["paths"]["1"] = json["paths"]["20"].take();
                        json["paths"].as_object_mut().unwrap().remove("20");
                        json["index"]["2"]["inner"]["impl"]["trait"]["id"] = serde_json::json!(1);
                        json["index"]["2"]["inner"]["impl"]["for"]["resolved_path"]["id"] =
                            serde_json::json!(40);
                        json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 40]);
                    }
                }
                7 | 9 | 10 | 11 => {
                    let mut module = json["index"]["0"].clone();
                    module["id"] = serde_json::json!(30);
                    module["name"] = serde_json::json!("experimental");
                    module["visibility"] = serde_json::json!("public");
                    module["stability"] = unstable.clone();
                    module["inner"]["module"]["is_crate"] = serde_json::json!(false);
                    module["inner"]["module"]["items"] = serde_json::json!([31]);
                    let mut export = module.clone();
                    export["id"] = serde_json::json!(31);
                    export["name"] = serde_json::json!("Map");
                    export["stability"] = stable.clone();
                    export["inner"] = serde_json::json!({"use":{"source":"std::HashMap","name":"Map","id":1,"is_glob":false}});
                    json["index"]["30"] = module;
                    json["index"]["31"] = export;
                    json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 30]);
                    if case == 9 {
                        json["index"]["30"]["stability"] = serde_json::json!({"feature":"later", "level":{"stable":{"since":"1.75.0"}}});
                    }
                    if matches!(case, 10 | 11) {
                        let mut private = json["index"]["30"].clone();
                        private["id"] = serde_json::json!(40);
                        private["name"] = serde_json::json!("private");
                        private["visibility"] = serde_json::json!("default");
                        private["stability"] = stable.clone();
                        private["inner"]["module"]["items"] = serde_json::json!([1]);
                        json["index"]["40"] = private;
                        json["index"]["0"]["inner"]["module"]["items"] =
                            serde_json::json!([30, 40]);
                    }
                    if case == 11 {
                        let mut unknown = json["index"]["30"].clone();
                        unknown["id"] = serde_json::json!(50);
                        unknown["name"] = serde_json::json!("unknown");
                        unknown["stability"] = serde_json::Value::Null;
                        unknown["inner"]["module"]["items"] = serde_json::json!([51]);
                        let mut export = json["index"]["31"].clone();
                        export["id"] = serde_json::json!(51);
                        json["index"]["50"] = unknown;
                        json["index"]["51"] = export;
                        json["index"]["0"]["inner"]["module"]["items"] =
                            serde_json::json!([30, 40, 50]);
                    }
                }
                14 | 16 => {
                    json["index"]["3"]["stability"] =
                        serde_json::json!({"feature":"a","level":"unstable"});
                    json["index"]["2"]["stability"] = if case == 14 {
                        serde_json::json!({"feature":"b","level":"unstable"})
                    } else {
                        serde_json::Value::Null
                    };
                    if case == 16 {
                        json["index"]["1"]["stability"] = serde_json::Value::Null;
                    }
                }
                15 => {
                    let mut defining = json["index"]["0"].clone();
                    defining["id"] = serde_json::json!(40);
                    defining["name"] = serde_json::json!("defining");
                    defining["visibility"] = serde_json::json!("public");
                    defining["stability"] = serde_json::json!({"feature":"a","level":"unstable"});
                    defining["inner"]["module"]["is_crate"] = serde_json::json!(false);
                    defining["inner"]["module"]["items"] = serde_json::json!([1]);
                    json["index"]["40"] = defining;
                    let mut module = json["index"]["0"].clone();
                    module["id"] = serde_json::json!(30);
                    module["name"] = serde_json::json!("alternative");
                    module["visibility"] = serde_json::json!("public");
                    module["stability"] = serde_json::json!({"feature":"b","level":"unstable"});
                    module["inner"]["module"]["is_crate"] = serde_json::json!(false);
                    module["inner"]["module"]["items"] = serde_json::json!([31]);
                    let mut export = module.clone();
                    export["id"] = serde_json::json!(31);
                    export["name"] = serde_json::json!("Map");
                    export["stability"] = serde_json::json!({"feature":"c","level":"unstable"});
                    export["inner"] = serde_json::json!({"use":{"source":"std::HashMap","name":"Map","id":1,"is_glob":false}});
                    json["index"]["30"] = module;
                    json["index"]["31"] = export;
                    json["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([40, 30]);
                }
                _ => {}
            }
            let file = tempfile::NamedTempFile::new().unwrap();
            fs::write(file.path(), serde_json::to_vec(&json).unwrap()).unwrap();
            let request = hashmap_request(file.path().to_path_buf(), "std");
            let product =
                RustdocJsonPackProducer.produce(&request, &ArtifactProducerLimits::default(), None);
            let pack = product
                .pack
                .unwrap_or_else(|| panic!("case {case}: {:?}", product.diagnostics));
            if !matches!(case, 19 | 20) {
                let found = pack
                    .shards
                    .iter()
                    .flat_map(|shard| match &shard.payload {
                        AuthoredPayload::DeclarationFacts { members, .. } => {
                            members.iter().collect::<Vec<_>>()
                        }
                        _ => Vec::new(),
                    })
                    .find(|member| {
                        member.name == "insert"
                            && (!matches!(case, 6 | 8 | 12 | 13 | 17)
                                || member.implemented_trait.is_some())
                    })
                    .expect("insert member");
                assert_eq!(
                    found.rust_stability.as_ref(),
                    Some(&expected),
                    "case {case}"
                );
            }
            if case == 18 {
                let implementations = pack
                    .shards
                    .iter()
                    .flat_map(|shard| match &shard.payload {
                        AuthoredPayload::DeclarationFacts { types, .. } => types
                            .iter()
                            .flat_map(|ty| {
                                ty.implemented_traits.iter().chain(
                                    ty.generic_trait_impls
                                        .iter()
                                        .map(|rule| &rule.implementation),
                                )
                            })
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    })
                    .collect::<Vec<_>>();
                assert!(!implementations.is_empty());
                for implementation in implementations {
                    assert_eq!(
                        implementation.rust_stability,
                        Some(RustStability::Uncertified),
                        "erased distinct implementations must not share a usable certificate"
                    );
                }
            }
            if matches!(case, 6 | 8 | 12 | 13 | 17 | 19 | 20) {
                let implementation = pack
                    .shards
                    .iter()
                    .flat_map(|shard| match &shard.payload {
                        AuthoredPayload::DeclarationFacts { types, .. } => types
                            .iter()
                            .flat_map(|ty| {
                                ty.implemented_traits.iter().chain(
                                    ty.generic_trait_impls
                                        .iter()
                                        .map(|rule| &rule.implementation),
                                )
                            })
                            .collect::<Vec<_>>(),
                        _ => Vec::new(),
                    })
                    .next()
                    .expect("implemented trait fact");
                assert_eq!(
                    implementation.rust_stability.as_ref(),
                    Some(&expected),
                    "implementation case {case}"
                );
            }
            if matches!(case, 7 | 9 | 10 | 11) {
                let directory = tempfile::tempdir().unwrap();
                let mut definition = json.clone();
                let mut facade = json.clone();
                facade["index"]
                    .as_object_mut()
                    .unwrap()
                    .retain(|id, _| matches!(id.as_str(), "0" | "30" | "31" | "50" | "51"));
                facade["index"]["0"]["name"] = serde_json::json!("facade");
                facade["index"]["0"]["inner"]["module"]["items"] = if case == 11 {
                    serde_json::json!([50])
                } else {
                    serde_json::json!([30])
                };
                facade["paths"] = serde_json::json!({"200":{"crate_id":1,"path":["std","collections","HashMap"],"kind":"struct"}});
                facade["external_crates"] = serde_json::json!({"1":{"name":"std","html_root_url":null,"path":directory.path().join("libstd.rmeta")}});
                if case == 11 {
                    facade["index"].as_object_mut().unwrap().remove("30");
                    facade["index"].as_object_mut().unwrap().remove("31");
                    facade["index"]["51"]["inner"]["use"]["id"] = serde_json::json!(200);
                    definition["index"].as_object_mut().unwrap().remove("50");
                    definition["index"].as_object_mut().unwrap().remove("51");
                    definition["index"]["0"]["inner"]["module"]["items"] =
                        serde_json::json!([30, 40]);
                } else if case == 10 {
                    facade["index"]["31"]["inner"]["use"]["id"] = serde_json::json!(200);
                } else {
                    facade["index"]["31"]["inner"]["use"]["id"] = serde_json::json!(200);
                    definition["index"].as_object_mut().unwrap().remove("30");
                    definition["index"].as_object_mut().unwrap().remove("31");
                    definition["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1]);
                }
                if matches!(case, 7 | 9) {
                    // Rustdoc can repeat one impl in multiple source documents.
                    // The duplicate member is a route alternative too.
                    facade["index"]["2"] = definition["index"]["2"].clone();
                    facade["index"]["3"] = definition["index"]["3"].clone();
                    facade["index"]["2"]["inner"]["impl"]["for"]["resolved_path"]["id"] =
                        serde_json::json!(200);
                    facade["index"]["2"]["inner"]["impl"]["items"] = serde_json::json!([3]);
                    facade["index"]["2"]["stability"] = facade["index"]["30"]["stability"].clone();
                    facade["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([2, 30]);
                }
                fs::write(
                    directory.path().join("std.json"),
                    serde_json::to_vec(&definition).unwrap(),
                )
                .unwrap();
                fs::write(
                    directory.path().join("facade.json"),
                    serde_json::to_vec(&facade).unwrap(),
                )
                .unwrap();
                let limits = ArtifactProducerLimits::default();
                let paths = ["std.json", "facade.json"].map(std::path::PathBuf::from);
                let artifact =
                    read_exact_source_set(directory.path(), &paths, 2, 8, &limits).unwrap();
                let mut request = hashmap_request(directory.path().join("stdlib"), "std");
                request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
                request.activation[0].package = None;
                request.activation[0].module = None;
                let production = RustdocJsonPackProducer.produce_loaded_source_set(
                    &request,
                    &limits,
                    None,
                    &artifact,
                    &[
                        ("std".into(), "std.json".into()),
                        ("facade".into(), "facade.json".into()),
                    ],
                );
                let pack = production.pack.unwrap_or_else(|| {
                    panic!("cross-document case {case}: {:?}", production.diagnostics)
                });
                assert!(pack.shards.iter().any(|shard| matches!(&shard.payload,
                    AuthoredPayload::DeclarationFacts { types, .. } if types.iter().any(|fact| fact.name == "facade")
                )), "facade must participate in cross-document case {case}");
                let found = pack
                    .shards
                    .iter()
                    .flat_map(|shard| match &shard.payload {
                        AuthoredPayload::DeclarationFacts { members, .. } => {
                            members.iter().collect::<Vec<_>>()
                        }
                        _ => Vec::new(),
                    })
                    .find(|member| member.name == "insert")
                    .expect("cross-document insert");
                assert_eq!(
                    found.rust_stability.as_ref(),
                    Some(&if matches!(case, 7 | 9) {
                        RustStability::Uncertified
                    } else {
                        RustStability::unstable(vec!["experimental".into()])
                    }),
                    "unproven cross-document case {case}"
                );
            }
            // Legacy certificates cannot turn even present metadata into a
            // native stability proof. The uncertified table remains intact.
            json["_bifrost_conversion"] = serde_json::json!({
                "producer_contract": RUSTDOC_PRODUCER_CONTRACT,
                "uncertified_fields": ["Item::stability"]
            });
            fs::write(file.path(), serde_json::to_vec(&json).unwrap()).unwrap();
            let converted = RustdocJsonPackProducer
                .produce(&request, &ArtifactProducerLimits::default(), None)
                .pack
                .unwrap();
            for shard in &converted.shards {
                if let AuthoredPayload::DeclarationFacts { types, members, .. } = &shard.payload {
                    assert!(
                        types
                            .iter()
                            .all(|fact| fact.rust_stability == Some(RustStability::Uncertified))
                    );
                    assert!(
                        members
                            .iter()
                            .all(|fact| fact.rust_stability == Some(RustStability::Uncertified))
                    );
                    assert!(
                        types
                            .iter()
                            .flat_map(|ty| &ty.implemented_traits)
                            .all(|fact| fact.rust_stability == Some(RustStability::Uncertified))
                    );
                }
            }
        }
    }

    #[test]
    fn conversion_certificate_is_parser_and_pack_neutral() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let request = hashmap_request(file.path().to_path_buf(), "std");
        let plain = serde_json::to_value(hashmap_document("std")).unwrap();
        fs::write(file.path(), serde_json::to_vec(&plain).unwrap()).unwrap();
        let mut plain_pack = RustdocJsonPackProducer
            .produce(&request, &ArtifactProducerLimits::default(), None)
            .pack
            .expect("plain document produces a pack");
        let mut converted = plain.clone();
        converted["_bifrost_conversion"] = serde_json::json!({
            "producer_contract": RUSTDOC_PRODUCER_CONTRACT,
            "uncertified_fields": ["Item::stability"]
        });
        let parsed: RustdocCrate = serde_json::from_value(converted.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), plain);
        fs::write(file.path(), serde_json::to_vec(&converted).unwrap()).unwrap();
        let mut converted_pack = RustdocJsonPackProducer
            .produce(&request, &ArtifactProducerLimits::default(), None)
            .pack
            .expect("converted document produces a pack");
        // The input digest intentionally changes; compare the authored pack
        // after removing only its artifact identity references.
        assert_ne!(converted_pack.extraction, plain_pack.extraction);
        for pack in [&mut plain_pack, &mut converted_pack] {
            pack.extraction = None;
            for shard in &mut pack.shards {
                for selector in &mut shard.activation {
                    selector.artifact_sha256 = None;
                }
            }
        }
        assert_eq!(converted_pack, plain_pack);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12357: unselected sysroot archive members were decompressed without byte accounting"
    )]
    fn sysroot_archive_unselected_bytes_count_against_the_limit() {
        use super::super::rustdoc_sysroot::VerifiedSysrootDocuments;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::model::{
            RustSysrootProvenance, RustToolchainChannel, RustToolchainIdentity, RustdocComponent,
        };
        // The selected documents total under 30 KiB and the archive is under
        // 3 KiB, but an unselected 1 MiB member of zeros must still count.
        let archive: &[u8] =
            include_bytes!("../../../tests/fixtures/rustdoc-sysroot/unselected-padding.tar.xz");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("core.json"), b"{}").unwrap();
        let artifact = read_exact_source_set(
            dir.path(),
            &[std::path::PathBuf::from("core.json")],
            1,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let pins = vec![(
            "core.json".to_owned(),
            RustSysrootProvenance {
                toolchain: RustToolchainIdentity {
                    release: "1.0.0".into(),
                    channel: RustToolchainChannel::Stable,
                    date: "2026-08-23".into(),
                    commit: "0".repeat(40),
                },
                component: RustdocComponent::RustDocsJsonPreview,
                target: "x86_64-unknown-linux-gnu".into(),
                archive_sha256: lower_hex_string(&sha256_bytes(archive)),
                archive_member: "dist/rust-docs-json-preview/share/doc/rust/json/core.json".into(),
            },
        )];
        let limits = ArtifactProducerLimits {
            max_artifact_bytes: 64 * 1024,
            ..ArtifactProducerLimits::default()
        };
        let Err(error) = VerifiedSysrootDocuments::verify(archive, &artifact, &pins, &limits)
        else {
            panic!("an archive that decompresses past the limit must be refused");
        };
        assert!(error.contains("exceed byte limit"), "{error}");
        let count = error
            .split_whitespace()
            .find_map(|word| word.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("the refusal reports its byte count: {error}"));
        assert!(count > limits.max_artifact_bytes, "{error}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12734: inlined foreign IDs bypassed verified defining-document correspondence"
    )]
    fn stability_links_require_selected_sysroot_correspondence() {
        use super::super::rustdoc_sysroot::VerifiedSysrootDocuments;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::model::{
            RustSysrootProvenance, RustToolchainChannel, RustToolchainIdentity, RustdocComponent,
        };
        use std::io::Write;

        let stable = serde_json::json!({"feature":"base","level":{"stable":{"since":"1.0.0"}}});
        for (proven, selected_stable, inlined) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (false, false, true),
            (true, false, true),
            (true, true, true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let mut core = serde_json::to_value(hashmap_document("core")).unwrap();
            let mut client = serde_json::to_value(hashmap_document("std")).unwrap();
            for document in [&mut core, &mut client] {
                for item in document["index"].as_object_mut().unwrap().values_mut() {
                    item["stability"] = stable.clone();
                }
                document["index"]
                    .as_object_mut()
                    .unwrap()
                    .retain(|id, _| matches!(id.as_str(), "0" | "1" | "2" | "3"));
                document["paths"]
                    .as_object_mut()
                    .unwrap()
                    .retain(|id, _| matches!(id.as_str(), "1" | "3"));
            }
            let generics = core["index"]["1"]["inner"]["struct"]["generics"].clone();
            core["index"].as_object_mut().unwrap().remove("2");
            core["index"]["1"]["name"] = serde_json::json!("Traverse");
            core["index"]["1"]["inner"] = serde_json::json!({"trait":{
                "is_auto":false,"is_unsafe":false,"is_dyn_compatible":true,
                "items":[3],"generics":generics,"bounds":[],"implementations":[]
            }});
            core["paths"]["1"] =
                serde_json::json!({"crate_id":0,"path":["core","Traverse"],"kind":"trait"});
            core["paths"]["3"] = serde_json::json!({"crate_id":0,"path":["core","Traverse","insert"],"kind":"function"});
            if !selected_stable {
                core["index"]["1"]["stability"] =
                    serde_json::json!({"feature":"chosen_gate","level":"unstable"});
            }
            client["index"]["1"]["name"] = serde_json::json!("Widget");
            client["paths"]["1"]["path"] = serde_json::json!(["std", "Widget"]);
            client["paths"]["3"]["path"] = serde_json::json!(["std", "Widget", "insert"]);
            client["index"]["2"]["inner"]["impl"]["items"] = serde_json::json!([3]);
            client["index"]["2"]["inner"]["impl"]["for"]["resolved_path"]["path"] =
                serde_json::json!("std::Widget");
            let mut trait_path =
                client["index"]["2"]["inner"]["impl"]["for"]["resolved_path"].clone();
            trait_path["id"] = serde_json::json!(200);
            trait_path["path"] = serde_json::json!("core::Traverse");
            client["index"]["2"]["inner"]["impl"]["trait"] = trait_path;
            client["paths"]["200"] =
                serde_json::json!({"crate_id":1,"path":["core","Traverse"],"kind":"trait"});
            client["external_crates"] = serde_json::json!({"1":{"name":"core","html_root_url":null,"path":directory.path().join("libcore.rmeta")}});

            if inlined {
                let mut trait_item = core["index"]["1"].clone();
                trait_item["id"] = serde_json::json!(200);
                trait_item["crate_id"] = serde_json::json!(1);
                trait_item["stability"] = stable.clone();
                trait_item["inner"]["trait"]["items"] = serde_json::json!([201]);
                let mut member = core["index"]["3"].clone();
                member["id"] = serde_json::json!(201);
                member["crate_id"] = serde_json::json!(1);
                member["stability"] =
                    serde_json::json!({"feature":"inline_decoy","level":"unstable"});
                client["index"]["200"] = trait_item;
                client["index"]["201"] = member;
            }

            // This unrelated dependency has a different version and a colliding
            // qualified trait path. It has no compiler-distribution receipt.
            let mut decoy = core.clone();
            decoy["index"]["0"]["name"] = serde_json::json!("alloc");
            decoy["crate_version"] = serde_json::json!("2.0.0");
            decoy["index"]["1"]["stability"] = if selected_stable {
                serde_json::json!({"feature":"decoy_gate","level":"unstable"})
            } else {
                stable.clone()
            };
            // A free function is visible only through std's verified reexport.
            let mut function = core["index"]["3"].clone();
            function["id"] = serde_json::json!(50);
            function["name"] = serde_json::json!("exchange");
            function["inner"]["function"]["sig"]["inputs"] = serde_json::json!([]);
            function["stability"] = core["index"]["1"]["stability"].clone();
            core["index"]["50"] = function.clone();
            core["paths"]["50"] = serde_json::json!({"crate_id":0,"path":["core","uncertain","exchange"],"kind":"function"});
            let mut uncertain_module = core["index"]["0"].clone();
            uncertain_module["id"] = serde_json::json!(60);
            uncertain_module["name"] = serde_json::json!("uncertain");
            uncertain_module["visibility"] = serde_json::json!("public");
            uncertain_module["stability"] = serde_json::Value::Null;
            uncertain_module["inner"]["module"]["is_crate"] = serde_json::json!(false);
            uncertain_module["inner"]["module"]["items"] = serde_json::json!([50]);
            core["index"]["60"] = uncertain_module;
            core["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 60]);

            decoy["index"]["50"] = function;
            decoy["index"]["50"]["stability"] = decoy["index"]["1"]["stability"].clone();
            decoy["paths"]["50"] = core["paths"]["50"].clone();
            let mut export = client["index"]["0"].clone();
            export["id"] = serde_json::json!(51);
            export["name"] = serde_json::json!("exchange");
            export["visibility"] = serde_json::json!("public");
            export["inner"] = serde_json::json!({"use":{"source":"core::uncertain::exchange","name":"exchange","id":250,"is_glob":false}});
            client["index"]["51"] = export;
            client["paths"]["250"] = serde_json::json!({"crate_id":1,"path":["core","uncertain","exchange"],"kind":"function"});
            client["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([1, 51]);
            let documents = [("core", core), ("std", client), ("alloc", decoy)];
            let mut source_bytes = Vec::new();
            for (name, document) in documents {
                let bytes = serde_json::to_vec(&document).unwrap();
                fs::write(directory.path().join(format!("{name}.json")), &bytes).unwrap();
                source_bytes.push((name, bytes));
            }
            let mut archive = tar::Builder::new(Vec::new());
            let metadata = [
                ("dist/version", b"1.0.0 (000000000 2026-08-23)".as_slice()),
                (
                    "dist/git-commit-hash",
                    b"0000000000000000000000000000000000000000".as_slice(),
                ),
                ("dist/components", b"rust-docs-json-preview\n".as_slice()),
            ];
            for (name, bytes) in metadata
                .into_iter()
                .map(|(name, bytes)| (name.to_owned(), bytes))
                .chain(
                    source_bytes
                        .iter()
                        .filter(|(name, _)| *name != "alloc")
                        .map(|(name, bytes)| {
                            (
                                format!(
                                    "dist/rust-docs-json-preview/share/doc/rust/json/{name}.json"
                                ),
                                bytes.as_slice(),
                            )
                        }),
                )
            {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                archive.append_data(&mut header, name, bytes).unwrap();
            }
            let tar_bytes = archive.into_inner().unwrap();
            let mut encoder =
                lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).unwrap();
            encoder.write_all(&tar_bytes).unwrap();
            let archive = encoder.finish().unwrap();
            let archive_sha256 = lower_hex_string(&sha256_bytes(&archive));
            let limits = ArtifactProducerLimits::default();
            let paths = ["core.json", "std.json", "alloc.json"].map(std::path::PathBuf::from);
            let artifact = read_exact_source_set(directory.path(), &paths, 3, 8, &limits).unwrap();
            let pins = ["core", "std"].map(|name| {
                (
                    format!("{name}.json"),
                    RustSysrootProvenance {
                        toolchain: RustToolchainIdentity {
                            release: "1.0.0".into(),
                            channel: RustToolchainChannel::Stable,
                            date: "2026-08-23".into(),
                            commit: "0".repeat(40),
                        },
                        component: RustdocComponent::RustDocsJsonPreview,
                        target: "x86_64-unknown-linux-gnu".into(),
                        archive_sha256: archive_sha256.clone(),
                        archive_member: format!(
                            "dist/rust-docs-json-preview/share/doc/rust/json/{name}.json"
                        ),
                    },
                )
            });
            let verified =
                VerifiedSysrootDocuments::verify(&archive, &artifact, &pins, &limits).unwrap();
            let crates =
                ["core", "std", "alloc"].map(|name| (name.to_owned(), format!("{name}.json")));
            let mut request = hashmap_request(directory.path().join("stdlib"), "std");
            request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
            request.activation[0].package = None;
            request.activation[0].module = None;
            let production = if proven {
                RustdocJsonPackProducer.produce_verified_source_set(
                    &request, &limits, None, &artifact, &crates, &verified,
                )
            } else {
                RustdocJsonPackProducer
                    .produce_loaded_source_set(&request, &limits, None, &artifact, &crates)
            };
            let pack = production.pack.unwrap_or_else(|| {
                panic!(
                    "proof={proven}, selected={selected_stable}: {:?}",
                    production.diagnostics
                )
            });
            let member = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { members, .. } => {
                        members.iter().collect::<Vec<_>>()
                    }
                    _ => Vec::new(),
                })
                .find(|member| member.name == "insert" && member.implemented_trait.is_some())
                .expect("impl member");
            let expected = if !proven {
                RustStability::Uncertified
            } else if selected_stable {
                RustStability::Stable {
                    since: GuardVersion::new(1, 0, 0),
                }
            } else {
                RustStability::unstable(vec!["chosen_gate".into()])
            };
            let function = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { members, .. } => {
                        members.iter().collect::<Vec<_>>()
                    }
                    _ => Vec::new(),
                })
                .find(|member| member.name == "exchange")
                .expect("free function");
            assert_eq!(
                function.rust_stability.as_ref(),
                Some(&expected),
                "free function proof={proven}, selected={selected_stable}"
            );
            assert_eq!(
                member.rust_stability.as_ref(),
                Some(&expected),
                "proof={proven}, selected={selected_stable}"
            );
            let implementation = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, .. } => types
                        .iter()
                        .flat_map(|ty| &ty.implemented_traits)
                        .collect::<Vec<_>>(),
                    _ => Vec::new(),
                })
                .next()
                .expect("proven implementation fact");
            assert_eq!(
                implementation.rust_stability.as_ref(),
                Some(&expected),
                "impl proof={proven}, selected={selected_stable}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12213: sysroot trait roots lost cross-document identity"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12213: known hierarchy roots with Unknown arguments produced unpublishable stdlib packs"
    )]
    fn verified_sysroot_correspondence_boundary() {
        use super::super::rustdoc_sysroot::VerifiedSysrootDocuments;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::model::{
            RustSysrootProvenance, RustToolchainChannel, RustToolchainIdentity, RustdocComponent,
        };
        use std::io::Read;
        for scenario in [
            "verified",
            "dependency_core",
            "ambiguous",
            "toolchain_mismatch",
            "unselected_core_proof",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let archive: &[u8] = if scenario == "ambiguous" {
                include_bytes!("../../../tests/fixtures/rustdoc-sysroot/ambiguous.tar.xz")
            } else {
                include_bytes!("../../../tests/fixtures/rustdoc-sysroot/verified.tar.xz")
            };
            let crates =
                ["core", "alloc", "std"].map(|name| (name.to_owned(), format!("{name}.json")));
            for entry in tar::Archive::new(lzma_rust2::XzReader::new(
                std::io::Cursor::new(archive),
                false,
            ))
            .entries()
            .unwrap()
            {
                let mut entry = entry.unwrap();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                let Some(name) =
                    path.strip_prefix("dist/rust-docs-json-preview/share/doc/rust/json/")
                else {
                    continue;
                };
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                std::fs::write(dir.path().join(name), bytes).unwrap();
            }
            let digest = lower_hex_string(&sha256_bytes(archive));
            let limits = ArtifactProducerLimits::default();
            let mut paths = crates
                .iter()
                .map(|(_, path)| std::path::PathBuf::from(path))
                .collect::<Vec<_>>();
            if scenario == "unselected_core_proof" {
                let original = std::fs::read(dir.path().join("core.json")).unwrap();
                std::fs::write(dir.path().join("genuine-core.json"), &original).unwrap();
                let mut dependency: serde_json::Value = serde_json::from_slice(&original).unwrap();
                dependency["crate_version"] = serde_json::json!("2.0.0");
                std::fs::write(
                    dir.path().join("core.json"),
                    serde_json::to_vec(&dependency).unwrap(),
                )
                .unwrap();
                paths.push(std::path::PathBuf::from("genuine-core.json"));
            }
            let artifact = read_exact_source_set(dir.path(), &paths, 4, 8, &limits).unwrap();
            let mut pins = crates
                .iter()
                .filter(|(name, _)| scenario != "dependency_core" || name != "core")
                .map(|(name, path)| {
                    (
                        path.clone(),
                        RustSysrootProvenance {
                            toolchain: RustToolchainIdentity {
                                release: "1.0.0".into(),
                                channel: RustToolchainChannel::Stable,
                                date: "2026-08-23".into(),
                                commit: "0".repeat(40),
                            },
                            component: RustdocComponent::RustDocsJsonPreview,
                            target: "x86_64-unknown-linux-gnu".into(),
                            archive_sha256: digest.clone(),
                            archive_member: format!(
                                "dist/rust-docs-json-preview/share/doc/rust/json/{name}.json"
                            ),
                        },
                    )
                })
                .collect::<Vec<_>>();
            if scenario == "unselected_core_proof" {
                pins.iter_mut()
                    .find(|(path, _)| path == "core.json")
                    .unwrap()
                    .0 = "genuine-core.json".into();
            }
            let verified =
                VerifiedSysrootDocuments::verify(archive, &artifact, &pins, &limits).unwrap();
            let mut request = request(dir.path().join("stdlib"));
            request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
            request.activation[0].package = None;
            if scenario == "toolchain_mismatch" {
                request.compatibility.toolchains.push(
                    brokk_bifrost_semantic_model::analyzer::semantic_model::model::VersionConstraint {
                        name: "rust".into(),
                        requirement: "=2.0.0".into(),
                    },
                );
            }
            let production = RustdocJsonPackProducer.produce_verified_source_set(
                &request, &limits, None, &artifact, &crates, &verified,
            );
            if scenario == "toolchain_mismatch" {
                assert!(production.pack.is_none());
                continue;
            }
            let pack = production.pack.unwrap();
            let types = pack
                .shards
                .iter()
                .filter_map(|s| match &s.payload {
                    AuthoredPayload::DeclarationFacts { types, .. } => Some(types.iter()),
                    _ => None,
                })
                .flatten()
                .collect::<Vec<_>>();
            let traverse = types.iter().find(|t| t.name == "core.Traverse").unwrap();
            let cross = types.iter().filter(|t| !t.name.starts_with("core.")).flat_map(|t| &t.implemented_traits)
                .any(|implementation| matches!(&implementation.trait_type, TypeRef::Declared { id, .. } if id == &traverse.id));
            assert_eq!(
                cross,
                scenario == "verified",
                "{scenario}: {:#?}",
                production.diagnostics
            );
            if scenario == "verified" {
                let owner = types.iter().find(|t| t.name == "alloc.boxed.Box").unwrap();
                let implementation = owner.implemented_traits.iter().find(|fact|
                    matches!(&fact.trait_type, TypeRef::Declared { id, .. } if id == &traverse.id)).unwrap();
                assert!(
                    implementation
                        .associated_types
                        .iter()
                        .any(|binding| binding.name == "Target"
                            && binding.r#type == TypeRef::named("u8"))
                );
                let bounds_owner = types
                    .iter()
                    .find(|t| t.name == "alloc.bounds.Bounds")
                    .unwrap();
                let entries = bounds_owner
                    .declaration_type_parameter_bounds
                    .as_ref()
                    .unwrap();
                let parameter = |name: &str| {
                    entries
                        .iter()
                        .find(|entry| entry.parameter == name)
                        .unwrap()
                };
                let sized = types
                    .iter()
                    .find(|t| t.name == "core.marker.Sized")
                    .unwrap();
                let allocator = types
                    .iter()
                    .find(|t| t.name == "core.alloc.Allocator")
                    .unwrap();
                assert!(parameter("I").bounds.as_ref().unwrap().iter().any(|bound|
                    bound.maybe && matches!(&bound.bound.trait_type, TypeRef::Declared { id, .. } if id == &sized.id)));
                assert!(parameter("A").bounds.as_ref().unwrap().iter().any(|bound|
                    !bound.maybe && matches!(&bound.bound.trait_type, TypeRef::Declared { id, .. } if id == &allocator.id)));
                assert!(parameter("B").bounds.is_none());
                assert!(parameter("C").bounds.is_none());
                for name in ["D", "E", "F", "G", "H"] {
                    assert!(parameter(name).bounds.is_none(), "{name}");
                }
                let example = types.iter().find(|t| t.name == "core.Example").unwrap();
                let entries = example.declaration_type_parameter_bounds.as_ref().unwrap();
                assert!(
                    entries
                        .iter()
                        .find(|entry| entry.parameter == "T")
                        .unwrap()
                        .bounds
                        .is_none()
                );
                assert_eq!(
                    entries
                        .iter()
                        .find(|entry| entry.parameter == "U")
                        .unwrap()
                        .bounds
                        .as_ref()
                        .unwrap()
                        .len(),
                    0
                );
                let vec = types.iter().find(|t| t.name == "alloc.vec.Vec").unwrap();
                let vec_bounds = vec.declaration_type_parameter_bounds.as_ref().unwrap();
                let a = vec_bounds
                    .iter()
                    .find(|entry| entry.parameter == "A")
                    .unwrap();
                assert!(a.bounds.as_ref().unwrap().iter().any(|bound|
                    !bound.maybe && matches!(&bound.bound.trait_type, TypeRef::Declared { id, .. } if id == &allocator.id)));
                let t = vec_bounds
                    .iter()
                    .find(|entry| entry.parameter == "T")
                    .unwrap();
                assert!(t.bounds.as_ref().unwrap().iter().all(|bound| !bound.maybe));
                let mut older_type = serde_json::to_value(owner).unwrap();
                older_type
                    .as_object_mut()
                    .unwrap()
                    .remove("declaration_type_parameter_bounds");
                let older_type: TypeFact = serde_json::from_value(older_type).unwrap();
                assert!(older_type.declaration_type_parameter_bounds.is_none());
                let mut invalid = pack.clone();
                for shard in &mut invalid.shards {
                    if let AuthoredPayload::DeclarationFacts { types, .. } = &mut shard.payload
                        && let Some(owner) =
                            types.iter_mut().find(|ty| ty.name == "alloc.bounds.Bounds")
                    {
                        owner.type_parameter_kinds[0] = brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind::Const;
                    }
                }
                assert!(
                    compile_pack(&invalid, &CompilerOptions::default())
                        .unwrap_err()
                        .iter()
                        .any(|diagnostic| diagnostic.code == "declaration.bounds_parameter_kind")
                );
                let mut old = pack.clone();
                old.schema_version = 48;
                assert!(
                    compile_pack(&old, &CompilerOptions::default())
                        .unwrap_err()
                        .iter()
                        .any(|diagnostic| diagnostic.code == "declaration.bounds_schema_version")
                );
                for shard in &mut old.shards {
                    if let AuthoredPayload::DeclarationFacts { types, .. } = &mut shard.payload {
                        for ty in types {
                            ty.declaration_type_parameter_bounds = None;
                        }
                    }
                }
                let old = compile_pack(&old, &CompilerOptions::default()).unwrap();
                let old = serde_json::to_value(&old.manifest).unwrap();
                assert_eq!(old["schema_version"], 48);
            }
            let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
            assert_eq!(
                compiled.manifest.schema_version,
                RUSTDOC_PACK_MAX_SCHEMA_VERSION
            );
            let mut inconsistent = pack.clone();
            inconsistent.extraction.as_mut().unwrap().verified_sysroot[0]
                .provenance
                .toolchain
                .channel = RustToolchainChannel::Nightly;
            assert!(compile_pack(&inconsistent, &CompilerOptions::default()).is_err());
            let mut inconsistent_manifest = compiled.manifest.clone();
            inconsistent_manifest
                .extraction
                .as_mut()
                .unwrap()
                .verified_sysroot[0]
                .provenance
                .toolchain
                .channel = RustToolchainChannel::Nightly;
            assert!(brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_manifest(
                &serde_json::to_vec(&inconsistent_manifest).unwrap(),
                &brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::DecodeLimits::default()).is_err());
            let mut curated = pack.clone();
            curated.producer.name = "curated".into();
            assert!(compile_pack(&curated, &CompilerOptions::default()).is_err());
            let mut forged_manifest = compiled.manifest.clone();
            forged_manifest.producer.name = "curated".into();
            assert!(brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_manifest(
                &serde_json::to_vec(&forged_manifest).unwrap(),
                &brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::DecodeLimits::default()).is_err());
            assert_eq!(
                compiled
                    .manifest
                    .extraction
                    .as_ref()
                    .unwrap()
                    .verified_sysroot
                    .len(),
                pins.iter()
                    .filter(|(path, _)| crates.iter().any(|(_, selected)| selected == path))
                    .count()
            );
            let mut authored = serde_json::to_value(&pack).unwrap();
            authored["extraction"] = serde_json::to_value(&pack.extraction).unwrap();
            assert!(
                serde_json::from_value::<AuthoredSemanticModelPack>(authored).is_err(),
                "forged receipt must not deserialize"
            );
            let mut forged = pins.clone();
            forged[0].1.archive_sha256 = "f".repeat(64);
            assert!(
                VerifiedSysrootDocuments::verify(archive, &artifact, &forged, &limits).is_err()
            );
        }

        // A nominal trait root is insufficient when its arguments are unknown.
        // Exercise production and compilation, retaining the unresolved fact and
        // the owner's open inventory while withholding an invalid hierarchy edge.
        let mut document = serde_json::to_value(document(false)).unwrap();
        document["index"]["2"]["inner"]["trait"]["generics"]["params"] = serde_json::json!([{
            "name":"A", "kind":{"type":{"bounds":[],"default":{"primitive":"u8"},"is_synthetic":false}}
        }]);
        document["index"]["7"]["inner"]["impl"]["trait"]["args"] = serde_json::json!({
            "angle_bracketed":{"args":[{"type":{"resolved_path":{"path":"outside::Foreign","id":999,"args":null}}}],"constraints":[]}
        });
        document["paths"]["999"] =
            serde_json::json!({"crate_id":1,"path":["outside","Foreign"],"kind":"struct"});
        document["external_crates"]["1"] =
            serde_json::json!({"name":"outside","html_root_url":null,"path":"outside.rlib"});
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("widget.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let limits = ArtifactProducerLimits::default();
        let artifact =
            read_exact_source_set(dir.path(), &["widget.json".into()], 1, 8, &limits).unwrap();
        let mut request = request(dir.path().join("widget"));
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        let production = RustdocJsonPackProducer.produce_loaded_source_set(
            &request,
            &limits,
            None,
            &artifact,
            &[("widget".into(), "widget.json".into())],
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.rustdoc.nonconcrete_hierarchy_unprojected")
        );
        let pack = production.pack.unwrap();
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let widget = pack
            .shards
            .iter()
            .find_map(|shard| {
                let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload else {
                    return None;
                };
                types.iter().find(|fact| fact.name == "widget.Widget")
            })
            .unwrap();
        assert!(widget.hierarchy.is_empty());
        assert!(!widget.implemented_traits_complete);
        assert!(widget.implemented_traits.iter().any(|fact| matches!(
            fact.trait_type,
            TypeRef::Declared { .. }
        )
            && fact.trait_type.contains_unknown()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6542: Rust std production discarded cross-document owners and trait contracts"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#6704: qualified projection return types became wildcards"
    )]
    fn rustdoc_source_set_contract_survives_pack_roundtrip() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::{
            DecodeLimits, decode_shard,
        };
        use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::lowest_schema_version;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rustdoc-contract");
        let paths = ["core.json", "alloc.json", "std.json"].map(std::path::PathBuf::from);
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_source_set(&root, &paths, 3, 8, &limits).unwrap();
        let mut request = request(root.join("stdlib"));
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        request.activation[0].package = None;
        request.activation[0].module = None;
        let production = RustdocJsonPackProducer.produce_loaded_source_set(
            &request,
            &limits,
            None,
            &artifact,
            &[
                ("core".into(), "core.json".into()),
                ("alloc".into(), "alloc.json".into()),
                ("std".into(), "std.json".into()),
            ],
        );
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "rust.rustdoc.reexport_target_unavailable")
        );
        let mut standalone_request = request.clone();
        standalone_request.path = root.join("std.json");
        standalone_request.artifact_kind = ExternalArtifactKind::RustdocJson;
        let standalone =
            RustdocJsonPackProducer.produce_exact_artifact(&standalone_request, &limits);
        assert_eq!(standalone.completeness, Completeness::Complete);
        assert!(standalone.pack.as_ref().is_some_and(|pack| {
            !pack.rust_external_reexports.is_empty() && !pack.rust_external_reexports_truncated
        }));
        assert!(
            standalone
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "rust.rustdoc.reexport_target_unavailable")
        );
        let pack = production
            .pack
            .expect("synthetic source set produces facts");
        assert!(!pack.rust_external_reexports_truncated);
        assert!(!pack.rust_external_reexports_glob_incomplete);
        assert!(pack.rust_external_reexports.is_empty());
        assert_eq!(pack.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        assert_eq!(
            lowest_schema_version(&pack, &CompilerOptions::default()).unwrap(),
            RUSTDOC_PACK_MAX_SCHEMA_VERSION
        );
        assert_eq!(compiled.shards.len(), 1, "small modules share one shard");
        // Source production, schema-29 production relabeling, the schema-28
        // approximation gate, and release lowest-schema labeling all decode
        // the same ordinary Rust declarations when no reexports are carried.
        let mut payloads = Vec::new();
        for schema_version in [19, 22, 28, 29] {
            let mut relabelled = pack.clone();
            relabelled.schema_version = schema_version;
            // Legacy-schema comparison deliberately excludes the new certificate.
            for shard in &mut relabelled.shards {
                if let brokk_bifrost_semantic_model::analyzer::semantic_model::AuthoredPayload::DeclarationFacts { types, members, .. } = &mut shard.payload {
                    for ty in types {
                        ty.rust_stability = None;
                        ty.declaration_type_parameter_bounds = None;
                        // Old schema fixtures predate structural kind evidence.
                        ty.type_parameter_kinds.clear();
                        for implementation in &mut ty.implemented_traits { implementation.rust_stability = None; }
                        for implementation in &mut ty.generic_trait_impls { implementation.implementation.rust_stability = None; }
                    }
                    for member in members {
                        member.rust_stability = None;
                        member.inherent_impl_self_arguments = None;
                        member.inherent_impl_bounds = None;
                    }
                }
            }
            let compiled = compile_pack(&relabelled, &CompilerOptions::default()).unwrap();
            assert!(compiled.manifest.rust_external_reexports.is_empty());
            assert!(
                !String::from_utf8_lossy(&compiled.manifest_bytes)
                    .contains("rust_external_reexports")
            );
            let manifest =
                brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_manifest(
                    &compiled.manifest_bytes,
                    &DecodeLimits::default(),
                )
                .unwrap();
            let payload = compiled
                .shards
                .iter()
                .map(|shard| {
                    let decoded = brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_shard_for_manifest(
                        &manifest,
                        &shard.descriptor,
                        &shard.bytes,
                        &DecodeLimits::default(),
                    )
                    .unwrap();
                    serde_json::to_value(decoded.payload).unwrap()
                })
                .collect::<Vec<_>>();
            payloads.push(payload);
        }
        assert!(payloads.windows(2).all(|pair| pair[0] == pair[1]));
        assert!(
            pack.shards
                .iter()
                .all(|shard| shard.activation == request.activation)
        );
        let mut types = Vec::new();
        let mut members = Vec::new();
        for artifact in &compiled.shards {
            let shard = decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            let brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::CompiledPayload::DeclarationFacts { types: shard_types, members: shard_members, .. } = shard.payload else { panic!("declarations") };
            types.extend(shard_types);
            members.extend(shard_members);
        }
        let widget = types
            .iter()
            .find(|fact| fact.name == "core.data.Widget")
            .unwrap();
        assert!(widget.aliases.contains(&"std.Widget".to_owned()));
        assert!(widget.aliases.contains(&"std.data.Widget".to_owned()));
        let hidden_widget = types
            .iter()
            .find(|fact| fact.name == "core.data.hidden.HiddenWidget")
            .unwrap();
        assert!(
            hidden_widget
                .aliases
                .contains(&"std.data.PublicWidget".to_owned())
        );
        assert!(
            !hidden_widget
                .aliases
                .contains(&"std.data.hidden.HiddenWidget".to_owned())
        );
        assert!(
            types
                .iter()
                .find(|fact| fact.name == "core.Traverse.Item")
                .unwrap()
                .aliases
                .contains(&"std.data.Traversal.Item".to_owned())
        );
        assert!(members.iter().any(|fact| {
            fact.owner
                == types
                    .iter()
                    .find(|fact| fact.name == "core.Traverse")
                    .unwrap()
                    .id
                && fact.name == "walk"
                && fact.aliases.contains(&"std.data.Traversal.walk".to_owned())
        }));
        assert_eq!(widget.type_parameters, ["T", "N"]);
        assert_eq!(
            widget.type_parameter_kinds,
            [
                brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind::Type,
                brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind::Const,
            ]
        );
        assert_eq!(
            widget.type_parameter_defaults,
            [
                Some(GenericParameterDefault::Type {
                    r#type: TypeRef::named("u8")
                }),
                Some(GenericParameterDefault::Const { value: "4".into() }),
            ]
        );
        let traverse = types
            .iter()
            .find(|fact| fact.name == "core.Traverse")
            .unwrap();
        // Required acceptance: no overridden method is needed to retain this
        // implementation and its associated binding.
        let direct = widget.implemented_traits.iter().find(|fact|
            matches!(&fact.trait_type, TypeRef::Declared { id, .. } if id == &traverse.id)).unwrap();
        assert_eq!(direct.type_parameters, ["T"]);
        assert_eq!(
            direct.bounds.len(),
            2,
            "explicit conditions and implicit Sized survive"
        );
        assert!(direct.self_pattern.is_some());
        assert_eq!(
            direct.associated_types,
            [AssociatedTypeBinding {
                name: "Item".into(),
                r#type: TypeRef::Slice {
                    element: Box::new(TypeRef::TypeParameter { name: "T".into() })
                },
            }]
        );
        // #12213: cross-document types require pinned dependency correspondence
        // metadata. These synthetic bytes have no verified sysroot origin.
        assert!(
            widget
                .implemented_traits
                .iter()
                .any(|fact| fact.type_parameters.is_empty() && fact.trait_type == TypeRef::Unknown)
        );
        // #12213: the unproven trait and self roots cannot exclude any owner
        // or trait, so neither inventory supports absence claims.
        assert!(!widget.implemented_traits_complete);
        assert!(!traverse.generic_trait_impls_complete);
        let forbidden = types.iter().find(|ty| ty.name == "core.Forbidden").unwrap();
        let blanket = types.iter().find(|ty| ty.name == "core.Blanket").unwrap();
        let auto = types
            .iter()
            .find(|ty| ty.name == "core.marker.Send")
            .unwrap();
        assert!(!auto.generic_trait_impls_complete);
        assert!(auto.generic_trait_impls.is_empty());
        let blanket_rule = &blanket.generic_trait_impls[0];
        assert!(
            matches!(&blanket_rule.self_pattern, RustSelfPattern::Parameter { name } if name == "T")
        );
        assert_eq!(blanket_rule.bounds.len(), 2);
        use brokk_bifrost_semantic_model::analyzer::semantic_model::provably_does_not_implement;
        // Explicit negative evidence rules out the rival, independently of coverage.
        let mut open_widget = widget.clone();
        std::sync::Arc::make_mut(&mut open_widget).implemented_traits_complete = false;
        assert!(provably_does_not_implement(
            &open_widget,
            forbidden,
            |_| Some(true),
            |_| None
        ));
        // Even an incorrectly closed transport flag cannot make an Unknown
        // trait root evidence of absence for a differently named trait.
        let mut incorrectly_closed = widget.clone();
        std::sync::Arc::make_mut(&mut incorrectly_closed).implemented_traits_complete = true;
        let mut closed_blanket = blanket.clone();
        std::sync::Arc::make_mut(&mut closed_blanket).generic_trait_impls_complete = true;
        assert!(!provably_does_not_implement(
            &incorrectly_closed,
            &closed_blanket,
            |_| Some(false),
            |_| Some(false)
        ));
        assert!(!provably_does_not_implement(
            widget,
            blanket,
            |_| Some(false),
            |_| Some(false)
        ));
        assert!(!provably_does_not_implement(
            &open_widget,
            blanket,
            |_| Some(false),
            |_| Some(false)
        ));
        let mut open_blanket = blanket.clone();
        std::sync::Arc::make_mut(&mut open_blanket).generic_trait_impls_complete = false;
        assert!(!provably_does_not_implement(
            widget,
            &open_blanket,
            |_| Some(false),
            |_| Some(false)
        ));
        assert!(!provably_does_not_implement(
            widget,
            blanket,
            |_| Some(false),
            |_| None
        ));
        assert!(
            !provably_does_not_implement(widget, auto, |_| Some(false), |_| Some(false)),
            "a compiler-derived auto-trait rival stays unknown"
        );
        assert!(
            !members
                .iter()
                .any(|fact| fact.owner == widget.id && fact.name == "walk")
        );
        assert!(!members.iter().any(|fact| fact.name == "forbidden"));
        let primitive = types
            .iter()
            .filter(|fact| fact.name == "core.primitive.str")
            .collect::<Vec<_>>();
        assert_eq!(primitive.len(), 1);
        assert_eq!(primitive[0].id, "core.primitive.str");
        assert!(
            primitive[0]
                .implemented_traits
                .iter()
                .any(|implementation| implementation.associated_types
                    == [AssociatedTypeBinding {
                        name: "Output".into(),
                        r#type: TypeRef::Tuple { elements: vec![] }
                    }])
        );
        assert!(primitive[0].aliases.contains(&"core.Text".to_owned()));
        assert!(primitive[0].aliases.contains(&"alloc.Text".to_owned()));
        assert!(
            primitive[0]
                .aliases
                .contains(&"std.primitive.str".to_owned())
        );
        for (name, form) in [
            ("len", RustSelfForm::Shared),
            ("bytes", RustSelfForm::Mutable),
        ] {
            let member = members
                .iter()
                .find(|fact| fact.owner == primitive[0].id && fact.name == name)
                .unwrap();
            assert_eq!(member.self_form, Some(form));
        }
        let walk_members = members
            .iter()
            .filter(|fact| fact.owner == primitive[0].id && fact.name == "walk")
            .collect::<Vec<_>>();
        assert_eq!(
            walk_members.len(),
            4,
            "same-signature members from different traits must survive merging"
        );
        assert_ne!(walk_members[0].id, walk_members[1].id);
        assert_eq!(
            walk_members
                .iter()
                .map(|fact| &fact.id)
                .collect::<RandomHashSet<_>>()
                .len(),
            4
        );
        assert!(walk_members.iter().any(|fact| matches!(&fact.implemented_trait, Some(TypeRef::Declared { id, arguments, .. }) if id == &traverse.id && arguments == &[TypeRef::named("u16")])));

        let walk = walk_members.into_iter().find(|fact| matches!(&fact.implemented_trait, Some(TypeRef::Declared { id, arguments, .. }) if id == &traverse.id && arguments.is_empty())).unwrap();
        assert_eq!(
            walk.implemented_trait,
            Some(TypeRef::Declared {
                id: traverse.id.clone(),
                arguments: vec![],
                nullable: false
            })
        );
        assert_eq!(walk.self_form, Some(RustSelfForm::Mutable));
        assert_eq!(
            members
                .iter()
                .find(|fact| fact.owner == widget.id && fact.name == "consume")
                .unwrap()
                .self_form,
            Some(RustSelfForm::Value)
        );
        assert!(
            matches!(&members.iter().find(|fact| fact.name == "boxed").unwrap().self_form, Some(RustSelfForm::Other { pattern: RustSelfPattern::Constructor { arguments, .. } }) if arguments == &[RustSelfPattern::Parameter { name: "Self".into() }])
        );
        // The Box<I, A> presentation copy has only binder I. It must neither
        // create a rule with unbound A nor assert a concrete implementation.
        let boxed = types
            .iter()
            .find(|fact| fact.name == "alloc.boxed.Box")
            .unwrap();
        assert!(boxed.implemented_traits.is_empty());
        let constructed = TypeRef::Declared {
            id: boxed.id.clone(),
            arguments: vec![
                TypeRef::TypeParameter { name: "I".into() },
                TypeRef::named("u8"),
            ],
            nullable: false,
        };
        for (name, expected) in [
            ("new", constructed.clone()),
            (
                "as_self",
                TypeRef::ByRef {
                    element: Box::new(constructed),
                    reference_kind: TypeRefReferenceKind::Lvalue,
                },
            ),
        ] {
            let member = members
                .iter()
                .find(|member| member.owner == boxed.id && member.name == name)
                .unwrap();
            assert_eq!(member.signature.as_ref().unwrap().returns, Some(expected));
        }
        let projected = members
            .iter()
            .find(|member| member.owner == boxed.id && member.name == "projected")
            .unwrap();
        assert_eq!(
            projected.signature.as_ref().unwrap().returns,
            Some(TypeRef::Projection {
                owner: Box::new(TypeRef::TypeParameter { name: "I".into() }),
                trait_type: Some(Box::new(TypeRef::Unknown)),
                name: "Item".into(),
                arguments: vec![TypeRef::named("u8")],
            })
        );
        let slice = members
            .iter()
            .find(|member| member.owner == "core.primitive.slice" && member.name == "iter")
            .expect("alloc extension of core's primitive survives the join");
        assert!(slice.callable_family_complete);
        assert!(!members.iter().any(|member| member.name == "missing_owner"));
        assert!(
            production
                .diagnostics
                .iter()
                .any(
                    |diagnostic| diagnostic.code == "rust.rustdoc.missing_member_owner"
                        && diagnostic.declaration.as_deref() == Some("core.primitive.i128")
                )
        );
        assert!(
            !production
                .diagnostics
                .iter()
                .any(
                    |diagnostic| diagnostic.code == "rust.rustdoc.missing_member_owner"
                        && diagnostic.declaration.as_deref() == Some("core.primitive.slice")
                )
        );

        let other_traverse = types
            .iter()
            .find(|fact| fact.name == "core.OtherTraverse")
            .unwrap();
        assert_eq!(
            traverse.hierarchy,
            [
                vec![],
                vec![TypeRef::Wildcard {
                    variance: WildcardVariance::Any,
                    bound: None,
                }]
            ]
            .map(|arguments| HierarchyFact {
                hierarchy_kind: HierarchyKind::Extends,
                target: TypeRef::Declared {
                    id: other_traverse.id.clone(),
                    arguments,
                    nullable: false,
                },
                declaration_ordinal: None,
            })
        );
        assert!(production.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "rust.rustdoc.nonconcrete_hierarchy_unprojected"
        }));
        // A projected member return remains intact, but cannot itself name a
        // hierarchy target. Rustdoc trait bounds normally expose named paths.
        let mut hierarchy_diagnostics = BoundedProducerDiagnostics::new(&limits);
        assert!(
            nominal_hierarchy_fact(
                HierarchyKind::Extends,
                projected
                    .signature
                    .as_ref()
                    .unwrap()
                    .returns
                    .clone()
                    .unwrap(),
                Id(123),
                &mut hierarchy_diagnostics,
            )
            .is_none()
        );
        let (hierarchy_diagnostics, suppressed) = hierarchy_diagnostics.finish();
        assert_eq!(suppressed.total(), 0);
        assert_eq!(hierarchy_diagnostics.len(), 1);
        assert_eq!(
            hierarchy_diagnostics[0].code,
            "rust.rustdoc.nonconcrete_hierarchy_unprojected"
        );
        assert_eq!(
            hierarchy_diagnostics[0].location.as_deref(),
            Some("item.123")
        );
        // #12213: an Unknown trait root cannot attach a generic rule to a
        // retained trait by its summary spelling, including a negative rule.
        assert!(
            !traverse
                .generic_trait_impls
                .iter()
                .any(|fact| matches!(fact.self_pattern, RustSelfPattern::Reference { .. }))
        );
        assert_eq!(pack.completeness, Completeness::Partial);
        // #12213: an unproven trait hierarchy leaves every family on this
        // primitive owner open, including its otherwise healthy methods.
        for name in ["len", "bytes", "source_only", "external_core"] {
            let family = members
                .iter()
                .filter(|fact| fact.owner == primitive[0].id && fact.name == name)
                .collect::<Vec<_>>();
            assert!(!family.is_empty(), "certified family {name} was produced");
            assert!(
                family.iter().all(|fact| !fact.callable_family_complete),
                "{name}: {family:?}"
            );
        }
        assert!(
            members
                .iter()
                .filter(|fact| fact.owner == primitive[0].id && fact.name == "walk")
                .all(|fact| !fact.callable_family_complete),
            "outside-source-set trait member keeps the mixed family open"
        );
        let broken = types
            .iter()
            .find(|fact| fact.name == "core.data.Broken")
            .unwrap();
        let healthy = members
            .iter()
            .find(|fact| fact.owner == broken.id && fact.name == "healthy")
            .unwrap();
        assert!(
            !healthy.callable_family_complete,
            "another contributing impl failed to decode"
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "rust.rustdoc.impl_item_unavailable")
        );
        assert!(
            members
                .iter()
                .filter(|fact| fact.owner == traverse.id)
                .all(|fact| !fact.callable_family_complete),
            "trait declarations, including provided methods, are outside the direct-family claim"
        );

        assert!(
            members.iter().any(|fact| fact.owner == widget.id
                && fact.name == "consume"
                && !fact.callable_family_complete),
            "#12213: the unproven trait leaves the defining owner's families open"
        );
        assert!(
            members.iter().any(|fact| fact.owner == widget.id
                && fact.name == "consume"
                && matches!(&fact.locator, Locator::Artifact { path, .. } if path == "alloc.json")),
            "the joined impl member retains its defining alloc document locator"
        );

        // Suppression must not erase the owner-scoped failed-decode evidence.
        let suppressed_limits = ArtifactProducerLimits {
            max_diagnostics: 0,
            ..limits
        };
        let suppressed = RustdocJsonPackProducer.produce_loaded_source_set(
            &request,
            &suppressed_limits,
            None,
            &artifact,
            &[
                ("core".into(), "core.json".into()),
                ("alloc".into(), "alloc.json".into()),
                ("std".into(), "std.json".into()),
            ],
        );
        assert!(suppressed.suppressed_diagnostics.total() > 0);
        let suppressed_pack = suppressed.pack.unwrap();
        let suppressed_members = suppressed_pack
            .shards
            .iter()
            .flat_map(|shard| {
                let AuthoredPayload::DeclarationFacts { members, .. } = &shard.payload else {
                    panic!("declarations")
                };
                members
            })
            .collect::<Vec<_>>();
        assert!(
            suppressed_members
                .iter()
                .any(|fact| fact.owner == primitive[0].id
                    && fact.name == "len"
                    && !fact.callable_family_complete)
        );
        assert!(suppressed_members.iter().any(|fact| fact.owner == broken.id
            && fact.name == "healthy"
            && !fact.callable_family_complete));

        let mut old = pack.clone();
        old.schema_version = 18;
        assert!(
            compile_pack(&old, &CompilerOptions::default())
                .unwrap_err()
                .iter()
                .any(|diagnostic| diagnostic.code == "declaration.impl_self_schema_version")
        );
        old.schema_version = 17;
        assert!(
            compile_pack(&old, &CompilerOptions::default())
                .unwrap_err()
                .iter()
                .any(|diagnostic| diagnostic.code == "declaration.rust_contract_schema_version")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: two-document set reexports retain master-compatible absence of carrier"
    )]
    fn two_document_source_set_public_use_keeps_master_carrier_bytes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rustdoc-contract");
        let paths = ["core.json", "std.json"].map(std::path::PathBuf::from);
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_source_set(&root, &paths, 2, 8, &limits).unwrap();
        let mut request = request(root.join("stdlib"));
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        request.activation[0].package = None;
        request.activation[0].module = None;
        let production = RustdocJsonPackProducer.produce_loaded_source_set(
            &request,
            &limits,
            None,
            &artifact,
            &[
                ("core".into(), "core.json".into()),
                ("std".into(), "std.json".into()),
            ],
        );
        let pack = production.pack.expect("two-document source set pack");
        assert!(!pack.rust_external_reexports_truncated);
        assert!(pack.rust_external_reexports.is_empty());
        assert!(!pack.rust_external_reexports_glob_incomplete);
        assert_eq!(pack.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
        // Master already projects this in-set alias as an ordinary fact.
        assert!(pack.shards.iter().any(|shard| {
            match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types
                    .iter()
                    .any(|fact| fact.aliases.contains(&"std.Widget".to_owned())),
                _ => false,
            }
        }));
    }

    #[test]
    fn rustdoc_produces_exact_std_hashmap_collection_flows() {
        let production = hashmap_production();
        assert_eq!(production.completeness, Completeness::Complete);
        let pack = production.pack.expect("std rustdoc produces a pack");
        let (types, members) = match &pack.shards[0].payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => (types, members),
            _ => panic!("Rust rustdoc produces declarations"),
        };
        let flows = pack.shards[0].collection_flows.as_ref().unwrap_or_else(|| {
            panic!("std HashMap has collection flows; types={types:#?}; members={members:#?}")
        });
        assert_eq!(flows.flows.len(), 1);
        let flow = |name: &str| {
            let member = members
                .iter()
                .find(|member| member.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            flows
                .flows
                .iter()
                .find(|flow| flow.callable == member.id)
                .unwrap_or_else(|| panic!("missing flow for {name}"))
        };
        let insert_member = members
            .iter()
            .find(|member| member.name == "insert")
            .expect("missing insert member");
        let insert = flow("insert");
        assert_eq!(insert.payload.transfers.len(), 2);
        assert!(insert_member.receiver.is_some());
        assert_eq!(
            insert_member.signature.as_ref().unwrap().parameters.len(),
            2
        );
        assert!(matches!(
            &insert_member.signature.as_ref().unwrap().parameters[0].r#type,
            TypeRef::TypeParameter { name } if name == "K"
        ));
        assert!(matches!(
            insert.payload.transfers[0].source.root,
            CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot { position: 0, .. })
        ));
        assert!(matches!(
            insert.payload.transfers[1].source.root,
            CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot { position: 1, .. })
        ));
        assert!(matches!(
            insert.payload.transfers[0].destination.root,
            CsmiOutputBoundaryRoot::Receiver(_)
        ));
        assert!(
            insert.payload.transfers[0]
                .destination
                .projection
                .as_ref()
                .unwrap()
                .steps
                .iter()
                .any(|step| step.kind == "entry")
        );
        assert!(!flows.flows.iter().any(|flow| {
            members
                .iter()
                .filter(|member| matches!(member.name.as_str(), "get" | "get_mut"))
                .any(|member| flow.callable == member.id)
        }));
    }

    #[test]
    fn non_std_hashmap_does_not_inherit_std_flows() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&hashmap_document("notstd")).unwrap(),
        )
        .unwrap();
        let production = RustdocJsonPackProducer.produce(
            &hashmap_request(file.path().to_path_buf(), "notstd"),
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production
            .pack
            .expect("non-std rustdoc produces declarations");
        assert!(pack.shards[0].collection_flows.is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17789: producer dropped concrete synthetic Send/Sync/Unpin impls, leaving auto-trait bounds unprovable"
    )]
    fn concrete_auto_trait_impls_require_proven_unconditional_contracts() {
        for (negative, generic, unresolved, lifetime_self) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            let mut doc = document(false);
            if let ItemEnum::Trait(trait_) = &mut doc.index.get_mut(&Id(2)).unwrap().inner {
                trait_.is_auto = true;
            }
            if let ItemEnum::Impl(implementation) = &mut doc.index.get_mut(&Id(7)).unwrap().inner {
                implementation.is_synthetic = true;
                implementation.is_negative = negative;
                if generic {
                    implementation.generics.params.push(GenericParamDef {
                        name: "'a".into(),
                        kind: GenericParamDefKind::Lifetime { outlives: vec![] },
                    });
                }
                if unresolved {
                    implementation.trait_.as_mut().unwrap().id = Id(999);
                }
                if lifetime_self {
                    // `impl Auto for Widget<'static>` restricts a lifetime that
                    // the contract self pattern cannot represent.
                    let Type::ResolvedPath(self_path) = &mut implementation.for_ else {
                        unreachable!()
                    };
                    self_path.args = Some(Box::new(GenericArgs::AngleBracketed {
                        args: vec![GenericArg::Lifetime("'static".into())],
                        constraints: vec![],
                    }));
                }
            }
            if unresolved {
                doc.paths.insert(
                    Id(999),
                    ItemSummary {
                        crate_id: 1,
                        path: vec!["other".into(), "Auto".into()],
                        kind: ItemKind::Trait,
                    },
                );
            }
            let file = tempfile::NamedTempFile::new().unwrap();
            fs::write(file.path(), serde_json::to_vec(&doc).unwrap()).unwrap();
            let production = RustdocJsonPackProducer.produce(
                &request(file.path().to_path_buf()),
                &ArtifactProducerLimits::default(),
                None,
            );
            let pack = production.pack.unwrap();
            let types = match &pack.shards[0].payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types,
                _ => panic!("declarations"),
            };
            let owner = types.iter().find(|ty| ty.name == "widget.Widget").unwrap();
            let retained = !generic && !unresolved && !lifetime_self;
            assert_eq!(owner.implemented_traits.len(), usize::from(retained));
            if retained {
                assert_eq!(owner.implemented_traits[0].is_negative, negative);
                assert!(matches!(
                    owner.implemented_traits[0].trait_type,
                    TypeRef::Declared { .. }
                ));
            }
            assert!(
                !types
                    .iter()
                    .find(|ty| ty.name == "widget.Display")
                    .unwrap()
                    .generic_trait_impls_complete
            );
        }
    }

    #[test]
    fn declaration_trait_alias_bound_is_unknown_and_pack_compiles() {
        let mut doc = document(false);
        let ItemEnum::Module(root) = &mut doc.index.get_mut(&Id(0)).unwrap().inner else {
            unreachable!()
        };
        root.items
            .extend([Id(100), Id(101), Id(102), Id(103), Id(104)]);
        let bound = |id, name| GenericBound::TraitBound {
            trait_: path(id, name),
            generic_params: Vec::new(),
            modifier: TraitBoundModifier::None,
        };
        doc.index.insert(
            Id(100),
            item(
                100,
                Some("Alias"),
                RustVisibility::Public,
                ItemEnum::TraitAlias(rustdoc_types::TraitAlias {
                    generics: generics(),
                    params: vec![bound(2, "widget::Display")],
                }),
            ),
        );
        let parameter = |name: &str, bounds| GenericParamDef {
            name: name.into(),
            kind: GenericParamDefKind::Type {
                bounds,
                default: None,
                is_synthetic: false,
            },
        };
        doc.index.insert(
            Id(101),
            item(
                101,
                Some("Wrapper"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: Generics {
                        params: vec![
                            parameter("T", vec![bound(100, "widget::Alias")]),
                            parameter("U", vec![bound(2, "widget::Display")]),
                        ],
                        where_predicates: Vec::new(),
                    },
                    impls: Vec::new(),
                }),
            ),
        );
        doc.index.insert(
            Id(103),
            item(
                103,
                Some("Vec"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: Generics {
                        params: vec![parameter("T", Vec::new())],
                        where_predicates: Vec::new(),
                    },
                    impls: Vec::new(),
                }),
            ),
        );
        doc.index.insert(
            Id(104),
            item(
                104,
                Some("Clone"),
                RustVisibility::Public,
                ItemEnum::Trait(Trait {
                    is_auto: false,
                    is_unsafe: false,
                    is_dyn_compatible: true,
                    items: Vec::new(),
                    generics: generics(),
                    bounds: Vec::new(),
                    implementations: Vec::new(),
                }),
            ),
        );
        let mut vec_path = path(103, "widget::Vec");
        vec_path.args = Some(Box::new(GenericArgs::AngleBracketed {
            args: vec![GenericArg::Type(Type::Generic("T".into()))],
            constraints: Vec::new(),
        }));
        doc.index.insert(
            Id(102),
            item(
                102,
                Some("OrdinaryAlias"),
                RustVisibility::Public,
                ItemEnum::TypeAlias(rustdoc_types::TypeAlias {
                    type_: Type::ResolvedPath(vec_path),
                    generics: Generics {
                        params: vec![parameter("T", vec![bound(104, "widget::Clone")])],
                        where_predicates: Vec::new(),
                    },
                }),
            ),
        );
        for (id, name, kind) in [
            (100, "Alias", ItemKind::TraitAlias),
            (101, "Wrapper", ItemKind::Struct),
            (102, "OrdinaryAlias", ItemKind::TypeAlias),
            (103, "Vec", ItemKind::Struct),
            (104, "Clone", ItemKind::Trait),
        ] {
            doc.paths.insert(
                Id(id),
                ItemSummary {
                    crate_id: 0,
                    path: vec!["widget".into(), name.into()],
                    kind,
                },
            );
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&doc).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production
            .pack
            .unwrap_or_else(|| panic!("{:?}", production.diagnostics));
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("declarations")
        };
        let wrapper = types.iter().find(|ty| ty.name == "widget.Wrapper").unwrap();
        let entries = wrapper.declaration_type_parameter_bounds.as_ref().unwrap();
        assert!(
            entries
                .iter()
                .find(|entry| entry.parameter == "T")
                .unwrap()
                .bounds
                .is_none()
        );
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.parameter == "U")
                .unwrap()
                .bounds
                .as_ref()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            types
                .iter()
                .find(|ty| ty.name == "widget.Alias")
                .unwrap()
                .type_kind,
            TypeKind::TypeAlias
        );
        let alias = types
            .iter()
            .find(|ty| ty.name == "widget.OrdinaryAlias")
            .unwrap();
        assert_eq!(alias.type_kind, TypeKind::TypeAlias);
        assert!(
            alias.alias_target.is_some(),
            "alias target must be retained"
        );
        let entries = alias.declaration_type_parameter_bounds.as_ref().unwrap();
        assert!(
            entries
                .iter()
                .find(|entry| entry.parameter == "T")
                .unwrap()
                .bounds
                .is_none()
        );
        compile_pack(&pack, &CompilerOptions::default()).expect("aliases leave a valid pack");
    }

    fn document(blanket_impl: bool) -> RustdocCrate {
        let widget = path(1, "widget::Widget");
        let display = path(2, "widget::Display");
        let mut index = std::collections::HashMap::new();
        index.insert(
            Id(0),
            item(
                0,
                Some("widget"),
                RustVisibility::Default,
                ItemEnum::Module(Module {
                    is_crate: true,
                    items: vec![Id(1), Id(2), Id(3), Id(4), Id(5), Id(6)],
                    is_stripped: false,
                }),
            ),
        );
        index.insert(
            Id(1),
            item(
                1,
                Some("Widget"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: generics(),
                    impls: vec![Id(7)],
                }),
            ),
        );
        index.insert(
            Id(2),
            item(
                2,
                Some("Display"),
                RustVisibility::Public,
                ItemEnum::Trait(Trait {
                    is_auto: false,
                    is_unsafe: false,
                    is_dyn_compatible: true,
                    items: vec![Id(9)],
                    generics: generics(),
                    bounds: Vec::new(),
                    implementations: vec![Id(7)],
                }),
            ),
        );
        index.insert(
            Id(3),
            item(
                3,
                Some("convert"),
                RustVisibility::Public,
                ItemEnum::Function(function(
                    vec![("value".to_owned(), Type::Generic("T".to_owned()))],
                    Some(Type::ResolvedPath(widget.clone())),
                    Generics {
                        params: vec![GenericParamDef {
                            name: "T".to_owned(),
                            kind: GenericParamDefKind::Type {
                                bounds: Vec::new(),
                                default: None,
                                is_synthetic: false,
                            },
                        }],
                        where_predicates: vec![WherePredicate::BoundPredicate {
                            type_: Type::Generic("T".to_owned()),
                            bounds: vec![GenericBound::TraitBound {
                                trait_: display.clone(),
                                generic_params: Vec::new(),
                                modifier: TraitBoundModifier::None,
                            }],
                            generic_params: Vec::new(),
                        }],
                    },
                )),
            ),
        );
        index.insert(
            Id(4),
            item(
                4,
                Some("Gadget"),
                RustVisibility::Public,
                ItemEnum::Use(Use {
                    source: "widget::Widget".to_owned(),
                    name: "Gadget".to_owned(),
                    id: Some(Id(1)),
                    is_glob: false,
                }),
            ),
        );
        index.insert(
            Id(5),
            item(
                5,
                Some("make_widget"),
                RustVisibility::Public,
                ItemEnum::Macro("macro_rules! make_widget".to_owned()),
            ),
        );
        index.insert(
            Id(6),
            item(
                6,
                Some("DEFAULT_WIDGET"),
                RustVisibility::Public,
                ItemEnum::Static(rustdoc_types::Static {
                    type_: Type::ResolvedPath(widget.clone()),
                    is_mutable: false,
                    expr: "Widget".to_owned(),
                    is_unsafe: false,
                }),
            ),
        );
        index.insert(
            Id(7),
            item(
                7,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: generics(),
                    provided_trait_methods: Vec::new(),
                    trait_: Some(display),
                    for_: if blanket_impl {
                        Type::Generic("T".to_owned())
                    } else {
                        Type::ResolvedPath(widget)
                    },
                    items: vec![Id(8)],
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: blanket_impl.then(|| Type::Generic("T".to_owned())),
                }),
            ),
        );
        index.insert(
            Id(8),
            item(
                8,
                Some("render"),
                RustVisibility::Default,
                ItemEnum::Function(function(
                    vec![(
                        "&self".to_owned(),
                        Type::BorrowedRef {
                            lifetime: None,
                            is_mutable: false,
                            type_: Box::new(Type::Generic("Self".to_owned())),
                        },
                    )],
                    Some(Type::Primitive("str".to_owned())),
                    generics(),
                )),
            ),
        );
        index.insert(
            Id(9),
            item(
                9,
                Some("render"),
                RustVisibility::Default,
                ItemEnum::Function(function(
                    vec![("&self".to_owned(), Type::Generic("Self".to_owned()))],
                    None,
                    generics(),
                )),
            ),
        );

        let paths = [
            (0, vec!["widget"], ItemKind::Module),
            (1, vec!["widget", "Widget"], ItemKind::Struct),
            (2, vec!["widget", "Display"], ItemKind::Trait),
            (3, vec!["widget", "convert"], ItemKind::Function),
            (5, vec!["widget", "make_widget"], ItemKind::Macro),
            (6, vec!["widget", "DEFAULT_WIDGET"], ItemKind::Static),
        ]
        .into_iter()
        .map(|(id, path, kind)| {
            (
                Id(id),
                ItemSummary {
                    crate_id: 0,
                    path: path.into_iter().map(str::to_owned).collect(),
                    kind,
                },
            )
        })
        .collect();
        RustdocCrate {
            root: Id(0),
            crate_version: Some("1.2.3".to_owned()),
            includes_private: false,
            index,
            paths,
            external_crates: std::collections::HashMap::new(),
            target: Target {
                triple: "x86_64-unknown-linux-gnu".to_owned(),
                target_features: Vec::new(),
            },
            format_version: RUSTDOC_FORMAT_VERSION,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "4a60102383ba: external impl owners poisoned joined callable families"
    )]
    fn external_impl_owners_resolve_per_source_set() {
        let owner_id = |name: &str| {
            type_declaration_id(TypeIdentity {
                ecosystem: "cargo",
                name,
            })
        };
        let root = tempfile::tempdir().unwrap();
        write_crate_document(root.path(), "core");
        write_crate_document(root.path(), "alloc");
        write_crate_document(root.path(), "std");
        let std_path = root.path().join("std.json");
        let mut extension: RustdocCrate =
            serde_json::from_slice(&fs::read(&std_path).unwrap()).unwrap();
        extension.index.remove(&Id(1));
        extension.paths.get_mut(&Id(1)).unwrap().path = vec!["alloc".into(), "Widget".into()];
        extension.paths.get_mut(&Id(1)).unwrap().crate_id = 1;
        let ItemEnum::Module(module) = &mut extension.index.get_mut(&Id(0)).unwrap().inner else {
            unreachable!()
        };
        module.items = vec![Id(2), Id(7)];
        fs::write(&std_path, serde_json::to_vec(&extension).unwrap()).unwrap();
        let produce = |names: &[&str]| {
            let limits = ArtifactProducerLimits {
                max_signature_depth: 16,
                ..ArtifactProducerLimits::default()
            };
            let paths = names
                .iter()
                .map(|name| std::path::PathBuf::from(format!("{name}.json")))
                .collect::<Vec<_>>();
            let artifact =
                read_exact_source_set(root.path(), &paths, names.len(), 8, &limits).unwrap();
            let mut request = request(root.path().join("stdlib"));
            request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;

            let crates = names
                .iter()
                .map(|name| (name.to_string(), format!("{name}.json")))
                .collect::<Vec<_>>();
            let production = RustdocJsonPackProducer
                .produce_loaded_source_set(&request, &limits, None, &artifact, &crates);
            let pack = production
                .pack
                .unwrap_or_else(|| panic!("{:?}", production.diagnostics));
            compile_pack(&pack, &CompilerOptions::default())
                .unwrap_or_else(|diagnostics| panic!("{diagnostics:#?}"));
            let members = pack
                .shards
                .into_iter()
                .flat_map(|shard| match shard.payload {
                    AuthoredPayload::DeclarationFacts { members, .. } => members,
                    _ => unreachable!(),
                })
                .collect::<Vec<_>>();
            (members, production.diagnostics)
        };
        let (missing, diagnostics) = produce(&["std"]);
        assert!(
            !missing
                .iter()
                .any(|member| member.owner == owner_id("alloc.Widget"))
        );
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "rust.rustdoc.missing_member_owner")
        );
        assert!(
            diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == "rust.rustdoc.missing_member_owner")
                .all(|diagnostic| diagnostic.declaration.is_none()
                    || diagnostic.source_entry.is_none())
        );
        let (joined, _) = produce(&["std", "alloc"]);
        let extensions = joined
            .iter()
            .filter(|member| member.owner == owner_id("alloc.Widget") && member.name == "render")
            .collect::<Vec<_>>();
        assert_eq!(extensions.len(), 2);
        assert!(
            extensions
                .iter()
                .all(|member| member.callable_family_complete)
        );
        assert!(extensions.iter().any(
            |member| matches!(&member.locator, Locator::Artifact { path, .. } if path == "std.json")
        ));
        let (no_std, _) = produce(&["core", "alloc"]);
        let own = no_std
            .iter()
            .find(|member| member.owner == owner_id("alloc.Widget") && member.name == "render")
            .unwrap();
        assert!(own.callable_family_complete);
        assert!(
            joined
                .iter()
                .any(|member| member.id == own.id && member.locator == own.locator)
        );
        // The same impl displayed in both documents has one canonical identity.
        let original_extension = fs::read(&std_path).unwrap();
        let mut duplicate = extension.clone();
        duplicate.paths.get_mut(&Id(2)).unwrap().path = vec!["alloc".into(), "Display".into()];
        fs::write(&std_path, serde_json::to_vec(&duplicate).unwrap()).unwrap();
        let (deduplicated, _) = produce(&["alloc", "std"]);
        assert_eq!(deduplicated.iter().filter(|member| member.owner == owner_id("alloc.Widget") && member.name == "render").count(), 1, "{deduplicated:#?}");
        fs::write(&std_path, original_extension).unwrap();

        // An external impl retains the receiver's generic return binding.
        let alloc_path = root.path().join("alloc.json");
        let original_alloc = fs::read(&alloc_path).unwrap();
        let original_std = fs::read(&std_path).unwrap();
        for path in [&alloc_path, &std_path] {
            let mut json: serde_json::Value =
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let binder = if path == &std_path { "X" } else { "T" };
            let parameters = serde_json::json!([{"name":binder, "kind":{"type":{"bounds":[], "default":null, "is_synthetic":false}}}]);
            if json["index"]["1"].is_object() {
                json["index"]["1"]["inner"]["struct"]["generics"]["params"] = parameters.clone();
            }
            json["index"]["2"]["inner"]["trait"]["generics"]["params"] = serde_json::json!([{"name":"T", "kind":{"type":{"bounds":[], "default":null, "is_synthetic":false}}}]);
            json["index"]["7"]["inner"]["impl"]["trait"]["args"] = serde_json::json!({"angle_bracketed":{"args":[{"type":{"generic":binder}}],"constraints":[]}});
            json["index"]["7"]["inner"]["impl"]["generics"]["params"] = parameters;
            json["index"]["7"]["inner"]["impl"]["for"]["resolved_path"]["args"] = serde_json::json!({"angle_bracketed":{"args":[{"type":{"generic":binder}}],"constraints":[]}});
            json["index"]["8"]["inner"]["function"]["sig"]["output"] =
                serde_json::json!({"generic":binder});
            fs::write(path, serde_json::to_vec(&json).unwrap()).unwrap();
        }
        let (generic_members, _) = produce(&["alloc", "std"]);
        let generic_extensions = generic_members
            .iter()
            .filter(|member| member.owner == owner_id("alloc.Widget") && member.name == "render")
            .collect::<Vec<_>>();
        assert_eq!(generic_extensions.len(), 2);
        assert!(
            generic_extensions
                .iter()
                .all(|member| member.signature.as_ref().unwrap().returns
                    == Some(TypeRef::TypeParameter { name: "T".into() }))
        );
        assert!(generic_extensions.iter().all(|member| {
            match member.implemented_trait.as_ref().unwrap() {
                TypeRef::Declared { arguments, .. } | TypeRef::Named { arguments, .. } => {
                    arguments == &[TypeRef::TypeParameter { name: "T".into() }]
                }
                _ => false,
            }
        }));
        // Rejected documents must never supply or overwrite owner binders.
        let mut rejected: serde_json::Value =
            serde_json::from_slice(&fs::read(&alloc_path).unwrap()).unwrap();
        rejected["index"]["0"]["name"] = serde_json::json!("zzz");
        rejected["paths"]["0"]["path"] = serde_json::json!(["zzz"]);
        rejected["index"]["1"]["inner"]["struct"]["generics"]["params"] = serde_json::json!([{"name":"Poison", "kind":{"type":{"bounds":[], "default":null, "is_synthetic":false}}}]);
        for code in [
            "rust.rustdoc.unsupported_version",
            "rust.rustdoc.uncertified_conversion",
            "rust.rustdoc.crate_name_mismatch",
            "rust.rustdoc.crate_version_mismatch",
            "rust.rustdoc.target_mismatch",
            "rust.rustdoc.invalid_root",
            "rust.rustdoc.missing_root",
        ] {
            let mut bad = rejected.clone();
            match code {
                "rust.rustdoc.unsupported_version" => {
                    bad["format_version"] = serde_json::json!(RUSTDOC_FORMAT_VERSION + 1)
                }
                "rust.rustdoc.uncertified_conversion" => {
                    bad["_bifrost_conversion"] =
                        serde_json::json!({"producer_contract":"wrong", "uncertified_fields":[]})
                }
                "rust.rustdoc.crate_name_mismatch" => {
                    bad["index"]["0"]["name"] = serde_json::json!("wrong")
                }
                "rust.rustdoc.crate_version_mismatch" => {
                    bad["crate_version"] = serde_json::json!("999.0.0")
                }
                "rust.rustdoc.target_mismatch" => {
                    bad["target"]["triple"] = serde_json::json!("wrong-target")
                }
                "rust.rustdoc.invalid_root" => {
                    bad["index"]["0"]["inner"] = bad["index"]["1"]["inner"].clone()
                }
                "rust.rustdoc.missing_root" => {
                    bad["index"].as_object_mut().unwrap().remove("0");
                }
                _ => unreachable!(),
            }
            fs::write(
                root.path().join("zzz.json"),
                serde_json::to_vec(&bad).unwrap(),
            )
            .unwrap();
            let (usable_members, rejected_diagnostics) = produce(&["alloc", "std", "zzz"]);
            assert!(
                rejected_diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == code),
                "{code}"
            );
            assert!(usable_members.iter().any(|member| member.owner == owner_id("alloc.Widget") && member.name == "render" && matches!(&member.locator, Locator::Artifact { path, .. } if path == "std.json") && member.signature.as_ref().unwrap().returns == Some(TypeRef::TypeParameter { name: "T".into() })), "{code}");
        }
        let generic_alloc = fs::read(&alloc_path).unwrap();
        let mut no_path: serde_json::Value = serde_json::from_slice(&generic_alloc).unwrap();
        no_path["paths"].as_object_mut().unwrap().remove("1");
        fs::write(&alloc_path, serde_json::to_vec(&no_path).unwrap()).unwrap();
        let (derived_name_members, _) = produce(&["alloc", "std"]);
        assert!(derived_name_members.iter().filter(|member| member.owner == owner_id("alloc.Widget") && member.name == "render").all(|member| member.signature.as_ref().unwrap().returns == Some(TypeRef::TypeParameter { name: "T".into() })));
        fs::write(&alloc_path, generic_alloc).unwrap();

        let mut shadowed: serde_json::Value =
            serde_json::from_slice(&fs::read(&std_path).unwrap()).unwrap();
        shadowed["index"]["8"]["inner"]["function"]["generics"]["params"] = serde_json::json!([{"name":"T", "kind":{"type":{"bounds":[], "default":null, "is_synthetic":false}}}]);
        fs::write(&std_path, serde_json::to_vec(&shadowed).unwrap()).unwrap();
        let (shadowed_members, shadowed_diagnostics) = produce(&["alloc", "std"]);
        assert!(
            shadowed_diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "rust.rustdoc.impl_binder_shadowed")
        );
        assert!(shadowed_members.iter().any(
            |member| matches!(&member.locator, Locator::Artifact { path, .. } if path == "std.json")
                && member.name == "render"
                && !member.callable_family_complete
                && matches!(
                    member.signature.as_ref().unwrap().returns,
                    Some(TypeRef::Unknown)
                )
        ));
        fs::write(&alloc_path, original_alloc).unwrap();
        fs::write(&std_path, original_std).unwrap();

        // #13396: an impl-only binder is unknown, not a known any-type.
        let original_std = fs::read(&std_path).unwrap();
        let mut extra: serde_json::Value = serde_json::from_slice(&original_std).unwrap();
        extra["index"]["7"]["inner"]["impl"]["generics"]["params"] = serde_json::json!([{"name":"Extra", "kind":{"type":{"bounds":[], "default":null, "is_synthetic":false}}}]);
        extra["index"]["8"]["inner"]["function"]["sig"]["output"] =
            serde_json::json!({"generic":"Extra"});
        fs::write(&std_path, serde_json::to_vec(&extra).unwrap()).unwrap();
        let (extra_members, _) = produce(&["alloc", "std"]);
        assert!(
            extra_members
                .iter()
                .any(|member| member.owner == owner_id("alloc.Widget")
                    && member.name == "render"
                    && matches!(
                        member.signature.as_ref().unwrap().returns,
                        Some(TypeRef::Unknown)
                    ))
        );
        fs::write(&std_path, original_std).unwrap();

        // Pair<X, X> cannot transport X to two distinct owner parameters.
        let saved_alloc = fs::read(&alloc_path).unwrap();
        let saved_std = fs::read(&std_path).unwrap();
        let binder_parameter = |name: &str| serde_json::json!({"name":name, "kind":{"type":{"bounds":[], "default":null, "is_synthetic":false}}});
        let mut pair: serde_json::Value = serde_json::from_slice(&saved_alloc).unwrap();
        pair["index"]["1"]["inner"]["struct"]["generics"]["params"] =
            serde_json::json!([binder_parameter("A"), binder_parameter("B")]);
        pair["index"]["1"]["inner"]["struct"]["impls"] = serde_json::json!([]);
        pair["index"].as_object_mut().unwrap().remove("7");
        pair["index"].as_object_mut().unwrap().remove("8");
        fs::write(&alloc_path, serde_json::to_vec(&pair).unwrap()).unwrap();
        let mut repeated: serde_json::Value = serde_json::from_slice(&saved_std).unwrap();
        repeated["index"]["2"]["inner"]["trait"]["generics"]["params"] =
            serde_json::json!([binder_parameter("Y")]);
        repeated["index"]["7"]["inner"]["impl"]["generics"]["params"] =
            serde_json::json!([binder_parameter("X")]);
        repeated["index"]["7"]["inner"]["impl"]["for"]["resolved_path"]["args"] = serde_json::json!({"angle_bracketed":{"args":[{"type":{"generic":"X"}},{"type":{"generic":"X"}}],"constraints":[]}});
        repeated["index"]["7"]["inner"]["impl"]["trait"]["args"] = serde_json::json!({"angle_bracketed":{"args":[{"type":{"generic":"X"}}],"constraints":[]}});
        repeated["index"]["8"]["inner"]["function"]["sig"]["output"] =
            serde_json::json!({"generic":"X"});
        fs::write(&std_path, serde_json::to_vec(&repeated).unwrap()).unwrap();
        let (repeated_members, repeated_diagnostics) = produce(&["alloc", "std"]);
        assert!(
            repeated_diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "rust.rustdoc.impl_binder_ambiguous")
        );
        let repeated_member = repeated_members
            .iter()
            .find(|member| member.owner == owner_id("alloc.Widget") && member.name == "render")
            .unwrap();
        assert!(!repeated_member.callable_family_complete);
        assert!(matches!(
            repeated_member.signature.as_ref().unwrap().returns,
            Some(TypeRef::Unknown)
        ));
        assert!(
            matches!(repeated_member.implemented_trait.as_ref().unwrap(), TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if arguments == &[TypeRef::Unknown])
        );
        fs::write(&alloc_path, saved_alloc).unwrap();
        fs::write(&std_path, saved_std).unwrap();

        // A renamed binder has one projection and identity in both documents,
        // even when the external presentation sorts before the defining crate.
        write_crate_document(root.path(), "zzz");
        let owner_path = root.path().join("zzz.json");
        let mut local: serde_json::Value =
            serde_json::from_slice(&fs::read(&owner_path).unwrap()).unwrap();
        local["index"]["1"]["inner"]["struct"]["generics"]["params"] =
            serde_json::json!([binder_parameter("T")]);
        local["index"]["7"]["inner"]["impl"]["generics"]["params"] =
            serde_json::json!([binder_parameter("X")]);
        local["index"]["7"]["inner"]["impl"]["for"]["resolved_path"]["args"] = serde_json::json!({"angle_bracketed":{"args":[{"type":{"generic":"X"}}],"constraints":[]}});
        local["index"]["8"]["inner"]["function"]["sig"]["inputs"][0][0] = serde_json::json!("self");
        let argument = local["index"]["7"]["inner"]["impl"]["for"].clone();
        local["index"]["8"]["inner"]["function"]["sig"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!(["other", argument]));
        local["index"]["8"]["inner"]["function"]["sig"]["output"] =
            serde_json::json!({"generic":"X"});
        fs::write(&owner_path, serde_json::to_vec(&local).unwrap()).unwrap();
        let (local_members, _) = produce(&["zzz"]);
        let existing_local = local_members
            .iter()
            .find(|member| member.owner == owner_id("zzz.Widget") && member.name == "render")
            .unwrap();
        assert_eq!(
            existing_local.signature.as_ref().unwrap().returns,
            Some(TypeRef::TypeParameter { name: "T".into() })
        );
        let mut external = local.clone();
        external["index"]["0"]["name"] = serde_json::json!("aaa");
        external["paths"]["0"]["path"] = serde_json::json!(["aaa"]);
        external["index"]["0"]["inner"]["module"]["items"] = serde_json::json!([7]);
        external["index"]
            .as_object_mut()
            .unwrap()
            .retain(|id, _| matches!(id.as_str(), "0" | "7" | "8"));
        external["paths"]["1"]["crate_id"] = serde_json::json!(1);
        external["paths"]["2"]["crate_id"] = serde_json::json!(1);
        fs::write(
            root.path().join("aaa.json"),
            serde_json::to_vec(&external).unwrap(),
        )
        .unwrap();
        let (folded, _) = produce(&["aaa", "zzz"]);
        let folded = folded
            .iter()
            .filter(|member| member.owner == owner_id("zzz.Widget") && member.name == "render")
            .collect::<Vec<_>>();
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].id, existing_local.id);
        assert_eq!(folded[0].signature, existing_local.signature);
        assert_eq!(folded[0].locator, existing_local.locator);
        assert!(matches!(&folded[0].locator, Locator::Artifact { path, .. } if path == "zzz.json"));
        local["index"]["1"]["inner"]["struct"]["impls"] = serde_json::json!([]);
        local["index"].as_object_mut().unwrap().remove("7");
        local["index"].as_object_mut().unwrap().remove("8");
        fs::write(&owner_path, serde_json::to_vec(&local).unwrap()).unwrap();
        let (external_only, _) = produce(&["aaa", "zzz"]);
        let external_only = external_only
            .iter()
            .find(|member| member.owner == owner_id("zzz.Widget") && member.name == "render")
            .unwrap();
        assert_eq!(external_only.id, existing_local.id);
        assert_eq!(
            external_only.signature.as_ref().unwrap().returns,
            Some(TypeRef::TypeParameter { name: "T".into() })
        );
        assert!(
            matches!(&external_only.locator, Locator::Artifact { path, .. } if path == "aaa.json")
        );
        // #12213: the external trait root no longer proves a closed family.
        assert!(!external_only.callable_family_complete);

        // Signature-depth failures must still veto the owner after the join,
        // for both a local declaration and an externally implemented owner.
        for crate_name in ["std", "alloc"] {
            let path = root.path().join(format!("{crate_name}.json"));
            let bytes = fs::read(&path).unwrap();
            let mut broken: RustdocCrate = serde_json::from_slice(&bytes).unwrap();
            let ItemEnum::Function(function) = &mut broken.index.get_mut(&Id(8)).unwrap().inner
            else {
                unreachable!()
            };
            let mut output = Type::Primitive("str".into());
            for _ in 0..20 {
                output = Type::Tuple(vec![output]);
            }
            function.sig.output = Some(output);
            fs::write(&path, serde_json::to_vec(&broken).unwrap()).unwrap();
            let (members, diagnostics) = produce(&["core", "alloc", "std"]);
            assert!(
                diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "limit.signature_depth")
            );
            assert!(
                members
                    .iter()
                    .filter(|member| member.owner == owner_id("alloc.Widget")
                        && member.name == "render")
                    .all(|member| !member.callable_family_complete)
            );
            assert!(
                members
                    .iter()
                    .any(|member| member.owner == owner_id("core.Widget")
                        && member.name == "render"
                        && member.callable_family_complete)
            );
            fs::write(&path, bytes).unwrap();
            let (restored, _) = produce(&["alloc", "std"]);
            assert!(
                restored
                    .iter()
                    .filter(|member| member.owner == owner_id("alloc.Widget")
                        && member.name == "render")
                    .all(|member| member.callable_family_complete)
            );
        }
    }

    fn unknown_self_trait_document() -> RustdocCrate {
        let mut document = document(false);
        document.index.clear();
        document.paths.clear();
        document.index.insert(
            Id(0),
            item(
                0,
                Some("widget"),
                RustVisibility::Default,
                ItemEnum::Module(Module {
                    is_crate: true,
                    items: vec![Id(1), Id(2), Id(30), Id(40)],
                    is_stripped: false,
                }),
            ),
        );
        for (owner, owner_name, impl_id, first) in [(1, "Widget", 20, 21), (30, "Other", 31, 32)] {
            document.index.insert(
                Id(owner),
                item(
                    owner,
                    Some(owner_name),
                    RustVisibility::Public,
                    ItemEnum::Struct(Struct {
                        kind: StructKind::Unit,
                        generics: generics(),
                        impls: vec![Id(impl_id)],
                    }),
                ),
            );
            document.index.insert(
                Id(impl_id),
                item(
                    impl_id,
                    None,
                    RustVisibility::Default,
                    ItemEnum::Impl(Impl {
                        is_unsafe: false,
                        generics: generics(),
                        provided_trait_methods: Vec::new(),
                        trait_: None,
                        for_: Type::ResolvedPath(path(owner, owner_name)),
                        items: (first..first + 3).map(Id).collect(),
                        is_negative: false,
                        is_synthetic: false,
                        blanket_impl: None,
                    }),
                ),
            );
            for (ordinal, name) in ["clone", "clone_from", "unwrap_or_default"]
                .into_iter()
                .enumerate()
            {
                let id = first + ordinal as u32;
                document.index.insert(
                    Id(id),
                    item(
                        id,
                        Some(name),
                        RustVisibility::Public,
                        ItemEnum::Function(function(
                            vec![(
                                "self".to_owned(),
                                Type::BorrowedRef {
                                    lifetime: None,
                                    is_mutable: false,
                                    type_: Box::new(Type::Generic("Self".to_owned())),
                                },
                            )],
                            None,
                            generics(),
                        )),
                    ),
                );
            }
        }
        document.index.insert(
            Id(2),
            item(
                2,
                Some("Clone"),
                RustVisibility::Public,
                ItemEnum::Trait(Trait {
                    is_auto: false,
                    is_unsafe: false,
                    is_dyn_compatible: true,
                    items: vec![Id(9), Id(10)],
                    generics: generics(),
                    bounds: Vec::new(),
                    implementations: vec![Id(40)],
                }),
            ),
        );
        for (id, name, provided) in [(9, "clone", false), (10, "clone_from", true)] {
            let mut callable = function(
                vec![(
                    "self".to_owned(),
                    Type::BorrowedRef {
                        lifetime: None,
                        is_mutable: false,
                        type_: Box::new(Type::Generic("Self".to_owned())),
                    },
                )],
                None,
                generics(),
            );
            callable.has_body = provided;
            document.index.insert(
                Id(id),
                item(
                    id,
                    Some(name),
                    RustVisibility::Default,
                    ItemEnum::Function(callable),
                ),
            );
        }
        let mut implemented_clone = document.index[&Id(9)].clone();
        implemented_clone.id = Id(41);
        let ItemEnum::Function(callable) = &mut implemented_clone.inner else {
            unreachable!()
        };
        callable.has_body = true;
        document.index.insert(Id(41), implemented_clone);
        document.index.insert(
            Id(40),
            item(
                40,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: generics(),
                    provided_trait_methods: vec!["clone_from".to_owned()],
                    trait_: Some(path(2, "widget::Clone")),
                    for_: Type::ResolvedPath(path(999, "Hidden")),
                    items: vec![Id(41)],
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: None,
                }),
            ),
        );
        for (id, name, kind) in [
            (0, "widget", ItemKind::Module),
            (1, "Widget", ItemKind::Struct),
            (2, "Clone", ItemKind::Trait),
            (30, "Other", ItemKind::Struct),
        ] {
            document.paths.insert(
                Id(id),
                ItemSummary {
                    crate_id: 0,
                    path: if id == 0 {
                        vec![name.to_owned()]
                    } else {
                        vec!["widget".to_owned(), name.to_owned()]
                    },
                    kind,
                },
            );
        }
        document
    }

    fn produce_scoped_fence_pack(document: &RustdocCrate) -> AuthoredSemanticModelPack {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("widget.json");
        fs::write(&path, serde_json::to_vec(document).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce(
            &request(path),
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production
            .pack
            .unwrap_or_else(|| panic!("{:?}", production.diagnostics));
        compile_pack(&pack, &CompilerOptions::default())
            .unwrap_or_else(|errors| panic!("{errors:#?}"));
        pack
    }

    fn scoped_fence_members(pack: &AuthoredSemanticModelPack) -> Vec<&MemberFact> {
        pack.shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => {
                    members.iter().collect::<Vec<_>>()
                }
                _ => Vec::new(),
            })
            .collect()
    }

    fn scoped_fence_struct_methods(pack: &AuthoredSemanticModelPack) -> Vec<&MemberFact> {
        let owners = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types
                    .iter()
                    .filter(|ty| ty.type_kind == TypeKind::Struct)
                    .map(|ty| ty.id.as_str())
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect::<RandomHashSet<_>>();
        scoped_fence_members(pack)
            .into_iter()
            .filter(|member| owners.contains(member.owner.as_str()))
            .collect()
    }

    fn known_owner_trait_gap_document() -> RustdocCrate {
        let mut doc = unknown_self_trait_document();
        let ItemEnum::Impl(implementation) = &mut doc.index.get_mut(&Id(40)).unwrap().inner else {
            unreachable!()
        };
        implementation.for_ = Type::ResolvedPath(path(1, "widget::Widget"));
        // A known local trait with an unavailable argument cannot publish its
        // hierarchy edge, but its complete item list still bounds names.
        let Type::ResolvedPath(trait_path) = typed_path(
            Id(2),
            "widget::Clone",
            vec![Type::ResolvedPath(path(999, "Unavailable"))],
        ) else {
            unreachable!()
        };
        implementation.trait_ = Some(trait_path);
        doc
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12484: known-owner hierarchy gaps vetoed unrelated String as_bytes families"
    )]
    fn known_owner_trait_gap_scopes_names_and_keeps_other_owner_complete() {
        let mut doc = known_owner_trait_gap_document();
        for (id, name) in [
            (2, "SpecToString"),
            (9, "spec_to_string"),
            (41, "spec_to_string"),
            (21, "as_str"),
            (22, "as_bytes"),
            (23, "spec_to_string"),
        ] {
            doc.index.get_mut(&Id(id)).unwrap().name = Some(name.into());
        }
        let ItemEnum::Trait(trait_) = &mut doc.index.get_mut(&Id(2)).unwrap().inner else {
            unreachable!()
        };
        trait_.items = vec![Id(9)];
        let ItemEnum::Impl(implementation) = &mut doc.index.get_mut(&Id(40)).unwrap().inner else {
            unreachable!()
        };
        implementation.provided_trait_methods.clear();
        let pack = produce_scoped_fence_pack(&doc);
        let owner = type_declaration_id(TypeIdentity {
            ecosystem: "cargo",
            name: "widget.Widget",
        });
        assert!(
            scoped_fence_struct_methods(&pack)
                .iter()
                .any(|member| member.owner == owner && member.name == "as_bytes")
        );
        for member in scoped_fence_struct_methods(&pack) {
            let expected = member.owner != owner || member.name != "spec_to_string";
            assert_eq!(member.callable_family_complete, expected, "{member:?}");
        }
        let mut incomplete = doc;
        incomplete.index.remove(&Id(9));
        let pack = produce_scoped_fence_pack(&incomplete);
        assert!(
            scoped_fence_struct_methods(&pack)
                .into_iter()
                .filter(|member| member.owner == owner)
                .all(|member| !member.callable_family_complete)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12484: structural primitive presentation owners cannot bound one concrete self"
    )]
    fn primitive_owner_gap_scopes_only_exact_scalar_self() {
        for (name, self_type, expected) in [
            ("u8", Type::Primitive("u8".into()), true),
            (
                "slice",
                Type::Slice(Box::new(Type::Primitive("u8".into()))),
                false,
            ),
        ] {
            let mut doc = known_owner_trait_gap_document();
            doc.index.get_mut(&Id(1)).unwrap().inner =
                ItemEnum::Primitive(rustdoc_types::Primitive {
                    name: name.into(),
                    impls: vec![Id(20), Id(40)],
                });
            for id in [20, 40] {
                let ItemEnum::Impl(implementation) = &mut doc.index.get_mut(&Id(id)).unwrap().inner
                else {
                    unreachable!()
                };
                implementation.for_ = self_type.clone();
            }
            let pack = produce_scoped_fence_pack(&doc);
            let family = scoped_fence_struct_methods(&pack)
                .into_iter()
                .filter(|member| {
                    member.name == "unwrap_or_default" && member.owner.contains("primitive")
                })
                .collect::<Vec<_>>();
            assert_eq!(family.len(), 1, "{name}");
            assert_eq!(family[0].callable_family_complete, expected, "{name}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12484: unsupported blankets reaching the interruption classifier stay global"
    )]
    fn unsupported_blanket_interruption_is_global() {
        let doc = unknown_self_trait_document();
        let ItemEnum::Impl(mut implementation) = doc.index[&Id(40)].inner.clone() else {
            unreachable!()
        };
        implementation.blanket_impl = Some(Type::Generic("T".into()));
        let mut interruptions = DeclarationInterruptions::default();
        interruptions.interrupt_impl(&implementation, &doc);
        assert!(matches!(interruptions, DeclarationInterruptions::Global));
    }

    #[test]
    fn primitive_generic_parameter_kinds_preserve_array_const_position() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind;
        let document = document(false);
        let mut item = document.index.values().next().unwrap().clone();
        for (name, expected) in [
            ("slice", vec![("T".to_owned(), GenericParameterKind::Type)]),
            (
                "array",
                vec![
                    ("T".to_owned(), GenericParameterKind::Type),
                    ("N".to_owned(), GenericParameterKind::Const),
                ],
            ),
            ("u8", Vec::new()),
        ] {
            item.inner = ItemEnum::Primitive(rustdoc_types::Primitive {
                name: name.into(),
                impls: Vec::new(),
            });
            assert_eq!(
                type_fact_parameter_inventory(&item, empty_generics()),
                expected
            );
        }
    }

    #[test]
    fn generic_parameter_kinds_do_not_infer_const_from_a_default_or_name() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::GenericParameterKind;
        let document = document(false);
        let item = document
            .index
            .values()
            .find(|item| matches!(item.inner, ItemEnum::Struct(_)))
            .unwrap();
        let parameters = Generics {
            params: vec![
                rust_generic("N"),
                GenericParamDef {
                    name: "T".into(),
                    kind: GenericParamDefKind::Const {
                        type_: Type::Primitive("usize".into()),
                        default: None,
                    },
                },
                GenericParamDef {
                    name: "a".into(),
                    kind: GenericParamDefKind::Lifetime {
                        outlives: Vec::new(),
                    },
                },
            ],
            where_predicates: Vec::new(),
        };
        assert_eq!(
            type_fact_parameter_inventory(item, &parameters),
            [
                ("N".to_owned(), GenericParameterKind::Type),
                ("T".to_owned(), GenericParameterKind::Const),
            ]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12425: an unknown-self Clone impl globally interrupted unrelated method families"
    )]
    fn unknown_self_trait_fence_interrupts_clone_on_every_owner() {
        let pack = produce_scoped_fence_pack(&unknown_self_trait_document());
        let members = scoped_fence_struct_methods(&pack);
        for name in ["clone", "unwrap_or_default"] {
            let family = members
                .iter()
                .filter(|member| member.member_kind == MemberKind::Method && member.name == name)
                .collect::<Vec<_>>();
            assert_eq!(family.len(), 2);
            assert!(
                family
                    .iter()
                    .all(|member| member.callable_family_complete == (name == "unwrap_or_default")),
                "{family:?}"
            );
        }
        for shard in &pack.shards {
            if let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload {
                assert!(
                    types
                        .iter()
                        .all(|ty| !ty.implemented_traits_complete
                            && !ty.generic_trait_impls_complete)
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12425: impl item lists omit provided trait methods and cannot bound the fence"
    )]
    fn unknown_self_trait_fence_includes_provided_method_names() {
        let pack = produce_scoped_fence_pack(&unknown_self_trait_document());
        let members = scoped_fence_struct_methods(&pack);
        let provided = members
            .iter()
            .filter(|member| {
                member.member_kind == MemberKind::Method && member.name == "clone_from"
            })
            .collect::<Vec<_>>();
        assert_eq!(provided.len(), 2);
        assert!(
            provided
                .iter()
                .all(|member| !member.callable_family_complete)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12425: an unknown-self inherent impl has no trait name bound"
    )]
    fn unknown_self_inherent_impl_keeps_global_callable_fence() {
        let mut document = unknown_self_trait_document();
        let ItemEnum::Impl(implementation) = &mut document.index.get_mut(&Id(40)).unwrap().inner
        else {
            unreachable!()
        };
        implementation.trait_ = None;
        let pack = produce_scoped_fence_pack(&document);
        assert!(
            scoped_fence_members(&pack)
                .iter()
                .all(|member| !member.callable_family_complete)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12425: missing trait identity must not bind the name Clone by spelling"
    )]
    fn unknown_trait_path_keeps_global_callable_fence() {
        let mut document = unknown_self_trait_document();
        let ItemEnum::Impl(implementation) = &mut document.index.get_mut(&Id(40)).unwrap().inner
        else {
            unreachable!()
        };
        implementation.trait_ = Some(path(998, "widget::Clone"));
        let pack = produce_scoped_fence_pack(&document);
        assert!(
            scoped_fence_members(&pack)
                .iter()
                .all(|member| !member.callable_family_complete)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12425: an unavailable or incomplete trait definition cannot enumerate callable names"
    )]
    fn unavailable_trait_definition_keeps_global_callable_fence() {
        for gap in [
            "definition",
            "item",
            "macro",
            "unlisted_provided",
            "unlisted_required",
            "impl_item",
        ] {
            let mut document = unknown_self_trait_document();
            match gap {
                "definition" => {
                    document.index.remove(&Id(2));
                }
                "item" => {
                    document.index.remove(&Id(10));
                }
                "macro" => {
                    document.index.get_mut(&Id(10)).unwrap().inner =
                        ItemEnum::Macro("unexpanded".to_owned());
                }
                "unlisted_provided" => {
                    let ItemEnum::Trait(trait_) =
                        &mut document.index.get_mut(&Id(2)).unwrap().inner
                    else {
                        unreachable!()
                    };
                    trait_.items.retain(|id| *id != Id(10));
                }
                "unlisted_required" => {
                    let ItemEnum::Trait(trait_) =
                        &mut document.index.get_mut(&Id(2)).unwrap().inner
                    else {
                        unreachable!()
                    };
                    trait_.items.retain(|id| *id != Id(9));
                }
                "impl_item" => {
                    document.index.remove(&Id(41));
                }
                _ => unreachable!(),
            }
            let pack = produce_scoped_fence_pack(&document);
            let methods = scoped_fence_struct_methods(&pack);
            assert_eq!(methods.len(), 6, "{gap}");
            assert!(
                methods
                    .iter()
                    .all(|member| !member.callable_family_complete),
                "{gap}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12425: generated output under rust-pack-8 must miss after the producer certificate change"
    )]
    fn scoped_fence_producer_version_misses_old_generated_pack() {
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            CatalogOptions, GeneratedProductionKey,
        };
        // Both the global-fence predecessor and the owner-wide predecessor
        // must miss the new generated-production key (#12425, #12484, #12733),
        // and so must the unscoped generics predecessor (#13396) and the
        // primitive-page impl owner predecessor (#22780).
        for old_version in [
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-8"),
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-9"),
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-10"),
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-12"),
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-15"),
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-18"),
            concat!(env!("CARGO_PKG_VERSION"), "+rust-pack-21"),
        ] {
            let document = known_owner_trait_gap_document();
            let input = lower_hex_string(&sha256_bytes(&serde_json::to_vec(&document).unwrap()));
            let mut old_pack = produce_scoped_fence_pack(&document);
            old_pack.producer.version = old_version.to_owned();
            let old_key = GeneratedProductionKey::new(
                &input,
                &old_pack.producer.name,
                &old_pack.producer.version,
                old_pack.schema_version,
            )
            .unwrap();
            let current_key = GeneratedProductionKey::new(
                &input,
                &old_pack.producer.name,
                super::super::external::RUST_PACK_PRODUCER_VERSION,
                old_pack.schema_version,
            )
            .unwrap();
            let slots=vec![brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(
                brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Declarations,
                brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::RustdocJson,&input)];
            old_pack.extraction=Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_verified_slots(
                brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::RustdocJson,&slots));
            for shard in &mut old_pack.shards {
                for selector in &mut shard.activation {
                    selector.artifact_sha256 = None;
                    selector.production_input_digest = Some(input.clone());
                }
            }
            let compiled =
                brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::compile_generated_pack(
                    &old_pack,
                    &CompilerOptions::default(),
                )
                .unwrap();
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            catalog
                .install_generated(&old_key, &compiled, &slots)
                .unwrap();
            assert!(catalog.generated_production(&old_key).unwrap().is_some());
            assert!(
                catalog
                    .generated_production(&current_key)
                    .unwrap()
                    .is_none()
            );
        }
    }

    fn write_crate_document(root: &Path, crate_name: &str) {
        let mut document = document(false);
        document.index.get_mut(&document.root).unwrap().name = Some(crate_name.to_owned());
        for summary in document.paths.values_mut() {
            summary.path[0] = crate_name.to_owned();
        }
        fs::write(
            root.join(format!("{crate_name}.json")),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
    }

    fn request(path: std::path::PathBuf) -> ArtifactProductionRequest {
        ArtifactProductionRequest {
            path,
            artifact_kind: ExternalArtifactKind::RustdocJson,
            pack_id: "cargo.widget".to_owned(),
            pack_version: env!("CARGO_PKG_VERSION").to_owned(),
            ecosystem: "cargo".to_owned(),
            compatibility: Compatibility {
                bifrost: None,
                toolchains: Vec::new(),
            },
            activation: vec![ActivationSelector {
                production_input_digest: None,
                package: Some(NameSelector {
                    name: "widget".to_owned(),
                    version: Some("=1.2.3".to_owned()),
                }),
                module: None,
                toolchain: None,
                targets: vec!["x86_64-unknown-linux-gnu".to_owned()],
                configurations: vec!["default".to_owned()],
                artifact_sha256: None,
            }],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "registry+https://github.com/rust-lang/crates.io-index".to_owned(),
                revision: None,
            },
            license: "MIT".to_owned(),
            safety: Safety {
                generated_code_only: true,
                review_required: false,
            },
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6233: source-set input digest incorrectly became a toolchain activation requirement"
    )]
    fn rustdoc_source_set_merges_crate_qualified_declarations() {
        let root = tempfile::tempdir().unwrap();
        for crate_name in ["core", "alloc", "std"] {
            write_crate_document(root.path(), crate_name);
        }
        let relative_paths = ["core.json", "alloc.json", "std.json"]
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect::<Vec<_>>();
        let artifact = read_exact_source_set(
            root.path(),
            &relative_paths,
            3,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(root.path().join("stdlib"));
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        request.activation[0].package = None;
        request.activation[0].module = None;
        let crates = [
            ("core".to_owned(), "core.json".to_owned()),
            ("alloc".to_owned(), "alloc.json".to_owned()),
            ("std".to_owned(), "std.json".to_owned()),
        ];

        let production = RustdocJsonPackProducer.produce_loaded_source_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
            &crates,
        );

        assert_eq!(production.completeness, Completeness::Complete);
        let pack = production.pack.expect("source set should produce one pack");
        assert!(pack.carried_sources.is_empty());
        let types = pack
            .shards
            .iter()
            .flat_map(|shard| {
                let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload else {
                    panic!("Rustdoc source set must produce declaration facts");
                };
                types
            })
            .collect::<Vec<_>>();
        assert!(types.iter().any(|fact| fact.name == "core.Widget"));
        assert!(types.iter().any(|fact| fact.name == "alloc.Widget"));
        assert!(types.iter().any(|fact| fact.name == "std.Widget"));
        for fact in types {
            let Locator::Artifact { path, .. } = &fact.locator else {
                panic!("Rustdoc declarations must retain their source-relative locator");
            };
            assert_eq!(
                path.as_str(),
                format!("{}.json", fact.name.split('.').next().unwrap())
            );
        }
        assert_eq!(pack.shards.len(), 1, "small source sets fit one shard");
        assert!(
            pack.shards
                .iter()
                .all(|shard| shard.activation == request.activation)
        );
        assert_eq!(
            production.artifact_sha256.as_deref(),
            Some(artifact.sha256())
        );
        assert_eq!(pack.provenance, request.provenance);
    }

    #[test]
    fn unchanged_rustdoc_pack_keeps_pre_layout_serialization_shape() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&document(false)).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.expect("unchanged rustdoc produces a pack");
        assert_eq!(pack.schema_version, RUSTDOC_PACK_MAX_SCHEMA_VERSION);
        let serialized = serde_json::to_value(&pack).unwrap();
        assert_eq!(
            serialized["schema_version"],
            RUSTDOC_PACK_MAX_SCHEMA_VERSION
        );
        let mut type_count = 0;
        for shard in serialized["shards"].as_array().unwrap() {
            for ty in shard["payload"]["types"].as_array().unwrap() {
                type_count += 1;
                assert!(ty.get("tuple_fields").is_none());
            }
        }
        assert!(type_count > 0, "fixture must exercise generated TypeFacts");
    }

    #[test]
    fn rustdoc_projection_preserves_api_shapes_relations_and_reexports() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&document(false)).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );

        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:#?}",
            production.diagnostics
        );
        let pack = production.pack.unwrap();
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let AuthoredPayload::DeclarationFacts {
            types,
            members,
            relations,
            ..
        } = &pack.shards[0].payload
        else {
            panic!("expected declaration facts")
        };
        let widget = types
            .iter()
            .find(|fact| fact.name == "widget.Widget")
            .unwrap();
        assert!(widget.aliases.contains(&"widget.Gadget".to_owned()));
        assert!(
            widget
                .hierarchy
                .iter()
                .any(|fact| fact.hierarchy_kind == HierarchyKind::Implements)
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.name == "render" && fact.member_kind == MemberKind::Method)
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.member_kind == MemberKind::Macro)
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.member_kind == MemberKind::Static)
        );
        assert!(relations.iter().any(|relation| relation.to == widget.id));
        let display = types
            .iter()
            .find(|fact| fact.name == "widget.Display")
            .unwrap();
        assert!(relations.iter().any(|relation| relation.to == display.id));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11777: a public function defined in a private module is declared at its re-export path"
    )]
    fn reexported_function_in_private_module_keeps_defining_identity() {
        let mut document = document(false);
        let ItemEnum::Module(root) = &mut document.index.get_mut(&Id(0)).unwrap().inner else {
            unreachable!()
        };
        root.items.extend([Id(20), Id(22)]);
        let mut private_module = item(
            20,
            Some("internal"),
            RustVisibility::Restricted {
                parent: Id(0),
                path: "::".to_owned(),
            },
            ItemEnum::Module(Module {
                is_crate: false,
                items: vec![Id(21), Id(23)],
                is_stripped: false,
            }),
        );
        private_module.crate_id = 0;
        document.index.insert(Id(20), private_module);
        document.index.insert(
            Id(21),
            item(
                21,
                Some("read"),
                RustVisibility::Public,
                ItemEnum::Function(function(Vec::new(), None, generics())),
            ),
        );
        // A public function that nothing re-exports stays out of the catalog.
        document.index.insert(
            Id(23),
            item(
                23,
                Some("unreachable"),
                RustVisibility::Public,
                ItemEnum::Function(function(Vec::new(), None, generics())),
            ),
        );
        document.index.insert(
            Id(22),
            item(
                22,
                Some("read"),
                RustVisibility::Public,
                ItemEnum::Use(Use {
                    source: "internal::read".to_owned(),
                    name: "read".to_owned(),
                    id: Some(Id(21)),
                    is_glob: false,
                }),
            ),
        );
        for (id, path, kind) in [
            (20, vec!["widget", "internal"], ItemKind::Module),
            (21, vec!["widget", "internal", "read"], ItemKind::Function),
            (
                23,
                vec!["widget", "internal", "unreachable"],
                ItemKind::Function,
            ),
        ] {
            document.paths.insert(
                Id(id),
                ItemSummary {
                    crate_id: 0,
                    path: path.into_iter().map(str::to_owned).collect(),
                    kind,
                },
            );
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&document).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.unwrap();
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("expected declaration facts")
        };
        let module = types
            .iter()
            .find(|fact| fact.name == "widget.internal")
            .expect("the defining module owns the re-exported function");
        let read = members
            .iter()
            .find(|fact| fact.name == "read")
            .expect("re-exported function is declared");
        assert_eq!(read.owner, module.id);
        assert_eq!(read.member_kind, MemberKind::Function);
        assert_eq!(read.aliases, ["widget.read"]);
        assert!(members.iter().all(|fact| fact.name != "unreachable"));
        // The module is only an owner: its own children are not public API.
        assert!(
            types
                .iter()
                .filter(|fact| fact.name.starts_with("widget.internal"))
                .count()
                == 1
        );
    }

    /// Declarations of module `widget` for the free-function certification
    /// tests: `(item id, name, parameter count, parameter nesting depth)`.
    fn module_function_families(
        declarations: &[(u32, &str, usize, usize)],
        max_signature_depth: usize,
    ) -> Vec<(String, usize, bool)> {
        module_function_families_with_export(declarations, max_signature_depth, None)
    }

    fn module_function_families_with_export(
        declarations: &[(u32, &str, usize, usize)],
        max_signature_depth: usize,
        export: Option<(bool, bool)>,
    ) -> Vec<(String, usize, bool)> {
        let pack = module_function_pack_with_export(declarations, max_signature_depth, export);
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("expected declaration facts")
        };
        assert!(
            types
                .iter()
                .any(|fact| fact.name == "widget" && fact.type_kind == TypeKind::Module)
        );
        let module_ids = types
            .iter()
            .filter(|fact| fact.type_kind == TypeKind::Module)
            .map(|fact| &fact.id)
            .collect::<RandomHashSet<_>>();
        members
            .iter()
            .filter(|member| module_ids.contains(&member.owner))
            .filter(|member| {
                declarations
                    .iter()
                    .any(|(_, name, _, _)| *name == member.name)
            })
            .map(|member| {
                (
                    member.name.clone(),
                    member.signature.as_ref().unwrap().parameters.len(),
                    member.callable_family_complete,
                )
            })
            .collect()
    }

    fn module_function_pack_with_export(
        declarations: &[(u32, &str, usize, usize)],
        max_signature_depth: usize,
        export: Option<(bool, bool)>,
    ) -> AuthoredSemanticModelPack {
        let mut document = document(false);
        let ItemEnum::Module(root) = &mut document.index.get_mut(&Id(0)).unwrap().inner else {
            unreachable!()
        };
        root.items
            .extend(declarations.iter().map(|(id, ..)| Id(*id)));
        for (id, name, parameters, depth) in declarations {
            let mut nested = Type::Primitive("u8".to_owned());
            for _ in 0..*depth {
                nested = Type::Slice(Box::new(nested));
            }
            document.index.insert(
                Id(*id),
                item(
                    *id,
                    Some(name),
                    RustVisibility::Public,
                    ItemEnum::Function(function(
                        (0..*parameters)
                            .map(|index| (format!("p{index}"), nested.clone()))
                            .collect(),
                        None,
                        generics(),
                    )),
                ),
            );
        }
        if let Some((is_glob, add_alias)) = export {
            let ItemEnum::Module(root) = &mut document.index.get_mut(&Id(0)).unwrap().inner else {
                unreachable!()
            };
            root.items.push(Id(99));
            if add_alias {
                let ItemEnum::Module(root) = &mut document.index.get_mut(&Id(0)).unwrap().inner
                else {
                    unreachable!()
                };
                root.items.push(Id(98));
                root.items.retain(|id| *id != Id(31));
                root.items.push(Id(97));
                document.index.insert(
                    Id(97),
                    item(
                        97,
                        Some("inner"),
                        RustVisibility::Public,
                        ItemEnum::Module(Module {
                            is_crate: false,
                            items: vec![Id(31)],
                            is_stripped: false,
                        }),
                    ),
                );
                document.index.insert(
                    Id(98),
                    item(
                        98,
                        Some("read"),
                        RustVisibility::Public,
                        ItemEnum::Use(rustdoc_types::Use {
                            source: "widget::inner::sleep".into(),
                            name: "read".into(),
                            id: Some(Id(31)),
                            is_glob: false,
                        }),
                    ),
                );
            }
            document.index.insert(
                Id(99),
                item(
                    99,
                    Some("read"),
                    RustVisibility::Public,
                    ItemEnum::Use(rustdoc_types::Use {
                        source: "missing::read".into(),
                        name: "read".into(),
                        id: None,
                        is_glob,
                    }),
                ),
            );
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&document).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits {
                max_signature_depth,
                ..ArtifactProducerLimits::default()
            },
        );
        production.pack.unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11777: module-owned free functions were never certified, so the partial stdlib pack could not bind std::fs::exists"
    )]
    fn module_owned_free_functions_are_certified_per_name() {
        // Two cfg alternatives of `read` (0 and 1 parameters) and an unrelated `sleep`.
        let clean = module_function_families(
            &[(30, "read", 0, 0), (31, "read", 1, 0), (32, "sleep", 1, 0)],
            64,
        );
        assert_eq!(clean.len(), 3);
        assert!(clean.iter().all(|(_, _, complete)| *complete), "{clean:?}");

        // The one-parameter alternative nests deeper than the signature limit
        // and reports a diagnostic. Neither `read` alternative is certified,
        // whatever its arity, but the module's other functions still are.
        let one_bad = module_function_families(
            &[(30, "read", 0, 0), (31, "read", 1, 3), (32, "sleep", 1, 0)],
            2,
        );
        assert_eq!(one_bad.len(), 3);
        for (name, parameters, complete) in &one_bad {
            assert_eq!(
                *complete,
                name == "sleep",
                "{name}/{parameters} in {one_bad:?}"
            );
        }
    }

    #[test]
    fn unresolved_module_exports_do_not_certify_direct_alternatives() {
        for glob in [false, true] {
            let families = module_function_families_with_export(
                &[(30, "read", 0, 0), (31, "sleep", 1, 0)],
                64,
                Some((glob, false)),
            );
            assert_eq!(families.len(), 2);
            for (name, _, complete) in families {
                assert_eq!(complete, !glob && name == "sleep", "{name}, glob={glob}");
            }
        }
    }

    #[test]
    fn unresolved_exports_veto_reexported_function_aliases() {
        for glob in [false, true] {
            let families = module_function_families_with_export(
                &[(31, "sleep", 1, 0)],
                64,
                Some((glob, true)),
            );
            assert_eq!(families.len(), 1);
            assert!(
                !families[0].2,
                "alias must retain the export gap, glob={glob}"
            );
        }
    }

    #[test]
    fn failed_alternative_vetoes_shared_public_alias() {
        let mut pack =
            module_function_pack_with_export(&[(30, "good", 0, 0), (31, "bad", 1, 3)], 2, None);
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut pack.shards[0].payload
        else {
            unreachable!()
        };
        let mut links = SourceSetLinks::default();
        for member in members
            .iter_mut()
            .filter(|m| matches!(m.name.as_str(), "good" | "bad"))
        {
            links.callable_module_members.insert(member.id.clone());
            member.aliases.push("widget.shared".into());
            if member.name == "bad" {
                assert!(!member.callable_family_complete);
                links
                    .incomplete_module_functions
                    .insert((member.owner.clone(), member.name.clone()));
            }
        }
        certify_callable_families(types, members, &links, &RandomHashSet::default());
        assert!(
            members
                .iter()
                .filter(|m| matches!(m.name.as_str(), "good" | "bad"))
                .all(|m| !m.callable_family_complete)
        );
    }

    #[test]
    fn resolved_source_set_export_releases_only_its_provisional_veto() {
        let mut pack = module_function_pack_with_export(&[(30, "read", 0, 0)], 64, None);
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut pack.shards[0].payload
        else {
            unreachable!()
        };
        let read = members.iter().find(|m| m.name == "read").unwrap();
        let mut links = SourceSetLinks::default();
        links.callable_module_members.insert(read.id.clone());
        let location = (Some(Box::<str>::from("facade.json")), "item.99".to_owned());
        links
            .pending_module_exports
            .push((location.clone(), (read.owner.clone(), read.name.clone())));
        certify_callable_families(types, members, &links, &RandomHashSet::default());
        assert!(
            !members
                .iter()
                .find(|m| m.name == "read")
                .unwrap()
                .callable_family_complete
        );
        certify_callable_families(
            types,
            members,
            &links,
            &RandomHashSet::from_iter([location]),
        );
        assert!(
            members
                .iter()
                .find(|m| m.name == "read")
                .unwrap()
                .callable_family_complete
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12073: a known trait implemented for an unknown self type let another owner be proven not to implement it"
    )]
    fn unknown_self_keeps_known_trait_inventories_open() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::provably_does_not_implement;
        for unknown in [false, true] {
            let mut doc = document(false);
            let mut other = doc.index[&Id(1)].clone();
            other.id = Id(100);
            other.name = Some("Other".into());
            let ItemEnum::Struct(owner) = &mut other.inner else {
                unreachable!()
            };
            owner.impls.clear();
            doc.index.insert(Id(100), other);
            let ItemEnum::Module(root) = &mut doc.index.get_mut(&Id(0)).unwrap().inner else {
                unreachable!()
            };
            root.items.push(Id(100));
            doc.paths.insert(
                Id(100),
                ItemSummary {
                    crate_id: 0,
                    path: vec!["widget".into(), "Other".into()],
                    kind: ItemKind::Struct,
                },
            );
            if unknown {
                doc.paths.insert(
                    Id(900),
                    ItemSummary {
                        crate_id: 1,
                        path: vec!["external".into(), "External".into()],
                        kind: ItemKind::Struct,
                    },
                );
                let ItemEnum::Impl(implementation) = &mut doc.index.get_mut(&Id(7)).unwrap().inner
                else {
                    unreachable!()
                };
                implementation.for_ = Type::ResolvedPath(path(900, "external::External"));
            }
            let root = tempfile::tempdir().unwrap();
            fs::write(
                root.path().join("widget.json"),
                serde_json::to_vec(&doc).unwrap(),
            )
            .unwrap();
            let limits = ArtifactProducerLimits::default();
            let artifact =
                read_exact_source_set(root.path(), &["widget.json".into()], 1, 8, &limits).unwrap();
            let mut request = request(root.path().join("stdlib"));
            request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
            let production = RustdocJsonPackProducer.produce_loaded_source_set(
                &request,
                &limits,
                None,
                &artifact,
                &[("widget".into(), "widget.json".into())],
            );
            let pack = production.pack.unwrap();
            let types = pack
                .shards
                .iter()
                .flat_map(|shard| {
                    let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload else {
                        unreachable!()
                    };
                    types
                })
                .collect::<Vec<_>>();
            let owner = types.iter().find(|ty| ty.name == "widget.Other").unwrap();
            let trait_ = types.iter().find(|ty| ty.name == "widget.Display").unwrap();
            assert_eq!(owner.implemented_traits_complete, !unknown);
            assert_eq!(trait_.generic_trait_impls_complete, !unknown);
            assert_eq!(
                provably_does_not_implement(owner, trait_, |_| Some(false), |_| None),
                !unknown
            );
            assert_eq!(trait_.generic_trait_impls.is_empty(), !unknown);
        }
    }

    // Test-only artifact shared with the real modeled conversion reader.
    pub(crate) fn missing_identity_pack() -> AuthoredSemanticModelPack {
        let mut doc = document(false);
        for (id, name, output) in [
            (
                100,
                "missing_widget",
                Type::ResolvedPath(path(900, "widget::Widget")),
            ),
            (
                101,
                "summary_widget",
                Type::ResolvedPath(path(901, "widget::Widget")),
            ),
            (102, "missing_u8", Type::ResolvedPath(path(902, "u8"))),
            (103, "primitive_u8", Type::Primitive("u8".into())),
        ] {
            doc.index.insert(
                Id(id),
                item(
                    id,
                    Some(name),
                    RustVisibility::Public,
                    ItemEnum::Function(function(vec![], Some(output), generics())),
                ),
            );
            let ItemEnum::Module(root) = &mut doc.index.get_mut(&doc.root).unwrap().inner else {
                unreachable!()
            };
            root.items.push(Id(id));
        }
        doc.paths.insert(
            Id(901),
            ItemSummary {
                crate_id: 1,
                path: vec!["widget".into(), "Widget".into()],
                kind: ItemKind::Struct,
            },
        );
        doc.index.insert(
            Id(104),
            item(
                104,
                Some("UnprovenAlias"),
                RustVisibility::Public,
                ItemEnum::TypeAlias(rustdoc_types::TypeAlias {
                    type_: Type::ResolvedPath(path(900, "widget::Widget")),
                    generics: generics(),
                }),
            ),
        );
        let ItemEnum::Module(root) = &mut doc.index.get_mut(&doc.root).unwrap().inner else {
            unreachable!()
        };
        root.items.push(Id(104));
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&doc).unwrap()).unwrap();
        let mut pack = RustdocJsonPackProducer
            .produce_exact_artifact(
                &request(file.path().to_path_buf()),
                &ArtifactProducerLimits::default(),
            )
            .pack
            .unwrap();
        for shard in &mut pack.shards {
            for selector in &mut shard.activation {
                selector.package = None;
                selector.targets.clear();
                selector.configurations.clear();
            }
        }
        pack
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12073: unresolved rustdoc IDs bound retained names and primitives"
    )]
    fn missing_rustdoc_identity_stays_unknown_across_pack_boundary() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::{
            DecodeLimits, decode_shard,
        };
        let pack = missing_identity_pack();
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let shard = &compiled.shards[0];
        let decoded =
            decode_shard(&shard.descriptor, &shard.bytes, &DecodeLimits::default()).unwrap();
        let brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::CompiledPayload::DeclarationFacts { types, members, .. } = decoded.payload else {
            panic!("expected declaration facts")
        };
        assert!(types.iter().any(|ty| ty.name == "widget.Widget"));
        for name in ["missing_widget", "summary_widget", "missing_u8"] {
            assert_eq!(
                members
                    .iter()
                    .find(|member| member.name == name)
                    .unwrap()
                    .signature
                    .as_ref()
                    .unwrap()
                    .returns,
                Some(TypeRef::Unknown),
                "{name}"
            );
        }
        assert!(
            types
                .iter()
                .find(|ty| ty.name == "widget.UnprovenAlias")
                .unwrap()
                .alias_target
                .is_none()
        );
        assert!(
            matches!(members.iter().find(|member| member.name == "primitive_u8").unwrap()
            .signature.as_ref().unwrap().returns.as_ref(), Some(TypeRef::Named { name, .. }) if name == "u8")
        );
    }

    #[test]
    fn synthetic_generics_and_unrepresentable_rust_types_remain_honest() {
        let generics = Generics {
            params: vec![
                GenericParamDef {
                    name: "T".to_owned(),
                    kind: GenericParamDefKind::Type {
                        bounds: Vec::new(),
                        default: None,
                        is_synthetic: false,
                    },
                },
                GenericParamDef {
                    name: "impl FnOnce(T) -> T".to_owned(),
                    kind: GenericParamDefKind::Type {
                        bounds: Vec::new(),
                        default: None,
                        is_synthetic: true,
                    },
                },
            ],
            where_predicates: Vec::new(),
        };
        assert_eq!(generic_names(&generics), ["T"]);
        assert_eq!(rust_parameter_name("value").as_deref(), Some("value"));
        assert_eq!(rust_parameter_name("_"), None);
        assert_eq!(rust_parameter_name("(left, right)"), None);
        assert_eq!(rust_parameter_name("&self"), None);

        let document = document(false);
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let projected = RustdocTypeProjection {
            document: &document,
            type_ids: &HashMap::default(),
            canonical_owner: None,
            scope: &GenericScope::signature(),
            limits: &limits,
        }
        .project(&Type::ImplTrait(Vec::new()), &mut diagnostics, 0);
        assert!(matches!(
            projected,
            TypeRef::Wildcard {
                variance: WildcardVariance::Any,
                bound: None
            }
        ));
    }

    #[test]
    fn blanket_impl_is_an_explicit_partial_outcome() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&document(true)).unwrap()).unwrap();
        let production = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );

        assert_eq!(production.completeness, Completeness::Partial);
        let diagnostic = production
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "rust.rustdoc.blanket_impl_unprojected")
            .expect("blanket implementation must remain an explicit reject");
        assert_eq!(diagnostic.location.as_deref(), Some("item.7"));
        assert!(diagnostic.source_entry.is_none());
        assert!(diagnostic.declaration.is_none());
    }

    #[test]
    fn rustdoc_source_set_accounts_anonymous_rejects_to_their_source_entry() {
        let root = tempfile::tempdir().unwrap();
        let document = document(true);
        fs::write(
            root.path().join("core.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let artifact = read_exact_source_set(
            root.path(),
            &[std::path::PathBuf::from("core.json")],
            1,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(root.path().join("stdlib"));
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        request.activation[0].package = None;
        request.activation[0].module = None;

        let production = RustdocJsonPackProducer.produce_loaded_source_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
            &[("widget".to_owned(), "core.json".to_owned())],
        );

        let diagnostic = production
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "rust.rustdoc.blanket_impl_unprojected")
            .expect("blanket implementation must remain an explicit reject");
        assert_eq!(diagnostic.location.as_deref(), Some("item.7"));
        assert_eq!(diagnostic.source_entry.as_deref(), Some("core.json"));
        assert!(diagnostic.declaration.is_none());
    }

    #[test]
    fn unsupported_format_fails_before_full_decode() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            serde_json::to_vec(&serde_json::json!({
                "format_version": RUSTDOC_FORMAT_VERSION + 1
            }))
            .unwrap(),
        )
        .unwrap();
        let production = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );

        assert!(production.pack.is_none());
        assert_eq!(
            production.diagnostics[0].code,
            "rust.rustdoc.unsupported_version"
        );
    }

    #[test]
    fn crate_version_and_target_must_match_the_request() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut mismatched = document(false);
        mismatched.crate_version = Some("9.9.9".to_owned());
        fs::write(file.path(), serde_json::to_vec(&mismatched).unwrap()).unwrap();
        let version = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(
            version.diagnostics[0].code,
            "rust.rustdoc.crate_version_mismatch"
        );

        let mut mismatched = document(false);
        mismatched.target.triple = "aarch64-apple-darwin".to_owned();
        fs::write(file.path(), serde_json::to_vec(&mismatched).unwrap()).unwrap();
        let target = RustdocJsonPackProducer.produce_exact_artifact(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(target.diagnostics[0].code, "rust.rustdoc.target_mismatch");

        let valid = document(false);
        fs::write(file.path(), serde_json::to_vec(&valid).unwrap()).unwrap();
        let mut mismatched_request = request(file.path().to_path_buf());
        mismatched_request.activation[0].module = Some(NameSelector {
            name: "different_crate".to_owned(),
            version: Some("=1.2.3".to_owned()),
        });
        let crate_name = RustdocJsonPackProducer
            .produce_exact_artifact(&mismatched_request, &ArtifactProducerLimits::default());
        assert_eq!(
            crate_name.diagnostics[0].code,
            "rust.rustdoc.crate_name_mismatch"
        );
    }

    #[test]
    fn name_index_terminates_on_cycles_and_shared_children() {
        let mut document = document(false);
        document.paths.clear();
        document.index = std::collections::HashMap::from([
            (
                Id(0),
                item(
                    0,
                    Some("widget"),
                    RustVisibility::Default,
                    ItemEnum::Module(Module {
                        is_crate: true,
                        items: vec![Id(1), Id(2)],
                        is_stripped: false,
                    }),
                ),
            ),
            (
                Id(1),
                item(
                    1,
                    Some("left"),
                    RustVisibility::Public,
                    ItemEnum::Module(Module {
                        is_crate: false,
                        items: vec![Id(0), Id(3)],
                        is_stripped: false,
                    }),
                ),
            ),
            (
                Id(2),
                item(
                    2,
                    Some("right"),
                    RustVisibility::Public,
                    ItemEnum::Module(Module {
                        is_crate: false,
                        items: vec![Id(3)],
                        is_stripped: false,
                    }),
                ),
            ),
            (
                Id(3),
                item(
                    3,
                    Some("shared"),
                    RustVisibility::Public,
                    ItemEnum::Module(Module {
                        is_crate: false,
                        items: Vec::new(),
                        is_stripped: false,
                    }),
                ),
            ),
        ]);
        document.root = Id(0);

        let names = item_names(&document, &document.index[&document.root], None).unwrap();

        assert_eq!(names.len(), 4);
        assert!(names[&Id(3)].ends_with(".shared"));
    }

    #[test]
    fn rustdoc_source_set_applies_one_aggregate_record_budget() {
        let root = tempfile::tempdir().unwrap();
        for crate_name in ["core", "alloc", "std"] {
            write_crate_document(root.path(), crate_name);
        }
        let relative_paths = ["core.json", "alloc.json", "std.json"]
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect::<Vec<_>>();
        let artifact = read_exact_source_set(
            root.path(),
            &relative_paths,
            3,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(root.path().join("stdlib"));
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        request.activation[0].package = None;
        request.activation[0].module = None;
        let crates = [
            ("core".to_owned(), "core.json".to_owned()),
            ("alloc".to_owned(), "alloc.json".to_owned()),
            ("std".to_owned(), "std.json".to_owned()),
        ];
        let limits = ArtifactProducerLimits {
            max_records: 2,
            ..ArtifactProducerLimits::default()
        };

        let production = RustdocJsonPackProducer
            .produce_loaded_source_set(&request, &limits, None, &artifact, &crates);
        assert!(production.diagnostics.iter().all(|diagnostic| {
            diagnostic.declaration.is_some() || diagnostic.source_entry.is_some()
        }));
        let pack = production
            .pack
            .expect("source set should produce a partial pack");
        let AuthoredPayload::DeclarationFacts {
            types,
            members,
            relations,
            ..
        } = &pack.shards[0].payload
        else {
            panic!("Rustdoc source set must produce declaration facts");
        };
        assert!(types.len() + members.len() + relations.len() <= limits.max_records);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );
    }

    #[test]
    fn total_record_limit_includes_relations() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let document = document(false);
        fs::write(file.path(), serde_json::to_vec(&document).unwrap()).unwrap();
        let limits = ArtifactProducerLimits {
            max_records: document.index.len(),
            ..ArtifactProducerLimits::default()
        };

        let production = RustdocJsonPackProducer
            .produce_exact_artifact(&request(file.path().to_path_buf()), &limits);

        let pack = production
            .pack
            .as_ref()
            .expect("declarations remain available");
        let AuthoredPayload::DeclarationFacts {
            types,
            members,
            relations,
            ..
        } = &pack.shards[0].payload
        else {
            panic!("expected declaration facts")
        };
        assert!(types.len() + members.len() + relations.len() <= limits.max_records);
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );
    }

    #[test]
    fn deeply_nested_names_stop_at_the_model_text_limit() {
        let mut document = document(false);
        document.paths.clear();
        document.index.clear();
        let depth = MAX_MODEL_NAME_BYTES / 8 + 2;
        for index in 0..depth {
            let child = (index + 1 < depth).then(|| Id((index + 1) as u32));
            document.index.insert(
                Id(index as u32),
                item(
                    index as u32,
                    Some(if index == 0 { "widget" } else { "segment" }),
                    if index == 0 {
                        RustVisibility::Default
                    } else {
                        RustVisibility::Public
                    },
                    ItemEnum::Module(Module {
                        is_crate: index == 0,
                        items: child.into_iter().collect(),
                        is_stripped: false,
                    }),
                ),
            );
        }
        document.root = Id(0);

        assert!(matches!(
            item_names(&document, &document.index[&document.root], None),
            Err(NameIndexError::Limit)
        ));
    }

    #[test]
    fn cancellation_after_projection_refuses_source_set_pack() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = serde_json::to_vec(&hashmap_document("std")).unwrap();
        fs::write(directory.path().join("std.json"), &bytes).unwrap();
        let limits = ArtifactProducerLimits::default();
        let artifact =
            read_exact_source_set(directory.path(), &["std.json".into()], 1, 8, &limits).unwrap();
        let mut request = hashmap_request(directory.path().join("stdlib"), "std");
        request.artifact_kind = ExternalArtifactKind::RustdocJsonSet;
        let mut links = SourceSetLinks::default();
        let projected = produce_loaded_json_document(
            &request,
            &limits,
            None,
            artifact.sha256(),
            Some("std"),
            Some("std.json"),
            &bytes,
            &mut links,
        );
        assert!(
            projected.pack.is_some(),
            "projection must finish before cancellation: {:?}",
            projected.diagnostics
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let production = merge_source_set_productions(
            &request,
            &limits,
            artifact.sha256(),
            vec![projected],
            &links,
            Some(&cancellation),
        );
        assert!(production.pack.is_none());
        assert_eq!(production.diagnostics[0].code, "artifact.cancelled");
    }

    #[test]
    fn cancellation_stops_before_rustdoc_decode() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), serde_json::to_vec(&document(false)).unwrap()).unwrap();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let production = RustdocJsonPackProducer.produce_exact_artifact_with_cancellation(
            &request(file.path().to_path_buf()),
            &ArtifactProducerLimits::default(),
            Some(&cancellation),
        );

        assert!(production.pack.is_none());
        assert_eq!(production.diagnostics[0].code, "artifact.cancelled");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: cancelled reexport collection cannot publish partial routes"
    )]
    fn cancelled_reexport_collection_returns_no_carrier() {
        let document = document(false);
        let cancellation = CancellationToken::new();
        let mut visited = 0;
        let result = collect_external_reexports_status_with_probe(
            &document,
            100,
            Some(&cancellation),
            || {
                visited += 1;
                if visited == 2 {
                    cancellation.cancel();
                }
            },
        );
        assert_eq!(visited, 2, "the walk was cancelled after a retained item");
        assert!(
            result.is_err(),
            "partial route state must never be returned"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14450: rustdoc inherent impl headers discharge owner-WF bounds, clear collisions/dangling refs, and retain negative !Sized"
    )]
    fn inherent_impl_headers_discharge_owner_wf_clear_collisions_and_retain_negative_sized() {
        let mut doc = document(false);
        let sized_id = 90u32;
        doc.external_crates.insert(
            1,
            rustdoc_types::ExternalCrate {
                name: "core".to_owned(),
                html_root_url: None,
                path: std::path::PathBuf::from("core.rlib"),
            },
        );
        doc.paths.insert(
            Id(sized_id),
            ItemSummary {
                crate_id: 1,
                path: vec!["core".into(), "marker".into(), "Sized".into()],
                kind: ItemKind::Trait,
            },
        );

        // trait Allocator {} (id 100), struct AllocGlobal; (id 101), impl Allocator for AllocGlobal {} (id 102)
        doc.index.insert(
            Id(100),
            item(
                100,
                Some("Allocator"),
                RustVisibility::Public,
                ItemEnum::Trait(Trait {
                    is_auto: false,
                    is_unsafe: false,
                    is_dyn_compatible: true,
                    items: Vec::new(),
                    generics: generics(),
                    bounds: Vec::new(),
                    implementations: vec![Id(102)],
                }),
            ),
        );
        doc.paths.insert(
            Id(100),
            ItemSummary {
                crate_id: 0,
                path: vec!["widget".into(), "Allocator".into()],
                kind: ItemKind::Trait,
            },
        );
        doc.index.insert(
            Id(101),
            item(
                101,
                Some("AllocGlobal"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: generics(),
                    impls: vec![Id(102)],
                }),
            ),
        );
        doc.paths.insert(
            Id(101),
            ItemSummary {
                crate_id: 0,
                path: vec!["widget".into(), "AllocGlobal".into()],
                kind: ItemKind::Struct,
            },
        );
        doc.index.insert(
            Id(102),
            item(
                102,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: generics(),
                    provided_trait_methods: Vec::new(),
                    trait_: Some(path(100, "Allocator")),
                    for_: Type::ResolvedPath(path(101, "AllocGlobal")),
                    items: Vec::new(),
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: None,
                }),
            ),
        );

        // struct Container<T, A: Allocator = AllocGlobal> (id 103)
        // impl<T> Container<T> { pub fn with_default_alloc(&self) {} } (id 104, method 105)
        // impl<T: Display> Container<T> { pub fn bounded(&self) {} } (id 106, method 107)
        doc.index.insert(
            Id(103),
            item(
                103,
                Some("Container"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: Generics {
                        params: vec![
                            GenericParamDef {
                                name: "T".into(),
                                kind: GenericParamDefKind::Type {
                                    bounds: Vec::new(),
                                    default: None,
                                    is_synthetic: false,
                                },
                            },
                            GenericParamDef {
                                name: "A".into(),
                                kind: GenericParamDefKind::Type {
                                    bounds: vec![GenericBound::TraitBound {
                                        trait_: path(100, "Allocator"),
                                        generic_params: Vec::new(),
                                        modifier: TraitBoundModifier::None,
                                    }],
                                    default: Some(Type::ResolvedPath(path(101, "AllocGlobal"))),
                                    is_synthetic: false,
                                },
                            },
                        ],
                        where_predicates: Vec::new(),
                    },
                    impls: vec![Id(104), Id(106)],
                }),
            ),
        );
        doc.paths.insert(
            Id(103),
            ItemSummary {
                crate_id: 0,
                path: vec!["widget".into(), "Container".into()],
                kind: ItemKind::Struct,
            },
        );
        let container_t_self = Type::ResolvedPath(RustdocPath {
            path: "Container".into(),
            id: Id(103),
            args: Some(Box::new(GenericArgs::AngleBracketed {
                args: vec![GenericArg::Type(Type::Generic("T".into()))],
                constraints: Vec::new(),
            })),
        });
        let shared_self_input = vec![(
            "self".to_owned(),
            Type::BorrowedRef {
                lifetime: None,
                is_mutable: false,
                type_: Box::new(Type::Generic("Self".to_owned())),
            },
        )];
        doc.index.insert(
            Id(104),
            item(
                104,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: Generics {
                        params: vec![GenericParamDef {
                            name: "T".into(),
                            kind: GenericParamDefKind::Type {
                                bounds: Vec::new(),
                                default: None,
                                is_synthetic: false,
                            },
                        }],
                        where_predicates: Vec::new(),
                    },
                    provided_trait_methods: Vec::new(),
                    trait_: None,
                    for_: container_t_self.clone(),
                    items: vec![Id(105)],
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: None,
                }),
            ),
        );
        doc.index.insert(
            Id(105),
            item(
                105,
                Some("with_default_alloc"),
                RustVisibility::Public,
                ItemEnum::Function(function(shared_self_input.clone(), None, generics())),
            ),
        );
        doc.index.insert(
            Id(106),
            item(
                106,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: Generics {
                        params: vec![GenericParamDef {
                            name: "T".into(),
                            kind: GenericParamDefKind::Type {
                                bounds: vec![GenericBound::TraitBound {
                                    trait_: path(2, "Display"),
                                    generic_params: Vec::new(),
                                    modifier: TraitBoundModifier::None,
                                }],
                                default: None,
                                is_synthetic: false,
                            },
                        }],
                        where_predicates: Vec::new(),
                    },
                    provided_trait_methods: Vec::new(),
                    trait_: None,
                    for_: container_t_self,
                    items: vec![Id(107)],
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: None,
                }),
            ),
        );
        doc.index.insert(
            Id(107),
            item(
                107,
                Some("bounded"),
                RustVisibility::Public,
                ItemEnum::Function(function(shared_self_input, None, generics())),
            ),
        );

        // struct PrivateSliceDst (id 108) with synthetic negative impl !Sized (id 109)
        doc.index.insert(
            Id(108),
            item(
                108,
                Some("PrivateSliceDst"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: generics(),
                    impls: vec![Id(109)],
                }),
            ),
        );
        doc.paths.insert(
            Id(108),
            ItemSummary {
                crate_id: 0,
                path: vec!["widget".into(), "PrivateSliceDst".into()],
                kind: ItemKind::Struct,
            },
        );
        doc.index.insert(
            Id(109),
            item(
                109,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: generics(),
                    provided_trait_methods: Vec::new(),
                    trait_: Some(path(sized_id, "Sized")),
                    for_: Type::ResolvedPath(path(108, "PrivateSliceDst")),
                    items: Vec::new(),
                    is_negative: true,
                    is_synthetic: true,
                    blanket_impl: None,
                }),
            ),
        );

        let ItemEnum::Module(root_mod) = &mut doc.index.get_mut(&Id(0)).unwrap().inner else {
            unreachable!()
        };
        root_mod.items.extend([Id(100), Id(101), Id(103), Id(108)]);

        let file = tempfile::NamedTempFile::new().unwrap();
        let bytes = serde_json::to_vec(&doc).unwrap();
        fs::write(file.path(), &bytes).unwrap();
        let req = request(file.path().to_path_buf());
        let limits = ArtifactProducerLimits::default();
        let production = RustdocJsonPackProducer.produce(&req, &limits, None);
        let pack = production.pack.clone().expect("pack produced");
        compile_pack(&pack, &CompilerOptions::default()).expect("pack compiles cleanly");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            unreachable!()
        };

        let alloc_global_id = &types
            .iter()
            .find(|t| t.name == "widget.AllocGlobal")
            .unwrap()
            .id;
        let display_id = &types
            .iter()
            .find(|t| t.name == "widget.Display")
            .unwrap()
            .id;

        // 1. Owner-WF bound discharge: T: Sized, AllocGlobal: Allocator, and AllocGlobal: Sized
        // are all guaranteed by Container<T, A: Allocator = AllocGlobal>'s declaration and discharged,
        // leaving `[]` on `with_default_alloc` and only `T: Display` on `bounded`.
        let default_member = members
            .iter()
            .find(|m| m.name == "with_default_alloc")
            .expect("with_default_alloc emitted");
        assert_eq!(
            default_member.inherent_impl_self_arguments.as_deref(),
            Some(
                [
                    TypeRef::TypeParameter { name: "T".into() },
                    TypeRef::Declared {
                        id: alloc_global_id.clone(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                ]
                .as_slice()
            )
        );
        let default_bounds = default_member
            .inherent_impl_bounds
            .as_ref()
            .expect("inherent bounds emitted");
        assert!(default_bounds.is_empty(), "{default_bounds:#?}");

        let bounded_member = members
            .iter()
            .find(|m| m.name == "bounded")
            .expect("bounded emitted");
        let bounded_bounds = bounded_member
            .inherent_impl_bounds
            .as_ref()
            .expect("bounded inherent bounds emitted");
        assert_eq!(bounded_bounds.len(), 1, "{bounded_bounds:#?}");
        assert!(bounded_bounds.iter().any(|b| {
            b.subject == TypeRef::TypeParameter { name: "T".into() }
                && matches!(&b.bound.trait_type, TypeRef::Declared { id, .. } if id == display_id)
        }));

        // 2. Negative synthetic impl !Sized retained on DST struct.
        let dst_type = types
            .iter()
            .find(|t| t.name == "widget.PrivateSliceDst")
            .expect("PrivateSliceDst emitted");
        assert!(
            dst_type.implemented_traits.iter().any(|imp| {
                imp.is_negative && imp.trait_type == TypeRef::named("core.marker.Sized")
            }),
            "expected negative Sized impl on PrivateSliceDst: {:#?}",
            dst_type.implemented_traits
        );

        // 3. retain_available_inherent_impl_headers clears dangling Declared type references under truncation.
        let mut truncated_types = types
            .iter()
            .filter(|t| t.name != "widget.Display")
            .cloned()
            .collect::<Vec<_>>();
        let mut truncated_members = members.clone();
        retain_available_inherent_impl_headers(&truncated_types, &mut truncated_members);
        let bounded_after_drop_trait = truncated_members
            .iter()
            .find(|m| m.name == "bounded")
            .unwrap();
        assert!(
            bounded_after_drop_trait.inherent_impl_bounds.is_none(),
            "dropping Display must clear inherent_impl_bounds"
        );
        assert!(
            bounded_after_drop_trait
                .inherent_impl_self_arguments
                .is_some(),
            "self_arguments remain valid while AllocGlobal is still retained"
        );
        truncated_types.retain(|t| t.name != "widget.AllocGlobal");
        retain_available_inherent_impl_headers(&truncated_types, &mut truncated_members);
        let bounded_after_drop_self_arg = truncated_members
            .iter()
            .find(|m| m.name == "bounded")
            .unwrap();
        assert!(
            bounded_after_drop_self_arg
                .inherent_impl_self_arguments
                .is_none()
        );
        assert!(bounded_after_drop_self_arg.inherent_impl_bounds.is_none());

        // 4. Duplicate member_id collision in merge_source_set_productions clears mismatched inherent headers.
        let mut links = SourceSetLinks::default();
        let p1 = produce_loaded_json_document(
            &req,
            &limits,
            None,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Some("widget"),
            Some("a.json"),
            &bytes,
            &mut links,
        );
        let mut p2 = produce_loaded_json_document(
            &req,
            &limits,
            None,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Some("widget"),
            Some("b.json"),
            &bytes,
            &mut links,
        );
        if let Some(pack2) = p2.pack.as_mut()
            && let AuthoredPayload::DeclarationFacts { members, .. } = &mut pack2.shards[0].payload
        {
            for m in members {
                if m.name == "bounded" {
                    m.inherent_impl_bounds = Some(Vec::new());
                }
            }
        }
        let merged = merge_source_set_productions(
            &req,
            &limits,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            vec![p1, p2],
            &links,
            None,
        );
        let merged_pack = merged.pack.expect("merged pack");
        let AuthoredPayload::DeclarationFacts {
            members: merged_members,
            ..
        } = &merged_pack.shards[0].payload
        else {
            unreachable!()
        };
        let collided = merged_members
            .iter()
            .find(|m| m.name == "bounded")
            .expect("collided member retained");
        assert!(collided.inherent_impl_self_arguments.is_none());
        assert!(collided.inherent_impl_bounds.is_none());

        // 5. Cross-document proven_sysroot_ids inherent bounds survive per-document extraction
        //    and are validated against the joined source-set inventory.
        let mut core_doc = document(false);
        core_doc.index.get_mut(&Id(0)).unwrap().name = Some("core".into());
        core_doc.index.insert(
            Id(180),
            item(
                180,
                Some("CloneLike"),
                RustVisibility::Public,
                ItemEnum::Trait(Trait {
                    is_auto: false,
                    is_unsafe: false,
                    is_dyn_compatible: true,
                    items: Vec::new(),
                    generics: generics(),
                    bounds: Vec::new(),
                    implementations: Vec::new(),
                }),
            ),
        );
        core_doc.paths.insert(
            Id(180),
            ItemSummary {
                crate_id: 0,
                path: vec!["core".into(), "CloneLike".into()],
                kind: ItemKind::Trait,
            },
        );
        if let ItemEnum::Module(m) = &mut core_doc.index.get_mut(&Id(0)).unwrap().inner {
            m.items.push(Id(180));
        }
        let core_bytes = serde_json::to_vec(&core_doc).unwrap();
        let mut preview_links = SourceSetLinks::default();
        let core_preview = produce_loaded_json_document(
            &req,
            &limits,
            None,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Some("core"),
            Some("core.json"),
            &core_bytes,
            &mut preview_links,
        );
        let core_trait_id = match &core_preview.pack.as_ref().unwrap().shards[0].payload {
            AuthoredPayload::DeclarationFacts { types, .. } => types
                .iter()
                .find(|ty| ty.name == "core.CloneLike")
                .unwrap()
                .id
                .clone(),
            _ => unreachable!(),
        };

        let mut alloc_doc = document(false);
        alloc_doc.index.get_mut(&Id(0)).unwrap().name = Some("alloc".into());
        alloc_doc.external_crates.insert(
            1,
            rustdoc_types::ExternalCrate {
                name: "core".into(),
                html_root_url: None,
                path: std::path::PathBuf::from("core.rlib"),
            },
        );
        alloc_doc.paths.insert(
            Id(900),
            ItemSummary {
                crate_id: 1,
                path: vec!["core".into(), "CloneLike".into()],
                kind: ItemKind::Trait,
            },
        );
        alloc_doc.index.insert(
            Id(181),
            item(
                181,
                Some("Buf"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: Generics {
                        params: vec![GenericParamDef {
                            name: "T".into(),
                            kind: GenericParamDefKind::Type {
                                bounds: Vec::new(),
                                default: None,
                                is_synthetic: false,
                            },
                        }],
                        where_predicates: Vec::new(),
                    },
                    impls: vec![Id(182)],
                }),
            ),
        );
        alloc_doc.paths.insert(
            Id(181),
            ItemSummary {
                crate_id: 0,
                path: vec!["alloc".into(), "Buf".into()],
                kind: ItemKind::Struct,
            },
        );
        alloc_doc.index.insert(
            Id(183),
            item(
                183,
                Some("dup"),
                RustVisibility::Public,
                ItemEnum::Function(function(
                    vec![(
                        "self".into(),
                        Type::BorrowedRef {
                            lifetime: None,
                            is_mutable: true,
                            type_: Box::new(Type::Generic("Self".into())),
                        },
                    )],
                    None,
                    generics(),
                )),
            ),
        );
        alloc_doc.index.insert(
            Id(182),
            item(
                182,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: Generics {
                        params: vec![GenericParamDef {
                            name: "T".into(),
                            kind: GenericParamDefKind::Type {
                                bounds: vec![GenericBound::TraitBound {
                                    trait_: path(900, "CloneLike"),
                                    generic_params: Vec::new(),
                                    modifier: TraitBoundModifier::None,
                                }],
                                default: None,
                                is_synthetic: false,
                            },
                        }],
                        where_predicates: Vec::new(),
                    },
                    provided_trait_methods: Vec::new(),
                    trait_: None,
                    for_: Type::ResolvedPath(RustdocPath {
                        path: "Buf".into(),
                        id: Id(181),
                        args: Some(Box::new(GenericArgs::AngleBracketed {
                            args: vec![GenericArg::Type(Type::Generic("T".into()))],
                            constraints: Vec::new(),
                        })),
                    }),
                    items: vec![Id(183)],
                    is_negative: false,
                    is_synthetic: false,
                    blanket_impl: None,
                }),
            ),
        );
        if let ItemEnum::Module(m) = &mut alloc_doc.index.get_mut(&Id(0)).unwrap().inner {
            m.items.push(Id(181));
        }
        // Like std::fs::File implementing a trait declared in core, this
        // concrete owner and its trait live in different rustdoc documents.
        alloc_doc.index.insert(
            Id(184),
            item(
                184,
                Some("FileLike"),
                RustVisibility::Public,
                ItemEnum::Struct(Struct {
                    kind: StructKind::Unit,
                    generics: generics(),
                    impls: vec![Id(185)],
                }),
            ),
        );
        alloc_doc.paths.insert(
            Id(184),
            ItemSummary {
                crate_id: 0,
                path: vec!["alloc".into(), "FileLike".into()],
                kind: ItemKind::Struct,
            },
        );
        alloc_doc.index.insert(
            Id(185),
            item(
                185,
                None,
                RustVisibility::Default,
                ItemEnum::Impl(Impl {
                    is_unsafe: false,
                    generics: generics(),
                    provided_trait_methods: Vec::new(),
                    trait_: Some(path(900, "CloneLike")),
                    for_: Type::ResolvedPath(path(184, "FileLike")),
                    items: Vec::new(),
                    is_negative: false,
                    // Synthetic, like rustdoc's `impl Unpin for File`: retention
                    // must accept a trait ID proven only across documents.
                    is_synthetic: true,
                    blanket_impl: None,
                }),
            ),
        );
        if let ItemEnum::Module(m) = &mut alloc_doc.index.get_mut(&Id(0)).unwrap().inner {
            m.items.push(Id(184));
        }
        let alloc_bytes = serde_json::to_vec(&alloc_doc).unwrap();
        let mut cross_links = SourceSetLinks::default();
        cross_links.proven_sysroot_ids.insert(
            "alloc.json".into(),
            HashMap::from_iter([(
                Id(900),
                ProvenRustdocItem {
                    declaration_id: core_trait_id.clone(),
                    source_path: "core.json".into(),
                    item_id: Id(180),
                },
            )]),
        );
        let core_prod = produce_loaded_json_document(
            &req,
            &limits,
            None,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Some("core"),
            Some("core.json"),
            &core_bytes,
            &mut cross_links,
        );
        let alloc_prod = produce_loaded_json_document(
            &req,
            &limits,
            None,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            Some("alloc"),
            Some("alloc.json"),
            &alloc_bytes,
            &mut cross_links,
        );
        let joined = merge_source_set_productions(
            &req,
            &limits,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            vec![core_prod, alloc_prod],
            &cross_links,
            None,
        );
        let joined_pack = joined.pack.expect("joined cross-crate pack");
        let AuthoredPayload::DeclarationFacts {
            members: joined_members,
            types: joined_types,
            ..
        } = &joined_pack.shards[0].payload
        else {
            unreachable!()
        };
        let file = joined_types
            .iter()
            .find(|ty| ty.name == "alloc.FileLike")
            .expect("concrete cross-document owner");
        assert!(file.implemented_traits.iter().any(
            |fact| matches!(&fact.trait_type, TypeRef::Declared { id, .. } if id == &core_trait_id)
        ));
        let dup = joined_members
            .iter()
            .find(|m| m.name == "dup")
            .expect("Buf::dup retained");
        let dup_bounds = dup
            .inherent_impl_bounds
            .as_ref()
            .expect("cross-crate inherent impl bound must survive until source-set join");
        assert_eq!(dup_bounds.len(), 1);
        assert!(matches!(
            &dup_bounds[0].bound.trait_type,
            TypeRef::Declared { id, .. } if id == &core_trait_id
        ));

        // 5. Mutability-erased trait arguments (&u8 vs &mut u8) must not be treated
        //    as equivalent when discharging owner well-formedness bounds.
        let mut ref_bound = GenericTraitBound {
            subject: TypeRef::TypeParameter { name: "T".into() },
            bound: ImplementedTraitFact {
                rust_stability: None,
                is_negative: false,
                type_parameters: Vec::new(),
                self_pattern: None,
                bounds: Vec::new(),
                trait_type: TypeRef::Named {
                    name: "core.CloneWith".into(),
                    arguments: vec![TypeRef::ByRef {
                        element: Box::new(TypeRef::named("core.primitive.u8")),
                        reference_kind:
                            brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
                    }],
                    nullable: false,
                },
                associated_types: Vec::new(),
            },
            maybe: false,
        };
        assert!(
            !trait_bound_equivalent(&ref_bound, &ref_bound, &RandomHashMap::default()),
            "ByRef erases shared vs mutable reference mutability and cannot discharge an impl bound"
        );
        ref_bound.bound.trait_type = TypeRef::named("core.CloneWith");
        assert!(trait_bound_equivalent(
            &ref_bound,
            &ref_bound,
            &RandomHashMap::default()
        ));

        // 6. Generic associated-type equalities (`Item<u8> = u8`) must not be treated
        //    as supported inherent impl conditions since AssociatedTypeBinding has no GAT args.
        let make_assoc_generics = |gat_args: Option<Box<GenericArgs>>| Generics {
            params: vec![rustdoc_types::GenericParamDef {
                name: "T".into(),
                kind: rustdoc_types::GenericParamDefKind::Type {
                    bounds: vec![GenericBound::TraitBound {
                        trait_: rustdoc_types::Path {
                            path: "Family".into(),
                            id: Id(99),
                            args: Some(Box::new(GenericArgs::AngleBracketed {
                                args: Vec::new(),
                                constraints: vec![rustdoc_types::AssocItemConstraint {
                                    name: "Item".into(),
                                    args: gat_args,
                                    binding: rustdoc_types::AssocItemConstraintKind::Equality(
                                        Term::Type(Type::Primitive("u8".into())),
                                    ),
                                }],
                            })),
                        },
                        generic_params: Vec::new(),
                        modifier: rustdoc_types::TraitBoundModifier::None,
                    }],
                    default: None,
                    is_synthetic: false,
                },
            }],
            where_predicates: Vec::new(),
        };
        assert!(inherent_conditions_supported(&make_assoc_generics(None)));
        assert!(
            !inherent_conditions_supported(&make_assoc_generics(Some(Box::new(
                GenericArgs::AngleBracketed {
                    args: vec![GenericArg::Type(Type::Primitive("u8".into()))],
                    constraints: Vec::new(),
                }
            )))),
            "GAT equalities with type arguments must remain unsupported so distinct GAT args cannot collapse"
        );
    }
}
