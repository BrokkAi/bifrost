use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::*;

use crate::active_models::ActiveSemanticModelShard;
use crate::active_models::ResolvedActiveSemanticModels;
use crate::model_catalog::CatalogPackSourceKind;
use brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness;
use brokk_bifrost_semantic_model::analyzer::semantic_model::Locator;
use brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelActivationStatus;

use url::Url;

/// Extract the addressed record from a virtual model URI. Generated callers
/// also retain their rule-qualified addresses beside the generated facts.
#[doc(hidden)]
pub fn model_uri_record_id(uri: &str) -> Option<String> {
    let uri = Url::parse(uri).ok()?;
    if uri.scheme() != "bifrost-model" || uri.host_str() != Some("v1") {
        return None;
    }
    uri.path_segments()?
        .next_back()
        .map(brokk_bifrost_core::path_utils::percent_decode)
}

pub fn model_location(
    shard: &ActiveSemanticModelShard,
    record_kind: &str,
    record_id: &str,
) -> SemanticModelLocation {
    let mut uri = Url::parse(MODEL_URI_BASE).expect("static Bifrost model URI base is valid");
    uri.path_segments_mut()
        .expect("Bifrost model URI base supports path segments")
        .extend([
            shard.manifest.semantic_sha256.as_str(),
            record_kind,
            record_id,
        ]);
    SemanticModelLocation::Model(SemanticModelVirtualLocation {
        uri: uri.to_string(),
        range: SemanticModelRange {
            start_byte: 0,
            end_byte: 0,
            start_line: 1,
            end_line: 1,
        },
    })
}

pub fn activated_record_provenance(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record_id: &str,
) -> SemanticModelProvenance {
    let location = model_location(shard, "procedure_summary", record_id);
    provenance(active, shard, record_id, &location, None, false)
}

pub fn provenance(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record_id: &str,
    location: &SemanticModelLocation,
    locator: Option<&Locator>,
    ambiguous: bool,
) -> SemanticModelProvenance {
    provenance_with_visits(
        active,
        shard,
        record_id,
        location,
        locator,
        ambiguous,
        &mut || Ok::<_, std::convert::Infallible>(()),
    )
    .unwrap_or_else(|never| match never {})
}

pub fn provenance_with_visits<E>(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record_id: &str,
    _location: &SemanticModelLocation,
    locator: Option<&Locator>,
    ambiguous: bool,
    visit: &mut impl FnMut() -> Result<(), E>,
) -> Result<SemanticModelProvenance, E> {
    let mut activation = None;
    for explanation in &active.activation_report().explanations {
        visit()?;
        if explanation.status == SemanticModelActivationStatus::Active
            && explanation.manifest_digest == shard.manifest.content_sha256
            && explanation.shard_id == shard.descriptor.shard_id.as_str()
            && explanation.source_kind == shard.source_kind
            && explanation.source_id == shard.source_id
        {
            activation = Some(explanation);
            break;
        }
    }
    Ok(SemanticModelProvenance {
        extraction: shard.extraction().cloned(),
        active_model_set_hash: active.active_model_set_hash().to_string(),
        pack_digest: shard.manifest.semantic_sha256.clone(),
        pack_id: shard.manifest.pack_id.clone(),
        pack_version: shard.manifest.version.clone(),
        producer: shard.manifest.producer.name.clone(),
        producer_version: shard.manifest.producer.version.clone(),
        record_id: record_id.to_string(),
        rule_id: None,
        origin: origin(shard, locator),
        activation: SemanticModelActivationProvenance {
            approximate: shard.approximate(),
            approximation: shard.approximation,
            status: "active".to_string(),
            reason: activation
                .map(|explanation| explanation.reason.clone())
                .unwrap_or_else(|| "selected by active semantic-model resolution".to_string()),
            source_kind: source_kind(shard.source_kind).to_string(),
            source_id: shard.source_id.clone(),
            matched_evidence: matched_evidence(&shard.matched_evidence),
        },
        proof: if !shard.matched_evidence.verified_raw_artifacts.is_empty()
            || shard.matched_evidence.production_input_digest.is_some()
        {
            SemanticModelProof::ExactArtifact
        } else {
            SemanticModelProof::PackFact
        },
        completeness: match shard.completeness() {
            Completeness::Partial | Completeness::Fenced => SemanticModelCompleteness::Partial,
            Completeness::Complete => SemanticModelCompleteness::Complete,
        },
        ambiguous,
    })
}

pub fn origin(
    shard: &ActiveSemanticModelShard,
    locator: Option<&Locator>,
) -> SemanticModelOriginKind {
    // Approximate activation carries positive pack facts, never verified origin.
    if shard.approximate() {
        return SemanticModelOriginKind::DeclarativeModel;
    }
    match shard.source_kind {
        CatalogPackSourceKind::Generated | CatalogPackSourceKind::WorkspaceProduced => {
            SemanticModelOriginKind::ExactGeneratedOutput
        }
        CatalogPackSourceKind::Installed => match locator {
            Some(Locator::Source { .. }) => SemanticModelOriginKind::DependencySource,
            Some(Locator::Artifact { .. }) => SemanticModelOriginKind::DependencyBinary,
            Some(Locator::Interchange { .. }) => SemanticModelOriginKind::DeclarativeModel,
            None => SemanticModelOriginKind::PrebuiltApiIndex,
        },
        CatalogPackSourceKind::PreShipped => SemanticModelOriginKind::PrebuiltApiIndex,
        CatalogPackSourceKind::Embedded | CatalogPackSourceKind::EphemeralWorkspace => {
            SemanticModelOriginKind::DeclarativeModel
        }
    }
}

pub fn source_kind(kind: CatalogPackSourceKind) -> &'static str {
    match kind {
        CatalogPackSourceKind::Installed => "installed",
        CatalogPackSourceKind::Generated => "generated",
        CatalogPackSourceKind::PreShipped => "pre_shipped",
        CatalogPackSourceKind::WorkspaceProduced => "workspace_produced",
        CatalogPackSourceKind::Embedded => "embedded",
        CatalogPackSourceKind::EphemeralWorkspace => "ephemeral_workspace",
    }
}
