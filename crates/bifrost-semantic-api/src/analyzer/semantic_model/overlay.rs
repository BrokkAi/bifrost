use brokk_bifrost_core::analyzer::model::Range;
use serde::{Deserialize, Serialize};

/// The defining provider; curated contributors remain on the composed symbol.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, schemars::JsonSchema,
)]
pub struct ModelProvider {
    pub pack_id: String,
    pub pack_version: String,
    pub pack_digest: String,
}

/// One composed symbol pinned to its defining provider.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ModelSymbolRef {
    pub symbol_id: String,
    pub provider: ModelProvider,
}

impl std::fmt::Display for ModelSymbolRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}@{}:{}#{}",
            self.symbol_id,
            self.provider.pack_id,
            self.provider.pack_version,
            self.provider.pack_digest
        )
    }
}

impl std::fmt::Debug for ModelSymbolRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelOriginKind {
    WorkspaceSource,
    ExactGeneratedOutput,
    DependencySource,
    DependencyBinary,
    PrebuiltApiIndex,
    DeclarativeModel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelProof {
    AuthoredAnchor,
    ExactArtifact,
    PackFact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelCompleteness {
    Partial,
    Complete,
}

impl SemanticModelCompleteness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Partial => "partial",
            Self::Complete => "complete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelSymbolKind {
    Class,
    Annotation,
    Delegate,
    Interface,
    Trait,
    Struct,
    Union,
    Enum,
    Record,
    Module,
    TypeAlias,
    Constructor,
    Method,
    Function,
    Field,
    Property,
    Constant,
    Static,
    Macro,
    Event,
}

impl SemanticModelSymbolKind {
    /// Whether this kind is a type declaration, the only shape a hierarchy
    /// edge can cross to. Members and values never are, so a pack that
    /// publishes a constant beside a same-named class cannot answer a base
    /// clause with the constant.
    #[doc(hidden)]
    pub fn is_type_declaration(self) -> bool {
        matches!(
            self,
            Self::Class
                | Self::Annotation
                | Self::Delegate
                | Self::Interface
                | Self::Trait
                | Self::Struct
                | Self::Union
                | Self::Enum
                | Self::Record
                | Self::Module
                | Self::TypeAlias
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct SemanticModelRange {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
}

impl From<Range> for SemanticModelRange {
    fn from(range: Range) -> Self {
        Self {
            start_byte: range.start_byte,
            end_byte: range.end_byte,
            start_line: range.start_line,
            end_line: range.end_line,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct SemanticModelAuthoredAnchor {
    pub path: String,
    pub symbol: String,
    pub range: SemanticModelRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct SemanticModelVirtualLocation {
    pub uri: String,
    pub range: SemanticModelRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticModelLocation {
    Authored(SemanticModelAuthoredAnchor),
    Model(SemanticModelVirtualLocation),
}

impl SemanticModelLocation {
    pub fn identity(&self) -> &str {
        match self {
            Self::Authored(anchor) => &anchor.path,
            Self::Model(location) => &location.uri,
        }
    }

    pub fn range(&self) -> &SemanticModelRange {
        match self {
            Self::Authored(anchor) => &anchor.range,
            Self::Model(location) => &location.range,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SemanticModelActivationProvenance {
    /// The pack was selected without exact toolchain evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub approximate: bool,
    /// Why the selection was approximate; `approximate` is its serialized
    /// view and the two are set together, from the selected shard only.
    #[serde(skip)]
    #[doc(hidden)]
    pub approximation: Option<crate::analyzer::semantic_model::ApproximationReasons>,
    pub status: String,
    pub reason: String,
    pub source_kind: String,
    pub source_id: String,
    pub matched_evidence: SemanticModelMatchedEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SemanticModelMatchedCoordinate {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SemanticModelMatchedEvidence {
    pub language: String,
    pub ecosystem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<SemanticModelMatchedCoordinate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<SemanticModelMatchedCoordinate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<SemanticModelMatchedCoordinate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SemanticModelProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction: Option<crate::analyzer::semantic_model::ArtifactExtraction>,
    pub active_model_set_hash: String,
    pub pack_digest: String,
    pub pack_id: String,
    pub pack_version: String,
    pub producer: String,
    pub producer_version: String,
    pub record_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub origin: SemanticModelOriginKind,
    pub activation: SemanticModelActivationProvenance,
    pub proof: SemanticModelProof,
    pub completeness: SemanticModelCompleteness,
    pub ambiguous: bool,
}

impl From<&SemanticModelProvenance> for ModelProvider {
    fn from(provenance: &SemanticModelProvenance) -> Self {
        Self {
            pack_id: provenance.pack_id.clone(),
            pack_version: provenance.pack_version.clone(),
            pack_digest: provenance.pack_digest.clone(),
        }
    }
}

impl SemanticModelProvenance {
    #[doc(hidden)]
    pub fn is_complete_and_unambiguous(&self) -> bool {
        self.completeness == SemanticModelCompleteness::Complete && !self.ambiguous
    }

    #[doc(hidden)]
    pub fn retained_string_bytes(&self) -> usize {
        let evidence = &self.activation.matched_evidence;
        self.extraction
            .as_ref()
            .map_or(0, |claim| match &claim.inputs {
                crate::analyzer::semantic_model::ArtifactExtractionInputs::Single { sha256 } => {
                    sha256.capacity()
                }
                crate::analyzer::semantic_model::ArtifactExtractionInputs::SourceSet { digest } => {
                    digest.capacity()
                }
            })
            .saturating_add(self.active_model_set_hash.capacity())
            .saturating_add(self.pack_digest.capacity())
            .saturating_add(self.pack_id.capacity())
            .saturating_add(self.pack_version.capacity())
            .saturating_add(self.producer.capacity())
            .saturating_add(self.producer_version.capacity())
            .saturating_add(self.record_id.capacity())
            .saturating_add(self.rule_id.as_ref().map_or(0, String::capacity))
            .saturating_add(self.activation.status.capacity())
            .saturating_add(self.activation.reason.capacity())
            .saturating_add(self.activation.source_kind.capacity())
            .saturating_add(self.activation.source_id.capacity())
            .saturating_add(evidence.language.capacity())
            .saturating_add(evidence.ecosystem.capacity())
            .saturating_add(coordinate_string_bytes(evidence.package.as_ref()))
            .saturating_add(coordinate_string_bytes(evidence.module.as_ref()))
            .saturating_add(coordinate_string_bytes(evidence.toolchain.as_ref()))
            .saturating_add(evidence.target.as_ref().map_or(0, String::capacity))
            .saturating_add(evidence.configuration.as_ref().map_or(0, String::capacity))
            .saturating_add(
                evidence
                    .artifact_sha256
                    .as_ref()
                    .map_or(0, String::capacity),
            )
    }
}

fn coordinate_string_bytes(coordinate: Option<&SemanticModelMatchedCoordinate>) -> usize {
    coordinate.map_or(0, |coordinate| {
        coordinate
            .name
            .capacity()
            .saturating_add(coordinate.version.as_ref().map_or(0, String::capacity))
    })
}

use crate::analyzer::semantic_model::Completeness;
/// One typed collection-flow fact retained with the activation evidence of the
/// shard that published it.
#[derive(Debug)]
pub struct CollectionFlowContract {
    pub provenance: SemanticModelProvenance,
    pub callable: String,
    pub payload: crate::analyzer::semantic_model::csmi::CsmiCollectionFlowPayload,
    pub coverage: Option<Completeness>,
}

impl CollectionFlowContract {
    /// A collection-flow fact states its own coverage for one exact callable,
    /// so that coverage decides it. The publishing pack's completeness does
    /// not: a pack generated from a real library is partial whenever any
    /// unrelated declaration produced a diagnostic, and that says nothing
    /// about a callable whose contract the producer proved. This is the same
    /// narrowing `callable_family_complete` applies to call binding (#3130).
    pub fn is_complete(&self) -> bool {
        self.coverage == Some(Completeness::Complete) && !self.provenance.ambiguous
    }
}
