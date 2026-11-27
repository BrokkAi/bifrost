use crate::analyzer::semantic_model::ArtifactExtraction;
use std::sync::Arc;

use crate::analyzer::semantic_model::model::*;

use crate::analyzer::semantic_model::validate::Diagnostic;

use crate::analyzer::semantic_model::validate::ValidationCensus;
use crate::analyzer::semantic_model::validate::ValidationLimits;

use crate::analyzer::semantic_model::validate::is_canonical_relative_path;
use crate::analyzer::semantic_model::validate::rust_reexport_target_segment_valid;

use crate::analyzer::semantic_model::validate::validate_pack_locally_with_refusals;

use brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes;

use brokk_bifrost_core::analyzer::canonical_hash::is_lower_sha256;

use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;

use brokk_bifrost_core::analyzer::identifier::validate_identifier;
use brokk_bifrost_core::analyzer::model::CallableArity;
use flate2::bufread::DeflateDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::io::{Cursor, Read};

const MANIFEST_HASH_DOMAIN: &[u8] = b"bifrost.semantic-model.manifest.v1";
const SHARD_IDENTITY_HASH_DOMAIN: &[u8] = b"bifrost.semantic-model.shard.identity.v1";
const SEMANTIC_HASH_DOMAIN: &[u8] = b"bifrost.semantic-model.shard.semantic.v1";
const PROCEDURE_TARGET_HASH_DOMAIN: &[u8] = b"bifrost.semantic-model.procedure-target.inventory.v1";
const PROCEDURE_ID_INVENTORY_PREFIX: &str = "procedure:";
#[doc(hidden)]
pub const PROCEDURE_TARGET_INVENTORY_PREFIX: &str = "procedure-target:";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PayloadKind {
    DeclarationFacts,
    GeneratorRules,
    ProcedureSummaries,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactEncoding {
    Raw,
    Deflate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompiledShardDescriptor {
    pub shard_id: String,
    pub payload_kind: PayloadKind,
    pub routing_keys: Vec<String>,
    pub encoding: ArtifactEncoding,
    pub raw_size: u64,
    pub stored_size: u64,
    pub record_count: u64,
    pub defined_ids: Vec<String>,
    pub referenced_ids: Vec<String>,
    pub semantic_sha256: String,
    pub content_sha256: String,
    pub stored_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompiledPackManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction: Option<ArtifactExtraction>,
    pub schema_version: u32,
    pub pack_id: String,
    pub version: String,
    pub producer: Producer,
    pub language: String,
    pub ecosystem: String,
    pub compatibility: Compatibility,
    pub provenance: Provenance,
    pub license: String,
    pub completeness: Completeness,
    pub safety: Safety,
    /// The producer's claim that it parsed each of these relative source paths
    /// from a sources artifact while generating the pack (#2613); strictly
    /// ascending. Serialized only when non-empty so packs without carried
    /// sources keep byte-identical manifests and digests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carried_sources: Vec<String>,
    /// Exact generation inputs, independent of navigation/source locators.
    /// Omitted for packs that do not record a source-set acquisition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_inputs: Option<SourceSetInputs>,
    /// Exact native C/C++ portability evidence retained at pack scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpp_portability: Option<CppPortabilityEvidence>,
    /// Exact Python cross-artifact correspondence retained at pack scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_correspondence: Option<PythonCorrespondenceEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rust_external_reexports: Vec<crate::analyzer::semantic_model::RustExternalReexport>,
    #[serde(
        default,
        skip_serializing_if = "crate::analyzer::semantic_model::model::rust_reexports_not_truncated"
    )]
    pub rust_external_reexports_truncated: bool,
    #[serde(
        default,
        skip_serializing_if = "crate::analyzer::semantic_model::model::rust_reexports_not_truncated"
    )]
    pub rust_external_reexports_glob_incomplete: bool,
    pub semantic_sha256: String,
    pub content_sha256: String,
    pub shards: Vec<CompiledShardDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceSetInputs {
    /// Digest of the canonical exact source set, including paths and bytes.
    pub sha256: String,
    /// Actual loaded closure, in strictly ascending relative-path order.
    pub files: Vec<SourceInputFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceInputFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

impl CompiledPackManifest {
    /// The Rust release this pack's standard library was extracted from, as its
    /// `rust` toolchain constraint states it (for example `1.100.0-nightly`).
    pub fn rust_toolchain_release(&self) -> Option<&str> {
        self.compatibility
            .toolchains
            .iter()
            .find(|constraint| constraint.name == "rust")
            .map(|constraint| constraint.requirement.trim_start_matches('='))
    }

    pub fn matches_generated_identity(
        &self,
        producer_name: &str,
        producer_version: &str,
        schema_version: u32,
    ) -> bool {
        self.producer.name == producer_name
            && self.producer.version == producer_version
            && self.schema_version == schema_version
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledShard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction: Option<ArtifactExtraction>,
    #[doc(hidden)]
    pub schema_version: u32,
    pub(crate) pack_id: String,
    pub(crate) pack_version: String,
    pub(crate) producer: Producer,
    #[doc(hidden)]
    pub shard_id: String,
    pub(crate) language: String,
    pub(crate) ecosystem: String,
    pub(crate) compatibility: Compatibility,
    pub(crate) activation: Vec<ActivationSelector>,
    pub(crate) provenance: Provenance,
    pub(crate) license: String,
    pub(crate) completeness: Completeness,
    pub(crate) safety: Safety,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) runtime_values: Option<Arc<RuntimeValuesPayload>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) runtime_contracts: Option<Arc<RuntimeContractsPayload>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) collection_flows: Option<Arc<CollectionFlowsPayload>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) deferred_yields: Option<Arc<DeferredYieldsPayload>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) conditional_type_refinements: Option<ConditionalTypeRefinementsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[doc(hidden)]
    pub callable_values: Option<CallableValuesPayload>,
    /// The pack-level native C/C++ evidence is repeated in each shard wire
    /// envelope so a shard remains self-describing after extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cpp_portability: Option<CppPortabilityEvidence>,
    /// The pack-level Python correspondence evidence is repeated in each
    /// shard wire envelope so a shard remains self-describing after extraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[doc(hidden)]
    pub python_correspondence: Option<PythonCorrespondenceEvidence>,
    #[doc(hidden)]
    pub payload: CompiledPayload,
}

impl CompiledShard {
    pub fn payload_kind(&self) -> PayloadKind {
        self.payload.payload_kind()
    }

    pub fn record_count(&self) -> usize {
        self.payload
            .record_count()
            .saturating_add(
                self.runtime_values
                    .as_ref()
                    .map_or(0, |payload| RuntimeValuesPayload::record_count(payload)),
            )
            .saturating_add(
                self.runtime_contracts
                    .as_ref()
                    .map_or(0, |payload| RuntimeContractsPayload::record_count(payload)),
            )
            .saturating_add(
                self.collection_flows
                    .as_ref()
                    .map_or(0, |payload| CollectionFlowsPayload::record_count(payload)),
            )
            .saturating_add(
                self.deferred_yields
                    .as_ref()
                    .map_or(0, |payload| DeferredYieldsPayload::record_count(payload)),
            )
            .saturating_add(
                self.conditional_type_refinements
                    .as_ref()
                    .map_or(0, ConditionalTypeRefinementsPayload::record_count),
            )
            .saturating_add(
                self.callable_values
                    .as_ref()
                    .map_or(0, CallableValuesPayload::record_count),
            )
    }

    pub fn pack_id(&self) -> &str {
        &self.pack_id
    }

    pub fn shard_id(&self) -> &str {
        &self.shard_id
    }

    pub fn payload(&self) -> &CompiledPayload {
        &self.payload
    }

    pub fn compatibility(&self) -> &Compatibility {
        &self.compatibility
    }

    pub fn activation(&self) -> &[ActivationSelector] {
        &self.activation
    }

    pub fn completeness(&self) -> Completeness {
        self.completeness
    }

    pub fn safety(&self) -> &Safety {
        &self.safety
    }

    pub fn cpp_portability(&self) -> Option<&CppPortabilityEvidence> {
        self.cpp_portability.as_ref()
    }

    pub fn runtime_values(&self) -> Option<&Arc<RuntimeValuesPayload>> {
        self.runtime_values.as_ref()
    }

    pub fn runtime_contracts(&self) -> Option<&Arc<RuntimeContractsPayload>> {
        self.runtime_contracts.as_ref()
    }

    pub fn collection_flows(&self) -> Option<&Arc<CollectionFlowsPayload>> {
        self.collection_flows.as_ref()
    }

    pub fn conditional_type_refinements(&self) -> Option<&ConditionalTypeRefinementsPayload> {
        self.conditional_type_refinements.as_ref()
    }

    pub fn deferred_yields(&self) -> Option<&Arc<DeferredYieldsPayload>> {
        self.deferred_yields.as_ref()
    }

    pub fn callable_values(&self) -> Option<&CallableValuesPayload> {
        self.callable_values.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompiledPayload {
    DeclarationFacts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assembly_identity: Option<crate::analyzer::semantic_model::AssemblyReference>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        type_forwards: Vec<crate::analyzer::semantic_model::TypeForwardFact>,
        #[serde(default)]
        types: Vec<Arc<TypeFact>>,
        #[serde(default)]
        members: Vec<Arc<MemberFact>>,
        #[serde(default)]
        relations: Vec<Arc<RelationFact>>,
    },
    GeneratorRules {
        rules: Vec<Arc<GeneratorRule>>,
    },
    ProcedureSummaries {
        summaries: Vec<Arc<CompiledProcedureSummary>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledProcedureSummary {
    pub id: String,
    pub model_id: String,
    pub contract_version: u32,
    pub content_sha256: String,
    pub target: CompiledProcedureTarget,
    pub completeness: Completeness,
    /// Authored claim that this procedure and its transitive behavior do not
    /// write, publish, or escape ordinary program storage, or invoke an
    /// unaccounted callback. Synchronization bookkeeping remains represented
    /// separately.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ordinary_heap_unchanged: bool,
    /// Reviewed claim that this procedure neither synchronizes with
    /// caller-visible memory nor retains caller-visible memory for concurrent
    /// work. It is independent of ordinary-heap preservation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_concurrency_effects: bool,
    /// The author's explicit claim that every implementation outside the
    /// workspace conforms to this summary (#2371). Serialized only when
    /// claimed, so a summary that does not claim it keeps its content digest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub covers_overrides: bool,
    /// The reviewed claim that this procedure has no normal continuation.
    /// Serialized only when true so old compiled bytes and digests stay stable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub normal_continuation_absent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_result_count: Option<u32>,
    pub locations: Vec<CompiledSummaryLocation>,
    pub transfers: Vec<CompiledSummaryTransfer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_partitions: Vec<NormalResultTransferPartition>,
    pub effects: Vec<CompiledSummaryEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrency_effects: Vec<CompiledConcurrencyEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_callables: Vec<CompiledReturnedCallable>,
    /// Namespaced effect identifiers declared for this exact procedure (#2437).
    /// Serialized only when non-empty, so a summary that declares none keeps the
    /// compiled bytes -- and therefore the shard digests -- it had before the
    /// field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_effects: Vec<CompiledDeclaredEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_effects: Vec<CompiledSubjectEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_coverage: Vec<CompiledLifecycleCoverage>,
    /// Compiled mirror of the procedure-level operation-precondition review
    /// state. `None` and `Some([])` are intentionally distinct claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<CompiledOperationPrecondition>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_contracts: Vec<CompiledResultContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_use_obligations: Vec<CompiledResultUseObligation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_result_refinements: Vec<CompiledConditionalResultRefinement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_indirect_writes: Vec<CompiledConditionalIndirectWrite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_refinements: Vec<CompiledNormalReturnRefinement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_type_refinements: Vec<CompiledNormalReturnTypeRefinement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_decorator_identity: Option<CompiledClassDecoratorIdentity>,
}

impl CompiledProcedureSummary {
    pub fn subject_effects(&self) -> &[CompiledSubjectEffect] {
        &self.subject_effects
    }

    pub fn lifecycle_coverage(&self) -> &[CompiledLifecycleCoverage] {
        &self.lifecycle_coverage
    }
}

/// Whether two compiled summaries make the same flow-observable claims.
pub fn compiled_flow_claims_agree(
    left: &CompiledProcedureSummary,
    right: &CompiledProcedureSummary,
) -> bool {
    left.completeness == right.completeness
        && left.covers_overrides == right.covers_overrides
        && left.normal_continuation_absent == right.normal_continuation_absent
        && left.normal_result_count == right.normal_result_count
        && left.locations == right.locations
        && left.transfers == right.transfers
        && left.effects == right.effects
        && left.concurrency_effects == right.concurrency_effects
        && left.returned_callables == right.returned_callables
        && left.subject_effects == right.subject_effects
        && left.lifecycle_coverage == right.lifecycle_coverage
}

pub use crate::analyzer::semantic_model::model::{
    AuthoredAtomicOperation as CompiledAtomicOperation,
    AuthoredClassDecoratorIdentity as CompiledClassDecoratorIdentity,
    AuthoredClassDecoratorKeyword as CompiledClassDecoratorKeyword,
    AuthoredConcurrencyEffect as CompiledConcurrencyEffect,
    AuthoredCondWaiters as CompiledCondWaiters,
    AuthoredConditionalIndirectWrite as CompiledConditionalIndirectWrite,
    AuthoredConditionalResultRefinement as CompiledConditionalResultRefinement,
    AuthoredCoverageCondition as CompiledCoverageCondition,
    AuthoredCoverageSubject as CompiledCoverageSubject,
    AuthoredDeclaredEffect as CompiledDeclaredEffect, AuthoredEventSet as CompiledEventSet,
    AuthoredIndirectWriteTarget as CompiledIndirectWriteTarget,
    AuthoredLifecycleCoverage as CompiledLifecycleCoverage,
    AuthoredLockCondition as CompiledLockCondition, AuthoredLockMode as CompiledLockMode,
    AuthoredNormalReturnRefinement as CompiledNormalReturnRefinement,
    AuthoredNormalReturnTypeRefinement as CompiledNormalReturnTypeRefinement,
    AuthoredOperationPrecondition as CompiledOperationPrecondition,
    AuthoredPredicateProofEffect as CompiledPredicateProofEffect,
    AuthoredResultContract as CompiledResultContract,
    AuthoredResultMemberContract as CompiledResultMemberContract,
    AuthoredResultPredicate as CompiledResultPredicate,
    AuthoredResultUseObligation as CompiledResultUseObligation,
    AuthoredReturnedCallable as CompiledReturnedCallable,
    AuthoredSubjectEffect as CompiledSubjectEffect, AuthoredSummaryEffect as CompiledSummaryEffect,
    AuthoredSummaryExitKind as CompiledSummaryExitKind,
    AuthoredSummaryInput as CompiledSummaryInput,
    AuthoredSummaryLocation as CompiledSummaryLocation,
    AuthoredSummaryLocationKind as CompiledSummaryLocationKind,
    AuthoredSummaryOutput as CompiledSummaryOutput, AuthoredSummaryPort as CompiledSummaryPort,
    AuthoredSummaryTransfer as CompiledSummaryTransfer,
    AuthoredSyncMapOperation as CompiledSyncMapOperation,
    AuthoredTaskSpawnCondition as CompiledTaskSpawnCondition,
    DeclaredEffectCertainty as CompiledDeclaredEffectCertainty,
    DeclaredEffectTiming as CompiledDeclaredEffectTiming,
    SummaryMoveInvalidation as CompiledSummaryMoveInvalidation,
    SummaryValuePreservation as CompiledSummaryValuePreservation,
    SummaryValueTransfer as CompiledSummaryValueTransfer,
    SummaryValueTransferKind as CompiledSummaryValueTransferKind,
    SummaryValueTransferLimitation as CompiledSummaryValueTransferLimitation,
    SummaryValueTransferLimitationKind as CompiledSummaryValueTransferLimitationKind,
    SummaryValueTransferOperation as CompiledSummaryValueTransferOperation,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledProcedureTarget {
    pub path: String,
    pub symbol: String,
    pub has_receiver: bool,
    /// Compiled mirror of the authored target's variadic-tail declaration.
    /// Serialized only when true so existing fixed-arity artifacts keep their
    /// canonical bytes and semantic digests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub variadic: bool,
    pub parameter_count: u32,
    /// Structured fixed-formal binding shape. Empty preserves legacy exact
    /// arity behavior; populated targets carry every fixed formal in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formals: Vec<AuthoredProcedureFormal>,
}

impl CompiledProcedureTarget {
    /// Smallest actual argument count accepted by this declaration shape.
    pub const fn minimum_parameter_count(&self) -> u32 {
        if self.variadic {
            assert!(
                self.parameter_count > 0,
                "validated variadic targets declare their final formal"
            );
            self.parameter_count - 1
        } else {
            self.parameter_count
        }
    }

    /// Compact declaration shape used for applicability checks and indexes.
    pub const fn callable_arity(&self) -> CallableArity {
        CallableArity::new(
            self.minimum_parameter_count() as usize,
            self.parameter_count as usize,
            self.variadic,
        )
    }

    /// Whether an actual call arity is applicable to this declaration shape.
    pub const fn accepts_parameter_count(&self, actual: u32) -> bool {
        self.callable_arity().accepts(actual as usize)
    }
}

pub type CompiledDeclarationFactSlices<'a> = (
    &'a [Arc<TypeFact>],
    &'a [Arc<MemberFact>],
    &'a [Arc<RelationFact>],
);

impl CompiledPayload {
    pub fn payload_kind(&self) -> PayloadKind {
        match self {
            Self::DeclarationFacts { .. } => PayloadKind::DeclarationFacts,
            Self::GeneratorRules { .. } => PayloadKind::GeneratorRules,
            Self::ProcedureSummaries { .. } => PayloadKind::ProcedureSummaries,
        }
    }

    pub fn record_count(&self) -> usize {
        match self {
            Self::DeclarationFacts {
                types,
                members,
                relations,
                type_forwards,
                ..
            } => types.len() + members.len() + relations.len() + type_forwards.len(),
            Self::GeneratorRules { rules } => rules.len(),
            Self::ProcedureSummaries { summaries } => summaries.len(),
        }
    }

    pub fn declaration_facts(&self) -> Option<CompiledDeclarationFactSlices<'_>> {
        match self {
            Self::DeclarationFacts {
                types,
                members,
                relations,
                ..
            } => Some((types, members, relations)),
            Self::GeneratorRules { .. } | Self::ProcedureSummaries { .. } => None,
        }
    }

    pub fn generator_rules(&self) -> Option<&[Arc<GeneratorRule>]> {
        match self {
            Self::DeclarationFacts { .. } | Self::ProcedureSummaries { .. } => None,
            Self::GeneratorRules { rules } => Some(rules),
        }
    }

    pub fn procedure_summaries(&self) -> Option<&[Arc<CompiledProcedureSummary>]> {
        match self {
            Self::ProcedureSummaries { summaries } => Some(summaries),
            Self::DeclarationFacts { .. } | Self::GeneratorRules { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct WireCompiledShard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extraction: Option<ArtifactExtraction>,
    schema_version: u32,
    pack_id: String,
    pack_version: String,
    producer: Producer,
    shard_id: String,
    language: String,
    ecosystem: String,
    compatibility: Compatibility,
    activation: Vec<ActivationSelector>,
    provenance: Provenance,
    license: String,
    completeness: Completeness,
    safety: Safety,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_values: Option<RuntimeValuesPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_contracts: Option<RuntimeContractsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collection_flows: Option<CollectionFlowsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deferred_yields: Option<DeferredYieldsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conditional_type_refinements: Option<ConditionalTypeRefinementsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[doc(hidden)]
    pub callable_values: Option<CallableValuesPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpp_portability: Option<CppPortabilityEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    python_correspondence: Option<PythonCorrespondenceEvidence>,
    #[doc(hidden)]
    pub payload: CompiledPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledShardArtifact {
    pub descriptor: CompiledShardDescriptor,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSemanticModelPack {
    pub manifest: CompiledPackManifest,
    pub manifest_bytes: Vec<u8>,
    pub shards: Vec<CompiledShardArtifact>,
}

/// The default bound on one text value in a pack (a qualified name, for example).
/// The pack compiler and validator use it unless a caller sets another; a report
/// that quotes a pack's qualified name must accept every one the format allows.
pub const DEFAULT_MAX_TEXT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_manifest_bytes: usize,
    pub max_stored_shard_bytes: usize,
    pub max_raw_shard_bytes: usize,
    pub max_total_raw_bytes: u64,
    pub max_shards: usize,
    pub max_records_per_shard: usize,
    pub max_total_records: u64,
    pub max_text_bytes: usize,
    pub max_depth: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 16 * 1024 * 1024,
            max_stored_shard_bytes: 64 * 1024 * 1024,
            max_raw_shard_bytes: 64 * 1024 * 1024,
            max_total_raw_bytes: 1024 * 1024 * 1024,
            max_shards: 4_096,
            max_records_per_shard: 250_000,
            max_total_records: 2_000_000,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            max_depth: 64,
        }
    }
}

#[derive(Debug)]
pub enum ArtifactError {
    LimitExceeded(&'static str),
    InvalidJson(serde_json::Error),
    UnsupportedVersion(u32),
    ContractV1LifecycleClaims,
    NonCanonical,
    InvalidDescriptor(String),
    SizeMismatch {
        expected: u64,
        actual: u64,
    },
    DeclaredRawSizeExceeded {
        expected: u64,
        observed_at_least: u64,
    },
    DigestMismatch(&'static str),
    SemanticValidation(Vec<Diagnostic>),
    ValidationRefusal(Vec<Diagnostic>),
    Decompression(std::io::Error),
    Allocation(std::collections::TryReserveError),
    TrailingCompressedData,
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded(limit) => write!(formatter, "artifact exceeds {limit}"),
            Self::InvalidJson(error) => write!(formatter, "invalid artifact JSON: {error}"),
            Self::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "unsupported semantic-model schema version {version}"
                )
            }
            Self::ContractV1LifecycleClaims => formatter
                .write_str("procedure summary contract v1 cannot carry lifecycle coverage claims"),
            Self::NonCanonical => formatter.write_str("artifact bytes are not canonical JSON"),
            Self::InvalidDescriptor(message) => {
                write!(formatter, "invalid shard descriptor: {message}")
            }
            Self::SizeMismatch { expected, actual } => {
                write!(
                    formatter,
                    "size mismatch: expected {expected}, found {actual}"
                )
            }
            Self::DeclaredRawSizeExceeded {
                expected,
                observed_at_least,
            } => write!(
                formatter,
                "inflated size exceeds declared {expected} bytes: observed at least {observed_at_least}"
            ),
            Self::DigestMismatch(kind) => write!(formatter, "{kind} digest mismatch"),
            Self::ValidationRefusal(diagnostics) => write!(
                formatter,
                "artifact validation refused by limits: {diagnostics:?}"
            ),
            Self::SemanticValidation(diagnostics) => write!(
                formatter,
                "artifact failed semantic validation: {diagnostics:?}"
            ),
            Self::Decompression(error) => write!(formatter, "DEFLATE decode failed: {error}"),
            Self::Allocation(_) => formatter.write_str("artifact allocation failed"),
            Self::TrailingCompressedData => {
                formatter.write_str("compressed shard has trailing data")
            }
        }
    }
}

impl std::error::Error for ArtifactError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidJson(source) => Some(source),
            Self::Decompression(source) => Some(source),
            Self::Allocation(source) => Some(source),
            _ => None,
        }
    }
}

pub fn decode_manifest(
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<CompiledPackManifest, ArtifactError> {
    decode_manifest_with_census(bytes, limits).map(|(manifest, _)| manifest)
}

pub fn decode_manifest_with_census(
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<(CompiledPackManifest, ValidationCensus), ArtifactError> {
    let mut census = ValidationCensus::default();
    if bytes.len() > limits.max_manifest_bytes {
        return Err(ArtifactError::LimitExceeded("manifest byte limit"));
    }
    // Newer formats may add fields rejected by this version's strict wire
    // shape. Establish compatibility before assigning schema-defect authority.
    #[derive(Deserialize)]
    struct ManifestVersion {
        schema_version: u32,
    }
    let version: ManifestVersion =
        serde_json::from_slice(bytes).map_err(ArtifactError::InvalidJson)?;
    require_version(version.schema_version)?;
    let manifest: CompiledPackManifest =
        serde_json::from_slice(bytes).map_err(ArtifactError::InvalidJson)?;
    require_rust_approximation_schema(manifest.schema_version, &manifest.provenance)?;
    require_rust_reexport_schema(
        manifest.schema_version,
        &manifest.rust_external_reexports,
        manifest.rust_external_reexports_truncated
            || manifest.rust_external_reexports_glob_incomplete,
    )?;
    let reexport_records =
        validate_rust_reexport_carrier(&manifest.rust_external_reexports, limits, &mut census)?;
    if let Some(extraction) = &manifest.extraction
        && (manifest.schema_version < 19 || !is_lower_sha256(extraction.digest()))
    {
        return Err(ArtifactError::InvalidDescriptor(
            "invalid artifact extraction authority".into(),
        ));
    }
    if manifest.extraction.as_ref().is_some_and(|extraction| {
        !extraction.verified_sysroot.is_empty()
            && (manifest.schema_version < RUST_SYSROOT_RECEIPT_MIN_SCHEMA_VERSION
                || manifest.producer.name != "bifrost-rustdoc-json"
                || extraction.kind != ArtifactExtractionKind::RustdocJsonSet
                || extraction
                    .verified_sysroot
                    .iter()
                    .any(|receipt| !receipt.provenance.toolchain.release_channel_is_consistent()))
    }) {
        return Err(ArtifactError::InvalidDescriptor(
            "invalid verified sysroot authority".into(),
        ));
    }
    if let Some(extraction) = &manifest.extraction {
        for receipt in &extraction.verified_sysroot {
            let origin = &receipt.provenance;
            for text in [
                &receipt.path,
                &origin.toolchain.release,
                &origin.toolchain.date,
                &origin.toolchain.commit,
                &origin.target,
                &origin.archive_sha256,
                &origin.archive_member,
            ] {
                validate_text(text, limits, &mut census, "sysroot receipt")?;
            }
            if !is_canonical_relative_path(&receipt.path)
                || !is_canonical_relative_path(&origin.archive_member)
                || !is_lower_sha256(&origin.archive_sha256)
            {
                return Err(ArtifactError::InvalidDescriptor(
                    "invalid sysroot receipt path or digest".into(),
                ));
            }
        }
    }
    manifest
        .compatibility
        .validate_for_schema(manifest.schema_version)
        .map_err(|error| ArtifactError::InvalidDescriptor(error.to_string()))?;
    if canonical_json(&manifest)? != bytes {
        return Err(ArtifactError::NonCanonical);
    }
    if manifest.shards.len() > limits.max_shards {
        return Err(ArtifactError::LimitExceeded("shard count limit"));
    }
    if validate_identifier(&manifest.pack_id, 256, true).is_err() {
        return Err(ArtifactError::InvalidDescriptor(
            "manifest pack id is invalid".to_owned(),
        ));
    }
    validate_text(&manifest.version, limits, &mut census, "manifest version")?;
    validate_text(
        &manifest.producer.name,
        limits,
        &mut census,
        "manifest producer name",
    )?;
    validate_text(
        &manifest.producer.version,
        limits,
        &mut census,
        "manifest producer version",
    )?;
    validate_text(&manifest.language, limits, &mut census, "manifest language")?;
    validate_text(
        &manifest.ecosystem,
        limits,
        &mut census,
        "manifest ecosystem",
    )?;
    if let Some(requirement) = &manifest.compatibility.bifrost {
        validate_text(
            requirement,
            limits,
            &mut census,
            "manifest Bifrost compatibility",
        )?;
    }
    validate_text(
        &manifest.provenance.source,
        limits,
        &mut census,
        "manifest provenance",
    )?;
    if let Some(revision) = &manifest.provenance.revision {
        validate_text(
            revision,
            limits,
            &mut census,
            "manifest provenance revision",
        )?;
    }
    validate_text(&manifest.license, limits, &mut census, "manifest license")?;
    if semver::Version::parse(&manifest.version).is_err()
        || semver::Version::parse(&manifest.producer.version).is_err()
    {
        return Err(ArtifactError::InvalidDescriptor(
            "manifest versions must be semantic versions".to_owned(),
        ));
    }
    if spdx::Expression::parse(&manifest.license).is_err() {
        return Err(ArtifactError::InvalidDescriptor(
            "manifest license must be an SPDX expression".to_owned(),
        ));
    }
    if !is_lower_sha256(&manifest.semantic_sha256) || !is_lower_sha256(&manifest.content_sha256) {
        return Err(ArtifactError::InvalidDescriptor(
            "manifest digests must be lowercase SHA-256 hex".to_owned(),
        ));
    }
    if manifest
        .compatibility
        .toolchains
        .windows(2)
        .any(|pair| (&pair[0].name, &pair[0].requirement) >= (&pair[1].name, &pair[1].requirement))
    {
        return Err(ArtifactError::InvalidDescriptor(
            "toolchain constraints must be unique and ascending".to_owned(),
        ));
    }
    for toolchain in &manifest.compatibility.toolchains {
        validate_text(&toolchain.name, limits, &mut census, "toolchain name")?;
        validate_text(
            &toolchain.requirement,
            limits,
            &mut census,
            "toolchain requirement",
        )?;
        if semver::VersionReq::parse(&toolchain.requirement).is_err() {
            return Err(ArtifactError::InvalidDescriptor(
                "toolchain requirements must be semantic-version requirements".to_owned(),
            ));
        }
    }
    if manifest
        .carried_sources
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(ArtifactError::InvalidDescriptor(
            "carried sources must be unique ascending paths".to_owned(),
        ));
    }
    for path in &manifest.carried_sources {
        validate_text(path, limits, &mut census, "carried source path")?;
        if !is_canonical_relative_path(path) {
            return Err(ArtifactError::InvalidDescriptor(
                "carried sources must be relative canonical slash-separated paths".to_owned(),
            ));
        }
    }
    if let Some(inputs) = &manifest.source_inputs {
        if !is_lower_sha256(&inputs.sha256)
            || inputs.files.is_empty()
            || inputs
                .files
                .windows(2)
                .any(|pair| pair[0].path >= pair[1].path)
        {
            return Err(ArtifactError::InvalidDescriptor(
                "source inputs require a SHA-256 and unique ascending files".to_owned(),
            ));
        }
        for file in &inputs.files {
            validate_text(&file.path, limits, &mut census, "source input path")?;
            if !is_canonical_relative_path(&file.path) || !is_lower_sha256(&file.sha256) {
                return Err(ArtifactError::InvalidDescriptor(
                    "source inputs require canonical relative paths and lowercase SHA-256 digests"
                        .to_owned(),
                ));
            }
        }
    }
    if manifest
        .shards
        .windows(2)
        .any(|pair| pair[0].shard_id >= pair[1].shard_id)
    {
        return Err(ArtifactError::InvalidDescriptor(
            "shard descriptors must have unique ascending ids".to_owned(),
        ));
    }
    let mut total_records = reexport_records;
    let total_raw = manifest.shards.iter().try_fold(0u64, |total, shard| {
        validate_descriptor(shard, limits)?;
        total_records = total_records
            .checked_add(shard.record_count)
            .ok_or(ArtifactError::LimitExceeded("total record limit"))?;
        total
            .checked_add(shard.raw_size)
            .ok_or(ArtifactError::LimitExceeded("total raw byte limit"))
    })?;
    if total_raw > limits.max_total_raw_bytes {
        return Err(ArtifactError::LimitExceeded("total raw byte limit"));
    }
    if total_records > limits.max_total_records {
        return Err(ArtifactError::LimitExceeded("total record limit"));
    }
    validate_manifest_inventory(&manifest)?;
    if manifest_semantic_digest(&manifest)? != manifest.semantic_sha256 {
        return Err(ArtifactError::DigestMismatch("manifest semantic"));
    }
    if manifest_content_digest(&manifest)? != manifest.content_sha256 {
        return Err(ArtifactError::DigestMismatch("manifest content"));
    }
    Ok((manifest, census))
}

pub fn decode_shard(
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<CompiledShard, ArtifactError> {
    decode_shard_with_census(descriptor, bytes, limits).map(|(shard, _)| shard)
}

pub fn decode_shard_with_census(
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<(CompiledShard, ValidationCensus), ArtifactError> {
    let (wire, raw) = read_shard_wire(descriptor, bytes, limits)?;
    if canonical_json(&wire)? != raw {
        return Err(ArtifactError::NonCanonical);
    }
    let shard = compiled_from_wire(wire);
    let authored = authored_pack_from_compiled_shard(&shard);
    let (diagnostics, census, refused) = validate_pack_locally_with_refusals(
        &authored,
        ValidationLimits {
            max_shards: 1,
            max_records_per_shard: limits.max_records_per_shard,
            max_records_per_pack: usize::try_from(limits.max_total_records).unwrap_or(usize::MAX),
            max_text_bytes: limits.max_text_bytes,
            max_depth: limits.max_depth,
        },
    );
    if refused {
        return Err(ArtifactError::ValidationRefusal(diagnostics));
    }
    if !diagnostics.is_empty() {
        return Err(ArtifactError::SemanticValidation(diagnostics));
    }
    validate_compiled_procedure_metadata(&shard, &authored)?;
    if crate::analyzer::semantic_model::compiler::normalize(authored.clone()) != authored {
        return Err(ArtifactError::NonCanonical);
    }
    if shard.shard_id != descriptor.shard_id {
        return Err(ArtifactError::InvalidDescriptor(
            "shard id does not match payload".to_owned(),
        ));
    }
    if shard.payload_kind() != descriptor.payload_kind {
        return Err(ArtifactError::InvalidDescriptor(
            "payload kind does not match payload".to_owned(),
        ));
    }
    if shard.record_count() != usize::try_from(descriptor.record_count).unwrap_or(usize::MAX) {
        return Err(ArtifactError::InvalidDescriptor(
            "record count does not match payload".to_owned(),
        ));
    }
    if routing_keys(&shard.activation, &shard.payload) != descriptor.routing_keys {
        return Err(ArtifactError::InvalidDescriptor(
            "routing keys do not match payload".to_owned(),
        ));
    }
    let (defined_ids, referenced_ids) = shard_inventory(&shard);
    if defined_ids != descriptor.defined_ids || referenced_ids != descriptor.referenced_ids {
        return Err(ArtifactError::InvalidDescriptor(
            "declaration inventory does not match payload".to_owned(),
        ));
    }
    if semantic_digest(&shard)? != descriptor.semantic_sha256 {
        return Err(ArtifactError::DigestMismatch("semantic"));
    }
    Ok((shard, census))
}

static SHARD_WIRE_READS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Process-wide shard decode attempts, including certified hydration. Incremented
/// once at the common read boundary before integrity, inflation and parse checks.
/// Failed attempts count too. Use snapshot differences for isolated workloads.
pub fn shard_wire_read_count() -> u64 {
    SHARD_WIRE_READS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static THREAD_SHARD_WIRE_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test-local accounting avoids unrelated concurrent decoders in one process.
#[cfg(any(test, feature = "test-support"))]
pub fn thread_shard_wire_read_count() -> u64 {
    THREAD_SHARD_WIRE_READS.with(std::cell::Cell::get)
}

// This performs the integrity checks needed on every read, including reads of
// previously validated bytes. Semantic validation remains in decode_shard.
#[doc(hidden)]
pub fn read_shard_wire(
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<(WireCompiledShard, Vec<u8>), ArtifactError> {
    SHARD_WIRE_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(any(test, feature = "test-support"))]
    THREAD_SHARD_WIRE_READS.with(|count| count.set(count.get() + 1));
    validate_descriptor(descriptor, limits)?;
    let actual_stored = u64::try_from(bytes.len())
        .map_err(|_| ArtifactError::LimitExceeded("stored shard byte limit"))?;
    if descriptor.stored_size != actual_stored {
        return Err(ArtifactError::SizeMismatch {
            expected: descriptor.stored_size,
            actual: actual_stored,
        });
    }
    if content_digest(bytes) != descriptor.stored_sha256 {
        return Err(ArtifactError::DigestMismatch("stored"));
    }

    let raw = match descriptor.encoding {
        ArtifactEncoding::Raw => bytes.to_vec(),
        ArtifactEncoding::Deflate => {
            let _scope = brokk_bifrost_core::profiling::scope("semantic_pack.inflate_shard");
            inflate_bounded(bytes, descriptor.raw_size, limits)?
        }
    };
    let actual_raw = u64::try_from(raw.len())
        .map_err(|_| ArtifactError::LimitExceeded("raw shard byte limit"))?;
    if descriptor.raw_size != actual_raw {
        return Err(ArtifactError::SizeMismatch {
            expected: descriptor.raw_size,
            actual: actual_raw,
        });
    }
    if content_digest(&raw) != descriptor.content_sha256 {
        return Err(ArtifactError::DigestMismatch("content"));
    }
    let wire: WireCompiledShard = {
        let _scope = brokk_bifrost_core::profiling::scope("semantic_pack.parse_shard_json");
        serde_json::from_slice(&raw).map_err(ArtifactError::InvalidJson)?
    };
    require_version(wire.schema_version)?;
    require_rust_approximation_schema(wire.schema_version, &wire.provenance)?;
    Ok((wire, raw))
}

/// Hydrate bytes with a current catalog validation certificate. The catalog
/// must bind that certificate to this exact manifest and descriptor, and admit
/// its measured text and depth thresholds against the request's limits.
/// Content digests and the manifest envelope are checked on every read.
#[doc(hidden)]
pub fn hydrate_certified_shard(
    manifest: &CompiledPackManifest,
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<CompiledShard, ArtifactError> {
    let (wire, _raw) = read_shard_wire(descriptor, bytes, limits)?;
    let shard = compiled_from_wire(wire);
    validate_shard_envelope(manifest, descriptor, &shard)?;
    Ok(shard)
}

fn validate_compiled_procedure_metadata(
    shard: &CompiledShard,
    authored: &AuthoredSemanticModelPack,
) -> Result<(), ArtifactError> {
    let CompiledPayload::ProcedureSummaries { summaries } = &shard.payload else {
        return Ok(());
    };
    let AuthoredPayload::ProcedureSummaries {
        summaries: authored_summaries,
    } = &authored.shards[0].payload
    else {
        return Err(ArtifactError::InvalidDescriptor(
            "compiled procedure payload did not reconstruct as authored procedures".to_owned(),
        ));
    };
    if summaries.len() != authored_summaries.len() {
        return Err(ArtifactError::InvalidDescriptor(
            "compiled procedure record count changed during reconstruction".to_owned(),
        ));
    }
    for (compiled, authored) in summaries.iter().zip(authored_summaries) {
        if !PROCEDURE_SUMMARY_SUPPORTED_CONTRACT_VERSIONS.contains(&compiled.contract_version) {
            return Err(ArtifactError::InvalidDescriptor(
                "procedure summary contract version is unsupported".to_owned(),
            ));
        }
        if compiled.contract_version == 1
            && (!compiled.subject_effects.is_empty() || !compiled.lifecycle_coverage.is_empty())
        {
            return Err(ArtifactError::ContractV1LifecycleClaims);
        }
        if compiled.model_id != format!("{}#{}", shard.pack_id, compiled.id) {
            return Err(ArtifactError::InvalidDescriptor(
                "procedure summary model id was not derived from the pack and record ids"
                    .to_owned(),
            ));
        }
        if !is_lower_sha256(&compiled.content_sha256)
            || compiled.content_sha256 != content_digest(&canonical_json(authored)?)
        {
            return Err(ArtifactError::InvalidDescriptor(
                "procedure summary content hash is invalid".to_owned(),
            ));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn compiled_from_wire(wire: WireCompiledShard) -> CompiledShard {
    CompiledShard {
        schema_version: wire.schema_version,
        pack_id: wire.pack_id,
        pack_version: wire.pack_version,
        producer: wire.producer,
        shard_id: wire.shard_id,
        language: wire.language,
        ecosystem: wire.ecosystem,
        compatibility: wire.compatibility,
        activation: wire.activation,
        provenance: wire.provenance,
        license: wire.license,
        completeness: wire.completeness,
        safety: wire.safety,
        runtime_values: wire.runtime_values.map(Arc::new),
        runtime_contracts: wire.runtime_contracts.map(Arc::new),
        collection_flows: wire.collection_flows.map(Arc::new),
        deferred_yields: wire.deferred_yields.map(Arc::new),
        conditional_type_refinements: wire.conditional_type_refinements,
        callable_values: wire.callable_values,
        cpp_portability: wire.cpp_portability,
        python_correspondence: wire.python_correspondence,
        extraction: wire.extraction,
        payload: wire.payload,
    }
}

pub fn decode_shard_for_manifest(
    manifest: &CompiledPackManifest,
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<CompiledShard, ArtifactError> {
    validate_manifest_inventory(manifest)?;
    decode_present_shard_for_manifest(manifest, descriptor, bytes, limits)
}

/// Decode one shard of a manifest whose inventory the caller already validated.
///
/// [`validate_manifest_inventory`] proves properties of the whole manifest and
/// never looks at one shard's bytes, so a reader that decodes every shard of a
/// manifest validates it once and decodes the rest through this entry point
/// (#3101). A caller that has not validated the inventory must not use it.
pub fn decode_validated_shard_for_manifest(
    manifest: &CompiledPackManifest,
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<CompiledShard, ArtifactError> {
    decode_present_shard_for_manifest(manifest, descriptor, bytes, limits)
}

pub fn decode_validated_shard_for_manifest_with_census(
    manifest: &CompiledPackManifest,
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<(CompiledShard, ValidationCensus), ArtifactError> {
    let (shard, census) = decode_shard_with_census(descriptor, bytes, limits)?;
    validate_shard_envelope(manifest, descriptor, &shard)?;
    Ok((shard, census))
}

fn decode_present_shard_for_manifest(
    manifest: &CompiledPackManifest,
    descriptor: &CompiledShardDescriptor,
    bytes: &[u8],
    limits: &DecodeLimits,
) -> Result<CompiledShard, ArtifactError> {
    let shard = decode_shard(descriptor, bytes, limits)?;
    validate_shard_envelope(manifest, descriptor, &shard)?;
    Ok(shard)
}

fn validate_shard_envelope(
    manifest: &CompiledPackManifest,
    descriptor: &CompiledShardDescriptor,
    shard: &CompiledShard,
) -> Result<(), ArtifactError> {
    if !manifest
        .shards
        .iter()
        .any(|candidate| candidate == descriptor)
    {
        return Err(ArtifactError::InvalidDescriptor(
            "shard descriptor is not present in manifest".to_owned(),
        ));
    }
    if shard.schema_version != manifest.schema_version
        || shard.pack_id != manifest.pack_id
        || shard.pack_version != manifest.version
        || shard.producer != manifest.producer
        || shard.language != manifest.language
        || shard.ecosystem != manifest.ecosystem
        || shard.compatibility != manifest.compatibility
        || shard.provenance != manifest.provenance
        || shard.license != manifest.license
        || shard.completeness != manifest.completeness
        || shard.safety != manifest.safety
        || shard.extraction != manifest.extraction
    {
        return Err(ArtifactError::InvalidDescriptor(
            "shard envelope does not match manifest".to_owned(),
        ));
    }
    Ok(())
}

fn inflate_bounded(
    bytes: &[u8],
    declared_raw_size: u64,
    limits: &DecodeLimits,
) -> Result<Vec<u8>, ArtifactError> {
    if declared_raw_size > limits.max_raw_shard_bytes as u64 {
        return Err(ArtifactError::LimitExceeded("raw shard byte limit"));
    }
    let capacity = usize::try_from(declared_raw_size)
        .map_err(|_| ArtifactError::LimitExceeded("raw shard byte limit"))?;
    let mut decoder = DeflateDecoder::new(Cursor::new(bytes));
    let mut output = Vec::new();
    output
        .try_reserve(capacity.min(16 * 1024))
        .map_err(ArtifactError::Allocation)?;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        // Read at most one byte beyond the declaration: that byte proves a
        // content defect, independently of the caller's decode budget.
        let probe = capacity
            .saturating_sub(output.len())
            .saturating_add(1)
            .min(buffer.len());
        let read = decoder
            .read(&mut buffer[..probe])
            .map_err(ArtifactError::Decompression)?;
        if read == 0 {
            break;
        }
        if output.len().saturating_add(read) > capacity {
            return Err(ArtifactError::DeclaredRawSizeExceeded {
                expected: declared_raw_size,
                observed_at_least: (output.len() as u64).saturating_add(read as u64),
            });
        }
        output
            .try_reserve(read)
            .map_err(ArtifactError::Allocation)?;
        output.extend_from_slice(&buffer[..read]);
    }
    if decoder.total_in() != bytes.len() as u64 {
        return Err(ArtifactError::TrailingCompressedData);
    }
    Ok(output)
}

fn validate_descriptor(
    descriptor: &CompiledShardDescriptor,
    limits: &DecodeLimits,
) -> Result<(), ArtifactError> {
    if validate_identifier(&descriptor.shard_id, 256, true).is_err() {
        return Err(ArtifactError::InvalidDescriptor(
            "shard id is invalid".to_owned(),
        ));
    }
    if descriptor
        .routing_keys
        .windows(2)
        .any(|pair| pair[0] >= pair[1])
    {
        return Err(ArtifactError::InvalidDescriptor(
            "routing keys must be unique and ascending".to_owned(),
        ));
    }
    for (name, ids) in [
        ("defined ids", &descriptor.defined_ids),
        ("referenced ids", &descriptor.referenced_ids),
    ] {
        if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ArtifactError::InvalidDescriptor(format!(
                "{name} must be unique and ascending"
            )));
        }
        if ids.iter().any(|id| !valid_inventory_id(id)) {
            return Err(ArtifactError::InvalidDescriptor(format!(
                "{name} must contain valid stable ids"
            )));
        }
    }
    if descriptor.stored_size > limits.max_stored_shard_bytes as u64 {
        return Err(ArtifactError::LimitExceeded("stored shard byte limit"));
    }
    if descriptor.raw_size > limits.max_raw_shard_bytes as u64 {
        return Err(ArtifactError::LimitExceeded("raw shard byte limit"));
    }
    if descriptor.record_count > limits.max_records_per_shard as u64 {
        return Err(ArtifactError::LimitExceeded("records per shard limit"));
    }
    if descriptor.encoding == ArtifactEncoding::Raw && descriptor.raw_size != descriptor.stored_size
    {
        return Err(ArtifactError::InvalidDescriptor(
            "raw shards must have equal raw and stored sizes".to_owned(),
        ));
    }
    for digest in [
        &descriptor.semantic_sha256,
        &descriptor.content_sha256,
        &descriptor.stored_sha256,
    ] {
        if !is_lower_sha256(digest) {
            return Err(ArtifactError::InvalidDescriptor(
                "digests must be lowercase SHA-256 hex".to_owned(),
            ));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>, ArtifactError> {
    crate::analyzer::semantic_model::compact_json_bytes(value).map_err(ArtifactError::InvalidJson)
}

#[doc(hidden)]
pub fn semantic_digest(shard: &CompiledShard) -> Result<String, ArtifactError> {
    #[derive(Serialize)]
    struct SemanticView<'a> {
        schema_version: u32,
        pack_id: &'a str,
        shard_id: &'a str,
        language: &'a str,
        ecosystem: &'a str,
        compatibility: &'a Compatibility,
        activation: &'a [ActivationSelector],
        completeness: Completeness,
        safety: &'a Safety,
        #[serde(skip_serializing_if = "Option::is_none")]
        runtime_values: &'a Option<Arc<RuntimeValuesPayload>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        runtime_contracts: &'a Option<Arc<RuntimeContractsPayload>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        collection_flows: &'a Option<Arc<CollectionFlowsPayload>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        deferred_yields: &'a Option<Arc<DeferredYieldsPayload>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        conditional_type_refinements: &'a Option<ConditionalTypeRefinementsPayload>,
        #[serde(skip_serializing_if = "Option::is_none")]
        callable_values: &'a Option<CallableValuesPayload>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpp_portability: &'a Option<CppPortabilityEvidence>,
        #[serde(skip_serializing_if = "Option::is_none")]
        python_correspondence: &'a Option<PythonCorrespondenceEvidence>,
        #[serde(skip_serializing_if = "Option::is_none")]
        extraction: &'a Option<ArtifactExtraction>,
        payload: &'a CompiledPayload,
    }
    let bytes = canonical_json(&SemanticView {
        schema_version: shard.schema_version,
        pack_id: &shard.pack_id,
        shard_id: &shard.shard_id,
        language: &shard.language,
        ecosystem: &shard.ecosystem,
        compatibility: &shard.compatibility,
        activation: &shard.activation,
        completeness: shard.completeness,
        safety: &shard.safety,
        runtime_values: &shard.runtime_values,
        runtime_contracts: &shard.runtime_contracts,
        collection_flows: &shard.collection_flows,
        deferred_yields: &shard.deferred_yields,
        conditional_type_refinements: &shard.conditional_type_refinements,
        callable_values: &shard.callable_values,
        cpp_portability: &shard.cpp_portability,
        python_correspondence: &shard.python_correspondence,
        extraction: &shard.extraction,
        payload: &shard.payload,
    })?;
    Ok(digest_hex(SEMANTIC_HASH_DOMAIN, &bytes))
}

/// The identity of one shard as a model-set member: its verified content
/// digest plus the pack's audit revision. The content digest alone cannot
/// carry the revision, because descriptors pin it and loading verifies it, but
/// audited consumers admit a pack by its exact revision, so every key that
/// answers can depend on must use this identity (#14077). A missing revision is
/// encoded as a distinct tag, so no revision never equals an empty one.
#[doc(hidden)]
pub fn shard_identity(semantic_sha256: &str, revision: Option<&str>) -> String {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(semantic_sha256.len() as u64).to_be_bytes());
    bytes.extend_from_slice(semantic_sha256.as_bytes());
    match revision {
        None => bytes.push(0),
        Some(revision) => {
            bytes.push(1);
            bytes.extend_from_slice(&(revision.len() as u64).to_be_bytes());
            bytes.extend_from_slice(revision.as_bytes());
        }
    }
    digest_hex(SHARD_IDENTITY_HASH_DOMAIN, &bytes)
}

#[doc(hidden)]
pub fn manifest_semantic_digest(manifest: &CompiledPackManifest) -> Result<String, ArtifactError> {
    #[derive(Serialize)]
    struct ManifestSemanticView<'a> {
        schema_version: u32,
        pack_id: &'a str,
        version: &'a str,
        language: &'a str,
        ecosystem: &'a str,
        compatibility: &'a Compatibility,
        completeness: Completeness,
        safety: &'a Safety,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpp_portability: &'a Option<CppPortabilityEvidence>,
        #[serde(skip_serializing_if = "Option::is_none")]
        python_correspondence: &'a Option<PythonCorrespondenceEvidence>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        rust_external_reexports: &'a Vec<crate::analyzer::semantic_model::RustExternalReexport>,
        #[serde(
            skip_serializing_if = "crate::analyzer::semantic_model::model::rust_reexports_not_truncated"
        )]
        rust_external_reexports_truncated: &'a bool,
        #[serde(
            skip_serializing_if = "crate::analyzer::semantic_model::model::rust_reexports_not_truncated"
        )]
        rust_external_reexports_glob_incomplete: &'a bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        extraction: &'a Option<ArtifactExtraction>,
        shards: Vec<(&'a str, &'a str)>,
    }
    let bytes = canonical_json(&ManifestSemanticView {
        schema_version: manifest.schema_version,
        pack_id: &manifest.pack_id,
        version: &manifest.version,
        language: &manifest.language,
        ecosystem: &manifest.ecosystem,
        compatibility: &manifest.compatibility,
        completeness: manifest.completeness,
        safety: &manifest.safety,
        cpp_portability: &manifest.cpp_portability,
        python_correspondence: &manifest.python_correspondence,
        rust_external_reexports: &manifest.rust_external_reexports,
        rust_external_reexports_truncated: &manifest.rust_external_reexports_truncated,
        rust_external_reexports_glob_incomplete: &manifest.rust_external_reexports_glob_incomplete,
        extraction: &manifest.extraction,
        shards: manifest
            .shards
            .iter()
            .map(|shard| (shard.shard_id.as_str(), shard.semantic_sha256.as_str()))
            .collect(),
    })?;
    Ok(digest_hex(MANIFEST_HASH_DOMAIN, &bytes))
}

#[doc(hidden)]
pub fn manifest_content_digest(manifest: &CompiledPackManifest) -> Result<String, ArtifactError> {
    #[derive(Serialize)]
    struct ManifestContentView<'a> {
        schema_version: u32,
        pack_id: &'a str,
        version: &'a str,
        producer: &'a Producer,
        language: &'a str,
        ecosystem: &'a str,
        compatibility: &'a Compatibility,
        provenance: &'a Provenance,
        license: &'a str,
        completeness: Completeness,
        safety: &'a Safety,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpp_portability: &'a Option<CppPortabilityEvidence>,
        #[serde(skip_serializing_if = "Option::is_none")]
        python_correspondence: &'a Option<PythonCorrespondenceEvidence>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        rust_external_reexports: &'a Vec<crate::analyzer::semantic_model::RustExternalReexport>,
        #[serde(
            skip_serializing_if = "crate::analyzer::semantic_model::model::rust_reexports_not_truncated"
        )]
        rust_external_reexports_truncated: &'a bool,
        #[serde(
            skip_serializing_if = "crate::analyzer::semantic_model::model::rust_reexports_not_truncated"
        )]
        rust_external_reexports_glob_incomplete: &'a bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        extraction: &'a Option<ArtifactExtraction>,
        #[serde(skip_serializing_if = "<[String]>::is_empty")]
        carried_sources: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        source_inputs: &'a Option<SourceSetInputs>,
        semantic_sha256: &'a str,
        shards: &'a [CompiledShardDescriptor],
    }
    let bytes = canonical_json(&ManifestContentView {
        schema_version: manifest.schema_version,
        pack_id: &manifest.pack_id,
        version: &manifest.version,
        producer: &manifest.producer,
        language: &manifest.language,
        ecosystem: &manifest.ecosystem,
        compatibility: &manifest.compatibility,
        provenance: &manifest.provenance,
        license: &manifest.license,
        completeness: manifest.completeness,
        safety: &manifest.safety,
        cpp_portability: &manifest.cpp_portability,
        python_correspondence: &manifest.python_correspondence,
        rust_external_reexports: &manifest.rust_external_reexports,
        rust_external_reexports_truncated: &manifest.rust_external_reexports_truncated,
        rust_external_reexports_glob_incomplete: &manifest.rust_external_reexports_glob_incomplete,
        extraction: &manifest.extraction,
        carried_sources: &manifest.carried_sources,
        source_inputs: &manifest.source_inputs,
        semantic_sha256: &manifest.semantic_sha256,
        shards: &manifest.shards,
    })?;
    Ok(content_digest(&bytes))
}

#[doc(hidden)]
pub fn content_digest(bytes: &[u8]) -> String {
    crate::analyzer::semantic_model::csmi::sha256_hex(bytes)
}

pub(crate) fn routing_keys(
    selectors: &[ActivationSelector],
    payload: &CompiledPayload,
) -> Vec<String> {
    let mut keys = Vec::new();
    for selector in selectors {
        for (prefix, selected) in [
            ("package", selector.package.as_ref()),
            ("module", selector.module.as_ref()),
            ("toolchain", selector.toolchain.as_ref()),
        ] {
            if let Some(selected) = selected {
                keys.push(format!("{prefix}:{}", selected.name));
            }
        }
    }
    if let CompiledPayload::GeneratorRules { rules } = payload {
        for rule in rules {
            let kind = match rule.trigger {
                RuleTrigger::LanguageConstruct { .. } => "language_construct",
                RuleTrigger::Annotation { .. } => "annotation",
                RuleTrigger::AnnotatedField { .. } => "annotated_field",
                RuleTrigger::MacroInvocation { .. } => "macro_invocation",
                RuleTrigger::GeneratorInvocation { .. } => "generator_invocation",
                RuleTrigger::ResolvedOwner { .. } => "resolved_owner",
                RuleTrigger::ResolvedCall { .. } => "resolved_call",
            };
            keys.push(format!("trigger:{kind}"));
        }
    }
    if matches!(payload, CompiledPayload::ProcedureSummaries { .. }) {
        keys.push("payload:procedure_summaries".to_owned());
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

pub(crate) fn shard_inventory(shard: &CompiledShard) -> (Vec<String>, Vec<String>) {
    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesArgument;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesPayload;

    use crate::analyzer::semantic_model::csmi::CsmiConditionalTypeOutcome;

    use crate::analyzer::semantic_model::csmi::CsmiTypeExpression;
    let (mut defined, mut referenced) = payload_inventory(&shard.payload);
    if shard.schema_version >= RUST_INHERENT_IMPL_BOUNDS_MIN_SCHEMA_VERSION
        && let CompiledPayload::DeclarationFacts { members, .. } = &shard.payload
    {
        let mut self_arg_refs = HashSet::new();
        for fact in members {
            if let Some(arguments) = &fact.inherent_impl_self_arguments {
                for argument in arguments {
                    collect_declared_type_refs(argument, &mut self_arg_refs);
                }
            }
        }
        referenced.extend(self_arg_refs);
    }
    if let Some(payload) = &shard.conditional_type_refinements {
        let mut pending = Vec::new();
        for fact in &payload.refinements {
            referenced.push(fact.payload.callable.clone());
            if let CsmiConditionalTypeOutcome::Supported { target, .. } = &fact.payload.outcome {
                pending.push(target);
            }
        }
        while let Some(target) = pending.pop() {
            match target {
                CsmiTypeExpression::Reference(reference) => {
                    referenced.push(reference.symbol.clone());
                    pending.extend(&reference.arguments);
                }
                CsmiTypeExpression::Parameter(parameter) => {
                    referenced.push(parameter.symbol.clone())
                }
                CsmiTypeExpression::Intrinsic(_) => {}
                CsmiTypeExpression::Unknown(_) => {}
            }
        }
    }
    if let Some(payload) = &shard.callable_values {
        defined.extend(
            payload
                .anonymous_callables
                .iter()
                .map(|identity| identity.id.clone()),
        );
        for fact in &payload.facts {
            match &fact.payload {
                CsmiCallableValuesPayload::ReturnedCallable {
                    callable, target, ..
                } => {
                    referenced.push(callable.clone());
                    referenced.push(target.clone());
                }
                CsmiCallableValuesPayload::CallbackInvocation {
                    callable,
                    callback,
                    arguments,
                    ..
                } => {
                    referenced.push(callable.clone());
                    callable_values_location_inventory(callback, &mut referenced);
                    for argument in arguments {
                        if let CsmiCallableValuesArgument::Input { source } = argument {
                            callable_values_location_inventory(source, &mut referenced);
                        }
                    }
                }
            }
        }
        referenced.extend(
            payload
                .coverage
                .iter()
                .map(|coverage| coverage.callable.clone()),
        );
    }
    defined.sort_unstable();
    defined.dedup();
    referenced.sort_unstable();
    referenced.dedup();
    (defined, referenced)
}

fn callable_values_location_inventory(
    location: &crate::analyzer::semantic_model::csmi::CsmiInputLocation,
    referenced: &mut Vec<String>,
) {
    if let crate::analyzer::semantic_model::csmi::CsmiInputBoundaryRoot::Capture(root) =
        &location.root
    {
        referenced.push(root.symbol.clone());
    }
    let Some(projection) = &location.projection else {
        return;
    };
    for step in &projection.steps {
        if let Some(symbol) = step
            .args
            .as_ref()
            .and_then(|args| args.get("symbol"))
            .and_then(serde_json::Value::as_str)
        {
            referenced.push(symbol.to_owned());
        }
    }
}

#[doc(hidden)]
pub fn payload_inventory(payload: &CompiledPayload) -> (Vec<String>, Vec<String>) {
    let mut defined = HashSet::new();
    let mut referenced = HashSet::new();
    match payload {
        CompiledPayload::DeclarationFacts {
            types,
            members,
            relations,
            ..
        } => {
            for fact in types {
                defined.insert(fact.id.clone());
                if let Some(target) = &fact.alias_target {
                    collect_declared_type_refs(target, &mut referenced);
                }
                if let Some(layout) = &fact.tuple_fields {
                    for slot in &layout.fields {
                        if let TupleFieldSlot::Public { id, r#type, .. } = slot {
                            // The co-located field MemberFact defines this ID.
                            // The slot only references it; defining it here
                            // would give a cross-shard member two owners.
                            referenced.insert(id.clone());
                            collect_declared_type_refs(r#type, &mut referenced);
                        }
                    }
                }
                for hierarchy in &fact.hierarchy {
                    collect_declared_type_refs(&hierarchy.target, &mut referenced);
                }
                for default in fact.type_parameter_defaults.iter().flatten() {
                    if let crate::analyzer::semantic_model::model::GenericParameterDefault::Type {
                        r#type,
                    } = default
                    {
                        collect_declared_type_refs(r#type, &mut referenced);
                    }
                }
                for implementation in &fact.implemented_traits {
                    collect_implemented_trait_refs(implementation, &mut referenced);
                }
                for implementation in &fact.generic_trait_impls {
                    collect_self_pattern_refs(&implementation.self_pattern, &mut referenced);
                    for bound in &implementation.bounds {
                        collect_declared_type_refs(&bound.subject, &mut referenced);
                        collect_implemented_trait_refs(&bound.bound, &mut referenced);
                    }
                    collect_implemented_trait_refs(&implementation.implementation, &mut referenced);
                }
                for base in fact.runtime_bases.iter().flatten() {
                    collect_declared_type_refs(base, &mut referenced);
                }
                for constraint in &fact.type_parameter_constraints {
                    for type_ref in &constraint.constraint.referenced_types {
                        collect_declared_type_refs(type_ref, &mut referenced);
                    }
                }
                if let Some(underlying) = &fact.underlying_type {
                    for type_ref in &underlying.referenced_types {
                        collect_declared_type_refs(type_ref, &mut referenced);
                    }
                }
                if let Some(effects) = fact
                    .value_semantics
                    .as_ref()
                    .and_then(|value| value.drop_effects.as_ref())
                {
                    for ty in effects.payloads.iter().chain(&effects.field_types) {
                        collect_declared_type_refs(ty, &mut referenced);
                    }
                }
                if let Some(TypeValueSemantics {
                    copy: Some(TypeCopySemantics::ViaMember { member }),
                    ..
                }) = &fact.value_semantics
                {
                    referenced.insert(member.clone());
                }
                for embedded in &fact.embedded_types {
                    collect_declared_type_refs(&embedded.target, &mut referenced);
                }
            }
            for fact in members {
                defined.insert(fact.id.clone());
                referenced.insert(fact.owner.clone());
                if let Some(bounds) = &fact.inherent_impl_bounds {
                    for bound in bounds {
                        collect_declared_type_refs(&bound.subject, &mut referenced);
                        collect_implemented_trait_refs(&bound.bound, &mut referenced);
                    }
                }
                if let Some(trait_type) = &fact.implemented_trait {
                    collect_declared_type_refs(trait_type, &mut referenced);
                }
                if let Some(crate::analyzer::semantic_model::model::RustSelfForm::Other {
                    pattern,
                }) = &fact.self_form
                {
                    collect_self_pattern_refs(pattern, &mut referenced);
                }

                if let Some(signature) = &fact.signature {
                    for bound in signature.bounds.iter().flatten() {
                        collect_declared_type_refs(&bound.subject, &mut referenced);
                        collect_implemented_trait_refs(&bound.bound, &mut referenced);
                    }
                    for parameter in &signature.parameters {
                        collect_declared_type_refs(&parameter.r#type, &mut referenced);
                    }
                    if let Some(returns) = &signature.returns {
                        collect_declared_type_refs(returns, &mut referenced);
                    }
                }
                if let Some(ImplicitOperation::ConversionOperator { target }) =
                    &fact.implicit_operation
                {
                    collect_declared_type_refs(target, &mut referenced);
                }
            }
            for relation in relations {
                referenced.insert(relation.from.clone());
                referenced.insert(relation.to.clone());
            }
        }
        CompiledPayload::ProcedureSummaries { summaries } => {
            for summary in summaries {
                defined.insert(format!("{PROCEDURE_ID_INVENTORY_PREFIX}{}", summary.id));
                defined.insert(procedure_target_inventory_id(&summary.target));
                for transfer in &summary.transfers {
                    if let Some(CompiledSummaryValueTransfer {
                        operation: CompiledSummaryValueTransferOperation::Implicit { member },
                        ..
                    }) = &transfer.value_transfer
                    {
                        referenced.insert(member.clone());
                    }
                }
                for effect in &summary.effects {
                    match effect {
                        CompiledSummaryEffect::Call { callee, .. } => {
                            referenced.insert(format!("{PROCEDURE_ID_INVENTORY_PREFIX}{callee}"));
                        }
                        CompiledSummaryEffect::AmbiguousCall { candidates, .. } => {
                            referenced.extend(candidates.iter().map(|candidate| {
                                format!("{PROCEDURE_ID_INVENTORY_PREFIX}{candidate}")
                            }));
                        }
                        CompiledSummaryEffect::Allocation { .. }
                        | CompiledSummaryEffect::Escape { .. }
                        | CompiledSummaryEffect::UnknownCall { .. }
                        | CompiledSummaryEffect::UnknownCallBoundary { .. }
                        | CompiledSummaryEffect::Sanitize { .. } => {}
                    }
                }
            }
        }
        CompiledPayload::GeneratorRules { .. } => {}
    }
    let mut defined: Vec<_> = defined.into_iter().collect();
    let mut referenced: Vec<_> = referenced.into_iter().collect();
    defined.sort_unstable();
    referenced.sort_unstable();
    (defined, referenced)
}

fn procedure_target_inventory_id(target: &CompiledProcedureTarget) -> String {
    let bytes = canonical_json(&(target.path.as_str(), target.symbol.as_str()))
        .expect("procedure target identity is JSON serializable");
    format!(
        "{PROCEDURE_TARGET_INVENTORY_PREFIX}{}",
        digest_hex(PROCEDURE_TARGET_HASH_DOMAIN, &bytes)
    )
}

fn valid_inventory_id(id: &str) -> bool {
    if let Some(procedure_id) = id.strip_prefix(PROCEDURE_ID_INVENTORY_PREFIX) {
        validate_identifier(procedure_id, 256, true).is_ok()
    } else if let Some(target_digest) = id.strip_prefix(PROCEDURE_TARGET_INVENTORY_PREFIX) {
        is_lower_sha256(target_digest)
    } else {
        validate_identifier(id, 256, true).is_ok()
    }
}

fn collect_implemented_trait_refs(
    fact: &crate::analyzer::semantic_model::model::ImplementedTraitFact,
    ids: &mut HashSet<String>,
) {
    let mut pending = vec![fact];
    while let Some(fact) = pending.pop() {
        collect_declared_type_refs(&fact.trait_type, ids);
        if let Some(pattern) = &fact.self_pattern {
            collect_self_pattern_refs(pattern, ids);
        }
        for binding in &fact.associated_types {
            collect_declared_type_refs(&binding.r#type, ids);
        }
        for bound in &fact.bounds {
            collect_declared_type_refs(&bound.subject, ids);
            pending.push(&bound.bound);
        }
    }
}

fn collect_self_pattern_refs(
    pattern: &crate::analyzer::semantic_model::model::RustSelfPattern,
    ids: &mut HashSet<String>,
) {
    use crate::analyzer::semantic_model::model::RustSelfPattern;
    let mut pending = vec![pattern];
    while let Some(pattern) = pending.pop() {
        match pattern {
            RustSelfPattern::Constructor { owner, arguments } => {
                collect_declared_type_refs(owner, ids);
                pending.extend(arguments);
            }
            RustSelfPattern::Reference { inner, .. } => pending.push(inner),
            RustSelfPattern::Parameter { .. } => {}
        }
    }
}

pub(crate) fn collect_declared_type_refs(root: &TypeRef, ids: &mut HashSet<String>) {
    crate::analyzer::semantic::common::visit_declared_type_refs(std::iter::once(root), |id| {
        ids.insert(id.to_owned());
    });
}

pub fn authored_pack_from_compiled_shard(shard: &CompiledShard) -> AuthoredSemanticModelPack {
    AuthoredSemanticModelPack {
        extraction: shard.extraction.clone(),
        schema_version: shard.schema_version,
        pack_id: shard.pack_id.clone(),
        version: shard.pack_version.clone(),
        producer: shard.producer.clone(),
        language: shard.language.clone(),
        ecosystem: shard.ecosystem.clone(),
        compatibility: shard.compatibility.clone(),
        provenance: shard.provenance.clone(),
        license: shard.license.clone(),
        completeness: shard.completeness,
        safety: shard.safety.clone(),
        carried_sources: Vec::new(),
        cpp_portability: shard.cpp_portability.clone(),
        python_correspondence: shard.python_correspondence.clone(),
        rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
        shards: vec![authored_shard_from_compiled(shard)],
    }
}

#[doc(hidden)]
pub fn authored_pack_from_decoded_shards<'a>(
    manifest: &CompiledPackManifest,
    shards: impl IntoIterator<Item = &'a CompiledShard>,
) -> AuthoredSemanticModelPack {
    AuthoredSemanticModelPack {
        extraction: manifest.extraction.clone(),
        schema_version: manifest.schema_version,
        pack_id: manifest.pack_id.clone(),
        version: manifest.version.clone(),
        producer: manifest.producer.clone(),
        language: manifest.language.clone(),
        ecosystem: manifest.ecosystem.clone(),
        compatibility: manifest.compatibility.clone(),
        provenance: manifest.provenance.clone(),
        license: manifest.license.clone(),
        completeness: manifest.completeness,
        safety: manifest.safety.clone(),
        carried_sources: manifest.carried_sources.clone(),
        cpp_portability: manifest.cpp_portability.clone(),
        python_correspondence: manifest.python_correspondence.clone(),
        rust_external_reexports: manifest.rust_external_reexports.clone(),
        rust_external_reexports_truncated: manifest.rust_external_reexports_truncated,
        rust_external_reexports_glob_incomplete: manifest.rust_external_reexports_glob_incomplete,
        shards: shards
            .into_iter()
            .map(authored_shard_from_compiled)
            .collect(),
    }
}

fn authored_shard_from_compiled(shard: &CompiledShard) -> AuthoredShard {
    AuthoredShard {
        id: shard.shard_id.clone(),
        activation: shard.activation.clone(),
        payload: authored_payload_from_compiled(&shard.payload),
        runtime_values: shard.runtime_values.as_deref().cloned(),
        runtime_contracts: shard.runtime_contracts.as_deref().cloned(),
        collection_flows: shard.collection_flows.as_deref().cloned(),
        deferred_yields: shard.deferred_yields.as_deref().cloned(),
        conditional_type_refinements: shard.conditional_type_refinements.clone(),
        callable_values: shard.callable_values.clone(),
    }
}

fn authored_payload_from_compiled(payload: &CompiledPayload) -> AuthoredPayload {
    match payload {
        CompiledPayload::DeclarationFacts {
            types,
            members,
            relations,
            assembly_identity,
            type_forwards,
        } => AuthoredPayload::DeclarationFacts {
            assembly_identity: assembly_identity.clone(),
            type_forwards: type_forwards.clone(),
            types: types.iter().map(|record| record.as_ref().clone()).collect(),
            members: members
                .iter()
                .map(|record| record.as_ref().clone())
                .collect(),
            relations: relations
                .iter()
                .map(|record| record.as_ref().clone())
                .collect(),
        },
        CompiledPayload::GeneratorRules { rules } => AuthoredPayload::GeneratorRules {
            rules: rules.iter().map(|record| record.as_ref().clone()).collect(),
        },
        CompiledPayload::ProcedureSummaries { summaries } => AuthoredPayload::ProcedureSummaries {
            summaries: summaries
                .iter()
                .map(|summary| authored_procedure_summary_from_compiled(summary))
                .collect(),
        },
    }
}

#[doc(hidden)]
pub fn authored_procedure_summary_from_compiled(
    summary: &CompiledProcedureSummary,
) -> AuthoredProcedureSummary {
    AuthoredProcedureSummary {
        id: summary.id.clone(),
        target: AuthoredProcedureTarget {
            path: summary.target.path.clone(),
            symbol: summary.target.symbol.clone(),
            has_receiver: summary.target.has_receiver,
            variadic: summary.target.variadic,
            parameter_count: summary.target.parameter_count,
            formals: summary.target.formals.clone(),
        },
        completeness: summary.completeness,
        ordinary_heap_unchanged: summary.ordinary_heap_unchanged,
        no_concurrency_effects: summary.no_concurrency_effects,
        covers_overrides: summary.covers_overrides,
        normal_continuation_absent: summary.normal_continuation_absent,
        normal_result_count: summary.normal_result_count,
        locations: summary.locations.clone(),
        transfers: summary.transfers.clone(),
        transfer_partitions: summary.transfer_partitions.clone(),
        effects: summary.effects.clone(),
        concurrency_effects: summary.concurrency_effects.clone(),
        returned_callables: summary.returned_callables.clone(),
        declared_effects: summary.declared_effects.clone(),
        subject_effects: summary.subject_effects.clone(),
        lifecycle_coverage: summary.lifecycle_coverage.clone(),
        preconditions: summary.preconditions.clone(),
        result_contracts: summary.result_contracts.clone(),
        result_use_obligations: summary.result_use_obligations.clone(),
        conditional_result_refinements: summary.conditional_result_refinements.clone(),
        conditional_indirect_writes: summary.conditional_indirect_writes.clone(),
        normal_return_refinements: summary.normal_return_refinements.clone(),
        normal_return_type_refinements: summary.normal_return_type_refinements.clone(),
        class_decorator_identity: summary.class_decorator_identity.clone(),
    }
}

/// Prove the whole-manifest inventory invariants: no payload record id is
/// defined twice across shards, and every referenced id is defined.
///
/// The cost is proportional to every id in the manifest, so a reader that
/// decodes several shards of one manifest validates it once, not per shard
/// (#3101).
pub fn validate_manifest_inventory(manifest: &CompiledPackManifest) -> Result<(), ArtifactError> {
    let mut definitions = HashSet::new();
    let mut record_ids = HashSet::new();
    for descriptor in &manifest.shards {
        for id in &descriptor.defined_ids {
            if !definitions.insert(id) {
                return Err(ArtifactError::InvalidDescriptor(format!(
                    "payload record id `{id}` is defined more than once"
                )));
            }
            let record_id =
                if let Some(procedure_id) = id.strip_prefix(PROCEDURE_ID_INVENTORY_PREFIX) {
                    Some(procedure_id)
                } else if id.starts_with(PROCEDURE_TARGET_INVENTORY_PREFIX) {
                    None
                } else {
                    Some(id.as_str())
                };
            if let Some(record_id) = record_id
                && !record_ids.insert(record_id)
            {
                return Err(ArtifactError::InvalidDescriptor(format!(
                    "payload record id `{record_id}` is defined more than once"
                )));
            }
        }
    }
    for descriptor in &manifest.shards {
        for id in &descriptor.referenced_ids {
            if !definitions.contains(id) {
                return Err(ArtifactError::InvalidDescriptor(format!(
                    "payload record id `{id}` is referenced but not defined"
                )));
            }
        }
    }
    Ok(())
}

fn validate_text(
    value: &str,
    limits: &DecodeLimits,
    census: &mut ValidationCensus,
    field: &'static str,
) -> Result<(), ArtifactError> {
    census.max_text_bytes = census.max_text_bytes.max(value.len());
    if value.len() > limits.max_text_bytes {
        return Err(ArtifactError::LimitExceeded(field));
    }
    if value.is_empty() || value.contains('\0') {
        return Err(ArtifactError::InvalidDescriptor(format!(
            "{field} is empty or contains NUL"
        )));
    }
    Ok(())
}

fn validate_rust_reexport_carrier(
    routes: &[crate::analyzer::semantic_model::RustExternalReexport],
    limits: &DecodeLimits,
    census: &mut ValidationCensus,
) -> Result<u64, ArtifactError> {
    use crate::analyzer::semantic_model::RustExternalReexport;
    let mut count = u64::try_from(routes.len())
        .map_err(|_| ArtifactError::LimitExceeded("total record limit"))?;
    for route in routes {
        let (facade, target) = match route {
            RustExternalReexport::ExplicitUse {
                facade_path,
                target,
                ..
            } => (facade_path, target),
            RustExternalReexport::GlobUse {
                facade_module_path,
                target_module,
                ..
            } => (facade_module_path, target_module),
            RustExternalReexport::InlinedItem {
                facade_path,
                original,
                ..
            } => (facade_path, original),
        };
        validate_text(facade, limits, census, "Rust reexport facade path")?;
        let segments = facade.split('.').collect::<Vec<_>>();
        if segments.len() > 64 {
            return Err(ArtifactError::LimitExceeded(
                "Rust reexport path segment limit",
            ));
        }
        for segment in segments {
            validate_text(segment, limits, census, "Rust reexport path segment")?;
        }
        let mut targets = vec![target];
        if let RustExternalReexport::GlobUse {
            explicit_competitors,
            glob_competitors,
            ..
        } = route
        {
            let competitors = explicit_competitors
                .len()
                .checked_add(glob_competitors.len())
                .ok_or(ArtifactError::LimitExceeded("total record limit"))?;
            count = count
                .checked_add(
                    u64::try_from(competitors)
                        .map_err(|_| ArtifactError::LimitExceeded("total record limit"))?,
                )
                .ok_or(ArtifactError::LimitExceeded("total record limit"))?;
            for name in explicit_competitors {
                validate_text(name, limits, census, "Rust reexport competitor")?;
                if name.contains('.') {
                    return Err(ArtifactError::InvalidDescriptor(
                        "invalid Rust reexport competitor".into(),
                    ));
                }
            }
            targets.extend(glob_competitors);
        }
        for target in targets {
            validate_text(
                &target.path.join("."),
                limits,
                census,
                "Rust reexport target path",
            )?;
            validate_text(
                &target.external_crate_name,
                limits,
                census,
                "Rust reexport crate",
            )?;
            if target.path.is_empty()
                || target.path.len() > 64
                || target.path.first() != Some(&target.external_crate_name)
            {
                return Err(ArtifactError::InvalidDescriptor(
                    "invalid Rust reexport target path".into(),
                ));
            }
            for segment in &target.path {
                validate_text(segment, limits, census, "Rust reexport target segment")?;
                if !rust_reexport_target_segment_valid(segment) {
                    return Err(ArtifactError::InvalidDescriptor(
                        "invalid Rust reexport target path segment".into(),
                    ));
                }
            }
        }
    }
    Ok(count)
}

/// Decoding accepts every supported schema version, not only the one this
/// build mints: an installed artifact keeps loading across a version bump and
/// is regenerated on its producer's normal cadence.
fn require_version(version: u32) -> Result<(), ArtifactError> {
    if SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS.contains(&version) {
        Ok(())
    } else {
        Err(ArtifactError::UnsupportedVersion(version))
    }
}

fn require_rust_approximation_schema(
    schema_version: u32,
    provenance: &Provenance,
) -> Result<(), ArtifactError> {
    if provenance.rust_artifact_approximation.is_some()
        && schema_version < RUST_ARTIFACT_APPROXIMATION_MIN_SCHEMA_VERSION
    {
        Err(ArtifactError::InvalidDescriptor(
            "Rust artifact approximation provenance requires schema 28".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn require_rust_reexport_schema(
    schema_version: u32,
    reexports: &[crate::analyzer::semantic_model::RustExternalReexport],
    truncated: bool,
) -> Result<(), ArtifactError> {
    if (!reexports.is_empty() || truncated)
        && schema_version
            < crate::analyzer::semantic_model::model::RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION
    {
        Err(ArtifactError::InvalidDescriptor(
            "Rust external reexports require schema 29".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn digest_hex(domain: &[u8], bytes: &[u8]) -> String {
    lower_hex_string(&hash_domain_bytes(domain, bytes))
}
