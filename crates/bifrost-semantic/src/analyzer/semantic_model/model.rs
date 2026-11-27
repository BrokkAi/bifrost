use crate::analyzer::semantic::lexical_definitions::FormalVariadicKind;

use crate::analyzer::semantic::ArgumentDomain;
use schemars::JsonSchema;
// The contextual-role fact is shared with the structural layer: a language's
// structural spec reads it from workspace syntax and this format carries it for
// a declaration that is not in the workspace. One enum, declared where both
// layers can name it.
pub use brokk_bifrost_core::analyzer::model::AmbientUseRole;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

/// The schema version every producer writes and every compiled artifact this
/// build mints. Version three adds [`AmbientUseRole`] to `TypeFact` and
/// `MemberFact`; version four adds the portable runtime-contract companion;
/// version five adds reviewed normal-result use obligations; version six adds
/// positive declared callable-surface coverage; version seven adds reviewed
/// procedure summaries with an explicit no-concurrency-effects claim; version
/// eight moves engine compatibility to schema admission; version nine retains
/// unknown type knowledge without dropping callable ports; version ten carries
/// native callable-values facts and scoped coverage on authored shards; version
/// eleven carries structured procedure formals, channel-close effects, and
/// returned-callable models; version twelve is the origin-side merged contract.
/// Version thirteen is the combined contract after both repository histories.
/// Version fourteen carries directional variadic kinds on structured procedure
/// formals. Version fifteen carries typed module values and callable parameter
/// roles. Version sixteen carries exact runtime return-class sets. Version seventeen
/// carries ordered exhaustive Python runtime direct-base claims. Version eighteen
/// carries Rust generic defaults, implemented traits and receiver forms. Version
/// nineteen carries implementation inventories, conditions and extraction authority.
/// Version twenty carries assembly identities and type-forwarding records.
/// Version twenty-one carries lexically enclosing type parameters on JVM owner
/// inventories. Version twenty-two carries reviewed Rust drop glue on type
/// value semantics.
pub const VERSION_INDEPENDENT_COMPATIBILITY_SCHEMA_VERSION: u32 = 8;
/// Ordinary generated packs retain schema 22; #9431 claims use schema 26.
pub const SEMANTIC_MODEL_SCHEMA_VERSION: u32 = 22;
/// A pack may first claim locally fenced declaration omissions in schema 27.
pub const FENCED_COMPLETENESS_MIN_SCHEMA_VERSION: u32 = 27;
/// Rust artifact approximation provenance first appears in schema 28.
pub const RUST_ARTIFACT_APPROXIMATION_MIN_SCHEMA_VERSION: u32 = 28;
/// Latest supported pack schema, including reviewed storage-exclusivity claims
/// (#12805) above interior mutability and Rust generic-parameter kinds in 45.
pub const SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION: u32 =
    STORAGE_EXCLUSIVITY_MIN_SCHEMA_VERSION;
/// First schema with reviewed exclusive-owned-storage claims (#12805).
pub const STORAGE_EXCLUSIVITY_MIN_SCHEMA_VERSION: u32 = 46;
/// First schema that records method type-parameter bounds.
pub const METHOD_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION: u32 = 41;
/// First schema with reviewed interior-mutability claims.
pub const INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION: u32 = 45;
/// Type/const parameter evidence shares the claim contract's schema.
pub const RUST_GENERIC_PARAMETER_KINDS_MIN_SCHEMA_VERSION: u32 =
    INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION;
/// First schema in which a Rust inherent member may record the type arguments
/// of its declaring impl block (#14209). It shares the working latest number.
pub const RUST_INHERENT_IMPL_SELF_ARGUMENTS_MIN_SCHEMA_VERSION: u32 =
    INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION;
/// First schema in which a Rust inherent member may record the generic trait
/// bounds of its declaring impl block (#14450). It shares the working latest
/// number.
pub const RUST_INHERENT_IMPL_BOUNDS_MIN_SCHEMA_VERSION: u32 =
    INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION;
/// First schema for authored target-independent callable-family claims.
pub const TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION: u32 = 44;
/// The first schema that admits verified Rust sysroot receipts.
pub const RUST_SYSROOT_RECEIPT_MIN_SCHEMA_VERSION: u32 = 38;
/// The first schema in which a Rust trait member's signature may name the
/// trait's implicit `Self` as a `TypeParameter` (#12733 D1a). A callable's own
/// generics were already `TypeParameter`s of `Signature::type_parameters`.
/// Schema 39 is this change's number.
pub const TRAIT_SELF_SIGNATURE_MIN_SCHEMA_VERSION: u32 = 39;
/// Typed input and output component paths first appear together in schema 35.
pub const SUMMARY_ENDPOINT_PROJECTION_MIN_SCHEMA_VERSION: u32 = 35;
/// Summarized indexed-element endpoint paths first appear in schema 37.
pub const SUMMARY_ELEMENT_PROJECTION_MIN_SCHEMA_VERSION: u32 = 37;
/// Tuple-field layouts in authored packs first appear in schema 30.
pub const TUPLE_FIELD_LAYOUT_MIN_SCHEMA_VERSION: u32 = 30;
pub const RUST_EXTERNAL_REEXPORTS_MIN_SCHEMA_VERSION: u32 = 29;
/// #9431: receiver lifecycle claims first appear in schema 26.
pub const LIFECYCLE_COVERAGE_MIN_SCHEMA_VERSION: u32 = 26;
/// The schema versions a reader accepts.
///
/// Packs reject unknown fields and every object is explicitly tagged, so a
/// field added under a version number that already shipped would make an older
/// reader fail on bytes whose version says it can read them. Version three is
/// therefore a new number rather than a widened two, and an installed version-two
/// pack or release asset keeps loading here until its producer regenerates it
/// on the normal cadence. A version-two pack carries no `ambient_use` fact, so
/// it answers "unreviewed" for every declaration, which is what absence means.
///
/// This list is an input to `authoring_json_schema()`. Adding a version, like
/// any change to the authored model, changes `authoring-schema-sha256` in
/// `tests/fixtures/golden/semantic-procedure-claims/wire-contract/expected.txt`;
/// re-bless that golden with `BIFROST_BLESS=1` in the same change.
pub const SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS: &[u32] = &[
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    26,
    27,
    28,
    29,
    30,
    31,
    32,
    35,
    37,
    38,
    39,
    40,
    METHOD_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION,
    CLASS_FINALITY_MIN_SCHEMA_VERSION,
    TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION,
    INTERIOR_MUTABILITY_MIN_SCHEMA_VERSION,
    STORAGE_EXCLUSIVITY_MIN_SCHEMA_VERSION,
];
/// #10572: distinct class finality requires schema 43.
pub const CLASS_FINALITY_MIN_SCHEMA_VERSION: u32 = 43;
/// Explicit unknown type knowledge first appeared in schema nine.
pub const UNKNOWN_TYPE_MIN_SCHEMA_VERSION: u32 = 9;
/// Native callable-values facts first appeared in schema ten.
pub const CALLABLE_VALUES_MIN_SCHEMA_VERSION: u32 = 10;
/// Structured procedure formal names and defaults first appeared in schema eleven.
pub const PROCEDURE_FORMALS_MIN_SCHEMA_VERSION: u32 = 11;
/// Directional rest-formal kinds first appeared in schema fourteen.
pub const PROCEDURE_VARIADIC_FORMALS_MIN_SCHEMA_VERSION: u32 = 14;
/// Assembly definition identity first appeared in schema twenty.
pub const ASSEMBLY_IDENTITY_MIN_SCHEMA_VERSION: u32 = 20;
/// Type forwarding records first appeared in schema twenty.
pub const TYPE_FORWARDS_MIN_SCHEMA_VERSION: u32 = 20;
/// Typed module values and callable parameter roles first appeared in schema fifteen.
pub const TYPED_VALUES_AND_PARAMETER_ROLES_MIN_SCHEMA_VERSION: u32 = 15;
/// Explicit exact runtime return-class sets first appeared in schema sixteen.
pub const EXACT_RETURN_CLASSES_MIN_SCHEMA_VERSION: u32 = 16;
/// Exhaustive ordered Python runtime bases first appeared in schema seventeen.
pub const RUNTIME_BASES_MIN_SCHEMA_VERSION: u32 = 17;
/// Structured Rust declaration contracts first appeared in schema eighteen.
pub const RUST_DECLARATION_CONTRACT_MIN_SCHEMA_VERSION: u32 = 18;
/// Reviewed Rust drop glue first appeared in schema twenty-two.
pub const RUST_DROP_GLUE_MIN_SCHEMA_VERSION: u32 = 22;
/// Reviewed Rust destruction effects and exact review scopes.
pub const RUST_DROP_EFFECTS_MIN_SCHEMA_VERSION: u32 = 31;
/// Structured alias targets first appeared in schema 32.
pub const ALIAS_TARGET_MIN_SCHEMA_VERSION: u32 = 32;
/// Structured channel-close effects and returned-callable bindings first
/// appeared in schema eleven.
pub const CHANNEL_CLOSE_EFFECTS_MIN_SCHEMA_VERSION: u32 = 11;
/// Positive declared callable inventory first appeared in version six.
pub const CALLABLE_SURFACE_MIN_SCHEMA_VERSION: u32 = 6;
/// Reviewed no-concurrency-effects summaries first appeared in schema seven.
pub const NO_CONCURRENCY_EFFECTS_MIN_SCHEMA_VERSION: u32 = 7;
/// Result-use obligations first appeared in version five. Earlier packs have
/// no such claim, even if a procedure has a result contract or no effects.
pub const RESULT_USE_OBLIGATIONS_MIN_SCHEMA_VERSION: u32 = 5;
/// The lowest schema version whose packs may carry an `ambient_use` fact.
pub const AMBIENT_USE_MIN_SCHEMA_VERSION: u32 = 3;
/// The lowest native artifact schema that can carry the runtime-contracts 0.2
/// companion. Older compiled artifacts deliberately keep their wire shape.
pub const RUNTIME_CONTRACTS_MIN_SCHEMA_VERSION: u32 = 4;
/// #9431 carries lifecycle witness and coverage rows in compiled summaries.
pub const PROCEDURE_SUMMARY_CONTRACT_VERSION: u32 = 2;
/// #9431 keeps frozen v1 procedure artifacts readable while v2 carries lifecycle claims.
pub const PROCEDURE_SUMMARY_SUPPORTED_CONTRACT_VERSIONS: &[u32] = &[1, 2];
pub const MAX_PROCEDURE_SUMMARY_ORDINAL: u32 = 65_535;
pub const MAX_PROCEDURE_SUMMARY_LOCATIONS: usize = 65_536;
pub const MAX_PROCEDURE_SUMMARY_TRANSFERS: usize = 65_536;
pub const MAX_PROCEDURE_SUMMARY_EFFECTS: usize = 65_536;
pub const MAX_PROCEDURE_SUMMARY_AMBIGUOUS_CALLEES: usize = 4_096;
pub const MAX_PROCEDURE_SUMMARY_EFFECT_REFERENCES: usize = 65_536;
pub const MAX_PROCEDURE_SUMMARY_MODEL_ID_BYTES: usize = 512;
/// The longest stable ID, ID component or ID reference a pack may declare. A
/// report that names a pack record (a type, member or field ID) must accept
/// every ID the pack format accepts.
pub const MAX_STABLE_ID_BYTES: usize = 256;
/// Upper bound on the labels one `sanitize` effect removes. It mirrors the
/// policy-local `(sanitize :removes [LABEL...])` bound (#1923).
pub const MAX_PROCEDURE_SUMMARY_SANITIZE_LABELS: usize = 64;
/// Upper bound on the namespaced effect identifiers one summary declares
/// (#2437). Declared effects are a small, reviewed vocabulary per procedure,
/// not a log, so the bound stays at the same order as the sanitize-label bound.
pub const MAX_PROCEDURE_SUMMARY_DECLARED_EFFECTS: usize = 64;
/// Upper bound on reviewed relationships among a procedure's normal results.
/// These are API contracts, not observed executions, so one summary should
/// need only a small set.
pub const MAX_PROCEDURE_SUMMARY_RESULT_CONTRACTS: usize = 64;
pub const MAX_PROCEDURE_SUMMARY_RESULT_USE_OBLIGATIONS: usize = 64;
pub const MAX_RESULT_CONTRACT_MEMBER_CONTRACTS: usize = 64;
pub const MAX_PROCEDURE_SUMMARY_NORMAL_RETURN_REFINEMENTS: usize = 64;
pub const MAX_PROCEDURE_SUMMARY_NORMAL_RETURN_TYPE_REFINEMENTS: usize = 64;
/// Upper bound on named boolean arguments accepted by one reviewed decorator
/// factory claim.  The claim is a compact declaration, not an argument log.
pub const MAX_CLASS_DECORATOR_FACTORY_KEYWORDS: usize = 64;
/// Upper bound on exact receiver-member dependencies attached to one reviewed
/// normal-return type refinement.
pub const MAX_NORMAL_RETURN_TYPE_REFINEMENT_RECEIVER_MEMBERS: usize = 64;
/// Upper bound on reviewed boolean-result outcomes that refine a procedure's
/// parameters. These rows are API contracts rather than observed executions,
/// so one summary should need only a small set.
pub const MAX_PROCEDURE_SUMMARY_CONDITIONAL_RESULT_REFINEMENTS: usize = 64;
pub const MAX_PROCEDURE_SUMMARY_CONDITIONAL_INDIRECT_WRITES: usize = 64;

pub const CPP_RESOLUTION_VOCABULARY: &str = "csmi.c-cpp-resolution";
pub const CPP_RESOLUTION_VERSION: &str = "0.1.0";
pub const CPP_DECLARATION_SCHEME: &str = "csmi.cpp.declaration";
pub const CPP_DECLARATION_SCHEME_VERSION: &str = "0.1.0";
pub const CPP_SIGNATURE_DISAMBIGUATOR_PREFIX: &str = "cppsig-0.1:";

/// The CSMI runtime-values vocabulary consumed by the native semantic-model
/// layer.  Keep this identity next to the typed records so activation and
/// interchange cannot silently drift apart.
pub const RUNTIME_VALUES_VOCABULARY: &str = "csmi.runtime-values";
pub const RUNTIME_VALUES_VERSION: &str = "0.1.0";
pub const RUNTIME_VALUES_SCHEMA: &str =
    "https://csmi.brokk.ai/schema/profiles/runtime-values/0.1/schema.json";
pub const COLLECTION_FLOW_VOCABULARY: &str = "csmi.collection-flow";
pub const COLLECTION_FLOW_VERSION: &str = "0.1.0";
pub const COLLECTION_FLOW_SCHEMA: &str =
    "https://csmi.brokk.ai/schema/profiles/collection-flow/0.1/schema.json";
pub const DEFERRED_YIELD_VOCABULARY: &str = "csmi.deferred-yield";
pub const DEFERRED_YIELD_VERSION: &str = "0.1.0";
pub const DEFERRED_YIELD_SCHEMA: &str =
    "https://csmi.brokk.ai/schema/profiles/deferred-yield/0.1/schema.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeValuesPayload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exposures: Vec<std::sync::Arc<RuntimeGlobalExposure>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub behaviors: Vec<KeyedReadBehavior>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binding_evidence: Vec<RuntimeGlobalBindingEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<KeyedReadObservation>,
}

/// Native companion for the CSMI runtime-values 0.2 vocabulary. The full
/// five-family payload is retained so import/export can round-trip records
/// and outer applicability selectors without projecting them into the older
/// four-family model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeContractsPayload {
    pub payload: crate::analyzer::semantic_model::runtime_contracts::RuntimeContractsPayloadV2,
    /// The CSMI semantic model envelope is retained verbatim at this boundary
    /// by the import adapter when a native consumer needs lossless re-export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<serde_json::Value>")]
    pub envelope: Option<serde_json::Value>,
}

impl RuntimeContractsPayload {
    pub fn record_count(&self) -> usize {
        self.payload.record_count()
    }
    pub fn contracts(
        &self,
    ) -> &crate::analyzer::semantic_model::runtime_contracts::RuntimeContractsPayloadV2 {
        &self.payload
    }

    /// Validate the retained wire envelope and its typed five-family
    /// projection before a consumer evaluates an activation. The envelope is
    /// part of the authorization boundary: validating only the native records
    /// would allow a caller to mutate a typed payload without rechecking the
    /// producer's complete CSMI applicability and joins.
    pub fn validate(
        &self,
    ) -> Result<(), Vec<crate::analyzer::semantic_model::csmi::CsmiDiagnostic>> {
        let Some(envelope) = &self.envelope else {
            return Err(vec![
                crate::analyzer::semantic_model::csmi::CsmiDiagnostic::error(
                    "runtime_contracts.envelope_missing",
                    "$.envelope",
                    "runtime-contracts 0.2 requires the retained CSMI semantic-model envelope",
                ),
            ]);
        };
        if self.payload.is_empty() {
            return Err(vec![
                crate::analyzer::semantic_model::csmi::CsmiDiagnostic::error(
                    "runtime_contracts.empty",
                    "$.payload",
                    "runtime-contracts payload must contain at least one record",
                ),
            ]);
        }
        let bytes = serde_json::to_vec(envelope).map_err(|error| {
            vec![
                crate::analyzer::semantic_model::csmi::CsmiDiagnostic::error(
                    "runtime_contracts.envelope_invalid",
                    "$.envelope",
                    error.to_string(),
                ),
            ]
        })?;
        let support = crate::analyzer::semantic_model::csmi::CsmiVocabularySupport::support(
            RUNTIME_VALUES_VOCABULARY,
            crate::analyzer::semantic_model::runtime_contracts::RUNTIME_VALUES_V2_VERSION,
            crate::analyzer::semantic_model::runtime_contracts::RUNTIME_VALUES_V2_SCHEMA,
        );
        let validation =
            crate::analyzer::semantic_model::csmi::validate_csmi_document(&bytes, &support);
        if !validation.valid() {
            return Err(validation.diagnostics);
        }
        let matches = crate::analyzer::semantic_model::runtime_contract_envelope_matches(
            &self.payload,
            envelope,
        )
        .map_err(|error| {
            vec![
                crate::analyzer::semantic_model::csmi::CsmiDiagnostic::error(
                    "runtime_contracts.envelope_invalid",
                    "$.envelope",
                    error.to_string(),
                ),
            ]
        })?;
        if !matches {
            return Err(vec![
                crate::analyzer::semantic_model::csmi::CsmiDiagnostic::error(
                    "runtime_contracts.envelope_mismatch",
                    "$.envelope",
                    "native runtime-contract records conflict with the retained CSMI envelope",
                ),
            ]);
        }
        Ok(())
    }
}

/// Typed native companion for the CSMI collection-flow vocabulary. Collection
/// flow is kept beside the declaration payload because it has the same shard
/// activation, provenance, and cache identity as all other authored facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CollectionFlowsPayload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<CollectionFlowFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CollectionFlowFact {
    pub callable: String,
    #[schemars(with = "serde_json::Value")]
    pub payload: crate::analyzer::semantic_model::csmi::CsmiCollectionFlowPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Completeness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

/// Native companion for the CSMI callable-values profile. References inside
/// each CSMI payload are native declaration IDs here and are remapped only at
/// the interchange boundary. Facts are unordered alternatives; array order
/// does not establish precedence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallableValuesPayload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<CallableValuesFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<CallableValuesCoverage>,
    /// Exact source identities for anonymous callable targets. These retain
    /// parser anchors rather than inventing a member name or artifact locator.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anonymous_callables: Vec<AnonymousCallableIdentity>,
}

/// Language-neutral source identity for an anonymous callable referenced by a
/// callable-value fact. Language adapters interpret `package_identity` in
/// their own namespace and rebind the anchors and shape against a fresh parse
/// of the exact artifact before using this authored descriptor as evidence.
/// The type nodes retain source provenance; they do not claim resolved
/// semantic type identities.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnonymousCallableIdentity {
    pub id: String,
    pub artifact_sha256: String,
    /// Opaque to the native semantic-model layer. Go's adapter interprets this
    /// as its structured package import path; the existing wire key is retained
    /// for compatibility with schema 10 documents.
    #[serde(rename = "package_import_path")]
    pub package_identity: String,
    pub anchor: SourceAnchor,
    pub lexical_owner_chain: Vec<SourceAnchor>,
    pub signature: SourceCallableShape,
}

/// Half-open UTF-8 byte range in one exact source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceByteRange {
    pub start: usize,
    pub end: usize,
}

/// Syntax declaration category used by a language adapter to rebind a source
/// anchor. The neutral transport preserves distinctions without assigning
/// names or language-specific semantics to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceDeclarationKind {
    Function,
    Method,
    FunctionLiteral,
    Type,
    TypeAlias,
    StructField,
}

/// Exact source file and syntax-node range.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceAnchor {
    pub file: String,
    pub byte_range: SourceByteRange,
    pub kind: SourceDeclarationKind,
}

/// Exact source range for a type node. This is provenance only until a
/// language-aware resolver proves the semantic identity of that type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceTypeNode {
    pub file: String,
    pub byte_range: SourceByteRange,
}

/// One grouped parameter or result entry in a source callable signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceParameterShape {
    pub type_node: SourceTypeNode,
    pub variadic: bool,
    pub arity: usize,
}

/// Full structured syntax provenance for a callable signature. Grouped arity
/// and variadic flags are retained exactly; a declaration chain records source
/// aliases/declarations without asserting that their type identities resolve.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceCallableShape {
    pub function_type: SourceTypeNode,
    pub parameters: Vec<SourceParameterShape>,
    pub results: Vec<SourceParameterShape>,
    pub declaration_chain: Vec<SourceAnchor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallableValuesFact {
    #[schemars(with = "serde_json::Value")]
    pub payload: crate::analyzer::semantic_model::csmi::CsmiCallableValuesPayload,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

/// Coverage is independent for each callable and profile family. Complete
/// coverage requires known callable identity and arity; unknown identity or
/// arity must remain Unknown or Partial. `callable` is a native declaration
/// ID, not a CSMI document-local symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallableValuesCoverage {
    pub family: CallableValuesFamily,
    pub callable: String,
    pub status: crate::analyzer::semantic_model::csmi::CsmiCoverageStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<serde_json::Value>")]
    pub limitations: Vec<crate::analyzer::semantic_model::csmi::CsmiLimitation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CallableValuesFamily {
    ReturnedCallables,
    CallbackInvocations,
}

impl CallableValuesPayload {
    pub fn record_count(&self) -> usize {
        self.facts
            .len()
            .saturating_add(self.coverage.len())
            .saturating_add(self.anonymous_callables.len())
    }
}

/// Native companion for the standardized CSMI conditional-type-refinement
/// profile. Payload references use native declaration IDs inside a pack and
/// are remapped to document-local symbols only at the interchange boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConditionalTypeRefinementsPayload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refinements: Vec<ConditionalTypeRefinementFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConditionalTypeRefinementFact {
    #[schemars(with = "serde_json::Value")]
    pub payload: crate::analyzer::semantic_model::csmi::CsmiConditionalTypeRefinement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<crate::analyzer::semantic_model::csmi::CsmiCoverageStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

impl ConditionalTypeRefinementsPayload {
    pub fn record_count(&self) -> usize {
        self.refinements.len()
    }
}

/// Typed native companion for the CSMI deferred-yield vocabulary. These facts
/// retain their exact linked factory, resume, and handle-type scope in the
/// payload; coverage and provenance remain independent claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeferredYieldsPayload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yields: Vec<DeferredYieldFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeferredYieldFact {
    pub factory: String,
    pub resume: String,
    #[serde(rename = "handleType")]
    pub handle_type: String,
    #[schemars(with = "serde_json::Value")]
    pub payload: crate::analyzer::semantic_model::csmi::CsmiDeferredYieldPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Completeness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

impl DeferredYieldsPayload {
    pub fn record_count(&self) -> usize {
        self.yields.len()
    }

    pub fn deferred_yield(
        &self,
        factory: &str,
        resume: &str,
        handle_type: &str,
    ) -> Option<&DeferredYieldFact> {
        self.yields.iter().find(|fact| {
            fact.factory == factory && fact.resume == resume && fact.handle_type == handle_type
        })
    }
}

impl CollectionFlowsPayload {
    pub fn record_count(&self) -> usize {
        self.flows.len()
    }

    pub fn flow(&self, callable: &str) -> Option<&CollectionFlowFact> {
        self.flows.iter().find(|flow| flow.callable == callable)
    }
}

impl RuntimeValuesPayload {
    pub fn record_count(&self) -> usize {
        self.exposures
            .len()
            .saturating_add(self.behaviors.len())
            .saturating_add(self.binding_evidence.len())
            .saturating_add(self.observations.len())
    }

    pub fn exposure(&self, id: &str) -> Option<&RuntimeGlobalExposure> {
        self.exposures
            .iter()
            .find(|record| record.exposure_id == id)
            .map(AsRef::as_ref)
    }

    pub fn behavior(&self, id: &str) -> Option<&KeyedReadBehavior> {
        self.behaviors
            .iter()
            .find(|record| record.behavior_id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeGlobalExposure {
    #[serde(rename = "exposureId")]
    pub exposure_id: String,
    pub languages: Vec<String>,
    #[serde(rename = "bindingName")]
    pub binding_name: String,
    pub runtime: RuntimeApplicability,
    #[serde(rename = "runtimeProfileDigest")]
    pub runtime_profile_digest: String,
    #[serde(rename = "rootIdentity")]
    pub root_identity: RuntimeRootIdentity,
    pub members: Vec<String>,
    pub activation: RuntimeExposureActivation,
    pub evidence: RuntimeEvidence,
    pub coverage: RuntimeCoverage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<RuntimeValueExtension>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyedReadBehavior {
    #[serde(rename = "behaviorId")]
    pub behavior_id: String,
    #[serde(rename = "exposureId")]
    pub exposure_id: String,
    #[serde(rename = "containerMember")]
    pub container_member: String,
    #[serde(rename = "acceptedKeys")]
    pub accepted_keys: RuntimeAcceptedKeys,
    #[serde(rename = "normalResult")]
    pub normal_result: RuntimeNormalResult,
    #[serde(rename = "exceptionBehavior")]
    pub exception_behavior: RuntimeExceptionBehavior,
    #[serde(rename = "mutationModel")]
    pub mutation_model: RuntimeMutationModel,
    pub materialization: RuntimeMaterialization,
    pub evidence: RuntimeEvidence,
    pub coverage: RuntimeCoverage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<RuntimeValueExtension>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeGlobalBindingEvidence {
    #[serde(rename = "bindingEvidenceId")]
    pub binding_evidence_id: String,
    #[serde(rename = "exposureId")]
    pub exposure_id: String,
    pub activation: RuntimeActivationEvidence,
    pub language: String,
    pub dialect: String,
    #[serde(rename = "rootOccurrence")]
    pub root_occurrence: RuntimeSourceRange,
    #[serde(rename = "scopeIdentity")]
    pub scope_identity: RuntimeScopedIdentity,
    #[serde(rename = "lexicalBinding")]
    pub lexical_binding: RuntimeLexicalBinding,
    pub rebinding: RuntimeRebinding,
    pub evidence: RuntimeEvidence,
    pub coverage: RuntimeCoverage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<RuntimeValueExtension>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyedReadObservation {
    #[serde(rename = "observationId")]
    pub observation_id: String,
    #[serde(rename = "bindingEvidenceId")]
    pub binding_evidence_id: String,
    #[serde(rename = "behaviorId")]
    pub behavior_id: String,
    #[serde(rename = "baseValue")]
    pub base_value: RuntimeScopedIdentity,
    pub key: RuntimeStaticKey,
    #[serde(rename = "sourceForm")]
    pub source_form: RuntimeSourceForm,
    #[serde(rename = "loadOperation")]
    pub load_operation: RuntimeScopedIdentity,
    #[serde(rename = "resultValue")]
    pub result_value: RuntimeScopedIdentity,
    #[serde(rename = "observationPoint")]
    pub observation_point: RuntimeScopedIdentity,
    pub phase: RuntimeObservationPhase,
    pub expression: RuntimeSourceRange,
    #[serde(rename = "sourceOrigin")]
    pub source_origin: RuntimeSourceOrigin,
    #[serde(rename = "normalOutcome")]
    pub normal_outcome: RuntimeNormalOutcome,
    #[serde(rename = "exceptionOutcome")]
    pub exception_outcome: RuntimeExceptionOutcome,
    pub evidence: RuntimeEvidence,
    pub coverage: RuntimeCoverage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<RuntimeValueExtension>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEvidence {
    pub producer: String,
    pub method: String,
    #[serde(rename = "inputsDigest")]
    pub inputs_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeValueExtension {
    pub vocabulary: String,
    pub version: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeApplicability {
    #[serde(rename = "runtimeFamily")]
    pub runtime_family: String,
    /// The exact runtime distribution the contract was reviewed against, when
    /// the contract is a property of one build. A contract guaranteed by the
    /// language's own standard-library specification names none, and its
    /// activation selector then carries no artifact evidence either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "runtimeArtifact")]
    pub runtime_artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "runtimeArtifactDigest")]
    pub runtime_artifact_digest: Option<String>,
    /// Scope restrictions the engine cannot observe in a workspace. A reviewed
    /// contract that applies on every platform, architecture, or module mode
    /// states none rather than picking one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub realm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "moduleMode")]
    pub module_mode: Option<String>,
    #[serde(rename = "initializationBoundary")]
    pub initialization_boundary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(rename = "hostAssumptions")]
    pub host_assumptions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRootIdentity {
    pub scheme: String,
    #[serde(rename = "schemeVersion")]
    pub scheme_version: String,
    pub descriptors: Vec<RuntimeRootDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRootDescriptor {
    pub role: RuntimeRootRole,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeRootRole {
    Runtime,
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSourceRange {
    pub resource: String,
    #[serde(rename = "resourceDigest")]
    pub resource_digest: String,
    #[serde(rename = "startByte")]
    pub start_byte: u64,
    #[serde(rename = "endByte")]
    pub end_byte: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeScopedIdentity {
    #[serde(rename = "ownerDigest")]
    pub owner_digest: String,
    pub kind: RuntimeIdentityKind,
    #[serde(rename = "locatorDigest")]
    pub locator_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeIdentityKind {
    Scope,
    Value,
    Operation,
    Point,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeActivationEvidence {
    pub outcome: RuntimeActivationOutcome,
    #[serde(rename = "runtimeProfileDigest")]
    pub runtime_profile_digest: String,
    #[serde(rename = "activeSetDigest")]
    pub active_set_digest: String,
    #[serde(rename = "activeExposureIds")]
    pub active_exposure_ids: Vec<String>,
    #[serde(rename = "modelDigest")]
    pub model_digest: String,
    #[serde(rename = "activationSource")]
    pub activation_source: String,
    #[serde(rename = "exposureId")]
    pub exposure_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeActivationOutcome {
    Matched,
    NotMatched,
    Indeterminate,
    Conflict,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCoverage {
    pub status: RuntimeCoverageStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<RuntimeCoverageLimitation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeCoverageStatus {
    Complete,
    Partial,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeCoverageLimitation {
    ActivationMissing,
    ActivationConflict,
    ActivationUnsupported,
    LexicalBindingIndeterminate,
    RebindingIndeterminate,
    MutationIncomplete,
    AccessorOrProxyIncomplete,
    MaterializationIncomplete,
    ExceptionBehaviorIndeterminate,
    DynamicKey,
    UnsupportedIndex,
    Cancelled,
    BudgetExhausted,
    StaleEvidence,
    AmbiguousOwner,
    CoverageLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeExposureActivation {
    /// Intrinsically eligible within its model. This does not bypass pack
    /// activation: a pack marked `safety.review_required` still needs an
    /// explicit compatible enable control before its exposures can publish.
    Enabled,
    Disabled,
    ReviewRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeAcceptedKeys {
    StaticProperty,
    StaticIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeNormalResult {
    ValueOrUndefined,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeExceptionBehavior {
    Nonthrowing,
    MayThrow,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeMutationModel {
    PristineInputUntilWrite,
    OrdinaryMutable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeMaterialization {
    Eager,
    Lazy,
    HostDefined,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeLexicalBinding {
    Absent,
    Present,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeRebinding {
    Excluded,
    Present,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RuntimeStaticKey {
    Property { value: String },
    Index { value: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeSourceForm {
    Dot,
    BracketString,
    BracketNumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeObservationPhase {
    BeforeEffects,
    AfterEffects,
    Exceptional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeSourceOrigin {
    PristineRuntimeInput,
    Mutated,
    Indeterminate,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeNormalOutcome {
    Exact,
    Partial,
    Unsupported,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeExceptionOutcome {
    Excluded,
    Possible,
    Unsupported,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSemanticModelPack {
    /// In-memory producer carrier. Authored documents cannot express authority.
    #[serde(skip)]
    #[schemars(skip)]
    pub extraction: Option<ArtifactExtraction>,
    #[schemars(range(min = 2, max = SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION))]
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
    /// The producer's explicit claim that it read and parsed each of these
    /// relative source paths from a sources artifact while generating the pack
    /// (#2613). A consumer uses the inventory to distinguish a `Locator::Source`
    /// path the pack carries -- a legitimate authored navigation target -- from
    /// an upstream path the pack merely names, which must render as a durable
    /// `bifrost-model://` location instead.
    ///
    /// Entries are canonical relative slash-separated paths in strictly
    /// ascending order. Serialized only when non-empty, so adding the field
    /// leaves the manifest bytes and digests of every pack that does not carry
    /// sources unchanged -- the same discipline `declared_effects` uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carried_sources: Vec<String>,
    /// Exact resolver-backed C and C++ applicability and declaration evidence.
    ///
    /// This is intentionally a pack-level, optional container.  A pack that
    /// does not carry native C++ evidence omits the field and therefore keeps
    /// its historical serialized form.  Native declaration ids are the
    /// references used by this container; display names and rendered
    /// signatures are never identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpp_portability: Option<CppPortabilityEvidence>,
    /// Exact cross-artifact declaration/runtime symbol correspondence retained
    /// from the CSMI Python profile. Omitted when the pack carries no such
    /// evidence, preserving the serialized form of existing packs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_correspondence: Option<PythonCorrespondenceEvidence>,
    /// Unresolved Rustdoc references. Activation must prove the selected Cargo
    /// edge and defining declaration before these become lookup aliases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rust_external_reexports: Vec<RustExternalReexport>,
    #[serde(default, skip_serializing_if = "rust_reexports_not_truncated")]
    pub rust_external_reexports_truncated: bool,
    /// Unsupported glob composition affects only names that require a glob.
    #[serde(default, skip_serializing_if = "rust_reexports_not_truncated")]
    pub rust_external_reexports_glob_incomplete: bool,
    pub shards: Vec<AuthoredShard>,
}

pub(crate) fn rust_reexports_not_truncated(value: &bool) -> bool {
    !*value
}

/// An external rustdoc item ID is local to one facade document. Its path is
/// evidence from that document's `paths` table, never from `Use.source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RustExternalReexportTarget {
    /// One namespace the target proves, not the full set a named Use imports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<RustReexportTargetNamespace>,
    pub external_crate_id: u32,
    pub external_crate_name: String,
    pub item_id: u32,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RustReexportTargetNamespace {
    Value,
    TypeOrModule,
    Both,
}

/// Each variant retains the exact rustdoc form that supplied the edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustExternalReexport {
    ExplicitUse {
        facade_path: String,
        use_item_id: u32,
        target: RustExternalReexportTarget,
    },
    GlobUse {
        facade_module_path: String,
        use_item_id: u32,
        target_module: RustExternalReexportTarget,
        /// Names of direct items and named imports in this module. Readers
        /// decide precedence using their proven Rust namespaces.
        explicit_competitors: Vec<String>,
        /// Every other glob in this module, including its exact target. A
        /// name exported by two globs is ambiguous and must abstain.
        glob_competitors: Vec<RustExternalReexportTarget>,
        /// A local or malformed competing glob cannot be ruled out from this
        /// cross-package proof, so the join abstains.
        unresolved_glob_competitor: bool,
    },
    InlinedItem {
        facade_path: String,
        local_item_id: u32,
        original: RustExternalReexportTarget,
    },
}

impl RustExternalReexport {
    pub fn target(&self) -> &RustExternalReexportTarget {
        match self {
            Self::ExplicitUse { target, .. } => target,
            Self::GlobUse { target_module, .. } => target_module,
            Self::InlinedItem { original, .. } => original,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactExtractionKind {
    NpmPackageManifest,
    TypeScriptDeclarationFile,
    JavaSourceJar,
    JavaClassJar,
    ScalaSourceJar,
    KotlinSourceJar,
    JdkSourceZip,
    JdkJmodSet,
    DotNetAssembly,
    RustdocJson,
    RustdocJsonSet,
    TypeScriptLibrarySet,
    GoSourceSet,
    PythonStub,
    PythonSource,
    RubyGemArchive,
    /// One Composer-installed package tree. Composer installs sources rather
    /// than a compiled artifact, so the ecosystem names the input instead of
    /// the language, exactly as `NpmPackageManifest` does.
    ComposerPackageSourceSet,
    /// One tree of plain PHP declaration stubs: PHP source that states the
    /// runtime's classes, interfaces, constants and functions with native
    /// signatures and empty bodies. Distinct from `ComposerPackageSourceSet`,
    /// which is an installed package's real, executable sources.
    PhpDeclarationStub,
    /// One explicit C++ include root containing exact header sources.
    CppHeaderSourceSet,
}

/// Typed provenance asserted by a rustdoc source pin. Assertion is not authority.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustdocOrigin {
    #[default]
    Dependency,
    ToolchainSysroot {
        provenance: RustSysrootProvenance,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RustToolchainChannel {
    Stable,
    Beta,
    Nightly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RustdocComponent {
    RustDocsJsonPreview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RustToolchainIdentity {
    /// Exact semver release, including its prerelease (for example 1.100.0-nightly).
    pub release: String,
    pub channel: RustToolchainChannel,
    /// Compiler (build) date. Distribution identity is pinned by archive SHA256
    /// and archive member, rather than by this date.
    pub date: String,
    pub commit: String,
}

impl RustToolchainIdentity {
    /// Check metadata consistency; this does not establish archive provenance.
    pub fn release_channel_is_consistent(&self) -> bool {
        let Ok(version) = semver::Version::parse(&self.release) else {
            return false;
        };
        match self.channel {
            RustToolchainChannel::Stable => version.pre.is_empty(),
            RustToolchainChannel::Nightly => version.pre.as_str() == "nightly",
            RustToolchainChannel::Beta => {
                version
                    .pre
                    .as_str()
                    .strip_prefix("beta.")
                    .is_some_and(|number| {
                        !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
                    })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RustSysrootProvenance {
    pub toolchain: RustToolchainIdentity,
    pub component: RustdocComponent,
    pub target: String,
    pub archive_sha256: String,
    pub archive_member: String,
}

/// A production receipt, retained in manifest identity rather than authored input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifiedSysrootReceipt {
    pub path: String,
    pub provenance: RustSysrootProvenance,
}

/// Artifact authority is carried by the production path, never authored JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactExtraction {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_sysroot: Vec<VerifiedSysrootReceipt>,
    pub kind: ArtifactExtractionKind,
    pub inputs: ArtifactExtractionInputs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArtifactExtractionInputs {
    Single { sha256: String },
    SourceSet { digest: String },
}

impl ArtifactExtraction {
    pub fn single(kind: ArtifactExtractionKind, sha256: &str) -> Self {
        Self {
            kind,
            verified_sysroot: Vec::new(),
            inputs: ArtifactExtractionInputs::Single {
                sha256: sha256.to_owned(),
            },
        }
    }

    pub fn source_set(kind: ArtifactExtractionKind, digest: &str) -> Self {
        Self {
            kind,
            verified_sysroot: Vec::new(),
            inputs: ArtifactExtractionInputs::SourceSet {
                digest: digest.to_owned(),
            },
        }
    }

    pub fn digest(&self) -> &str {
        match &self.inputs {
            ArtifactExtractionInputs::Single { sha256 } => sha256,
            ArtifactExtractionInputs::SourceSet { digest } => digest,
        }
    }
}

/// Original CSMI Python declaration-to-runtime correspondence evidence bound
/// to the native pack bytes that were compiled with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PythonCorrespondenceEvidence {
    /// SHA-256 of the normalized full authored pack, with the carrier retained
    /// and only this field blanked to avoid a recursive digest.
    pub native_sha256: String,
    pub declaration_artifact: crate::analyzer::semantic_model::csmi::CsmiArtifactSelector,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<PythonCorrespondenceSymbol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<PythonCorrespondenceMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<serde_json::Value>")]
    pub vocabulary_uses: Vec<crate::analyzer::semantic_model::csmi::CsmiVocabularyUse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<serde_json::Value>")]
    pub extension_facts: Vec<crate::analyzer::semantic_model::csmi::CsmiExtensionFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<serde_json::Value>")]
    pub completeness_statements:
        Vec<crate::analyzer::semantic_model::csmi::CsmiCompletenessStatement>,
    /// Original core completeness claims remain distinct from native pack
    /// completeness, which carries less scope and limitation detail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<serde_json::Value>")]
    pub core_completeness_statements:
        Vec<crate::analyzer::semantic_model::csmi::CsmiCompletenessStatement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<serde_json::Value>")]
    pub provenance_records: Vec<crate::analyzer::semantic_model::csmi::CsmiProvenanceRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_provenance: Option<crate::analyzer::semantic_model::csmi::LocalId>,
}

/// A CSMI symbol definition participating in Python correspondence. The
/// portable identity is independent of native declaration facts and IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PythonCorrespondenceSymbol {
    pub local_id: crate::analyzer::semantic_model::csmi::LocalId,
    pub identity: crate::analyzer::semantic_model::csmi::CsmiPortableSymbolIdentity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<crate::analyzer::semantic_model::csmi::LocalId>,
}

/// A typed relation between declaration and runtime CSMI symbol definitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PythonCorrespondenceMapping {
    pub declaration: crate::analyzer::semantic_model::csmi::LocalId,
    pub runtime: crate::analyzer::semantic_model::csmi::LocalId,
    pub relation: PythonCorrespondenceRelationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<serde_json::Value>")]
    pub conditions: Option<crate::analyzer::semantic_model::csmi::CsmiJson>,
}

/// Relation vocabulary from the CSMI Python 0.1 declaration-correspondence
/// profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PythonCorrespondenceRelationKind {
    Describes,
    Augments,
    ReplacesForTypeChecking,
}

/// Exact C/C++ portability evidence imported from the CSMI 0.1 C/C++ profile.
///
/// The vectors are sorted into a canonical order by the semantic-pack
/// compiler.  Their contents remain typed all the way through artifact
/// encoding and decoding so a consumer can distinguish an exact resolver
/// result from a missing or unsupported one without inspecting JSON values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppPortabilityEvidence {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolution_contexts: Vec<CppResolutionContextRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<CppPortableSymbolRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_aliases: Vec<CppTypeAliasEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub special_members: Vec<CppSpecialMemberEvidence>,
}

/// A complete resolver context and the exact digest used to refer to it from
/// alias and special-member facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppResolutionContextRecord {
    pub context_digest: String,
    pub language: CppLanguage,
    pub translation_unit: String,
    pub compile_arguments_digest: String,
    pub direct_headers: Vec<CppDirectHeader>,
    pub header_closure: CppHeaderClosure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CppLanguage {
    C,
    Cpp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CppHeaderClosure {
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppDirectHeader {
    pub include_name: String,
    pub artifact: CppArtifactSelector,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppArtifactSelector {
    pub purl: String,
    pub digests: Vec<CppArtifactDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppArtifactDigest {
    pub algorithm: CppDigestAlgorithm,
    pub coverage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonicalization: Option<String>,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CppDigestAlgorithm {
    Sha256,
}

/// A portable C++ symbol key retained alongside the native declaration id
/// that the Bifrost pack uses for references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppPortableSymbolRecord {
    pub native_id: String,
    pub key: CppPortableSymbolKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppPortableSymbolKey {
    pub artifact_selectors: Vec<CppArtifactSelector>,
    pub scheme: String,
    pub scheme_version: String,
    pub stability: CppIdentityStability,
    pub descriptors: Vec<CppSymbolDescriptor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CppIdentityStability {
    Portable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppSymbolDescriptor {
    pub role: CppDescriptorRole,
    pub name: String,
    pub disambiguator: String,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CppDescriptorRole {
    Namespace,
    Type,
    Callable,
}

/// A type alias fact keyed by the native alias declaration id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppTypeAliasEvidence {
    pub alias: String,
    pub target: CppCanonicalType,
    pub resolution_context: CppResolutionContextRef,
}

/// The CSMI resolution-profile reference carried by a C++ profile fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppResolutionContextRef {
    pub vocabulary: String,
    pub version: String,
    pub context_digest: String,
    pub language: CppLanguage,
    pub header_closure: CppHeaderClosure,
}

/// Closed canonical type tree for C++ identity.  Declared and template
/// primary references use native declaration ids whose complete portable keys
/// are retained in `CppPortabilityEvidence::symbols`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CppCanonicalType {
    Fundamental {
        name: CppFundamentalTypeName,
    },
    Declared {
        symbol: String,
    },
    TemplateSpecialization {
        primary: String,
        arguments: Vec<CppCanonicalType>,
    },
    Qualified {
        qualifiers: Vec<CppTypeQualifier>,
        r#type: Box<CppCanonicalType>,
    },
    Reference {
        reference_kind: CppReferenceKind,
        referent: Box<CppCanonicalType>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CppFundamentalTypeName {
    Char,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CppTypeQualifier {
    Const,
    Volatile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CppReferenceKind {
    Lvalue,
    Rvalue,
}

/// An exact copy/move special-member declaration identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppSpecialMemberEvidence {
    pub owner: String,
    pub member: String,
    pub operation: CppSpecialMemberOperation,
    pub signature: CppCallableSignature,
    pub member_disambiguator: String,
    pub resolution_context: CppResolutionContextRef,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CppSpecialMemberOperation {
    CopyConstructor,
    CopyAssignment,
    MoveConstructor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CppCallableSignature {
    pub callable_kind: CppCallableKind,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver: Option<CppCanonicalType>,
    pub parameters: Vec<CppCanonicalType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<CppCanonicalType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CppCallableKind {
    Constructor,
    Method,
}

impl CppPortabilityEvidence {
    pub(crate) fn normalize(&mut self) {
        self.resolution_contexts
            .sort_by(|left, right| left.context_digest.cmp(&right.context_digest));
        self.symbols
            .sort_by(|left, right| left.native_id.cmp(&right.native_id));
        self.type_aliases
            .sort_by(|left, right| left.alias.cmp(&right.alias));
        self.special_members.sort_by(|left, right| {
            (&left.owner, &left.member, &left.operation).cmp(&(
                &right.owner,
                &right.member,
                &right.operation,
            ))
        });
        for context in &mut self.resolution_contexts {
            context.direct_headers.sort_by_key(canonical_json_key);
            for header in &mut context.direct_headers {
                normalize_artifact_selector(&mut header.artifact);
            }
        }
        for symbol in &mut self.symbols {
            for selector in &mut symbol.key.artifact_selectors {
                normalize_artifact_selector(selector);
            }
            symbol
                .key
                .artifact_selectors
                .sort_by_key(canonical_json_key);
            for pair in symbol.key.descriptors.windows(2) {
                debug_assert!(
                    pair[0].role <= pair[1].role,
                    "descriptor roles are ordered by resolver ownership"
                );
            }
        }
        for alias in &mut self.type_aliases {
            normalize_cpp_type(&mut alias.target);
        }
        for member in &mut self.special_members {
            if let Some(receiver) = &mut member.signature.receiver {
                normalize_cpp_type(receiver);
            }
            for parameter in &mut member.signature.parameters {
                normalize_cpp_type(parameter);
            }
            if let Some(result) = &mut member.signature.result {
                normalize_cpp_type(result);
            }
        }
    }
}

fn canonical_json_key<T: Serialize>(value: &T) -> Vec<u8> {
    crate::analyzer::semantic_model::compact_json_bytes(value)
        .expect("C++ portability evidence is JSON serializable")
}

fn normalize_artifact_selector(selector: &mut CppArtifactSelector) {
    selector.digests.sort_by_key(canonical_json_key);
}

fn normalize_cpp_type(ty: &mut CppCanonicalType) {
    match ty {
        CppCanonicalType::Fundamental { .. } | CppCanonicalType::Declared { .. } => {}
        CppCanonicalType::TemplateSpecialization { arguments, .. } => {
            for argument in arguments {
                normalize_cpp_type(argument);
            }
        }
        CppCanonicalType::Qualified { qualifiers, r#type } => {
            qualifiers.sort_unstable();
            normalize_cpp_type(r#type);
        }
        CppCanonicalType::Reference { referent, .. } => normalize_cpp_type(referent),
    }
}

/// The distinct `Locator::Source` paths across a pack's declaration facts, in
/// strictly ascending order.
///
/// Only a producer whose `Locator::Source` paths are, by construction, entries
/// it actually parsed from a sources artifact may use this to populate
/// `AuthoredSemanticModelPack::carried_sources`; the call site is the claim.
pub fn carried_source_paths(shards: &[AuthoredShard]) -> Vec<String> {
    let mut paths: Vec<String> = shards
        .iter()
        .flat_map(|shard| match &shard.payload {
            AuthoredPayload::DeclarationFacts { types, members, .. } => types
                .iter()
                .map(|fact| &fact.locator)
                .chain(members.iter().map(|fact| &fact.locator))
                .filter_map(|locator| match locator {
                    Locator::Source { path, .. } => Some(path.clone()),
                    Locator::Artifact { .. } | Locator::Interchange { .. } => None,
                })
                .collect::<Vec<_>>(),
            AuthoredPayload::GeneratorRules { .. } | AuthoredPayload::ProcedureSummaries { .. } => {
                Vec::new()
            }
        })
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub name: String,
    pub version: String,
}

/// Shared identity lever for every dependency adapter.
pub fn dependency_production_revision() -> &'static str {
    static REVISION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let label = brokk_bifrost_core::lever_label!(
            "dependency-production-revision",
            "dependency-production-revision.tokens"
        );
        let (_, digest) = label
            .rsplit_once('/')
            .expect("lever label contains its digest");
        format!("dependency-production-{digest}")
    });
    REVISION.as_str()
}

impl Producer {
    /// Rotate dependency productions and read-free aliases without changing
    /// unrelated artifact producers or the generated-cache format.
    pub fn with_dependency_revision(mut self) -> Self {
        let separator = if self.version.contains('+') { "." } else { "+" };
        self.version = format!(
            "{}{separator}{}",
            self.version,
            dependency_production_revision()
        );
        self
    }

    pub fn has_current_dependency_revision(&self) -> bool {
        self.version.split_once('+').is_some_and(|(_, metadata)| {
            metadata
                .split('.')
                .any(|field| field == dependency_production_revision())
        })
    }

    #[doc(hidden)]
    pub fn for_name(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    /// Required for legacy schemas 2 through 7. Schemas 8 and later are admitted by the
    /// reader's supported-schema set and must omit this field.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null"
    )]
    #[schemars(with = "String")]
    pub bifrost: Option<String>,
    #[serde(default)]
    pub toolchains: Vec<VersionConstraint>,
}

impl Compatibility {
    fn engine_requirement(
        &self,
        schema_version: u32,
    ) -> Result<Option<VersionReq>, CompatibilityError> {
        if !SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS.contains(&schema_version) {
            return Err(CompatibilityError::UnsupportedSchema(schema_version));
        }
        match (schema_version, self.bifrost.as_deref()) {
            (2..=7, None) => Err(CompatibilityError::MissingLegacyRequirement),
            (2..=7, Some(requirement)) if requirement.trim().is_empty() => {
                Err(CompatibilityError::EmptyLegacyRequirement)
            }
            (2..=7, Some(requirement)) => VersionReq::parse(requirement)
                .map(Some)
                .map_err(|_| CompatibilityError::InvalidLegacyRequirement),
            (8.., Some(_)) => Err(CompatibilityError::ForbiddenRequirement),
            (8.., None) => Ok(None),
            _ => unreachable!("supported schema version was checked above"),
        }
    }

    /// Validate the compatibility shape promised by a native schema version.
    pub(crate) fn validate_for_schema(
        &self,
        schema_version: u32,
    ) -> Result<(), CompatibilityError> {
        self.engine_requirement(schema_version).map(|_| ())
    }

    /// Whether this compatibility shape admits the engine version. Malformed
    /// schema shapes are errors and are never interpreted as a wildcard.
    pub(crate) fn matches_engine(
        &self,
        schema_version: u32,
        engine_version: &Version,
    ) -> Result<bool, CompatibilityError> {
        Ok(self
            .engine_requirement(schema_version)?
            .is_none_or(|requirement| requirement.matches(engine_version)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompatibilityError {
    UnsupportedSchema(u32),
    MissingLegacyRequirement,
    EmptyLegacyRequirement,
    InvalidLegacyRequirement,
    ForbiddenRequirement,
}

impl std::fmt::Display for CompatibilityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedSchema(version) => {
                write!(
                    formatter,
                    "unsupported semantic-model schema version {version}"
                )
            }
            Self::MissingLegacyRequirement => {
                formatter.write_str("legacy schema requires compatibility.bifrost")
            }
            Self::EmptyLegacyRequirement => {
                formatter.write_str("legacy compatibility.bifrost must not be empty")
            }
            Self::InvalidLegacyRequirement => formatter
                .write_str("legacy compatibility.bifrost must be a semantic-version requirement"),
            Self::ForbiddenRequirement => {
                formatter.write_str("schema 8 and later forbid compatibility.bifrost")
            }
        }
    }
}

impl std::error::Error for CompatibilityError {}

fn deserialize_non_null<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod compatibility_tests {

    use crate::analyzer::semantic_model::model::Compatibility;

    use crate::analyzer::semantic_model::model::{
        SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION, SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS,
    };
    use semver::Version;

    #[brokk_bifrost_test_macros::hardwon(
        "#3815: semantic-pack admission rejected valid legacy shapes after schema-aware gating"
    )]
    #[test]
    fn compatibility_shape_preserves_legacy_gate_and_schema_eight_admission() {
        let engine = Version::parse("0.12.0").unwrap();
        let legacy: Compatibility = serde_json::from_value(serde_json::json!({
            "bifrost": ">=0.12.0, <0.13.0",
            "toolchains": []
        }))
        .unwrap();
        assert!(legacy.validate_for_schema(7).is_ok());
        assert!(legacy.matches_engine(7, &engine).unwrap());
        assert!(
            !legacy
                .matches_engine(7, &Version::parse("0.13.0").unwrap())
                .unwrap()
        );

        let native: Compatibility = serde_json::from_value(serde_json::json!({
            "toolchains": []
        }))
        .unwrap();
        assert!(native.validate_for_schema(8).is_ok());
        assert!(native.matches_engine(8, &engine).unwrap());
        assert!(native.validate_for_schema(9).is_ok());
        assert!(native.validate_for_schema(10).is_ok());
        assert!(native.validate_for_schema(11).is_ok());
        assert!(native.validate_for_schema(14).is_ok());
        assert!(native.matches_engine(9, &engine).unwrap());
        assert!(native.matches_engine(11, &engine).unwrap());
        let bytes = serde_json::to_value(&native).unwrap();
        assert!(bytes.get("bifrost").is_none());
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#3815: semantic-pack admission accepted malformed or mixed schema versions"
    )]
    #[test]
    fn compatibility_rejects_malformed_or_mixed_schema_shapes() {
        let engine = Version::parse("0.12.0").unwrap();
        let missing_legacy: Compatibility = serde_json::from_value(serde_json::json!({
            "toolchains": []
        }))
        .unwrap();
        assert!(missing_legacy.validate_for_schema(2).is_err());

        let empty_legacy: Compatibility = serde_json::from_value(serde_json::json!({
            "bifrost": "  ",
            "toolchains": []
        }))
        .unwrap();
        assert!(empty_legacy.validate_for_schema(7).is_err());

        let invalid_legacy: Compatibility = serde_json::from_value(serde_json::json!({
            "bifrost": "latest",
            "toolchains": []
        }))
        .unwrap();
        assert!(invalid_legacy.validate_for_schema(2).is_err());

        let mixed: Compatibility = serde_json::from_value(serde_json::json!({
            "bifrost": ">=0.0.0",
            "toolchains": []
        }))
        .unwrap();
        assert!(mixed.validate_for_schema(8).is_err());
        assert!(mixed.matches_engine(8, &engine).is_err());
        assert!(mixed.validate_for_schema(9).is_err());
        assert!(mixed.validate_for_schema(11).is_err());
        assert!(missing_legacy.matches_engine(11, &engine).unwrap());
        // The supported set is not contiguous: schema 23-25, 33-34, 36 and
        // 42 are absent, while 35 (typed input/output
        // components), 37 (summarized element paths), 38 (verified Rust
        // sysroot receipts), 39 (trait-member Self signatures), 40
        // (certified Rust API stability), 41 (method type-parameter bounds),
        // 43 (distinct class finality), 44 (target-independent family claims),
        // and 45 (interior-mutability and generic-parameter claims)
        // are present. Derive the newest entry from the latest-supported
        // constant so a stale maximum fails here.
        assert_eq!(
            SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS,
            (2..=22)
                .chain([
                    26, 27, 28, 29, 30, 31, 32, 35, 37, 38, 39, 40, 41, 43, 44, 45
                ])
                .chain([SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION])
                .collect::<Vec<_>>()
        );

        assert!(
            serde_json::from_value::<Compatibility>(serde_json::json!({
                "bifrost": null,
                "toolchains": []
            }))
            .is_err()
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VersionConstraint {
    pub name: String,
    pub requirement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_artifact_approximation: Option<RustArtifactApproximation>,
}

impl Provenance {
    /// Close-match dependency artifacts carry an explicit pinned X and
    /// activation range. This excludes the separate unpinned-stdlib
    /// approximation route, whose shards may also have `approximate = true`.
    pub fn is_close_match_approximation(&self) -> bool {
        self.rust_artifact_approximation.is_some()
    }
}

/// The pinned artifact side of an approximate Rust declaration pack. The
/// resolved Cargo version and direction are computed when this pack activates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RustArtifactApproximation {
    pub built_from_version: String,
    pub built_from_features: Vec<String>,
    pub built_from_cfgs: Vec<String>,
    pub target: String,
    pub format_version: u32,
    pub toolchain: String,
    pub docsrs_build: bool,
    pub original_sha256: String,
    pub produced_sha256: String,
    pub activation_version_requirement: String,
    pub mismatch_kinds: Vec<RustArtifactMismatchKind>,
    pub selection_rule_id: String,
    pub selection_rule_version: u32,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RustArtifactMismatchKind {
    VersionNearby,
    FeatureSuperset,
    FormatConverted,
}

impl RustArtifactApproximation {
    /// The resolved Y is deliberately supplied at activation, never pinned in
    /// the pack built from X. Both the report and policy advisory use this.
    pub fn activation_reason(&self, resolved: &semver::Version) -> Result<String, String> {
        let built = semver::Version::parse(&self.built_from_version)
            .map_err(|error| format!("invalid built-from Rust artifact version: {error}"))?;
        if self.selection_rule_id != "cargo-compatible-nearest" || self.selection_rule_version != 1
        {
            return Err("unsupported Rust artifact approximation selection rule".into());
        }
        let requirement = semver::VersionReq::parse(&self.activation_version_requirement)
            .map_err(|error| format!("invalid Rust artifact activation range: {error}"))?;
        if !requirement.matches(&built) || !requirement.matches(resolved) {
            return Err("Rust artifact activation range excludes X or Y".into());
        }
        let same_family = if !built.pre.is_empty() || !resolved.pre.is_empty() {
            built == *resolved
        } else if built.major > 0 {
            built.major == resolved.major
        } else if built.minor > 0 {
            built.major == resolved.major && built.minor == resolved.minor
        } else {
            built == *resolved
        };
        if !same_family {
            return Err("Rust artifact activation crosses a Cargo breaking boundary".into());
        }
        let direction = match built.cmp(resolved) {
            std::cmp::Ordering::Less => "older_artifact",
            std::cmp::Ordering::Greater => "newer_artifact",
            std::cmp::Ordering::Equal => "same_version",
        };
        let mut kinds = self
            .mismatch_kinds
            .iter()
            .map(|kind| match kind {
                RustArtifactMismatchKind::VersionNearby => "version_nearby",
                RustArtifactMismatchKind::FeatureSuperset => "feature_superset",
                RustArtifactMismatchKind::FormatConverted => "format_converted",
            })
            .collect::<Vec<_>>();
        if built != *resolved && !kinds.contains(&"version_nearby") {
            kinds.push("version_nearby");
        }
        let kinds = kinds.join(",");
        Ok(format!(
            "declaration_artifact_version_approximate built_from={} resolved={} direction={} mismatch_kinds={} rule={}@{}",
            self.built_from_version,
            resolved,
            direction,
            kinds,
            self.selection_rule_id,
            self.selection_rule_version,
        ))
    }
}

#[cfg(test)]
mod rust_approximation_provenance_tests {
    use super::{Provenance, RustArtifactApproximation};

    #[test]
    fn exact_pack_provenance_keeps_its_existing_bytes() {
        let provenance = Provenance {
            source: "registry:widget".to_owned(),
            revision: Some("abc123".to_owned()),
            rust_artifact_approximation: None,
        };
        assert_eq!(
            serde_json::to_string(&provenance).unwrap(),
            r#"{"source":"registry:widget","revision":"abc123"}"#,
        );
    }

    #[test]
    fn approximation_reason_is_stable_for_same_y_and_changes_with_y() {
        let record = RustArtifactApproximation {
            built_from_version: "0.4.23".to_owned(),
            built_from_features: vec!["std".to_owned()],
            built_from_cfgs: vec!["docsrs".to_owned()],
            target: "x86_64-unknown-linux-gnu".to_owned(),
            format_version: 61,
            toolchain: "nightly-2026-08-24".to_owned(),
            docsrs_build: true,
            original_sha256: "11".repeat(32),
            produced_sha256: "11".repeat(32),
            activation_version_requirement: ">=0.4.0, <0.5.0".to_owned(),
            mismatch_kinds: Vec::new(),
            selection_rule_id: "cargo-compatible-nearest".to_owned(),
            selection_rule_version: 1,
        };
        let y1 = semver::Version::parse("0.4.25").unwrap();
        let y2 = semver::Version::parse("0.4.26").unwrap();
        let warm = record.activation_reason(&y1).unwrap();
        assert_eq!(warm, record.activation_reason(&y1).unwrap());
        assert_ne!(warm, record.activation_reason(&y2).unwrap());
        assert!(warm.contains("built_from=0.4.23 resolved=0.4.25 direction=older_artifact"));
        assert!(warm.contains("mismatch_kinds=version_nearby"));
        assert!(
            !record
                .activation_reason(&semver::Version::parse("0.4.23").unwrap())
                .unwrap()
                .contains("version_nearby")
        );
        let outside = semver::Version::parse("0.5.0").unwrap();
        assert!(record.activation_reason(&outside).is_err());
        let mut invalid = record.clone();
        invalid.selection_rule_version += 1;
        assert!(invalid.activation_reason(&y1).is_err());
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Partial,
    Fenced,
    Complete,
}

impl Completeness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Partial => "partial",
            Self::Fenced => "fenced",
            Self::Complete => "complete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Safety {
    #[serde(default)]
    pub generated_code_only: bool,
    #[serde(default)]
    pub review_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredShard {
    pub id: String,
    pub activation: Vec<ActivationSelector>,
    pub payload: AuthoredPayload,
    /// Runtime-global and keyed-read contracts are a shard companion rather
    /// than declarations. Keeping them beside the activation selectors makes
    /// the active snapshot own the same applicability and provenance boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_values: Option<RuntimeValuesPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_contracts: Option<RuntimeContractsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_flows: Option<CollectionFlowsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_yields: Option<DeferredYieldsPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditional_type_refinements: Option<ConditionalTypeRefinementsPayload>,
    /// Native callable-value facts and scoped producer coverage. This is a
    /// schema-ten companion so older shards keep their historical wire shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callable_values: Option<CallableValuesPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssemblyReference {
    pub name: String,
    pub version: String,
    pub culture: Option<String>,
    pub public_key_token: Option<String>,
}

impl AssemblyReference {
    /// CLI versions have exactly four unsigned 16-bit components. Share this
    /// value interpretation between admission and query-time unification.
    pub fn version_components(&self) -> Option<[u16; 4]> {
        let mut parts = self.version.split('.');
        let version = [
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        ];
        parts.next().is_none().then_some(version)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeForwardFact {
    pub name: String,
    /// The root ExportedType's TypeNamespace; empty means global namespace.
    /// Nested exports inherit this value from their outer chain.
    pub namespace: String,
    pub outer: Option<String>,
    pub target: AssemblyReference,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredPayload {
    DeclarationFacts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assembly_identity: Option<AssemblyReference>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        type_forwards: Vec<TypeForwardFact>,
        #[serde(default)]
        types: Vec<TypeFact>,
        #[serde(default)]
        members: Vec<MemberFact>,
        #[serde(default)]
        relations: Vec<RelationFact>,
    },
    GeneratorRules {
        rules: Vec<GeneratorRule>,
    },
    ProcedureSummaries {
        summaries: Vec<AuthoredProcedureSummary>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredProcedureSummary {
    pub id: String,
    pub target: AuthoredProcedureTarget,
    pub completeness: Completeness,
    /// Reviewed claim that this procedure and its transitive behavior do not
    /// write, publish, or escape ordinary program storage, or invoke an
    /// unaccounted callback. Synchronization bookkeeping named by
    /// `concurrency_effects` is outside this claim.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub ordinary_heap_unchanged: bool,
    /// The author's explicit claim that every implementation of this member
    /// outside the workspace conforms to this summary (#2371).
    ///
    /// This is a statement about the member's *implementations*, not about this
    /// summary's own coverage of its target, so it is deliberately not inherited
    /// from `completeness: complete`. Only a summary carrying it can discharge a
    /// call's residual dynamic-dispatch arm, and only after the workspace
    /// implementors of the same declaring member have been enumerated.
    ///
    /// Serialized only when claimed, so adding the field leaves the content
    /// digest of every summary that does not claim it unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub covers_overrides: bool,
    /// The author's explicit claim that this procedure has no normal
    /// continuation. Omission or `false` makes no claim; only `true` may remove
    /// normal control after exact runtime agreement.
    ///
    /// Serialized only when claimed, so adding the field leaves the content
    /// digest of every existing summary unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub normal_continuation_absent: bool,
    /// Number of normal result ports the target returns. It is required when
    /// `result_contracts`, `result_use_obligations`, or
    /// `conditional_result_refinements` is non-empty so
    /// the compiler can reject invalid ordinals without materializing a source
    /// declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_result_count: Option<u32>,
    #[serde(default)]
    pub locations: Vec<AuthoredSummaryLocation>,
    pub transfers: Vec<AuthoredSummaryTransfer>,
    /// Coverage of one source universe into one whole normal-result port.
    /// This never closes effects, exceptions, heap state, or the whole callable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_partitions: Vec<NormalResultTransferPartition>,
    #[serde(default)]
    pub effects: Vec<AuthoredSummaryEffect>,
    /// Reviewed concurrency semantics for this exact callable. These effects
    /// name receiver or parameter ports and are projected at an applicable
    /// call site; they do not add value-flow edges to `effects`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrency_effects: Vec<AuthoredConcurrencyEffect>,
    /// Effects performed when a callable returned in this result ordinal is
    /// invoked. The callable is bound only from this exact normal result, and
    /// its effects name ports of this producer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_callables: Vec<AuthoredReturnedCallable>,
    /// Reviewed claim that this procedure neither synchronizes with
    /// caller-visible memory nor retains caller-visible memory for concurrent
    /// work. This is independent of `ordinary_heap_unchanged`: it says nothing
    /// about ordinary synchronous reads or writes by the procedure.
    ///
    /// Only a complete summary with no `concurrency_effects` may make this
    /// claim. Omission or `false` leaves the call boundary unknown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub no_concurrency_effects: bool,
    /// Namespaced effect identifiers the reviewed pack attributes to this exact
    /// procedure identity (#2437), for example `acme.network_io`.
    ///
    /// These are declarations *about* the procedure, not dataflow ports: unlike
    /// `effects`, they carry no input, output, or callee and are never lowered
    /// into the summary's transfer graph. They exist so a policy can ask "does
    /// this call perform this effect?" without new analyzer code.
    ///
    /// Serialized only when non-empty, so adding the field leaves the content
    /// digest of every summary that does not declare an effect unchanged --
    /// the same discipline `covers_overrides` uses above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_effects: Vec<AuthoredDeclaredEffect>,
    /// Reviewed receiver effects and exhaustive lifecycle claims (#9431).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_effects: Vec<AuthoredSubjectEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_coverage: Vec<AuthoredLifecycleCoverage>,
    /// Reviewed predicates required of this exact procedure invocation's
    /// inputs. Omission means operation preconditions were not reviewed; a
    /// present empty list means the procedure was reviewed and requires none.
    ///
    /// Serialized only when reviewed so adding this field leaves every
    /// existing authored summary's canonical bytes and content digest
    /// unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<AuthoredOperationPrecondition>>,
    /// Reviewed conditions under which one normal result is valid to consume.
    /// A contract may name a separate condition result, as in a Go
    /// `(resource, error)` API, or state a validity predicate directly on the
    /// protected result. The relation is explicit because return shape alone
    /// does not establish either contract.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_contracts: Vec<AuthoredResultContract>,
    /// Reviewed requirement to use or inspect a normal result. This is
    /// independent of the conditions under which a result is valid to consume.
    /// Omission makes no claim about a discarded result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_use_obligations: Vec<AuthoredResultUseObligation>,
    /// Reviewed effects that one boolean normal-result outcome has on a
    /// predicate over a parameter. A negative proof effect says only that the
    /// outcome does not prove the named predicate; it does not establish the
    /// opposite runtime value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_result_refinements: Vec<AuthoredConditionalResultRefinement>,
    /// Outcome-sensitive writes through one pointer-like parameter. The
    /// target is deliberately one-step: deeper access paths require explicit
    /// location machinery rather than an encoded path string.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_indirect_writes: Vec<AuthoredConditionalIndirectWrite>,
    /// Reviewed predicates established for parameters whenever this procedure
    /// returns normally. These are path postconditions, not unconditional
    /// claims about the argument at call entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_refinements: Vec<AuthoredNormalReturnRefinement>,
    /// Reviewed class assertions established for a subject parameter whenever
    /// this procedure returns normally. The class parameter is the argument
    /// whose runtime class the subject is asserted to have.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_type_refinements: Vec<AuthoredNormalReturnTypeRefinement>,
    /// Reviewed identity of a class decorator or decorator factory.  This is
    /// intentionally optional: omission does not assert anything about the
    /// decorator's behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_decorator_identity: Option<AuthoredClassDecoratorIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NormalResultTransferPartition {
    pub source: TransferPartitionSource,
    pub normal_result: u32,
    pub status: TransferPartitionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<TransferPartitionLimitation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<String>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransferPartitionSource {
    AllInputs,
    InputReceiver,
    InputParameter { ordinal: u32 },
    InputCapture { symbol: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransferPartitionStatus {
    Unknown,
    Partial,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferPartitionLimitation {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredConditionalResultRefinement {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    pub outcome: bool,
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    pub predicate: AuthoredResultPredicate,
    pub proof_effect: AuthoredPredicateProofEffect,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredConditionalIndirectWrite {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    pub outcome: bool,
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    pub target: AuthoredIndirectWriteTarget,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredIndirectWriteTarget {
    Pointee,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredPredicateProofEffect {
    Establishes,
    DoesNotEstablish,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredNormalReturnRefinement {
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    pub predicate: AuthoredResultPredicate,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredNormalReturnTypeRefinement {
    #[schemars(range(max = 65535))]
    pub parameter_ordinal: u32,
    #[schemars(range(max = 65535))]
    pub class_parameter_ordinal: u32,
    /// Exact receiver members that must remain bound to the modeled owner for
    /// this refinement's normal-return claim to hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_receiver_members: Vec<String>,
}

/// A reviewed claim that one exact decorator preserves the class identity
/// needed by class-set analysis. `direct` describes a decorator applied to
/// the implicit class argument. A present `factory_keywords` list describes
/// a factory call with only the named literal-boolean keyword arguments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredClassDecoratorIdentity {
    pub direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factory_keywords: Option<Vec<AuthoredClassDecoratorKeyword>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredClassDecoratorKeyword {
    pub name: String,
    pub allowed_values: Vec<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredResultContract {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    /// A separate result whose reviewed predicate establishes that the
    /// protected result is valid. Omit this together with `predicate` when
    /// validity is expressed directly by `result_success_predicate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = 65535))]
    pub condition_result_ordinal: Option<u32>,
    /// The predicate required of `condition_result_ordinal`. This field and
    /// the condition ordinal must be present or absent together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate: Option<AuthoredResultPredicate>,
    /// The reviewed predicate that makes the protected result valid. For a
    /// paired contract, this is an optional correlation that independently
    /// proves the separate condition predicate. For a direct contract, this
    /// is the validity predicate and is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_success_predicate: Option<AuthoredResultPredicate>,
    /// Reviewed member behavior carried by this exact result port. This lets a
    /// pack describe a resource returned by a multi-result API without
    /// attributing the same protocol to the other result ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_contracts: Vec<AuthoredResultMemberContract>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResultUseObligationKind {
    /// A returned pure transformation value has no effect when discarded.
    PureTransformationValue,
    /// A returned status communicates a fallible outcome that needs inspection.
    FallibleStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredResultUseObligation {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    pub kind: ResultUseObligationKind,
    /// The reviewed value that reports failure. Required for a fallible
    /// status and absent for a pure transformation result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_predicate: Option<AuthoredResultPredicate>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredResultMemberContract {
    pub member: String,
    #[schemars(range(max = 65535))]
    pub parameter_count: u32,
    pub completeness: Completeness,
    /// Reviewed predicates required of this exact member operation's inputs.
    /// Omission means operation preconditions were not reviewed; a present
    /// empty list means the operation was reviewed and requires none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<AuthoredOperationPrecondition>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_effects: Vec<AuthoredDeclaredEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredOperationPrecondition {
    pub input: AuthoredSummaryInput,
    pub predicate: AuthoredResultPredicate,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredResultPredicate {
    Null,
    NonNull,
    True,
    False,
    Eof,
    #[serde(rename = "nonzero")]
    NonZero,
    MinusOne,
}

/// One namespaced effect a reviewed pack attributes to a procedure (#2437).
///
/// `id` is a namespaced identifier (`vendor.effect`); the namespace separator is
/// required so two vendors can ship packs without colliding on bare words like
/// `write`.
/// One reviewed effect of a procedure on its receiver at one exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSubjectEffect {
    pub id: String,
    pub effect: String,
    pub subject: AuthoredCoverageSubject,
    pub exit: AuthoredSummaryExitKind,
    pub condition: AuthoredCoverageCondition,
    pub timing: DeclaredEffectTiming,
    pub certainty: DeclaredEffectCertainty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredCoverageSubject {
    Receiver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredCoverageCondition {
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredEventSet {
    pub name: String,
    pub version: u32,
    pub effects: Vec<String>,
}

/// Exhaustive reviewed receiver effects from this event set at this exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredLifecycleCoverage {
    pub id: String,
    pub event_set: AuthoredEventSet,
    pub subject: AuthoredCoverageSubject,
    pub exit: AuthoredSummaryExitKind,
    pub witnesses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredDeclaredEffect {
    pub id: String,
    pub timing: DeclaredEffectTiming,
    pub certainty: DeclaredEffectCertainty,
}

/// When the declared effect happens relative to the call that triggers it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredEffectTiming {
    /// The effect happens before the call returns.
    Immediate,
    /// The call schedules the effect; it happens after the call returns.
    Deferred,
    /// The pack asserts the effect without claiming when it happens.
    Unknown,
}

/// How firmly the reviewed pack claims the effect occurs.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredEffectCertainty {
    /// Every execution of the procedure performs the effect.
    Definite,
    /// Some execution of the procedure may perform the effect.
    Possible,
}

// `authored_procedure_target_identity` is the one reader of the rule below.
// Every index and match site goes through it instead of splitting `symbol`
// itself, so the authored side and `modeled_procedure_key` agree by
// construction (#2610).
/// The exact declaration one reviewed summary speaks for.
///
/// `symbol` has two authored forms, and they differ in what supplies the
/// procedure's owner. A qualified symbol names its own owner, so `Acme.run` at
/// `path: "src/acme.ts"` keys on owner `Acme` and member `run`; the path is
/// provenance and the artifact locator, and does not enter the identity. A
/// bare symbol is a module-level declaration, which has no owner in its name at
/// all: the module the `path` names is its owner, so `run` at
/// `path: "src/run.ts"` keys on owner `src/run` and member `run`, the path with
/// its extension removed. The bare form is the only one available for a
/// top-level function in a language that qualifies nothing by package, such as
/// JavaScript, TypeScript, or Ruby.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredProcedureTarget {
    pub path: String,
    pub symbol: String,
    #[serde(default)]
    pub has_receiver: bool,
    /// Whether the final formal parameter accepts zero or more actual
    /// arguments. `parameter_count` includes that final variadic formal, so a
    /// variadic target accepts at least `parameter_count - 1` actual arguments.
    /// Semantic claims may currently reference only the fixed prefix: the
    /// validator rejects a port or refinement that names the variadic tail.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub variadic: bool,
    pub parameter_count: u32,
    /// Structured ordinary formals used to bind exact call actuals to this
    /// summary. Empty preserves legacy exact-arity behavior. Non-empty values
    /// must describe every fixed formal in declaration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formals: Vec<AuthoredProcedureFormal>,
}

/// One structured ordinary formal in an authored procedure-summary target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredProcedureFormal {
    pub name: String,
    /// Whether the formal is bound by a declared default when no actual binds it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub optional: bool,
    #[serde(default)]
    pub passing_mode: AuthoredProcedureFormalPassingMode,
    /// Which direct actual domain this repeating formal absorbs. Omission
    /// means an ordinary single-value formal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variadic_kind: Option<AuthoredProcedureFormalVariadicKind>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredProcedureFormalPassingMode {
    PositionalOnly,
    #[default]
    PositionalOrNamed,
    NamedOnly,
}

impl AuthoredProcedureFormalPassingMode {
    pub const fn accepts_positional(self) -> bool {
        !matches!(self, Self::NamedOnly)
    }

    pub const fn accepts_named(self) -> bool {
        !matches!(self, Self::PositionalOnly)
    }
}

/// The direct argument domain a structured rest formal accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredProcedureFormalVariadicKind {
    Positional,
    Keyword,
    Both,
}

impl AuthoredProcedureFormalVariadicKind {
    pub const fn accepts_positional(self) -> bool {
        matches!(self, Self::Positional | Self::Both)
    }

    pub const fn accepts_named(self) -> bool {
        matches!(self, Self::Keyword | Self::Both)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSummaryLocation {
    pub id: String,
    pub location_kind: AuthoredSummaryLocationKind,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSummaryLocationKind {
    Capture,
    Heap,
}

/// A typed component path shared by authored summary inputs and outputs.
pub type SummaryEndpointPath = Box<[crate::analyzer::semantic::PatternProjectionStep]>;

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryInput {
    Receiver {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Parameter {
        #[schemars(range(max = 65535))]
        ordinal: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryOutput {
    NormalReturn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    IndexedNormalReturn {
        #[schemars(range(max = 65535))]
        ordinal: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Receiver {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Capture {
        location: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    Heap {
        location: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
    ExceptionalReturn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<SummaryEndpointPath>,
    },
}

impl AuthoredSummaryInput {
    pub fn path(&self) -> Option<&SummaryEndpointPath> {
        match self {
            Self::Receiver { path } | Self::Parameter { path, .. } => path.as_ref(),
        }
    }
}

impl AuthoredSummaryOutput {
    pub fn path(&self) -> Option<&SummaryEndpointPath> {
        match self {
            Self::NormalReturn { path }
            | Self::IndexedNormalReturn { path, .. }
            | Self::Receiver { path }
            | Self::Capture { path, .. }
            | Self::Heap { path, .. }
            | Self::ExceptionalReturn { path } => path.as_ref(),
        }
    }
}

/// A value identity port on a procedure summary, usable for either an input
/// or a normal result when a concurrency effect names the channel to close.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryPort {
    Input { input: AuthoredSummaryInput },
    Output { output: AuthoredSummaryOutput },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredReturnedCallable {
    #[schemars(range(max = 65535))]
    pub result_ordinal: u32,
    /// The declared effects occur on the first invocation only. If the
    /// invocation cannot be proved unique, the solver keeps its effect open.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub at_most_once: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrency_effects: Vec<AuthoredConcurrencyEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoredSummaryTransfer {
    pub input: AuthoredSummaryInput,
    pub exit_kind: AuthoredSummaryExitKind,
    pub output: AuthoredSummaryOutput,
    /// Optional value/identity relationship and selected operation for this
    /// transfer's ports. Omission is unreviewed and supplies taint dependency
    /// only, without object identity. On a receiver-to-normal-return transfer,
    /// Conversion with Identity means the result denotes the receiver object.
    /// Summary transfers are never lowered to IR Transfer edges; the IR rule
    /// that separates storage identity does not apply here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_transfer: Option<SummaryValueTransfer>,
}

/// Typed value/identity semantics attached to one procedure-summary
/// transfer. This is intentionally separate from the core transfer endpoints
/// so a consumer can distinguish value-flow coverage from profile coverage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SummaryValueTransfer {
    pub kind: SummaryValueTransferKind,
    pub operation: SummaryValueTransferOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SummaryValueTransferKind {
    Copy {},
    AggregateCopy {},
    Move {
        invalidation: SummaryMoveInvalidation,
    },
    Conversion {
        preservation: SummaryValuePreservation,
    },
    Boxing {},
    Unboxing {},
}

impl SummaryValueTransferKind {
    /// Whether member paths are preserved. False means no proof, rather than
    /// proof that contents change; consumers must retain component uncertainty.
    pub const fn preserves_member_contents(&self) -> bool {
        match self {
            Self::Copy {} | Self::AggregateCopy {} | Self::Move { .. } => true,
            Self::Conversion { preservation } => match preservation {
                SummaryValuePreservation::Identity => true,
                SummaryValuePreservation::Preserving
                | SummaryValuePreservation::Changing
                | SummaryValuePreservation::Unknown => false,
            },
            Self::Boxing {} | Self::Unboxing {} => false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SummaryMoveInvalidation {
    Invalidated,
    Unknown,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SummaryValuePreservation {
    /// On a receiver-to-normal-return summary transfer, the result denotes
    /// the receiver object. Summary transfers are never lowered to IR Transfer
    /// edges, whose storage-separating rule does not apply here.
    Identity,
    Preserving,
    Changing,
    Unknown,
}

/// The selected operation behind one value transfer. An implicit operation
/// names the exact stable member declaration id; it never carries a display
/// name or rendered signature. Unknown operation identity remains typed and
/// carries the reason it could not be established.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SummaryValueTransferOperation {
    None {},
    Implicit {
        member: String,
    },
    Unknown {
        limitation: SummaryValueTransferLimitation,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SummaryValueTransferLimitation {
    pub kind: SummaryValueTransferLimitationKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SummaryValueTransferLimitationKind {
    BudgetExhausted,
    Cancelled,
    Unsupported,
    UnresolvedIdentity,
    AmbiguousIdentity,
    IncompleteInput,
    Other,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSummaryExitKind {
    Normal,
    Exceptional,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredSummaryEffect {
    Allocation {
        event: String,
        output: AuthoredSummaryOutput,
    },
    Call {
        event: String,
        callee: String,
    },
    Escape {
        event: String,
        input: AuthoredSummaryInput,
    },
    UnknownCall {
        event: String,
        input: AuthoredSummaryInput,
    },
    UnknownCallBoundary {
        event: String,
    },
    AmbiguousCall {
        event: String,
        input: AuthoredSummaryInput,
        candidates: Vec<String>,
    },
    /// Remove the named labels as a tainted value crosses this input-to-output
    /// transfer. This is the shipped-pack mirror of the policy-local
    /// `(sanitize :removes [LABEL...])` effect (#1923). The `input` and `output`
    /// ports identify a declared transfer; the effect neutralizes the named
    /// labels on that modeled flow and leaves every other label flowing.
    Sanitize {
        input: AuthoredSummaryInput,
        output: AuthoredSummaryOutput,
        removes: Vec<String>,
    },
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthoredConcurrencyEffect {
    Unsupported {
        protocol: String,
    },
    TaskSpawn {
        callable: AuthoredSummaryInput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<AuthoredSummaryInput>,
        /// The spawn condition this modeled call establishes itself.
        ///
        /// `None` is the plain spawn (`errgroup.Group.Go`,
        /// `sync.WaitGroup.Go`, `time.AfterFunc`): the callable starts on
        /// every path that reaches the call's continuation. `call_result_true`
        /// is the conditional-spawn contract (`errgroup.Group.TryGo`): the
        /// call starts the callable exactly when its boolean result reports
        /// that it did, and starts nothing otherwise, so the spawned task is
        /// an event on the paths where the call's result is established true
        /// and no event on the paths where it is established false or never
        /// consumed. The task's cardinality is therefore at most one per
        /// call, and a group join covers whatever the call started.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<AuthoredTaskSpawnCondition>,
        /// The timer object this spawn call returns, when the spawned
        /// callback belongs to a cancellable timer (`time.AfterFunc`).
        ///
        /// Only a normal-return port can name it: the timer is the
        /// construction call's own result, and its identity is what a later
        /// `timer_stop` or `timer_reset` on the same object binds against.
        /// Spawns without a timer (`errgroup.Group.Go`,
        /// `sync.WaitGroup.Go`, `errgroup.Group.TryGo`) omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timer: Option<AuthoredSummaryOutput>,
    },
    TaskJoin {
        group: AuthoredSummaryInput,
    },
    /// One `sync.Once.Do` call. `once` names the object whose completion
    /// state guards the callable, and `callable` names the callback that runs
    /// at most once per object. The completion of that single execution
    /// synchronizes before the return of every `Do` on the same object,
    /// including a panic exit, which the package documentation treats as a
    /// return.
    OnceDo {
        once: AuthoredSummaryInput,
        callable: AuthoredSummaryInput,
    },
    LockAcquire {
        lock: AuthoredSummaryInput,
        mode: AuthoredLockMode,
        /// The acquisition condition this modeled call establishes itself.
        ///
        /// `None` is the plain blocking acquire (`sync.Mutex.Lock`): the lock is
        /// held on every path that reaches the call's continuation. `call_result_true`
        /// is the try-acquire contract (`sync.Mutex.TryLock`, `sync.RWMutex.TryLock`,
        /// `sync.RWMutex.TryRLock`): the call either acquires the receiver lock in
        /// `mode` and reports `true`, or acquires nothing and reports `false`, so
        /// the acquisition is an event on the paths where the call's boolean
        /// result is established true and no event on the paths where it is
        /// established false or never consumed. Per the Go memory model, the
        /// successful acquire synchronizes with the matching release and the
        /// failed call publishes nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition: Option<AuthoredLockCondition>,
    },
    LockRelease {
        lock: AuthoredSummaryInput,
        mode: AuthoredLockMode,
    },
    WaitGroupAdd {
        group: AuthoredSummaryInput,
        delta: AuthoredSummaryInput,
    },
    WaitGroupDone {
        group: AuthoredSummaryInput,
    },
    WaitGroupWait {
        group: AuthoredSummaryInput,
    },
    Atomic {
        location: AuthoredSummaryInput,
        operation: AuthoredAtomicOperation,
    },
    /// Bind one condition variable to the locker it waits on.
    ///
    /// Go's `sync.NewCond(l)` stores `l` in the exported `Cond.L` field for the
    /// lifetime of the condition variable. `Wait` releases exactly that locker,
    /// suspends, and re-acquires it before returning, so the association is
    /// stated once at construction and consumed by every later protocol effect.
    CondBind {
        condition: AuthoredSummaryOutput,
        lock: AuthoredSummaryInput,
    },
    /// `(*sync.Cond).Wait`: release the associated locker, suspend, re-acquire.
    CondWait {
        condition: AuthoredSummaryInput,
    },
    /// `(*sync.Cond).Signal` / `Broadcast`: wake one or every suspended waiter.
    CondNotify {
        condition: AuthoredSummaryInput,
        waiters: AuthoredCondWaiters,
    },
    /// One `sync.Map` entry operation on the (map, key) entry named by the
    /// exact receiver and key inputs (issue #3370).
    ///
    /// The map's own state is internally synchronized and is never an
    /// ordinary access, and a stored value keeps its own identity, so the
    /// model carries the operation's read/write classification instead of an
    /// ordinary-map approximation. Per the package documentation, a write
    /// operation synchronizes before any read operation that observes its
    /// effect; the solver binds the observation through structured guard
    /// facts on the documented boolean results.
    SyncMap {
        map: AuthoredSummaryInput,
        /// The key input naming the entry. `Clear` names no key because it
        /// writes every entry of the map.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<AuthoredSummaryInput>,
        operation: AuthoredSyncMapOperation,
    },
    /// One `(*time.Timer).Stop` call on the `timer` object (issue #3382).
    ///
    /// The cancellation contract is intrinsic to the effect: when the call's
    /// boolean result is established true by a structured guard, the
    /// `time.AfterFunc` callback for that exact timer did not and will not
    /// run, so the guard's true arm never executes concurrently with it. The
    /// false arm, dead paths, and unconsumed results establish nothing, and a
    /// stop on another timer binds nothing. The stop itself orders nothing:
    /// it is neither a join nor a lock, only proof of absence.
    TimerStop {
        timer: AuthoredSummaryInput,
    },
    /// One `(*time.Timer).Reset` call on the `timer` object (issue #3382).
    ///
    /// Reset re-arms the timer: for an `AfterFunc` timer it reschedules the
    /// callback, or schedules it to run again. A reset therefore voids the
    /// `timer_stop` cancellation for every path that passes through it after
    /// the establishing stop. Like the stop, the reset orders nothing by
    /// itself.
    TimerReset {
        timer: AuthoredSummaryInput,
    },
    /// Close the channel identity named by a structured procedure port.
    ChannelClose {
        channel: AuthoredSummaryPort,
        /// The channel identity is unique to this result instance.
        fresh: bool,
    },
    /// Close the channel identity from a runtime task. This carries no
    /// sequencing from the modeled caller into that task; ordering is through
    /// the channel receive only.
    ChannelCloseAsync {
        channel: AuthoredSummaryPort,
        /// The channel identity is unique to this result instance.
        fresh: bool,
    },
    /// When a close reaches `source`, close `target` as part of that same
    /// close operation. This models exact parent-to-derived channel links.
    ChannelClosePropagate {
        source: AuthoredSummaryPort,
        target: AuthoredSummaryPort,
        /// The target channel identity is unique to the derived result.
        target_fresh: bool,
    },
    /// One `testing.T.Run` call (issue #3383). `callable` names the subtest
    /// callback and `group` names the parent test node. The callback runs as
    /// one subtest task on every path that reaches the call; the call joins
    /// that task and its subtest-cleanup subtree exactly when no execution
    /// of the callback calls `Parallel` on its own parameter, and joins
    /// nothing otherwise. Parallel siblings of one parent may run in
    /// parallel with each other and with nothing else of the parent body.
    SubtestRun {
        callable: AuthoredSummaryInput,
        group: AuthoredSummaryInput,
    },
    /// One `testing.T.Parallel` call (issue #3383). `receiver` names the test
    /// node being marked. The call creates no task and orders nothing by
    /// itself; the enclosing `Run` consumes it as classification evidence
    /// for its callback. Only a call on the callback's own parameter marks
    /// the subtest parallel.
    SubtestParallel {
        receiver: AuthoredSummaryInput,
    },
    /// One `testing.T.Cleanup` call (issue #3383). `callable` names the
    /// registered callback and `group` names the test node whose completion
    /// runs it. The callback runs as one deferred task after the test and
    /// all its subtests complete, in last-added-first-called order among the
    /// cleanups of one node, so the call joins the receiver's subtest
    /// subtree before the cleanup body.
    SubtestCleanup {
        callable: AuthoredSummaryInput,
        group: AuthoredSummaryInput,
    },
}

/// The documented entry-level classification of one `sync.Map` operation
/// (issue #3370).
///
/// Each variant states when the call writes the entry and when it observes
/// it. An observation is claimed only where the call's documented boolean
/// result is established true by a structured guard (`Load`, `LoadOrStore`,
/// `LoadAndDelete`, `Swap`: ordinal 1; `CompareAndDelete`: ordinal 0), or
/// unconditionally where the operation's comparison reads the entry
/// (`CompareAndSwap`, `CompareAndDelete`). `Range`'s per-entry observation
/// through its callback is deliberately not claimed.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredSyncMapOperation {
    /// `Store(k, v)`: installs `v` at `k`, unconditionally, and observes nothing.
    Store,
    /// `Delete(k)`: removes the entry, unconditionally.
    Delete,
    /// `Clear()`: removes every entry of the map, unconditionally.
    Clear,
    /// `Load(k)`: observes the entry when its ordinal-1 boolean result is
    /// established true; a miss observes nothing.
    Load,
    /// `Range(f)`: visits entries inside `f` without claiming per-entry
    /// observation; the callback's value identity remains an open boundary.
    Range,
    /// `LoadOrStore(k, v)`: observes the entry when the ordinal-1 result is
    /// established true, and installs `v` when it is established false.
    LoadOrStore,
    /// `LoadAndDelete(k)`: removes the entry unconditionally and observes it
    /// when the ordinal-1 result is established true.
    LoadAndDelete,
    /// `Swap(k, v)`: installs `v` unconditionally and observes the entry when
    /// the ordinal-1 result is established true.
    Swap,
    /// `CompareAndSwap(k, old, new)`: the comparison reads the entry
    /// unconditionally, and installs `new` when the ordinal-1 result is
    /// established true.
    CompareAndSwap,
    /// `CompareAndDelete(k, old)`: the comparison reads the entry
    /// unconditionally, and removes it when the ordinal-0 result is
    /// established true.
    CompareAndDelete,
}

/// How many suspended waiters one notification can resume.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredCondWaiters {
    One,
    All,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredLockMode {
    Shared,
    Exclusive,
}

/// The acquisition condition a lock-acquire summary call establishes by its own
/// result (issue #3369).
///
/// The only modeled condition is the try-acquire contract: the call acquires
/// the receiver lock exactly when it reports `true`. Consumers must bind the
/// condition through structured branch facts about the call's result, never
/// through the method spelling, and must keep the failed and unconsumed paths
/// acquisition free.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredLockCondition {
    CallResultTrue,
}

/// The spawn condition a reviewed summary call establishes by its own result
/// (issue #3371).
///
/// The only modeled condition is the conditional-spawn contract: the call
/// starts the callable in a new goroutine exactly when it reports `true`.
/// Consumers must bind the condition through structured branch facts about
/// the call's result, never through the method or import spelling, and must
/// keep the paths that establish the result false free of the spawned task.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredTaskSpawnCondition {
    CallResultTrue,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthoredAtomicOperation {
    Load,
    Store,
    ReadModifyWrite,
}

/// Trusted production/catalog provenance; never read from authored pack JSON.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SemanticPackOrigin {
    #[default]
    Authored,
    Generated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActivationSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<NameSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<NameSelector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<NameSelector>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub configurations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    /// Composite binding reserved for engine-generated dependency selectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub production_input_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameSelector {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeFact {
    /// Structured target over this alias's own parameters. Absence makes no claim.
    /// Rust selected-type readers expand targets through shared type resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_target: Option<TypeRef>,
    pub id: String,
    pub name: String,
    pub type_kind: TypeKind,
    pub visibility: Visibility,
    /// Enumerated Rust tuple-struct slots. Absence is unknown, not zero fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuple_fields: Option<TupleFieldLayout>,
    #[serde(default)]
    pub is_abstract: bool,
    #[serde(default)]
    pub is_sealed: bool,
    /// Exact class finality; absence is unknown, never a negative claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_final: Option<bool>,
    /// Every directly declared externally visible callable and direct
    /// hierarchy edge is represented. This positive inventory claim excludes
    /// inherited members, fields, effects and overload applicability. False
    /// means unreviewed, even when the retained declarations look complete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub callable_surface_complete: bool,
    /// Per-namespace absence coverage asserted by an independently enumerated
    /// JVM provider. Older public-API shards do not imply this stronger claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jvm_inventory: Option<JvmOwnerInventory>,
    #[serde(default)]
    pub has_explicit_type_terms: bool,
    #[serde(default)]
    pub type_parameters: Vec<String>,
    /// Rust formal kinds, parallel to type_parameters (lifetimes excluded).
    /// Empty/omitted is Unknown; a name or missing default is not type evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_parameter_kinds: Vec<GenericParameterKind>,
    #[serde(default)]
    pub type_parameter_constraints: Vec<TypeParameterConstraint>,
    /// Empty means unreviewed; otherwise parallel to type_parameters (lifetimes excluded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_parameter_defaults: Vec<Option<GenericParameterDefault>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implemented_traits: Vec<ImplementedTraitFact>,
    /// Exhaustive direct implementations of traits in the same artifact source set.
    /// This excludes compiler-derived auto traits and does not close blanket rules.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub implemented_traits_complete: bool,
    /// Exhaustive generic rules implementing this source-set trait. Absent on
    /// compiler-derived auto traits; false never implies an empty inventory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub generic_trait_impls_complete: bool,
    /// Generic impl rules owned by the implemented trait, never concrete projections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generic_trait_impls: Vec<GenericTraitImplFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlying_type: Option<StructuredTypeExpression>,
    /// Type-wide value-transfer semantics. This is deliberately optional:
    /// absence means that the producer did not review implicit value
    /// operations, rather than that the type has no such operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_semantics: Option<TypeValueSemantics>,
    /// Whether importing this type can consume it without spelling its name.
    /// See [`AmbientUseRole`]; absence means the producer did not review the
    /// declaration, never that the declaration is ordinary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient_use: Option<AmbientUseRole>,
    #[serde(default)]
    pub embedded_types: Vec<EmbeddedTypeFact>,
    #[serde(default)]
    pub hierarchy: Vec<HierarchyFact>,
    /// Exhaustive ordered direct runtime bases of a Python class. None makes
    /// no claim; Some(empty) positively claims a root. This does not describe
    /// typing inheritance or attest to member inventory completeness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_bases: Option<Vec<TypeRef>>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub extension_surfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<DeclarationGuard>,
    /// Effective regular Rust API stability, certified by the native rustdoc producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_stability: Option<RustStability>,
    pub locator: Locator,
}

/// The public API shape of a Rust tuple struct, including opaque slots that
/// occupy an ordinal but cannot authorize a field projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TupleFieldLayout {
    pub arity: u32,
    #[serde(default)]
    pub fields: Vec<TupleFieldSlot>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub non_exhaustive: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner_hidden: bool,
}

impl TupleFieldLayout {
    pub fn is_complete(&self) -> bool {
        !self.non_exhaustive
            && !self.owner_hidden
            && self.fields.len() == self.arity as usize
            && self.fields.iter().enumerate().all(|(index, slot)| {
                slot.ordinal() == index as u32 && matches!(slot, TupleFieldSlot::Public { .. })
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TupleFieldSlot {
    Public {
        ordinal: u32,
        id: String,
        r#type: TypeRef,
    },
    Opaque {
        ordinal: u32,
        visibility: TupleFieldVisibility,
    },
}

/// Why this ordinal cannot be used as an externally visible field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TupleFieldVisibility {
    Private,
    Restricted,
    Hidden,
    Stripped,
}

impl TupleFieldSlot {
    pub fn ordinal(&self) -> u32 {
        match self {
            Self::Public { ordinal, .. } | Self::Opaque { ordinal, .. } => *ordinal,
        }
    }
}

/// Structural Rust generic-parameter evidence. Unknown does not certify a
/// type argument and therefore cannot discharge a dependent type claim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GenericParameterKind {
    Type,
    Const,
    #[default]
    Unknown,
}

impl TypeFact {
    /// Omitted or incomplete producer evidence never guesses from spelling.
    pub fn type_parameter_kind(&self, index: usize) -> GenericParameterKind {
        self.type_parameter_kinds
            .get(index)
            .copied()
            .unwrap_or_default()
    }
}

/// Rustdoc const defaults are compiler-rendered scalar expressions, not parsed source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GenericParameterDefault {
    Type { r#type: TypeRef },
    Const { value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssociatedTypeBinding {
    pub name: String,
    pub r#type: TypeRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImplementedTraitFact {
    /// Effective stability of this exact Rust implementation, certified by rustdoc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_stability: Option<RustStability>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_negative: bool,
    /// Impl-local binders, separate from the declaration owner's binders.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_parameters: Vec<String>,
    /// The exact impl target, including specializations such as Box<u8>.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_pattern: Option<RustSelfPattern>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bounds: Vec<GenericTraitBound>,
    pub trait_type: TypeRef,
    #[serde(default)]
    pub associated_types: Vec<AssociatedTypeBinding>,
}

/// Rust impl patterns, including blanket parameters and reference mutability.
/// Built-in shapes use a structured TypeRef constructor owner with no arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustSelfPattern {
    Parameter {
        name: String,
    },
    Reference {
        mutable: bool,
        inner: Box<RustSelfPattern>,
    },
    Constructor {
        owner: TypeRef,
        arguments: Vec<RustSelfPattern>,
    },
}

impl RustSelfPattern {
    /// Bind a structured impl target using the caller's authoritative owner lookup.
    /// True establishes applicability, false proves a mismatch, and None keeps
    /// unknown or conflicting substitutions unproven.
    pub fn bind_type_arguments(
        &self,
        actual: &TypeRef,
        bindings: &mut std::collections::HashMap<String, TypeRef>,
        mut same_owner: impl FnMut(&TypeRef, &TypeRef) -> Option<bool>,
    ) -> Option<bool> {
        let mut pending = vec![(actual, self)];
        let mut unproven = false;
        while let Some((actual, pattern)) = pending.pop() {
            match pattern {
                Self::Parameter { name } => {
                    if let Some(old) = bindings.get(name) {
                        if actual.contains_unknown()
                            || old.contains_unknown()
                            || actual.contains_erased_rust_type_equality()
                            || old.contains_erased_rust_type_equality()
                        {
                            if old != actual && same_owner(actual, old) == Some(false) {
                                return Some(false);
                            }
                            unproven = true;
                        } else if old != actual {
                            if same_owner(actual, old) == Some(false) {
                                return Some(false);
                            }
                            unproven = true;
                        }
                    } else {
                        bindings.insert(name.clone(), actual.clone());
                    }
                }
                Self::Constructor { owner, arguments } => {
                    match same_owner(actual, owner) {
                        Some(false) => return Some(false),
                        None => {
                            unproven = true;
                            continue;
                        }
                        Some(true) => {}
                    }
                    let actual_arguments = match actual {
                        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                            arguments.as_slice()
                        }
                        TypeRef::Slice { element } => std::slice::from_ref(element.as_ref()),
                        _ => {
                            unproven = true;
                            continue;
                        }
                    };
                    if actual_arguments.len() != arguments.len() {
                        return Some(false);
                    }
                    pending.extend(actual_arguments.iter().zip(arguments));
                }
                Self::Reference { .. } => unproven = true,
            }
        }
        (!unproven).then_some(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenericTraitBound {
    /// A parameter or an associated projection such as P::Target for Pin<P>.
    pub subject: TypeRef,
    pub bound: ImplementedTraitFact,
    pub maybe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenericTraitImplFact {
    /// Explicit binders; the implicit Self binder denotes self_pattern.
    pub type_parameters: Vec<String>,
    pub self_pattern: RustSelfPattern,
    pub bounds: Vec<GenericTraitBound>,
    pub implementation: ImplementedTraitFact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustSelfForm {
    Value,
    Shared,
    Mutable,
    Other { pattern: RustSelfPattern },
}

/// Prove absence using inventories from the same artifact source set. The caller
/// supplies language-specific self-pattern unification and bound evaluation:
/// Some(true) is applicable, Some(false) is impossible, None is unreviewed.
///
/// A complete concrete list alone cannot prove absence: a blanket rule can add
/// an implementation. A complete rule list alone cannot close concrete impls.
/// Both claims are required for inventory-based absence; an applicable explicit
/// negative implementation is independent evidence. Missing coverage, including
/// compiler-derived auto traits, must keep a competing method unknown.
///
/// Absence holds only within the source set. The orphan rule lets a downstream
/// crate implement a source-set trait with type parameters for a source-set
/// type when a local type appears among the trait's arguments (for example
/// `impl AsMut<Local> for Vec<u8>`), so callers must also consult the
/// workspace's own impls before treating a rival trait as inapplicable.
pub fn provably_does_not_implement(
    owner: &TypeFact,
    trait_: &TypeFact,
    mut concrete_applicability: impl FnMut(&ImplementedTraitFact) -> Option<bool>,
    mut rule_applicability: impl FnMut(&GenericTraitImplFact) -> Option<bool>,
) -> bool {
    let targets_trait = |fact: &ImplementedTraitFact| match &fact.trait_type {
        TypeRef::Declared { id, .. } => id == &trait_.id,
        TypeRef::Named { name, .. } => name == &trait_.name || trait_.aliases.contains(name),
        _ => false,
    };
    let mut positive_possible = false;
    for fact in owner
        .implemented_traits
        .iter()
        .filter(|fact| targets_trait(fact))
    {
        let applicable = concrete_applicability(fact);
        if fact.is_negative && applicable == Some(true) {
            return true;
        }
        positive_possible |= !fact.is_negative && applicable != Some(false);
    }
    for rule in &trait_.generic_trait_impls {
        if rule.implementation.trait_type == TypeRef::Unknown {
            positive_possible = true;
            continue;
        }
        let applicable = rule_applicability(rule);
        if rule.implementation.is_negative && applicable == Some(true) {
            return true;
        }
        positive_possible |= !rule.implementation.is_negative && applicable != Some(false);
    }
    owner.implemented_traits_complete
        && trait_.generic_trait_impls_complete
        && !owner
            .implemented_traits
            .iter()
            .any(|fact| fact.trait_type == TypeRef::Unknown)
        && !positive_possible
}

/// Whether an implementation outside the selected artifact evidence may apply.
/// Artifact evidence excludes it only after language coherence rules either
/// forbid workspace implementations or a workspace scan rules them out.
/// A missing scan result stays unknown; macro uncertainty is not absence.
/// Callers supply language rules without introducing a dependency on a parser
/// or workspace analyzer into the model layer.
pub fn additional_implementation_may_apply(
    artifact_excludes: impl FnOnce() -> bool,
    workspace_coherence_allows_impl: impl FnOnce() -> bool,
    workspace_impl_may_apply: impl FnOnce() -> Option<bool>,
) -> Option<bool> {
    if workspace_coherence_allows_impl() && workspace_impl_may_apply()? {
        return Some(true);
    }
    Some(!artifact_excludes())
}

/// Structured JVM inventory coverage. Missing coverage is deliberately open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JvmOwnerInventory {
    /// Lexically enclosing type parameters, nearest scope first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enclosing_type_parameters: Vec<String>,
    pub callables_complete: bool,
    pub values_complete: bool,
    pub types_complete: bool,
    pub supertypes_complete: bool,
    pub supertypes: Vec<HierarchyFact>,
    pub nested_types: Vec<JvmNestedType>,
    /// Members outside the public API projection, in producer order.
    pub additional_members: Vec<MemberFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JvmNestedType {
    pub name: String,
    pub owner_fqn: String,
    pub visibility: Visibility,
    pub is_static: bool,
}

/// Reviewed value semantics for a declared type. Copy behavior and move
/// invalidation are independent because a type such as `std::string` can have
/// both a copy constructor and an invalidating move. Member references use
/// stable declaration ids, never names or rendered signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeValueSemantics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy: Option<TypeCopySemantics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_semantics: Option<TypeMoveSemantics>,
    /// What dropping a Rust value of this type executes (#9057). Absence
    /// makes no claim, so the value's scope exit stays unproven.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_glue: Option<TypeDropGlue>,
    /// Reviewed library destruction; never a synonym for inert glue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_effects: Option<TypeDropEffects>,
    /// Exact reviewed applicability for either destruction claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_review: Option<TypeDropReview>,
    /// Interior mutability of the guarded value's data through a shared
    /// borrow. Missing or older declarations make no claim. This property
    /// is independent of copyability, drop behavior and binding mutability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interior_mutability: Option<TypeInteriorMutability>,
    /// Storage exclusivity of an owned value of this type (#12805). Missing or
    /// older declarations make no claim and stay Unknown (never Exclusive).
    /// Distinguishes uniquely owned heap containers (`String`, `PathBuf`) from
    /// shared-ownership or aliased handles (`Rc`, `Arc`, `Cow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_exclusivity: Option<TypeStorageExclusivity>,
}

/// Selected type evidence for exclusive owned storage in branch guards (#12805).
/// A producer may claim `Exclusive` only from an exhaustive transitive field
/// closure without shared/raw handles, or an individually reviewed declaration
/// with evidence. Omission means Unknown and fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeStorageExclusivity {
    Exclusive,
    Shared,
    /// Zero-based positions in the owning type's formal type-parameter list.
    /// The set must be nonempty and every selected argument must be known.
    DependsOnTypeArguments {
        which: std::collections::BTreeSet<u32>,
    },
}

/// Selected type evidence for shared-borrow guard stability. A producer may
/// claim absence only from an exhaustive transitive field closure without
/// UnsafeCell, or an individually reviewed declaration with evidence. An
/// incomplete closure omits the claim. Unknown is represented by omission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeInteriorMutability {
    Absent,
    Present,
    /// Zero-based positions in the owning type's formal type-parameter list.
    /// The set must be nonempty and every selected argument must be known.
    DependsOnTypeArguments {
        which: std::collections::BTreeSet<u32>,
    },
}

/// A complete library effect bound; payload and cross-crate fields compose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeDropEffects {
    pub kind: TypeDropEffectKind,
    pub payloads: Vec<TypeRef>,
    pub field_types: Vec<TypeRef>,
    pub internal_field_coverage: TypeDropFieldCoverage,
    pub allocator_assumption: TypeDropAllocatorAssumption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropEffectKind {
    MemoryOrRefcountRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropFieldCoverage {
    ReviewedTransitive,
}

/// Environment assumption shared with existing standard owned-memory admission.
/// Applies only to consumers for which memory/refcount release is unobservable.
/// A proof relying on this assumption must retain it in its provenance.
/// A complete allocator census will tighten both paths together (#10969).
pub const GLOBAL_ALLOCATOR_RELEASE_ASSUMPTION: &str =
    "global-allocator deallocation performs only memory release and no Q-observable effect";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropAllocatorAssumption {
    None,
    // Relies on GLOBAL_ALLOCATOR_RELEASE_ASSUMPTION.
    GlobalMemoryReleaseOnly,
}

/// Review evidence is per crate, never a certificate for a dependency closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeDropReview {
    pub scope: TypeDropReviewScope,
    pub review: TypeDropReviewProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeDropReviewProvenance {
    pub source: String,
    pub revision: String,
    pub source_digests: Vec<String>,
    /// Required for feature-superset close matching: review included negative cfgs.
    /// An absent attestation permits exact feature matches only.
    #[serde(default)]
    pub cfg_not_features_reviewed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeDropReviewScope {
    Cargo {
        package: String,
        version: String,
        source_sha256: String,
        enabled_features: Vec<String>,
        target: String,
        cfgs: Vec<String>,
    },
    RustStd {
        toolchain: String,
        source_revision: String,
        target: String,
        cfgs: Vec<String>,
    },
}

/// Selection evidence is provided only when package/features/configuration
/// are complete. Missing evidence is passed as None to the admission function.
pub enum DropReviewSelection<'a> {
    Exact {
        scope: &'a TypeDropReviewScope,
        cargo_requirement: Option<&'a str>,
    },
    CargoRequirement {
        package: &'a str,
        requirement: &'a str,
        enabled_features: &'a [String],
        target: &'a str,
        cfgs: &'a [String],
    },
}

/// The result names the chosen candidate; approximation evidence must accompany
/// every consuming discharge, including memo hits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReviewAdmission {
    Exact {
        candidate: usize,
    },
    Approximate {
        candidate: usize,
        diagnostic: String,
    },
    Unknown,
}

/// One admission and ranking policy for all reviewed destruction facts.
/// Exact locked scope wins; then exact version with reviewed feature coverage;
/// then nearest caret-compatible version. Distance is lexicographic absolute
/// (major, minor, patch) delta; equal deltas prefer the lower SemVer. Without a
/// lock, the caret lower bound is the ranking anchor and is never called exact.
/// Scope admission alone does not establish payload or allocator effects.
pub fn drop_review_scope_admits(
    candidates: &[TypeDropReview],
    selected: Option<DropReviewSelection<'_>>,
) -> DropReviewAdmission {
    let Some(selected) = selected else {
        return DropReviewAdmission::Unknown;
    };
    let (exact, package, requirement, features, target, cfgs) = match selected {
        DropReviewSelection::Exact {
            scope,
            cargo_requirement,
        } => {
            let exact_candidate = candidates
                .iter()
                .enumerate()
                .filter(|(_, candidate)| &candidate.scope == scope)
                .min_by_key(|(_, candidate)| {
                    serde_json::to_string(candidate).expect("review is serializable")
                });
            if let Some((candidate, _)) = exact_candidate {
                return DropReviewAdmission::Exact { candidate };
            }
            let TypeDropReviewScope::Cargo {
                package,
                enabled_features,
                target,
                cfgs,
                ..
            } = scope
            else {
                return DropReviewAdmission::Unknown;
            };
            (
                Some(scope),
                package.as_str(),
                cargo_requirement,
                enabled_features.as_slice(),
                target.as_str(),
                cfgs.as_slice(),
            )
        }
        DropReviewSelection::CargoRequirement {
            package,
            requirement,
            enabled_features,
            target,
            cfgs,
        } => (
            None,
            package,
            Some(requirement),
            enabled_features,
            target,
            cfgs,
        ),
    };
    let range = requirement
        .and_then(|requirement| VersionReq::parse(requirement).ok())
        .filter(|range| {
            range.comparators.len() == 1 && range.comparators[0].op == semver::Op::Caret
        });
    let locked_version = match exact {
        Some(TypeDropReviewScope::Cargo { version, .. }) => Version::parse(version).ok(),
        _ => None,
    };
    let anchor = locked_version.clone().or_else(|| {
        range.as_ref().map(|range| {
            let comparator = &range.comparators[0];
            Version::new(
                comparator.major,
                comparator.minor.unwrap_or(0),
                comparator.patch.unwrap_or(0),
            )
        })
    });
    let Some(anchor) = anchor else {
        return DropReviewAdmission::Unknown;
    };
    let chosen = candidates
        .iter()
        .enumerate()
        .filter_map(|(index, reviewed)| {
            let TypeDropReviewScope::Cargo {
                package: reviewed_package,
                version,
                source_sha256,
                enabled_features: reviewed_features,
                target: reviewed_target,
                cfgs: reviewed_cfgs,
            } = &reviewed.scope
            else {
                return None;
            };
            let version = Version::parse(version).ok()?;
            if package != reviewed_package
                || target != reviewed_target
                || cfgs != reviewed_cfgs
                || (features != reviewed_features && !reviewed.review.cfg_not_features_reviewed)
                || !features
                    .iter()
                    .all(|feature| reviewed_features.contains(feature))
            {
                return None;
            }
            let same_version = locked_version.as_ref() == Some(&version);
            if same_version {
                if let Some(TypeDropReviewScope::Cargo {
                    source_sha256: selected_digest,
                    ..
                }) = exact
                    && selected_digest != source_sha256
                {
                    return None;
                }
            } else if !range.as_ref().is_some_and(|range| range.matches(&version)) {
                return None;
            }
            let rank = (
                u8::from(!same_version),
                anchor.major.abs_diff(version.major),
                anchor.minor.abs_diff(version.minor),
                anchor.patch.abs_diff(version.patch),
                version > anchor,
                version.clone(),
                serde_json::to_string(reviewed).expect("review is serializable"),
            );
            Some((
                rank,
                index,
                version,
                reviewed_features,
                reviewed.review.cfg_not_features_reviewed,
            ))
        })
        .min_by(|left, right| left.0.cmp(&right.0));
    let Some((_, candidate, reviewed_version, reviewed_features, cfg_not_reviewed)) = chosen else {
        return DropReviewAdmission::Unknown;
    };
    DropReviewAdmission::Approximate {
        candidate,
        diagnostic: format!(
            "drop_review_scope_approximate reviewed_version={reviewed_version} selected_version={} requirement={} reviewed_features={reviewed_features:?} selected_features={features:?} cfg_not_features_reviewed={cfg_not_reviewed}",
            locked_version
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "unresolved".into()),
            requirement.unwrap_or("unavailable")
        ),
    }
}

/// Reviewed Rust drop glue for one declared type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeDropGlue {
    /// The type has no `Drop` impl and none of its fields' drop glue runs user
    /// code. A generic application also drops the values of its type
    /// arguments, so it is inert only when every type argument is.
    Inert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeCopySemantics {
    Trivial,
    ViaMember { member: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeMoveSemantics {
    Invalidating,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TypeKind {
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
}

impl TypeKind {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Annotation => "annotation",
            Self::Delegate => "delegate",
            Self::Interface => "interface",
            Self::Trait => "trait",
            Self::Struct => "struct",
            Self::Union => "union",
            Self::Enum => "enum",
            Self::Record => "record",
            Self::Module => "module",
            Self::TypeAlias => "type_alias",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HierarchyFact {
    pub hierarchy_kind: HierarchyKind,
    pub target: TypeRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration_ordinal: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HierarchyKind {
    Extends,
    Implements,
    UsesTrait,
    MixinInclude,
    MixinPrepend,
    MixinExtend,
}

/// Evidence emitted only after a producer reads an exact Java final method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NonOverridableEvidence {
    JavaFinalMethod,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberFact {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implemented_trait: Option<TypeRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_form: Option<RustSelfForm>,
    pub id: String,
    pub owner: String,
    pub name: String,
    pub member_kind: MemberKind,
    pub visibility: Visibility,
    #[serde(default)]
    pub is_static: bool,
    #[serde(default)]
    pub is_abstract: bool,
    #[serde(default)]
    pub is_virtual: bool,
    /// Explicit declaration evidence. An omitted/default virtuality flag is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_overridable: Option<NonOverridableEvidence>,
    /// Reviewed role of this exact member in implicit value operations.
    /// The member's own stable `id` is the operation identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implicit_operation: Option<ImplicitOperation>,
    /// Reviewed role of this exact member in a value operation the call site
    /// spells. The member's own stable `id` is the operation identity.
    ///
    /// Serialized only when reviewed, so adding the field leaves the
    /// canonical bytes and content digest of every member that does not carry
    /// a role unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_operation: Option<ExplicitValueOperation>,
    /// Whether importing this member can consume it without spelling its name.
    /// See [`AmbientUseRole`]; absence means the producer did not review the
    /// declaration, never that the declaration is ordinary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient_use: Option<AmbientUseRole>,
    /// Declared class of an externally modeled module-level value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<TypeRef>,
    /// Class used for member dispatch when the declared value is a proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxied_type: Option<TypeRef>,
    /// The authored declarations contain every callable with this member's
    /// exact owner, name, receiver form, and declared arity.
    ///
    /// Generic substitutions, conversion implementations, and effects are not covered.
    ///
    /// This is narrower than pack or owner-surface completeness. It permits
    /// an exact external-call binding for this one structural family while a
    /// curated declaration pack remains globally partial. Same-family
    /// duplicates still conflict; a variadic signature retains its fixed
    /// prefix and repeated final parameter in that family identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub callable_family_complete: bool,
    /// The reviewed claim that `callable_family_complete` above holds on
    /// every target the declared toolchain builds for, so an approximate
    /// activation whose only uncertainty is the target may keep it. Authored
    /// packs only: generators cannot construct the value (see
    /// [`TargetIndependentClaim`]) and validation rejects it in generated or
    /// extraction packs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_independent: Option<TargetIndependentClaim>,
    /// The type arguments of the Rust inherent impl block that declares this
    /// member, one per type parameter of the owner and in the owner's order.
    /// `impl<R: Read> ZipArchive<R>` records `[type_parameter R]`;
    /// `impl Partial<u8>` records `[named u8]`. A parameter of the impl block
    /// is a `type_parameter`, whatever its bounds; every other argument is a
    /// specialization. Absence means the producer did not record the impl
    /// block, never that the impl applies to every instantiation.
    ///
    /// Selecting an inherent member of a generic owner also requires proving
    /// its [`Self::inherent_impl_bounds`]; when receiver arguments are unknown,
    /// every same-named inherent member must record pairwise distinct impl
    /// parameters here with no non-`maybe` bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherent_impl_self_arguments: Option<Vec<TypeRef>>,
    /// Generic trait bounds declared on the Rust inherent impl block that
    /// declares this member. `None` means not recorded (unknown); `Some([])`
    /// proves the impl block declares no generic trait bounds; `Some(bounds)`
    /// is the complete list of predicates on the impl header and its `where`
    /// clause, written over the impl parameters bound in
    /// [`Self::inherent_impl_self_arguments`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherent_impl_bounds: Option<Vec<GenericTraitBound>>,
    /// The complete set of runtime classes this callable can return. Each
    /// entry is a class identity, not a return annotation; absence leaves the
    /// runtime class open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_return_classes: Vec<TypeRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver: Option<ReceiverFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_receiver: Option<TypeRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_receiver_constraints: Vec<TypeRef>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<DeclarationGuard>,
    /// Effective regular Rust API stability, certified by the native rustdoc producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_stability: Option<RustStability>,
    pub locator: Locator,
}

/// A declaration-level role for an implicit value operation. Conversion
/// operators retain their structured target type; consumers must still bind
/// the member by its exact declaration id and signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ImplicitOperation {
    CopyConstructor,
    MoveConstructor,
    /// Construction creates a distinct object whose relevant logical value is
    /// preserved from one source argument. Consumers must still prove that the
    /// exact member accepts the source expression at the call site.
    ValuePreservingConstructor,
    CopyAssignment,
    MoveAssignment,
    ConversionOperator {
        target: TypeRef,
    },
}

/// A declaration-level role for a value operation the call site writes out.
///
/// [`ImplicitOperation`] describes an operation a language rule selects for an
/// expression nobody spelled. These roles are the opposite case: the source
/// names the member, so a consumer binds it through the receiver's or
/// argument's exact modeled type together with this member's own declaration
/// id, never through a rendered member name.
///
/// Each role states only what the operation does to the values involved. It
/// says nothing about the member's other behavior, and a member whose role
/// the producer did not review carries no role at all rather than a neutral
/// one.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExplicitValueOperation {
    /// The receiver's value becomes the first argument's value. The receiver
    /// object is written, not replaced, so its storage identity is unchanged
    /// and stays distinct from the argument's.
    ReceiverAssign,
    /// The first argument's value is added to what the receiver already holds.
    /// The receiver keeps its previous value as well, so this states added
    /// dependence rather than replacement.
    ReceiverExtend,
    /// The normal result reads the receiver's value out of the receiver's own
    /// storage. The result is a view of that storage rather than an
    /// independent object, so writing through it writes the receiver.
    ReceiverProjection,
    /// The normal result denotes the single argument's own object as an
    /// expiring value. No operation runs and no storage is created; the result
    /// exists so the surrounding context can select the operation it performs
    /// on an expiring operand.
    ArgumentExpiringCast,
}

impl ExplicitValueOperation {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReceiverAssign => "receiver_assign",
            Self::ReceiverExtend => "receiver_extend",
            Self::ReceiverProjection => "receiver_projection",
            Self::ArgumentExpiringCast => "argument_expiring_cast",
        }
    }

    /// Whether the role describes an operation invoked on a receiver.
    pub const fn has_receiver(self) -> bool {
        match self {
            Self::ReceiverAssign | Self::ReceiverExtend | Self::ReceiverProjection => true,
            Self::ArgumentExpiringCast => false,
        }
    }
}

/// The condition under which one activation declares a record.
///
/// A reference surface can spell a declaration inside a conditional block.
/// Typeshed guards `builtins.float.from_number` with
/// `if sys.version_info >= (3, 14):` and `os.startfile` with
/// `if sys.platform == "win32":`. Publishing the union of every branch with no
/// guard makes a published name mean only "some supported toolchain declares
/// this somewhere", which is a false positive for a presence claim (#1899).
///
/// Every recorded constraint is a *necessary* condition for the record to
/// exist. A producer that cannot interpret part of a condition records
/// [`Self::uninterpreted`] and drops that part rather than the declaration, so
/// the guard never claims more than the producer read. Activation may drop a
/// record only when [`Self::excludes`] proves the pinned activation cannot
/// declare it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeclarationGuard {
    /// Lowest toolchain version that declares this record, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_toolchain_version: Option<GuardVersion>,
    /// Lowest toolchain version that no longer declares this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_toolchain_version_exclusive: Option<GuardVersion>,
    /// Activation targets that declare this record. Empty places no
    /// requirement on the target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_targets: Vec<String>,
    /// Activation targets that do not declare this record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_targets: Vec<String>,
    /// The producer read a condition it could not express here. The recorded
    /// constraints stay necessary, but they are not the whole condition, so a
    /// record this flag marks is never dropped for want of a constraint.
    #[serde(default)]
    pub uninterpreted: bool,
}

/// One toolchain-version bound a guard names, padded to three components.
///
/// A source condition can name fewer components than a toolchain version
/// carries, as `sys.version_info >= (3, 14)` does. Padding with zeros keeps
/// one comparable shape, and comparing only the three release components keeps
/// a pre-release toolchain on the same side of a bound as its release.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct GuardVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl GuardVersion {
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn of(version: &Version) -> Self {
        Self::new(version.major, version.minor, version.patch)
    }
}

impl DeclarationGuard {
    /// A guard that records only "this producer read a condition it could not
    /// express". It never excludes an activation.
    pub fn uninterpreted() -> Self {
        Self {
            uninterpreted: true,
            ..Self::default()
        }
    }

    /// How many constraints this guard records, ignoring
    /// [`Self::uninterpreted`].
    fn constraint_count(&self) -> usize {
        usize::from(self.min_toolchain_version.is_some())
            + usize::from(self.max_toolchain_version_exclusive.is_some())
            + usize::from(!self.required_targets.is_empty())
            + usize::from(!self.excluded_targets.is_empty())
    }

    /// The guard of a declaration that holds only when both guards hold, as a
    /// declaration nested in two conditional blocks does.
    pub fn and(&self, other: &Self) -> Self {
        let required_targets = if self.required_targets.is_empty() {
            other.required_targets.clone()
        } else if other.required_targets.is_empty() {
            self.required_targets.clone()
        } else {
            self.required_targets
                .iter()
                .filter(|target| other.required_targets.contains(target))
                .cloned()
                .collect::<Vec<_>>()
        };
        // Two disjoint requirements describe a declaration no target
        // declares, which an empty `required_targets` would read as "every
        // target". Record the honest weaker statement instead: something here
        // is not expressible, so nothing here excludes an activation.
        let contradictory = required_targets.is_empty()
            && !self.required_targets.is_empty()
            && !other.required_targets.is_empty();
        let mut excluded_targets = self.excluded_targets.clone();
        excluded_targets.extend(other.excluded_targets.iter().cloned());
        excluded_targets.sort_unstable();
        excluded_targets.dedup();
        Self {
            min_toolchain_version: self.min_toolchain_version.max(other.min_toolchain_version),
            max_toolchain_version_exclusive: match (
                self.max_toolchain_version_exclusive,
                other.max_toolchain_version_exclusive,
            ) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (bound, None) | (None, bound) => bound,
            },
            required_targets,
            excluded_targets,
            uninterpreted: self.uninterpreted || other.uninterpreted || contradictory,
        }
    }

    /// The guard of the branch this guard's condition does not take, when that
    /// branch is expressible.
    ///
    /// Only one recorded constraint negates to one constraint: the complement
    /// of a half-line is a half-line, and the complement of a target set is
    /// its exclusion. A conjunction negates to a disjunction, which this shape
    /// cannot hold, so the caller records [`Self::uninterpreted`] instead.
    pub fn negated(&self) -> Option<Self> {
        if self.uninterpreted || self.constraint_count() != 1 {
            return None;
        }
        if let Some(min) = self.min_toolchain_version {
            return Some(Self {
                max_toolchain_version_exclusive: Some(min),
                ..Self::default()
            });
        }
        if let Some(max) = self.max_toolchain_version_exclusive {
            return Some(Self {
                min_toolchain_version: Some(max),
                ..Self::default()
            });
        }
        if !self.required_targets.is_empty() {
            return Some(Self {
                excluded_targets: self.required_targets.clone(),
                ..Self::default()
            });
        }
        Some(Self {
            required_targets: self.excluded_targets.clone(),
            ..Self::default()
        })
    }

    /// The guard of a declaration that two branches both declare.
    ///
    /// A constraint survives only when both branches state it, so an
    /// unguarded branch makes the declaration unguarded and two different
    /// guards leave nothing necessary behind.
    pub fn union(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) if left == right => Some(left),
            (Some(_), Some(_)) => Some(Self::uninterpreted()),
            _ => None,
        }
    }

    /// Whether this guard proves that an activation pinned to
    /// `toolchain_version` and `target` does not declare the record.
    ///
    /// An unknown coordinate proves nothing, so a missing version or target
    /// never excludes. [`Self::uninterpreted`] does not disable the recorded
    /// constraints: each one stays a necessary condition for the record to
    /// exist, whatever the part the producer could not read says.
    pub fn excludes(&self, toolchain_version: Option<&Version>, target: Option<&str>) -> bool {
        if let Some(version) = toolchain_version {
            let pinned = GuardVersion::of(version);
            if self.min_toolchain_version.is_some_and(|min| pinned < min) {
                return true;
            }
            if self
                .max_toolchain_version_exclusive
                .is_some_and(|max| pinned >= max)
            {
                return true;
            }
        }
        if let Some(target) = target {
            if !self.required_targets.is_empty()
                && !self.required_targets.iter().any(|name| name == target)
            {
                return true;
            }
            if self.excluded_targets.iter().any(|name| name == target) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Protected,
    Internal,
    ProtectedInternal,
    Package,
    Private,
}

impl Visibility {
    #[doc(hidden)]
    pub const fn is_externally_visible(self) -> bool {
        matches!(
            self,
            Self::Public | Self::Protected | Self::ProtectedInternal
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StructuredTypeExpression {
    pub display: String,
    #[serde(default)]
    pub referenced_types: Vec<TypeRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeParameterConstraint {
    pub parameter: String,
    pub constraint: StructuredTypeExpression,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmbeddedTypeFact {
    pub target: TypeRef,
    #[serde(default)]
    pub pointer: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReceiverFact {
    #[serde(default)]
    pub pointer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// None means not recorded (UNKNOWN). Some(list) is complete for predicates
    /// declared on this signature. An own parameter with no entry is unbounded:
    /// implicit Object in Java, default Sized in Rust unless maybe is true.
    /// Enclosing class or impl parameters remain on their owner; a Rust where
    /// clause may still bound an enclosing parameter or projection via subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<Vec<GenericTraitBound>>,
    #[serde(default)]
    pub type_parameters: Vec<String>,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    /// None means the callable declares no results. A producer that cannot
    /// decode a declared result writes TypeRef::Unknown; it never omits
    /// `returns`. Several producers do not conform yet (#7570).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<TypeRef>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub r#type: TypeRef,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub variadic: bool,
    #[serde(default, skip_serializing_if = "ParameterPassingMode::is_default")]
    #[schemars(extend("default" = "positional_or_named"))]
    pub passing_mode: ParameterPassingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ParameterRole>,
}

impl Parameter {
    /// Return the structured rest domain represented by this parameter.
    ///
    /// A positional-or-named variadic parameter accepts its declared name,
    /// but it is not an arbitrary keyword collector. That distinction is
    /// represented by the formal layout's positional rest kind; only a
    /// named-only variadic parameter is a keyword rest.
    pub(crate) const fn variadic_kind(&self) -> Option<FormalVariadicKind> {
        if !self.variadic {
            return None;
        }
        Some(match self.passing_mode {
            ParameterPassingMode::NamedOnly => FormalVariadicKind::Keyword,
            ParameterPassingMode::PositionalOnly | ParameterPassingMode::PositionalOrNamed => {
                FormalVariadicKind::Positional
            }
        })
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ParameterRole {
    Request,
}

/// Which source-level argument forms may bind one formal parameter.
///
/// Most languages permit both positional and named application. Python stubs
/// additionally use `/` and `*` to declare positional-only and named-only
/// regions; preserving that distinction prevents an exact model binding from
/// accepting a call the declared API itself rejects.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ParameterPassingMode {
    PositionalOnly,
    #[default]
    PositionalOrNamed,
    NamedOnly,
}

impl ParameterPassingMode {
    pub const fn accepts_positional(self) -> bool {
        self.argument_domain().accepts_positional()
    }

    pub const fn accepts_named(self) -> bool {
        matches!(self, Self::PositionalOrNamed | Self::NamedOnly)
    }

    const fn argument_domain(self) -> &'static ArgumentDomain {
        match self {
            Self::PositionalOnly => &ArgumentDomain::Positional,
            Self::PositionalOrNamed => &ArgumentDomain::PositionalOrKeyword,
            Self::NamedOnly => &ArgumentDomain::Keyword,
        }
    }

    fn is_default(value: &Self) -> bool {
        *value == Self::default()
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypeRef {
    /// Rust associated-type projection, retained without claiming a solved type.
    Projection {
        owner: Box<TypeRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trait_type: Option<Box<TypeRef>>,
        name: String,
        #[serde(default)]
        arguments: Vec<TypeRef>,
    },
    /// The type is not known. This is neither a concrete type nor a claim that
    /// every type is allowed. Callable ports remain present independently.
    Unknown,
    Named {
        name: String,
        #[serde(default)]
        arguments: Vec<TypeRef>,
        #[serde(default)]
        nullable: bool,
    },
    Declared {
        id: String,
        #[serde(default)]
        arguments: Vec<TypeRef>,
        #[serde(default)]
        nullable: bool,
    },
    TypeParameter {
        name: String,
    },
    Array {
        element: Box<TypeRef>,
    },
    ByRef {
        element: Box<TypeRef>,
        /// The reference category, when the source language distinguishes
        /// lvalue and rvalue references. Existing producers omit this field
        /// and therefore retain the historical lvalue-reference meaning.
        #[serde(default, skip_serializing_if = "TypeRefReferenceKind::is_lvalue")]
        #[schemars(extend("default" = "lvalue"))]
        reference_kind: TypeRefReferenceKind,
    },
    Pointer {
        element: Box<TypeRef>,
    },
    Slice {
        element: Box<TypeRef>,
    },
    FixedArray {
        element: Box<TypeRef>,
        length: String,
    },
    Map {
        key: Box<TypeRef>,
        value: Box<TypeRef>,
    },
    Channel {
        element: Box<TypeRef>,
        direction: ChannelDirection,
    },
    Wildcard {
        variance: WildcardVariance,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound: Option<Box<TypeRef>>,
    },
    Tuple {
        elements: Vec<TypeRef>,
    },
    Function {
        parameters: Vec<Parameter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Box<TypeRef>>,
    },
}

impl TypeRef {
    /// Deep owned type payload using only prepaid iterative traversal storage.
    /// The enclosing value or collection pays this type's inline storage.
    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        use crate::analyzer::semantic::service::RetentionScratch;
        let mut pending = RetentionScratch::default();
        pending.push(self, census);
        while !census.is_refused() {
            let Some(ty) = pending.pop() else {
                break;
            };
            match ty {
                Self::Unknown => {}
                Self::Projection {
                    owner,
                    trait_type,
                    name,
                    arguments,
                } => {
                    census.owned_string(name);
                    if census.owned_box(owner.as_ref()) {
                        pending.push(owner.as_ref(), census);
                    }
                    if let Some(trait_type) = trait_type
                        && census.owned_box(trait_type.as_ref())
                    {
                        pending.push(trait_type.as_ref(), census);
                    }
                    if census.owned_vec(arguments) {
                        pending.extend(arguments, census);
                    }
                }
                Self::Named {
                    name, arguments, ..
                } => {
                    census.owned_string(name);
                    if census.owned_vec(arguments) {
                        pending.extend(arguments, census);
                    }
                }
                Self::Declared { id, arguments, .. } => {
                    census.owned_string(id);
                    if census.owned_vec(arguments) {
                        pending.extend(arguments, census);
                    }
                }
                Self::TypeParameter { name } => census.owned_string(name),
                Self::Array { element }
                | Self::ByRef { element, .. }
                | Self::Pointer { element }
                | Self::Slice { element }
                | Self::Channel { element, .. } => {
                    if census.owned_box(element.as_ref()) {
                        pending.push(element.as_ref(), census);
                    }
                }
                Self::FixedArray { element, length } => {
                    census.owned_string(length);
                    if census.owned_box(element.as_ref()) {
                        pending.push(element.as_ref(), census);
                    }
                }
                Self::Map { key, value } => {
                    if census.owned_box(key.as_ref()) {
                        pending.push(key.as_ref(), census);
                    }
                    if census.owned_box(value.as_ref()) {
                        pending.push(value.as_ref(), census);
                    }
                }
                Self::Wildcard { bound, .. } => {
                    if let Some(bound) = bound
                        && census.owned_box(bound.as_ref())
                    {
                        pending.push(bound.as_ref(), census);
                    }
                }
                Self::Tuple { elements } => {
                    if census.owned_vec(elements) {
                        pending.extend(elements, census);
                    }
                }
                Self::Function { parameters, result } => {
                    if census.owned_vec(parameters) {
                        for parameter in parameters {
                            if let Some(name) = &parameter.name {
                                census.owned_string(name);
                            }
                            pending.push(&parameter.r#type, census);
                        }
                    }
                    if let Some(result) = result
                        && census.owned_box(result.as_ref())
                    {
                        pending.push(result.as_ref(), census);
                    }
                }
            }
        }
        pending.release(census);
    }

    /// Substitute type variables simultaneously. An unbound variable leaves
    /// the result unknown to the caller.
    pub fn substitute(
        &self,
        bindings: &std::collections::HashMap<String, TypeRef>,
        depth: u8,
    ) -> Option<TypeRef> {
        if depth == 0 {
            return None;
        }
        Some(match self {
            Self::TypeParameter { name } => bindings.get(name)?.clone(),
            Self::Named {
                name,
                arguments,
                nullable,
            } => Self::Named {
                name: name.clone(),
                arguments: arguments
                    .iter()
                    .map(|argument| argument.substitute(bindings, depth - 1))
                    .collect::<Option<_>>()?,
                nullable: *nullable,
            },
            Self::Declared {
                id,
                arguments,
                nullable,
            } => Self::Declared {
                id: id.clone(),
                arguments: arguments
                    .iter()
                    .map(|argument| argument.substitute(bindings, depth - 1))
                    .collect::<Option<_>>()?,
                nullable: *nullable,
            },
            Self::Slice { element } => Self::Slice {
                element: Box::new(element.substitute(bindings, depth - 1)?),
            },
            Self::ByRef {
                element,
                reference_kind,
            } => Self::ByRef {
                element: Box::new(element.substitute(bindings, depth - 1)?),
                reference_kind: *reference_kind,
            },
            Self::Pointer { element } => Self::Pointer {
                element: Box::new(element.substitute(bindings, depth - 1)?),
            },
            Self::FixedArray { element, length } => Self::FixedArray {
                element: Box::new(element.substitute(bindings, depth - 1)?),
                length: length.clone(),
            },
            Self::Tuple { elements } => Self::Tuple {
                elements: elements
                    .iter()
                    .map(|element| element.substitute(bindings, depth - 1))
                    .collect::<Option<_>>()?,
            },
            Self::Array { element } => Self::Array {
                element: Box::new(element.substitute(bindings, depth - 1)?),
            },
            Self::Wildcard { variance, bound } => Self::Wildcard {
                variance: *variance,
                bound: match bound {
                    Some(bound) => Some(Box::new(bound.substitute(bindings, depth - 1)?)),
                    None => None,
                },
            },
            Self::Unknown => Self::Unknown,
            _ => return None,
        })
    }

    #[doc(hidden)]
    pub fn named(name: impl Into<String>) -> Self {
        Self::Named {
            name: name.into(),
            arguments: Vec::new(),
            nullable: false,
        }
    }

    #[doc(hidden)]
    pub fn is_type_parameter(&self, expected: &str) -> bool {
        matches!(self, Self::TypeParameter { name } if name == expected)
    }

    /// Whether any part of this type lacks type knowledge. Representational
    /// equality remains useful for transport; it cannot prove type equality
    /// when this returns true.
    /// Wildcard(Any, None) means any type, which is known; Unknown means the type
    /// could not be determined. A nested wildcard argument is a legitimate
    /// hierarchy target; a bare root wildcard says nothing about the target.
    pub fn contains_unknown(&self) -> bool {
        let mut pending = vec![self];
        while let Some(reference) = pending.pop() {
            match reference {
                Self::Unknown | Self::Projection { .. } => return true,
                Self::Named { arguments, .. } | Self::Declared { arguments, .. } => {
                    pending.extend(arguments);
                }
                Self::TypeParameter { .. } => {}
                Self::Array { element }
                | Self::ByRef { element, .. }
                | Self::Pointer { element }
                | Self::Slice { element }
                | Self::FixedArray { element, .. }
                | Self::Channel { element, .. } => pending.push(element),
                Self::Map { key, value } => {
                    pending.push(key);
                    pending.push(value);
                }
                Self::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
                Self::Tuple { elements } => pending.extend(elements),
                Self::Function { parameters, result } => {
                    pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                    pending.extend(result.as_deref());
                }
            }
        }
        false
    }

    /// Whether structural `PartialEq` on this `TypeRef` can agree across
    /// distinct Rust types (such as `&T` vs `&mut T` or `*const T` vs `*mut T`).
    pub fn contains_erased_rust_type_equality(&self) -> bool {
        let mut pending = vec![self];
        while let Some(reference) = pending.pop() {
            match reference {
                Self::ByRef { .. }
                | Self::Pointer { .. }
                | Self::Projection { .. }
                | Self::Wildcard { .. }
                | Self::Function { .. }
                | Self::Array { .. } => return true,
                Self::FixedArray { element, length } => {
                    if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
                        return true;
                    }
                    pending.push(element);
                }
                Self::Tuple { elements } => pending.extend(elements),
                Self::Slice { element } | Self::Channel { element, .. } => pending.push(element),
                Self::Named { arguments, .. } | Self::Declared { arguments, .. } => {
                    pending.extend(arguments);
                }
                Self::Map { key, value } => {
                    pending.push(key);
                    pending.push(value);
                }
                Self::Unknown | Self::TypeParameter { .. } => {}
            }
        }
        false
    }
}

impl Signature {
    /// Type-dependent matching requires knowledge of every retained port type.
    /// This does not affect exact callable identity or formal binding shape.
    pub fn contains_unknown_types(&self) -> bool {
        self.parameters
            .iter()
            .any(|parameter| parameter.r#type.contains_unknown())
            || self.returns.as_ref().is_some_and(TypeRef::contains_unknown)
    }
}

/// The source-level category of a by-reference type.
///
/// This is separate from the tagged [`TypeRef`] variant because the outer
/// `kind` field already identifies the type constructor. Keeping the category
/// here lets C++ copy and move overloads retain distinct parameter identities,
/// while producers that do not distinguish categories continue to use the
/// default lvalue form.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TypeRefReferenceKind {
    #[default]
    Lvalue,
    Rvalue,
}

impl TypeRefReferenceKind {
    fn is_lvalue(&self) -> bool {
        matches!(self, Self::Lvalue)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelDirection {
    Bidirectional,
    Receive,
    Send,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WildcardVariance {
    Any,
    Extends,
    Super,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Locator {
    Source {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
    },
    Artifact {
        path: String,
        symbol: String,
    },
    /// The path and local symbol locate the imported declaration. Only the
    /// structured identity carries its portable artifact and ownership key.
    Interchange {
        path: String,
        symbol: String,
        identity: Box<crate::analyzer::semantic_model::csmi::CsmiPortableSymbolIdentity>,
        /// Validated Python profile constraints and noncore facts for the
        /// exact imported artifact. Exactly one declaration owns this carrier;
        /// its digest binds the complete native pack from the interchange.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<serde_json::Value>")]
        profile_evidence: Option<Box<PortableProfileEvidence>>,
        /// Core callable-shape coverage is independent of native callable
        /// family closure, which also claims all fixed-arity alternatives.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<serde_json::Value>")]
        callable_shape_evidence: Option<Box<PortableCallableShapeEvidence>>,
    },
}

impl Locator {
    #[doc(hidden)]
    pub fn artifact(path: impl Into<String>, symbol: impl Into<String>) -> Self {
        Self::Artifact {
            path: path.into(),
            symbol: symbol.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableCallableShapeEvidence {
    pub native_sha256: String,
    pub statement: crate::analyzer::semantic_model::csmi::CsmiCompletenessStatement,
    pub provenance_records: Vec<crate::analyzer::semantic_model::csmi::CsmiProvenanceRecord>,
    pub default_provenance: Option<String>,
    pub evidence_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableProfileEvidence {
    pub native_sha256: String,
    pub vocabulary_uses: Vec<crate::analyzer::semantic_model::csmi::CsmiVocabularyUse>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatibility_constraints:
        Vec<crate::analyzer::semantic_model::csmi::CsmiCompatibilityConstraint>,
    pub extension_facts: Vec<crate::analyzer::semantic_model::csmi::CsmiExtensionFact>,
    pub completeness_statements:
        Vec<crate::analyzer::semantic_model::csmi::CsmiCompletenessStatement>,
    pub provenance_records: Vec<crate::analyzer::semantic_model::csmi::CsmiProvenanceRecord>,
    pub default_provenance: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelationFact {
    pub id: String,
    pub relation_kind: RelationKind,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    NavigatesTo,
    References,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GeneratorRule {
    pub id: String,
    pub trigger: RuleTrigger,
    #[serde(default)]
    pub captures: Vec<CaptureDeclaration>,
    pub emissions: Vec<RuleEmission>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleTrigger {
    LanguageConstruct {
        construct: String,
    },
    Annotation {
        name: String,
    },
    AnnotatedField {
        annotation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        excluded_annotations: Vec<String>,
        owner_annotation_path: Vec<String>,
    },
    MacroInvocation {
        name: String,
    },
    GeneratorInvocation {
        name: String,
    },
    ResolvedOwner {
        owner: String,
    },
    ResolvedCall {
        owner: String,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureDeclaration {
    pub name: String,
    pub binding: CaptureBinding,
    pub value_kind: CaptureValueKind,
    pub cardinality: CaptureCardinality,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureBinding {
    pub source: CaptureSource,
    pub projection: CaptureProjection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaptureSource {
    MatchedNode,
    EnclosingDeclaration,
    OwningType,
    /// Direct authored fields that supply generated members. A field-level
    /// annotation produces that field; a type-level annotation produces its
    /// direct fields.
    OwnedFields,
    OwnedMutableFields,
    /// Direct non-static final fields without an authored initializer. The
    /// matcher preserves declaration order for generated constructor inputs.
    OwnedUninitializedFinalFields,
    ResolvedOwner,
    Argument {
        index: u32,
    },
    Arguments {
        from: u32,
    },
    AnnotationArgument {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureProjection {
    Name,
    StableId,
    Type,
    Text,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureValueKind {
    Identifier,
    StableId,
    Type,
    String,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCardinality {
    One,
    Optional,
    Many,
    /// Keep ordered values together for one emission instead of emitting one
    /// rule match for each value.
    Group,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleEmission {
    Declaration {
        id: TemplateExpression,
        name: TemplateExpression,
        /// A capture-backed authored location for the emitted declaration.
        /// The runtime uses a stable model URI when this expression has no
        /// exact authored anchor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        anchor: Option<TemplateExpression>,
        declaration: EmittedDeclaration,
    },
    Alias {
        id: TemplateExpression,
        from: TemplateExpression,
        to: TemplateExpression,
    },
    Relation {
        id: TemplateExpression,
        relation_kind: RelationKind,
        from: TemplateExpression,
        to: TemplateExpression,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EmittedDeclaration {
    Type {
        type_kind: TypeKind,
        visibility: Visibility,
        #[serde(default)]
        is_abstract: bool,
        #[serde(default)]
        is_sealed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        is_final: Option<bool>,
        #[serde(default)]
        type_parameters: Vec<TemplateExpression>,
        #[serde(default)]
        hierarchy: Vec<TemplateHierarchyFact>,
        #[serde(default)]
        extension_surfaces: Vec<TemplateExpression>,
    },
    Member {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<TemplateExpression>,
        member_kind: MemberKind,
        visibility: Visibility,
        #[serde(default)]
        is_static: bool,
        #[serde(default)]
        is_abstract: bool,
        #[serde(default)]
        is_virtual: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<TemplateSignature>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateHierarchyFact {
    pub hierarchy_kind: HierarchyKind,
    pub target: TemplateTypeRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateSignature {
    #[serde(default)]
    pub type_parameters: Vec<TemplateExpression>,
    #[serde(default)]
    pub parameters: Vec<TemplateParameter>,
    #[serde(default)]
    pub repeated_parameters: Vec<TemplateParameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<TemplateTypeRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateParameter {
    pub name: TemplateExpression,
    pub r#type: TemplateTypeRef,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub variadic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TemplateTypeRef {
    Named {
        name: TemplateExpression,
        #[serde(default)]
        arguments: Vec<TemplateTypeRef>,
        #[serde(default)]
        nullable: bool,
    },
    Capture {
        name: String,
    },
    Array {
        element: Box<TemplateTypeRef>,
    },
    ByRef {
        element: Box<TemplateTypeRef>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TemplateExpression {
    Literal {
        value: String,
    },
    Capture {
        name: String,
    },
    Concat {
        values: Vec<TemplateExpression>,
    },
    Transform {
        transform: AsciiTransform,
        value: Box<TemplateExpression>,
    },
    Conditional {
        condition: TemplateCondition,
        #[serde(rename = "then")]
        then_value: Box<TemplateExpression>,
        #[serde(rename = "else")]
        else_value: Box<TemplateExpression>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TemplateCondition {
    Equals {
        left: Box<TemplateExpression>,
        right: Box<TemplateExpression>,
    },
    StartsWith {
        value: Box<TemplateExpression>,
        prefix: Box<TemplateExpression>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AsciiTransform {
    Lowercase,
    Uppercase,
    SnakeCase,
    KebabCase,
    PascalCase,
    CamelCase,
}

impl AuthoredPayload {
    pub(crate) fn record_count(&self) -> usize {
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
}

#[doc(hidden)]
pub fn normalize_artifact_locator_paths(pack: &mut AuthoredSemanticModelPack, path: &str) {
    for shard in &mut pack.shards {
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut shard.payload else {
            continue;
        };
        for locator in types
            .iter_mut()
            .map(|fact| &mut fact.locator)
            .chain(members.iter_mut().map(|fact| &mut fact.locator))
        {
            if let Locator::Artifact {
                path: locator_path, ..
            } = locator
            {
                *locator_path = path.to_owned();
            }
        }
    }
}

/// One Go package as a pinned release spec declares it.
///
/// A workspace dependency learns its packages from `go list`, which is not
/// available when authoring a pinned release bundle from a bare source tree.
/// The spec names each package's import path, declared package name, and
/// owned `.go` files explicitly instead, exactly as a pinned Python stub tree
/// names its files: the structure is spec-authored, not toolchain-derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoPinnedPackage {
    pub import_path: String,
    pub name: String,
    pub files: Vec<String>,
}

/// Whether a target's complete model must also describe its overrides.
/// Exact dispatch selects one implementation; receiverless calls have no overrides.
pub const fn target_needs_override_claim(has_receiver: bool, dispatch_is_exact: bool) -> bool {
    has_receiver && !dispatch_is_exact
}

/// Effective regular API stability; const stability is a separate contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RustStability {
    Stable {
        since: GuardVersion,
    },
    /// One sufficient set of feature gates, sorted and deduplicated.
    Unstable {
        #[serde(deserialize_with = "deserialize_stability_features")]
        features: Vec<String>,
    },
    Uncertified,
}

impl RustStability {
    /// Construct a canonical, non-empty sufficient feature set.
    pub fn unstable(features: Vec<String>) -> Self {
        assert!(!features.is_empty());
        assert!(features.windows(2).all(|pair| pair[0] < pair[1]));
        Self::Unstable { features }
    }
}

fn deserialize_stability_features<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let features = Vec::<String>::deserialize(deserializer)?;
    if features.is_empty() || !features.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(serde::de::Error::custom(
            "stability features must be non-empty, sorted and unique",
        ));
    }
    Ok(features)
}

/// First schema carrying native rustdoc effective stability certificates.
pub const RUST_STABILITY_MIN_SCHEMA_VERSION: u32 = 40;

pub use target_independent_claim::TargetIndependentClaim;

mod target_independent_claim {
    use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::borrow::Cow;

    /// The wire value `true` of `MemberFact::target_independent`.
    ///
    /// The type has no constructor outside this module: generators in other
    /// crates, and every in-crate producer, can only write `None`. The only
    /// way to obtain a value is to read it from authored pack bytes, where
    /// validation additionally refuses it in generated and extraction packs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TargetIndependentClaim(());

    impl Serialize for TargetIndependentClaim {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bool(true)
        }
    }

    impl<'de> Deserialize<'de> for TargetIndependentClaim {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            if bool::deserialize(deserializer)? {
                Ok(Self(()))
            } else {
                Err(serde::de::Error::custom(
                    "target_independent is a claim: omit it instead of writing false",
                ))
            }
        }
    }

    impl JsonSchema for TargetIndependentClaim {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("TargetIndependentClaim")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({ "type": "boolean", "const": true })
        }
    }
}

#[cfg(test)]
mod target_independent_construction_tests {
    use std::path::{Path, PathBuf};

    fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }

    /// Whole-word occurrences of `target_independent` (not `callable_family_target_independent`).
    fn mentions(line: &str) -> usize {
        let word = "target_independent";
        line.match_indices(word)
            .filter(|(at, _)| {
                let before = line[..*at].chars().next_back();
                let after = line[at + word.len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
            .count()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13674: generators must not be able to emit an authored target-independence claim"
    )]
    fn no_producer_writes_a_target_independent_claim() {
        // The only places that may name the field beyond writing `None`: the
        // model and validator that define and check it, and the composition
        // side that reads the authored flag. Every generator crate, and every
        // other module, can only write `target_independent: None`.
        let allowed = [
            "bifrost-semantic/src/analyzer/semantic_model/model.rs",
            "bifrost-semantic/src/analyzer/semantic_model/validate.rs",
            "bifrost-analysis/src/analyzer/semantic_model/overlay.rs",
            "bifrost-analysis/src/analyzer/semantic_model/overlay/catalog_row_parity.rs",
        ];
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for entry in std::fs::read_dir(crates).unwrap() {
            let source = entry.unwrap().path().join("src");
            if source.is_dir() {
                rust_sources(&source, &mut files);
            }
        }
        assert!(files.len() > 100, "the scan must see the workspace");
        let mut offenders = Vec::new();
        for file in files {
            let relative = file
                .strip_prefix(crates)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if allowed.contains(&relative.as_str()) {
                continue;
            }
            for (number, line) in std::fs::read_to_string(&file).unwrap().lines().enumerate() {
                let writes_none = line.contains("target_independent: None");
                if mentions(line) > 0 && !writes_none || line.contains("TargetIndependentClaim") {
                    offenders.push(format!("{relative}:{}: {}", number + 1, line.trim()));
                }
            }
        }
        assert!(offenders.is_empty(), "{offenders:#?}");
    }
}

#[cfg(test)]
mod dependency_revision_tests {
    use super::Producer;

    #[test]
    fn dependency_revision_preserves_semver_metadata_and_rotates_keys() {
        use crate::analyzer::semantic_model::{
            GeneratedProductionKey, SEMANTIC_MODEL_SCHEMA_VERSION,
        };
        for version in [
            "1.2.3",
            "1.2.3+go-pack-1",
            "1.2.3+rust-pack-10",
            "1.2.3+csharp-pack-1",
        ] {
            let original = Producer {
                name: "fixture".into(),
                version: version.into(),
            };
            let revised = original.clone().with_dependency_revision();
            let parsed = semver::Version::parse(&revised.version)
                .expect("producer revision must remain semantic-version metadata");
            assert_eq!((parsed.major, parsed.minor, parsed.patch), (1, 2, 3));
            let original_build = semver::Version::parse(version).unwrap().build;
            assert!(parsed.build.as_str().starts_with(original_build.as_str()));
            assert!(!original.has_current_dependency_revision());
            assert!(revised.has_current_dependency_revision());
            // A language-specific revision may follow the shared revision.
            let composed = Producer {
                version: format!("{}.language-revision-2", revised.version),
                ..revised.clone()
            };
            assert!(composed.has_current_dependency_revision());
            let key = |producer: &Producer| {
                GeneratedProductionKey::new(
                    "a".repeat(64),
                    &producer.name,
                    &producer.version,
                    SEMANTIC_MODEL_SCHEMA_VERSION,
                )
                .unwrap()
            };
            assert_ne!(
                key(&original).production_digest(),
                key(&revised).production_digest()
            );
        }
    }
}
