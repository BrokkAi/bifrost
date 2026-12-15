use schemars::JsonSchema;
// The contextual-role fact is shared with the structural layer: a language's
// structural spec reads it from workspace syntax and this format carries it for
// a declaration that is not in the workspace. One enum, declared where both
// layers can name it.
pub use brokk_bifrost_core::analyzer::model::AmbientUseRole;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

/// Provider-local private declarations, retained together under one manifest.
#[derive(Debug, Default)]
pub struct HiddenOwnerSet {
    pub ids: std::collections::HashSet<String>,
    pub fqns: std::collections::HashSet<String>,
}

impl HiddenOwnerSet {
    pub fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }
    pub fn retained_bytes(&self) -> usize {
        fn set_bytes(set: &std::collections::HashSet<String>) -> usize {
            std::mem::size_of::<std::collections::HashSet<String>>()
                .saturating_add(
                    set.capacity()
                        .saturating_mul(std::mem::size_of::<String>() + 1),
                )
                .saturating_add(set.iter().map(String::capacity).sum::<usize>())
        }
        set_bytes(&self.ids).saturating_add(set_bytes(&self.fqns))
    }
}

/// Remove private nested declaration names from the ordinary owner view.
/// Returns whether any names were removed; original facts remain untouched.
pub fn redact_hidden_nested_types(fact: &mut TypeFact, hidden: &HiddenOwnerSet) -> bool {
    let Some(inventory) = &mut fact.jvm_inventory else {
        return false;
    };
    let before = inventory.nested_types.len();
    inventory
        .nested_types
        .retain(|nested| !hidden.fqns.contains(&nested.owner_fqn));
    if inventory.nested_types.len() == before {
        return false;
    }
    inventory.types_complete = false;
    true
}

/// True when any part of a hierarchy target names a private provider owner.
pub fn hierarchy_target_is_hidden(target: &TypeRef, hidden: &HiddenOwnerSet) -> bool {
    let mut found = false;
    brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(
        std::iter::once(target),
        |part| match part {
            TypeRef::Declared { id, .. } => found |= hidden.contains(id),
            TypeRef::Named { name, .. } => found |= hidden.fqns.contains(name),
            _ => {}
        },
    );
    found
}

/// Project an ordinary owner while retaining the original for certified traversal.
///
/// A hidden ancestor opens only hierarchy-dependent completeness: the owner
/// declares its own constructors and members, and none of them are inherited
/// from a superinterface, so the owner-local declared inventories
/// (`callables_complete`, `values_complete`, `types_complete`) are unaffected.
/// What cannot be proven through a redacted edge is the inherited surface:
/// `supertypes_complete` and the TypeFact-level `callable_surface_complete`
/// open instead.
pub fn redact_hidden_type_fact(fact: &mut TypeFact, hidden: &HiddenOwnerSet) -> bool {
    let nested_changed = redact_hidden_nested_types(fact, hidden);
    let visible = |edge: &HierarchyFact| !hierarchy_target_is_hidden(&edge.target, hidden);
    let before = fact.hierarchy.len();
    fact.hierarchy.retain(&visible);
    let mut hierarchy_changed = fact.hierarchy.len() != before;
    if let Some(inventory) = &mut fact.jvm_inventory {
        let before = inventory.supertypes.len();
        inventory.supertypes.retain(&visible);
        hierarchy_changed |= inventory.supertypes.len() != before;
    }
    if hierarchy_changed {
        fact.callable_surface_complete = false;
        if let Some(inventory) = &mut fact.jvm_inventory {
            inventory.supertypes_complete = false;
        }
    }
    nested_changed || hierarchy_changed
}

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
    PROCEDURE_CALLABLE_FORMALS_MIN_SCHEMA_VERSION;
/// First schema with explicit JVM enclosing type parameter scopes.
pub const JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION: u32 = 51;
/// First schema with reviewed Rust declaration parameter bounds.
pub const DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION: u32 = 50;
/// First schema with Ruby singleton and instance summary target spellings.
pub const RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION: u32 = 49;
const _: () = assert!(
    RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
        == brokk_bifrost_semantic_api::analyzer::semantic::dispatch_identity::RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
);
/// First schema for JVM hierarchy-only hidden declarations.
pub const HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION: u32 = 48;
/// Provisional feature number; the coordinator allocates the release number.
pub const SCHEMA_FEATURE_MACRO_EFFECTS: u32 = 47;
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
    SCHEMA_FEATURE_MACRO_EFFECTS,
    HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION,
    RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION,
    DECLARATION_TYPE_PARAMETER_BOUNDS_MIN_SCHEMA_VERSION,
    JVM_ENCLOSING_TYPE_PARAMETERS_MIN_SCHEMA_VERSION,
    PROCEDURE_CALLABLE_FORMALS_MIN_SCHEMA_VERSION,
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
/// Callable procedure formal markers first appear in schema 52.
pub const PROCEDURE_CALLABLE_FORMALS_MIN_SCHEMA_VERSION: u32 = 52;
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

pub use brokk_bifrost_semantic_api::analyzer::semantic_model::model::{
    AnonymousCallableIdentity, SourceAnchor, SourceByteRange, SourceCallableShape,
    SourceDeclarationKind, SourceParameterShape, SourceTypeNode,
};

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

/// The producer name the Python stub producer writes into every manifest it
/// builds. The surface assessment for the Python standard library reads it, so
/// the producer and the assessment share this one constant.
pub const PYTHON_STUB_PRODUCER_NAME: &str = "bifrost-python-stub";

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
        // 45 (interior-mutability and generic-parameter claims), 46 (storage
        // exclusivity), 47 (macro effects), 48 (hidden ancestry), 49
        // (Ruby member domains), and 50 (declaration bounds) precede
        // the latest schema.
        assert_eq!(
            SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS,
            (2..=22)
                .chain([
                    26, 27, 28, 29, 30, 31, 32, 35, 37, 38, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49,
                    50, 51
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
    /// Audited whole-expansion claims, scoped to the shard's defining Cargo package.
    /// Only Rust/Cargo packs may carry these claims, and a shard that carries
    /// them carries no other facts: macro-effect claims live in their own shard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macro_effects: Option<Vec<MacroEffectClaim>>,
}

/// A reviewed whole-expansion assertion, never a lexical no-items certificate.
/// The shard's selectors identify the package and an explicit set of exact
/// audited versions. The source requirement must be proved against that exact
/// Cargo package ID before a claim is consumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MacroEffectClaim {
    pub exported_path: Vec<String>,
    /// The defining package's LIBRARY target name, never its package name.
    /// Admission matches the invoking unit's own dependency entry: the renamed
    /// key, or this library name for an unrenamed key. It never matches a lock
    /// package name alone.
    pub library_name: String,
    pub source: MacroSourceRequirement,
    pub cfg: MacroCfgRequirement,
    /// Reference to the pack repository conformance record, covering every
    /// supported arm for the selected versions. Unsupported-only claims need none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<MacroConformanceEvidence>,
    /// Optional fact that the claim's single-segment exported name N has no
    /// TYPE-namespace binding at the crate root of the selected source that
    /// another crate can name. Absence means no fact. It is universal over
    /// every cfg, feature set and target and covers doc(hidden) items, named
    /// and glob root re-exports, `pub extern crate .. as N`, and
    /// macro-generated root items. Never issue it when the root has
    /// `pub use <other crate>::*`. It covers only the TYPE namespace, never the
    /// value namespace. A consumer uses it only to discharge an import whose
    /// source path is exactly `<root>::N`, never for `self`, globs, nested
    /// paths or another crate's name. It is separate from a lexical
    /// no-items certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_type_namespace: Option<MacroRootTypeNamespaceFact>,
    /// First matching arm wins. The last arm must be an unsupported catch-all.
    pub arms: Vec<MacroEffectArm>,
}

/// The root TYPE-namespace vacancy fact and the audit method that established
/// it (N2). Presence with `vacant: true` is the fact; a missing field means no
/// fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MacroRootTypeNamespaceFact {
    /// Must be true.
    pub vacant: bool,
    /// How the pack established the fact, for example a source audit of the
    /// root module and its re-exports. Must not be empty.
    pub established_by: String,
}

impl MacroEffectClaim {
    pub fn record_count(&self) -> usize {
        self.arms.iter().fold(1usize, |count, arm| {
            let count = count.saturating_add(1);
            match arm {
                MacroEffectArm::Unsupported { .. } => count,
                MacroEffectArm::Supported {
                    operands, calls, ..
                } => calls
                    .iter()
                    .fold(count.saturating_add(operands.len()), |n, call| {
                        n.saturating_add(1).saturating_add(call.arguments.len())
                    }),
            }
        })
    }
}

/// Without a hash this requires a crates.io registry source with a lockfile
/// checksum; alternative registries are never crates.io. Any source hash binds
/// exactly one selected source, so it requires one exact selector version.
/// A verified source hash is bound to the selected source artifact,
/// never to a rustdoc artifact or model digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MacroSourceRequirement {
    CratesIo {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    VerifiedSource {
        sha256: String,
    },
}

/// Authors either attest every build.rs/compiler cfg outcome for the claimed
/// versions or list assumptions that a consumer must independently prove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MacroCfgRequirement {
    AllOutcomes,
    Required { cfgs: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MacroConformanceEvidence {
    pub id: String,
    /// The exact audited versions, strictly ascending. Every selector version
    /// must appear in this set. A selector with no evidence must be an
    /// unsupported-only claim.
    pub versions: Vec<String>,
}

/// Fixed engine binding shapes interpreted with macro_rules fragment semantics.
/// `literal` denotes a literal fragment, not necessarily a string literal.
/// Literal and single-expression shapes accept the fragment and an optional
/// trailing comma. Format accepts a literal template, a comma, one or more
/// comma-separated expressions or `name = expression` arguments, and an
/// optional trailing comma. Condition shapes add a leading expression and comma.
/// Named and positional format expressions are bound in source order. Other
/// token forms match only a later arm, including the unsupported catch-all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MacroSyntax {
    Literal,
    SingleExpression,
    Format,
    ConditionLiteral,
    ConditionExpression,
    ConditionFormat,
    CatchAll,
}

/// A supported arm asserts that the expansion evaluates exactly the listed
/// bound operands once, in order, makes exactly the listed calls, and has no
/// other statement, item, binding or control transfer except the effect.
/// The consumer must refuse arms requiring type-directed dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MacroEffectArm {
    Unsupported {
        syntax: MacroSyntax,
    },
    Supported {
        syntax: MacroSyntax,
        operands: Vec<MacroBoundOperand>,
        calls: Vec<MacroEffectCall>,
        effect: MacroEffect,
        /// Explicit claim that the returned or produced value is fresh and is
        /// constructed from the named bound slots. It may appear on literal and
        /// format bindings only. The engine never infers it, and it says
        /// nothing about any must-property of the listed constructor calls: the
        /// ordered call list still describes what runs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload: Option<MacroEffectPayload>,
    },
}

/// The payload's freshness and may-flow sources. `fresh_from` names bound
/// slots whose values may flow into the freshly constructed value. It is a
/// may-flow statement, not a must-property of the calls that build it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MacroEffectPayload {
    /// Nonempty bound-slot names, each occurring once.
    pub fresh_from: Vec<String>,
}

/// Ordered source bindings; `format_arguments` names the ordered collection of
/// positional and named expressions. Failure-only operands are not evaluated
/// on a successful conditional arm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MacroBoundOperand {
    pub name: String,
    pub evaluation: MacroOperandEvaluation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MacroOperandEvaluation {
    Always,
    OnConditionFalse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MacroEffectCall {
    /// Canonical defining-package-relative (`crate`) or absolute crate path.
    pub callee: Vec<String>,
    pub arguments: Vec<MacroEffectArgument>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MacroEffectArgument {
    /// A single bound operand; the variadic format collection is not a value.
    Operand { name: String },
    /// The single value of core/std `format_args!`, built from the bound
    /// literal template and the ordered positional and named arguments.
    /// A pack must audit every claimed version to prove any private re-export
    /// such as `__private::format_args` names this standard macro.
    StdFormatArguments { template: String, arguments: String },
    /// A zero-based index into the preceding calls.
    CallResult { index: usize },
    /// A literal template value, not source code to parse.
    LiteralTemplate { value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MacroEffect {
    /// Evaluate to the bound result without transferring control.
    ValueOnly { result: MacroEffectArgument },
    /// Unconditionally return `Err(result)` from the enclosing function.
    ErrorReturn { result: MacroEffectArgument },
    /// False evaluates failure-only operands, makes the listed calls, and
    /// returns `Err(result)` from the enclosing function; true yields unit
    /// and continues without those operations.
    ConditionalErrorReturn {
        condition: String,
        result: MacroEffectArgument,
    },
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

pub use brokk_bifrost_semantic_api::analyzer::semantic_model::model::*;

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

    // Accept only a field-only, exhaustive `let MemberFact` pattern. The
    // compiler checks its field inventory; a `..` pattern is not exhaustive.
    fn ignored_exhaustive_member_field(lines: &[&str], index: usize) -> bool {
        if lines[index].trim() != "target_independent: _," {
            return false;
        }
        let Some(start) = (0..index)
            .rev()
            .find(|&i| lines[i].trim() == "let MemberFact {")
        else {
            return false;
        };
        let Some(end) = (index + 1..lines.len()).find(|&i| lines[i].trim() == "} = fact;") else {
            return false;
        };
        lines[start + 1..end].iter().all(|line| {
            let Some(field) = line.trim().strip_suffix(',') else {
                return false;
            };
            let name = field.strip_suffix(": _").unwrap_or(field);
            let mut chars = name.chars();
            chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    }

    fn forbidden_mention(lines: &[&str], index: usize) -> bool {
        let line = lines[index];
        let writes_none = line.contains("target_independent: None");
        (mentions(line) > 0 && !writes_none && !ignored_exhaustive_member_field(lines, index))
            || line.contains("TargetIndependentClaim")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13674: generators must not be able to emit an authored target-independence claim"
    )]
    fn no_producer_writes_a_target_independent_claim() {
        // Exercise the same scanner on both the ignored field and a producer
        // construction in active_models.rs. A rest pattern is not exhaustive.
        let pattern = ["let MemberFact {", "target_independent: _,", "} = fact;"];
        assert!(!forbidden_mention(&pattern, 1));
        let producer = [
            "let member = MemberFact {",
            "target_independent: Some(claim),",
            "};",
        ];
        assert!(forbidden_mention(&producer, 1));
        let rest = [
            "let MemberFact {",
            "target_independent: _,",
            "..",
            "} = fact;",
        ];
        assert!(forbidden_mention(&rest, 1));

        // The only places that may name the field beyond writing `None`: the
        // model and validator that define and check it, and the composition
        // side that reads the authored flag. Every generator crate, and every
        // other module, can only write `target_independent: None`. An
        // exhaustive reader may also ignore the field in its pattern.
        let allowed = [
            "bifrost-semantic-model/src/analyzer/semantic_model/model.rs",
            "bifrost-semantic-api/src/analyzer/semantic_model/model.rs",
            "bifrost-semantic-model/src/analyzer/semantic_model/validate.rs",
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
            let source = std::fs::read_to_string(&file).unwrap();
            let lines: Vec<_> = source.lines().collect();
            for (number, line) in lines.iter().enumerate() {
                if forbidden_mention(&lines, number) {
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
