#[doc(hidden)]
pub mod java_functional;
#[doc(hidden)]
pub mod java_hierarchy;

pub use crate::analyzer::semantic_model::overlay::java_hierarchy::JavaHierarchyAnswer;
use std::sync::Arc;

pub use crate::analyzer::semantic_model::overlay::java_hierarchy::JavaHierarchyIncomplete;

pub use crate::analyzer::semantic_model::overlay::java_hierarchy::JavaHierarchyWitness;

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::analyzer::semantic_model::ActivePackExtractionGap;

use brokk_bifrost_core::analyzer::model::AmbientUseRole;

use crate::analyzer::semantic_model::AsciiTransform;

use crate::analyzer::semantic_model::Completeness;

use crate::analyzer::semantic_model::EmbeddedTypeFact;

use crate::analyzer::semantic_model::ExplicitValueOperation;

use crate::analyzer::semantic_model::HierarchyFact;

use crate::analyzer::semantic_model::HierarchyKind;

use crate::analyzer::semantic_model::ImplicitOperation;

use crate::analyzer::semantic_model::KeyedReadBehavior;

use crate::analyzer::semantic_model::KeyedReadObservation;

use crate::analyzer::semantic_model::Locator;

use crate::analyzer::semantic_model::MemberFact;

use crate::analyzer::semantic_model::MemberKind;

use crate::analyzer::semantic_model::ReceiverFact;

use crate::analyzer::semantic_model::RelationKind;

use crate::analyzer::semantic_model::RuleTrigger;

use crate::analyzer::semantic_model::RuntimeGlobalBindingEvidence;

use crate::analyzer::semantic_model::RuntimeGlobalExposure;

use crate::analyzer::semantic_model::RuntimeValuesPayload;

use crate::analyzer::semantic_model::Signature;

use crate::analyzer::semantic_model::StructuredTypeExpression;

use crate::analyzer::semantic_model::TemplateExpression;

use crate::analyzer::semantic_model::TemplateParameter;

use crate::analyzer::semantic_model::TemplateSignature;

use crate::analyzer::semantic_model::TemplateTypeRef;

use crate::analyzer::semantic_model::TypeFact;

use crate::analyzer::semantic_model::TypeKind;

use crate::analyzer::semantic_model::TypeParameterConstraint;

use crate::analyzer::semantic_model::TypeRef;

use crate::analyzer::semantic_model::TypeRefReferenceKind;

use crate::analyzer::semantic_model::TypeValueSemantics;

use crate::analyzer::semantic_model::Visibility;

use brokk_bifrost_semantic_api::analyzer::semantic::LengthDelimitedDigest;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

#[doc(hidden)]
pub const MODEL_URI_BASE: &str = "bifrost-model://v1";

pub use brokk_bifrost_semantic_api::analyzer::semantic_model::overlay::*;

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct GeneratedFunctionScope {
    #[doc(hidden)]
    pub file: String,
    #[doc(hidden)]
    pub module: String,
    #[doc(hidden)]
    pub local: Option<(usize, usize)>,
}

/// Which owner a nominal model type reference names.
///
/// `D` is the declaration: borrowed while the candidates are being classified,
/// owned once a caller returns it. There is no Absent answer yet: proving
/// absence needs every selected provider that could declare the name to have
/// answered completely (#7531), and no provider records that today, so an
/// empty candidate set is Unknown.
#[derive(Debug, Clone)]
pub enum ModelTypeOwnerAnswer<D> {
    Unique {
        owner: ModelSymbolRef,
        declaration: D,
    },
    Ambiguous(Vec<ModelSymbolRef>),
    /// The selected contributors' exact identity or metadata claims conflict.
    /// No usable owner accompanies this answer.
    Conflict(ModelIdentityConflict),
    Unknown {
        reason: ModelTypeOwnerUnknown,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelTypeOwnerUnknown {
    /// No candidate declaration names a type of the requested kind.
    NoDeclaringProvider,
    /// A candidate's pack marks its identity ambiguous.
    AmbiguousProvenance,
}

impl<D> ModelTypeOwnerAnswer<D> {
    pub fn map_declaration<E>(self, map: impl FnOnce(D) -> E) -> ModelTypeOwnerAnswer<E> {
        match self {
            Self::Unique { owner, declaration } => ModelTypeOwnerAnswer::Unique {
                owner,
                declaration: map(declaration),
            },
            Self::Ambiguous(owners) => ModelTypeOwnerAnswer::Ambiguous(owners),
            Self::Conflict(conflict) => ModelTypeOwnerAnswer::Conflict(conflict),
            Self::Unknown { reason } => ModelTypeOwnerAnswer::Unknown { reason },
        }
    }
}

/// Classify candidate declarations already restricted to one nominal
/// reference. `is_type_owner` is the caller language's type-kind rule.
///
/// Candidates are one owner when they share the defining pack (by digest) and
/// the qualified name; the first such candidate is the answer. Distinct packs
/// or names make the answer Ambiguous. The callers differ only in which
/// candidates they pass: the selected view passes provider-pinned groups, and
/// the JVM's unselected lookup passes its folded view (#7605).
pub fn classify_model_type_owner<'a>(
    candidates: impl IntoIterator<Item = &'a SemanticModelSymbol>,
    is_type_owner: impl Fn(SemanticModelSymbolKind) -> bool,
) -> ModelTypeOwnerAnswer<&'a SemanticModelSymbol> {
    let mut owners: Vec<&'a SemanticModelSymbol> = Vec::new();
    for candidate in candidates
        .into_iter()
        .filter(|candidate| is_type_owner(candidate.kind))
    {
        if candidate.provenance.ambiguous {
            return ModelTypeOwnerAnswer::Unknown {
                reason: ModelTypeOwnerUnknown::AmbiguousProvenance,
            };
        }
        if !owners.iter().any(|owner| {
            owner.provenance.pack_digest == candidate.provenance.pack_digest
                && owner.qualified_name == candidate.qualified_name
        }) {
            owners.push(candidate);
        }
    }
    let owner_ref = |declaration: &SemanticModelSymbol| ModelSymbolRef {
        symbol_id: declaration.id.clone(),
        provider: ModelProvider::from(&declaration.provenance),
    };
    match owners.as_slice() {
        [] => ModelTypeOwnerAnswer::Unknown {
            reason: ModelTypeOwnerUnknown::NoDeclaringProvider,
        },
        [declaration] => ModelTypeOwnerAnswer::Unique {
            owner: owner_ref(declaration),
            declaration,
        },
        _ => ModelTypeOwnerAnswer::Ambiguous(owners.iter().map(|owner| owner_ref(owner)).collect()),
    }
}

/// Selected composition answer semantics. Bump when G1 composition changes.
/// #10045: authored Rust family certification now survives generated std composition.
/// #10989: an authored family claim survives composition in every language,
/// checked against the artifact's family of the same declared arity.
/// #11884: relation rows are admitted by their provenance before composition,
/// so composed answers for unchanged inputs can change.
/// #10572: composition carries independent class-finality claims.
/// An authored target-independent family claim survives an approximate
/// activation whose every reason is an unknown target.
/// #16723: authored same-(realm, id) owners and members join in every
/// language, not only Python.
/// #21138: a donor family or exact-return claim transfers only when donor,
/// receiving artifact and composed provenance are effectively Complete.
/// #21381: compare JVM artifact declarations using each provider's effective completeness claims.
/// #22949: a Go type implements an interface through its pointer-receiver methods.
pub const MODEL_COMPOSITION_VERSION: u32 = 13;

/// The caller compilation's providers, canonicalized before hashing.
#[derive(Debug, Clone)]
pub struct ModelProviderSelection {
    providers: std::collections::BTreeSet<ModelProvider>,
    digest: [u8; 32],
}

impl ModelProviderSelection {
    /// Go passes every provider of the active model set
    /// (ResolvedActiveSemanticModels::model_provider_selection); a per-compilation
    /// caller passes only the providers its compilation selects.
    pub fn new(providers: impl IntoIterator<Item = ModelProvider>) -> Self {
        let providers = providers
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let digest = model_provider_selection_digest(&providers, MODEL_COMPOSITION_VERSION);
        Self { providers, digest }
    }

    pub fn contains(&self, provider: &ModelProvider) -> bool {
        self.providers.contains(provider)
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

fn model_provider_selection_digest(
    providers: &std::collections::BTreeSet<ModelProvider>,
    composition_version: u32,
) -> [u8; 32] {
    let mut hasher = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost.model-provider-selection.v1",
    );
    hasher.field("composition_version", &composition_version.to_le_bytes());
    for provider in providers {
        hasher.field("pack_id", provider.pack_id.as_bytes());
        hasher.field("pack_version", provider.pack_version.as_bytes());
        hasher.field("pack_digest", provider.pack_digest.as_bytes());
    }
    hasher.finish()
}

#[cfg(test)]
#[test]
fn model_selection_digest_versions_composition() {
    let providers = std::collections::BTreeSet::from([ModelProvider {
        pack_id: "fixture.provider".into(),
        pack_version: "1.0.0".into(),
        pack_digest: "fixture-digest".into(),
    }]);
    assert_eq!(
        ModelProviderSelection::new(providers.clone()).digest(),
        model_provider_selection_digest(&providers, MODEL_COMPOSITION_VERSION),
    );
    assert_ne!(
        model_provider_selection_digest(&providers, MODEL_COMPOSITION_VERSION),
        model_provider_selection_digest(&providers, MODEL_COMPOSITION_VERSION + 1),
    );
}

#[derive(Debug, Clone)]
pub struct ModelOwnerDeclarations {
    pub owner: ModelSymbolRef,
    pub declaration: SemanticModelSymbol,
    /// Composed members excluding identified Go promotion copies. Consult
    /// members_state before treating these as exact direct declarations.
    pub members: Vec<ModelMemberDeclaration>,
    pub members_state: ModelMembersState,
    /// Aggregate authority for proving that an unlisted member is absent.
    pub inventory: ModelInventoryState,
}

impl ModelOwnerDeclarations {
    /// Ordinary owners keep their baseline absence rules. A reconciled owner
    /// must use the selected member inventory, including its contributors.
    pub fn joined_member_inventory_complete(&self) -> bool {
        !self.declaration.is_authored_joined_owner()
            || self.inventory == ModelInventoryState::Complete
    }
}

/// Why selected declarations cannot be treated as one exact model identity.
/// The declaration refs on [`ModelIdentityConflict`] retain every provider
/// whose applicable claim participated in the conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelIdentityConflictKind {
    DifferentIds,
    GuardUnproven,
    ProviderLimit,
    IncomparableOwner,
    AmbiguousProvenance,
    UnreconciledContributors,
    QualifiedName,
    Kind,
    Locator,
    RuntimeBases,
    MemberSignature,
    MemberIdentity,
    ExactClaim,
    CompleteInventory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelIdentityConflict {
    pub kind: ModelIdentityConflictKind,
    /// The affected member, or `None` for an owner-wide conflict.
    pub member: Option<String>,
    pub declarations: Vec<ModelSymbolRef>,
}

/// The one view of a composed declaration: its representative, every absorbed
/// contributor, and whether the composition proved the identity. Consumers
/// must not infer a target from the raw provider alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelComposedSymbol {
    pub representative: ModelSymbolRef,
    pub contributors: Vec<ModelSymbolRef>,
    pub ambiguous: bool,
}

impl SemanticModelSymbol {
    /// Only an opted-in authored owner join changes member inventory authority.
    /// Curated annotation folds for other languages do not establish a join.
    pub fn is_authored_joined_owner(&self) -> bool {
        self.owner_id.is_none()
            && !self.semantic_contributors.is_empty()
            && self.provenance.extraction.is_none()
            && self
                .semantic_contributors
                .iter()
                .all(|contributor| contributor.record_id == self.id)
    }

    /// Reach a joined or composed symbol only through this accessor.
    pub fn composed_identity(&self) -> ModelComposedSymbol {
        ModelComposedSymbol {
            representative: ModelSymbolRef {
                symbol_id: self.id.clone(),
                provider: ModelProvider::from(&self.provenance),
            },
            contributors: self
                .semantic_contributors
                .iter()
                .map(|provenance| ModelSymbolRef {
                    symbol_id: provenance.record_id.clone(),
                    provider: ModelProvider::from(provenance),
                })
                .collect(),
            // Composition owns the representative's identity verdict. A
            // successful same-ID join clears it; refused joins keep it open.
            // Artifact folds also retain annotation contributors whose raw
            // ambiguity does not weaken the extracted declaration's identity.
            ambiguous: self.provenance.ambiguous,
        }
    }
}

/// Whether the selected contributors certify an owner's member inventory.
/// This is independent of [`ModelMembersState`], which only describes
/// whether the retained members are known to be direct declarations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelInventoryState {
    Complete,
    Incomplete(ModelInventoryGap),
    Conflict(ModelIdentityConflict),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelInventoryGap {
    NoCompleteInventory,
    GuardUnproven,
    ContributorUnavailable,
}

/// A contributor ref is equivalent to a representative only when the
/// selected authority proved that mapping. Open references never compare as
/// a different proved class, or as the requested representative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelRefMapping {
    Mapped(ModelSymbolRef),
    Unmapped(ModelRefMappingGap),
    Conflict(ModelIdentityConflict),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelRefMappingGap {
    NotSelected,
    ContributorUnavailable,
    GuardUnproven,
}

/// Additive amendment to #7509 issuecomment-6448637997, with the
/// coordinator's structural-marking redesign: incomplete embedding or imprecise
/// declaring sites cannot prove that every retained member is direct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelMembersState {
    Exact,
    MayIncludePromotionCopies,
}

#[derive(Debug, Clone)]
pub struct ModelMemberDeclaration {
    pub member: ModelSymbolRef,
    pub declaration: SemanticModelSymbol,
}

/// Every unresolved forward is an open boundary, never an absence (#7534).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelForwardGap {
    /// No selected provider declares the target.
    NoSelectedTarget,
    /// Selected providers tie at the highest admissible version (CS1703).
    Tie,
    /// Only versions below the referenced one are selected (CS1705).
    OnlyLowerVersion,
    /// The request-local walk revisited a provider within the selection.
    Cycle,
    /// The matching provider declares neither the owner nor a further forward.
    TargetLacksOwner,
}

#[derive(Debug, Clone)]
pub enum ModelOwnerAnswer {
    Declared(ModelOwnerDeclarations),
    /// No declaration can safely stand for this owner's selected contributors.
    Conflict(ModelIdentityConflict),
    /// Authored forward where the walk stopped, never a guessed declaration.
    UnresolvedForward {
        forward: ModelSymbolRef,
        declaration: SemanticModelSymbol,
        gap: ModelForwardGap,
    },
}

/// Authored declaring coordinates, never a record-addressed model URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaringSite<'a> {
    Artifact(&'a str, &'a str),
    Authored(&'a SemanticModelLocation),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotedFrom {
    pub declaring_member_id: String,
    pub depth: usize,
}

/// Language-owned declaration partition within one owner/name/receiver key.
/// This is a runtime projection of existing model facts, not pack wire data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SemanticModelCallableGroup {
    #[default]
    Owner,
    Trait([u8; 32]),
    UnknownTrait,
}

#[derive(Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct SemanticModelSymbol {
    /// The full declaration group is selected before argument filtering.
    #[serde(skip)]
    pub callable_group: SemanticModelCallableGroup,
    /// Go promotion provenance reconstructed from the authored declaring site.
    #[serde(skip)]
    pub promoted_from: Option<PromotedFrom>,
    /// Exactness of the Go embedding closure used to identify promotion copies.
    #[serde(skip)]
    pub members_state: ModelMembersState,
    /// Order key frozen before composition. semantic_symbol_source_key is its
    /// only reader; it must never serve as a lookup or presentation name.
    #[serde(skip)]
    #[doc(hidden)]
    pub pre_composition_qualified_name: Option<String>,
    /// #6542: curated declarations contributing semantics to this artifact
    /// declaration. Structural identity always remains `id` / `provenance`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub semantic_contributors: Vec<SemanticModelProvenance>,
    /// Current activation authority, distinct from this positive declaration.
    #[serde(skip)]
    #[doc(hidden)]
    pub jvm_owner_family_enumerated: bool,
    /// Authored Python runtime base classes in declaration order. None means
    /// unknown bases; Some(empty) means a proven root. Other
    /// languages take base types from their own declaration facts.
    #[serde(skip)]
    pub python_runtime_bases: Option<Vec<TypeRef>>,
    #[serde(skip)]
    #[doc(hidden)]
    pub rust_generated_scope: Option<Box<GeneratedFunctionScope>>,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    pub name: String,
    pub qualified_name: String,
    pub language: String,
    pub kind: SemanticModelSymbolKind,
    pub visibility: Visibility,
    #[serde(skip)]
    #[doc(hidden)]
    pub is_static: bool,
    #[serde(skip)]
    #[doc(hidden)]
    pub non_overridable: Option<crate::analyzer::semantic_model::NonOverridableEvidence>,
    #[serde(skip)]
    #[doc(hidden)]
    pub declaration_is_abstract: bool,
    #[serde(skip)]
    #[doc(hidden)]
    pub declaration_is_sealed: bool,
    #[serde(skip)]
    #[doc(hidden)]
    pub declaration_is_final: Option<bool>,
    #[serde(skip)]
    #[doc(hidden)]
    pub callable_surface_complete: bool,
    /// The source pack state before Fenced is projected as partial provenance.
    #[serde(skip)]
    #[doc(hidden)]
    pub source_completeness: Completeness,
    /// The serialized value inventory fence of a declaration owner.
    #[serde(skip)]
    #[doc(hidden)]
    pub values_complete: bool,
    /// The serialized supertype fence of a declaration owner.
    #[serde(skip)]
    #[doc(hidden)]
    pub supertypes_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip)]
    #[doc(hidden)]
    pub structured_signature: Option<Signature>,
    #[serde(skip)]
    #[doc(hidden)]
    pub has_explicit_type_terms: bool,
    #[serde(skip)]
    #[doc(hidden)]
    pub callable_shape: Option<String>,
    #[serde(skip)]
    #[doc(hidden)]
    pub callable_shape_evidence_complete: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub callable_family_complete: bool,
    /// The reviewed authored claim that `callable_family_complete` holds on
    /// every target. Set only from an authored shard (never a generated or
    /// extraction pack) and read only from the authored side of composition.
    #[serde(skip)]
    #[doc(hidden)]
    pub callable_family_target_independent: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exact_return_classes: Vec<TypeRef>,
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub type_parameter_constraints: Vec<TypeParameterConstraint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_type_parameter_bounds:
        Option<Vec<crate::analyzer::semantic_model::model::DeclarationTypeParameterBounds>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub underlying_type: Option<StructuredTypeExpression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_semantics: Option<TypeValueSemantics>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub embedded_types: Vec<EmbeddedTypeFact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver: Option<ReceiverFact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implicit_operation: Option<ImplicitOperation>,
    /// The declaration's reviewed role in a value operation the call site
    /// spells, carried through from the pack record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_operation: Option<ExplicitValueOperation>,
    /// The declaration's reviewed contextual role, carried through from the
    /// pack record. `None` means the producer did not review it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ambient_use: Option<AmbientUseRole>,
    #[serde(skip)]
    #[doc(hidden)]
    pub value_type: Option<TypeRef>,
    #[serde(skip)]
    #[doc(hidden)]
    pub proxied_type: Option<TypeRef>,
    #[serde(skip)]
    #[doc(hidden)]
    pub extension_receiver: Option<TypeRef>,
    #[serde(skip)]
    #[doc(hidden)]
    pub extension_receiver_constraints: Vec<TypeRef>,
    #[serde(skip)]
    #[doc(hidden)]
    pub locator_path: Option<String>,
    #[serde(skip)]
    #[doc(hidden)]
    pub locator_symbol: Option<String>,
    pub location: SemanticModelLocation,
    pub provenance: SemanticModelProvenance,
}

// Composition hashes this existing input projection for generated symbols.
// callable_group is derived from model inputs by the running language support;
// it is not an additional authored input. Keep the base Debug input fields,
// including its authored target-independence claim, in their existing order.
impl std::fmt::Debug for SemanticModelSymbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // An added input field must make this projection an explicit choice.
        let Self {
            callable_group: _,
            promoted_from,
            members_state,
            pre_composition_qualified_name,
            semantic_contributors,
            jvm_owner_family_enumerated,
            python_runtime_bases,
            rust_generated_scope,
            id,
            owner_id,
            name,
            qualified_name,
            language,
            kind,
            visibility,
            is_static,
            non_overridable,
            declaration_is_abstract,
            declaration_is_sealed,
            declaration_is_final,
            callable_surface_complete,
            source_completeness,
            values_complete,
            supertypes_complete,
            signature,
            structured_signature,
            has_explicit_type_terms,
            callable_shape,
            callable_shape_evidence_complete,
            callable_family_complete,
            callable_family_target_independent,
            exact_return_classes,
            aliases,
            type_parameter_constraints,
            declaration_type_parameter_bounds,
            underlying_type,
            value_semantics,
            embedded_types,
            receiver,
            implicit_operation,
            explicit_operation,
            ambient_use,
            value_type,
            proxied_type,
            extension_receiver,
            extension_receiver_constraints,
            locator_path,
            locator_symbol,
            location,
            provenance,
        } = self;
        let mut debug = f.debug_struct("SemanticModelSymbol");
        debug
            .field("promoted_from", promoted_from)
            .field("members_state", members_state)
            .field(
                "pre_composition_qualified_name",
                pre_composition_qualified_name,
            )
            .field("semantic_contributors", semantic_contributors)
            .field("jvm_owner_family_enumerated", jvm_owner_family_enumerated)
            .field("python_runtime_bases", python_runtime_bases)
            .field("rust_generated_scope", rust_generated_scope)
            .field("id", id)
            .field("owner_id", owner_id)
            .field("name", name)
            .field("qualified_name", qualified_name)
            .field("language", language)
            .field("kind", kind)
            .field("visibility", visibility)
            .field("is_static", is_static)
            .field("non_overridable", non_overridable)
            .field("declaration_is_abstract", declaration_is_abstract)
            .field("declaration_is_sealed", declaration_is_sealed)
            .field("declaration_is_final", declaration_is_final)
            .field("callable_surface_complete", callable_surface_complete)
            .field("source_completeness", source_completeness)
            .field("values_complete", values_complete)
            .field("supertypes_complete", supertypes_complete)
            .field("signature", signature)
            .field("structured_signature", structured_signature)
            .field("has_explicit_type_terms", has_explicit_type_terms)
            .field("callable_shape", callable_shape)
            .field(
                "callable_shape_evidence_complete",
                callable_shape_evidence_complete,
            )
            .field("callable_family_complete", callable_family_complete)
            .field(
                "callable_family_target_independent",
                callable_family_target_independent,
            )
            .field("exact_return_classes", exact_return_classes)
            .field("aliases", aliases)
            .field("type_parameter_constraints", type_parameter_constraints)
            .field("underlying_type", underlying_type)
            .field("value_semantics", value_semantics)
            .field("embedded_types", embedded_types)
            .field("receiver", receiver)
            .field("implicit_operation", implicit_operation)
            .field("explicit_operation", explicit_operation)
            .field("ambient_use", ambient_use)
            .field("value_type", value_type)
            .field("proxied_type", proxied_type)
            .field("extension_receiver", extension_receiver)
            .field(
                "extension_receiver_constraints",
                extension_receiver_constraints,
            )
            .field("locator_path", locator_path)
            .field("locator_symbol", locator_symbol)
            .field("location", location)
            .field("provenance", provenance);
        if declaration_type_parameter_bounds.is_some() {
            debug.field(
                "declaration_type_parameter_bounds",
                declaration_type_parameter_bounds,
            );
        }
        debug.finish()
    }
}

/// The structured identity of a callable that the semantic oracle resolved
/// without materializing a declaration.
///
/// This is deliberately the same shape as the oracle's unmaterialized target
/// key. Callers should populate it from that typed target, rather than deriving
/// it from a rendered signature or a source spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SemanticModelCallableKey<'a> {
    pub language: &'a str,
    pub owner: &'a str,
    pub member: &'a str,
    pub has_receiver: bool,
    pub parameter_count: u32,
    /// Ruby binds a receiver in both domains; this is independent of that fact.
    pub ruby_is_static: Option<bool>,
}

impl<'a> SemanticModelCallableKey<'a> {
    pub const fn new(
        language: &'a str,
        owner: &'a str,
        member: &'a str,
        has_receiver: bool,
        parameter_count: u32,
    ) -> Self {
        Self {
            language,
            owner,
            member,
            has_receiver,
            parameter_count,
            ruby_is_static: None,
        }
    }

    pub const fn with_ruby_member_domain(mut self, is_static: Option<bool>) -> Self {
        self.ruby_is_static = is_static;
        self
    }

    pub fn admits_member(self, member: &SemanticModelSymbol) -> bool {
        self.language != "ruby"
            || self
                .ruby_is_static
                .is_none_or(|value| member.is_static == value)
    }
}

/// The structured application facts for one call to a modeled callable.
///
/// These facts come from the shared call-shape relation, not from a reparsed
/// call expression. They are necessary because written-argument count is not
/// callable applicability: named actuals, defaults, and unexpanded spreads all
/// change which declaration can accept the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticModelCallApplication {
    Unknown,
    Written {
        positional_count: u32,
        named_labels: Vec<String>,
        has_spread: bool,
    },
}

impl SemanticModelCallApplication {
    pub fn positional(parameter_count: u32) -> Self {
        Self::Written {
            positional_count: parameter_count,
            named_labels: Vec::new(),
            has_spread: false,
        }
    }

    pub fn structured(
        positional_count: usize,
        named_labels: Vec<String>,
        has_spread: bool,
    ) -> Self {
        let positional_count =
            u32::try_from(positional_count).expect("structured argument counts fit u32");
        Self::Written {
            positional_count,
            named_labels,
            has_spread,
        }
    }

    #[doc(hidden)]
    pub fn written(&self) -> Option<(usize, &[String], bool)> {
        match self {
            Self::Unknown => None,
            Self::Written {
                positional_count,
                named_labels,
                has_spread,
            } => Some((
                usize::try_from(*positional_count).expect("u32 argument count fits usize"),
                named_labels,
                *has_spread,
            )),
        }
    }
}

/// Why a model record cannot provide an exact formal layout for one external
/// call target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelCallableIncompleteReason {
    /// The owner or member came from a partial active model.
    PartialModel,
    /// The active models could not be read in full for this owner or member:
    /// their JVM-family part was open.
    InputUnavailable,
    /// The active model explicitly marked this record as ambiguous.
    AmbiguousModel,
    /// The model did not publish a structured signature.
    MissingSignature,
    /// The model published a signature but omitted one formal name.
    MissingFormalName { ordinal: usize },
    /// The call shape did not enumerate an exact application.
    ApplicationUnavailable,
    /// The written positional and named actuals match no declaration.
    ApplicationMismatch,
    /// A spread or splat prevents exact application and formal mapping.
    UnexpandedSpread,
}

/// Typed result of resolving an unmaterialized external target against the
/// activated declaration-model overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelCallableDisposition {
    Empty,
    Unique,
    /// Multiple overloads remain applicable but share one exact binding
    /// layout. Their overload identity remains unresolved.
    CompatibleLayout,
    /// One runtime callable has a common layout, but its signature set is not
    /// certified complete. No individual signature has been selected.
    RuntimeSlotLayout,
    Conflict,
    Incomplete(SemanticModelCallableIncompleteReason),
}

#[derive(Debug)]
pub struct SemanticModelCallableMatch {
    pub records: Vec<Arc<SemanticModelSymbol>>,
    pub disposition: SemanticModelCallableDisposition,
    /// When `disposition` is `Incomplete(PartialModel)` only because no model
    /// certifies the one owner's overload family complete, the `Unique`,
    /// `CompatibleLayout` or `Conflict` answer the known members give. A
    /// consumer may bind through it only as a possible identity (#10761).
    pub possible: Option<SemanticModelCallableDisposition>,
}

impl SemanticModelCallableMatch {
    pub fn unique(&self) -> Option<Arc<SemanticModelSymbol>> {
        (self.disposition == SemanticModelCallableDisposition::Unique)
            .then(|| self.records.first().cloned())
            .flatten()
    }

    /// Stable identity of the exact declared callable family represented by
    /// this match. A unique declaration keeps its authored record identity;
    /// a complete overload family receives a domain-separated identity over
    /// its exact record identities. The latter names the callable without
    /// pretending that one overload record was selected.
    pub fn callable_family_id(&self) -> Option<String> {
        semantic_model_callable_family_id(&self.records)
    }
}

/// Derive one exact callable-family identity from active model records.
///
/// Every overload must belong to a complete model or explicitly certify
/// complete family coverage, and share one structured owner/name/call shape
/// plus one activation provenance. This is deliberately unavailable for
/// partial, ambiguous, cross-pack, or merely same-named records.
pub fn semantic_model_callable_family_id<T: std::borrow::Borrow<SemanticModelSymbol>>(
    records: &[T],
) -> Option<String> {
    let first = records.first()?.borrow();
    let record_ids = uniform_callable_family_record_ids(records)?;
    if records.len() == 1 {
        // A generated C function has no overload family within its header
        // owner. Keep its authored owner/member locator as the family
        // identity even when the variadic signature deliberately cannot
        // certify complete callable-family coverage. The signature remains
        // incomplete for binding purposes; this only gives policy locators a
        // stable identity to resolve.
        if first.language == "cpp"
            && first.kind == SemanticModelSymbolKind::Function
            && first.owner_id.is_some()
            && !first.has_receiver()
            && !first.callable_family_complete
            && !first.provenance.ambiguous
            && first.provenance.origin == SemanticModelOriginKind::ExactGeneratedOutput
            && first
                .structured_signature
                .as_ref()
                .is_some_and(|signature| {
                    signature
                        .parameters
                        .last()
                        .is_some_and(|parameter| parameter.variadic)
                })
        {
            return Some(first.qualified_name.clone());
        }
        return (!first.provenance.ambiguous
            && (first.provenance.completeness == SemanticModelCompleteness::Complete
                || first.callable_family_complete))
            .then(|| first.id.clone());
    }
    let certified = records.iter().all(|record| {
        let record = record.borrow();
        record.provenance.completeness == SemanticModelCompleteness::Complete
            || record.callable_family_complete
    });
    if !certified {
        return None;
    }
    let mut digest = LengthDelimitedDigest::new(b"bifrost.semantic_model.callable_family.v1");
    for record_id in record_ids {
        digest.push(record_id.as_bytes());
    }
    Some(digest.finish().to_string())
}

/// Derive the identity of the known members of an overload family that no
/// model certifies complete (#10761).
///
/// The records must pass every check of [`semantic_model_callable_family_id`]
/// except certification: one structured owner/name/call shape, one activation
/// provenance, and no ambiguous record. The model may omit overloads, so a
/// call bound through this identity is a possible binding, never an exact
/// one. The digest domain differs from the proven family's, so a possible
/// identity never equals a proven one, even for one record. A caller may
/// nevertheless select it as the runtime-slot fallback for Python stubs.
pub fn semantic_model_possible_callable_family_id<T: std::borrow::Borrow<SemanticModelSymbol>>(
    records: &[T],
) -> Option<String> {
    let record_ids = uniform_callable_family_record_ids(records)?;
    let mut digest =
        LengthDelimitedDigest::new(b"bifrost.semantic_model.possible_callable_family.v1");
    for record_id in record_ids {
        digest.push(record_id.as_bytes());
    }
    Some(digest.finish().to_string())
}

/// The sorted record IDs of callable records that share one unambiguous
/// owner/name/call shape and one activation provenance, or `None`.
fn uniform_callable_family_record_ids<T: std::borrow::Borrow<SemanticModelSymbol>>(
    records: &[T],
) -> Option<Vec<&str>> {
    let record_ids = uniform_callable_key_record_ids(records)?;
    let first = records.first()?.borrow();
    (first.callable_group != SemanticModelCallableGroup::UnknownTrait
        && records
            .iter()
            .all(|record| record.borrow().callable_group == first.callable_group))
    .then_some(record_ids)
}

/// Validate one owner/name/receiver and activation/provider context, without
/// choosing a declaration group. No callable identity is granted by this check.
#[doc(hidden)]
pub fn uniform_callable_key_record_ids<T: std::borrow::Borrow<SemanticModelSymbol>>(
    records: &[T],
) -> Option<Vec<&str>> {
    let first = records.first()?.borrow();
    if !member_is_callable(first) {
        return None;
    }
    let first_provenance = &first.provenance;
    let same_family = records.iter().all(|record| {
        let record = record.borrow();
        !record.provenance.ambiguous
            && record.owner_id == first.owner_id
            && record.name == first.name
            && record.language == first.language
            && record.kind == first.kind
            && record.has_receiver() == first.has_receiver()
            && record.provenance.active_model_set_hash == first_provenance.active_model_set_hash
            && record.provenance.pack_digest == first_provenance.pack_digest
            && record.provenance.pack_id == first_provenance.pack_id
            && record.provenance.pack_version == first_provenance.pack_version
            && record.provenance.producer == first_provenance.producer
            && record.provenance.producer_version == first_provenance.producer_version
            && record.provenance.origin == first_provenance.origin
            && record.provenance.activation == first_provenance.activation
            && record.provenance.proof == first_provenance.proof
    });
    if !same_family {
        return None;
    }
    let mut record_ids = records
        .iter()
        .map(|record| record.borrow().id.as_str())
        .collect::<Vec<_>>();
    record_ids.sort_unstable();
    record_ids.dedup();
    (record_ids.len() == records.len()).then_some(record_ids)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticModelRelation {
    /// Endpoints frozen before composition rewrites them. Only
    /// semantic_relation_source_key reads them, solely for ordering.
    #[serde(skip)]
    #[doc(hidden)]
    pub pre_composition_endpoints: Option<(String, String)>,
    pub id: String,
    pub kind: String,
    pub from: String,
    pub to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declaration_ordinal: Option<u32>,
    pub provenance: SemanticModelProvenance,
}

/// The hierarchy and endpoint order before cross-group identity rewriting.
#[doc(hidden)]
pub fn semantic_relation_source_key(
    relation: &SemanticModelRelation,
) -> (&str, bool, Option<u32>, &str, &str) {
    let (from, to) = relation
        .pre_composition_endpoints
        .as_ref()
        .map(|(from, to)| (from.as_str(), to.as_str()))
        .unwrap_or((&relation.from, &relation.to));
    (
        from,
        relation.declaration_ordinal.is_some(),
        relation.declaration_ordinal,
        to,
        &relation.id,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelOverlayDisposition {
    Empty,
    Unique,
    Conflict,
    /// Rows of these languages are not certified complete: a JVM reader failed
    /// or a C# pack fence is open. Present records are possible candidates.
    Open(super::runtime::FamilyOpen),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum SemanticModelOverlayBuildError {
    Cancelled,
    Open(super::runtime::FamilyOpen),
    RetainedBytesExceeded(super::runtime::SemanticModelOverlayBudgetExceeded),
    GoSurfaceTraversalExceeded,
    /// A read behind the build's declarations was refused or failed (for
    /// example a Rust declaration placement gap), so the declarations are not
    /// the complete set. The overlay is neither published nor retained; the
    /// next build reads again. Carries the first captured reason's registered
    /// label (#15765).
    ReadIncomplete(&'static str),
}

impl From<super::runtime::FamilyOpen> for SemanticModelOverlayBuildError {
    fn from(open: super::runtime::FamilyOpen) -> Self {
        if open.is_cancellation() {
            Self::Cancelled
        } else {
            Self::Open(open)
        }
    }
}

#[derive(Debug)]
pub struct SemanticModelOverlayMatch<T> {
    pub records: Vec<Arc<T>>,
    pub disposition: SemanticModelOverlayDisposition,
}

impl<T> SemanticModelOverlayMatch<T> {
    #[doc(hidden)]
    pub fn unique(&self) -> Option<Arc<T>> {
        (self.disposition == SemanticModelOverlayDisposition::Unique)
            .then(|| self.records.first().cloned())
            .flatten()
    }
}

/// Namespace selected by a symbol consumer before checking uniqueness.
/// Unknown preserves an unqualified inventory across all namespaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemanticModelNamespace {
    Unknown,
    TypeOrModule,
    Value,
}

impl SemanticModelNamespace {
    pub fn accepts(self, kind: SemanticModelSymbolKind) -> bool {
        match self {
            Self::Unknown => true,
            Self::TypeOrModule => kind.is_type_declaration(),
            Self::Value => matches!(
                kind,
                SemanticModelSymbolKind::Function
                    | SemanticModelSymbolKind::Constant
                    | SemanticModelSymbolKind::Static
                    | SemanticModelSymbolKind::Constructor
            ),
        }
    }
}

impl SemanticModelOverlayMatch<SemanticModelSymbol> {
    /// Select a namespace before uniqueness, preserving unresolved reads.
    pub fn in_namespace(mut self, namespace: SemanticModelNamespace) -> Self {
        self.records.retain(|record| namespace.accepts(record.kind));
        if !matches!(self.disposition, SemanticModelOverlayDisposition::Open(_)) {
            self.disposition = disposition(&self.records, |record| record.provenance.ambiguous);
        }
        self
    }

    /// Keeps one language family's records and recomputes their disposition.
    pub fn for_family(mut self, language: &str) -> Self {
        use brokk_bifrost_core::analyzer::model::semantic_pack_realm;
        self.records.retain(|record| {
            semantic_pack_realm(&record.language) == semantic_pack_realm(language)
        });
        let stays_open = matches!(
            &self.disposition,
            SemanticModelOverlayDisposition::Open(open) if open.covers(language)
        );
        if !stays_open {
            self.disposition = disposition(&self.records, |record| record.provenance.ambiguous);
        }
        self
    }

    /// Keeps one language's records and recomputes the disposition over them.
    /// Content gaps stay scoped to their languages. Read failures and
    /// cancellations stay Open for every language because merged rows were lost.
    pub fn for_language(mut self, language: &str) -> Self {
        self.records.retain(|record| record.language == language);
        let stays_open = matches!(
            &self.disposition,
            SemanticModelOverlayDisposition::Open(open) if open.covers(language)
        );
        if !stays_open {
            self.disposition = disposition(&self.records, |record| record.provenance.ambiguous);
        }
        self
    }
}

#[cfg(test)]
mod overlay_open_tests {
    use super::*;

    #[test]
    fn open_is_language_scoped() {
        let open = super::super::runtime::FamilyOpen::jvm("test");
        let empty = || SemanticModelOverlayMatch::<SemanticModelSymbol> {
            records: Vec::new(),
            disposition: SemanticModelOverlayDisposition::Open(open),
        };
        assert_eq!(
            empty().for_language("python").disposition,
            SemanticModelOverlayDisposition::Open(open)
        );
        assert_eq!(
            empty().for_language("java").disposition,
            SemanticModelOverlayDisposition::Open(open)
        );
        assert!(super::super::runtime::FamilyOpen::jvm_cancelled().covers("python"));
        // Content gaps cover exactly their listed languages.
        let csharp = super::super::runtime::FamilyOpen::content("test", &["csharp"]);
        let csharp_open = || SemanticModelOverlayMatch::<SemanticModelSymbol> {
            records: Vec::new(),
            disposition: SemanticModelOverlayDisposition::Open(csharp),
        };
        assert_eq!(
            csharp_open().for_language("csharp").disposition,
            SemanticModelOverlayDisposition::Open(csharp)
        );
        assert_eq!(
            csharp_open().for_language("java").disposition,
            SemanticModelOverlayDisposition::Empty
        );
    }
}

/// Result of resolving one static member from one exact modeled owner.
///
/// `Unique` is the only disposition that proves an exact target. `Absent`
/// means the active model proves the complete owner surface and the member is
/// not on it. `Incomplete` preserves a missing/partial owner or hierarchy;
/// `Conflict` preserves competing owner or member records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelMemberTargetDisposition {
    Unique,
    Absent,
    Incomplete,
    Conflict,
}

#[derive(Debug)]
pub struct SemanticModelMemberTargetMatch {
    pub records: Vec<Arc<SemanticModelSymbol>>,
    pub disposition: SemanticModelMemberTargetDisposition,
}

/// The value operation an owner performs for one written member name and
/// argument count, together with every declaration that performs it.
///
/// `operation` is present only on a `Unique` disposition. The records are
/// retained on every disposition so a caller can report exactly which
/// declarations disagreed or were incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticModelExplicitOperationMatch {
    pub operation: Option<ExplicitValueOperation>,
    pub records: Vec<Arc<SemanticModelSymbol>>,
    pub disposition: SemanticModelMemberTargetDisposition,
}

/// Why one hierarchy edge does not reach exactly one published declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelEdgeDefect {
    /// No active pack published the target at all. A base class nothing
    /// indexed is indistinguishable from no base class without this fact.
    Unpublished,
    /// The target matched only a simple-name or alias posting, never a
    /// declaration identity and never a qualified name. A bare `Widget` can
    /// match `com.acme.Widget` that way, so the match is a guess.
    NameResolved,
    /// More than one published declaration answers the target.
    Ambiguous,
    /// The target lookup's JVM-family part was open, so declarations that
    /// answer it may be missing.
    Open,
    /// The read of the type's own hierarchy relations was open, so edges it
    /// declares may be missing. The edge's `to` is empty: no target is known.
    RelationsOpen,
}

/// One hierarchy edge an ancestor walk could not cross cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticModelUnresolvedEdge {
    /// Qualified name of the type that declares the edge.
    pub from: String,
    /// The target the pack recorded: a declaration identity, a qualified
    /// name, or the language's implicit universal root.
    pub to: String,
    pub defect: SemanticModelEdgeDefect,
}

impl std::fmt::Display for SemanticModelUnresolvedEdge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { from, to, defect } = self;
        match defect {
            SemanticModelEdgeDefect::Unpublished => write!(
                formatter,
                "`{from}` inherits `{to}`, which no active semantic pack published"
            ),
            SemanticModelEdgeDefect::NameResolved => write!(
                formatter,
                "`{from}` inherits `{to}`, which matched only by simple name"
            ),
            SemanticModelEdgeDefect::Ambiguous => write!(
                formatter,
                "`{from}` inherits `{to}`, which more than one active semantic pack declares"
            ),
            SemanticModelEdgeDefect::Open => write!(
                formatter,
                "`{from}` inherits `{to}`, whose declarations could not be read in full"
            ),
            SemanticModelEdgeDefect::RelationsOpen => write!(
                formatter,
                "the hierarchy relations of `{from}` could not be read in full"
            ),
        }
    }
}

/// A model type's ancestors, plus every hierarchy edge the walk could not
/// cross cleanly.
///
/// `records` preserves the legacy candidate union for member and type-flow
/// readers. Navigation uses [`SemanticModelAncestryAnswer`] instead.
/// `defects` is what a proof must consult: it is the complete list
/// of edges whose target the overlay could not pin to one published
/// declaration, which is exactly the difference between "this type has no base"
/// and "nothing published this type's base".
#[derive(Debug)]
pub struct SemanticModelAncestry {
    pub records: Vec<Arc<SemanticModelSymbol>>,
    pub disposition: SemanticModelOverlayDisposition,
    pub defects: Vec<SemanticModelUnresolvedEdge>,
}

/// Definite navigation projection of the shared ancestry walk.
#[derive(Debug, Default)]
pub struct SemanticModelAncestryAnswer {
    pub records: Vec<Arc<SemanticModelSymbol>>,
    pub alternatives: Vec<Vec<Arc<SemanticModelSymbol>>>,
    pub missing: Vec<String>,
}

/// What one hierarchy edge target resolved to, and whether the resolution is
/// clean. Produced only by `SemanticModelOverlay::resolve_edge_target`.
#[doc(hidden)]
pub struct ResolvedEdgeTarget {
    #[doc(hidden)]
    pub records: Vec<Arc<SemanticModelSymbol>>,
    #[doc(hidden)]
    pub defect: Option<SemanticModelEdgeDefect>,
    /// The open part of the lookup when `defect` is `Open`: the records are
    /// then candidates, never a resolution.
    #[doc(hidden)]
    pub open: Option<super::runtime::FamilyOpen>,
}

/// What declaration kinds a hierarchy edge may name.
///
/// The edge label alone does not fix the target's kind, because each producer
/// spends the label vocabulary its own way: the JVM external packs record every
/// supertype as `extends`, whether it names a class, an interface or a trait,
/// and Rust records a trait implementation as `implements`, naming a trait.
/// A pack that records a supertype by name does not record its kind at all, so
/// [`HierarchyTargetShape::Type`] admits every type declaration and still
/// rejects a same-named method, field or constant, which is what keeps a value
/// from answering a class base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum HierarchyTargetShape {
    /// One specific declaration kind, where the caller knows it. Java
    /// `implements` always names an interface, so the widening walk asks for
    /// that kind and not merely for a type.
    Kind(SemanticModelSymbolKind),
    /// Any type declaration.
    Type,
}

impl HierarchyTargetShape {
    #[doc(hidden)]
    pub fn admits(self, record: &SemanticModelSymbol) -> bool {
        match self {
            Self::Kind(kind) => record.kind == kind,
            Self::Type => record.kind.is_type_declaration(),
        }
    }
}

/// A reason one owner's inherited surface may not be all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticModelSurfaceGap {
    /// An edge in the closure did not reach one published declaration.
    UnresolvedEdge(SemanticModelUnresolvedEdge),
    /// The pack that published this type claims only a partial surface, so a
    /// member it does not list may still exist.
    PartialType { qualified_name: String },
    /// More than one active pack publishes this type.
    AmbiguousType { qualified_name: String },
}

impl std::fmt::Display for SemanticModelSurfaceGap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnresolvedEdge(edge) => edge.fmt(formatter),
            Self::PartialType { qualified_name } => write!(
                formatter,
                "the active semantic pack for `{qualified_name}` is partial"
            ),
            Self::AmbiguousType { qualified_name } => write!(
                formatter,
                "more than one active semantic pack declares `{qualified_name}`"
            ),
        }
    }
}

/// One type's whole inherited surface, and every reason that surface may be
/// incomplete.
///
/// This is the three-layer gate a member-absence proof needs: every recorded
/// edge in the closure resolves cleanly, every type in the closure comes from a
/// pack that claims a complete surface, and the closure bottoms out either at a
/// type that declares no supertype or at the language's published universal
/// root. A gap in any layer means a member missing from `closure` may still
/// exist, so the caller must suppress rather than prove.
#[derive(Debug)]
pub struct SemanticModelOwnerSurface {
    /// The owner first, then every ancestor whose members belong to the
    /// owner's surface.
    pub closure: Vec<Arc<SemanticModelSymbol>>,
    /// Empty exactly when the closure is provably the whole surface. Otherwise
    /// the gaps in gate order: unresolved edges first, then the types whose own
    /// provenance does not support a proof.
    pub gaps: Vec<SemanticModelSurfaceGap>,
}

/// One callable's declaring owner and the typed hierarchy path from its receiver.
/// This is a query result; no candidate or path survives the query.
#[derive(Debug)]
#[doc(hidden)]
pub struct SemanticModelCallableOwner {
    pub owner: Arc<SemanticModelSymbol>,
    pub hierarchy: Vec<HierarchyFact>,
}

impl SemanticModelOwnerSurface {
    /// Whether a member absent from every type in `closure` is absent from the
    /// owner.
    pub fn proves_absence(&self) -> bool {
        self.gaps.is_empty()
    }
}

#[derive(Debug)]
pub struct RuntimeValueContracts {
    pub provenance: Arc<SemanticModelProvenance>,
    pub payload: Arc<RuntimeValuesPayload>,
}

impl RuntimeValueContracts {
    pub fn exposures(&self) -> &[Arc<RuntimeGlobalExposure>] {
        &self.payload.exposures
    }

    pub fn behaviors(&self) -> &[KeyedReadBehavior] {
        &self.payload.behaviors
    }

    pub fn binding_evidence(&self) -> &[RuntimeGlobalBindingEvidence] {
        &self.payload.binding_evidence
    }

    pub fn observations(&self) -> &[KeyedReadObservation] {
        &self.payload.observations
    }
}

/// A standard refinement scoped to the exact activated publishing pack.
#[derive(Debug)]
pub struct ConditionalTypeRefinementContract {
    pub provenance: SemanticModelProvenance,
    pub payload: crate::analyzer::semantic_model::csmi::CsmiConditionalTypeRefinement,
    pub coverage: Option<crate::analyzer::semantic_model::csmi::CsmiCoverageStatus>,
}

impl ConditionalTypeRefinementContract {
    pub fn is_complete(&self) -> bool {
        self.coverage == Some(crate::analyzer::semantic_model::csmi::CsmiCoverageStatus::Complete)
            && !self.provenance.ambiguous
    }
}

/// One deferred-yield fact retained with the activation evidence of its
/// publishing shard. Endpoint IDs remain linked scope, rather than being
/// reduced to names or a factory-only index.
#[derive(Debug)]
pub struct DeferredYieldContract {
    pub provenance: SemanticModelProvenance,
    pub factory: String,
    pub resume: String,
    pub handle_type: String,
    pub payload: crate::analyzer::semantic_model::csmi::CsmiDeferredYieldPayload,
    pub coverage: Option<Completeness>,
}

impl DeferredYieldContract {
    pub fn is_complete(&self) -> bool {
        self.coverage == Some(Completeness::Complete)
            && self.provenance.is_complete_and_unambiguous()
    }
}

#[doc(hidden)]
pub fn extraction_gap_index(gaps: &[Arc<ActivePackExtractionGap>]) -> HashMap<String, usize> {
    let mut index = HashMap::default();
    for (ordinal, gap) in gaps.iter().enumerate() {
        index.entry(gap.declaration.clone()).or_insert(ordinal);
    }
    index
}

/// Exact written argument positions map to signature parameter ordinals.
/// Positions are positional arguments followed by named arguments in their
/// written order. A spread never establishes an exact binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticModelArgumentBinding {
    Exact { parameter_ordinals: Vec<usize> },
    PossibleSpread,
    Mismatch,
}

pub fn bind_semantic_model_arguments(
    signature: &Signature,
    application: &SemanticModelCallApplication,
) -> SemanticModelArgumentBinding {
    let Some((positional_count, named_labels, has_spread)) = application.written() else {
        return SemanticModelArgumentBinding::Mismatch;
    };
    let mut bound = vec![false; signature.parameters.len()];
    let mut parameter_ordinals = Vec::with_capacity(positional_count + named_labels.len());

    for position in 0..positional_count {
        let matched = signature
            .parameters
            .iter()
            .enumerate()
            .filter(|(_, parameter)| parameter.passing_mode.accepts_positional())
            .nth(position)
            .map(|(ordinal, _)| ordinal)
            .or_else(|| {
                signature
                    .parameters
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|(_, parameter)| {
                        parameter.variadic && parameter.passing_mode.accepts_positional()
                    })
                    .map(|(ordinal, _)| ordinal)
            });
        let Some(ordinal) = matched else {
            return SemanticModelArgumentBinding::Mismatch;
        };
        bound[ordinal] = true;
        parameter_ordinals.push(ordinal);
    }

    for label in named_labels {
        let declared = signature
            .parameters
            .iter()
            .enumerate()
            .find(|(_, parameter)| {
                parameter.passing_mode.accepts_named()
                    && parameter.name.as_deref() == Some(label.as_str())
            })
            .map(|(ordinal, _)| ordinal);
        let matched = match declared {
            Some(ordinal) if bound[ordinal] => return SemanticModelArgumentBinding::Mismatch,
            Some(ordinal) => Some(ordinal),
            None => signature
                .parameters
                .iter()
                .enumerate()
                .rev()
                .find(|(_, parameter)| {
                    parameter
                        .variadic_kind()
                        .is_some_and(|kind| kind.accepts_keyword())
                })
                .map(|(ordinal, _)| ordinal),
        };
        let Some(ordinal) = matched else {
            return SemanticModelArgumentBinding::Mismatch;
        };
        if bound[ordinal] && !signature.parameters[ordinal].variadic {
            return SemanticModelArgumentBinding::Mismatch;
        }
        bound[ordinal] = true;
        parameter_ordinals.push(ordinal);
    }

    if has_spread {
        return SemanticModelArgumentBinding::PossibleSpread;
    }
    if signature
        .parameters
        .iter()
        .zip(bound)
        .all(|(parameter, bound)| parameter.optional || parameter.variadic || bound)
    {
        SemanticModelArgumentBinding::Exact { parameter_ordinals }
    } else {
        SemanticModelArgumentBinding::Mismatch
    }
}

#[doc(hidden)]
pub fn binding_layouts_match(left: &Signature, right: &Signature) -> bool {
    left.parameters.len() == right.parameters.len()
        && left
            .parameters
            .iter()
            .zip(&right.parameters)
            .all(|(left, right)| {
                left.optional == right.optional
                    && left.variadic == right.variadic
                    && left.passing_mode == right.passing_mode
            })
}

/// The shared ordering key, including the spelling before composition rewrites.
#[doc(hidden)]
pub fn semantic_symbol_source_key(symbol: &SemanticModelSymbol) -> (&str, &str, &str) {
    (
        symbol
            .pre_composition_qualified_name
            .as_deref()
            .unwrap_or(&symbol.qualified_name),
        &symbol.id,
        &symbol.provenance.pack_digest,
    )
}

impl SemanticModelSymbol {
    pub fn declaring_site(&self) -> Option<DeclaringSite<'_>> {
        match &self.location {
            SemanticModelLocation::Authored(_) => Some(DeclaringSite::Authored(&self.location)),
            SemanticModelLocation::Model(_) => self
                .locator_path
                .as_deref()
                .zip(self.locator_symbol.as_deref())
                .map(|(path, symbol)| DeclaringSite::Artifact(path, symbol)),
        }
    }

    pub fn is_rule_generated_function(&self) -> bool {
        self.kind == SemanticModelSymbolKind::Function && self.provenance.rule_id.is_some()
    }

    /// Whether the active declaration carries enough validated evidence to
    /// bind one exact callable shape. Python CSMI shape evidence is independent
    /// of native callable-family completeness.
    pub fn has_complete_callable_shape_evidence(&self) -> bool {
        self.callable_shape_evidence_complete
    }

    /// Abstractness published by the declaration producer. Consumers must
    /// separately require complete, unambiguous declaration provenance.
    pub fn declaration_is_abstract(&self) -> bool {
        self.declaration_is_abstract
    }

    /// Independent class-finality evidence; absence is unknown.
    pub fn declaration_is_final(&self) -> Option<bool> {
        self.declaration_is_final
    }

    /// Language-specific restricted inheritance. New JVM records use sealed
    /// inheritance only; old JVM records may also have folded final into it.
    /// This bit alone does not prove that a class has no descendants.
    pub fn declaration_is_sealed(&self) -> bool {
        self.declaration_is_sealed
    }

    /// Positive coverage of this declaration's own externally visible
    /// callables and direct hierarchy edges, independently of pack coverage.
    pub fn callable_surface_complete(&self) -> bool {
        self.callable_surface_complete
    }

    pub fn externally_visible(&self) -> bool {
        self.visibility.is_externally_visible()
    }

    /// The structured callable signature, when the model published one.
    pub fn structured_signature(&self) -> Option<&Signature> {
        self.structured_signature.as_ref()
    }

    /// Whether the declaration model record names this exact artifact
    /// declaration. Both values come from structured locators retained by
    /// their producers; callers must not reconstruct either from display
    /// names or rendered signatures.
    pub fn has_exact_artifact_locator(&self, path: &str, symbol: &str) -> bool {
        self.locator_path.as_deref() == Some(path) && self.locator_symbol.as_deref() == Some(symbol)
    }

    /// Whether this model member is static according to the authored fact.
    pub const fn is_static(&self) -> bool {
        self.is_static
    }

    /// Whether the model's structured member identity includes an instance
    /// receiver. A non-static method is an instance callable even when the
    /// declaration model omits a separate receiver fact; explicit receiver
    /// facts cover languages that model extension or value receivers directly.
    pub fn has_receiver(&self) -> bool {
        self.receiver.is_some()
            || (matches!(self.kind, SemanticModelSymbolKind::Method) && !self.is_static)
    }
}

#[doc(hidden)]
pub fn symbol_kind_is_callable(kind: SemanticModelSymbolKind) -> bool {
    matches!(
        kind,
        SemanticModelSymbolKind::Constructor
            | SemanticModelSymbolKind::Method
            | SemanticModelSymbolKind::Function
    )
}

#[doc(hidden)]
pub fn member_is_callable(symbol: &SemanticModelSymbol) -> bool {
    symbol_kind_is_callable(symbol.kind)
}

/// Whether a call of this callable member binds a receiver, which is the
/// receiver half of a resolver-owned callable key.
///
/// This is [`SemanticModelSymbol::has_receiver`] except for Ruby, which has
/// no receiverless method: a singleton method (`is_static`) runs with its
/// owner's class or module object as `self`, and the resolver binds
/// `Marshal.load(x)` with the written constant as that receiver (#9336).
/// The instance-member question keeps asking `has_receiver`.
#[doc(hidden)]
pub fn member_has_receiver(symbol: &SemanticModelSymbol) -> bool {
    symbol.has_receiver()
        || (symbol.language == "ruby" && matches!(symbol.kind, SemanticModelSymbolKind::Method))
}

/// The qualified name every declaration of `language` implicitly inherits,
/// when the language has such a root.
///
/// Python's `builtins.object` is here because a Python class with no written
/// base still inherits `object`'s members, so an absence claim that has not
/// seen `object`'s surface is not a proof.
pub fn universal_root_name_for_language(language: &str) -> Option<&'static str> {
    match language {
        "java" => Some("java.lang.Object"),
        "scala" => Some("scala.Any"),
        "python" => Some("builtins.object"),
        _ => None,
    }
}

#[doc(hidden)]
pub fn universal_root_name(symbol: &SemanticModelSymbol) -> Option<&'static str> {
    if symbol.owner_id.is_some() {
        return None;
    }
    let inherits_root = match symbol.language.as_str() {
        "java" => matches!(
            symbol.kind,
            SemanticModelSymbolKind::Class
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::Record
        ),
        "scala" => matches!(
            symbol.kind,
            SemanticModelSymbolKind::Class
                | SemanticModelSymbolKind::Interface
                | SemanticModelSymbolKind::Trait
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::Record
                | SemanticModelSymbolKind::Module
        ),
        // A Python module is a namespace, not a class, so only class-shaped
        // declarations inherit `object`.
        "python" => matches!(
            symbol.kind,
            SemanticModelSymbolKind::Class | SemanticModelSymbolKind::Enum
        ),
        _ => false,
    };
    inherits_root.then(|| universal_root_name_for_language(&symbol.language))?
}

#[doc(hidden)]
pub fn disposition<T>(
    records: &[Arc<T>],
    ambiguous: impl Fn(&T) -> bool,
) -> SemanticModelOverlayDisposition {
    if records.is_empty() {
        SemanticModelOverlayDisposition::Empty
    } else if records.len() == 1 && !ambiguous(&records[0]) {
        SemanticModelOverlayDisposition::Unique
    } else {
        SemanticModelOverlayDisposition::Conflict
    }
}

#[doc(hidden)]
pub fn push_unique_posting(postings: &mut HashMap<String, Vec<usize>>, key: &str, index: usize) {
    let posting = postings.entry(key.to_string()).or_default();
    if posting.last() != Some(&index) {
        posting.push(index);
    }
}

/// Select one original declaration that contains every contributor's claims.
/// Callers prove provider, realm and guard applicability, and decide candidate
/// order for deterministic tie-breaking. Runtime bases remain an independently
/// adjudicated attached contract, not a declaration identity field.
#[doc(hidden)]
pub fn authored_owner_representative<E>(
    contributors: &[&TypeFact],
    visit: &mut (impl FnMut() -> Result<(), E> + ?Sized),
) -> Result<Result<usize, ModelIdentityConflictKind>, E> {
    assert!(
        !contributors.is_empty(),
        "a representative has contributors"
    );
    let mut dominates_all = vec![true; contributors.len()];
    for (index, left) in contributors.iter().enumerate() {
        for (right_index, right) in contributors.iter().enumerate().skip(index + 1) {
            visit()?;
            match authored_owner_dominates(left, right) {
                Ok(covers) => dominates_all[index] &= covers,
                Err(conflict) => return Ok(Err(conflict)),
            }
            match authored_owner_dominates(right, left) {
                Ok(covers) => dominates_all[right_index] &= covers,
                Err(conflict) => return Ok(Err(conflict)),
            }
        }
    }
    for (index, fact) in contributors.iter().enumerate() {
        visit()?;
        // A conflicting self-comparison previously panicked in selection; fail closed.
        match authored_owner_dominates(fact, fact) {
            Ok(covers) => dominates_all[index] &= covers,
            Err(conflict) => return Ok(Err(conflict)),
        }
    }
    Ok(dominates_all
        .iter()
        .position(|ok| *ok)
        .ok_or(ModelIdentityConflictKind::IncomparableOwner))
}

/// Compare two admitted declarations without constructing a third TypeFact.
/// True means `candidate` contains every structural claim made by `other`.
/// The caller separately proves provider, realm and guard applicability.
fn authored_owner_dominates(
    candidate: &TypeFact,
    other: &TypeFact,
) -> Result<bool, ModelIdentityConflictKind> {
    if candidate.id != other.id {
        return Err(ModelIdentityConflictKind::DifferentIds);
    }
    if candidate.name != other.name {
        return Err(ModelIdentityConflictKind::QualifiedName);
    }
    if candidate.type_kind != other.type_kind {
        return Err(ModelIdentityConflictKind::Kind);
    }
    if candidate.locator != other.locator {
        return Err(ModelIdentityConflictKind::Locator);
    }
    if candidate.visibility != other.visibility {
        return Err(ModelIdentityConflictKind::ExactClaim);
    }
    let mut covers = true;
    macro_rules! optional {
        ($field:ident, $kind:expr) => {
            match (&candidate.$field, &other.$field) {
                (Some(a), Some(b)) if a != b => return Err($kind),
                (None, Some(_)) => covers = false,
                _ => {}
            }
        };
    }
    macro_rules! ordered {
        ($field:ident, $kind:expr) => {
            if !candidate.$field.is_empty()
                && !other.$field.is_empty()
                && candidate.$field != other.$field
            {
                return Err($kind);
            }
            if candidate.$field.is_empty() && !other.$field.is_empty() {
                covers = false;
            }
        };
    }
    macro_rules! additive {
        ($field:ident) => {
            if other
                .$field
                .iter()
                .any(|claim| !candidate.$field.contains(claim))
            {
                covers = false;
            }
        };
    }
    macro_rules! positive {
        ($field:ident) => {
            if other.$field && !candidate.$field {
                covers = false;
            }
        };
    }
    optional!(alias_target, ModelIdentityConflictKind::ExactClaim);
    optional!(tuple_fields, ModelIdentityConflictKind::ExactClaim);
    optional!(is_final, ModelIdentityConflictKind::ExactClaim);
    optional!(jvm_inventory, ModelIdentityConflictKind::ExactClaim);
    optional!(underlying_type, ModelIdentityConflictKind::ExactClaim);
    optional!(value_semantics, ModelIdentityConflictKind::ExactClaim);
    optional!(ambient_use, ModelIdentityConflictKind::ExactClaim);
    // Runtime bases are an attached contract, compared in the declaration
    // contract signature, not an identity field of the raw declaration.
    optional!(rust_stability, ModelIdentityConflictKind::ExactClaim);
    ordered!(type_parameters, ModelIdentityConflictKind::ExactClaim);
    ordered!(type_parameter_kinds, ModelIdentityConflictKind::ExactClaim);
    for other_entry in other.declaration_type_parameter_bounds.iter().flatten() {
        let Some(other_bounds) = &other_entry.bounds else {
            continue;
        };
        let candidate_bounds = candidate
            .declaration_type_parameter_bounds
            .iter()
            .flatten()
            .find(|entry| entry.parameter == other_entry.parameter)
            .and_then(|entry| entry.bounds.as_ref());
        match candidate_bounds {
            Some(bounds) if bounds != other_bounds => {
                return Err(ModelIdentityConflictKind::ExactClaim);
            }
            None => covers = false,
            _ => {}
        }
    }
    ordered!(
        type_parameter_constraints,
        ModelIdentityConflictKind::ExactClaim
    );
    ordered!(hierarchy, ModelIdentityConflictKind::RuntimeBases);
    if candidate.type_parameter_defaults.is_empty() {
        if other.type_parameter_defaults.iter().any(Option::is_some) {
            covers = false;
        }
    } else if !other.type_parameter_defaults.is_empty() {
        if candidate.type_parameter_defaults.len() != other.type_parameter_defaults.len() {
            return Err(ModelIdentityConflictKind::ExactClaim);
        }
        for (a, b) in candidate
            .type_parameter_defaults
            .iter()
            .zip(&other.type_parameter_defaults)
        {
            match (a, b) {
                (Some(a), Some(b)) if a != b => return Err(ModelIdentityConflictKind::ExactClaim),
                (None, Some(_)) => covers = false,
                _ => {}
            }
        }
    }
    if (candidate.callable_surface_complete
        && other
            .hierarchy
            .iter()
            .any(|c| !candidate.hierarchy.contains(c)))
        || (other.callable_surface_complete
            && candidate
                .hierarchy
                .iter()
                .any(|c| !other.hierarchy.contains(c)))
        || (candidate.implemented_traits_complete
            && other
                .implemented_traits
                .iter()
                .any(|c| !candidate.implemented_traits.contains(c)))
        || (other.implemented_traits_complete
            && candidate
                .implemented_traits
                .iter()
                .any(|c| !other.implemented_traits.contains(c)))
        || (candidate.generic_trait_impls_complete
            && other
                .generic_trait_impls
                .iter()
                .any(|c| !candidate.generic_trait_impls.contains(c)))
        || (other.generic_trait_impls_complete
            && candidate
                .generic_trait_impls
                .iter()
                .any(|c| !other.generic_trait_impls.contains(c)))
    {
        return Err(ModelIdentityConflictKind::CompleteInventory);
    }
    additive!(implemented_traits);
    additive!(generic_trait_impls);
    additive!(embedded_types);
    // Trait absence checks inspect the selected raw TypeFact's aliases.
    additive!(aliases);
    additive!(extension_surfaces);
    positive!(is_abstract);
    positive!(is_sealed);
    positive!(has_explicit_type_terms);
    positive!(callable_surface_complete);
    positive!(implemented_traits_complete);
    positive!(generic_trait_impls_complete);
    // Projected aliases retain per-claim provenance, but must also be a
    // subset of the raw representative for indirect trait-absence readers.
    Ok(covers)
}

#[doc(hidden)]
pub fn type_declarations_equivalent(left: &TypeFact, right: &TypeFact) -> bool {
    if left.runtime_bases == right.runtime_bases {
        return left == right;
    }
    // Construction-time temporary, bounded by the validated declaration
    // artifact. No serialized shape comparison or retained projection cache.
    let mut declaration = left.clone();
    declaration.runtime_bases.clone_from(&right.runtime_bases);
    declaration == *right
}

#[doc(hidden)]
pub fn mark_symbol_identity_conflicts(symbols: &mut [SemanticModelSymbol]) {
    let mut identities: HashMap<(String, String), Vec<usize>> = HashMap::default();
    for (index, symbol) in symbols.iter().enumerate() {
        identities
            .entry((
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(&symbol.language)
                    .to_owned(),
                symbol.id.clone(),
            ))
            .or_default()
            .push(index);
    }
    for posting in identities.values().filter(|posting| posting.len() > 1) {
        let mut artifacts = HashSet::default();
        let distinct_jdk_artifacts = posting.iter().all(|&index| {
            let evidence = &symbols[index].provenance.activation.matched_evidence;
            evidence.ecosystem == "jdk"
                && evidence
                    .artifact_sha256
                    .as_ref()
                    .is_some_and(|digest| artifacts.insert(digest.as_str()))
        });
        if distinct_jdk_artifacts {
            continue;
        }
        for &index in posting {
            symbols[index].provenance.ambiguous = true;
        }
    }
}

/// A language's final step over one selected group and its requested inputs.
#[doc(hidden)]
pub trait ModelCompositionLanguage: Sync {
    /// External-format package and simple type name, where the language has them.
    fn declaration_type_name_parts<'a>(&self, _name: &'a str) -> Option<(&'a str, &'a str)> {
        None
    }

    fn group_dependencies<'a>(
        &self,
        _symbol: &'a SemanticModelSymbol,
    ) -> Box<dyn Iterator<Item = &'a TypeRef> + 'a> {
        Box::new(std::iter::empty())
    }

    fn augment_group(
        &self,
        _symbols: &mut Vec<SemanticModelSymbol>,
        _relations: &mut Vec<SemanticModelRelation>,
        _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<(), SemanticModelOverlayBuildError> {
        Ok(())
    }

    /// Whether a nominal type reference in this language can name a
    /// declaration of `kind` as its owner. Aliases, modules and members
    /// cannot.
    fn is_type_owner_kind(&self, kind: SemanticModelSymbolKind) -> bool {
        use SemanticModelSymbolKind as Kind;
        matches!(
            kind,
            Kind::Class
                | Kind::Struct
                | Kind::Interface
                | Kind::Trait
                | Kind::Enum
                | Kind::Annotation
                | Kind::Record
        )
    }
}

struct OrdinaryModelComposition;
impl ModelCompositionLanguage for OrdinaryModelComposition {}

struct PythonModelComposition;
impl ModelCompositionLanguage for PythonModelComposition {}

struct GoModelComposition;
impl ModelCompositionLanguage for GoModelComposition {
    fn declaration_type_name_parts<'a>(&self, name: &'a str) -> Option<(&'a str, &'a str)> {
        brokk_bifrost_core::analyzer::language_knowledge::go_model_type_name_parts(name)
    }

    fn group_dependencies<'a>(
        &self,
        symbol: &'a SemanticModelSymbol,
    ) -> Box<dyn Iterator<Item = &'a TypeRef> + 'a> {
        Box::new(
            symbol
                .embedded_types
                .iter()
                .map(|embedded| &embedded.target),
        )
    }

    fn augment_group(
        &self,
        symbols: &mut Vec<SemanticModelSymbol>,
        relations: &mut Vec<SemanticModelRelation>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<(), SemanticModelOverlayBuildError> {
        augment_go_overlay_surface(symbols, relations, cancellation)
    }
}

/// Language hook registry for selected composition.
#[doc(hidden)]
pub fn model_composition_language(language: &str) -> &'static dyn ModelCompositionLanguage {
    match language {
        "go" => &GoModelComposition,
        "python" => &PythonModelComposition,
        _ => &OrdinaryModelComposition,
    }
}

#[doc(hidden)]
pub fn augment_go_overlay_surface(
    symbols: &mut Vec<SemanticModelSymbol>,
    relations: &mut Vec<SemanticModelRelation>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticModelOverlayBuildError> {
    const MAX_GO_OVERLAY_TRAVERSAL_STEPS: usize = 2_000_000;

    let mut qualified_counts = HashMap::<String, usize>::default();
    for symbol in symbols.iter().filter(|symbol| symbol.language == "go") {
        *qualified_counts
            .entry(symbol.qualified_name.clone())
            .or_default() += 1;
    }
    let type_indices = symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| {
            symbol.language == "go"
                && symbol.owner_id.is_none()
                && symbol.externally_visible()
                && !symbol.provenance.ambiguous
                && qualified_counts.get(&symbol.qualified_name) == Some(&1)
        })
        .map(|(index, symbol)| (symbol.id.clone(), index))
        .collect::<HashMap<_, _>>();
    let qualified_type_indices = type_indices
        .values()
        .map(|index| (symbols[*index].qualified_name.clone(), *index))
        .collect::<HashMap<_, _>>();
    let owners = symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| symbol.language == "go" && symbol.owner_id.is_none())
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    let mut provider_types = HashMap::<(ModelProvider, String), Vec<usize>>::default();
    let mut provider_names = HashMap::<(ModelProvider, String), Vec<usize>>::default();
    for &index in &owners {
        let symbol = &symbols[index];
        let provider = ModelProvider::from(&symbol.provenance);
        provider_types
            .entry((provider.clone(), symbol.id.clone()))
            .or_default()
            .push(index);
        provider_names
            .entry((provider, symbol.qualified_name.clone()))
            .or_default()
            .push(index);
    }
    let resolve_target = |reference: &TypeRef, embedding: &SemanticModelSymbol| {
        let mut reference = reference;
        while let TypeRef::Pointer { element } = reference {
            reference = element;
        }
        if reference.contains_unknown() {
            return None;
        }
        let (name, table) = match reference {
            TypeRef::Declared { id, .. } => (id, &provider_types),
            TypeRef::Named { name, .. } => (name, &provider_names),
            _ => return None,
        };
        // An unexported embedded type is always in the same package, hence
        // in the same pack. Resolve within the defining provider first.
        if let Some(indices) =
            table.get(&(ModelProvider::from(&embedding.provenance), name.clone()))
        {
            return (indices.len() == 1).then(|| indices[0]);
        }
        // Cross-provider targets retain the existing visible, unique admission.
        match reference {
            TypeRef::Declared { id, .. } => type_indices.get(id).copied(),
            TypeRef::Named { name, .. } => qualified_type_indices.get(name).copied(),
            _ => None,
        }
    };
    let direct_members = symbols
        .iter()
        .enumerate()
        .filter_map(|(index, symbol)| {
            symbol.owner_id.as_ref().map(|owner| {
                (
                    (ModelProvider::from(&symbol.provenance), owner.clone()),
                    index,
                )
            })
        })
        .fold(
            HashMap::<(ModelProvider, String), Vec<usize>>::default(),
            |mut grouped, (owner, index)| {
                grouped.entry(owner).or_default().push(index);
                grouped
            },
        );
    let owner_members = |index: usize| {
        let symbol = &symbols[index];
        direct_members
            .get(&(ModelProvider::from(&symbol.provenance), symbol.id.clone()))
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    let mut promoted = Vec::<SemanticModelSymbol>::new();
    let mut copy_owners = HashMap::<usize, usize>::default();
    let mut reachable_depths = HashMap::<usize, HashMap<usize, usize>>::default();
    let mut promoted_sources = Vec::new();
    let mut promoted_owners = Vec::new();
    let mut owner_states = Vec::new();
    let mut traversal_steps = 0usize;
    for &owner_index in &owners {
        let owner = &symbols[owner_index];
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let publish = type_indices.get(&owner.id) == Some(&owner_index);
        let mut incomplete_embedded_surface = false;
        let mut members_state = ModelMembersState::Exact;
        let mut owner_depths = HashMap::<usize, usize>::default();
        let mut resolved_names = owner_members(owner_index)
            .iter()
            .map(|index| symbols[*index].name.clone())
            .collect::<HashSet<_>>();
        // Each reachable member is compared only with the owner's members of
        // the same name, not with every owner member.
        let mut owned_by_name = HashMap::<&str, Vec<usize>>::default();
        for &owned_index in owner_members(owner_index) {
            owned_by_name
                .entry(symbols[owned_index].name.as_str())
                .or_default()
                .push(owned_index);
        }
        let mut current = HashMap::<(usize, bool), u8>::default();
        for embedded in &owner.embedded_types {
            if let Some(target) = resolve_target(&embedded.target, owner) {
                current
                    .entry((target, embedded.pointer))
                    .and_modify(|count| *count = 2)
                    .or_insert(1);
            } else {
                incomplete_embedded_surface = true;
                members_state = ModelMembersState::MayIncludePromotionCopies;
            }
        }
        let mut seen_depth = HashMap::<(usize, bool), usize>::default();
        seen_depth.insert((owner_index, false), 0);
        let mut depth = 1usize;
        while !current.is_empty() {
            let mut candidates = HashMap::<String, (Option<(usize, bool)>, u8)>::default();
            let mut next = HashMap::<(usize, bool), u8>::default();
            for ((embedded_index, pointer_available), multiplicity) in current {
                if cancellation.is_cancelled() {
                    return Err(SemanticModelOverlayBuildError::Cancelled);
                }
                traversal_steps = traversal_steps.saturating_add(1);
                if traversal_steps > MAX_GO_OVERLAY_TRAVERSAL_STEPS {
                    return Err(SemanticModelOverlayBuildError::GoSurfaceTraversalExceeded);
                }
                owner_depths
                    .entry(embedded_index)
                    .and_modify(|previous| *previous = (*previous).min(depth))
                    .or_insert(depth);
                let embedded_owner = &symbols[embedded_index];
                // Preserve the legacy published coverage while the wider
                // provider-first closure proves direct-member exactness.
                if type_indices.get(&embedded_owner.id) != Some(&embedded_index)
                    || embedded_owner.provenance.completeness != SemanticModelCompleteness::Complete
                {
                    incomplete_embedded_surface = true;
                }
                for &member_index in owner_members(embedded_index) {
                    let member = &symbols[member_index];
                    // Go has no overloads. A language with overloads must add
                    // signature identity to (name, declaring site, provider).
                    for &owned_index in owned_by_name
                        .get(member.name.as_str())
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        let owned = &symbols[owned_index];
                        let Some(site) = member.declaring_site() else {
                            members_state = ModelMembersState::MayIncludePromotionCopies;
                            continue;
                        };
                        if owned.declaring_site().is_none()
                            || !matches!(site, DeclaringSite::Artifact(..))
                        {
                            members_state = ModelMembersState::MayIncludePromotionCopies;
                        }
                        if owned_index != member_index
                            && owned.declaring_site() == Some(site)
                            && ModelProvider::from(&owned.provenance)
                                == ModelProvider::from(&member.provenance)
                        {
                            copy_owners.insert(owned_index, owner_index);
                        }
                    }
                    if !member.externally_visible()
                        || member.provenance.ambiguous
                        || resolved_names.contains(&member.name)
                    {
                        continue;
                    }
                    let entry = candidates.entry(member.name.clone()).or_insert((None, 0));
                    entry.1 = entry.1.saturating_add(multiplicity).min(2);
                    entry.0 = (entry.1 == 1).then_some((member_index, pointer_available));
                }
                for embedded in &embedded_owner.embedded_types {
                    let Some(target) = resolve_target(&embedded.target, embedded_owner) else {
                        incomplete_embedded_surface = true;
                        members_state = ModelMembersState::MayIncludePromotionCopies;
                        continue;
                    };
                    let state = (target, pointer_available || embedded.pointer);
                    match seen_depth.get(&state).copied() {
                        Some(previous) if previous < depth + 1 => continue,
                        Some(_) => {}
                        None => {
                            seen_depth.insert(state, depth + 1);
                        }
                    }
                    next.entry(state)
                        .and_modify(|count| *count = count.saturating_add(multiplicity).min(2))
                        .or_insert(multiplicity);
                }
            }
            let mut candidate_names = candidates.into_iter().collect::<Vec<_>>();
            candidate_names.sort_by(|left, right| left.0.cmp(&right.0));
            for (name, (member, multiplicity)) in candidate_names {
                resolved_names.insert(name);
                if multiplicity != 1 || !publish {
                    continue;
                }
                let (member_index, pointer_available) = member.expect("unique member has an index");
                let mut member = symbols[member_index].clone();
                promoted_sources.push((member_index, depth));
                promoted_owners.push(owner_index);
                member.promoted_from = None;
                member.id = format!("go-promoted:{}:{}", owner.id, member.id);
                member.owner_id = Some(owner.id.clone());
                member.qualified_name = format!("{}.{}", owner.qualified_name, member.name);
                if member.receiver.is_some_and(|receiver| receiver.pointer) && pointer_available {
                    member.receiver = Some(ReceiverFact { pointer: false });
                }
                promoted.push(member);
            }
            current = next;
            depth += 1;
        }
        reachable_depths.insert(owner_index, owner_depths);
        owner_states.push((owner_index, members_state, incomplete_embedded_surface));
    }
    // The single embedding walk records shortest owner distances. Their total
    // entries are bounded by its step limit; do not retain the Cartesian
    // product of copied members and reachable member candidates.
    let original_members = symbols
        .iter()
        .enumerate()
        .filter(|(index, member)| {
            member.language == "go" && member.owner_id.is_some() && !copy_owners.contains_key(index)
        })
        .fold(
            HashMap::<(ModelProvider, String), Vec<usize>>::default(),
            |mut grouped, (index, member)| {
                grouped
                    .entry((ModelProvider::from(&member.provenance), member.name.clone()))
                    .or_default()
                    .push(index);
                grouped
            },
        );
    let select_original = |member: &SemanticModelSymbol, owner_index: usize| {
        let site = member.declaring_site()?;
        let mut selected: Option<(usize, usize)> = None;
        let key = (ModelProvider::from(&member.provenance), member.name.clone());
        for &candidate_index in original_members.get(&key).into_iter().flatten() {
            let candidate = &symbols[candidate_index];
            if candidate.declaring_site() != Some(site.clone()) {
                continue;
            }
            let owner_key = (
                ModelProvider::from(&candidate.provenance),
                candidate.owner_id.clone().expect("candidate is a member"),
            );
            for candidate_owner in provider_types.get(&owner_key).into_iter().flatten() {
                let Some(&candidate_depth) = reachable_depths[&owner_index].get(candidate_owner)
                else {
                    continue;
                };
                if selected.is_none_or(|(previous, previous_depth)| {
                    (candidate_depth, &candidate.id) < (previous_depth, &symbols[previous].id)
                }) {
                    selected = Some((candidate_index, candidate_depth));
                }
            }
        }
        selected.map(|(index, depth)| PromotedFrom {
            declaring_member_id: symbols[index].id.clone(),
            depth,
        })
    };
    let marks = copy_owners
        .iter()
        .map(|(index, owner)| (*index, select_original(&symbols[*index], *owner)))
        .collect::<Vec<_>>();
    let promoted_marks = promoted
        .iter()
        .zip(&promoted_sources)
        .zip(&promoted_owners)
        .map(|((member, &(source, depth)), &owner)| {
            if member.declaring_site().is_some() {
                select_original(member, owner)
            } else {
                // A newly synthesized copy has an explicit source even when
                // that source carries no precise authored coordinates.
                assert!(!copy_owners.contains_key(&source));
                Some(PromotedFrom {
                    declaring_member_id: symbols[source].id.clone(),
                    depth,
                })
            }
        })
        .collect::<Vec<_>>();
    let mut uncertain_owners = HashSet::default();
    for (index, mark) in marks {
        if mark.is_none() {
            let member = &symbols[index];
            let key = (
                ModelProvider::from(&member.provenance),
                member.owner_id.clone().expect("member has owner"),
            );
            uncertain_owners.extend(provider_types.get(&key).into_iter().flatten().copied());
        }
        symbols[index].promoted_from = mark;
    }
    for ((member, mark), owner) in promoted.iter_mut().zip(promoted_marks).zip(promoted_owners) {
        if mark.is_none() || !matches!(member.declaring_site(), Some(DeclaringSite::Artifact(..))) {
            uncertain_owners.insert(owner);
        }
        member.promoted_from = mark;
    }
    for (owner_index, state, incomplete) in owner_states {
        let owner = &symbols[owner_index];
        // Go has no overloads, so in a well-formed pack (name, declaring site,
        // provider) names one declaration per owner. Pack content is external
        // input and can still carry conflicting declarations under one key
        // (go_move_6 pins a model with two `Conflict` functions sharing a
        // locator). Copy marking cannot tell those apart, so the owner fails
        // closed instead of asserting.
        let unmarked = direct_members
            .get(&(ModelProvider::from(&owner.provenance), owner.id.clone()))
            .into_iter()
            .flatten()
            .copied()
            .filter(|index| symbols[*index].promoted_from.is_none())
            .collect::<Vec<_>>();
        let duplicate_key = unmarked.iter().enumerate().any(|(position, &left)| {
            symbols[left].declaring_site().is_some_and(|site| {
                unmarked[position + 1..].iter().any(|right| {
                    symbols[left].name == symbols[*right].name
                        && symbols[*right].declaring_site() == Some(site.clone())
                })
            })
        });
        symbols[owner_index].members_state =
            if duplicate_key || uncertain_owners.contains(&owner_index) {
                ModelMembersState::MayIncludePromotionCopies
            } else {
                state
            };
        if incomplete && type_indices.get(&symbols[owner_index].id) == Some(&owner_index) {
            symbols[owner_index].provenance.completeness = SemanticModelCompleteness::Partial;
        }
    }
    symbols.extend(promoted);

    let methods_by_owner = symbols
        .iter()
        .filter(|symbol| {
            symbol.language == "go"
                && symbol.kind == SemanticModelSymbolKind::Method
                && symbol.externally_visible()
                && !symbol.provenance.ambiguous
        })
        .filter_map(|symbol| {
            symbol
                .owner_id
                .as_ref()
                .map(|owner| (owner.clone(), symbol))
        })
        .fold(
            HashMap::<String, Vec<&SemanticModelSymbol>>::default(),
            |mut grouped, (owner, symbol)| {
                grouped.entry(owner).or_default().push(symbol);
                grouped
            },
        );
    let interfaces = type_indices
        .values()
        .map(|index| &symbols[*index])
        .filter(|symbol| {
            symbol.kind == SemanticModelSymbolKind::Interface && !symbol.has_explicit_type_terms
        })
        .filter_map(|symbol| {
            let methods = methods_by_owner.get(&symbol.id)?;
            (!methods.is_empty()).then_some((symbol, methods.as_slice()))
        })
        .collect::<Vec<_>>();
    let candidates = type_indices
        .values()
        .map(|index| &symbols[*index])
        .filter(|symbol| {
            !matches!(
                symbol.kind,
                SemanticModelSymbolKind::Module | SemanticModelSymbolKind::TypeAlias
            )
        })
        .collect::<Vec<_>>();
    if interfaces.len().saturating_mul(candidates.len()) > MAX_GO_OVERLAY_TRAVERSAL_STEPS {
        return Err(SemanticModelOverlayBuildError::GoSurfaceTraversalExceeded);
    }
    let existing = relations
        .iter()
        .map(|relation| {
            (
                relation.from.clone(),
                relation.to.clone(),
                relation.kind.clone(),
            )
        })
        .collect::<HashSet<_>>();
    for candidate in candidates {
        let candidate_methods = methods_by_owner
            .get(&candidate.id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for (interface, required_methods) in &interfaces {
            if cancellation.is_cancelled() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            if candidate.id == interface.id
                || existing.contains(&(
                    candidate.id.clone(),
                    interface.id.clone(),
                    "implements".to_owned(),
                ))
                || !required_methods.iter().all(|required| {
                    // `T` implements an interface when `T` or `*T` does, so
                    // pointer-receiver methods count.
                    candidate_methods.iter().any(|method| {
                        go_method_signatures_match(
                            &method.name,
                            method.structured_signature.as_ref(),
                            &required.name,
                            required.structured_signature.as_ref(),
                        )
                    })
                })
            {
                continue;
            }
            let id = format!("hierarchy:{}:implements:{}", candidate.id, interface.id);
            let mut provenance = candidate.provenance.clone();
            provenance.record_id = id.clone();
            relations.push(SemanticModelRelation {
                pre_composition_endpoints: None,
                id,
                kind: "implements".to_owned(),
                from: candidate.id.clone(),
                to: interface.id.clone(),
                declaration_ordinal: None,
                provenance,
            });
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn go_method_signatures_match(
    candidate_name: &str,
    candidate: Option<&Signature>,
    required_name: &str,
    required: Option<&Signature>,
) -> bool {
    if candidate_name != required_name {
        return false;
    }
    let (Some(candidate), Some(required)) = (candidate, required) else {
        return false;
    };
    if candidate.contains_unknown_types() || required.contains_unknown_types() {
        return false;
    }
    candidate.type_parameters.len() == required.type_parameters.len()
        && candidate.parameters.len() == required.parameters.len()
        && candidate
            .parameters
            .iter()
            .zip(&required.parameters)
            .all(|(candidate, required)| {
                candidate.r#type == required.r#type && candidate.variadic == required.variadic
            })
        && candidate.returns == required.returns
}

pub const SEMANTIC_MODEL_MATCH_EXPLANATION_FORMAT: &str =
    "bifrost_semantic_model_match_explanation/v1";
pub const SEMANTIC_MODEL_EMISSION_PREVIEW_FORMAT: &str =
    "bifrost_semantic_model_emission_preview/v1";
pub const SEMANTIC_MODEL_UNMAPPED_SCAN_FORMAT: &str = "bifrost_semantic_model_unmapped_scan/v1";
pub const SEMANTIC_MODEL_CONFORMANCE_FORMAT: &str = "bifrost_semantic_model_conformance/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelSite {
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelEmittedAlias {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelRuleExplanation {
    pub pack_id: String,
    pub pack_version: String,
    pub shard_id: String,
    pub rule_id: String,
    pub source_kind: String,
    pub source_id: String,
    pub shadowing: String,
    pub matched: bool,
    pub activation_evidence: SemanticModelMatchedEvidence,
    pub captures: BTreeMap<String, String>,
    pub emitted_symbols: Vec<SemanticModelSymbol>,
    pub emitted_relations: Vec<SemanticModelRelation>,
    pub emitted_aliases: Vec<SemanticModelEmittedAlias>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_failed_predicate: Option<SemanticModelPredicateFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelMatchExplanationReport {
    pub format: &'static str,
    pub site: SemanticModelSite,
    pub complete: bool,
    pub explanations: Vec<SemanticModelRuleExplanation>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelEmissionPreview {
    pub format: &'static str,
    pub complete: bool,
    pub pack_id: Option<String>,
    pub rule_id: String,
    pub shadowing: String,
    pub captures: BTreeMap<String, String>,
    pub emitted_symbols: Vec<SemanticModelSymbol>,
    pub emitted_relations: Vec<SemanticModelRelation>,
    pub emitted_aliases: Vec<SemanticModelEmittedAlias>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelGeneratorSiteKind {
    ModelEligibleGenerator,
    InspectableSourceMacro,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelGeneratorSelector {
    pub language: String,
    pub trigger: RuleTrigger,
    pub site_kind: SemanticModelGeneratorSiteKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelUnmappedScanLimits {
    pub max_files: usize,
    pub max_nodes: usize,
    pub max_sites: usize,
}

impl Default for SemanticModelUnmappedScanLimits {
    fn default() -> Self {
        Self {
            max_files: 1_024,
            max_nodes: 1_000_000,
            max_sites: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelUnmappedSite {
    pub path: String,
    pub line: usize,
    pub name: Option<String>,
    pub site_kind: SemanticModelGeneratorSiteKind,
    pub requested_trigger: RuleTrigger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelUnmappedScanReport {
    pub format: &'static str,
    pub complete: bool,
    pub scanned_files: usize,
    pub scanned_nodes: usize,
    pub sites: Vec<SemanticModelUnmappedSite>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelConformanceSymbol {
    pub id: String,
    #[serde(default)]
    pub owner_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub signature: Option<String>,
    pub location_prefix: String,
    pub pack_id: String,
    #[serde(default)]
    pub rule_id: Option<String>,
    pub completeness: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelConformanceRelationship {
    pub id: String,
    pub kind: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelConformanceLink {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelConformanceMatch {
    pub site: SemanticModelSite,
    pub rule_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelConformanceFixture {
    pub schema_version: u32,
    #[serde(default)]
    pub symbols: Vec<SemanticModelConformanceSymbol>,
    #[serde(default)]
    pub relationships: Vec<SemanticModelConformanceRelationship>,
    #[serde(default)]
    pub forward_definitions: Vec<SemanticModelConformanceLink>,
    #[serde(default)]
    pub inverse_usages: Vec<SemanticModelConformanceLink>,
    #[serde(default)]
    pub positive_matches: Vec<SemanticModelConformanceMatch>,
    #[serde(default)]
    pub negative_matches: Vec<SemanticModelConformanceMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelConformanceReport {
    pub format: &'static str,
    pub complete: bool,
    pub passed: bool,
    pub checked_assertions: usize,
    pub failures: Vec<String>,
}

#[doc(hidden)]
pub struct GeneratedOverlayFacts {
    #[doc(hidden)]
    pub symbols: Vec<SemanticModelSymbol>,
    #[doc(hidden)]
    pub relations: Vec<SemanticModelRelation>,
}

#[doc(hidden)]
pub struct GeneratedFileFacts {
    #[doc(hidden)]
    pub symbols: Vec<SemanticModelSymbol>,
    #[doc(hidden)]
    pub relations: Vec<SemanticModelRelation>,
    #[doc(hidden)]
    pub aliases: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticModelPredicateFailure {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct CapturedValue {
    #[doc(hidden)]
    pub value: String,
    #[doc(hidden)]
    pub anchor: Option<SemanticModelAuthoredAnchor>,
}

#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct GeneratorRuleMatch {
    #[doc(hidden)]
    pub values: HashMap<String, CapturedValue>,
    #[doc(hidden)]
    pub groups: HashMap<String, Vec<CapturedValue>>,
}

impl GeneratorRuleMatch {
    fn get(&self, name: &str) -> Option<&CapturedValue> {
        self.values.get(name)
    }
}

#[doc(hidden)]
pub fn qualified_decorator_matches(expected: &str, decorator_source: &str) -> bool {
    if !expected.contains('.') && !expected.contains("::") {
        return false;
    }
    let source = decorator_source.trim();
    let body = source.strip_prefix('@').unwrap_or(source);
    body == expected
        || body
            .strip_prefix(expected)
            .is_some_and(|suffix| suffix.starts_with('('))
}

#[doc(hidden)]
pub fn exact_trigger_name_matches(expected: &str, actual: &str) -> bool {
    if expected.contains('.') || expected.contains("::") {
        actual == expected
    } else {
        terminal_name(actual.trim_end_matches('!')) == expected
    }
}

#[doc(hidden)]
pub fn make_authored_anchor(
    path: &Path,
    symbol: String,
    range: SemanticModelRange,
) -> SemanticModelAuthoredAnchor {
    SemanticModelAuthoredAnchor {
        path: path.to_string_lossy().replace('\\', "/"),
        symbol,
        range,
    }
}

#[doc(hidden)]
pub fn evaluate_template(
    expression: &TemplateExpression,
    captures: &GeneratorRuleMatch,
) -> Option<String> {
    match expression {
        TemplateExpression::Literal { value } => Some(value.clone()),
        TemplateExpression::Capture { name } => captures.get(name).map(|value| value.value.clone()),
        TemplateExpression::Concat { values } => {
            let mut rendered = String::new();
            for value in values {
                rendered.push_str(&evaluate_template(value, captures)?);
            }
            Some(rendered)
        }
        TemplateExpression::Transform { transform, value } => {
            evaluate_template(value, captures).map(|value| ascii_transform(*transform, &value))
        }
        TemplateExpression::Conditional {
            condition,
            then_value,
            else_value,
        } => {
            let matches = match condition {
                crate::analyzer::semantic_model::TemplateCondition::Equals { left, right } => {
                    evaluate_template(left, captures)? == evaluate_template(right, captures)?
                }
                crate::analyzer::semantic_model::TemplateCondition::StartsWith {
                    value,
                    prefix,
                } => evaluate_template(value, captures)?
                    .starts_with(&evaluate_template(prefix, captures)?),
            };
            let branch = if matches { then_value } else { else_value };
            evaluate_template(branch, captures)
        }
    }
}

#[doc(hidden)]
pub fn capture_anchor(
    expression: &TemplateExpression,
    captures: &GeneratorRuleMatch,
) -> Option<SemanticModelAuthoredAnchor> {
    match expression {
        TemplateExpression::Capture { name } => captures.get(name)?.anchor.clone(),
        _ => None,
    }
}

fn ascii_transform(transform: AsciiTransform, value: &str) -> String {
    match transform {
        AsciiTransform::Lowercase => value.to_ascii_lowercase(),
        AsciiTransform::Uppercase => value.to_ascii_uppercase(),
        AsciiTransform::SnakeCase => ascii_words(value).join("_"),
        AsciiTransform::KebabCase => ascii_words(value).join("-"),
        AsciiTransform::PascalCase => ascii_words(value)
            .into_iter()
            .map(|word| capitalize_ascii(&word))
            .collect(),
        AsciiTransform::CamelCase => {
            let mut words = ascii_words(value).into_iter();
            let Some(first) = words.next() else {
                return String::new();
            };
            first
                + &words
                    .map(|word| capitalize_ascii(&word))
                    .collect::<String>()
        }
    }
}

fn ascii_words(value: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for character in value.chars() {
        if !character.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current).to_ascii_lowercase());
            }
            previous_lower = false;
            continue;
        }
        if character.is_ascii_uppercase() && previous_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current).to_ascii_lowercase());
        }
        previous_lower = character.is_ascii_lowercase() || character.is_ascii_digit();
        current.push(character);
    }
    if !current.is_empty() {
        words.push(current.to_ascii_lowercase());
    }
    words
}

fn capitalize_ascii(value: &str) -> String {
    let mut characters = value.chars();
    characters
        .next()
        .map(|first| first.to_ascii_uppercase().to_string() + characters.as_str())
        .unwrap_or_default()
}

#[doc(hidden)]
pub fn render_template_signature(
    name: &str,
    signature: &TemplateSignature,
    captures: &GeneratorRuleMatch,
) -> Option<String> {
    let mut parameters = signature
        .parameters
        .iter()
        .map(|parameter| render_template_parameter(parameter, captures))
        .collect::<Option<Vec<_>>>()?;
    parameters.extend(render_repeated_parameters(signature, captures)?);
    let returns = match &signature.returns {
        Some(returns) => format!(" -> {}", render_template_type(returns, captures)?),
        None => String::new(),
    };
    Some(format!("{name}({}){returns}", parameters.join(", ")))
}

fn render_template_parameter(
    parameter: &TemplateParameter,
    captures: &GeneratorRuleMatch,
) -> Option<String> {
    Some(format!(
        "{}: {}",
        evaluate_template(&parameter.name, captures)?,
        render_template_parameter_type(parameter, captures)?,
    ))
}

fn render_template_parameter_type(
    parameter: &TemplateParameter,
    captures: &GeneratorRuleMatch,
) -> Option<String> {
    Some(format!(
        "{}{}{}",
        render_template_type(&parameter.r#type, captures)?,
        if parameter.optional { "?" } else { "" },
        if parameter.variadic { "..." } else { "" },
    ))
}

#[doc(hidden)]
pub fn evaluate_template_signature(
    signature: &TemplateSignature,
    captures: &GeneratorRuleMatch,
) -> Option<Signature> {
    let mut parameters = signature
        .parameters
        .iter()
        .map(|parameter| {
            Some(crate::analyzer::semantic_model::Parameter {
                name: Some(evaluate_template(&parameter.name, captures)?),
                r#type: evaluate_template_type(&parameter.r#type, captures)?,
                optional: parameter.optional,
                variadic: parameter.variadic,
                role: None,
                passing_mode: Default::default(),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    for row in repeated_parameter_rows(signature, captures)? {
        for parameter in &signature.repeated_parameters {
            parameters.push(crate::analyzer::semantic_model::Parameter {
                name: Some(evaluate_template(&parameter.name, &row)?),
                r#type: evaluate_template_type(&parameter.r#type, &row)?,
                optional: parameter.optional,
                variadic: parameter.variadic,
                role: None,
                passing_mode: Default::default(),
            });
        }
    }
    Some(Signature {
        bounds: None,
        type_parameters: signature
            .type_parameters
            .iter()
            .map(|parameter| evaluate_template(parameter, captures))
            .collect::<Option<Vec<_>>>()?,
        parameters,
        returns: match &signature.returns {
            Some(returns) => Some(evaluate_template_type(returns, captures)?),
            None => None,
        },
    })
}

fn evaluate_template_type(
    reference: &TemplateTypeRef,
    captures: &GeneratorRuleMatch,
) -> Option<TypeRef> {
    match reference {
        TemplateTypeRef::Named {
            name,
            arguments,
            nullable,
        } => Some(TypeRef::Named {
            name: evaluate_template(name, captures)?,
            arguments: arguments
                .iter()
                .map(|argument| evaluate_template_type(argument, captures))
                .collect::<Option<Vec<_>>>()?,
            nullable: *nullable,
        }),
        TemplateTypeRef::Capture { name } => Some(TypeRef::Named {
            name: captures.get(name)?.value.clone(),
            arguments: Vec::new(),
            nullable: false,
        }),
        TemplateTypeRef::Array { element } => Some(TypeRef::Array {
            element: Box::new(evaluate_template_type(element, captures)?),
        }),
        TemplateTypeRef::ByRef { element } => Some(TypeRef::ByRef {
            element: Box::new(evaluate_template_type(element, captures)?),
            reference_kind: TypeRefReferenceKind::Lvalue,
        }),
    }
}

#[doc(hidden)]
pub fn render_template_callable_shape(
    signature: &TemplateSignature,
    captures: &GeneratorRuleMatch,
) -> Option<String> {
    let mut parameters = signature
        .parameters
        .iter()
        .map(|parameter| render_template_parameter_type(parameter, captures))
        .collect::<Option<Vec<_>>>()?;
    for row in repeated_parameter_rows(signature, captures)? {
        for parameter in &signature.repeated_parameters {
            parameters.push(render_template_parameter_type(parameter, &row)?);
        }
    }
    Some(render_callable_shape_from_parts(
        signature.type_parameters.len(),
        parameters,
    ))
}

fn repeated_parameter_rows(
    signature: &TemplateSignature,
    captures: &GeneratorRuleMatch,
) -> Option<Vec<GeneratorRuleMatch>> {
    if signature.repeated_parameters.is_empty() {
        return Some(Vec::new());
    }
    let row_count = captures.groups.values().next()?.len();
    if captures
        .groups
        .values()
        .any(|values| values.len() != row_count)
    {
        return None;
    }
    Some(
        (0..row_count)
            .map(|index| {
                let mut values = captures.values.clone();
                for (name, group) in &captures.groups {
                    values.insert(name.clone(), group[index].clone());
                }
                GeneratorRuleMatch {
                    values,
                    groups: HashMap::default(),
                }
            })
            .collect(),
    )
}

fn render_repeated_parameters(
    signature: &TemplateSignature,
    captures: &GeneratorRuleMatch,
) -> Option<Vec<String>> {
    let mut rendered = Vec::new();
    for row in repeated_parameter_rows(signature, captures)? {
        for parameter in &signature.repeated_parameters {
            rendered.push(render_template_parameter(parameter, &row)?);
        }
    }
    Some(rendered)
}

fn render_template_type(
    reference: &TemplateTypeRef,
    captures: &GeneratorRuleMatch,
) -> Option<String> {
    match reference {
        TemplateTypeRef::Named {
            name,
            arguments,
            nullable,
        } => {
            let mut rendered = evaluate_template(name, captures)?;
            if !arguments.is_empty() {
                rendered.push('<');
                rendered.push_str(
                    &arguments
                        .iter()
                        .map(|argument| render_template_type(argument, captures))
                        .collect::<Option<Vec<_>>>()?
                        .join(", "),
                );
                rendered.push('>');
            }
            if *nullable {
                rendered.push('?');
            }
            Some(rendered)
        }
        TemplateTypeRef::Capture { name } => captures.get(name).map(|value| value.value.clone()),
        TemplateTypeRef::Array { element } => {
            render_template_type(element, captures).map(|element| format!("{element}[]"))
        }
        TemplateTypeRef::ByRef { element } => {
            render_template_type(element, captures).map(|element| format!("ref {element}"))
        }
    }
}

#[doc(hidden)]
pub fn member_callable_shape_evidence_complete(record: &MemberFact) -> bool {
    let Some(signature) = record.signature.as_ref() else {
        return false;
    };
    if !signature_has_complete_callable_shape(signature) {
        return false;
    }
    match &record.locator {
        Locator::Interchange {
            symbol,
            callable_shape_evidence: Some(evidence),
            ..
        } => {
            evidence.statement.family == "declaration-aspects"
                && evidence.statement.status
                    == crate::analyzer::semantic_model::csmi::CsmiCoverageStatus::Complete
                && evidence
                    .statement
                    .scope
                    .get("symbol")
                    .and_then(serde_json::Value::as_str)
                    == Some(symbol.as_str())
                && evidence
                    .statement
                    .scope
                    .get("aspect")
                    .and_then(serde_json::Value::as_str)
                    == Some("callable-shape")
                && evidence.statement.limitations.is_empty()
                && evidence.statement.extensions.is_empty()
        }
        Locator::Interchange {
            callable_shape_evidence: None,
            ..
        } => false,
        _ => true,
    }
}

#[doc(hidden)]
pub fn signature_has_complete_callable_shape(signature: &Signature) -> bool {
    signature
        .parameters
        .iter()
        .all(|parameter| parameter.name.is_some())
}

#[doc(hidden)]
pub fn locator_symbol(locator: &Locator) -> Option<&str> {
    match locator {
        Locator::Source { symbol, .. } => symbol.as_deref(),
        Locator::Artifact { symbol, .. } | Locator::Interchange { symbol, .. } => Some(symbol),
    }
}

#[doc(hidden)]
pub fn relation_kind_label(kind: RelationKind) -> &'static str {
    match kind {
        RelationKind::NavigatesTo => "navigates_to",
        RelationKind::References => "references",
    }
}

#[doc(hidden)]
pub fn hierarchy_kind_label(kind: HierarchyKind) -> &'static str {
    match kind {
        HierarchyKind::Extends => "extends",
        HierarchyKind::Implements => "implements",
        HierarchyKind::UsesTrait => "uses_trait",
        HierarchyKind::MixinInclude => "mixin_include",
        HierarchyKind::MixinPrepend => "mixin_prepend",
        HierarchyKind::MixinExtend => "mixin_extend",
    }
}

/// The source-local hierarchy edge, before activation provenance is attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HierarchyRelationProjection {
    pub id: String,
    pub kind: &'static str,
    pub from: String,
    pub to: String,
    pub declaration_ordinal: Option<u32>,
}

/// Project the same structural edge for catalog publication and runtime reads.
pub fn project_hierarchy_relation(
    owner_id: &str,
    hierarchy: &HierarchyFact,
) -> HierarchyRelationProjection {
    // Schema validation rejects unknown hierarchy targets, which must never
    // be converted into a rendered edge identity.
    debug_assert!(!hierarchy.target.contains_unknown());
    let target = match &hierarchy.target {
        TypeRef::Declared { id, .. } => id.clone(),
        TypeRef::Named { name, .. } => name.clone(),
        other => render_type_ref(other),
    };
    let kind = hierarchy_kind_label(hierarchy.hierarchy_kind);
    HierarchyRelationProjection {
        id: format!("hierarchy:{owner_id}:{kind}:{target}"),
        kind,
        from: owner_id.to_owned(),
        to: target,
        declaration_ordinal: hierarchy.declaration_ordinal,
    }
}

#[doc(hidden)]
pub fn matched_evidence(
    evidence: &crate::analyzer::semantic_model::SemanticModelActivationEvidence,
) -> SemanticModelMatchedEvidence {
    SemanticModelMatchedEvidence {
        language: evidence.language.clone(),
        ecosystem: evidence.ecosystem.clone(),
        package: evidence.package.as_ref().map(matched_coordinate),
        module: evidence.module.as_ref().map(matched_coordinate),
        toolchain: evidence.toolchain.as_ref().map(matched_coordinate),
        target: evidence.target.clone(),
        configuration: evidence.configuration.clone(),
        artifact_sha256: evidence.single_raw_sha256(),
    }
}

fn matched_coordinate(
    coordinate: &crate::analyzer::semantic_model::CatalogCoordinate,
) -> SemanticModelMatchedCoordinate {
    SemanticModelMatchedCoordinate {
        name: coordinate.name.clone(),
        version: coordinate.version.as_ref().map(ToString::to_string),
    }
}

#[doc(hidden)]
pub fn type_kind(kind: TypeKind) -> SemanticModelSymbolKind {
    match kind {
        TypeKind::Class => SemanticModelSymbolKind::Class,
        TypeKind::Annotation => SemanticModelSymbolKind::Annotation,
        TypeKind::Delegate => SemanticModelSymbolKind::Delegate,
        TypeKind::Interface => SemanticModelSymbolKind::Interface,
        TypeKind::Trait => SemanticModelSymbolKind::Trait,
        TypeKind::Struct => SemanticModelSymbolKind::Struct,
        TypeKind::Union => SemanticModelSymbolKind::Union,
        TypeKind::Enum => SemanticModelSymbolKind::Enum,
        TypeKind::Record => SemanticModelSymbolKind::Record,
        TypeKind::Module => SemanticModelSymbolKind::Module,
        TypeKind::TypeAlias => SemanticModelSymbolKind::TypeAlias,
    }
}

#[doc(hidden)]
pub fn member_kind(kind: MemberKind) -> SemanticModelSymbolKind {
    match kind {
        MemberKind::Constructor => SemanticModelSymbolKind::Constructor,
        MemberKind::Method => SemanticModelSymbolKind::Method,
        MemberKind::Function => SemanticModelSymbolKind::Function,
        MemberKind::Field => SemanticModelSymbolKind::Field,
        MemberKind::Property => SemanticModelSymbolKind::Property,
        MemberKind::Constant => SemanticModelSymbolKind::Constant,
        MemberKind::Static => SemanticModelSymbolKind::Static,
        MemberKind::Macro => SemanticModelSymbolKind::Macro,
        MemberKind::Event => SemanticModelSymbolKind::Event,
    }
}

#[doc(hidden)]
pub fn terminal_name(name: &str) -> &str {
    name.rsplit(['.', ':', '$']) // fqname-M4: declarative model and AST trigger names have no CodeUnit/FqName at this boundary
        .find(|part| !part.is_empty())
        .unwrap_or(name)
}

#[doc(hidden)]
pub fn render_signature(
    name: &str,
    signature: &crate::analyzer::semantic_model::Signature,
) -> String {
    let parameters = signature
        .parameters
        .iter()
        .map(|parameter| {
            let ty = render_type_ref(&parameter.r#type);
            parameter
                .name
                .as_deref()
                .map(|name| format!("{name}: {ty}"))
                .unwrap_or(ty)
        })
        .collect::<Vec<_>>()
        .join(", ");
    match &signature.returns {
        Some(result) => format!("{name}({parameters}) -> {}", render_type_ref(result)),
        None => format!("{name}({parameters})"),
    }
}

#[doc(hidden)]
pub fn render_callable_shape(signature: &crate::analyzer::semantic_model::Signature) -> String {
    let parameters = signature
        .parameters
        .iter()
        .map(|parameter| {
            format!(
                "{}{}{}",
                render_type_ref(&parameter.r#type),
                if parameter.optional { "?" } else { "" },
                if parameter.variadic { "..." } else { "" },
            )
        })
        .collect::<Vec<_>>();
    render_callable_shape_from_parts(signature.type_parameters.len(), parameters)
}

fn render_callable_shape_from_parts(
    type_parameter_count: usize,
    parameters: Vec<String>,
) -> String {
    format!("{type_parameter_count}<{}>", parameters.join(","))
}

#[doc(hidden)]
pub fn render_type_ref(reference: &TypeRef) -> String {
    match reference {
        TypeRef::Projection {
            owner,
            trait_type,
            name,
            arguments,
        } => {
            let owner = render_type_ref(owner);
            let prefix = trait_type.as_ref().map_or(owner.clone(), |trait_| {
                format!("<{owner} as {}>", render_type_ref(trait_))
            });
            format!("{prefix}::{}", render_named_type(name, arguments, false))
        }
        TypeRef::Unknown => "<unknown>".to_owned(),
        TypeRef::Named {
            name,
            arguments,
            nullable,
        } => render_named_type(name, arguments, *nullable),
        TypeRef::Declared {
            id,
            arguments,
            nullable,
        } => render_named_type(id, arguments, *nullable),
        TypeRef::TypeParameter { name } => name.clone(),
        TypeRef::Array { element } => format!("{}[]", render_type_ref(element)),
        TypeRef::ByRef { element, .. } => format!("ref {}", render_type_ref(element)),
        TypeRef::Pointer { element } => format!("*{}", render_type_ref(element)),
        TypeRef::Slice { element } => format!("[]{}", render_type_ref(element)),
        TypeRef::FixedArray { element, length } => {
            format!("[{length}]{}", render_type_ref(element))
        }
        TypeRef::Map { key, value } => {
            format!("map[{}]{}", render_type_ref(key), render_type_ref(value))
        }
        TypeRef::Channel { element, direction } => match direction {
            crate::analyzer::semantic_model::ChannelDirection::Bidirectional => {
                format!("chan {}", render_type_ref(element))
            }
            crate::analyzer::semantic_model::ChannelDirection::Receive => {
                format!("<-chan {}", render_type_ref(element))
            }
            crate::analyzer::semantic_model::ChannelDirection::Send => {
                format!("chan<- {}", render_type_ref(element))
            }
        },
        TypeRef::Wildcard { variance, bound } => match bound {
            Some(bound) => {
                format!("{:?} {}", variance, render_type_ref(bound)).to_ascii_lowercase()
            }
            None => "?".to_string(),
        },
        TypeRef::Tuple { elements } => format!(
            "({})",
            elements
                .iter()
                .map(render_type_ref)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        TypeRef::Function { parameters, result } => {
            let parameters = parameters
                .iter()
                .map(|parameter| {
                    let rendered = render_type_ref(&parameter.r#type);
                    if parameter.variadic {
                        format!("...{rendered}")
                    } else {
                        rendered
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            match result {
                Some(result) => format!("({parameters}) -> {}", render_type_ref(result)),
                None => format!("({parameters})"),
            }
        }
    }
}

fn render_named_type(name: &str, arguments: &[TypeRef], nullable: bool) -> String {
    let mut rendered = name.to_string();
    if !arguments.is_empty() {
        rendered.push('<');
        rendered.push_str(
            &arguments
                .iter()
                .map(render_type_ref)
                .collect::<Vec<_>>()
                .join(", "),
        );
        rendered.push('>');
    }
    if nullable {
        rendered.push('?');
    }
    rendered
}
