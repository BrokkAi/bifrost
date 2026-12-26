//! The typed-fact rows of milestone 5's draft section 6: one table per fact
//! type, how a lowered typed fragment is encoded on the way in and decoded on
//! the way out.
//!
//! Milestone 6 port block 4 (lane TF). This module is the one place that knows
//! the typed row encoding, so the writer in `store/resolution.rs` and the
//! reader in `store/resolution_typed.rs` speak the same one.
//!
//! ## Why a typed read opens no interior page
//!
//! A column that holds a blob-local semantic, node or site holds its local
//! key, and a local key **is** the low half of the runtime identity
//! (milestone 4 stage 1b-ii): `SemanticId::local(mount ordinal, key)`. So a
//! typed row decodes with the mount's ordinal and nothing else, where the path
//! body still walks the blob's identity catalog. The identity space of every
//! column is fixed by the draft's section 1 (references, definitions, slots,
//! frontiers and reasons are local; lookups and type identities are shared),
//! and the writer asserts it rather than storing a discriminator.
//!
//! ## Inside a JSONB body a symbol is one signed number
//!
//! The draft's rule for a path body applies here for the same reason: a body
//! is read by one Rust decoder and by no SQL, and a two-slot pair would double
//! the most numerous value. `>= 0` is a blob-local key, `< 0` is minus a
//! `resolution_identities.id`. That is also what lets a completion blob carry
//! a reason whose semantic may be either kind without a catalog.
//!
//! Interning happens in the writer's transaction, so the encoder emits
//! [`PathBodyToken`]s with every shared name a slot in
//! [`PreparedTypedRows::shared`] and the writer renders them once the ids
//! exist, exactly as `resolution_rows` does for a path body.

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ALL_BINDING_PROJECTION_KINDS, ALL_DECLARATION_TYPE_ROLES, ALL_INTRINSIC_TYPE_KINDS,
    ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS, ALL_RESOLUTION_CONSTRUCTION_REQUIREMENT_KINDS,
    ALL_RESOLUTION_ENGINE_RULE_KINDS, ALL_RESOLUTION_GAP_KINDS, ALL_RESOLUTION_MEMBER_ACCESSES,
    ALL_RESOLUTION_MEMBER_KINDS, ALL_RESOLUTION_MEMBER_QUALIFIER_COMPATIBILITIES,
    ALL_RESOLUTION_SUPERTYPE_KINDS, ALL_RESOLUTION_TYPE_COMPONENT_KINDS,
    ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS, ALL_RESOLUTION_TYPE_SLOT_ROLES,
    ALL_RESOLUTION_TYPE_TRANSFER_KINDS, MemberTypesCoverage, ResolutionEngineRuleKind,
    ResolutionMemberAccess, ResolutionMemberKind, ResolutionMemberQualifierCompatibility,
    ResolutionSiteId,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    ALL_BOUNDARY_STATUSES, ALL_RESOLUTION_COMPLETION_REASON_KINDS,
};
use brokk_bifrost_core::analyzer::type_layers::{LayerChange, TypeLayers};

use crate::analyzer::resolution::{
    BindingFragmentId, BindingNodeId, LoweredBindingProjection, LoweredCallApplicabilityObligation,
    LoweredCallArgumentProperty, LoweredCallableParameterApplicability,
    LoweredCallableParameterProperty, LoweredCallableResultBinding,
    LoweredCallableResultTypeProperty, LoweredCallableSignatureProperty,
    LoweredConstructionRequirementProperty, LoweredDeclarationTypeProperty,
    LoweredDeferredMemberOwner, LoweredDefinitionPropertyGap, LoweredGenericTypeAliasParameter,
    LoweredIntrinsicSeed, LoweredIntrinsicTypeDescriptor, LoweredMemberOwnerProperty,
    LoweredQualifiedSeededRoute, LoweredSourceSupertypeProperty, LoweredTypeArgument,
    LoweredTypeComponent, LoweredTypeTransfer, LoweredTypedFragment, LoweredTypedFrontier,
    LoweredUnderlyingType, PartialPathId, ResolutionCompletion, ResolutionIdentityCatalog,
    ResolutionIncompleteReason, ResolutionSlotValue, ResolutionTypeRef, SemanticId, SharedNameId,
    SharedNameInterner, TypeTransferRule, TypeTransferValueTransform, TypedFrontierState,
};

use crate::hash::HashMap;

use super::super::StoreError;
use super::ResolutionLocalKeys;
use super::resolution_rows::{PathBodyToken, SharedNames, code, from_code, namespace_code};

// ---------------------------------------------------------------------------
// The statements this block adds
// ---------------------------------------------------------------------------

/// Every statement below seeks a primary key or a named index with `blob_id`
/// fixed and the request's keys delivered as one JSON array, which is
/// milestone 6's rule for a reader that already holds every key it wants.
/// `json_each` is the batch; the seek is the index the comment names.
pub(crate) const TYPE_FRONTIERS_BY_SLOT_SQL: &str = "SELECT slot, role, identity_reference \
     FROM resolution_type_frontiers \
     WHERE blob_id = ?1 AND slot IN (SELECT value FROM json_each(?2))";

pub(crate) const TYPE_FRONTIERS_BY_REFERENCE_SQL: &str = "SELECT slot, role, identity_reference FROM resolution_type_frontiers \
     INDEXED BY resolution_type_frontiers_reference \
     WHERE blob_id = ?1 AND identity_reference IN (SELECT value FROM json_each(?2))";

pub(crate) const TYPE_TRANSFERS_BY_SOURCE_SQL: &str = "SELECT source_slot, rule, target_slot, kind, indirection_delta, \
            reference_indirection_delta, mutable_references, value_transform, json(completion) \
     FROM resolution_type_transfers \
     WHERE blob_id = ?1 AND source_slot IN (SELECT value FROM json_each(?2)) \
     ORDER BY source_slot, rule";

pub(crate) const TYPE_TRANSFERS_BY_TARGET_SQL: &str = "SELECT source_slot, rule, target_slot, kind, indirection_delta, \
            reference_indirection_delta, mutable_references, value_transform, json(completion) \
     FROM resolution_type_transfers INDEXED BY resolution_type_transfers_target \
     WHERE blob_id = ?1 AND target_slot IN (SELECT value FROM json_each(?2)) \
     ORDER BY target_slot, source_slot, rule";

pub(crate) const BINARY_OPERATIONS_BY_OUTPUT_SQL: &str = "SELECT output_slot, left_slot, right_slot, operator FROM resolution_binary_operations WHERE blob_id = ?1 AND output_slot IN (SELECT value FROM json_each(?2)) ORDER BY output_slot";
pub(crate) const TYPE_PRODUCTIONS_BY_OUTPUT_SQL: &str = "SELECT output_slot, constructor, length_token, element_slot FROM resolution_type_productions WHERE blob_id = ?1 AND output_slot IN (SELECT value FROM json_each(?2)) ORDER BY output_slot";

pub(crate) const TYPE_COMPONENTS_BY_CONTAINER_SQL: &str = "SELECT container_slot, constructor, kind, component_slot \
     FROM resolution_type_components \
     WHERE blob_id = ?1 AND container_slot IN (SELECT value FROM json_each(?2)) \
     ORDER BY container_slot, kind";

pub(crate) const DECLARED_TYPE_ARGUMENTS_BY_OWNER_SQL: &str = "SELECT owner_slot, ordinal, argument_slot \
     FROM resolution_declared_type_arguments \
     WHERE blob_id = ?1 AND owner_slot IN (SELECT value FROM json_each(?2)) \
     ORDER BY owner_slot, ordinal";

pub(crate) const TYPE_ARGUMENTS_BY_APPLICATION_SQL: &str = "SELECT application_slot, ordinal, argument_slot, \
     indirection_delta, reference_indirection_delta, mutable_references FROM resolution_type_arguments \
     WHERE blob_id = ?1 AND application_slot IN (SELECT value FROM json_each(?2)) \
     ORDER BY application_slot, ordinal";

pub(crate) const GENERIC_TYPE_ALIAS_PARAMETERS_BY_ALIAS_SQL: &str = "SELECT alias_definition, ordinal, \
     parameter_definition, target_slot, indirection_delta, reference_indirection_delta, mutable_references \
     FROM resolution_generic_type_alias_parameters \
     WHERE blob_id = ?1 AND alias_definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY alias_definition, ordinal";

pub(crate) const GENERIC_FORMALS_BY_OWNER_SQL: &str = "SELECT owner_definition, ordinal, parameter_definition \
     FROM resolution_generic_formals \
     WHERE blob_id = ?1 AND owner_definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY owner_definition, ordinal";

pub(crate) const UNDERLYING_TYPES_BY_DEFINITION_SQL: &str = "SELECT definition, slot \
     FROM resolution_underlying_types \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2))";

pub(crate) const INTRINSIC_SEEDS_BY_SLOT_SQL: &str = "SELECT slot, kind, spelling, json(possible_values), json(completion) \
     FROM resolution_intrinsic_seeds \
     WHERE blob_id = ?1 AND slot IN (SELECT value FROM json_each(?2))";

/// Published seeds have at most one value: LoweredTypedFragment validates this
/// in assert_intrinsic_seed_matches_role, so the identity join cannot duplicate
/// a seed when a request contains several identities.
pub(crate) const INTRINSIC_SEEDS_BY_IDENTITY_SQL: &str = "SELECT seed.slot, seed.kind, seed.spelling, json(seed.possible_values), json(seed.completion) \
     FROM resolution_intrinsic_seed_identities AS named \
     JOIN resolution_intrinsic_seeds AS seed \
       ON seed.blob_id = named.blob_id AND seed.slot = named.slot \
     WHERE named.blob_id = ?1 AND named.identity_id IN (SELECT value FROM json_each(?2)) \
     ORDER BY seed.slot";

/// The caller needs the descriptor associated with an identity, not every
/// source seed that carries a value of that type. Keep one row per distinct
/// descriptor in each blob; contradictory tuples remain visible.
pub(crate) const INTRINSIC_TYPE_DESCRIPTORS_BY_IDENTITY_SQL: &str = "SELECT DISTINCT named.identity_id, seed.kind, seed.spelling \
     FROM resolution_intrinsic_seed_identities AS named \
     JOIN resolution_intrinsic_seeds AS seed \
       ON seed.blob_id = named.blob_id AND seed.slot = named.slot \
     WHERE named.blob_id = ?1 AND named.identity_id IN (SELECT value FROM json_each(?2)) \
     ORDER BY named.identity_id, seed.kind, seed.spelling";

pub(crate) const BINDING_PROJECTIONS_BY_REFERENCE_SQL: &str = "SELECT reference, output_slot, kind FROM resolution_binding_projections \
     WHERE blob_id = ?1 AND reference IN (SELECT value FROM json_each(?2)) \
     ORDER BY reference, output_slot";

pub(crate) const BINDING_PROJECTIONS_BY_OUTPUT_SQL: &str = "SELECT reference, output_slot, kind FROM resolution_binding_projections \
     INDEXED BY resolution_binding_projections_output \
     WHERE blob_id = ?1 AND output_slot IN (SELECT value FROM json_each(?2))";

pub(crate) const QUALIFIED_ROUTES_BY_REFERENCE_SQL: &str = "SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     WHERE blob_id = ?1 AND reference IN (SELECT value FROM json_each(?2)) \
     ORDER BY reference, precedence_ordinal";

pub(crate) const QUALIFIED_ROUTES_BY_QUALIFIER_SLOT_SQL: &str = "SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     INDEXED BY resolution_qualified_routes_slot \
     WHERE blob_id = ?1 AND qualifier_slot IN (SELECT value FROM json_each(?2))";

/// The exact `(qualifier slot, lookup)` pair the interior indexes on, as one
/// two-column JSON array of arrays. Lane CM's rule: a rows reader's key is the
/// in-memory index's exact key, never a prefix of it.
pub(crate) const QUALIFIED_ROUTES_BY_SLOT_LOOKUP_SQL: &str = "SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     INDEXED BY resolution_qualified_routes_slot \
     WHERE blob_id = ?1 AND (qualifier_slot, lookup) IN \
       (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?2)) \
     UNION \
     SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     INDEXED BY resolution_qualified_routes_source_slot \
     WHERE blob_id = ?1 AND source_lookup <> lookup AND (qualifier_slot, source_lookup) IN \
       (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?2))";

/// A route answers under either of its two lookup names.
///
/// This one has no index of its own (owner decision, 2026-09-19): lane SC
/// measured `visit_qualified_route_pages_for_lookups` at zero calls on all
/// five routes, and an index exists only for a statement that is reached. The
/// statement seeks the blob's route prefix on the primary key and tests both
/// lookup columns there, so its work is one blob's routes -- the same bound
/// `visit_qualified_route_inventory_pages` already accepts. When this question
/// gets a measured caller, `(blob_id, lookup)` and `(blob_id, source_lookup)`
/// are the two indexes to add back; they were 3.6 MB on tract.
pub(crate) const QUALIFIED_ROUTES_BY_LOOKUP_SQL: &str = "SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     WHERE blob_id = ?1 \
       AND (lookup IN (SELECT value FROM json_each(?2)) \
            OR source_lookup IN (SELECT value FROM json_each(?2)))";

pub(crate) const QUALIFIED_ROUTES_BY_GAP_REASON_SQL: &str = "SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     INDEXED BY resolution_qualified_routes_gap \
     WHERE blob_id = ?1 AND coarse_gap_reason IN (SELECT value FROM json_each(?2))";

pub(crate) const QUALIFIED_ROUTES_INVENTORY_SQL: &str = "SELECT reference, precedence_ordinal, qualifier_slot, lookup, \
     source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface FROM resolution_qualified_routes \
     WHERE blob_id = ?1 ORDER BY reference, precedence_ordinal";

pub(crate) const DECLARATION_TYPES_BY_DEFINITION_SQL: &str = "SELECT definition, role, slot FROM resolution_declaration_types \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY definition, role, slot";

pub(crate) const DECLARATION_TYPES_BY_SLOT_SQL: &str = "SELECT definition, role, slot FROM resolution_declaration_types \
     INDEXED BY resolution_declaration_types_slot \
     WHERE blob_id = ?1 AND slot IN (SELECT value FROM json_each(?2))";

/// Question 45 keeps the existing view over the source declaration properties
/// (draft section 6), so this reader adds no table: a definition's visibility
/// is already a row keyed exactly as the reader asks.
// Keep the composite requested key together: separate blob equality and a key
// IN list let the canonical view arm scan every declaration in the blob first.
// Bound the right-hand view before the LEFT JOIN: SQLite may otherwise
// materialize every workspace boundary while answering one definition page.
pub(crate) const DECLARATION_VISIBILITIES_BY_DEFINITION_SQL: &str = "WITH requested_boundaries AS MATERIALIZED ( \
       SELECT * FROM resolution_declaration_access_boundaries \
       WHERE (blob_id, definition_semantic_key) IN (SELECT ?1, value FROM json_each(?2)) \
     ) SELECT visibility.definition_semantic_key, visibility.visibility, boundary.boundary_kind, boundary.package_region, boundary.template_semantic_key \
     FROM resolution_declaration_visibility_properties AS visibility \
     LEFT JOIN requested_boundaries AS boundary ON boundary.blob_id=visibility.blob_id AND boundary.definition_semantic_key=visibility.definition_semantic_key \
     WHERE (visibility.blob_id, visibility.definition_semantic_key) IN (SELECT ?1, value FROM json_each(?2))";

/// Questions 46 and 47 keep the tier 1 table they already have, for the same
/// reason as question 45: it holds the fact under the key the reader holds,
/// and a second copy of it would be the one thing the schema rules forbid.
/// The member-type claim rides on each type-body row; NULL claim columns are
/// Unknown (#9546).
pub(crate) const MEMBER_SCOPES_BY_DEFINITION_SQL: &str = "SELECT scope.definition_semantic_key, scope.scope_head_node_key, \
     scope.type_coverage, scope.type_open_reason \
     FROM resolution_member_scope_properties AS scope \
     WHERE scope.scope_kind='type_body' AND scope.blob_id = ?1 AND scope.definition_semantic_key IN (SELECT value FROM json_each(?2))";

pub(crate) const MEMBER_SCOPES_BY_HEAD_SQL: &str = "SELECT scope.definition_semantic_key, scope.scope_head_node_key, \
     scope.type_coverage, scope.type_open_reason \
     FROM resolution_member_scope_properties AS scope \
     WHERE scope.scope_kind='type_body' AND scope.blob_id = ?1 AND scope.scope_head_node_key IN (SELECT value FROM json_each(?2))";

/// Companion declarations are persisted by source-site identity. Join both
/// sites through the semantic-site index so callers can continue with the
/// companion's ordinary member-scope and ownership reads.
pub(crate) const COMPANION_RELATIONS_BY_ENCLOSING_TYPE_SQL: &str = "SELECT enclosing.semantic_key, companion.semantic_key \
     FROM resolution_semantic_sites AS enclosing \
     CROSS JOIN resolution_singleton_relations AS relation INDEXED BY resolution_singleton_relations_enclosing_type_site \
       ON relation.blob_id = enclosing.blob_id AND relation.enclosing_type_site = enclosing.source_site \
     CROSS JOIN resolution_semantic_sites AS companion \
       ON companion.blob_id = relation.blob_id AND companion.source_site = relation.declaration_site \
     WHERE enclosing.blob_id = ?1 AND enclosing.semantic_role = 'definition' \
       AND enclosing.semantic_key IN (SELECT value FROM json_each(?2)) \
       AND relation.kind = 'companion' AND companion.semantic_role = 'definition'";

pub(crate) const MEMBER_OWNERS_BY_DEFINITION_SQL: &str = "SELECT definition_semantic_key, owner_definition_semantic_key, \
     owner_scope_head_node_key, member_name, member_kind, member_access, qualifier_compatibility FROM resolution_member_owner_properties \
     WHERE blob_id = ?1 AND definition_semantic_key IN (SELECT value FROM json_each(?2))";

pub(crate) const MEMBER_OWNERS_BY_OWNER_SQL: &str = "SELECT definition_semantic_key, owner_definition_semantic_key, \
     owner_scope_head_node_key, member_name, member_kind, member_access, qualifier_compatibility FROM resolution_member_owner_properties \
     INDEXED BY resolution_member_owner_properties_owner \
     WHERE blob_id = ?1 \
       AND owner_definition_semantic_key IN (SELECT value FROM json_each(?2))";

pub(crate) const DEFERRED_MEMBER_OWNERS_BY_DEFINITION_SQL: &str = "SELECT definition, lookup, json(body) FROM resolution_deferred_member_owners \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY definition, seq";

pub(crate) const DEFERRED_MEMBER_OWNERS_BY_LOOKUP_SQL: &str = "SELECT definition, lookup, json(body) FROM resolution_deferred_member_owners \
     INDEXED BY resolution_deferred_member_owners_lookup \
     WHERE blob_id = ?1 AND lookup IN (SELECT value FROM json_each(?2))";

pub(crate) const CONSTRUCTION_REQUIREMENTS_BY_DEFINITION_SQL: &str = "SELECT definition, required_owner_definition, kind \
     FROM resolution_construction_requirements \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY definition, required_owner_definition, kind";

pub(crate) const SUPERTYPES_BY_DEFINITION_SQL: &str = "SELECT definition, reference, frontier, kind, parent_ordinal, (SELECT json_group_array(argument_slot) FROM (SELECT argument_slot FROM resolution_declared_type_arguments args WHERE args.blob_id=resolution_supertypes.blob_id AND args.owner_slot=resolution_supertypes.frontier ORDER BY ordinal)) FROM resolution_supertypes \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY definition, parent_ordinal, reference";

pub(crate) const SUPERTYPES_BY_REFERENCE_SQL: &str = "SELECT definition, reference, frontier, kind, parent_ordinal, (SELECT json_group_array(argument_slot) FROM (SELECT argument_slot FROM resolution_declared_type_arguments args WHERE args.blob_id=resolution_supertypes.blob_id AND args.owner_slot=resolution_supertypes.frontier ORDER BY ordinal)) FROM resolution_supertypes \
     INDEXED BY resolution_supertypes_reference \
     WHERE blob_id = ?1 AND reference IN (SELECT value FROM json_each(?2))";

pub(crate) const SUPERTYPES_BY_FRONTIER_SQL: &str = "SELECT definition, reference, frontier, kind, parent_ordinal, (SELECT json_group_array(argument_slot) FROM (SELECT argument_slot FROM resolution_declared_type_arguments args WHERE args.blob_id=resolution_supertypes.blob_id AND args.owner_slot=resolution_supertypes.frontier ORDER BY ordinal)) FROM resolution_supertypes \
     INDEXED BY resolution_supertypes_frontier \
     WHERE blob_id = ?1 AND frontier IN (SELECT value FROM json_each(?2))";

pub(crate) const DEFINITION_PROPERTY_GAPS_BY_REASON_SQL: &str = "SELECT definition, kind, frontier, reason, site
     FROM resolution_definition_property_gaps INDEXED BY resolution_definition_property_gaps_provenance
     WHERE blob_id=?1 AND reason IN (SELECT value FROM json_each(?2))";

pub(crate) const DEFINITION_PROPERTY_GAPS_BY_DEFINITION_SQL: &str = "SELECT definition, kind, frontier, reason, site \
     FROM resolution_definition_property_gaps \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2)) \
     ORDER BY definition, seq";

pub(crate) const CALL_OBLIGATIONS_BY_CALLEE_SQL: &str = "SELECT callee_reference, call, receiver_slot, result_slot, \
     explicit_type_argument_count, applicability_reason, json(argument_slots), \
     json(eligible_rules), json(completion), json(type_argument_slots) \
     FROM resolution_call_obligations \
     WHERE blob_id = ?1 AND callee_reference IN (SELECT value FROM json_each(?2))";

pub(crate) const CALL_OBLIGATIONS_BY_REASON_SQL: &str = "SELECT callee_reference, call, receiver_slot, result_slot, \
     explicit_type_argument_count, applicability_reason, json(argument_slots), \
     json(eligible_rules), json(completion), json(type_argument_slots) \
     FROM resolution_call_obligations \
     INDEXED BY resolution_call_obligations_reason \
     WHERE blob_id = ?1 AND applicability_reason IN (SELECT value FROM json_each(?2))";

pub(crate) const TYPE_TRANSFER_OWNER_BY_RULE_SQL: &str =
    "SELECT source_slot,target_slot FROM resolution_type_transfers WHERE blob_id=?1 AND rule=?2";
pub(crate) const CALL_OBLIGATION_OWNER_BY_CALL_SQL: &str =
    "SELECT callee_reference FROM resolution_call_obligations WHERE blob_id=?1 AND call=?2";
pub(crate) const PROPERTY_GAP_OWNER_BY_PROVENANCE_SQL: &str =
    "SELECT definition FROM resolution_definition_property_gaps
     WHERE blob_id=?1 AND reason=?2 AND site=?3 AND kind=?4";

pub(crate) const CALLABLE_PARAMETER_OWNER_BY_DEFINITION_SQL: &str = "SELECT signature_definition FROM resolution_callable_parameter_owners \
     WHERE blob_id=?1 AND parameter_definition=?2";

pub(crate) const CALLABLE_SIGNATURES_BY_DEFINITION_SQL: &str = "SELECT definition, json(body) FROM resolution_callable_signatures \
     WHERE blob_id = ?1 AND definition IN (SELECT value FROM json_each(?2))";

// ---------------------------------------------------------------------------
// What the writer carries from preparation into its transaction
// ---------------------------------------------------------------------------

/// One typed row's JSONB body, with every shared name still a slot.
pub(crate) type PreparedBody = Vec<PathBodyToken>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedTypeFrontierRow {
    pub(crate) slot: i64,
    pub(crate) role: i64,
    pub(crate) identity_reference: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedTypeTransferRow {
    pub(crate) source_slot: i64,
    pub(crate) rule: i64,
    pub(crate) target_slot: i64,
    pub(crate) kind: i64,
    pub(crate) change: LayerChange,
    pub(crate) value_transform: i64,
    pub(crate) completion: Option<PreparedBody>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedTypeComponentRow {
    pub(crate) container_slot: i64,
    pub(crate) constructor: i64,
    pub(crate) kind: i64,
    pub(crate) component_slot: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedBinaryOperationRow {
    pub(crate) output_slot: i64,
    pub(crate) left_slot: i64,
    pub(crate) right_slot: i64,
    pub(crate) operator: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedTypeProductionRow {
    pub(crate) output_slot: i64,
    pub(crate) element_slot: i64,
    pub(crate) constructor: i64,
    pub(crate) length_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedDeclaredTypeArgumentRow {
    pub(crate) owner_slot: i64,
    pub(crate) ordinal: i64,
    pub(crate) argument_slot: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedTypeArgumentRow {
    pub(crate) application_slot: i64,
    pub(crate) ordinal: i64,
    pub(crate) argument_slot: i64,
    pub(crate) layers: TypeLayers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedGenericTypeAliasParameterRow {
    pub(crate) alias_definition: i64,
    pub(crate) ordinal: i64,
    pub(crate) parameter_definition: i64,
    pub(crate) target_slot: i64,
    pub(crate) layers: TypeLayers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedGenericFormalRow {
    pub(crate) owner_definition: i64,
    pub(crate) ordinal: i64,
    pub(crate) parameter_definition: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedUnderlyingTypeRow {
    pub(crate) definition: i64,
    pub(crate) slot: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedIntrinsicSeedRow {
    pub(crate) slot: i64,
    pub(crate) kind: i64,
    pub(crate) spelling: String,
    pub(crate) possible_values: PreparedBody,
    pub(crate) completion: Option<PreparedBody>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedIntrinsicSeedIdentityRow {
    pub(crate) identity: u32,
    pub(crate) slot: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedBindingProjectionRow {
    pub(crate) reference: i64,
    pub(crate) output_slot: i64,
    pub(crate) kind: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedQualifiedRouteRow {
    pub(crate) reference: i64,
    pub(crate) precedence_ordinal: i64,
    pub(crate) qualifier_slot: i64,
    pub(crate) lookup: u32,
    pub(crate) source_lookup: u32,
    pub(crate) namespace: i64,
    pub(crate) projection_output_slot: i64,
    pub(crate) projection_kind: i64,
    pub(crate) coarse_gap_reason: i64,
    pub(crate) open_member_surface: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedDeclarationTypeRow {
    pub(crate) definition: i64,
    pub(crate) role: i64,
    pub(crate) slot: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedDeferredMemberOwnerRow {
    pub(crate) definition: i64,
    pub(crate) seq: i64,
    pub(crate) lookup: u32,
    pub(crate) body: PreparedBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedConstructionRequirementRow {
    pub(crate) definition: i64,
    pub(crate) required_owner_definition: i64,
    pub(crate) kind: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedSupertypeRow {
    pub(crate) definition: i64,
    pub(crate) reference: i64,
    pub(crate) frontier: i64,
    pub(crate) kind: i64,
    pub(crate) parent_ordinal: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedDefinitionPropertyGapRow {
    pub(crate) definition: i64,
    pub(crate) seq: i64,
    pub(crate) kind: i64,
    pub(crate) frontier: i64,
    pub(crate) reason: i64,
    pub(crate) site: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedCallObligationRow {
    pub(crate) callee_reference: i64,
    pub(crate) call: i64,
    pub(crate) receiver_slot: Option<i64>,
    pub(crate) result_slot: i64,
    pub(crate) explicit_type_argument_count: i64,
    pub(crate) applicability_reason: i64,
    pub(crate) argument_slots: PreparedBody,
    pub(crate) type_argument_slots: PreparedBody,
    pub(crate) eligible_rules: PreparedBody,
    pub(crate) completion: Option<PreparedBody>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedCallableSignatureRow {
    pub(crate) definition: i64,
    pub(crate) body: PreparedBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedCallableParameterOwnerRow {
    pub(crate) parameter_definition: i64,
    pub(crate) signature_definition: i64,
}

/// One blob's typed-fact rows and the shared names they name, in first-use
/// order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PreparedTypedRows {
    pub(crate) shared: Vec<[u8; 32]>,
    pub(crate) type_frontiers: Vec<PreparedTypeFrontierRow>,
    pub(crate) type_transfers: Vec<PreparedTypeTransferRow>,
    pub(crate) type_components: Vec<PreparedTypeComponentRow>,
    pub(crate) type_productions: Vec<PreparedTypeProductionRow>,
    pub(crate) binary_operations: Vec<PreparedBinaryOperationRow>,
    pub(crate) declared_type_arguments: Vec<PreparedDeclaredTypeArgumentRow>,
    pub(crate) type_arguments: Vec<PreparedTypeArgumentRow>,
    pub(crate) underlying_types: Vec<PreparedUnderlyingTypeRow>,
    pub(crate) generic_type_alias_parameters: Vec<PreparedGenericTypeAliasParameterRow>,
    pub(crate) generic_formals: Vec<PreparedGenericFormalRow>,
    pub(crate) generic_formal_defaults: Vec<PreparedGenericFormalDefaultRow>,
    pub(crate) intrinsic_seeds: Vec<PreparedIntrinsicSeedRow>,
    pub(crate) intrinsic_seed_identities: Vec<PreparedIntrinsicSeedIdentityRow>,
    pub(crate) binding_projections: Vec<PreparedBindingProjectionRow>,
    pub(crate) qualified_routes: Vec<PreparedQualifiedRouteRow>,
    pub(crate) declaration_types: Vec<PreparedDeclarationTypeRow>,
    pub(crate) deferred_member_owners: Vec<PreparedDeferredMemberOwnerRow>,
    pub(crate) construction_requirements: Vec<PreparedConstructionRequirementRow>,
    pub(crate) supertypes: Vec<PreparedSupertypeRow>,
    pub(crate) definition_property_gaps: Vec<PreparedDefinitionPropertyGapRow>,
    pub(crate) call_obligations: Vec<PreparedCallObligationRow>,
    pub(crate) callable_signatures: Vec<PreparedCallableSignatureRow>,
    pub(crate) callable_parameter_owners: Vec<PreparedCallableParameterOwnerRow>,
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// One column that always holds a blob-local semantic.
///
/// The assertion is the draft's section 1 invariant made a runtime fact: if a
/// column the reader decodes as local ever held a shared name, the reader
/// would silently answer with the wrong identity, so the writer refuses it at
/// the construction point instead.
fn local(
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    semantic: SemanticId,
    column: &str,
) -> i64 {
    let identity = identities
        .semantic_identity(semantic)
        .unwrap_or_else(|| panic!("an emitted {column} is in its blob's catalog: {semantic}"));
    assert!(
        identity.shared_name().is_none(),
        "a typed {column} column holds a blob-local semantic, not a shared name: {semantic}"
    );
    keys.semantic(semantic)
}

// The selected typed columns reference the persisted semantic catalog, which
// deliberately excludes gap-reason identities used by other local() callers.
fn local_catalog(
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    semantic: SemanticId,
    column: &str,
) -> i64 {
    let key = local(keys, identities, semantic, column);
    assert!(
        identities
            .semantic_identity(semantic)
            .expect("local checked identity")
            .has_catalog_row(),
        "typed {column} must reference a persisted semantic catalog row: {semantic}"
    );
    key
}

/// One column that always holds a shared name, as a slot the writer interns.
fn shared(
    names: &mut SharedNames,
    identities: &ResolutionIdentityCatalog,
    semantic: SemanticId,
    column: &str,
) -> u32 {
    let identity = identities
        .semantic_identity(semantic)
        .unwrap_or_else(|| panic!("an emitted {column} is in its blob's catalog: {semantic}"));
    let name = identity.shared_name().unwrap_or_else(|| {
        panic!("a typed {column} column holds a shared name, not a blob-local semantic: {semantic}")
    });
    names.slot(identities.shared_name_digest(name))
}

/// One symbol inside a typed body: `>= 0` a blob-local key, `< 0` minus the
/// interned id of a shared name.
use super::signed_semantic as signed;

/// `None` when the row is complete; otherwise its reasons as one JSONB array.
///
/// A reason's semantic travels signed, so the decode needs no identity
/// catalog. A path body writes the same reasons with a bare local key because
/// its decoder already holds the catalog for its symbols; nothing here does.
fn completion_body(
    names: &mut SharedNames,
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    completion: &ResolutionCompletion,
) -> Option<PreparedBody> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return None;
    };
    let mut out = Vec::new();
    out.push(PathBodyToken::Open);
    for reason in reasons.iter() {
        out.push(PathBodyToken::Open);
        out.push(PathBodyToken::Int(code(
            ALL_RESOLUTION_COMPLETION_REASON_KINDS,
            reason.kind(),
        )));
        match reason {
            ResolutionIncompleteReason::CyclicExpansion(path) => {
                out.push(PathBodyToken::Int(keys.path(*path)));
            }
            ResolutionIncompleteReason::InconsistentPrecedence(semantic)
            | ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                out.push(signed(names, keys, identities, *semantic));
            }
            ResolutionIncompleteReason::OpenBoundary {
                semantic, status, ..
            } => {
                out.push(signed(names, keys, identities, *semantic));
                out.push(PathBodyToken::Int(code(ALL_BOUNDARY_STATUSES, *status)));
            }
            other => panic!("a lowered typed completion cannot carry {other:?}"),
        }
        out.push(PathBodyToken::Close);
    }
    out.push(PathBodyToken::Close);
    Some(out)
}

/// `[[category, identity, indirection, reference_indirection, addressable, mutable_references?], ...]`:
/// category 0 a type object, 1 a runtime value; `addressable` is 0 or 1 and is
/// 0 for a type object, which has none.
fn slot_values_body(
    names: &mut SharedNames,
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    values: &[ResolutionSlotValue],
) -> PreparedBody {
    let mut out = vec![PathBodyToken::Open];
    for value in values {
        out.push(PathBodyToken::Open);
        out.push(PathBodyToken::Int(i64::from(value.addressable().is_some())));
        out.push(signed(names, keys, identities, value.ty().identity()));
        out.extend(encode_slot_layers(*value).map(PathBodyToken::Int));
        out.push(PathBodyToken::Close);
    }
    out.push(PathBodyToken::Close);
    out
}

/// Every typed fact of one blob, encoded.
pub(super) fn prepare_typed_rows(
    keys: &ResolutionLocalKeys,
    identities: &ResolutionIdentityCatalog,
    typed: &LoweredTypedFragment,
) -> PreparedTypedRows {
    let mut names = SharedNames::default();
    let mut rows = PreparedTypedRows::default();

    for frontier in typed.frontiers() {
        rows.type_frontiers.push(PreparedTypeFrontierRow {
            slot: local(keys, identities, frontier.slot(), "type frontier slot"),
            role: code(ALL_RESOLUTION_TYPE_SLOT_ROLES, frontier.role()),
            identity_reference: frontier.type_identity_reference().map(|(reference, node)| {
                let key = local(
                    keys,
                    identities,
                    reference,
                    "type identity observation reference",
                );
                // Site `n`, its semantic and its node carry one number
                // (`local_identity.rs`, `finish`), so the observing node is the
                // reference's own key and the row does not store it twice.
                assert_eq!(
                    super::resolution_rows::node_key(keys, node),
                    key,
                    "a type identity observation's node is its reference's site number"
                );
                key
            }),
        });
    }

    for transfer in typed.transfers() {
        let rule: &TypeTransferRule = transfer.rule();
        rows.type_transfers.push(PreparedTypeTransferRow {
            source_slot: local(
                keys,
                identities,
                transfer.source_slot(),
                "type transfer source slot",
            ),
            rule: local(keys, identities, rule.semantic(), "type transfer rule"),
            target_slot: local(
                keys,
                identities,
                rule.target_slot(),
                "type transfer target slot",
            ),
            kind: code(ALL_RESOLUTION_TYPE_TRANSFER_KINDS, transfer.kind()),
            change: rule.change(),
            value_transform: value_transform_code(rule.value_transform()),
            completion: completion_body(&mut names, keys, identities, rule.completion()),
        });
    }

    for operation in typed.binary_operations() {
        rows.binary_operations.push(PreparedBinaryOperationRow {
            output_slot: local_catalog(keys, identities, operation.output, "binary output"),
            left_slot: local_catalog(keys, identities, operation.left, "binary left operand"),
            right_slot: local_catalog(keys, identities, operation.right, "binary right operand"),
            operator: code(
                brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_BINARY_OPERATORS,
                operation.operator,
            ),
        });
    }
    for production in typed.type_productions() {
        rows.type_productions.push(PreparedTypeProductionRow {
            output_slot: local_catalog(
                keys,
                identities,
                production.output,
                "type production output",
            ),
            element_slot: local_catalog(
                keys,
                identities,
                production.element,
                "type production element",
            ),
            constructor: code(
                ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS,
                production.constructor,
            ),
            length_token: production.length.clone(),
        });
    }
    for component in typed.type_components() {
        rows.type_components.push(PreparedTypeComponentRow {
            container_slot: local_catalog(
                keys,
                identities,
                component.container(),
                "type component container",
            ),
            constructor: code(
                ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS,
                component.constructor(),
            ),
            kind: code(ALL_RESOLUTION_TYPE_COMPONENT_KINDS, component.kind()),
            component_slot: local_catalog(
                keys,
                identities,
                component.component(),
                "type component slot",
            ),
        });
    }

    for argument in typed.declared_type_arguments() {
        rows.declared_type_arguments
            .push(PreparedDeclaredTypeArgumentRow {
                owner_slot: local_catalog(
                    keys,
                    identities,
                    argument.owner(),
                    "declared type argument owner slot",
                ),
                ordinal: i64::from(argument.position()),
                argument_slot: local_catalog(
                    keys,
                    identities,
                    argument.argument(),
                    "declared type argument slot",
                ),
            });
    }

    for argument in typed.type_arguments() {
        rows.type_arguments.push(PreparedTypeArgumentRow {
            application_slot: local_catalog(
                keys,
                identities,
                argument.application(),
                "generic application slot",
            ),
            ordinal: i64::from(argument.ordinal()),
            argument_slot: local_catalog(
                keys,
                identities,
                argument.argument(),
                "generic type argument slot",
            ),
            layers: argument.layers(),
        });
    }

    for underlying in typed.underlying_types() {
        rows.underlying_types.push(PreparedUnderlyingTypeRow {
            definition: local_catalog(
                keys,
                identities,
                underlying.definition(),
                "underlying type definition",
            ),
            slot: local_catalog(keys, identities, underlying.slot(), "underlying type slot"),
        });
    }

    for parameter in typed.generic_type_alias_parameters() {
        rows.generic_type_alias_parameters
            .push(PreparedGenericTypeAliasParameterRow {
                alias_definition: local_catalog(
                    keys,
                    identities,
                    parameter.alias(),
                    "generic type alias definition",
                ),
                ordinal: i64::from(parameter.ordinal()),
                parameter_definition: local_catalog(
                    keys,
                    identities,
                    parameter.parameter(),
                    "generic type alias parameter definition",
                ),
                target_slot: local_catalog(
                    keys,
                    identities,
                    parameter.target(),
                    "generic type alias target slot",
                ),
                layers: parameter.layers(),
            });
    }

    for formal in typed.generic_formal_defaults() {
        rows.generic_formal_defaults
            .push(PreparedGenericFormalDefaultRow {
                owner_definition: local_catalog(
                    keys,
                    identities,
                    formal.owner(),
                    "generic formal owner definition",
                ),
                ordinal: i64::from(formal.ordinal()),
                default_slot: local_catalog(
                    keys,
                    identities,
                    formal.default(),
                    "generic formal parameter definition",
                ),
            });
    }

    for formal in typed.generic_formals() {
        rows.generic_formals.push(PreparedGenericFormalRow {
            owner_definition: local_catalog(
                keys,
                identities,
                formal.owner(),
                "generic formal owner definition",
            ),
            ordinal: i64::from(formal.ordinal()),
            parameter_definition: local_catalog(
                keys,
                identities,
                formal.parameter(),
                "generic formal parameter definition",
            ),
        });
    }

    for seed in typed.intrinsic_seeds() {
        assert_ne!(
            seed.kind(),
            brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind::ExternalOwner
        );
        let state: &TypedFrontierState = seed.frontier();
        let slot = local(keys, identities, state.slot(), "intrinsic seed slot");
        if seed.kind()
            != brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind::Structural
        {
            for value in state.possible_values() {
                rows.intrinsic_seed_identities
                    .push(PreparedIntrinsicSeedIdentityRow {
                        identity: shared(
                            &mut names,
                            identities,
                            value.ty().identity(),
                            "intrinsic seed type identity",
                        ),
                        slot,
                    });
            }
        }
        rows.intrinsic_seeds.push(PreparedIntrinsicSeedRow {
            slot,
            kind: code(ALL_INTRINSIC_TYPE_KINDS, seed.kind()),
            spelling: seed.spelling().to_owned(),
            possible_values: slot_values_body(
                &mut names,
                keys,
                identities,
                state.possible_values(),
            ),
            completion: completion_body(&mut names, keys, identities, state.completion()),
        });
    }
    rows.intrinsic_seed_identities
        .sort_unstable_by_key(|row| (row.identity, row.slot));
    rows.intrinsic_seed_identities.dedup();

    for projection in typed.projections() {
        rows.binding_projections.push(PreparedBindingProjectionRow {
            reference: local(
                keys,
                identities,
                projection.reference(),
                "binding projection reference",
            ),
            output_slot: local(
                keys,
                identities,
                projection.output_slot(),
                "binding projection output slot",
            ),
            kind: code(ALL_BINDING_PROJECTION_KINDS, projection.kind()),
        });
    }

    for route in typed.qualified_routes() {
        rows.qualified_routes.push(PreparedQualifiedRouteRow {
            reference: local(
                keys,
                identities,
                route.reference(),
                "qualified route reference",
            ),
            precedence_ordinal: i64::from(route.precedence_ordinal()),
            qualifier_slot: local(
                keys,
                identities,
                route.qualifier_slot(),
                "qualified route qualifier slot",
            ),
            lookup: shared(
                &mut names,
                identities,
                route.lookup(),
                "qualified route lookup",
            ),
            source_lookup: shared(
                &mut names,
                identities,
                route.source_lookup(),
                "qualified route source lookup",
            ),
            namespace: namespace_code(route.namespace()),
            projection_output_slot: local(
                keys,
                identities,
                route.projection_output_slot(),
                "qualified route projection output slot",
            ),
            projection_kind: code(ALL_BINDING_PROJECTION_KINDS, route.projection_kind()),
            coarse_gap_reason: local(
                keys,
                identities,
                route.coarse_gap_reason(),
                "qualified route coarse gap reason",
            ),
            open_member_surface: i64::from(route.open_member_surface()),
        });
    }

    for property in typed.declaration_types() {
        rows.declaration_types.push(PreparedDeclarationTypeRow {
            definition: local(
                keys,
                identities,
                property.definition(),
                "declaration type definition",
            ),
            role: code(ALL_DECLARATION_TYPE_ROLES, property.role()),
            slot: local(keys, identities, property.slot(), "declaration type slot"),
        });
    }

    let mut deferred_sequence = HashMap::default();
    for property in typed.deferred_member_owners() {
        let definition = local(
            keys,
            identities,
            property.definition,
            "deferred member owner definition",
        );
        let seq = next_sequence(&mut deferred_sequence, definition);
        let mut body = vec![PathBodyToken::Open];
        body.push(PathBodyToken::Int(local(
            keys,
            identities,
            property.owner_frontier,
            "deferred member owner frontier",
        )));
        body.push(match property.hierarchy_frontier() {
            None => PathBodyToken::Null,
            Some(frontier) => PathBodyToken::Int(local(
                keys,
                identities,
                frontier,
                "deferred member hierarchy frontier",
            )),
        });
        body.push(PathBodyToken::Int(code(
            ALL_RESOLUTION_MEMBER_KINDS,
            property.kind,
        )));
        body.push(PathBodyToken::Int(code(
            ALL_RESOLUTION_MEMBER_ACCESSES,
            property.access,
        )));
        body.push(PathBodyToken::Int(code(
            ALL_RESOLUTION_MEMBER_QUALIFIER_COMPATIBILITIES,
            property.qualifier_compatibility,
        )));
        body.push(PathBodyToken::Close);
        rows.deferred_member_owners
            .push(PreparedDeferredMemberOwnerRow {
                definition,
                seq,
                lookup: shared(
                    &mut names,
                    identities,
                    property.lookup,
                    "deferred member owner lookup",
                ),
                body,
            });
    }

    for property in typed.construction_requirements() {
        rows.construction_requirements
            .push(PreparedConstructionRequirementRow {
                definition: local(
                    keys,
                    identities,
                    property.definition(),
                    "construction requirement definition",
                ),
                required_owner_definition: local(
                    keys,
                    identities,
                    property.required_owner_definition(),
                    "construction requirement owner",
                ),
                kind: code(
                    ALL_RESOLUTION_CONSTRUCTION_REQUIREMENT_KINDS,
                    property.kind(),
                ),
            });
    }

    for property in typed.supertypes() {
        rows.supertypes.push(PreparedSupertypeRow {
            definition: local(
                keys,
                identities,
                property.definition(),
                "supertype definition",
            ),
            reference: local(
                keys,
                identities,
                property.reference(),
                "supertype reference",
            ),
            frontier: local(keys, identities, property.frontier(), "supertype frontier"),
            kind: code(ALL_RESOLUTION_SUPERTYPE_KINDS, property.kind()),
            parent_ordinal: i64::from(property.parent_ordinal()),
        });
    }

    let mut gap_sequence = HashMap::default();
    for gap in typed.property_gaps() {
        let definition = local(
            keys,
            identities,
            gap.definition(),
            "property gap definition",
        );
        rows.definition_property_gaps
            .push(PreparedDefinitionPropertyGapRow {
                definition,
                seq: next_sequence(&mut gap_sequence, definition),
                kind: code(ALL_RESOLUTION_GAP_KINDS, gap.kind()),
                frontier: local(keys, identities, gap.frontier(), "property gap frontier"),
                reason: local(
                    keys,
                    identities,
                    gap.reason_semantic(),
                    "property gap reason",
                ),
                site: site_index(gap.source_site()),
            });
    }

    for obligation in typed.call_obligations() {
        let mut argument_slots = vec![PathBodyToken::Open];
        argument_slots.push(PathBodyToken::Open);
        for argument in obligation.arguments() {
            argument_slots.push(PathBodyToken::Open);
            argument_slots.push(PathBodyToken::Int(i64::from(argument.list_ordinal())));
            argument_slots.push(PathBodyToken::Int(i64::from(argument.ordinal())));
            argument_slots.push(PathBodyToken::Int(local(
                keys,
                identities,
                argument.slot(),
                "call obligation argument slot",
            )));
            argument_slots.push(match argument.label() {
                Some(label) => PathBodyToken::Text(label.into()),
                None => PathBodyToken::Null,
            });
            argument_slots.push(PathBodyToken::Close);
        }
        argument_slots.push(PathBodyToken::Close);
        argument_slots.push(PathBodyToken::Open);
        for list in obligation.argument_lists() {
            argument_slots.push(PathBodyToken::Int(i64::from(*list)));
        }
        argument_slots.push(PathBodyToken::Close);
        argument_slots.push(PathBodyToken::Close);
        let mut type_argument_slots = vec![PathBodyToken::Open];
        for slots in [
            obligation.type_argument_slots(),
            obligation.owner_type_argument_slots(),
        ] {
            type_argument_slots.push(PathBodyToken::Open);
            for slot in slots {
                type_argument_slots.push(PathBodyToken::Int(local(
                    keys,
                    identities,
                    *slot,
                    "call obligation type argument slot",
                )));
            }
            type_argument_slots.push(PathBodyToken::Close);
        }
        for slot in [
            obligation.expected_result_slot(),
            obligation.owner_type_segment(),
        ] {
            type_argument_slots.push(match slot {
                Some(slot) => PathBodyToken::Int(local(
                    keys,
                    identities,
                    slot,
                    "call obligation expected result or type segment slot",
                )),
                None => PathBodyToken::Null,
            });
        }
        type_argument_slots.push(PathBodyToken::Open);
        for slot in obligation.extra_result_slots() {
            type_argument_slots.push(PathBodyToken::Int(local(
                keys,
                identities,
                *slot,
                "call obligation extra result slot",
            )));
        }
        type_argument_slots.push(PathBodyToken::Close);
        type_argument_slots.push(PathBodyToken::Close);
        let mut eligible_rules = vec![PathBodyToken::Open];
        for rule in obligation.eligible_rules() {
            eligible_rules.push(PathBodyToken::Int(code(
                ALL_RESOLUTION_ENGINE_RULE_KINDS,
                *rule,
            )));
        }
        eligible_rules.push(PathBodyToken::Close);
        rows.call_obligations.push(PreparedCallObligationRow {
            callee_reference: local(
                keys,
                identities,
                obligation.callee_reference(),
                "call obligation callee reference",
            ),
            call: local(keys, identities, obligation.call(), "call obligation call"),
            receiver_slot: obligation
                .receiver_slot()
                .map(|slot| local(keys, identities, slot, "call obligation receiver slot")),
            result_slot: local(
                keys,
                identities,
                obligation.result_slot(),
                "call obligation result slot",
            ),
            explicit_type_argument_count: i64::from(obligation.explicit_type_argument_count()),
            applicability_reason: local(
                keys,
                identities,
                obligation.applicability_reason(),
                "call obligation applicability reason",
            ),
            argument_slots,
            type_argument_slots,
            eligible_rules,
            completion: completion_body(&mut names, keys, identities, obligation.completion()),
        });
    }

    for signature in typed.callable_signatures() {
        let signature_definition = local(
            keys,
            identities,
            signature.definition(),
            "callable signature definition",
        );
        let mut body = vec![PathBodyToken::Open];
        body.push(PathBodyToken::Int(i64::from(
            signature.type_parameter_count(),
        )));
        body.push(PathBodyToken::Open);
        for parameter in signature.parameters() {
            let parameter_definition = local(
                keys,
                identities,
                parameter.definition(),
                "callable parameter definition",
            );
            rows.callable_parameter_owners
                .push(PreparedCallableParameterOwnerRow {
                    parameter_definition,
                    signature_definition,
                });
            body.push(PathBodyToken::Open);
            body.push(PathBodyToken::Int(parameter_definition));
            body.push(PathBodyToken::Int(local(
                keys,
                identities,
                parameter.slot(),
                "callable parameter slot",
            )));
            body.push(PathBodyToken::Int(i64::from(parameter.repeated())));
            body.push(PathBodyToken::Close);
        }
        body.push(PathBodyToken::Close);
        match completion_body(&mut names, keys, identities, signature.completion()) {
            None => body.push(PathBodyToken::Null),
            Some(reasons) => body.extend(reasons),
        }
        body.push(PathBodyToken::Open);
        for binding in signature.result_bindings() {
            body.push(PathBodyToken::Open);
            body.extend(encode_binding(*binding).map(PathBodyToken::Int));
            body.push(PathBodyToken::Close);
        }
        body.push(PathBodyToken::Close);
        body.push(match signature.receiver() {
            Some(form) => PathBodyToken::Int(code(ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS, form)),
            None => PathBodyToken::Null,
        });
        for parameter in [
            signature.result_type_parameter(),
            signature.result_owner_type_parameter(),
        ] {
            match parameter {
                Some(parameter) => {
                    body.push(PathBodyToken::Open);
                    body.extend(encode_binding(parameter).map(PathBodyToken::Int));
                    body.push(PathBodyToken::Close);
                }
                None => body.push(PathBodyToken::Null),
            }
        }
        body.push(PathBodyToken::Open);
        for result in signature.result_types() {
            body.push(PathBodyToken::Open);
            body.push(PathBodyToken::Int(i64::from(result.ordinal())));
            body.push(PathBodyToken::Int(local(
                keys,
                identities,
                result.slot(),
                "callable result type slot",
            )));
            body.push(PathBodyToken::Close);
        }
        body.push(PathBodyToken::Close);
        body.push(PathBodyToken::Open);
        for list in signature.parameter_lists() {
            body.push(PathBodyToken::Int(i64::from(*list)));
        }
        body.push(PathBodyToken::Close);
        body.push(PathBodyToken::Open);
        for list in signature.contextual_parameter_lists() {
            body.push(PathBodyToken::Int(i64::from(*list)));
        }
        body.push(PathBodyToken::Close);
        body.push(PathBodyToken::Open);
        for applicability in signature.parameter_applicability() {
            body.push(PathBodyToken::Open);
            body.push(PathBodyToken::Int(i64::from(applicability.ordinal())));
            body.push(PathBodyToken::Int(i64::from(applicability.list_ordinal())));
            body.push(match applicability.label() {
                Some(label) => PathBodyToken::Text(label.into()),
                None => PathBodyToken::Null,
            });
            body.push(PathBodyToken::Int(i64::from(applicability.has_default())));
            body.push(PathBodyToken::Int(i64::from(
                applicability.semantics_known(),
            )));
            body.push(PathBodyToken::Close);
        }
        body.push(PathBodyToken::Close);
        body.push(match signature.extension_receiver() {
            Some(slot) => PathBodyToken::Int(local(
                keys,
                identities,
                slot,
                "callable extension receiver type slot",
            )),
            None => PathBodyToken::Null,
        });
        body.push(PathBodyToken::Close);
        rows.callable_signatures.push(PreparedCallableSignatureRow {
            definition: signature_definition,
            body,
        });
    }

    rows.shared = names.into_digests();
    rows
}

/// The next ordinal of one parent key, so that a child family keyed
/// `(parent, seq)` keeps the lowering's order without a second sort.
fn next_sequence(counters: &mut HashMap<i64, i64>, parent: i64) -> i64 {
    let next = counters.entry(parent).or_insert(0);
    let sequence = *next;
    *next += 1;
    sequence
}

fn site_index(site: ResolutionSiteId) -> i64 {
    i64::try_from(site.index()).expect("a site ordinal fits SQLite INTEGER")
}

pub(crate) fn value_transform_code(transform: TypeTransferValueTransform) -> i64 {
    match transform {
        TypeTransferValueTransform::Preserve => 0,
        TypeTransferValueTransform::ToRuntime { addressable: false } => 1,
        TypeTransferValueTransform::ToRuntime { addressable: true } => 2,
        TypeTransferValueTransform::ToNoValue => 3,
        TypeTransferValueTransform::TypeObjectOnly => 4,
        TypeTransferValueTransform::AddressableRuntimeOnly => 5,
        TypeTransferValueTransform::AddressableOperandOnly => 6,
        TypeTransferValueTransform::RuntimeOnly => 7,
        TypeTransferValueTransform::StaticTypeObject => 8,
    }
}

pub(crate) fn value_transform_from_code(
    value: i64,
) -> super::super::Result<TypeTransferValueTransform> {
    Ok(match value {
        0 => TypeTransferValueTransform::Preserve,
        1 => TypeTransferValueTransform::ToRuntime { addressable: false },
        2 => TypeTransferValueTransform::ToRuntime { addressable: true },
        3 => TypeTransferValueTransform::ToNoValue,
        4 => TypeTransferValueTransform::TypeObjectOnly,
        5 => TypeTransferValueTransform::AddressableRuntimeOnly,
        6 => TypeTransferValueTransform::AddressableOperandOnly,
        7 => TypeTransferValueTransform::RuntimeOnly,
        8 => TypeTransferValueTransform::StaticTypeObject,
        other => {
            return Err(StoreError::corrupt(format!(
                "stored type transfer value transform code {other} is outside its vocabulary"
            )));
        }
    })
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// What a typed row's integers mean in one mounted blob.
///
/// It is two numbers, not a page: the mount ordinal that every local key is
/// spliced with, and the fragment each decoded row is owned by. A typed read
/// therefore opens no interior.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct TypedRowContext<'names> {
    pub(crate) fragment: BindingFragmentId,
    pub(crate) ordinal: u32,
    pub(crate) language: Language,
    pub(crate) names: &'names dyn SharedNameInterner,
}

impl TypedRowContext<'_> {
    pub(crate) fn semantic(self, key: i64) -> SemanticId {
        SemanticId::local(
            self.ordinal,
            u32::try_from(key).expect("a stored typed local key is nonnegative and fits u32"),
        )
    }

    /// One signed symbol out of a typed body.
    fn signed_semantic(self, value: i64) -> SemanticId {
        if value < 0 {
            return SemanticId::shared_name(
                self.names.from_persisted(SharedNameId::interned(-value)),
            );
        }
        self.semantic(value)
    }

    pub(crate) fn node(self, key: i64) -> crate::analyzer::resolution::BindingNodeId {
        super::stored_local_node(self.ordinal, key)
    }
}

/// The substantial typed body structure is shared; integer identity and
/// completion authority remain explicit at each durable/stage boundary.
pub(crate) trait TypedBodyDecoder: Copy {
    fn semantic(self, cell: i64) -> SemanticId;
    fn checked_semantic(self, cell: i64) -> super::super::Result<SemanticId>;
    fn checked_signed_semantic(self, cell: i64) -> super::super::Result<SemanticId>;
    fn completion(self, body: Option<&str>) -> super::super::Result<ResolutionCompletion>;
}

impl TypedBodyDecoder for TypedRowContext<'_> {
    fn semantic(self, cell: i64) -> SemanticId {
        self.semantic(cell)
    }
    fn checked_semantic(self, cell: i64) -> super::super::Result<SemanticId> {
        let key = u32::try_from(cell)
            .map_err(|_| StoreError::corrupt(format!("invalid typed semantic: {cell}")))?;
        Ok(SemanticId::local(self.ordinal, key))
    }
    fn checked_signed_semantic(self, cell: i64) -> super::super::Result<SemanticId> {
        if cell >= 0 {
            return self.checked_semantic(cell);
        }
        let id = cell
            .checked_neg()
            .filter(|id| *id < i64::from(SharedNameId::PER_REQUEST_BASE))
            .ok_or_else(|| StoreError::corrupt(format!("invalid typed shared semantic: {cell}")))?;
        Ok(SemanticId::shared_name(
            self.names.from_persisted(SharedNameId::interned(id)),
        ))
    }
    fn completion(self, body: Option<&str>) -> super::super::Result<ResolutionCompletion> {
        decode_completion(self, body)
    }
}

type Element = serde_json::Value;

fn array<'a>(value: &'a Element, what: &str) -> super::super::Result<&'a [Element]> {
    super::require_array(value, |value| {
        format!("stored {what} is not an array: {value}")
    })
}
fn arity<'a>(value: &'a Element, what: &str, n: usize) -> super::super::Result<&'a [Element]> {
    let cells = array(value, what)?;
    if cells.len() != n {
        return Err(StoreError::corrupt(format!(
            "stored {what} has invalid arity: {}",
            cells.len()
        )));
    }
    Ok(cells)
}
fn number(value: &Element, what: &str) -> super::super::Result<i64> {
    super::stored_integer(value, what)
}
fn unsigned(value: &Element, what: &str) -> super::super::Result<u32> {
    let n = number(value, what)?;
    u32::try_from(n).map_err(|_| StoreError::corrupt(format!("stored {what} is outside u32: {n}")))
}
fn boolean(value: &Element, what: &str) -> super::super::Result<bool> {
    match value {
        Element::Bool(value) => Ok(*value),
        _ => match value.as_i64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(StoreError::corrupt(format!(
                "stored {what} is not a boolean: {value}"
            ))),
        },
    }
}
pub(crate) fn parse_body(body: &str) -> super::super::Result<Element> {
    serde_json::from_str(body)
        .map_err(|error| StoreError::corrupt(format!("invalid stored typed JSON: {error}")))
}
pub(crate) fn decode_completion(
    context: TypedRowContext,
    body: Option<&str>,
) -> super::super::Result<ResolutionCompletion> {
    let Some(body) = body else {
        return Ok(ResolutionCompletion::Complete);
    };
    let parsed = parse_body(body)?;
    let mut reasons = Vec::new();
    for reason in array(&parsed, "completion")? {
        use brokk_bifrost_core::analyzer::structural::resolution::ResolutionCompletionReasonKind as Kind;
        let cells = array(reason, "completion reason")?;
        let tag = cells
            .first()
            .ok_or_else(|| StoreError::corrupt("missing completion tag"))?;
        let kind = from_code(
            ALL_RESOLUTION_COMPLETION_REASON_KINDS,
            number(tag, "completion tag")?,
            "completion reason kind",
        )?;
        let n = if matches!(kind, Kind::OpenBoundary) {
            3
        } else {
            2
        };
        if cells.len() != n {
            return Err(StoreError::corrupt("invalid completion reason arity"));
        }
        let value = number(&cells[1], "completion payload")?;
        reasons.push(match kind {
            Kind::CyclicExpansion => {
                ResolutionIncompleteReason::CyclicExpansion(PartialPathId::local(
                    context.ordinal,
                    u32::try_from(value)
                        .map_err(|_| StoreError::corrupt("invalid completion path"))?,
                ))
            }
            Kind::InconsistentPrecedence => ResolutionIncompleteReason::InconsistentPrecedence(
                context.checked_signed_semantic(value)?,
            ),
            Kind::UnsupportedSemantic => ResolutionIncompleteReason::UnsupportedSemantic(
                context.checked_signed_semantic(value)?,
            ),
            Kind::OpenBoundary => ResolutionIncompleteReason::OpenBoundary {
                semantic: context.checked_signed_semantic(value)?,
                status: from_code(
                    ALL_BOUNDARY_STATUSES,
                    number(&cells[2], "boundary status")?,
                    "boundary status",
                )?,
                provenance: None,
            },
        });
    }
    Ok(ResolutionCompletion::incomplete(reasons))
}

fn optional_label(value: &Element, what: &str) -> super::super::Result<Option<Box<str>>> {
    if value.is_null() {
        Ok(None)
    } else {
        Ok(Some(
            value
                .as_str()
                .ok_or_else(|| StoreError::corrupt(format!("stored {what} is not text: {value}")))?
                .into(),
        ))
    }
}

pub(crate) fn decode_type_frontier(
    context: TypedRowContext,
    slot: i64,
    role: i64,
    identity_reference: Option<i64>,
) -> super::super::Result<LoweredTypedFrontier> {
    let frontier = LoweredTypedFrontier::new(
        context.semantic(slot),
        from_code(ALL_RESOLUTION_TYPE_SLOT_ROLES, role, "type slot role")?,
    );
    Ok(match identity_reference {
        None => frontier,
        Some(reference) => frontier
            .with_type_identity_reference(context.semantic(reference), context.node(reference)),
    })
}

pub(crate) fn encode_change(change: LayerChange) -> (i64, i64, Option<i64>) {
    assert_eq!(
        change.stripped().references(),
        0,
        "stored transfers never strip references"
    );
    let (_, references, mutable) = encode_layers(change.pushed());
    (change.indirection_delta(), references, mutable)
}

pub(crate) fn encode_layers(layers: TypeLayers) -> (i64, i64, Option<i64>) {
    (
        layers.indirection().into(),
        layers.references().into(),
        (layers.references() > 0).then(|| i64::from(layers.mutable_references())),
    )
}

/// The fields following a slot value's category and semantic identity.
pub(crate) fn encode_slot_layers(value: ResolutionSlotValue) -> impl Iterator<Item = i64> {
    assert!(
        value.obligation().is_none(),
        "query-local value obligations cannot be persisted"
    );
    assert_eq!(
        value.ty().unwrap_indirection(),
        0,
        "query-local unwrap indirection cannot be persisted"
    );
    let (depth, references, mutable) = encode_layers(value.ty().layers());
    [
        depth,
        references,
        i64::from(value.addressable().unwrap_or(false)),
    ]
    .into_iter()
    .chain(mutable)
}

pub(crate) fn encode_binding(binding: LoweredCallableResultBinding) -> impl Iterator<Item = i64> {
    let change = binding.change();
    let strip = change.stripped();
    let push = change.pushed();
    let sides = (strip.references() != 0 || push.references() != 0).then_some([
        i64::from(strip.references()),
        i64::from(strip.mutable_references()),
        i64::from(push.references()),
        i64::from(push.mutable_references()),
    ]);
    [
        i64::from(binding.ordinal()),
        change.indirection_delta(),
        change.reference_delta(),
    ]
    .into_iter()
    .chain(sides.into_iter().flatten())
}

fn decode_binding(value: &Element) -> super::super::Result<LoweredCallableResultBinding> {
    let invalid = || StoreError::corrupt("invalid callable result binding layers");
    let [ordinal, depth, references, sides @ ..] = array(value, "result binding")? else {
        return Err(invalid());
    };
    let depth = number(depth, "indirection")?;
    let references = number(references, "reference indirection")?;
    let change = match sides {
        [] if references == 0 => LayerChange::pointers(depth),
        [strip, strip_bits, push, push_bits] => {
            let layers = |count, bits| {
                let count = unsigned(count, "binding reference count")?;
                TypeLayers::from_counts(count, count, unsigned(bits, "binding mutable references")?)
                    .ok_or_else(invalid)
            };
            let strip = layers(strip, strip_bits)?;
            let push = layers(push, push_bits)?;
            let change = LayerChange::strip(strip)
                .then(LayerChange::push(push))
                .ok_or_else(invalid)?;
            if change.is_empty() || change.reference_delta() != references {
                return Err(invalid());
            }
            let pointers = depth
                .checked_sub(references)
                .and_then(LayerChange::pointers)
                .ok_or_else(invalid)?;
            change.then(pointers)
        }
        _ => None,
    }
    .ok_or_else(invalid)?;
    Ok(LoweredCallableResultBinding::new(
        unsigned(ordinal, "binding ordinal")?,
        change,
    ))
}

fn decode_change(
    depth: i64,
    references: i64,
    mutable: Option<i64>,
) -> super::super::Result<LayerChange> {
    let invalid = || StoreError::corrupt("invalid type layer change");
    let references = u32::try_from(references).map_err(|_| invalid())?;
    let layers = decode_layers(references, references, mutable)?;
    depth
        .checked_sub(i64::from(references))
        .and_then(LayerChange::pointers)
        .and_then(|pointers| pointers.then(LayerChange::push(layers)))
        .ok_or_else(invalid)
}

pub(crate) fn decode_layers(
    depth: u32,
    references: u32,
    mutable: Option<i64>,
) -> super::super::Result<TypeLayers> {
    let invalid = || StoreError::corrupt("invalid type layers");
    let bits = match (references, mutable) {
        (0, None) => 0,
        (0, Some(_)) | (_, None) => return Err(invalid()),
        (_, Some(bits)) => u32::try_from(bits).map_err(|_| invalid())?,
    };
    TypeLayers::from_counts(depth, references, bits).ok_or_else(invalid)
}

pub(crate) fn decode_argument_layers(
    depth: i64,
    references: i64,
    mutable: Option<i64>,
) -> super::super::Result<TypeLayers> {
    let count = |n| {
        i8::try_from(n)
            .ok()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| StoreError::corrupt("type argument depth outside 0..=127"))
    };
    decode_layers(count(depth)?, count(references)?, mutable)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_type_transfer(
    context: impl TypedBodyDecoder,
    source_slot: i64,
    rule: i64,
    target_slot: i64,
    kind: i64,
    indirection_delta: i64,
    reference_indirection_delta: i64,
    mutable: Option<i64>,
    value_transform: i64,
    completion: Option<&str>,
) -> super::super::Result<LoweredTypeTransfer> {
    decode_type_transfer_fields(
        context.semantic(source_slot),
        context.semantic(rule),
        context.semantic(target_slot),
        kind,
        indirection_delta,
        reference_indirection_delta,
        mutable,
        value_transform,
        context.completion(completion)?,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_type_transfer_fields(
    source_slot: SemanticId,
    rule: SemanticId,
    target_slot: SemanticId,
    kind: i64,
    indirection_delta: i64,
    reference_indirection_delta: i64,
    mutable: Option<i64>,
    value_transform: i64,
    completion: ResolutionCompletion,
) -> super::super::Result<LoweredTypeTransfer> {
    Ok(LoweredTypeTransfer::new(
        source_slot,
        from_code(
            ALL_RESOLUTION_TYPE_TRANSFER_KINDS,
            kind,
            "type transfer kind",
        )?,
        TypeTransferRule::new(
            rule,
            target_slot,
            decode_change(indirection_delta, reference_indirection_delta, mutable)?,
            value_transform_from_code(value_transform)?,
            completion,
        ),
    ))
}

pub(crate) fn decode_type_component(
    context: TypedRowContext,
    container: i64,
    constructor: i64,
    kind: i64,
    component: i64,
) -> super::super::Result<LoweredTypeComponent> {
    // The `resolution_type_components` compound CHECK: every constructor but 1
    // pairs only with kind 0, and constructor 1 pairs only with kind 1 or 2.
    let valid_pairing =
        (constructor != 1 && kind == 0) || (constructor == 1 && (kind == 1 || kind == 2));
    if !valid_pairing {
        return Err(StoreError::corrupt(format!(
            "stored type component pairs constructor {constructor} with kind {kind}"
        )));
    }
    Ok(LoweredTypeComponent::new(
        context.semantic(container),
        from_code(
            ALL_RESOLUTION_TYPE_CONSTRUCTOR_KINDS,
            constructor,
            "type component constructor",
        )?,
        from_code(
            ALL_RESOLUTION_TYPE_COMPONENT_KINDS,
            kind,
            "type component kind",
        )?,
        context.semantic(component),
    ))
}

pub(crate) fn decode_type_argument(
    context: TypedRowContext,
    application: i64,
    ordinal: i64,
    argument: i64,
    indirection_delta: i64,
    reference_indirection_delta: i64,
    mutable: Option<i64>,
) -> super::super::Result<LoweredTypeArgument> {
    Ok(LoweredTypeArgument::new(
        context.semantic(application),
        u32::try_from(ordinal).expect("stored type argument ordinal fits u32"),
        context.semantic(argument),
        decode_argument_layers(indirection_delta, reference_indirection_delta, mutable)?,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_generic_type_alias_parameter(
    context: TypedRowContext,
    alias: i64,
    ordinal: i64,
    parameter: i64,
    target: i64,
    indirection_delta: i64,
    reference_indirection_delta: i64,
    mutable: Option<i64>,
) -> super::super::Result<LoweredGenericTypeAliasParameter> {
    Ok(LoweredGenericTypeAliasParameter::new(
        context.semantic(alias),
        u32::try_from(ordinal).expect("stored generic alias parameter ordinal fits u32"),
        context.semantic(parameter),
        context.semantic(target),
        decode_argument_layers(indirection_delta, reference_indirection_delta, mutable)?,
    ))
}

pub(crate) fn decode_underlying_type(
    context: TypedRowContext,
    definition: i64,
    slot: i64,
) -> LoweredUnderlyingType {
    LoweredUnderlyingType::new(context.semantic(definition), context.semantic(slot))
}

pub(crate) fn decode_intrinsic_seed(
    context: impl TypedBodyDecoder,
    slot: i64,
    kind: i64,
    spelling: &str,
    possible_values: &str,
    completion: Option<&str>,
) -> super::super::Result<LoweredIntrinsicSeed> {
    let values = decode_intrinsic_values(context, possible_values)?;
    decode_intrinsic_seed_fields(
        context.checked_semantic(slot)?,
        kind,
        spelling,
        values,
        context.completion(completion)?,
    )
}

pub(crate) fn decode_persisted_intrinsic_kind(
    kind: i64,
) -> super::super::Result<brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind> {
    let kind = from_code(ALL_INTRINSIC_TYPE_KINDS, kind, "intrinsic type kind")?;
    if kind == brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind::ExternalOwner {
        return Err(StoreError::corrupt(
            "persisted external owner intrinsic kind",
        ));
    }
    Ok(kind)
}

pub(crate) fn decode_intrinsic_seed_fields(
    slot: SemanticId,
    kind: i64,
    spelling: &str,
    values: Vec<ResolutionSlotValue>,
    completion: ResolutionCompletion,
) -> super::super::Result<LoweredIntrinsicSeed> {
    Ok(LoweredIntrinsicSeed::new(
        decode_persisted_intrinsic_kind(kind)?,
        spelling,
        TypedFrontierState::new(slot, values, completion),
    ))
}

pub(crate) fn decode_intrinsic_type_descriptor(
    context: TypedRowContext,
    identity_id: i64,
    kind: i64,
    spelling: &str,
) -> super::super::Result<LoweredIntrinsicTypeDescriptor> {
    Ok(LoweredIntrinsicTypeDescriptor::new(
        context.signed_semantic(-identity_id),
        decode_persisted_intrinsic_kind(kind)?,
        spelling,
    ))
}

pub(crate) fn decode_intrinsic_values(
    context: impl TypedBodyDecoder,
    possible_values: &str,
) -> super::super::Result<Vec<ResolutionSlotValue>> {
    let parsed = parse_body(possible_values)?;
    array(&parsed, "intrinsic values")?
        .iter()
        .map(|value| {
            let cells = array(value, "intrinsic value")?;
            if !matches!(cells.len(), 5 | 6) {
                return Err(StoreError::corrupt("invalid intrinsic value arity"));
            }
            let ty = ResolutionTypeRef::with_layers(
                context.checked_signed_semantic(number(&cells[1], "intrinsic identity")?)?,
                decode_layers(
                    unsigned(&cells[2], "indirection")?,
                    unsigned(&cells[3], "reference indirection")?,
                    cells
                        .get(5)
                        .map(|bits| number(bits, "mutable references"))
                        .transpose()?,
                )?,
            );
            let addressable = boolean(&cells[4], "addressability")?;
            match number(&cells[0], "intrinsic category")? {
                0 if !addressable => Ok(ResolutionSlotValue::type_object(ty)),
                0 => Err(StoreError::corrupt("type object cannot be addressable")),
                1 => Ok(ResolutionSlotValue::runtime(ty, addressable)),
                tag => Err(StoreError::corrupt(format!(
                    "invalid intrinsic category: {tag}"
                ))),
            }
        })
        .collect()
}

pub(crate) fn decode_binding_projection(
    context: impl TypedBodyDecoder,
    reference: i64,
    output_slot: i64,
    kind: i64,
) -> super::super::Result<LoweredBindingProjection> {
    decode_binding_projection_fields(
        context.semantic(reference),
        context.semantic(output_slot),
        kind,
    )
}

pub(crate) fn decode_binding_projection_fields(
    reference: SemanticId,
    output_slot: SemanticId,
    kind: i64,
) -> super::super::Result<LoweredBindingProjection> {
    Ok(LoweredBindingProjection::new(
        reference,
        output_slot,
        from_code(
            ALL_BINDING_PROJECTION_KINDS,
            kind,
            "binding projection kind",
        )?,
    ))
}

/// The nine route columns, in the order [`QUALIFIED_ROUTE_COLUMNS`] names them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_qualified_route(
    context: TypedRowContext,
    reference: i64,
    precedence_ordinal: i64,
    qualifier_slot: i64,
    lookup: i64,
    source_lookup: i64,
    namespace: i64,
    projection_output_slot: i64,
    projection_kind: i64,
    coarse_gap_reason: i64,
    open_member_surface: i64,
) -> super::super::Result<LoweredQualifiedSeededRoute> {
    decode_qualified_route_parts(
        context.semantic(reference),
        precedence_ordinal,
        context.semantic(qualifier_slot),
        SemanticId::shared_name(context.names.from_persisted(SharedNameId::interned(lookup))),
        namespace,
        SemanticId::shared_name(
            context
                .names
                .from_persisted(SharedNameId::interned(source_lookup)),
        ),
        context.semantic(projection_output_slot),
        projection_kind,
        context.semantic(coarse_gap_reason),
        open_member_surface != 0,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_qualified_route_parts(
    reference: SemanticId,
    precedence_ordinal: i64,
    qualifier_slot: SemanticId,
    lookup: SemanticId,
    namespace: i64,
    source_lookup: SemanticId,
    projection_output_slot: SemanticId,
    projection_kind: i64,
    coarse_gap_reason: SemanticId,
    open_member_surface: bool,
) -> super::super::Result<LoweredQualifiedSeededRoute> {
    Ok(LoweredQualifiedSeededRoute::new_with_source_lookup(
        reference,
        qualifier_slot,
        lookup,
        from_code(
            brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_NAMESPACES,
            namespace,
            "resolution namespace",
        )?,
        source_lookup,
        u32::try_from(precedence_ordinal).expect("a stored precedence ordinal fits u32"),
        projection_output_slot,
        from_code(
            ALL_BINDING_PROJECTION_KINDS,
            projection_kind,
            "binding projection kind",
        )?,
        coarse_gap_reason,
        open_member_surface,
    ))
}

pub(crate) fn decode_declaration_type(
    context: impl TypedBodyDecoder,
    definition: i64,
    role: i64,
    slot: i64,
) -> super::super::Result<LoweredDeclarationTypeProperty> {
    decode_declaration_type_fields(context.semantic(definition), context.semantic(slot), role)
}

pub(crate) fn decode_declaration_type_fields(
    definition: SemanticId,
    slot: SemanticId,
    role: i64,
) -> super::super::Result<LoweredDeclarationTypeProperty> {
    Ok(LoweredDeclarationTypeProperty::new(
        definition,
        slot,
        from_code(ALL_DECLARATION_TYPE_ROLES, role, "declaration type role")?,
    ))
}

pub(crate) fn decode_deferred_member_owner(
    context: TypedRowContext,
    definition: i64,
    lookup: i64,
    body: &str,
) -> super::super::Result<LoweredDeferredMemberOwner> {
    decode_deferred_owner_body(
        context,
        context.checked_semantic(definition)?,
        context.checked_signed_semantic(
            lookup
                .checked_neg()
                .filter(|_| lookup > 0)
                .ok_or_else(|| StoreError::corrupt(format!("invalid lookup identity: {lookup}")))?,
        )?,
        body,
    )
}

/// Decode a persisted member-type claim. A type body with no claim row is
/// Unknown; a pair the claim type cannot encode is a corrupt store, never an
/// assertion.
pub(crate) fn decode_member_types(
    definition: SemanticId,
    coverage: Option<String>,
    open_reason: Option<String>,
) -> super::super::Result<Option<MemberTypesCoverage>> {
    match (coverage, open_reason) {
        (None, None) => Ok(None),
        (Some(coverage), open_reason) => {
            MemberTypesCoverage::from_columns(&coverage, open_reason.as_deref())
                .map(Some)
                .ok_or_else(|| {
                    super::super::StoreError::corrupt(format!(
                        "member-type claim for {definition:?} is malformed: coverage={coverage:?}, open_reason={open_reason:?}"
                    ))
                })
        }
        (None, Some(open_reason)) => Err(super::super::StoreError::corrupt(format!(
            "member-type claim for {definition:?} has an open reason {open_reason:?} without a coverage"
        ))),
    }
}

pub(crate) fn decode_member_owner_fields(
    definition: SemanticId,
    owner_definition: SemanticId,
    owner_scope_head: BindingNodeId,
    member_name: &str,
    kind: &str,
    access: &str,
    compatibility: &str,
) -> super::super::Result<LoweredMemberOwnerProperty> {
    Ok(LoweredMemberOwnerProperty::new(
        definition,
        owner_definition,
        owner_scope_head,
        member_name,
        member_kind_from_label(kind)?,
        member_access_from_label(access)?,
        member_qualifier_compatibility_from_label(compatibility)?,
    ))
}

pub(crate) fn decode_deferred_owner_body(
    context: impl TypedBodyDecoder,
    definition: SemanticId,
    lookup: SemanticId,
    body: &str,
) -> super::super::Result<LoweredDeferredMemberOwner> {
    let parsed = parse_body(body)?;
    let cells = arity(&parsed, "deferred member owner", 5)?;
    let owner = LoweredDeferredMemberOwner::new(
        definition,
        context.checked_semantic(number(&cells[0], "owner frontier")?)?,
        lookup,
        from_code(
            ALL_RESOLUTION_MEMBER_KINDS,
            number(&cells[2], "member kind")?,
            "member kind",
        )?,
        from_code(
            ALL_RESOLUTION_MEMBER_ACCESSES,
            number(&cells[3], "member access")?,
            "member access",
        )?,
        from_code(
            ALL_RESOLUTION_MEMBER_QUALIFIER_COMPATIBILITIES,
            number(&cells[4], "member compatibility")?,
            "member compatibility",
        )?,
    );
    Ok(if cells[1].is_null() {
        owner
    } else {
        owner.with_hierarchy_frontier(Some(
            context.checked_semantic(number(&cells[1], "hierarchy frontier")?)?,
        ))
    })
}

pub(crate) fn decode_construction_requirement(
    context: impl TypedBodyDecoder,
    definition: i64,
    required_owner_definition: i64,
    kind: i64,
) -> super::super::Result<LoweredConstructionRequirementProperty> {
    decode_construction_requirement_fields(
        context.semantic(definition),
        context.semantic(required_owner_definition),
        kind,
    )
}

pub(crate) fn decode_construction_requirement_fields(
    definition: SemanticId,
    required_owner_definition: SemanticId,
    kind: i64,
) -> super::super::Result<LoweredConstructionRequirementProperty> {
    Ok(LoweredConstructionRequirementProperty::new(
        definition,
        required_owner_definition,
        from_code(
            ALL_RESOLUTION_CONSTRUCTION_REQUIREMENT_KINDS,
            kind,
            "construction requirement kind",
        )?,
    ))
}

pub(crate) fn decode_supertype(
    context: impl TypedBodyDecoder,
    definition: i64,
    reference: i64,
    frontier: i64,
    kind: i64,
    parent_ordinal: i64,
) -> super::super::Result<LoweredSourceSupertypeProperty> {
    decode_supertype_fields(
        context.checked_semantic(definition)?,
        context.checked_semantic(reference)?,
        context.checked_semantic(frontier)?,
        kind,
        parent_ordinal,
    )
}

pub(crate) fn decode_supertype_fields(
    definition: SemanticId,
    reference: SemanticId,
    frontier: SemanticId,
    kind: i64,
    parent_ordinal: i64,
) -> super::super::Result<LoweredSourceSupertypeProperty> {
    Ok(LoweredSourceSupertypeProperty::new(
        definition,
        reference,
        frontier,
        from_code(ALL_RESOLUTION_SUPERTYPE_KINDS, kind, "supertype kind")?,
        u32::try_from(parent_ordinal).map_err(|_| {
            StoreError::corrupt(format!(
                "invalid supertype parent ordinal: {parent_ordinal}"
            ))
        })?,
    ))
}

pub(crate) fn decode_definition_property_gap(
    context: impl TypedBodyDecoder,
    definition: i64,
    kind: i64,
    frontier: i64,
    reason: i64,
    site: i64,
) -> super::super::Result<LoweredDefinitionPropertyGap> {
    decode_definition_property_gap_fields(
        context.semantic(definition),
        kind,
        context.semantic(frontier),
        context.semantic(reason),
        site,
    )
}

pub(crate) fn decode_definition_property_gap_fields(
    definition: SemanticId,
    kind: i64,
    frontier: SemanticId,
    reason: SemanticId,
    site: i64,
) -> super::super::Result<LoweredDefinitionPropertyGap> {
    Ok(LoweredDefinitionPropertyGap::new(
        definition,
        ResolutionSiteId::try_from_index(
            usize::try_from(site).expect("a stored site ordinal is nonnegative"),
        )
        .expect("a stored site ordinal fits its id"),
        from_code(ALL_RESOLUTION_GAP_KINDS, kind, "gap kind")?,
        frontier,
        reason,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_call_obligation(
    context: TypedRowContext,
    callee_reference: i64,
    call: i64,
    receiver_slot: Option<i64>,
    result_slot: i64,
    explicit_type_argument_count: i64,
    applicability_reason: i64,
    argument_slots: &str,
    type_argument_slots: &str,
    eligible_rules: &str,
    completion: Option<&str>,
) -> super::super::Result<LoweredCallApplicabilityObligation> {
    decode_call_obligation_body(
        context,
        context.language,
        context.checked_semantic(callee_reference)?,
        context.checked_semantic(call)?,
        receiver_slot
            .map(|slot| context.checked_semantic(slot))
            .transpose()?,
        context.checked_semantic(result_slot)?,
        explicit_type_argument_count,
        context.checked_semantic(applicability_reason)?,
        argument_slots,
        type_argument_slots,
        eligible_rules,
        completion,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_call_obligation_body(
    context: impl TypedBodyDecoder,
    language: Language,
    callee_reference: SemanticId,
    call: SemanticId,
    receiver_slot: Option<SemanticId>,
    result_slot: SemanticId,
    explicit_type_argument_count: i64,
    applicability_reason: SemanticId,
    argument_slots: &str,
    type_argument_slots: &str,
    eligible_rules: &str,
    completion: Option<&str>,
) -> super::super::Result<LoweredCallApplicabilityObligation> {
    let parsed_arguments = parse_body(argument_slots)?;
    let argument_body = arity(&parsed_arguments, "call arguments", 2)?;
    let arguments = array(&argument_body[0], "call arguments")?
        .iter()
        .map(|argument| {
            let cells = arity(argument, "call argument", 4)?;
            let label = optional_label(&cells[3], "call argument label")?;
            Ok(LoweredCallArgumentProperty::new(
                unsigned(&cells[0], "argument list")?,
                unsigned(&cells[1], "argument ordinal")?,
                context.checked_semantic(number(&cells[2], "argument slot")?)?,
                label,
            ))
        })
        .collect::<super::super::Result<Vec<_>>>()?;
    let argument_lists = array(&argument_body[1], "argument lists")?
        .iter()
        .map(|v| unsigned(v, "argument list"))
        .collect::<super::super::Result<Vec<_>>>()?;
    let mut sorted_arguments = arguments.clone();
    sorted_arguments.sort_unstable_by_key(|argument| argument.ordinal());
    if !argument_lists
        .iter()
        .enumerate()
        .all(|(i, n)| usize::try_from(*n).ok() == Some(i))
        || !sorted_arguments
            .iter()
            .all(|arg| argument_lists.contains(&arg.list_ordinal()))
        || !sorted_arguments
            .windows(2)
            .all(|p| p[0].ordinal() < p[1].ordinal())
        || !sorted_arguments
            .iter()
            .zip(&arguments)
            .all(|(sorted, original)| sorted.slot() == original.slot())
    {
        return Err(StoreError::corrupt("invalid call argument shape"));
    }
    let argument_slots = arguments
        .iter()
        .map(LoweredCallArgumentProperty::slot)
        .collect::<Vec<_>>();
    let parsed = parse_body(type_argument_slots)?;
    let cells = array(&parsed, "type arguments")?;
    if !(4..=5).contains(&cells.len()) {
        return Err(StoreError::corrupt("invalid type argument arity"));
    }
    let slots = |v: &Element| -> super::super::Result<Vec<SemanticId>> {
        array(v, "type argument slots")?
            .iter()
            .map(|v| context.checked_semantic(number(v, "type argument slot")?))
            .collect()
    };
    let optional_slot = |v: &Element| -> super::super::Result<Option<SemanticId>> {
        if v.is_null() {
            Ok(None)
        } else {
            Ok(Some(context.checked_semantic(number(v, "optional slot")?)?))
        }
    };
    let type_arguments = slots(&cells[0])?;
    let owner_arguments = slots(&cells[1])?;
    let expected = optional_slot(&cells[2])?;
    let segment = optional_slot(&cells[3])?;
    let extra = cells.get(4).map(slots).transpose()?.unwrap_or_default();
    if segment.is_some() == owner_arguments.is_empty() {
        return Err(StoreError::corrupt("invalid owner type arguments"));
    }

    let parsed = parse_body(eligible_rules)?;
    let rules = array(&parsed, "eligible rules")?
        .iter()
        .map(|v| {
            from_code(
                ALL_RESOLUTION_ENGINE_RULE_KINDS,
                number(v, "engine rule")?,
                "engine rule",
            )
        })
        .collect::<super::super::Result<Vec<ResolutionEngineRuleKind>>>()?;
    let count = u32::try_from(explicit_type_argument_count)
        .map_err(|_| StoreError::corrupt("invalid type argument count"))?;
    Ok(LoweredCallApplicabilityObligation::new(
        call,
        callee_reference,
        receiver_slot,
        result_slot,
        argument_slots,
        rules,
        count,
        applicability_reason,
        context.completion(completion)?,
    )
    .with_extra_result_slots(extra)
    .with_type_argument_slots(type_arguments)
    .with_owner_type_arguments(segment, owner_arguments)
    .with_expected_result_slot(expected)
    .with_argument_shape(language, arguments, argument_lists))
}

pub(crate) fn decode_callable_signature(
    context: TypedRowContext,
    definition: i64,
    body: &str,
) -> super::super::Result<LoweredCallableSignatureProperty> {
    decode_callable_signature_body(context, context.checked_semantic(definition)?, body)
}

pub(crate) fn decode_callable_signature_body(
    context: impl TypedBodyDecoder,
    definition: SemanticId,
    body: &str,
) -> super::super::Result<LoweredCallableSignatureProperty> {
    let parsed = parse_body(body)?;
    let cells = array(&parsed, "callable signature")?;
    if !(7..=12).contains(&cells.len()) {
        return Err(StoreError::corrupt("invalid callable signature arity"));
    }
    let parameters = array(&cells[1], "parameters")?
        .iter()
        .enumerate()
        .map(|(ordinal, value)| {
            let p = arity(value, "parameter", 3)?;
            Ok(LoweredCallableParameterProperty::new(
                u32::try_from(ordinal).map_err(|_| StoreError::corrupt("too many parameters"))?,
                context.checked_semantic(number(&p[0], "parameter definition")?)?,
                context.checked_semantic(number(&p[1], "parameter slot")?)?,
                boolean(&p[2], "parameter repetition")?,
            ))
        })
        .collect::<super::super::Result<Vec<_>>>()?;
    let completion = if cells[2].is_null() {
        ResolutionCompletion::Complete
    } else {
        context.completion(Some(&cells[2].to_string()))?
    };

    let bindings = array(&cells[3], "result bindings")?
        .iter()
        .map(decode_binding)
        .collect::<super::super::Result<Vec<_>>>()?;
    let optional_binding =
        |v: &Element| -> super::super::Result<Option<LoweredCallableResultBinding>> {
            if v.is_null() {
                Ok(None)
            } else {
                Ok(Some(decode_binding(v)?))
            }
        };
    let receiver = if cells[4].is_null() {
        None
    } else {
        Some(from_code(
            ALL_RESOLUTION_CALLABLE_RECEIVER_FORMS,
            number(&cells[4], "receiver form")?,
            "receiver form",
        )?)
    };
    let result_types = cells
        .get(7)
        .map(|v| -> super::super::Result<Vec<_>> {
            array(v, "result types")?
                .iter()
                .map(|v| {
                    let v = arity(v, "result type", 2)?;
                    Ok(LoweredCallableResultTypeProperty::new(
                        unsigned(&v[0], "result ordinal")?,
                        context.checked_semantic(number(&v[1], "result slot")?)?,
                    ))
                })
                .collect()
        })
        .transpose()?
        .unwrap_or_default();
    let mut definitions = std::collections::HashSet::new();
    if !parameters
        .iter()
        .all(|p| definitions.insert(p.definition()))
        || {
            let mut sorted = result_types.clone();
            sorted.sort_unstable_by_key(|r| r.ordinal());
            !sorted
                .iter()
                .enumerate()
                .all(|(i, r)| usize::try_from(r.ordinal()).ok() == Some(i))
        }
        || {
            let mut sorted = bindings.clone();
            sorted.sort_unstable_by_key(|b| b.ordinal());
            !sorted.windows(2).all(|p| p[0].ordinal() < p[1].ordinal())
                || !sorted.iter().all(|b| {
                    parameters
                        .get(b.ordinal() as usize)
                        .is_some_and(|p| !p.repeated())
                })
        }
        || (!cells[5].is_null() && !cells[6].is_null())
    {
        return Err(StoreError::corrupt("invalid callable signature structure"));
    }
    let signature = LoweredCallableSignatureProperty::new(
        definition,
        unsigned(&cells[0], "type parameter count")?,
        parameters,
        completion,
    )
    .with_result_types(result_types)
    .with_result_bindings(bindings)
    .with_receiver(receiver)
    .with_result_type_parameter(optional_binding(&cells[5])?)
    .with_result_owner_type_parameter(optional_binding(&cells[6])?);
    if cells.len() < 12 {
        return Ok(signature);
    }
    let lists = |v: &Element| -> super::super::Result<Vec<u32>> {
        array(v, "parameter lists")?
            .iter()
            .map(|v| unsigned(v, "parameter list"))
            .collect()
    };
    let parameter_lists = lists(&cells[8])?;
    let contextual_lists = lists(&cells[9])?;
    let mut applicability = array(&cells[10], "parameter applicability")?
        .iter()
        .map(|v| {
            let fields = arity(v, "parameter applicability", 5)?;
            Ok(LoweredCallableParameterApplicability::new(
                unsigned(&fields[0], "applicability ordinal")?,
                unsigned(&fields[1], "applicability list")?,
                optional_label(&fields[2], "parameter label")?,
                boolean(&fields[3], "default flag")?,
                boolean(&fields[4], "semantics flag")?,
            ))
        })
        .collect::<super::super::Result<Vec<_>>>()?;
    applicability.sort_unstable_by_key(LoweredCallableParameterApplicability::ordinal);
    if !parameter_lists
        .iter()
        .enumerate()
        .all(|(i, n)| usize::try_from(*n).ok() == Some(i))
        || applicability.len() != signature.parameters().len()
        || !applicability
            .iter()
            .zip(signature.parameters())
            .all(|(a, p)| a.ordinal() == p.ordinal() && parameter_lists.contains(&a.list_ordinal()))
        || !contextual_lists.windows(2).all(|p| p[0] < p[1])
        || !contextual_lists.iter().all(|n| parameter_lists.contains(n))
    {
        return Err(StoreError::corrupt("invalid callable applicability shape"));
    }
    let extension = if cells[11].is_null() {
        None
    } else {
        Some(context.checked_semantic(number(&cells[11], "extension receiver")?)?)
    };
    Ok(signature
        .with_applicability_shape(parameter_lists, applicability, extension)
        .with_contextual_parameter_lists(contextual_lists))
}

/// The Rust-side mapping for the member vocabularies the reused tier 1 tables
/// still spell as text. Those tables belong to the structural lane's own text
/// decision, so this block reads their labels rather than rewriting them.
pub(crate) fn member_kind_from_label(label: &str) -> super::super::Result<ResolutionMemberKind> {
    stored_member_label(label, "kind", ResolutionMemberKind::from_label)
}

pub(crate) fn member_access_from_label(
    label: &str,
) -> super::super::Result<ResolutionMemberAccess> {
    stored_member_label(label, "access", ResolutionMemberAccess::from_label)
}

pub(crate) fn member_qualifier_compatibility_from_label(
    label: &str,
) -> super::super::Result<ResolutionMemberQualifierCompatibility> {
    stored_member_label(
        label,
        "qualifier compatibility",
        ResolutionMemberQualifierCompatibility::from_label,
    )
}

fn stored_member_label<T>(
    label: &str,
    vocabulary: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> super::super::Result<T> {
    parse(label).ok_or_else(|| {
        StoreError::corrupt(format!(
            "stored member {vocabulary} {label:?} is outside its vocabulary"
        ))
    })
}

/// Declared frontiers and effective lexical frontier gaps are separate authority.
/// A qualified route owns its own coarse reason, so that reason does not leak
/// into the frontier completion. A missing frontier with no gap yields no row.
pub(crate) const FRONTIER_COMPLETION_SQL: &str = "WITH requested AS (SELECT value AS slot FROM json_each(?2)), effective AS (SELECT g.subject, g.reason FROM requested k JOIN resolution_gaps g ON g.blob_id=?1 AND g.covers=7 AND g.subject=k.slot JOIN resolution_gap_reasons r ON r.blob_id=g.blob_id AND r.reason=g.reason WHERE NOT(r.origin=?3 AND EXISTS(SELECT 1 FROM resolution_qualified_routes q WHERE q.blob_id=g.blob_id AND q.coarse_gap_reason=g.reason))), declared AS (SELECT f.slot FROM requested k JOIN resolution_type_frontiers f ON f.blob_id=?1 AND f.slot=k.slot UNION SELECT subject FROM effective) SELECT d.slot, json_group_array(DISTINCT e.reason) FILTER(WHERE e.reason IS NOT NULL) FROM declared d LEFT JOIN effective e ON e.subject=d.slot GROUP BY d.slot ORDER BY d.slot";
pub(crate) const GAP_REASON_PROVENANCE_SQL: &str = "SELECT reason, site, origin FROM resolution_gap_reasons WHERE blob_id=?1 AND reason IN (SELECT value FROM json_each(?2)) ORDER BY reason";

/// The forward candidate endpoints of generated-item gap reasons: the scope
/// head node whose unexpanded item generator each reason belongs to (covers=5
/// is the candidate endpoint, lookup=0 the unscoped lookup).
pub(crate) const GENERATED_ITEM_GAP_SCOPES_SQL: &str = "SELECT reason, subject FROM resolution_gaps WHERE blob_id=?1 AND covers=5 AND lookup=0 AND reason IN (SELECT value FROM json_each(?2)) ORDER BY reason, subject";

/// A positioned prefix or a nonempty source-owned root route identifies a
/// non-first segment. Bare prelude fall-throughs and extern-prelude names have
/// no route segments (bifrost-rust/src/resolution.rs:2254, :2914, :9644);
/// prepare_root_route puts their terminal at position zero (resolution_prepare.rs:1953).
pub(crate) const GENERATED_ITEM_QUALIFIED_SEGMENT_SQL: &str = r#"
SELECT EXISTS(
  SELECT 1 FROM resolution_sites site
  WHERE site.blob_id=?1 AND site.site=?2 AND site.role=0
    AND (site.prefix>=0 OR EXISTS(
      SELECT 1 FROM resolution_root_route_segments route
      INDEXED BY resolution_root_route_segments_reference
      WHERE route.blob_id=site.blob_id AND route.reference_source_site=site.site
        AND route.position>0
    ))
)
"#;

/// The reference's continuation graph, including each node's scope and its
/// outward continuation. The final column identifies a fallback edge only when
/// every completion reason is a known fallback origin and its destination has
/// no scope or ordinary continuation. Other branches remain ambiguous.
pub(crate) const GENERATED_ITEM_ANCESTRY_SQL: &str = r#"
WITH RECURSIVE ancestry(node) AS (
  SELECT end_node FROM resolution_paths INDEXED BY resolution_paths_forward
    WHERE blob_id=?1 AND start_node=?2 AND end_node>=0
      AND (end_lead_local IS NOT NULL OR end_lead_identity IS NOT NULL)
  UNION
  SELECT path.end_node FROM ancestry
    CROSS JOIN resolution_paths path INDEXED BY resolution_paths_forward
      ON path.blob_id=?1 AND path.start_node=ancestry.node
    WHERE path.start_lead_local IS NULL AND path.start_lead_identity IS NULL
      AND path.end_node>=0 AND path.root_terminal IS NULL
)
SELECT ancestry.node, catalog.source_scope, path.end_node,
 EXISTS(SELECT 1 FROM resolution_paths seed INDEXED BY resolution_paths_forward
        WHERE seed.blob_id=?1 AND seed.start_node=?2 AND seed.end_node=ancestry.node
          AND (seed.end_lead_local IS NOT NULL OR seed.end_lead_identity IS NOT NULL)),
 catalog.local_key,
 (path.end_node IS NOT NULL AND destination.local_key IS NOT NULL
  AND destination.kind=1 AND destination.source_scope IS NULL
  AND json_array_length(path.body, '$[10]') > 0
  AND NOT EXISTS (
    SELECT 1 FROM json_each(path.body, '$[10]') AS item
    LEFT JOIN resolution_gap_reasons reason
      ON reason.blob_id=?1 AND reason.reason=json_extract(item.value, '$[1]')
    WHERE json_extract(item.value, '$[0]') IS NOT ?3
       OR reason.origin IS NULL OR reason.origin NOT IN (SELECT value FROM json_each(?4))
  )
  AND NOT EXISTS (
    SELECT 1 FROM resolution_paths continuation INDEXED BY resolution_paths_forward
    WHERE continuation.blob_id=?1 AND continuation.start_node=path.end_node
      AND continuation.start_lead_local IS NULL AND continuation.start_lead_identity IS NULL
      AND continuation.end_node>=0 AND continuation.root_terminal IS NULL
      AND json_array_length(continuation.body, '$[10]')=0
  ))
FROM ancestry
LEFT JOIN resolution_node_catalog catalog ON catalog.blob_id=?1 AND catalog.local_key=ancestry.node
LEFT JOIN resolution_paths path INDEXED BY resolution_paths_forward
  ON path.blob_id=?1 AND path.start_node=ancestry.node
 AND path.start_lead_local IS NULL AND path.start_lead_identity IS NULL
 AND path.end_node>=0 AND path.root_terminal IS NULL
LEFT JOIN resolution_node_catalog destination
  ON destination.blob_id=?1 AND destination.local_key=path.end_node
"#;

/// Declaration and root-import candidates for the reference's exact lookup.
/// Import paths retain the existing Rust named-versus-glob precedence rule.
pub(crate) const GENERATED_ITEM_ENCLOSING_BINDING_SQL: &str = r#"
WITH lookup(symbol, identity) AS (
  SELECT DISTINCT end_lead_local, end_lead_identity
  FROM resolution_paths INDEXED BY resolution_paths_forward
  WHERE blob_id=?1 AND start_node=?2
    AND (end_lead_local IS NOT NULL OR end_lead_identity IS NOT NULL)
)
SELECT 0, target.key, path.start_node, 0
FROM lookup CROSS JOIN json_each(?3) target
CROSS JOIN resolution_paths path INDEXED BY resolution_paths_reverse
  ON path.blob_id=?1 AND path.end_node=target.value
WHERE target.value>=0 AND path.start_node>=0 AND path.start_lead_local IS lookup.symbol
  AND path.start_lead_identity IS lookup.identity
UNION ALL
SELECT 1, NULL, path.start_node,
  CASE WHEN json_extract(path.body,'$[8][#-1][1]')=1 THEN 1 ELSE 0 END
FROM lookup
CROSS JOIN resolution_paths path INDEXED BY resolution_paths_root_terminal
  ON path.blob_id=?1 AND path.root_terminal=lookup.identity
WHERE path.start_node>=0 AND path.start_lead_local IS lookup.symbol
  AND path.start_lead_identity IS lookup.identity
"#;

pub(crate) fn frontier_completion_sql() -> String {
    FRONTIER_COMPLETION_SQL.replace(
        "?3",
        &super::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference,
        )
        .to_string(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedGenericFormalDefaultRow {
    pub(crate) owner_definition: i64,
    pub(crate) ordinal: i64,
    pub(crate) default_slot: i64,
}

pub(crate) const GENERIC_FORMAL_DEFAULTS_BY_OWNER_SQL: &str = "SELECT owner_definition, ordinal, default_slot FROM resolution_generic_formal_defaults WHERE blob_id = ?1 AND owner_definition IN (SELECT value FROM json_each(?2)) ORDER BY owner_definition, ordinal";

// The semantic-site primary key selects one authored definition before its
// aliases; ordered child rows preserve the exact binary-owner route.
pub(crate) const JVM_ALIASES_BY_DEFINITION_SQL: &str = "SELECT definition.semantic_key, alias.alias, alias.member_name, alias.kind, alias.status,
    (SELECT json_group_array(spelling) FROM
       (SELECT spelling FROM resolution_jvm_alias_owner_segments segment
        WHERE segment.blob_id=alias.blob_id AND segment.alias=alias.alias ORDER BY ordinal))
    FROM json_each(?2) request
    CROSS JOIN resolution_semantic_sites definition
      ON definition.blob_id=?1 AND definition.semantic_key=request.value AND definition.semantic_role='definition'
    CROSS JOIN resolution_jvm_aliases alias
      ON alias.blob_id=definition.blob_id AND alias.declaration_site=definition.source_site
    ORDER BY definition.semantic_key, alias.alias";
