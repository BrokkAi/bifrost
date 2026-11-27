//! Canonical producer identity for complete durable resolution body families.

use super::resolution_prepare::{resolution_rows::*, typed_rows::*};
use crate::CancellationToken;

#[doc(hidden)]
pub const BODY_MANIFEST_COLUMNS: &[&str] = &[
    "expected_path_body_count",
    "expected_site_body_count",
    "expected_gap_body_count",
    "expected_gap_reason_count",
    "expected_type_frontier_count",
    "expected_type_transfer_count",
    "expected_type_component_count",
    "expected_type_production_count",
    "expected_declared_type_argument_count",
    "expected_type_argument_count",
    "expected_underlying_type_count",
    "expected_generic_type_alias_parameter_count",
    "expected_generic_formal_default_count",
    "expected_generic_formal_count",
    "expected_intrinsic_seed_count",
    "expected_intrinsic_seed_identity_count",
    "expected_binding_projection_count",
    "expected_qualified_route_count",
    "expected_declaration_type_count",
    "expected_deferred_member_owner_count",
    "expected_construction_requirement_count",
    "expected_supertype_count",
    "expected_definition_property_gap_count",
    "expected_call_obligation_count",
    "expected_callable_signature_count",
    "expected_callable_parameter_owner_count",
    "expected_binary_operation_count",
    "expected_capsule_input_count",
    "expected_capsule_declaration_count",
    "expected_capsule_reference_context_count",
];

/// The fixed-schema byte encoding that the complete-bundle digests hash.
///
/// A family's name selects its row schema, so a cell carries only its value:
/// fixed-width scalars as their big-endian bytes, variable-length values behind
/// a `u64` length, and a one-byte tag where a value has variants. That keeps
/// the encoding injective for each schema. Repeating column and type labels in
/// every cell multiplied the hashed bytes several times over and made hashing
/// the largest cost of preparing a large bundle (#9628).
pub(super) mod compact {
    use sha2::{Digest, Sha256};

    pub(in super::super) fn put_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_be_bytes());
    }

    pub(in super::super) fn put_len(out: &mut Vec<u8>, len: usize) {
        put_u64(
            out,
            u64::try_from(len).expect("usize fits u64 on supported targets"),
        );
    }

    pub(in super::super) fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
        put_len(out, value.len());
        out.extend_from_slice(value);
    }

    pub(in super::super) fn digest(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    /// SHA-256 over a stream of compact encodings, fed in large chunks.
    pub(in super::super) struct StreamHasher {
        sha: Sha256,
        buffer: Vec<u8>,
    }

    impl StreamHasher {
        const FLUSH_BYTES: usize = 1 << 16;

        pub(in super::super) fn new(domain: &[u8]) -> Self {
            let mut hasher = Self {
                sha: Sha256::new(),
                buffer: Vec::with_capacity(Self::FLUSH_BYTES * 2),
            };
            put_bytes(hasher.buffer(), domain);
            hasher
        }

        /// The pending bytes; callers append one compact encoding at a time.
        pub(in super::super) fn buffer(&mut self) -> &mut Vec<u8> {
            if self.buffer.len() >= Self::FLUSH_BYTES {
                self.sha.update(&self.buffer);
                self.buffer.clear();
            }
            &mut self.buffer
        }

        pub(in super::super) fn finish(mut self) -> [u8; 32] {
            self.sha.update(&self.buffer);
            self.sha.finalize().into()
        }
    }
}

use compact::{StreamHasher, put_bytes, put_len};

trait CanonicalCell {
    fn encode(
        &self,
        out: &mut Vec<u8>,
        shared: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Option<()>;
}
impl CanonicalCell for i64 {
    fn encode(&self, out: &mut Vec<u8>, _: &[[u8; 32]], _: &CancellationToken) -> Option<()> {
        out.extend_from_slice(&self.to_be_bytes());
        Some(())
    }
}
impl CanonicalCell for u8 {
    fn encode(&self, out: &mut Vec<u8>, _: &[[u8; 32]], _: &CancellationToken) -> Option<()> {
        out.push(*self);
        Some(())
    }
}
impl CanonicalCell for bool {
    fn encode(&self, out: &mut Vec<u8>, _: &[[u8; 32]], _: &CancellationToken) -> Option<()> {
        out.push(u8::from(*self));
        Some(())
    }
}
impl CanonicalCell for u32 {
    fn encode(&self, out: &mut Vec<u8>, shared: &[[u8; 32]], _: &CancellationToken) -> Option<()> {
        out.extend_from_slice(&shared[*self as usize]);
        Some(())
    }
}
impl CanonicalCell for String {
    fn encode(&self, out: &mut Vec<u8>, _: &[[u8; 32]], _: &CancellationToken) -> Option<()> {
        put_bytes(out, self.as_bytes());
        Some(())
    }
}
impl<T: CanonicalCell> CanonicalCell for Option<T> {
    fn encode(
        &self,
        out: &mut Vec<u8>,
        shared: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Option<()> {
        match self {
            Some(value) => {
                out.push(1);
                value.encode(out, shared, cancellation)?;
            }
            None => out.push(0),
        }
        Some(())
    }
}
impl CanonicalCell for PathBodyToken {
    fn encode(
        &self,
        out: &mut Vec<u8>,
        shared: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Option<()> {
        match self {
            Self::Open => out.push(0),
            Self::Close => out.push(1),
            Self::Null => out.push(2),
            Self::Int(value) => {
                out.push(3);
                value.encode(out, shared, cancellation)?;
            }
            Self::Shared(slot) => {
                out.push(4);
                slot.encode(out, shared, cancellation)?;
            }
            Self::Text(value) => {
                out.push(5);
                put_bytes(out, value.as_bytes());
            }
        }
        Some(())
    }
}
impl<T: CanonicalCell> CanonicalCell for Vec<T> {
    fn encode(
        &self,
        out: &mut Vec<u8>,
        shared: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Option<()> {
        put_len(out, self.len());
        for value in self {
            if cancellation.is_cancelled() {
                return None;
            }
            value.encode(out, shared, cancellation)?;
        }
        Some(())
    }
}
impl CanonicalCell for (PathBodyToken, bool) {
    fn encode(
        &self,
        out: &mut Vec<u8>,
        shared: &[[u8; 32]],
        cancellation: &CancellationToken,
    ) -> Option<()> {
        self.0.encode(out, shared, cancellation)?;
        self.1.encode(out, shared, cancellation)
    }
}

macro_rules! canonical_row {
    ($ty:ty, $($field:ident),+ $(,)?) => {
        impl CanonicalCell for $ty {
            fn encode(&self, out: &mut Vec<u8>, shared: &[[u8; 32]], cancellation: &CancellationToken) -> Option<()> {
                $(self.$field.encode(out, shared, cancellation)?;)+
                Some(())
            }
        }
    };
}
canonical_row!(PreparedRootEndpoint, symbols, open_tail);
canonical_row!(
    PreparedPathRow,
    path,
    start_node,
    start_lead_local,
    start_lead_shared,
    start_lead_scoped,
    end_node,
    end_lead_local,
    end_lead_shared,
    end_lead_scoped,
    root_terminal,
    root_endpoint,
    body
);
canonical_row!(
    PreparedSiteRow,
    site,
    role,
    namespace,
    site_kind,
    start_byte,
    end_byte,
    unqualified,
    owner,
    prefix,
    receiver_origin,
    go_spelling_namespace,
    go_definition_namespaces,
    go_package_qualifier
);
canonical_row!(PreparedGapRow, covers, subject, lookup, gap, reason);
canonical_row!(PreparedGapReasonRow, reason, site, origin);
canonical_row!(PreparedTypeFrontierRow, slot, role, identity_reference);
canonical_row!(
    PreparedTypeTransferRow,
    source_slot,
    rule,
    target_slot,
    kind,
    indirection_delta,
    reference_indirection_delta,
    value_transform,
    completion
);
canonical_row!(
    PreparedBinaryOperationRow,
    output_slot,
    left_slot,
    right_slot,
    operator
);
canonical_row!(
    PreparedTypeProductionRow,
    output_slot,
    element_slot,
    constructor,
    length_token
);
canonical_row!(
    PreparedTypeComponentRow,
    container_slot,
    constructor,
    kind,
    component_slot
);
canonical_row!(
    PreparedDeclaredTypeArgumentRow,
    owner_slot,
    ordinal,
    argument_slot
);
canonical_row!(
    PreparedTypeArgumentRow,
    application_slot,
    ordinal,
    argument_slot,
    indirection_delta,
    reference_indirection_delta
);
canonical_row!(
    PreparedGenericTypeAliasParameterRow,
    alias_definition,
    ordinal,
    parameter_definition,
    target_slot,
    indirection_delta,
    reference_indirection_delta
);
canonical_row!(
    PreparedGenericFormalRow,
    owner_definition,
    ordinal,
    parameter_definition
);
canonical_row!(PreparedUnderlyingTypeRow, definition, slot);
canonical_row!(
    PreparedIntrinsicSeedRow,
    slot,
    kind,
    spelling,
    possible_values,
    completion
);
canonical_row!(PreparedIntrinsicSeedIdentityRow, identity, slot);
canonical_row!(PreparedBindingProjectionRow, reference, output_slot, kind);
canonical_row!(
    PreparedQualifiedRouteRow,
    reference,
    precedence_ordinal,
    qualifier_slot,
    lookup,
    source_lookup,
    namespace,
    projection_output_slot,
    projection_kind,
    coarse_gap_reason
);
canonical_row!(PreparedDeclarationTypeRow, definition, role, slot);
canonical_row!(
    PreparedDeferredMemberOwnerRow,
    definition,
    seq,
    lookup,
    body
);
canonical_row!(
    PreparedConstructionRequirementRow,
    definition,
    required_owner_definition,
    kind
);
canonical_row!(
    PreparedSupertypeRow,
    definition,
    reference,
    frontier,
    kind,
    parent_ordinal
);
canonical_row!(
    PreparedDefinitionPropertyGapRow,
    definition,
    seq,
    kind,
    frontier,
    reason,
    site
);
canonical_row!(
    PreparedCallObligationRow,
    callee_reference,
    call,
    receiver_slot,
    result_slot,
    explicit_type_argument_count,
    applicability_reason,
    argument_slots,
    type_argument_slots,
    eligible_rules,
    completion
);
canonical_row!(PreparedCallableSignatureRow, definition, body);
canonical_row!(
    PreparedCallableParameterOwnerRow,
    parameter_definition,
    signature_definition
);

fn family<T: CanonicalCell>(
    hash: &mut StreamHasher,
    name: &str,
    rows: &[T],
    shared: &[[u8; 32]],
    cancellation: &CancellationToken,
) -> Option<()> {
    let mut digests = Vec::with_capacity(rows.len());
    let mut row_bytes = Vec::new();
    for row in rows {
        if cancellation.is_cancelled() {
            return None;
        }
        row_bytes.clear();
        row.encode(&mut row_bytes, shared, cancellation)?;
        digests.push(compact::digest(&row_bytes));
    }
    // Canonical order follows the complete producer row, not first-use interning.
    let digests = super::resolution::cancellable_sort_by(digests, Ord::cmp, cancellation)?;
    put_bytes(hash.buffer(), name.as_bytes());
    put_len(hash.buffer(), digests.len());
    for digest in digests {
        if cancellation.is_cancelled() {
            return None;
        }
        hash.buffer().extend_from_slice(&digest);
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn complete_body_digest_with_context(
    language: brokk_bifrost_core::analyzer::Language,
    contexts: &[super::resolution::PreparedResolutionRow],
    headers: [u8; 32],
    paths: &PreparedPathRows,
    sites: &[PreparedSiteRow],
    typed: &PreparedTypedRows,
    gaps: &PreparedGapRows,
    recipes: &[PreparedLookupRecipeRow],
    membership: &[[u8; 32]],
    cancellation: &CancellationToken,
) -> Option<[u8; 32]> {
    let digest = complete_body_digest(
        headers,
        paths,
        sites,
        typed,
        gaps,
        recipes,
        membership,
        cancellation,
    )?;
    if language != brokk_bifrost_core::analyzer::Language::Java {
        assert!(contexts.is_empty());
        return Some(digest);
    }
    let mut hash = StreamHasher::new(b"bifrost-java-reference-execution-body:v2");
    hash.buffer().extend_from_slice(&digest);
    put_len(hash.buffer(), contexts.len());
    for row in contexts {
        if cancellation.is_cancelled() {
            return None;
        }
        row.encode(hash.buffer());
    }
    Some(hash.finish())
}

// Keep the content families separate so the digest binds each one.
#[allow(clippy::too_many_arguments)]
pub(super) fn complete_body_digest(
    headers: [u8; 32],
    paths: &PreparedPathRows,
    sites: &[PreparedSiteRow],
    typed: &PreparedTypedRows,
    gaps: &PreparedGapRows,
    recipes: &[PreparedLookupRecipeRow],
    membership: &[[u8; 32]],
    cancellation: &CancellationToken,
) -> Option<[u8; 32]> {
    let mut hash = StreamHasher::new(b"bifrost-complete-resolution-content:v2");
    hash.buffer().extend_from_slice(&headers);
    family(&mut hash, "paths", &paths.rows, &paths.shared, cancellation)?;
    family(&mut hash, "sites", sites, &[], cancellation)?;
    family(&mut hash, "gaps", &gaps.rows, &gaps.shared, cancellation)?;
    family(&mut hash, "gap_reasons", &gaps.reasons, &[], cancellation)?;
    macro_rules! typed_family { ($($name:ident),+ $(,)?) => {$({
        family(&mut hash, stringify!($name), &typed.$name, &typed.shared, cancellation)?;
    })+}; }
    typed_family!(
        type_frontiers,
        type_transfers,
        type_components,
        type_productions,
        declared_type_arguments,
        type_arguments,
        underlying_types,
        generic_type_alias_parameters,
        generic_formal_defaults,
        generic_formals,
        intrinsic_seeds,
        intrinsic_seed_identities,
        binding_projections,
        qualified_routes,
        declaration_types,
        deferred_member_owners,
        construction_requirements,
        supertypes,
        definition_property_gaps,
        call_obligations,
        callable_signatures,
        callable_parameter_owners
    );
    let members =
        super::resolution::cancellable_sort_by(membership.to_vec(), Ord::cmp, cancellation)?;
    put_len(hash.buffer(), members.len());
    for digest in members {
        if cancellation.is_cancelled() {
            return None;
        }
        hash.buffer().extend_from_slice(&digest);
    }
    let recipes = super::resolution::cancellable_sort_by(
        recipes.iter().collect::<Vec<_>>(),
        |left, right| left.identity_digest.cmp(&right.identity_digest),
        cancellation,
    )?;
    put_len(hash.buffer(), recipes.len());
    for recipe in recipes {
        if cancellation.is_cancelled() {
            return None;
        }
        let out = hash.buffer();
        out.extend_from_slice(&recipe.identity_digest);
        out.extend_from_slice(&recipe.semantic_language.to_be_bytes());
        out.extend_from_slice(&recipe.namespace.to_be_bytes());
        put_bytes(out, recipe.spelling.as_bytes());
    }
    // Empty and absent operator inventories have identical identity. Only
    // Rust rotates its producer token for this family; appending a nonempty
    // extension preserves all existing non-Rust body digests.
    if !typed.binary_operations.is_empty() {
        family(
            &mut hash,
            "binary_operations",
            &typed.binary_operations,
            &typed.shared,
            cancellation,
        )?;
    }
    Some(hash.finish())
}

pub(super) fn body_counts(
    paths: &PreparedPathRows,
    sites: &[PreparedSiteRow],
    typed: &PreparedTypedRows,
    gaps: &PreparedGapRows,
) -> [usize; BODY_MANIFEST_COLUMNS.len()] {
    [
        paths.rows.len(),
        sites.len(),
        gaps.rows.len(),
        gaps.reasons.len(),
        typed.type_frontiers.len(),
        typed.type_transfers.len(),
        typed.type_components.len(),
        typed.type_productions.len(),
        typed.declared_type_arguments.len(),
        typed.type_arguments.len(),
        typed.underlying_types.len(),
        typed.generic_type_alias_parameters.len(),
        typed.generic_formal_defaults.len(),
        typed.generic_formals.len(),
        typed.intrinsic_seeds.len(),
        typed.intrinsic_seed_identities.len(),
        typed.binding_projections.len(),
        typed.qualified_routes.len(),
        typed.declaration_types.len(),
        typed.deferred_member_owners.len(),
        typed.construction_requirements.len(),
        typed.supertypes.len(),
        typed.definition_property_gaps.len(),
        typed.call_obligations.len(),
        typed.callable_signatures.len(),
        typed.callable_parameter_owners.len(),
        typed.binary_operations.len(),
        0,
        0,
        0,
    ]
}

// One complete publication scans only the blob it just wrote. Warm admission
// reads the sealed totals and never repeats these body scans.
pub(super) const COMPLETE_PUBLICATION_COUNTS_SQL: &str =
    "SELECT (SELECT COUNT(*) FROM resolution_root_imports WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_root_import_segments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_root_import_demands WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_rust_reference_contexts WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_rust_impl_declarations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_rust_declaration_authorities WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_semantic_catalog WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_node_catalog WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_package_references WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_package_members WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_go_package_imports WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_contract_references WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_path_endpoint_headers WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_path_terminal_headers WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_reference_lookup_identities WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_root_route_segments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_rust_reverse_gap_candidates WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_semantic_sites WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_additional_definition_namespaces WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_definition_unit_crosswalks WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_declaration_visibility_properties WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_declaration_access_boundaries WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_member_scope_properties WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_member_owner_properties WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_rust_structural_trait_impls WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_trait_implementations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_inherent_implementations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_typed_fact_lookups WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_call_argument_lists WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_call_arguments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_named_argument_labels WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_callable_parameter_lists WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_callable_parameter_semantics WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_extension_receivers WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_import_selectors WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_invocation_roles WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_jvm_aliases WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_jvm_alias_owner_segments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_package_object_exports WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_package_routes WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_package_route_segments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_singleton_relations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_csharp_friend_attributes WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_extern_aliases WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_compilation_imports WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_reference_package_contexts WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_member_type_coverage WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_paths WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_sites WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_gaps WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_gap_reasons WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_type_frontiers WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_type_transfers WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_type_components WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_type_productions WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_declared_type_arguments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_type_arguments WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_underlying_types WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_generic_type_alias_parameters WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_generic_formal_defaults WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_generic_formals WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_intrinsic_seeds WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_intrinsic_seed_identities WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_binding_projections WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_qualified_routes WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_declaration_types WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_deferred_member_owners WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_construction_requirements WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_supertypes WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_definition_property_gaps WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_call_obligations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_callable_signatures WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_callable_parameter_owners WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_binary_operations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_capsule_inputs WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_capsule_declarations WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_capsule_reference_contexts WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_reference_execution_contexts WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_implicit_root_candidates WHERE blob_id = ?1),
       (SELECT COUNT(*) FROM resolution_declaration_modifiers WHERE blob_id = ?1)";

// This byte sum always runs, even when consistency validation is sampled.
pub(super) const COMPLETE_PUBLICATION_PAYLOAD_BYTES_SQL: &str = "SELECT (SELECT COALESCE(SUM(length(CAST(anchor AS BLOB)) + length(CAST(kind AS BLOB)) + coalesce(length(CAST(bound_name AS BLOB)),0)),0) FROM resolution_root_imports WHERE blob_id=?1)
       + (SELECT COALESCE(SUM(length(CAST(segment AS BLOB))),0) FROM resolution_root_import_segments WHERE blob_id=?1)
       + (SELECT COALESCE(SUM(length(CAST(name AS BLOB)) + coalesce(length(CAST(target_kind AS BLOB)),0) + coalesce(length(CAST(target_name AS BLOB)),0)),0) FROM resolution_root_import_demands WHERE blob_id=?1)
       +(SELECT COALESCE(SUM(COALESCE(length(CAST(cfg_condition AS BLOB)),0)),0) FROM resolution_rust_reference_contexts WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(visibility AS BLOB)),0) + COALESCE(length(CAST(cfg_condition AS BLOB)),0)),0) FROM resolution_rust_declaration_authorities WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(identity_digest AS BLOB)),0) + COALESCE(length(CAST(import_route_kind AS BLOB)),0)),0) FROM resolution_semantic_catalog WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(identity_digest AS BLOB)),0)),0) FROM resolution_node_catalog WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(namespace AS BLOB))),0) FROM resolution_package_references WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(namespace AS BLOB))),0) FROM resolution_package_members WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(kind AS BLOB))),0) FROM resolution_go_package_imports WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(direction AS BLOB)),0)),0) FROM resolution_path_endpoint_headers WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(direction AS BLOB)),0)),0) FROM resolution_path_terminal_headers WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(segment AS BLOB)),0) + COALESCE(length(CAST(terminal_spelling AS BLOB)),0)),0) FROM resolution_root_route_segments WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(candidate_name AS BLOB)),0) + COALESCE(length(CAST(namespace AS BLOB)),0)),0) FROM resolution_rust_reverse_gap_candidates WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(namespace AS BLOB)),0) + COALESCE(length(CAST(semantic_role AS BLOB)),0)),0) FROM resolution_semantic_sites WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(namespace AS BLOB)),0) + COALESCE(length(CAST(hoisting AS BLOB)),0)),0) FROM resolution_additional_definition_namespaces WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(identity_digest AS BLOB)),0)),0) FROM resolution_definition_unit_crosswalks WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(visibility AS BLOB)),0)),0) FROM resolution_declaration_visibility_properties WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(package_region AS BLOB)),0)),0) FROM resolution_declaration_access_boundaries WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(scope_kind AS BLOB))),0) FROM resolution_member_scope_properties WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(member_name AS BLOB)),0) + COALESCE(length(CAST(member_kind AS BLOB)),0) + COALESCE(length(CAST(member_access AS BLOB)),0) + COALESCE(length(CAST(qualifier_compatibility AS BLOB)),0)),0) FROM resolution_member_owner_properties WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(segment AS BLOB)),0) + COALESCE(length(CAST(terminal_spelling AS BLOB)),0)),0) FROM resolution_inherent_implementations WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(trait_terminal_spelling AS BLOB))),0) FROM resolution_rust_structural_trait_impls WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(side AS BLOB)),0) + COALESCE(length(CAST(segment AS BLOB)),0) + COALESCE(length(CAST(terminal_spelling AS BLOB)),0)),0) FROM resolution_trait_implementations WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(length_token AS BLOB)),0)),0) FROM resolution_type_productions WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(label AS BLOB)),0)),0) FROM resolution_call_arguments WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(label AS BLOB)),0)),0) FROM resolution_named_argument_labels WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(label AS BLOB)),0)),0) FROM resolution_callable_parameter_semantics WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(kind AS BLOB)),0) + COALESCE(length(CAST(source_name AS BLOB)),0) + COALESCE(length(CAST(local_name AS BLOB)),0)),0) FROM resolution_import_selectors WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(role AS BLOB)),0)),0) FROM resolution_invocation_roles WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(member_name AS BLOB)),0) + COALESCE(length(CAST(kind AS BLOB)),0) + COALESCE(length(CAST(status AS BLOB)),0)),0) FROM resolution_jvm_aliases WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(spelling AS BLOB)),0)),0) FROM resolution_jvm_alias_owner_segments WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(spelling AS BLOB)),0)),0) FROM resolution_package_route_segments WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(prefixes)),0) FROM resolution_reference_package_contexts WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(coverage AS BLOB)) + COALESCE(length(CAST(open_reason AS BLOB)),0)),0) FROM resolution_member_type_coverage WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(kind AS BLOB)),0)),0) FROM resolution_singleton_relations WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(body AS BLOB)),0) + COALESCE(length(CAST(end_fixed_key AS BLOB)),0)),0) FROM resolution_paths WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(completion AS BLOB)),0)),0) FROM resolution_type_transfers WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(spelling AS BLOB)),0) + COALESCE(length(CAST(possible_values AS BLOB)),0) + COALESCE(length(CAST(completion AS BLOB)),0)),0) FROM resolution_intrinsic_seeds WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(body AS BLOB)),0)),0) FROM resolution_deferred_member_owners WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(argument_slots AS BLOB)),0) + COALESCE(length(CAST(type_argument_slots AS BLOB)),0) + COALESCE(length(CAST(eligible_rules AS BLOB)),0) + COALESCE(length(CAST(completion AS BLOB)),0)),0) FROM resolution_call_obligations WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(body AS BLOB)),0)),0) FROM resolution_callable_signatures WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(host_content_oid AS BLOB)),0) + COALESCE(length(CAST(definition_content_oid AS BLOB)),0) + COALESCE(length(CAST(producer_epoch AS BLOB)),0) + COALESCE(length(CAST(derivation_digest AS BLOB)),0) + COALESCE(length(CAST(checkpoint_digest AS BLOB)),0)),0) FROM resolution_capsule_inputs WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(identifier AS BLOB)),0) + COALESCE(length(CAST(kind AS BLOB)),0)),0) FROM resolution_capsule_declarations WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(length(CAST(disposition AS BLOB)) + COALESCE(length(CAST(procedure_kind AS BLOB)),0)),0) FROM resolution_reference_execution_contexts WHERE blob_id = ?1)
       + (SELECT COALESCE(SUM(COALESCE(length(CAST(lang AS BLOB)),0) + COALESCE(length(CAST(semantic_language AS BLOB)),0) + COALESCE(length(CAST(producer_epoch AS BLOB)),0) + COALESCE(length(CAST(interior_digest AS BLOB)),0)),0) FROM resolution_fragment_interiors WHERE blob_id = ?1)";

/// Pre-write grouping bound. SQLite's JSONB element header uses at most nine
/// bytes (one tag plus a u64 payload length); integer payloads retain their
/// decimal spelling. Shared IDs are u32 values, not prepared interning slots.
/// The committed writer measures actual encoding lengths instead.
fn estimated_body_bytes(body: &[PathBodyToken], cancellation: &CancellationToken) -> Option<usize> {
    const MAX_JSONB_HEADER_BYTES: usize = 1 + std::mem::size_of::<u64>();
    let mut bytes = 0usize;
    for token in body {
        if cancellation.is_cancelled() {
            return None;
        }
        let cell = match token {
            PathBodyToken::Close => 0,
            PathBodyToken::Open | PathBodyToken::Null => MAX_JSONB_HEADER_BYTES,
            PathBodyToken::Int(value) => MAX_JSONB_HEADER_BYTES + value.to_string().len(),
            PathBodyToken::Shared(_) => MAX_JSONB_HEADER_BYTES + 1 + u32::MAX.to_string().len(),
            PathBodyToken::Text(value) => {
                MAX_JSONB_HEADER_BYTES + serde_json::to_string(value).expect("body text JSON").len()
            }
        };
        bytes = bytes.saturating_add(cell);
    }
    Some(bytes)
}

pub(super) fn estimated_body_payload_bytes(
    paths: &PreparedPathRows,
    typed: &PreparedTypedRows,
    cancellation: &CancellationToken,
) -> Option<usize> {
    let mut bytes = 0usize;
    for row in &typed.type_productions {
        if cancellation.is_cancelled() {
            return None;
        }
        bytes = bytes.saturating_add(row.length_token.as_ref().map_or(0, String::len));
    }
    for path in &paths.rows {
        if cancellation.is_cancelled() {
            return None;
        }
        bytes = bytes.saturating_add(estimated_body_bytes(&path.body, cancellation)?);
        if let Some(endpoint) = &path.root_endpoint {
            let mut builder = RootKeyBuilder::default();
            for (symbol, scoped) in &endpoint.symbols {
                if cancellation.is_cancelled() {
                    return None;
                }
                match symbol {
                    PathBodyToken::Int(local) => builder.push(Some(*local), None, *scoped),
                    PathBodyToken::Shared(_) => {
                        builder.push(None, Some(i64::from(u32::MAX)), *scoped)
                    }
                    symbol => panic!("a root prefix cell is a structured identity: {symbol:?}"),
                }
            }
            bytes = bytes.saturating_add(builder.finish().0.len());
        }
    }
    for row in &typed.type_transfers {
        if cancellation.is_cancelled() {
            return None;
        }
        if let Some(body) = &row.completion {
            bytes = bytes.saturating_add(estimated_body_bytes(body, cancellation)?);
        }
    }
    for row in &typed.intrinsic_seeds {
        if cancellation.is_cancelled() {
            return None;
        }
        bytes = bytes
            .saturating_add(row.spelling.len())
            .saturating_add(estimated_body_bytes(&row.possible_values, cancellation)?);
        if let Some(body) = &row.completion {
            bytes = bytes.saturating_add(estimated_body_bytes(body, cancellation)?);
        }
    }
    for row in &typed.deferred_member_owners {
        if cancellation.is_cancelled() {
            return None;
        }
        bytes = bytes.saturating_add(estimated_body_bytes(&row.body, cancellation)?);
    }
    for row in &typed.call_obligations {
        if cancellation.is_cancelled() {
            return None;
        }
        bytes = bytes
            .saturating_add(estimated_body_bytes(&row.argument_slots, cancellation)?)
            .saturating_add(estimated_body_bytes(
                &row.type_argument_slots,
                cancellation,
            )?)
            .saturating_add(estimated_body_bytes(&row.eligible_rules, cancellation)?);
        if let Some(body) = &row.completion {
            bytes = bytes.saturating_add(estimated_body_bytes(body, cancellation)?);
        }
    }
    for row in &typed.callable_signatures {
        if cancellation.is_cancelled() {
            return None;
        }
        bytes = bytes.saturating_add(estimated_body_bytes(&row.body, cancellation)?);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#7314: the C# visibility view counted stale-epoch interior rows for raw manifest accounting"
    )]
    fn raw_visibility_accounting_retires_old_producer_before_and_after_reopen() {
        use crate::analyzer::store::AnalyzerStore;
        use crate::analyzer::store::resolution::{
            csharp_trial_bundle_epoch, resolution_bundle_epoch,
        };
        use brokk_bifrost_core::analyzer::Language;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("visibility.sqlite3");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store
            .ensure_resolution_producer_epoch_value(
                "csharp",
                Language::CSharp,
                csharp_trial_bundle_epoch(),
            )
            .unwrap();
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute_batch(
                    r#"
            INSERT INTO blobs(id, blob_oid, lang, generation)
            VALUES(1, '1111111111111111111111111111111111111111', 'csharp', 0);
            INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package,
              stored_unit_count, range_count, signature_count, signature_metadata_count,
              supertype_count, child_count, import_statement_count, type_identifier_count,
              is_complete, declaration_visibility_version)
            VALUES(1, 'csharp', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, 1);
            INSERT INTO source_fact_manifests(blob_id, facts_version, source_bytes,
              occurrence_count, declaration_count, declaration_unit_count, node_count,
              role_count, occurrence_role_count, logical_rows, payload_bytes, publication_state)
            VALUES(1, 1, 1, 1, 1, 0, 0, 0, 0, 6, 6, 'building');
            INSERT INTO source_occurrence_arenas(blob_id, spans)
            VALUES(1, jsonb('[[0,1,1,1,0]]'));
            INSERT INTO source_declarations(blob_id, declaration_id, occurrence_id,
              start_byte, end_byte, start_line, end_line, provenance)
            VALUES(1, 0, 0, 0, 1, 1, 1, 0);
            INSERT INTO source_declaration_visibilities VALUES(1, 0, 'public');
            INSERT INTO source_native_declaration_bridges VALUES(1, 9, 0);
            INSERT INTO source_declaration_visibility_manifests VALUES(1, 1, 1, 1, 0);
            UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1;
        "#,
                )
            })
            .unwrap();
        let publish = |store: &AnalyzerStore, epoch: &'static str| {
            store.conn.execute(move |conn| {
                let tx = conn.transaction().unwrap();
                let _owner = crate::analyzer::store::sealed_families::Scope::new(&tx, crate::analyzer::store::sealed_families::Owner::Resolution);
                let cascade = crate::analyzer::store::sealed_families::CascadeDelete::new(&tx);
                tx.execute("DELETE FROM resolution_fragment_interiors WHERE blob_id=1", []).unwrap();
                drop(cascade);
                tx.execute("INSERT INTO resolution_fragment_interiors(blob_id, lang, semantic_language,
                  producer_epoch, interior_digest, expected_semantic_site_count,
                  expected_declaration_visibility_property_count, logical_rows, payload_bytes, publication_state)
                  VALUES(1, 'csharp', 'csharp', ?1, zeroblob(32), 1, 1, 3, 0, 'building')", [epoch]).unwrap();
                tx.execute("INSERT INTO resolution_semantic_sites VALUES(1, 9, 'type', 'definition', 0)", []).unwrap();
                // Accounting must work while the new interior is still building.
                let count: i64 = tx.query_row(COMPLETE_PUBLICATION_COUNTS_SQL, [1], |row| row.get(20)).unwrap();
                assert_eq!(count, 1);
                tx.execute("UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=1", []).unwrap();
                drop(_owner);
                tx.commit()
            }).unwrap();
        };
        let accounting = |store: &AnalyzerStore| {
            store
                .conn
                .execute(|conn| {
                    let count: i64 = conn
                        .query_row(COMPLETE_PUBLICATION_COUNTS_SQL, [1], |row| row.get(20))
                        .unwrap();
                    let bytes: i64 = conn
                        .query_row(COMPLETE_PUBLICATION_PAYLOAD_BYTES_SQL, [1], |row| {
                            row.get(0)
                        })
                        .unwrap();
                    Ok::<_, rusqlite::Error>((count, bytes))
                })
                .unwrap()
        };
        publish(&store, csharp_trial_bundle_epoch());
        let active_a = accounting(&store);
        assert_eq!(active_a.0, 1);
        store
            .ensure_resolution_producer_epoch("csharp", Language::CSharp)
            .unwrap();
        assert_eq!(accounting(&store), (0, active_a.1 - 6));
        drop(store);
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        assert_eq!(accounting(&store), (0, active_a.1 - 6));
        publish(&store, resolution_bundle_epoch(Language::CSharp));
        let epoch_bytes_delta = resolution_bundle_epoch(Language::CSharp).len() as i64
            - csharp_trial_bundle_epoch().len() as i64;
        assert_eq!(accounting(&store), (1, active_a.1 + epoch_bytes_delta));
    }

    #[test]
    #[hardwon(
        "#9002: review found the site-row prefix proof missing from the body digest, as da686f3b4f found the Go admission masks"
    )]
    fn admission_proof_changes_invalidate_the_complete_body_identity() {
        let reference = PreparedSiteRow {
            prefix: None,
            site: 1,
            role: 0,
            namespace: 6,
            site_kind: Some(0),
            start_byte: Some(0),
            end_byte: Some(1),
            unqualified: Some(1),
            owner: None,
            receiver_origin: None,
            go_spelling_namespace: Some(6),
            go_definition_namespaces: None,
            go_package_qualifier: false,
        };
        let digest = |site: &PreparedSiteRow| {
            complete_body_digest(
                [7; 32],
                &PreparedPathRows::default(),
                std::slice::from_ref(site),
                &PreparedTypedRows::default(),
                &PreparedGapRows::default(),
                &[],
                &[],
                &CancellationToken::default(),
            )
            .unwrap()
        };
        let original = digest(&reference);
        let mut qualifier = reference;
        qualifier.go_package_qualifier = true;
        assert_ne!(
            digest(&qualifier),
            original,
            "package admission changes answer authority"
        );
        let mut with_prefix = reference;
        with_prefix.prefix = Some(3);
        assert_ne!(
            digest(&with_prefix),
            original,
            "a published prefix proof is resolution evidence"
        );
        let mut proved_none = reference;
        proved_none.prefix = Some(-1);
        assert_ne!(
            digest(&proved_none),
            original,
            "a proved absence of prefix differs from an unpublished one"
        );
        let mut without_proof = reference;
        without_proof.go_spelling_namespace = None;
        assert_ne!(
            digest(&without_proof),
            original,
            "missing spelling proof is incomplete evidence"
        );
        let mut definition = PreparedSiteRow {
            prefix: None,
            site: 2,
            role: 1,
            namespace: 0,
            site_kind: None,
            start_byte: None,
            end_byte: None,
            unqualified: None,
            owner: None,
            receiver_origin: None,
            go_spelling_namespace: None,
            go_definition_namespaces: Some(1),
            go_package_qualifier: false,
        };
        let type_identity = digest(&definition);
        definition.namespace = 7;
        definition.go_definition_namespaces = Some(8);
        let package_identity = digest(&definition);
        definition.go_definition_namespaces = None;
        assert_ne!(
            digest(&definition),
            package_identity,
            "namespace eligibility is separately authenticated"
        );
        assert_ne!(type_identity, package_identity);
    }

    #[test]
    fn callable_parameter_owner_digest_is_order_independent_and_owner_sensitive() {
        let mut typed = PreparedTypedRows {
            callable_parameter_owners: vec![
                PreparedCallableParameterOwnerRow {
                    parameter_definition: 2,
                    signature_definition: 1,
                },
                PreparedCallableParameterOwnerRow {
                    parameter_definition: 4,
                    signature_definition: 3,
                },
            ],
            ..Default::default()
        };
        let digest = |typed: &PreparedTypedRows| {
            complete_body_digest(
                [7; 32],
                &PreparedPathRows::default(),
                &[],
                typed,
                &PreparedGapRows::default(),
                &[],
                &[],
                &CancellationToken::default(),
            )
            .unwrap()
        };
        let original = digest(&typed);
        typed.callable_parameter_owners.reverse();
        assert_eq!(digest(&typed), original);
        typed.callable_parameter_owners[0].signature_definition = 1;
        assert_ne!(digest(&typed), original);
    }

    #[test]
    #[hardwon("3da13ca2218b: resolution body identity changed with row or shared-intern order")]
    fn body_identity_is_independent_of_row_order_and_shared_intern_order() {
        // Independent 805a7b6e2a framing: an absent binary family must not
        // change identities for languages whose producer token did not move.
        assert_eq!(
            complete_body_digest(
                [0; 32],
                &PreparedPathRows::default(),
                &[],
                &PreparedTypedRows::default(),
                &PreparedGapRows::default(),
                &[],
                &[],
                &CancellationToken::default(),
            )
            .unwrap(),
            [
                73, 131, 23, 43, 249, 92, 199, 166, 117, 91, 224, 251, 87, 114, 255, 235, 46, 213,
                226, 155, 35, 17, 140, 87, 33, 218, 27, 35, 186, 27, 106, 237
            ]
        );
        let row = PreparedPathRow {
            path: 1,
            start_node: 2,
            start_lead_local: None,
            start_lead_shared: Some(0),
            start_lead_scoped: false,
            end_node: -1,
            end_lead_local: None,
            end_lead_shared: Some(1),
            end_lead_scoped: true,
            root_terminal: Some(1),
            root_import_activation: None,
            root_endpoint: Some(PreparedRootEndpoint {
                symbols: vec![(PathBodyToken::Shared(1), true)],
                open_tail: false,
            }),
            body: vec![
                PathBodyToken::Open,
                PathBodyToken::Shared(0),
                PathBodyToken::Open,
                PathBodyToken::Shared(1),
                PathBodyToken::Null,
                PathBodyToken::Close,
                PathBodyToken::Close,
            ],
        };
        let mut second = row.clone();
        second.path = 3;
        let original = PreparedPathRows {
            shared: vec![[1; 32], [2; 32]],
            rows: vec![row, second],
        };
        let digest = |paths: &PreparedPathRows| {
            complete_body_digest(
                [7; 32],
                paths,
                &[],
                &PreparedTypedRows::default(),
                &PreparedGapRows::default(),
                &[],
                &[[1; 32], [2; 32]],
                &CancellationToken::default(),
            )
            .unwrap()
        };
        let expected = digest(&original);
        let mut reordered = original.clone();
        reordered.rows.reverse();
        reordered.shared.reverse();
        for row in &mut reordered.rows {
            row.start_lead_shared = row.start_lead_shared.map(|slot| 1 - slot);
            row.end_lead_shared = row.end_lead_shared.map(|slot| 1 - slot);
            row.root_terminal = row.root_terminal.map(|slot| 1 - slot);
            for token in &mut row.body {
                if let PathBodyToken::Shared(slot) = token {
                    *slot = 1 - *slot;
                }
            }
            for (token, _) in &mut row.root_endpoint.as_mut().unwrap().symbols {
                if let PathBodyToken::Shared(slot) = token {
                    *slot = 1 - *slot;
                }
            }
        }
        assert_eq!(digest(&reordered), expected);
        reordered.rows[0].body[4] = PathBodyToken::Int(9);
        assert_ne!(
            digest(&reordered),
            expected,
            "a body-only change changes complete identity"
        );
    }
}

canonical_row!(
    PreparedGenericFormalDefaultRow,
    owner_definition,
    ordinal,
    default_slot
);
