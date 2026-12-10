//! Immutable publication witnesses and canonical manifest counts.
use brokk_bifrost_core::analyzer::Language;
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
#[macro_export]
macro_rules! resolution_bundle_families {
    ($macro:ident) => {
        $macro! {
            root_imports => ("root_imports", "resolution_root_imports", "expected_root_import_count", "import_site, root_scope, anchor, position, kind, bound_name", 6, 1),
            root_import_segments => ("root_import_segments", "resolution_root_import_segments", "expected_root_import_segment_count", "import_site, position, segment", 3, 2),
            root_import_demands => ("root_import_demands", "resolution_root_import_demands", "expected_root_import_demand_count", "import_site, namespace, name, target_kind, target_reference, target_name", 6, 3),
            rust_reference_contexts => ("rust_reference_contexts", "resolution_rust_reference_contexts", "expected_rust_reference_context_count", "semantic_key, source_site, source_occurrence, module_context, module_declaration, cfg_condition", 6, 1),
            rust_impl_declarations => ("rust_impl_declarations", "resolution_rust_impl_declarations", "expected_rust_impl_declaration_count", "declaration, enclosing_scope", 2, 1),
            rust_declaration_authorities => ("rust_declaration_authorities", "resolution_rust_declaration_authorities", "expected_rust_declaration_authority_count", "semantic_key, source_site, declaration, visibility, module_context, module_declaration, cfg_condition, activation_reason", 8, 1),
            semantic_catalog => ("semantic_catalog", "resolution_semantic_catalog", "expected_semantic_catalog_count", "local_key, identity_digest, shared_identity, import_source_site, import_start_byte, import_end_byte, import_route_kind", 7, 1),
            node_catalog => ("node_catalog", "resolution_node_catalog", "expected_node_catalog_count", "local_key, identity_digest, source_scope, kind, semantic_local_key, semantic_shared_identity, target_local_key, target_boundary_key", 8, 1),
            package_references => ("package_references", "resolution_package_references", "expected_package_reference_count", "token_key, reference_key, domain_key, choice_key, source_site, root_scope_key, namespace, lookup_key", 8, 2),
            package_members => ("package_members", "resolution_package_members", "expected_package_member_count", "token_key, definition_key, domain_key, source_site, root_scope_key, namespace, lookup_key", 7, 2),
            go_package_imports => ("go_package_imports", "resolution_go_package_imports", "expected_go_package_import_count", "definition_key, source_site, file_scope_key, spelling_choice_key, start_byte, end_byte, kind", 7, 1),
            contract_references => ("contract_references", "resolution_contract_references", "expected_contract_reference_count", "definition, member_kind, position, reference_site", 4, 3),
            path_endpoint_headers => ("path_endpoint_headers", "resolution_path_endpoint_headers", "expected_path_endpoint_header_count", "direction, identity_id, symbol_fixed_count, open_tail", 4, 4),
            path_terminal_headers => ("path_terminal_headers", "resolution_path_terminal_headers", "expected_path_terminal_header_count", "direction, identity_id, symbol_fixed_count", 3, 3),
            reference_lookup_identities => ("reference_lookup_identities", "resolution_reference_lookup_identities", "expected_reference_lookup_identity_count", "semantic_key, identity_id", 2, 1),
            root_route_segments => ("root_route_segments", "resolution_root_route_segments", "expected_root_route_segment_count", "path_key, position, segment, terminal_spelling, reference_source_site, reference_start_byte, reference_end_byte", 7, 2),
            rust_reverse_gap_candidates => ("rust_reverse_gap_candidates", "resolution_rust_reverse_gap_candidates", "expected_rust_reverse_gap_candidate_count", "site, candidate_name, namespace", 3, 3),
            semantic_sites => ("semantic_sites", "resolution_semantic_sites", "expected_semantic_site_count", "source_site, namespace, semantic_role, semantic_key", 4, 1),
            additional_definition_namespaces => ("additional_definition_namespaces", "resolution_additional_definition_namespaces", "expected_additional_definition_namespace_count", "definition_semantic_key, namespace, hoisting", 3, 2),
            definition_unit_crosswalks => ("definition_unit_crosswalks", "resolution_definition_unit_crosswalks", "expected_definition_unit_crosswalk_count", "definition_semantic_key, unit_key, identity_digest", 3, 1),
            declaration_visibility_properties => ("declaration_visibility_properties", "resolution_declaration_visibility_properties", "expected_declaration_visibility_property_count", "definition_semantic_key, visibility", 2, 1),
            declaration_access_boundaries => ("declaration_access_boundaries", "resolution_declaration_access_boundaries", "expected_declaration_access_boundary_count", "definition_semantic_key, boundary_kind, package_region, template_semantic_key", 4, 1),
            member_scope_properties => ("member_scope_properties", "resolution_member_scope_properties", "expected_member_scope_property_count", "definition_semantic_key, scope_head_node_key, scope_kind, type_coverage, type_open_reason", 5, 2),
            member_owner_properties => ("member_owner_properties", "resolution_member_owner_properties", "expected_member_owner_property_count", "definition_semantic_key, owner_definition_semantic_key, owner_scope_head_node_key, member_name, member_kind, member_access, qualifier_compatibility", 7, 7),
            structural_trait_impls => ("structural_trait_impls", "resolution_rust_structural_trait_impls", "expected_structural_trait_impl_count", "relation_key, trait_terminal_spelling, impl_site, impl_start_byte, impl_end_byte", 5, 1),
            trait_implementations => ("trait_implementations", "resolution_trait_implementations", "expected_trait_implementation_count", "relation_key, side, position, segment, terminal_spelling, impl_site, impl_start_byte, impl_end_byte", 8, 3),
            inherent_implementations => ("inherent_implementations", "resolution_inherent_implementations", "expected_inherent_implementation_count", "relation_key, position, segment, terminal_spelling, impl_site, impl_start_byte, impl_end_byte, impl_declaration_id", 8, 2),
            typed_fact_lookups => ("typed_fact_lookups", "resolution_typed_fact_lookups", "expected_typed_fact_lookup_count", "relation, identity_id", 2, 2),
            call_argument_lists => ("call_argument_lists", "resolution_call_argument_lists", "expected_call_argument_list_count", "call_site, list_ordinal", 2, 2),
            call_arguments => ("call_arguments", "resolution_call_arguments", "expected_call_argument_count", "call_site, list_ordinal, ordinal, value_semantic_key, label", 5, 3),
            named_argument_labels => ("named_argument_labels", "resolution_named_argument_labels", "expected_named_argument_label_count", "call_site, reference_site, label", 3, 2),
            callable_parameter_lists => ("callable_parameter_lists", "resolution_callable_parameter_lists", "expected_callable_parameter_list_count", "callable_site, list_ordinal, contextual", 3, 2),
            callable_parameter_semantics => ("callable_parameter_semantics", "resolution_callable_parameter_semantics", "expected_callable_parameter_semantics_count", "callable_site, parameter_site, list_ordinal, ordinal, label, has_default", 6, 3),
            extension_receivers => ("extension_receivers", "resolution_extension_receivers", "expected_extension_receiver_count", "callable_site, receiver_type_semantic_key", 2, 1),
            import_selectors => ("import_selectors", "resolution_import_selectors", "expected_import_selector_count", "site, kind, source_name, local_name", 4, 1),
            invocation_roles => ("invocation_roles", "resolution_invocation_roles", "expected_invocation_role_count", "site, role, receiver_semantic_key, result_semantic_key", 4, 1),
            jvm_aliases => ("jvm_aliases", "resolution_jvm_aliases", "expected_jvm_alias_count", "alias, declaration_site, member_name, kind, is_static, parameter_count, status", 7, 1),
            jvm_alias_owner_segments => ("jvm_alias_owner_segments", "resolution_jvm_alias_owner_segments", "expected_jvm_alias_owner_segment_count", "alias, ordinal, spelling", 3, 2),
            package_object_exports => ("package_object_exports", "resolution_package_object_exports", "expected_package_object_export_count", "package_object_site, member_site, package_scope_node_key", 3, 2),
            package_routes => ("package_routes", "resolution_package_routes", "expected_package_route_count", "package_scope_node_key, declaration_site, placement_gap_site", 3, 1),
            package_route_segments => ("package_route_segments", "resolution_package_route_segments", "expected_package_route_segment_count", "package_scope_node_key, ordinal, spelling", 3, 2),
            singleton_relations => ("singleton_relations", "resolution_singleton_relations", "expected_singleton_relation_count", "declaration_site, enclosing_type_site, kind", 3, 1),
            csharp_friend_attributes => ("csharp_friend_attributes", "resolution_csharp_friend_attributes", "expected_csharp_friend_attribute_count", "site, scope, name_segments, identity_state, argument, parse_state, friend_name, has_public_key", 8, 1),
            extern_aliases => ("extern_aliases", "resolution_extern_aliases", "expected_extern_alias_count", "site, scope, name", 3, 1),
            compilation_imports => ("compilation_imports", "resolution_compilation_imports", "expected_compilation_import_count", "import_site", 1, 1),
            reference_package_contexts => ("reference_package_contexts", "resolution_reference_package_contexts", "expected_reference_package_context_count", "reference_site, prefixes", 2, 1),
            reference_execution_contexts => ("reference_execution_contexts", "resolution_reference_execution_contexts", "expected_reference_execution_context_count", "site, disposition, procedure_kind, initializer_is_static, callable_site", 5, 1),
            implicit_root_candidates => ("implicit_root_candidates", "resolution_implicit_root_candidates", "expected_implicit_root_candidate_count", "definition, reference, frontier", 3, 1),
            declaration_modifiers => ("declaration_modifiers", "resolution_declaration_modifiers", "expected_declaration_modifier_count", "definition, partial", 2, 1),
        }
    };
}

macro_rules! define_manifest_counts {
    ($($field:ident => ($name:literal, $table:literal, $count_column:literal, $columns:literal, $arity:literal, $key_arity:literal),)*) => {
        const MANIFEST_FAMILY_NAMES: &[&str] = &[$($name,)*];
        #[doc(hidden)]
        pub const RESOLUTION_MANIFEST_COUNT_COLUMNS: &[&str] = &{
            let header_count = ResolutionManifestFamilyIndex::reference_execution_contexts as usize;
            let mut columns = [""; ResolutionManifestFamilyIndex::FamilyCount as usize
                + BODY_MANIFEST_COLUMNS.len()];
            $(columns[family_count_position(ResolutionManifestFamilyIndex::$field as usize)] = $count_column;)*
            let mut index = 0;
            while index < BODY_MANIFEST_COLUMNS.len() {
                columns[header_count + index] = BODY_MANIFEST_COLUMNS[index];
                index += 1;
            }
            columns
        };

        #[allow(non_camel_case_types)]
        #[repr(usize)]
        #[derive(Clone, Copy)]
        pub enum ResolutionManifestFamilyIndex {
            $($field,)*
            FamilyCount,
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        #[doc(hidden)]
        pub struct ResolutionManifestCounts(
            [u64; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()],
        );

        impl ResolutionManifestCounts {
            #[doc(hidden)]
            pub const fn from_array(
                counts: [u64; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()],
            ) -> Self {
                Self(counts)
            }

            #[doc(hidden)]
            pub const fn get(&self, family_index: usize) -> u64 {
                self.0[family_index]
            }

            pub const fn values(&self) -> &[u64] {
                &self.0
            }

        }
    };
}

resolution_bundle_families!(define_manifest_counts);

use crate::resolution::vocabulary_codes::resolution_family_applies;

pub fn sparse_extension_family(name: &str) -> bool {
    matches!(name, "implicit_root_candidates" | "declaration_modifiers")
}

pub fn sparse_extension_count(index: usize) -> bool {
    index == family_count_position(ResolutionManifestFamilyIndex::implicit_root_candidates as usize)
        || index
            == family_count_position(ResolutionManifestFamilyIndex::declaration_modifiers as usize)
}

pub fn resolution_count_is_encoded(language: Language, index: usize, count: u64) -> bool {
    resolution_count_applies(language, index) && (!sparse_extension_count(index) || count != 0)
}

pub fn hash_manifest_count(
    hash: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
    label: &str,
    language: Language,
    index: usize,
    count: u64,
) {
    if resolution_count_is_encoded(language, index, count) {
        if sparse_extension_count(index) {
            hash.field("count_family", &(index as u64).to_be_bytes());
        }
        hash.field(label, &count.to_be_bytes());
    } else {
        assert_eq!(count, 0, "inapplicable resolution count");
    }
}

pub const fn family_count_position(index: usize) -> usize {
    let body_start = ResolutionManifestFamilyIndex::reference_execution_contexts as usize;
    if index < body_start {
        index
    } else {
        index + BODY_MANIFEST_COLUMNS.len()
    }
}

pub fn resolution_count_applies(language: Language, index: usize) -> bool {
    if RESOLUTION_MANIFEST_COUNT_COLUMNS[index] == "expected_binary_operation_count" {
        return resolution_family_applies(language, "binary_operations");
    }
    let body_start = ResolutionManifestFamilyIndex::reference_execution_contexts as usize;
    let body_end = body_start + BODY_MANIFEST_COLUMNS.len();
    if (body_start..body_end).contains(&index) {
        return true;
    }
    let family_index = if index < body_start {
        index
    } else {
        index - BODY_MANIFEST_COLUMNS.len()
    };
    MANIFEST_FAMILY_NAMES
        .get(family_index)
        .is_none_or(|family| resolution_family_applies(language, family))
}

// Expose the count questions selected readers actually ask; family order is
// owned solely by the descriptor above, not by this reader API inventory.
macro_rules! manifest_count_accessors {
    ($($field:ident),* $(,)?) => {
        impl ResolutionManifestCounts {
            $(#[doc(hidden)]
            pub const fn $field(&self) -> u64 {
                self.get(family_count_position(ResolutionManifestFamilyIndex::$field as usize))
            })*
        }
    };
}

manifest_count_accessors!(
    path_endpoint_headers,
    semantic_sites,
    member_scope_properties,
);

use crate::resolution::SharedNameId;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
use brokk_bifrost_store_api::error::{Result, StoreError};
use brokk_bifrost_store_api::selection::{SelectedResolutionStale, SelectedResolutionUnavailable};
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId;
use brokk_bifrost_store_api::{ObjectType, Oid};
#[derive(Debug)]
#[doc(hidden)]
pub enum SelectedResolutionOverlayInputsOutcome {
    Ready {
        masks: Vec<super::selection::SelectedResolutionOverlayMask>,
        content_mounts: Vec<super::selection::SelectedResolutionContentMountRequest>,
    },
    Cancelled,
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ResolutionCapsuleKey {
    host_content_oid: Oid,
    #[doc(hidden)]
    pub invocation: SourceOccurrenceId,
    #[doc(hidden)]
    pub definition_content_oid: Oid,
    #[doc(hidden)]
    pub selected_declaration: SourceDeclarationId,
    #[doc(hidden)]
    pub matched_arm_index: usize,
    producer_epoch: String,
}

impl ResolutionCapsuleKey {
    #[doc(hidden)]
    pub fn new(
        host_content_oid: Oid,
        invocation: SourceOccurrenceId,
        definition_content_oid: Oid,
        selected_declaration: SourceDeclarationId,
        matched_arm_index: usize,
        producer_epoch: String,
    ) -> Self {
        Self {
            host_content_oid,
            invocation,
            definition_content_oid,
            selected_declaration,
            matched_arm_index,
            producer_epoch,
        }
    }
}

impl ResolutionCapsuleKey {
    #[doc(hidden)]
    pub const fn host_content_oid(&self) -> Oid {
        self.host_content_oid
    }
    #[doc(hidden)]
    pub fn producer_epoch(&self) -> &str {
        &self.producer_epoch
    }
    pub fn digest(&self) -> [u8; 32] {
        let mut hash = CanonicalHasher::new(b"bifrost-resolution-capsule-content:v1");
        hash.field("host_content_oid", self.host_content_oid.as_bytes());
        hash.field("invocation", &self.invocation.get().to_be_bytes());
        hash.field(
            "definition_content_oid",
            self.definition_content_oid.as_bytes(),
        );
        hash.field(
            "selected_declaration",
            &self.selected_declaration.get().to_be_bytes(),
        );
        hash.field(
            "matched_arm_index",
            &u64::try_from(self.matched_arm_index)
                .expect("a matched arm index fits u64")
                .to_be_bytes(),
        );
        hash.field("producer_epoch", self.producer_epoch.as_bytes());
        hash.finish()
    }

    #[doc(hidden)]
    pub fn content_oid(&self) -> Result<Oid> {
        Oid::hash_object(ObjectType::Blob, &self.digest())
            .map_err(|error| StoreError::new(format!("hash resolution capsule content: {error}")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum ResolutionContentInput {
    Parsed {
        key: brokk_bifrost_core::gitblob::BlobKey,
        semantic_language: Language,
    },
    Capsule {
        key: ResolutionCapsuleKey,
        checkpoint_digest: [u8; 32],
        host_module_scope: ResolutionScopeId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct ResolutionContentWitness {
    #[doc(hidden)]
    pub owner: WorkspaceSnapshotId,
    #[doc(hidden)]
    pub blob_id: i64,
    #[doc(hidden)]
    pub key: brokk_bifrost_core::gitblob::BlobKey,
    #[doc(hidden)]
    pub manifest_digest: [u8; 32],
    manifest_counts: ResolutionManifestCounts,
    producer_epoch: String,
    #[doc(hidden)]
    pub logical_rows: u64,
    #[doc(hidden)]
    pub payload_bytes: u64,
    #[doc(hidden)]
    pub input: ResolutionContentInput,
}

impl ResolutionContentWitness {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        owner: WorkspaceSnapshotId,
        blob_id: i64,
        key: brokk_bifrost_core::gitblob::BlobKey,
        manifest_digest: [u8; 32],
        producer_epoch: String,
        logical_rows: u64,
        payload_bytes: u64,
        manifest_counts: ResolutionManifestCounts,
        input: ResolutionContentInput,
    ) -> Self {
        Self {
            owner,
            blob_id,
            key,
            manifest_digest,
            producer_epoch,
            logical_rows,
            payload_bytes,
            manifest_counts,
            input,
        }
    }

    #[doc(hidden)]
    pub fn owner(&self) -> &WorkspaceSnapshotId {
        &self.owner
    }
    #[doc(hidden)]
    pub const fn blob_id(&self) -> i64 {
        self.blob_id
    }
    #[doc(hidden)]
    pub const fn blob_oid(&self) -> Oid {
        self.key.oid
    }
    #[doc(hidden)]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }
    #[doc(hidden)]
    pub fn manifest_counts(&self) -> &ResolutionManifestCounts {
        &self.manifest_counts
    }
    #[doc(hidden)]
    pub fn producer_epoch(&self) -> &str {
        &self.producer_epoch
    }
    #[doc(hidden)]
    pub const fn logical_rows(&self) -> u64 {
        self.logical_rows
    }
    #[doc(hidden)]
    pub const fn payload_bytes(&self) -> u64 {
        self.payload_bytes
    }
    #[doc(hidden)]
    pub fn input(&self) -> &ResolutionContentInput {
        &self.input
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct PublishedResolutionContent {
    #[doc(hidden)]
    pub witness: ResolutionContentWitness,
    membership: Vec<([u8; 32], SharedNameId)>,
}

impl PublishedResolutionContent {
    #[doc(hidden)]
    pub fn new(
        witness: ResolutionContentWitness,
        membership: Vec<([u8; 32], SharedNameId)>,
    ) -> Self {
        Self {
            witness,
            membership,
        }
    }

    #[doc(hidden)]
    pub fn witness(&self) -> &ResolutionContentWitness {
        &self.witness
    }
    #[doc(hidden)]
    pub fn into_parts(self) -> (ResolutionContentWitness, Vec<([u8; 32], SharedNameId)>) {
        (self.witness, self.membership)
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub enum ResolutionContentPublicationOutcome {
    Ready(Box<PublishedResolutionContent>),
    Cancelled,
    Stale(SelectedResolutionStale),
    Unavailable(SelectedResolutionUnavailable),
}
