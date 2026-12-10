-- Catalog content identity for semantic-pack activation reuse (#14705).
--
-- Activation reuse keys on the catalog's content: a catalog id plus
-- catalog_semantic_state.mutation_epoch. The id names one catalog database
-- for its whole life. It is NULL here, because every new catalog is copied
-- from one template built from these statements; the first writable open
-- assigns a random id. A catalog with no id is never reused against.
--
-- The epoch must move on every write that can change a catalog answer.
-- Migration 0007 and later add triggers for packs, objects, shards,
-- selectors and generated productions. These triggers cover the remaining
-- content tables: rows derived from shards, generated-production inputs
-- and source identities, and exact Go source rows. Bookkeeping (leases,
-- pins, activations, install reservations, absence receipts and shard
-- validation receipts) is exempt, as the catalog db test
-- every_content_table_bumps_the_mutation_epoch states table by table.
-- BREAKING: older binaries refuse this catalog through the user_version fence.
ALTER TABLE catalog_semantic_state ADD COLUMN catalog_id TEXT
 CHECK(catalog_id IS NULL OR (length(catalog_id) = 32 AND catalog_id NOT GLOB '*[^0-9a-f]*'));
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_identities_insert AFTER INSERT ON catalog_anonymous_callable_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_identities_delete AFTER DELETE ON catalog_anonymous_callable_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_identities_update AFTER UPDATE ON catalog_anonymous_callable_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_identity_anchors_insert AFTER INSERT ON catalog_anonymous_callable_identity_anchors
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_identity_anchors_delete AFTER DELETE ON catalog_anonymous_callable_identity_anchors
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_identity_anchors_update AFTER UPDATE ON catalog_anonymous_callable_identity_anchors
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_signature_shapes_insert AFTER INSERT ON catalog_anonymous_callable_signature_shapes
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_signature_shapes_delete AFTER DELETE ON catalog_anonymous_callable_signature_shapes
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_anonymous_callable_signature_shapes_update AFTER UPDATE ON catalog_anonymous_callable_signature_shapes
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_assembly_identities_insert AFTER INSERT ON catalog_assembly_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_assembly_identities_delete AFTER DELETE ON catalog_assembly_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_assembly_identities_update AFTER UPDATE ON catalog_assembly_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_callable_value_coverage_insert AFTER INSERT ON catalog_callable_value_coverage
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_callable_value_coverage_delete AFTER DELETE ON catalog_callable_value_coverage
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_callable_value_coverage_update AFTER UPDATE ON catalog_callable_value_coverage
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_callable_value_facts_insert AFTER INSERT ON catalog_callable_value_facts
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_callable_value_facts_delete AFTER DELETE ON catalog_callable_value_facts
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_callable_value_facts_update AFTER UPDATE ON catalog_callable_value_facts
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_collection_flows_insert AFTER INSERT ON catalog_collection_flows
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_collection_flows_delete AFTER DELETE ON catalog_collection_flows
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_collection_flows_update AFTER UPDATE ON catalog_collection_flows
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_conditional_type_refinements_insert AFTER INSERT ON catalog_conditional_type_refinements
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_conditional_type_refinements_delete AFTER DELETE ON catalog_conditional_type_refinements
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_conditional_type_refinements_update AFTER UPDATE ON catalog_conditional_type_refinements
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_members_insert AFTER INSERT ON catalog_declaration_members
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_members_delete AFTER DELETE ON catalog_declaration_members
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_members_update AFTER UPDATE ON catalog_declaration_members
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_names_insert AFTER INSERT ON catalog_declaration_names
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_names_delete AFTER DELETE ON catalog_declaration_names
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_names_update AFTER UPDATE ON catalog_declaration_names
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_relations_insert AFTER INSERT ON catalog_declaration_relations
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_relations_delete AFTER DELETE ON catalog_declaration_relations
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_relations_update AFTER UPDATE ON catalog_declaration_relations
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_types_insert AFTER INSERT ON catalog_declaration_types
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_types_delete AFTER DELETE ON catalog_declaration_types
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_declaration_types_update AFTER UPDATE ON catalog_declaration_types
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_deferred_yields_insert AFTER INSERT ON catalog_deferred_yields
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_deferred_yields_delete AFTER DELETE ON catalog_deferred_yields
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_deferred_yields_update AFTER UPDATE ON catalog_deferred_yields
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_package_files_insert AFTER INSERT ON catalog_exact_go_package_files
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_package_files_delete AFTER DELETE ON catalog_exact_go_package_files
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_package_files_update AFTER UPDATE ON catalog_exact_go_package_files
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_packages_insert AFTER INSERT ON catalog_exact_go_packages
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_packages_delete AFTER DELETE ON catalog_exact_go_packages
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_packages_update AFTER UPDATE ON catalog_exact_go_packages
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_source_files_insert AFTER INSERT ON catalog_exact_go_source_files
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_source_files_delete AFTER DELETE ON catalog_exact_go_source_files
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_source_files_update AFTER UPDATE ON catalog_exact_go_source_files
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_source_sets_insert AFTER INSERT ON catalog_exact_go_source_sets
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_source_sets_delete AFTER DELETE ON catalog_exact_go_source_sets
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_exact_go_source_sets_update AFTER UPDATE ON catalog_exact_go_source_sets
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_generated_source_identities_insert AFTER INSERT ON catalog_generated_source_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_generated_source_identities_delete AFTER DELETE ON catalog_generated_source_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_generated_source_identities_update AFTER UPDATE ON catalog_generated_source_identities
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_generator_rules_insert AFTER INSERT ON catalog_generator_rules
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_generator_rules_delete AFTER DELETE ON catalog_generator_rules
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_generator_rules_update AFTER UPDATE ON catalog_generator_rules
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_member_aliases_insert AFTER INSERT ON catalog_member_aliases
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_member_aliases_delete AFTER DELETE ON catalog_member_aliases
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_member_aliases_update AFTER UPDATE ON catalog_member_aliases
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_procedure_summaries_insert AFTER INSERT ON catalog_procedure_summaries
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_procedure_summaries_delete AFTER DELETE ON catalog_procedure_summaries
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_procedure_summaries_update AFTER UPDATE ON catalog_procedure_summaries
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_production_inputs_insert AFTER INSERT ON catalog_production_inputs
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_production_inputs_delete AFTER DELETE ON catalog_production_inputs
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_production_inputs_update AFTER UPDATE ON catalog_production_inputs
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_behaviors_insert AFTER INSERT ON catalog_runtime_behaviors
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_behaviors_delete AFTER DELETE ON catalog_runtime_behaviors
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_behaviors_update AFTER UPDATE ON catalog_runtime_behaviors
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_contract_payloads_insert AFTER INSERT ON catalog_runtime_contract_payloads
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_contract_payloads_delete AFTER DELETE ON catalog_runtime_contract_payloads
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_contract_payloads_update AFTER UPDATE ON catalog_runtime_contract_payloads
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_exposures_insert AFTER INSERT ON catalog_runtime_exposures
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_exposures_delete AFTER DELETE ON catalog_runtime_exposures
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_exposures_update AFTER UPDATE ON catalog_runtime_exposures
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_value_payloads_insert AFTER INSERT ON catalog_runtime_value_payloads
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_value_payloads_delete AFTER DELETE ON catalog_runtime_value_payloads
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_runtime_value_payloads_update AFTER UPDATE ON catalog_runtime_value_payloads
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_semantic_payload_families_insert AFTER INSERT ON catalog_semantic_payload_families
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_semantic_payload_families_delete AFTER DELETE ON catalog_semantic_payload_families
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_semantic_payload_families_update AFTER UPDATE ON catalog_semantic_payload_families
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_semantic_rows_indexed_shards_insert AFTER INSERT ON catalog_semantic_rows_indexed_shards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_semantic_rows_indexed_shards_delete AFTER DELETE ON catalog_semantic_rows_indexed_shards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_semantic_rows_indexed_shards_update AFTER UPDATE ON catalog_semantic_rows_indexed_shards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_type_forwards_insert AFTER INSERT ON catalog_type_forwards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_type_forwards_delete AFTER DELETE ON catalog_type_forwards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_type_forwards_update AFTER UPDATE ON catalog_type_forwards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
