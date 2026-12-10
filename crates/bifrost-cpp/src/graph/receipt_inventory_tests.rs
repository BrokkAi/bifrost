use super::VisibilityIndexData;

// Each field is explicitly tied to its replay test or to a non-lazy classification.
// The destructure makes additions a compile error until classified.
#[test]
fn visibility_data_inventory_requires_classification_of_new_fields() {
    fn inventory(data: &VisibilityIndexData) {
        let VisibilityIndexData {
            reads,
            visible_by_file,
            visible_by_identifier,
            global_field_internal_linkage,
            visible_source_files_by_root,
            alias_cells,
            visible_parser_alias_name_sets,
            parser_alias_target_matches,
            ordinary_type_import_cells,
            project_using_index,
            namespace_alias_sites,
            callable_reference_specs,
            structured_include_fact_cells,
            include_activation_cells,
            compile_proven_guard_cells,
            include_path_admission_cells,
            conditional_include_projection_cells,
            conditional_include_projection_index_build_count,
            conditional_include_projection_state_count,
            conditional_include_target_state_count,
            include_activation_build_count,
            using_donor_activation_count,
            using_namespace_lookup_count,
            using_name_candidate_inspection_count,
            callable_reference_spec_build_count,
            alias_source_parse_counts,
            visible_parser_alias_name_set_build_count,
            parser_alias_fallback_calls,
            parser_alias_fallback_files,
            parser_alias_source_parses,
            parser_alias_fallback_elapsed_micros,
            field_type_facts,
            structured_alias_targets,
            callable_comparables,
            class_definition_agreements,
            callable_metadata,
            comparable_name_declarations,
            indexed_structural_class_scopes,
            indexed_enclosing_owner_scopes,
            precise_parent_cache,
            c_tag_kind_cache,
            c_tag_complete_definition_cache,
            macro_event_cells,
            macro_event_name_sets,
            macro_include_protection_cells,
            macro_environment_checkpoints,
            macro_replacements,
            macro_local_binding_templates,
            macro_lexical_templates,
            macro_lexical_indexes,
            macro_replacement_bodies,
            macro_type_parameters,
            callable_parameter_macro_arities,
            macro_replacement_parse_count,
            macro_event_application_count,
            macro_environment_checkpoint_build_count,
            macro_environment_copy_count,
            macro_environment_request_count,
            cpp_template_metadata,
            cpp_template_families,
            eager_retained_bytes,
            qualified_candidate_inspections,
            target_preserving_type_resolution_count,
            visibility_identifier_lookup_count,
            visibility_identifier_batch_count,
        } = data;
        macro_rules! classify {
            ($field:ident, $reason:expr) => {{
                let _ = ($field, $reason);
            }};
        }
        classify!(reads, "read capability, no cached value");
        classify!(visible_by_file, "eager, cpp_visibility build receipt");
        classify!(visible_by_identifier, "eager, cpp_visibility build receipt");
        classify!(
            global_field_internal_linkage,
            "eager, cpp_visibility build receipt"
        );
        classify!(
            visible_source_files_by_root,
            "eager, cpp_visibility build receipt"
        );
        classify!(
            alias_cells,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            visible_parser_alias_name_sets,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            parser_alias_target_matches,
            "parser_alias_match_replays_across_captures"
        );
        classify!(
            ordinary_type_import_cells,
            "outer_visibility_cells_replay_across_captures + effective_using_projection_replays_across_captures"
        );
        classify!(
            project_using_index,
            "outer_visibility_cells_replay_across_captures"
        );
        classify!(
            namespace_alias_sites,
            "outer_visibility_cells_replay_across_captures + namespace_alias_inner_receipt_replays_without_other_reads"
        );
        classify!(
            callable_reference_specs,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            structured_include_fact_cells,
            "syntax_visibility_memos_replay_across_captures"
        );
        classify!(
            include_activation_cells,
            "syntax_visibility_memos_replay_across_captures"
        );
        classify!(
            compile_proven_guard_cells,
            "visibility_selected_memos_replay_across_captures"
        );
        classify!(
            include_path_admission_cells,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            conditional_include_projection_cells,
            "syntax_visibility_memos_replay_across_captures"
        );
        classify!(
            conditional_include_projection_index_build_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            conditional_include_projection_state_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            conditional_include_target_state_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            include_activation_build_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            using_donor_activation_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            using_namespace_lookup_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            using_name_candidate_inspection_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            callable_reference_spec_build_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            alias_source_parse_counts,
            "instrumentation only, no read dependencies"
        );
        classify!(
            visible_parser_alias_name_set_build_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            parser_alias_fallback_calls,
            "instrumentation only, no read dependencies"
        );
        classify!(
            parser_alias_fallback_files,
            "instrumentation only, no read dependencies"
        );
        classify!(
            parser_alias_source_parses,
            "instrumentation only, no read dependencies"
        );
        classify!(
            parser_alias_fallback_elapsed_micros,
            "instrumentation only, no read dependencies"
        );
        classify!(
            field_type_facts,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            structured_alias_targets,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            callable_comparables,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            class_definition_agreements,
            "class_agreement_replays_across_captures"
        );
        classify!(
            callable_metadata,
            "visibility_selected_memos_replay_across_captures"
        );
        classify!(
            comparable_name_declarations,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            indexed_structural_class_scopes,
            "syntax_visibility_memos_replay_across_captures"
        );
        classify!(
            indexed_enclosing_owner_scopes,
            "syntax_visibility_memos_replay_across_captures"
        );
        classify!(
            precise_parent_cache,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            c_tag_kind_cache,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            c_tag_complete_definition_cache,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            macro_event_cells,
            "outer_visibility_cells_replay_across_captures + nested_macro_cells_replay_across_captures"
        );
        classify!(
            macro_event_name_sets,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            macro_include_protection_cells,
            "visibility_selected_memos_replay_across_captures"
        );
        classify!(
            macro_environment_checkpoints,
            "outer_visibility_cells_replay_across_captures + nested_macro_cells_replay_across_captures"
        );
        classify!(
            macro_replacements,
            "macro_parse_memos_replay_across_captures"
        );
        classify!(
            macro_local_binding_templates,
            "macro_parse_memos_replay_across_captures"
        );
        classify!(
            macro_lexical_templates,
            "macro_lexical_template_replays_across_captures"
        );
        classify!(
            macro_lexical_indexes,
            "syntax_visibility_memos_replay_across_captures"
        );
        classify!(
            macro_replacement_bodies,
            "macro_parse_memos_replay_across_captures"
        );
        classify!(
            macro_type_parameters,
            "macro_parse_memos_replay_across_captures"
        );
        classify!(
            callable_parameter_macro_arities,
            "private_visibility_accessors_replay_across_captures"
        );
        classify!(
            macro_replacement_parse_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            macro_event_application_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            macro_environment_checkpoint_build_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            macro_environment_copy_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            macro_environment_request_count,
            "instrumentation only, no read dependencies"
        );
        classify!(cpp_template_metadata, "eager, cpp_visibility build receipt");
        classify!(cpp_template_families, "eager, cpp_visibility build receipt");
        classify!(
            eager_retained_bytes,
            "weight of the eager maps, computed from them, no read dependencies"
        );
        classify!(
            qualified_candidate_inspections,
            "instrumentation only, no read dependencies"
        );
        classify!(
            target_preserving_type_resolution_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            visibility_identifier_lookup_count,
            "instrumentation only, no read dependencies"
        );
        classify!(
            visibility_identifier_batch_count,
            "instrumentation only, no read dependencies"
        );
    }
    let _ = inventory as fn(&VisibilityIndexData);
}

#[test]
fn nested_visibility_inventory_requires_classification_of_new_fields() {
    fn using_inventory(index: &super::EffectiveUsingIndex) {
        let super::EffectiveUsingIndex {
            reads,
            projected_by_name,
        } = index;
        let _ = (reads, "read capability, no cached value");
        let _ = (
            projected_by_name,
            "effective_using_projection_cell_map_replays_across_captures",
        );
    }
    fn cell_inventory<T>(cell: &super::VisibilityCell<T>) {
        let super::VisibilityCell { memo, reads } = cell;
        let _ = (
            memo,
            "effective_using_projection_replays_across_captures, namespace_alias_inner_receipt_replays_without_other_reads, nested_macro_cells_replay_across_captures",
        );
        let _ = (reads, "read capability, no cached value");
    }
    let _ = using_inventory as fn(&super::EffectiveUsingIndex);
    let _ = cell_inventory::<()> as fn(&super::VisibilityCell<()>);
}
