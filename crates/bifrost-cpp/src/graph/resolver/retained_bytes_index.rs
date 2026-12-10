//! Accounting-only projections for visibility memo storage.
use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

fn heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}

fn arc_allocation<T>(value_bytes: usize) -> usize {
    brokk_bifrost_core::allocation_size::allocation_size(2 * size_of::<usize>() + size_of::<T>())
        + value_bytes.saturating_sub(size_of::<T>())
}

fn entry_bytes<T>(
    entry: &ReplayingMemoEntry<T, OpaqueReadReceipt>,
    value: &impl Fn(&T) -> usize,
) -> usize {
    size_of::<ReplayingMemoEntry<T, OpaqueReadReceipt>>()
        + entry.allocated_read_bytes(heap)
        + value(entry.value()).saturating_sub(size_of::<T>())
}

fn visibility_memo_bytes<K: Eq + Hash + Clone, V>(
    memo: &VisibilityMemo<K, V>,
    key: impl Fn(&K) -> usize,
    value: impl Fn(&V) -> usize,
) -> usize {
    memo.account(|cells| cells.weigh(key, |entry| entry_bytes(entry, &value)))
}

fn bounded_memo_bytes<K, V>(
    memo: &BoundedVisibilityMemo<K, V>,
    key: impl Fn(&K) -> usize,
    value: impl Fn(&V) -> usize,
) -> usize {
    memo.account(|map| {
        let map = map.lock().expect("C++ bounded visibility memo poisoned");
        brokk_bifrost_core::hash::allocated_table_slot_bytes::<(K, VisibilityEntry<V>)>(
            map.capacity(),
        ) + map
            .iter()
            .map(|(k, entry)| {
                key(k).saturating_sub(size_of::<K>())
                    + arc_allocation::<ReplayingMemoEntry<V, OpaqueReadReceipt>>(entry_bytes(
                        entry, &value,
                    ))
            })
            .sum::<usize>()
    })
}

fn once_bytes<T>(memo: &VisibilityOnce<T>, value: impl Fn(&T) -> usize) -> usize {
    memo.account(|cell| {
        cell.get().map_or(0, |entry| {
            arc_allocation::<ReplayingMemoEntry<T, OpaqueReadReceipt>>(entry_bytes(&entry, &value))
        })
    })
}

fn cell_bytes<T>(cell: &VisibilityCell<T>, value: impl Fn(&T) -> usize) -> usize {
    once_bytes(&cell.memo, value)
}

fn include_protection_bytes(memo: &IncludeProtectionMemo) -> usize {
    memo.account(|map| {
        let map = map.lock().expect("C++ include protection memo poisoned");
        brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
            ProjectFile,
            Arc<PoolSafeMemo<ReplayingMemoEntry<MacroIncludeProtection, OpaqueReadReceipt>>>,
        )>(map.capacity())
            + map
                .iter()
                .map(|(key, cell)| {
                    heap(key)
                        + arc_allocation::<
                            PoolSafeMemo<
                                ReplayingMemoEntry<MacroIncludeProtection, OpaqueReadReceipt>,
                            >,
                        >(size_of::<
                            PoolSafeMemo<
                                ReplayingMemoEntry<MacroIncludeProtection, OpaqueReadReceipt>,
                            >,
                        >())
                        + cell.get().map_or(0, |entry| {
                            arc_allocation::<
                                ReplayingMemoEntry<MacroIncludeProtection, OpaqueReadReceipt>,
                            >(entry_bytes(
                                &entry,
                                &RetainedBytes::retained_bytes,
                            ))
                        })
                })
                .sum::<usize>()
    })
}

// The shared read attribution belongs to the analyzer, not this index.
impl RetainedBytes for EffectiveUsingIndex {
    fn retained_bytes(&self) -> usize {
        let Self {
            reads: _,
            projected_by_name,
        } = self;
        size_of::<Self>()
            + visibility_memo_bytes(projected_by_name, RetainedBytes::retained_bytes, |cell| {
                size_of::<EffectiveUsingProjectionCell>()
                    + arc_allocation::<VisibilityCell<Arc<[OrdinaryTypeImport]>>>(
                        size_of::<VisibilityCell<Arc<[OrdinaryTypeImport]>>>()
                            + cell_bytes(cell, |items| {
                                size_of::<Arc<[OrdinaryTypeImport]>>()
                                    + brokk_bifrost_core::allocation_size::allocation_size(
                                        2 * size_of::<usize>()
                                            + std::mem::size_of_val(items.as_ref()),
                                    )
                                    + items.iter().map(heap).sum::<usize>()
                            }),
                    )
            })
    }
}

fn full<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes()
}

fn arc_value<T: RetainedBytes>(value: &Arc<T>) -> usize {
    size_of::<Arc<T>>() + arc_allocation::<T>(value.retained_bytes())
}

fn optional_arc_value<T: RetainedBytes>(value: &Option<Arc<T>>) -> usize {
    size_of::<Option<Arc<T>>>()
        + value
            .as_ref()
            .map_or(0, |value| arc_allocation::<T>(value.retained_bytes()))
}

fn arc_slice_heap<T: RetainedBytes>(items: &Arc<[T]>) -> usize {
    brokk_bifrost_core::allocation_size::allocation_size(
        2 * size_of::<usize>() + std::mem::size_of_val(items.as_ref()),
    ) + items.iter().map(heap).sum::<usize>()
}

fn arc_slice_value<T: RetainedBytes>(items: &Arc<[T]>) -> usize {
    size_of::<Arc<[T]>>() + arc_slice_heap(items)
}

/// An `Arc<VisibilityCell<T>>` and the value its cell holds.
fn arc_cell_value<T>(cell: &Arc<VisibilityCell<T>>, value: impl Fn(&T) -> usize) -> usize {
    size_of::<Arc<VisibilityCell<T>>>()
        + arc_allocation::<VisibilityCell<T>>(
            size_of::<VisibilityCell<T>>() + cell_bytes(cell, value),
        )
}

fn alias_cell_value(cell: &AliasCell) -> usize {
    size_of::<AliasCell>()
        + arc_allocation::<OnceLock<Box<[CppAlias]>>>(
            size_of::<OnceLock<Box<[CppAlias]>>>()
                + cell.get().map_or(0, |aliases| {
                    brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of_val(
                        aliases.as_ref(),
                    )) + aliases.iter().map(heap).sum::<usize>()
                }),
        )
}

fn conditional_projection_value(index: &Arc<ConditionalIncludeProjectionIndex>) -> usize {
    size_of::<Arc<ConditionalIncludeProjectionIndex>>()
        + arc_allocation::<ConditionalIncludeProjectionIndex>(
            size_of::<ConditionalIncludeProjectionIndex>()
                + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                    ProjectFile,
                    Arc<[ConditionalIncludeProjection]>,
                )>(index.capacity())
                + index
                    .iter()
                    .map(|(file, projections)| heap(file) + arc_slice_heap(projections))
                    .sum::<usize>(),
        )
}

fn optional_arc_slice_value<T: RetainedBytes>(value: &Option<Arc<[T]>>) -> usize {
    size_of::<Option<Arc<[T]>>>() + value.as_ref().map_or(0, arc_slice_heap)
}

// Every field is named so a new cache cannot be left out of the weight.
// `reads` is the analyzer's shared read attribution, not owned by this index.
impl RetainedBytes for VisibilityIndexData {
    fn retained_bytes(&self) -> usize {
        let Self {
            reads: _,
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
            #[cfg(any(test, feature = "test-support"))]
                conditional_include_projection_index_build_count: _,
            #[cfg(any(test, feature = "test-support"))]
                conditional_include_projection_state_count: _,
            #[cfg(any(test, feature = "test-support"))]
                conditional_include_target_state_count: _,
            #[cfg(any(test, feature = "test-support"))]
                include_activation_build_count: _,
            #[cfg(any(test, feature = "test-support"))]
                using_donor_activation_count: _,
            #[cfg(any(test, feature = "test-support"))]
                using_namespace_lookup_count: _,
            #[cfg(any(test, feature = "test-support"))]
                using_name_candidate_inspection_count: _,
            #[cfg(any(test, feature = "test-support"))]
                callable_reference_spec_build_count: _,
            #[cfg(any(test, feature = "test-support"))]
            alias_source_parse_counts,
            #[cfg(any(test, feature = "test-support"))]
                visible_parser_alias_name_set_build_count: _,
            parser_alias_fallback_calls: _,
            parser_alias_fallback_files: _,
            parser_alias_source_parses: _,
            parser_alias_fallback_elapsed_micros: _,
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
            #[cfg(any(test, feature = "test-support"))]
                macro_replacement_parse_count: _,
            #[cfg(any(test, feature = "test-support"))]
                macro_event_application_count: _,
            #[cfg(any(test, feature = "test-support"))]
                macro_environment_checkpoint_build_count: _,
            #[cfg(any(test, feature = "test-support"))]
                macro_environment_copy_count: _,
            #[cfg(any(test, feature = "test-support"))]
                macro_environment_request_count: _,
            cpp_template_metadata,
            cpp_template_families,
            eager_retained_bytes,
            #[cfg(any(test, feature = "test-support"))]
                qualified_candidate_inspections: _,
            #[cfg(any(test, feature = "test-support"))]
                target_preserving_type_resolution_count: _,
            #[cfg(any(test, feature = "test-support"))]
                visibility_identifier_lookup_count: _,
            #[cfg(any(test, feature = "test-support"))]
                visibility_identifier_batch_count: _,
        } = self;
        let eager = *eager_retained_bytes.get_or_init(|| {
            heap(visible_by_file)
                + heap(visible_by_identifier)
                + heap(global_field_internal_linkage)
                + heap(visible_source_files_by_root)
                + heap(cpp_template_metadata)
                + heap(cpp_template_families)
        });
        #[allow(unused_mut)]
        let mut bytes = size_of::<Self>()
            + eager
            + visibility_memo_bytes(alias_cells, full, alias_cell_value)
            + visibility_memo_bytes(visible_parser_alias_name_sets, full, arc_value)
            + visibility_memo_bytes(parser_alias_target_matches, full, full)
            + visibility_memo_bytes(ordinary_type_import_cells, full, arc_value)
            + once_bytes(project_using_index, arc_value)
            + visibility_memo_bytes(namespace_alias_sites, full, |cell| {
                arc_cell_value(cell, arc_value)
            })
            + visibility_memo_bytes(callable_reference_specs, full, optional_arc_value)
            + visibility_memo_bytes(structured_include_fact_cells, full, arc_slice_value)
            + visibility_memo_bytes(include_activation_cells, full, full)
            + visibility_memo_bytes(compile_proven_guard_cells, full, arc_value)
            + visibility_memo_bytes(include_path_admission_cells, full, full)
            + visibility_memo_bytes(
                conditional_include_projection_cells,
                full,
                conditional_projection_value,
            )
            + visibility_memo_bytes(field_type_facts, full, full)
            + visibility_memo_bytes(structured_alias_targets, full, full)
            + visibility_memo_bytes(callable_comparables, full, optional_arc_value)
            + visibility_memo_bytes(class_definition_agreements, full, full)
            + bounded_memo_bytes(callable_metadata, full, arc_value)
            + visibility_memo_bytes(comparable_name_declarations, full, full)
            + visibility_memo_bytes(indexed_structural_class_scopes, full, full)
            + visibility_memo_bytes(indexed_enclosing_owner_scopes, full, full)
            + visibility_memo_bytes(precise_parent_cache, full, full)
            + visibility_memo_bytes(c_tag_kind_cache, full, full)
            + visibility_memo_bytes(c_tag_complete_definition_cache, full, full)
            + visibility_memo_bytes(macro_event_cells, full, |cell| {
                arc_cell_value(cell, arc_slice_value)
            })
            + visibility_memo_bytes(macro_event_name_sets, full, arc_value)
            + include_protection_bytes(macro_include_protection_cells)
            + visibility_memo_bytes(macro_environment_checkpoints, full, |cell| {
                arc_cell_value(cell, arc_value)
            })
            + visibility_memo_bytes(macro_replacements, full, arc_value)
            + visibility_memo_bytes(macro_local_binding_templates, full, optional_arc_value)
            + visibility_memo_bytes(macro_lexical_templates, full, full)
            + bounded_memo_bytes(macro_lexical_indexes, full, arc_value)
            + visibility_memo_bytes(macro_replacement_bodies, full, optional_arc_value)
            + visibility_memo_bytes(macro_type_parameters, full, optional_arc_slice_value)
            + visibility_memo_bytes(callable_parameter_macro_arities, full, full);
        #[cfg(any(test, feature = "test-support"))]
        {
            bytes += heap(
                &*alias_source_parse_counts
                    .lock()
                    .expect("C++ alias source parse counts poisoned"),
            );
        }
        bytes
    }
}
