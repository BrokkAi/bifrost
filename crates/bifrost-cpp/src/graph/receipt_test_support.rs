use super::*;

/// Invoke one actual private accessor, allowing its own memo receipt to be tested.
pub fn exercise(
    visibility: &VisibilityIndex<'_>,
    graph: &CppGraphSource<'_>,
    file: &ProjectFile,
    unit: &CodeUnit,
    case: &str,
) {
    match case {
        "alias_cells" => {
            visibility.canonical_alias_cell(visibility.cpp, file);
        }
        "visible_parser_alias_name_sets" => {
            visibility.visible_parser_alias_name_is_visible(file, "Alias");
        }
        "include_path_admission_cells" => {
            visibility.include_path_admission(file);
        }
        "field_type_facts" => {
            visibility.field_declared_type_fact(graph, unit);
        }
        "structured_alias_targets" => {
            visibility.structured_alias_target(graph, unit);
        }
        "callable_comparables" => {
            visibility.callable_comparable(graph, unit);
        }
        "precise_parent_cache" => {
            visibility.cached_precise_parent_of(graph, unit);
        }
        "c_tag_kind_cache" => {
            visibility.cached_c_tag_kind(graph, unit);
        }
        "macro_event_name_sets" => {
            visibility.file_defines_macro_name(file, "VALUE");
        }
        "callable_reference_specs" => {
            visibility.callable_arity_at_reference(graph, file, unit, usize::MAX);
        }
        "callable_parameter_macro_arities" => {
            visibility.callable_parameter_macro_arity(unit, Some(&["VALUE".to_string()]));
        }
        "comparable_name_declarations" => {
            let name = StructuredTypeName::new(vec!["Target".into()], vec![], false).expect("name");
            visibility.comparable_name_declaration(graph, &name);
        }
        "c_tag_complete_definition_cache" => {
            visibility.cached_unique_c_tag_complete_definition(graph, unit, CppCTagKind::Struct);
        }
        _ => panic!("unknown receipt test case {case}"),
    }
}

/// Inspect the identity of the filled entry solely for the test's hit check.
pub fn entry_identity(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    unit: &CodeUnit,
    case: &str,
) -> usize {
    macro_rules! keyed {
        ($field:ident, $key:expr) => {
            visibility.$field.account(|memo| {
                memo.cell(&$key)
                    .get()
                    .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
            })
        };
    }
    match case {
        "alias_cells" => keyed!(alias_cells, file.clone()),
        "visible_parser_alias_name_sets" => keyed!(visible_parser_alias_name_sets, file.clone()),
        "include_path_admission_cells" => keyed!(include_path_admission_cells, file.clone()),
        "field_type_facts" => keyed!(field_type_facts, unit.clone()),
        "structured_alias_targets" => keyed!(structured_alias_targets, unit.clone()),
        "callable_comparables" => keyed!(callable_comparables, unit.clone()),
        "precise_parent_cache" => keyed!(precise_parent_cache, unit.clone()),
        "c_tag_kind_cache" => keyed!(c_tag_kind_cache, unit.clone()),
        "macro_event_name_sets" => keyed!(macro_event_name_sets, file.clone()),
        "callable_reference_specs" => keyed!(
            callable_reference_specs,
            (file.clone(), logical_symbol_key(unit))
        ),
        "callable_parameter_macro_arities" => keyed!(
            callable_parameter_macro_arities,
            (unit.source().clone(), "VALUE".to_string())
        ),
        "comparable_name_declarations" => keyed!(
            comparable_name_declarations,
            StructuredTypeName::new(vec!["Target".into()], vec![], false).unwrap()
        ),
        "c_tag_complete_definition_cache" => keyed!(c_tag_complete_definition_cache, unit.clone()),
        _ => panic!("unknown receipt test case {case}"),
    }
}

/// Obtain the real binding before capture so the tested fill sees the same input.
pub fn macro_binding(visibility: &VisibilityIndex<'_>, file: &ProjectFile) -> MacroBinding {
    visibility
        .macro_environment(file, usize::MAX)
        .binding("DECL")
        .expect("fixture macro")
        .clone()
}

pub fn exercise_macro(visibility: &VisibilityIndex<'_>, binding: &MacroBinding, case: &str) {
    let MacroDefinition::Function {
        parameters,
        replacement,
    } = &binding.definition
    else {
        panic!("fixture is function macro")
    };
    let key = (binding.source.clone(), binding.declaration_byte);
    match case {
        "macro_replacements" => {
            visibility.parsed_macro_replacement(binding, replacement);
        }
        "macro_local_binding_templates" => {
            visibility.macro_local_binding_template(binding, parameters, replacement);
        }
        "macro_replacement_bodies" => {
            visibility.parsed_macro_replacement_body(&key, parameters, replacement);
        }
        "macro_type_parameters" => {
            visibility.macro_type_parameter_indices(&key, parameters, replacement);
        }
        _ => panic!("unknown macro receipt test case {case}"),
    }
}

pub fn macro_entry_identity(
    visibility: &VisibilityIndex<'_>,
    binding: &MacroBinding,
    case: &str,
) -> usize {
    let key = (binding.source.clone(), binding.declaration_byte);
    macro_rules! keyed {
        ($field:ident) => {
            visibility.$field.account(|memo| {
                memo.cell(&key)
                    .get()
                    .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
            })
        };
    }
    match case {
        "macro_replacements" => keyed!(macro_replacements),
        "macro_local_binding_templates" => keyed!(macro_local_binding_templates),
        "macro_replacement_bodies" => keyed!(macro_replacement_bodies),
        "macro_type_parameters" => keyed!(macro_type_parameters),
        _ => panic!("unknown macro receipt test case {case}"),
    }
}

pub fn exercise_syntax(
    visibility: &VisibilityIndex<'_>,
    graph: &CppGraphSource<'_>,
    file: &ProjectFile,
    donor: &ProjectFile,
    prepared: &PreparedSyntaxTree,
    class: Node<'_>,
    case: &str,
) {
    match case {
        "structured_include_fact_cells" => {
            visibility.structured_include_facts(file, prepared);
        }
        "include_activation_cells" => {
            visibility.include_activation_for_source(visibility.cpp, file, prepared, donor);
        }
        "conditional_include_projection_cells" => {
            visibility.conditional_include_projections_for_source(file, prepared, donor);
        }
        "indexed_structural_class_scopes" => {
            visibility.indexed_structural_class_scope(file, class, prepared.source());
        }
        "indexed_enclosing_owner_scopes" => {
            visibility.indexed_enclosing_owner_scope(graph, file, class);
        }
        "macro_lexical_indexes" => {
            visibility.macro_lexical_index(file, prepared.tree().root_node(), prepared.source());
        }
        _ => panic!("unknown syntax receipt test case {case}"),
    }
}

pub fn syntax_entry_identity(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    donor: &ProjectFile,
    class: Node<'_>,
    case: &str,
) -> usize {
    macro_rules! keyed {
        ($field:ident, $key:expr) => {
            visibility.$field.account(|memo| {
                memo.cell(&$key)
                    .get()
                    .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
            })
        };
    }
    match case {
        "structured_include_fact_cells" => keyed!(structured_include_fact_cells, file.clone()),
        "include_activation_cells" => {
            keyed!(include_activation_cells, (file.clone(), donor.clone()))
        }
        "conditional_include_projection_cells" => {
            keyed!(conditional_include_projection_cells, file.clone())
        }
        "indexed_structural_class_scopes" => keyed!(
            indexed_structural_class_scopes,
            (file.clone(), class.start_byte(), class.end_byte())
        ),
        "indexed_enclosing_owner_scopes" => keyed!(
            indexed_enclosing_owner_scopes,
            (file.clone(), class.start_byte(), class.end_byte())
        ),
        "macro_lexical_indexes" => visibility.macro_lexical_indexes.account(|memo| {
            memo.lock()
                .expect("cache")
                .get(file)
                .map_or(0, |entry| Arc::as_ptr(entry) as usize)
        }),
        _ => panic!("unknown syntax receipt test case {case}"),
    }
}

pub fn exercise_outer_cell(visibility: &VisibilityIndex<'_>, file: &ProjectFile, case: &str) {
    match case {
        "ordinary_type_import_cells" => {
            visibility.ordinary_type_import_cell(file);
        }
        "namespace_alias_sites" => {
            visibility.namespace_alias_cell(file);
        }
        "macro_event_cells" => {
            visibility.macro_event_cell(file);
        }
        "macro_environment_checkpoints" => {
            visibility.macro_environment_checkpoint_cell(file);
        }
        "project_using_index" => {
            crate::graph::extractor::prewarm_project_using_index(visibility);
        }
        _ => panic!("unknown outer cell test case {case}"),
    }
}

pub fn outer_cell_identity(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    case: &str,
) -> usize {
    macro_rules! keyed {
        ($field:ident) => {
            visibility.$field.account(|memo| {
                memo.cell(file)
                    .get()
                    .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
            })
        };
    }
    match case {
        "ordinary_type_import_cells" => keyed!(ordinary_type_import_cells),
        "namespace_alias_sites" => keyed!(namespace_alias_sites),
        "macro_event_cells" => keyed!(macro_event_cells),
        "macro_environment_checkpoints" => keyed!(macro_environment_checkpoints),
        "project_using_index" => visibility
            .project_using_index
            .account(|memo| memo.get().map_or(0, |entry| Arc::as_ptr(&entry) as usize)),
        _ => panic!("unknown outer cell test case {case}"),
    }
}

pub fn exercise_class_pair(
    visibility: &VisibilityIndex<'_>,
    graph: &CppGraphSource<'_>,
    left: &CodeUnit,
    right: &CodeUnit,
) {
    visibility.same_logical_class_definition(graph, left, right);
}
pub fn class_pair_identity(
    visibility: &VisibilityIndex<'_>,
    left: &CodeUnit,
    right: &CodeUnit,
) -> usize {
    let key = if left <= right {
        (left.clone(), right.clone())
    } else {
        (right.clone(), left.clone())
    };
    visibility.class_definition_agreements.account(|memo| {
        memo.cell(&key)
            .get()
            .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
    })
}

pub fn exercise_lexical_template(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    node: Node<'_>,
    source: &str,
) {
    crate::graph::macro_lexical::receipt_test_definition_template(visibility, file, node, source);
}
pub fn lexical_template_identity(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    node: Node<'_>,
) -> usize {
    visibility.macro_lexical_templates.account(|memo| {
        memo.cell(&(file.clone(), node.start_byte()))
            .get()
            .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
    })
}

pub struct NestedMacroFixture {
    event: MacroEventCell,
    events: Option<Arc<[MacroEvent]>>,
    checkpoint: MacroEnvironmentCheckpointCell,
}
pub fn prepare_nested_macro(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    checkpoint: bool,
) -> NestedMacroFixture {
    let event = visibility.macro_event_cell(file);
    let events =
        checkpoint.then(|| event.get_or_init(|| Arc::from(visibility.collect_macro_events(file))));
    let checkpoint = visibility.macro_environment_checkpoint_cell(file);
    NestedMacroFixture {
        event,
        events,
        checkpoint,
    }
}
pub fn exercise_nested_macro(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    fixture: &NestedMacroFixture,
    checkpoint: bool,
) {
    if checkpoint {
        fixture.checkpoint.get_or_init(|| {
            Arc::new(visibility.build_macro_environment_checkpoints(
                file,
                fixture.events.as_deref().expect("events"),
            ))
        });
    } else {
        fixture
            .event
            .get_or_init(|| Arc::from(visibility.collect_macro_events(file)));
    }
}
pub fn nested_macro_identity(fixture: &NestedMacroFixture, checkpoint: bool) -> usize {
    if checkpoint {
        fixture
            .checkpoint
            .memo
            .account(|cell| cell.get().map_or(0, |entry| Arc::as_ptr(&entry) as usize))
    } else {
        fixture
            .event
            .memo
            .account(|cell| cell.get().map_or(0, |entry| Arc::as_ptr(&entry) as usize))
    }
}

pub fn selected_entry_identity(
    visibility: &VisibilityIndex<'_>,
    file: &ProjectFile,
    unit: &CodeUnit,
    case: &str,
) -> usize {
    match case {
        "callable_metadata" => visibility.callable_metadata.account(|memo| {
            memo.lock()
                .expect("cache")
                .get(unit)
                .map_or(0, |entry| Arc::as_ptr(entry) as usize)
        }),
        "macro_include_protection" => visibility.macro_include_protection_cells.account(|memo| {
            memo.lock()
                .expect("cache")
                .get(file)
                .and_then(|cell| cell.get())
                .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
        }),
        _ => panic!("unsupported selected case {case}"),
    }
}

pub fn namespace_inner_identity(visibility: &VisibilityIndex<'_>, file: &ProjectFile) -> usize {
    visibility
        .namespace_alias_cell(file)
        .memo
        .account(|cell| cell.get().map_or(0, |entry| Arc::as_ptr(&entry) as usize))
}
pub fn using_projection_outer_identity(imports: &OrdinaryTypeImportCell, name: &str) -> usize {
    imports.projected_by_name.account(|memo| {
        memo.cell(&name.to_string())
            .get()
            .map_or(0, |entry| Arc::as_ptr(&entry) as usize)
    })
}
pub fn using_projection_inner_identity(imports: &OrdinaryTypeImportCell, name: &str) -> usize {
    imports
        .projection_cell(name)
        .memo
        .account(|cell| cell.get().map_or(0, |entry| Arc::as_ptr(&entry) as usize))
}
pub fn exercise_using_projection_cell(imports: &OrdinaryTypeImportCell, name: &str) {
    imports.projection_cell(name);
}

pub fn exercise_namespace_inner(visibility: &VisibilityIndex<'_>, file: &ProjectFile) -> usize {
    crate::graph::namespace_alias::receipt_test_namespace_cell(visibility, file)
}
