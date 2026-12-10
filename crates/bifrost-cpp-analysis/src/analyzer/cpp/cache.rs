use crate::analyzer::cpp::*;
use brokk_bifrost_cpp::graph::resolver::{
    EffectiveUsingTarget, OrdinaryTypeImport, PreprocessorGuard,
};
use std::mem::size_of;

#[allow(clippy::ptr_arg)]
pub(crate) fn macro_composed_fields_bytes(value: &Vec<MacroComposedField>) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let source_bytes = value.first().map_or(0, |first| {
        assert!(
            value
                .iter()
                .all(|field| std::sync::Arc::ptr_eq(&first.source, &field.source))
        );
        first.source.estimated_retained_bytes()
    });
    value.iter().fold(
        allocation_size(
            value
                .capacity()
                .saturating_mul(size_of::<MacroComposedField>()),
        )
        .saturating_add(source_bytes),
        |bytes, field| {
            bytes
                .saturating_add(field.unit.allocated_bytes())
                .saturating_add(field.owner.allocated_bytes())
                .saturating_add(allocation_size(
                    field.ranges.capacity().saturating_mul(size_of::<Range>()),
                ))
        },
    )
}

pub(crate) fn overwritten_candidates_bytes(
    value: &brokk_bifrost_analysis::analyzer::assignment_facts::OverwrittenLocalCandidates,
) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    value.rows.iter().fold(
        allocation_size(value.rows.capacity().saturating_mul(size_of::<
            brokk_bifrost_analysis::analyzer::assignment_facts::OverwrittenLocalCandidate,
        >())),
        |size, row| {
            size.saturating_add(allocation_size(row.points.capacity().saturating_mul(
                size_of::<brokk_bifrost_analysis::analyzer::semantic::ProgramPointId>(),
            )))
        },
    )
}

#[allow(clippy::ptr_arg)]
fn allocated_strings(values: &Vec<String>) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    values.iter().fold(
        allocation_size(values.capacity().saturating_mul(size_of::<String>())),
        |bytes, value| bytes.saturating_add(allocation_size(value.capacity())),
    )
}

fn allocated_guard_expression(
    value: &brokk_bifrost_cpp::graph::resolver::BooleanGuardExpression,
) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_cpp::graph::resolver::BooleanGuardExpression as E;
    match value {
        E::Defined(s)
        | E::Undefined(s)
        | E::Truthy(s)
        | E::Falsy(s)
        | E::Opaque(s)
        | E::NegatedOpaque(s) => allocation_size(s.capacity()),
        E::All(values) | E::Any(values) => values.iter().fold(
            allocation_size(values.capacity().saturating_mul(size_of::<E>())),
            |bytes, value| bytes.saturating_add(allocated_guard_expression(value)),
        ),
        E::Constant(_) => 0,
    }
}

fn allocated_import(binding: &OrdinaryTypeImport) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let target = match &binding.target {
        EffectiveUsingTarget::Ordinary {
            name,
            target_components,
            ..
        } => allocation_size(name.capacity()).saturating_add(allocated_strings(target_components)),
        EffectiveUsingTarget::Namespace {
            namespace_components,
            ..
        } => allocated_strings(namespace_components),
    };
    let guards = binding.required_guards.iter().fold(
        allocation_size(
            binding
                .required_guards
                .capacity()
                .saturating_mul(2 * size_of::<PreprocessorGuard>() + 1),
        ),
        |bytes, guard| {
            let heap = match guard {
                PreprocessorGuard::Defined(name)
                | PreprocessorGuard::Undefined(name)
                | PreprocessorGuard::Expression(name)
                | PreprocessorGuard::NegatedExpression(name) => allocation_size(name.capacity()),
                PreprocessorGuard::Boolean(value) => allocated_guard_expression(value),
                PreprocessorGuard::Constant(_) => 0,
            };
            bytes.saturating_add(heap)
        },
    );
    target
        .saturating_add(binding.source.allocated_heap_bytes())
        .saturating_add(allocated_strings(&binding.declaration_namespace))
        .saturating_add(
            binding
                .namespace_scope
                .as_ref()
                .map_or(0, allocated_strings),
        )
        .saturating_add(
            binding
                .resolved_target_components
                .as_ref()
                .map_or(0, allocated_strings),
        )
        .saturating_add(guards)
}

pub(crate) fn source_using_index_bytes(value: &SourceUsingIndex) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    let mut bytes = allocation_size(
        value
            .ordinary_by_name
            .capacity()
            .saturating_mul(2 * size_of::<(String, Vec<OrdinaryTypeImport>)>() + 1),
    )
    .saturating_add(allocation_size(
        value
            .directives
            .capacity()
            .saturating_mul(size_of::<OrdinaryTypeImport>()),
    ));
    for binding in &value.directives {
        bytes = bytes.saturating_add(allocated_import(binding));
    }
    for (name, bindings) in &value.ordinary_by_name {
        bytes = bytes
            .saturating_add(allocation_size(name.capacity()))
            .saturating_add(allocation_size(
                bindings
                    .capacity()
                    .saturating_mul(size_of::<OrdinaryTypeImport>()),
            ));
        for binding in bindings {
            bytes = bytes.saturating_add(allocated_import(binding));
        }
    }
    bytes
}

fn template_term_bytes(term: &brokk_bifrost_core::analyzer::model::CppTemplateTerm) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_core::analyzer::model::CppTemplateTerm;
    match term {
        CppTemplateTerm::Parameter(name) => allocation_size(name.capacity()),
        CppTemplateTerm::Atom { kind, text } => {
            allocation_size(kind.capacity()).saturating_add(allocation_size(text.capacity()))
        }
        CppTemplateTerm::Node { kind, children } => children.iter().fold(
            allocation_size(kind.capacity()).saturating_add(allocation_size(
                children
                    .capacity()
                    .saturating_mul(size_of::<CppTemplateTerm>()),
            )),
            |bytes, child| bytes.saturating_add(template_term_bytes(child)),
        ),
    }
}

#[allow(clippy::ptr_arg)]
pub(crate) fn object_macro_field_events_bytes(value: &Vec<ObjectMacroFieldEvent>) -> usize {
    use brokk_bifrost_core::allocation_size::allocation_size;
    use brokk_bifrost_core::analyzer::model::CppTemplateExpression;
    use brokk_bifrost_cpp::graph::syntax::MacroReplacementField;
    let mut bytes = allocation_size(
        value
            .capacity()
            .saturating_mul(size_of::<ObjectMacroFieldEvent>()),
    );
    for event in value {
        match event {
            ObjectMacroFieldEvent::Undef { name, .. } => {
                bytes = bytes.saturating_add(allocation_size(name.capacity()))
            }
            ObjectMacroFieldEvent::Define {
                name, replacement, ..
            } => {
                bytes = bytes
                    .saturating_add(allocation_size(name.capacity()))
                    .saturating_add(allocation_size(
                        replacement
                            .fields
                            .capacity()
                            .saturating_mul(size_of::<MacroReplacementField>()),
                    ))
                    .saturating_add(allocation_size(
                        replacement
                            .nested
                            .capacity()
                            .saturating_mul(size_of::<String>()),
                    ));
                for name in &replacement.nested {
                    bytes = bytes.saturating_add(allocation_size(name.capacity()));
                }
                for field in &replacement.fields {
                    bytes = bytes
                        .saturating_add(allocation_size(field.name.capacity()))
                        .saturating_add(allocation_size(field.declaration.capacity()));
                    if let Some(field_type) = &field.field_type {
                        bytes =
                            bytes.saturating_add(allocation_size(field_type.type_text.capacity()));
                        if let Some(arguments) = &field_type.template_arguments {
                            bytes = bytes.saturating_add(allocation_size(
                                arguments
                                    .capacity()
                                    .saturating_mul(size_of::<CppTemplateExpression>()),
                            ));
                            for argument in arguments {
                                bytes = bytes
                                    .saturating_add(allocation_size(argument.text.capacity()))
                                    .saturating_add(template_term_bytes(&argument.term));
                            }
                        }
                    }
                }
            }
        }
    }
    bytes
}
