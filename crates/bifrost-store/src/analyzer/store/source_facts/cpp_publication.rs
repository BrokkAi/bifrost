//! Publication of canonical C++ declaration source facts.
//!
//! The declaration rows and their path components stay relational because the
//! candidate-name query selects inside them. Every other family is one JSONB
//! arena row per blob, read whole by `blob_id`; see `encode_arena`.

use brokk_bifrost_core::analyzer::cpp_facts::*;
use brokk_bifrost_core::analyzer::model::{CppTemplateExpression, CppTemplateTerm};
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use rusqlite::{Transaction, params};

use brokk_bifrost_core::analyzer::store_error::StoreError;
use brokk_bifrost_core::cancellation::CancellationToken;

use super::cpp::decode_arena;
use crate::analyzer::store::Result;
use crate::analyzer::store::cpp_template::flatten_template_expression;
use crate::analyzer::store::source_facts::SourceFactStorage;
use crate::analyzer::store::source_facts::arena_json::{Value, insert_arena, json};
use crate::analyzer::store::source_facts::{
    SourceManifestLanguage, check_cancelled, require_source_manifest_inputs,
};
use crate::analyzer::store::usize_to_i64;

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.cpp.as_ref().map(cost),
    insert,
};

/// The accounting each manifest records. It is the sum of the relational rows
/// and the arena entries, so `source_cpp_fact_costs` recomputes it in SQL: the
/// logical rows are the entries of each array the former child tables held one
/// row for, and the payload bytes are the UTF-8 length of every text value in
/// the declaration rows, their paths and the arena.
pub fn cost(facts: &CppSourceFacts) -> (usize, usize) {
    let mut rows = 1usize
        .saturating_add(facts.includes.len())
        .saturating_add(facts.declarations.len())
        .saturating_add(facts.using_namespaces.len())
        .saturating_add(facts.namespace_aliases.len());
    let mut bytes = facts
        .object_macro_probes
        .as_ref()
        .map_or(0, |names| names.iter().map(String::len).sum());
    for alias in &facts.namespace_aliases {
        let components = alias.target.iter().flatten().chain(&alias.namespace);
        rows = rows.saturating_add(components.clone().count());
        bytes = bytes
            .saturating_add(alias.name.len())
            .saturating_add(components.map(String::len).sum::<usize>())
            .saturating_add(
                alias
                    .guards
                    .as_ref()
                    .map_or(0, super::cpp_publication_context::guard_set_bytes),
            );
    }
    for include in &facts.includes {
        bytes = bytes.saturating_add(include.path.len());
    }
    for fact in &facts.declarations {
        rows = rows
            .saturating_add(fact.written_owner.len())
            .saturating_add(fact.lexical_path.len())
            .saturating_add(fact.dependency_type_names.len())
            .saturating_add(fact.member_usings.len())
            .saturating_add(
                fact.member_usings
                    .iter()
                    .map(|using| using.scope.len())
                    .sum::<usize>(),
            )
            .saturating_add(fact.bases.len())
            .saturating_add(
                fact.bases
                    .iter()
                    .map(|base| base.components.len())
                    .sum::<usize>(),
            );
        bytes = bytes
            .saturating_add(fact.trailing_qualifiers.len())
            .saturating_add(fact.alias_target_text.as_ref().map_or(0, String::len))
            .saturating_add(
                fact.callable_identity_suffix
                    .as_ref()
                    .map_or(0, String::len),
            )
            .saturating_add(fact.written_owner.iter().map(String::len).sum::<usize>())
            .saturating_add(fact.lexical_path.iter().map(String::len).sum::<usize>())
            .saturating_add(
                fact.dependency_type_names
                    .iter()
                    .map(String::len)
                    .sum::<usize>(),
            )
            .saturating_add(
                fact.member_usings
                    .iter()
                    .map(|using| {
                        using.member.len() + using.scope.iter().map(String::len).sum::<usize>()
                    })
                    .sum::<usize>(),
            )
            .saturating_add(
                fact.bases
                    .iter()
                    .map(|base| base.components.iter().map(String::len).sum::<usize>())
                    .sum::<usize>(),
            );
        if let Some(field) = &fact.field_type {
            rows = rows.saturating_add(
                field
                    .template_arguments
                    .as_ref()
                    .map_or(0, |args| template_expression_rows(args)),
            );
            bytes = bytes.saturating_add(field.type_text.len());
            bytes = bytes.saturating_add(
                field
                    .template_arguments
                    .as_ref()
                    .map_or(0, |args| template_expression_payload(args)),
            );
        }
        if let Some(shapes) = &fact.callable_comparable_shapes {
            rows = rows.saturating_add(shapes.len());
            for shape in shapes {
                let CppComparableSlot::Shape(parameter) = shape else {
                    continue;
                };
                rows = rows
                    .saturating_add(1)
                    .saturating_add(parameter.nodes().len());
                for node in parameter.nodes() {
                    match node {
                        CppComparableNode::Named { name, .. } => {
                            rows = rows
                                .saturating_add(name.path().len())
                                .saturating_add(name.lexical_scope().len());
                            bytes = bytes
                                .saturating_add(name.path().iter().map(String::len).sum::<usize>())
                                .saturating_add(
                                    name.lexical_scope().iter().map(String::len).sum::<usize>(),
                                );
                        }
                        CppComparableNode::Generic { arguments, .. } => {
                            rows = rows.saturating_add(arguments.len());
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(CppStructuredAliasTarget::Named {
            components,
            arguments,
            ..
        }) = &fact.alias_target
        {
            rows = rows.saturating_add(components.len());
            bytes = bytes.saturating_add(components.iter().map(String::len).sum::<usize>());
            rows = rows.saturating_add(
                arguments
                    .as_ref()
                    .map_or(0, |args| template_expression_rows(args)),
            );
            bytes = bytes.saturating_add(
                arguments
                    .as_ref()
                    .map_or(0, |args| template_expression_payload(args)),
            );
        }
    }
    bytes = bytes.saturating_add(
        facts
            .using_namespaces
            .iter()
            .map(|(_, namespace)| namespace.len())
            .sum::<usize>(),
    );
    let (context_rows, context_bytes) = super::cpp_publication_context::cost(facts);
    (
        rows.saturating_add(context_rows),
        bytes.saturating_add(context_bytes),
    )
}

fn template_expression_rows(
    expressions: &[brokk_bifrost_core::analyzer::model::CppTemplateExpression],
) -> usize {
    expressions
        .iter()
        .map(|expression| {
            let mut count = 1usize;
            let mut stack = vec![&expression.term];
            while let Some(term) = stack.pop() {
                count = count.saturating_add(1);
                if let CppTemplateTerm::Node { children, .. } = term {
                    stack.extend(children.iter());
                }
            }
            count
        })
        .sum()
}

fn template_expression_payload(
    expressions: &[brokk_bifrost_core::analyzer::model::CppTemplateExpression],
) -> usize {
    expressions
        .iter()
        .map(|expression| {
            let mut bytes = expression.text.len();
            let mut stack = vec![&expression.term];
            while let Some(term) = stack.pop() {
                match term {
                    CppTemplateTerm::Parameter(name) => bytes = bytes.saturating_add(name.len()),
                    CppTemplateTerm::Atom { kind, text } => {
                        bytes = bytes.saturating_add(kind.len()).saturating_add(text.len())
                    }
                    CppTemplateTerm::Node { kind, children } => {
                        bytes = bytes.saturating_add(kind.len());
                        stack.extend(children.iter());
                    }
                }
            }
            bytes
        })
        .sum()
}

fn class_strength(value: CppClassDeclarationStrength) -> i64 {
    match value {
        CppClassDeclarationStrength::Unknown => 0,
        CppClassDeclarationStrength::Full => 1,
        CppClassDeclarationStrength::Forward => 2,
    }
}

fn enum_kind(value: CppEnumOwnerKind) -> i64 {
    match value {
        CppEnumOwnerKind::NonEnum => 0,
        CppEnumOwnerKind::Scoped => 1,
        CppEnumOwnerKind::Unscoped => 2,
    }
}

fn occurrence_role(value: CppOccurrenceRole) -> i64 {
    match value {
        CppOccurrenceRole::DeclarationOnly => 0,
        CppOccurrenceRole::Definition => 1,
        CppOccurrenceRole::Both => 2,
        CppOccurrenceRole::Unknown => 3,
    }
}

/// The access specifier tag of a base entry in the arena.
fn base_access_tag(value: CppAccessSpecifier) -> u8 {
    match value {
        CppAccessSpecifier::Public => 0,
        CppAccessSpecifier::Protected => 1,
        CppAccessSpecifier::Private => 2,
        CppAccessSpecifier::Unknown => 3,
    }
}

/// The presence columns of a declaration row. Each one says whether the
/// matching arena list is a present (possibly empty) list or absent, which the
/// list alone cannot say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeclarationPresence {
    pub(crate) callable_shapes: bool,
    pub(crate) field_arguments: bool,
    pub(crate) alias_arguments: bool,
}

pub(crate) fn declaration_presence(fact: &CppDeclarationSourceFact) -> DeclarationPresence {
    DeclarationPresence {
        callable_shapes: fact.callable_comparable_shapes.is_some(),
        field_arguments: fact
            .field_type
            .as_ref()
            .is_some_and(|field| field.template_arguments.is_some()),
        alias_arguments: matches!(
            &fact.alias_target,
            Some(CppStructuredAliasTarget::Named {
                arguments: Some(_),
                ..
            })
        ),
    }
}

pub(crate) const CPP_ARENA_INSERT_SQL: &str =
    "INSERT INTO source_cpp_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";

/// The comparable-node value form: `[0, path, lexical_scope, absolute,
/// primitive, konst, volatil]` for a named node, `[1, inner, konst, volatil]`
/// for a pointer, `[2, inner]` for a reference, `[3, inner]` for an array and
/// `[4, base, arguments]` for a generic. Node links are indices into the
/// parameter's node list.
fn comparable_node_value(node: &CppComparableNode) -> Value {
    match node {
        CppComparableNode::Named {
            name,
            primitive,
            konst,
            volatil,
        } => json!([
            0,
            name.path(),
            name.lexical_scope(),
            name.is_absolute(),
            primitive,
            konst,
            volatil
        ]),
        CppComparableNode::Pointer {
            inner,
            konst,
            volatil,
        } => json!([1, inner, konst, volatil]),
        CppComparableNode::Reference { inner } => json!([2, inner]),
        CppComparableNode::Array { inner } => json!([3, inner]),
        CppComparableNode::Generic { base, arguments } => json!([4, base, arguments]),
    }
}

/// The callable-shape slot value form: `[0, root, nodes]` for a structured
/// parameter, `[1]` for an ellipsis and `[2]` for an unstructured slot.
fn comparable_slot_value(slot: &CppComparableSlot) -> Value {
    match slot {
        CppComparableSlot::Shape(parameter) => {
            let nodes = parameter
                .nodes()
                .iter()
                .map(comparable_node_value)
                .collect::<Vec<_>>();
            json!([0, parameter.root(), nodes])
        }
        CppComparableSlot::Ellipsis => json!([1]),
        CppComparableSlot::Unstructured => json!([2]),
    }
}

/// One template argument list: each expression is `[text, terms]` and each
/// term is `[kind, parent, text, atom_kind]` with the term kind codes of
/// `flatten_template_expression` (0 parameter, 1 atom, 2 node). Term ids are
/// the indices in the expression's own term list, the root is term 0 and a
/// parent index is lower than the child's. Sibling order is the order of the
/// terms.
fn template_arguments_value(expressions: &[CppTemplateExpression]) -> Result<Value> {
    expressions
        .iter()
        .map(|expression| {
            let (_, rows) = flatten_template_expression(0, 0, expression)?;
            let terms = rows
                .into_iter()
                .map(|row| json!([row.kind, row.parent, row.text, row.atom_kind]))
                .collect::<Vec<_>>();
            Ok(json!([expression.text, terms]))
        })
        .collect::<Result<Vec<_>>>()
        .map(Value::Array)
}

/// The whole C++ family of one blob, other than the relational declaration
/// rows and their paths, as nested positional arrays:
///
/// ```text
/// [includes, using_namespaces, namespace_aliases, declarations]
/// include         [declaration_occurrence, target_occurrence, path, quoted]
/// using_namespace [occurrence, namespace]
/// namespace_alias [occurrence, name, target_or_null, target_global,
///                  namespace, block_or_null, guards_or_null]
/// declaration     [declaration_id, alias_components, member_usings, bases,
///                  callable_shapes, context, field_arguments, alias_arguments]
/// member_using    [member, scope]
/// base            [is_virtual, absolute, access_tag, components]
/// ```
///
/// Every list is in fact order and carries no stored ordinal. A declaration
/// entry is written for every declaration, in declaration order, and names it
/// by declaration id. `guards` is the `guard_set_value` form, `context` the
/// `encode_context` form, a callable shape the `comparable_slot_value` form and
/// an argument list the `template_arguments_value` form. Whether a callable
/// shape list or an argument list is present is a column of the declaration
/// row (`DeclarationPresence`); the arena holds an empty list when it is absent.
pub(crate) fn encode_arena(
    facts: &CppSourceFacts,
    cancellation: &CancellationToken,
) -> Result<Value> {
    let includes = facts
        .includes
        .iter()
        .map(|include| {
            json!([
                include.declaration.get(),
                include.target.get(),
                include.path,
                include.quoted
            ])
        })
        .collect::<Vec<_>>();
    let using_namespaces = facts
        .using_namespaces
        .iter()
        .map(|(occurrence, namespace)| json!([occurrence.get(), namespace]))
        .collect::<Vec<_>>();
    let namespace_aliases = facts
        .namespace_aliases
        .iter()
        .map(|alias| {
            let block = alias.block.map(|block| block.get());
            let guards = alias
                .guards
                .as_ref()
                .map(super::cpp_publication_context::guard_set_value);
            json!([
                alias.occurrence.get(),
                alias.name,
                alias.target,
                alias.target_global,
                alias.namespace,
                block,
                guards
            ])
        })
        .collect::<Vec<_>>();
    let mut declarations = Vec::with_capacity(facts.declarations.len());
    for fact in &facts.declarations {
        check_cancelled(cancellation)?;
        let alias_components: &[String] = match &fact.alias_target {
            Some(CppStructuredAliasTarget::Named { components, .. }) => components,
            _ => &[],
        };
        let member_usings = fact
            .member_usings
            .iter()
            .map(|using| json!([using.member, using.scope]))
            .collect::<Vec<_>>();
        let bases = fact
            .bases
            .iter()
            .map(|base| {
                json!([
                    base.is_virtual,
                    base.absolute,
                    base_access_tag(base.access),
                    base.components
                ])
            })
            .collect::<Vec<_>>();
        let callable_shapes = fact
            .callable_comparable_shapes
            .iter()
            .flatten()
            .map(comparable_slot_value)
            .collect::<Vec<_>>();
        let field_arguments = template_arguments_value(
            fact.field_type
                .as_ref()
                .and_then(|field| field.template_arguments.as_deref())
                .unwrap_or_default(),
        )?;
        let alias_arguments = template_arguments_value(match &fact.alias_target {
            Some(CppStructuredAliasTarget::Named {
                arguments: Some(arguments),
                ..
            }) => arguments,
            _ => &[],
        })?;
        let context = super::cpp_publication_context::encode_context(fact);
        declarations.push(json!([
            fact.declaration.get(),
            alias_components,
            member_usings,
            bases,
            callable_shapes,
            context,
            field_arguments,
            alias_arguments
        ]));
    }
    Ok(Value::Array(vec![
        Value::Array(includes),
        Value::Array(using_namespaces),
        Value::Array(namespace_aliases),
        Value::Array(declarations),
        json!(
            facts
                .object_macro_probes
                .as_ref()
                .expect("C++ publication requires object-macro probes")
        ),
    ]))
}

fn insert(
    tx: &Transaction<'_>,
    blob_id: i64,
    source: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(facts) = &source.cpp else {
        return Ok(());
    };
    // Links that leave the canonical rows, a repeated declaration id (the
    // dropped child tables and the retained declaration table kept it unique)
    // and malformed guard sets or comparable shapes are refused before any row
    // is written. Every other link in the arena is positional: a node, term or
    // guard index must be below its own list's length, which `valid_links` and
    // the decoder check, so a present index always names a present entry.
    if !facts.valid_links(&source.occurrences) {
        return Err(StoreError::corrupt(format!(
            "invalid C++ source links for blob {blob_id}: {facts:?}"
        )));
    }

    let mut declarations = tx.prepare_cached(
        "INSERT INTO source_cpp_declarations
         (blob_id, declaration_id, occurrence_role, conditional_family_occurrence_id,
          class_strength, enum_kind, field_type_text,
          field_indirection, field_binds_indirectly, alias_kind, alias_global, alias_target_text,
          adds_indirection, names_function_type, trailing_qualifiers,
          callable_shapes_present, callable_identity_suffix,
          callable_is_constructor, callable_is_deduction_guide, callable_is_template,
          field_arguments_present, alias_arguments_present)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
    )?;
    let mut paths = tx.prepare_cached(
        "INSERT INTO source_cpp_declaration_paths
         (blob_id, declaration_id, path_kind, ordinal, component)
         VALUES(?1, ?2, ?3, ?4, ?5)",
    )?;
    for fact in &facts.declarations {
        check_cancelled(cancellation)?;
        let (field_text, field_indirection, field_binds_indirectly) = fact
            .field_type
            .as_ref()
            .map_or((None, None, None), |field| {
                (
                    Some(field.type_text.as_str()),
                    Some(field.indirection),
                    Some(i64::from(field.binds_indirectly)),
                )
            });
        let (alias_kind, alias_global, alias_target_text) = match &fact.alias_target {
            None => (None, None, fact.alias_target_text.as_deref()),
            Some(CppStructuredAliasTarget::Builtin) => {
                (Some(0), None, fact.alias_target_text.as_deref())
            }
            Some(CppStructuredAliasTarget::Named { global, .. }) => (
                Some(1),
                Some(i64::from(*global)),
                fact.alias_target_text.as_deref(),
            ),
        };
        let presence = declaration_presence(fact);
        declarations.execute(params![
            blob_id,
            i64::from(fact.declaration.get()),
            occurrence_role(fact.occurrence_role),
            fact.conditional_family.map(|id| i64::from(id.get())),
            class_strength(fact.class_strength),
            enum_kind(fact.enum_kind),
            field_text,
            field_indirection,
            field_binds_indirectly,
            alias_kind,
            alias_global,
            alias_target_text,
            i64::from(fact.adds_indirection),
            i64::from(fact.names_function_type),
            &fact.trailing_qualifiers,
            i64::from(presence.callable_shapes),
            fact.callable_identity_suffix.as_deref(),
            i64::from(fact.callable_is_constructor),
            i64::from(fact.callable_is_deduction_guide),
            i64::from(fact.callable_is_template),
            i64::from(presence.field_arguments),
            i64::from(presence.alias_arguments),
        ])?;
        for (path_kind, path) in [
            (0i64, &fact.written_owner),
            (1, &fact.lexical_path),
            (2, &fact.dependency_type_names),
        ] {
            for (ordinal, component) in path.iter().enumerate() {
                paths.execute(params![
                    blob_id,
                    fact.declaration.get(),
                    path_kind,
                    usize_to_i64(ordinal)?,
                    component
                ])?;
            }
        }
    }
    drop((declarations, paths));

    // The decoder owns the row-shape rules that the dropped child tables
    // enforced with CHECKs and the manifest trigger; run the payload through
    // it before it is sealed, so the reader never meets a payload that the
    // writer could have refused.
    let arena = encode_arena(facts, cancellation)?;
    check_cancelled(cancellation)?;
    decode_arena(&arena)
        .map_err(|error| error.context(format!("C++ source arena for blob {blob_id}")))?;
    check_cancelled(cancellation)?;
    insert_arena(tx, CPP_ARENA_INSERT_SQL, blob_id, "C++ source", &arena)?;
    let (logical_rows, payload_bytes) = cost(facts);
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::Cpp,
        blob_id,
        CPP_SOURCE_FACTS_VERSION,
        usize_to_i64(logical_rows)?,
        usize_to_i64(payload_bytes)?,
    )?;
    tx.execute(
        "INSERT INTO source_language_manifests(family, blob_id, facts_version, logical_rows, payload_bytes) VALUES(1, ?1, ?2, ?3, ?4)",
        params![
            blob_id,
            CPP_SOURCE_FACTS_VERSION,
            usize_to_i64(logical_rows)?,
            usize_to_i64(payload_bytes)?
        ],
    )?;
    Ok(())
}
