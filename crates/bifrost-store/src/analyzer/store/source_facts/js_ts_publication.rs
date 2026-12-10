//! Publication of JavaScript and TypeScript declaration facts as one JSONB arena per blob.

use brokk_bifrost_core::analyzer::js_ts_facts::{
    JsTsComponentPropsFact, JsTsExportKind, JsTsReceiverBinding, JsTsSourceFacts, JsTsSourceTypeId,
    JsTsTypeShape,
};
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::usages::model::ImportKind;
use rusqlite::{Transaction, params};

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::store::source_facts::{
    SourceManifestLanguage, check_cancelled, require_source_manifest_inputs,
};

use crate::analyzer::store::StoreError;

use crate::analyzer::store::Result;

use crate::analyzer::store::source_facts::SourceFactStorage;

use crate::analyzer::store::source_facts::arena_json::{Value, insert_arena, json};

use crate::analyzer::store::usize_to_i64;

use super::js_ts::{ArenaLimits, decode_arena};

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.js_ts.as_ref().map(cost),
    insert,
};

pub fn cost(facts: &JsTsSourceFacts) -> (usize, usize) {
    let (
        _,
        _,
        _,
        type_names,
        type_children,
        type_members,
        type_parameters,
        declaration_parameters,
        component_members,
        declaration_bindings,
        property_receivers,
        property_receiver_members,
    ) = relational_counts(facts);
    let rows = 1
        + facts.bindings.len()
        + facts.exports.len()
        + facts.declarations.len()
        + facts.types.len()
        + type_names
        + type_children
        + type_members
        + type_parameters
        + declaration_parameters
        + component_members
        + declaration_bindings
        + property_receivers
        + property_receiver_members;
    let payload = facts
        .exports
        .iter()
        .map(|fact| {
            fact.name.as_ref().map_or(0, String::len)
                + match &fact.kind {
                    JsTsExportKind::Local { local_name } => local_name.len(),
                    JsTsExportKind::Default { local_name } => {
                        local_name.as_ref().map_or(0, String::len)
                    }
                    JsTsExportKind::ReexportNamed { .. }
                    | JsTsExportKind::ReexportModule { .. }
                    | JsTsExportKind::Star { .. } => 0,
                }
        })
        .chain(facts.declarations.iter().flat_map(|fact| {
            fact.component_props.as_ref().into_iter().flat_map(|props| match props {
                brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::Named(name) => {
                    std::iter::once(name.len()).collect::<Vec<_>>()
                }
                brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::TypeMember { members, .. } => {
                    members.iter().map(String::len).collect::<Vec<_>>()
                }
                brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::Type(_)
                | brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::Module(_) => {
                    Vec::new()
                }
            })
        }))
        .chain(facts.declaration_bindings.iter().map(|binding| binding.name.len()))
        .chain(facts.property_receivers.iter().flat_map(|receiver| {
            std::iter::once(receiver.receiver_root.len())
                .chain(receiver.members.iter().map(String::len))
                .collect::<Vec<_>>()
        }))
        .chain(facts.types.iter().map(|fact| match &fact.shape {
            JsTsTypeShape::Named(names) => names.iter().map(String::len).sum(),
            JsTsTypeShape::Object(members) => {
                members.iter().map(|(name, _)| name.len()).sum()
            }
            _ => 0,
        }))
        .fold(0usize, usize::saturating_add);
    (rows, payload)
}

pub(crate) fn relational_counts(
    facts: &JsTsSourceFacts,
) -> (
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
) {
    let mut type_names = 0;
    let mut type_children = 0;
    let mut type_members = 0;
    let mut type_parameters = 0;
    for fact in &facts.types {
        match &fact.shape {
            JsTsTypeShape::Named(names) => type_names += names.len(),
            JsTsTypeShape::Generic { arguments, .. }
            | JsTsTypeShape::Union(arguments)
            | JsTsTypeShape::Intersection(arguments)
            | JsTsTypeShape::Tuple(arguments) => type_children += arguments.len(),
            JsTsTypeShape::Function { parameters, .. } => type_parameters += parameters.len(),
            JsTsTypeShape::Object(members) => type_members += members.len(),
            JsTsTypeShape::Wrapped(_)
            | JsTsTypeShape::Query(_)
            | JsTsTypeShape::Array(_)
            | JsTsTypeShape::NoReceiver
            | JsTsTypeShape::Unknown => {}
        }
    }
    let declaration_parameters = facts
        .declarations
        .iter()
        .map(|fact| fact.parameters.as_ref().map_or(0, Vec::len))
        .sum();
    let component_member_count = facts
        .declarations
        .iter()
        .filter_map(|fact| fact.component_props.as_ref())
        .map(|props| match props {
            brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::TypeMember {
                members,
                ..
            } => members.len(),
            _ => 0,
        })
        .sum();
    let property_receiver_member_count = facts
        .property_receivers
        .iter()
        .map(|fact| fact.members.len())
        .sum();
    (
        facts.bindings.len(),
        facts.exports.len(),
        facts.declarations.len(),
        type_names,
        type_children,
        type_members,
        type_parameters,
        declaration_parameters,
        component_member_count,
        facts.declaration_bindings.len(),
        facts.property_receivers.len(),
        property_receiver_member_count,
    )
}

fn encode_import_kind(kind: ImportKind) -> u8 {
    match kind {
        ImportKind::Default => 0,
        ImportKind::Named => 1,
        ImportKind::Namespace => 2,
        ImportKind::CommonJsRequire => 3,
        ImportKind::Glob => 4,
    }
}

fn encode_receiver_binding(binding: JsTsReceiverBinding) -> u8 {
    match binding {
        JsTsReceiverBinding::Unbound => 0,
        JsTsReceiverBinding::Program => 1,
        JsTsReceiverBinding::Local => 2,
    }
}

/// Reject facts whose links point outside the canonical rows, or whose shape
/// would publish rows the removed manifest trigger used to reject (#15587).
/// Only the writer runs this. The keys and links among the family's own rows
/// that the dropped tables enforced are checked in `decode_arena`, which the
/// writer also runs before it inserts.
fn validate_links(blob_id: i64, facts: &JsTsSourceFacts, source: &ParsedSourceFacts) -> Result<()> {
    macro_rules! ensure {
        ($condition:expr, $($message:tt)+) => {
            if !$condition {
                return Err(StoreError::corrupt(format!(
                    "JS/TS source facts for blob {blob_id}: {}",
                    format!($($message)+)
                )));
            }
        };
    }
    for binding in &facts.bindings {
        ensure!(
            binding.import.index() < source.imports.len(),
            "JS/TS binding points outside canonical imports: {:?}",
            binding.import
        );
    }
    for export in &facts.exports {
        ensure!(
            export.occurrence.index() < source.occurrences.occurrence_count(),
            "JS/TS export points outside canonical occurrences: {:?}",
            export.occurrence
        );
        match &export.kind {
            JsTsExportKind::Local { .. } | JsTsExportKind::Default { .. } => {}
            JsTsExportKind::ReexportNamed { import }
            | JsTsExportKind::ReexportModule { import }
            | JsTsExportKind::Star { import } => ensure!(
                import.index() < source.imports.len(),
                "JS/TS export points outside canonical imports: {import:?}"
            ),
        }
    }
    for declaration in &facts.declarations {
        ensure!(
            declaration.declaration.index() < source.occurrences.declaration_count(),
            "JS/TS declaration fact points outside canonical declarations: {:?}",
            declaration.declaration
        );
        for type_id in declaration
            .alias_type
            .into_iter()
            .chain(declaration.member_type)
            .chain(declaration.declared_type)
            .chain(declaration.return_type)
            .chain(
                declaration
                    .parameters
                    .iter()
                    .flat_map(|types| types.iter().flatten().copied()),
            )
        {
            ensure!(
                type_id.index() < facts.types.len(),
                "JS/TS declaration fact points outside types: {type_id:?}"
            );
        }
        if let Some(props) = &declaration.component_props {
            match props {
                brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::Type(
                    type_id,
                )
                | brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::TypeMember {
                    owner_type: type_id,
                    ..
                } => ensure!(
                    type_id.index() < facts.types.len(),
                    "JS/TS component props point outside types: {type_id:?}"
                ),
                brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::Named(name) => {
                    ensure!(!name.is_empty(), "JS/TS component props has no name");
                }
                brokk_bifrost_core::analyzer::js_ts_facts::JsTsComponentPropsFact::Module(
                    import,
                ) => {
                    ensure!(
                        import.index() < source.imports.len(),
                        "JS/TS component props point outside imports: {import:?}"
                    );
                }
            }
        }
    }
    for binding in &facts.declaration_bindings {
        ensure!(
            binding.declaration.index() < source.occurrences.declaration_count(),
            "JS/TS declaration binding points outside declarations: {:?}",
            binding.declaration
        );
        ensure!(
            binding.binder.index() < source.occurrences.occurrence_count(),
            "JS/TS declaration binding points outside occurrences: {:?}",
            binding.binder
        );
        ensure!(
            !binding.name.is_empty(),
            "JS/TS declaration binding has no name"
        );
    }
    for receiver in &facts.property_receivers {
        ensure!(
            receiver.declaration.index() < source.occurrences.declaration_count(),
            "JS/TS property receiver points outside declarations: {:?}",
            receiver.declaration
        );
        ensure!(
            receiver.property.index() < source.occurrences.occurrence_count(),
            "JS/TS property receiver points outside occurrences: {:?}",
            receiver.property
        );
        ensure!(
            !receiver.receiver_root.is_empty(),
            "JS/TS receiver has no root"
        );
        for member in &receiver.members {
            ensure!(!member.is_empty(), "JS/TS receiver has an empty member");
        }
    }
    // A type-member component must carry at least one member; the arena
    // layout's other positions follow from the vectors the manifest counts.
    for declaration in &facts.declarations {
        if let Some(JsTsComponentPropsFact::TypeMember { members, .. }) =
            &declaration.component_props
        {
            ensure!(
                !members.is_empty(),
                "invalid dense rows: declaration {:?} has a type-member component with no members: {:?}",
                declaration.declaration,
                declaration.component_props
            );
        }
    }
    for (type_index, type_fact) in facts.types.iter().enumerate() {
        ensure!(
            type_fact.occurrence.index() < source.occurrences.occurrence_count(),
            "JS/TS type fact points outside canonical occurrences: {:?}",
            type_fact.occurrence
        );
        let check_type = |type_id: JsTsSourceTypeId| -> Result<()> {
            ensure!(
                type_id.index() < type_index,
                "JS/TS type fact is not postorder/dense: {type_id:?} >= {type_index}"
            );
            Ok(())
        };
        match &type_fact.shape {
            JsTsTypeShape::Named(names) => {
                ensure!(!names.is_empty(), "JS/TS named type has no path components");
            }
            JsTsTypeShape::Generic { base, arguments } => {
                check_type(*base)?;
                for argument in arguments {
                    check_type(*argument)?;
                }
            }
            JsTsTypeShape::Wrapped(type_id)
            | JsTsTypeShape::Query(type_id)
            | JsTsTypeShape::Array(type_id) => check_type(*type_id)?,
            JsTsTypeShape::Union(types)
            | JsTsTypeShape::Intersection(types)
            | JsTsTypeShape::Tuple(types) => {
                for type_id in types {
                    check_type(*type_id)?;
                }
            }
            JsTsTypeShape::Function { parameters, result } => {
                for type_id in parameters.iter().flatten() {
                    check_type(*type_id)?;
                }
                if let Some(result) = result {
                    check_type(*result)?;
                }
            }
            JsTsTypeShape::Object(members) => {
                for (name, type_id) in members {
                    ensure!(!name.is_empty(), "JS/TS object type member has no name");
                    check_type(*type_id)?;
                }
            }
            JsTsTypeShape::NoReceiver | JsTsTypeShape::Unknown => {}
        }
    }
    Ok(())
}

fn encode_type_id(id: JsTsSourceTypeId) -> u32 {
    id.get()
}

fn encode_type(fact: &brokk_bifrost_core::analyzer::js_ts_facts::JsTsTypeFact) -> Value {
    let occurrence = fact.occurrence.get();
    match &fact.shape {
        JsTsTypeShape::Named(names) => json!([occurrence, 0, names]),
        JsTsTypeShape::Generic { base, arguments } => json!([
            occurrence,
            1,
            encode_type_id(*base),
            arguments
                .iter()
                .copied()
                .map(encode_type_id)
                .collect::<Vec<_>>()
        ]),
        JsTsTypeShape::Wrapped(child) => json!([occurrence, 2, encode_type_id(*child)]),
        JsTsTypeShape::Union(types) => json!([
            occurrence,
            3,
            types
                .iter()
                .copied()
                .map(encode_type_id)
                .collect::<Vec<_>>()
        ]),
        JsTsTypeShape::Intersection(types) => json!([
            occurrence,
            4,
            types
                .iter()
                .copied()
                .map(encode_type_id)
                .collect::<Vec<_>>()
        ]),
        JsTsTypeShape::Query(child) => json!([occurrence, 5, encode_type_id(*child)]),
        JsTsTypeShape::Function { parameters, result } => json!([
            occurrence,
            6,
            parameters
                .iter()
                .map(|parameter| parameter.map(encode_type_id))
                .collect::<Vec<_>>(),
            result.map(encode_type_id)
        ]),
        JsTsTypeShape::Object(members) => json!([
            occurrence,
            7,
            members
                .iter()
                .map(|(name, child)| json!([name, encode_type_id(*child)]))
                .collect::<Vec<_>>()
        ]),
        JsTsTypeShape::Array(child) => json!([occurrence, 8, encode_type_id(*child)]),
        JsTsTypeShape::Tuple(types) => json!([
            occurrence,
            9,
            types
                .iter()
                .copied()
                .map(encode_type_id)
                .collect::<Vec<_>>()
        ]),
        JsTsTypeShape::NoReceiver => json!([occurrence, 10]),
        JsTsTypeShape::Unknown => json!([occurrence, 11]),
    }
}

pub(crate) const JS_TS_ARENA_INSERT_SQL: &str =
    "INSERT INTO source_js_ts_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";

/// `[bindings, exports, declarations, types, declaration_bindings,
/// property_receivers]`, each a positional array in arena order:
/// * binding `[import_id, kind, is_static]`;
/// * export `[occurrence_id, name_or_null, kind, local_name_or_null,
///   import_id_or_null, is_esm]`;
/// * declaration `[declaration_id, is_interface, is_global, alias_type,
///   member_type, declared_type, return_type, parameters_or_null,
///   component_props_or_null]` where parameters is an array of type-or-null and
///   component props is `[0, type]`, `[1, name]`, `[2, import]` or
///   `[3, owner_type, members]`;
/// * type `[occurrence_id, kind, ...]` with the payload of its shape; every
///   type link points at an earlier entry;
/// * declaration binding `[declaration_id, binder_id, name, is_program]`;
/// * property receiver `[declaration_id, property_id, receiver_root, binding,
///   members]`.
pub(crate) fn encode_arena(facts: &JsTsSourceFacts) -> Value {
    let bindings: Vec<Value> = facts
        .bindings
        .iter()
        .map(|binding| {
            json!([
                binding.import.get(),
                encode_import_kind(binding.kind),
                binding.is_static
            ])
        })
        .collect();
    let exports: Vec<Value> = facts
        .exports
        .iter()
        .map(|export| {
            let (kind, local_name, import) = match &export.kind {
                JsTsExportKind::Local { local_name } => (0, Some(local_name.as_str()), None),
                JsTsExportKind::Default { local_name } => (1, local_name.as_deref(), None),
                JsTsExportKind::ReexportNamed { import } => (2, None, Some(import.get())),
                JsTsExportKind::ReexportModule { import } => (3, None, Some(import.get())),
                JsTsExportKind::Star { import } => (4, None, Some(import.get())),
            };
            json!([
                export.occurrence.get(),
                export.name,
                kind,
                local_name,
                import,
                export.is_esm
            ])
        })
        .collect();
    let declarations: Vec<Value> = facts
        .declarations
        .iter()
        .map(|declaration| {
            let parameters = declaration.parameters.as_ref().map(|parameters| {
                parameters
                    .iter()
                    .map(|parameter| parameter.map(encode_type_id))
                    .collect::<Vec<_>>()
            });
            let component = declaration
                .component_props
                .as_ref()
                .map(|props| match props {
                    JsTsComponentPropsFact::Type(type_id) => json!([0, encode_type_id(*type_id)]),
                    JsTsComponentPropsFact::Named(name) => json!([1, name]),
                    JsTsComponentPropsFact::Module(import) => json!([2, import.get()]),
                    JsTsComponentPropsFact::TypeMember {
                        owner_type,
                        members,
                    } => json!([3, encode_type_id(*owner_type), members]),
                });
            json!([
                declaration.declaration.get(),
                declaration.is_interface,
                declaration.is_global,
                declaration.alias_type.map(encode_type_id),
                declaration.member_type.map(encode_type_id),
                declaration.declared_type.map(encode_type_id),
                declaration.return_type.map(encode_type_id),
                parameters,
                component
            ])
        })
        .collect();
    let types: Vec<Value> = facts.types.iter().map(encode_type).collect();
    let declaration_bindings: Vec<Value> = facts
        .declaration_bindings
        .iter()
        .map(|binding| {
            json!([
                binding.declaration.get(),
                binding.binder.get(),
                binding.name,
                binding.is_program
            ])
        })
        .collect();
    let property_receivers: Vec<Value> = facts
        .property_receivers
        .iter()
        .map(|receiver| {
            json!([
                receiver.declaration.get(),
                receiver.property.get(),
                receiver.receiver_root,
                encode_receiver_binding(receiver.binding),
                receiver.members
            ])
        })
        .collect();
    json!([
        bindings,
        exports,
        declarations,
        types,
        declaration_bindings,
        property_receivers
    ])
}

fn insert(
    tx: &Transaction<'_>,
    blob_id: i64,
    source: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(facts) = source.js_ts.as_ref() else {
        return Ok(());
    };
    validate_links(blob_id, facts, source)?;
    check_cancelled(cancellation)?;
    let (logical_rows, payload_bytes) = cost(facts);
    let (
        binding_count,
        export_count,
        declaration_count,
        type_name_count,
        type_child_count,
        type_member_count,
        type_parameter_count,
        declaration_parameter_count,
        component_member_count,
        declaration_binding_count,
        property_receiver_count,
        property_receiver_member_count,
    ) = relational_counts(facts);
    // The decoder owns the row-shape rules that the dropped child tables
    // enforced with CHECKs; run the payload through it before it is sealed.
    let arena = encode_arena(facts);
    check_cancelled(cancellation)?;
    decode_arena(
        &arena,
        &ArenaLimits {
            occurrences: source.occurrences.occurrence_count(),
            declarations: source.occurrences.declaration_count(),
            imports: source.imports.len(),
        },
    )
    .map_err(|error| error.context(format!("JS/TS source arena for blob {blob_id}")))?;
    check_cancelled(cancellation)?;
    insert_arena(tx, JS_TS_ARENA_INSERT_SQL, blob_id, "JS/TS source", &arena)?;
    // The arena row above must exist first: the cost view reads it.
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::JsTs,
        blob_id,
        brokk_bifrost_core::analyzer::js_ts_facts::JS_TS_SOURCE_FACTS_VERSION,
        usize_to_i64(logical_rows)?,
        usize_to_i64(payload_bytes)?,
    )?;
    tx.execute(
        "INSERT INTO source_language_manifests(blob_id, family, facts_version, expected_counts, file_is_external_module, file_is_esm, logical_rows, payload_bytes) VALUES(?1, 4, ?2, jsonb(json_array(?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)), ?16, ?17, ?18, ?19)",
        params![
            blob_id,
            brokk_bifrost_core::analyzer::js_ts_facts::JS_TS_SOURCE_FACTS_VERSION,
            usize_to_i64(binding_count)?,
            usize_to_i64(export_count)?,
            usize_to_i64(declaration_count)?,
            usize_to_i64(facts.types.len())?,
            usize_to_i64(type_name_count)?,
            usize_to_i64(type_child_count)?,
            usize_to_i64(type_member_count)?,
            usize_to_i64(type_parameter_count)?,
            usize_to_i64(declaration_parameter_count)?,
            usize_to_i64(component_member_count)?,
            usize_to_i64(declaration_binding_count)?,
            usize_to_i64(property_receiver_count)?,
            usize_to_i64(property_receiver_member_count)?,
            i64::from(facts.file_is_external_module),
            i64::from(facts.file_is_esm),
            usize_to_i64(logical_rows)?,
            usize_to_i64(payload_bytes)?,
        ],
    )?;
    Ok(())
}
