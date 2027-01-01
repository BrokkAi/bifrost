//! Retained member syntax for one selected source owner. Every result is query-local.
pub(crate) use crate::analyzer::resolution::python_hierarchy_policy::{
    PYTHON_BASE_PRESERVATION_RULE, PYTHON_MRO_ONLY_RULE,
};

use super::{Result, StoreError};
use crate::CancellationToken;
use crate::analyzer::resolution::SharedNameInterner;
use brokk_bifrost_core::analyzer::resolution_facts::*;
use rusqlite::{Transaction, params};

/// Selected mutable-owner domain, requested only by shared no-hit reduction.
/// The source inventory is indexed by selected blob and name bounds. An exact
/// empty set has no child spelling and therefore never matches this read.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const LATE_OPERATIONS_SQL: &str = r#"
SELECT mounts.mount_ordinal,op.site,op.form,callee.semantic_key,receiver.semantic_key
FROM temp.selected_resolution_mounts mounts
JOIN resolution_unit_summary_members member ON member.summary_id=?3
 AND member.rel_path=mounts.persisted_relative_path
JOIN temp.selected_unit_member_paths selected
 ON selected.summary_id=member.summary_id AND selected.member_ordinal=member.member_ordinal
 AND selected.mount_blob_id=mounts.blob_id
JOIN python_binding_source source ON source.blob_id=mounts.blob_id AND source.format=?1
CROSS JOIN python_member_operations op INDEXED BY python_member_operations_inventory
 ON op.blob_id=mounts.blob_id AND op.name_kind IN (0,1,2) AND op.effect IN (1,2)
LEFT JOIN resolution_semantic_sites callee
 ON callee.blob_id=op.blob_id AND callee.source_site=op.callee_reference AND callee.semantic_role='reference'
LEFT JOIN resolution_semantic_sites receiver
 ON receiver.blob_id=op.blob_id AND receiver.source_site=op.receiver_reference AND receiver.semantic_role='reference'
WHERE mounts.storage_language='python' AND (op.name_kind=2 OR EXISTS(
 SELECT 1 FROM python_member_operation_names names WHERE names.operation=op.id
 AND ((op.name_kind=0 AND names.spelling=?2)
   OR (op.name_kind=1 AND substr(?2,1,length(names.spelling))=names.spelling))))
ORDER BY mounts.mount_ordinal,op.site,op.form
"#;

/// Same-name class-object candidates. Exact names enter through the spelling
/// index; matching prefixes and Any use indexed selected-blob arms. Computed receivers have no
/// direct reference and therefore remain in the late inventory only.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const OWNER_OPERATIONS_SQL: &str = r#"
WITH candidates AS (
 SELECT op.blob_id,op.site,op.form,op.callee_reference,op.receiver_reference
 FROM python_member_operation_names names INDEXED BY python_member_operation_names_spelling
 JOIN python_member_operations op ON op.id=names.operation
 WHERE names.spelling=?2 AND op.name_kind=0 AND op.effect IN (1,2)
 UNION ALL
 SELECT op.blob_id,op.site,op.form,op.callee_reference,op.receiver_reference
 FROM temp.selected_resolution_mounts selected
 CROSS JOIN python_member_operations op INDEXED BY python_member_operations_inventory
 ON op.blob_id=selected.blob_id AND op.name_kind IN (1,2) AND op.effect IN (1,2)
 WHERE selected.storage_language='python' AND (op.name_kind=2 OR EXISTS(
  SELECT 1 FROM python_member_operation_names names WHERE names.operation=op.id
   AND substr(?2,1,length(names.spelling))=names.spelling))
)
SELECT mounts.mount_ordinal,op.site,op.form,callee.semantic_key,receiver.semantic_key
FROM candidates op
JOIN temp.selected_resolution_mounts mounts ON mounts.blob_id=op.blob_id
JOIN resolution_unit_summary_members member ON member.summary_id=?3
 AND member.rel_path=mounts.persisted_relative_path
JOIN temp.selected_unit_member_paths selected
 ON selected.summary_id=member.summary_id AND selected.member_ordinal=member.member_ordinal
 AND selected.mount_blob_id=mounts.blob_id
JOIN python_binding_source source ON source.blob_id=op.blob_id AND source.format=?1
LEFT JOIN resolution_semantic_sites callee
 ON callee.blob_id=op.blob_id AND callee.source_site=op.callee_reference AND callee.semantic_role='reference'
JOIN resolution_semantic_sites receiver
 ON receiver.blob_id=op.blob_id AND receiver.source_site=op.receiver_reference AND receiver.semantic_role='reference'
WHERE mounts.storage_language='python'
ORDER BY mounts.mount_ordinal,op.site,op.form
"#;

/// Direct attribute writes already have reference lookup and receiver-slot
/// coordinates. Reuse them rather than publishing a duplicate operation form.
/// CROSS JOIN preserves the spelling-first candidate bound through translation.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const DIRECT_MEMBER_WRITES_SQL: &str = r#"
SELECT DISTINCT mounts.mount_ordinal,writes.site,7,NULL,coalesce(direct.reference,incoming.reference)
FROM resolution_identities name INDEXED BY resolution_identities_spelling
CROSS JOIN resolution_reference_lookup_identities lookup INDEXED BY resolution_reference_lookup_identities_identity
 ON lookup.identity_id=name.id
CROSS JOIN resolution_semantic_sites target ON target.blob_id=lookup.blob_id
 AND target.semantic_key=lookup.semantic_key AND target.semantic_role='reference'
CROSS JOIN python_member_sites writes ON writes.blob_id=target.blob_id AND writes.site=target.source_site
 AND writes.write_receiver IS NOT NULL
CROSS JOIN resolution_qualified_routes qualified ON qualified.blob_id=target.blob_id AND qualified.reference=target.semantic_key
LEFT JOIN resolution_binding_projections direct ON direct.blob_id=qualified.blob_id
 AND direct.output_slot=qualified.qualifier_slot AND direct.kind<>?4
LEFT JOIN resolution_type_transfers transfer ON transfer.blob_id=qualified.blob_id AND transfer.target_slot=qualified.qualifier_slot
LEFT JOIN resolution_binding_projections incoming ON incoming.blob_id=transfer.blob_id
 AND incoming.output_slot=transfer.source_slot AND incoming.kind<>?4
CROSS JOIN temp.selected_resolution_mounts mounts ON mounts.blob_id=writes.blob_id
CROSS JOIN resolution_unit_summary_members member ON member.summary_id=?3
 AND member.rel_path=mounts.persisted_relative_path
CROSS JOIN temp.selected_unit_member_paths selected
 ON selected.summary_id=member.summary_id AND selected.member_ordinal=member.member_ordinal
 AND selected.mount_blob_id=mounts.blob_id
CROSS JOIN python_binding_source source ON source.blob_id=mounts.blob_id AND source.format=?1
WHERE name.spelling=?2 AND mounts.storage_language='python'
ORDER BY mounts.mount_ordinal,writes.site
"#;

/// Canonical lookup name for one prepared source reference.
pub(crate) const UNIVERSE_REFERENCE_NAME_SQL: &str = "SELECT name.spelling,site.source_site FROM resolution_semantic_sites site JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=site.blob_id AND lookup.semantic_key=site.semantic_key JOIN resolution_identities name ON name.id=lookup.identity_id WHERE site.blob_id=?1 AND site.semantic_key=?2 AND site.semantic_role='reference'";

/// True for a `python_member_classes` row named `class` whose statement has a
/// creation input: a metaclass, a keyword (including `**kw`), a base operand
/// or a base list that did not parse. Without one the class is created by
/// `type.__new__`, which returns the new class.
macro_rules! python_class_creation_input_sql {
    () => {
        "(class.metaclass IS NOT NULL OR class.bases_complete=0
 OR EXISTS(SELECT 1 FROM python_member_base_operands base WHERE base.blob_id=class.blob_id AND base.class=class.class)
 OR EXISTS(SELECT 1 FROM python_member_class_keywords keyword WHERE keyword.blob_id=class.blob_id AND keyword.class=class.class))"
    };
}

/// Whether the class body around site ?2 of blob ?1, if any, has an ordinary
/// namespace. Only the owner class ?3 is exempt.
pub(crate) const CLASS_NAMESPACE_CLOSED_SQL: &str = concat!(
    r#"
SELECT NOT EXISTS (
 SELECT 1 FROM python_member_sites site
 JOIN resolution_node_catalog node ON node.blob_id=site.blob_id AND node.source_scope=site.scope
 JOIN resolution_member_scope_properties scope ON scope.blob_id=node.blob_id
 AND scope.scope_head_node_key=node.local_key AND scope.scope_kind='type_body'
 JOIN resolution_semantic_sites definition ON definition.blob_id=scope.blob_id
 AND definition.semantic_key=scope.definition_semantic_key AND definition.semantic_role='definition'
 JOIN python_member_classes class ON class.blob_id=definition.blob_id AND class.class=definition.source_site
 WHERE site.blob_id=?1 AND site.site=?2 AND (?3 IS NULL OR definition.semantic_key<>?3)
 AND "#,
    python_class_creation_input_sql!(),
    ")"
);

/// Whether a builtin name read at `site` of `blob` can only mean the builtin:
/// neither a lexical hazard retained for the blob nor a class body with a
/// custom namespace can intercept it. Neither is a second authority for
/// builtin-module mutation operations.
pub(super) fn builtin_namespace_closed(
    conn: &rusqlite::Connection,
    rows: &super::python_binding_rows::PythonBindingRows,
    blob: i64,
    site: u32,
    ordinary_class_namespace: Option<u32>,
) -> Result<bool> {
    if rows.builtin_namespace_gap.is_some() {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(CLASS_NAMESPACE_CLOSED_SQL)?
        .query_row(params![blob, site, ordinary_class_namespace], |row| {
            row.get(0)
        })?)
}

/// Whether the class statement at site ?2 of blob ?1 has no creation input.
/// A class without a row has no proven inputs, so it is not plain.
pub(crate) const PLAIN_CLASS_CREATION_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM python_member_classes class WHERE class.blob_id=?1 AND class.class=?2 AND NOT ",
    python_class_creation_input_sql!(),
    ")"
);

/// Structural nodes already retain the AST-decoded string at tuple field 16
/// (`StructuralNodeJson`). Join the selected native name site's exact span;
/// never reinterpret source bytes or depend on semantic-IR materialization.
pub(crate) const PATCH_TARGET_LITERAL_SQL: &str = r#"
SELECT node.value->>'$[16]'
FROM python_member_sites site
JOIN source_fact_manifests manifest
 ON manifest.blob_id=site.blob_id AND manifest.publication_state='complete'
JOIN source_structural_facts facts ON facts.blob_id=site.blob_id
CROSS JOIN json_each(facts.nodes) node
WHERE site.blob_id=?1 AND site.site=?2
 AND node.value->>'$[3]'=site.start_byte
 AND node.value->>'$[4]'=site.end_byte
 AND json_type(node.value,'$[16]')='text'
"#;

pub(crate) fn patch_target_literal(
    connection: &rusqlite::Connection,
    blob: i64,
    name_site: u32,
    cancellation: &CancellationToken,
) -> Result<Option<String>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    super::resolution::with_resolution_read_progress_handler(
        connection,
        cancellation,
        |connection| {
            super::python_binding_rows::with_admitted_python_source(connection, blob, || {
                let mut statement = connection.prepare_cached(PATCH_TARGET_LITERAL_SQL)?;
                let mut value = None;
                for row in
                    statement.query_map(params![blob, name_site], |row| row.get::<_, String>(0))?
                {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let decoded = row?;
                    if let Some(previous) = &value {
                        assert_eq!(previous, &decoded, "one literal span has one decoded value");
                    } else {
                        value = Some(decoded);
                    }
                }
                Ok(value)
            })
        },
    )
}

fn member_names_code(names: &PythonMemberNames) -> i64 {
    match names {
        PythonMemberNames::Exact(_) => 0,
        PythonMemberNames::Prefix(_) => 1,
        PythonMemberNames::Any => 2,
    }
}

fn member_effect_code(effect: &PythonMemberEffect) -> i64 {
    code(
        &[
            PythonMemberEffect::Read,
            PythonMemberEffect::Write,
            PythonMemberEffect::Delete,
        ],
        effect,
    )
}

#[test]
fn any_write_index_predicate_matches_enum_conversions() {
    assert_eq!(member_names_code(&PythonMemberNames::Any), 2);
    assert_eq!(member_effect_code(&PythonMemberEffect::Write), 1);
    assert_eq!(member_effect_code(&PythonMemberEffect::Delete), 2);
    assert_eq!(member_effect_code(&PythonMemberEffect::Read), 0);
}

fn code<T: PartialEq>(variants: &[T], value: &T) -> i64 {
    variants
        .iter()
        .position(|candidate| candidate == value)
        .expect("known source variant") as i64
}

/// The persisted code of one member role, in the order the rows are written.
pub(crate) fn member_role_code(role: PythonNativeMemberRole) -> i64 {
    code(
        &[
            PythonNativeMemberRole::OrdinaryFunction,
            PythonNativeMemberRole::ClassMethodCandidate,
            PythonNativeMemberRole::StaticMethodCandidate,
            PythonNativeMemberRole::PropertyCandidate,
            PythonNativeMemberRole::DescriptorCandidate,
            PythonNativeMemberRole::OrdinaryValue,
            PythonNativeMemberRole::Unknown,
            PythonNativeMemberRole::AnnotationOnly,
        ],
        &role,
    )
}

pub(crate) fn decorator_role_code(role: PythonNativeDecoratorRole) -> i64 {
    code(
        &[
            PythonNativeDecoratorRole::Property,
            PythonNativeDecoratorRole::ClassMethod,
            PythonNativeDecoratorRole::StaticMethod,
            PythonNativeDecoratorRole::PropertyGetter,
            PythonNativeDecoratorRole::PropertySetter,
            PythonNativeDecoratorRole::PropertyDeleter,
            PythonNativeDecoratorRole::Other,
        ],
        &role,
    )
}

#[doc(hidden)]
pub fn publish(
    tx: &Transaction<'_>,
    blob: i64,
    facts: &FileResolutionFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let receivers = facts
        .type_transfers
        .iter()
        .filter(|row| row.kind == ResolutionTypeTransferKind::Receiver)
        .map(|row| (row.output, row.input))
        .collect::<crate::hash::HashMap<_, _>>();
    let calls = facts
        .python_super_contexts
        .iter()
        .map(|row| row.call)
        .collect::<crate::hash::HashSet<_>>();
    // Retain the two reader domains plus every python_member_* foreign-key
    // target. This set belongs to this one file's publication transaction.
    let mut retained = crate::hash::HashSet::default();
    // Mutation gaps and their enclosing control statements need positions so
    // import-time reads can be ordered against the earliest possible write.
    retained.extend(facts.gaps.iter().filter_map(|gap| {
        matches!(gap.route(), Some(ResolutionRouteGap::UnknownBinder { .. })).then_some(gap.site)
    }));
    retained.extend(facts.python_guards.iter().map(|guard| guard.site));
    retained.extend(facts.type_slots.iter().map(|row| row.site));
    for row in &facts.python_classes {
        retained.insert(row.class);
        retained.extend(row.metaclass_expression);
    }
    retained.extend(
        facts
            .python_base_operands
            .iter()
            .map(|row| row.expression_site),
    );
    retained.extend(
        facts
            .python_class_keywords
            .iter()
            .map(|row| row.expression_site),
    );
    for row in &facts.python_member_roles {
        retained.extend([row.owner, row.member]);
        retained.extend(row.callable);
        retained.extend(row.receiver_parameter);
    }
    for row in &facts.python_decorators {
        retained.extend([row.declaration, row.expression_site]);
    }
    for row in &facts.python_parameters {
        retained.extend([row.callable, row.parameter]);
    }
    retained.extend(facts.python_call_arguments.iter().map(|row| row.call));
    for row in &facts.python_annotations {
        retained.extend([row.owner, row.syntax_site]);
    }
    for row in &facts.python_super_contexts {
        retained.extend([row.call, row.callee]);
        retained.extend(row.callable);
        retained.extend(row.class_cell);
        retained.extend(row.first_parameter);
    }
    retained.extend(facts.python_receiver_writes.iter().map(|row| row.site));
    for row in &facts.python_member_operations {
        // Both coordinates are FK targets, including PatchPath's literal name.
        retained.extend([row.site, row.name_site]);
    }
    for identifier in &facts.identifiers {
        let site = facts.sites[identifier.site.index()];
        if identifier.role == ResolutionIdentifierRole::Reference
            && facts.scopes[site.scope.index()].kind == ResolutionScopeKind::TypeBody
        {
            retained.insert(identifier.site);
        }
        if let Some(input) = identifier.qualifier.and_then(|slot| receivers.get(&slot))
            && calls.contains(&facts.type_slots[input.index()].site)
        {
            retained.insert(identifier.site);
        }
    }
    // A direct attribute write is a nullable column pair on its own site row:
    // `write_receiver IS NOT NULL` is the write's presence marker.
    let mut writes = crate::hash::HashMap::default();
    for row in &facts.python_receiver_writes {
        let previous = writes.insert(row.site, (row.receiver.get(), row.value.map(|id| id.get())));
        assert!(previous.is_none(), "one receiver write per site");
    }
    let sites = facts
        .sites
        .iter()
        .enumerate()
        .filter(|(ordinal, _)| retained.contains(&ResolutionSiteId::new(*ordinal as u32)))
        .map(|(ordinal, row)| {
            let write = writes.get(&ResolutionSiteId::new(ordinal as u32));
            (
                blob,
                ordinal as u32,
                row.scope.get(),
                row.start_byte as i64,
                row.end_byte as i64,
                write.map(|(receiver, _)| *receiver),
                write.and_then(|(_, value)| *value),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_sites VALUES",
        "(?,?,?,?,?,?,?)",
        &sites,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member sites"));
    }
    let slots = facts
        .type_slots
        .iter()
        .enumerate()
        .map(|(ordinal, row)| (blob, ordinal as u32, row.site.get()))
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_type_slots VALUES",
        "(?,?,?)",
        &slots,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member slots"));
    }
    let batch = facts
        .python_classes
        .iter()
        .map(|row| {
            (
                blob,
                row.class.get(),
                row.metaclass_expression.map(|id| id.get()),
                row.bases_complete,
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_classes VALUES",
        "(?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_base_operands
        .iter()
        .map(|row| {
            (
                blob,
                row.class.get(),
                row.ordinal,
                row.expression_site.get(),
                row.slot.get(),
                code(
                    &[PythonNativeBaseKind::Plain, PythonNativeBaseKind::Star],
                    &row.kind,
                ),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_base_operands VALUES",
        "(?,?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_class_keywords
        .iter()
        .map(|row| {
            (
                blob,
                row.class.get(),
                row.ordinal,
                row.expression_site.get(),
                row.value.get(),
                row.name.map(|id| facts.names[id.index()].spelling.as_str()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_class_keywords VALUES",
        "(?,?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_member_roles
        .iter()
        .map(|row| {
            (
                blob,
                row.owner.get(),
                row.member.get(),
                member_role_code(row.kind),
                row.callable.map(|id| id.get()),
                row.receiver_parameter.map(|id| id.get()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_member_roles VALUES",
        "(?,?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_decorators
        .iter()
        .map(|row| {
            // NULL receiver: the decorator expression has no structured receiver.
            let receiver = facts
                .identifiers
                .iter()
                .find(|id| id.site == row.expression_site)
                .and_then(|id| id.qualifier)
                .and_then(|slot| receivers.get(&slot))
                .map(|slot| facts.type_slots[slot.index()].site.get());
            (
                blob,
                row.declaration.get(),
                row.ordinal,
                row.expression_site.get(),
                row.value_slot.get(),
                decorator_role_code(row.role),
                receiver,
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_decorators VALUES",
        "(?,?,?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_parameters
        .iter()
        .map(|row| {
            (
                blob,
                row.callable.get(),
                row.parameter.get(),
                row.ordinal,
                code(
                    &[
                        PythonNativeParameterKind::PositionalOnly,
                        PythonNativeParameterKind::PositionalOrKeyword,
                        PythonNativeParameterKind::KeywordOnly,
                        PythonNativeParameterKind::VarPositional,
                        PythonNativeParameterKind::VarKeyword,
                    ],
                    &row.kind,
                ),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_parameters VALUES",
        "(?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    // The call's Argument slot is anchored at the whole call, not its
    // operand. Retain the expression selected by the producer's Argument
    // transfer so proxy prerequisites can ask for that exact Reference.
    let argument_inputs = facts
        .type_transfers
        .iter()
        .filter(|row| row.kind == ResolutionTypeTransferKind::Argument)
        .map(|row| (row.output, row.input))
        .collect::<crate::hash::HashMap<_, _>>();
    let argument_values = facts
        .call_arguments
        .iter()
        .map(|row| ((row.call, row.ordinal), argument_inputs[&row.value]))
        .collect::<crate::hash::HashMap<_, _>>();
    let batch = facts
        .python_call_arguments
        .iter()
        .map(|row| {
            (
                blob,
                row.call.get(),
                row.ordinal,
                code(
                    &[
                        PythonNativeArgumentKind::Positional,
                        PythonNativeArgumentKind::Keyword,
                        PythonNativeArgumentKind::Star,
                        PythonNativeArgumentKind::DoubleStar,
                    ],
                    &row.kind,
                ),
                argument_values[&(row.call, row.ordinal)].get(),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_call_arguments VALUES",
        "(?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_annotations
        .iter()
        .map(|row| {
            (
                blob,
                row.owner.get(),
                row.syntax_site.get(),
                row.type_slot.get(),
                code(
                    &[
                        PythonNativeAnnotationMode::Eager,
                        PythonNativeAnnotationMode::Deferred,
                        PythonNativeAnnotationMode::Quoted,
                    ],
                    &row.mode,
                ),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_annotations VALUES",
        "(?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining member inputs"));
    }
    let batch = facts
        .python_super_contexts
        .iter()
        .map(|row| {
            (
                blob,
                row.call.get(),
                row.callee.get(),
                row.callable.map(|id| id.get()),
                row.class_cell.map(|id| id.get()),
                row.first_parameter.map(|id| id.get()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_super_contexts VALUES",
        "(?,?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("cancelled retaining super context"));
    }
    let super_members = facts
        .identifiers
        .iter()
        .filter_map(|identifier| {
            let input = identifier.qualifier.and_then(|slot| receivers.get(&slot))?;
            let source = facts.type_slots[input.index()].site;
            calls
                .contains(&source)
                .then_some((blob, source.get(), identifier.site.get()))
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_member_super_members VALUES",
        "(?,?,?)",
        &super_members,
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "cancelled retaining structured member receiver",
        ));
    }
    // Operation names need each generated operation ID from last_insert_rowid.
    for row in &facts.python_member_operations {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "cancelled retaining member operations",
            ));
        }
        let (_, names) = match &row.names {
            PythonMemberNames::Exact(names) => (0, names.as_slice()),
            PythonMemberNames::Prefix(name) => {
                assert!(
                    !facts.names[name.index()].spelling.is_empty(),
                    "empty prefix is Any"
                );
                (1, std::slice::from_ref(name))
            }
            PythonMemberNames::Any => (2, &[][..]),
        };
        tx.prepare_cached("INSERT INTO python_member_operations(blob_id,site,name_site,form,effect,name_kind,callee_reference,receiver_reference,receiver_slot) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)")?
            .execute(params![blob, row.site.get(), row.name_site.get(), code(&[
                PythonMemberForm::Getattr, PythonMemberForm::Setattr, PythonMemberForm::Delattr,
                PythonMemberForm::DictWrite, PythonMemberForm::DictUpdate,
                PythonMemberForm::PatchObject, PythonMemberForm::PatchPath,
            ], &row.form), member_effect_code(&row.effect),
                member_names_code(&row.names), row.callee_reference.map(|id| id.get()), row.receiver_reference.map(|id| id.get()), row.receiver_slot.map(|id| id.get())])?;
        let operation = tx.last_insert_rowid();
        for (ordinal, name) in names.iter().enumerate() {
            tx.prepare_cached("INSERT INTO python_member_operation_names VALUES(?1,?2,?3)")?
                .execute(params![
                    operation,
                    ordinal as i64,
                    facts.names[name.index()].spelling
                ])?;
        }
    }
    Ok(())
}

use super::resolution_selection::SelectedResolutionMountInventory;
use crate::analyzer::resolution::{
    ClassCreationKind, ImplicitBaseInputs, ImplicitRootObject, ResolutionCompletion,
    ResolutionIncompleteReason, SelectedResolutionMountOrdinal, SelectedTypedRowIdentity,
    SemanticId,
};
use rusqlite::OptionalExtension;

/// The authored root reference and its structurally selected optional member.
#[derive(Debug)]
pub(crate) struct PythonImportReference<'a> {
    pub(crate) blob: i64,
    pub(crate) path: &'a str,
    pub(crate) site: u32,
    pub(crate) spelling: &'a str,
    pub(crate) member: Option<&'a str>,
    pub(crate) ordinary_class_namespace: Option<SemanticId>,
}

/// One imported module/member spelling, proven except for later writes: it is an
/// identity only while no write replaces the importer's or provider's cell.
#[derive(Debug)]
pub(crate) struct PythonImportCandidate {
    pub(crate) module: String,
    pub(crate) member: String,
    pub(crate) importer: String,
    pub(crate) bound: String,
    pub(crate) provider: String,
}

/// Prove an exact imported module/member spelling in the selected environment.
/// Callers supply matching binding rows and keep the mutation memo query-local.
/// This admits identity only; each consumer owns its intrinsic/semantic table.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admitted_python_import_member(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    rows: &super::python_binding_rows::PythonBindingRows,
    profile: super::resolution_operation::python_lexical::PythonBindingProfile,
    reference: PythonImportReference<'_>,
    session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<(String, String)>> {
    let candidate = python_import_candidate(
        selection,
        environment,
        rows,
        profile,
        reference,
        session,
        cancellation,
    )?;
    unwritten_identity(candidate, mutations)
}

/// The identity a candidate proves once the query's writes are known.
fn unwritten_identity(
    candidate: Option<PythonImportCandidate>,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<(String, String)>> {
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    Ok(mutations
        .preserves_import(
            &candidate.importer,
            &candidate.bound,
            &candidate.provider,
            &candidate.module,
            &candidate.member,
        )?
        .then_some((candidate.module, candidate.member)))
}

/// Every part of [`admitted_python_import_member`]'s proof that reads no writes.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn python_import_candidate(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    rows: &super::python_binding_rows::PythonBindingRows,
    profile: super::resolution_operation::python_lexical::PythonBindingProfile,
    reference: PythonImportReference<'_>,
    session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    cancellation: &CancellationToken,
) -> Result<Option<PythonImportCandidate>> {
    use super::resolution_operation::python_lexical::{self, PythonBindingProofs};
    use crate::analyzer::resolution::temporal_binding::SessionBudget;
    let PythonImportReference {
        blob,
        path,
        site,
        spelling,
        member,
        ordinary_class_namespace,
    } = reference;
    let conn = selection.connection();
    let Some(mut state) = python_lexical::lexical_selection(
        rows,
        site,
        spelling,
        profile,
        PythonBindingProofs::default(),
    ) else {
        return Ok(None);
    };
    let mut budget = SessionBudget {
        session,
        cancellation,
    };
    python_lexical::select_lexical(&mut state, rows, &mut budget, cancellation)?;
    let [selected] = state.selection.selected.as_slice() else {
        return Ok(None);
    };
    let Some(event) = rows.event(selected.occurrence) else {
        return Ok(None);
    };
    let Some(slot) = rows.slot(event.slot) else {
        return Ok(None);
    };
    if !state.selected_import_identity_is_unique(rows, slot.scope, event.event) {
        return Ok(None);
    }
    let Some(import) = rows.event_imports(event.event).next() else {
        return Ok(None);
    };
    if !python_lexical::unconditional_import(rows, import.import_site.get()) {
        return Ok(None);
    }
    let imports = conn.prepare_cached(
                        "SELECT DISTINCT imported.module_name,imported.requested_name,imported.form,imported.relative_level,
                          imported.importer_container,imported.target_container,
                          EXISTS(SELECT 1 FROM python_unit_summary_providers provider
                           WHERE provider.summary_id=imported.summary_id AND provider.container_path=imported.target_container
                            AND provider.state IN ('selected','alternative') AND (provider.member_ordinal IS NOT NULL OR provider.kind='namespace'))
                         FROM python_unit_summary_imports imported
                         JOIN resolution_unit_summary_members source ON source.summary_id=imported.summary_id AND source.member_ordinal=imported.member_ordinal
 JOIN temp.selected_unit_member_mounts source_selected ON source_selected.summary_id=source.summary_id AND source_selected.member_ordinal=source.member_ordinal
 JOIN temp.surface_dense imported_site ON imported_site.blob_id=source_selected.blob_id AND imported_site.id_space=1 AND imported_site.surface_ordinal=imported.import_surface_ordinal
                         WHERE imported.summary_id=?1 AND source_selected.blob_id=?2 AND imported_site.dense_id=?3 AND source.rel_path=?4",
                    )?.query_map(params![environment, blob, import.import_site.get(), path], |row|
                        Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,String>(2)?,row.get::<_,u32>(3)?,row.get::<_,String>(4)?,row.get::<_,String>(5)?,row.get::<_,bool>(6)?)))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [(module, requested, form, 0, importer, provider, false)] = imports.as_slice() else {
        return Ok(None);
    };
    let member = match (form.as_str(), member) {
        ("from", None) => requested.as_str(),
        ("module", Some(member)) => member,
        _ => return Ok(None),
    };
    if !builtin_namespace_closed(
        conn,
        rows,
        blob,
        site,
        ordinary_class_namespace.and_then(SemanticId::local_key),
    )? {
        return Ok(None);
    }
    Ok(Some(PythonImportCandidate {
        module: module.clone(),
        member: member.to_owned(),
        importer: importer.clone(),
        bound: spelling.to_owned(),
        provider: provider.clone(),
    }))
}

/// Resolve only retained decorator syntax and the native temporal import binder.
/// No source spelling alone proves standard-library authority.
/// Resolve a structurally selected name, attribute or call to its admitted import identity.
#[allow(clippy::too_many_arguments)]
pub(crate) fn expression_import_identity(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    blob: i64,
    path: &str,
    expression_site: u32,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    ordinary_class_namespace: Option<SemanticId>,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<(Option<(String, String)>, String)> {
    let session =
        brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded();
    expression_import_identity_in_session(
        selection,
        environment,
        blob,
        path,
        expression_site,
        rows,
        cancellation,
        ordinary_class_namespace,
        mutations,
        &session,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expression_import_identity_in_session(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    blob: i64,
    path: &str,
    expression_site: u32,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    ordinary_class_namespace: Option<SemanticId>,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
    session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
) -> Result<(Option<(String, String)>, String)> {
    let (candidate, spelling) = expression_import_candidate(
        selection,
        environment,
        blob,
        path,
        expression_site,
        rows,
        cancellation,
        ordinary_class_namespace,
        session,
    )?;
    Ok((unwritten_identity(candidate, mutations)?, spelling))
}

// Both queries answer for one decorator, so neither may read the whole blob.
// They seek with or without planner statistics, which a fresh store lacks: an
// OR over two indexes, or a join SQLite can reorder, falls back to reading
// every site of the blob there.

/// The reference named by one decorator expression, or by its callee when the
/// decorator is a call.
pub(super) const DECORATOR_REFERENCE_SQL: &str = "WITH matched(semantic_key) AS (
   SELECT semantic_key FROM resolution_semantic_sites
    WHERE blob_id=?1 AND source_site=?2 AND semantic_role='reference'
   UNION
   SELECT obligation.callee_reference FROM resolution_semantic_catalog call
    CROSS JOIN resolution_call_obligations obligation ON obligation.blob_id=call.blob_id AND obligation.call=call.local_key
    WHERE call.blob_id=?1 AND likelihood(call.identity_digest=?3,0.000001))
 SELECT semantic.semantic_key,semantic.source_site,name.spelling
 FROM matched
 CROSS JOIN resolution_semantic_sites semantic ON semantic.blob_id=?1 AND semantic.semantic_role='reference' AND semantic.semantic_key=matched.semantic_key
 CROSS JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=semantic.blob_id AND lookup.semantic_key=semantic.semantic_key
 CROSS JOIN resolution_identities name ON name.id=lookup.identity_id
 ORDER BY semantic.semantic_key";

/// The prefix references of one qualified reference.
pub(super) const DECORATOR_QUALIFIER_PREFIX_SQL: &str = "WITH qualifier(slot) AS (
   SELECT qualifier_slot FROM resolution_qualified_routes WHERE blob_id=?1 AND reference=?2
   UNION ALL
   SELECT transfer.source_slot FROM resolution_qualified_routes route
    CROSS JOIN resolution_type_transfers transfer ON transfer.blob_id=route.blob_id AND transfer.target_slot=route.qualifier_slot
    WHERE route.blob_id=?1 AND route.reference=?2)
 SELECT DISTINCT prefix.source_site,name.spelling
 FROM qualifier
 CROSS JOIN resolution_binding_projections projection ON projection.blob_id=?1 AND projection.output_slot=qualifier.slot
 CROSS JOIN resolution_semantic_sites prefix ON prefix.blob_id=projection.blob_id AND prefix.semantic_role='reference' AND prefix.semantic_key=projection.reference
 CROSS JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=prefix.blob_id AND lookup.semantic_key=prefix.semantic_key
 CROSS JOIN resolution_identities name ON name.id=lookup.identity_id";

#[allow(clippy::too_many_arguments)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn expression_import_candidate(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    blob: i64,
    path: &str,
    expression_site: u32,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    ordinary_class_namespace: Option<SemanticId>,
    session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
) -> Result<(Option<PythonImportCandidate>, String)> {
    use crate::analyzer::store::resolution_operation::python_lexical::PythonBindingProfile;
    let conn = selection.connection();
    let profile: String = conn
        .prepare_cached(
            "SELECT observation FROM python_unit_summary_roots WHERE summary_id=?1 LIMIT 1",
        )?
        .query_row([environment], |row| row.get(0))?;
    let profile = match profile.as_str() {
        "runtime" => PythonBindingProfile::Runtime,
        "typing" => PythonBindingProfile::Typing,
        _ => return Err(StoreError::corrupt("invalid Python decorator observation")),
    };
    // A call decorator is classified by its AST-produced callee, not its
    // result. Ordinary name and attribute decorators already name a reference.
    let call =
        crate::analyzer::resolution::call_semantic_identity(ResolutionSiteId::new(expression_site))
            .fragment_local_digest();
    let reference = conn
        .prepare_cached(DECORATOR_REFERENCE_SQL)?
        .query_map(params![blob, expression_site, call.as_slice()], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut candidate = None;
    let mut spelling = String::from("<unknown>");
    if let [(reference, reference_site, terminal)] = reference.as_slice() {
        // The AST qualifier is a receiver transfer from its prefix expression.
        let prefixes = conn
            .prepare_cached(DECORATOR_QUALIFIER_PREFIX_SQL)?
            .query_map(params![blob, reference], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let root = match prefixes.as_slice() {
            [] => Some((*reference_site, terminal.as_str(), None)),
            [(site, name)] => Some((*site, name.as_str(), Some(terminal.as_str()))),
            _ => None,
        };
        spelling = match root {
            Some((_, name, Some(member))) => format!("{name}.{member}"),
            _ => terminal.clone(),
        };
        if let Some((site, name, member)) = root {
            candidate = python_import_candidate(
                selection,
                environment,
                rows,
                profile,
                PythonImportReference {
                    blob,
                    path,
                    site,
                    spelling: name,
                    member,
                    ordinary_class_namespace,
                },
                session,
                cancellation,
            )?;
        }
    }
    Ok((candidate, spelling))
}

/// Whether a decorator expression site is a call (`@dec(...)`) rather than a
/// bare reference (`@dec`). The two applied forms are not interchangeable.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn decorator_expression_is_call(
    selection: &SelectedResolutionMountInventory<'_>,
    blob: i64,
    expression_site: u32,
) -> Result<bool> {
    let call =
        crate::analyzer::resolution::call_semantic_identity(ResolutionSiteId::new(expression_site))
            .fragment_local_digest();
    let exists: bool = selection
        .connection()
        .prepare_cached(
            "SELECT EXISTS(
               SELECT 1 FROM resolution_semantic_catalog call
               JOIN resolution_call_obligations obligation
                 ON obligation.blob_id=call.blob_id AND obligation.call=call.local_key
               WHERE call.blob_id=?1
                 AND likelihood(call.identity_digest=?2,0.000001))",
        )?
        .query_row(params![blob, call.as_slice()], |row| row.get(0))?;
    Ok(exists)
}

/// A keyword-only factory is admitted only with complete, consistent call evidence.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn decorator_call_keywords_admitted(
    selection: &SelectedResolutionMountInventory<'_>,
    blob: i64,
    expression: u32,
    allowed: &[&str],
) -> Result<bool> {
    let conn = selection.connection();
    let digest =
        crate::analyzer::resolution::call_semantic_identity(ResolutionSiteId::new(expression))
            .fragment_local_digest();
    let counts: Option<(usize, usize, usize)> = conn
        .prepare_cached(
            "SELECT json_array_length(obligation.argument_slots, '$[0]'),
          (SELECT count(*) FROM python_member_call_arguments WHERE blob_id=?1 AND call=?3),
          (SELECT count(*) FROM resolution_call_arguments WHERE blob_id=?1 AND call_site=?3)
         FROM resolution_semantic_catalog call JOIN resolution_call_obligations obligation
           ON obligation.blob_id=call.blob_id AND obligation.call=call.local_key
         WHERE call.blob_id=?1
           AND likelihood(call.identity_digest=?2,0.000001)",
        )?
        .query_row(params![blob, digest.as_slice(), expression], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((expected, members, labels)) = counts else {
        return Ok(false);
    };
    if expected != members || expected != labels {
        return Ok(false);
    }
    let mut stmt = conn.prepare_cached(
        "SELECT argument.kind, label.label, item.value->>'$[3]'
         FROM resolution_semantic_catalog call JOIN resolution_call_obligations obligation
           ON obligation.blob_id=call.blob_id AND obligation.call=call.local_key
         JOIN json_each(obligation.argument_slots, '$[0]') item
         LEFT JOIN python_member_call_arguments argument ON argument.blob_id=call.blob_id
           AND argument.call=?3 AND argument.ordinal=item.value->>'$[1]'
         LEFT JOIN resolution_call_arguments label ON label.blob_id=call.blob_id
           AND label.call_site=?3 AND label.list_ordinal=item.value->>'$[0]'
           AND label.ordinal=item.value->>'$[1]'
         WHERE call.blob_id=?1
           AND likelihood(call.identity_digest=?2,0.000001)",
    )?;
    let rows = stmt.query_map(params![blob, digest.as_slice(), expression], |row| {
        Ok((
            row.get::<_, Option<i64>>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    let mut seen = std::collections::HashSet::new();
    for row in rows {
        let (kind, label, obligation_label) = row?;
        let Some(label) = label else { return Ok(false) };
        if kind != Some(1)
            || obligation_label.as_ref() != Some(&label)
            || !allowed.contains(&label.as_str())
            || !seen.insert(label)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The decorator expressions of one class, outermost first.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn class_decorator_expressions(
    selection: &SelectedResolutionMountInventory<'_>,
    blob: i64,
    class_site: u32,
) -> Result<Vec<u32>> {
    Ok(selection
        .connection()
        .prepare_cached(
            "SELECT expression_site FROM python_member_decorators
         WHERE blob_id=?1 AND declaration=?2 ORDER BY ordinal",
        )?
        .query_map(params![blob, class_site], |row| row.get::<_, u32>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// What one class decorator expression proves without reading any write.
pub(crate) struct ClassDecoratorProof {
    spelling: String,
    /// The imported object that the expression names.
    pub(crate) import: Option<PythonImportCandidate>,
    /// Whether that object, applied in this form, keeps the declared class.
    pub(crate) keeps_class: bool,
}

/// Proves each decorator expression of one class. `None` means that the class's
/// binding rows are unavailable or that the read was cancelled or stopped.
#[allow(clippy::too_many_arguments)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn class_decorator_proofs(
    selection: &SelectedResolutionMountInventory<'_>,
    budget: &super::cache_budget::StoreCacheBudget,
    environment: i64,
    blob: i64,
    blob_oid: git2::Oid,
    path: &str,
    decorators: &[u32],
    session: &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<ClassDecoratorProof>>> {
    // Every decorated class of a file reads the same whole-file rows, so load
    // them through the store's content-keyed budget. An uncached read per
    // class made a file's decorated classes quadratic in its size (#14615).
    // Rows the budget declines are read again by the next class: request
    // memory stays under the owner budget, and pressure means recomputation.
    let Some(rows) = super::python_binding_rows::PythonBindingRows::load(
        selection.connection(),
        budget,
        blob,
        Some(blob_oid),
        cancellation,
    )?
    else {
        // Cancelled, or the rows are no longer available: either way the
        // class's inputs are unavailable, as a cancelled uncached read was.
        return Ok(None);
    };
    let mut proofs = Vec::with_capacity(decorators.len());
    for &expression_site in decorators {
        if cancellation.is_cancelled() || !session.scope_step() {
            return Ok(None);
        }
        let (import, spelling) = expression_import_candidate(
            selection,
            environment,
            blob,
            path,
            expression_site,
            &rows,
            cancellation,
            None,
            session,
        )?;
        let is_call = decorator_expression_is_call(selection, blob, expression_site)?;
        let entry = import.as_ref().and_then(|import| {
            brokk_bifrost_python::intrinsics::MEMBER_PRESERVING_CLASS_DECORATORS
                .iter()
                .find(|entry| entry.module == import.module && entry.member == import.member)
        });
        let keeps_class = match entry {
            Some(entry) if is_call && entry.call => match entry.call_keywords {
                Some(keywords) => {
                    decorator_call_keywords_admitted(selection, blob, expression_site, keywords)?
                }
                None => true,
            },
            Some(entry) if !is_call => entry.bare,
            _ => false,
        };
        proofs.push(ClassDecoratorProof {
            spelling,
            import,
            keeps_class,
        });
    }
    Ok((!cancellation.is_cancelled()).then_some(proofs))
}

#[allow(clippy::too_many_arguments)]
fn class_decorator_completion(
    selection: &SelectedResolutionMountInventory<'_>,
    identities: &crate::analyzer::resolution::SelectedContextIdentities,
    environment: i64,
    blob: i64,
    blob_oid: git2::Oid,
    class_site: u32,
    path: &str,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<ResolutionCompletion>> {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

    let decorators = class_decorator_expressions(selection, blob, class_site)?;
    if decorators.is_empty() {
        return Ok(Some(ResolutionCompletion::Complete));
    }
    let Some(proofs) = class_decorator_proofs(
        selection,
        mutations.cache_budget(),
        environment,
        blob,
        blob_oid,
        path,
        &decorators,
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded(),
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let mut completion = ResolutionCompletion::Complete;
    for proof in proofs {
        let unwritten = unwritten_identity(proof.import, mutations)?.is_some();
        if !(unwritten && proof.keeps_class) {
            // #7979: workspace decorators preserve candidates without a member-preservation proof.
            let kind =
                brokk_bifrost_store_api::resolution::FrozenLabel::PythonClassDecoratorUnproven;
            let label = format!(
                "{}:{path}#class={class_site}:{}",
                kind.label(),
                proof.spelling
            );
            let mut hash = CanonicalHasher::new(b"python-class-decorator-unproven:v1");
            hash.field("subject", label.as_bytes());
            let reason = identities.named_unaudited_semantic(hash.finish(), kind, &label);
            completion = completion.combine(&ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(reason),
            ]));
        }
    }
    Ok((!cancellation.is_cancelled()).then_some(completion))
}

/// This is one selected owner seek, including a real empty operand inventory.
/// The environment is an already selected publication, never the newest row.
#[doc(hidden)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub fn implicit_inputs(
    identities: &crate::analyzer::resolution::SelectedContextIdentities,
    environment: i64,
    owner: SemanticId,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<ImplicitBaseInputs>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) else {
        return Ok(None);
    };
    let selection = mutations.selection();
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    if mount.semantic_language() != crate::analyzer::Language::Python {
        return Ok(None);
    }
    let conn = selection.connection();
    let row = conn.prepare_cached(
        "SELECT class.class,class.bases_complete,class.metaclass,
          (SELECT count(*) FROM python_member_base_operands base WHERE base.blob_id=class.blob_id AND base.class=class.class),
          EXISTS(SELECT 1 FROM python_member_base_operands base WHERE base.blob_id=class.blob_id AND base.class=class.class AND base.kind<>0),
          EXISTS(SELECT 1 FROM python_member_class_keywords keyword WHERE keyword.blob_id=class.blob_id AND keyword.class=class.class AND (keyword.name IS NULL OR keyword.name<>'metaclass')),
          EXISTS(SELECT 1 FROM python_member_decorators decorator WHERE decorator.blob_id=class.blob_id AND decorator.declaration=class.class)
         FROM resolution_semantic_sites semantic
         JOIN python_member_classes class ON class.blob_id=semantic.blob_id AND class.class=semantic.source_site
         JOIN python_binding_source source ON source.blob_id=class.blob_id AND source.format=?3
         WHERE semantic.blob_id=?1 AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'")?
        .query_row(params![mount.blob_id(), key, super::python_binding_rows::NATIVE_SOURCE_FORMAT], |r|
            Ok((r.get::<_,u32>(0)?,r.get::<_,bool>(1)?,r.get::<_,Option<u32>>(2)?,r.get::<_,u32>(3)?,r.get::<_,bool>(4)?,r.get::<_,bool>(5)?,r.get::<_,bool>(6)?)))
        .optional()?;
    let Some((site, complete, metaclass, count, expanded, keywords, decorated)) = row else {
        return Ok(None);
    };
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let creation = if metaclass.is_some() || keywords {
        ClassCreationKind::Custom
    } else if expanded || !complete {
        ClassCreationKind::Unknown
    } else {
        ClassCreationKind::Ordinary
    };
    // This reader proves authored creation inputs only. The language hook
    // supplies a version-selected universe root; without that rule the root
    // obligation remains explicit. A configuration digest is not a root.
    let root_object: Option<ImplicitRootObject> = None;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let completion = if creation != ClassCreationKind::Ordinary
        || (count == 0 && root_object.is_none())
    {
        ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(owner)])
    } else {
        ResolutionCompletion::Complete
    };
    let preservation_completion = if complete && !expanded {
        ResolutionCompletion::Complete
    } else {
        ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(owner)])
    };
    let decorators = if decorated {
        match class_decorator_completion(
            selection,
            identities,
            environment,
            mount.blob_id(),
            mount.blob_oid(),
            site,
            mount.persisted_relative_path(),
            cancellation,
            mutations,
        )? {
            Some(decorators) => decorators,
            None if cancellation.is_cancelled() => return Ok(None),
            // The class is known to be decorated, but its binding rows are
            // no longer available, so no decorator is proven.
            None => {
                let reason = ResolutionIncompleteReason::UnsupportedSemantic(owner);
                ResolutionCompletion::incomplete([reason])
            }
        }
    } else {
        ResolutionCompletion::Complete
    };
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    Ok(Some(ImplicitBaseInputs {
        // __init_subclass__ or later module __bases__ writes remain known residuals, unchanged from master.
        base_preservation: if let Some(reference_site) = metaclass {
            let reference = conn.prepare_cached("SELECT semantic_key FROM resolution_semantic_sites WHERE blob_id=?1 AND source_site=?2 AND semantic_role='reference'")?.query_row(params![mount.blob_id(),reference_site],|row|row.get::<_,u32>(0)).optional()?;
            let references = reference
                .into_iter()
                .map(|key| SemanticId::local(ordinal, key))
                .collect::<Vec<_>>();
            let completion = if keywords || references.is_empty() {
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                    owner,
                )])
            } else if decorated {
                preservation_completion
                    .combine(&completion)
                    .combine(&decorators)
            } else {
                preservation_completion
            };
            Some(crate::analyzer::resolution::BasePreservationGuard {
                references,
                terminal: PYTHON_BASE_PRESERVATION_RULE.terminal,
                absent_members: PYTHON_BASE_PRESERVATION_RULE.absent_members,
                // Namespace preparation can inject members absent from the authored inventory.
                enclosing_absent_members: PYTHON_BASE_PRESERVATION_RULE.enclosing_absent_members,
                completion,
            })
        } else {
            None
        },
        written_inventory_complete: complete,
        written_base_count: count,
        creation,
        root_object,
        authority: crate::analyzer::resolution::ImplicitBaseAuthority::Selected(
            SelectedTypedRowIdentity::SelectedSource {
                fragment: mount.fragment_id(),
            },
        ),
        completion,
        decorators,
    }))
}

/// How one decorated class-body function binds after its whole decorator
/// stack is applied. `Unknown` absorbs: one unproven decorator poisons the
/// stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PythonAccessRole {
    Function,
    ClassMethod,
    StaticMethod,
    Property,
    /// `functools.cached_property`: the function keeps its first-argument
    /// binding, but the member is a non-data descriptor and no accessor chains
    /// off it.
    CachedProperty,
    Value,
    Unknown,
}

// Immutable inputs are shared only within one query. The decorator list is
// ordered outermost first; decorators apply inside out.
#[derive(Debug)]
pub(crate) struct PythonMemberRoleInputs {
    pub(crate) kind: u32,
    pub(crate) parameter: Option<u32>,
    pub(crate) site: u32,
    pub(crate) owner: u32,
    pub(crate) scope: u32,
    pub(crate) start: usize,
    pub(crate) function: bool,
    pub(crate) decorators: Vec<PythonDecoratorInput>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum PythonDecoratorInput {
    /// The decorator expression's reference. Absent when the expression is not
    /// a reference (a call such as `vendor.hook(1)`): that decorator is an
    /// unmodelled transformation and poisons the stack.
    Reference(Option<u32>),
    /// A structural `@x.getter`, `@x.setter` or `@x.deleter` with its bare
    /// receiver reference, when that receiver is a plain class-scope name.
    PropertyAccessor(Option<u32>),
}

/// The decorator evidence one proof reads. Every answer is read-only and
/// already settled; the proof never resolves a reference itself.
pub(crate) trait DecoratorEvidence {
    /// The selected binding of `reference`, `None` until it settles. A reader
    /// that exposes answers also demands every reference asked about.
    fn answer(
        &self,
        reference: SemanticId,
    ) -> Option<crate::analyzer::resolution::fact_source::SettledReferenceAnswer>;
    fn model_symbol(
        &self,
        token: SemanticId,
    ) -> Result<Option<crate::analyzer::resolution::fact_source::ConditionalModelSymbol>>;
    fn role_inputs(
        &self,
        definition: SemanticId,
    ) -> Result<Option<std::rc::Rc<PythonMemberRoleInputs>>>;
    fn selection(&self) -> &SelectedResolutionMountInventory<'_>;
    /// False once the work is cancelled or out of budget.
    fn step(&self) -> bool;
}

#[derive(Clone, Debug)]
pub(crate) struct DecoratorProof {
    pub(crate) role: PythonAccessRole,
    pub(crate) completion: ResolutionCompletion,
}

/// A reduced definition with the class-body position an accessor checks.
#[derive(Clone, Debug)]
pub(crate) struct ProvenDefinition {
    proof: DecoratorProof,
    owner: u32,
    scope: u32,
    start: usize,
}

/// The definitions reduced for one set of settled answers.
pub(crate) type ProvenDefinitions = crate::hash::HashMap<SemanticId, ProvenDefinition>;

#[derive(Debug)]
pub(crate) enum DecoratorPoll {
    /// The innermost decorator reference with no settled answer yet.
    Need(SemanticId),
    Ready(DecoratorProof),
    Cancelled,
}

/// Identities come from the shared language universe, never source spelling.
pub(crate) fn python_builtin_identity(
    selection: &SelectedResolutionMountInventory<'_>,
    name: &str,
) -> Option<SemanticId> {
    use crate::analyzer::resolution::universe;
    universe::lookup(
        crate::analyzer::Language::Python,
        ResolutionNamespace::TypeOrValue,
        name,
    )
    .map(|entry| {
        SemanticId::shared_name(
            selection
                .shared_names()
                .intern(universe::identity_digest(entry)),
        )
    })
}

/// The admitted stdlib function decorator a selected model declaration is.
fn admitted_function_decorator(
    symbol: &crate::analyzer::resolution::fact_source::ConditionalModelSymbol,
) -> Option<brokk_bifrost_python::intrinsics::FunctionDecoratorEffect> {
    if symbol.ambiguous {
        return None;
    }
    brokk_bifrost_python::intrinsics::BINDING_PRESERVING_FUNCTION_DECORATORS
        .iter()
        .find(|entry| {
            let kind_matches = if entry.class {
                symbol.class
            } else {
                symbol.function
            };
            kind_matches
                && symbol
                    .qualified_name
                    .strip_prefix(entry.module)
                    .and_then(|rest| rest.strip_prefix('.'))
                    == Some(entry.member)
        })
        .map(|entry| entry.effect)
}

/// Reduces one function's decorator stack inside out. The bare `property`,
/// `classmethod` and `staticmethod` builtins and the admitted stdlib decorators
/// of `BINDING_PRESERVING_FUNCTION_DECORATORS` (identified by their selected
/// model declaration) transform a function; a structural accessor transforms
/// it only when its bare receiver selects exactly one earlier definition of
/// the same class body whose own stack proves a property. Anything else
/// (an unresolved or ambiguous answer, a shadowed name, a call decorator, an
/// unmodelled decorator) makes the role `Unknown`.
///
/// Each decorator visited is charged through `DecoratorEvidence::step`. `proven`
/// holds the definitions already reduced for these answers, including every
/// earlier definition an accessor reached; the root is added when it is ready.
pub(crate) fn decorator_role(
    evidence: &dyn DecoratorEvidence,
    definition: SemanticId,
    inputs: &std::rc::Rc<PythonMemberRoleInputs>,
    proven: &mut ProvenDefinitions,
) -> Result<DecoratorPoll> {
    use brokk_bifrost_python::intrinsics::FunctionDecoratorEffect;
    struct Frame {
        definition: SemanticId,
        inputs: std::rc::Rc<PythonMemberRoleInputs>,
        remaining: usize,
        proof: DecoratorProof,
    }
    let frame = |definition, inputs: std::rc::Rc<PythonMemberRoleInputs>| Frame {
        definition,
        remaining: inputs.decorators.len(),
        proof: DecoratorProof {
            role: if inputs.function {
                PythonAccessRole::Function
            } else {
                PythonAccessRole::Value
            },
            completion: ResolutionCompletion::Complete,
        },
        inputs,
    };
    if let Some(known) = proven.get(&definition) {
        return Ok(DecoratorPoll::Ready(known.proof.clone()));
    }
    let mut stack = vec![frame(definition, std::rc::Rc::clone(inputs))];
    while let Some(current) = stack.last_mut() {
        if !evidence.step() {
            return Ok(DecoratorPoll::Cancelled);
        }
        let mount = current.definition.ordinal().expect("source member mount");
        let Some(position) = current.remaining.checked_sub(1) else {
            let current = stack.pop().expect("completed role frame");
            let proof = current.proof.clone();
            proven.insert(
                current.definition,
                ProvenDefinition {
                    proof: current.proof,
                    owner: current.inputs.owner,
                    scope: current.inputs.scope,
                    start: current.inputs.start,
                },
            );
            if stack.is_empty() {
                return Ok(DecoratorPoll::Ready(proof));
            }
            continue;
        };
        let decorator = current.inputs.decorators[position];
        current.remaining = position;
        let reference = match decorator {
            PythonDecoratorInput::Reference(Some(key))
            | PythonDecoratorInput::PropertyAccessor(Some(key)) => SemanticId::local(mount, key),
            PythonDecoratorInput::Reference(None)
            | PythonDecoratorInput::PropertyAccessor(None) => {
                current.proof.role = PythonAccessRole::Unknown;
                continue;
            }
        };
        let Some(answer) = evidence.answer(reference) else {
            return Ok(DecoratorPoll::Need(reference));
        };
        current.proof.completion = current.proof.completion.combine(&answer.completion);
        let selected = (answer.completion == ResolutionCompletion::Complete
            && answer.targets.len() == 1)
            .then(|| answer.targets[0]);
        if matches!(decorator, PythonDecoratorInput::PropertyAccessor(_)) {
            // An accessor extends an earlier property over a plain function.
            if current.proof.role != PythonAccessRole::Function {
                current.proof.role = PythonAccessRole::Unknown;
                continue;
            }
            let Some(target) =
                selected.filter(|target| target.ordinal() == current.definition.ordinal())
            else {
                current.proof.role = PythonAccessRole::Unknown;
                continue;
            };
            // A definition already reduced for these answers is reused without
            // reading its rows again.
            if let Some(known) = proven.get(&target) {
                if known.owner == current.inputs.owner
                    && known.scope == current.inputs.scope
                    && known.start < current.inputs.start
                {
                    current.proof.completion =
                        current.proof.completion.combine(&known.proof.completion);
                    current.proof.role = if known.proof.role == PythonAccessRole::Property {
                        PythonAccessRole::Property
                    } else {
                        PythonAccessRole::Unknown
                    };
                } else {
                    current.proof.role = PythonAccessRole::Unknown;
                }
                continue;
            }
            let prior = evidence.role_inputs(target)?.filter(|prior| {
                prior.owner == current.inputs.owner
                    && prior.scope == current.inputs.scope
                    && prior.start < current.inputs.start
            });
            let Some(input) = prior else {
                current.proof.role = PythonAccessRole::Unknown;
                continue;
            };
            // Reduce the earlier definition first, then visit this accessor
            // again with its proof. The earlier start strictly decreases.
            current.remaining = position + 1;
            stack.push(frame(target, input));
            continue;
        }
        let role = current.proof.role;
        current.proof.role = match (role, selected) {
            (PythonAccessRole::Function, Some(target)) => {
                if python_builtin_identity(evidence.selection(), "classmethod") == Some(target) {
                    PythonAccessRole::ClassMethod
                } else if python_builtin_identity(evidence.selection(), "staticmethod")
                    == Some(target)
                {
                    PythonAccessRole::StaticMethod
                } else if python_builtin_identity(evidence.selection(), "property") == Some(target)
                {
                    PythonAccessRole::Property
                } else {
                    match evidence
                        .model_symbol(target)?
                        .as_ref()
                        .and_then(admitted_function_decorator)
                    {
                        Some(FunctionDecoratorEffect::PreservesFunction) => {
                            PythonAccessRole::Function
                        }
                        Some(FunctionDecoratorEffect::CachedProperty) => {
                            PythonAccessRole::CachedProperty
                        }
                        None => PythonAccessRole::Unknown,
                    }
                }
            }
            _ => PythonAccessRole::Unknown,
        };
    }
    unreachable!("root role frame returns its proof")
}

/// One member's role inputs. A decorator whose expression has no reference
/// site (a call, for example) is kept as an unreferenced decorator so the
/// stack cannot silently shrink.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn load_member_role_inputs(
    selection: &SelectedResolutionMountInventory<'_>,
    definition: SemanticId,
) -> Result<Option<PythonMemberRoleInputs>> {
    let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
        return Ok(None);
    };
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let conn = selection.connection();
    let metadata = conn.prepare_cached(
        "SELECT role.kind,param.semantic_key,role.member,role.owner,site.scope,site.start_byte,role.callable IS NOT NULL
         FROM resolution_semantic_sites semantic
         JOIN python_member_member_roles role ON role.blob_id=semantic.blob_id AND role.member=semantic.source_site
         JOIN python_member_sites site ON site.blob_id=role.blob_id AND site.site=role.member
         LEFT JOIN resolution_semantic_sites param ON param.blob_id=role.blob_id
          AND param.source_site=role.receiver_parameter AND param.semantic_role='definition'
         WHERE semantic.blob_id=?1 AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'"
    )?.query_row(params![mount.blob_id(),key], |row| Ok(PythonMemberRoleInputs {
        kind: row.get(0)?, parameter: row.get(1)?, site: row.get(2)?, owner: row.get(3)?,
        scope: row.get(4)?, start: row.get(5)?, function: row.get(6)?, decorators: Vec::new(),
    })).optional()?;
    let Some(mut input) = metadata else {
        return Ok(None);
    };
    let value_reference = super::resolution_prepare::resolution_rows::site_kind_code(
        ResolutionSiteKind::ValueReference,
    );
    input.decorators = conn.prepare_cached(
        "SELECT reference.semantic_key,
                decorator.role IN (?3,?4,?5) AND decorator.receiver IS NOT NULL,
                bare.semantic_key
         FROM python_member_decorators decorator
         LEFT JOIN resolution_semantic_sites reference ON reference.blob_id=decorator.blob_id
          AND reference.source_site=decorator.expression_site AND reference.semantic_role='reference'
         LEFT JOIN python_member_sites location ON location.blob_id=decorator.blob_id AND location.site=decorator.receiver
         LEFT JOIN resolution_sites syntax ON syntax.blob_id=decorator.blob_id AND syntax.site=decorator.receiver AND syntax.site_kind=?6
         LEFT JOIN resolution_semantic_sites bare ON bare.blob_id=syntax.blob_id AND bare.source_site=syntax.site
          AND bare.semantic_role='reference' AND location.scope=?7
          AND NOT EXISTS(SELECT 1 FROM resolution_qualified_routes qualified WHERE qualified.blob_id=bare.blob_id AND qualified.reference=bare.semantic_key)
         WHERE decorator.blob_id=?1 AND decorator.declaration=?2 ORDER BY decorator.ordinal"
    )?.query_map(params![mount.blob_id(),input.site,
        decorator_role_code(PythonNativeDecoratorRole::PropertyGetter),
        decorator_role_code(PythonNativeDecoratorRole::PropertySetter),
        decorator_role_code(PythonNativeDecoratorRole::PropertyDeleter),value_reference,input.scope], |row| {
            if row.get::<_,bool>(1)? { Ok(PythonDecoratorInput::PropertyAccessor(row.get(2)?)) }
            else { Ok(PythonDecoratorInput::Reference(row.get(0)?)) }
    })?.collect::<std::result::Result<Vec<_>,_>>()?;
    Ok(Some(input))
}

/// The role inputs of one definition, read once per request.
pub(crate) fn member_role_inputs(
    selection: &SelectedResolutionMountInventory<'_>,
    definition: SemanticId,
) -> Result<Option<std::rc::Rc<PythonMemberRoleInputs>>> {
    let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
        return Ok(None);
    };
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let cache_key = (mount.blob_id(), key);
    if let Some(input) = selection.python_member_role_rows.borrow().get(&cache_key) {
        return Ok(input.clone());
    }
    let input = load_member_role_inputs(selection, definition)?.map(std::rc::Rc::new);
    assert!(
        selection
            .python_member_role_rows
            .borrow_mut()
            .insert(cache_key, input.clone())
            .is_none()
    );
    Ok(input)
}

/// What the seed of one receiver parameter reads from the store. It is read
/// once per request and shared by `receiver_seed` and `nominal_receiver`.
#[derive(Debug)]
pub(crate) enum PythonReceiverFacts {
    /// This hook covers ordinary instance/class methods only. Other slots and
    /// the excluded special class receivers have no seed.
    NotProvided,
    /// The parameter has several exact owner rows.
    AmbiguousOwner,
    Method(PythonReceiverMethod),
}

/// The first positional parameter of one direct class-body function: the slot
/// a receiver seed may type.
#[derive(Debug)]
pub(crate) struct PythonReceiverMethod {
    /// The owner class's definition key.
    owner: u32,
    /// The method's definition key.
    definition: u32,
    decorated: bool,
    /// The parameter is written only by its own definition.
    parameter_unchanged: bool,
    /// The other writers of the method's name in its class body, sorted: whether
    /// the writer is not a decorated definition (an assignment, for example),
    /// and its definition key. A decorated writer with no definition row has no
    /// key.
    competing_writers: Vec<(bool, Option<u32>)>,
    /// The parameter's own unannotated-parameter gap reasons.
    discharged_gap_reasons: Vec<u32>,
}

/// The writers of a method's name, other than its own definition, that can
/// change how its first parameter binds: every non-definition write and every
/// other decorated definition. `?1` is the blob and `?2` the method's
/// declaration site. The caller sorts and deduplicates the few rows, so the plan
/// needs no temporary b-tree.
pub(super) const PYTHON_RECEIVER_COMPETING_WRITERS_SQL: &str =
    "SELECT writes.kind<>6 OR writes.authored IS NULL, semantic.semantic_key
 FROM resolution_binding_events writes INDEXED BY resolution_binding_events_cell
 LEFT JOIN resolution_semantic_sites semantic ON semantic.blob_id=writes.blob_id
  AND semantic.source_site=writes.authored AND semantic.semantic_role='definition'
 WHERE writes.blob_id=?1 AND writes.kind<>4 AND writes.slot=(
   SELECT def.slot FROM resolution_binding_events def INDEXED BY resolution_binding_events_authored
   WHERE def.blob_id=?1 AND def.authored=?2 AND def.kind=6 LIMIT 1)
  AND (writes.kind<>6 OR writes.authored IS NULL OR (writes.authored<>?2 AND EXISTS(
   SELECT 1 FROM python_member_decorators decorator
   WHERE decorator.blob_id=writes.blob_id AND decorator.declaration=writes.authored)))";

/// Whether the parameter is bound only by its own definition. `?1` is the
/// blob, `?2` the parameter's slot and `?3` the method's declaration site.
pub(super) const PYTHON_RECEIVER_PARAMETER_UNCHANGED_SQL: &str = "SELECT COUNT(*)=1 AND EXISTS(SELECT 1 FROM resolution_binding_events def INDEXED BY resolution_binding_events_authored
  WHERE def.blob_id=?1 AND def.authored=?3 AND def.kind=6)
 FROM resolution_binding_events e INDEXED BY resolution_binding_events_cell
 WHERE e.blob_id=?1 AND e.kind<>4 AND e.slot=(
   SELECT parameter.slot FROM resolution_declaration_types d
   CROSS JOIN resolution_semantic_sites site ON site.blob_id=d.blob_id AND site.semantic_key=d.definition AND site.semantic_role='definition'
   CROSS JOIN resolution_binding_events parameter INDEXED BY resolution_binding_events_authored
     ON parameter.blob_id=d.blob_id AND parameter.authored=site.source_site
   WHERE d.blob_id=?1 AND d.slot=?2 AND parameter.kind=0
     AND EXISTS(SELECT 1 FROM resolution_binding_slots slot WHERE slot.blob_id=parameter.blob_id AND slot.slot=parameter.slot)
   LIMIT 1)";

/// The facts of one receiver slot, with its mount ordinal.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn receiver_facts(
    selection: &SelectedResolutionMountInventory<'_>,
    slot: SemanticId,
) -> Result<Option<(u32, std::rc::Rc<PythonReceiverFacts>)>> {
    let (Some(ordinal), Some(key)) = (slot.ordinal(), slot.local_key()) else {
        return Ok(None);
    };
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let conn = selection.connection();
    let memo_key = (mount.blob_id(), key);
    let cached = selection
        .python_receiver_rows
        .borrow()
        .get(&memo_key)
        .cloned();
    if let Some(facts) = cached {
        return Ok(Some((ordinal, facts)));
    }
    let rows = conn.prepare_cached(
        "SELECT DISTINCT owner.semantic_key,role.member,callable.semantic_key,
           EXISTS(SELECT 1 FROM python_member_decorators decorator
             WHERE decorator.blob_id=role.blob_id AND decorator.declaration=role.member)
         FROM resolution_declaration_types declaration
         JOIN resolution_semantic_sites parameter ON parameter.blob_id=declaration.blob_id
           AND parameter.semantic_key=declaration.definition AND parameter.semantic_role='definition'
         JOIN python_member_member_roles role ON role.blob_id=parameter.blob_id AND role.receiver_parameter=parameter.source_site
         JOIN resolution_semantic_sites callable ON callable.blob_id=role.blob_id
           AND callable.source_site=role.member AND callable.semantic_role='definition'
         JOIN resolution_member_owner_properties member ON member.blob_id=callable.blob_id
           AND member.definition_semantic_key=callable.semantic_key
         JOIN python_member_parameters positional ON positional.blob_id=role.blob_id
           AND positional.callable=role.callable AND positional.parameter=role.receiver_parameter AND positional.kind IN (0,1)
         JOIN resolution_semantic_sites owner ON owner.blob_id=role.blob_id
           AND owner.source_site=role.owner AND owner.semantic_role='definition'
         JOIN python_binding_source source ON source.blob_id=declaration.blob_id AND source.format=?3
         WHERE declaration.blob_id=?1 AND declaration.slot=?2 AND declaration.role=?4
           AND member.member_name NOT IN ('__new__','__init_subclass__','__class_getitem__')")?
        .query_map(params![mount.blob_id(),key,super::python_binding_rows::NATIVE_SOURCE_FORMAT,
            code(ALL_DECLARATION_TYPE_ROLES,&DeclarationTypeRole::Parameter)], |r| Ok((
                r.get::<_,u32>(0)?,r.get::<_,u32>(1)?,r.get::<_,u32>(2)?,r.get::<_,bool>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let facts = match rows.as_slice() {
        [] => PythonReceiverFacts::NotProvided,
        [(owner, member, definition, decorated)] => {
            let parameter_unchanged: bool = conn
                .prepare_cached(PYTHON_RECEIVER_PARAMETER_UNCHANGED_SQL)?
                .query_row(params![mount.blob_id(), key, *member], |row| row.get(0))?;
            // Every consumer reads the writers only for an unchanged parameter.
            let competing_writers = if parameter_unchanged {
                let mut writers = conn
                    .prepare_cached(PYTHON_RECEIVER_COMPETING_WRITERS_SQL)?
                    .query_map(params![mount.blob_id(), *member], |row| {
                        Ok((row.get::<_, bool>(0)?, row.get::<_, Option<u32>>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                writers.sort_unstable();
                writers.dedup();
                writers
            } else {
                Vec::new()
            };
            // Only a decorated method's seed discharges anything. It supersedes
            // only this parameter's own unannotated-parameter gap. The shared activation removes it in the step that applies the
            // seed, so a failed decorator proof keeps the gap.
            let discharged_gap_reasons = if *decorated && parameter_unchanged {
                let origin = super::resolution_prepare::resolution_rows::gap_origin_code(
                    crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                        ResolutionGapKind::UnsupportedExpressionType,
                    ),
                );
                conn.prepare_cached(
                    "SELECT DISTINCT reason.reason FROM resolution_gap_reasons reason
                     JOIN resolution_declaration_types declaration ON declaration.blob_id=reason.blob_id
                     JOIN resolution_semantic_sites parameter ON parameter.blob_id=declaration.blob_id
                      AND parameter.semantic_key=declaration.definition AND parameter.semantic_role='definition'
                     WHERE declaration.blob_id=?1 AND declaration.slot=?2 AND declaration.role=?3
                      AND reason.site=parameter.source_site AND reason.origin=?4",
                )?
                .query_map(
                    params![
                        mount.blob_id(),
                        key,
                        code(ALL_DECLARATION_TYPE_ROLES, &DeclarationTypeRole::Parameter),
                        origin
                    ],
                    |row| row.get::<_, u32>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                Vec::new()
            };
            PythonReceiverFacts::Method(PythonReceiverMethod {
                owner: *owner,
                definition: *definition,
                decorated: *decorated,
                parameter_unchanged,
                competing_writers,
                discharged_gap_reasons,
            })
        }
        _ => PythonReceiverFacts::AmbiguousOwner,
    };
    let facts = std::rc::Rc::new(facts);
    assert!(
        selection
            .python_receiver_rows
            .borrow_mut()
            .insert(memo_key, std::rc::Rc::clone(&facts))
            .is_none()
    );
    Ok(Some((ordinal, facts)))
}

/// How the receiver of a decorated method relates to the typed solver, read
/// without any answer. The parameter's type is a candidate only; a decorator
/// that is not proven leaves the slot open, so this never claims a value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NominalReceiver {
    /// Not the first parameter of one direct class-body function.
    NotReceiver,
    /// The parameter has several exact owner rows.
    AmbiguousOwner,
    /// The first parameter of one direct class-body function; `unchanged` is
    /// whether its seed can carry no receiver-subclass obligation.
    Candidate { unchanged: bool },
}

/// What `nominal_parameter_receiver` needs to know about a receiver seed: the
/// structure of the seed, not its decorator proof. The proof can only remove
/// the seed, and a missing member of any runtime receiver stays uncertain
/// while the receiver is nominal.
pub(crate) fn nominal_receiver(
    selection: &SelectedResolutionMountInventory<'_>,
    slot: SemanticId,
) -> Result<NominalReceiver> {
    let Some((_, facts)) = receiver_facts(selection, slot)? else {
        return Ok(NominalReceiver::NotReceiver);
    };
    Ok(match &*facts {
        PythonReceiverFacts::NotProvided => NominalReceiver::NotReceiver,
        PythonReceiverFacts::AmbiguousOwner => NominalReceiver::AmbiguousOwner,
        // A decorated method keeps only its opaque writers as vetoes: another
        // decorated definition is judged when the seed is proven.
        PythonReceiverFacts::Method(method) => NominalReceiver::Candidate {
            unchanged: method.parameter_unchanged
                && if method.decorated {
                    !method.competing_writers.iter().any(|(opaque, _)| *opaque)
                } else {
                    method.competing_writers.is_empty()
                },
        },
    })
}

/// The seed's own evidence: settled reference answers from the evaluating
/// round, and the selected model authority.
struct SeedEvidence<'a, 'b> {
    selection: &'a SelectedResolutionMountInventory<'b>,
    context: &'a crate::analyzer::resolution::ConditionalTypeSeedContext<'a>,
    cancellation: &'a CancellationToken,
}

impl DecoratorEvidence for SeedEvidence<'_, '_> {
    fn answer(
        &self,
        reference: SemanticId,
    ) -> Option<crate::analyzer::resolution::fact_source::SettledReferenceAnswer> {
        self.context.reference_answer(reference)
    }

    fn model_symbol(
        &self,
        token: SemanticId,
    ) -> Result<Option<crate::analyzer::resolution::fact_source::ConditionalModelSymbol>> {
        self.context.model_symbol(token, self.cancellation)
    }

    fn role_inputs(
        &self,
        definition: SemanticId,
    ) -> Result<Option<std::rc::Rc<PythonMemberRoleInputs>>> {
        member_role_inputs(self.selection, definition)
    }

    fn selection(&self) -> &SelectedResolutionMountInventory<'_> {
        self.selection
    }

    fn step(&self) -> bool {
        !self.cancellation.is_cancelled()
    }
}

/// The open seed of a receiver parameter with several exact owner rows.
pub(crate) fn receiver_owner_ambiguous(
    context: &crate::analyzer::resolution::ConditionalTypeSeedContext<'_>,
    slot: SemanticId,
) -> crate::analyzer::resolution::ConditionalTypeSeedRead {
    context.open(
        slot,
        brokk_bifrost_store_api::resolution::FrozenLabel::PythonReceiverOwnerAmbiguous,
        "The selected receiver has multiple exact owner rows",
    )
}

/// The retained role identifies a direct class-body function and its first
/// positional parameter. A decorator's spelling is never proof: the stack is
/// reduced inside out over the selected bindings of its references, which the
/// evaluating round settles before this hook decides (`DecoratorPoll::Need`
/// leaves the slot open for that round only). A stack that transforms the
/// function into an instance method, property or cached property types the
/// parameter as the owner's runtime value; a proven classmethod types it as
/// the owner's class object; any other transformation stays open.
#[doc(hidden)]
pub fn receiver_seed(
    selection: &SelectedResolutionMountInventory<'_>,
    slot: SemanticId,
    context: &crate::analyzer::resolution::ConditionalTypeSeedContext<'_>,
    cancellation: &CancellationToken,
) -> Result<crate::analyzer::resolution::ConditionalTypeSeedRead> {
    use crate::analyzer::resolution::{
        ConditionalTypeSeed, ConditionalTypeSeedRead, ResolutionSlotValue, ResolutionTypeRef,
    };
    if cancellation.is_cancelled() {
        return Ok(context.cancelled(slot));
    }
    let Some((ordinal, facts)) = receiver_facts(selection, slot)? else {
        return Ok(ConditionalTypeSeedRead::NotProvided);
    };
    let method = match &*facts {
        PythonReceiverFacts::NotProvided => return Ok(ConditionalTypeSeedRead::NotProvided),
        PythonReceiverFacts::AmbiguousOwner => return Ok(receiver_owner_ambiguous(context, slot)),
        PythonReceiverFacts::Method(method) => method,
    };
    let ty = ResolutionTypeRef::new(SemanticId::local(ordinal, method.owner), 0);
    // An unchanged first parameter of an unreplaced method denotes its owner.
    // A value replacement or another decorated definition can change argument
    // binding; the method's own decorators are judged by the stack below.
    if !method.decorated {
        let value = ResolutionSlotValue::runtime(ty, false);
        let value = if method.parameter_unchanged && method.competing_writers.is_empty() {
            value
        } else {
            value.with_receiver_subclass_obligation()
        };
        return Ok(ConditionalTypeSeedRead::Ready(ConditionalTypeSeed {
            slot,
            value,
            prerequisites: Vec::new(),
            discharged_gap_reasons: Vec::new(),
        }));
    }
    let evidence = SeedEvidence {
        selection,
        context,
        cancellation,
    };
    let definition = SemanticId::local(ordinal, method.definition);
    let Some(inputs) = evidence.role_inputs(definition)? else {
        return Ok(context.open(
            slot,
            brokk_bifrost_store_api::resolution::FrozenLabel::PythonReceiverDecoratorOpen,
            "The selected method has no retained decorator stack",
        ));
    };
    // Another decorated definition of the name keeps this parameter's binding
    // only when it is itself a plain function, property or cached property.
    // Any other writer, or a decorated one with no definition row, replaces it.
    let mut unchanged = method.parameter_unchanged;
    let mut writers = Vec::new();
    if unchanged {
        for (opaque, key) in &method.competing_writers {
            let writer = match (opaque, key) {
                (false, Some(key)) => SemanticId::local(ordinal, *key),
                _ => {
                    unchanged = false;
                    break;
                }
            };
            match evidence.role_inputs(writer)? {
                Some(writer_inputs) => writers.push((writer, writer_inputs)),
                None => {
                    unchanged = false;
                    break;
                }
            }
        }
    }
    // Ask for every direct decorator reference of every stack to be judged at
    // once, so one scheduler round settles the whole set.
    let mut asked = crate::hash::HashSet::<SemanticId>::default();
    let stacks = std::iter::once(&inputs).chain(writers.iter().map(|(_, inputs)| inputs));
    for stack in stacks {
        for decorator in &stack.decorators {
            let (PythonDecoratorInput::Reference(Some(key))
            | PythonDecoratorInput::PropertyAccessor(Some(key))) = decorator
            else {
                continue;
            };
            if cancellation.is_cancelled() {
                return Ok(context.cancelled(slot));
            }
            let reference = SemanticId::local(ordinal, *key);
            if asked.insert(reference) {
                context.reference_answer(reference);
            }
        }
    }
    let mut proven = ProvenDefinitions::default();
    let mut others_completion = ResolutionCompletion::Complete;
    let mut others_proven = true;
    for (writer, writer_inputs) in &writers {
        match decorator_role(&evidence, *writer, writer_inputs, &mut proven)? {
            DecoratorPoll::Need(_) => {
                // The evaluating round demands every reference read above and
                // evaluates this slot again when their answers settle.
                return Ok(context.open(
                    slot,
                    brokk_bifrost_store_api::resolution::FrozenLabel::PythonReceiverDecoratorOpen,
                    "The selected method's decorator references are not settled",
                ));
            }
            DecoratorPoll::Cancelled => return Ok(context.cancelled(slot)),
            DecoratorPoll::Ready(proof) => {
                others_completion = others_completion.combine(&proof.completion);
                others_proven &= proof.completion == ResolutionCompletion::Complete
                    && matches!(
                        proof.role,
                        PythonAccessRole::Function
                            | PythonAccessRole::Property
                            | PythonAccessRole::CachedProperty
                    );
            }
        }
    }
    let proof = match decorator_role(&evidence, definition, &inputs, &mut proven)? {
        DecoratorPoll::Need(_) => {
            return Ok(context.open(
                slot,
                brokk_bifrost_store_api::resolution::FrozenLabel::PythonReceiverDecoratorOpen,
                "The selected method's decorator references are not settled",
            ));
        }
        DecoratorPoll::Cancelled => return Ok(context.cancelled(slot)),
        DecoratorPoll::Ready(proof) => proof,
    };
    unchanged &= others_proven;
    let proven_stack = proof.completion == ResolutionCompletion::Complete;
    let value = match proof.role {
        PythonAccessRole::Function
        | PythonAccessRole::Property
        | PythonAccessRole::CachedProperty
            if proven_stack =>
        {
            let value = ResolutionSlotValue::runtime(ty, false);
            if unchanged {
                value
            } else {
                value.with_receiver_subclass_obligation()
            }
        }
        // Only one proven classmethod can transform a function into a
        // class-bound callable. All other transformations stay open.
        PythonAccessRole::ClassMethod if proven_stack => {
            ResolutionSlotValue::type_object(ty).with_receiver_subclass_obligation()
        }
        _ => {
            let open = context.open(
                slot,
                brokk_bifrost_store_api::resolution::FrozenLabel::PythonReceiverDecoratorOpen,
                "The selected method has an unsupported or unresolved decorator transformation",
            );
            let ConditionalTypeSeedRead::Open { slot, completion } = open else {
                unreachable!("an open seed read is open");
            };
            return Ok(ConditionalTypeSeedRead::Open {
                slot,
                completion: completion
                    .combine(&proof.completion)
                    .combine(&others_completion),
            });
        }
    };
    let discharged_gap_reasons = if unchanged {
        method
            .discharged_gap_reasons
            .iter()
            .map(|reason| SemanticId::local(ordinal, *reason))
            .collect()
    } else {
        Vec::new()
    };
    Ok(ConditionalTypeSeedRead::Ready(ConditionalTypeSeed {
        slot,
        value,
        prerequisites: Vec::new(),
        discharged_gap_reasons,
    }))
}

/// No initializer is synthesized when the class body already owns __init__.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DataclassKeywordInitializer {
    Ordinary,
    Fields,
    /// May generate unless a body-owned __init__ survives. Only the lookup's
    /// selected owner can settle whether that authored initializer wins.
    Uncertain,
}

/// Only literal options close a dataclass or field decision. The selected call
/// and argument rows supply syntax; the structural publication supplies the
/// decoded boolean. A bare decorator, or a call without `option`, has `default`.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn dataclass_bool_option(
    selection: &SelectedResolutionMountInventory<'_>,
    blob: i64,
    expression: u32,
    option: &str,
    default: bool,
) -> Result<Option<bool>> {
    let conn = selection.connection();
    super::python_binding_rows::with_admitted_python_source(conn, blob, || {
        let args = conn.prepare_cached(
        "SELECT argument.kind, label.label, site.start_byte, site.end_byte
         FROM python_member_call_arguments argument
         JOIN python_member_type_slots slot ON slot.blob_id=argument.blob_id AND slot.slot=argument.value
         JOIN python_member_sites site ON site.blob_id=slot.blob_id AND site.site=slot.site
         LEFT JOIN resolution_call_arguments label ON label.blob_id=argument.blob_id
           AND label.call_site=argument.call AND label.ordinal=argument.ordinal
         WHERE argument.blob_id=?1 AND argument.call=?2 ORDER BY argument.ordinal",
    )?.query_map(params![blob,expression], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,Option<String>>(1)?,row.get::<_,u32>(2)?,row.get::<_,u32>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut enabled = default;
        for (kind, name, start, end) in args {
            if kind != 1 {
                return Ok(None);
            }
            if name.as_deref() != Some(option) {
                continue;
            }
            let values = conn
                .prepare_cached(
                    "SELECT node.value->>'$[1]' FROM source_structural_facts facts
             CROSS JOIN json_each(facts.nodes) node
             WHERE facts.blob_id=?1 AND node.value->>'$[3]'=?2 AND node.value->>'$[4]'=?3
               AND json_type(node.value,'$[1]')='integer'",
                )?
                .query_map(params![blob, start, end], |row| row.get::<_, bool>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let [value] = values.as_slice() else {
                return Ok(None);
            };
            enabled = *value;
        }
        Ok(Some(enabled))
    })
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn dataclass_keyword_initializer(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    owner: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<DataclassKeywordInitializer> {
    let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) else {
        return Ok(DataclassKeywordInitializer::Ordinary);
    };
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let Some(expression) = admitted_dataclass_expression(
        selection,
        environment,
        owner,
        rows,
        cancellation,
        mutations,
    )?
    else {
        return Ok(DataclassKeywordInitializer::Ordinary);
    };
    match dataclass_bool_option(selection, mount.blob_id(), expression, "init", true)? {
        Some(false) => return Ok(DataclassKeywordInitializer::Ordinary),
        None => return Ok(DataclassKeywordInitializer::Uncertain),
        Some(true) => {}
    }
    // A property can describe an annotation or a binding deleted later in
    // the class body. It cannot by itself prove that generation was suppressed.
    let declared: bool = selection
        .connection()
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM resolution_member_owner_properties
         WHERE blob_id=?1 AND owner_definition_semantic_key=?2 AND member_name='__init__')",
        )?
        .query_row(params![mount.blob_id(), key], |row| row.get(0))?;
    Ok(if declared {
        DataclassKeywordInitializer::Uncertain
    } else {
        DataclassKeywordInitializer::Fields
    })
}

pub(crate) fn admitted_dataclass_expression(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    owner: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<u32>> {
    Ok(admitted_dataclass_expressions(
        selection,
        environment,
        owner,
        rows,
        cancellation,
        mutations,
    )?
    .and_then(|(_, expressions)| expressions.first().copied()))
}

/// The owner's blob and every decorator expression admitted as
/// `dataclasses.dataclass`, in decorator order. `None` for a non-source owner.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn admitted_dataclass_expressions(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    owner: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<(i64, Vec<u32>)>> {
    let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) else {
        return Ok(None);
    };
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let conn = selection.connection();
    let decorators = conn.prepare_cached(
        "SELECT decorator.expression_site FROM resolution_semantic_sites owner
         JOIN python_member_decorators decorator ON decorator.blob_id=owner.blob_id AND decorator.declaration=owner.source_site
         WHERE owner.blob_id=?1 AND owner.semantic_key=?2 AND owner.semantic_role='definition' ORDER BY decorator.ordinal",
    )?.query_map(params![mount.blob_id(),key], |row| row.get::<_,u32>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut admitted = Vec::new();
    for expression in decorators {
        let (identity, _) = expression_import_identity(
            selection,
            environment,
            mount.blob_id(),
            mount.persisted_relative_path(),
            expression,
            rows,
            cancellation,
            None,
            mutations,
        )?;
        if identity
            .as_ref()
            .is_some_and(|(module, name)| module == "dataclasses" && name == "dataclass")
        {
            admitted.push(expression);
        }
    }
    Ok(Some((mount.blob_id(), admitted)))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DataclassAnnotationIdentity {
    Builtin,
    SourceClass,
    Unknown,
}

/// A selected C3 declaration must have a retained annotation. Generic heads
/// use their structured identity reference; an unreadable head remains open.
#[allow(clippy::too_many_arguments)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(crate) fn dataclass_keyword_field(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    field: SemanticId,
    constructor: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    resolve_annotation: &mut dyn FnMut(SemanticId) -> Result<DataclassAnnotationIdentity>,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
) -> Result<Option<bool>> {
    let (Some(ordinal), Some(key)) = (field.ordinal(), field.local_key()) else {
        return Ok(None);
    };
    let mount = selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let conn = selection.connection();
    let owner: Option<u32> = conn.prepare_cached("SELECT owner_definition_semantic_key FROM resolution_member_owner_properties WHERE blob_id=?1 AND definition_semantic_key=?2")?.query_row(
        params![mount.blob_id(),key], |row| row.get(0),
    ).optional()?;
    let Some(owner) = owner else {
        return Ok(None);
    };
    let owner = SemanticId::local(ordinal, owner);
    if owner != constructor
        && admitted_dataclass_expression(
            selection,
            environment,
            owner,
            rows,
            cancellation,
            mutations,
        )?
        .is_none()
    {
        return Ok(None);
    }
    let annotations = conn.prepare_cached(
        "SELECT annotation.syntax_site, slot.site FROM resolution_semantic_sites field
         JOIN python_member_annotations annotation ON annotation.blob_id=field.blob_id AND annotation.owner=field.source_site
         JOIN python_member_type_slots slot ON slot.blob_id=annotation.blob_id AND slot.slot=annotation.type_slot
         WHERE field.blob_id=?1 AND field.semantic_key=?2 AND field.semantic_role='definition'",
    )?.query_map(params![mount.blob_id(),key], |row| Ok((row.get::<_,u32>(0)?,row.get::<_,u32>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let (annotation, value_site) = match annotations.as_slice() {
        // An unannotated first C3 binder does not decide the field set: a
        // dataclass base can still supply the field, an earlier annotated
        // write in the same body (`x: int = 1` then `x = 2`) still declares
        // it, and `dataclass(Base)` can make an undecorated base a dataclass.
        [] => return Ok(None),
        [annotation] => *annotation,
        _ => return Ok(None),
    };
    let reference: Option<u32> = conn.prepare_cached("SELECT semantic_key FROM resolution_semantic_sites WHERE blob_id=?1 AND source_site=?2 AND semantic_role='reference'")?.query_row(
        params![mount.blob_id(),annotation], |row| row.get(0),
    ).optional()?;
    let Some(reference) = reference else {
        return Ok(None);
    };
    let (identity, _) = expression_import_identity(
        selection,
        environment,
        mount.blob_id(),
        mount.persisted_relative_path(),
        annotation,
        rows,
        cancellation,
        Some(owner),
        mutations,
    )?;
    if identity
        .as_ref()
        .is_some_and(|(module, name)| module == "typing" && name == "ClassVar")
    {
        return Ok(Some(false));
    }
    let init_var = identity
        .as_ref()
        .is_some_and(|(module, name)| module == "dataclasses" && name == "InitVar");
    if !init_var {
        let identity = resolve_annotation(SemanticId::local(ordinal, reference))?;
        if identity == DataclassAnnotationIdentity::Unknown
            || (annotation != value_site && identity != DataclassAnnotationIdentity::Builtin)
        {
            // A user-defined __class_getitem__ can return ClassVar. Knowing
            // its head names a source class does not prove the annotation value.
            return Ok(None);
        }
    }
    // InitVar is intentionally accepted as a parameter declaration, without
    // claiming that it has instance storage. No value flow is changed here.
    for expression in field_initializers(selection, mount.blob_id(), key)? {
        if is_dataclasses_field(
            selection,
            environment,
            &mount,
            owner,
            rows,
            cancellation,
            mutations,
            expression,
        )? {
            return dataclass_bool_option(selection, mount.blob_id(), expression, "init", true);
        }
        // A factory or variable can hide a Field(init=False). Literal defaults
        // cannot be Field objects; other unreadable values remain explicit open.
        if !is_literal(selection, rows, mount.blob_id(), expression)? {
            return Ok(None);
        }
    }
    Ok(Some(true))
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn field_initializers(
    selection: &SelectedResolutionMountInventory<'_>,
    blob: i64,
    key: u32,
) -> Result<Vec<u32>> {
    let conn = selection.connection();
    let initializers = conn.prepare_cached(
        "SELECT slot.site FROM resolution_semantic_sites field
         JOIN resolution_binding_events event ON event.blob_id=field.blob_id AND event.authored=field.source_site
         JOIN python_member_type_slots slot ON slot.blob_id=event.blob_id AND slot.slot=event.value_slot
         WHERE field.blob_id=?1 AND field.semantic_key=?2 AND field.semantic_role='definition'",
    )?.query_map(params![blob,key], |row| row.get::<_,u32>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(initializers)
}

#[allow(clippy::too_many_arguments)]
fn is_dataclasses_field(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    mount: &super::resolution_selection::SelectedResolutionMountRecord,
    owner: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
    expression: u32,
) -> Result<bool> {
    let (identity, _) = expression_import_identity(
        selection,
        environment,
        mount.blob_id(),
        mount.persisted_relative_path(),
        expression,
        rows,
        cancellation,
        Some(owner),
        mutations,
    )?;
    Ok(identity
        .as_ref()
        .is_some_and(|(module, name)| module == "dataclasses" && name == "field"))
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn is_literal(
    selection: &SelectedResolutionMountInventory<'_>,
    rows: &super::python_binding_rows::PythonBindingRows,
    blob: i64,
    expression: u32,
) -> Result<bool> {
    // Callers supply the binding rows loaded for the same owner mount as the site.
    let conn = selection.connection();
    let span = super::python_binding_rows::with_admitted_python_source(conn, blob, || {
        Ok(conn
            .prepare_cached(
                "SELECT start_byte, end_byte FROM python_member_sites
                 WHERE blob_id=?1 AND site=?2",
            )?
            .query_row(params![blob, expression], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?)
    })?;
    Ok(span.is_some_and(|(start, end)| rows.is_literal_span(start, end)))
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: reviewed freeze addition for #23278 field default reader"
)]
fn has_literal_default(
    selection: &SelectedResolutionMountInventory<'_>,
    rows: &super::python_binding_rows::PythonBindingRows,
    blob: i64,
    expression: u32,
) -> Result<bool> {
    let conn = selection.connection();
    let mut statement = conn.prepare_cached(
        "SELECT argument.kind, label.label, slot.site
         FROM python_member_call_arguments argument
         LEFT JOIN python_member_type_slots slot ON slot.blob_id=argument.blob_id
           AND slot.slot=argument.value
         LEFT JOIN resolution_call_arguments label ON label.blob_id=argument.blob_id
           AND label.call_site=argument.call AND label.ordinal=argument.ordinal
         WHERE argument.blob_id=?1 AND argument.call=?2 ORDER BY argument.ordinal",
    )?;
    let mut args = statement.query(params![blob, expression])?;
    let mut default = None;
    while let Some(arg) = args.next()? {
        let (1, Some(name), Some(site)) = (
            arg.get::<_, i64>(0)?,
            arg.get::<_, Option<String>>(1)?,
            arg.get::<_, Option<u32>>(2)?,
        ) else {
            return Ok(false);
        };
        if name == "default" && default.replace(site).is_some() {
            return Ok(false);
        }
    }
    match default {
        Some(site) => is_literal(selection, rows, blob, site),
        None => Ok(false),
    }
}

/// Whether dataclass processing may leave a class-body binding unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataclassFieldSurvival {
    /// Dataclass processing may delete the class entry. CPython deletes an
    /// annotated name whose class value is a `Field` without a default, so
    /// only a literal value or `field(default=<literal>)` keeps the entry.
    /// The name is not required to have an authored annotation: an explicit
    /// `__annotations__ = {...}` or a `__set_name__` hook can add it at runtime.
    pub(crate) class_may_remove: bool,
    /// An instance may have no value for the name. The instance dictionary
    /// is filled only by the generated `__init__`, which an option, a body
    /// `__init__`, `InitVar`, `ClassVar` or a later replacement can suppress;
    /// these are not proven here. Neither a deleted class entry nor, under
    /// an admitted decorator's `slots`, the member descriptor that replaces a
    /// literal default is a fallback. An in-place call keeps a surviving
    /// literal on the original class, even with `slots=True`, which builds
    /// a separate class.
    pub(crate) instance_may_be_absent: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn dataclass_field_survival(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    mount: &super::resolution_selection::SelectedResolutionMountRecord,
    owner: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
    field: SemanticId,
) -> Result<DataclassFieldSurvival> {
    let in_place =
        mutations.class_entry_may_be_replaced(&[owner], "__dataclass_fields__", false)?;
    let (owner_blob, decorators) = admitted_dataclass_expressions(
        selection,
        environment,
        owner,
        rows,
        cancellation,
        mutations,
    )?
    .unwrap_or_default();
    if !in_place && decorators.is_empty() {
        return Ok(DataclassFieldSurvival {
            class_may_remove: false,
            instance_may_be_absent: false,
        });
    }
    let class_may_remove = class_entry_may_be_removed(
        selection,
        environment,
        mount,
        owner,
        rows,
        cancellation,
        mutations,
        field,
    )?;
    let mut instance_may_be_absent = class_may_remove;
    for expression in decorators {
        if instance_may_be_absent {
            break;
        }
        instance_may_be_absent =
            dataclass_bool_option(selection, owner_blob, expression, "slots", false)?
                != Some(false);
    }
    Ok(DataclassFieldSurvival {
        class_may_remove,
        instance_may_be_absent,
    })
}

#[allow(clippy::too_many_arguments)]
fn class_entry_may_be_removed(
    selection: &SelectedResolutionMountInventory<'_>,
    environment: i64,
    mount: &super::resolution_selection::SelectedResolutionMountRecord,
    owner: SemanticId,
    rows: &super::python_binding_rows::PythonBindingRows,
    cancellation: &CancellationToken,
    mutations: &super::resolution_operation::PythonMutationQuery<'_, '_>,
    field: SemanticId,
) -> Result<bool> {
    let Some(key) = field.local_key() else {
        return Ok(true);
    };
    let blob = mount.blob_id();
    let initializers = field_initializers(selection, blob, key)?;
    let [expression] = initializers.as_slice() else {
        return Ok(true);
    };
    if is_literal(selection, rows, blob, *expression)? {
        return Ok(false);
    }
    Ok(!(is_dataclasses_field(
        selection,
        environment,
        mount,
        owner,
        rows,
        cancellation,
        mutations,
        *expression,
    )? && has_literal_default(selection, rows, blob, *expression)?))
}

#[cfg(test)]
mod decorator_charge_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::cell::Cell;

    const DECORATORS: u32 = 200;

    /// Settles every reference at or above `unsettled_below` with an answer
    /// that selects nothing, and admits `allowed` steps.
    struct Counting {
        steps: Cell<usize>,
        allowed: usize,
        unsettled_below: u32,
    }

    impl Counting {
        fn new(allowed: usize, unsettled_below: u32) -> Self {
            Self {
                steps: Cell::new(0),
                allowed,
                unsettled_below,
            }
        }
    }

    impl DecoratorEvidence for Counting {
        fn answer(
            &self,
            reference: SemanticId,
        ) -> Option<crate::analyzer::resolution::fact_source::SettledReferenceAnswer> {
            (reference.local_key()? >= self.unsettled_below).then(|| {
                crate::analyzer::resolution::fact_source::SettledReferenceAnswer {
                    completion: ResolutionCompletion::Complete,
                    targets: Vec::new(),
                }
            })
        }

        fn model_symbol(
            &self,
            _: SemanticId,
        ) -> Result<Option<crate::analyzer::resolution::fact_source::ConditionalModelSymbol>>
        {
            unimplemented!("no answer selects a target")
        }

        fn role_inputs(
            &self,
            _: SemanticId,
        ) -> Result<Option<std::rc::Rc<PythonMemberRoleInputs>>> {
            unimplemented!("no accessor decorates the stack")
        }

        fn selection(&self) -> &SelectedResolutionMountInventory<'_> {
            unimplemented!("no answer selects a target")
        }

        fn step(&self) -> bool {
            self.steps.set(self.steps.get() + 1);
            self.steps.get() <= self.allowed
        }
    }

    fn stack() -> (SemanticId, std::rc::Rc<PythonMemberRoleInputs>) {
        (
            SemanticId::local(7, 1),
            std::rc::Rc::new(PythonMemberRoleInputs {
                kind: 0,
                parameter: Some(1),
                site: 1,
                owner: 1,
                scope: 1,
                start: 10,
                function: true,
                decorators: (0..DECORATORS)
                    .map(|key| PythonDecoratorInput::Reference(Some(key)))
                    .collect(),
            }),
        )
    }

    #[test]
    #[hardwon(
        "#22038: a long decorator stack was reduced without charging each decorator it visited"
    )]
    fn every_visited_decorator_is_charged_and_a_tight_budget_stops_the_proof() {
        let (definition, inputs) = stack();
        // One step per decorator and one to finish the definition.
        let evidence = Counting::new(usize::MAX, 0);
        let poll = decorator_role(
            &evidence,
            definition,
            &inputs,
            &mut ProvenDefinitions::default(),
        )
        .unwrap();
        assert!(
            matches!(&poll, DecoratorPoll::Ready(proof) if proof.role == PythonAccessRole::Unknown),
            "{poll:?}"
        );
        assert_eq!(evidence.steps.get(), DECORATORS as usize + 1);
        // A budget that admits 50 steps stops at the 51st.
        let evidence = Counting::new(50, 0);
        let poll = decorator_role(
            &evidence,
            definition,
            &inputs,
            &mut ProvenDefinitions::default(),
        )
        .unwrap();
        assert!(matches!(poll, DecoratorPoll::Cancelled), "{poll:?}");
        assert_eq!(evidence.steps.get(), 51);
    }

    #[test]
    #[hardwon(
        "#22038: the proof asked for every unsettled decorator reference of the stack before reducing any"
    )]
    fn the_innermost_unsettled_decorator_is_the_only_one_asked_for() {
        let (definition, inputs) = stack();
        // Decorators apply inside out, so keys 199 down to 151 settle and
        // key 150 is the first with no answer.
        let evidence = Counting::new(usize::MAX, 151);
        let poll = decorator_role(
            &evidence,
            definition,
            &inputs,
            &mut ProvenDefinitions::default(),
        )
        .unwrap();
        assert!(
            matches!(poll, DecoratorPoll::Need(reference) if reference == SemanticId::local(7, 150)),
            "{poll:?}"
        );
        // The 49 settled decorators and the one that needs an answer.
        assert_eq!(evidence.steps.get(), 50);
    }
}
