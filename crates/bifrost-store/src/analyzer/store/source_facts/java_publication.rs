//! Publication of Java declaration type syntax as one JSONB arena per blob.

use crate::analyzer::store::source_facts::{
    SourceManifestLanguage, require_source_manifest_inputs,
};
use brokk_bifrost_core::analyzer::store_error::StoreError;
use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::store::source_facts::check_cancelled;

use crate::analyzer::store::Result;

use crate::analyzer::store::source_facts::SourceFactStorage;

use crate::analyzer::store::source_facts::arena_json::{Value, insert_arena, json};
use crate::analyzer::store::usize_to_i64;
use brokk_bifrost_core::analyzer::java_facts::*;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use rusqlite::{Transaction, params};

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.java.as_ref().map(cost),
    insert,
};

pub fn cost(facts: &JavaSourceFacts) -> (usize, usize) {
    let mut rows = 1
        + facts.types.len()
        + facts.type_parameters.len()
        + facts.callable_returns.len()
        + facts.local_types.len()
        + facts.anonymous_returns.len()
        + facts.declaration_owners.len();
    let mut bytes = 0;
    for fact in &facts.types {
        match &fact.shape {
            JavaTypeSyntaxShape::Named { name, .. } => {
                rows += name.path().len() + name.lexical_scope().len();
                bytes += name
                    .path()
                    .iter()
                    .chain(name.lexical_scope())
                    .map(String::len)
                    .sum::<usize>();
            }
            JavaTypeSyntaxShape::Generic { arguments, .. } => rows += arguments.len(),
            _ => {}
        }
    }
    for parameter in &facts.type_parameters {
        rows += parameter.bounds.len();
        bytes += parameter.name.len();
    }
    rows += facts
        .anonymous_returns
        .iter()
        .map(|fact| fact.returns.len())
        .sum::<usize>();
    (rows, bytes)
}

pub(crate) const JAVA_ARENA_INSERT_SQL: &str =
    "INSERT INTO source_java_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";

fn encode_type(fact: &JavaTypeSyntaxFact) -> Value {
    let occurrence = fact.occurrence.get();
    match &fact.shape {
        JavaTypeSyntaxShape::Named {
            name,
            qualifier,
            parameter,
        } => json!([
            occurrence,
            0,
            parameter.map(|id| id.get()),
            name.is_absolute(),
            name.path(),
            name.lexical_scope(),
            qualifier.map(|id| id.get()),
        ]),
        JavaTypeSyntaxShape::Generic { base, arguments } => json!([
            occurrence,
            1,
            base.get(),
            arguments.iter().map(|id| id.get()).collect::<Vec<_>>(),
        ]),
        JavaTypeSyntaxShape::Array {
            element,
            dimensions,
        } => json!([occurrence, 2, element.get(), dimensions]),
        JavaTypeSyntaxShape::Annotated(inner) => json!([occurrence, 3, inner.get()]),
        JavaTypeSyntaxShape::NonNominal => json!([occurrence, 4]),
        JavaTypeSyntaxShape::Unknown => json!([occurrence, 5]),
    }
}

/// `[types, type_parameters, callable_returns, local_types, anonymous_returns,
/// declaration_owners]`, each a positional array:
/// * types, in arena order (the array index is the type id); the second
///   element is the kind and selects the remaining elements:
///   named `[occurrence_id, 0, parameter_declaration_id_or_null, absolute,
///   path, lexical_scope, nearest_generic_qualifier_type_id_or_null]`,
///   generic `[occurrence_id, 1, base_type_id,
///   argument_type_ids]`, array `[occurrence_id, 2, element_type_id,
///   dimensions]`, annotated `[occurrence_id, 3, inner_type_id]`,
///   non-nominal `[occurrence_id, 4]` and unknown `[occurrence_id, 5]`;
///   `path` and `lexical_scope` are arrays of nonempty names;
/// * type parameter `[declaration_id, owner_declaration_id, ordinal, name,
///   bound_type_ids]`;
/// * callable return `[callable_declaration_id, type_id_or_null]`;
/// * local type `[declaration_id, lexical_scope_occurrence_id]`;
/// * anonymous return `[callable_declaration_id, status, entries]` where
///   status is 0 (all anonymous) or 1 (unknown) and an entry is
///   `[return_occurrence_id, object_creation_occurrence_id, declared_type_id]`;
/// * declaration owner `[declaration_id, owner_declaration_id]`.
///
/// Every list keyed by declaration is written in ascending declaration order,
/// which the old child tables returned through their primary keys, and the
/// decoder requires it. Every text value in the payload is a counted name, so
/// the payload bytes are the UTF-8 length of all text values (see `cost` and
/// the `source_java_declaration_costs` view).
pub(crate) fn encode_arena(facts: &JavaSourceFacts) -> Value {
    fn ascending_by<T, K: Ord + Copy>(items: &[T], key: impl Fn(&T) -> K) -> Vec<&T> {
        let mut sorted: Vec<&T> = items.iter().collect();
        sorted.sort_by_key(|item| key(*item));
        sorted
    }
    let types: Vec<Value> = facts.types.iter().map(encode_type).collect();
    let type_parameters: Vec<Value> = ascending_by(&facts.type_parameters, |fact| fact.declaration)
        .into_iter()
        .map(|fact| {
            json!([
                fact.declaration.get(),
                fact.owner.get(),
                fact.ordinal,
                fact.name,
                fact.bounds.iter().map(|id| id.get()).collect::<Vec<_>>(),
            ])
        })
        .collect();
    let callable_returns: Vec<Value> = ascending_by(&facts.callable_returns, |fact| fact.callable)
        .into_iter()
        .map(|fact| json!([fact.callable.get(), fact.ty.map(|id| id.get())]))
        .collect();
    let local_types: Vec<Value> = ascending_by(&facts.local_types, |fact| fact.declaration)
        .into_iter()
        .map(|fact| json!([fact.declaration.get(), fact.lexical_scope.get()]))
        .collect();
    let anonymous_returns: Vec<Value> =
        ascending_by(&facts.anonymous_returns, |fact| fact.callable)
            .into_iter()
            .map(|fact| {
                let status = match fact.status {
                    JavaAnonymousReturnStatus::AllAnonymous => 0,
                    JavaAnonymousReturnStatus::Unknown => 1,
                };
                let entries: Vec<Value> = fact
                    .returns
                    .iter()
                    .map(|entry| {
                        json!([
                            entry.return_occurrence.get(),
                            entry.object_creation_occurrence.get(),
                            entry.declared_type.get(),
                        ])
                    })
                    .collect();
                json!([fact.callable.get(), status, entries])
            })
            .collect();
    let declaration_owners: Vec<Value> =
        ascending_by(&facts.declaration_owners, |(declaration, _)| *declaration)
            .into_iter()
            .map(|(declaration, owner)| json!([declaration.get(), owner.get()]))
            .collect();
    json!([
        types,
        type_parameters,
        callable_returns,
        local_types,
        anonymous_returns,
        declaration_owners,
    ])
}

fn insert(
    tx: &Transaction<'_>,
    blob_id: i64,
    source: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(facts) = &source.java else {
        return Ok(());
    };
    if !facts.valid_links(&source.occurrences) {
        return Err(StoreError::corrupt(format!(
            "Java source manifest for blob {blob_id} has invalid ordered syntax or ownership: {facts:?}"
        )));
    }
    let payload = encode_arena(facts);
    super::java::decode_arena(&payload)?;
    check_cancelled(cancellation)?;
    insert_arena(tx, JAVA_ARENA_INSERT_SQL, blob_id, "Java source", &payload)?;
    let (rows, bytes) = cost(facts);
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::JavaDeclarations,
        blob_id,
        JAVA_SOURCE_FACTS_VERSION,
        usize_to_i64(rows)?,
        usize_to_i64(bytes)?,
    )?;
    tx.execute("INSERT INTO source_language_manifests(family, blob_id,facts_version,logical_rows,payload_bytes) VALUES(3, ?1,?2,?3,?4)",params![blob_id,JAVA_SOURCE_FACTS_VERSION,usize_to_i64(rows)?,usize_to_i64(bytes)?])?;
    Ok(())
}
