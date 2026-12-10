//! Publication of source-owned PHP declaration facts as one JSONB arena per blob.

use crate::analyzer::store::source_facts::{
    SourceManifestLanguage, require_source_manifest_inputs,
};
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::php_facts::*;
use brokk_bifrost_core::analyzer::store_error::StoreError;
use rusqlite::{Transaction, params};

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::store::source_facts::check_cancelled;

use crate::analyzer::store::Result;

use crate::analyzer::store::source_facts::SourceFactStorage;

use crate::analyzer::store::source_facts::arena_json::{Value, insert_arena, json};
use crate::analyzer::store::usize_to_i64;

use super::php::decode_arena;

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.php.as_ref().map(cost),
    insert,
};

pub fn cost(facts: &PhpSourceFacts) -> (usize, usize) {
    let nominal_rows = facts
        .declarations
        .iter()
        .map(|declaration| match &declaration.declared_type {
            PhpDeclaredSourceType::Nominal(arms) => arms.len(),
            _ => 0,
        })
        .sum::<usize>();
    let supertype_rows = facts
        .declarations
        .iter()
        .map(|declaration| declaration.supertypes.len())
        .sum::<usize>();
    let write_nominal_rows = facts
        .writes
        .iter()
        .map(|write| match &write.value_type {
            PhpDeclaredSourceType::Nominal(arms) => arms.len(),
            _ => 0,
        })
        .sum::<usize>();
    let context_alias_rows = facts
        .contexts
        .iter()
        .map(|context| context.aliases.len())
        .sum::<usize>();
    let rows = 1
        + facts.contexts.len()
        + facts.aliases.len()
        + context_alias_rows
        + facts.declarations.len()
        + nominal_rows
        + supertype_rows
        + facts.writes.len()
        + write_nominal_rows;
    let bytes = facts
        .contexts
        .iter()
        .map(|context| context.namespace.len())
        .sum::<usize>()
        + facts
            .declarations
            .iter()
            .map(|declaration| {
                declaration.doc_nominal_type.as_ref().map_or(0, String::len)
                    + declaration.doc_element_type.as_ref().map_or(0, String::len)
                    + declaration
                        .supertypes
                        .iter()
                        .map(String::len)
                        .sum::<usize>()
                    + match &declaration.declared_type {
                        PhpDeclaredSourceType::Nominal(arms) => {
                            arms.iter().map(String::len).sum::<usize>()
                        }
                        _ => 0,
                    }
            })
            .sum::<usize>()
        + facts
            .writes
            .iter()
            .map(|write| {
                write.field.len()
                    + write.doc_element_type.as_ref().map_or(0, String::len)
                    + match &write.value_type {
                        PhpDeclaredSourceType::Nominal(arms) => {
                            arms.iter().map(String::len).sum::<usize>()
                        }
                        _ => 0,
                    }
            })
            .sum::<usize>();
    (rows, bytes)
}

fn declaration_kind(kind: PhpDeclarationKind) -> u8 {
    match kind {
        PhpDeclarationKind::Class => 0,
        PhpDeclarationKind::Interface => 1,
        PhpDeclarationKind::Trait => 2,
        PhpDeclarationKind::Enum => 3,
        PhpDeclarationKind::Function => 4,
        PhpDeclarationKind::Method => 5,
        PhpDeclarationKind::Property => 6,
        PhpDeclarationKind::Constant => 7,
        PhpDeclarationKind::EnumCase => 8,
        PhpDeclarationKind::PromotedProperty => 9,
    }
}

fn alias_kind(kind: PhpAliasKind) -> u8 {
    match kind {
        PhpAliasKind::Type => 0,
        PhpAliasKind::Function => 1,
        PhpAliasKind::Constant => 2,
    }
}

fn write_kind(kind: PhpFieldWriteKind) -> u8 {
    match kind {
        PhpFieldWriteKind::Instance => 0,
        PhpFieldWriteKind::Static => 1,
        PhpFieldWriteKind::Indexed => 2,
    }
}

/// A nominal type is the array of its arms; every other type is its tag.
fn encode_type(ty: &PhpDeclaredSourceType) -> Value {
    match ty {
        PhpDeclaredSourceType::Unknown => json!(0),
        PhpDeclaredSourceType::Nominal(arms) => json!(arms),
        PhpDeclaredSourceType::DynamicObject => json!(2),
        PhpDeclaredSourceType::DynamicMixed => json!(3),
        PhpDeclaredSourceType::SelfType => json!(4),
        PhpDeclaredSourceType::StaticType => json!(5),
        PhpDeclaredSourceType::ParentType => json!(6),
    }
}

pub(crate) const PHP_ARENA_INSERT_SQL: &str =
    "INSERT INTO source_php_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";

/// `[contexts, aliases, declarations, writes]`, each a positional array in
/// arena order:
/// * context `[namespace, alias_ids]`; alias `[import_id, kind]`;
/// * declaration `[declaration_id, kind, context_id, type_occurrence_or_null,
///   declared_type, class_parent_supertype_ordinal_or_null, has_trait_use,
///   doc_nominal_or_null, doc_element_or_null, supertypes]`;
/// * write `[occurrence_id, class_declaration_id, field, kind,
///   directly_in_constructor, value_type, doc_element_or_null]`.
pub(crate) fn encode_arena(facts: &PhpSourceFacts) -> Value {
    let contexts: Vec<Value> = facts
        .contexts
        .iter()
        .map(|context| json!([context.namespace, context.aliases]))
        .collect();
    let aliases: Vec<Value> = facts
        .aliases
        .iter()
        .map(|alias| json!([alias.import.get(), alias_kind(alias.kind)]))
        .collect();
    let declarations: Vec<Value> = facts
        .declarations
        .iter()
        .map(|declaration| {
            let class_parent_ordinal = declaration.class_parent.as_ref().map(|parent| {
                declaration
                    .supertypes
                    .iter()
                    .position(|supertype| supertype == parent)
                    .expect("PHP class parent must be present in the canonical supertype rows")
            });
            json!([
                declaration.declaration.get(),
                declaration_kind(declaration.kind),
                declaration.context.get(),
                declaration.declared_type_occurrence.map(|id| id.get()),
                encode_type(&declaration.declared_type),
                class_parent_ordinal,
                declaration.has_trait_use,
                declaration.doc_nominal_type,
                declaration.doc_element_type,
                declaration.supertypes,
            ])
        })
        .collect();
    let writes: Vec<Value> = facts
        .writes
        .iter()
        .map(|write| {
            json!([
                write.occurrence.get(),
                write.class.get(),
                write.field,
                write_kind(write.kind),
                write.directly_in_constructor,
                encode_type(&write.value_type),
                write.doc_element_type,
            ])
        })
        .collect();
    json!([contexts, aliases, declarations, writes])
}

fn insert(
    tx: &Transaction<'_>,
    blob_id: i64,
    source: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(facts) = &source.php else {
        return Ok(());
    };
    if !facts.valid_links(&source.occurrences, &source.imports) {
        return Err(StoreError::corrupt(format!(
            "PHP source manifest for blob {blob_id} has invalid links or type shape: {facts:?}; imports: {:?}",
            source.imports
        )));
    }
    check_cancelled(cancellation)?;
    // The decoder owns the row-shape rules that the dropped child tables
    // enforced with CHECKs; run the payload through it before it is sealed.
    let arena = encode_arena(facts);
    check_cancelled(cancellation)?;
    decode_arena(&arena)
        .map_err(|error| error.context(format!("PHP source arena for blob {blob_id}")))?;
    check_cancelled(cancellation)?;
    insert_arena(tx, PHP_ARENA_INSERT_SQL, blob_id, "PHP source", &arena)?;
    let (rows, bytes) = cost(facts);
    // The arena row above must exist first: the cost view reads it.
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::Php,
        blob_id,
        PHP_SOURCE_FACTS_VERSION,
        usize_to_i64(rows)?,
        usize_to_i64(bytes)?,
    )?;
    tx.execute(
        "INSERT INTO source_language_manifests(family, blob_id, facts_version, logical_rows, payload_bytes) VALUES(5, ?1, ?2, ?3, ?4)",
        params![
            blob_id,
            PHP_SOURCE_FACTS_VERSION,
            usize_to_i64(rows)?,
            usize_to_i64(bytes)?,
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_source() -> ParsedSourceFacts {
        ParsedSourceFacts {
            js_ts: None,
            php: None,
            cpp: None,
            go: None,
            java: None,
            scala: None,
            ruby: None,
            python: None,
            source_bytes: 0,
            occurrences: brokk_bifrost_core::analyzer::source_facts::SourceFactRows::new(
                vec![],
                vec![],
            ),
            structural: brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows::new(
                vec![],
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], vec![]),
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], vec![]),
                vec![],
            ),
            native_site_occurrences: vec![],
            native_declaration_sources: vec![],
            declaration_visibilities: None,
            rust_declaration_properties: vec![],
            rust_modules: None,
            rust_types: vec![],
            rust_items: Default::default(),
            imports: vec![],
            generic_imports: vec![],
            rust_import_contexts: vec![],
        }
    }

    #[test]
    fn invalid_manifest_inputs_fail_closed() {
        use brokk_bifrost_core::analyzer::parsed_file::{SourceImportFact, SourceImportPathFact};
        use brokk_bifrost_core::analyzer::source_facts::{SourceImportId, SourceOccurrenceId};

        for aliases in [vec![2], vec![1, 0], vec![0, 0]] {
            let mut source = empty_source();
            source.source_bytes = 10;
            source.occurrences = brokk_bifrost_core::analyzer::source_facts::SourceFactRows::new(
                vec![brokk_bifrost_core::analyzer::source_facts::SourceOccurrence {
                    range: brokk_bifrost_core::analyzer::Range { start_byte: 0, end_byte: 10, start_line: 1, end_line: 1 },
                    provenance: brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::ExplicitSubspan,
                }], vec![],
            );
            source.imports = ["First", "Second"]
                .into_iter()
                .map(|name| SourceImportFact {
                    declaration: SourceOccurrenceId::new(0),
                    target: None,
                    alias_occurrence: None,
                    statement: String::new(),
                    is_wildcard: false,
                    is_global: false,
                    is_macro_use: false,
                    identifier: Some(name.to_owned()),
                    alias: None,
                    path: Some(SourceImportPathFact {
                        kind: None,
                        segments: vec![name.to_owned()],
                        lexical_prefixes: vec![],
                        lexical_scopes: vec![],
                    }),
                })
                .collect();
            let expected_payload = format!("aliases: {aliases:?}");
            source.php = Some(PhpSourceFacts {
                contexts: vec![PhpContextSourceFact {
                    namespace: String::new(),
                    aliases: vec![0, 1],
                }],
                aliases: (0..2)
                    .map(|id| PhpAliasSourceFact {
                        import: SourceImportId::new(id),
                        kind: PhpAliasKind::Type,
                    })
                    .collect(),
                ..Default::default()
            });
            // Every prerequisite, including import binders/paths and alias bounds,
            // is valid before changing only the context's ordering/identity list.
            assert!(
                source
                    .php
                    .as_ref()
                    .unwrap()
                    .valid_links(&source.occurrences, &source.imports)
            );
            source.php.as_mut().unwrap().contexts[0].aliases = aliases;
            let mut conn = rusqlite::Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE source_language_manifests(blob_id INTEGER)")
                .unwrap();
            let tx = conn.transaction().unwrap();
            let error = insert(&tx, 42, &source, &CancellationToken::new()).unwrap_err();
            assert!(error.is_corrupt(), "{error:?}");
            assert!(
                error
                    .to_string()
                    .contains("PHP source manifest for blob 42")
            );
            assert!(error.to_string().contains(&expected_payload), "{error}");
            let count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM source_language_manifests",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0);
        }
    }
}
