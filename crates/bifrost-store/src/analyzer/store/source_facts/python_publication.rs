//! Publication of Python callable return-annotation facts as one JSONB arena per blob.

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

use super::python::decode_arena;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::python_facts::{
    PYTHON_SOURCE_FACTS_VERSION, PythonAnnotationReferenceName, PythonSourceFacts,
};
use rusqlite::{Transaction, params};

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.python.as_ref().map(cost),
    insert,
};

pub fn cost(facts: &PythonSourceFacts) -> (usize, usize) {
    let mut rows = 1usize.saturating_add(facts.callable_returns.len());
    let mut bytes = 0usize;
    for fact in &facts.callable_returns {
        rows = rows.saturating_add(fact.annotation_references.len());
        for reference in &fact.annotation_references {
            match &reference.name {
                PythonAnnotationReferenceName::Lexical(name) => {
                    bytes = bytes.saturating_add(name.len())
                }
                PythonAnnotationReferenceName::Qualified(parts) => {
                    rows = rows.saturating_add(parts.len());
                    for part in parts {
                        bytes = bytes.saturating_add(part.len());
                    }
                }
                PythonAnnotationReferenceName::Unavailable => {}
            }
        }
        if let Some(identity) = &fact.runtime_type {
            let name = identity
                .nominal_name()
                .expect("Python runtime types are nominal");
            rows = rows.saturating_add(name.path().len());
            for part in name.path() {
                bytes = bytes.saturating_add(part.len());
            }
        }
    }
    (rows, bytes)
}

pub(crate) const PYTHON_ARENA_INSERT_SQL: &str =
    "INSERT INTO source_python_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";

/// One positional entry per callable return:
/// `[declaration_id, return_annotation_or_null, runtime_type_path_or_null, references]`
/// where each reference is `[occurrence_id, name, subtree_end, lookup_depth]` and
/// `name` is a string (lexical), an array of segments (qualified) or null (unavailable).
/// Annotation byte ranges are not stored: they are the occurrences' own ranges.
pub(crate) fn encode_arena(facts: &PythonSourceFacts) -> Value {
    Value::Array(
        facts
            .callable_returns
            .iter()
            .map(|fact| {
                let runtime_path = fact.runtime_type.as_ref().map(|identity| {
                    identity
                        .nominal_name()
                        .expect("validated nominal Python runtime type")
                        .path()
                });
                let references: Vec<Value> = fact
                    .annotation_references
                    .iter()
                    .map(|reference| {
                        let name = match &reference.name {
                            PythonAnnotationReferenceName::Lexical(name) => json!(name),
                            PythonAnnotationReferenceName::Qualified(parts) => json!(parts),
                            PythonAnnotationReferenceName::Unavailable => Value::Null,
                        };
                        json!([
                            reference.occurrence.get(),
                            name,
                            reference.subtree_end,
                            reference.lookup_depth,
                        ])
                    })
                    .collect();
                json!([
                    fact.declaration.get(),
                    fact.return_annotation.map(|id| id.get()),
                    runtime_path,
                    references,
                ])
            })
            .collect(),
    )
}

fn insert(
    tx: &Transaction<'_>,
    blob_id: i64,
    source: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(facts) = &source.python else {
        return Ok(());
    };
    if !facts.valid_links(&source.occurrences) {
        return Err(StoreError::corrupt(format!(
            "Python source manifest for blob {blob_id} has inconsistent annotation links, ranges, or subtree boundaries: {facts:?}; occurrences: {:?}",
            source.occurrences
        )));
    }
    check_cancelled(cancellation)?;
    // The decoder owns the row-shape rules that the dropped child tables
    // enforced with CHECKs; run the payload through it before it is sealed.
    let arena = encode_arena(facts);
    check_cancelled(cancellation)?;
    decode_arena(&arena)
        .map_err(|error| error.context(format!("Python source arena for blob {blob_id}")))?;
    check_cancelled(cancellation)?;
    insert_arena(
        tx,
        PYTHON_ARENA_INSERT_SQL,
        blob_id,
        "Python source",
        &arena,
    )?;
    let (rows, bytes) = cost(facts);
    // The arena row above must exist first: the cost view reads it.
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::Python,
        blob_id,
        PYTHON_SOURCE_FACTS_VERSION,
        usize_to_i64(rows)?,
        usize_to_i64(bytes)?,
    )?;
    tx.execute(
        "INSERT INTO source_language_manifests(family, blob_id,facts_version,logical_rows,payload_bytes) VALUES(6, ?1,?2,?3,?4)",
        params![blob_id, PYTHON_SOURCE_FACTS_VERSION, usize_to_i64(rows)?, usize_to_i64(bytes)?],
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
        use brokk_bifrost_core::analyzer::Range;
        use brokk_bifrost_core::analyzer::python_facts::{
            PythonAnnotationReferenceFact, PythonCallableReturnFact,
        };
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceDeclaration, SourceDeclarationId, SourceFactRows, SourceOccurrence,
            SourceOccurrenceId, SourceOccurrenceProvenance,
        };

        for case in [
            "outside annotation",
            "subtree extent",
            "crossing subtrees",
            "missing declaration",
        ] {
            let mut source = empty_source();
            source.source_bytes = 100;
            source.occurrences = SourceFactRows::new(
                [(0, 100), (10, 50), (20, 25), (30, 35), (40, 45), (60, 65)]
                    .into_iter()
                    .map(|(start_byte, end_byte)| SourceOccurrence {
                        range: Range {
                            start_byte,
                            end_byte,
                            start_line: 1,
                            end_line: 1,
                        },
                        provenance: SourceOccurrenceProvenance::ExplicitSubspan,
                    })
                    .collect(),
                vec![SourceDeclaration {
                    occurrence: SourceOccurrenceId::new(0),
                    name: None,
                }],
            );
            source.python = Some(PythonSourceFacts {
                callable_returns: vec![PythonCallableReturnFact {
                    declaration: SourceDeclarationId::new(0),
                    return_annotation: Some(SourceOccurrenceId::new(1)),
                    runtime_type: None,
                    annotation_references: [(2, 3), (3, 2), (4, 3)]
                        .into_iter()
                        .map(|(occurrence, subtree_end)| PythonAnnotationReferenceFact {
                            occurrence: SourceOccurrenceId::new(occurrence),
                            name: PythonAnnotationReferenceName::Lexical("Widget".to_owned()),
                            subtree_end,
                            lookup_depth: 0,
                        })
                        .collect(),
                }],
            });
            // All references are initially contained, with a valid preorder tree.
            // Each case changes only the field whose rejection it exercises.
            assert!(
                source
                    .python
                    .as_ref()
                    .unwrap()
                    .valid_links(&source.occurrences)
            );
            let fact = &mut source.python.as_mut().unwrap().callable_returns[0];
            let expected_payload = match case {
                "outside annotation" => {
                    fact.annotation_references[0].occurrence = SourceOccurrenceId::new(5);
                    format!("{:?}", fact.annotation_references[0])
                }
                "subtree extent" => {
                    fact.annotation_references[0].subtree_end = 4;
                    format!("{:?}", fact.annotation_references[0])
                }
                "crossing subtrees" => {
                    fact.annotation_references[0].subtree_end = 2;
                    fact.annotation_references[1].subtree_end = 3;
                    format!("annotation_references: {:?}", fact.annotation_references)
                }
                "missing declaration" => {
                    fact.declaration = SourceDeclarationId::new(42);
                    "declaration: SourceDeclarationId(42)".to_owned()
                }
                _ => unreachable!(),
            };
            let mut conn = rusqlite::Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE source_language_manifests(blob_id INTEGER)")
                .unwrap();
            let tx = conn.transaction().unwrap();
            let error = insert(&tx, 42, &source, &CancellationToken::new()).unwrap_err();
            assert!(error.is_corrupt(), "{error:?}");
            assert!(
                error
                    .to_string()
                    .contains("Python source manifest for blob 42")
            );
            assert!(
                error.to_string().contains(&expected_payload),
                "{case}: {error}"
            );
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
