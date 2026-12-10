//! Generation-selected Python callable returns from the JSONB arena, without source access.

use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::source_facts::declaration_read::read_source_identity_rows;

use crate::analyzer::store::AnalyzerStore;

use crate::analyzer::store::GenerationId;

use crate::analyzer::store::source_facts::arena_json::{
    Value, index, list, load_arena, names, nonempty_text, optional, tag, tuple, uint32,
};

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::model::{StructuredTypeIdentityBuilder, StructuredTypeName};
use brokk_bifrost_core::analyzer::python_facts::{
    PYTHON_SOURCE_FACTS_VERSION, PythonAnnotationReferenceFact, PythonAnnotationReferenceName,
    PythonCallableReturnFact, PythonSourceFacts,
};
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
use brokk_bifrost_store_api::source_storage::PythonSourceStorage;
use brokk_bifrost_store_api::source_storage::StoredPythonSourceFacts;
use git2::Oid;
use rusqlite::{OptionalExtension, params};

#[doc(hidden)]
pub const PYTHON_SOURCE_HEADER_SQL: &str =
    "SELECT blob.id, marker.logical_rows, marker.payload_bytes,
            source.occurrence_count, source.declaration_count
     FROM blobs AS blob
     JOIN source_python_manifests AS marker ON marker.blob_id = blob.id
     JOIN source_fact_manifests AS source ON source.blob_id = blob.id
     JOIN blob_meta AS meta ON meta.blob_id = blob.id
     JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
     WHERE blob.blob_oid = ?1 AND blob.lang = 'python' AND blob.parse_variant = x'' AND blob.generation = ?2
       AND marker.facts_version = ?3 AND meta.python_source_version = marker.facts_version
       AND source.facts_version = ?4 AND source.structural_format_identity IS ?5 AND source.publication_state = 'complete'
       AND meta.is_complete = 1 AND ready.available = 1";

#[doc(hidden)]
pub const PYTHON_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_python_arenas WHERE blob_id = ?1";

/// Decode the callable-return arena written by `python_publication::encode_arena`.
/// Links into the occurrence arena are checked by `PythonSourceFacts::valid_links`.
pub(crate) fn decode_arena(payload: &Value) -> Result<PythonSourceFacts> {
    let callable_returns = list(payload, "Python callable-return arena", |entry| {
        let [declaration, annotation, runtime_path, references] =
            tuple::<4>(entry, "Python callable return")?;
        let runtime_type = optional(runtime_path, |path| {
            let name = StructuredTypeName::new(
                names(path, "Python runtime type name")?,
                Vec::new(),
                false,
            )
            .ok_or_else(|| StoreError::corrupt("invalid Python runtime type name"))?;
            let mut builder = StructuredTypeIdentityBuilder::default();
            let root = builder
                .named(name)
                .ok_or_else(|| StoreError::corrupt("Python runtime type exceeds model limits"))?;
            builder
                .finish(root)
                .ok_or_else(|| StoreError::corrupt("invalid Python runtime type identity"))
        })?;
        let return_annotation = optional(annotation, |id| uint32(id, "Python return annotation"))?
            .map(SourceOccurrenceId::new);
        if runtime_type.is_some() && return_annotation.is_none() {
            return Err(StoreError::corrupt(
                "Python runtime type has no return annotation",
            ));
        }
        let annotation_references = list(references, "Python annotation references", |entry| {
            let [occurrence, name, subtree_end, lookup_depth] =
                tuple::<4>(entry, "Python annotation reference")?;
            let name = match name {
                Value::Null => PythonAnnotationReferenceName::Unavailable,
                Value::String(_) => PythonAnnotationReferenceName::Lexical(
                    nonempty_text(name, "Python lexical annotation name")?.to_owned(),
                ),
                Value::Array(_) => {
                    let parts = names(name, "Python qualified annotation name")?;
                    if parts.is_empty() {
                        return Err(StoreError::corrupt("Python qualified annotation is empty"));
                    }
                    PythonAnnotationReferenceName::Qualified(parts)
                }
                other => {
                    return Err(StoreError::corrupt(format!(
                        "invalid Python annotation reference name {other}"
                    )));
                }
            };
            Ok(PythonAnnotationReferenceFact {
                occurrence: SourceOccurrenceId::new(uint32(
                    occurrence,
                    "Python annotation occurrence",
                )?),
                name,
                subtree_end: index(subtree_end, "Python annotation subtree end")?,
                lookup_depth: tag(lookup_depth, "Python annotation lookup depth")?,
            })
        })?;
        Ok(PythonCallableReturnFact {
            declaration: SourceDeclarationId::new(uint32(
                declaration,
                "Python return declaration",
            )?),
            return_annotation,
            runtime_type,
            annotation_references,
        })
    })?;
    Ok(PythonSourceFacts { callable_returns })
}

impl PythonSourceStorage for AnalyzerStore {
    fn python_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredPythonSourceFacts>> {
        if !keep_going() {
            return Ok(None);
        }
        self.read_source_transaction("python", generation, |tx| {
            let format =
                structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Python);
            let header = tx
                .query_row(
                    PYTHON_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        generation.get(),
                        PYTHON_SOURCE_FACTS_VERSION,
                        format.facts_version,
                        format.witness.as_ref().map(|w| w.as_slice())
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, usize>(1)?,
                            row.get::<_, usize>(2)?,
                            row.get::<_, usize>(3)?,
                            row.get::<_, usize>(4)?,
                        ))
                    },
                )
                .optional()?
                .ok_or_else(|| {
                    StoreError::new(format!(
                        "canonical Python source facts unavailable for {file:?} ({oid})"
                    ))
                })?;
            let (blob_id, expected_rows, expected_bytes, occurrence_count, declaration_count) =
                header;
            let Some(occurrences) = read_source_identity_rows(
                tx,
                blob_id,
                occurrence_count,
                declaration_count,
                keep_going,
            )?
            else {
                return Ok(None);
            };
            if !keep_going() {
                return Ok(None);
            }
            let facts = decode_arena(&load_arena(tx, PYTHON_ARENA_SQL, blob_id, "Python source")?)?;
            if !facts.valid_links(&occurrences) {
                return Err(StoreError::corrupt(format!(
                    "invalid Python source links: {facts:?}"
                )));
            }
            if super::python_publication::cost(&facts) != (expected_rows, expected_bytes) {
                return Err(StoreError::new(
                    "Python source publication accounting mismatch",
                ));
            }
            if !keep_going() {
                return Ok(None);
            }
            Ok(Some(StoredPythonSourceFacts { occurrences, facts }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::source_facts::arena_json::json;
    use crate::analyzer::store::source_facts::python_publication::encode_arena;
    use brokk_bifrost_core::analyzer::model::StructuredTypeIdentity;

    fn runtime_type(path: &[&str]) -> StructuredTypeIdentity {
        let name = StructuredTypeName::new(
            path.iter().map(|part| (*part).to_owned()).collect(),
            Vec::new(),
            false,
        )
        .unwrap();
        let mut builder = StructuredTypeIdentityBuilder::default();
        let root = builder.named(name).unwrap();
        builder.finish(root).unwrap()
    }

    fn reference(
        occurrence: u32,
        name: PythonAnnotationReferenceName,
        subtree_end: usize,
        lookup_depth: u8,
    ) -> PythonAnnotationReferenceFact {
        PythonAnnotationReferenceFact {
            occurrence: SourceOccurrenceId::new(occurrence),
            name,
            subtree_end,
            lookup_depth,
        }
    }

    #[test]
    fn arena_round_trips_every_reference_name_form() {
        let facts = PythonSourceFacts {
            callable_returns: vec![
                PythonCallableReturnFact {
                    declaration: SourceDeclarationId::new(2),
                    return_annotation: Some(SourceOccurrenceId::new(5)),
                    runtime_type: Some(runtime_type(&["pkg", "Widget"])),
                    annotation_references: vec![
                        reference(
                            6,
                            PythonAnnotationReferenceName::Lexical("Widget".into()),
                            3,
                            1,
                        ),
                        reference(
                            7,
                            PythonAnnotationReferenceName::Qualified(vec![
                                "pkg".into(),
                                "Widget".into(),
                            ]),
                            3,
                            2,
                        ),
                        reference(8, PythonAnnotationReferenceName::Unavailable, 3, 0),
                    ],
                },
                PythonCallableReturnFact {
                    declaration: SourceDeclarationId::new(0),
                    return_annotation: None,
                    runtime_type: None,
                    annotation_references: Vec::new(),
                },
            ],
        };
        assert_eq!(decode_arena(&encode_arena(&facts)).unwrap(), facts);
    }

    #[test]
    fn corrupt_arena_is_an_error_not_a_panic() {
        for corrupt in [
            json!({"returns": []}),
            json!([[0, null, null]]),
            json!([[0, null, null, null]]),
            json!([[0, null, ["A"], []]]),
            json!([[0, 1, [], []]]),
            json!([[0, 1, [""], []]]),
            json!([[-1, null, null, []]]),
            json!([[0, null, null, [[1, "A", 1]]]]),
            json!([[0, 1, null, [[1, 7, 1, 0]]]]),
            json!([[0, 1, null, [[1, [], 1, 0]]]]),
            json!([[0, 1, null, [[1, "", 1, 0]]]]),
            json!([[0, 1, null, [[1, "A", 1, 256]]]]),
            json!([[0, 1, null, [[1, "A", -1, 0]]]]),
            // `length(x) > 0` stops at a NUL, so a leading NUL is an empty name.
            json!([[0, 1, null, [[1, "\u{0}A", 1, 0]]]]),
            json!([[0, 1, ["\u{0}A"], []]]),
        ] {
            assert!(
                decode_arena(&corrupt).unwrap_err().is_corrupt(),
                "{corrupt} was accepted"
            );
        }
    }
}
