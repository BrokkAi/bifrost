//! One generation-checked snapshot of PHP source facts (from the JSONB arena) and mounted units.

use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::php_facts::*;
use brokk_bifrost_core::analyzer::source_facts::{
    SourceDeclarationId, SourceImportId, SourceOccurrenceId,
};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::source_storage::{PhpSourceStorage, StoredPhpSourceFacts};
use git2::Oid;
use rusqlite::{OptionalExtension, params};

use crate::analyzer::store::StoreLanguageAdapter;

use crate::analyzer::store::source_facts::SOURCE_DECLARATION_UNITS_SQL;

use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::source_facts::declaration_read::read_source_identity_rows;

use crate::analyzer::store::source_facts::import_read::read_source_imports;

use crate::analyzer::store::source_facts::arena_json::{
    Value, flag, index, list, load_arena, names, nonempty_text, optional, tag, text, tuple, uint32,
};

use crate::analyzer::store::AnalyzerStore;

use crate::analyzer::store::GenerationId;

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;

use crate::analyzer::store::read_source_unit_map;

#[doc(hidden)]
pub const PHP_SOURCE_HEADER_SQL: &str = "SELECT blob.id, marker.logical_rows, marker.payload_bytes,
            source.occurrence_count, source.declaration_count, source.declaration_unit_count
     FROM blobs AS blob
     JOIN source_php_manifests AS marker ON marker.blob_id = blob.id
     JOIN source_fact_manifests AS source ON source.blob_id = blob.id
     JOIN blob_meta AS meta ON meta.blob_id = blob.id
     JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
     WHERE blob.blob_oid = ?1 AND blob.lang = 'php' AND blob.parse_variant = x'' AND blob.generation = ?2
       AND marker.facts_version = ?3 AND source.facts_version = ?4 AND source.structural_format_identity IS ?5
       AND source.publication_state = 'complete' AND meta.is_complete = 1 AND ready.available = 1";

fn required<T>(value: Option<T>, label: &str) -> Result<T> {
    crate::analyzer::store::required_source_value(value, "PHP source facts", label)
}

#[doc(hidden)]
pub const PHP_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_php_arenas WHERE blob_id = ?1";

fn unknown_tag(what: &str, tag: u8) -> StoreError {
    StoreError::corrupt(format!("invalid PHP {what} {tag}"))
}

fn decode_alias_kind(value: &Value) -> Result<PhpAliasKind> {
    Ok(match tag(value, "PHP alias kind")? {
        0 => PhpAliasKind::Type,
        1 => PhpAliasKind::Function,
        2 => PhpAliasKind::Constant,
        other => return Err(unknown_tag("alias kind", other)),
    })
}

fn decode_declaration_kind(value: &Value) -> Result<PhpDeclarationKind> {
    Ok(match tag(value, "PHP declaration kind")? {
        0 => PhpDeclarationKind::Class,
        1 => PhpDeclarationKind::Interface,
        2 => PhpDeclarationKind::Trait,
        3 => PhpDeclarationKind::Enum,
        4 => PhpDeclarationKind::Function,
        5 => PhpDeclarationKind::Method,
        6 => PhpDeclarationKind::Property,
        7 => PhpDeclarationKind::Constant,
        8 => PhpDeclarationKind::EnumCase,
        9 => PhpDeclarationKind::PromotedProperty,
        other => return Err(unknown_tag("declaration kind", other)),
    })
}

fn decode_write_kind(value: &Value) -> Result<PhpFieldWriteKind> {
    Ok(match tag(value, "PHP field-write kind")? {
        0 => PhpFieldWriteKind::Instance,
        1 => PhpFieldWriteKind::Static,
        2 => PhpFieldWriteKind::Indexed,
        other => return Err(unknown_tag("field-write kind", other)),
    })
}

/// An array is a nominal type with at least one arm; a number is the tag of
/// every other type. Tag 1 (nominal) never appears as a bare number.
fn decode_type(value: &Value, label: &str) -> Result<PhpDeclaredSourceType> {
    if value.is_array() {
        let arms = names(value, label)?;
        if arms.is_empty() {
            return Err(StoreError::corrupt(format!(
                "{label} nominal type has no arms"
            )));
        }
        return Ok(PhpDeclaredSourceType::Nominal(arms));
    }
    Ok(match tag(value, label)? {
        0 => PhpDeclaredSourceType::Unknown,
        2 => PhpDeclaredSourceType::DynamicObject,
        3 => PhpDeclaredSourceType::DynamicMixed,
        4 => PhpDeclaredSourceType::SelfType,
        5 => PhpDeclaredSourceType::StaticType,
        6 => PhpDeclaredSourceType::ParentType,
        other => return Err(unknown_tag("type tag", other)),
    })
}

/// Decode the arena written by `php_publication::encode_arena`. Links into
/// the occurrence, declaration and import arenas are checked by
/// `PhpSourceFacts::valid_links`.
pub(crate) fn decode_arena(payload: &Value) -> Result<PhpSourceFacts> {
    let [contexts, aliases, declarations, writes] = tuple::<4>(payload, "PHP arena")?;
    let contexts = list(contexts, "PHP contexts", |entry| {
        let [namespace, aliases] = tuple::<2>(entry, "PHP context")?;
        Ok(PhpContextSourceFact {
            namespace: text(namespace, "PHP namespace")?.to_owned(),
            aliases: list(aliases, "PHP context aliases", |alias| {
                uint32(alias, "PHP context alias")
            })?,
        })
    })?;
    let aliases = list(aliases, "PHP aliases", |entry| {
        let [import, kind] = tuple::<2>(entry, "PHP alias")?;
        Ok(PhpAliasSourceFact {
            import: SourceImportId::new(uint32(import, "PHP alias import")?),
            kind: decode_alias_kind(kind)?,
        })
    })?;
    let declarations = list(declarations, "PHP declarations", |entry| {
        let [
            declaration,
            kind,
            context,
            type_occurrence,
            declared_type,
            class_parent,
            has_trait_use,
            doc_nominal_type,
            doc_element_type,
            supertypes,
        ] = tuple::<10>(entry, "PHP declaration")?;
        let supertypes = names(supertypes, "PHP supertype")?;
        let class_parent = optional(class_parent, |ordinal| {
            let ordinal = index(ordinal, "PHP class parent ordinal")?;
            supertypes
                .get(ordinal)
                .cloned()
                .ok_or_else(|| StoreError::corrupt("invalid PHP class parent supertype ordinal"))
        })?;
        Ok(PhpDeclarationSourceFact {
            declaration: SourceDeclarationId::new(uint32(declaration, "PHP declaration id")?),
            kind: decode_declaration_kind(kind)?,
            context: PhpSourceContextId::new(uint32(context, "PHP declaration context")?),
            declared_type_occurrence: optional(type_occurrence, |id| {
                uint32(id, "PHP declared type occurrence")
            })?
            .map(SourceOccurrenceId::new),
            declared_type: decode_type(declared_type, "PHP declaration type")?,
            supertypes,
            class_parent,
            has_trait_use: flag(has_trait_use, "PHP trait use")?,
            doc_nominal_type: optional(doc_nominal_type, |doc| {
                text(doc, "PHP doc nominal type").map(str::to_owned)
            })?,
            doc_element_type: optional(doc_element_type, |doc| {
                text(doc, "PHP doc element type").map(str::to_owned)
            })?,
        })
    })?;
    let writes = list(writes, "PHP writes", |entry| {
        let [
            occurrence,
            class,
            field,
            kind,
            directly_in_constructor,
            value_type,
            doc_element_type,
        ] = tuple::<7>(entry, "PHP field write")?;
        Ok(PhpFieldWriteSourceFact {
            occurrence: SourceOccurrenceId::new(uint32(occurrence, "PHP write occurrence")?),
            class: SourceDeclarationId::new(uint32(class, "PHP write class")?),
            field: nonempty_text(field, "PHP write field")?.to_owned(),
            kind: decode_write_kind(kind)?,
            directly_in_constructor: flag(directly_in_constructor, "PHP constructor write")?,
            value_type: decode_type(value_type, "PHP write type")?,
            doc_element_type: optional(doc_element_type, |doc| {
                text(doc, "PHP write doc element type").map(str::to_owned)
            })?,
        })
    })?;
    Ok(PhpSourceFacts {
        writes,
        contexts,
        aliases,
        declarations,
    })
}

impl PhpSourceStorage for AnalyzerStore {
    fn php_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredPhpSourceFacts>> {
        if !keep_going() {
            return Ok(None);
        }
        self.read_source_transaction("php", generation, |tx| {
            let format = structural_format_identity(adapter.language());
            let header = tx
                .query_row(
                    PHP_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        generation.get(),
                        PHP_SOURCE_FACTS_VERSION,
                        format.facts_version,
                        format.witness.as_ref().map(|w| w.as_slice()),
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, usize>(1)?,
                            row.get::<_, usize>(2)?,
                            row.get::<_, usize>(3)?,
                            row.get::<_, usize>(4)?,
                            row.get::<_, usize>(5)?,
                        ))
                    },
                )
                .optional()?;
            let (
                blob_id,
                expected_rows,
                expected_bytes,
                expected_occurrences,
                expected_declarations,
                expected_bridges,
            ) = header.ok_or_else(|| {
                StoreError::new(format!(
                    "canonical PHP source facts unavailable for {file:?} ({oid})"
                ))
            })?;

            macro_rules! read_rows {
                ($sql:expr, $row:ident, $body:block) => {{
                    let mut statement = tx.prepare_cached($sql)?;
                    let mut rows = statement.query([blob_id])?;
                    while let Some($row) = rows.next()? {
                        if !keep_going() {
                            return Ok(None);
                        }
                        $body
                    }
                }};
            }
            let Some(source) = read_source_identity_rows(
                tx,
                blob_id,
                expected_occurrences,
                expected_declarations,
                keep_going,
            )?
            else {
                return Ok(None);
            };
            let Some(imports) = read_source_imports(tx, blob_id, keep_going)? else {
                return Ok(None);
            };

            let facts = decode_arena(&load_arena(tx, PHP_ARENA_SQL, blob_id, "PHP source")?)?;
            if !facts.valid_links(&source, &imports)
                || super::php_publication::cost(&facts) != (expected_rows, expected_bytes)
            {
                return Err(StoreError::corrupt(format!(
                    "invalid or incomplete PHP source publication: {facts:?}"
                )));
            }
            let Some(units) = read_source_unit_map(
                tx,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "php"),
                adapter,
                file,
                keep_going,
            )?
            else {
                return Ok(None);
            };
            let mut declaration_units: HashMap<_, Vec<_>> = HashMap::default();
            let mut bridge_count = 0;
            read_rows!(SOURCE_DECLARATION_UNITS_SQL, row, {
                let declaration = SourceDeclarationId::new(row.get(0)?);
                let key: i64 = row.get(1)?;
                let unit = required(units.get(&key), "declaration unit")?;
                if declaration.index() >= source.declaration_count() {
                    return Err(StoreError::new("PHP unit bridge has no declaration"));
                }
                declaration_units
                    .entry(declaration)
                    .or_default()
                    .push(unit.clone());
                bridge_count += 1;
            });
            if bridge_count != expected_bridges {
                return Err(StoreError::new(format!(
                    "incomplete PHP declaration bridges: {declaration_units:?}"
                )));
            }
            if !keep_going() {
                return Ok(None);
            }
            Ok(Some(StoredPhpSourceFacts {
                source,
                imports,
                facts,
                declaration_units,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::source_facts::arena_json::json;
    use crate::analyzer::store::source_facts::php_publication::encode_arena;

    fn declaration(
        id: u32,
        kind: PhpDeclarationKind,
        ty: PhpDeclaredSourceType,
    ) -> PhpDeclarationSourceFact {
        PhpDeclarationSourceFact {
            declaration: SourceDeclarationId::new(id),
            kind,
            context: PhpSourceContextId::new(0),
            declared_type_occurrence: (ty != PhpDeclaredSourceType::Unknown)
                .then(|| SourceOccurrenceId::new(id + 10)),
            declared_type: ty,
            supertypes: Vec::new(),
            class_parent: None,
            has_trait_use: false,
            doc_nominal_type: None,
            doc_element_type: None,
        }
    }

    #[test]
    fn arena_round_trips_every_type_form_and_sparse_declaration_ids() {
        let mut class = declaration(7, PhpDeclarationKind::Class, PhpDeclaredSourceType::Unknown);
        class.supertypes = vec!["Base".into(), "Iface".into()];
        class.class_parent = Some("Base".into());
        class.has_trait_use = true;
        class.doc_nominal_type = Some("Doc".into());
        class.doc_element_type = Some("Elem".into());
        let mut declarations = vec![class];
        for (offset, ty) in [
            PhpDeclaredSourceType::Nominal(vec!["A".into(), "B".into()]),
            PhpDeclaredSourceType::DynamicObject,
            PhpDeclaredSourceType::DynamicMixed,
            PhpDeclaredSourceType::SelfType,
            PhpDeclaredSourceType::StaticType,
            PhpDeclaredSourceType::ParentType,
        ]
        .into_iter()
        .enumerate()
        {
            declarations.push(declaration(
                9 + u32::try_from(offset).unwrap(),
                PhpDeclarationKind::Property,
                ty,
            ));
        }
        let facts = PhpSourceFacts {
            contexts: vec![PhpContextSourceFact {
                namespace: "App".into(),
                aliases: vec![0, 1],
            }],
            aliases: vec![
                PhpAliasSourceFact {
                    import: SourceImportId::new(0),
                    kind: PhpAliasKind::Type,
                },
                PhpAliasSourceFact {
                    import: SourceImportId::new(3),
                    kind: PhpAliasKind::Function,
                },
            ],
            declarations,
            writes: vec![PhpFieldWriteSourceFact {
                occurrence: SourceOccurrenceId::new(4),
                class: SourceDeclarationId::new(7),
                field: "name".into(),
                kind: PhpFieldWriteKind::Indexed,
                directly_in_constructor: true,
                value_type: PhpDeclaredSourceType::Nominal(vec!["C".into()]),
                doc_element_type: Some("D".into()),
            }],
        };
        assert_eq!(decode_arena(&encode_arena(&facts)).unwrap(), facts);
    }

    #[test]
    fn corrupt_arena_is_an_error_not_a_panic() {
        let declaration = |field: usize, replacement: Value| {
            let mut entry = json!([1, 0, 0, null, 0, null, false, null, null, ["Base"]]);
            entry[field] = replacement;
            json!([[["", []]], [], [entry], []])
        };
        for corrupt in [
            json!([]),
            json!([[], [], []]),
            json!({"contexts": []}),
            json!([[["ns"]], [], [], []]),
            json!([[["ns", [-1]]], [], [], []]),
            json!([[], [[0, 3]], [], []]),
            json!([[], [[0]], [], []]),
            declaration(1, json!(10)),
            declaration(4, json!(1)),
            declaration(4, json!(7)),
            declaration(4, json!([])),
            declaration(4, json!([""])),
            declaration(5, json!(1)),
            declaration(6, json!(1)),
            declaration(9, json!(["Base", ""])),
            declaration(2, json!(-1)),
            json!([[], [], [], [[1, 0, "", 0, false, 0, null]]]),
            json!([[], [], [], [[1, 0, "f", 3, false, 0, null]]]),
            json!([[], [], [], [[1, 0, "f", 0, false, 1, null]]]),
            // `length(x) > 0` stops at a NUL, so a leading NUL is an empty name.
            json!([[], [], [], [[1, 0, "\u{0}f", 0, false, 0, null]]]),
            declaration(9, json!(["\u{0}Base"])),
        ] {
            assert!(
                decode_arena(&corrupt).unwrap_err().is_corrupt(),
                "{corrupt} was accepted"
            );
        }
    }
}
