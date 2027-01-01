//! Generation-selected Java declaration syntax (from the JSONB arena) and exact mounted unit bridges.

use crate::analyzer::store::StoreLanguageAdapter;

use crate::analyzer::store::source_facts::SOURCE_DECLARATION_UNITS_SQL;

use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::source_facts::declaration_read::read_source_identity_rows;

use crate::analyzer::store::source_facts::arena_json::{
    Value, array, flag, list, load_arena, names, nonempty_text, optional, tag, tuple, uint32,
};

use crate::analyzer::store::AnalyzerStore;

use crate::analyzer::store::GenerationId;

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;

use crate::analyzer::store::read_source_unit_map;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::java_facts::*;
use brokk_bifrost_core::analyzer::model::StructuredTypeName;
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_store_api::source_storage::JavaSourceStorage;
use brokk_bifrost_store_api::source_storage::StoredJavaSourceFacts;
use git2::Oid;
use rusqlite::{OptionalExtension, params};

#[doc(hidden)]
pub const JAVA_SOURCE_HEADER_SQL: &str =
    "SELECT blob.id, marker.logical_rows, marker.payload_bytes,
            source.occurrence_count, source.declaration_count, source.declaration_unit_count
     FROM blobs AS blob
     JOIN source_java_declaration_manifests AS marker ON marker.blob_id = blob.id
     JOIN source_fact_manifests AS source ON source.blob_id = blob.id
     JOIN blob_meta AS meta ON meta.blob_id = blob.id
     JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
     WHERE blob.blob_oid = ?1 AND blob.lang = 'java' AND blob.parse_variant = x'' AND blob.generation = ?2
       AND marker.facts_version = ?3 AND source.facts_version = ?4 AND source.structural_format_identity IS ?5
       AND source.publication_state = 'complete' AND meta.is_complete = 1 AND ready.available = 1";

fn required<T>(value: Option<T>, label: &str) -> Result<T> {
    crate::analyzer::store::required_source_value(value, "Java source syntax", label)
}

#[doc(hidden)]
pub const JAVA_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_java_arenas WHERE blob_id = ?1";

/// A type id that must name an entry of an arena of `count` types.
fn type_ref(value: &Value, count: usize, label: &str) -> Result<JavaSourceTypeId> {
    let id = uint32(value, label)?;
    if id as usize >= count {
        return Err(StoreError::corrupt(format!(
            "{label} {id} is outside the {count} Java types"
        )));
    }
    Ok(JavaSourceTypeId::new(id))
}

fn declaration_ref(value: &Value, label: &str) -> Result<SourceDeclarationId> {
    uint32(value, label).map(SourceDeclarationId::new)
}

fn occurrence_ref(value: &Value, label: &str) -> Result<SourceOccurrenceId> {
    uint32(value, label).map(SourceOccurrenceId::new)
}

/// The declaration keys of a list must strictly ascend: the old child tables
/// were keyed by declaration, so a repeated or unordered key is damage.
fn ascending(label: &str, keys: impl IntoIterator<Item = SourceDeclarationId>) -> Result<()> {
    let mut previous = None;
    for key in keys {
        if previous.is_some_and(|previous| previous >= key) {
            return Err(StoreError::corrupt(format!(
                "Java {label} declarations are not strictly ascending at {}",
                key.get()
            )));
        }
        previous = Some(key);
    }
    Ok(())
}

/// A type entry. `index` is the entry's type id: generic qualifiers, bases and arguments,
/// array elements and annotated inners must precede it.
fn decode_type(index: usize, entry: &Value) -> Result<JavaTypeSyntaxFact> {
    let items = array(entry, "Java type")?;
    let (Some(occurrence), Some(kind)) = (items.first(), items.get(1)) else {
        return Err(StoreError::corrupt(format!(
            "Java type {index} lacks its occurrence or kind"
        )));
    };
    let occurrence = occurrence_ref(occurrence, "Java type occurrence")?;
    let earlier = |value: &Value, label: &str| type_ref(value, index, label);
    let shape = match tag(kind, "Java type kind")? {
        0 => {
            let [_, _, parameter, absolute, path, scope, qualifier] =
                tuple::<7>(entry, "Java named type")?;
            JavaTypeSyntaxShape::Named {
                name: StructuredTypeName::new(
                    names(path, "Java type path")?,
                    names(scope, "Java type lexical scope")?,
                    flag(absolute, "Java type absolute flag")?,
                )
                .ok_or_else(|| {
                    StoreError::corrupt(format!("Java type {index} has an invalid name"))
                })?,
                qualifier: optional(qualifier, |id| earlier(id, "Java generic qualifier"))?,
                parameter: optional(parameter, |id| {
                    declaration_ref(id, "Java type parameter declaration")
                })?,
            }
        }
        1 => {
            let [_, _, base, arguments] = tuple::<4>(entry, "Java generic type")?;
            JavaTypeSyntaxShape::Generic {
                base: earlier(base, "Java generic base")?,
                arguments: list(arguments, "Java generic arguments", |argument| {
                    earlier(argument, "Java generic argument")
                })?,
            }
        }
        2 => {
            let [_, _, element, dimensions] = tuple::<4>(entry, "Java array type")?;
            let dimensions = uint32(dimensions, "Java array dimensions")?;
            if dimensions == 0 {
                return Err(StoreError::corrupt(format!(
                    "Java array type {index} has no dimensions"
                )));
            }
            JavaTypeSyntaxShape::Array {
                element: earlier(element, "Java array element")?,
                dimensions,
            }
        }
        3 => {
            let [_, _, inner] = tuple::<3>(entry, "Java annotated type")?;
            JavaTypeSyntaxShape::Annotated(earlier(inner, "Java annotated inner")?)
        }
        4 => {
            tuple::<2>(entry, "Java non-nominal type")?;
            JavaTypeSyntaxShape::NonNominal
        }
        5 => {
            tuple::<2>(entry, "Java unknown type")?;
            JavaTypeSyntaxShape::Unknown
        }
        other => {
            return Err(StoreError::corrupt(format!(
                "invalid Java type kind {other}"
            )));
        }
    };
    Ok(JavaTypeSyntaxFact { occurrence, shape })
}

/// Decode the arena written by `source_publication::encode_arena`. Type links
/// and the shape of every entry are checked here; links into the occurrence and
/// declaration arenas, the type-parameter and containment rules are checked by
/// `JavaSourceFacts::valid_links` against the published source rows.
pub(crate) fn decode_arena(payload: &Value) -> Result<JavaSourceFacts> {
    let [
        types,
        type_parameters,
        callable_returns,
        local_types,
        anonymous_returns,
        declaration_owners,
    ] = tuple::<6>(payload, "Java arena")?;
    let types = array(types, "Java types")?
        .iter()
        .enumerate()
        .map(|(index, entry)| decode_type(index, entry))
        .collect::<Result<Vec<_>>>()?;
    let count = types.len();
    let type_parameters = list(type_parameters, "Java type parameters", |entry| {
        let [declaration, owner, ordinal, name, bounds] = tuple::<5>(entry, "Java type parameter")?;
        Ok(JavaTypeParameterFact {
            declaration: declaration_ref(declaration, "Java type parameter declaration")?,
            owner: declaration_ref(owner, "Java type parameter owner")?,
            ordinal: uint32(ordinal, "Java type parameter ordinal")?,
            name: nonempty_text(name, "Java type parameter name")?.to_owned(),
            bounds: list(bounds, "Java type bounds", |bound| {
                type_ref(bound, count, "Java type bound")
            })?,
        })
    })?;
    ascending(
        "type parameter",
        type_parameters.iter().map(|fact| fact.declaration),
    )?;
    let mut occurrences: Vec<_> = types.iter().map(|fact| fact.occurrence.get()).collect();
    occurrences.sort_unstable();
    if occurrences.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(StoreError::corrupt("duplicate Java type occurrence"));
    }
    let mut slots: Vec<_> = type_parameters
        .iter()
        .map(|fact| (fact.owner, fact.ordinal))
        .collect();
    slots.sort_unstable();
    if slots.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(StoreError::corrupt("duplicate Java type parameter slot"));
    }
    for fact in &types {
        if let JavaTypeSyntaxShape::Named {
            parameter: Some(parameter),
            ..
        } = &fact.shape
            && type_parameters
                .binary_search_by_key(parameter, |fact| fact.declaration)
                .is_err()
        {
            return Err(StoreError::corrupt("dangling Java type parameter link"));
        }
    }
    let callable_returns = list(callable_returns, "Java callable returns", |entry| {
        let [callable, ty] = tuple::<2>(entry, "Java callable return")?;
        Ok(JavaCallableReturnFact {
            callable: declaration_ref(callable, "Java callable return declaration")?,
            ty: optional(ty, |id| type_ref(id, count, "Java callable return type"))?,
        })
    })?;
    ascending(
        "callable return",
        callable_returns.iter().map(|fact| fact.callable),
    )?;
    let local_types = list(local_types, "Java local types", |entry| {
        let [declaration, scope] = tuple::<2>(entry, "Java local type")?;
        Ok(JavaLocalTypeFact {
            declaration: declaration_ref(declaration, "Java local type declaration")?,
            lexical_scope: occurrence_ref(scope, "Java local type scope")?,
        })
    })?;
    ascending(
        "local type",
        local_types.iter().map(|fact| fact.declaration),
    )?;
    let anonymous_returns = list(anonymous_returns, "Java anonymous returns", |entry| {
        let [callable, status, entries] = tuple::<3>(entry, "Java anonymous return")?;
        let status = match tag(status, "Java anonymous return status")? {
            0 => JavaAnonymousReturnStatus::AllAnonymous,
            1 => JavaAnonymousReturnStatus::Unknown,
            other => {
                return Err(StoreError::corrupt(format!(
                    "invalid Java anonymous return status {other}"
                )));
            }
        };
        let returns = list(entries, "Java anonymous return entries", |entry| {
            let [return_occurrence, object_creation, declared_type] =
                tuple::<3>(entry, "Java anonymous return entry")?;
            Ok(JavaAnonymousReturnEntry {
                return_occurrence: occurrence_ref(return_occurrence, "Java anonymous return")?,
                object_creation_occurrence: occurrence_ref(
                    object_creation,
                    "Java anonymous object creation",
                )?,
                declared_type: type_ref(declared_type, count, "Java anonymous declared type")?,
            })
        })?;
        if (status == JavaAnonymousReturnStatus::AllAnonymous) == returns.is_empty() {
            return Err(StoreError::corrupt(format!(
                "Java anonymous return status {status:?} disagrees with its {} entries",
                returns.len()
            )));
        }
        Ok(JavaAnonymousReturnFact {
            callable: declaration_ref(callable, "Java anonymous return callable")?,
            status,
            returns,
        })
    })?;
    ascending(
        "anonymous return",
        anonymous_returns.iter().map(|fact| fact.callable),
    )?;
    let declaration_owners = list(declaration_owners, "Java declaration owners", |entry| {
        let [declaration, owner] = tuple::<2>(entry, "Java declaration owner")?;
        let declaration = declaration_ref(declaration, "Java owned declaration")?;
        let owner = declaration_ref(owner, "Java declaration owner")?;
        if owner >= declaration {
            return Err(StoreError::corrupt(format!(
                "Java owner {} does not precede declaration {}",
                owner.get(),
                declaration.get()
            )));
        }
        Ok((declaration, owner))
    })?;
    ascending(
        "owner",
        declaration_owners
            .iter()
            .map(|(declaration, _)| *declaration),
    )?;
    Ok(JavaSourceFacts {
        types,
        type_parameters,
        callable_returns,
        local_types,
        anonymous_returns,
        declaration_owners,
    })
}

impl JavaSourceStorage for AnalyzerStore {
    fn java_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredJavaSourceFacts>> {
        if !keep_going() {
            return Ok(None);
        }
        self.read_source_transaction("java", generation, |tx| {
            let format = structural_format_identity(adapter.language());
            let header = tx
                .query_row(
                    JAVA_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        generation.get(),
                        JAVA_SOURCE_FACTS_VERSION,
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
                StoreError::missing_required_source_facts(format!(
                    "canonical Java source facts unavailable for {file:?} ({oid})"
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
            if !keep_going() {
                return Ok(None);
            }
            let facts = decode_arena(&load_arena(tx, JAVA_ARENA_SQL, blob_id, "Java source")?)?;
            if !facts.valid_links(&source)
                || super::java_publication::cost(&facts) != (expected_rows, expected_bytes)
            {
                return Err(StoreError::corrupt(format!(
                    "invalid or incomplete Java source publication: {facts:?}"
                )));
            }
            let Some(units) = read_source_unit_map(
                tx,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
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
                    return Err(StoreError::new("Java unit bridge has no declaration"));
                }
                declaration_units
                    .entry(declaration)
                    .or_default()
                    .push(unit.clone());
                bridge_count += 1;
            });
            if bridge_count != expected_bridges {
                return Err(StoreError::new(format!(
                    "incomplete Java declaration bridges: {declaration_units:?}"
                )));
            }
            if !keep_going() {
                return Ok(None);
            }
            Ok(Some(StoredJavaSourceFacts {
                source,
                facts,
                declaration_units,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::java_publication::{cost, encode_arena};
    use super::*;
    use crate::analyzer::store::source_facts::arena_json::json;
    use brokk_bifrost_core::analyzer::Range;
    use brokk_bifrost_core::analyzer::source_facts::{
        SourceDeclaration, SourceFactRows, SourceOccurrence, SourceOccurrenceProvenance,
    };

    fn named(path: &[&str], scope: &[&str], absolute: bool) -> StructuredTypeName {
        StructuredTypeName::new(
            path.iter().map(|part| part.to_string()).collect(),
            scope.iter().map(|part| part.to_string()).collect(),
            absolute,
        )
        .unwrap()
    }

    /// Every type shape, a bounded type parameter, both anonymous-return
    /// statuses, a local type and sparse owners, with source rows that satisfy
    /// `valid_links`.
    fn sample() -> (JavaSourceFacts, SourceFactRows) {
        let id = SourceOccurrenceId::new;
        let declaration = SourceDeclarationId::new;
        let ty = JavaSourceTypeId::new;
        let spans = [
            (0, 200),
            (6, 11),
            (12, 40),
            (12, 13),
            (20, 40),
            (50, 90),
            (52, 60),
            (52, 56),
            (58, 59),
            (52, 70),
            (15, 40),
            (53, 54),
            (80, 88),
            (82, 86),
            (78, 89),
            (75, 90),
            (100, 120),
            (52, 66),
        ];
        let rows = SourceFactRows::new(
            spans
                .iter()
                .map(|&(start_byte, end_byte)| SourceOccurrence {
                    range: Range {
                        start_byte,
                        end_byte,
                        start_line: 1,
                        end_line: 1,
                    },
                    provenance: SourceOccurrenceProvenance::PrimaryNode,
                })
                .collect(),
            [(0, Some(1)), (2, Some(3)), (5, None), (16, None)]
                .into_iter()
                .map(|(occurrence, name)| SourceDeclaration {
                    occurrence: id(occurrence),
                    name: name.map(id),
                })
                .collect(),
        );
        let types = vec![
            (
                4,
                JavaTypeSyntaxShape::Named {
                    name: named(&["Number"], &[], false),
                    qualifier: None,
                    parameter: None,
                },
            ),
            (
                7,
                JavaTypeSyntaxShape::Named {
                    name: named(&["List"], &[], false),
                    qualifier: None,
                    parameter: None,
                },
            ),
            (
                8,
                JavaTypeSyntaxShape::Named {
                    name: named(&["T"], &[], false),
                    qualifier: None,
                    parameter: Some(declaration(1)),
                },
            ),
            (
                6,
                JavaTypeSyntaxShape::Generic {
                    base: ty(1),
                    arguments: vec![ty(2)],
                },
            ),
            (
                17,
                JavaTypeSyntaxShape::Named {
                    name: named(&["List", "Entry"], &[], false),
                    qualifier: Some(ty(3)),
                    parameter: None,
                },
            ),
            (
                9,
                JavaTypeSyntaxShape::Array {
                    element: ty(4),
                    dimensions: 2,
                },
            ),
            (10, JavaTypeSyntaxShape::Annotated(ty(0))),
            (11, JavaTypeSyntaxShape::NonNominal),
            (12, JavaTypeSyntaxShape::Unknown),
            (
                13,
                JavaTypeSyntaxShape::Named {
                    name: named(&["java", "lang", "Runnable"], &["Types"], true),
                    qualifier: None,
                    parameter: None,
                },
            ),
        ]
        .into_iter()
        .map(|(occurrence, shape)| JavaTypeSyntaxFact {
            occurrence: id(occurrence),
            shape,
        })
        .collect();
        let facts = JavaSourceFacts {
            types,
            type_parameters: vec![JavaTypeParameterFact {
                owner: declaration(0),
                ordinal: 0,
                declaration: declaration(1),
                name: "T".into(),
                bounds: vec![ty(0), ty(6)],
            }],
            callable_returns: vec![
                JavaCallableReturnFact {
                    callable: declaration(2),
                    ty: Some(ty(5)),
                },
                JavaCallableReturnFact {
                    callable: declaration(3),
                    ty: None,
                },
            ],
            local_types: vec![JavaLocalTypeFact {
                declaration: declaration(2),
                lexical_scope: id(0),
            }],
            anonymous_returns: vec![
                JavaAnonymousReturnFact {
                    callable: declaration(2),
                    status: JavaAnonymousReturnStatus::AllAnonymous,
                    returns: vec![JavaAnonymousReturnEntry {
                        return_occurrence: id(15),
                        object_creation_occurrence: id(14),
                        declared_type: ty(9),
                    }],
                },
                JavaAnonymousReturnFact {
                    callable: declaration(3),
                    status: JavaAnonymousReturnStatus::Unknown,
                    returns: Vec::new(),
                },
            ],
            declaration_owners: vec![
                (declaration(1), declaration(0)),
                (declaration(2), declaration(0)),
                (declaration(3), declaration(0)),
            ],
        };
        assert!(facts.valid_links(&rows));
        (facts, rows)
    }

    #[test]
    fn arena_round_trips_every_shape_and_accounting_matches_the_cost_view_model() {
        let (facts, rows) = sample();
        let payload = encode_arena(&facts);
        let decoded = decode_arena(&payload).unwrap();
        assert_eq!(decoded, facts);
        assert!(decoded.valid_links(&rows));
        // The same payload is priced by the SQL view `source_java_declaration_costs`
        // (checked against SQLite in the engine tests): 33 logical rows and the
        // UTF-8 length of every text value.
        assert_eq!(cost(&decoded), (33, 42));
        assert_eq!(
            decode_arena(&encode_arena(&JavaSourceFacts::default())).unwrap(),
            JavaSourceFacts::default()
        );
    }

    #[test]
    fn links_outside_the_published_source_rows_are_rejected() {
        let (facts, rows) = sample();
        let dangling = |edit: &dyn Fn(&mut JavaSourceFacts)| {
            let mut facts = facts.clone();
            edit(&mut facts);
            match decode_arena(&encode_arena(&facts)) {
                Ok(decoded) => assert!(!decoded.valid_links(&rows), "{decoded:?} was accepted"),
                Err(error) => assert!(error.is_corrupt()),
            }
        };
        let declaration = SourceDeclarationId::new(99);
        let occurrence = SourceOccurrenceId::new(99);
        dangling(&|facts| facts.callable_returns[0].callable = declaration);
        dangling(&|facts| facts.type_parameters[0].owner = declaration);
        dangling(&|facts| facts.local_types[0].lexical_scope = occurrence);
        dangling(&|facts| facts.anonymous_returns[0].callable = declaration);
        dangling(&|facts| {
            facts.declaration_owners[0] = (declaration, SourceDeclarationId::new(50))
        });
        dangling(&|facts| facts.types[0].occurrence = occurrence);
        dangling(&|facts| {
            facts.types[2].shape = JavaTypeSyntaxShape::Named {
                name: named(&["T"], &[], false),
                qualifier: None,
                parameter: Some(declaration),
            }
        });
        // A contained earlier name cannot stand in for its generic application.
        dangling(&|facts| {
            facts.types[4].shape = JavaTypeSyntaxShape::Named {
                name: named(&["List", "Entry"], &[], false),
                qualifier: Some(JavaSourceTypeId::new(1)),
                parameter: None,
            }
        });
        // A type parameter whose spelling differs from its use.
        dangling(&|facts| facts.type_parameters[0].name = "U".into());
        // Duplicate type occurrence.
        dangling(&|facts| facts.types[1].occurrence = facts.types[0].occurrence);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: arena consolidation lost SQL uniqueness and foreign keys"
    )]
    fn stored_java_arena_rejects_duplicate_and_dangling_keys() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE arenas(payload BLOB NOT NULL)")
            .unwrap();
        let (facts, _) = sample();
        let good = encode_arena(&facts).to_string();
        for patch in [
            "jsonb_set(jsonb(?1), '$[0][1][0]', json_extract(?1, '$[0][0][0]'))",
            "jsonb_set(jsonb(?1), '$[0][2][2]', 999999)",
        ] {
            conn.execute("DELETE FROM arenas", []).unwrap();
            conn.execute(&format!("INSERT INTO arenas VALUES({patch})"), [&good])
                .unwrap();
            let text: String = conn
                .query_row("SELECT json(payload) FROM arenas", [], |row| row.get(0))
                .unwrap();
            let payload: Value = serde_json::from_str(&text).unwrap();
            assert!(decode_arena(&payload).unwrap_err().is_corrupt());
        }
    }

    #[test]
    fn corrupt_arena_is_an_error_not_a_panic() {
        let (facts, _) = sample();
        let good = encode_arena(&facts);
        assert!(decode_arena(&good).is_ok());
        let edit = |path: &[usize], replacement: Value| {
            let mut payload = good.clone();
            let mut slot = &mut payload;
            for &step in path {
                slot = &mut slot[step];
            }
            *slot = replacement;
            payload
        };
        for corrupt in [
            // Not a six-element array, or a wrong container type.
            json!([]),
            json!({"types": []}),
            json!([[], [], [], [], []]),
            edit(&[0], json!({})),
            edit(&[1], json!(7)),
            // Types: unknown kind, wrong tuple length for the kind, non-numeric
            // ids, forward and self references, zero dimensions, bad names.
            edit(&[0, 0, 1], json!(6)),
            edit(&[0, 0, 1], json!("0")),
            edit(&[0, 0], json!([4])),
            edit(&[0, 0], json!([4, 0, null, false, ["Number"]])),
            edit(&[0, 7], json!([11, 4, 0])),
            edit(&[0, 0, 0], json!(-1)),
            edit(&[0, 0, 0], json!("4")),
            edit(&[0, 0, 3], json!(0)),
            edit(&[0, 0, 4], json!([])),
            edit(&[0, 0, 4], json!([""])),
            edit(&[0, 0, 4], json!([5])),
            edit(&[0, 0, 5], json!({})),
            edit(&[0, 2, 2], json!(-1)),
            edit(&[0, 3, 2], json!(3)),
            edit(&[0, 3, 2], json!(9)),
            edit(&[0, 3, 3], json!([3])),
            edit(&[0, 3, 3], json!([1.5])),
            edit(&[0, 4], json!([17, 0, null, false, ["List", "Entry"], []])),
            edit(&[0, 4, 6], json!("3")),
            edit(&[0, 4, 6], json!(4)),
            edit(&[0, 4, 6], json!(5)),
            edit(&[0, 5, 3], json!(0)),
            edit(&[0, 5, 2], json!(5)),
            edit(&[0, 6, 2], json!(6)),
            // Type parameters.
            edit(&[1, 0], json!([1, 0, 0, "T"])),
            edit(&[1, 0, 2], json!(-1)),
            edit(&[1, 0, 3], json!("")),
            edit(&[1, 0, 3], json!(1)),
            edit(&[1, 0, 4], json!([10])),
            edit(&[1], json!([[1, 0, 0, "T", []], [1, 0, 1, "U", []]])),
            edit(&[1], json!([[2, 0, 0, "T", []], [1, 0, 1, "U", []]])),
            // Callable returns.
            edit(&[2, 0, 1], json!(10)),
            edit(&[2], json!([[3, null], [2, 4]])),
            edit(&[2], json!([[2, null], [2, 4]])),
            edit(&[2, 0], json!([2])),
            // Local types.
            edit(&[3, 0], json!([2, 0, 0])),
            edit(&[3, 0, 1], json!(null)),
            edit(&[3], json!([[2, 0], [2, 0]])),
            // Anonymous returns: status, entries, ordering.
            edit(&[4, 0, 1], json!(2)),
            edit(&[4, 0, 2], json!([])),
            edit(&[4, 1, 2], json!([[1, 2, 0]])),
            edit(&[4, 0, 2, 0], json!([15, 14])),
            edit(&[4, 0, 2, 0, 2], json!(99)),
            edit(&[4], json!([[3, 1, []], [2, 1, []]])),
            // Declaration owners: owner must precede, keys must ascend.
            edit(&[5, 0], json!([1, 1])),
            edit(&[5, 0], json!([1, 5])),
            edit(&[5], json!([[2, 0], [1, 0]])),
            edit(&[5], json!([[2, 0], [2, 1]])),
            edit(&[5, 0, 1], json!("0")),
        ] {
            let error = decode_arena(&corrupt).unwrap_err();
            assert!(error.is_corrupt(), "{corrupt} gave {error:?}");
        }
    }
}
