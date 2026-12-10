//! Generation-checked Scala source facts and exact mounted declaration links.

use crate::analyzer::store::StoreLanguageAdapter;

use crate::analyzer::store::source_facts::SOURCE_DECLARATION_UNITS_SQL;

use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::source_facts::declaration_read::read_source_identity_rows;

use crate::analyzer::store::source_facts::strict_bool;

use crate::analyzer::store::AnalyzerStore;

use crate::analyzer::store::GenerationId;

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;

use crate::analyzer::store::read_source_unit_map;
use crate::analyzer::store::source_facts::arena_json::{self, Value};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::scala_facts::*;
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::source_storage::{ScalaSourceStorage, StoredScalaSourceFacts};
use git2::Oid;
use rusqlite::{OptionalExtension, params};

/// Reads one blob's Scala source arena by its primary key.
pub const SCALA_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_scala_arenas WHERE blob_id=?1";

pub const SCALA_SOURCE_HEADER_SQL: &str =
    "SELECT blob.id, marker.logical_rows, marker.payload_bytes,
            source.occurrence_count, source.declaration_count, source.declaration_unit_count
     FROM blobs AS blob
     JOIN source_scala_declaration_manifests AS marker ON marker.blob_id = blob.id
     JOIN source_fact_manifests AS source ON source.blob_id = blob.id
     JOIN blob_meta AS meta ON meta.blob_id = blob.id
     JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
     WHERE blob.blob_oid = ?1 AND blob.lang = 'scala' AND blob.parse_variant = x'' AND blob.generation = ?2
       AND marker.facts_version = ?3 AND source.facts_version = ?4 AND source.structural_format_identity IS ?5
       AND source.publication_state = 'complete' AND meta.is_complete = 1 AND ready.available = 1";

fn required<T>(value: Option<T>, label: &str) -> Result<T> {
    crate::analyzer::store::required_source_value(value, "Scala source syntax", label)
}

fn decode_kind(value: i64) -> Result<ScalaDeclarationKind> {
    match value {
        0 => Ok(ScalaDeclarationKind::Other),
        1 => Ok(ScalaDeclarationKind::Class),
        2 => Ok(ScalaDeclarationKind::Trait),
        3 => Ok(ScalaDeclarationKind::Object),
        4 => Ok(ScalaDeclarationKind::Enum),
        5 => Ok(ScalaDeclarationKind::EnumCase),
        6 => Ok(ScalaDeclarationKind::TypeAlias),
        value => Err(StoreError::corrupt(format!(
            "invalid Scala declaration kind {value}"
        ))),
    }
}

fn decode_visibility(value: i64) -> Result<ScalaDeclarationVisibility> {
    match value {
        0 => Ok(ScalaDeclarationVisibility::Public),
        1 => Ok(ScalaDeclarationVisibility::Protected),
        2 => Ok(ScalaDeclarationVisibility::NonApi),
        value => Err(StoreError::corrupt(format!(
            "invalid Scala declaration visibility {value}"
        ))),
    }
}

fn take_expression(
    expressions: &mut [Option<ScalaTypeExpressionPath>],
    id: ScalaTypeExpressionId,
    label: &str,
) -> Result<ScalaTypeExpressionPath> {
    expressions
        .get_mut(id.index())
        .and_then(Option::take)
        .ok_or_else(|| {
            StoreError::corrupt(format!("Scala {label} expression is missing or reused"))
        })
}

#[derive(Clone)]
struct CallableRow {
    role: ScalaCallableRole,
    result: ScalaDeclaredResult,
    defaults_present: bool,
    function_arities_present: bool,
    type_paths_present: bool,
    type_expressions_present: bool,
    function_paths_present: bool,
    extension_path_present: bool,
    return_path_present: bool,
    return_type_is_singleton: bool,
    return_expression: Option<ScalaTypeExpressionId>,
}

#[derive(Clone, Copy)]
struct ListRow {
    kind: ScalaParameterListKind,
    arity: brokk_bifrost_core::analyzer::model::CallableArity,
}

#[derive(Clone)]
struct ParameterRow {
    defaulted: bool,
    function_arity: Option<usize>,
    type_path_present: bool,
    type_expression: Option<ScalaTypeExpressionId>,
    function_path_present: bool,
}

impl ScalaSourceStorage for AnalyzerStore {
    fn scala_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredScalaSourceFacts>> {
        if !keep_going() {
            return Ok(None);
        }
        self.read_source_transaction("scala", generation, |tx| {
            let format = structural_format_identity(adapter.language());
            let header = tx
                .query_row(
                    SCALA_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        generation.get(),
                        SCALA_SOURCE_FACTS_VERSION,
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
            ) = match header {
                Some(header) => header,
                None => {
                    let key = super::super::BlobKey::unvaried(oid, "scala");
                    super::require_expected_source_format_if_complete(tx, &key, generation, format)?;
                    return Err(StoreError::corrupt(format!(
                        "canonical Scala source facts unavailable for {file:?} ({oid})"
                    )));
                }
            };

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

            let payload = arena_json::load_arena(tx, SCALA_ARENA_SQL, blob_id, "Scala")?;
            let arena = validate_arena(&payload)?;
            macro_rules! read_arena_rows {
                ($index:expr, $columns:expr, $row:ident, $body:block) => {
                    for values in &arena[$index] {
                        if !keep_going() { return Ok(None); }
                        let $row = ArenaRow { values, columns: &$columns };
                        $body
                    }
                };
            }
            let mut prefixes: HashMap<u32, Vec<String>> = HashMap::default();
            read_rows!(
                "SELECT declaration_id,ordinal,prefix FROM source_scala_declaration_lexical_prefixes
                 WHERE blob_id=?1 ORDER BY declaration_id,ordinal",
                row,
                {
                    let list = prefixes.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala lexical prefix"));
                    }
                    list.push(row.get(2)?);
                }
            );
            let mut scopes: HashMap<u32, Vec<SourceOccurrenceId>> = HashMap::default();
            read_rows!(
                "SELECT declaration_id,ordinal,occurrence_id FROM source_scala_declaration_lexical_scopes
                 WHERE blob_id=?1 ORDER BY declaration_id,ordinal",
                row,
                {
                    let list = scopes.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala lexical scope"));
                    }
                    list.push(SourceOccurrenceId::new(row.get(2)?));
                }
            );

            let mut declaration_paths: HashMap<(u32, i64), Vec<String>> = HashMap::default();
            read_arena_rows!(8, [0, 1, 2, 3], row, {
                    let kind: i64 = row.get(1)?;
                    if !matches!(kind, 0 | 1) {
                        return Err(StoreError::corrupt("invalid Scala declaration path kind"));
                    }
                    let list = declaration_paths.entry((row.get(0)?, kind)).or_default();
                    if row.get::<_, usize>(2)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala declaration path"));
                    }
                    list.push(row.get(3)?);
                }
            );

            let mut expression_segments: HashMap<u32, Vec<String>> = HashMap::default();
            read_arena_rows!(13, [0, 1, 2], row, {
                    let list = expression_segments.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala expression segment"));
                    }
                    list.push(row.get(2)?);
                }
            );
            let mut expression_arguments: HashMap<u32, Vec<u32>> = HashMap::default();
            read_arena_rows!(12, [0, 1, 2], row, {
                    let list = expression_arguments.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala expression argument"));
                    }
                    list.push(row.get(2)?);
                }
            );
            let expression_count = arena[14].len();
            let mut expressions: Vec<Option<ScalaTypeExpressionPath>> =
                Vec::with_capacity(expression_count);
            for id in 0..expression_count {
                let id = u32::try_from(id).map_err(|_| StoreError::corrupt("Scala expression ID overflow"))?;
                let segments = required(expression_segments.remove(&id), "expression segments")?;
                let argument_ids = expression_arguments.remove(&id).unwrap_or_default();
                let mut arguments = Vec::with_capacity(argument_ids.len());
                for child in argument_ids {
                    let child = ScalaTypeExpressionId::new(child);
                    arguments.push(take_expression(&mut expressions, child, "type argument")?);
                }
                expressions.push(Some(ScalaTypeExpressionPath {
                    segments,
                    arguments,
                }));
            }
            if !expression_segments.is_empty() || !expression_arguments.is_empty() {
                return Err(StoreError::corrupt("orphan Scala expression details"));
            }

            let mut generic_parameters: HashMap<u32, Vec<String>> = HashMap::default();
            read_arena_rows!(10, [0, 1, 2], row, {
                    let list = generic_parameters.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala generic parameter"));
                    }
                    list.push(row.get(2)?);
                }
            );
            let mut generic_supertypes: HashMap<u32, Vec<ScalaTypeExpressionId>> = HashMap::default();
            read_arena_rows!(11, [0, 1, 2], row, {
                    let list = generic_supertypes.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala generic supertype"));
                    }
                    list.push(ScalaTypeExpressionId::new(row.get(2)?));
                }
            );
            let mut generic_owners = std::collections::HashSet::new();
            read_arena_rows!(9, [0], row, {
                    if !generic_owners.insert(row.get::<_, u32>(0)?) {
                        return Err(StoreError::corrupt("duplicate Scala generic owner"));
                    }
                }
            );

            let mut callable_rows: HashMap<u32, CallableRow> = HashMap::default();
            read_arena_rows!(7, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], row, {
                    let role = match row.get::<_, i64>(1)? {
                        0 => ScalaCallableRole::Ordinary,
                        1 => ScalaCallableRole::PrimaryConstructor,
                        2 => ScalaCallableRole::SecondaryConstructor,
                        value => {
                            return Err(StoreError::corrupt(format!(
                                "invalid Scala callable role {value}"
                            )));
                        }
                    };
                    callable_rows.insert(
                        row.get(0)?,
                        CallableRow {
                            role,
                            result: ScalaDeclaredResult::new(
                                row.get::<_, usize>(2)?,
                                strict_bool(row.get(3)?, "Scala result openness")?,
                            ),
                            defaults_present: strict_bool(row.get(4)?, "Scala defaults presence")?,
                            function_arities_present: strict_bool(
                                row.get(5)?,
                                "Scala function arities presence",
                            )?,
                            type_paths_present: strict_bool(
                                row.get(6)?,
                                "Scala parameter paths presence",
                            )?,
                            type_expressions_present: strict_bool(
                                row.get(7)?,
                                "Scala parameter expressions presence",
                            )?,
                            function_paths_present: strict_bool(
                                row.get(8)?,
                                "Scala function paths presence",
                            )?,
                            extension_path_present: strict_bool(
                                row.get(9)?,
                                "Scala extension path presence",
                            )?,
                            return_path_present: strict_bool(
                                row.get(10)?,
                                "Scala return path presence",
                            )?,
                            return_type_is_singleton: strict_bool(
                                row.get(11)?,
                                "Scala singleton return type",
                            )?,
                            return_expression: row
                                .get::<_, Option<u32>>(12)?
                                .map(ScalaTypeExpressionId::new),
                        },
                    );
                }
            );
            let mut callable_lists: HashMap<u32, Vec<ListRow>> = HashMap::default();
            read_arena_rows!(3, [0, 1, 2, 3, 4, 5], row, {
                    let list = callable_lists.entry(row.get(0)?).or_default();
                    if row.get::<_, usize>(1)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala callable list"));
                    }
                    let kind = match row.get::<_, i64>(2)? {
                        0 => ScalaParameterListKind::Explicit,
                        1 => ScalaParameterListKind::Contextual,
                        value => {
                            return Err(StoreError::corrupt(format!(
                                "invalid Scala parameter list kind {value}"
                            )));
                        }
                    };
                    let required: usize = row.get(3)?;
                    let total: usize = row.get(4)?;
                    if required > total {
                        return Err(StoreError::corrupt(
                            "Scala callable required arity exceeds total",
                        ));
                    }
                    list.push(ListRow {
                        kind,
                        arity: brokk_bifrost_core::analyzer::model::CallableArity::new(
                            required,
                            total,
                            strict_bool(row.get(5)?, "Scala repeated arity")?,
                        ),
                    });
                }
            );
            let mut parameters: HashMap<(u32, u32, u32), ParameterRow> = HashMap::default();
            read_arena_rows!(5, [0, 1, 2, 3, 4, 5, 6, 7], row, {
                    let key = (row.get(0)?, row.get(1)?, row.get(2)?);
                    if parameters
                        .insert(
                            key,
                            ParameterRow {
                                defaulted: strict_bool(row.get(3)?, "Scala parameter default")?,
                                function_arity: row.get(4)?,
                                type_path_present: strict_bool(
                                    row.get(5)?,
                                    "Scala parameter path presence",
                                )?,
                                type_expression: row
                                    .get::<_, Option<u32>>(6)?
                                    .map(ScalaTypeExpressionId::new),
                                function_path_present: strict_bool(
                                    row.get(7)?,
                                    "Scala function path presence",
                                )?,
                            },
                        )
                        .is_some()
                    {
                        return Err(StoreError::corrupt("duplicate Scala callable parameter"));
                    }
                }
            );
            let mut parameter_paths: HashMap<(u32, u32, u32), Vec<String>> = HashMap::default();
            read_arena_rows!(4, [0, 1, 2, 3, 4], row, {
                    let key = (row.get(0)?, row.get(1)?, row.get(2)?);
                    let list = parameter_paths.entry(key).or_default();
                    if row.get::<_, usize>(3)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala parameter type path"));
                    }
                    list.push(row.get(4)?);
                }
            );
            let mut callable_paths: HashMap<(u32, i64), Vec<String>> = HashMap::default();
            read_arena_rows!(6, [0, 1, 2, 3], row, {
                    let kind: i64 = row.get(1)?;
                    if !matches!(kind, 0 | 1) {
                        return Err(StoreError::corrupt("invalid Scala callable path kind"));
                    }
                    let list = callable_paths.entry((row.get(0)?, kind)).or_default();
                    if row.get::<_, usize>(2)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala callable path"));
                    }
                    list.push(row.get(3)?);
                }
            );
            let mut function_path_presence = std::collections::HashSet::new();
            read_arena_rows!(2, [0, 1, 2], row,
                {
                    function_path_presence.insert((row.get(0)?, row.get(1)?, row.get(2)?));
                }
            );
            let mut function_cells: HashMap<(u32, u32, u32), Vec<bool>> = HashMap::default();
            read_arena_rows!(0, [0, 1, 2, 3, 4], row, {
                    let key = (row.get(0)?, row.get(1)?, row.get(2)?);
                    let list = function_cells.entry(key).or_default();
                    if row.get::<_, usize>(3)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala function path cell"));
                    }
                    list.push(strict_bool(row.get(4)?, "Scala function path cell")?);
                }
            );
            let mut function_cell_paths: HashMap<(u32, u32, u32, u32), Vec<String>> =
                HashMap::default();
            read_arena_rows!(1, [0, 1, 2, 3, 4, 5], row, {
                    let key = (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?);
                    let list = function_cell_paths.entry(key).or_default();
                    if row.get::<_, usize>(4)? != list.len() {
                        return Err(StoreError::corrupt("non-dense Scala function path segment"));
                    }
                    list.push(row.get(5)?);
                }
            );

            let mut boundaries = HashMap::default();
            read_rows!(
                "SELECT declaration_id,boundary_kind,package_region,template_declaration_id FROM source_declaration_access_boundaries WHERE blob_id=?1 ORDER BY declaration_id",
                row,
                {
                    let declaration: u32 = row.get(0)?;
                    let boundary = decode_access_boundary(
                        declaration,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                    )?;
                    assert!(boundaries.insert(declaration, boundary).is_none());
                }
            );
            let mut facts = ScalaSourceFacts::default();
            read_rows!(
                "SELECT declaration_id,kind,visibility,callable_present,
                        field_type_path_present,type_alias_path_present,stable_owner,
                        is_enum,is_term_field,is_case_class,is_full_enum_case,
                        is_abstract_callable,is_explicitly_abstract,is_sealed,is_final,
                        generic_owner_present
                 FROM source_scala_declarations WHERE blob_id=?1 ORDER BY declaration_id",
                row,
                {
                    let declaration = SourceDeclarationId::new(row.get(0)?);
                    let declaration_key = declaration.get();
                    let kind = decode_kind(row.get(1)?)?;
                    let visibility = decode_visibility(row.get(2)?)?;
                    let generic_owner_present = strict_bool(row.get(15)?, "Scala generic owner")?;
                    let generic_owner = if generic_owner_present {
                        if !generic_owners.remove(&declaration_key) {
                            return Err(StoreError::corrupt("Scala generic owner row is missing"));
                        }
                        Some(ScalaGenericOwnerSourceFacts {
                            type_parameters: generic_parameters
                                .remove(&declaration_key)
                                .unwrap_or_default(),
                            supertypes: generic_supertypes
                                .remove(&declaration_key)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|id| take_expression(&mut expressions, id, "generic supertype"))
                                .collect::<Result<Vec<_>>>()?,
                        })
                    } else {
                        if generic_parameters.contains_key(&declaration_key)
                            || generic_supertypes.contains_key(&declaration_key)
                        {
                            return Err(StoreError::corrupt("orphan Scala generic owner details"));
                        }
                        None
                    };
                    let callable_present = strict_bool(row.get(3)?, "Scala callable presence")?;
                    let callable = if callable_present {
                        let callable_row =
                            required(callable_rows.remove(&declaration_key), "callable")?;
                        let list_rows = callable_lists.remove(&declaration_key).unwrap_or_default();
                        let mut shape = Vec::with_capacity(list_rows.len());
                        let mut defaults = Vec::with_capacity(list_rows.len());
                        let mut function_arities = Vec::with_capacity(list_rows.len());
                        let mut type_paths = Vec::with_capacity(list_rows.len());
                        let mut type_expressions = Vec::with_capacity(list_rows.len());
                        let mut function_paths = Vec::with_capacity(list_rows.len());
                        for (list_ordinal, list) in list_rows.iter().enumerate() {
                            shape.push(ScalaCallableParameterList {
                                arity: list.arity,
                                kind: list.kind,
                            });
                            let mut list_defaults = Vec::with_capacity(list.arity.total());
                            let mut list_arities = Vec::with_capacity(list.arity.total());
                            let mut list_paths = Vec::with_capacity(list.arity.total());
                            let mut list_expressions = Vec::with_capacity(list.arity.total());
                            let mut list_function_paths = Vec::with_capacity(list.arity.total());
                            for parameter_ordinal in 0..list.arity.total() {
                                let key = (
                                    declaration_key,
                                    list_ordinal as u32,
                                    parameter_ordinal as u32,
                                );
                                let parameter =
                                    required(parameters.remove(&key), "callable parameter")?;
                                list_defaults.push(parameter.defaulted);
                                list_arities.push(parameter.function_arity);
                                let path = parameter_paths.remove(&key);
                                if parameter.type_path_present != path.is_some() {
                                    return Err(StoreError::corrupt(
                                        "Scala parameter path presence mismatch",
                                    ));
                                }
                                list_paths.push(path);
                                let expression = parameter
                                    .type_expression
                                    .map(|id| take_expression(&mut expressions, id, "parameter"))
                                    .transpose()?;
                                list_expressions.push(expression);
                                let function_key_present = function_path_presence.remove(&key);
                                if parameter.function_path_present != function_key_present {
                                    return Err(StoreError::corrupt(
                                        "Scala function path presence mismatch",
                                    ));
                                }
                                let function = if function_key_present {
                                    let cells = function_cells.remove(&key).unwrap_or_default();
                                    let mut paths = Vec::with_capacity(cells.len());
                                    for (function_ordinal, present) in cells.into_iter().enumerate() {
                                        let cell_key = (
                                            declaration_key,
                                            list_ordinal as u32,
                                            parameter_ordinal as u32,
                                            function_ordinal as u32,
                                        );
                                        let path = function_cell_paths.remove(&cell_key);
                                        if present != path.is_some() {
                                            return Err(StoreError::corrupt(
                                                "Scala function cell presence mismatch",
                                            ));
                                        }
                                        paths.push(path);
                                    }
                                    Some(paths)
                                } else {
                                    None
                                };
                                list_function_paths.push(function);
                            }
                            defaults.push(list_defaults);
                            function_arities.push(list_arities);
                            type_paths.push(list_paths);
                            type_expressions.push(list_expressions);
                            function_paths.push(list_function_paths);
                        }
                        if callable_row.defaults_present == defaults.is_empty() {
                            return Err(StoreError::corrupt("Scala callable defaults presence mismatch"));
                        }
                        let extension_path = callable_paths.remove(&(declaration_key, 0));
                        let return_path = callable_paths.remove(&(declaration_key, 1));
                        if callable_row.extension_path_present != extension_path.is_some()
                            || callable_row.return_path_present != return_path.is_some()
                        {
                            return Err(StoreError::corrupt("Scala callable path presence mismatch"));
                        }
                        let return_expression = callable_row
                            .return_expression
                            .map(|id| take_expression(&mut expressions, id, "return"))
                            .transpose()?;
                        if (!callable_row.function_arities_present && function_arities.iter().flatten().any(Option::is_some))
                            || (!callable_row.type_paths_present && type_paths.iter().flatten().any(Option::is_some))
                            || (!callable_row.type_expressions_present && type_expressions.iter().flatten().any(Option::is_some))
                            || (!callable_row.function_paths_present && function_paths.iter().flatten().any(Option::is_some)) {
                            return Err(StoreError::corrupt("Scala absent matrix has values"));
                        }
                        Some(ScalaCallableSourceAlternative {
                            role: callable_row.role,
                            shape,
                            result: callable_row.result,
                            parameter_defaults: defaults,
                            parameter_function_arities: if callable_row.function_arities_present {
                                function_arities
                            } else {
                                Vec::new()
                            },
                            parameter_type_paths: if callable_row.type_paths_present {
                                type_paths
                            } else {
                                Vec::new()
                            },
                            parameter_type_expressions: if callable_row.type_expressions_present {
                                type_expressions
                            } else {
                                Vec::new()
                            },
                            parameter_function_type_paths: if callable_row.function_paths_present {
                                function_paths
                            } else {
                                Vec::new()
                            },
                            extension_receiver_type_path: extension_path,
                            return_type_path: return_path,
                            return_type_is_singleton: callable_row.return_type_is_singleton,
                            return_type_expression: return_expression,
                        })
                    } else {
                        if callable_rows.contains_key(&declaration_key)
                            || callable_lists.contains_key(&declaration_key)
                        {
                            return Err(StoreError::corrupt("orphan Scala callable rows"));
                        }
                        None
                    };
                    let field_type_path = declaration_paths.remove(&(declaration_key, 0));
                    let type_alias_path = declaration_paths.remove(&(declaration_key, 1));
                    if strict_bool(row.get(4)?, "Scala field path presence")?
                        != field_type_path.is_some()
                        || strict_bool(row.get(5)?, "Scala alias path presence")?
                            != type_alias_path.is_some()
                    {
                        return Err(StoreError::corrupt("Scala declaration path presence mismatch"));
                    }
                    facts.declarations.push(ScalaDeclarationSourceFact {
                        declaration,
                        kind,
                        visibility,
                        access_boundary: boundaries.remove(&declaration_key),
                        callable,
                        field_type_path,
                        type_alias_path,
                        stable_owner: strict_bool(row.get(6)?, "Scala stable owner")?,
                        is_enum: strict_bool(row.get(7)?, "Scala enum")?,
                        is_term_field: strict_bool(row.get(8)?, "Scala term field")?,
                        is_case_class: strict_bool(row.get(9)?, "Scala case class")?,
                        is_full_enum_case: strict_bool(row.get(10)?, "Scala full enum case")?,
                        is_abstract_callable: strict_bool(row.get(11)?, "Scala abstract callable")?,
                        is_explicitly_abstract: strict_bool(
                            row.get(12)?,
                            "Scala explicitly abstract declaration",
                        )?,
                        is_sealed: strict_bool(row.get(13)?, "Scala sealed declaration")?,
                        is_final: strict_bool(row.get(14)?, "Scala final declaration")?,
                        generic_owner,
                        lexical_prefixes: prefixes.remove(&declaration_key).unwrap_or_default(),
                        lexical_scopes: scopes.remove(&declaration_key).unwrap_or_default(),
                    });
                }
            );
            if !boundaries.is_empty() { return Err(StoreError::corrupt(format!("orphan access boundaries: {boundaries:?}"))); }
            if !prefixes.is_empty()
                || !scopes.is_empty()
                || !declaration_paths.is_empty()
                || !generic_owners.is_empty()
                || !generic_parameters.is_empty()
                || !generic_supertypes.is_empty()
                || !callable_rows.is_empty()
                || !callable_lists.is_empty()
                || !parameters.is_empty()
                || !parameter_paths.is_empty()
                || !callable_paths.is_empty()
                || !function_path_presence.is_empty()
                || !function_cells.is_empty()
                || !function_cell_paths.is_empty()
            {
                return Err(StoreError::corrupt("orphan Scala source details"));
            }
            if expressions.iter().any(Option::is_some) {
                return Err(StoreError::corrupt("orphan or unowned Scala expressions"));
            }
            if !facts.valid_links(&source)
                || super::scala_publication::cost(&facts) != (expected_rows, expected_bytes)
            {
                return Err(StoreError::corrupt(format!(
                    "invalid or incomplete Scala source publication: {facts:?}"
                )));
            }
            let Some(units) = read_source_unit_map(
                tx,&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "scala"),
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
                    return Err(StoreError::corrupt("Scala unit bridge has no declaration"));
                }
                declaration_units
                    .entry(declaration)
                    .or_default()
                    .push(unit.clone());
                bridge_count += 1;
            });
            if bridge_count != expected_bridges {
                return Err(StoreError::corrupt(format!(
                    "incomplete Scala declaration bridges: {declaration_units:?}"
                )));
            }
            if !keep_going() {
                return Ok(None);
            }
            Ok(Some(StoredScalaSourceFacts {
                source,
                facts,
                declaration_units,
            }))
        })
    }
}

/// One `source_declaration_access_boundaries` row. The table's CHECK admits a
/// package boundary (kind 0) with a non-empty region and no template, and a
/// template boundary (kind 1) with a template and no region; any other shape is
/// a corrupt row.
fn decode_access_boundary(
    declaration: u32,
    kind: i64,
    package_region: Option<String>,
    template: Option<u32>,
) -> Result<
    brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary<SourceDeclarationId>,
> {
    use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
    match (kind, package_region, template) {
        (0, Some(region), None) if !region.is_empty() => {
            Ok(DeclarationAccessBoundary::Package(region))
        }
        (1, None, Some(template)) => Ok(DeclarationAccessBoundary::Template(
            SourceDeclarationId::new(template),
        )),
        (0 | 1, package_region, template) => Err(StoreError::corrupt(format!(
            "invalid access boundary kind {kind} for declaration {declaration}: package_region {package_region:?}, template_declaration_id {template:?}"
        ))),
        (kind, ..) => Err(StoreError::corrupt(format!(
            "invalid access boundary kind {kind}"
        ))),
    }
}

#[cfg(test)]
mod persisted_access_boundary_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: an access boundary row that breaks its compound CHECK was decoded instead of failing closed"
    )]
    fn corrupt_access_boundary_shapes_fail_closed_through_the_schema_row() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
        for (declaration, kind, region, template) in [
            // Valid rows, then each shape the compound CHECK forbids.
            (0, 0, Some("pkg"), None),
            (1, 1, None, Some(0)),
            (2, 0, None, None),
            (3, 0, Some(""), None),
            (4, 0, Some("pkg"), Some(0)),
            (5, 1, Some("pkg"), Some(0)),
            (6, 1, None, None),
            (7, 2, None, None),
        ] {
            conn.execute(
                "INSERT INTO source_declaration_access_boundaries(blob_id, declaration_id, boundary_kind, package_region, template_declaration_id) VALUES(1, ?1, ?2, ?3, ?4)",
                rusqlite::params![declaration, kind, region, template],
            )
            .unwrap();
        }
        conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
            .unwrap();
        let mut statement = conn
            .prepare("SELECT declaration_id,boundary_kind,package_region,template_declaration_id FROM source_declaration_access_boundaries WHERE blob_id=?1 ORDER BY declaration_id")
            .unwrap();
        let decoded = statement
            .query_map([1], |row| {
                Ok(decode_access_boundary(
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                ))
            })
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(decoded.len(), 8);
        assert!(decoded[0].is_ok() && decoded[1].is_ok());
        for (index, result) in decoded.iter().enumerate().skip(2) {
            let error = result.as_ref().unwrap_err();
            assert!(error.is_corrupt(), "declaration {index}: {error:?}");
        }
    }
}

#[derive(Default)]
struct ArenaKeys(Vec<Vec<i64>>);

impl ArenaKeys {
    fn insert(&mut self, key: Vec<i64>) -> bool {
        match self.0.binary_search(&key) {
            Ok(_) => false,
            Err(index) => {
                self.0.insert(index, key);
                true
            }
        }
    }

    fn contains(&self, key: &[i64]) -> bool {
        self.0
            .binary_search_by(|candidate| candidate.as_slice().cmp(key))
            .is_ok()
    }
}

struct ArenaRow<'a> {
    values: &'a [Value],
    columns: &'a [usize],
}
impl ArenaRow<'_> {
    fn get<I: TryInto<usize>, T: rusqlite::types::FromSql>(&self, index: I) -> Result<T> {
        use rusqlite::types::ValueRef;
        let index = index
            .try_into()
            .map_err(|_| StoreError::corrupt("invalid Scala column"))?;
        let value = self
            .columns
            .get(index)
            .and_then(|&i| self.values.get(i))
            .ok_or_else(|| StoreError::corrupt("missing Scala column"))?;
        let raw = match value {
            Value::Null => ValueRef::Null,
            Value::String(text) => ValueRef::Text(text.as_bytes()),
            Value::Number(number) => ValueRef::Integer(
                number
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala integer"))?,
            ),
            _ => return Err(StoreError::corrupt("invalid Scala scalar")),
        };
        T::column_result(raw)
            .map_err(|error| StoreError::corrupt(format!("invalid Scala column: {error}")))
    }
}

/// Validate every arena primary key and internal foreign key before reconstruction.
pub(crate) fn validate_arena(payload: &Value) -> Result<Vec<Vec<&[Value]>>> {
    let tables = arena_json::tuple::<15>(payload, "Scala arena")?;
    let mut arena = Vec::with_capacity(15);
    let mut keys: Vec<ArenaKeys> = Vec::with_capacity(15);
    {
        // Arena 0: declaration_id, list_ordinal, parameter_ordinal, function_ordinal, present.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[0], "Scala rows")? {
            let row = arena_json::tuple::<5>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala list_ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala parameter_ordinal"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala function_ordinal"));
            }
            if row[4].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala present"));
            }
            if !matches!(row[4].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala present tag"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[3]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| {
            vec![
                row[0].as_i64(),
                row[1].as_i64(),
                row[2].as_i64(),
                row[3].as_i64(),
            ]
        });
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 1: declaration_id, list_ordinal, parameter_ordinal, function_ordinal, ordinal, segment.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[1], "Scala rows")? {
            let row = arena_json::tuple::<6>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala list_ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala parameter_ordinal"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala function_ordinal"));
            }
            if row[4].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            arena_json::nonempty_text(&row[5], "Scala segment")?;
            if row[5].as_str().is_some_and(|text| text.starts_with('\0')) {
                return Err(StoreError::corrupt("empty Scala SQL text"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[3]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[4]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| {
            vec![
                row[0].as_i64(),
                row[1].as_i64(),
                row[2].as_i64(),
                row[3].as_i64(),
                row[4].as_i64(),
            ]
        });
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 2: declaration_id, list_ordinal, parameter_ordinal, present.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[2], "Scala rows")? {
            let row = arena_json::tuple::<4>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala list_ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala parameter_ordinal"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala present"));
            }
            if row[3].as_i64() != Some(1) {
                return Err(StoreError::corrupt("invalid Scala presence"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64(), row[2].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 3: declaration_id, ordinal, kind, required_arity, total_arity, repeated.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[3], "Scala rows")? {
            let row = arena_json::tuple::<6>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala kind"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala required_arity"));
            }
            if row[4].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala total_arity"));
            }
            if row[5].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala repeated"));
            }
            if !matches!(row[2].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala kind tag"));
            }
            if !matches!(row[5].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala repeated tag"));
            }
            if row[4].as_i64() < row[3].as_i64() {
                return Err(StoreError::corrupt("invalid Scala arity"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 4: declaration_id, list_ordinal, parameter_ordinal, ordinal, segment.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[4], "Scala rows")? {
            let row = arena_json::tuple::<5>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala list_ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala parameter_ordinal"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            arena_json::nonempty_text(&row[4], "Scala segment")?;
            if row[4].as_str().is_some_and(|text| text.starts_with('\0')) {
                return Err(StoreError::corrupt("empty Scala SQL text"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[3]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| {
            vec![
                row[0].as_i64(),
                row[1].as_i64(),
                row[2].as_i64(),
                row[3].as_i64(),
            ]
        });
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 5: declaration_id, list_ordinal, ordinal, defaulted, function_arity, type_path_present, type_expression_id, function_path_present.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[5], "Scala rows")? {
            let row = arena_json::tuple::<8>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala list_ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala defaulted"));
            }
            if !row[4].is_null() && (row[4].as_i64().is_none_or(|n| n < 0)) {
                return Err(StoreError::corrupt("invalid Scala function_arity"));
            }
            if row[5].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala type_path_present"));
            }
            if !row[6].is_null() && (row[6].as_i64().is_none_or(|n| n < 0)) {
                return Err(StoreError::corrupt("invalid Scala type_expression_id"));
            }
            if row[7].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala function_path_present"));
            }
            if !matches!(row[3].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala defaulted tag"));
            }
            if !matches!(row[5].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala type_path_present tag"));
            }
            if !matches!(row[7].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala function_path_present tag",
                ));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64(), row[2].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 6: declaration_id, path_kind, ordinal, segment.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[6], "Scala rows")? {
            let row = arena_json::tuple::<4>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala path_kind"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            arena_json::nonempty_text(&row[3], "Scala segment")?;
            if row[3].as_str().is_some_and(|text| text.starts_with('\0')) {
                return Err(StoreError::corrupt("empty Scala SQL text"));
            }
            if !matches!(row[1].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala path_kind tag"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64(), row[2].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 7: declaration_id, role, function_lists, result_open, parameter_defaults_present, parameter_function_arities_present, parameter_type_paths_present, parameter_type_expressions_present, parameter_function_type_paths_present, extension_path_present, return_path_present, return_type_is_singleton, return_expression_id.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[7], "Scala rows")? {
            let row = arena_json::tuple::<13>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala role"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala function_lists"));
            }
            if row[3].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala result_open"));
            }
            if row[4].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_defaults_present",
                ));
            }
            if row[5].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_function_arities_present",
                ));
            }
            if row[6].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_type_paths_present",
                ));
            }
            if row[7].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_type_expressions_present",
                ));
            }
            if row[8].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_function_type_paths_present",
                ));
            }
            if row[9].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala extension_path_present"));
            }
            if row[10].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala return_path_present"));
            }
            if row[11].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt(
                    "invalid Scala return_type_is_singleton",
                ));
            }
            if !row[12].is_null() && (row[12].as_i64().is_none_or(|n| n < 0)) {
                return Err(StoreError::corrupt("invalid Scala return_expression_id"));
            }
            if !matches!(row[1].as_i64(), Some(0..=2)) {
                return Err(StoreError::corrupt("invalid Scala role tag"));
            }
            if !matches!(row[3].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala result_open tag"));
            }
            if !matches!(row[4].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_defaults_present tag",
                ));
            }
            if !matches!(row[5].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_function_arities_present tag",
                ));
            }
            if !matches!(row[6].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_type_paths_present tag",
                ));
            }
            if !matches!(row[7].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_type_expressions_present tag",
                ));
            }
            if !matches!(row[8].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala parameter_function_type_paths_present tag",
                ));
            }
            if !matches!(row[9].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala extension_path_present tag",
                ));
            }
            if !matches!(row[10].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala return_path_present tag"));
            }
            if !matches!(row[11].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt(
                    "invalid Scala return_type_is_singleton tag",
                ));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 8: declaration_id, path_kind, ordinal, segment.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[8], "Scala rows")? {
            let row = arena_json::tuple::<4>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala path_kind"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            arena_json::nonempty_text(&row[3], "Scala segment")?;
            if row[3].as_str().is_some_and(|text| text.starts_with('\0')) {
                return Err(StoreError::corrupt("empty Scala SQL text"));
            }
            if !matches!(row[1].as_i64(), Some(0 | 1)) {
                return Err(StoreError::corrupt("invalid Scala path_kind tag"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[2]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64(), row[2].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 9: declaration_id.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[9], "Scala rows")? {
            let row = arena_json::tuple::<1>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 10: declaration_id, ordinal, name.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[10], "Scala rows")? {
            let row = arena_json::tuple::<3>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            arena_json::nonempty_text(&row[2], "Scala name")?;
            if row[2].as_str().is_some_and(|text| text.starts_with('\0')) {
                return Err(StoreError::corrupt("empty Scala SQL text"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 11: declaration_id, ordinal, expression_id.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[11], "Scala rows")? {
            let row = arena_json::tuple::<3>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala declaration_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala expression_id"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 12: expression_id, ordinal, child_id.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[12], "Scala rows")? {
            let row = arena_json::tuple::<3>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala expression_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            if row[2].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala child_id"));
            }
            if row[2].as_i64() >= row[0].as_i64() {
                return Err(StoreError::corrupt("Scala expression is not child-first"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 13: expression_id, ordinal, segment.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[13], "Scala rows")? {
            let row = arena_json::tuple::<3>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala expression_id"));
            }
            if row[1].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala ordinal"));
            }
            arena_json::nonempty_text(&row[2], "Scala segment")?;
            if row[2].as_str().is_some_and(|text| text.starts_with('\0')) {
                return Err(StoreError::corrupt("empty Scala SQL text"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
                row[1]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64(), row[1].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    {
        // Arena 14: expression_id.
        let mut rows = Vec::new();
        let mut seen = ArenaKeys::default();
        for value in arena_json::array(&tables[14], "Scala rows")? {
            let row = arena_json::tuple::<1>(value, "Scala row")?;
            if row[0].as_i64().is_none_or(|n| n < 0) {
                return Err(StoreError::corrupt("invalid Scala expression_id"));
            }
            if !seen.insert(vec![
                row[0]
                    .as_i64()
                    .ok_or_else(|| StoreError::corrupt("invalid Scala key"))?,
            ]) {
                return Err(StoreError::corrupt("duplicate Scala arena key"));
            }
            rows.push(row.as_slice());
        }
        rows.sort_by_key(|row| vec![row[0].as_i64()]);
        arena.push(rows);
        keys.push(seen);
    }
    for row in &arena[0] {
        if !keys[5].contains(&[
            row[0]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[1]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[2]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
        ]) {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[1] {
        if !keys[0].contains(&[
            row[0]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[1]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[2]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[3]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
        ]) {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[2] {
        if !keys[5].contains(&[
            row[0]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[1]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[2]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
        ]) {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[3] {
        if !keys[7].contains(&[row[0]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[4] {
        if !keys[5].contains(&[
            row[0]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[1]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[2]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
        ]) {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[5] {
        if !row[6].is_null()
            && !keys[14].contains(&[row[6]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[5] {
        if !keys[3].contains(&[
            row[0]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
            row[1]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?,
        ]) {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[6] {
        if !keys[7].contains(&[row[0]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[7] {
        if !row[12].is_null()
            && !keys[14].contains(&[row[12]
                .as_i64()
                .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[10] {
        if !keys[9].contains(&[row[0]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[11] {
        if !keys[14].contains(&[row[2]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[11] {
        if !keys[9].contains(&[row[0]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[12] {
        if !keys[14].contains(&[row[2]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[12] {
        if !keys[14].contains(&[row[0]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for row in &arena[13] {
        if !keys[14].contains(&[row[0]
            .as_i64()
            .ok_or_else(|| StoreError::corrupt("invalid Scala link"))?])
        {
            return Err(StoreError::corrupt("dangling Scala arena link"));
        }
    }
    for (id, row) in arena[14].iter().enumerate() {
        if row[0].as_u64() != Some(id as u64) {
            return Err(StoreError::corrupt("non-dense Scala expression arena"));
        }
    }
    Ok(arena)
}

#[cfg(test)]
mod arena_tests {
    use super::*;
    use arena_json::json;

    fn sample() -> Value {
        // One generic owner with a supertype, and one field path. The retained
        // relational declaration is intentionally outside this arena validator.
        json!([
            [],
            [],
            [],
            [],
            [],
            [],
            [],
            [],
            [[0, 0, 0, "Field"]],
            [[0]],
            [[0, 0, "T"]],
            [[0, 0, 0]],
            [],
            [[0, 0, "Base"]],
            [[0]]
        ])
    }

    #[test]
    fn scala_arena_jsonb_round_trip() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE arenas(blob_id INTEGER PRIMARY KEY, payload_jsonb BLOB NOT NULL CHECK(json_valid(payload_jsonb,8))) STRICT").unwrap();
        let payload = sample();
        validate_arena(&payload).unwrap();
        arena_json::insert_arena(
            &conn,
            "INSERT INTO arenas VALUES(?1,jsonb(?2))",
            1,
            "Scala",
            &payload,
        )
        .unwrap();
        let restored = arena_json::load_arena(
            &conn,
            "SELECT json(payload_jsonb) FROM arenas WHERE blob_id=?1",
            1,
            "Scala",
        )
        .unwrap();
        assert_eq!(restored, payload);
        validate_arena(&restored).unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: arena consolidation lost SQL uniqueness and foreign keys"
    )]
    fn stored_scala_arena_rejects_duplicate_and_dangling_keys() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE arenas(payload BLOB NOT NULL)")
            .unwrap();
        let good = sample().to_string();
        for patch in [
            "jsonb_set(jsonb(?1), '$[9][#]', json('[0]'))",
            "jsonb_set(jsonb(?1), '$[11][0][2]', 999999)",
        ] {
            conn.execute("DELETE FROM arenas", []).unwrap();
            conn.execute(&format!("INSERT INTO arenas VALUES({patch})"), [&good])
                .unwrap();
            let text: String = conn
                .query_row("SELECT json(payload) FROM arenas", [], |row| row.get(0))
                .unwrap();
            let payload: Value = serde_json::from_str(&text).unwrap();
            assert!(validate_arena(&payload).unwrap_err().is_corrupt());
        }
    }

    #[test]
    fn scala_arena_rejects_malformed_rows_keys_and_links() {
        let mut cases = vec![json!(null), json!([])];
        let mut bad = sample();
        bad[8][0] = json!([0, 0, 0]);
        cases.push(bad);
        let mut bad = sample();
        bad[8][0][1] = json!(2);
        cases.push(bad);
        let mut bad = sample();
        bad[8][0][3] = json!("");
        cases.push(bad);
        let mut bad = sample();
        bad[8][0][0] = json!(-1);
        cases.push(bad);
        let mut bad = sample();
        bad[9] = json!([[0], [0]]);
        cases.push(bad);
        let mut bad = sample();
        bad[10][0][0] = json!(1);
        cases.push(bad);
        let mut bad = sample();
        bad[11][0][2] = json!(1);
        cases.push(bad);
        let mut bad = sample();
        bad[12] = json!([[0, 0, 0]]);
        cases.push(bad);
        let mut bad = sample();
        bad[14] = json!([[1]]);
        cases.push(bad);
        let mut bad = sample();
        bad[3] = json!([[0, 0, 0, 2, 1, 0]]);
        cases.push(bad);
        let mut bad = sample();
        bad[2] = json!([[0, 0, 0, 0]]);
        cases.push(bad);
        for payload in cases {
            assert!(
                validate_arena(&payload).unwrap_err().is_corrupt(),
                "accepted {payload}"
            );
        }
    }
}
