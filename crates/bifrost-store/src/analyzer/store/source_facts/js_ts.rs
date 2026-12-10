//! Generation-selected JavaScript/TypeScript declaration facts and imports.

use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::js_ts_facts::{
    JS_TS_SOURCE_FACTS_VERSION, JsTsComponentPropsFact, JsTsDeclarationBindingFact,
    JsTsDeclarationFact, JsTsExportFact, JsTsExportKind, JsTsImportBindingFact,
    JsTsPropertyReceiverFact, JsTsReceiverBinding, JsTsSourceFacts, JsTsSourceTypeId, JsTsTypeFact,
    JsTsTypeShape,
};
use brokk_bifrost_core::analyzer::source_facts::{
    SourceDeclarationId, SourceImportId, SourceOccurrenceId,
};
use brokk_bifrost_core::analyzer::usages::model::ImportKind;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::source_storage::{JsTsSourceStorage, StoredJsTsSourceFacts};
use git2::Oid;
use rusqlite::{OptionalExtension, params};

use crate::analyzer::store::StoreLanguageAdapter;

use crate::analyzer::store::source_facts::SOURCE_DECLARATION_UNITS_SQL;

use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::source_facts::declaration_read::read_source_identity_rows;

use crate::analyzer::store::source_facts::import_read::read_source_imports;

use crate::analyzer::store::source_facts::arena_json::{
    Value, array, blob_names, flag, list, load_arena, nonempty_blob_text, optional, tag, tuple,
    uint32,
};

use crate::analyzer::store::source_facts::strict_bool;

use crate::analyzer::store::AnalyzerStore;

use crate::analyzer::store::GenerationId;

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;

use crate::analyzer::store::read_source_unit_map;

pub const JS_TS_SOURCE_HEADER_SQL: &str =
    "SELECT blob.id, marker.logical_rows, marker.payload_bytes,
            marker.binding_count, marker.export_count, marker.declaration_count,
            marker.type_count, marker.type_name_count, marker.type_child_count,
            marker.type_member_count, marker.type_parameter_count,
            marker.declaration_parameter_count, marker.component_member_count,
            marker.declaration_binding_count, marker.property_receiver_count,
            marker.property_receiver_member_count, marker.file_is_external_module,
            marker.file_is_esm,
            source.occurrence_count, source.declaration_count,
            source.declaration_unit_count
       FROM blobs AS blob
       JOIN source_js_ts_manifests AS marker ON marker.blob_id = blob.id
       JOIN source_fact_manifests AS source ON source.blob_id = blob.id
       JOIN blob_meta AS meta ON meta.blob_id = blob.id
       JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
      WHERE blob.blob_oid = ?1 AND blob.lang = ?2 AND blob.parse_variant = x'' AND blob.generation = ?3
        AND marker.facts_version = ?4 AND source.facts_version = ?5 AND source.structural_format_identity IS ?6
        AND meta.js_ts_source_version = ?4
        AND source.publication_state = 'complete' AND meta.is_complete = 1
        AND ready.available = 1";

#[doc(hidden)]
pub const JS_TS_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_js_ts_arenas WHERE blob_id = ?1";

/// The sizes of the arenas a JS/TS arena links into.
pub(crate) struct ArenaLimits {
    pub occurrences: usize,
    pub declarations: usize,
    pub imports: usize,
}

fn corrupt(message: impl Into<String>) -> StoreError {
    StoreError::corrupt(message)
}

fn decode_import_kind(value: &Value) -> Result<ImportKind> {
    match tag(value, "JS/TS import kind")? {
        0 => Ok(ImportKind::Default),
        1 => Ok(ImportKind::Named),
        2 => Ok(ImportKind::Namespace),
        3 => Ok(ImportKind::CommonJsRequire),
        4 => Ok(ImportKind::Glob),
        other => Err(corrupt(format!("invalid JS/TS import kind {other}"))),
    }
}

fn decode_receiver_binding(value: &Value) -> Result<JsTsReceiverBinding> {
    match tag(value, "JS/TS receiver binding")? {
        0 => Ok(JsTsReceiverBinding::Unbound),
        1 => Ok(JsTsReceiverBinding::Program),
        2 => Ok(JsTsReceiverBinding::Local),
        other => Err(corrupt(format!("invalid JS/TS receiver binding {other}"))),
    }
}

fn below(value: &Value, limit: usize, label: &str) -> Result<u32> {
    let id = uint32(value, label)?;
    if id as usize >= limit {
        return Err(corrupt(format!(
            "{label} {id} is outside its arena of {limit}"
        )));
    }
    Ok(id)
}

/// A type link; types are written in postorder, so a link names a type before
/// `current`. Declaration links use the type count as `current`.
fn prior_type(value: &Value, current: usize, label: &str) -> Result<JsTsSourceTypeId> {
    let id = uint32(value, label)?;
    if id as usize >= current {
        return Err(corrupt(format!(
            "JS/TS {label} type link is not postorder: {id} >= {current}"
        )));
    }
    Ok(JsTsSourceTypeId::new(id))
}

/// Reject a second use of `id` in a key that the dropped child tables kept
/// unique; `seen` is sized to the arena the id is bounded by.
fn first_use(seen: &mut [bool], id: usize, label: &str) -> Result<()> {
    if std::mem::replace(&mut seen[id], true) {
        return Err(corrupt(format!("{label} repeats {id}")));
    }
    Ok(())
}

/// A declaration link from a binding or receiver must name a declaration that
/// has a JS/TS fact; the dropped child tables enforced it with a foreign key.
fn declared_link(declared: &[bool], id: u32, label: &str) -> Result<()> {
    if !declared[id as usize] {
        return Err(corrupt(format!(
            "{label} names declaration {id} without a JS/TS fact"
        )));
    }
    Ok(())
}

fn type_links(value: &Value, current: usize, label: &str) -> Result<Vec<JsTsSourceTypeId>> {
    list(value, label, |entry| prior_type(entry, current, label))
}

fn decode_type(type_id: usize, entry: &Value, limits: &ArenaLimits) -> Result<JsTsTypeFact> {
    let items = array(entry, "JS/TS type")?;
    let (Some(occurrence), Some(kind)) = (items.first(), items.get(1)) else {
        return Err(corrupt("JS/TS type entry is shorter than its header"));
    };
    let occurrence = SourceOccurrenceId::new(below(
        occurrence,
        limits.occurrences,
        "JS/TS type occurrence",
    )?);
    let kind = tag(kind, "JS/TS type kind")?;
    let payload = &items[2..];
    let shape = match (kind, payload) {
        (0, [path]) => {
            let path = blob_names(path, "JS/TS type name")?;
            if path.is_empty() {
                return Err(corrupt("JS/TS named type has no path components"));
            }
            JsTsTypeShape::Named(path)
        }
        (1, [base, arguments]) => JsTsTypeShape::Generic {
            base: prior_type(base, type_id, "base")?,
            arguments: type_links(arguments, type_id, "JS/TS generic argument")?,
        },
        (2, [child]) => JsTsTypeShape::Wrapped(prior_type(child, type_id, "wrapped")?),
        (3, [types]) => JsTsTypeShape::Union(type_links(types, type_id, "JS/TS union member")?),
        (4, [types]) => {
            JsTsTypeShape::Intersection(type_links(types, type_id, "JS/TS intersection member")?)
        }
        (5, [child]) => JsTsTypeShape::Query(prior_type(child, type_id, "query")?),
        (6, [parameters, result]) => JsTsTypeShape::Function {
            parameters: list(parameters, "JS/TS function parameters", |parameter| {
                optional(parameter, |id| prior_type(id, type_id, "parameter"))
            })?,
            result: optional(result, |id| prior_type(id, type_id, "result"))?,
        },
        (7, [members]) => JsTsTypeShape::Object(list(members, "JS/TS object members", |member| {
            let [name, child] = tuple::<2>(member, "JS/TS object member")?;
            Ok((
                nonempty_blob_text(name, "JS/TS object member name")?.to_owned(),
                prior_type(child, type_id, "member")?,
            ))
        })?),
        (8, [child]) => JsTsTypeShape::Array(prior_type(child, type_id, "array")?),
        (9, [types]) => JsTsTypeShape::Tuple(type_links(types, type_id, "JS/TS tuple member")?),
        (10, []) => JsTsTypeShape::NoReceiver,
        (11, []) => JsTsTypeShape::Unknown,
        _ => {
            return Err(corrupt(format!(
                "invalid JS/TS type kind {kind} with {} payload fields",
                payload.len()
            )));
        }
    };
    Ok(JsTsTypeFact { occurrence, shape })
}

fn decode_component(
    value: &Value,
    types: usize,
    limits: &ArenaLimits,
) -> Result<JsTsComponentPropsFact> {
    let items = array(value, "JS/TS component props")?;
    let Some(kind) = items.first() else {
        return Err(corrupt("JS/TS component props entry is empty"));
    };
    match (tag(kind, "JS/TS component kind")?, &items[1..]) {
        (0, [type_id]) => Ok(JsTsComponentPropsFact::Type(prior_type(
            type_id,
            types,
            "component type",
        )?)),
        (1, [name]) => Ok(JsTsComponentPropsFact::Named(
            nonempty_blob_text(name, "JS/TS component name")?.to_owned(),
        )),
        (2, [import]) => Ok(JsTsComponentPropsFact::Module(SourceImportId::new(below(
            import,
            limits.imports,
            "JS/TS component import",
        )?))),
        (3, [owner_type, members]) => {
            let members = blob_names(members, "JS/TS component member")?;
            if members.is_empty() {
                return Err(corrupt("missing JS/TS component member path"));
            }
            Ok(JsTsComponentPropsFact::TypeMember {
                owner_type: prior_type(owner_type, types, "component member owner")?,
                members,
            })
        }
        (other, payload) => Err(corrupt(format!(
            "invalid JS/TS component kind {other} with {} payload fields",
            payload.len()
        ))),
    }
}

/// Decode the arena written by `source_publication::encode_arena`. The file
/// flags live in the manifest and are left false here.
pub(crate) fn decode_arena(payload: &Value, limits: &ArenaLimits) -> Result<JsTsSourceFacts> {
    let [
        bindings,
        exports,
        declarations,
        types,
        declaration_bindings,
        property_receivers,
    ] = tuple::<6>(payload, "JS/TS arena")?;

    let mut bound_imports = vec![false; limits.imports];
    let bindings = list(bindings, "JS/TS bindings", |entry| {
        let [import, kind, is_static] = tuple::<3>(entry, "JS/TS binding")?;
        let import = below(import, limits.imports, "JS/TS binding import")?;
        first_use(&mut bound_imports, import as usize, "JS/TS binding import")?;
        Ok(JsTsImportBindingFact {
            import: SourceImportId::new(import),
            kind: decode_import_kind(kind)?,
            is_static: flag(is_static, "JS/TS binding static")?,
        })
    })?;

    let exports = list(exports, "JS/TS exports", |entry| {
        let [occurrence, name, kind, local_name, import, is_esm] =
            tuple::<6>(entry, "JS/TS export")?;
        let occurrence = SourceOccurrenceId::new(below(
            occurrence,
            limits.occurrences,
            "JS/TS export occurrence",
        )?);
        let name = optional(name, |name| {
            nonempty_blob_text(name, "JS/TS export name").map(str::to_owned)
        })?;
        let local_name = optional(local_name, |name| {
            nonempty_blob_text(name, "JS/TS export local name").map(str::to_owned)
        })?;
        let import = optional(import, |import| {
            below(import, limits.imports, "JS/TS export import").map(SourceImportId::new)
        })?;
        let required_import = |import: Option<SourceImportId>, label: &str| {
            import.ok_or_else(|| corrupt(format!("JS/TS export is missing its {label}")))
        };
        let kind = match tag(kind, "JS/TS export kind")? {
            0 if import.is_none() => JsTsExportKind::Local {
                local_name: local_name
                    .ok_or_else(|| corrupt("JS/TS export is missing its local export name"))?,
            },
            1 if import.is_none() => JsTsExportKind::Default { local_name },
            2 if local_name.is_none() => JsTsExportKind::ReexportNamed {
                import: required_import(import, "named reexport import")?,
            },
            3 if local_name.is_none() => JsTsExportKind::ReexportModule {
                import: required_import(import, "module reexport import")?,
            },
            4 if local_name.is_none() => JsTsExportKind::Star {
                import: required_import(import, "star reexport import")?,
            },
            other => return Err(corrupt(format!("invalid JS/TS export kind {other}"))),
        };
        if matches!(kind, JsTsExportKind::Star { .. }) != name.is_none() {
            return Err(corrupt(format!(
                "invalid JS/TS export name for {kind:?}: {name:?}"
            )));
        }
        Ok(JsTsExportFact {
            occurrence,
            name,
            kind,
            is_esm: flag(is_esm, "JS/TS export ESM")?,
        })
    })?;

    let mut typed_occurrences = vec![false; limits.occurrences];
    let types = array(types, "JS/TS types")?
        .iter()
        .enumerate()
        .map(|(type_id, entry)| {
            let fact = decode_type(type_id, entry, limits)?;
            first_use(
                &mut typed_occurrences,
                fact.occurrence.index(),
                "JS/TS type occurrence",
            )?;
            Ok(fact)
        })
        .collect::<Result<Vec<_>>>()?;
    let type_count = types.len();

    let mut declared = vec![false; limits.declarations];
    let declarations = list(declarations, "JS/TS declarations", |entry| {
        let [
            declaration,
            is_interface,
            is_global,
            alias_type,
            member_type,
            declared_type,
            return_type,
            parameters,
            component_props,
        ] = tuple::<9>(entry, "JS/TS declaration")?;
        let optional_type =
            |value: &Value, label: &str| optional(value, |id| prior_type(id, type_count, label));
        let declaration = below(declaration, limits.declarations, "JS/TS declaration")?;
        first_use(&mut declared, declaration as usize, "JS/TS declaration")?;
        Ok(JsTsDeclarationFact {
            declaration: SourceDeclarationId::new(declaration),
            is_interface: flag(is_interface, "JS/TS interface")?,
            is_global: flag(is_global, "JS/TS global")?,
            alias_type: optional_type(alias_type, "alias")?,
            member_type: optional_type(member_type, "member")?,
            declared_type: optional_type(declared_type, "declared")?,
            parameters: optional(parameters, |parameters| {
                list(parameters, "JS/TS declaration parameters", |parameter| {
                    optional_type(parameter, "declaration parameter")
                })
            })?,
            return_type: optional_type(return_type, "return")?,
            component_props: optional(component_props, |props| {
                decode_component(props, type_count, limits)
            })?,
        })
    })?;

    let declaration_bindings = list(
        declaration_bindings,
        "JS/TS declaration bindings",
        |entry| {
            let [declaration, binder, name, is_program] =
                tuple::<4>(entry, "JS/TS declaration binding")?;
            let declaration = below(
                declaration,
                limits.declarations,
                "JS/TS declaration binding declaration",
            )?;
            declared_link(&declared, declaration, "JS/TS declaration binding")?;
            Ok(JsTsDeclarationBindingFact {
                declaration: SourceDeclarationId::new(declaration),
                binder: SourceOccurrenceId::new(below(
                    binder,
                    limits.occurrences,
                    "JS/TS declaration binding binder",
                )?),
                name: nonempty_blob_text(name, "JS/TS declaration binding name")?.to_owned(),
                is_program: flag(is_program, "JS/TS program binding")?,
            })
        },
    )?;

    // (declaration, name) is unique; sorting the pairs finds a repeat without a
    // hash set per decode.
    let mut bound_names = declaration_bindings
        .iter()
        .map(|binding| (binding.declaration.index(), binding.name.as_str()))
        .collect::<Vec<_>>();
    bound_names.sort_unstable();
    if let Some(pair) = bound_names.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(corrupt(format!(
            "JS/TS declaration bindings repeat a name: {:?}",
            pair[0]
        )));
    }

    let property_receivers = list(property_receivers, "JS/TS property receivers", |entry| {
        let [declaration, property, receiver_root, binding, members] =
            tuple::<5>(entry, "JS/TS property receiver")?;
        let declaration = below(
            declaration,
            limits.declarations,
            "JS/TS property receiver declaration",
        )?;
        declared_link(&declared, declaration, "JS/TS property receiver")?;
        Ok(JsTsPropertyReceiverFact {
            declaration: SourceDeclarationId::new(declaration),
            property: SourceOccurrenceId::new(below(
                property,
                limits.occurrences,
                "JS/TS property receiver property",
            )?),
            receiver_root: nonempty_blob_text(receiver_root, "JS/TS receiver root")?.to_owned(),
            members: blob_names(members, "JS/TS receiver member")?,
            binding: decode_receiver_binding(binding)?,
        })
    })?;

    Ok(JsTsSourceFacts {
        file_is_external_module: false,
        file_is_esm: false,
        bindings,
        exports,
        declarations,
        types,
        declaration_bindings,
        property_receivers,
    })
}

impl JsTsSourceStorage for AnalyzerStore {
    fn js_ts_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredJsTsSourceFacts>> {
        if !keep_going() {
            return Ok(None);
        }
        let language = adapter.storage_language_key_for_file(file);
        self.read_source_transaction(language, generation, |tx| {
            let format = structural_format_identity(adapter.language());
            let header = tx
                .query_row(
                    JS_TS_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        language,
                        generation.get(),
                        JS_TS_SOURCE_FACTS_VERSION,
                        format.facts_version,
                        format.witness.as_ref().map(|w| w.as_slice()),
                    ],
                    |row| {
                        Ok((
                            row.get::<_, usize>(1)?,
                            row.get::<_, usize>(2)?,
                            row.get::<_, usize>(3)?,
                            row.get::<_, usize>(4)?,
                            row.get::<_, usize>(5)?,
                            row.get::<_, usize>(6)?,
                            row.get::<_, usize>(7)?,
                            row.get::<_, usize>(8)?,
                            row.get::<_, usize>(9)?,
                            row.get::<_, usize>(10)?,
                            row.get::<_, usize>(11)?,
                            row.get::<_, usize>(12)?,
                            row.get::<_, usize>(13)?,
                            row.get::<_, usize>(14)?,
                            row.get::<_, usize>(15)?,
                            row.get::<_, i64>(16)?,
                            row.get::<_, i64>(17)?,
                            row.get::<_, usize>(18)?,
                            row.get::<_, usize>(19)?,
                            row.get::<_, usize>(20)?,
                        ))
                    },
                )
                .optional()?;
            let (
                expected_rows,
                expected_bytes,
                expected_bindings,
                expected_exports,
                expected_declarations,
                expected_types,
                expected_type_names,
                expected_type_children,
                expected_type_members,
                expected_type_parameters,
                expected_declaration_parameters,
                expected_component_members,
                expected_declaration_bindings,
                expected_property_receivers,
                expected_property_receiver_members,
                file_is_external_module,
                file_is_esm,
                expected_occurrences,
                expected_source_declarations,
                expected_bridges,
            ) = header.ok_or_else(|| {
                StoreError::missing_required_source_facts(format!(
                    "canonical JS/TS source facts unavailable for {file:?} ({oid})"
                ))
            })?;

            let blob_id: i64 = tx.query_row(
                    "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = x'' AND generation = ?3",
                    params![oid.to_string(), language, generation.get()],
                    |row| row.get(0),
                )?;
            let Some(source) = read_source_identity_rows(
                tx,
                blob_id,
                expected_occurrences,
                expected_source_declarations,
                keep_going,
            )?
            else {
                return Ok(None);
            };
            let Some(imports) = read_source_imports(tx, blob_id, keep_going)? else {
                return Ok(None);
            };

            if !keep_going() {
                return Ok(None);
            }
            let mut facts = decode_arena(
                &load_arena(tx, JS_TS_ARENA_SQL, blob_id, "JS/TS source")?,
                &ArenaLimits {
                    occurrences: source.occurrence_count(),
                    declarations: source.declaration_count(),
                    imports: imports.len(),
                },
            )?;
            facts.file_is_external_module =
                strict_bool(file_is_external_module, "JS/TS external module")?;
            facts.file_is_esm = strict_bool(file_is_esm, "JS/TS ESM")?;
            let counts = super::js_ts_publication::relational_counts(&facts);
            if facts.types.len() != expected_types
                || counts
                    != (
                        expected_bindings,
                        expected_exports,
                        expected_declarations,
                        expected_type_names,
                        expected_type_children,
                        expected_type_members,
                        expected_type_parameters,
                        expected_declaration_parameters,
                        expected_component_members,
                        expected_declaration_bindings,
                        expected_property_receivers,
                        expected_property_receiver_members,
                    )
            {
                return Err(corrupt(format!(
                    "incomplete JS/TS source publication for {oid}: {counts:?} with {} types",
                    facts.types.len()
                )));
            }
            if super::js_ts_publication::cost(&facts) != (expected_rows, expected_bytes) {
                return Err(corrupt(format!(
                    "invalid JS/TS source publication for {oid}: {facts:?}"
                )));
            }

            let Some(units) = read_source_unit_map(
                tx,&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, language),
                adapter,
                file,
                keep_going,
            )?
            else {
                return Ok(None);
            };
            let mut declaration_units: HashMap<_, Vec<_>> = HashMap::default();
            let mut statement = tx.prepare_cached(SOURCE_DECLARATION_UNITS_SQL)?;
            let mut rows = statement.query([blob_id])?;
            let mut bridge_count = 0usize;
            while let Some(row) = rows.next()? {
                if !keep_going() {
                    return Ok(None);
                }
                let declaration = SourceDeclarationId::new(row.get(0)?);
                let key: i64 = row.get(1)?;
                let unit = units.get(&key).ok_or_else(|| {
                    StoreError::new(format!("JS/TS declaration bridge has no unit {key}"))
                })?;
                declaration_units
                    .entry(declaration)
                    .or_default()
                    .push(unit.clone());
                bridge_count += 1;
            }
            if bridge_count != expected_bridges {
                return Err(StoreError::new(format!(
                    "incomplete JS/TS declaration bridges for {oid}: {bridge_count} != {expected_bridges}"
                )));
            }
            drop(rows);
            drop(statement);
            if !keep_going() {
                return Ok(None);
            }
            Ok(Some(StoredJsTsSourceFacts {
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
    use crate::analyzer::store::source_facts::js_ts_publication::encode_arena;

    const LIMITS: ArenaLimits = ArenaLimits {
        occurrences: 64,
        declarations: 8,
        imports: 4,
    };

    fn type_id(id: u32) -> JsTsSourceTypeId {
        JsTsSourceTypeId::new(id)
    }

    fn type_fact(occurrence: u32, shape: JsTsTypeShape) -> JsTsTypeFact {
        JsTsTypeFact {
            occurrence: SourceOccurrenceId::new(occurrence),
            shape,
        }
    }

    fn sample() -> JsTsSourceFacts {
        let types = vec![
            type_fact(0, JsTsTypeShape::Named(vec!["a".into(), "B".into()])),
            type_fact(1, JsTsTypeShape::Unknown),
            type_fact(2, JsTsTypeShape::NoReceiver),
            type_fact(
                3,
                JsTsTypeShape::Generic {
                    base: type_id(0),
                    arguments: vec![type_id(1)],
                },
            ),
            type_fact(4, JsTsTypeShape::Wrapped(type_id(3))),
            type_fact(5, JsTsTypeShape::Union(vec![type_id(0), type_id(1)])),
            type_fact(6, JsTsTypeShape::Intersection(Vec::new())),
            type_fact(7, JsTsTypeShape::Query(type_id(0))),
            type_fact(
                8,
                JsTsTypeShape::Function {
                    parameters: vec![Some(type_id(0)), None],
                    result: Some(type_id(1)),
                },
            ),
            type_fact(9, JsTsTypeShape::Object(vec![("k".into(), type_id(2))])),
            type_fact(10, JsTsTypeShape::Array(type_id(2))),
            type_fact(11, JsTsTypeShape::Tuple(vec![type_id(2), type_id(0)])),
        ];
        let declaration = |id: u32| JsTsDeclarationFact {
            declaration: SourceDeclarationId::new(id),
            is_interface: false,
            is_global: false,
            alias_type: None,
            member_type: None,
            declared_type: None,
            parameters: None,
            return_type: None,
            component_props: None,
        };
        let mut callable = declaration(1);
        callable.parameters = Some(vec![Some(type_id(0)), None]);
        callable.return_type = Some(type_id(1));
        callable.alias_type = Some(type_id(3));
        callable.member_type = Some(type_id(4));
        callable.declared_type = Some(type_id(5));
        callable.component_props = Some(JsTsComponentPropsFact::TypeMember {
            owner_type: type_id(9),
            members: vec!["a".into(), "b".into()],
        });
        let mut named = declaration(3);
        named.is_interface = true;
        named.parameters = Some(Vec::new());
        named.component_props = Some(JsTsComponentPropsFact::Named("Card".into()));
        let mut typed = declaration(4);
        typed.is_global = true;
        typed.component_props = Some(JsTsComponentPropsFact::Type(type_id(3)));
        let mut module = declaration(5);
        module.component_props = Some(JsTsComponentPropsFact::Module(SourceImportId::new(2)));
        JsTsSourceFacts {
            file_is_external_module: false,
            file_is_esm: false,
            bindings: vec![
                JsTsImportBindingFact {
                    import: SourceImportId::new(0),
                    kind: ImportKind::Default,
                    is_static: false,
                },
                JsTsImportBindingFact {
                    import: SourceImportId::new(1),
                    kind: ImportKind::CommonJsRequire,
                    is_static: true,
                },
                JsTsImportBindingFact {
                    import: SourceImportId::new(2),
                    kind: ImportKind::Glob,
                    is_static: false,
                },
            ],
            exports: vec![
                JsTsExportFact {
                    occurrence: SourceOccurrenceId::new(1),
                    is_esm: true,
                    name: Some("a".into()),
                    kind: JsTsExportKind::Local {
                        local_name: "a".into(),
                    },
                },
                JsTsExportFact {
                    occurrence: SourceOccurrenceId::new(2),
                    is_esm: false,
                    name: Some("default".into()),
                    kind: JsTsExportKind::Default { local_name: None },
                },
                JsTsExportFact {
                    occurrence: SourceOccurrenceId::new(3),
                    is_esm: true,
                    name: Some("c".into()),
                    kind: JsTsExportKind::ReexportNamed {
                        import: SourceImportId::new(1),
                    },
                },
                JsTsExportFact {
                    occurrence: SourceOccurrenceId::new(4),
                    is_esm: true,
                    name: Some("ns".into()),
                    kind: JsTsExportKind::ReexportModule {
                        import: SourceImportId::new(1),
                    },
                },
                JsTsExportFact {
                    occurrence: SourceOccurrenceId::new(5),
                    is_esm: true,
                    name: None,
                    kind: JsTsExportKind::Star {
                        import: SourceImportId::new(2),
                    },
                },
            ],
            declarations: vec![callable, named, typed, module],
            types,
            declaration_bindings: vec![JsTsDeclarationBindingFact {
                declaration: SourceDeclarationId::new(1),
                binder: SourceOccurrenceId::new(6),
                name: "x".into(),
                is_program: true,
            }],
            property_receivers: vec![JsTsPropertyReceiverFact {
                declaration: SourceDeclarationId::new(1),
                property: SourceOccurrenceId::new(7),
                receiver_root: "this".into(),
                members: vec!["a".into()],
                binding: JsTsReceiverBinding::Local,
            }],
        }
    }

    #[test]
    fn arena_round_trips_every_shape() {
        let facts = sample();
        assert_eq!(decode_arena(&encode_arena(&facts), &LIMITS).unwrap(), facts);
        assert_eq!(
            decode_arena(&encode_arena(&JsTsSourceFacts::default()), &LIMITS).unwrap(),
            JsTsSourceFacts::default()
        );
    }

    #[test]
    fn corrupt_arena_is_an_error_not_a_panic() {
        let encoded = encode_arena(&sample());
        let corrupt_at = |path: &[usize], replacement: Value| {
            let mut payload = encoded.clone();
            let mut cursor = &mut payload;
            for step in path {
                cursor = &mut cursor[*step];
            }
            *cursor = replacement;
            payload
        };
        // Section indices: 0 bindings, 1 exports, 2 declarations, 3 types,
        // 4 declaration bindings, 5 property receivers.
        for (path, replacement) in [
            (vec![0, 0, 1], json!(5)),
            (vec![0, 0, 0], json!(4)),
            (vec![0, 0, 2], json!(1)),
            (vec![1, 0, 2], json!(9)),
            (vec![1, 0, 3], Value::Null),
            (vec![1, 2, 4], Value::Null),
            (vec![1, 4, 1], json!("star")),
            (vec![1, 0, 0], json!(64)),
            (vec![2, 0, 0], json!(8)),
            (vec![2, 0, 3], json!(12)),
            (vec![2, 0, 7], json!("params")),
            (vec![2, 0, 8, 0], json!(9)),
            (vec![2, 0, 8, 2], json!([])),
            (vec![2, 3, 8, 1], json!(4)),
            (vec![3, 3, 2], json!(3)),
            (vec![3, 4, 2], json!(4)),
            (vec![3, 1, 1], json!(12)),
            (vec![3, 0, 2], json!([])),
            (vec![3, 9, 2, 0, 0], json!("")),
            (vec![3, 1, 1], json!(2)),
            (vec![4, 0, 2], json!("")),
            (vec![5, 0, 2], json!("")),
            (vec![5, 0, 3], json!(3)),
            (vec![5, 0, 4], json!([""])),
        ] {
            let payload = corrupt_at(&path, replacement.clone());
            assert!(
                decode_arena(&payload, &LIMITS).unwrap_err().is_corrupt(),
                "{path:?} <- {replacement} was accepted"
            );
        }
        for payload in [
            Value::Null,
            json!([]),
            json!([[], [], [], [], []]),
            json!({"types": []}),
        ] {
            assert!(decode_arena(&payload, &LIMITS).unwrap_err().is_corrupt());
        }
    }
}
