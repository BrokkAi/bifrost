//! Hydration of one generation-selected C++ source-facts publication.
//!
//! The declaration rows and their paths are read relationally. Everything else
//! is read from the blob's one JSONB arena row (`source_publication::encode_arena`
//! documents the layout) and joined to the declaration rows by declaration id.
//! Decoding is total: a malformed payload is a `StoreError::corrupt`, never a
//! panic. The reader then re-derives the manifest accounting and compares it.

use crate::analyzer::store::AnalyzerStore;
use crate::analyzer::store::GenerationId;
use crate::analyzer::store::Result;
use crate::analyzer::store::StoreError;
use crate::analyzer::store::StoreLanguageAdapter;
use crate::analyzer::store::cpp_template::TemplateTermRow;
use crate::analyzer::store::cpp_template::build_template_term;
use crate::analyzer::store::read_source_unit_map;
use crate::analyzer::store::source_facts::SOURCE_DECLARATION_UNITS_SQL;
use crate::analyzer::store::source_facts::arena_json::{
    Value, array, flag, index, list, load_arena, optional, tag, text, tuple, uint32,
};
use crate::analyzer::store::source_facts::declaration_read::read_source_identity_rows;
use crate::analyzer::store::source_facts::strict_bool;
use crate::analyzer::store::usize_to_i64;
use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::cpp_facts::*;
use brokk_bifrost_core::analyzer::model::{CppTemplateExpression, StructuredTypeName};
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceOccurrenceId};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_store_api::source_storage::{CppSourceStorage, StoredCppSourceFacts};
use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;
use git2::Oid;
use rusqlite::{OptionalExtension, params};

use super::cpp_publication::DeclarationPresence;
use super::cpp_publication_context::{DeclarationContext, guard_set_from_value, strings};

#[doc(hidden)]
pub const CPP_SOURCE_HEADER_SQL: &str = "SELECT blob.id, marker.logical_rows, marker.payload_bytes,
            source.occurrence_count, source.declaration_count, source.declaration_unit_count
     FROM blobs AS blob
     JOIN source_cpp_manifests AS marker ON marker.blob_id = blob.id
     JOIN source_fact_manifests AS source ON source.blob_id = blob.id
     JOIN blob_meta AS meta ON meta.blob_id = blob.id
     JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
     WHERE blob.blob_oid = ?1 AND blob.lang = ?2 AND blob.parse_variant = x'' AND blob.generation = ?3
       AND marker.facts_version = ?4 AND source.facts_version = ?5 AND source.structural_format_identity IS ?6
       AND source.publication_state = 'complete' AND meta.is_complete = 1 AND ready.available = 1";

#[doc(hidden)]
pub const CPP_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_cpp_arenas WHERE blob_id = ?1";

fn required<T>(value: Option<T>, label: &str) -> Result<T> {
    crate::analyzer::store::required_source_value(value, "C++ source syntax", label)
}

/// The decoded arena of one blob. Occurrence links are checked by
/// `CppSourceFacts::valid_links` once the declarations are joined.
#[derive(Debug, PartialEq)]
pub(crate) struct CppArena {
    includes: Vec<CppIncludeFact>,
    using_namespaces: Vec<(SourceOccurrenceId, String)>,
    namespace_aliases: Vec<CppNamespaceAliasFact>,
    declarations: HashMap<u32, ArenaDeclaration>,
    object_macro_probes: Vec<String>,
}

/// The parts of one declaration that the arena holds.
#[derive(Debug, PartialEq)]
pub(crate) struct ArenaDeclaration {
    alias_components: Vec<String>,
    member_usings: Vec<CppMemberUsingFact>,
    bases: Vec<CppBaseSpecifierFact>,
    callable_shapes: Vec<CppComparableSlot>,
    context: DeclarationContext,
    field_arguments: Vec<CppTemplateExpression>,
    alias_arguments: Vec<CppTemplateExpression>,
}

impl ArenaDeclaration {
    /// Join the arena parts to the declaration `fact` that its row built, which
    /// has no members, bases, shapes, arguments or context yet. Each presence
    /// column must agree with its arena list: a list that is absent per its
    /// column must be empty, and a column that promises a list needs a place
    /// to put it.
    pub(crate) fn install(
        self,
        fact: &mut CppDeclarationSourceFact,
        presence: DeclarationPresence,
    ) -> Result<()> {
        let declaration = fact.declaration.get();
        let orphan = |what: &str| {
            StoreError::corrupt(format!("C++ declaration {declaration} has orphan {what}"))
        };
        match &mut fact.alias_target {
            Some(CppStructuredAliasTarget::Named {
                components,
                arguments,
                ..
            }) => {
                *components = self.alias_components;
                if presence.alias_arguments {
                    *arguments = Some(self.alias_arguments);
                } else if !self.alias_arguments.is_empty() {
                    return Err(orphan("alias template arguments"));
                }
            }
            _ => {
                if !self.alias_components.is_empty() {
                    return Err(orphan("alias components"));
                }
                if presence.alias_arguments || !self.alias_arguments.is_empty() {
                    return Err(orphan("alias template arguments"));
                }
            }
        }
        match &mut fact.field_type {
            Some(field) if presence.field_arguments => {
                field.template_arguments = Some(self.field_arguments);
            }
            _ => {
                if presence.field_arguments || !self.field_arguments.is_empty() {
                    return Err(orphan("field template arguments"));
                }
            }
        }
        if presence.callable_shapes {
            fact.callable_comparable_shapes = Some(self.callable_shapes);
        } else if !self.callable_shapes.is_empty() {
            return Err(orphan("callable shapes"));
        }
        fact.member_usings = self.member_usings;
        fact.bases = self.bases;
        self.context.install(fact);
        Ok(())
    }
}

fn decode_comparable_node(value: &Value) -> Result<CppComparableNode> {
    let entries = array(value, "C++ comparable node")?;
    let kind = tag(
        entries
            .first()
            .ok_or_else(|| StoreError::corrupt("empty C++ comparable node"))?,
        "C++ comparable node kind",
    )?;
    Ok(match (kind, entries.len()) {
        (0, 7) => {
            let [_, path, lexical_scope, absolute, primitive, konst, volatil] =
                tuple::<7>(value, "C++ named comparable node")?;
            CppComparableNode::Named {
                name: StructuredTypeName::new(
                    strings(path, "C++ comparable node path")?,
                    strings(lexical_scope, "C++ comparable node lexical scope")?,
                    flag(absolute, "C++ named absolute")?,
                )
                .ok_or_else(|| StoreError::corrupt("invalid C++ comparable structured name"))?,
                primitive: flag(primitive, "C++ primitive name")?,
                konst: flag(konst, "C++ named const")?,
                volatil: flag(volatil, "C++ named volatile")?,
            }
        }
        (1, 4) => {
            let [_, inner, konst, volatil] = tuple::<4>(value, "C++ pointer comparable node")?;
            CppComparableNode::Pointer {
                inner: index(inner, "C++ pointer inner")?,
                konst: flag(konst, "C++ pointer const")?,
                volatil: flag(volatil, "C++ pointer volatile")?,
            }
        }
        (2, 2) => CppComparableNode::Reference {
            inner: index(&entries[1], "C++ reference inner")?,
        },
        (3, 2) => CppComparableNode::Array {
            inner: index(&entries[1], "C++ array inner")?,
        },
        (4, 3) => CppComparableNode::Generic {
            base: index(&entries[1], "C++ generic base")?,
            arguments: list(&entries[2], "C++ generic arguments", |argument| {
                index(argument, "C++ generic argument")
            })?,
        },
        (kind, length) => {
            return Err(StoreError::corrupt(format!(
                "invalid C++ comparable node kind {kind} with {length} entries"
            )));
        }
    })
}

fn decode_comparable_slot(value: &Value) -> Result<CppComparableSlot> {
    let entries = array(value, "C++ callable shape")?;
    let kind = tag(
        entries
            .first()
            .ok_or_else(|| StoreError::corrupt("empty C++ callable shape"))?,
        "C++ callable shape kind",
    )?;
    match (kind, entries.len()) {
        (0, 3) => {
            let root = index(&entries[1], "C++ comparable parameter root")?;
            let nodes = list(&entries[2], "C++ comparable nodes", decode_comparable_node)?;
            let linked = |link: usize| {
                if link < nodes.len() {
                    Ok(())
                } else {
                    Err(StoreError::corrupt(format!(
                        "C++ comparable node link {link} is outside {} nodes",
                        nodes.len()
                    )))
                }
            };
            linked(root)?;
            for node in &nodes {
                match node {
                    CppComparableNode::Named { .. } => {}
                    CppComparableNode::Pointer { inner, .. }
                    | CppComparableNode::Reference { inner }
                    | CppComparableNode::Array { inner } => linked(*inner)?,
                    CppComparableNode::Generic { base, arguments } => {
                        linked(*base)?;
                        for argument in arguments {
                            linked(*argument)?;
                        }
                    }
                }
            }
            Ok(CppComparableSlot::Shape(CppComparableParameter::new(
                nodes, root,
            )))
        }
        (1, 1) => Ok(CppComparableSlot::Ellipsis),
        (2, 1) => Ok(CppComparableSlot::Unstructured),
        (kind, length) => Err(StoreError::corrupt(format!(
            "invalid C++ callable shape kind {kind} with {length} entries"
        ))),
    }
}

/// Decode one argument list. Each expression's terms are checked against the
/// shared term-tree builder: one root at term 0, every parent earlier than its
/// child, only nodes with children, and the text and atom-kind columns each
/// kind requires.
fn decode_template_arguments(value: &Value) -> Result<Vec<CppTemplateExpression>> {
    list(value, "C++ template arguments", |entry| {
        let [expression_text, terms] = tuple::<2>(entry, "C++ template expression")?;
        let terms = array(terms, "C++ template terms")?;
        let mut rows = Vec::with_capacity(terms.len());
        let mut child_counts = vec![0usize; terms.len()];
        for (id, term) in terms.iter().enumerate() {
            let [kind, parent, term_text, atom_kind] = tuple::<4>(term, "C++ template term")?;
            let parent = optional(parent, |parent| index(parent, "C++ template term parent"))?;
            let ordinal = match parent {
                None => 0,
                Some(parent) => {
                    if parent >= id {
                        return Err(StoreError::corrupt(
                            "C++ template term parent is not earlier",
                        ));
                    }
                    let count = &mut child_counts[parent];
                    let ordinal = *count;
                    *count += 1;
                    ordinal
                }
            };
            rows.push(TemplateTermRow {
                id: usize_to_i64(id)?,
                expression: 0,
                parent: parent.map(usize_to_i64).transpose()?,
                ordinal,
                kind: i64::from(tag(kind, "C++ template term kind")?),
                text: optional(term_text, |value| {
                    text(value, "C++ template term text").map(str::to_owned)
                })?,
                atom_kind: optional(atom_kind, |value| {
                    text(value, "C++ template atom kind").map(str::to_owned)
                })?,
            });
        }
        if rows.is_empty() {
            return Err(StoreError::corrupt("C++ template expression has no terms"));
        }
        Ok(CppTemplateExpression {
            text: text(expression_text, "C++ template expression text")?.to_owned(),
            term: build_template_term(rows, 0)
                .map_err(|error| StoreError::corrupt(error.to_string()))?,
        })
    })
}

fn decode_declaration(value: &Value) -> Result<(u32, ArenaDeclaration)> {
    let [
        declaration,
        alias_components,
        member_usings,
        bases,
        callable_shapes,
        context,
        field_arguments,
        alias_arguments,
    ] = tuple::<8>(value, "C++ declaration entry")?;
    Ok((
        uint32(declaration, "C++ declaration id")?,
        ArenaDeclaration {
            alias_components: strings(alias_components, "C++ alias components")?,
            member_usings: list(member_usings, "C++ member usings", |using| {
                let [member, scope] = tuple::<2>(using, "C++ member using")?;
                Ok(CppMemberUsingFact {
                    member: text(member, "C++ member using name")?.to_owned(),
                    scope: strings(scope, "C++ member using scope")?,
                })
            })?,
            bases: list(bases, "C++ bases", |base| {
                let [is_virtual, absolute, access, components] =
                    tuple::<4>(base, "C++ base specifier")?;
                Ok(CppBaseSpecifierFact {
                    absolute: flag(absolute, "C++ absolute base")?,
                    components: strings(components, "C++ base components")?,
                    is_virtual: flag(is_virtual, "C++ virtual base")?,
                    access: match tag(access, "C++ base access")? {
                        0 => CppAccessSpecifier::Public,
                        1 => CppAccessSpecifier::Protected,
                        2 => CppAccessSpecifier::Private,
                        3 => CppAccessSpecifier::Unknown,
                        other => {
                            return Err(StoreError::corrupt(format!(
                                "invalid C++ base access specifier {other}"
                            )));
                        }
                    },
                })
            })?,
            callable_shapes: list(
                callable_shapes,
                "C++ callable shapes",
                decode_comparable_slot,
            )?,
            context: DeclarationContext::decode(context)?,
            field_arguments: decode_template_arguments(field_arguments)?,
            alias_arguments: decode_template_arguments(alias_arguments)?,
        },
    ))
}

/// Decode the arena written by `source_publication::encode_arena`.
pub(crate) fn decode_arena(payload: &Value) -> Result<CppArena> {
    let [
        includes,
        using_namespaces,
        namespace_aliases,
        declarations,
        probes,
    ] = tuple::<5>(payload, "C++ source arena")?;
    let object_macro_probes = strings(probes, "C++ object macro probes")?;
    if !object_macro_probes.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(StoreError::corrupt(
            "C++ object macro probes are not sorted and unique",
        ));
    }
    let includes = list(includes, "C++ includes", |include| {
        let [declaration, target, path, quoted] = tuple::<4>(include, "C++ include")?;
        Ok(CppIncludeFact {
            declaration: SourceOccurrenceId::new(uint32(declaration, "C++ include declaration")?),
            target: SourceOccurrenceId::new(uint32(target, "C++ include target")?),
            path: text(path, "C++ include path")?.to_owned(),
            quoted: flag(quoted, "C++ include quoting")?,
        })
    })?;
    let using_namespaces = list(using_namespaces, "C++ using namespaces", |using| {
        let [occurrence, namespace] = tuple::<2>(using, "C++ using namespace")?;
        Ok((
            SourceOccurrenceId::new(uint32(occurrence, "C++ using namespace occurrence")?),
            text(namespace, "C++ using namespace")?.to_owned(),
        ))
    })?;
    let namespace_aliases = list(namespace_aliases, "C++ namespace aliases", |alias| {
        let [
            occurrence,
            name,
            target,
            target_global,
            namespace,
            block,
            guards,
        ] = tuple::<7>(alias, "C++ namespace alias")?;
        // The dropped alias-path table and its manifest trigger made a present
        // target mean at least one component.
        let target = optional(target, |target| {
            strings(target, "C++ namespace alias target")
        })?;
        if target.as_ref().is_some_and(Vec::is_empty) {
            return Err(StoreError::corrupt(
                "C++ namespace alias has an empty target",
            ));
        }
        Ok(CppNamespaceAliasFact {
            occurrence: SourceOccurrenceId::new(uint32(occurrence, "C++ namespace alias")?),
            name: text(name, "C++ namespace alias name")?.to_owned(),
            target,
            target_global: flag(target_global, "C++ namespace alias global")?,
            namespace: strings(namespace, "C++ namespace alias namespace")?,
            block: optional(block, |block| uint32(block, "C++ namespace alias block"))?
                .map(SourceOccurrenceId::new),
            guards: optional(guards, guard_set_from_value)?,
        })
    })?;
    let mut by_declaration = HashMap::default();
    for entry in array(declarations, "C++ declaration entries")? {
        let (declaration, parts) = decode_declaration(entry)?;
        if by_declaration.insert(declaration, parts).is_some() {
            return Err(StoreError::corrupt(format!(
                "duplicate C++ declaration entry {declaration}"
            )));
        }
    }
    Ok(CppArena {
        includes,
        using_namespaces,
        namespace_aliases,
        declarations: by_declaration,
        object_macro_probes,
    })
}

impl CppSourceStorage for AnalyzerStore {
    fn cpp_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        lang: &str,
        adapter: &dyn StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredCppSourceFacts>> {
        if !keep_going() {
            return Ok(None);
        }
        self.read_source_transaction(lang, generation, |tx| {
            let format = structural_format_identity(adapter.language());
            let header = tx
                .query_row(
                    CPP_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        lang,
                        generation.get(),
                        CPP_SOURCE_FACTS_VERSION,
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
            let Some((
                blob_id,
                expected_rows,
                expected_bytes,
                expected_occurrences,
                expected_declarations,
                expected_bridges,
            )) = header
            else {
                return Ok(None);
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

            let arena = decode_arena(&load_arena(tx, CPP_ARENA_SQL, blob_id, "C++ source")?)?;
            if !keep_going() {
                return Ok(None);
            }
            let CppArena {
                includes,
                using_namespaces,
                namespace_aliases,
                mut declarations,
                object_macro_probes,
            } = arena;

            let mut paths: HashMap<(u32, i64), Vec<String>> = HashMap::default();
            read_rows!(
                "SELECT declaration_id, path_kind, ordinal, component
             FROM source_cpp_declaration_paths
             WHERE blob_id = ?1 ORDER BY declaration_id, path_kind, ordinal",
                row,
                {
                    let key = (row.get(0)?, row.get(1)?);
                    let list = paths.entry(key).or_default();
                    let ordinal: usize = row.get(2)?;
                    if ordinal != list.len() {
                        return Err(StoreError::corrupt("non-dense C++ declaration path"));
                    }
                    list.push(row.get(3)?);
                }
            );

            let mut facts = CppSourceFacts {
                object_macro_probes: Some(object_macro_probes),
                includes,
                declarations: Vec::new(),
                using_namespaces,
                namespace_aliases,
                expressions: Vec::new(),
                statement_facts: Default::default(),
            };
            read_rows!(
                "SELECT declaration_id, occurrence_role, conditional_family_occurrence_id,
                    class_strength, enum_kind, field_type_text,
                    field_indirection, field_binds_indirectly,
                    alias_kind, alias_global, alias_target_text,
                    adds_indirection, names_function_type, trailing_qualifiers,
                    callable_shapes_present, callable_identity_suffix,
                    callable_is_constructor, callable_is_deduction_guide, callable_is_template,
                    field_arguments_present, alias_arguments_present
             FROM source_cpp_declarations WHERE blob_id = ?1 ORDER BY declaration_id",
                row,
                {
                    let declaration: u32 = row.get(0)?;
                    let field_text: Option<String> = row.get(5)?;
                    let field_indirection: Option<i32> = row.get(6)?;
                    let field_binds_indirectly: Option<i64> = row.get(7)?;
                    if field_text.is_some() != field_indirection.is_some()
                        || field_text.is_some() != field_binds_indirectly.is_some()
                    {
                        return Err(StoreError::corrupt("inconsistent C++ field type columns"));
                    }
                    let field_binds_indirectly = field_binds_indirectly
                        .map(|value| strict_bool(value, "C++ field indirect binding"))
                        .transpose()?;
                    let alias_kind: Option<i64> = row.get(8)?;
                    let alias_global: Option<i64> = row.get(9)?;
                    let alias_target_text: Option<String> = row.get(10)?;
                    let presence = DeclarationPresence {
                        callable_shapes: strict_bool(row.get(14)?, "C++ callable shapes presence")?,
                        field_arguments: strict_bool(row.get(19)?, "C++ field arguments presence")?,
                        alias_arguments: strict_bool(row.get(20)?, "C++ alias arguments presence")?,
                    };
                    let alias_target = match alias_kind {
                        None => {
                            if alias_global.is_some() {
                                return Err(StoreError::corrupt("orphan C++ alias target columns"));
                            }
                            None
                        }
                        Some(0) => {
                            if alias_global.is_some() {
                                return Err(StoreError::corrupt(
                                    "builtin C++ alias has named target data",
                                ));
                            }
                            Some(CppStructuredAliasTarget::Builtin)
                        }
                        Some(1) => Some(CppStructuredAliasTarget::Named {
                            components: Vec::new(),
                            global: strict_bool(
                                required(alias_global, "named alias global flag")?,
                                "C++ alias global",
                            )?,
                            arguments: None,
                        }),
                        Some(value) => {
                            return Err(StoreError::corrupt(format!(
                                "invalid C++ alias kind {value}"
                            )));
                        }
                    };
                    let class_strength = match row.get::<_, i64>(3)? {
                        0 => CppClassDeclarationStrength::Unknown,
                        1 => CppClassDeclarationStrength::Full,
                        2 => CppClassDeclarationStrength::Forward,
                        value => {
                            return Err(StoreError::corrupt(format!(
                                "invalid C++ class strength {value}"
                            )));
                        }
                    };
                    let enum_kind = match row.get::<_, i64>(4)? {
                        0 => CppEnumOwnerKind::NonEnum,
                        1 => CppEnumOwnerKind::Scoped,
                        2 => CppEnumOwnerKind::Unscoped,
                        value => {
                            return Err(StoreError::corrupt(format!(
                                "invalid C++ enum kind {value}"
                            )));
                        }
                    };
                    let field_type = field_text.map(|type_text| CppDeclaredFieldTypeFact {
                        type_text,
                        indirection: field_indirection
                            .expect("field type indirection checked above"),
                        binds_indirectly: field_binds_indirectly
                            .expect("field type indirect binding checked above"),
                        template_arguments: None,
                    });
                    let mut fact = CppDeclarationSourceFact {
                        declaration: SourceDeclarationId::new(declaration),
                        occurrence_role: match row.get::<_, i64>(1)? {
                            0 => CppOccurrenceRole::DeclarationOnly,
                            1 => CppOccurrenceRole::Definition,
                            2 => CppOccurrenceRole::Both,
                            3 => CppOccurrenceRole::Unknown,
                            value => {
                                return Err(StoreError::corrupt(format!(
                                    "invalid C++ occurrence role {value}"
                                )));
                            }
                        },
                        conditional_family: row
                            .get::<_, Option<u32>>(2)?
                            .map(SourceOccurrenceId::new),
                        class_strength,
                        enum_kind,
                        field_type,
                        alias_target,
                        alias_target_text,
                        adds_indirection: strict_bool(row.get(11)?, "C++ alias indirection")?,
                        names_function_type: strict_bool(row.get(12)?, "C++ function type")?,
                        written_owner: paths.remove(&(declaration, 0)).unwrap_or_default(),
                        lexical_path: paths.remove(&(declaration, 1)).unwrap_or_default(),
                        dependency_type_names: paths.remove(&(declaration, 2)).unwrap_or_default(),
                        trailing_qualifiers: row.get(13)?,
                        callable_identity_suffix: row.get(15)?,
                        callable_is_constructor: strict_bool(
                            row.get(16)?,
                            "C++ constructor callable",
                        )?,
                        callable_is_deduction_guide: strict_bool(
                            row.get(17)?,
                            "C++ deduction guide callable",
                        )?,
                        callable_is_template: strict_bool(row.get(18)?, "C++ template callable")?,
                        ..CppDeclarationSourceFact::new(SourceDeclarationId::new(declaration))
                    };
                    declarations
                        .remove(&declaration)
                        .ok_or_else(|| {
                            StoreError::corrupt(format!(
                                "C++ declaration {declaration} has no arena entry"
                            ))
                        })?
                        .install(&mut fact, presence)?;
                    facts.declarations.push(fact);
                }
            );
            if !paths.is_empty() || !declarations.is_empty() {
                return Err(StoreError::corrupt(format!(
                    "orphan C++ declaration source rows: paths {:?}, arena entries {:?}",
                    paths.keys().collect::<Vec<_>>(),
                    declarations.keys().collect::<Vec<_>>()
                )));
            }
            if !facts.valid_links(&source)
                || super::cpp_publication::cost(&facts) != (expected_rows, expected_bytes)
            {
                return Err(StoreError::corrupt(format!(
                    "invalid or incomplete C++ source publication: {facts:?}"
                )));
            }
            let Some(units) = read_source_unit_map(
                tx,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, lang),
                adapter,
                file,
                keep_going,
            )?
            else {
                return Ok(None);
            };
            let mut declaration_units: HashMap<_, Vec<CodeUnit>> = HashMap::default();
            let mut bridge_count = 0usize;
            read_rows!(SOURCE_DECLARATION_UNITS_SQL, row, {
                let declaration = SourceDeclarationId::new(row.get(0)?);
                let key: i64 = row.get(1)?;
                let unit = required(units.get(&key), "declaration unit")?;
                if declaration.index() >= source.declaration_count() {
                    return Err(StoreError::new("C++ unit bridge has no declaration"));
                }
                declaration_units
                    .entry(declaration)
                    .or_default()
                    .push(unit.clone());
                bridge_count += 1;
            });
            if bridge_count != expected_bridges {
                return Err(StoreError::new(format!(
                    "incomplete C++ declaration bridges: {declaration_units:?}"
                )));
            }
            if !keep_going() {
                return Ok(None);
            }
            Ok(Some(StoredCppSourceFacts {
                source,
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
    use crate::analyzer::store::source_facts::cpp_publication::{
        declaration_presence, encode_arena,
    };
    use brokk_bifrost_core::analyzer::model::CppTemplateTerm;
    use brokk_bifrost_core::cancellation::CancellationToken;

    fn expression() -> CppTemplateExpression {
        CppTemplateExpression {
            text: "int, Foo<T>".into(),
            term: CppTemplateTerm::Node {
                kind: "list".into(),
                children: vec![
                    CppTemplateTerm::Atom {
                        kind: "type".into(),
                        text: "int".into(),
                    },
                    CppTemplateTerm::Node {
                        kind: "template".into(),
                        children: vec![CppTemplateTerm::Parameter("T".into())],
                    },
                ],
            },
        }
    }

    fn guards() -> CppGuardSet {
        CppGuardSet::new(
            vec![
                CppGuardNode::Defined("X".into()),
                CppGuardNode::Constant(true),
                CppGuardNode::All(vec![0, 1]),
            ],
            vec![2],
        )
    }

    fn name(path: &[&str], absolute: bool) -> StructuredTypeName {
        StructuredTypeName::new(
            path.iter().map(|part| (*part).to_owned()).collect(),
            vec!["ns".into()],
            absolute,
        )
        .unwrap()
    }

    /// Two declarations that together use every arena family and every
    /// present-versus-empty distinction the layout makes.
    fn sample() -> CppSourceFacts {
        let mut alias = CppDeclarationSourceFact::new(SourceDeclarationId::new(0));
        alias.alias_target = Some(CppStructuredAliasTarget::Named {
            components: vec!["a".into(), "b".into()],
            global: true,
            arguments: Some(vec![expression()]),
        });
        alias.alias_target_text = Some("::a::b<int, Foo<T>>".into());
        alias.written_owner = vec!["owner".into()];
        alias.member_usings = vec![CppMemberUsingFact {
            member: "m".into(),
            scope: vec!["base".into()],
        }];
        alias.bases = vec![
            CppBaseSpecifierFact {
                absolute: false,
                components: vec!["Base".into()],
                is_virtual: true,
                access: CppAccessSpecifier::Protected,
            },
            CppBaseSpecifierFact {
                absolute: true,
                components: vec!["a".into(), "Other".into()],
                is_virtual: false,
                access: CppAccessSpecifier::Unknown,
            },
        ];
        alias.callable_activation = Some(7);
        alias.callable_guard_completion_byte = Some(0);
        alias.flattened_macro_namespace = Some(Vec::new());
        alias.file_scope_alias = Some(CppFileScopeAliasFact {
            name: "n".into(),
            target: "t".into(),
            namespace: None,
        });
        alias.guard_requirements = Some(guards());

        let mut callable = CppDeclarationSourceFact::new(SourceDeclarationId::new(1));
        callable.field_type = Some(CppDeclaredFieldTypeFact {
            type_text: "std::vector<int>".into(),
            indirection: 1,
            binds_indirectly: true,
            template_arguments: Some(vec![expression()]),
        });
        callable.callable_comparable_shapes = Some(vec![
            CppComparableSlot::Shape(CppComparableParameter::new(
                vec![
                    CppComparableNode::Named {
                        name: name(&["int"], false),
                        primitive: true,
                        konst: true,
                        volatil: false,
                    },
                    CppComparableNode::Pointer {
                        inner: 0,
                        konst: false,
                        volatil: true,
                    },
                    CppComparableNode::Generic {
                        base: 0,
                        arguments: vec![1, 0],
                    },
                    CppComparableNode::Reference { inner: 2 },
                    CppComparableNode::Array { inner: 3 },
                ],
                4,
            )),
            CppComparableSlot::Ellipsis,
            CppComparableSlot::Unstructured,
        ]);
        callable.callable_guards = Some(CppGuardSet::new(Vec::new(), Vec::new()));
        // A present, empty list differs from an absent one.
        let mut empty = CppDeclarationSourceFact::new(SourceDeclarationId::new(2));
        empty.field_type = Some(CppDeclaredFieldTypeFact {
            type_text: "int".into(),
            indirection: 0,
            binds_indirectly: false,
            template_arguments: Some(Vec::new()),
        });
        empty.callable_comparable_shapes = Some(Vec::new());
        CppSourceFacts {
            object_macro_probes: Some(vec!["ALPHA".into(), "OMEGA".into()]),
            includes: vec![CppIncludeFact {
                declaration: SourceOccurrenceId::new(0),
                target: SourceOccurrenceId::new(1),
                path: "a.h".into(),
                quoted: true,
            }],
            declarations: vec![alias, callable, empty],
            using_namespaces: vec![(SourceOccurrenceId::new(2), "std".into())],
            namespace_aliases: vec![
                CppNamespaceAliasFact {
                    occurrence: SourceOccurrenceId::new(3),
                    name: "fs".into(),
                    target: Some(vec!["std".into(), "filesystem".into()]),
                    target_global: true,
                    namespace: vec!["outer".into()],
                    block: Some(SourceOccurrenceId::new(4)),
                    guards: Some(guards()),
                },
                CppNamespaceAliasFact {
                    occurrence: SourceOccurrenceId::new(5),
                    name: "splice".into(),
                    target: None,
                    target_global: false,
                    namespace: Vec::new(),
                    block: None,
                    guards: None,
                },
            ],
            expressions: Vec::new(),
            statement_facts: Default::default(),
        }
    }

    fn encoded(facts: &CppSourceFacts) -> Value {
        encode_arena(facts, &CancellationToken::new()).unwrap()
    }

    /// What a declaration row alone rebuilds: no arena parts.
    fn row_only(fact: &CppDeclarationSourceFact) -> CppDeclarationSourceFact {
        let mut row = CppDeclarationSourceFact {
            member_usings: Vec::new(),
            bases: Vec::new(),
            callable_comparable_shapes: None,
            ..fact.clone()
        };
        DeclarationContext::decode(&json!([null, null, null, null, null, null, null, null]))
            .unwrap()
            .install(&mut row);
        if let Some(field) = &mut row.field_type {
            field.template_arguments = None;
        }
        if let Some(CppStructuredAliasTarget::Named {
            components,
            arguments,
            ..
        }) = &mut row.alias_target
        {
            components.clear();
            *arguments = None;
        }
        row
    }

    fn rebuild(facts: &CppSourceFacts, payload: &Value) -> Result<CppSourceFacts> {
        let CppArena {
            includes,
            using_namespaces,
            namespace_aliases,
            mut declarations,
            object_macro_probes,
        } = decode_arena(payload)?;
        let mut rebuilt = CppSourceFacts {
            object_macro_probes: Some(object_macro_probes),
            includes,
            using_namespaces,
            namespace_aliases,
            ..CppSourceFacts::default()
        };
        for fact in &facts.declarations {
            let mut row = row_only(fact);
            declarations
                .remove(&fact.declaration.get())
                .ok_or_else(|| StoreError::corrupt("missing declaration entry"))?
                .install(&mut row, declaration_presence(fact))?;
            rebuilt.declarations.push(row);
        }
        assert!(declarations.is_empty());
        Ok(rebuilt)
    }

    #[test]
    fn arena_round_trips_every_family_and_keeps_empty_distinct_from_absent() {
        let facts = sample();
        assert_eq!(rebuild(&facts, &encoded(&facts)).unwrap(), facts);
        let empty = CppSourceFacts {
            object_macro_probes: Some(Vec::new()),
            ..Default::default()
        };
        assert_eq!(rebuild(&empty, &encoded(&empty)).unwrap(), empty);
    }

    #[test]
    fn corrupt_arenas_are_rejected_without_panicking() {
        let facts = sample();
        let good = encoded(&facts);
        let mut cases: Vec<(&str, &str, Value)> = vec![
            ("top-level arity", "", json!([[], [], [], []])),
            ("probe element type", "/4/0", json!(1)),
            ("probes unsorted", "/4", json!(["Z", "A"])),
            ("probes duplicate", "/4", json!(["A", "A"])),
            ("include arity", "/0/0", json!([0, 1, "a.h"])),
            ("include quoting is not a boolean", "/0/0/3", json!(1)),
            ("negative occurrence", "/1/0/0", json!(-1)),
            ("alias target type", "/2/0/2", json!(7)),
            ("alias target component type", "/2/0/2/0", json!(7)),
            ("alias target present and empty", "/2/0/2", json!([])),
            ("alias global is not a boolean", "/2/0/3", json!("yes")),
            ("alias block type", "/2/0/5", json!("block")),
            ("guard node kind", "/2/0/6/1/0/0", json!(99)),
            ("guard node payload type", "/2/0/6/1/0/1", json!(3)),
            ("guard node text on a constant", "/2/0/6/1/1/1", json!("x")),
            ("guard child is not earlier", "/2/0/6/1/2/1", json!([0, 2])),
            (
                "guard child is referenced twice",
                "/2/0/6/1/2/1",
                json!([0, 0]),
            ),
            ("guard root outside the nodes", "/2/0/6/0", json!([9])),
            ("declaration entry arity", "/3/0", json!([0])),
            ("declaration id type", "/3/0/0", json!("zero")),
            ("alias component type", "/3/0/1/0", json!(1)),
            ("member using arity", "/3/0/2/0", json!(["m"])),
            ("base access tag", "/3/0/3/0/2", json!(9)),
            ("base virtual flag", "/3/0/3/0/0", json!(2)),
            ("context arity", "/3/0/5", json!([])),
            ("context completion byte", "/3/0/5/5", json!(-1)),
            ("file alias arity", "/3/0/5/4", json!(["n", "t"])),
            ("flattened namespace type", "/3/0/5/3", json!("ns")),
            ("shape kind", "/3/1/4/0/0", json!(9)),
            ("shape arity", "/3/1/4/1", json!([1, 2])),
            ("shape without nodes", "/3/1/4/0", json!([0, 0, []])),
            ("shape root outside the nodes", "/3/1/4/0/1", json!(9)),
            ("node kind", "/3/1/4/0/2/0/0", json!(9)),
            ("node arity", "/3/1/4/0/2/1", json!([1, 0, false])),
            ("pointer link outside the nodes", "/3/1/4/0/2/1/1", json!(9)),
            ("generic base outside the nodes", "/3/1/4/0/2/2/1", json!(9)),
            (
                "generic argument outside the nodes",
                "/3/1/4/0/2/2/2",
                json!([0, 9]),
            ),
            ("named node without a path", "/3/1/4/0/2/0/1", json!([])),
            (
                "named node with an empty component",
                "/3/1/4/0/2/0/1",
                json!([""]),
            ),
            ("template expression arity", "/3/1/6/0", json!(["x"])),
            ("template without terms", "/3/1/6/0/1", json!([])),
            ("template parent not earlier", "/3/1/6/0/1/1/1", json!(5)),
            (
                "template term is its own parent",
                "/3/1/6/0/1/1/1",
                json!(1),
            ),
            ("second template root", "/3/1/6/0/1/1/1", Value::Null),
            ("template term kind", "/3/1/6/0/1/0/0", json!(7)),
            ("template atom without text", "/3/1/6/0/1/1/2", Value::Null),
            (
                "template parameter with an atom kind",
                "/3/1/6/0/1/1/0",
                json!(0),
            ),
            ("template text type", "/3/1/6/0/0", json!(1)),
        ];
        cases.push((
            "duplicate declaration entry",
            "/3/-",
            good.pointer("/3/0").unwrap().clone(),
        ));
        for (label, pointer, replacement) in cases {
            let mut payload = good.clone();
            if pointer.is_empty() {
                payload = replacement;
            } else if let Some(array) = pointer
                .strip_suffix("/-")
                .and_then(|parent| payload.pointer_mut(parent))
                .and_then(Value::as_array_mut)
            {
                array.push(replacement);
            } else {
                *payload
                    .pointer_mut(pointer)
                    .unwrap_or_else(|| panic!("{label}: no value at {pointer}")) = replacement;
            }
            let error = rebuild(&facts, &payload)
                .expect_err(&format!("{label}: corrupt arena was accepted"));
            assert!(error.is_corrupt(), "{label}: {error:?}");
        }
    }

    #[test]
    fn presence_columns_must_agree_with_the_arena_lists() {
        let facts = sample();
        let payload = encoded(&facts);
        type Case = (usize, fn(&mut DeclarationPresence), bool);
        let cases: [Case; 6] = [
            // Absent per the row but listed in the arena.
            (0, |presence| presence.alias_arguments = false, true),
            (1, |presence| presence.field_arguments = false, true),
            (1, |presence| presence.callable_shapes = false, true),
            // Promised by the row for a declaration that cannot hold one.
            (0, |presence| presence.field_arguments = true, true),
            // Present and empty, or absent and empty, are both consistent.
            (2, |presence| presence.field_arguments = false, false),
            (2, |presence| presence.callable_shapes = false, false),
        ];
        for (declaration, change, rejected) in cases {
            let fact = &facts.declarations[declaration];
            let mut presence = declaration_presence(fact);
            change(&mut presence);
            let entry = decode_arena(&payload)
                .unwrap()
                .declarations
                .remove(&fact.declaration.get())
                .unwrap();
            let result = entry.install(&mut row_only(fact), presence);
            assert_eq!(result.is_err(), rejected, "declaration {declaration}");
            if let Err(error) = result {
                assert!(error.is_corrupt(), "{error:?}");
            }
        }
    }
}
