//! Exact selected projection from native definition semantics to parsed units.

use rusqlite::OptionalExtension;
use std::collections::BTreeSet;

use crate::hash::HashSet;

use crate::CancellationToken;
use crate::analyzer::resolution::lexical_definition::LexicalDefinition;
use crate::analyzer::resolution::{ResolutionLocalKey, SelectedResolutionMountOrdinal};
use crate::analyzer::{DeclarationKind, Range};

use super::resolution::{json_pair_array, with_resolution_read_progress_handler};
use super::resolution_selection::{SELECTED_MOUNT_PAGE_ROWS, SelectedResolutionMountInventory};
use super::{HydratedCandidateRow, Result, StoreError, hydrate_candidate_rows};

#[doc(hidden)]
pub enum SelectedDefinitionUnitReadOutcome {
    Ready(
        Box<
            [(
                SelectedResolutionMountOrdinal,
                ResolutionLocalKey,
                HydratedCandidateRow,
            )],
        >,
    ),
    Cancelled,
}

pub(crate) enum SelectedDefinitionSemanticReadOutcome {
    Ready(Box<[(ResolutionLocalKey, HydratedCandidateRow)]>),
    Cancelled,
    Unavailable,
}

/// One source declaration behind a native definition semantic.
///
/// A value binder gets a lexical kind and a stored identifier from the parser
/// and no `CodeUnit`; an item the parser can name gets a `CodeUnit` and no
/// lexical kind. An item the parser cannot name gets neither: an associated
/// item of an `impl` whose self type is not a declarable path (`impl Output
/// for usize`, `impl PartialEq for dyn Lut`), an item inside a macro token
/// tree, or a second item declared under a different `cfg`. The declaration
/// row and the native bridge exist for all three, so this reader answers for
/// all three and the caller decides what each one means to it.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum SelectedDeclarationDefinition {
    Lexical(LexicalDefinition),
    /// The declaration's own source range. There is no stored identifier and
    /// no lexical kind to report, because the parser published neither.
    WithoutUnit(Range),
    /// A nameless authored module whose identity comes from its selected mount.
    Module(Range),
}

#[doc(hidden)]
pub enum SelectedLexicalDefinitionReadOutcome {
    Ready(
        Vec<(
            SelectedResolutionMountOrdinal,
            ResolutionLocalKey,
            SelectedDeclarationDefinition,
        )>,
    ),
    Cancelled,
}

// Requests are bounded and every declaration/occurrence join uses canonical
// keys. Source ranges and spelling are presentation, never lookup predicates.
// `lexical_kind` and `lexical_identifier` are read, not filtered on: a
// declaration that carries neither is an item with no `CodeUnit`, which is a
// projection this reader must answer rather than drop.
pub(super) const SELECTED_LEXICAL_DEFINITIONS_SQL: &str = "SELECT json_extract(request.value, '$[0]'), json_extract(request.value, '$[1]'),
            declaration.lexical_kind, declaration.lexical_identifier,
            declaration.start_byte, declaration.end_byte,
            declaration.start_line, declaration.end_line,
            declaration.name_start_byte, declaration.name_end_byte,
            declaration.name_start_line, declaration.name_end_line,
            declaration.name_occurrence_id IS NULL,
            semantic.namespace
     FROM json_each(?1) AS request
     CROSS JOIN temp.selected_resolution_mounts AS mount
       ON mount.mount_ordinal = json_extract(request.value, '$[0]')
     CROSS JOIN main.resolution_fragment_interiors AS interior
       ON interior.blob_id = mount.blob_id
      AND interior.lang = mount.storage_language
      AND interior.semantic_language = mount.semantic_language
      AND interior.producer_epoch = mount.producer_epoch
      AND interior.interior_digest = mount.interior_digest
      AND interior.publication_state = 'complete'
     CROSS JOIN main.source_fact_manifests AS source
       ON source.blob_id = interior.blob_id AND source.publication_state = 'complete'
     CROSS JOIN main.resolution_semantic_sites AS semantic
       ON semantic.blob_id = interior.blob_id
      AND semantic.semantic_role = 'definition' AND semantic.semantic_key = json_extract(request.value, '$[1]')
     CROSS JOIN main.source_native_declaration_bridges AS bridge
       ON bridge.blob_id = semantic.blob_id AND bridge.source_site = semantic.source_site
     CROSS JOIN main.source_declarations AS declaration
       ON declaration.blob_id = bridge.blob_id
      AND declaration.declaration_id = bridge.declaration_id
     WHERE declaration.name_occurrence_id IS NOT NULL
        OR json_extract(request.value, '$[2]')";

/// The hydrated `code_units` columns every selected unit reader projects, in
/// the order `candidate_row_from_row` reads them.
pub(super) const SELECTED_UNIT_COLUMNS: &str =
    "keys.blob_oid, units.lang, units.unit_key, units.kind,
     units.short_name, units.content_qualifier, units.signature,
     units.synthetic, units.is_type_alias, units.top_level_ordinal,
     units.in_declarations, units.in_definition_lookup,
     units.fq_anchor_kind, units.fq_anchor_pop,
     units.fq_package_tail_segments, units.fq_segment_count,
     units.exact_fqn_tail, units.fq_segment_bytes,
     units.normalized_fqn_tail, keys.parse_variant AS parse_variant";

/// The mount and interior joins every request-driven selected reader opens.
const SELECTED_REQUEST_INTERIOR_JOINS: &str = "FROM json_each(?1) AS request
     CROSS JOIN temp.selected_resolution_mounts AS mount
       ON mount.mount_ordinal = json_extract(request.value, '$[0]')
     CROSS JOIN main.resolution_fragment_interiors AS interior
       ON interior.blob_id = mount.blob_id
      AND interior.lang = mount.storage_language
      AND interior.semantic_language = mount.semantic_language
      AND interior.producer_epoch = mount.producer_epoch
      AND interior.interior_digest = mount.interior_digest
      AND interior.publication_state = 'complete'";

/// Exact requested definition coordinates drive hydration independently of
/// unrelated units in the same blob or mounts elsewhere in the selection.
/// Both hydration readers order by the JSON array's rowid. The caller sorts
/// coordinates before serialization, so SQLite can stream their order without
/// sorting extracted JSON values again.
#[doc(hidden)]
pub static SELECTED_DEFINITION_UNITS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
            "SELECT {SELECTED_UNIT_COLUMNS}, json_extract(request.value, '$[0]'), json_extract(request.value, '$[1]')
                     {SELECTED_REQUEST_INTERIOR_JOINS}
                     CROSS JOIN main.resolution_definition_unit_crosswalks AS crosswalk
                       ON crosswalk.blob_id = interior.blob_id
                      AND crosswalk.definition_semantic_key = json_extract(request.value, '$[1]')
                     CROSS JOIN main.code_units AS units
                       ON units.blob_id = crosswalk.blob_id
                      AND units.unit_key = crosswalk.unit_key
                     CROSS JOIN main.blobs AS keys
                       ON keys.id = units.blob_id
                     CROSS JOIN main.blob_meta AS meta
                       ON meta.blob_id = units.blob_id
                     WHERE units.in_declarations = 1
                       AND {}
                     ORDER BY request.rowid",
            super::PARSED_BLOB_COMPLETE_CONDITION
        )
    },
);

/// The same projection reached through the source declaration a definition
/// bridges to, rather than through the definition-to-unit crosswalk.
///
/// `resolution_definition_unit_crosswalks` is injective on `unit_key`: it
/// answers both directions, and the unit-to-definition direction needs one
/// definition per unit. The parser's own `source_declaration_units` relation
/// is not injective, and two declarations that share one `CodeUnit` are
/// ordinary Rust source: `pub fn value` twice in one `impl`, or the same item
/// declared under two `cfg`s. The first of them claims the crosswalk row and
/// the rest have none, so this reader answers the same question from the
/// relation that kept every link.
pub(super) static SELECTED_DECLARATION_UNITS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            "SELECT {SELECTED_UNIT_COLUMNS}, json_extract(request.value, '$[0]'), json_extract(request.value, '$[1]')
                     {SELECTED_REQUEST_INTERIOR_JOINS}
                     CROSS JOIN main.source_fact_manifests AS source
                       ON source.blob_id = interior.blob_id
                      AND source.publication_state = 'complete'
                     CROSS JOIN main.resolution_semantic_sites AS semantic
                       ON semantic.blob_id = interior.blob_id
                      AND semantic.semantic_role = 'definition'
                      AND semantic.semantic_key = json_extract(request.value, '$[1]')
                     CROSS JOIN main.source_native_declaration_bridges AS bridge
                       ON bridge.blob_id = semantic.blob_id
                      AND bridge.source_site = semantic.source_site
                     CROSS JOIN main.source_declaration_units AS link
                       ON link.blob_id = bridge.blob_id
                      AND link.declaration_id = bridge.declaration_id
                     CROSS JOIN main.code_units AS units
                       ON units.blob_id = link.blob_id
                      AND units.unit_key = link.unit_key
                     CROSS JOIN main.blobs AS keys
                       ON keys.id = units.blob_id
                     CROSS JOIN main.blob_meta AS meta
                       ON meta.blob_id = units.blob_id
                     WHERE units.in_declarations = 1
                       AND {}
                     ORDER BY request.rowid",
            super::PARSED_BLOB_COMPLETE_CONDITION
        )
    });

/// The `CodeUnit` of the crate-declared macro item one staged capsule
/// definition lowered.
///
/// A capsule parses its invocation at the host file's byte offsets, so the
/// definition it stages for an item sits at the byte range where declaration
/// replay recorded that item's name, and replay's declaration carries the
/// item's `CodeUnit`. Only an item the crate declared
/// (`rust_resolution_unit_summary_generated_names`, a cross-file passthrough whose rules expand to
/// their arguments) is linked: a capsule lowers an invocation's arguments, not
/// its transcriber's output, so for any other macro the staged item and the
/// item the expansion really declares are not known to be the same one.
///
/// `?1` is the host mount, `?2`/`?3` the staged semantic's key and shared id,
/// `?4` the definition role code.
pub(super) static SELECTED_MACRO_ITEM_UNIT_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            "SELECT DISTINCT {SELECTED_UNIT_COLUMNS}
             FROM temp.selected_resolution_stage_semantics AS staged
             CROSS JOIN temp.selected_resolution_mounts AS mount
               ON mount.mount_ordinal = staged.host_ordinal
             CROSS JOIN main.resolution_unit_summary_members AS member
                 INDEXED BY resolution_unit_summary_members_path
               ON member.rel_path = mount.persisted_relative_path
             CROSS JOIN temp.selected_unit_member_blobs AS attachment
               ON attachment.summary_id = member.summary_id
              AND attachment.member_ordinal = member.member_ordinal
              AND attachment.blob_id = mount.blob_id
             CROSS JOIN temp.selected_rust_unit_summaries AS selected
               ON selected.summary_id = member.summary_id
             CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
                 INDEXED BY rust_resolution_unit_summary_generated_names_declaration
               ON item.summary_id = member.summary_id
              AND item.member_ordinal = member.member_ordinal
             CROSS JOIN main.source_declarations AS declaration
               ON declaration.blob_id = attachment.blob_id
              AND declaration.declaration_id = item.declaration_id
              AND declaration.name_start_byte = staged.start_byte
              AND declaration.name_end_byte = staged.end_byte
             CROSS JOIN main.source_declaration_units AS link
               ON link.blob_id = declaration.blob_id
              AND link.declaration_id = declaration.declaration_id
             CROSS JOIN main.code_units AS units
               ON units.blob_id = link.blob_id
              AND units.unit_key = link.unit_key
             CROSS JOIN main.blobs AS keys
               ON keys.id = units.blob_id
             CROSS JOIN main.blob_meta AS meta
               ON meta.blob_id = units.blob_id
             WHERE staged.host_ordinal = ?1
               AND staged.semantic_key IS ?2 AND staged.semantic_shared IS ?3
               AND staged.role = ?4
               AND units.in_declarations = 1
               AND {}",
            super::PARSED_BLOB_COMPLETE_CONDITION
        )
    });

#[cfg(any(test, feature = "test-support"))]
type DefinitionAvailabilityHook = (Option<i64>, Box<dyn FnOnce()>);

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SELECTED_DEFINITION_UNIT_SQL_WORK: std::cell::Cell<(u64, u64)> = const {
        std::cell::Cell::new((0, 0))
    };
    static SELECTED_LEXICAL_DEFINITION_SQL_EXECUTIONS: std::cell::Cell<u64> = const {
        std::cell::Cell::new(0)
    };
    static AFTER_DEFINITION_AVAILABILITY_FOR_TEST: std::cell::RefCell<Option<DefinitionAvailabilityHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn after_definition_availability_for_test(hook: impl FnOnce() + 'static) {
    AFTER_DEFINITION_AVAILABILITY_FOR_TEST
        .with(|slot| assert!(slot.borrow_mut().replace((None, Box::new(hook))).is_none()));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn after_definition_availability_for_blob_for_test(blob: i64, hook: impl FnOnce() + 'static) {
    AFTER_DEFINITION_AVAILABILITY_FOR_TEST.with(|slot| {
        assert!(
            slot.borrow_mut()
                .replace((Some(blob), Box::new(hook)))
                .is_none()
        );
    });
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn run_definition_availability_hook_for_test(blob: i64) {
    AFTER_DEFINITION_AVAILABILITY_FOR_TEST.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(target, _)| target.is_none_or(|expected| expected == blob))
            && let Some((_, hook)) = slot.take()
        {
            hook();
        }
    });
}

/// Executions and VM steps of the unit hydration statements only, excluding
/// request-table writes and subsequent candidate metadata hydration.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selected_definition_unit_sql_work() -> (u64, u64) {
    SELECTED_DEFINITION_UNIT_SQL_WORK.with(|work| work.replace((0, 0)))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selected_lexical_definition_sql_executions() -> u64 {
    SELECTED_LEXICAL_DEFINITION_SQL_EXECUTIONS.with(|work| work.replace(0))
}

pub(super) const SELECTED_DEFINITION_BLOB_SQL: &str = "SELECT interior.blob_id FROM temp.selected_resolution_mounts AS mount CROSS JOIN main.resolution_fragment_interiors AS interior ON interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language AND interior.semantic_language=mount.semantic_language AND interior.producer_epoch=mount.producer_epoch AND interior.interior_digest=mount.interior_digest AND interior.publication_state='complete' WHERE mount.mount_ordinal=?1";
// Hierarchy units can come from legacy crosswalks or canonical source-native
// bridges. Java publishes the latter; neither authority is a name fallback.
// Singleton owners occupy the value namespace but have their own hierarchy.
static HIERARCHY_DEFINITION_SEMANTICS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
    "SELECT {SELECTED_UNIT_COLUMNS}, definition.semantic_key
     FROM main.resolution_fragment_interiors AS interior
     JOIN (
       SELECT crosswalk.definition_semantic_key AS semantic_key, crosswalk.unit_key
       FROM main.resolution_definition_unit_crosswalks AS crosswalk
       JOIN main.resolution_semantic_sites AS semantic ON semantic.blob_id=crosswalk.blob_id AND semantic.semantic_key=crosswalk.definition_semantic_key AND semantic.semantic_role='definition' AND (semantic.namespace='type' OR EXISTS (SELECT 1 FROM main.resolution_singleton_relations AS singleton WHERE singleton.blob_id=semantic.blob_id AND singleton.declaration_site=semantic.source_site))
       WHERE crosswalk.blob_id=?1
       UNION
       SELECT semantic.semantic_key, link.unit_key
       FROM main.source_fact_manifests AS source
       JOIN main.resolution_semantic_sites AS semantic ON semantic.blob_id=source.blob_id AND semantic.semantic_role='definition' AND (semantic.namespace='type' OR EXISTS (SELECT 1 FROM main.resolution_singleton_relations AS singleton WHERE singleton.blob_id=semantic.blob_id AND singleton.declaration_site=semantic.source_site))
       JOIN main.source_native_declaration_bridges AS bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
       JOIN main.source_declaration_units AS link ON link.blob_id=bridge.blob_id AND link.declaration_id=bridge.declaration_id
       WHERE source.blob_id=?1 AND source.publication_state='complete'
     ) AS definition
     JOIN main.code_units AS units ON units.blob_id=interior.blob_id AND units.unit_key=definition.unit_key
     JOIN main.blobs AS keys ON keys.id=units.blob_id
     JOIN main.blob_meta AS meta ON meta.blob_id=units.blob_id
     WHERE interior.blob_id=?1 AND interior.{} AND interior.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang=interior.lang) AND units.in_declarations=1 AND {}
     ORDER BY definition.semantic_key", super::publication::IS_COMPLETE, super::PARSED_BLOB_COMPLETE_CONDITION)
    },
);

pub(super) static DEFINITION_SEMANTICS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
            "SELECT {SELECTED_UNIT_COLUMNS},
                            crosswalk.definition_semantic_key
                     FROM main.resolution_fragment_interiors AS interior
                     JOIN main.resolution_definition_unit_crosswalks AS crosswalk
                       ON crosswalk.blob_id = interior.blob_id
                     JOIN main.code_units AS units
                       ON units.blob_id = crosswalk.blob_id
                      AND units.unit_key = crosswalk.unit_key
                     JOIN main.blobs AS keys
                       ON keys.id = units.blob_id
                     JOIN main.blob_meta AS meta
                       ON meta.blob_id = units.blob_id
                     WHERE interior.blob_id = ?1 AND interior.publication_state = 'complete'
                       AND interior.producer_epoch = (SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang=interior.lang)
                       AND units.in_declarations = 1
                       AND {}
                     ORDER BY crosswalk.definition_semantic_key",
            super::PARSED_BLOB_COMPLETE_CONDITION,
        )
    },
);

pub(super) fn masked_blob_has_complete_interior(
    conn: &rusqlite::Connection,
    blob: i64,
) -> Result<bool> {
    Ok(conn.prepare_cached("SELECT 1 FROM main.resolution_fragment_interiors interior WHERE interior.blob_id=?1 AND interior.publication_state='complete' AND interior.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang=interior.lang)")?.exists([blob])?)
}

impl SelectedResolutionMountInventory<'_> {
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_lexical_definitions(
        &self,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedLexicalDefinitionReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedLexicalDefinitionReadOutcome::Cancelled);
        }
        // Definitions do not publish reference-site metadata. The language's
        // existing namespace classifier certifies nameless module identities;
        // every other nameless declaration remains excluded by the SQL read.
        let classifiers = self
            .namespace_definition_providers()
            .iter()
            .map(|(_, _, factory)| factory())
            .collect::<Vec<_>>();
        let mut all_rows = Vec::new();
        for page in definitions.chunks(SELECTED_MOUNT_PAGE_ROWS) {
            if cancellation.is_cancelled() {
                return Ok(SelectedLexicalDefinitionReadOutcome::Cancelled);
            }
            let semantics = page
                .iter()
                .map(|(mount, key)| {
                    let key = key.try_u32().ok_or_else(|| {
                        StoreError::corrupt(
                            "selected definition local key exceeds the semantic identity range",
                        )
                    })?;
                    Ok(crate::analyzer::resolution::SemanticId::local(
                        mount.get(),
                        key,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut modules = HashSet::default();
            for classifier in &classifiers {
                modules.extend(classifier.definitions(self, &semantics, cancellation)?);
            }
            let requests = serde_json::to_string(
                &page
                    .iter()
                    .zip(&semantics)
                    .map(|((mount, key), semantic)| {
                        (mount.get(), key.get(), modules.contains(semantic))
                    })
                    .collect::<Vec<_>>(),
            )
            .expect("integer and Boolean request tuples serialize");
            if let Some(rows) = self.selected_lexical_read_memo.borrow().get(&requests) {
                all_rows.extend(rows.iter().cloned());
                continue;
            }
            let rows =
                with_resolution_read_progress_handler(self.connection(), cancellation, |conn| {
                    let mut statement = conn.prepare_cached(SELECTED_LEXICAL_DEFINITIONS_SQL)?;
                    statement
                        .query_map([&requests], |row| {
                            let range = |offset| -> rusqlite::Result<Range> {
                                Ok(Range {
                                    start_byte: row.get(offset)?,
                                    end_byte: row.get(offset + 1)?,
                                    start_line: row.get(offset + 2)?,
                                    end_line: row.get(offset + 3)?,
                                })
                            };
                            Ok((
                                SelectedResolutionMountOrdinal::new(row.get(0)?),
                                ResolutionLocalKey::new(row.get(1)?),
                                row.get::<_, Option<String>>(2)?,
                                row.get::<_, Option<String>>(3)?,
                                range(4)?,
                                if row.get::<_, bool>(12)? {
                                    None
                                } else {
                                    Some(range(8)?)
                                },
                                row.get::<_, String>(13)?,
                            ))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .map_err(StoreError::from)
                });
            let rows = match rows {
                Ok(rows) => rows,
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                    return Ok(SelectedLexicalDefinitionReadOutcome::Cancelled);
                }
                Err(error) => return Err(error),
            };
            #[cfg(any(test, feature = "test-support"))]
            SELECTED_LEXICAL_DEFINITION_SQL_EXECUTIONS.with(|work| work.set(work.get() + 1));
            let mut projected_rows = Vec::with_capacity(rows.len());
            for (mount, definition, kind, identifier, declaration_range, name_range, namespace) in
                rows
            {
                // `source_declarations` checks that the lexical kind and the
                // lexical identifier are either both stored or both absent,
                // so the two halves cannot disagree here.
                let projected = match (kind, identifier) {
                    (Some(kind), Some(identifier)) => {
                        let kind = DeclarationKind::from_label(&kind).ok_or_else(|| {
                            StoreError::new(format!(
                                "invalid selected lexical declaration kind {kind:?}"
                            ))
                        })?;
                        // SLS chapter 2 gives type and term names distinct
                        // namespaces. The persisted semantic site already
                        // owns that distinction; present a local type binder
                        // as a type without changing source-declaration rows.
                        let kind = match (kind, namespace.as_str()) {
                            (DeclarationKind::Parameter, "type") => DeclarationKind::TypeParameter,
                            (DeclarationKind::BlockLocalItem, "type") => {
                                DeclarationKind::BlockLocalType
                            }
                            _ => kind,
                        };
                        SelectedDeclarationDefinition::Lexical(LexicalDefinition {
                            source_file: None,
                            identifier,
                            kind,
                            name_range: name_range.ok_or_else(|| {
                                StoreError::corrupt(
                                    "a selected lexical declaration has no name range",
                                )
                            })?,
                            declaration_range,
                        })
                    }
                    (None, None) if name_range.is_none() => {
                        SelectedDeclarationDefinition::Module(declaration_range)
                    }
                    (None, None) => SelectedDeclarationDefinition::WithoutUnit(declaration_range),
                    (kind, identifier) => unreachable!(
                        "a source declaration stores its lexical kind and identifier together: {kind:?}, {identifier:?}"
                    ),
                };
                projected_rows.push((mount, definition, projected));
            }
            if !cancellation.is_cancelled() {
                self.selected_lexical_read_memo
                    .borrow_mut()
                    .insert_bounded_weighed(
                        requests.clone(),
                        projected_rows.clone(),
                        requests
                            .len()
                            .saturating_add(projected_rows.len().saturating_mul(256)),
                    );
            }
            all_rows.extend(projected_rows);
        }
        if cancellation.is_cancelled() {
            return Ok(SelectedLexicalDefinitionReadOutcome::Cancelled);
        }
        Ok(SelectedLexicalDefinitionReadOutcome::Ready(all_rows))
    }

    /// Read every parser-unit crosswalk in one selected file.
    ///
    /// The caller compares the hydrated units with an analyzer-owned target;
    /// this reader deliberately stays in stored identity space and does not
    /// reconstruct a declaration from rendered names.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn selected_definition_semantics_for_mount(
        &self,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionSemanticReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedDefinitionSemanticReadOutcome::Cancelled);
        }
        let _snapshot = self.source_fact_read_lease()?;
        let Some(blob) = self
            .connection()
            .prepare_cached(SELECTED_DEFINITION_BLOB_SQL)?
            .query_row([i64::from(mount.get())], |row| row.get::<_, i64>(0))
            .optional()?
        else {
            return Ok(if cancellation.is_cancelled() {
                SelectedDefinitionSemanticReadOutcome::Cancelled
            } else {
                SelectedDefinitionSemanticReadOutcome::Unavailable
            });
        };
        self.read_definition_semantics(blob, &DEFINITION_SEMANTICS_SQL, cancellation)
    }

    /// Hydrate one immutable blob's declaration crosswalk. An overlay reader
    /// uses its masked file version to locate the persisted base explicitly.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn hierarchy_definition_semantics_for_mount(
        &self,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionSemanticReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedDefinitionSemanticReadOutcome::Cancelled);
        }
        let _snapshot = self.source_fact_read_lease()?;
        let Some(blob) = self
            .connection()
            .prepare_cached(SELECTED_DEFINITION_BLOB_SQL)?
            .query_row([i64::from(mount.get())], |row| row.get::<_, i64>(0))
            .optional()?
        else {
            return Ok(if cancellation.is_cancelled() {
                SelectedDefinitionSemanticReadOutcome::Cancelled
            } else {
                SelectedDefinitionSemanticReadOutcome::Unavailable
            });
        };
        self.read_definition_semantics(blob, &HIERARCHY_DEFINITION_SEMANTICS_SQL, cancellation)
    }

    pub(crate) fn definition_semantics_for_blob(
        &self,
        blob: i64,
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionSemanticReadOutcome> {
        self.read_definition_semantics(blob, &DEFINITION_SEMANTICS_SQL, cancellation)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_definition_semantics(
        &self,
        blob: i64,
        sql: &str,
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionSemanticReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedDefinitionSemanticReadOutcome::Cancelled);
        }
        let _snapshot = self.source_fact_read_lease()?;
        let result =
            match with_resolution_read_progress_handler(self.connection(), cancellation, |conn| {
                if !masked_blob_has_complete_interior(conn, blob)? {
                    return Ok(None);
                }
                #[cfg(any(test, feature = "test-support"))]
                run_definition_availability_hook_for_test(blob);
                let mut statement = conn.prepare_cached(sql)?;
                let rows = statement
                    .query_map([blob], |row| {
                        Ok((
                            super::candidate_row_from_row(row)?,
                            ResolutionLocalKey::new(row.get::<_, i64>(20)?),
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(statement);
                hydrate_candidate_rows(conn, rows, Some(cancellation)).map(Some)
            }) {
                Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                    return Ok(SelectedDefinitionSemanticReadOutcome::Cancelled);
                }
                Err(error) => return Err(error),
                Ok(result) => result,
            };
        let Some(result) = result else {
            return Ok(if cancellation.is_cancelled() {
                SelectedDefinitionSemanticReadOutcome::Cancelled
            } else {
                SelectedDefinitionSemanticReadOutcome::Unavailable
            });
        };
        let Some(rows) = result else {
            return Ok(SelectedDefinitionSemanticReadOutcome::Cancelled);
        };
        // The key is the catalog position and a local runtime id is the mount
        // ordinal and that position, so no caller needs the identity the
        // crosswalk also stores. `resolution_definition_unit_crosswalks`
        // keeps writing `identity_digest` and nothing reads it; the column
        // goes with the schema, which this lane does not change.
        let decoded = rows
            .into_iter()
            .map(|(row, definition)| (definition, row))
            .collect::<Vec<_>>();
        Ok(SelectedDefinitionSemanticReadOutcome::Ready(
            decoded.into_boxed_slice(),
        ))
    }

    #[doc(hidden)]
    pub fn selected_definition_units(
        &self,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionUnitReadOutcome> {
        self.selected_units_by_coordinate(
            SELECTED_DEFINITION_UNITS_SQL.as_str(),
            definitions,
            cancellation,
        )
    }

    /// The same coordinates read through the source declaration each
    /// definition bridges to.
    ///
    /// A definition whose parser unit another definition already holds the
    /// crosswalk row for has no row in `selected_definition_units` and is
    /// still an ordinary declaration with an ordinary unit. See
    /// [`SELECTED_DECLARATION_UNITS_SQL`].
    pub(crate) fn selected_declaration_units(
        &self,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionUnitReadOutcome> {
        self.selected_units_by_coordinate(
            SELECTED_DECLARATION_UNITS_SQL.as_str(),
            definitions,
            cancellation,
        )
    }

    /// All parser units linked from each source declaration. A declaration can
    /// have multiple parser-unit projections; the language analyzer selects
    /// the one whose structured identity matches the persisted semantic row.
    pub(crate) fn selected_declaration_unit_candidates(
        &self,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionUnitReadOutcome> {
        self.selected_unit_candidates_by_coordinate(
            SELECTED_DECLARATION_UNITS_SQL.as_str(),
            definitions,
            cancellation,
        )
    }

    /// See [`SELECTED_MACRO_ITEM_UNIT_SQL`]. `None` when cancelled; an empty
    /// row when the staged definition is not a crate-declared item.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(crate) fn selected_macro_item_unit(
        &self,
        host: SelectedResolutionMountOrdinal,
        definition: crate::analyzer::resolution::SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<Option<HydratedCandidateRow>>> {
        let (key, shared) = super::resolution_stage::lexical::semantic_cells(definition);
        let result =
            with_resolution_read_progress_handler(self.connection(), cancellation, |conn| {
                let rows = conn
                    .prepare_cached(SELECTED_MACRO_ITEM_UNIT_SQL.as_str())?
                    .query_map(
                        rusqlite::params![
                            i64::from(host.get()),
                            key,
                            shared,
                            super::resolution_prepare::resolution_rows::semantic_role_code(
                                crate::analyzer::resolution::LoweredSemanticRole::Definition
                            )
                        ],
                        super::candidate_row_from_row,
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                hydrate_candidate_rows(conn, rows, Some(cancellation))
            })?;
        let Some(mut rows) = result else {
            return Ok(None);
        };
        assert!(
            rows.len() <= 1,
            "one staged definition names one crate-declared item: {definition:?}"
        );
        Ok(Some(rows.pop()))
    }

    fn selected_units_by_coordinate(
        &self,
        sql: &str,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionUnitReadOutcome> {
        let outcome = self.read_selected_units_by_coordinate(sql, definitions, cancellation)?;
        if let SelectedDefinitionUnitReadOutcome::Ready(rows) = &outcome
            && rows.len() > definitions.len()
        {
            return Err(StoreError::new(
                "selected definition projection returned duplicate parser units",
            ));
        }
        Ok(outcome)
    }

    fn selected_unit_candidates_by_coordinate(
        &self,
        sql: &str,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionUnitReadOutcome> {
        self.read_selected_units_by_coordinate(sql, definitions, cancellation)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_selected_units_by_coordinate(
        &self,
        sql: &str,
        definitions: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedDefinitionUnitReadOutcome> {
        if cancellation.is_cancelled() {
            return Ok(SelectedDefinitionUnitReadOutcome::Cancelled);
        }
        // Ascending json_each rowid preserves this coordinate order in both
        // hydration queries, including across pages.
        let requests = definitions.iter().copied().collect::<BTreeSet<_>>();
        if requests.len() != definitions.len() {
            return Err(StoreError::new(
                "selected definition projection received duplicate coordinates",
            ));
        }
        let requests = requests.into_iter().collect::<Vec<_>>();
        let projection = if sql == SELECTED_DEFINITION_UNITS_SQL.as_str() {
            0
        } else {
            debug_assert_eq!(sql, SELECTED_DECLARATION_UNITS_SQL.as_str());
            1
        };
        let memo_key = (projection, requests.clone());
        if let Some(rows) = self.selected_unit_read_memo.borrow().get(&memo_key) {
            return Ok(SelectedDefinitionUnitReadOutcome::Ready(
                rows.clone().into_boxed_slice(),
            ));
        }
        let mut all_rows = Vec::new();
        for page in requests.chunks(SELECTED_MOUNT_PAGE_ROWS) {
            if cancellation.is_cancelled() {
                return Ok(SelectedDefinitionUnitReadOutcome::Cancelled);
            }
            let requests = json_pair_array(
                page.iter()
                    .map(|(mount, key)| (i64::from(mount.get()), key.get())),
            );
            let result =
                with_resolution_read_progress_handler(self.connection(), cancellation, |conn| {
                    let mut statement = conn.prepare_cached(sql)?;
                    // Cached statements retain VM counters across uses; each page
                    // measures only this execution, as it did when every
                    // statement was freshly prepared.
                    #[cfg(any(test, feature = "test-support"))]
                    statement.reset_status(rusqlite::StatementStatus::VmStep);
                    let rows = statement
                        .query_map([&requests], |row| {
                            Ok((
                                super::candidate_row_from_row(row)?,
                                (
                                    SelectedResolutionMountOrdinal::new(row.get::<_, u32>(20)?),
                                    ResolutionLocalKey::new(row.get::<_, i64>(21)?),
                                ),
                            ))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    #[cfg(any(test, feature = "test-support"))]
                    SELECTED_DEFINITION_UNIT_SQL_WORK.with(|work| {
                        let (executions, steps) = work.get();
                        work.set((
                            executions + 1,
                            steps
                                + u64::try_from(
                                    statement.get_status(rusqlite::StatementStatus::VmStep),
                                )
                                .expect("SQLite VM steps are nonnegative"),
                        ));
                    });
                    drop(statement);
                    hydrate_candidate_rows(conn, rows, Some(cancellation))
                })?;
            let Some(rows) = result else {
                return Ok(SelectedDefinitionUnitReadOutcome::Cancelled);
            };
            all_rows.extend(rows);
            if cancellation.is_cancelled() {
                return Ok(SelectedDefinitionUnitReadOutcome::Cancelled);
            }
        }
        let rows = all_rows
            .into_iter()
            .map(|(row, (mount, definition))| (mount, definition, row))
            .collect::<Vec<_>>();
        if !cancellation.is_cancelled() {
            // The cap is shared by exact requests. Large hydration results
            // are charged by an intentionally conservative per-row estimate.
            self.selected_unit_read_memo
                .borrow_mut()
                .insert_bounded_weighed(
                    memo_key,
                    rows.clone(),
                    requests
                        .len()
                        .saturating_mul(32)
                        .saturating_add(rows.len().saturating_mul(1024)),
                );
        }
        Ok(SelectedDefinitionUnitReadOutcome::Ready(
            rows.into_boxed_slice(),
        ))
    }
}

#[cfg(test)]
mod masked_base_tests {
    use super::*;

    #[test]
    fn masked_base_requires_a_complete_current_interior_even_when_empty() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY, producer_epoch TEXT); CREATE TABLE resolution_fragment_interiors(blob_id INTEGER, lang TEXT, producer_epoch TEXT, publication_state TEXT); INSERT INTO resolution_producer_epochs VALUES('rust','current');").unwrap();
        assert!(!masked_blob_has_complete_interior(&conn, 1).unwrap());
        conn.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(1,'rust','current','incomplete')",
            [],
        )
        .unwrap();
        assert!(!masked_blob_has_complete_interior(&conn, 1).unwrap());
        conn.execute("UPDATE resolution_fragment_interiors SET publication_state='complete', producer_epoch='old'", []).unwrap();
        assert!(!masked_blob_has_complete_interior(&conn, 1).unwrap());
        conn.execute(
            "UPDATE resolution_fragment_interiors SET producer_epoch='current'",
            [],
        )
        .unwrap();
        assert!(masked_blob_has_complete_interior(&conn, 1).unwrap());
    }
}
