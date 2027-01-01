//! Persistence for the canonical source-owned facts of one parsed blob.
//!
//! The rows in this module are deliberately content-local.  Source occurrence
//! ids and structural node ids are arena indices from the prepared file; the
//! only external ids are the already-prepared code-unit keys in the
//! declaration bridge.

use super::Result;
use super::StoreError;
use super::usize_to_i64;

use crate::CancellationToken;

use brokk_bifrost_store_api::language_adapter::SourceFactWriterKind;
use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::structural_vocabulary::STRUCTURAL_FACTS_VERSION;

use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;

use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationBoundary;
use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind;
use brokk_bifrost_core::analyzer::rust_facts::RustDeclarationPropertyFact;
use brokk_bifrost_core::analyzer::rust_facts::RustValueConstructorProperties;

use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId;

use brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance;

use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
use brokk_bifrost_core::analyzer::source_facts::SourceImportId;

use brokk_bifrost_core::analyzer::structural::callable::CalleeSpelling;
use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;

use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

#[cfg(any(test, feature = "test-support"))]
use rusqlite::Connection;

use rusqlite::OptionalExtension;
use rusqlite::Transaction;
use rusqlite::params;

pub(crate) const SOURCE_OCCURRENCE_ARENA_SPANS_JSON_SQL: &str =
    "SELECT json(spans) FROM source_occurrence_arenas WHERE blob_id = ?1";

pub(crate) type OccurrenceArenaByteSpans = Vec<Option<(usize, usize)>>;

pub(crate) fn decode_occurrence_arena_byte_spans(
    spans_json: &str,
) -> Result<OccurrenceArenaByteSpans> {
    use serde::de::{IgnoredAny, SeqAccess, Visitor};
    use serde::{Deserialize, Deserializer};
    use std::fmt;

    struct Number(Option<usize>);
    impl<'de> Deserialize<'de> for Number {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Number;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a nonnegative integer")
                }
                fn visit_u64<E: serde::de::Error>(self, n: u64) -> std::result::Result<Number, E> {
                    Ok(Number(usize::try_from(n).ok()))
                }
                fn visit_i64<E: serde::de::Error>(self, n: i64) -> std::result::Result<Number, E> {
                    Ok(Number(usize::try_from(n).ok()))
                }
                fn visit_u128<E: serde::de::Error>(
                    self,
                    n: u128,
                ) -> std::result::Result<Number, E> {
                    Ok(Number(usize::try_from(n).ok()))
                }
                fn visit_i128<E: serde::de::Error>(
                    self,
                    n: i128,
                ) -> std::result::Result<Number, E> {
                    Ok(Number(usize::try_from(n).ok()))
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Number, E> {
                    Ok(Number(None))
                }
                fn visit_bool<E: serde::de::Error>(
                    self,
                    _: bool,
                ) -> std::result::Result<Number, E> {
                    Ok(Number(None))
                }
                fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<Number, E> {
                    Ok(Number(None))
                }
                fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Number, E> {
                    Ok(Number(None))
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Number, A::Error> {
                    while a.next_element::<IgnoredAny>()?.is_some() {}
                    Ok(Number(None))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Number, A::Error> {
                    while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    Ok(Number(None))
                }
            }
            d.deserialize_any(V)
        }
    }
    struct Slot(Option<(usize, usize)>);
    impl<'de> Deserialize<'de> for Slot {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Slot;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("an occurrence span")
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Slot, A::Error> {
                    let x = a.next_element::<Number>()?.and_then(|n| n.0);
                    let y = a.next_element::<Number>()?.and_then(|n| n.0);
                    while a.next_element::<IgnoredAny>()?.is_some() {}
                    Ok(Slot(x.zip(y)))
                }
                fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<Slot, E> {
                    Ok(Slot(None))
                }
                fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Slot, E> {
                    Ok(Slot(None))
                }
                fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Slot, E> {
                    Ok(Slot(None))
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Slot, E> {
                    Ok(Slot(None))
                }
                fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<Slot, E> {
                    Ok(Slot(None))
                }
                fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Slot, E> {
                    Ok(Slot(None))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Slot, A::Error> {
                    while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    Ok(Slot(None))
                }
            }
            d.deserialize_any(V)
        }
    }
    struct Spans(Vec<Option<(usize, usize)>>);
    impl<'de> Deserialize<'de> for Spans {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Spans;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("an occurrence arena array")
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut a: A,
                ) -> std::result::Result<Spans, A::Error> {
                    let mut out = Vec::with_capacity(a.size_hint().unwrap_or(0));
                    while let Some(slot) = a.next_element::<Slot>()? {
                        out.push(slot.0)
                    }
                    Ok(Spans(out))
                }
            }
            d.deserialize_seq(V)
        }
    }
    serde_json::from_str::<Spans>(spans_json)
        .map(|spans| spans.0)
        .map_err(|error| StoreError::corrupt(format!("invalid occurrence arena JSON: {error}")))
}

pub(crate) fn load_occurrence_arena_byte_spans(
    conn: &rusqlite::Connection,
    blob_id: i64,
) -> Result<Option<OccurrenceArenaByteSpans>> {
    let json = conn
        .prepare_cached(SOURCE_OCCURRENCE_ARENA_SPANS_JSON_SQL)?
        .query_row([blob_id], |row| row.get::<_, String>(0))
        .optional()?;
    json.map(|json| decode_occurrence_arena_byte_spans(&json))
        .transpose()
}

pub(crate) fn lookup_occurrence_byte_span(
    spans: &[Option<(usize, usize)>],
    occurrence_id: i64,
    context: &str,
) -> Result<(usize, usize)> {
    usize::try_from(occurrence_id)
        .ok()
        .and_then(|index| spans.get(index).copied().flatten())
        .ok_or_else(|| {
            StoreError::corrupt(format!("invalid {context} occurrence id {occurrence_id}"))
        })
}

#[doc(hidden)]
pub mod arena_json;
#[doc(hidden)]
pub mod declaration_read;
mod declaration_visibility;
#[doc(hidden)]
pub mod import_read;
#[doc(hidden)]
pub mod rust_items;

#[doc(hidden)]
pub use declaration_read::read_source_identity_rows;

pub(in crate::analyzer) use import_read::read_source_imports;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod declaration_visibility_tests;

#[cfg(test)]
mod go_tests;
pub use brokk_bifrost_store_api::source_storage as storage_contracts;

pub mod cpp;
pub mod cpp_publication;
pub mod cpp_publication_context;
pub mod go;
pub mod go_publication;
pub mod java;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod java_constructor_tests;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod java_go_publication_tests;
pub mod java_publication;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod java_tests;
pub mod js_ts;
pub mod js_ts_publication;
pub mod php;
pub mod php_publication;
pub mod python;
pub mod python_publication;
pub mod ruby;
pub mod ruby_publication;
pub mod rust;
pub mod rust_publication;
pub mod scala;
pub mod scala_publication;
#[cfg(any(test, feature = "test-support"))]
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod scala_tests;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_source_facts_match_across_mounts<T, F>(
    store: &super::AnalyzerStore,
    generation: super::GenerationId,
    first_file: &ProjectFile,
    second_file: &ProjectFile,
    mut read: impl FnMut(
        &super::AnalyzerStore,
        super::GenerationId,
        &ProjectFile,
        &dyn Fn() -> bool,
    ) -> Result<Option<T>>,
    facts: impl for<'a> Fn(&'a T) -> &'a F,
) -> (T, T)
where
    F: std::fmt::Debug + PartialEq,
{
    let first = read(store, generation, first_file, &|| true)
        .expect("read source facts at the first mount")
        .expect("source facts published at the first mount");
    let second = read(store, generation, second_file, &|| true)
        .expect("read source facts at the second mount")
        .expect("source facts published at the second mount");
    assert_eq!(facts(&first), facts(&second));
    (first, second)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_source_read_cancellation_retries<T>(
    mut read: impl FnMut(&dyn Fn() -> bool) -> Result<Option<T>>,
) {
    let visits = std::cell::Cell::new(0usize);
    assert!(
        read(&|| {
            visits.set(visits.get() + 1);
            visits.get() < 5
        })
        .expect("cancelled source-facts read")
        .is_none(),
        "source-facts read must stop when its visit budget expires"
    );
    assert!(
        visits.get() >= 5,
        "source-facts read skipped visit checkpoints"
    );
    assert!(
        read(&|| true).expect("retry source-facts read").is_some(),
        "a cancelled read must not poison the next source-facts read"
    );
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_missing_then_republished<T>(
    read: impl Fn() -> Result<Option<T>>,
    republish: impl FnOnce() -> Result<()>,
) {
    assert!(
        read().is_err(),
        "a missing source publication must fail to read"
    );
    republish().expect("republish source facts");
    assert!(
        read().expect("read republished source facts").is_some(),
        "a republished source family must be readable"
    );
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn assert_reader_rejects_tampering<T>(
    tamper: impl FnOnce() -> Result<()>,
    read: impl FnOnce() -> Result<T>,
) {
    tamper().expect("tamper with sealed source facts");
    assert!(read().is_err(), "reader accepted tampered source facts");
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
pub fn assert_source_lookup_plan(
    store: &super::AnalyzerStore,
    explain: impl Fn(&Connection) -> Vec<String>,
    mut read_published: impl FnMut() -> bool,
) {
    for refreshed in [false, true] {
        if refreshed {
            store
                .refresh_planner_statistics()
                .expect("refresh source publication planner statistics");
        }
        let connection = store.read_conn().expect("source publication reader");
        let plan = explain(&connection);
        assert!(
            plan.iter()
                .any(|step| step.contains("SEARCH blob") && step.contains("INDEX")),
            "source publication lookup did not seek its blob: {plan:#?}"
        );
        assert!(
            plan.iter().all(|step| !step.starts_with("SCAN ")),
            "source publication lookup must not scan: {plan:#?}"
        );
        drop(connection);
        assert!(
            read_published(),
            "source publication lookup returned no facts"
        );
    }
}

#[doc(hidden)]
pub fn source_occurrence(
    value: i64,
    label: &str,
) -> Result<brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId> {
    let value = checked_source_id(value, label, "source occurrence")?;
    Ok(brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId::new(value))
}

#[doc(hidden)]
pub fn source_import(value: i64, label: &str) -> Result<SourceImportId> {
    let value = checked_source_id(value, label, "source import")?;
    Ok(SourceImportId::new(value))
}

#[doc(hidden)]
pub fn checked_source_id(value: i64, label: &str, kind: &str) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| StoreError::corrupt(format!("invalid {label} {kind} id {value}")))
}

#[doc(hidden)]
pub fn nonnegative_usize(value: i64, label: &str) -> Result<usize> {
    usize::try_from(value)
        .map_err(|_| StoreError::corrupt(format!("invalid {label} value {value}")))
}

#[doc(hidden)]
pub fn strict_bool(value: i64, label: &str) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::corrupt(format!(
            "invalid {label} boolean {value}"
        ))),
    }
}

/// Selected consumer view of one import's canonical token occurrences. The
/// ordinal selects the import; ranges are output attributes, never lookup keys.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ImportSourceLocations {
    pub root_owned: bool,
    pub target: Option<brokk_bifrost_core::analyzer::structural::facts::Span>,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const IMPORT_SOURCE_LOCATIONS_SQL: &str = "
    WITH requested AS MATERIALIZED (
      SELECT imports.*
      FROM blobs AS keys
      JOIN source_fact_manifests AS manifest ON manifest.blob_id = keys.id
      JOIN source_rust_import_targets AS imports ON imports.blob_id = keys.id
      WHERE keys.blob_oid = ?1 AND keys.lang = 'rust' AND keys.parse_variant = ?4
        AND imports.ordinal = ?2 AND manifest.publication_state = 'complete'
        AND manifest.facts_version = ?3 AND manifest.structural_format_identity IS ?5
    ), source_occurrences AS MATERIALIZED (
      SELECT occurrence.*
      FROM requested
      CROSS JOIN main.source_occurrences AS occurrence ON occurrence.blob_id = requested.blob_id
      WHERE occurrence.occurrence_id IN (
        requested.declaration_occurrence_id, requested.target_occurrence_id
      )
    )
    SELECT imports.owner_module = '' AND imports.local_start IS NULL AND imports.local_end IS NULL,
           target.start_byte, target.end_byte
    FROM requested AS imports
    JOIN source_occurrences AS declaration
      ON declaration.blob_id = imports.blob_id
     AND declaration.occurrence_id = imports.declaration_occurrence_id
    LEFT JOIN source_occurrences AS target
      ON target.blob_id = imports.blob_id
     AND target.occurrence_id = imports.target_occurrence_id";

#[doc(hidden)]
pub const RUST_DECLARATION_PROPERTY_MANIFEST_SQL: &str =
    "SELECT keys.blob_id, manifest.rust_declaration_property_count,
                    manifest.rust_constructor_field_count, manifest.declaration_unit_count
             FROM rust_published_fact_blobs AS keys
             JOIN source_fact_manifests AS manifest ON manifest.blob_id = keys.blob_id
             WHERE keys.blob_oid = ?1 AND keys.lang = 'rust' AND keys.parse_variant = ?4 AND keys.generation = ?2
               AND manifest.facts_version = ?3 AND manifest.structural_format_identity IS ?5";

#[doc(hidden)]
pub const RUST_DECLARATION_PROPERTIES_SQL: &str =
    "SELECT declaration_id, visibility, cfg_condition, constructor_non_exhaustive,
            declaration_kind, macro_exported, trait_impl_member,
            has_impl_or_trait_ancestor, nearest_declaration_boundary,
            json(derive_helper_attributes),
            generated_surface, json(builtin_derives)
             FROM source_rust_declaration_properties WHERE blob_id = ?1 ORDER BY declaration_id";

fn decode_rust_declaration_boundary(boundary: i64) -> Result<RustDeclarationBoundary> {
    Ok(match boundary {
        0 => RustDeclarationBoundary::ModuleOrFile,
        1 => RustDeclarationBoundary::LocalBlockOrFunction,
        2 => RustDeclarationBoundary::Impl,
        3 => RustDeclarationBoundary::Trait,
        _ => {
            return Err(StoreError::corrupt(format!(
                "invalid Rust declaration boundary {boundary}"
            )));
        }
    })
}

pub(crate) fn decode_rust_declaration_kind(kind: i64) -> Result<RustDeclarationKind> {
    Ok(match kind {
        0 => RustDeclarationKind::Struct,
        1 => RustDeclarationKind::Enum,
        2 => RustDeclarationKind::Union,
        3 => RustDeclarationKind::Trait,
        4 => RustDeclarationKind::InlineModule,
        5 => RustDeclarationKind::ExternalModule,
        6 => RustDeclarationKind::Function,
        7 => RustDeclarationKind::FunctionSignature,
        8 => RustDeclarationKind::Field,
        9 => RustDeclarationKind::EnumVariant,
        10 => RustDeclarationKind::Const,
        11 => RustDeclarationKind::Static,
        12 => RustDeclarationKind::Macro,
        13 => RustDeclarationKind::TypeAlias,
        14 => RustDeclarationKind::AssociatedType,
        _ => {
            return Err(StoreError::corrupt(format!(
                "invalid Rust declaration kind {kind}"
            )));
        }
    })
}

#[doc(hidden)]
pub const RUST_CONSTRUCTOR_FIELDS_SQL: &str =
    "SELECT declaration_id, ordinal, visibility FROM source_rust_constructor_fields
             WHERE blob_id = ?1 ORDER BY declaration_id, ordinal";

#[doc(hidden)]
pub const SOURCE_DECLARATION_UNITS_SQL: &str =
    "SELECT declaration_id, unit_key FROM source_declaration_units
             WHERE blob_id = ?1 ORDER BY declaration_id, unit_key";

// A test helper: `canonical_rust_primary_source_at` is its only caller and that
// is test-only too. No production statement asks a blob for its occurrences by
// exact source range, so the range index this named was dropped. A production
// point read of this shape would need the index back, because the blob-only
// primary-key prefix enumerates every occurrence of the file.
#[cfg(any(test, feature = "test-support"))]
pub(super) const RUST_PRIMARY_OCCURRENCES_AT_SQL: &str =
    "SELECT occurrence_id FROM source_occurrences
      WHERE blob_id = ?1 AND start_byte = ?2 AND end_byte = ?3
        AND provenance = 'primary_node'";

// Context-first access avoids enumerating every earlier source occurrence
// and sorting the result when a populated store has no planner statistics.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const RUST_PRIMARY_CONTEXTS_AT_SQL: &str = "SELECT context.occurrence_id
       FROM source_rust_item_contexts AS context
            INDEXED BY sqlite_autoindex_source_rust_item_contexts_2
      WHERE context.blob_id = ?1 AND context.provenance = 0
        AND context.start_byte <= ?2 AND ?2 < context.end_byte
      ORDER BY context.ordinal";

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const RUST_PRIMARY_CONTEXT_MANIFEST_SQL: &str = "SELECT keys.blob_id
       FROM rust_published_fact_blobs AS keys
       JOIN source_fact_manifests AS manifest ON manifest.blob_id = keys.blob_id
       JOIN source_rust_item_manifests AS item ON item.blob_id = keys.blob_id
       JOIN source_rust_module_manifests AS module ON module.blob_id = keys.blob_id
      WHERE keys.blob_oid = ?1 AND keys.lang = 'rust' AND keys.parse_variant = ?8 AND keys.generation = ?2
        AND manifest.publication_state = 'complete' AND manifest.facts_version = ?3
        AND item.facts_version = ?4 AND item.macro_facts_version = ?5
        AND item.type_forms_version = ?6 AND item.macro_contexts_version = ?7
        AND manifest.structural_format_identity IS ?9";

impl super::AnalyzerStore {
    /// Select query-side lexical context identities from canonical extents.
    /// Candidate declarations are joined by their source IDs, not these spans.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn rust_primary_contexts_at(
        &self,
        key: &super::BlobKey,
        generation: super::GenerationId,
        reference_byte: usize,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<SourceOccurrenceId>>> {
        let oid = key.oid;
        debug_assert_eq!(key.lang, "rust");
        if !keep_going() {
            return Ok(None);
        }
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "rust", generation)?;
        let format = structural_format_identity(Language::Rust);
        let blob_id: i64 = tx
            .query_row(
                RUST_PRIMARY_CONTEXT_MANIFEST_SQL,
                params![
                    oid.to_string(),
                    generation.get(),
                    format.facts_version,
                    rust_items::RUST_ITEM_SOURCE_FACTS_VERSION,
                    rust_items::RUST_MACRO_FACTS_VERSION,
                    rust_items::RUST_TYPE_FORMS_VERSION,
                    rust_items::RUST_MACRO_CONTEXTS_VERSION,
                    key.variant,
                    format.witness.as_ref().map(|w| w.as_slice()),
                ],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::new(format!(
                    "canonical Rust query context publication unavailable for {oid} at {generation:?}"
                ))
            })?;
        let mut statement = tx.prepare_cached(RUST_PRIMARY_CONTEXTS_AT_SQL)?;
        let mut rows = statement.query(params![blob_id, usize_to_i64(reference_byte)?])?;
        let mut contexts = Vec::new();
        while let Some(row) = rows.next()? {
            if !keep_going() {
                return Ok(None);
            }
            contexts.push(source_occurrence(row.get(0)?, "primary context")?);
        }
        if !keep_going() {
            return Ok(None);
        }
        Ok(Some(contexts))
    }

    /// Source-only macro contract inputs. None means the publication, boundary,
    /// or argument format is unavailable; an empty vector is a complete inventory.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_macro_argument_attributes(
        &self,
        key: &super::BlobKey,
        generation: super::GenerationId,
        boundary_ordinal: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<brokk_bifrost_core::analyzer::rust_facts::RustMacroAttributeSourceFact>>>
    {
        check_cancelled(cancellation)?;
        assert_eq!(key.lang, "rust");
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "rust", generation)?;
        let boundary = usize_to_i64(boundary_ordinal)?;
        let identity = structural_format_identity(Language::Rust);
        let format_admitted = super::rust_fact_format_admission_sql("b.blob_id", "?5", "?6");
        let sql = format!(
            "SELECT b.blob_id FROM rust_published_fact_blobs b
             JOIN source_rust_impl_census_files f ON f.blob_id=b.blob_id AND f.arguments_version=1
             JOIN source_rust_impl_census_boundaries c ON c.blob_id=b.blob_id AND c.ordinal=?4
             WHERE b.blob_oid=?1 AND b.generation=?2 AND b.parse_variant=?3 AND {format_admitted}"
        );
        let blob_id: Option<i64> = tx
            .query_row(
                &sql,
                params![
                    key.oid.to_string(),
                    generation.get(),
                    key.variant,
                    boundary,
                    identity.facts_version,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| row.get(0),
            )
            .optional()?;
        let Some(blob_id) = blob_id else {
            return Ok(None);
        };
        let attributes = rust_items::read_rust_macro_argument_attributes(
            &tx,
            blob_id,
            boundary..=boundary,
            &|| !cancellation.is_cancelled(),
        )?;
        check_cancelled(cancellation)?;
        Ok(attributes)
    }

    /// Translate a primary query AST location into canonical source identities.
    /// Spans only select the query location; declaration relationships are read
    /// through the returned IDs, never reconstructed from display ranges.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn rust_primary_occurrences_at(
        &self,
        key: &super::BlobKey,
        generation: super::GenerationId,
        range: std::ops::Range<usize>,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<SourceOccurrenceId>>> {
        let oid = key.oid;
        debug_assert_eq!(key.lang, "rust");
        assert!(
            range.start <= range.end,
            "query source range must be ordered"
        );
        if !keep_going() {
            return Ok(None);
        }
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "rust", generation)?;
        let format = structural_format_identity(Language::Rust);
        let blob_id: i64 = tx
            .query_row(
                RUST_DECLARATION_PROPERTY_MANIFEST_SQL,
                params![
                    oid.to_string(),
                    generation.get(),
                    format.facts_version,
                    key.variant,
                    format.witness.as_ref().map(|w| w.as_slice()),
                ],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::new(format!(
                    "canonical Rust query source publication unavailable for {oid} at {generation:?}"
                ))
            })?;
        let mut statement = tx.prepare_cached(RUST_PRIMARY_OCCURRENCES_AT_SQL)?;
        let mut rows = statement.query(params![
            blob_id,
            usize_to_i64(range.start)?,
            usize_to_i64(range.end)?,
        ])?;
        let mut occurrences = Vec::new();
        while let Some(row) = rows.next()? {
            if !keep_going() {
                return Ok(None);
            }
            occurrences.push(source_occurrence(row.get(0)?, "primary query")?);
        }
        if !keep_going() {
            return Ok(None);
        }
        Ok(Some(occurrences))
    }

    /// Read one exact publication and its creation-time declaration bridge.
    /// A CodeUnit can occur more than once; callers must retain every source ID.
    /// None means cancellation, never absent property publication.
    #[doc(hidden)]
    pub fn rust_declaration_properties<A: super::StoreLanguageAdapter + ?Sized>(
        &self,
        key: &super::BlobKey,
        generation: super::GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<(CodeUnit, RustDeclarationPropertyFact)>>> {
        let oid = key.oid;
        debug_assert_eq!(key.lang, "rust");
        if !keep_going() {
            return Ok(None);
        }
        self.read_blob_source_transaction(key, generation, |tx| {
        let oid_text = oid.to_string();
        let format = structural_format_identity(Language::Rust);
        let publication = tx
            .query_row(
                RUST_DECLARATION_PROPERTY_MANIFEST_SQL,
                params![
                    oid_text,
                    generation.get(),
                    format.facts_version,
                    key.variant,
                    format.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((blob_id, expected_properties, expected_fields, expected_links)) = publication
        else {
            return Err(StoreError::missing_required_source_facts(format!(
                "canonical Rust declaration publication unavailable for {oid} at {generation:?}"
            )));
        };
        let (blob_id, expected_properties, expected_fields, expected_links): (
            i64,
            usize,
            usize,
            usize,
        ) = (
            blob_id,
            expected_properties,
            expected_fields,
            expected_links,
        );
        let mut properties = HashMap::default();
        let mut statement = tx.prepare_cached(RUST_DECLARATION_PROPERTIES_SQL)?;
        let mut rows = statement.query([blob_id])?;
        while let Some(row) = rows.next()? {
            if !keep_going() {
                return Ok(None);
            }
            let declaration = SourceDeclarationId::new(row.get(0)?);
            let visibility_text: String = row.get(1)?;
            let cfg_text: String = row.get(2)?;
            let visibility = super::decode_rust_visibility(&visibility_text).ok_or_else(|| {
                StoreError::corrupt(format!("invalid Rust declaration visibility {visibility_text:?} for {oid}/{declaration:?}"))
            })?;
            let cfg_condition = super::decode_rust_cfg_condition(&cfg_text).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "invalid Rust declaration cfg {cfg_text:?} for {oid}/{declaration:?}"
                ))
            })?;
            let value_constructor = row.get::<_, Option<bool>>(3)?.map(|non_exhaustive| {
                Box::new(RustValueConstructorProperties {
                    field_visibilities: Vec::new(),
                    non_exhaustive,
                })
            });
            let helper_attributes = row
                .get::<_, Option<String>>(9)?
                .map(|encoded| {
                    let names = serde_json::from_str::<Vec<String>>(&encoded).map_err(|error| {
                        StoreError::corrupt(format!(
                            "invalid Rust derive-helper attribute names {encoded:?} for {oid}/{declaration:?}: {error}"
                        ))
                    })?;
                    if names.is_empty() || names.windows(2).any(|pair| pair[0] >= pair[1]) {
                        return Err(StoreError::corrupt(format!(
                            "Rust derive-helper attribute names are not nonempty, sorted and distinct for {oid}/{declaration:?}: {names:?}"
                        )));
                    }
                    Ok(names)
                })
                .transpose()?;
            let builtin_derives = row
                .get::<_, Option<String>>(11)?
                .map(|encoded| {
                    let names = serde_json::from_str::<Vec<String>>(&encoded).map_err(|error| {
                        StoreError::corrupt(format!(
                            "invalid Rust built-in derive names {encoded:?} for {oid}/{declaration:?}: {error}"
                        ))
                    })?;
                    if names.is_empty() || names.windows(2).any(|pair| pair[0] >= pair[1]) {
                        return Err(StoreError::corrupt(format!(
                            "Rust built-in derive names are not nonempty, sorted and distinct for {oid}/{declaration:?}: {names:?}"
                        )));
                    }
                    Ok(names)
                })
                .transpose()?;
            properties.insert(
                declaration,
                RustDeclarationPropertyFact {
                    declaration,
                    kind: decode_rust_declaration_kind(row.get(4)?)?,
                    macro_exported: row.get(5)?,
                    trait_impl_member: row.get(6)?,
                    has_impl_or_trait_ancestor: row.get(7)?,
                    nearest_declaration_boundary: decode_rust_declaration_boundary(row.get(8)?)?,
                    derive_helper_attributes: helper_attributes,
                    builtin_derives,
                    generated_surface: strict_bool(row.get(10)?, "generated surface")?,
                    visibility,
                    cfg_condition,
                    value_constructor,
                },
            );
        }
        drop(rows);
        drop(statement);
        if properties.len() != expected_properties {
            return Err(StoreError::corrupt(format!(
                "incomplete Rust declaration properties for {oid}: {properties:?}; expected {expected_properties}"
            )));
        }
        let mut statement = tx.prepare_cached(RUST_CONSTRUCTOR_FIELDS_SQL)?;
        let mut rows = statement.query([blob_id])?;
        let mut field_count = 0usize;
        while let Some(row) = rows.next()? {
            if !keep_going() {
                return Ok(None);
            }
            let declaration = SourceDeclarationId::new(row.get(0)?);
            let ordinal: usize = row.get(1)?;
            let visibility_text: String = row.get(2)?;
            let constructor = properties
                .get_mut(&declaration)
                .and_then(|property| property.value_constructor.as_mut())
                .ok_or_else(|| {
                    StoreError::corrupt(format!(
                        "Rust constructor field has no constructor for {oid}/{declaration:?}"
                    ))
                })?;
            if ordinal != constructor.field_visibilities.len() {
                return Err(StoreError::corrupt(format!(
                    "non-dense Rust constructor field {ordinal} for {oid}/{declaration:?}: {constructor:?}"
                )));
            }
            constructor.field_visibilities.push(super::decode_rust_visibility(&visibility_text)
                .ok_or_else(|| StoreError::corrupt(format!("invalid Rust constructor field visibility {visibility_text:?} for {oid}/{declaration:?}")))?);
            field_count += 1;
        }
        drop(rows);
        drop(statement);
        if field_count != expected_fields {
            return Err(StoreError::corrupt(format!(
                "incomplete Rust constructor fields for {oid}: {properties:?}; expected {expected_fields}"
            )));
        }
        if !keep_going() {
            return Ok(None);
        }
        let Some(units) = super::read_unit_rows_while(tx, key, adapter, file, keep_going)? else {
            return Ok(None);
        };
        let units: HashMap<_, _> = units.into_iter().map(|row| (row.key, row.unit)).collect();
        let mut statement = tx.prepare_cached(SOURCE_DECLARATION_UNITS_SQL)?;
        let mut rows = statement.query([blob_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            if !keep_going() {
                return Ok(None);
            }
            let declaration = SourceDeclarationId::new(row.get(0)?);
            let key: i64 = row.get(1)?;
            let property = properties.get(&declaration).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust declaration bridge has no source properties for {oid}/{declaration:?}"
                ))
            })?;
            let unit = units.get(&key).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust declaration bridge has no unit {key} for {oid}/{declaration:?}"
                ))
            })?;
            out.push((unit.clone(), property.clone()));
        }
        drop(rows);
        drop(statement);
        if out.len() != expected_links {
            return Err(StoreError::corrupt(format!(
                "incomplete Rust declaration bridges for {oid}: {out:?}; expected {expected_links}"
            )));
        }
        if !keep_going() {
            return Ok(None);
        }
        Ok(Some(out))
        })
    }

    /// Hydrate only the demanded import ordinals under one generation-checked
    /// snapshot. No complete source arena or unrelated import rows are loaded.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn load_rust_import_source_locations(
        &self,
        key: &super::BlobKey,
        generation: super::GenerationId,
        ordinals: &std::collections::BTreeSet<usize>,
        cancellation: &CancellationToken,
    ) -> Result<Option<std::collections::BTreeMap<usize, ImportSourceLocations>>> {
        let oid = key.oid;
        debug_assert_eq!(key.lang, "rust");
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "rust", generation)?;
        let oid = oid.to_string();
        let format = structural_format_identity(Language::Rust);
        let mut statement = tx.prepare_cached(IMPORT_SOURCE_LOCATIONS_SQL)?;
        let mut locations = std::collections::BTreeMap::new();
        for &ordinal in ordinals {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let row = statement
                .query_row(
                    params![
                        oid,
                        usize_to_i64(ordinal)?,
                        format.facts_version,
                        key.variant,
                        format.witness.as_ref().map(|w| w.as_slice())
                    ],
                    |row| {
                        Ok((
                            row.get::<_, bool>(0)?,
                            row.get::<_, Option<usize>>(1)?,
                            row.get::<_, Option<usize>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((root_owned, target_start, target_end)) = row else {
                return Ok(None);
            };
            use brokk_bifrost_core::analyzer::structural::facts::Span;
            let span = |start, end| match (start, end) {
                (Some(start_byte), Some(end_byte)) => Some(Span {
                    start_byte,
                    end_byte,
                }),
                (None, None) => None,
                mismatched => {
                    panic!("canonical import occurrence has half a range: {mismatched:?}")
                }
            };
            locations.insert(
                ordinal,
                ImportSourceLocations {
                    root_owned,
                    target: span(target_start, target_end),
                },
            );
        }
        drop(statement);
        tx.commit()?;
        Ok(Some(locations))
    }
}

/// The schema-41 source-facts manifest uses the structural vocabulary version
/// as its semantic row-version gate.  Keep this alias at the store boundary
/// so callers do not need to know which model version owns that vocabulary.
#[doc(hidden)]
pub const SOURCE_FACTS_VERSION: i64 = STRUCTURAL_FACTS_VERSION;

/// A well-formed foreign source format is unavailable, not a corrupt publication.
pub(super) fn require_expected_source_format(
    version: i64,
    witness: Option<&[u8]>,
    expected: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
) -> Result<()> {
    let tag =
        brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::TOKENIZED_MARKER;
    let valid = match witness {
        None => (1..tag).contains(&version),
        Some(bytes) => version > tag && bytes.len() == 32,
    };
    if !valid {
        return Err(StoreError::corrupt(
            "invalid stored structural format identity",
        ));
    }
    if version != expected.facts_version
        || witness != expected.witness.as_ref().map(|w| w.as_slice())
    {
        return Err(StoreError::missing_required_source_facts(
            "source publication has a different structural format",
        ));
    }
    Ok(())
}

/// Distinguish a complete foreign format from a missing family marker after a
/// header lookup misses. Called only on the miss path in the same snapshot.
fn require_expected_source_format_if_complete(
    conn: &rusqlite::Connection,
    key: &super::BlobKey,
    generation: super::GenerationId,
    expected: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
) -> Result<()> {
    let row: Option<(String, i64, Option<Vec<u8>>)> = conn.query_row(
        "SELECT manifest.publication_state, manifest.facts_version, manifest.structural_format_identity
         FROM blobs AS blob JOIN source_fact_manifests AS manifest ON manifest.blob_id=blob.id
         JOIN blob_meta AS meta ON meta.blob_id=blob.id AND meta.lang=blob.lang AND meta.is_complete=1
           AND meta.source_facts_version=manifest.facts_version
         WHERE blob.blob_oid=?1 AND blob.lang=?2 AND blob.parse_variant=?3 AND blob.generation=?4",
        params![key.oid.to_string(), key.lang, key.variant, generation.get()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional()?;
    if let Some((state, version, witness)) = row
        && state == "complete"
    {
        require_expected_source_format(version, witness.as_deref(), expected)?;
    }
    Ok(())
}

/// Admission for a blob-id projection. Keep the selected row's cursor or a
/// read transaction alive through every dependent read, pinning the snapshot.
/// Parameters: blob id, storage language, expected marker, witness, parse variant.
pub(super) const ADMITTED_SOURCE_BLOB_SQL: &str = "SELECT blob.id FROM blobs AS blob
 JOIN blob_meta AS meta ON meta.blob_id = blob.id AND meta.lang = blob.lang AND meta.is_complete = 1
 JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id AND ready.available = 1
 JOIN source_fact_manifests AS manifest ON manifest.blob_id = blob.id
 WHERE blob.id = ?1 AND blob.lang = ?2 AND blob.parse_variant = ?5
   AND blob.generation = COALESCE((SELECT generation FROM analysis_epochs WHERE lang = blob.lang), 0)
   AND manifest.publication_state = 'complete' AND manifest.facts_version = ?3
   AND manifest.structural_format_identity IS ?4";

/// The code a provenance is stored under in the arena (milestone 5, lane ST).
/// The view `source_occurrences` turns it back into the label every statement
/// written before the fold expects.
#[doc(hidden)]
pub fn provenance_code(provenance: SourceOccurrenceProvenance) -> u8 {
    match provenance {
        SourceOccurrenceProvenance::PrimaryNode => 0,
        SourceOccurrenceProvenance::ExplicitSubspan => 1,
        SourceOccurrenceProvenance::Embedded => 2,
    }
}

fn provenance_from_code(code: i64) -> Result<SourceOccurrenceProvenance> {
    match code {
        0 => Ok(SourceOccurrenceProvenance::PrimaryNode),
        1 => Ok(SourceOccurrenceProvenance::ExplicitSubspan),
        2 => Ok(SourceOccurrenceProvenance::Embedded),
        other => Err(StoreError::corrupt(format!(
            "invalid source occurrence provenance code {other}"
        ))),
    }
}

/// A blob's whole occurrence arena, as the JSON text the store holds as JSONB.
///
/// One array per occurrence, in occurrence-id order, positions
/// `[start_byte, end_byte, start_line, end_line, provenance]`. The id is the
/// position, which is why the array is dense and why nothing may reorder it.
/// The only whole-value reader is `read_source_identity_rows`; every other
/// reader goes through the `source_occurrences` view, and the hot ones read an
/// inline span column instead.
pub(in crate::analyzer) fn encode_occurrence_arena(
    occurrences: &[brokk_bifrost_core::analyzer::source_facts::SourceOccurrence],
) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(occurrences.len() * 24 + 2);
    out.push('[');
    for (index, occurrence) in occurrences.iter().enumerate() {
        let range = occurrence.range;
        let separator = if index == 0 { "" } else { "," };
        write!(
            out,
            "{separator}[{},{},{},{},{}]",
            range.start_byte,
            range.end_byte,
            range.start_line,
            range.end_line,
            provenance_code(occurrence.provenance),
        )
        .expect("writing to a String cannot fail");
    }
    out.push(']');
    out
}

struct StructuralFactJson {
    nodes: String,
    roles: String,
    occurrence_roles: String,
    role_coverage: String,
}

fn push_json_optional<T: std::fmt::Display>(out: &mut String, value: Option<T>) {
    use std::fmt::Write;
    match value {
        Some(value) => write!(out, "{value}"),
        None => write!(out, "null"),
    }
    .expect("writing to a String cannot fail");
}

/// Build the three positional JSON arrays of `source_structural_facts` (positions are
/// documented in migration 0128). Structural integrity is asserted before this runs:
/// `StructuralFactRows::new` checks the preorder subtree contract and
/// `ParsedSourceFacts::assert_storable` checks name ranges.
fn encode_structural_facts(
    facts: &ParsedSourceFacts,
    span_of: &impl Fn(SourceOccurrenceId) -> (usize, usize),
    cancellation: &CancellationToken,
) -> Result<StructuralFactJson> {
    use std::fmt::Write;
    let nodes = facts.structural.nodes();
    let node_count = nodes.len();
    let mut node_json = String::with_capacity(node_count * 40 + 2);
    node_json.push('[');
    for (index, node) in nodes.iter().enumerate() {
        check_cancelled(cancellation)?;
        let (start, end) = span_of(node.occurrence);
        let name = node.name.map(span_of);
        let (call_kind, call_coverage, continues) = match node.call_site.as_ref() {
            Some(call) => (
                call.call_kind.map(|kind| u32::from(kind.code())),
                Some(u32::from(call.coverage.code())),
                Some(u32::from(call.continues_callee_groups)),
            ),
            None => (None, None, None),
        };
        if index > 0 {
            node_json.push(',');
        }
        write!(node_json, "[{},", node.kind.code()).expect("writing to a String cannot fail");
        match node.boolean_value {
            Some(value) => write!(node_json, "{},", u8::from(value)),
            None => write!(node_json, "null,"),
        }
        .expect("writing to a String cannot fail");
        match node.construct.as_deref() {
            Some(construct) => node_json.push_str(
                &serde_json::to_string(construct).expect("a string always serializes to JSON"),
            ),
            None => node_json.push_str("null"),
        }
        write!(node_json, ",{start},{end},").expect("writing to a String cannot fail");
        push_json_optional(&mut node_json, name.map(|(start, _)| start));
        node_json.push(',');
        push_json_optional(&mut node_json, name.map(|(_, end)| end));
        node_json.push(',');
        push_json_optional(&mut node_json, node.parent);
        write!(node_json, ",{},", node.subtree_end).expect("writing to a String cannot fail");
        push_json_optional(&mut node_json, call_kind);
        node_json.push(',');
        push_json_optional(&mut node_json, call_coverage);
        node_json.push(',');
        push_json_optional(&mut node_json, continues);
        node_json.push(',');
        push_json_optional(&mut node_json, node.parenthesized.map(u8::from));
        node_json.push(',');
        match node.assignment_shape {
            Some(shape) => node_json.push_str(
                &serde_json::to_string(&shape)
                    .expect("a structural assignment-shape value always serializes to JSON"),
            ),
            None => node_json.push_str("null"),
        }
        node_json.push(',');
        match node.integer_literal_value.as_ref() {
            Some(value) => node_json
                .push_str(&serde_json::to_string(value).expect(
                    "a canonical integer-literal value always serializes to readable JSON",
                )),
            None => node_json.push_str("null"),
        }
        node_json.push(',');
        match node.duplicate_key {
            Some(value) => node_json.push_str(if value { "true" } else { "false" }),
            None => node_json.push_str("null"),
        }
        node_json.push(',');
        match node.string_value.as_deref() {
            Some(value) => node_json.push_str(
                &serde_json::to_string(value).expect("a decoded string value serializes as JSON"),
            ),
            None => node_json.push_str("null"),
        }
        node_json.push(',');
        match node.is_async {
            Some(value) => write!(node_json, "{}", u8::from(value)),
            None => write!(node_json, "null"),
        }
        .expect("writing to a String cannot fail");
        let provenance = node
            .call_site
            .as_ref()
            .and_then(|site| site.callee_provenance.as_ref());
        if let Some(fact) = provenance {
            write!(node_json, ",{},", fact.provenance.code()).expect("String write");
            push_json_optional(
                &mut node_json,
                fact.supplier.map(|supplier| supplier.code()),
            );
            node_json.push(',');
            push_json_optional(
                &mut node_json,
                fact.supplier.and_then(|supplier| supplier.ordinal()),
            );
            write!(node_json, ",{},", fact.shape.code()).expect("String write");
            node_json.push_str(&serde_json::to_string(&fact.bounds).expect("bound paths encode"));
        } else {
            node_json.push_str(",null,null,null,null,null");
        }
        node_json.push(',');
        match node.unsafe_context {
            Some(value) => node_json.push_str(if value { "true" } else { "false" }),
            None => node_json.push_str("null"),
        }
        node_json.push(',');
        if let Some(attributes) = &node.declaration_attributes {
            node_json.push_str(
                &serde_json::to_string(&attributes.modifiers).expect("modifier words encode"),
            );
            node_json.push(',');
            node_json.push_str(
                &serde_json::to_string(&attributes.type_kind)
                    .expect("declaration type kind encodes"),
            );
        } else {
            node_json.push_str("null,null");
        }
        node_json.push(',');
        push_json_optional(
            &mut node_json,
            node.call_site
                .as_ref()
                .map(|call| call.callee_spelling)
                .filter(|spelling| *spelling != CalleeSpelling::Written)
                .map(|spelling| u32::from(spelling.code())),
        );
        node_json.push(',');
        push_json_optional(
            &mut node_json,
            node.secondary_kind.map(|kind| u32::from(kind.code())),
        );
        node_json.push(',');
        if node.extra_names.is_empty() {
            node_json.push_str("null");
        } else {
            node_json.push('[');
            for (extra_index, &extra) in node.extra_names.iter().enumerate() {
                let (extra_start, extra_end) = span_of(extra);
                assert!(
                    extra_start <= extra_end,
                    "structural node extra name has an inverted span"
                );
                if extra_index > 0 {
                    node_json.push(',');
                }
                write!(node_json, "{extra_start},{extra_end}")
                    .expect("writing to a String cannot fail");
            }
            node_json.push(']');
        }
        node_json.push(',');
        push_json_optional(
            &mut node_json,
            node.call_site
                .as_ref()
                .filter(|site| site.callee_name_fixed_by_method_syntax)
                .map(|_| 1u8),
        );
        node_json.push(']');
    }
    node_json.push(']');

    // Role arrays retain their ten-slot encoding unless a canonical operator
    // spelling is present, in which case it is the eleventh string slot.
    let mut role_json = String::with_capacity(facts.structural.role_count() * 32 + 2);
    role_json.push('[');
    let mut role_count = 0usize;
    for node_id in 0..node_count {
        check_cancelled(cancellation)?;
        let source_node_id = u32::try_from(node_id).expect("structural node ids must fit in u32");
        for role in facts.structural.roles(source_node_id) {
            let (start, end) = span_of(role.occurrence);
            let name = role.name.map(span_of);
            let keyword = role.keyword.map(span_of);
            assert!(start <= end, "structural role has an inverted span");
            if role_count > 0 {
                role_json.push(',');
            }
            role_count += 1;
            write!(
                role_json,
                "[{source_node_id},{},{},",
                role.role.code(),
                role.mode as u8
            )
            .expect("writing to a String cannot fail");
            push_json_optional(&mut role_json, role.node);
            write!(role_json, ",{start},{end},").expect("writing to a String cannot fail");
            push_json_optional(&mut role_json, name.map(|(start, _)| start));
            role_json.push(',');
            push_json_optional(&mut role_json, name.map(|(_, end)| end));
            role_json.push(',');
            push_json_optional(&mut role_json, keyword.map(|(start, _)| start));
            role_json.push(',');
            push_json_optional(&mut role_json, keyword.map(|(_, end)| end));
            if let Some(name) = role.canonical_operator {
                role_json.push(',');
                role_json.push_str(&serde_json::to_string(name).expect("operator name serializes"));
            }
            role_json.push(']');
        }
    }
    role_json.push(']');

    let mut occurrence_role_json =
        String::with_capacity(facts.structural.occurrence_role_count() * 8 + 2);
    occurrence_role_json.push('[');
    let mut occurrence_role_count = 0usize;
    for node_id in 0..node_count {
        check_cancelled(cancellation)?;
        let node_id = u32::try_from(node_id).expect("structural node ids must fit in u32");
        for role in facts.structural.occurrence_roles(node_id) {
            if occurrence_role_count > 0 {
                occurrence_role_json.push(',');
            }
            occurrence_role_count += 1;
            write!(occurrence_role_json, "[{node_id},{}]", role.code())
                .expect("writing to a String cannot fail");
        }
    }
    occurrence_role_json.push(']');

    let mut coverage_json = String::from("[");
    for (index, &(owner, role, coverage)) in facts.structural.coverage().iter().enumerate() {
        if index != 0 {
            coverage_json.push(',');
        }
        use brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage;
        match coverage {
            RoleCoverage::Complete => {
                write!(coverage_json, "[{owner},{},0,null]", role.code()).expect("String write");
            }
            RoleCoverage::Incomplete(gaps) => {
                write!(coverage_json, "[{owner},{},1,[", role.code()).expect("String write");
                for (index, gap) in gaps.iter().enumerate() {
                    if index != 0 {
                        coverage_json.push(',');
                    }
                    write!(coverage_json, "{}", gap.code()).expect("String write");
                }
                coverage_json.push_str("]]");
            }
        };
    }
    coverage_json.push(']');
    Ok(StructuralFactJson {
        nodes: node_json,
        roles: role_json,
        occurrence_roles: occurrence_role_json,
        role_coverage: coverage_json,
    })
}

fn cancelled() -> StoreError {
    StoreError::cancelled("source fact persistence was cancelled")
}

#[doc(hidden)]
pub fn check_cancelled(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() {
        Err(cancelled())
    } else {
        Ok(())
    }
}

/// A language whose source facts publish one per-blob manifest row.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceManifestLanguage {
    Cpp,
    Go,
    JavaDeclarations,
    JsTs,
    Php,
    Python,
    Ruby,
    ScalaDeclarations,
}

impl SourceManifestLanguage {
    /// The blob's declared requirement version, or NULL, and the rows and
    /// bytes that the language's cost view recomputes from the written rows.
    fn inputs_sql(self) -> &'static str {
        match self {
            Self::Cpp => {
                "SELECT meta.cpp_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_cpp_fact_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::Go => {
                "SELECT meta.go_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_go_fact_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::JavaDeclarations => {
                "SELECT meta.java_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_java_declaration_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::JsTs => {
                "SELECT meta.js_ts_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_js_ts_fact_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::Php => {
                "SELECT meta.php_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_php_fact_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::Python => {
                "SELECT meta.python_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_python_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::Ruby => {
                "SELECT CASE WHEN meta.lang = 'ruby' THEN meta.ruby_source_version END,
                        cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_ruby_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
            Self::ScalaDeclarations => {
                "SELECT meta.scala_source_version, cost.logical_rows, cost.payload_bytes
                 FROM blob_meta AS meta LEFT JOIN source_scala_declaration_costs AS cost
                   ON cost.blob_id = meta.blob_id WHERE meta.blob_id = ?1"
            }
        }
    }
}

/// Check a language manifest against the rows already written for its blob,
/// immediately before the manifest insert. The blob must declare this
/// language's facts at `facts_version`, and the manifest's accounting must
/// equal what the language's cost view recomputes from the written rows. The
/// Rust cost function and the SQL view are separate formulas, so their
/// agreement is not guaranteed by construction (#15587 T1).
#[doc(hidden)]
pub fn require_source_manifest_inputs(
    tx: &Transaction<'_>,
    language: SourceManifestLanguage,
    blob_id: i64,
    facts_version: i64,
    logical_rows: i64,
    payload_bytes: i64,
) -> Result<()> {
    let inputs: Option<(Option<i64>, Option<i64>, Option<i64>)> = tx
        .prepare_cached(language.inputs_sql())?
        .query_row([blob_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .optional()?;
    let Some((required_version, cost_rows, cost_bytes)) = inputs else {
        return Err(StoreError::corrupt(format!(
            "{language:?} source manifest for blob {blob_id} has no blob requirement"
        )));
    };
    if required_version != Some(facts_version) {
        return Err(StoreError::corrupt(format!(
            "{language:?} source manifest for blob {blob_id} has facts version {facts_version}, \
             but the blob requires {required_version:?}"
        )));
    }
    if (cost_rows, cost_bytes) != (Some(logical_rows), Some(payload_bytes)) {
        return Err(StoreError::corrupt(format!(
            "{language:?} source manifest for blob {blob_id} records {logical_rows} rows and \
             {payload_bytes} bytes, but its written rows cost {cost_rows:?} rows and \
             {cost_bytes:?} bytes"
        )));
    }
    Ok(())
}

/// Insert one source table's typed rows and retain the source cancellation error.
pub(super) fn insert_rows<R: super::row_batch::RowBindings>(
    tx: &Transaction<'_>,
    insert_prefix: &str,
    row_sql: &str,
    rows: &[R],
    cancellation: &CancellationToken,
) -> Result<()> {
    if !super::row_batch::insert_typed_rows(tx, insert_prefix, row_sql, rows, cancellation)? {
        return Err(cancelled());
    }
    check_cancelled(cancellation)
}

/// Stream one source table's typed rows in bounded chunks.
pub(super) fn insert_rows_iter<R: super::row_batch::RowBindings>(
    tx: &Transaction<'_>,
    insert_prefix: &str,
    row_sql: &str,
    rows: impl IntoIterator<Item = R>,
    cancellation: &CancellationToken,
) -> Result<()> {
    if !super::row_batch::insert_typed_rows_iter(tx, insert_prefix, row_sql, rows, cancellation)? {
        return Err(cancelled());
    }
    check_cancelled(cancellation)
}

/// Stream one source table's fallible typed rows in bounded chunks.
pub(super) fn insert_try_rows_iter<R: super::row_batch::RowBindings>(
    tx: &Transaction<'_>,
    insert_prefix: &str,
    row_sql: &str,
    rows: impl IntoIterator<Item = Result<R>>,
    cancellation: &CancellationToken,
) -> Result<()> {
    if !super::row_batch::insert_typed_try_rows_iter(
        tx,
        insert_prefix,
        row_sql,
        rows,
        cancellation,
    )? {
        return Err(cancelled());
    }
    check_cancelled(cancellation)
}

/// A language's paired accounting and insertion operations for canonical source facts.
///
/// Adapters name their capability with `SourceFactWriterKind`; the store maps it
/// to one of these writers. The store passes its transaction to the writer and
/// retains ownership of common manifest creation, complete cost summation, and
/// publication sealing.
#[derive(Debug)]
pub(crate) struct SourceFactStorage {
    // `None` means this capability does not own a populated family in the input.
    pub(crate) cost: fn(&ParsedSourceFacts) -> Option<(usize, usize)>,
    pub(crate) insert:
        fn(&Transaction<'_>, i64, &ParsedSourceFacts, &CancellationToken) -> Result<()>,
}

fn writer_storage(kind: SourceFactWriterKind) -> &'static SourceFactStorage {
    match kind {
        SourceFactWriterKind::Rust => &rust_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Go => &go_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Python => &python_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Java => &java_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Scala => &scala_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Cpp => &cpp_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Php => &php_publication::SOURCE_STORAGE,
        SourceFactWriterKind::Ruby => &ruby_publication::SOURCE_STORAGE,
        SourceFactWriterKind::JsTs => &js_ts_publication::SOURCE_STORAGE,
    }
}

/// The family cost one writer kind reports for `facts`; `None` when the facts
/// hold no populated family that the writer owns.
#[doc(hidden)]
pub fn source_fact_family_cost(
    kind: SourceFactWriterKind,
    facts: &ParsedSourceFacts,
) -> Option<(usize, usize)> {
    (writer_storage(kind).cost)(facts)
}

/// Return the admission accounting for canonical source facts.
///
/// Count occurrence/declaration/structural families, canonical module rows,
/// and the canonical import parents and children. Generic/Rust projection rows
/// are counted separately. Exact native and metadata bridges belong to the
/// common publication; optional declaration visibility charges its marker row,
/// while the labels live on declaration rows.
/// Payload accounting includes UTF-8 labels and optional textual fields, but
/// not source bytes or numeric attributes. Each language family writes its own
/// manifest from the same `cost` function, so the totals agree by construction.
#[doc(hidden)]
pub fn source_fact_cost(
    writer: Option<SourceFactWriterKind>,
    facts: &ParsedSourceFacts,
    declaration_units: &[(
        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
        i64,
    )],
    metadata_links: &[(SourceDeclarationId, i64, i64)],
) -> (usize, usize) {
    source_fact_cost_with_storage(
        writer.map(writer_storage),
        facts,
        declaration_units,
        metadata_links,
    )
}

fn source_fact_cost_with_storage(
    storage: Option<&SourceFactStorage>,
    facts: &ParsedSourceFacts,
    declaration_units: &[(
        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
        i64,
    )],
    metadata_links: &[(SourceDeclarationId, i64, i64)],
) -> (usize, usize) {
    let (declaration_visibility_rows, declaration_visibility_payload) =
        declaration_visibility::source_declaration_visibility_cost(facts, metadata_links);
    declaration_visibility::validate_native_declaration_bridges(facts);
    let imports = source_import_counts(facts);
    let family_cost = storage.and_then(|storage| (storage.cost)(facts));
    let selected_family_present = family_cost.is_some();
    assert_eq!(
        facts.adapter_source_family_count(),
        usize::from(selected_family_present),
        "canonical source facts contain an unhandled adapter family; selected family present: {selected_family_present}; facts: {facts:?}"
    );
    let (family_rows, family_payload) = family_cost.unwrap_or_default();
    let logical_rows = 1usize
        .saturating_add(facts.occurrences.occurrence_count())
        .saturating_add(facts.occurrences.declaration_count())
        .saturating_add(declaration_units.len())
        .saturating_add(metadata_links.len())
        .saturating_add(facts.native_declaration_sources.len())
        // One source_structural_facts row holds every node and role of the blob.
        .saturating_add(1)
        .saturating_add(facts.structural.recovered_regions().len())
        .saturating_add(facts.structural.recovered_words().len())
        .saturating_add(imports.parents)
        .saturating_add(imports.segments)
        .saturating_add(imports.scopes)
        .saturating_add(imports.prefixes)
        .saturating_add(family_rows)
        .saturating_add(declaration_visibility_rows);

    let node_payload = facts
        .structural
        .nodes()
        .iter()
        // Integer kind and call codes carry no text payload.
        .map(|node| {
            node.construct.as_ref().map_or(0, String::len)
                + node
                    .declaration_attributes
                    .as_ref()
                    .map_or(0, |attributes| {
                        attributes.modifiers.iter().map(String::len).sum::<usize>()
                            + attributes.type_kind.as_ref().map_or(0, String::len)
                    })
        })
        .fold(0usize, usize::saturating_add);
    let recovered_word_payload = facts
        .structural
        .recovered_words()
        .iter()
        .map(|word| word.len())
        .fold(0usize, usize::saturating_add);
    let lexical_declaration_payload = facts
        .occurrences
        .lexical_declarations()
        .iter()
        .map(|fact| {
            fact.kind
                .label()
                .len()
                .saturating_add(fact.identifier.len())
        })
        .fold(0usize, usize::saturating_add);

    let import_payload = facts
        .imports
        .iter()
        .map(|import| {
            import
                .statement
                .len()
                .saturating_add(import.identifier.as_ref().map_or(0, String::len))
                .saturating_add(import.alias.as_ref().map_or(0, String::len))
                .saturating_add(import.path.as_ref().map_or(0, |path| {
                    path.kind
                        .map_or(0, |kind| kind.persist_tag().len())
                        .saturating_add(
                            path.segments
                                .iter()
                                .map(String::len)
                                .fold(0usize, usize::saturating_add),
                        )
                        .saturating_add(
                            path.lexical_prefixes
                                .iter()
                                .map(String::len)
                                .fold(0usize, usize::saturating_add),
                        )
                }))
        })
        .fold(0usize, usize::saturating_add);

    (
        logical_rows,
        node_payload
            .saturating_add(recovered_word_payload)
            .saturating_add(import_payload)
            .saturating_add(lexical_declaration_payload)
            .saturating_add(family_payload)
            .saturating_add(declaration_visibility_payload),
    )
}

#[derive(Default)]
struct SourceImportCounts {
    parents: usize,
    segments: usize,
    scopes: usize,
    prefixes: usize,
}

fn source_import_counts(facts: &ParsedSourceFacts) -> SourceImportCounts {
    facts
        .imports
        .iter()
        .fold(SourceImportCounts::default(), |mut counts, import| {
            counts.parents = counts.parents.saturating_add(1);
            if let Some(path) = &import.path {
                counts.segments = counts.segments.saturating_add(path.segments.len());
                counts.scopes = counts.scopes.saturating_add(path.lexical_scopes.len());
                counts.prefixes = counts.prefixes.saturating_add(path.lexical_prefixes.len());
            }
            counts
        })
}

/// Prepared links between source declarations and stored metadata.
#[derive(Default)]
pub(super) struct SourceDeclarationLinks<'a> {
    pub declaration_units: &'a [(SourceDeclarationId, i64)],
    pub metadata_links: &'a [(SourceDeclarationId, i64, i64)],
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn prepare_source_admission<'conn>(
    conn: &'conn rusqlite::Connection,
    sql: &str,
) -> rusqlite::Result<super::test_support::SourceAdmissionStatement<'conn>> {
    super::test_support::prepare_source_admission_statement(conn, sql)
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn prepare_source_admission<'conn>(
    conn: &'conn rusqlite::Connection,
    sql: &str,
) -> rusqlite::Result<rusqlite::CachedStatement<'conn>> {
    conn.prepare_cached(sql)
}

/// Insert and seal one complete canonical source-facts publication.
pub(super) fn insert_source_facts_tx(
    writer: Option<SourceFactWriterKind>,
    tx: &Transaction<'_>,
    blob_id: i64,
    identity: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
    facts: &ParsedSourceFacts,
    links: SourceDeclarationLinks<'_>,
    cancellation: &CancellationToken,
) -> Result<()> {
    insert_source_facts_with_storage_tx(
        writer.map(writer_storage),
        tx,
        blob_id,
        identity,
        facts,
        links,
        cancellation,
    )
}

/// Like `insert_source_facts_tx`, with the family writer given directly. Store
/// tests supply a fixture writer that no adapter can name.
pub(super) fn insert_source_facts_with_storage_tx(
    storage: Option<&SourceFactStorage>,
    tx: &Transaction<'_>,
    blob_id: i64,
    identity: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
    facts: &ParsedSourceFacts,
    links: SourceDeclarationLinks<'_>,
    cancellation: &CancellationToken,
) -> Result<()> {
    let SourceDeclarationLinks {
        declaration_units,
        metadata_links,
    } = links;
    check_cancelled(cancellation)?;
    // Every SourceFacts table, including those the language hooks write, is a
    // child of the manifest inserted below as `building` in this transaction.
    let _owner = super::sealed_families::Scope::new(tx, super::sealed_families::Owner::SourceFacts);
    // The seal no longer re-reads these rows (#3737). Every row count and id
    // below comes from the collection its insert loop iterates, and each
    // inline span comes from an arena lookup of the id written beside it, so
    // the remaining invariants are checked here, over the facts in memory.
    facts.assert_storable();
    let source_bytes = usize_to_i64(facts.source_bytes)?;
    let (logical_rows, payload_bytes) =
        source_fact_cost_with_storage(storage, facts, declaration_units, metadata_links);
    let imports = source_import_counts(facts);
    prepare_source_admission(tx,
        "INSERT INTO source_fact_manifests(
           blob_id, facts_version, structural_format_identity, source_bytes, occurrence_count,
           declaration_count, declaration_unit_count, node_count, role_count,
           occurrence_role_count, import_count, import_segment_count, import_scope_count,
           import_prefix_count, logical_rows, payload_bytes, metadata_bridge_count, native_bridge_count, publication_state
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, 'building')",
    )?
    .execute(params![
            blob_id,
            identity.facts_version,
            identity.witness.as_ref().map(|w| w.as_slice()),
            source_bytes,
            usize_to_i64(facts.occurrences.occurrence_count())?,
            usize_to_i64(facts.occurrences.declaration_count())?,
            usize_to_i64(declaration_units.len())?,
            usize_to_i64(facts.structural.nodes().len())?,
            usize_to_i64(facts.structural.role_count())?,
            usize_to_i64(facts.structural.occurrence_role_count())?,
            usize_to_i64(imports.parents)?,
            usize_to_i64(imports.segments)?,
            usize_to_i64(imports.scopes)?,
            usize_to_i64(imports.prefixes)?,
            usize_to_i64(logical_rows)?,
            usize_to_i64(payload_bytes)?,
            usize_to_i64(metadata_links.len())?,
            usize_to_i64(facts.native_declaration_sources.len())?,
        ]
    )?;

    // Spans go inline beside the occurrence id wherever a statement reads one
    // (milestone 5, lane ST). `span_of` resolves an id against the arena the
    // same facts value carries, which is the only place both are in hand.
    let span_of = |occurrence: SourceOccurrenceId| {
        let range = facts.occurrences.occurrence(occurrence).range;
        (range.start_byte, range.end_byte)
    };

    check_cancelled(cancellation)?;
    // One row a blob, not one a occurrence: on tract this is 962 inserts where
    // it was 1,240,271, and 45 percent of the cold-index writer's time.
    tx.prepare_cached(
        "INSERT INTO source_occurrence_arenas(blob_id, spans) VALUES(?1, jsonb(?2))",
    )?
    .execute(params![
        blob_id,
        encode_occurrence_arena(facts.occurrences.occurrences()),
    ])?;

    insert_try_rows_iter(
        tx,
        "INSERT INTO source_imports(blob_id, import_id, statement, is_wildcard, is_global,
            identifier, alias, path_kind, declaration_occurrence_id, target_occurrence_id,
            alias_occurrence_id, has_structured_path, is_macro_use,
            declaration_start_byte, declaration_end_byte, target_start_byte, target_end_byte,
            alias_start_byte, alias_end_byte) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        facts.imports.iter().enumerate().map(|(index, import)| {
            let import_id = usize_to_i64(index)?;
            Ok((
                blob_id,
                import_id,
                &import.statement,
                i64::from(import.is_wildcard),
                i64::from(import.is_global),
                &import.identifier,
                &import.alias,
                import
                    .path
                    .as_ref()
                    .and_then(|path| path.kind)
                    .map(|kind| kind.persist_tag()),
                i64::from(import.declaration.get()),
                import.target.map(|id| i64::from(id.get())),
                import.alias_occurrence.map(|id| i64::from(id.get())),
                i64::from(import.path.is_some()),
                i64::from(import.is_macro_use),
                usize_to_i64(span_of(import.declaration).0)?,
                usize_to_i64(span_of(import.declaration).1)?,
                import
                    .target
                    .map(span_of)
                    .map(|(start, _)| start)
                    .map(usize_to_i64)
                    .transpose()?,
                import
                    .target
                    .map(span_of)
                    .map(|(_, end)| end)
                    .map(usize_to_i64)
                    .transpose()?,
                import
                    .alias_occurrence
                    .map(span_of)
                    .map(|(start, _)| start)
                    .map(usize_to_i64)
                    .transpose()?,
                import
                    .alias_occurrence
                    .map(span_of)
                    .map(|(_, end)| end)
                    .map(usize_to_i64)
                    .transpose()?,
            ))
        }),
        cancellation,
    )?;

    insert_try_rows_iter(
        tx,
        "INSERT INTO source_import_segments(blob_id, import_id, ordinal, segment) VALUES",
        "(?, ?, ?, ?)",
        facts
            .imports
            .iter()
            .enumerate()
            .flat_map(|(index, import)| {
                import.path.iter().flat_map(move |path| {
                    path.segments
                        .iter()
                        .enumerate()
                        .map(move |(ordinal, segment)| {
                            Ok((
                                blob_id,
                                usize_to_i64(index)?,
                                usize_to_i64(ordinal)?,
                                segment,
                            ))
                        })
                })
            }),
        cancellation,
    )?;

    insert_try_rows_iter(
        tx,
        "INSERT INTO source_import_scopes(blob_id, import_id, ordinal, occurrence_id,
            start_byte, end_byte) VALUES",
        "(?, ?, ?, ?, ?, ?)",
        facts
            .imports
            .iter()
            .enumerate()
            .flat_map(|(index, import)| {
                import.path.iter().flat_map(move |path| {
                    path.lexical_scopes
                        .iter()
                        .enumerate()
                        .map(move |(ordinal, scope)| {
                            let (scope_start, scope_end) = span_of(*scope);
                            Ok((
                                blob_id,
                                usize_to_i64(index)?,
                                usize_to_i64(ordinal)?,
                                i64::from(scope.get()),
                                usize_to_i64(scope_start)?,
                                usize_to_i64(scope_end)?,
                            ))
                        })
                })
            }),
        cancellation,
    )?;

    insert_try_rows_iter(
        tx,
        "INSERT INTO source_import_prefixes(blob_id, import_id, ordinal, prefix) VALUES",
        "(?, ?, ?, ?)",
        facts
            .imports
            .iter()
            .enumerate()
            .flat_map(|(index, import)| {
                import.path.iter().flat_map(move |path| {
                    path.lexical_prefixes
                        .iter()
                        .enumerate()
                        .map(move |(ordinal, prefix)| {
                            Ok((
                                blob_id,
                                usize_to_i64(index)?,
                                usize_to_i64(ordinal)?,
                                prefix,
                            ))
                        })
                })
            }),
        cancellation,
    )?;

    let visibility_labels = declaration_visibility::labels_by_declaration(facts);
    let mut declarations = Vec::new();
    for (index, declaration) in facts.occurrences.declarations().iter().enumerate() {
        check_cancelled(cancellation)?;
        let declaration_id = SourceDeclarationId::try_from_index(index)
            .expect("source declaration ids must fit in a u32");
        let lexical = facts.occurrences.lexical_declaration(declaration_id);
        // The whole range, not just the byte span: the selected lexical
        // definition reader returns a Range and is on the point path.
        let occurrence = facts.occurrences.occurrence(declaration.occurrence);
        let range = occurrence.range;
        let name_range = declaration
            .name
            .map(|name| facts.occurrences.occurrence(name).range);
        declarations.push((
            blob_id,
            usize_to_i64(index)?,
            i64::from(declaration.occurrence.get()),
            declaration.name.map(|name| i64::from(name.get())),
            lexical.map(|fact| fact.kind.label()),
            lexical.map(|fact| fact.identifier.as_str()),
            usize_to_i64(range.start_byte)?,
            usize_to_i64(range.end_byte)?,
            usize_to_i64(range.start_line)?,
            usize_to_i64(range.end_line)?,
            name_range
                .map(|range| usize_to_i64(range.start_byte))
                .transpose()?,
            name_range
                .map(|range| usize_to_i64(range.end_byte))
                .transpose()?,
            name_range
                .map(|range| usize_to_i64(range.start_line))
                .transpose()?,
            name_range
                .map(|range| usize_to_i64(range.end_line))
                .transpose()?,
            i64::from(provenance_code(occurrence.provenance)),
            visibility_labels[index],
        ));
    }
    insert_rows(
        tx,
        "INSERT INTO source_declarations(
           blob_id, declaration_id, occurrence_id, name_occurrence_id,
           lexical_kind, lexical_identifier,
           start_byte, end_byte, start_line, end_line,
           name_start_byte, name_end_byte, name_start_line, name_end_line,
           provenance, visibility
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &declarations,
        cancellation,
    )?;

    let mut declaration_units_statement = Vec::new();
    for &(declaration_id, unit_key) in declaration_units {
        check_cancelled(cancellation)?;
        assert!(
            declaration_id.index() < facts.occurrences.declaration_count(),
            "source declaration-unit link points outside declaration rows"
        );
        assert!(
            unit_key >= 0,
            "source declaration-unit link has a negative unit key"
        );
        declaration_units_statement.push((blob_id, i64::from(declaration_id.get()), unit_key));
    }
    insert_rows(
        tx,
        "INSERT INTO source_declaration_units(blob_id, declaration_id, unit_key) VALUES",
        "(?, ?, ?)",
        &declaration_units_statement,
        cancellation,
    )?;

    if let Some(storage) = storage {
        (storage.insert)(tx, blob_id, facts, cancellation)?;
    }

    declaration_visibility::insert_source_native_declaration_bridges_tx(
        tx,
        blob_id,
        facts,
        cancellation,
    )?;
    declaration_visibility::insert_source_declaration_metadata_bridges_tx(
        tx,
        blob_id,
        facts,
        metadata_links,
        cancellation,
    )?;
    declaration_visibility::insert_source_declaration_visibility_facts_tx(
        tx,
        blob_id,
        facts,
        metadata_links,
        cancellation,
    )?;

    let structural = encode_structural_facts(facts, &span_of, cancellation)?;
    tx.prepare_cached(
        "INSERT INTO source_structural_facts(blob_id, nodes, roles, occurrence_roles, role_coverage)
         VALUES(?1, jsonb(?2), jsonb(?3), jsonb(?4), jsonb(?5))",
    )?
    .execute(params![
        blob_id,
        structural.nodes,
        structural.roles,
        structural.occurrence_roles,
        structural.role_coverage,
    ])?;
    {
        let mut insert = tx.prepare_cached(
            "INSERT INTO source_structural_recovered_regions(blob_id, ordinal, start_byte, end_byte)
             VALUES(?1, ?2, ?3, ?4)",
        )?;
        for (ordinal, region) in facts.structural.recovered_regions().iter().enumerate() {
            check_cancelled(cancellation)?;
            insert.execute(params![
                blob_id,
                usize_to_i64(ordinal)?,
                usize_to_i64(region.start_byte)?,
                usize_to_i64(region.end_byte)?,
            ])?;
        }
    }
    super::recovered_words::insert_recovered_words(
        tx,
        blob_id,
        facts.structural.recovered_words(),
        cancellation,
    )?;

    check_cancelled(cancellation)?;
    let identity_matches: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM source_fact_manifests AS manifest
         JOIN blob_meta AS meta ON meta.blob_id = manifest.blob_id
         WHERE manifest.blob_id = ?1 AND manifest.publication_state = 'building'
           AND meta.source_facts_version = ?2 AND manifest.facts_version = ?2
           AND manifest.structural_format_identity IS ?3)",
        params![
            blob_id,
            identity.facts_version,
            identity.witness.as_ref().map(|w| w.as_slice())
        ],
        |row| row.get(0),
    )?;
    if !identity_matches {
        return Err(StoreError::corrupt(format!(
            "source format identity mismatch for blob {blob_id}"
        )));
    }
    crate::cache_db::seal_validation::validate_source_fact_seal(tx, blob_id)?;
    super::publication::seal(tx, "source_fact_manifests", "blob_id", blob_id, &[])?;
    check_cancelled(cancellation)?;
    Ok(())
}

#[cfg(test)]
mod kotlin_publication_tests;

// One statement checks publication even for a file with no matching references.
// Lookup headers can use shared lookup keys rather than positioned reference
// keys (Go root paths), so the reference-name inventory is joined by blob.
// File ordinals retain the caller's exact ProjectFile identities and snapshots.
pub(crate) const REFERENCE_NAMES_IN_FILES_SQL: &str = r#"
WITH files AS MATERIALIZED (
 SELECT request.key AS ordinal, blob.id AS blob_id,
        EXISTS (SELECT 1 FROM source_fact_readiness visibility
                WHERE visibility.blob_id=blob.id AND visibility.available=1)
        AND EXISTS (SELECT 1 FROM resolution_fragment_interiors interior
                    JOIN resolution_producer_epochs epoch ON epoch.lang=interior.lang
                    WHERE interior.blob_id=blob.id AND interior.publication_state='complete'
                    AND interior.producer_epoch=epoch.producer_epoch) AS available
 FROM json_each(?1) request
 LEFT JOIN workspace_file_versions source
   ON source.workspace_id=json_extract(request.value,'$[0]')
  AND source.lang=json_extract(request.value,'$[1]')
  AND source.generation=json_extract(request.value,'$[2]')
  AND source.rel_path=json_extract(request.value,'$[4]') AND source.input_kind='source'
  AND source.valid_from<=json_extract(request.value,'$[3]')
  AND (source.valid_until IS NULL OR json_extract(request.value,'$[3]')<source.valid_until)
 LEFT JOIN blobs blob ON blob.blob_oid=source.blob_oid
  AND blob.lang=source.lang AND blob.generation=source.generation
  AND blob.parse_variant=COALESCE(source.decision_digest,x'')
), references_by_name AS (
 SELECT files.ordinal,
        CASE WHEN substr(name.spelling,1,2)='r#' THEN substr(name.spelling,3)
             ELSE name.spelling END AS spelling
 FROM files
 JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=files.blob_id
 JOIN resolution_identities name ON name.id=lookup.identity_id
 WHERE files.available=1 AND EXISTS (SELECT 1 FROM resolution_semantic_sites site
               WHERE site.blob_id=files.blob_id AND site.semantic_role='reference')
)
SELECT ordinal, NULL, available FROM files
UNION ALL
SELECT min(ordinal), spelling, 1 FROM references_by_name
WHERE spelling IN (SELECT value FROM json_each(?2)) GROUP BY spelling
"#;

impl super::AnalyzerStore {
    /// Match normalized terminal names against source-owned references in one batch.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn reference_names_in_files(
        &self,
        files: &[(super::WorkspaceSnapshotId, String)],
        names: &[String],
    ) -> Result<HashMap<String, usize>> {
        let requests: Vec<_> = files
            .iter()
            .map(|(snapshot, path)| {
                (
                    snapshot.workspace_id.as_str(),
                    snapshot.lang.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision,
                    path.as_str(),
                )
            })
            .collect();
        let conn = self.read_conn()?;
        let mut statement = conn.prepare_cached(REFERENCE_NAMES_IN_FILES_SQL)?;
        let rows = statement.query_map(
            params![
                serde_json::to_string(&requests).expect("source file selections serialize"),
                serde_json::to_string(names).expect("reference names serialize")
            ],
            |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            },
        )?;
        let mut result = HashMap::default();
        let mut unavailable = Vec::new();
        for row in rows {
            let (ordinal, name, available) = row?;
            // Build constraints do not suppress facts: Go publishes canonical facts
            // for every source, including files excluded by GOOS, GOARCH or build
            // tags. A file can still lack them for other reasons, and then it may
            // reference any name, so the caller must not read an empty answer.
            if !available {
                unavailable.push(&files[ordinal]);
            }
            if let Some(name) = name {
                result.insert(name, ordinal);
            }
        }
        if !unavailable.is_empty() {
            return Err(StoreError::new(format!(
                "reference names in files: source facts or current resolution are not published for {unavailable:?}"
            )));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod roundtrip_properties {
    use super::super::{AnalyzerStore, decode_structural_nodes, decode_structural_roles};
    use super::*;
    use brokk_bifrost_core::analyzer::Range;
    use brokk_bifrost_core::analyzer::parsed_file::{SourceImportFact, SourceImportPathFact};
    use brokk_bifrost_core::analyzer::source_facts::{
        SourceDeclaration, SourceFactRows, SourceOccurrence,
    };
    use brokk_bifrost_core::analyzer::structural::callable::CallSiteFacts;
    use brokk_bifrost_core::analyzer::structural::facts::{
        NormalizedNode, RoleTarget, StructuralFactRows,
    };
    use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
    use brokk_bifrost_core::compact_graph::CompactRows;

    fn seal_fixture_facts() -> ParsedSourceFacts {
        let occurrence =
            |start_byte, end_byte, start_line, end_line, provenance| SourceOccurrence {
                range: Range {
                    start_byte,
                    end_byte,
                    start_line,
                    end_line,
                },
                provenance,
            };
        let id = SourceOccurrenceId::new;
        let occurrences = SourceFactRows::new(
            vec![
                occurrence(0, 100, 1, 8, SourceOccurrenceProvenance::PrimaryNode),
                occurrence(10, 40, 2, 4, SourceOccurrenceProvenance::ExplicitSubspan),
                occurrence(20, 30, 3, 4, SourceOccurrenceProvenance::Embedded),
            ],
            vec![SourceDeclaration {
                occurrence: id(0),
                name: Some(id(1)),
            }],
        );
        let nodes = (0..4)
            .map(|index| NormalizedNode {
                kind: if index == 3 {
                    NormalizedKind::Call
                } else if index == 2 {
                    NormalizedKind::Class
                } else {
                    NormalizedKind::StringLiteral
                },
                secondary_kind: (index == 2).then_some(NormalizedKind::Assignment),
                boolean_value: None,
                parenthesized: [Some(true), Some(false), None, None][index],
                assignment_shape: None,
                integer_literal_value: None,
                duplicate_key: None,
                is_async: None,
                unsafe_context: None,
                declaration_attributes: (index == 0).then(|| {
                    brokk_bifrost_core::analyzer::structural::facts::DeclarationAttributes {
                        modifiers: vec!["public".to_owned(), "final".to_owned()],
                        type_kind: Some("class".to_owned()),
                    }
                }),
                string_value: None,
                construct: None,
                occurrence: id(0),
                parent: None,
                name: Some(id(1)),
                extra_names: if index == 2 {
                    vec![id(2)]
                } else {
                    Vec::new()
                },
                subtree_end: index as u32 + 1,
                call_site: (index == 3).then(|| {
                    CallSiteFacts::of_coverage(
                        brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage::CandidateMacroDerived,
                    ).continuing()
                }),
            })
            .collect();
        let mut roles: Vec<_> = [
            brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
            brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Spread,
            brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Ref,
            brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Out,
            brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::In,
        ]
        .into_iter()
        .map(|mode| RoleTarget {
            canonical_operator: None,
            role: Role::Kwarg,
            mode,
            keyword: Some(id(2)),
            node: None,
            occurrence: id(0),
            name: Some(id(1)),
        })
        .collect();
        roles.push(RoleTarget {
            canonical_operator: Some("is not"),
            role: Role::Operator,
            mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
            keyword: None,
            node: None,
            occurrence: id(0),
            name: Some(id(1)),
        });
        ParsedSourceFacts {
            js_ts: None,
            php: None,
            cpp: None,
            go: None,
            java: None,
            scala: None,
            ruby: None,
            python: None,
            source_bytes: 100,
            occurrences,
            structural: StructuralFactRows::new(
                nodes,
                CompactRows::from_parts(vec![0, 6, 6, 6, 6], roles),
                CompactRows::from_parts(vec![0, 0, 0, 0, 0], vec![]),
                vec![],
            )
            .with_coverage(vec![(
                2,
                Role::Members,
                brokk_bifrost_core::analyzer::structural::kinds::RoleCoverage::Complete,
            )]),
            native_site_occurrences: vec![],
            native_declaration_sources: vec![],
            declaration_visibilities: None,
            rust_declaration_properties: vec![],
            rust_modules: None,
            rust_types: vec![],
            rust_items: Default::default(),
            imports: vec![SourceImportFact {
                declaration: id(1),
                target: Some(id(2)),
                alias_occurrence: None,
                statement: "import a.b.c".into(),
                is_wildcard: false,
                is_global: false,
                is_macro_use: false,
                identifier: Some("c".into()),
                alias: None,
                path: Some(SourceImportPathFact {
                    kind: None,
                    segments: vec!["a".into(), "b".into(), "c".into()],
                    lexical_prefixes: vec!["outer".into(), "inner".into()],
                    lexical_scopes: vec![id(0)],
                }),
            }],
            generic_imports: vec![],
            rust_import_contexts: vec![],
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: publication must reject injected child corruption and roll back"
    )]
    fn seal_writer_fault_rolls_back() {
        let facts = seal_fixture_facts();
        for (fault, expected_error) in [
            (
                "CREATE TRIGGER inject_bad_import AFTER INSERT ON source_imports BEGIN UPDATE source_imports SET has_structured_path=0 WHERE blob_id=NEW.blob_id; END;",
                "canonical import path availability is inconsistent",
            ),
            (
                "CREATE TRIGGER inject_missing_metadata AFTER INSERT ON source_structural_facts BEGIN UPDATE blob_meta SET metadata_bridges_required=1 WHERE blob_id=NEW.blob_id; UPDATE source_fact_manifests SET metadata_bridge_count=NULL WHERE blob_id=NEW.blob_id; END;",
                "source metadata bridge requirement is missing",
            ),
            (
                "CREATE TRIGGER inject_missing_native AFTER INSERT ON source_structural_facts BEGIN UPDATE blob_meta SET native_bridges_required=1 WHERE blob_id=NEW.blob_id; UPDATE source_fact_manifests SET native_bridge_count=NULL WHERE blob_id=NEW.blob_id; END;",
                "source native declaration bridge requirement is missing",
            ),
        ] {
            let facts = facts.clone();
            let directory = tempfile::tempdir().unwrap();
            let store = AnalyzerStore::open_persistent(&directory.path().join("fault.db")).unwrap();
            store.conn.execute(move |conn| {
            // Let the injected corruption reach the final writer boundary.
            conn.execute_batch("DROP TRIGGER common_source_requirements_are_immutable; DROP TRIGGER source_fact_metadata_bridge_count_is_immutable; DROP TRIGGER source_fact_native_bridge_count_is_immutable;").unwrap();
            conn.execute_batch(fault).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute("INSERT INTO blobs(blob_oid,lang) VALUES('1111111111111111111111111111111111111111','fixture')", []).unwrap();
            let blob_id = tx.last_insert_rowid();
            tx.execute("INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package,
                stored_unit_count, range_count, signature_count, signature_metadata_count,
                supertype_count, child_count, import_statement_count, type_identifier_count, is_complete, source_facts_version)
                VALUES(?1, (SELECT lang FROM blobs WHERE id = ?1), 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, ?2)",
                params![blob_id, SOURCE_FACTS_VERSION]).unwrap();
            let error = insert_source_facts_tx(None, &tx, blob_id, brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::new(SOURCE_FACTS_VERSION, None), &facts, SourceDeclarationLinks::default(), &CancellationToken::new()).unwrap_err();
            assert_eq!(error.kind, brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt);
            assert!(error.to_string().contains(expected_error), "{error}");
            tx.rollback().unwrap();
            for table in ["blobs", "source_fact_manifests"] {
                let count: i64 = conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
                assert_eq!(count, 0);
            }
        });
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22714: cancelled source-fact persistence returned an untyped StoreError, so is_cancelled() was false"
    )]
    fn cancelled_publication_reports_typed_cancellation() {
        let facts = seal_fixture_facts();
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("cancel.db")).unwrap();
        store.conn.execute(move |conn| {
            let tx = conn.transaction().unwrap();
            tx.execute("INSERT INTO blobs(blob_oid,lang) VALUES('1111111111111111111111111111111111111111','fixture')", []).unwrap();
            let blob_id = tx.last_insert_rowid();
            let cancellation = CancellationToken::new();
            cancellation.cancel();
            let error = insert_source_facts_tx(None, &tx, blob_id, brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::new(SOURCE_FACTS_VERSION, None), &facts, SourceDeclarationLinks::default(), &cancellation).unwrap_err();
            assert!(error.is_cancelled(), "{error}");
            tx.rollback().unwrap();
        });
    }
    /// The words a malformed blob persists (#21856): written through the common
    /// structural insert, read back equal to what the collector produced, shared
    /// by every path of the blob, and gone with the blob.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn recovered_words_roundtrip_and_leave_with_their_blob() {
        let identity = structural_format_identity(Language::Python);
        let mut facts = seal_fixture_facts();
        let words: Vec<Box<str>> = ["Foo", "bar", "caf\u{e9}", "x_1"]
            .into_iter()
            .map(Box::from)
            .collect();
        let mut sorted = words.clone();
        sorted.sort_unstable();
        facts.structural = facts.structural.with_recovered_words(sorted.clone());
        let (rows, payload) = source_fact_cost_with_storage(None, &facts, &[], &[]);
        let (healthy_rows, healthy_payload) =
            source_fact_cost_with_storage(None, &seal_fixture_facts(), &[], &[]);
        assert_eq!(rows, healthy_rows + sorted.len());
        assert_eq!(
            payload,
            healthy_payload + sorted.iter().map(|word| word.len()).sum::<usize>()
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("words.db");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let blob_id = store.conn.execute(move |conn| {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'python')",
                ["1111111111111111111111111111111111111111"],
            )
            .unwrap();
            let blob_id = tx.last_insert_rowid();
            tx.execute("INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package,
                stored_unit_count, range_count, signature_count, signature_metadata_count,
                supertype_count, child_count, import_statement_count, type_identifier_count, is_complete, source_facts_version)
                VALUES(?1, (SELECT lang FROM blobs WHERE id = ?1), 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, ?2)",
                params![blob_id, identity.facts_version]).unwrap();
            insert_source_facts_tx(
                None,
                &tx,
                blob_id,
                identity,
                &facts,
                SourceDeclarationLinks::default(),
                &CancellationToken::new(),
            )
            .unwrap();
            tx.commit().unwrap();
            blob_id
        });
        drop(store);
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let read_words = |store: &AnalyzerStore| -> Vec<Box<str>> {
            let mut conn = store.read_conn().unwrap();
            let tx = conn.transaction().unwrap();
            let mut statement = tx
                .prepare("SELECT word FROM source_structural_recovered_words WHERE blob_id=?1 ORDER BY word")
                .unwrap();
            statement
                .query_map([blob_id], |row| row.get::<_, String>(0))
                .unwrap()
                .map(|word| word.unwrap().into())
                .collect()
        };
        assert_eq!(read_words(&store), sorted);
        store.conn.execute(move |conn| {
            super::super::sealed_families::fixture_rows(conn, |conn| {
                conn.execute("DELETE FROM blobs WHERE id=?1", [blob_id])
                    .unwrap();
            });
        });
        assert_eq!(read_words(&store), Vec::<Box<str>>::new());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn source_families_roundtrip_distinct_ranges_flags_and_import_counts() {
        let identity = structural_format_identity(Language::Python);
        let facts = seal_fixture_facts();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.db");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let stored_facts = facts.clone();
        let blob_id = store.conn.execute(move |conn| {
            let facts = stored_facts;
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'python')",
                ["1111111111111111111111111111111111111111"],
            )
            .unwrap();
            let blob_id = tx.last_insert_rowid();
            tx.execute("INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package,
                stored_unit_count, range_count, signature_count, signature_metadata_count,
                supertype_count, child_count, import_statement_count, type_identifier_count, is_complete, source_facts_version)
                VALUES(?1, (SELECT lang FROM blobs WHERE id = ?1), 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, ?2)",
                params![blob_id, identity.facts_version]).unwrap();
            insert_source_facts_tx(
                None,
                &tx,
                blob_id,
                identity,
                &facts,
                SourceDeclarationLinks::default(),
                &CancellationToken::new(),
            )
            .unwrap();
            tx.commit().unwrap();
            blob_id
        });
        drop(store);
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        let mut conn = store.read_conn().unwrap();
        let tx = conn.transaction().unwrap();
        assert_eq!(
            read_source_identity_rows(&tx, blob_id, 3, 1, &|| true)
                .unwrap()
                .unwrap(),
            facts.occurrences
        );
        assert_eq!(
            read_source_imports(&tx, blob_id, &|| true)
                .unwrap()
                .unwrap(),
            facts.imports
        );
        let counts: (usize, usize, usize, usize) = tx.query_row(
            "SELECT import_count, import_segment_count, import_scope_count, import_prefix_count FROM source_fact_manifests WHERE blob_id=?1",
            [blob_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))).unwrap();
        assert_eq!(counts, (1, 3, 1, 2));
        for (table, expected) in [
            ("source_imports", 1),
            ("source_import_segments", 3),
            ("source_import_scopes", 1),
            ("source_import_prefixes", 2),
        ] {
            let count: usize = tx
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE blob_id=?1"),
                    [blob_id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, expected, "{table}");
        }
        let mut statement = tx.prepare("SELECT start_byte, end_byte, start_line, end_line, provenance FROM source_occurrences WHERE blob_id=?1 ORDER BY occurrence_id").unwrap();
        let rows = statement
            .query_map([blob_id], |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, usize>(1)?,
                    row.get::<_, usize>(2)?,
                    row.get::<_, usize>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (0, 100, 1, 8, "primary_node".into()),
                (10, 40, 2, 4, "explicit_subspan".into()),
                (20, 30, 3, 4, "embedded".into())
            ]
        );
        let name_range: (usize, usize, usize, usize) = tx.query_row(
            "SELECT name_start_byte, name_end_byte, name_start_line, name_end_line FROM source_declarations WHERE blob_id=?1",
            [blob_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))).unwrap();
        assert_eq!(name_range, (10, 40, 2, 4));
        let (nodes, roles, coverage): (String, String, String) = tx
            .query_row(
                "SELECT json(nodes), json(roles), json(role_coverage) FROM source_structural_facts WHERE blob_id=?1",
                [blob_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(coverage, format!("[[2,{},0,null]]", Role::Members.code()));
        let storage: (String, bool, String) = tx
            .query_row(
                "SELECT typeof(nodes), json_valid(nodes, 8), json_type(nodes)
                 FROM source_structural_facts WHERE blob_id=?1",
                [blob_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(storage, ("blob".to_owned(), true, "array".to_owned()));
        let encoded: serde_json::Value = serde_json::from_str(&nodes).unwrap();
        for (index, node) in encoded.as_array().unwrap().iter().enumerate() {
            assert_eq!(node.as_array().unwrap().len(), 30);
            // Position 26 is the callee spelling, absent for a written callee.
            assert!(node[26].is_null());
            // Position 27 is the optional orthogonal secondary normalized kind.
            if index == 2 {
                assert_eq!(
                    node[27],
                    serde_json::json!(NormalizedKind::Assignment.code())
                );
                assert_eq!(node[28], serde_json::json!([20, 30]));
            } else {
                assert!(node[27].is_null());
                assert!(node[28].is_null());
            }
        }
        assert_eq!(encoded[0][24], serde_json::json!(["public", "final"]));
        assert_eq!(encoded[0][25], serde_json::json!("class"));
        assert!(encoded[1][24].is_null());
        assert!(encoded[1][25].is_null());
        let mut with_certificate = encoded.clone();
        with_certificate[3][29] = serde_json::json!(1);
        let certified = decode_structural_nodes(&with_certificate.to_string()).unwrap();
        assert!(
            certified[3]
                .call_site
                .as_ref()
                .unwrap()
                .callee_name_fixed_by_method_syntax
        );
        with_certificate[3][29] = serde_json::json!(2);
        assert!(decode_structural_nodes(&with_certificate.to_string()).is_err());
        with_certificate[3][29] = serde_json::Value::Null;
        with_certificate[0][29] = serde_json::json!(1);
        assert!(decode_structural_nodes(&with_certificate.to_string()).is_err());
        let decoded_nodes = decode_structural_nodes(&nodes).unwrap();
        assert!(
            !decoded_nodes[3]
                .call_site
                .as_ref()
                .unwrap()
                .callee_name_fixed_by_method_syntax
        );
        let attributes = decoded_nodes[0].declaration_attributes.as_ref().unwrap();
        assert_eq!(attributes.modifiers, ["public", "final"]);
        assert_eq!(attributes.type_kind.as_deref(), Some("class"));
        assert!(decoded_nodes[1].declaration_attributes.is_none());
        assert_eq!(
            decoded_nodes
                .iter()
                .map(|node| node.secondary_kind)
                .collect::<Vec<_>>(),
            vec![None, None, Some(NormalizedKind::Assignment.code()), None]
        );
        assert_eq!(
            decoded_nodes
                .iter()
                .map(|node| node.extra_names.clone())
                .collect::<Vec<_>>(),
            vec![
                Vec::new(),
                Vec::new(),
                vec![crate::analyzer::store::PersistedSpan { start: 20, end: 30 }],
                Vec::new(),
            ]
        );
        // A node array without trailing slot 28 reads as having no extra names.
        let mut without_extra_slot = encoded.clone();
        for node in without_extra_slot.as_array_mut().unwrap() {
            node.as_array_mut().unwrap().truncate(28);
            assert_eq!(node.as_array().unwrap().len(), 28);
        }
        let legacy_decoded =
            decode_structural_nodes(&serde_json::to_string(&without_extra_slot).unwrap()).unwrap();
        assert!(
            legacy_decoded
                .iter()
                .all(|node| node.extra_names.is_empty())
        );
        let mut odd_extra = encoded.clone();
        odd_extra[0][28] = serde_json::json!([1]);
        assert!(decode_structural_nodes(&serde_json::to_string(&odd_extra).unwrap()).is_err());
        let nodes = decoded_nodes;
        assert_eq!(
            nodes
                .iter()
                .map(|node| node.parenthesized)
                .collect::<Vec<_>>(),
            vec![Some(true), Some(false), None, None]
        );
        assert!(nodes[3].call_site.as_ref().unwrap().continues_callee_groups);
        assert_eq!(nodes[3].call_site.as_ref().unwrap().coverage, 5);
        let coverage =
            brokk_bifrost_core::analyzer::structural::callable::CallShapeCoverage::from_code(5)
                .unwrap();
        assert_eq!(coverage.label(), "candidate_macro_derived");
        assert!(!coverage.is_exact());
        let encoded_roles: serde_json::Value = serde_json::from_str(&roles).unwrap();
        assert_eq!(encoded_roles[0].as_array().unwrap().len(), 10);
        assert_eq!(encoded_roles[5].as_array().unwrap().len(), 11);
        assert_eq!(
            decode_structural_roles(&roles).unwrap()[5]
                .canonical_operator
                .as_deref(),
            Some("is not")
        );
        assert_eq!(
            decode_structural_roles(&roles).unwrap()[0].canonical_operator,
            None
        );
        for invalid in [serde_json::json!(3), serde_json::Value::Null] {
            let mut malformed = encoded_roles.clone();
            malformed[5][10] = invalid;
            assert!(decode_structural_roles(&malformed.to_string()).is_err());
        }
        let mut extra = encoded_roles.clone();
        extra[5]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("extra"));
        assert!(decode_structural_roles(&extra.to_string()).is_err());
        let mut wrong_role = encoded_roles.clone();
        wrong_role[0]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("is not"));
        assert!(decode_structural_roles(&wrong_role.to_string()).is_err());
        let mut corrupt_roles: serde_json::Value = serde_json::from_str(&roles).unwrap();
        corrupt_roles[0][2] = serde_json::json!(9);
        assert!(decode_structural_roles(&corrupt_roles.to_string()).is_err());
        let roles = decode_structural_roles(&roles).unwrap();
        assert_eq!(
            roles.iter().map(|role| role.mode).collect::<Vec<_>>(),
            vec![
                brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain,
                brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Spread,
                brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Ref,
                brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Out,
                brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::In,
                brokk_bifrost_core::analyzer::structural::facts::ArgumentMode::Plain
            ]
        );
        for role in roles.into_iter().take(5) {
            let keyword = role.keyword.unwrap();
            let name = role.name.unwrap();
            assert_eq!((keyword.start, keyword.end), (20, 30));
            assert_eq!((name.start, name.end), (10, 40));
        }
        drop(statement);
        tx.commit().unwrap();
        drop(conn);
        let key = super::super::BlobKey::unvaried(
            git2::Oid::from_str("1111111111111111111111111111111111111111").unwrap(),
            "python",
        );
        let read = || {
            store.load_structural_facts_rows_with_identity(
                &key,
                super::super::GenerationId::BOOTSTRAP,
                identity,
            )
        };
        assert_eq!(
            read().unwrap().unwrap().role_coverage,
            vec![(2, Role::Members.code(), 0, None)]
        );
        let loaded = read().unwrap().unwrap();
        assert_eq!(
            loaded.roles[5].canonical_operator.as_deref(),
            Some("is not")
        );
        assert!(
            loaded.roles[..5]
                .iter()
                .all(|role| role.canonical_operator.is_none())
        );
        for malformed in [
            {
                let mut row = encoded_roles.clone();
                row[5][10] = serde_json::json!(42);
                row
            },
            {
                let mut row = encoded_roles.clone();
                row[5]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!("extra"));
                row
            },
            {
                let mut row = encoded_roles.clone();
                row[0]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!("is not"));
                row
            },
        ] {
            let json = malformed.to_string();
            store.conn.execute(move |conn| {
                conn.execute(
                    "UPDATE source_structural_facts SET roles=jsonb(?1) WHERE blob_id=?2",
                    params![json, blob_id],
                )
                .unwrap();
            });
            assert_eq!(
                read().unwrap_err().kind(),
                super::super::StoreErrorKind::Corrupt
            );
        }
        let original_roles = encoded_roles.to_string();
        store.conn.execute(move |conn| {
            conn.execute(
                "UPDATE source_structural_facts SET roles=jsonb(?1) WHERE blob_id=?2",
                params![original_roles, blob_id],
            )
            .unwrap();
        });
        let member = Role::Members.code();
        let arg = Role::Arg.code();
        let callee = Role::Callee.code();
        for malformed in [
            format!("[[99,{member},0,null]]"),
            format!("[[3,{member},0,null]]"),
            format!("[[2,{callee},0,null]]"),
            format!("[[3,{arg},0,null]]"),
            format!("[[2,{member},0,null],[2,{member},0,null]]"),
            format!("[[3,{arg},0,null],[2,{member},0,null]]"),
            format!("[[2,{member},0,[0]]]"),
            format!("[[2,{member},1,[]]]"),
            format!("[[2,{member},1,[1,0]]]"),
            format!("[[2,{member},1,[7]]]"),
        ] {
            let label = malformed.clone();
            store.conn.execute(move |conn| {
                conn.execute(
                    "UPDATE source_structural_facts SET role_coverage=jsonb(?1) WHERE blob_id=?2",
                    params![malformed, blob_id],
                )
                .unwrap();
            });
            assert_eq!(
                read().unwrap_err().kind(),
                super::super::StoreErrorKind::Corrupt,
                "{label}"
            );
        }
        store.conn.execute(move |conn| {
            conn.execute(
                "UPDATE source_structural_facts SET role_coverage=jsonb(?1), roles=jsonb_set(roles, '$[0][2]', 9) WHERE blob_id=?2",
                params![format!("[[2,{member},0,null]]"), blob_id],
            )
            .unwrap();
        });
        assert_eq!(
            read().unwrap_err().kind(),
            super::super::StoreErrorKind::Corrupt
        );
        // Restore a valid mode so this case fails only on the contradictory
        // role owner and kind, not on the corrupt mode above.
        store.conn.execute(move |conn| {
            conn.execute(
                "UPDATE source_structural_facts SET role_coverage=jsonb(?1), roles=jsonb_set(roles, '$[0][0]', 2, '$[0][1]', ?2, '$[0][2]', 0) WHERE blob_id=?3",
                params![format!("[[2,{member},0,null]]"), member, blob_id],
            )
            .unwrap();
        });
        assert_eq!(
            read().unwrap_err().kind(),
            super::super::StoreErrorKind::Corrupt
        );
    }
}

#[cfg(test)]
mod occurrence_arena_decoder_tests {
    use super::{
        decode_occurrence_arena_byte_spans, load_occurrence_arena_byte_spans,
        lookup_occurrence_byte_span,
    };

    #[test]
    fn occurrence_arena_stream_decoder_handles_valid_and_malformed_slots() {
        assert_eq!(decode_occurrence_arena_byte_spans("[]").unwrap(), vec![]);
        let spans =
            decode_occurrence_arena_byte_spans("[[1,4,99],[8,13],null,[\"bad\",2],[3]]").unwrap();
        assert_eq!(spans, vec![Some((1, 4)), Some((8, 13)), None, None, None]);
        assert_eq!(
            lookup_occurrence_byte_span(&spans, 0, "test").unwrap(),
            (1, 4)
        );
        assert!(lookup_occurrence_byte_span(&spans, 2, "test").is_err());
        assert!(lookup_occurrence_byte_span(&spans, -1, "test").is_err());
        assert!(lookup_occurrence_byte_span(&spans, 8, "test").is_err());
        assert!(decode_occurrence_arena_byte_spans("{").is_err());
        assert!(decode_occurrence_arena_byte_spans("{}").is_err());
    }

    #[test]
    fn occurrence_arena_loader_is_blob_scoped_and_optional() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_occurrence_arenas(blob_id INTEGER PRIMARY KEY, spans BLOB NOT NULL);").unwrap();
        conn.execute(
            "INSERT INTO source_occurrence_arenas VALUES(1, jsonb(?1))",
            ["[[2,5]]"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_occurrence_arenas VALUES(2, jsonb(?1))",
            ["[[7,9]]"],
        )
        .unwrap();
        assert_eq!(
            load_occurrence_arena_byte_spans(&conn, 1).unwrap(),
            Some(vec![Some((2, 5))])
        );
        assert_eq!(
            load_occurrence_arena_byte_spans(&conn, 2).unwrap(),
            Some(vec![Some((7, 9))])
        );
        assert_eq!(load_occurrence_arena_byte_spans(&conn, 3).unwrap(), None);
    }
}
