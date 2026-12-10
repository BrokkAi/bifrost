//! Generation-selected Ruby load publication readback from the JSONB arena.

use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

use crate::analyzer::store::source_facts::arena_json::{
    Value, array, flag, load_arena, names, optional, tag, tuple,
};

use crate::analyzer::store::source_facts::strict_bool;

use crate::analyzer::store::AnalyzerStore;

use crate::analyzer::store::GenerationId;

use crate::analyzer::store::Result;

use crate::analyzer::store::StoreError;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::ruby_facts::*;
use brokk_bifrost_core::analyzer::source_facts::SourceImportId;
use brokk_bifrost_core::analyzer::structural::facts::Span;
use brokk_bifrost_store_api::source_storage::RubySourceStorage;
use git2::Oid;
use rusqlite::{OptionalExtension, params};

#[doc(hidden)]
pub const RUBY_SOURCE_HEADER_SQL: &str = "SELECT blob.id, marker.logical_rows, marker.payload_bytes, source.import_count, source.source_bytes, marker.has_parse_errors, marker.runtime_boundary_kind
    FROM blobs AS blob
    JOIN source_ruby_manifests AS marker ON marker.blob_id = blob.id
    JOIN source_fact_manifests AS source ON source.blob_id = blob.id
    JOIN blob_meta AS meta ON meta.blob_id = blob.id
    JOIN source_fact_readiness AS ready ON ready.blob_id = blob.id
    WHERE blob.blob_oid = ?1 AND blob.lang = 'ruby' AND blob.parse_variant = x'' AND blob.generation = ?2
      AND marker.facts_version = ?3 AND source.facts_version = ?4 AND source.structural_format_identity IS ?5
      AND source.publication_state = 'complete' AND meta.is_complete = 1 AND ready.available = 1";

#[doc(hidden)]
pub const RUBY_IMPORTS_SQL: &str = "SELECT imports.import_id,
        imports.statement,imports.is_wildcard,imports.is_global,imports.identifier,imports.alias,imports.has_structured_path,
        COALESCE(imports.alias_start_byte,imports.target_start_byte),
        COALESCE(imports.alias_end_byte,imports.target_end_byte),
        EXISTS(SELECT 1 FROM import_statements AS generic WHERE generic.blob_id=imports.blob_id AND generic.source_import_id=imports.import_id)
    FROM source_imports AS imports
    WHERE imports.blob_id=?1 ORDER BY imports.import_id";

#[doc(hidden)]
pub const RUBY_ARENA_SQL: &str =
    "SELECT json(payload_jsonb) FROM source_ruby_arenas WHERE blob_id = ?1";

/// Decode the load arena: one `[kind, has_receiver, constant_segments_or_null]`
/// entry per canonical import, in import-id order.
pub(crate) fn decode_arena(payload: &Value) -> Result<Vec<RubyLoadFact>> {
    array(payload, "Ruby load arena")?
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let [kind, has_receiver, constant] = tuple::<3>(entry, "Ruby load")?;
            let kind = match tag(kind, "Ruby load kind")? {
                0 => RubyLoadKind::Require,
                1 => RubyLoadKind::RequireRelative,
                2 => RubyLoadKind::Load,
                3 => RubyLoadKind::Autoload,
                other => {
                    return Err(StoreError::corrupt(format!(
                        "invalid Ruby load kind {other}"
                    )));
                }
            };
            let autoload_constant = optional(constant, |parts| {
                let parts = names(parts, "Ruby constant segment")?;
                if parts.is_empty() {
                    return Err(StoreError::corrupt("Ruby constant path is empty"));
                }
                Ok(parts)
            })?;
            if autoload_constant.is_some() && kind != RubyLoadKind::Autoload {
                return Err(StoreError::corrupt("invalid canonical Ruby load shape"));
            }
            Ok(RubyLoadFact {
                import: SourceImportId::try_from_index(index)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?,
                kind,
                has_receiver: flag(has_receiver, "Ruby load receiver")?,
                autoload_constant,
            })
        })
        .collect()
}

impl RubySourceStorage for AnalyzerStore {
    fn ruby_source_facts(&self, oid: Oid, generation: GenerationId) -> Result<RubyFileSourceInfo> {
        self.read_source_transaction("ruby", generation, |tx| {
            type RubyPublicationHeader = (i64, usize, usize, usize, usize, i64, Option<u8>);
            let format =
                structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Ruby);
            let header: Option<RubyPublicationHeader> = tx
                .query_row(
                    RUBY_SOURCE_HEADER_SQL,
                    params![
                        oid.to_string(),
                        generation.get(),
                        RUBY_SOURCE_FACTS_VERSION,
                        format.facts_version,
                        format.witness.as_ref().map(|w| w.as_slice())
                    ],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                        ))
                    },
                )
                .optional()?;
            let (
                blob_id,
                expected_rows,
                expected_bytes,
                expected_imports,
                source_bytes,
                parse_errors,
                boundary,
            ) = header.ok_or_else(|| {
                StoreError::missing_required_source_facts(format!(
                    "canonical Ruby load facts unavailable for {oid}"
                ))
            })?;
            let facts = decode_arena(&load_arena(tx, RUBY_ARENA_SQL, blob_id, "Ruby source")?)?;
            let (logical_rows, payload_bytes) = super::ruby_publication::loads_cost(&facts);
            if facts.len() != expected_imports
                || logical_rows != expected_rows
                || payload_bytes != expected_bytes
            {
                return Err(StoreError::corrupt(
                    "canonical Ruby load publication is incomplete",
                ));
            }
            let mut loads = Vec::with_capacity(facts.len());
            let mut statement = tx.prepare_cached(RUBY_IMPORTS_SQL)?;
            let mut rows = statement.query([blob_id])?;
            while let Some(row) = rows.next()? {
                let Some(fact) = facts.get(loads.len()) else {
                    return Err(StoreError::corrupt(
                        "Ruby imports outnumber the published loads",
                    ));
                };
                if row.get::<_, usize>(0)? != loads.len() {
                    return Err(StoreError::new("Ruby load/import identities are not dense"));
                }
                if strict_bool(row.get(6)?, "Ruby load path")? {
                    return Err(StoreError::new("invalid canonical Ruby load shape"));
                }
                let binder_span = match (
                    row.get::<_, Option<usize>>(7)?,
                    row.get::<_, Option<usize>>(8)?,
                ) {
                    (Some(start_byte), Some(end_byte)) if start_byte <= end_byte => Some(Span {
                        start_byte,
                        end_byte,
                    }),
                    (None, None) => None,
                    _ => return Err(StoreError::new("invalid Ruby load source target range")),
                };
                loads.push(RubyLoadInfo {
                    import: ImportInfo {
                        raw_snippet: row.get(1)?,
                        is_wildcard: strict_bool(row.get(2)?, "Ruby load wildcard")?,
                        is_global: strict_bool(row.get(3)?, "Ruby load global")?,
                        identifier: row.get(4)?,
                        alias: row.get(5)?,
                        path: None,
                        binder_span,
                    },
                    kind: fact.kind,
                    has_receiver: fact.has_receiver,
                    autoload_constant: fact.autoload_constant.clone(),
                    generic: strict_bool(row.get(9)?, "Ruby generic import membership")?,
                });
            }
            if loads.len() != facts.len() {
                return Err(StoreError::corrupt(
                    "Ruby loads outnumber the canonical imports",
                ));
            }
            drop(rows);
            drop(statement);
            Ok(RubyFileSourceInfo {
                loads,
                source_bytes,
                has_parse_errors: strict_bool(parse_errors, "Ruby parse error state")?,
                runtime_boundary: boundary
                    .map(|tag| {
                        RubyRuntimeBoundary::from_tag(tag)
                            .ok_or_else(|| StoreError::new("invalid Ruby runtime boundary"))
                    })
                    .transpose()?,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::source_facts::arena_json::json;
    use crate::analyzer::store::source_facts::ruby_publication::encode_arena;

    fn load(index: u32, kind: RubyLoadKind, constant: Option<&[&str]>) -> RubyLoadFact {
        RubyLoadFact {
            import: SourceImportId::new(index),
            kind,
            has_receiver: index == 1,
            autoload_constant: constant
                .map(|parts| parts.iter().map(|part| (*part).to_owned()).collect()),
        }
    }

    #[test]
    fn arena_round_trips_every_load_kind() {
        let facts = RubySourceFacts {
            loads: vec![
                load(0, RubyLoadKind::Require, None),
                load(1, RubyLoadKind::RequireRelative, None),
                load(2, RubyLoadKind::Load, None),
                load(3, RubyLoadKind::Autoload, Some(&["Outer", "Visible"])),
                load(4, RubyLoadKind::Autoload, None),
            ],
            ..RubySourceFacts::default()
        };
        assert_eq!(decode_arena(&encode_arena(&facts)).unwrap(), facts.loads);
    }

    #[test]
    fn corrupt_arena_is_an_error_not_a_panic() {
        for corrupt in [
            json!({"loads": []}),
            json!([null]),
            json!([[0, false]]),
            json!([[4, false, null]]),
            json!([[-1, false, null]]),
            json!([[0, 0, null]]),
            json!([[3, false, []]]),
            json!([[3, false, [""]]]),
            json!([[3, false, "Outer"]]),
            json!([[0, false, ["Outer"]]]),
        ] {
            assert!(
                decode_arena(&corrupt).unwrap_err().is_corrupt(),
                "{corrupt} was accepted"
            );
        }
    }
}
