//! Publication of source-owned Ruby load facts as one JSONB arena per blob.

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

use super::ruby::decode_arena;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::ruby_facts::*;
use rusqlite::{Transaction, params};

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.ruby.as_ref().map(cost),
    insert,
};

pub fn cost(facts: &RubySourceFacts) -> (usize, usize) {
    loads_cost(&facts.loads)
}

/// The accounting of a load arena: one row for the family, one per load and one
/// per constant segment; the payload is the segment bytes.
pub fn loads_cost(loads: &[RubyLoadFact]) -> (usize, usize) {
    let constants = loads
        .iter()
        .filter_map(|load| load.autoload_constant.as_ref());
    (
        1 + loads.len() + constants.clone().map(Vec::len).sum::<usize>(),
        constants.flatten().map(String::len).sum(),
    )
}

pub(crate) const RUBY_ARENA_INSERT_SQL: &str =
    "INSERT INTO source_ruby_arenas(blob_id, payload_jsonb) VALUES(?1, jsonb(?2))";

/// One positional entry per load, indexed by import id:
/// `[kind, has_receiver, constant_segments_or_null]`.
pub(crate) fn encode_arena(facts: &RubySourceFacts) -> Value {
    Value::Array(
        facts
            .loads
            .iter()
            .map(|load| {
                let kind: u8 = match load.kind {
                    RubyLoadKind::Require => 0,
                    RubyLoadKind::RequireRelative => 1,
                    RubyLoadKind::Load => 2,
                    RubyLoadKind::Autoload => 3,
                };
                json!([kind, load.has_receiver, load.autoload_constant])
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
    let Some(facts) = &source.ruby else {
        return Ok(());
    };
    if facts.loads.len() != source.imports.len()
        || facts.loads.iter().enumerate().any(|(index, load)| {
            load.import.index() != index
                || load
                    .autoload_constant
                    .as_ref()
                    .is_some_and(|parts| parts.is_empty() || parts.iter().any(String::is_empty))
        })
        || facts
            .runtime_boundary
            .is_some_and(|(boundary, _)| boundary.index() >= source.occurrences.occurrence_count())
    {
        return Err(StoreError::corrupt(format!(
            "Ruby source manifest for blob {blob_id} has inconsistent load identities, constant presence, or boundary: {facts:?}; imports: {:?}",
            source.imports
        )));
    }
    check_cancelled(cancellation)?;
    // The decoder owns the row-shape rules that the dropped child tables
    // enforced with CHECKs; run the payload through it before it is sealed.
    let arena = encode_arena(facts);
    check_cancelled(cancellation)?;
    decode_arena(&arena)
        .map_err(|error| error.context(format!("Ruby source arena for blob {blob_id}")))?;
    check_cancelled(cancellation)?;
    insert_arena(tx, RUBY_ARENA_INSERT_SQL, blob_id, "Ruby source", &arena)?;
    let (rows, bytes) = cost(facts);
    // Generic source imports are owned by another writer; the arena is read back
    // zipped with them by import id, so their count must equal the loads.
    let imports: i64 = tx.query_row(
        "SELECT COUNT(*) FROM source_imports WHERE blob_id = ?1",
        [blob_id],
        |row| row.get(0),
    )?;
    if imports != usize_to_i64(facts.loads.len())? {
        return Err(StoreError::corrupt(format!(
            "Ruby source manifest for blob {blob_id} has {imports} persisted imports inconsistent with loads: {:?}",
            facts.loads
        )));
    }
    // The arena row above must exist first: the cost view reads it.
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::Ruby,
        blob_id,
        RUBY_SOURCE_FACTS_VERSION,
        usize_to_i64(rows)?,
        usize_to_i64(bytes)?,
    )?;
    tx.execute("INSERT INTO source_language_manifests(family, blob_id,facts_version,logical_rows,payload_bytes,has_parse_errors,runtime_boundary_occurrence_id,runtime_boundary_kind) VALUES(7, ?1,?2,?3,?4,?5,?6,?7)", params![blob_id,RUBY_SOURCE_FACTS_VERSION,usize_to_i64(rows)?,usize_to_i64(bytes)?,facts.has_parse_errors,facts.runtime_boundary.map(|(id,_)| id.get()),facts.runtime_boundary.map(|(_,kind)| kind as u8)])?;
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
        for constant in [Some(vec![]), Some(vec![String::new()]), None] {
            let mut source = empty_source();
            source.ruby = Some(RubySourceFacts {
                loads: vec![RubyLoadFact {
                    import: brokk_bifrost_core::analyzer::source_facts::SourceImportId::new(0),
                    kind: RubyLoadKind::Autoload,
                    has_receiver: false,
                    autoload_constant: constant,
                }],
                ..Default::default()
            });
            if source.ruby.as_ref().unwrap().loads[0]
                .autoload_constant
                .is_some()
            {
                source.imports.push(
                    brokk_bifrost_core::analyzer::parsed_file::SourceImportFact {
                        declaration:
                            brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId::new(0),
                        target: None,
                        alias_occurrence: None,
                        statement: String::new(),
                        is_wildcard: false,
                        is_global: false,
                        is_macro_use: false,
                        identifier: None,
                        alias: None,
                        path: None,
                    },
                );
            }
            let mut conn = rusqlite::Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE source_language_manifests(blob_id INTEGER)")
                .unwrap();
            let tx = conn.transaction().unwrap();
            let error = insert(&tx, 42, &source, &CancellationToken::new()).unwrap_err();
            assert!(error.is_corrupt(), "{error:?}");
            assert!(
                error
                    .to_string()
                    .contains("Ruby source manifest for blob 42")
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
        // An empty in-memory import arena cannot prove another writer's rows.
        let mut source = empty_source();
        source.ruby = Some(RubySourceFacts::default());
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE source_language_manifests(blob_id INTEGER);
            CREATE TABLE source_ruby_arenas(blob_id INTEGER PRIMARY KEY, payload_jsonb BLOB NOT NULL);
            CREATE TABLE source_imports(blob_id); INSERT INTO source_imports VALUES(42);",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let error = insert(&tx, 42, &source, &CancellationToken::new()).unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
        assert!(error.to_string().contains("1 persisted imports"));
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
