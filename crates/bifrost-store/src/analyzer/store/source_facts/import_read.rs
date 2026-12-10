//! Readback for the canonical source-owned import facts.
//!
//! This reader hydrates the normalized import rows without reconstructing
//! paths, ranges, or identities from any display projection.  The publication
//! manifest and dense ordinals are part of the read contract: a missing or
//! incomplete family is corruption, not an empty import list.

use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
use brokk_bifrost_core::analyzer::parsed_file::{SourceImportFact, SourceImportPathFact};
use brokk_bifrost_store_api::structural_vocabulary::{
    structural_format_identity, structural_format_language_for_storage,
};
use rusqlite::{Connection, params};

use super::super::{Result, StoreError};
use super::{nonnegative_usize, source_import, source_occurrence, strict_bool};

fn path_kind(value: Option<String>, label: &str) -> Result<Option<StructuredImportPathKind>> {
    value
        .map(|value| {
            StructuredImportPathKind::from_persist_tag(&value).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "invalid {label} structured import path kind {value:?}"
                ))
            })
        })
        .transpose()
}

fn import_path_mut<'a>(
    imports: &'a mut [SourceImportFact],
    import_id: i64,
    label: &str,
) -> Result<&'a mut SourceImportPathFact> {
    let import_id = source_import(import_id, label)?;
    let import = imports.get_mut(import_id.index()).ok_or_else(|| {
        StoreError::corrupt(format!(
            "{label} references missing source import id {:?}",
            import_id
        ))
    })?;
    import.path.as_mut().ok_or_else(|| {
        StoreError::corrupt(format!(
            "{label} references unavailable path for source import {import_id:?}"
        ))
    })
}

#[doc(hidden)]
pub fn read_source_imports(
    conn: &Connection,
    blob_id: i64,
    keep_going: &dyn Fn() -> bool,
) -> Result<Option<Vec<SourceImportFact>>> {
    if !keep_going() {
        return Ok(None);
    }

    // Keep the admitted manifest cursor active until all child reads complete,
    // pinning the same SQLite snapshot even without an outer transaction.
    let mut manifest_statement = conn.prepare_cached(
        "SELECT blob.lang, manifest.publication_state, manifest.facts_version,
                manifest.structural_format_identity, manifest.import_count,
                manifest.import_segment_count, manifest.import_scope_count, manifest.import_prefix_count,
                blob.generation = COALESCE((SELECT generation FROM analysis_epochs WHERE lang = blob.lang), 0)
           FROM source_fact_manifests AS manifest
           JOIN blobs AS blob ON blob.id = manifest.blob_id
          WHERE manifest.blob_id = ?1",
    )?;
    let mut manifest_rows = manifest_statement.query([blob_id])?;
    let row = manifest_rows.next()?.ok_or_else(|| {
        StoreError::corrupt(format!(
            "source import facts for blob {blob_id} have no publication manifest"
        ))
    })?;
    let storage_language: String = row.get(0)?;
    let publication_state: String = row.get(1)?;
    let facts_version: i64 = row.get(2)?;
    let witness: Option<Vec<u8>> = row.get(3)?;
    let import_count: i64 = row.get(4)?;
    let segment_count: i64 = row.get(5)?;
    let scope_count: i64 = row.get(6)?;
    let prefix_count: i64 = row.get(7)?;
    let current_generation: bool = row.get(8)?;
    let language = structural_format_language_for_storage(&storage_language).ok_or_else(|| {
        StoreError::corrupt(format!(
            "unknown source storage language {storage_language:?}"
        ))
    })?;
    let identity = structural_format_identity(language);
    if !current_generation {
        // An epoch rotation retires the blob before it is republished or
        // collected. That is unavailable, not damage, unless the retired
        // manifest's own format tuple is malformed.
        if let Err(error) =
            super::require_expected_source_format(facts_version, witness.as_deref(), identity)
            && error.is_corrupt()
        {
            return Err(error);
        }
        return Err(StoreError::missing_required_source_facts(format!(
            "source import facts for blob {blob_id} belong to a retired generation"
        )));
    }
    if publication_state != "complete" {
        return Err(StoreError::corrupt(format!(
            "source import facts for blob {blob_id} are not complete: state={publication_state:?}"
        )));
    }
    super::require_expected_source_format(facts_version, witness.as_deref(), identity)?;
    let expected_imports = nonnegative_usize(import_count, "source import count")?;
    let expected_segments = nonnegative_usize(segment_count, "source import segment count")?;
    let expected_scopes = nonnegative_usize(scope_count, "source import scope count")?;
    let expected_prefixes = nonnegative_usize(prefix_count, "source import prefix count")?;

    let mut imports = Vec::new();
    let mut statement = conn.prepare_cached(
        "SELECT import_id, statement, is_wildcard, is_global,
                identifier, alias, path_kind, declaration_occurrence_id,
                target_occurrence_id, alias_occurrence_id, has_structured_path, is_macro_use
           FROM source_imports
          WHERE blob_id = ?1
          ORDER BY import_id",
    )?;
    let mut rows = statement.query(params![blob_id])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        let import_id = source_import(row.get(0)?, "source import")?;
        if import_id.index() != imports.len() {
            return Err(StoreError::corrupt(format!(
                "source import ids are not dense for blob {blob_id}: got {:?}, expected {}",
                import_id,
                imports.len()
            )));
        }
        let declaration = source_occurrence(row.get(7)?, "source import declaration")?;
        let target = row
            .get::<_, Option<i64>>(8)?
            .map(|value| source_occurrence(value, "source import target"))
            .transpose()?;
        let alias_occurrence = row
            .get::<_, Option<i64>>(9)?
            .map(|value| source_occurrence(value, "source import alias"))
            .transpose()?;
        let has_path = strict_bool(row.get(10)?, "source import path availability")?;
        let kind = path_kind(row.get(6)?, "source import")?;
        if !has_path && kind.is_some() {
            return Err(StoreError::corrupt(format!(
                "unavailable source import path {import_id:?} has kind {kind:?}"
            )));
        }
        imports.push(SourceImportFact {
            declaration,
            target,
            alias_occurrence,
            statement: row.get(1)?,
            is_wildcard: strict_bool(row.get(2)?, "source import wildcard")?,
            is_global: strict_bool(row.get(3)?, "source import global")?,
            is_macro_use: strict_bool(row.get(11)?, "source import macro use")?,
            identifier: row.get(4)?,
            alias: row.get(5)?,
            path: has_path.then(|| SourceImportPathFact {
                kind,
                segments: Vec::new(),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
            }),
        });
    }
    drop(rows);
    drop(statement);
    if imports.len() != expected_imports {
        return Err(StoreError::corrupt(format!(
            "source import count mismatch for blob {blob_id}: manifest={expected_imports}, imports={imports:?}"
        )));
    }

    let mut segments = 0usize;
    let mut statement = conn.prepare_cached(
        "SELECT import_id, ordinal, segment
           FROM source_import_segments
          WHERE blob_id = ?1
          ORDER BY import_id, ordinal",
    )?;
    let mut rows = statement.query(params![blob_id])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        let ordinal = nonnegative_usize(row.get(1)?, "source import segment ordinal")?;
        let import = import_path_mut(&mut imports, row.get(0)?, "source import segment")?;
        if ordinal != import.segments.len() {
            return Err(StoreError::corrupt(format!(
                "source import segment ordinals are not dense: got {ordinal}, expected {}",
                import.segments.len()
            )));
        }
        import.segments.push(row.get(2)?);
        segments += 1;
    }
    drop(rows);
    drop(statement);
    if segments != expected_segments {
        return Err(StoreError::corrupt(format!(
            "source import segment count mismatch for blob {blob_id}: manifest={expected_segments}, rows={segments}, imports={imports:?}"
        )));
    }

    let mut scopes = 0usize;
    let mut statement = conn.prepare_cached(
        "SELECT import_id, ordinal, occurrence_id
           FROM source_import_scopes
          WHERE blob_id = ?1
          ORDER BY import_id, ordinal",
    )?;
    let mut rows = statement.query(params![blob_id])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        let ordinal = nonnegative_usize(row.get(1)?, "source import scope ordinal")?;
        let occurrence = source_occurrence(row.get(2)?, "source import scope")?;
        let import = import_path_mut(&mut imports, row.get(0)?, "source import scope")?;
        if ordinal != import.lexical_scopes.len() {
            return Err(StoreError::corrupt(format!(
                "source import scope ordinals are not dense: got {ordinal}, expected {}",
                import.lexical_scopes.len()
            )));
        }
        import.lexical_scopes.push(occurrence);
        scopes += 1;
    }
    drop(rows);
    drop(statement);
    if scopes != expected_scopes {
        return Err(StoreError::corrupt(format!(
            "source import scope count mismatch for blob {blob_id}: manifest={expected_scopes}, rows={scopes}, imports={imports:?}"
        )));
    }

    let mut prefixes = 0usize;
    let mut statement = conn.prepare_cached(
        "SELECT import_id, ordinal, prefix
           FROM source_import_prefixes
          WHERE blob_id = ?1
          ORDER BY import_id, ordinal",
    )?;
    let mut rows = statement.query(params![blob_id])?;
    while let Some(row) = rows.next()? {
        if !keep_going() {
            return Ok(None);
        }
        let ordinal = nonnegative_usize(row.get(1)?, "source import prefix ordinal")?;
        let import = import_path_mut(&mut imports, row.get(0)?, "source import prefix")?;
        if ordinal != import.lexical_prefixes.len() {
            return Err(StoreError::corrupt(format!(
                "source import prefix ordinals are not dense: got {ordinal}, expected {}",
                import.lexical_prefixes.len()
            )));
        }
        import.lexical_prefixes.push(row.get(2)?);
        prefixes += 1;
    }
    if prefixes != expected_prefixes {
        return Err(StoreError::corrupt(format!(
            "source import prefix count mismatch for blob {blob_id}: manifest={expected_prefixes}, rows={prefixes}, imports={imports:?}"
        )));
    }

    if !keep_going() {
        return Ok(None);
    }
    // Keep the cursor live through the last child read, including cancellation.
    drop(manifest_rows);
    drop(manifest_statement);
    Ok(Some(imports))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16766: foreign and retired imports were misclassified as corruption"
    )]
    fn foreign_import_format_is_unavailable_but_malformed_or_incomplete_is_corrupt() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE analysis_epochs(lang TEXT,generation INTEGER);
            CREATE TABLE blobs(id INTEGER,lang TEXT,generation INTEGER);
            CREATE TABLE source_fact_manifests(blob_id INTEGER,publication_state TEXT,facts_version INTEGER,structural_format_identity BLOB,import_count INTEGER,import_segment_count INTEGER,import_scope_count INTEGER,import_prefix_count INTEGER);
            INSERT INTO blobs VALUES(1,'python',0);").unwrap();
        let expected = structural_format_identity(Language::Python);
        let global = if expected.witness.is_some() {
            expected.facts_version - StructuralFormatIdentity::TOKENIZED_MARKER
        } else {
            expected.facts_version
        };
        let bytes = if expected.witness == Some([7; 32]) {
            [8; 32]
        } else {
            [7; 32]
        };
        let foreign = StructuralFormatIdentity::new(global, Some(bytes));
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(1,'complete',?1,?2,0,0,0,0)",
            params![foreign.facts_version, bytes.as_slice()],
        )
        .unwrap();
        let error = read_source_imports(&conn, 1, &|| true).unwrap_err();
        assert!(error.is_missing_required_source_facts(), "{error}");
        conn.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=x'01'",
            [],
        )
        .unwrap();
        assert!(
            read_source_imports(&conn, 1, &|| true)
                .unwrap_err()
                .is_corrupt()
        );
        conn.execute("UPDATE source_fact_manifests SET publication_state='building', structural_format_identity=?1", [bytes.as_slice()]).unwrap();
        assert!(
            read_source_imports(&conn, 1, &|| true)
                .unwrap_err()
                .is_corrupt()
        );
        // An epoch rotation retires an intact sealed publication: unavailable.
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete', facts_version=?1, structural_format_identity=?2",
            params![
                expected.facts_version,
                expected.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute("INSERT INTO analysis_epochs VALUES('python',1)", [])
            .unwrap();
        let error = read_source_imports(&conn, 1, &|| true).unwrap_err();
        assert!(error.is_missing_required_source_facts(), "{error}");
    }

    #[test]
    fn import_reads_pin_admission_and_children_in_wal() {
        for outer_transaction in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("imports.db");
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA journal_mode=WAL;
                CREATE TABLE analysis_epochs(lang TEXT, generation INTEGER);
                CREATE TABLE blobs(id INTEGER PRIMARY KEY, lang TEXT, generation INTEGER);
                CREATE TABLE source_fact_manifests(blob_id INTEGER, publication_state TEXT, facts_version INTEGER, structural_format_identity BLOB, import_count INTEGER, import_segment_count INTEGER, import_scope_count INTEGER, import_prefix_count INTEGER);
                CREATE TABLE source_imports(blob_id INTEGER, import_id INTEGER, statement TEXT, is_wildcard INTEGER, is_global INTEGER, identifier TEXT, alias TEXT, path_kind TEXT, declaration_occurrence_id INTEGER, target_occurrence_id INTEGER, alias_occurrence_id INTEGER, has_structured_path INTEGER, is_macro_use INTEGER);
                CREATE TABLE source_import_segments(blob_id INTEGER, import_id INTEGER, ordinal INTEGER, segment TEXT);
                CREATE TABLE source_import_scopes(blob_id INTEGER, import_id INTEGER, ordinal INTEGER, occurrence_id INTEGER);
                CREATE TABLE source_import_prefixes(blob_id INTEGER, import_id INTEGER, ordinal INTEGER, prefix TEXT);
                INSERT INTO blobs VALUES(42,'python',0);
                INSERT INTO source_imports VALUES(42,0,'import old',0,0,NULL,NULL,NULL,0,NULL,NULL,1,0);
                INSERT INTO source_import_segments VALUES(42,0,0,'old');").unwrap();
            let identity =
                structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Python);
            conn.execute(
                "INSERT INTO source_fact_manifests VALUES(42,'complete',?1,?2,1,1,0,0)",
                params![
                    identity.facts_version,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
            )
            .unwrap();
            let writer = Connection::open(&path).unwrap();
            if outer_transaction {
                conn.execute_batch("BEGIN").unwrap();
            }
            let calls = Cell::new(0);
            let imports = read_source_imports(&conn, 42, &|| {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    writer.execute_batch("BEGIN IMMEDIATE;
                        DELETE FROM blobs WHERE id=42;
                        INSERT INTO blobs VALUES(42,'python',0);
                        UPDATE source_fact_manifests SET structural_format_identity=zeroblob(32) WHERE blob_id=42;
                        UPDATE source_import_segments SET segment='replacement' WHERE blob_id=42;
                        COMMIT;").unwrap();
                }
                true
            }).unwrap().unwrap();
            assert_eq!(imports[0].path.as_ref().unwrap().segments, ["old"]);
            if outer_transaction {
                conn.execute_batch("COMMIT").unwrap();
            }
            assert!(read_source_imports(&conn, 42, &|| true).is_err());
        }
    }
}
