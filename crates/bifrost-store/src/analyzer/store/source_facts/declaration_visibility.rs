//! Persistence and accounting for declaration visibility and exact source bridges.
//!
//! Visibility is keyed by the canonical source declaration identity. Native
//! declaration sites and display metadata links remain separate bridges: a
//! source declaration can have several native sites and several projections,
//! and neither projection is allowed to become a second visibility authority.

use std::collections::HashSet;

use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use brokk_bifrost_core::analyzer::source_facts::{
    SourceDeclarationId, SourceDeclarationVisibilityFact,
};

use rusqlite::{Transaction, params};

use crate::CancellationToken;

use super::{Result, StoreError, check_cancelled};

/// The source declaration visibility family is independently versioned from
/// the common source-facts manifest.
pub(super) const SOURCE_DECLARATION_VISIBILITY_VERSION: i64 =
    brokk_bifrost_core::analyzer::source_facts::SOURCE_DECLARATION_VISIBILITY_VERSION;

/// Return visibility labels indexed by source declaration, validating the
/// optional family before its values are written with declaration rows.
pub(super) fn labels_by_declaration(facts: &ParsedSourceFacts) -> Vec<Option<&str>> {
    let mut labels = vec![None; facts.occurrences.declaration_count()];
    if let Some(visibilities) = facts.declaration_visibilities.as_ref() {
        validate_inputs(facts, visibilities);
        for fact in visibilities {
            labels[fact.declaration.index()] = Some(fact.visibility.label());
        }
    }
    labels
}

/// Return the logical rows and textual payload owned by the optional source
/// declaration visibility family. Common source publication accounts for the
/// native and metadata bridges independently of this optional family.
pub(super) fn source_declaration_visibility_cost(
    facts: &ParsedSourceFacts,
    metadata_links: &[(SourceDeclarationId, i64, i64)],
) -> (usize, usize) {
    validate_metadata_links(facts, metadata_links);
    let Some(visibilities) = facts.declaration_visibilities.as_ref() else {
        return (0, 0);
    };

    validate_inputs(facts, visibilities);
    (
        // Visibility labels live on the declaration rows.
        1,
        visibilities
            .iter()
            .map(|fact| fact.visibility.label().len())
            .fold(0usize, usize::saturating_add),
    )
}

/// Insert exact metadata links independently of any language visibility family.
pub(super) fn insert_source_declaration_metadata_bridges_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    facts: &ParsedSourceFacts,
    metadata_links: &[(SourceDeclarationId, i64, i64)],
    cancellation: &CancellationToken,
) -> Result<()> {
    validate_metadata_links(facts, metadata_links);
    let mut metadata_bridge_rows = Vec::new();
    for &(declaration, unit_key, metadata_ordinal) in metadata_links {
        check_cancelled(cancellation)?;
        metadata_bridge_rows.push((
            blob_id,
            i64::from(declaration.get()),
            unit_key,
            metadata_ordinal,
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_declaration_metadata_bridges(
           blob_id, declaration_id, unit_key, metadata_ordinal
         ) VALUES",
        "(?, ?, ?, ?)",
        &metadata_bridge_rows,
        cancellation,
    )?;
    Ok(())
}

/// Record the source declaration visibility family manifest and validate its
/// stored rows while the common source manifest is still building. Visibility
/// values are written with the declaration rows.
pub(super) fn insert_source_declaration_visibility_facts_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    facts: &ParsedSourceFacts,
    metadata_links: &[(SourceDeclarationId, i64, i64)],
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(visibilities) = facts.declaration_visibilities.as_ref() else {
        return Ok(());
    };

    validate_inputs(facts, visibilities);
    check_cancelled(cancellation)?;

    if !visibilities.is_empty()
        && tx.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM blob_meta WHERE blob_id = ?1 AND declaration_visibility_version IS NOT NULL)",
            [blob_id],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(StoreError::corrupt(format!(
            "source declaration visibility row has no blob requirement (blob {blob_id})"
        )));
    }

    validate_visibility_manifest(
        tx,
        blob_id,
        visibilities.len(),
        facts.native_declaration_sources.len(),
        metadata_links.len(),
    )?;

    check_cancelled(cancellation)?;
    super::prepare_source_admission(
        tx,
        "INSERT INTO source_declaration_visibility_manifests(
           blob_id, facts_version, visibility_count, native_bridge_count,
           metadata_bridge_count
         ) VALUES(?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![
        blob_id,
        SOURCE_DECLARATION_VISIBILITY_VERSION,
        super::usize_to_i64(visibilities.len())?,
        super::usize_to_i64(facts.native_declaration_sources.len())?,
        super::usize_to_i64(metadata_links.len())?,
    ])?;
    Ok(())
}

// These are the former unconditional trigger predicates, evaluated against the
// stored rows immediately before the visibility marker is inserted.
fn validate_visibility_manifest(
    tx: &Transaction<'_>,
    blob_id: i64,
    visibility_count: usize,
    native_bridge_count: usize,
    metadata_bridge_count: usize,
) -> Result<()> {
    let counts = [
        super::usize_to_i64(visibility_count)?,
        super::usize_to_i64(native_bridge_count)?,
        super::usize_to_i64(metadata_bridge_count)?,
    ];
    if tx.query_row(
        r#"SELECT EXISTS (
    SELECT 1 FROM source_declaration_visibility_manifests
    WHERE blob_id = ?1
  )"#,
        params![blob_id],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source declaration visibility marker is immutable (blob {blob_id})"
        )));
    }
    if tx.query_row(
        r#"SELECT ?2 <> (
    SELECT COUNT(*) FROM source_declaration_visibilities
    WHERE blob_id = ?1
  )"#,
        params![blob_id, counts[0]],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source declaration visibility count is inconsistent (blob {blob_id})"
        )));
    }
    if tx.query_row(
        r#"SELECT ?2 <> (
    SELECT COUNT(*) FROM source_native_declaration_bridges
    WHERE blob_id = ?1
  )"#,
        params![blob_id, counts[1]],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source native declaration bridge count is inconsistent (blob {blob_id})"
        )));
    }
    if tx.query_row(
        r#"SELECT ?2 <> (
    SELECT COUNT(*) FROM source_declaration_metadata_bridges
    WHERE blob_id = ?1
  )"#,
        params![blob_id, counts[2]],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source declaration metadata bridge count is inconsistent (blob {blob_id})"
        )));
    }
    if tx.query_row(
        r#"SELECT EXISTS (
    SELECT 1
    FROM unit_signature_metadata AS metadata
    JOIN code_units AS unit
      ON unit.blob_id = metadata.blob_id
     AND unit.unit_key = metadata.unit_key
    WHERE metadata.blob_id = ?1
      AND unit.synthetic = 0
      AND NOT EXISTS (
        SELECT 1
        FROM source_declaration_metadata_bridges AS bridge
        WHERE bridge.blob_id = metadata.blob_id
          AND bridge.unit_key = metadata.unit_key
          AND bridge.metadata_ordinal = metadata.ordinal
      )
  )"#,
        params![blob_id],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source declaration metadata bridge coverage is incomplete (blob {blob_id})"
        )));
    }
    if tx.query_row(
        r#"SELECT EXISTS (
    SELECT 1
    FROM source_declaration_metadata_bridges AS bridge
    JOIN code_units AS unit
      ON unit.blob_id = bridge.blob_id AND unit.unit_key = bridge.unit_key
    LEFT JOIN source_declaration_visibilities AS visibility
      ON visibility.blob_id = bridge.blob_id
     AND visibility.declaration_id = bridge.declaration_id
    WHERE bridge.blob_id = ?1
      AND unit.synthetic = 0
      AND visibility.declaration_id IS NULL
  )"#,
        params![blob_id],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source declaration metadata visibility is missing (blob {blob_id})"
        )));
    }
    if tx.query_row(
        r#"SELECT EXISTS (
    SELECT 1
    FROM source_declaration_metadata_bridges AS bridge
    JOIN code_units AS unit
      ON unit.blob_id = bridge.blob_id AND unit.unit_key = bridge.unit_key
    JOIN source_declaration_visibilities AS visibility
      ON visibility.blob_id = bridge.blob_id
     AND visibility.declaration_id = bridge.declaration_id
    WHERE bridge.blob_id = ?1
      AND unit.synthetic = 0
    GROUP BY bridge.blob_id, bridge.unit_key, bridge.metadata_ordinal
    HAVING COUNT(DISTINCT visibility.visibility) <> 1
  )"#,
        params![blob_id],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(StoreError::corrupt(format!(
            "source declaration metadata visibility conflicts (blob {blob_id})"
        )));
    }
    Ok(())
}

/// Publish exact native/source identity independently of optional visibility.
pub(super) fn insert_source_native_declaration_bridges_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    facts: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    validate_native_declaration_bridges(facts);
    check_cancelled(cancellation)?;
    let mut rows = Vec::new();
    for &(source_site, declaration) in &facts.native_declaration_sources {
        check_cancelled(cancellation)?;
        rows.push((
            blob_id,
            i64::from(source_site.get()),
            i64::from(declaration.get()),
        ));
    }
    super::insert_rows(
        tx,
        "INSERT INTO source_native_declaration_bridges(
           blob_id, source_site, declaration_id
         ) VALUES",
        "(?, ?, ?)",
        &rows,
        cancellation,
    )?;
    Ok(())
}

fn validate_inputs(facts: &ParsedSourceFacts, visibilities: &[SourceDeclarationVisibilityFact]) {
    let declaration_count = facts.occurrences.declaration_count();
    let mut visibility_declarations = HashSet::with_capacity(visibilities.len());
    for fact in visibilities {
        assert!(
            fact.declaration.index() < declaration_count,
            "source declaration visibility points outside declaration rows"
        );
        assert!(
            visibility_declarations.insert(fact.declaration),
            "source declaration visibility has duplicate declaration {:?}",
            fact.declaration
        );
    }
}

pub(super) fn validate_native_declaration_bridges(facts: &ParsedSourceFacts) {
    let declaration_count = facts.occurrences.declaration_count();
    let mut native_sites = HashSet::with_capacity(facts.native_declaration_sources.len());
    for &(source_site, declaration) in &facts.native_declaration_sources {
        assert!(
            native_sites.insert(source_site),
            "source native declaration bridge has duplicate source site {:?}",
            source_site
        );
        assert!(
            declaration.index() < declaration_count,
            "source native declaration bridge points outside declaration rows"
        );
    }
}

fn validate_metadata_links(
    facts: &ParsedSourceFacts,
    metadata_links: &[(SourceDeclarationId, i64, i64)],
) {
    let declaration_count = facts.occurrences.declaration_count();
    let mut metadata_bridges = HashSet::with_capacity(metadata_links.len());
    for &(declaration, unit_key, metadata_ordinal) in metadata_links {
        assert!(
            declaration.index() < declaration_count,
            "source declaration metadata bridge points outside declaration rows"
        );
        assert!(
            unit_key >= 0,
            "source declaration metadata bridge has a negative unit key"
        );
        assert!(
            metadata_ordinal >= 0,
            "source declaration metadata bridge has a negative metadata ordinal"
        );
        assert!(
            metadata_bridges.insert((declaration, unit_key, metadata_ordinal)),
            "source declaration metadata bridge has duplicate link {:?}",
            (declaration, unit_key, metadata_ordinal)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;

    #[test]
    fn visibility_marker_rejects_uncovered_nonsynthetic_metadata() -> Result<()> {
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("visibility.db"))?;
        store.conn.execute_fixture(|conn| -> Result<()> {
            conn.pragma_update(None, "foreign_keys", false)?;
            let tx = conn.transaction()?;
            tx.execute("INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup) VALUES(1,'java',1,0,'missing','missing','',0,0,1,1)", [])?;
            tx.execute("INSERT INTO unit_signature_metadata(blob_id,lang,unit_key,ordinal,label,parameters,callable_declared_visibility) VALUES(1,'java',1,0,'missing','[]','private')", [])?;
            let error = validate_visibility_manifest(&tx, 1, 0, 0, 0).unwrap_err();
            assert!(error.to_string().contains("source declaration metadata bridge coverage is incomplete"), "{error}");
            Ok(())
        })?;
        Ok(())
    }
}
