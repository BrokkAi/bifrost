//! Common revision and file projection copied before language-owned rows.

use rusqlite::{Transaction, params};

use super::super::{Result, WorkspaceId, WorkspaceSnapshots};

pub(super) fn copy_common(
    tx: &Transaction<'_>,
    source: &WorkspaceSnapshots,
    destination: &WorkspaceId,
) -> Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS workspace_seed_file_versions (
            source_file_version_id INTEGER PRIMARY KEY,
            destination_file_version_id INTEGER NOT NULL UNIQUE
         );
         DELETE FROM temp.workspace_seed_file_versions;",
    )?;
    for snapshot in source.values() {
        let key = params![
            snapshot.workspace_id.as_str(),
            snapshot.lang,
            snapshot.generation.0,
            snapshot.revision,
            destination.as_str()
        ];
        tx.execute(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(?5,?2,?3,1)",
            key,
        )?;
        tx.execute(
            "INSERT INTO workspace_revision_high_water(workspace_id,lang,generation,high_water)
             VALUES(?5,?2,?3,1)",
            key,
        )?;
        tx.execute(
            "INSERT INTO workspace_file_versions
             (workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,
              valid_from,valid_until,file_present,decision_digest,assignment_digest,
              recovered_words_candidate)
             SELECT ?5,lang,generation,rel_path,blob_oid,input_kind,projection_digest,
                    1,NULL,file_present,decision_digest,assignment_digest,
                    recovered_words_candidate
             FROM workspace_file_versions
             WHERE workspace_id=?1 AND lang=?2 AND generation=?3
               AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
            key,
        )?;
        tx.execute(
            "INSERT INTO temp.workspace_seed_file_versions
             SELECT source.file_version_id, destination.file_version_id
             FROM workspace_file_versions source
             JOIN workspace_file_versions destination
               ON destination.workspace_id=?5 AND destination.lang=source.lang
              AND destination.generation=source.generation
              AND destination.input_kind=source.input_kind AND destination.rel_path=source.rel_path
              AND destination.valid_from=1
             WHERE source.workspace_id=?1 AND source.lang=?2 AND source.generation=?3
               AND source.valid_from<=?4 AND (source.valid_until IS NULL OR ?4<source.valid_until)",
            key,
        )?;
        tx.execute(
            "INSERT INTO workspace_source_refusals
             (workspace_id,lang,generation,rel_path,blob_oid,reason,valid_from,valid_until)
             SELECT ?5,lang,generation,rel_path,blob_oid,reason,1,NULL
             FROM workspace_source_refusals
             WHERE workspace_id=?1 AND lang=?2 AND generation=?3
               AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
            key,
        )?;
        if super::super::workspace_inputs::tracks_listing_omissions(&snapshot.lang) {
            tx.execute(
                "INSERT INTO workspace_configuration_listing_omissions
                 (workspace_id,lang,generation,rel_path,reason,valid_from,valid_until)
                 SELECT ?5,lang,generation,rel_path,reason,1,NULL
                 FROM workspace_configuration_listing_omissions
                 WHERE workspace_id=?1 AND lang=?2 AND generation=?3
                   AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
                key,
            )?;
        }
        if super::super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
            tx.execute(
                "INSERT INTO workspace_unavailable_configuration_inputs
                 (workspace_id,lang,generation,rel_path,cause,valid_from,valid_until)
                 SELECT ?5,lang,generation,rel_path,cause,1,NULL
                 FROM workspace_unavailable_configuration_inputs
                 WHERE workspace_id=?1 AND lang=?2 AND generation=?3
                   AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
                key,
            )?;
        }
        tx.execute(
            "INSERT INTO workspace_resolution_content_roots(workspace_id,lang,generation,revision,blob_id)
             SELECT ?5,lang,generation,1,blob_id FROM workspace_resolution_content_roots
             WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4",
            key,
        )?;
        tx.execute(
            "INSERT INTO resolution_unit_summary_versions
             (workspace_id,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id)
             SELECT ?5,lang,generation,unit_key,profile_digest,1,NULL,summary_id
             FROM resolution_unit_summary_versions
             WHERE workspace_id=?1 AND lang=?2 AND generation=?3
               AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)",
            key,
        )?;
    }
    // The owner copies the definition names (`workspace_file_definition_name_rows`)
    // and the inventory state that certifies them in one statement pair, so a
    // seeded version never carries names its state does not support. It reads
    // the same TEMP map every other projection child above uses.
    super::super::copy_workspace_file_definition_inventory(tx)?;
    for sql in [
        "INSERT INTO workspace_file_anchor_rows SELECT m.destination_file_version_id,r.anchor_kind,r.anchor_pop,r.package_name FROM workspace_file_anchor_rows r JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=r.file_version_id",
        "INSERT INTO workspace_file_package_edge_rows SELECT m.destination_file_version_id,r.parent_package_name,r.child_package_name FROM workspace_file_package_edge_rows r JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=r.file_version_id",
        "INSERT INTO workspace_file_package_rows SELECT m.destination_file_version_id,r.package_name FROM workspace_file_package_rows r JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=r.file_version_id",
        "INSERT INTO workspace_file_path_symbol_rows SELECT m.destination_file_version_id,r.kind,r.package_name,r.short_name,r.exact_fqn,r.normalized_fqn,r.requires_imports FROM workspace_file_path_symbol_rows r JOIN temp.workspace_seed_file_versions m ON m.source_file_version_id=r.file_version_id",
    ] {
        tx.execute(sql, [])?;
    }
    Ok(())
}
