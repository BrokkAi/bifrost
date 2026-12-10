-- Structured module glob leaves whose external dependency is unindexed.
-- ?1 is the selected summary, ?2 the module. Keep the source import ordinal
-- and its member so a gap from a different import or member cannot certify
-- this glob: source_import_id and ordinal are blob-local, and an evidence
-- object without member_blob cannot certify at all.
WITH external_globs AS MATERIALIZED (
 SELECT import.ordinal, import.source_import_id, source_import.declaration_start_byte,
        root.segment AS root_name, member.member_ordinal, member.blob_id AS member_blob
 FROM temp.rust_unit_summary_placements source
 CROSS JOIN main.resolution_unit_summary_members member
  ON member.summary_id=source.summary_id AND member.member_ordinal=source.member_ordinal
 CROSS JOIN main.resolution_unit_summary_placements shared
  ON shared.summary_id=source.summary_id AND shared.member_ordinal=source.member_ordinal
 AND shared.container_path=CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
 CROSS JOIN source_rust_module_scopes scope
  ON scope.blob_id=member.blob_id AND scope.ordinal=(
    SELECT dense.dense_id FROM temp.surface_dense dense
    WHERE dense.blob_id=scope.blob_id AND dense.id_space=7
      AND dense.surface_ordinal=shared.scope_surface_ordinal)
 CROSS JOIN source_rust_import_targets import
  ON import.blob_id=scope.blob_id AND import.native_scope=scope.resolution_scope
 AND import.is_glob=1 AND import.local_start IS NULL
 CROSS JOIN source_imports source_import
  ON source_import.blob_id=import.blob_id AND source_import.import_id=import.source_import_id
 CROSS JOIN source_rust_import_module_segments root
  ON root.blob_id=import.blob_id AND root.import_ordinal=import.ordinal AND root.ordinal=0
 CROSS JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=source.summary_id
 WHERE source.summary_id=?1 AND source.module_path=?2
 AND cr_cfg(import.cfg_condition,json(context.cfg_atoms))<>0
 AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_gaps gap
            WHERE gap.summary_id=source.summary_id AND gap.gap_kind='external_dependency'
              AND gap.subject=root.segment)
 AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_dependencies dependency
            WHERE dependency.summary_id=source.summary_id AND dependency.extern_name=root.segment
              AND dependency.availability='unassigned')
 AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_dependencies dependency
                WHERE dependency.summary_id=source.summary_id AND dependency.extern_name=root.segment
                  AND dependency.availability<>'unassigned')
 AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_gaps gap
            CROSS JOIN json_each(CASE WHEN json_type(gap.detail,'$.evidence')='array'
                 THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
            WHERE gap.summary_id=source.summary_id AND gap.gap_kind='external_dependency'
              AND gap.subject=source.module_path || '::*'
              AND json_extract(evidence.value,'$.import_ordinal')=import.ordinal
              AND json_extract(evidence.value,'$.member_blob') IS NOT NULL
              AND json_extract(evidence.value,'$.member_blob')=member.blob_id)
)
