-- ?1 summary, ?2 module, ?3 file, ?4 declaration byte, ?5 structured path.
SELECT EXISTS(
 SELECT 1 FROM temp.rust_unit_summary_placements placement
 CROSS JOIN main.resolution_unit_summary_members member
  ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
 CROSS JOIN temp.selected_unit_member_blobs attachment
  ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
 CROSS JOIN source_imports source
  ON source.blob_id=attachment.blob_id AND source.declaration_start_byte=?4 AND source.is_wildcard=1
 CROSS JOIN source_rust_import_targets import
  ON import.blob_id=source.blob_id AND import.source_import_id=source.import_id
 AND import.is_glob=1 AND import.local_start IS NOT NULL
 CROSS JOIN source_rust_import_module_segments root
  ON root.blob_id=import.blob_id AND root.import_ordinal=import.ordinal AND root.ordinal=0
 CROSS JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=placement.summary_id
 WHERE placement.summary_id=?1 AND placement.module_path=?2 AND member.rel_path=?3
 AND json((SELECT json_group_array(segment ORDER BY ordinal) FROM source_import_segments
           WHERE blob_id=source.blob_id AND import_id=source.import_id))=json(?5)
 AND cr_cfg(import.cfg_condition,json(context.cfg_atoms))=1
 AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_gaps gap
            WHERE gap.summary_id=placement.summary_id AND gap.gap_kind='external_dependency'
              AND gap.subject=root.segment)
 AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_dependencies dependency
            WHERE dependency.summary_id=placement.summary_id AND dependency.extern_name=root.segment
              AND dependency.availability='unassigned')
 AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_dependencies dependency
                WHERE dependency.summary_id=placement.summary_id AND dependency.extern_name=root.segment
                  AND dependency.availability<>'unassigned')
 AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_gaps gap
            CROSS JOIN json_each(CASE WHEN json_type(gap.detail,'$.evidence')='array'
                 THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
            WHERE gap.summary_id=placement.summary_id AND gap.gap_kind='external_dependency'
              AND gap.subject=placement.module_path || '::*'
              AND json_extract(evidence.value,'$.import_ordinal')=import.ordinal)
 AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_glob_imports route
                WHERE route.summary_id=member.summary_id AND route.member_ordinal=member.member_ordinal
                  AND route.source_import_id=source.import_id AND route.route_ordinal=import.ordinal)
)
