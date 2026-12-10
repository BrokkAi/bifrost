SELECT EXISTS(SELECT 1 FROM external_globs)
 AND NOT EXISTS(
   SELECT 1 FROM main.rust_resolution_unit_summary_gaps gap
   WHERE gap.summary_id=?1 AND gap.subject=?2
     AND gap.gap_kind IN ('open_export_inventory','unknown_activation',
                          'unresolved_visibility','unplaced_module','duplicate_placement'))
 AND NOT EXISTS(
   SELECT 1 FROM main.rust_resolution_unit_summary_gaps gap
   WHERE gap.summary_id=?1 AND gap.subject=?2 || '::*'
     AND gap.gap_kind IN ('external_dependency','unresolved_import','unresolved_reexport')
     AND (gap.gap_kind<>'external_dependency'
       OR (json_type(gap.detail,'$.evidence')='array' AND json_array_length(gap.detail,'$.evidence')=0)
       OR EXISTS(
         SELECT 1 FROM json_each(CASE WHEN json_type(gap.detail,'$.evidence')='array'
              THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
         WHERE NOT EXISTS(SELECT 1 FROM external_globs glob
           WHERE glob.ordinal=json_extract(evidence.value,'$.import_ordinal')
             AND json_extract(evidence.value,'$.member_blob') IS NOT NULL
             AND glob.member_blob=json_extract(evidence.value,'$.member_blob')))))
