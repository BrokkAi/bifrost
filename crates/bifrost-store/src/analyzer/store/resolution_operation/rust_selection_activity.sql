, overlaid_summary(summary_id) AS (
 SELECT member.summary_id FROM (
   SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
   UNION
   SELECT persisted_relative_path FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'
  ) AS overlay
 CROSS JOIN main.resolution_unit_summary_members AS member
  INDEXED BY resolution_unit_summary_members_path
  ON member.rel_path=overlay.persisted_relative_path
 UNION
 SELECT input.summary_id FROM (
   SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
   UNION
   SELECT persisted_relative_path FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'
  ) AS overlay
 CROSS JOIN main.resolution_unit_summary_input_files AS input
  INDEXED BY resolution_unit_summary_input_files_path
  ON input.rel_path=overlay.persisted_relative_path
), gate_activity(summary_id, rel_path, activation) AS (
 SELECT summary_id, rel_path,
        CASE WHEN activation=0 AND summary_id IN (SELECT summary_id FROM overlaid_summary)
             THEN -1 ELSE activation END
 FROM file_activity
)
