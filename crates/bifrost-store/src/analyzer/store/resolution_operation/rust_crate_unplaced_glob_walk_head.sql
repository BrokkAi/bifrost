, unplaced_glob_walk(summary_id, unit_key, module_path) AS (
  SELECT unit.summary_id, unit.unit_key, ?2
  FROM selected_rust_unit_summaries AS unit
  WHERE unit.summary_id=?1
    AND EXISTS(SELECT 1 FROM temp.selected_rust_unplaced_gaps)
  UNION
  SELECT target.summary_id, target.unit_key, glob.target_module_path
  FROM unplaced_glob_walk AS walk
  CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS glob
   ON glob.summary_id=walk.summary_id AND glob.module_path=walk.module_path
  CROSS JOIN selected_rust_unit_summaries AS target
   ON target.unit_key=glob.target_unit_key
