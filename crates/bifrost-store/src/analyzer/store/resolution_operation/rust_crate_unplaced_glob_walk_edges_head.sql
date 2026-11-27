), unplaced_glob_walk_edges(target_unit_key) AS (
  SELECT glob.target_unit_key
  FROM unplaced_glob_walk AS walk
  CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS glob
   ON glob.summary_id=walk.summary_id AND glob.module_path=walk.module_path
