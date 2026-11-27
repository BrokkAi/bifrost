 )
 SELECT gap.detail FROM walk
 CROSS JOIN temp.selected_rust_unplaced_gaps AS gap
  ON gap.summary_id=walk.summary_id AND gap.subject=walk.module_path
) AS reached
