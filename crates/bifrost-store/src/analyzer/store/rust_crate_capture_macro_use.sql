SELECT k.ordinal,e.summary_id IS NOT NULL,
 -- A declaration row has no target columns in the summary; its target is itself.
 json_array(e.summary_id,e.name,hex(CASE WHEN e.origin='declaration' THEN k.crate_key ELSE e.target_unit_key END),CASE WHEN e.origin='declaration' THEN e.module_path ELSE e.target_module_path END,CASE WHEN e.origin='declaration' THEN e.name ELSE e.target_name END),
 json_array(e.name,hex(CASE WHEN e.origin='declaration' THEN k.crate_key ELSE e.target_unit_key END),CASE WHEN e.origin='declaration' THEN e.module_path ELSE e.target_module_path END,CASE WHEN e.origin='declaration' THEN e.name ELSE e.target_name END)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface e ON e.summary_id=s.summary_id AND e.module_path='crate' AND e.namespace='macro' AND e.visibility='public' AND e.surface=?1
ORDER BY k.ordinal;
