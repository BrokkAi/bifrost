SELECT k.ordinal,r.summary_id IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND f.summary_id IS NULL THEN NULL ELSE json_array(r.summary_id,r.module_path,r.bound_name,hex(r.target_unit_key),r.target_module_path,r.target_name,r.visibility,r.restricted_module_path) END,
 json_array(r.bound_name,hex(r.target_unit_key),r.target_module_path,r.visibility,r.restricted_module_path)
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_reexport_routes r ON r.summary_id=f.summary_id AND r.module_path=k.path AND r.visibility='public' AND r.target_name='self'
ORDER BY k.ordinal;
