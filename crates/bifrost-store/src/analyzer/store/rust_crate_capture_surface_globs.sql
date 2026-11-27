SELECT k.ordinal,r.summary_id IS NOT NULL,
 json_array(r.summary_id,r.module_path,hex(r.target_unit_key),r.target_module_path,r.visibility),json_array(hex(r.target_unit_key),r.target_module_path)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_glob_reexport_routes r ON r.summary_id=s.summary_id AND r.module_path=k.path AND r.visibility='public'

ORDER BY k.ordinal;
