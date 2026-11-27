SELECT k.ordinal,c.summary_id IS NOT NULL,
 json_array(c.summary_id,c.module_path),json_array(c.module_path)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_container_attributes c ON c.summary_id=s.summary_id
ORDER BY k.ordinal;
