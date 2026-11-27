SELECT k.ordinal,c.summary_id IS NOT NULL,
 json_array(c.summary_id,c.crate_name),json_array(c.crate_name)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=s.summary_id
ORDER BY k.ordinal;
