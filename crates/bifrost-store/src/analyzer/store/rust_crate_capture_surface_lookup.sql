SELECT k.ordinal,e.summary_id IS NOT NULL,
 json_array(e.summary_id,e.module_path,e.namespace,e.name,e.origin),json_array(e.origin)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface e ON e.summary_id=s.summary_id AND e.module_path=k.path AND e.namespace=k.namespace AND e.name=k.name AND e.visibility='public' AND e.surface=?1
ORDER BY k.ordinal;
