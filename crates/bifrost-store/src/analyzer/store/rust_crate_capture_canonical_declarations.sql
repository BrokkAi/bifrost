SELECT k.ordinal,e.summary_id IS NOT NULL,
 json_array(e.summary_id,e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,
 hex(COALESCE(e.target_unit_key,k.crate_key)),COALESCE(e.target_module_path,e.module_path),
 'declaration',COALESCE(e.target_name,e.name),'declaration',e.occurrences),
 json_array(e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,
 hex(COALESCE(e.target_unit_key,k.crate_key)),COALESCE(e.target_module_path,e.module_path),
 'declaration',COALESCE(e.target_name,e.name),'declaration',e.occurrences)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface e ON e.summary_id=s.summary_id AND e.module_path=k.path AND e.surface=?1
 AND e.namespace=k.namespace AND e.name=k.name AND e.origin='declaration'
ORDER BY k.ordinal;
