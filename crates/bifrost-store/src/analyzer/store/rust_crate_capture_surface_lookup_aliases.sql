WITH shadows AS MATERIALIZED (
 SELECT k.ordinal,EXISTS(SELECT 1 FROM cr_foreign_summary s JOIN rust_resolution_unit_summary_exports_surface e
 ON e.summary_id=s.summary_id WHERE s.crate_key=k.crate_key AND e.module_path=k.path
 AND e.namespace='type' AND e.name=k.name AND e.surface=?1) AS present
 FROM cr_capture_keys k WHERE k.kind='export_presence'
)
SELECT k.ordinal,r.summary_id IS NOT NULL,
 json_array(r.summary_id,r.module_path,r.bound_name,hex(r.target_unit_key),r.target_module_path,r.target_name,r.visibility,r.restricted_module_path),
 json_array(r.module_path,r.bound_name,r.target_name)
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_reexport_routes r ON r.summary_id=s.summary_id AND r.module_path=k.path AND r.visibility='public' AND k.kind<>'export_presence' AND r.bound_name=k.name
WHERE k.kind<>'export_presence'
UNION ALL SELECT ordinal,present,json_array(present),json_array() FROM shadows
ORDER BY 1;
