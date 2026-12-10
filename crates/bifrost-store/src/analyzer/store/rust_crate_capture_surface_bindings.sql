WITH classified AS MATERIALIZED (
 SELECT k.ordinal,e.summary_id,e.module_path,e.namespace,e.name,e.origin,
 e.namespace='type' AND e.declaration_kind IN ('enum','inline_module','external_module') AS is_container
 FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
 LEFT JOIN rust_resolution_unit_summary_exports_surface e ON e.summary_id=s.summary_id
 AND e.module_path=k.path AND e.visibility='public' AND e.surface=?1

)
SELECT ordinal,summary_id IS NOT NULL,
 json_array(summary_id,module_path,namespace,name,origin,is_container),
 json_array(namespace,name,origin,is_container)
FROM classified ORDER BY ordinal;
