-- A module key reads every public export of its module. A name key seeks
-- its namespace and name, so each key costs its own matches, not the module's.
-- Pin the existing summary-first index: representative statistics otherwise
-- build a transient exports index without summary_id for the name arm.
SELECT * FROM (
SELECT k.ordinal,e.summary_id IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND f.summary_id IS NULL THEN NULL ELSE json_array(e.summary_id,e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,
 NULL,NULL,hex(COALESCE(e.target_unit_key,k.crate_key)),COALESCE(e.target_module_path,e.module_path),COALESCE(e.target_name,e.name),e.declaration_kind,COALESCE(sum(e.occurrences),0)) END,
 json_array(e.namespace,e.name,hex(COALESCE(e.target_unit_key,k.crate_key)),COALESCE(e.target_module_path,e.module_path),COALESCE(e.target_name,e.name),e.origin,e.visibility,e.restricted_module_path,e.declaration_kind,COALESCE(sum(e.occurrences),0))
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface e INDEXED BY rust_resolution_unit_summary_exports_surface_point ON e.summary_id=f.summary_id AND e.module_path=k.path
 AND e.visibility='public' AND e.surface=?1
WHERE k.kind='module'
GROUP BY k.ordinal,e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,
 e.target_unit_key,e.target_module_path,e.target_name,e.declaration_kind
UNION ALL
SELECT k.ordinal,e.summary_id IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND f.summary_id IS NULL THEN NULL ELSE json_array(e.summary_id,e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,
 NULL,NULL,hex(COALESCE(e.target_unit_key,k.crate_key)),COALESCE(e.target_module_path,e.module_path),COALESCE(e.target_name,e.name),e.declaration_kind,COALESCE(sum(e.occurrences),0)) END,
 json_array(e.namespace,e.name,hex(COALESCE(e.target_unit_key,k.crate_key)),COALESCE(e.target_module_path,e.module_path),COALESCE(e.target_name,e.name),e.origin,e.visibility,e.restricted_module_path,e.declaration_kind,COALESCE(sum(e.occurrences),0))
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface e INDEXED BY rust_resolution_unit_summary_exports_surface_point ON e.summary_id=f.summary_id AND e.module_path=k.path
 AND e.visibility='public' AND e.surface=?1
 AND e.namespace=k.namespace AND e.name=k.name
WHERE k.kind='name'
GROUP BY k.ordinal,e.module_path,e.namespace,e.name,e.origin,e.visibility,e.restricted_module_path,
 e.target_unit_key,e.target_module_path,e.target_name,e.declaration_kind
) ORDER BY 1;
