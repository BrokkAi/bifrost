-- Every route of a reached unit, in every namespace: the public-surface
-- requests and terminals read value routes too. type_route marks a route that
-- names a type-namespace re-export (or the module itself), the only routes the
-- impl chase may follow; it is canonical, so the proof covers it.
SELECT ordinal,hit,
 json_array(summary_id,module_path,bound_name,hex(target_unit_key),target_module_path,target_name,type_route),
 json_array(module_path,bound_name,hex(target_unit_key),target_module_path,target_name,type_route)
FROM (
SELECT k.ordinal AS ordinal,r.summary_id IS NOT NULL AS hit,r.summary_id AS summary_id,
 r.module_path AS module_path,r.bound_name AS bound_name,r.target_unit_key AS target_unit_key,
 r.target_module_path AS target_module_path,r.target_name AS target_name,
 (r.target_name='self' OR EXISTS(
  SELECT 1 FROM rust_resolution_unit_summary_exports_surface e
  WHERE e.summary_id=r.summary_id AND e.module_path=r.module_path
   AND e.namespace='type' AND e.name=r.bound_name
   AND e.target_unit_key=r.target_unit_key
   AND e.target_module_path=r.target_module_path
   AND e.target_name=r.target_name
   AND e.origin='reexport' AND e.surface=?1
 )) AS type_route
FROM cr_capture_keys k LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_reexport_routes r ON r.summary_id=s.summary_id
)
ORDER BY ordinal;
