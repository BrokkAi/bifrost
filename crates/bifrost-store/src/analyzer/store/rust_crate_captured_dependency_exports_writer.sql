WITH {captured}
INSERT INTO cr_exports(crate_key,module_path,namespace,name,origin,visibility,
 restricted_module_path,declaration_blob_id,declaration_site,target_form,
 target_unit_key,target_module_path,target_kind,target_name,target_origin,occurrences)
SELECT e.crate_key,e.module_path,e.namespace,e.name,e.origin,e.visibility,
 e.restricted_module_path,NULL,NULL,'foreign',e.target_unit_key,e.target_module_path,
 e.target_kind,e.target_name,e.target_origin,sum(e.occurrences)
FROM captured_foreign e
GROUP BY e.crate_key,e.module_path,e.namespace,e.name,e.origin,e.visibility,
 e.restricted_module_path,e.target_unit_key,e.target_module_path,e.target_kind,e.target_name,e.target_origin
ON CONFLICT(crate_key,module_path,namespace,name,target_unit_key,target_module_path,target_kind,target_name,target_origin)
 WHERE target_form='foreign' DO UPDATE SET occurrences=excluded.occurrences;
