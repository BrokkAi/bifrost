WITH frontier AS MATERIALIZED (
SELECT json_extract(value,'$[0]') AS blob_id,
 json_extract(value,'$[1]') AS relation_key,json_extract(value,'$[2]') AS module_path,
 json_extract(value,'$[3]') AS side,json_extract(value,'$[4]') AS declaration_blob_id,
 json_extract(value,'$[5]') AS declaration_site,unhex(json_extract(value,'$[6]')) AS crate_key,
 json_extract(value,'$[7]') AS at_module,json_extract(value,'$[8]') AS at_name
 FROM json_each(?1)
), captured_groups AS MATERIALIZED (
SELECT unhex(json_extract(value,'$[0]')) AS crate_key,
 json_extract(value,'$[1]') AS at_module,json_extract(value,'$[2]') AS at_name,
 json_extract(value,'$[3]') AS occurrences
 FROM json_each(?2)
)
SELECT c.blob_id,c.relation_key,c.module_path,c.side,c.declaration_blob_id,c.declaration_site,
 hex(step.target_crate_key),step.target_module_path,step.target_name
FROM frontier c CROSS JOIN cr_reexport_steps step ON step.crate_key=c.crate_key
 AND step.module_path=c.at_module AND step.bound_name=c.at_name AND step.type_route=1
WHERE NOT EXISTS (SELECT 1 FROM cr_exports declared WHERE declared.crate_key=c.crate_key
 AND declared.module_path=c.at_module AND declared.namespace='type'
 AND declared.name=c.at_name AND declared.origin='declaration')
AND NOT EXISTS (SELECT 1 FROM captured_groups declared WHERE declared.crate_key=c.crate_key
 AND declared.at_module=c.at_module AND declared.at_name=c.at_name)
UNION
SELECT c.blob_id,c.relation_key,c.module_path,c.side,c.declaration_blob_id,c.declaration_site,
 hex(glob.target_crate_key),glob.target_module_path,c.at_name
FROM frontier c CROSS JOIN cr_glob_steps glob ON glob.crate_key=c.crate_key AND glob.module_path=c.at_module
WHERE NOT EXISTS (SELECT 1 FROM cr_reexport_steps named WHERE named.crate_key=c.crate_key
 AND named.module_path=c.at_module AND named.bound_name=c.at_name AND named.type_route=1)
AND NOT EXISTS (SELECT 1 FROM cr_exports declared WHERE declared.crate_key=c.crate_key
 AND declared.module_path=c.at_module AND declared.namespace='type'
 AND declared.name=c.at_name AND declared.origin='declaration')
AND NOT EXISTS (SELECT 1 FROM captured_groups declared WHERE declared.crate_key=c.crate_key
 AND declared.at_module=c.at_module AND declared.at_name=c.at_name);
