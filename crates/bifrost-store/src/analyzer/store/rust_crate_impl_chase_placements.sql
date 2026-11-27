INSERT INTO cr_impl_declarations
SELECT * FROM (
WITH all_states AS MATERIALIZED (
SELECT json_extract(value,'$[0]') AS blob_id,
 json_extract(value,'$[1]') AS relation_key,json_extract(value,'$[2]') AS module_path,
 json_extract(value,'$[3]') AS side,json_extract(value,'$[4]') AS declaration_blob_id,
 json_extract(value,'$[5]') AS declaration_site,unhex(json_extract(value,'$[6]')) AS crate_key,
 json_extract(value,'$[7]') AS at_module,json_extract(value,'$[8]') AS at_name
 FROM json_each(?1)
), captured_groups AS MATERIALIZED (
 SELECT unhex(json_extract(value,'$[0]')) AS crate_key,
 json_extract(value,'$[1]') AS at_module,json_extract(value,'$[2]') AS at_name,
 json_extract(value,'$[3]') AS occurrences FROM json_each(?2)
), placements(blob_id,relation_key,module_path,side,declaration_blob_id,
 declaration_site,rel_path,declaring_unit_key,declaring_module_path,declaring_name) AS (
 SELECT c.blob_id,c.relation_key,c.module_path,c.side,c.declaration_blob_id,c.declaration_site,
 member.rel_path,c.crate_key,c.at_module,c.at_name
 FROM all_states c CROSS JOIN cr_identity identity ON identity.crate_key=c.crate_key
 CROSS JOIN cr_exports declared ON declared.crate_key=c.crate_key
 AND declared.module_path=c.at_module AND declared.namespace='type' AND declared.name=c.at_name
 CROSS JOIN cr_members member ON member.module_path=c.at_module AND member.blob_id=c.declaration_blob_id
 WHERE declared.origin='declaration' AND declared.declaration_blob_id=c.declaration_blob_id
 AND declared.declaration_site=c.declaration_site
 UNION
 SELECT c.blob_id,c.relation_key,c.module_path,c.side,0,0,'',
 c.crate_key,c.at_module,c.at_name
 FROM all_states c JOIN captured_groups declared ON declared.crate_key=c.crate_key
 AND declared.at_module=c.at_module AND declared.at_name=c.at_name
 WHERE declared.occurrences=1
), reached AS (
 SELECT placements.*,count(*) OVER (PARTITION BY blob_id,relation_key,module_path,side) AS placement_count
 FROM placements
)
SELECT blob_id,relation_key,module_path,side,declaration_blob_id,declaration_site,
 rel_path,declaring_unit_key,declaring_module_path,declaring_name
FROM reached WHERE placement_count=1
) WHERE true ON CONFLICT DO NOTHING;
