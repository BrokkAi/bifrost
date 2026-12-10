-- A symbolic declaration multiset; no member or source coordinate is read.
WITH keys AS MATERIALIZED (
 SELECT unhex(json_extract(value,'$[0]')) AS crate_key,
 json_extract(value,'$[1]') AS at_module,json_extract(value,'$[2]') AS at_name
 FROM json_each(?1)
)
SELECT hex(k.crate_key),k.at_module,k.at_name,count(e.summary_id)>0,
 COALESCE(sum(e.occurrences),0)
FROM keys k JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface e ON e.summary_id=f.summary_id
 AND e.module_path=k.at_module AND e.namespace='type' AND e.name=k.at_name
 AND e.origin='declaration' AND e.surface=?2 AND e.visibility='public'
GROUP BY k.crate_key,k.at_module,k.at_name ORDER BY 1,2,3;
