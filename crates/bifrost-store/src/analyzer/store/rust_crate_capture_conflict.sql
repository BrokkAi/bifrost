SELECT k.ordinal,t.value IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND f.summary_id IS NULL THEN NULL ELSE json_array(g.summary_id,g.subject,json_extract(e.value,'$.namespace'),json_extract(t.value,'$.crate'),
 json_extract(t.value,'$.module'),json_extract(t.value,'$.name'),
 coalesce(json_extract(t.value,'$.binding.binding_origin'),json_extract(t.value,'$.binding.origin')),
 json_extract(t.value,'$.binding.visibility'),json_extract(t.value,'$.binding.restriction')) END,
 json_array(json_extract(e.value,'$.namespace'),json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),
 json_extract(t.value,'$.name'),coalesce(json_extract(t.value,'$.binding.binding_origin'),json_extract(t.value,'$.binding.origin')),
 json_extract(t.value,'$.binding.visibility'),json_extract(t.value,'$.binding.restriction'))
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=f.summary_id AND g.subject=k.path AND g.gap_kind='open_export_inventory'
LEFT JOIN json_each(g.detail,'$.evidence') e ON json_extract(e.value,'$.reason')='InconsistentPrecedence'
 AND json_extract(e.value,'$.namespace')=k.namespace AND json_extract(e.value,'$.member_blob')=0 AND json_extract(e.value,'$.binder_scope')=0
LEFT JOIN json_each(e.value,'$.targets') t ON json_extract(t.value,'$.binding.visibility') IS NOT NULL
WHERE k.kind='subject'
UNION ALL
SELECT k.ordinal,d.summary_id IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND f.summary_id IS NULL THEN NULL ELSE json_array(NULL,NULL) END,json_array(d.declaration_kind,count(d.summary_id))
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports_surface d ON d.summary_id=f.summary_id AND d.module_path=k.path
 AND d.namespace=k.namespace AND d.name=k.name AND d.origin='declaration' AND d.surface=?1
WHERE k.kind='conflict_declaration'
GROUP BY k.ordinal,d.declaration_kind ORDER BY 1;
