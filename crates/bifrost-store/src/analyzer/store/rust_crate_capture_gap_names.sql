WITH evidence AS MATERIALIZED (
 SELECT k.ordinal,selected.crate_key IS NOT NULL AND f.summary_id IS NULL AS unpublished,
 e.value IS NOT NULL AS hit,
 CASE WHEN json_extract(e.value,'$.reason')='CyclicExpansion' THEN 'CyclicExpansion' ELSE 'OpenBoundary' END AS reason,
 coalesce(json_extract(e.value,'$.boundary'),'workspace_local') AS boundary,
 coalesce(json_extract(e.value,'$.inventory'),'null') AS inventory
 FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
 LEFT JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=f.summary_id AND g.subject=k.path
 AND g.gap_kind IN ('open_export_inventory','unknown_activation')
 LEFT JOIN json_each(g.detail,'$.evidence') e ON json_extract(e.value,'$.subject_level')='binding'
 AND json_extract(e.value,'$.reason') IS NOT 'InconsistentPrecedence'
 AND json_extract(e.value,'$.reason') IS NOT 'UnsupportedGlobConflictVisibility'
 AND (json_extract(e.value,'$.namespace') IS NULL OR json_extract(e.value,'$.namespace')=k.namespace)
 AND (json_extract(e.value,'$.binder_scope') IS NULL OR json_extract(e.value,'$.member_blob')=0)
 UNION ALL
 -- A conditional binding leaves its name open unless an intact row shows that
 -- every witness belongs to another namespace or is restricted to a module
 -- that encloses the name, which no other crate can reach.
 SELECT k.ordinal,0,1,'OpenBoundary','workspace_local','null'
 FROM cr_capture_keys k CROSS JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
 CROSS JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=f.summary_id AND g.subject=k.path
 AND g.gap_kind='conditional_binding'
 WHERE json_type(g.detail,'$.evidence') IS NOT 'array'
 OR json_type(g.detail,'$.evidence_count') IS NOT 'integer'
 OR json_extract(g.detail,'$.evidence_count')<=0
 OR json_array_length(g.detail,'$.evidence') IS NOT json_extract(g.detail,'$.evidence_count')
 OR EXISTS(SELECT 1 FROM json_each(g.detail,'$.evidence') w WHERE CASE WHEN w.type IS 'object' THEN
  (json_extract(w.value,'$.namespace') IS k.namespace
   OR coalesce(json_extract(w.value,'$.namespace'),'') NOT IN ('type','value','macro'))
  AND instr(k.path,json_extract(w.value,'$.access_domain') || '::') IS NOT 1
  ELSE 1 END)
)
SELECT e.ordinal,e.hit,CASE WHEN e.unpublished THEN NULL ELSE json_array(e.reason,e.boundary,e.inventory || '') END,
 json_array(e.reason,e.boundary,json(e.inventory))
FROM evidence e ORDER BY e.ordinal;
