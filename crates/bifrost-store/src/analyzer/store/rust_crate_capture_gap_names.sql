WITH evidence AS MATERIALIZED (
 SELECT k.ordinal,selected.crate_key IS NOT NULL AND f.summary_id IS NULL AS unpublished,e.value,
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
)
SELECT e.ordinal,e.value IS NOT NULL,CASE WHEN e.unpublished THEN NULL ELSE json_array(e.reason,e.boundary,e.inventory || '') END,
 json_array(e.reason,e.boundary,json(e.inventory))
FROM evidence e ORDER BY e.ordinal;
