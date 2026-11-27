SELECT k.ordinal,t.value IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND f.summary_id IS NULL THEN NULL ELSE json_array(json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),json_extract(t.value,'$.name')) END,
 json_array(json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),json_extract(t.value,'$.name'))
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=f.summary_id AND g.subject=k.path AND g.gap_kind='open_export_inventory'
LEFT JOIN json_each(g.detail,'$.evidence') e ON json_extract(e.value,'$.reason')='UnsupportedGlobConflictVisibility'
 AND json_extract(e.value,'$.namespace')=k.namespace AND json_extract(e.value,'$.member_blob')=0 AND json_extract(e.value,'$.binder_scope')=0
LEFT JOIN json_each(e.value,'$.targets') t ON true
ORDER BY k.ordinal;
