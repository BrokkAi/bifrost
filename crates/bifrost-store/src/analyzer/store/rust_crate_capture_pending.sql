WITH inventories AS MATERIALIZED (
 SELECT k.ordinal,selected.crate_key IS NOT NULL AND f.summary_id IS NULL AS unpublished,e.value AS evidence,
 CASE WHEN json_extract(e.value,'$.reason')='UnsupportedMacroGeneratedModule'
 THEN e.value ELSE 'null' END AS inventory
 FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
 LEFT JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=f.summary_id AND g.subject=k.path
 AND g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
 LEFT JOIN json_each(g.detail,'$.evidence') e ON true
)
SELECT i.ordinal,i.evidence IS NOT NULL,CASE WHEN i.unpublished THEN NULL ELSE json_array(i.inventory || '') END,
 json_array(json(i.inventory))
FROM inventories i
ORDER BY i.ordinal;
