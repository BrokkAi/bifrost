WITH inventories AS MATERIALIZED (
 SELECT k.ordinal,selected.crate_key IS NOT NULL AND f.summary_id IS NULL AS unpublished,e.type AS evidence,
 CASE WHEN e.type IS 'object' THEN
  CASE WHEN json_extract(e.value,'$.reason')='UnsupportedMacroGeneratedModule'
   THEN e.value ELSE 'null' END ELSE 'null' END AS inventory
 FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
 LEFT JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=f.summary_id AND g.subject=k.path
 AND g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
 LEFT JOIN json_each(CASE WHEN g.detail IS NULL THEN json_array()
 WHEN json_type(g.detail,'$.evidence') IS 'array' AND json_array_length(g.detail,'$.evidence')>0
 THEN json_extract(g.detail,'$.evidence') ELSE json_array(json(g.detail)) END) e
 ON CASE WHEN e.type IS 'object' THEN json_extract(e.value,'$.binder_scope') IS NULL OR json_extract(e.value,'$.member_blob')=0 ELSE 1 END
)
SELECT i.ordinal,i.evidence IS NOT NULL,CASE WHEN i.unpublished THEN NULL ELSE json_array(i.inventory || '') END,
 json_array(json(i.inventory))
FROM inventories i
ORDER BY i.ordinal;
