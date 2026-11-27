WITH counted AS MATERIALIZED ({rankless}),
gaps AS MATERIALIZED (
 -- The selected publication's gap rows (copied verbatim from the topology's, minus the public-surface
 -- subjects, which this subject never names). The leaves read here (reason, namespace,
 -- binder_scope IS NULL, member_blob=0) are the ones GAPS_SQL hashes. An unpublished selected
 -- unit is unavailable: NULL execution cell (see Reader::reads_selected_publication).
 SELECT k.ordinal,
 EXISTS(SELECT 1 FROM cr_foreign_summary p JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=p.summary_id
 JOIN json_each(g.detail,'$.evidence') e
 WHERE p.crate_key=k.crate_key AND g.subject=k.path AND g.gap_kind='open_export_inventory'
 AND json_extract(e.value,'$.reason')='InconsistentPrecedence'
 AND (json_extract(e.value,'$.namespace') IS NULL OR json_extract(e.value,'$.namespace')=k.namespace)
 AND (json_extract(e.value,'$.binder_scope') IS NULL OR json_extract(e.value,'$.member_blob')=0)) AS present,
 (EXISTS(SELECT 1 FROM cr_foreign selected WHERE selected.crate_key=k.crate_key)
 AND NOT EXISTS(SELECT 1 FROM cr_foreign_summary p WHERE p.crate_key=k.crate_key)) AS unpublished
 FROM cr_capture_keys k WHERE k.kind='subject'
), macros AS MATERIALIZED (
 -- Generated-name membership in the selected publication, with no visibility or module_item
 -- filter: a diagnostic names a witness whatever its visibility. A unit selected in cr_foreign
 -- whose summary is not published is unavailable, never an absence: its execution cell is NULL
 -- (see Reader::reads_selected_publication).
 SELECT k.ordinal,
 EXISTS(SELECT 1 FROM cr_foreign_summary p JOIN rust_resolution_unit_summary_generated_names g ON g.summary_id=p.summary_id
 WHERE p.crate_key=k.crate_key AND g.module_path=k.path AND g.namespace=k.namespace AND g.name=k.name) AS present,
 (EXISTS(SELECT 1 FROM cr_foreign selected WHERE selected.crate_key=k.crate_key)
 AND NOT EXISTS(SELECT 1 FROM cr_foreign_summary p WHERE p.crate_key=k.crate_key)) AS unpublished
 FROM cr_capture_keys k WHERE k.kind='diagnostic_macro'
)
SELECT ordinal,NOT unpublished,CASE WHEN unpublished THEN NULL ELSE json_array(declaration_count) END,
 json_array(declaration_count) FROM counted
UNION ALL SELECT ordinal,present,CASE WHEN unpublished THEN NULL ELSE json_array(present) END,json_array() FROM gaps
UNION ALL SELECT ordinal,present,CASE WHEN unpublished THEN NULL ELSE json_array(present) END,json_array() FROM macros ORDER BY 1;
