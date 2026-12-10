-- SQLite may auto-index g: selectors are built from request keys and summary-keyed generated names.
-- Keep the request and its selected summary ahead of generated names;
-- otherwise SQLite may scan generated names across every persisted summary.
WITH selectors AS MATERIALIZED (
 SELECT k.ordinal,g.summary_id,g.module_path,g.namespace,g.name,g.visibility,g.restricted_module_path,
 max(g.name_occurrences) AS occurrences
 FROM cr_capture_keys k CROSS JOIN cr_foreign_summary publication ON publication.crate_key=k.crate_key
 CROSS JOIN rust_resolution_unit_summary_generated_names g ON g.summary_id=publication.summary_id
 AND g.module_path=k.path AND g.namespace=k.namespace AND g.name=k.name
 WHERE k.kind='name'
 GROUP BY k.ordinal,g.summary_id,g.module_path,g.namespace,g.name,g.visibility,g.restricted_module_path
)
-- Each selector carries its published multiplicity; repeated placements are already counted.
SELECT k.ordinal,g.summary_id IS NOT NULL,
 CASE WHEN selected.crate_key IS NOT NULL AND publication.summary_id IS NULL THEN NULL
 ELSE json_array(publication.summary_id,g.module_path,g.namespace,g.name,NULL,NULL,NULL,COALESCE(sum(g.occurrences),0)) END,
 json_array(g.module_path,g.namespace,g.name,COALESCE(sum(g.occurrences),0))
FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
LEFT JOIN cr_foreign_summary publication ON publication.crate_key=k.crate_key
LEFT JOIN selectors g ON g.ordinal=k.ordinal AND g.summary_id=publication.summary_id
WHERE k.kind='name'
GROUP BY k.ordinal,g.module_path,g.namespace,g.name
ORDER BY 1;
