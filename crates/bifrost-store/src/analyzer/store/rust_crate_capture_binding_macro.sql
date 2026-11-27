-- Multiplicity is published by the owner for this visibility/restriction selector.
-- Repeated member placements never enter a dependent's derivation.
SELECT ordinal,hit,CASE WHEN unpublished THEN NULL ELSE
 json_array(summary_id,module_path,namespace,name,visibility,restricted_module_path,occurrences) END,
 json_array(namespace,name,visibility,restricted_module_path,occurrences)
FROM (
 SELECT k.ordinal AS ordinal,g.summary_id IS NOT NULL AS hit,
 (selected.crate_key IS NOT NULL AND publication.summary_id IS NULL) AS unpublished,publication.summary_id AS summary_id,
 g.module_path AS module_path,g.namespace AS namespace,g.name AS name,g.visibility AS visibility,
 g.restricted_module_path AS restricted_module_path,COALESCE(max(g.name_occurrences),0) AS occurrences
 FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary publication ON publication.crate_key=k.crate_key
 LEFT JOIN rust_resolution_unit_summary_generated_names g ON g.summary_id=publication.summary_id
 AND g.module_path=k.path AND g.visibility='public' AND (k.kind='module' OR (g.namespace=k.namespace AND g.name=k.name))
 GROUP BY k.ordinal,g.summary_id,g.module_path,g.namespace,g.name,g.visibility,g.restricted_module_path
)
ORDER BY ordinal;
