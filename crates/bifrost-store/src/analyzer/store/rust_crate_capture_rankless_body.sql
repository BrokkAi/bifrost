-- How many declarations of a name the selected publication of a unit holds in a module. COUNT of
-- the alternative rows, not DISTINCT targets: a duplicate declaration with the same target is a
-- second row, and the unit is unproven for it. A LEFT JOIN keeps 0 for an absent name, a module
-- or a unit that was never selected. A unit selected in cr_foreign whose summary is not
-- published is unavailable, never a count of 0: unpublished is 1 and the callers return it as
-- an unhit row with a NULL execution cell (see Reader::reads_selected_publication).
SELECT k.ordinal,count(a.owner_handle) AS declaration_count,
 max(selected.crate_key IS NOT NULL AND publication.summary_id IS NULL) AS unpublished FROM cr_capture_keys k
 LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary publication ON publication.crate_key=k.crate_key
 LEFT JOIN rust_resolution_unit_summary_binding_owners o ON o.summary_id=publication.summary_id
 AND o.module_path=k.path AND o.kind='module'
 LEFT JOIN rust_resolution_unit_summary_binding_alternatives a ON a.summary_id=o.summary_id
 AND a.owner_handle=o.owner_handle AND a.namespace=k.namespace AND a.name=k.name AND a.origin='declaration'
 WHERE k.kind='rankless' GROUP BY k.ordinal
