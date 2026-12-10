WITH evaluated AS MATERIALIZED (
 SELECT k.ordinal,
 selected.crate_key IS NOT NULL AND f.summary_id IS NULL AS unpublished,
 EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_owners o
  JOIN rust_resolution_unit_summary_binding_names n ON n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle AND n.namespace=k.namespace AND n.name=k.name AND n.complete=1
  WHERE o.summary_id=f.summary_id AND o.module_path=k.path AND o.kind='module'
   AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_alternatives a INDEXED BY rust_summary_alternatives_owner
    WHERE a.summary_id=o.summary_id AND a.owner_handle=o.owner_handle AND a.namespace=k.namespace AND a.name=k.name AND a.origin IN ('declaration','named_import'))) AS present
 FROM cr_capture_keys k LEFT JOIN cr_foreign selected ON selected.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
)
SELECT ordinal,present,CASE WHEN unpublished THEN NULL ELSE json_array(present) END,json_array() FROM evaluated ORDER BY ordinal;
