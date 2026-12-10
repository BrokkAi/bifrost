WITH selected_keys AS MATERIALIZED (
 SELECT k.*,publication.summary_id,
  (SELECT seal.summary_id FROM rust_summary_inventory_seals seal
   WHERE seal.summary_id=publication.summary_id) AS sealed_summary_id
 FROM cr_capture_keys k
 LEFT JOIN cr_foreign_summary publication ON publication.crate_key=k.crate_key
)
SELECT k.ordinal,item.key IS NOT NULL,
 CASE WHEN k.summary_id IS NULL AND EXISTS(
  SELECT 1 FROM cr_foreign selected WHERE selected.crate_key=k.crate_key
 ) THEN NULL ELSE COALESCE(item.value,json_array(NULL,NULL)) END,
 COALESCE(item.value,json_array(NULL,NULL))
FROM selected_keys k
-- Expand each key's evidence in place. This keeps the work keyed by the
-- requested path/name and avoids indexing a materialized result relation.
LEFT JOIN json_each((
 SELECT json_group_array(json_array(subject_level,namespace))
 FROM (
  -- A present but unsealed publication leaves the entire module open.
  SELECT NULL AS subject_level,NULL AS namespace
  WHERE k.summary_id IS NOT NULL AND k.sealed_summary_id IS NULL
  UNION
  -- Match gap_evidence, including flat single-item details.
  SELECT CASE WHEN e.type IS 'object' THEN json_extract(e.value,'$.subject_level') END,
         CASE WHEN e.type IS 'object' THEN NULLIF(json_extract(e.value,'$.namespace'),'') END
  FROM rust_resolution_unit_summary_gaps g
  CROSS JOIN json_each(CASE WHEN json_type(g.detail,'$.evidence') IS 'array' AND json_array_length(g.detail,'$.evidence')>0
   THEN json_extract(g.detail,'$.evidence') ELSE json_array(json(g.detail)) END) e
  WHERE g.summary_id=k.sealed_summary_id AND g.subject=k.path
   AND g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
   AND (CASE WHEN e.type IS 'object' THEN json_extract(e.value,'$.binder_scope') IS NULL OR json_extract(e.value,'$.member_blob')=0 ELSE 1 END)
  UNION
  -- Container publication is independent of binding owners. An existing
  -- container without its owner also lost the owner's coverage by cascade.
  SELECT 'binding',k.namespace
  WHERE k.kind='name'
   AND NOT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_owners owner
                  WHERE owner.summary_id=k.sealed_summary_id AND owner.module_path=k.path
                   AND owner.kind='module')
   AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_container_attributes container
              WHERE container.summary_id=k.sealed_summary_id AND container.module_path=k.path)
  UNION
  SELECT 'binding',k.namespace
  FROM rust_resolution_unit_summary_binding_owners o
  CROSS JOIN rust_summary_inventory_name_coverage c ON c.summary_id=o.summary_id
   AND c.owner_handle=o.owner_handle AND c.namespace=k.namespace AND c.name=k.name
  WHERE k.kind='name' AND o.summary_id=k.sealed_summary_id AND o.module_path=k.path AND o.kind='module'
   AND c.complete=1 AND c.explicit_target_occurrences>0
   AND c.explicit_target_occurrences<>(
    SELECT count(*) FROM rust_resolution_unit_summary_binding_names n
    CROSS JOIN rust_resolution_unit_summary_binding_alternatives a INDEXED BY rust_summary_alternatives_owner
     ON a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
     AND a.namespace=n.namespace AND a.name=n.name AND a.origin IN ('declaration','named_import')
    WHERE n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle
     AND n.namespace=k.namespace AND n.name=k.name AND n.complete=1
   )
  ORDER BY subject_level,namespace
 )
)) item ON true
ORDER BY k.ordinal,item.key;
