), consulted_units AS (
 SELECT DISTINCT unit_key FROM (
  SELECT unit.unit_key FROM selected_rust_unit_summaries AS unit WHERE unit.summary_id IN (?1, ?5)
  UNION ALL SELECT alternative.target_unit_key FROM published_alternatives AS alternative
  UNION ALL SELECT dependency_unit_key FROM macro_prelude_candidates
  UNION ALL SELECT alternative.target_unit_key FROM macro_prelude_owners AS provider
   CROSS JOIN rust_resolution_unit_summary_binding_alternatives AS alternative INDEXED BY rust_summary_alternatives_owner
    ON alternative.summary_id=provider.summary_id AND alternative.owner_handle=provider.owner_handle
   AND alternative.namespace='macro' AND alternative.name=?4 AND alternative.visibility='public'
  UNION ALL SELECT reference.evidence_unit_key FROM evidence_blockers AS reference
   WHERE reference.evidence_form='foreign'
  UNION ALL SELECT target_unit_key FROM unplaced_glob_walk_edges
 )
)
