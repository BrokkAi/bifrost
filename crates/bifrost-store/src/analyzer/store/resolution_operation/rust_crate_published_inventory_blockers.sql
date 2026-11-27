-- A closed own owner does not close the inherited macro-use prelude. An own
-- certificate shadows this fallback, including a listed empty certificate.
, inventory_owners AS (
 SELECT summary_id,owner_handle,module_path,closed FROM published_owners
 UNION
 SELECT summary_id,owner_handle,module_path,closed
 FROM macro_prelude_owners
 WHERE NOT EXISTS(SELECT 1 FROM published_owners own
 CROSS JOIN rust_resolution_unit_summary_binding_names certificate
  ON certificate.summary_id=own.summary_id AND certificate.owner_handle=own.owner_handle
 AND certificate.namespace=?3 AND certificate.name=?4)
), blockers AS (
 SELECT blocker.*,owner.summary_id,owner.module_path
 FROM inventory_owners owner CROSS JOIN rust_resolution_unit_summary_binding_blockers blocker
  ON blocker.summary_id=owner.summary_id AND blocker.owner_handle=owner.owner_handle
 WHERE blocker.namespace=?3 AND (blocker.name=?4 OR (blocker.name='' AND NOT EXISTS(
 SELECT 1 FROM rust_resolution_unit_summary_binding_names certificate
 WHERE certificate.summary_id=owner.summary_id AND certificate.owner_handle=owner.owner_handle
 AND certificate.namespace=?3 AND certificate.name=?4 AND certificate.complete=1)))
)
-- Follow selector references at request time. UNION visits each selected
-- published blocker once, including cyclic reference graphs.
, evidence_blockers AS (
 SELECT * FROM blockers
 UNION
 SELECT matching.*,unit.summary_id,owner.module_path
 FROM evidence_blockers reference
 CROSS JOIN selected_rust_unit_summaries unit ON unit.unit_key=reference.evidence_unit_key
 CROSS JOIN rust_resolution_unit_summary_binding_owners owner
  INDEXED BY rust_summary_module_owner ON owner.summary_id=unit.summary_id
  AND owner.module_path=reference.evidence_module_path AND owner.kind='module'
 CROSS JOIN rust_resolution_unit_summary_binding_blockers matching
  ON matching.summary_id=owner.summary_id AND matching.owner_handle=owner.owner_handle
  AND matching.reason=reference.evidence_reason AND matching.evidence_kind=reference.evidence_kind
  AND matching.name=reference.evidence_name AND matching.namespace=reference.evidence_namespace
 WHERE reference.evidence_form='foreign'
)

-- A foreign selector proves absence only while the selected owner's multiset
-- still has the recorded cardinality. Keep this runtime guard in the same
-- statement as the inventory; stale/partial publications are possible.
, foreign_blocker_counts AS MATERIALIZED (
 SELECT b.*, (SELECT count(*) FROM selected_rust_unit_summaries target
 JOIN rust_resolution_unit_summary_binding_owners eo ON eo.summary_id=target.summary_id
 AND eo.module_path=b.evidence_module_path AND eo.kind='module'
 JOIN rust_resolution_unit_summary_binding_blockers matching
 ON matching.summary_id=eo.summary_id AND matching.owner_handle=eo.owner_handle
 WHERE target.unit_key=b.evidence_unit_key AND matching.reason=b.evidence_reason
 AND matching.evidence_kind=b.evidence_kind AND matching.name=b.evidence_name
 AND matching.namespace=b.evidence_namespace) AS selected_occurrences
 FROM evidence_blockers b WHERE b.evidence_form='foreign'
), stale_foreign_blockers AS (
 SELECT * FROM foreign_blocker_counts
 WHERE evidence_occurrences IS NOT selected_occurrences
), blocker_count_mismatches AS (
 SELECT json_array(reason,evidence_kind,hex(evidence_unit_key),evidence_module_path,
   evidence_reason,evidence_name,evidence_namespace,evidence_occurrences,selected_occurrences) AS mismatch
 FROM stale_foreign_blockers
)
