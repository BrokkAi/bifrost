-- Immutable summary publications, never topology payloads. The two digest
-- parameters are summary-domain values; the third is the current producer.
-- Allocation handles are replaced by their canonical owner/member identities.
-- Own dense sites/scopes remain until their actual consumers move to surfaces.
WITH eligible AS MATERIALIZED (
 SELECT candidate.summary_id,candidate.summary_digest,candidate.unit_key
 FROM main.resolution_unit_summaries candidate
 WHERE candidate.summary_digest IN (?1,?2)
   AND candidate.lang='rust' AND candidate.unit_kind='rust_crate'
   AND candidate.derivation_identity=?3
   AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
   AND {summary_intact}
   -- Without a seal, BindingOpen owes an opening for every module key.
   AND EXISTS(SELECT 1 FROM main.rust_summary_inventory_seals seal
              WHERE seal.summary_id=candidate.summary_id)
   AND EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_contexts context
              WHERE context.summary_id=candidate.summary_id)
), old_identity AS MATERIALIZED (
 SELECT summary_id FROM eligible WHERE summary_digest=?1
), new_identity AS MATERIALIZED (
 SELECT summary_id FROM eligible WHERE summary_digest=?2
 AND unit_key=(SELECT unit_key FROM eligible WHERE summary_digest=?1)
), rows(summary_id,family,module,name,payload) AS MATERIALIZED (
SELECT t.summary_id,'crate_name','','',
       json_array(t.target_kind,
                  t.crate_name,
                  t.edition,
                  t.prelude,
                  CASE WHEN t.cfg_atoms IS NULL THEN NULL ELSE hex(t.cfg_atoms) END,
                  t.inventory_complete,
                  t.development_capable,
                  t.broad_complete)
FROM main.rust_resolution_unit_summary_contexts t

WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'exports',t.module_path,t.name,
       json_array(t.module_path,
                  t.namespace,
                  t.name,
                  hex(identity.identity_digest),
                  t.visibility,
                  t.restricted_module_path,
                  t.origin,
                  declaration.blob_id,
                  declaration.rel_path,
                  declaration.source_role,
                  t.declaration_site_surface_ordinal,
                  t.alias_dependency_ordinal,
                  CASE WHEN t.target_unit_key IS NULL THEN NULL ELSE hex(t.target_unit_key) END,
                  CASE WHEN alias_identity.identity_digest IS NULL THEN NULL ELSE hex(alias_identity.identity_digest) END,
                  t.target_module_path,
                  t.target_name,
                  t.surface,
                  t.declaration_kind,
                  t.occurrences,
                  placement.placement,
                  placement.source_kind,
                  placement.enum_definition_surface_ordinal,
                  placed.scope_surface_ordinal)
FROM main.rust_resolution_unit_summary_exports_surface t
LEFT JOIN main.resolution_identities identity ON identity.id=t.identity_id
LEFT JOIN main.resolution_identities alias_identity ON alias_identity.id=t.alias_identity_id
LEFT JOIN main.resolution_unit_summary_members declaration ON declaration.summary_id=t.summary_id AND declaration.member_ordinal=t.declaration_member_ordinal
LEFT JOIN main.rust_resolution_unit_summary_placement_attributes_surface placement
 ON placement.summary_id=t.summary_id AND placement.module_path=t.module_path
 AND placement.member_ordinal=t.declaration_member_ordinal
LEFT JOIN main.resolution_unit_summary_placements placed
 ON placed.summary_id=placement.summary_id AND placed.container_path=placement.container_path
 AND placed.member_ordinal=placement.member_ordinal
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'containers',t.module_path,'',
       json_array(t.container_path,
                  t.kind,
                  container.parent_container_path)
FROM main.rust_resolution_unit_summary_container_attributes t
JOIN main.resolution_unit_summary_containers container ON container.summary_id=t.summary_id AND container.container_path=t.container_path
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'sources',t.module_path,'',
       json_array(t.container_path,
                  member.blob_id,
                  member.rel_path,
                  member.source_role,
                  t.placement,
                  t.source_kind,
                  t.enum_definition_surface_ordinal,
                  placed.scope_surface_ordinal)
FROM main.rust_resolution_unit_summary_placement_attributes_surface t
LEFT JOIN main.resolution_unit_summary_members member ON member.summary_id=t.summary_id AND member.member_ordinal=t.member_ordinal
JOIN main.resolution_unit_summary_placements placed ON placed.summary_id=t.summary_id
 AND placed.container_path=t.container_path AND placed.member_ordinal=t.member_ordinal
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'reexports',t.module_path,t.bound_name,
       json_array(t.module_path,
                  t.bound_name,
                  CASE WHEN t.target_unit_key IS NULL THEN NULL ELSE hex(t.target_unit_key) END,
                  t.dependency_ordinal,
                  t.target_module_path,
                  t.target_name,
                  t.visibility,
                  t.restricted_module_path)
FROM main.rust_resolution_unit_summary_reexport_routes t

WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'globs',t.module_path,'',
       json_array(t.module_path,
                  CASE WHEN t.target_unit_key IS NULL THEN NULL ELSE hex(t.target_unit_key) END,
                  t.dependency_ordinal,
                  t.target_module_path,
                  t.visibility,
                  t.restricted_module_path)
FROM main.rust_resolution_unit_summary_glob_reexport_routes t

WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'macros',t.module_path,t.name,
       json_array(t.module_path,
                  member.blob_id,
                  member.rel_path,
                  member.source_role,
                  t.invocation_occurrence_id,
                  t.declaration_id,
                  t.namespace,
                  t.name,
                  t.visibility,
                  t.restricted_module_path,
                  t.module_item,
                  t.exact_fqn,
                  t.fqn_ambiguous,
                  t.name_occurrences)
FROM main.rust_resolution_unit_summary_generated_names t
LEFT JOIN main.resolution_unit_summary_members member ON member.summary_id=t.summary_id AND member.member_ordinal=t.member_ordinal
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT t.summary_id,'bindings',t.module_path,'',
       json_array(t.module_path,
                  t.kind,
                  member.blob_id,
                  member.rel_path,
                  member.source_role,
                  t.native_scope,
                  parent_owner.kind,
                  parent_owner.module_path,
                  parent_member.blob_id,
                  parent_member.rel_path,
                  parent_member.source_role,
                  parent_owner.native_scope,
                  t.closed)
FROM main.rust_resolution_unit_summary_binding_owners t
LEFT JOIN main.resolution_unit_summary_members member ON member.summary_id=t.summary_id AND member.member_ordinal=t.member_ordinal
LEFT JOIN main.rust_resolution_unit_summary_binding_owners parent_owner
 ON parent_owner.summary_id=t.summary_id AND parent_owner.owner_handle=t.parent_owner_handle
LEFT JOIN main.resolution_unit_summary_members parent_member
 ON parent_member.summary_id=parent_owner.summary_id AND parent_member.member_ordinal=parent_owner.member_ordinal
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity) AND t.kind='module'
UNION ALL
SELECT t.summary_id,'bindings',owner.module_path,t.name,
       json_array(t.namespace,
                  t.name,
                  t.complete)
FROM main.rust_resolution_unit_summary_binding_names t
JOIN main.rust_resolution_unit_summary_binding_owners owner ON owner.summary_id=t.summary_id AND owner.owner_handle=t.owner_handle
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity) AND owner.kind='module'
UNION ALL
SELECT owner.summary_id,'bindings',owner.module_path,coverage.name,
       json_array('inventory_coverage',coverage.namespace,coverage.complete,coverage.explicit_target_occurrences)
FROM main.rust_resolution_unit_summary_binding_owners owner
CROSS JOIN main.rust_summary_inventory_name_coverage coverage
 ON coverage.summary_id=owner.summary_id AND coverage.owner_handle=owner.owner_handle
WHERE owner.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
 AND owner.kind='module'
UNION ALL
SELECT t.summary_id,'bindings',owner.module_path,t.name,
       json_array(t.namespace,
                  t.name,
                  CASE WHEN t.target_unit_key IS NULL THEN NULL ELSE hex(t.target_unit_key) END,
                  t.target_module_path,
                  t.target_name,
                  t.target_container_path,
                  t.origin,
                  t.target_form,
                  target_member.blob_id,
                  target_member.rel_path,
                  target_member.source_role,
                  t.target_site,
                  t.target_declaration_id,
                  t.target_kind,
                  t.target_namespace,
                  t.target_origin,
                  t.visibility,
                  t.restricted_module_path,
                  t.provider_form,
                  provider_member.blob_id,
                  provider_member.rel_path,
                  provider_member.source_role,
                  t.provider_native_scope,
                  CASE WHEN t.provider_unit_key IS NULL THEN NULL ELSE hex(t.provider_unit_key) END,
                  t.provider_module_path,
                  t.provider_kind,
                  t.provider_namespace,
                  t.provider_name,
                  t.provider_origin,
                  t.glob_visibility,
                  t.glob_restricted_module_path)
FROM main.rust_resolution_unit_summary_binding_alternatives t
JOIN main.rust_resolution_unit_summary_binding_owners owner ON owner.summary_id=t.summary_id AND owner.owner_handle=t.owner_handle
LEFT JOIN main.resolution_unit_summary_members target_member ON target_member.summary_id=t.summary_id AND target_member.member_ordinal=t.target_member_ordinal
LEFT JOIN main.resolution_unit_summary_members provider_member ON provider_member.summary_id=t.summary_id AND provider_member.member_ordinal=t.provider_member_ordinal
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity) AND owner.kind='module'
UNION ALL
SELECT t.summary_id,'blockers',owner.module_path,t.name,
       json_array(t.namespace,
                  t.name,
                  t.reason,
                  t.boundary,
                  CASE WHEN t.evidence_unit_key IS NULL THEN NULL ELSE hex(t.evidence_unit_key) END,
                  t.evidence_module_path,
                  t.evidence_kind,
                  t.evidence_form,
                  evidence_member.blob_id,
                  evidence_member.rel_path,
                  evidence_member.source_role,
                  t.evidence_declaration_id,
                  t.evidence_invocation_occurrence_id,
                  t.evidence_import_ordinal,
                  evidence_owner.kind,
                  evidence_owner.module_path,
                  owner_member.blob_id,
                  owner_member.rel_path,
                  owner_member.source_role,
                  evidence_owner.native_scope,
                  t.evidence_reason,
                  t.evidence_name,
                  t.evidence_namespace,
                  t.evidence_occurrences)
FROM main.rust_resolution_unit_summary_binding_blockers t
JOIN main.rust_resolution_unit_summary_binding_owners owner ON owner.summary_id=t.summary_id AND owner.owner_handle=t.owner_handle
LEFT JOIN main.resolution_unit_summary_members evidence_member ON evidence_member.summary_id=t.summary_id AND evidence_member.member_ordinal=t.evidence_member_ordinal
LEFT JOIN main.rust_resolution_unit_summary_binding_owners evidence_owner
 ON evidence_owner.summary_id=t.summary_id AND evidence_owner.owner_handle=t.evidence_owner_handle
LEFT JOIN main.resolution_unit_summary_members owner_member
 ON owner_member.summary_id=evidence_owner.summary_id AND owner_member.member_ordinal=evidence_owner.member_ordinal
WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity) AND owner.kind='module'
UNION ALL
SELECT t.summary_id,'gaps',t.subject,'',
       json_array(t.gap_kind,
                  t.subject,
                  CASE WHEN t.detail IS NULL THEN NULL ELSE hex(t.detail) END)
FROM main.rust_resolution_unit_summary_gaps t

WHERE t.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
UNION ALL
SELECT gap_ref.summary_id,'gaps',gap_ref.subject,'',
       json_array(gap_ref.gap_kind,
                  gap_ref.subject,
                  gap_ref.evidence_ordinal,
                  gap_ref.ref_role,
                  gap_ref.ref_ordinal,
                  gap_ref.ref_form,
                  member.blob_id,
                  member.rel_path,
                  member.source_role,
                  gap_ref.coordinate_kind,
                  gap_ref.coordinate,
                  CASE WHEN gap_ref.unit_key IS NULL THEN NULL ELSE hex(gap_ref.unit_key) END,
                  gap_ref.module_path,
                  gap_ref.kind,
                  gap_ref.namespace,
                  gap_ref.name,
                  gap_ref.origin,
                  gap_ref.macro_name,
                  gap_ref.reason,
                  gap_ref.replay_covered,
                  gap_ref.decided,
                  gap_ref.occurrences)
FROM main.rust_resolution_unit_summary_gap_references AS gap_ref
LEFT JOIN main.resolution_unit_summary_members member ON member.summary_id=gap_ref.summary_id AND member.member_ordinal=gap_ref.member_ordinal
WHERE gap_ref.summary_id IN (SELECT summary_id FROM old_identity UNION SELECT summary_id FROM new_identity)
), old_rows AS MATERIALIZED (
 SELECT family,module,name,payload,count(*) AS multiplicity FROM rows
 WHERE summary_id=(SELECT summary_id FROM old_identity)
 GROUP BY family,module,name,payload
), new_rows AS MATERIALIZED (
 SELECT family,module,name,payload,count(*) AS multiplicity FROM rows
 WHERE summary_id=(SELECT summary_id FROM new_identity)
 GROUP BY family,module,name,payload
), removed AS (SELECT * FROM old_rows EXCEPT SELECT * FROM new_rows),
added AS (SELECT * FROM new_rows EXCEPT SELECT * FROM old_rows)
-- An unavailable or damaged endpoint is not an empty set and cannot prune.
SELECT NULL,NULL,NULL WHERE NOT EXISTS(SELECT 1 FROM old_identity)
 OR NOT EXISTS(SELECT 1 FROM new_identity)
UNION ALL
SELECT DISTINCT family,module,name FROM (
 SELECT family,module,name FROM removed UNION ALL SELECT family,module,name FROM added
)
