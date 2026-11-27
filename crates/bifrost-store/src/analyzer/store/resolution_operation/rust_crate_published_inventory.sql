, subjects(summary_id,module_path,name) AS (
 SELECT summary_id,module_path,?4 FROM blockers
 UNION
 -- A named local blocker is a binding-level gap, not an evidence-module inventory obligation.
 SELECT summary_id,evidence_module_path,?4
 FROM evidence_blockers WHERE evidence_form<>'foreign' AND name=''
),
-- A conditional gap is self-contained and keyed by the name it can
-- affect (or `module:<path>` when a foreign glob target was unavailable).
-- Its evidence includes the original source, even if no endpoint exists.
-- An incomplete payload or damaged access_domain cannot prove absence from a surviving row.
conditional_details AS MATERIALIZED (
 SELECT gap.subject,targets.summary_id,targets.module_path,targets.name,
        gap.subject='module:' || targets.module_path AS is_module_gap,
        CASE WHEN evidence.type IS 'object' THEN evidence.value ELSE '{}' END AS witness,
        (json_type(gap.detail,'$.evidence') IS NOT 'array'
         OR json_type(gap.detail,'$.evidence_count') IS NOT 'integer'
         OR COALESCE(gap.detail->>'evidence_count', 0)<=0
         OR json_array_length(gap.detail,'$.evidence') IS NOT gap.detail->>'evidence_count'
         OR evidence.type IS NOT 'object') AS row_damaged,
        CASE WHEN evidence.type IS NOT 'object' THEN 0 ELSE (
         COALESCE(json_type(evidence.value,'$.access_domain'), '') NOT IN ('null','text')
         OR (json_type(evidence.value,'$.access_domain') IS 'text' AND NOT (
          (evidence.value->>'access_domain' IS 'crate'
           OR (COALESCE(length(evidence.value->>'access_domain'), 0)>7
               AND substr(evidence.value->>'access_domain',1,7) IS 'crate::'
               AND substr(evidence.value->>'access_domain',-2) IS NOT '::'
               AND instr(evidence.value->>'access_domain','::::') IS 0))
          AND (targets.module_path IS evidence.value->>'access_domain'
               OR substr(targets.module_path,1,length(evidence.value->>'access_domain')+2)
                  IS (evidence.value->>'access_domain') || '::')))
        ) END AS domain_damaged,
        CASE WHEN evidence.type IS NOT 'object' THEN 0 ELSE (
         evidence.value->>'reason' IS NOT 'UnknownActivation'
         OR CASE WHEN gap.subject='module:' || targets.module_path THEN (
          evidence.value->>'subject_level' IS NOT 'module'
          OR json_type(evidence.value,'$.origin_unit_key') IS NOT 'text'
          OR COALESCE(length(evidence.value->>'origin_unit_key'), -1)<>64
          OR json_type(evidence.value,'$.origin_module') IS NOT 'text'
          OR (json_type(evidence.value,'$.shadowed') IS NOT NULL
              AND (json_type(evidence.value,'$.shadowed') IS NOT 'array'
                   OR EXISTS (
                    SELECT 1 FROM json_each(evidence.value,'$.shadowed') s
                    WHERE s.type IS NOT 'array'
                       OR json_array_length(s.value) IS NOT 2
                       OR COALESCE(s.value->>0,'') NOT IN ('type','value','macro')
                       OR json_type(s.value,'$[1]') IS NOT 'text'
                       OR COALESCE(length(s.value->>1),0)=0
                   )))
         ) ELSE (
          COALESCE(evidence.value->>'namespace','') NOT IN ('type','value','macro')
          OR json_type(evidence.value,'$.cfg_condition') IS NOT 'text'
          OR json_type(evidence.value,'$.origin_module') IS NOT 'text'
          OR json_type(evidence.value,'$.rel_path') IS NOT 'text'
          OR NOT (
           (json_type(evidence.value,'$.origin_unit_key') IS NULL
            AND json_type(evidence.value,'$.member_blob') IS 'integer'
            AND (json_type(evidence.value,'$.declaration_id') IS 'integer'
                 OR json_type(evidence.value,'$.import_ordinal') IS 'integer'))
           OR (json_type(evidence.value,'$.origin_unit_key') IS 'text'
               AND COALESCE(length(evidence.value->>'origin_unit_key'), -1)=64
               AND json_type(evidence.value,'$.member_blob') IS NULL
               AND json_type(evidence.value,'$.declaration_id') IS NULL
               AND json_type(evidence.value,'$.import_ordinal') IS NULL))
         ) END
        ) END AS payload_damaged
 FROM targets
 CROSS JOIN selected_rust_unit_summaries unit ON unit.summary_id=targets.summary_id
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap ON gap.summary_id=unit.summary_id
  AND gap.gap_kind='conditional_binding'
  AND gap.subject IN (targets.module_path || '::' || targets.name, 'module:' || targets.module_path)
 LEFT JOIN json_each(gap.detail,'$.evidence') evidence
   ON json_type(gap.detail,'$.evidence') IS 'array'
), selected_conditional_details AS (
 SELECT *, (row_damaged OR domain_damaged OR payload_damaged) AS missing_evidence
 FROM conditional_details
 WHERE row_damaged OR (
  (is_module_gap OR ?3='' OR witness->>'namespace'=?3
   OR ((domain_damaged OR payload_damaged)
       AND COALESCE(witness->>'namespace','') NOT IN ('type','value','macro')))
  AND (domain_damaged OR witness->>'access_domain' IS NULL OR (summary_id=?5 AND (
   ?6=witness->>'access_domain'
   OR substr(?6,1,length(witness->>'access_domain')+2)=(witness->>'access_domain') || '::'
  )))
  AND (NOT is_module_gap OR ?3='' OR domain_damaged OR payload_damaged OR (
   NOT EXISTS (
    SELECT 1 FROM json_each(witness,'$.shadowed') s
    WHERE json_type(witness,'$.shadowed') IS 'array'
      AND s.value->>0=?3 AND s.value->>1=conditional_details.name
   )
   AND NOT EXISTS (
    SELECT 1 FROM rust_resolution_unit_summary_binding_owners owner
      INDEXED BY rust_summary_module_owner
    CROSS JOIN rust_resolution_unit_summary_binding_names cert
      ON cert.summary_id=owner.summary_id AND cert.owner_handle=owner.owner_handle
     AND cert.namespace=?3 AND cert.name=conditional_details.name AND cert.complete=1
    CROSS JOIN rust_resolution_unit_summary_binding_alternatives binding
      INDEXED BY rust_summary_alternatives_owner
      ON binding.summary_id=owner.summary_id AND binding.owner_handle=owner.owner_handle
     AND binding.namespace=cert.namespace AND binding.name=cert.name
     AND binding.origin IN ('declaration','named_import')
    WHERE owner.summary_id=conditional_details.summary_id
      AND owner.module_path=conditional_details.module_path
      AND owner.kind='module'
   )
  ))
 )
), conditional_origin_keys AS (
 -- Build both exact-namespace and NULL-namespace keys once so legacy
 -- unknown_activation deduplication uses an ephemeral B-tree (LIST SUBQUERY)
 -- rather than a correlated scan, while preserving narrowed namespaces (#14762).
 -- Source from conditional_details (not selected_conditional_details) so a valid
 -- local conditional witness supersedes its raw unknown_activation row even when
 -- access_domain or namespace filtering excludes it for this requester.
 SELECT json_array(
  summary_id, witness->>'origin_module', witness->>'subject_level',
  witness->>'member_blob', witness->>'cfg_condition',
  witness->>'declaration_id', witness->>'import_ordinal', witness->>'namespace'
 ) AS dedup_key
 FROM conditional_details
 WHERE NOT row_damaged AND NOT domain_damaged AND NOT payload_damaged AND NOT is_module_gap
   AND json_type(witness,'$.origin_unit_key') IS NULL
 UNION ALL
 SELECT json_array(
  summary_id, witness->>'origin_module', witness->>'subject_level',
  witness->>'member_blob', witness->>'cfg_condition',
  witness->>'declaration_id', witness->>'import_ordinal', NULL
 ) AS dedup_key
 FROM conditional_details
 WHERE NOT row_damaged AND NOT domain_damaged AND NOT payload_damaged AND NOT is_module_gap
   AND json_type(witness,'$.origin_unit_key') IS NULL
), details AS (
SELECT CASE WHEN EXISTS(SELECT 1 FROM json_each(gap.detail,'$.evidence') scoped
 WHERE json_extract(scoped.value,'$.reason') IN ('InconsistentPrecedence','CyclicExpansion','OpenBoundary'))
 OR (gap.gap_kind='unknown_activation' AND COUNT(*)<>json_array_length(gap.detail,'$.evidence'))
 THEN json_object('evidence',json_group_array(json(evidence.value) ORDER BY evidence.value)) ELSE json(gap.detail) END FROM subjects AS targets
 CROSS JOIN selected_rust_unit_summaries AS unit ON unit.summary_id=targets.summary_id
 -- Drive separate primary-key seeks for the module and binding subjects.
 CROSS JOIN (SELECT 0 AS binding UNION ALL SELECT 1) AS subject_kind
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
 ON gap.summary_id=unit.summary_id
 AND gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility','unplaced_module','duplicate_placement')
 AND gap.subject=CASE subject_kind.binding WHEN 0 THEN targets.module_path ELSE targets.module_path || '::' || targets.name END
 CROSS JOIN json_each(gap.detail,'$.evidence') AS evidence
 -- A module invocation's namespace names the invoked macro, not the names
 -- its unknown expansion may introduce. Only binding evidence is filtered.
 WHERE (json_extract(evidence.value,'$.subject_level')='module'
        OR json_extract(evidence.value,'$.namespace') IS NULL
        OR ?3='' OR json_extract(evidence.value,'$.namespace')=?3)
 AND (json_extract(evidence.value,'$.binder_scope') IS NULL
      OR json_extract(evidence.value,'$.member_blob')=0)
 -- A scoped row is an obligation for this exact binding, never a module
 -- inventory. The parent's binding of this module name can share the module's
 -- rendered gap subject; it must not open names inside the module.
 AND (json_type(evidence.value,'$.binder_scope') IS NULL
      OR (gap.subject=targets.module_path || '::' || targets.name
          AND json_extract(evidence.value,'$.member_blob')=0
          AND json_extract(evidence.value,'$.binder_scope')=0
          AND json_extract(evidence.value,'$.reason') NOT IN
            ('InconsistentPrecedence','UnsupportedGlobConflictVisibility')))
 -- The summary carries a richer rendition of this same conditional
 -- producer. Retain one cause and preserve any other legacy evidence.
 AND NOT (gap.gap_kind='unknown_activation'
  AND json_array(
   targets.summary_id, targets.module_path, evidence.value->>'subject_level',
   evidence.value->>'member_blob', evidence.value->>'cfg_condition',
   evidence.value->>'declaration_id', evidence.value->>'import_ordinal',
   evidence.value->>'namespace'
  ) IN (SELECT dedup_key FROM conditional_origin_keys))
 GROUP BY gap.summary_id,gap.gap_kind,gap.subject
UNION ALL
-- A rooted source demand may have no named row in the surface publication.
-- Restore its binding boundary from the visible invocation inventory. A
-- synthetic name probe does not ask for this additional source obligation.
SELECT json_object('evidence',json_array(json_object(
 'reason','OpenBoundary','boundary','workspace_local','inventory',json(evidence.value))))
FROM evidence_blockers AS blocker
CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
 ON gap.summary_id=blocker.summary_id AND gap.gap_kind='open_export_inventory'
 AND gap.subject=blocker.evidence_module_path
CROSS JOIN json_each(gap.detail,'$.evidence') AS evidence
WHERE blocker.name='' AND blocker.reason='UnsupportedMacroGeneratedModule'
 AND blocker.evidence_form='local' AND blocker.evidence_kind='macro'
 AND evidence.value->>'reason'='UnsupportedMacroGeneratedModule'
 AND evidence.value->>'invocation_occurrence'=blocker.evidence_invocation_occurrence_id
 AND evidence.value->>'member_blob'=(SELECT member.blob_id
  FROM main.resolution_unit_summary_members member
  WHERE member.summary_id=blocker.summary_id AND member.member_ordinal=blocker.evidence_member_ordinal)
 AND NOT EXISTS(
  SELECT 1 FROM published_owners owner
  CROSS JOIN rust_resolution_unit_summary_binding_names named
   ON named.summary_id=owner.summary_id AND named.owner_handle=owner.owner_handle
  WHERE named.namespace=?3 AND named.name=?4)
 AND EXISTS(
  SELECT 1 FROM selected_rust_unit_summaries unit
  CROSS JOIN temp.selected_rust_root_route_coverage coverage
  CROSS JOIN main.rust_placement_root_routes route
   INDEXED BY rust_placement_root_routes_target
   ON route.target_unit_key=unit.unit_key AND route.target_module_path=?2 AND route.target_name=?4
   AND route.authority_digest=coverage.authority_digest
  CROSS JOIN main.rust_placement_root_route_seals seal
   ON seal.summary_id=route.summary_id AND seal.rel_path=route.rel_path
   AND seal.blob_id=route.blob_id AND seal.authority_digest=route.authority_digest
  CROSS JOIN temp.selected_resolution_mounts mount
   INDEXED BY selected_resolution_mounts_blob_ordinal
   ON mount.blob_id=route.blob_id AND mount.storage_language='rust'
   AND mount.persisted_relative_path=route.rel_path
  WHERE unit.summary_id=?1 AND seal.derivation_identity=coverage.derivation_identity
  AND EXISTS(SELECT 1 FROM selected_rust_unit_summaries source WHERE source.summary_id=route.summary_id))
UNION ALL
SELECT CASE WHEN missing_evidence THEN json_object('evidence',json_array(
        json_object('reason','UnknownActivation','subject',subject)))
       ELSE json_object('evidence',json_array(json_remove(witness,'$.access_domain'))) END
FROM selected_conditional_details
UNION ALL
-- The conditional projection owns glob visibility. A blocker reached through
-- a glob does not prove the requester can see it. A macro_export declaration
-- itself has public root visibility, so recover that root evidence if its
-- conditional row is missing. A surviving blocker still proves uncertainty
-- when its link or mirror is also missing.
SELECT json_object('evidence',json_array(json(CASE
 WHEN (CASE WHEN evidence.type='object' THEN json(evidence.value) END)=json(decision.detail)
 THEN evidence.value
 ELSE json_object('subject_level','binding','boundary',blocker.boundary) END)))
FROM blockers AS blocker
CROSS JOIN main.resolution_unit_summary_members AS member
 ON member.summary_id=blocker.summary_id AND member.member_ordinal=blocker.evidence_member_ordinal
CROSS JOIN main.source_rust_declaration_properties AS declaration
 ON declaration.blob_id=member.blob_id AND declaration.declaration_id=blocker.evidence_declaration_id
LEFT JOIN main.rust_summary_inventory_blocker_links AS link
 ON link.summary_id=blocker.summary_id AND link.owner_handle=blocker.owner_handle
 AND link.namespace=blocker.namespace AND link.name=blocker.name
 AND link.blocker_ordinal=blocker.blocker_ordinal
LEFT JOIN main.rust_summary_inventory_decisions AS decision
 ON decision.summary_id=link.summary_id AND decision.decision_id=link.decision_id
LEFT JOIN main.rust_resolution_unit_summary_gaps AS gap
 ON gap.summary_id=decision.summary_id AND gap.gap_kind=decision.gap_kind
 AND gap.subject=decision.mirror_subject
LEFT JOIN json_each(gap.detail,'$.evidence') AS evidence ON evidence.key=decision.mirror_element_ordinal
WHERE blocker.name<>'' AND blocker.reason='unknown_activation'
 AND blocker.namespace='macro' AND blocker.module_path='crate'
 AND blocker.evidence_module_path<>blocker.module_path
 AND blocker.evidence_kind='declaration' AND declaration.macro_exported=1
 AND blocker.inventory_decision_count>0
 AND NOT EXISTS(
  SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS conditional
  CROSS JOIN json_each(conditional.detail,'$.evidence') AS origin
  WHERE conditional.summary_id=blocker.summary_id
   AND conditional.gap_kind='conditional_binding'
   AND conditional.subject=blocker.module_path || '::' || blocker.name
   AND CASE WHEN origin.type='object' THEN
     json_type(origin.value,'$.origin_unit_key') IS NULL
     AND origin.value->>'origin_module'=blocker.evidence_module_path
     AND origin.value->>'member_blob'=member.blob_id
     AND origin.value->>'declaration_id'=blocker.evidence_declaration_id
   ELSE true END
 )
UNION ALL
-- The crate declared the items of a module's decided item-macro invocations
-- against the persisted blob of the file that invokes them, and closed the
-- module's inventory on that account (`rust_crate_macro_item_coverage.sql`).
-- A request that edits that file reads other content: its invocations have no
-- crate rows, so the module is open for this request. The persisted file's
-- invocations left behind its frontier are the ones the crate accounted for.
SELECT json_object('evidence', json_array(json_object(
         'rel_path', member.rel_path, 'reason', 'EditedMacroHost')))
FROM targets
CROSS JOIN selected_rust_unit_summaries AS unit ON unit.summary_id=targets.summary_id
CROSS JOIN temp.rust_unit_summary_placements AS source
 ON source.summary_id=unit.summary_id AND source.module_path=targets.module_path
CROSS JOIN main.resolution_unit_summary_members AS member
 ON member.summary_id=source.summary_id AND member.member_ordinal=source.member_ordinal
CROSS JOIN temp.selected_resolution_mounts AS mount
 ON mount.storage_language='rust' AND mount.persisted_relative_path=member.rel_path
-- Rust-only derived-from blob until #11183 M3 converts Rust child rows
 AND mount.blob_id<>member.blob_id
WHERE EXISTS (SELECT 1 FROM source_rust_item_macro_expansions AS invocation
              CROSS JOIN source_rust_macro_inputs AS input
               ON input.blob_id=invocation.blob_id
               AND input.invocation_occurrence_id=invocation.invocation_occurrence_id
              WHERE invocation.blob_id=member.blob_id AND invocation.source_position IN (0,1)
                AND invocation.expansion_kind=0 AND input.native_gap_site IS NOT NULL)


UNION ALL
-- A newly selected body-local export has no persisted export or gap yet.
-- Match its source scope to the request's aligned placements, without
-- rebuilding the crate or requiring the missing CodeUnit bridge (#13016).
SELECT DISTINCT json_object('evidence',json_array(json_object(
 'subject_level','binding','namespace','macro','member_blob',candidate.blob_id,
 'declaration_id',candidate.declaration_id,'reason','UnloweredDeclaration')))
FROM targets
CROSS JOIN selected_rust_unit_summaries AS unit ON unit.summary_id=targets.summary_id
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context ON context.summary_id=unit.summary_id
CROSS JOIN selected_rust_container_placements AS placement ON placement.summary_id=unit.summary_id
CROSS JOIN rust_body_local_macro_exports AS candidate ON candidate.blob_id=placement.blob_id
 AND candidate.module_scope_ordinal=placement.scope_ordinal
WHERE ?3 IN ('','macro') AND targets.module_path='crate'
 AND placement.blob_id<>placement.placement_blob
 AND cr_cfg(candidate.cfg_condition,json(context.cfg_atoms))<>0

UNION ALL
-- A selected import continuation is unavailable without coverage for this
-- revision and mount selection. Its missing rows cannot close the lookup.
SELECT '{"evidence":[{"reason":"OpenBoundary","boundary":"workspace_local",
                    "inventory":{"reason":"RustPlacementRootCoverageUnavailable"}}]}'
FROM uncovered_root_imports
