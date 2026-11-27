-- One producer element per gap occurrence, independent of the demanded name.
-- A routed Pending element takes its source coordinates from the original
-- producer row. Its affected scope is still the scope of the outer element.
WITH linked_gaps AS MATERIALIZED (
 SELECT DISTINCT inventory_gap AS gap_id
 FROM cr_authority_blockers WHERE inventory_gap<>0
), elements AS MATERIALIZED (
 SELECT gap.rowid AS gap_id,gap.gap_kind,gap.subject,gap.detail,
        COALESCE(gap.inventory_owner_module,gap.subject) AS module_path,
        COALESCE(original.inventory_source_module,gap.inventory_source_module) AS inventory_source_module,
        COALESCE(original.inventory_source_path,gap.inventory_source_path) AS inventory_source_path,
        gap.inventory_namespace,gap.inventory_secondary_namespace,
        json_type(gap.detail,'$.inventory') IS 'object' AS routed,
        CASE WHEN json_type(gap.detail,'$.inventory')='object'
             THEN json_extract(gap.detail,'$.inventory') ELSE gap.detail END AS source,
        row_number() OVER (
          PARTITION BY gap.gap_kind,gap.subject,json(gap.detail) ORDER BY gap.rowid
        ) - 1 AS equal_ordinal
 FROM cr_gaps gap
 LEFT JOIN linked_gaps linked ON linked.gap_id=gap.rowid
 LEFT JOIN cr_gaps original ON json_array_length(gap.inventory_source_gaps)=1
  AND original.rowid=json_extract(gap.inventory_source_gaps,'$[0]')
 WHERE gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility',
                        'unplaced_module','duplicate_placement')
   AND gap.subject NOT LIKE 'public-module-surface:%'
   AND (linked.gap_id IS NOT NULL OR EXISTS (
          SELECT 1 FROM cr_identity identity
          CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key
          WHERE owner.module_path=COALESCE(gap.inventory_owner_module,gap.subject) AND owner.blob_id=0 AND owner.binder_scope=0))
), coordinates AS MATERIALIZED (
 SELECT element.*,
        CASE WHEN json_type(source,'$.unit_key')='text'
             THEN unhex(json_extract(source,'$.unit_key')) ELSE identity.crate_key END AS source_unit_key,
        COALESCE(element.inventory_source_module,json_extract(source,'$.module_path')) AS source_placement_module,
        NULLIF(json_extract(source,'$.member_blob'),0) AS source_blob,
        json_extract(source,'$.declaration_id') AS declaration_id,
        json_extract(source,'$.invocation_occurrence') AS invocation_occurrence,
        json_extract(source,'$.import_ordinal') AS import_ordinal
 FROM elements element CROSS JOIN cr_identity identity
), candidate_sources AS MATERIALIZED (
 SELECT coordinates.gap_id,member.module_path,member.rel_path,count(*) OVER (
          PARTITION BY coordinates.gap_id
        ) AS matches
 FROM coordinates
 CROSS JOIN cr_members member ON member.module_path=coordinates.source_placement_module
 AND member.blob_id=coordinates.source_blob
 AND (coordinates.inventory_source_path IS NULL OR member.rel_path=coordinates.inventory_source_path)
 AND (NOT coordinates.routed OR
      (coordinates.inventory_source_path IS NOT NULL AND coordinates.inventory_source_module IS NOT NULL))
 CROSS JOIN cr_identity identity ON identity.crate_key=coordinates.source_unit_key
)
SELECT coordinates.gap_id,gap_kind,subject,coordinates.module_path,equal_ordinal,
       json_extract(detail,'$.subject_level'),
       CASE WHEN inventory_secondary_namespace IS NULL
            THEN COALESCE(NULLIF(inventory_namespace,''),NULLIF(json_extract(detail,'$.namespace'),'')) END,
       json_extract(source,'$.namespace'),source_unit_key,COALESCE(NULLIF(source_placement_module,''),coordinates.module_path),
       source_blob,placed.module_path,placed.rel_path,
       declaration_id,invocation_occurrence,import_ordinal,
       COALESCE(json_extract(detail,'$.reason'),gap_kind),
       COALESCE(json_extract(detail,'$.boundary'),'workspace_local'),
       json_extract(source,'$.decided'),json_extract(source,'$.replay_covered'),
       json_extract(source,'$.name'),json_extract(source,'$.macro'),json_extract(source,'$.origin'),
       detail
FROM coordinates LEFT JOIN candidate_sources placed
 ON placed.gap_id=coordinates.gap_id AND placed.matches=1
ORDER BY coordinates.gap_id;
