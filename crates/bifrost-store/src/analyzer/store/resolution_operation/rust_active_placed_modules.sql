-- Namespace-independent eligibility only. These reasons are NEVER globally
-- closed: Macro and unknown lookups must keep their placement boundary.
WITH candidates AS (
 SELECT mount.mount_ordinal,mount.persisted_relative_path,gap.blob_id,gap.reason,gap.site,
        bridge.declaration_id,property.cfg_condition
 FROM json_each(?2) AS reached
 CROSS JOIN temp.selected_resolution_mounts AS mount ON mount.mount_ordinal=reached.value->>0
 CROSS JOIN main.resolution_gap_reasons AS gap ON gap.blob_id=mount.blob_id AND gap.origin=?1
 CROSS JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=gap.blob_id AND bridge.source_site=gap.site
 CROSS JOIN main.source_rust_declaration_properties AS property
  ON property.blob_id=bridge.blob_id AND property.declaration_id=bridge.declaration_id
 WHERE mount.storage_language='rust' AND property.declaration_kind=5
  AND (reached.value->>1 IS NULL OR gap.reason=reached.value->>1)
), memberships AS MATERIALIZED (
 SELECT candidate.*,selected.summary_id,blob.blob_oid,blob.parse_variant,
        CASE WHEN context.summary_id IS NULL THEN -1
         ELSE cr_cfg(candidate.cfg_condition,json(context.cfg_atoms)) END AS activation
 FROM candidates AS candidate
 CROSS JOIN selected_workspace_file_versions AS file
  ON file.lang='rust' AND file.rel_path=candidate.persisted_relative_path
 CROSS JOIN main.blobs AS blob
  ON blob.lang=file.lang AND blob.blob_oid=file.blob_oid AND blob.parse_variant=file.parse_variant
   AND blob.generation=file.generation AND blob.id=candidate.blob_id
 CROSS JOIN main.resolution_unit_summary_members AS member
  INDEXED BY resolution_unit_summary_members_path
  ON member.rel_path=file.rel_path
 CROSS JOIN temp.selected_unit_member_blobs AS attachment
  ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
   AND attachment.blob_id=blob.id
 CROSS JOIN selected_rust_unit_summaries AS selected ON selected.summary_id=member.summary_id
 LEFT JOIN main.rust_resolution_unit_summary_contexts AS context ON context.summary_id=selected.summary_id
)
SELECT membership.mount_ordinal,membership.reason,membership.blob_id,membership.site
FROM memberships AS membership
GROUP BY membership.mount_ordinal,membership.reason,membership.blob_id,membership.site
-- A group must contain an Active view; all-Inactive keeps the old global proof.
HAVING MAX(membership.activation)=1
 AND MIN(CASE membership.activation WHEN 0 THEN 1 WHEN 1 THEN
-- Seek the walk row by the occurrence, rather than scanning rows for each summary.
EXISTS (
    SELECT 1 FROM main.rust_resolution_unit_summary_walk_occurrences AS parent
    CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS parent_row
     ON parent_row.summary_id=parent.summary_id AND parent_row.walk_ordinal=parent.walk_ordinal
    WHERE parent.summary_id=membership.summary_id AND parent.rel_path=membership.persisted_relative_path
     AND parent_row.placement<>'inline' AND parent_row.source_oid=membership.blob_oid
     AND parent_row.parse_variant=membership.parse_variant)
   AND NOT EXISTS (
    SELECT 1 FROM main.rust_resolution_unit_summary_walk_occurrences AS parent
    CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS parent_row
     ON parent_row.summary_id=parent.summary_id AND parent_row.walk_ordinal=parent.walk_ordinal
    WHERE parent.summary_id=membership.summary_id AND parent.rel_path=membership.persisted_relative_path
     AND parent_row.placement<>'inline' AND parent_row.source_oid=membership.blob_oid
     AND parent_row.parse_variant=membership.parse_variant
     AND NOT EXISTS (
      SELECT 1 FROM main.rust_resolution_unit_summary_walk_occurrences AS child
      CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS child_row
       ON child_row.summary_id=child.summary_id AND child_row.walk_ordinal=child.walk_ordinal
      JOIN temp.surface_dense AS surface
       ON surface.blob_id=membership.blob_id AND surface.id_space=2
        AND surface.dense_id=membership.declaration_id
        AND surface.surface_ordinal=child.source_site_surface_ordinal
      JOIN temp.selected_rust_container_placements AS current
       ON current.summary_id=child.summary_id AND current.container_path=child_row.module_path
      WHERE child.summary_id=parent.summary_id AND child.parent_placement_ordinal=parent.placement_ordinal
       AND child.source_site_kind='module_declaration' AND parent.activation=1 AND child.activation=1
       AND parent_row.attachment='complete' AND parent_row.depth_capped=0
       AND child_row.attachment='complete' AND child_row.depth_capped=0
       AND NOT EXISTS (SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS duplicate
        WHERE duplicate.summary_id=child.summary_id AND duplicate.subject=child_row.module_path
         AND duplicate.gap_kind='duplicate_placement')
       -- Selected container placements carry overlay module-route invalidation.
       AND EXISTS (
        SELECT 1 FROM selected_workspace_file_versions AS child_file
        JOIN main.blobs AS child_blob
         ON child_blob.lang=child_file.lang AND child_blob.blob_oid=child_file.blob_oid
          AND child_blob.parse_variant=child_file.parse_variant AND child_blob.generation=child_file.generation
        WHERE child_file.lang='rust' AND child_file.rel_path=child.rel_path
         AND child_blob.id=current.blob_id AND child_blob.blob_oid=child_row.source_oid
         AND child_blob.parse_variant=child_row.parse_variant)))
 ELSE 0 END)=1
ORDER BY membership.mount_ordinal,membership.reason
