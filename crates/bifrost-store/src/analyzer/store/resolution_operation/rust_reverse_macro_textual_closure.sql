,-- Path-based scope ends at the nearest module or file root (kinds 1 and 0).
path_scope AS (
  SELECT chain.summary_id, chain.member_ordinal, chain.occurrence_id,
         chain.context_occurrence_id
  FROM context_chain AS chain
  WHERE chain.step=0
    AND chain.depth<=(
      SELECT min(inner.depth)
      FROM context_chain AS inner
      WHERE inner.summary_id=chain.summary_id
        AND inner.member_ordinal=chain.member_ordinal
        AND inner.occurrence_id=chain.occurrence_id
        AND inner.step=0
        AND inner.context_kind IN (0,1))
),
imports AS (
  SELECT scope.summary_id, scope.member_ordinal, scope.occurrence_id,
         target.blob_id, target.is_glob, target.is_extern_crate, target.is_macro_use,
         target.cfg_condition, target.module_path,
         target.declaration_occurrence_id
  FROM path_scope AS scope
  CROSS JOIN source_rust_import_targets AS target
    ON target.blob_id=?1 AND target.bound_name=?3
  CROSS JOIN source_rust_item_import_contexts AS import_context
    ON import_context.blob_id=target.blob_id
   AND import_context.declaration_occurrence_id=target.declaration_occurrence_id
   AND import_context.context_occurrence_id=scope.context_occurrence_id
),
chain_analysis AS (
  SELECT host.summary_id, host.member_ordinal, host.placement_ordinal AS occurrence_id,
         host.walk_placement IN ('root','mod_declaration','path_attribute')
           AND host.walk_activation=1 AND host.depth_capped=0
           AND host.attachment='complete' AS host_flags_legal,
         EXISTS (
           SELECT 1 FROM main.rust_resolution_unit_summary_walk_receipts AS receipt
           WHERE receipt.summary_id=host.summary_id AND receipt.sealed=1) AS receipt_sealed,
         NOT EXISTS (
           SELECT 1 FROM main.rust_resolution_unit_summary_walk_state AS state
           WHERE state.summary_id=host.summary_id AND state.depth_capped<>0) AS walk_unbounded,
         EXISTS (
           SELECT 1
           FROM mount_steps AS step
           CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences AS occurrence
             ON occurrence.summary_id=step.summary_id
            AND occurrence.placement_ordinal=step.occurrence_id
           CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS row
             ON row.summary_id=occurrence.summary_id
            AND row.walk_ordinal=occurrence.walk_ordinal
           WHERE step.summary_id=host.summary_id
             AND step.member_ordinal=host.member_ordinal
             AND step.chain_occurrence=host.placement_ordinal
             AND row.placement='root') AS reaches_root,
         NOT EXISTS (
           SELECT 1
           FROM mount_steps AS step
           CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences AS occurrence
             ON occurrence.summary_id=step.summary_id
            AND occurrence.placement_ordinal=step.occurrence_id
           CROSS JOIN main.rust_resolution_unit_summary_walk_rows AS row
             ON row.summary_id=occurrence.summary_id
            AND row.walk_ordinal=occurrence.walk_ordinal
           WHERE step.summary_id=host.summary_id
             AND step.member_ordinal=host.member_ordinal
             AND step.chain_occurrence=host.placement_ordinal
             AND (row.placement NOT IN ('root','mod_declaration','path_attribute')
               OR row.activation<>1 OR row.depth_capped<>0
               OR row.attachment<>'complete'
               OR occurrence.path_role<>'declared')) AS steps_legal,
         NOT EXISTS (
           SELECT 1
           FROM mount_steps AS step
           WHERE step.summary_id=host.summary_id
             AND step.member_ordinal=host.member_ordinal
             AND step.chain_occurrence=host.placement_ordinal
             AND step.step>0
             AND EXISTS (
               SELECT 1 FROM (
                 SELECT persisted_relative_path
                 FROM temp.selected_resolution_overlay_masks
                 WHERE storage_language='rust'
                 UNION
                 SELECT persisted_relative_path
                 FROM temp.selected_resolution_content_mounts
                 WHERE storage_language='rust'
               ) AS overlay
               WHERE overlay.persisted_relative_path=step.file_path)) AS no_ancestor_overlay,
         NOT EXISTS (
           SELECT 1 FROM context_chain AS chain
           WHERE chain.summary_id=host.summary_id
             AND chain.member_ordinal=host.member_ordinal
             AND chain.occurrence_id=host.placement_ordinal
             AND (chain.provenance<>0 OR chain.expanding_attribute_starts IS NULL))
         AND NOT EXISTS (
           SELECT 1 FROM mount_steps AS step
           WHERE step.summary_id=host.summary_id
             AND step.member_ordinal=host.member_ordinal
             AND step.chain_occurrence=host.placement_ordinal
             AND NOT EXISTS (
               SELECT 1 FROM context_chain AS chain
               WHERE chain.summary_id=step.summary_id
                 AND chain.member_ordinal=step.member_ordinal
                 AND chain.occurrence_id=step.chain_occurrence
                 AND chain.step=step.step
                 AND chain.blob_id=step.blob_id
                 AND chain.parent_occurrence_id IS NULL
                 AND chain.context_kind=0)) AS contexts_known,
         NOT EXISTS (
           SELECT 1 FROM context_chain AS chain
           LEFT JOIN source_rust_item_syntax AS syntax
             ON syntax.blob_id=chain.blob_id
            AND syntax.occurrence_id=chain.context_occurrence_id
           WHERE chain.summary_id=host.summary_id
             AND chain.member_ordinal=host.member_ordinal
             AND chain.occurrence_id=host.placement_ordinal
             AND syntax.has_error IS NOT 0) AS parses,
         NOT EXISTS (
           SELECT 1 FROM context_chain AS chain
           CROSS JOIN hazards AS hazard
             ON hazard.blob_id=chain.blob_id AND hazard.context=chain.context_occurrence_id
           WHERE chain.summary_id=host.summary_id
             AND chain.member_ordinal=host.member_ordinal
             AND chain.occurrence_id=host.placement_ordinal
             AND hazard.start_byte<chain.anchor_byte AND hazard.is_attribute=1 AND ?8=0
         ) AS no_expanding_attribute,
         NOT EXISTS (
           SELECT 1 FROM context_chain AS chain
           CROSS JOIN hazards AS hazard
             ON hazard.blob_id=chain.blob_id AND hazard.context=chain.context_occurrence_id
           WHERE chain.summary_id=host.summary_id
             AND chain.member_ordinal=host.member_ordinal
             AND chain.occurrence_id=host.placement_ordinal
             AND hazard.start_byte<chain.anchor_byte AND hazard.is_attribute=0
             AND (hazard.start_byte=-1 OR ?8=0)
         ) AS no_earlier_invocation,
         NOT EXISTS (
           SELECT 1 FROM context_chain AS chain
           CROSS JOIN source_rust_macro_definitions AS definition
             INDEXED BY source_rust_macro_definitions_fk_context_occurrence_id
             ON definition.context_occurrence_id=chain.context_occurrence_id
            AND definition.blob_id=chain.blob_id
           CROSS JOIN source_declarations AS declaration
             ON declaration.blob_id=definition.blob_id
            AND declaration.declaration_id=definition.declaration_id
           WHERE chain.summary_id=host.summary_id
             AND chain.member_ordinal=host.member_ordinal
             AND chain.occurrence_id=host.placement_ordinal
             AND declaration.start_byte<chain.anchor_byte
             AND (
               -- An unnamed definition can be any name.
               NOT EXISTS (
                 SELECT 1 FROM source_rust_item_macros AS named
                 WHERE named.blob_id=definition.blob_id
                   AND named.declaration_id=definition.declaration_id)
               -- A named definition is a hazard when its name is one this
               -- proof must resolve; a differently named one is harmless.
               OR EXISTS (
                 SELECT 1 FROM source_rust_item_macros AS named
                 WHERE named.blob_id=definition.blob_id
                   AND named.declaration_id=definition.declaration_id
                   AND named.macro_name IN (SELECT value FROM json_each(?7))))) AS no_earlier_definition,
         NOT EXISTS (
           SELECT 1
           FROM mount_steps AS step
           CROSS JOIN source_rust_macro_definitions AS definition
             ON definition.blob_id=step.blob_id
            AND definition.context_occurrence_id IS NULL
           WHERE step.summary_id=host.summary_id
             AND step.member_ordinal=host.member_ordinal
             AND step.chain_occurrence=host.placement_ordinal) AS no_unplaced_definition,
         NOT EXISTS (
           SELECT 1 FROM mount_steps AS step
           WHERE step.summary_id=host.summary_id
             AND step.member_ordinal=host.member_ordinal
             AND step.chain_occurrence=host.placement_ordinal
             AND NOT EXISTS (
               SELECT 1 FROM source_rust_item_manifests AS manifest
               WHERE manifest.blob_id=step.blob_id
                 AND manifest.macro_facts_version=?5
                 AND manifest.macro_contexts_version=?6)) AS facts_current,
         ((SELECT count(*) FROM (
           SELECT DISTINCT import.blob_id, import.declaration_occurrence_id
           FROM imports AS import
           WHERE import.summary_id=host.summary_id
             AND import.member_ordinal=host.member_ordinal
             AND import.occurrence_id=host.placement_ordinal))=1
          AND EXISTS (
            SELECT 1 FROM imports AS import
            WHERE import.summary_id=host.summary_id
              AND import.member_ordinal=host.member_ordinal
              AND import.occurrence_id=host.placement_ordinal
              AND import.is_glob=0 AND import.is_extern_crate=0
              AND import.is_macro_use=0 AND import.cfg_condition='always'
              AND import.module_path<>'')) AS named_import_closed,
         -- The #6140 binding must itself be authored source; its own
         -- declaration occurrence provenance is checked by the caller
         -- through the shared import-declaration helper.
         (SELECT import.declaration_occurrence_id
          FROM imports AS import
          WHERE import.summary_id=host.summary_id
            AND import.member_ordinal=host.member_ordinal
            AND import.occurrence_id=host.placement_ordinal
            AND import.is_glob=0 AND import.is_extern_crate=0
            AND import.is_macro_use=0 AND import.cfg_condition='always'
            AND import.module_path<>''
          LIMIT 1) AS named_import_declaration
  FROM host_occurrences AS host
),
host_verdict AS (
  SELECT summary_id, member_ordinal,
         min(host_flags_legal) AS all_host_flags_legal,
         min(receipt_sealed) AS all_receipt_sealed,
         min(walk_unbounded) AS all_walk_unbounded,
         min(reaches_root) AS all_reaches_root,
         min(steps_legal) AS all_steps_legal,
         min(no_ancestor_overlay) AS all_no_ancestor_overlay,
         min(contexts_known) AS all_contexts_known,
         min(parses) AS all_parses,
         min(no_expanding_attribute) AS all_no_expanding_attribute,
         min(no_earlier_invocation) AS all_no_earlier_invocation,
         min(no_earlier_definition) AS all_no_earlier_definition,
         min(no_unplaced_definition) AS all_no_unplaced_definition,
         min(facts_current) AS all_facts_current,
         min(named_import_closed) AS all_named_import_closed,
         max(named_import_declaration) AS all_named_import_declaration
  FROM chain_analysis
  GROUP BY summary_id, member_ordinal
)
SELECT placements.summary_id, placements.member_ordinal,
       (placements.placement IS NOT NULL AND placements.source_kind='declared'
        AND placements.placement IN ('root','mod_declaration','path_attribute')) AS placement_legal,
       COALESCE(host_verdict.all_host_flags_legal,0),
       COALESCE(host_verdict.all_receipt_sealed,0),
       COALESCE(host_verdict.all_walk_unbounded,0),
       COALESCE(host_verdict.all_reaches_root,0),
       COALESCE(host_verdict.all_steps_legal,0),
       COALESCE(host_verdict.all_no_ancestor_overlay,0),
       COALESCE(host_verdict.all_contexts_known,0),
       COALESCE(host_verdict.all_parses,0),
       COALESCE(host_verdict.all_no_expanding_attribute,0),
       COALESCE(host_verdict.all_no_earlier_invocation,0),
       COALESCE(host_verdict.all_no_earlier_definition,0),
       COALESCE(host_verdict.all_no_unplaced_definition,0),
       COALESCE(host_verdict.all_facts_current,0),
       (placements.placement IS NOT NULL AND placements.source_kind='declared'
        AND placements.placement IN ('root','mod_declaration','path_attribute')
        AND COALESCE(host_verdict.all_host_flags_legal,0)=1
        AND COALESCE(host_verdict.all_receipt_sealed,0)=1
        AND COALESCE(host_verdict.all_walk_unbounded,0)=1
        AND COALESCE(host_verdict.all_reaches_root,0)=1
        AND COALESCE(host_verdict.all_steps_legal,0)=1
        AND COALESCE(host_verdict.all_no_ancestor_overlay,0)=1
        AND COALESCE(host_verdict.all_contexts_known,0)=1
        AND COALESCE(host_verdict.all_parses,0)=1
        AND COALESCE(host_verdict.all_no_expanding_attribute,0)=1
        AND COALESCE(host_verdict.all_no_earlier_invocation,0)=1
        AND COALESCE(host_verdict.all_no_earlier_definition,0)=1
        AND COALESCE(host_verdict.all_no_unplaced_definition,0)=1
        AND COALESCE(host_verdict.all_facts_current,0)=1) AS textual_closed,
       (placements.placement IS NOT NULL AND placements.source_kind='declared'
        AND placements.placement IN ('root','mod_declaration','path_attribute')
        AND COALESCE(host_verdict.all_host_flags_legal,0)=1
        AND COALESCE(host_verdict.all_receipt_sealed,0)=1
        AND COALESCE(host_verdict.all_walk_unbounded,0)=1
        AND COALESCE(host_verdict.all_reaches_root,0)=1
        AND COALESCE(host_verdict.all_steps_legal,0)=1
        AND COALESCE(host_verdict.all_no_ancestor_overlay,0)=1
        AND COALESCE(host_verdict.all_contexts_known,0)=1
        AND COALESCE(host_verdict.all_parses,0)=1
        AND COALESCE(host_verdict.all_no_expanding_attribute,0)=1
        AND COALESCE(host_verdict.all_no_earlier_invocation,0)=1
        AND COALESCE(host_verdict.all_no_earlier_definition,0)=1
        AND COALESCE(host_verdict.all_no_unplaced_definition,0)=1
        AND COALESCE(host_verdict.all_facts_current,0)=1
        AND COALESCE(host_verdict.all_named_import_closed,0)=1) AS named_import_closed,
       host_verdict.all_named_import_declaration AS named_import_declaration
FROM placements
LEFT JOIN host_verdict
  ON host_verdict.summary_id=placements.summary_id
 AND host_verdict.member_ordinal=placements.member_ordinal
WHERE ?8 IN (0,1)
