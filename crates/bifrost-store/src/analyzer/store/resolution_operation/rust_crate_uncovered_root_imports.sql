, uncovered_root_imports AS (
 -- A missing placement product only opens a continuation that this walk
 -- could otherwise follow. Ordinary lexical and external imports retain
 -- their own evidence.
 SELECT 1
 FROM targets
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=targets.summary_id AND gap.gap_kind='unresolved_import'
 AND gap.subject=targets.module_path || '::' || targets.name
 CROSS JOIN temp.rust_unit_summary_placements AS source
  ON source.summary_id=targets.summary_id AND source.module_path=targets.module_path
 CROSS JOIN main.resolution_unit_summary_placements AS placed
  ON placed.summary_id=source.summary_id AND placed.member_ordinal=source.member_ordinal
 AND placed.container_path=CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
 CROSS JOIN temp.selected_unit_member_blobs AS attachment
  ON attachment.summary_id=source.summary_id AND attachment.member_ordinal=source.member_ordinal
 CROSS JOIN main.source_rust_module_scopes AS scope
  ON scope.blob_id=attachment.blob_id
 AND scope.ordinal=(SELECT dense.dense_id FROM temp.surface_dense AS dense
                    WHERE dense.blob_id=attachment.blob_id AND dense.id_space=7
                      AND dense.surface_ordinal=placed.scope_surface_ordinal)
 CROSS JOIN main.source_rust_import_targets AS imported
  ON imported.blob_id=scope.blob_id AND imported.native_scope=scope.resolution_scope
 AND imported.bound_name=targets.name AND imported.is_glob=0
 CROSS JOIN main.resolution_rust_reference_contexts AS reference
  ON reference.blob_id=attachment.blob_id AND reference.source_occurrence=imported.target_occurrence_id
 CROSS JOIN main.resolution_semantic_sites AS site
  ON site.blob_id=reference.blob_id AND site.source_site=reference.source_site
 AND site.semantic_key=reference.semantic_key
 CROSS JOIN main.resolution_root_route_segments AS terminal
  INDEXED BY resolution_root_route_segments_reference
  ON terminal.blob_id=site.blob_id AND terminal.reference_source_site=site.source_site
 AND terminal.reference_source_site IS NOT NULL
 WHERE (targets.followed=1 OR (targets.summary_id=?5
   AND (?6=targets.module_path OR substr(?6,1,length(targets.module_path)+2)=targets.module_path || '::')))
 AND NOT EXISTS(
  SELECT 1 FROM temp.selected_rust_root_route_coverage AS coverage
  CROSS JOIN temp.selected_rust_unit_summaries AS owner ON owner.summary_id=source.summary_id
  CROSS JOIN main.rust_placement_root_route_selections AS selection
  ON selection.workspace_id=coverage.workspace_id AND selection.lang='rust'
 AND selection.generation=coverage.generation AND selection.unit_key=owner.unit_key
 AND selection.rel_path=attachment.rel_path AND selection.summary_id=source.summary_id AND selection.blob_id=attachment.blob_id
 AND selection.valid_from<=coverage.revision
 AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
  CROSS JOIN main.rust_placement_root_route_seals AS seal
   ON seal.summary_id=source.summary_id AND seal.rel_path=attachment.rel_path
  AND seal.blob_id=attachment.blob_id AND seal.authority_digest=selection.product_digest
  AND seal.derivation_identity=coverage.derivation_identity)
 LIMIT 1
)
