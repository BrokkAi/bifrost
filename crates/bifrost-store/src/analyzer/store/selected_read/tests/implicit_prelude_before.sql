WITH RECURSIVE ancestry(route,ordinal,parent,rel_path,declaring_path,kind,activation,depth) AS (
  SELECT occurrence.placement_ordinal,occurrence.placement_ordinal,occurrence.parent_placement_ordinal,
         occurrence.rel_path,occurrence.declaring_path,occurrence.source_site_kind,occurrence.activation,0
  FROM main.rust_resolution_unit_summary_walk_occurrences occurrence
  JOIN main.rust_resolution_unit_summary_walk_rows row
    ON row.summary_id=occurrence.summary_id AND row.walk_ordinal=occurrence.walk_ordinal
  WHERE occurrence.summary_id=?1 AND row.module_path=?2 AND occurrence.rel_path=?3
    AND occurrence.activation<>0
  UNION ALL
  SELECT ancestry.route,parent.placement_ordinal,parent.parent_placement_ordinal,
         parent.rel_path,parent.declaring_path,parent.source_site_kind,parent.activation,ancestry.depth+1
  FROM ancestry JOIN main.rust_resolution_unit_summary_walk_occurrences parent
    ON parent.summary_id=?1 AND parent.placement_ordinal=ancestry.parent
  WHERE ancestry.depth<256
)
SELECT ancestry.route, ancestry.ordinal, ancestry.rel_path,
       CASE WHEN ancestry.kind='root' THEN 0
            WHEN ancestry.kind='include_invocation' THEN 0
            ELSE declaration.implicit_prelude END,
       CASE WHEN ancestry.activation<>1 OR (ancestry.depth=256 AND ancestry.parent IS NOT NULL) THEN -1
            WHEN ancestry.kind='module_declaration' AND declaration.declaration_id IS NULL THEN -1
            WHEN ancestry.kind='module_declaration' THEN COALESCE(cr_cfg(property.cfg_condition,json(context.cfg_atoms)),-1)
            ELSE 1 END,
       CASE WHEN mount.blob_id IS NULL THEN 2
            WHEN EXISTS(SELECT 1 FROM source_rust_inner_attributes attribute
                 WHERE attribute.blob_id=mount.blob_id AND attribute.name='no_implicit_prelude') THEN 1
            WHEN EXISTS(SELECT 1 FROM source_rust_inner_attributes attribute,json_each(attribute.arguments) argument
                 WHERE attribute.blob_id=mount.blob_id AND attribute.name='cfg_attr'
                   AND argument.value IN ('no_implicit_prelude','cfg_attr')) THEN 2
            ELSE 0 END, ancestry.kind='root'
FROM ancestry
LEFT JOIN temp.selected_resolution_mounts mount
 ON mount.storage_language='rust' AND mount.persisted_relative_path=ancestry.rel_path
LEFT JOIN temp.selected_resolution_mounts declaring
 ON declaring.storage_language='rust' AND declaring.persisted_relative_path=ancestry.declaring_path
LEFT JOIN main.rust_resolution_unit_summary_walk_occurrences occurrence
 ON occurrence.summary_id=?1 AND occurrence.placement_ordinal=ancestry.ordinal
LEFT JOIN main.rust_resolution_unit_summary_walk_rows child_row
 ON child_row.summary_id=occurrence.summary_id AND child_row.walk_ordinal=occurrence.walk_ordinal
LEFT JOIN main.rust_resolution_unit_summary_walk_occurrences parent
 ON parent.summary_id=occurrence.summary_id AND parent.placement_ordinal=occurrence.parent_placement_ordinal
LEFT JOIN main.rust_resolution_unit_summary_walk_rows parent_row
 ON parent_row.summary_id=parent.summary_id AND parent_row.walk_ordinal=parent.walk_ordinal
LEFT JOIN temp.selected_rust_container_placements placement
 ON placement.summary_id=occurrence.summary_id AND placement.blob_id=declaring.blob_id
 AND placement.container_path=parent_row.module_path
LEFT JOIN main.source_rust_module_inventory inventory
 ON inventory.blob_id=placement.blob_id AND inventory.parent_scope_ordinal=placement.scope_ordinal
 AND EXISTS (SELECT 1 FROM main.source_rust_module_declarations candidate
   WHERE candidate.blob_id=inventory.blob_id AND candidate.declaration_id=inventory.declaration_id
     AND child_row.module_path=parent_row.module_path||'::'||candidate.module_name)
LEFT JOIN main.source_rust_module_declarations declaration
 ON declaration.blob_id=inventory.blob_id AND declaration.declaration_id=inventory.declaration_id
LEFT JOIN main.source_rust_declaration_properties property
 ON property.blob_id=declaration.blob_id AND property.declaration_id=declaration.declaration_id
LEFT JOIN main.rust_resolution_unit_summary_contexts context
 ON context.summary_id=occurrence.summary_id
ORDER BY ancestry.route,ancestry.depth