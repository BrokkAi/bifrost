INSERT INTO cr_gaps(gap_kind,subject,detail,inventory_owner_module,inventory_source_gaps)
 WITH RECURSIVE {captured}, inventories(owner,inventory) AS (
 SELECT owner.owner,CASE WHEN json_extract(gap.detail,'$.reason')='UnsupportedMacroGeneratedModule' THEN gap.detail ELSE 'null' END
 FROM cr_binding_owners owner CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 CROSS JOIN cr_gaps gap ON gap.subject=owner.module_path
 AND gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
 AND (gap.gap_kind<>'unknown_activation' OR json_extract(gap.detail,'$.binder_scope') IS NULL
 OR (json_extract(gap.detail,'$.member_blob')=owner.blob_id
 AND json_extract(gap.detail,'$.binder_scope')=owner.binder_scope))
 UNION
 SELECT owner.owner,provided.inventory
 FROM cr_binding_owners owner CROSS JOIN captured_foreign provided ON provided.crate_key=owner.crate_key
 AND provided.lookup_path=owner.module_path
 ), opened(node,boundary,inventory) AS (
 SELECT node.node,'workspace_local',COALESCE(inventories.inventory,'null')
 FROM cr_binding_nodes node CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner
 LEFT JOIN inventories ON inventories.owner=owner.owner
 WHERE owner.open<>0 AND NOT EXISTS(SELECT 1 FROM cr_binding_complete done WHERE done.owner=node.owner AND done.namespace=node.namespace AND done.name=node.name)
 UNION SELECT node.node,input.boundary,input.inventory FROM cr_binding_nodes node CROSS JOIN cr_binding_open_names input
 ON input.owner=node.owner AND input.namespace=node.namespace AND input.name=node.name AND input.reason<>'CyclicExpansion'
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_complete done WHERE done.owner=node.owner AND done.namespace=node.namespace AND done.name=node.name)
 UNION SELECT edge.source,opened.boundary,opened.inventory FROM opened CROSS JOIN cr_binding_edges edge ON edge.target=opened.node
 -- The legacy Pending row deduplicates identical diagnostic JSON. Keep each
 -- causal invocation row through the same open-node propagation.
 ), inventory_origins(node,gap_id) AS (
 SELECT node.node,gap.rowid
 FROM cr_gaps gap CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key AND owner.module_path=gap.subject
 CROSS JOIN cr_binding_nodes node ON node.owner=owner.owner
 WHERE gap.gap_kind='open_export_inventory' AND gap.inventory_owner_module=gap.subject AND owner.open<>0
 AND json_extract(gap.detail,'$.reason')='UnsupportedMacroGeneratedModule'
 AND NOT EXISTS(SELECT 1 FROM cr_binding_complete done WHERE done.owner=node.owner AND done.namespace=node.namespace AND done.name=node.name)
 UNION SELECT edge.source,origin.gap_id
 FROM inventory_origins origin CROSS JOIN cr_binding_edges edge ON edge.target=origin.node
 ), inventory_groups AS MATERIALIZED (
 SELECT origin.node,gap.detail AS inventory,json_group_array(origin.gap_id ORDER BY origin.gap_id) AS gap_ids
 FROM inventory_origins origin CROSS JOIN cr_gaps gap ON gap.rowid=origin.gap_id
 GROUP BY origin.node,gap.detail
 ), external_paths(node,blob_id,import_ordinal,module_path) AS (
 SELECT node.node,source.blob_id,source.import_ordinal,source.module_path
 FROM cr_binding_open_sources opened CROSS JOIN cr_binding_imports source
 ON source.blob_id=opened.blob_id AND source.import_ordinal=opened.import_ordinal
 AND source.module_path=opened.module_path AND source.is_glob=0
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path
 CROSS JOIN cr_binding_nodes node ON node.owner=destination.owner
 AND node.namespace=opened.namespace AND node.name=source.bound_name
 UNION SELECT edge.source,path.blob_id,path.import_ordinal,path.module_path
 FROM external_paths path CROSS JOIN cr_binding_edges edge ON edge.target=path.node
 )
 SELECT DISTINCT 'open_export_inventory',owner.module_path || '::' || node.name,
 json_object('subject_level','binding','reason',CASE WHEN opened.node IS NOT NULL THEN 'OpenBoundary' ELSE 'CyclicExpansion' END,
 'boundary',opened.boundary,'namespace',node.namespace,'member_blob',owner.blob_id,'binder_scope',owner.binder_scope,
 'inventory',json(opened.inventory),
 -- Order both aggregates explicitly: external_paths is a recursive UNION, so
 -- scan order is not stable across builds, and the detail is persisted and
 -- digested. Equal path texts are equal elements, so the text order is total.
 'import_paths',json((SELECT json_group_array(json(route.path) ORDER BY route.path) FROM (
 SELECT (SELECT json_group_array(segment ORDER BY ordinal) FROM (
 SELECT segment.ordinal AS ordinal,segment.segment AS segment FROM cr_binding_segments segment
 WHERE segment.blob_id=path.blob_id AND segment.import_ordinal=path.import_ordinal
 UNION ALL SELECT 2147483647,source.imported_name WHERE source.imported_name<>'self')) AS path
 FROM external_paths path CROSS JOIN cr_binding_imports source
 ON source.blob_id=path.blob_id AND source.import_ordinal=path.import_ordinal
 AND source.module_path=path.module_path WHERE path.node=node.node) route))),
 CASE WHEN owner.blob_id=0 AND owner.binder_scope=0 THEN owner.module_path ELSE '' END,
 CASE WHEN owner.blob_id=0 AND owner.binder_scope=0 THEN inventory_groups.gap_ids END
 FROM cr_binding_nodes node CROSS JOIN cr_binding_publication_owners owner ON owner.owner=node.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 LEFT JOIN opened ON opened.node=node.node
 LEFT JOIN inventory_groups ON inventory_groups.node=node.node
 AND opened.boundary='workspace_local' AND opened.inventory=inventory_groups.inventory
 WHERE node.name<>'self' AND NOT EXISTS(SELECT 1 FROM cr_binding_masks mask WHERE mask.owner=node.owner)
 AND NOT EXISTS(SELECT 1 FROM cr_binding_complete done WHERE done.owner=node.owner AND done.namespace=node.namespace AND done.name=node.name);
