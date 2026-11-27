INSERT OR IGNORE INTO cr_binding_unproven
 WITH RECURSIVE {captured}, {rankless_conflicts}, unproven(node) AS (
 SELECT node FROM rankless_conflicts
 UNION SELECT node.node FROM cr_binding_unproven_paths hop
 CROSS JOIN cr_binding_imports source ON source.blob_id=hop.blob_id
 AND source.import_ordinal=hop.import_ordinal AND source.module_path=hop.module_path
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path
 CROSS JOIN cr_binding_nodes node ON node.owner=destination.owner AND node.name=source.bound_name
 WHERE source.is_glob=0
 UNION
 SELECT edge.source FROM unproven CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target
 ON edge.target=unproven.node AND edge.negative=0 AND edge.propagates_ambiguity=1
 ) SELECT unproven.node FROM unproven CROSS JOIN cr_binding_nodes key ON key.node=unproven.node
 WHERE NOT EXISTS(SELECT 1 FROM cr_binding_targets own WHERE own.owner=key.owner
 AND own.namespace=key.namespace AND own.name=key.name AND own.origin='declaration');
