INSERT INTO cr_binding_uncertain
 SELECT * FROM (
WITH RECURSIVE {captured}, partial AS MATERIALIZED (
 SELECT consumer,provider,namespace,name FROM cr_binding_visibility_reads
 GROUP BY consumer,provider,namespace,name HAVING MIN(accessible)=0 AND MAX(accessible)=1
 AND MIN(origin)='glob_reexport' AND MAX(origin)='glob_reexport'
 ), affected(node,target_crate_key,target_module_path,target_name) AS (
 SELECT node.node,target.target_crate_key,target.target_module_path,target.target_name
 FROM partial CROSS JOIN cr_binding_nodes provider ON provider.owner=partial.provider
 AND provider.namespace=partial.namespace AND provider.name=partial.name
 CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target
 ON edge.target=provider.node AND edge.negative=0 AND edge.propagates_ambiguity=1
 CROSS JOIN cr_binding_nodes node ON node.node=edge.source AND node.owner=partial.consumer
 CROSS JOIN cr_binding_targets target ON target.owner=partial.provider
 AND target.namespace=partial.namespace AND target.name=partial.name
 UNION
 SELECT node.node,provided.target_crate_key,provided.target_module_path,provided.target_name
 FROM captured_foreign provided CROSS JOIN cr_binding_owners owner ON owner.crate_key=provided.crate_key
 CROSS JOIN cr_binding_nodes node ON node.owner=owner.owner AND node.namespace=provided.lookup_namespace
 AND provided.lookup_path=owner.module_path||'::'||node.name
 UNION
 SELECT edge.source,affected.target_crate_key,affected.target_module_path,affected.target_name
 FROM affected CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target ON edge.target=affected.node
 WHERE edge.negative=1 OR edge.propagates_ambiguity=1
 ) SELECT * FROM affected
) WHERE true ON CONFLICT DO NOTHING;
