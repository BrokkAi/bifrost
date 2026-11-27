choices AS MATERIALIZED (
 SELECT owner,namespace,name,target_crate_key,target_module_path,target_name FROM cr_binding_exact_targets
 UNION SELECT owner,namespace,name,target_crate_key,target_module_path,target_name FROM cr_binding_prelude_reads
 UNION SELECT target.owner,target.namespace,target.name,target.target_crate_key,target.target_module_path,target.target_name
 FROM cr_binding_targets target JOIN cr_binding_nodes node ON node.owner=target.owner
 AND node.namespace=target.namespace AND node.name=target.name
 JOIN rankless_conflicts conflict ON conflict.node=node.node
 ), affected(node) AS (
 SELECT node FROM rankless_conflicts
 UNION SELECT node.node FROM choices target CROSS JOIN cr_binding_nodes node
 ON node.owner=target.owner AND node.namespace=target.namespace AND node.name=target.name
 GROUP BY node.node HAVING COUNT(*)>1
 UNION SELECT node.node FROM cr_binding_unproven_paths hop
 CROSS JOIN cr_binding_imports source ON source.blob_id=hop.blob_id
 AND source.import_ordinal=hop.import_ordinal AND source.module_path=hop.module_path
 CROSS JOIN cr_binding_destinations destination ON destination.blob_id=source.blob_id
 AND destination.import_ordinal=source.import_ordinal AND destination.module_path=source.module_path
 CROSS JOIN cr_binding_nodes node ON node.owner=destination.owner AND node.name=source.bound_name
 WHERE source.is_glob=0
 UNION SELECT node.node FROM cr_binding_nodes node
 CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner
 CROSS JOIN captured_foreign gap ON gap.crate_key=owner.crate_key
 AND gap.lookup_kind='subject' AND gap.lookup_path=owner.module_path||'::'||node.name
 AND gap.lookup_namespace=node.namespace
 UNION SELECT edge.source FROM affected CROSS JOIN cr_binding_edges edge INDEXED BY cr_binding_edges_target
 ON edge.target=affected.node AND edge.negative=0 AND edge.propagates_ambiguity=1
 ),
rendered_nodes AS (
 SELECT node.node,owner.owner
 FROM affected CROSS JOIN cr_binding_nodes node ON node.node=affected.node
 CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE node.name<>'self' AND NOT EXISTS(SELECT 1 FROM cr_binding_masks mask WHERE mask.owner=node.owner)
 AND (NOT EXISTS(SELECT 1 FROM cr_binding_uncertain uncertain WHERE uncertain.node=node.node)
 OR (SELECT COUNT(*) FROM choices target WHERE target.owner=node.owner AND target.namespace=node.namespace AND target.name=node.name)>1)
), capture_witnesses AS (
 SELECT DISTINCT witness.* FROM rendered_nodes rendered
 CROSS JOIN cr_binding_nodes node ON node.node=rendered.node
 CROSS JOIN choices target ON target.owner=rendered.owner AND target.namespace=node.namespace AND target.name=node.name
 CROSS JOIN cr_binding_targets witness ON witness.owner=target.owner AND witness.namespace=target.namespace AND witness.name=target.name
 AND witness.target_crate_key=target.target_crate_key AND witness.target_module_path=target.target_module_path
 AND witness.target_name=target.target_name
)
