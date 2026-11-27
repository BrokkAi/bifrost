rankless_conflicts AS (
 SELECT DISTINCT node.node FROM cr_binding_targets target
 CROSS JOIN cr_binding_nodes node ON node.owner=target.owner
 AND node.namespace=target.namespace AND node.name=target.name
 CROSS JOIN cr_identity identity
 CROSS JOIN captured_foreign counted ON counted.crate_key=target.target_crate_key
 AND counted.lookup_path=target.target_module_path AND counted.lookup_namespace=target.namespace
 AND counted.lookup_name=target.target_name AND counted.lookup_kind='rankless'
 WHERE target.target_crate_key<>identity.crate_key AND target.target_name<>'self'
 AND counted.declaration_count<>1
 UNION
 -- Record own duplicates before publication chooses a representative for the
 -- legacy export table. Consumers must retain this conflict even when the
 -- rankless endpoint is identical along two import routes.
 SELECT node.node FROM cr_binding_nodes node
 CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 JOIN cr_exports declaration INDEXED BY cr_exports_lookup ON declaration.crate_key=owner.crate_key
 AND declaration.module_path=owner.module_path AND declaration.namespace=node.namespace
 AND declaration.name=node.name AND declaration.origin='declaration'
 WHERE owner.blob_id=0 AND owner.binder_scope=0
 GROUP BY node.node HAVING COUNT(*)>1
)
