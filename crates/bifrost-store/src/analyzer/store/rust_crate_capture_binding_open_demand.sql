SELECT DISTINCT o.crate_key,'module',o.module_path,NULL,NULL FROM cr_binding_owners o WHERE o.crate_key<>(SELECT crate_key FROM cr_identity)
UNION
SELECT DISTINCT o.crate_key,'name',o.module_path,n.namespace,n.name FROM cr_binding_nodes n JOIN cr_binding_owners o USING(owner) WHERE o.crate_key<>(SELECT crate_key FROM cr_identity) AND o.blob_id=0 AND o.binder_scope=0 AND n.namespace IN ('type','value');
