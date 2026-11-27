WITH {captured}
INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT owner.owner,item.namespace,item.name,owner.crate_key,item.module_path,item.name,
 NULL,NULL,'declaration',item.visibility,item.restricted_module_path
 FROM cr_binding_owners owner CROSS JOIN captured_foreign item ON item.crate_key=owner.crate_key
 AND item.module_path=owner.module_path AND item.visibility='public'
 WHERE owner.blob_id=0 AND owner.binder_scope=0 AND (
 EXISTS(SELECT 1 FROM cr_binding_names demand WHERE demand.owner=owner.owner
 AND demand.namespace=item.namespace AND demand.name=item.name)
 OR EXISTS(SELECT 1 FROM cr_binding_globs glob WHERE glob.target_owner=owner.owner))
) WHERE true ON CONFLICT DO NOTHING;
