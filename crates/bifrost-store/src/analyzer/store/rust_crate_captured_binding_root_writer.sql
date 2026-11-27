WITH {captured}
INSERT INTO cr_binding_targets
 SELECT * FROM (
SELECT owner.owner,'type',route.bound_name,route.target_crate_key,route.target_module_path,'self',
 NULL,NULL,'reexport',route.visibility,route.restricted_module_path
 FROM cr_binding_owners owner CROSS JOIN captured_foreign route ON route.crate_key=owner.crate_key
 AND route.module_path=owner.module_path AND route.target_name='self' AND route.visibility='public'
 WHERE owner.blob_id=0 AND owner.binder_scope=0
) WHERE true ON CONFLICT DO NOTHING;
