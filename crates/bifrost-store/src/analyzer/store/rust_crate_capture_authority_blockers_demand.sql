SELECT DISTINCT o.crate_key,'module',o.module_path,NULL,NULL FROM cr_binding_owners o WHERE o.crate_key<>(SELECT crate_key FROM cr_identity) AND o.blob_id=0 AND o.binder_scope=0;
