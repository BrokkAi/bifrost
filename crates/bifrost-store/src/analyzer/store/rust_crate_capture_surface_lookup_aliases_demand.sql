SELECT DISTINCT d.crate_key,'name',d.module_path,'type',d.name FROM cr_surface_pending d WHERE d.crate_key<>(SELECT crate_key FROM cr_identity) AND d.owner_namespace='type';
