SELECT DISTINCT p.crate_key,'name',p.module_path,p.owner_namespace,p.name FROM cr_surface_pending p WHERE p.crate_key<>(SELECT crate_key FROM cr_identity);
