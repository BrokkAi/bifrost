SELECT DISTINCT d.crate_key,'module',d.module_path,NULL,NULL FROM cr_surface_frontier d WHERE d.crate_key<>(SELECT crate_key FROM cr_identity);
