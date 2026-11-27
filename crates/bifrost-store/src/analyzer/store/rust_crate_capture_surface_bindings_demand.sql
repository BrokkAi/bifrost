SELECT DISTINCT s.crate_key,'module',s.module_path,NULL,NULL FROM cr_surface_frontier s WHERE s.crate_key<>(SELECT crate_key FROM cr_identity);
