SELECT DISTINCT s.crate_key,'module',s.module_path,NULL,NULL FROM cr_surface_lookup s WHERE s.crate_key<>(SELECT crate_key FROM cr_identity) AND s.origin='glob_reexport';
