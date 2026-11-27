SELECT DISTINCT w.target_crate_key,'name',w.target_module_path,w.namespace,w.target_name FROM capture_witnesses w WHERE w.target_crate_key<>(SELECT crate_key FROM cr_identity) AND w.name<>'self';
