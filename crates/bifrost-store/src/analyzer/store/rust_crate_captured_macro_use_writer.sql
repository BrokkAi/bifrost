WITH {captured}
INSERT OR IGNORE INTO cr_imports
 SELECT source.module_path,'macro',exports.name,source.blob_id,source.import_ordinal,source.binder_scope,
 exports.target_crate_key,exports.target_module_path,exports.target_name
 FROM cr_source_imports source CROSS JOIN cr_extern_inventory dependency
 ON dependency.extern_name=source.imported_name
 CROSS JOIN cr_foreign foreign_crate ON foreign_crate.crate_key=dependency.dependency_crate_key
 AND foreign_crate.topology_id=dependency.topology_id
 CROSS JOIN captured_foreign exports ON exports.crate_key=foreign_crate.crate_key
 WHERE source.is_macro_use=1;
