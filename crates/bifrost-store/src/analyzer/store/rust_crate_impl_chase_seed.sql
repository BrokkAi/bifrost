SELECT DISTINCT binding.blob_id,binding.relation_key,binding.module_path,binding.side,
 CASE WHEN binding.target_crate_key=(SELECT crate_key FROM cr_identity) THEN exports.declaration_blob_id ELSE 0 END,
 CASE WHEN binding.target_crate_key=(SELECT crate_key FROM cr_identity) THEN exports.declaration_site ELSE 0 END,hex(binding.target_crate_key),
 binding.target_module_path,binding.target_name
FROM cr_impl_bindings binding
CROSS JOIN cr_exports exports INDEXED BY cr_exports_lookup ON exports.crate_key=binding.target_crate_key
 AND exports.module_path=binding.target_module_path
 AND exports.namespace='type' AND exports.name=binding.target_name;
