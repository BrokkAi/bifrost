WITH {captured}
INSERT INTO cr_foreign_binding_symbols
SELECT crate_key,module_path,namespace,name,origin,visibility,restricted_module_path,
 target_crate_key,target_module_path,target_name,declaration_kind,occurrences
FROM captured_foreign
WHERE true ON CONFLICT DO NOTHING;
