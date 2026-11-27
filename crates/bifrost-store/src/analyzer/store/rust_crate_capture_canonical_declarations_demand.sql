-- A self endpoint names a module, not a declaration. In particular BindingRoot
-- inventories public self aliases before a consumer has looked up their names.
SELECT DISTINCT t.target_crate_key,'name',t.target_module_path,t.namespace,t.target_name
FROM cr_binding_targets t
WHERE t.target_crate_key<>(SELECT crate_key FROM cr_identity) AND t.target_name<>'self';
