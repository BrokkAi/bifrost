INSERT INTO cr_imports
SELECT DISTINCT source.module_path,target.namespace,source.bound_name,source.blob_id,
 source.import_ordinal,original.binder_scope,target.target_crate_key,target.target_module_path,target.target_name
FROM cr_binding_imports source
CROSS JOIN cr_source_imports original ON original.blob_id=source.blob_id
 AND original.import_ordinal=source.import_ordinal AND original.module_path=source.module_path
CROSS JOIN cr_binding_exact_targets target
 ON target.owner=source.owner AND target.name=source.bound_name
-- Retain every endpoint proved by this leaf so readers can apply precedence.
-- An open lookup can still prove an endpoint. Gaps record its incompleteness.
-- A leaf can reach an existing declaration through one or more aliases.
-- The source facts normalize a grouped self leaf to a module's type binding,
-- and an extern crate declaration binds only the type namespace (its
-- #[macro_use] macros are published separately) through its prelude read, so a
-- same-named local item in any namespace never hijacks either import.
WHERE source.is_glob=0 AND source.bound_name IS NOT NULL
 AND (source.is_extern_crate=0 OR target.namespace='type')
 AND (source.imported_name<>'self' OR target.namespace='type')
 AND (
  (source.is_extern_crate=0 AND EXISTS(SELECT 1 FROM cr_binding_lookups lookup
   CROSS JOIN cr_binding_exact_targets provided ON provided.owner=lookup.owner
    AND provided.namespace=lookup.namespace AND provided.name=lookup.name
    AND (provided.target_crate_key,provided.target_module_path,provided.target_name)
     =(target.target_crate_key,target.target_module_path,target.target_name)
   CROSS JOIN cr_binding_target_access visible ON visible.consumer=source.owner
    AND visible.owner=provided.owner AND visible.namespace=provided.namespace
    AND visible.name=provided.name AND visible.accessible=1
    AND (visible.target_crate_key,visible.target_module_path,visible.target_name)
     =(provided.target_crate_key,provided.target_module_path,provided.target_name)
   WHERE lookup.blob_id=source.blob_id AND lookup.import_ordinal=source.import_ordinal
    AND lookup.module_path=source.module_path AND lookup.position=source.segments
    AND lookup.namespace=target.namespace AND lookup.name=source.imported_name))
  -- A bare indexed dependency root or extern crate is admitted by the prelude
  -- read, which has no declaration row in the lookup owner's binding table.
  OR EXISTS(SELECT 1 FROM cr_binding_prelude_reads provided
   WHERE provided.blob_id=source.blob_id AND provided.import_ordinal=source.import_ordinal
    AND provided.module_path=source.module_path AND provided.position=source.segments
    AND provided.namespace=target.namespace AND provided.name=source.imported_name
    AND (provided.target_crate_key,provided.target_module_path,provided.target_name)
     =(target.target_crate_key,target.target_module_path,target.target_name))
 );
