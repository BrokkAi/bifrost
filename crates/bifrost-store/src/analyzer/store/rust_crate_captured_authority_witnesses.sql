capture_witnesses AS (
 SELECT owner.owner,target.namespace,target.name,target.target_crate_key,
 target.target_module_path,target.target_name,target.declaration_blob_id,target.declaration_site,
 'declaration' AS origin,target.visibility,target.restricted_module_path,
 NULL AS provider_crate_key,NULL AS provider_module_path,NULL AS provider_rel_path,
 NULL AS provider_scope_identity,NULL AS glob_visibility,NULL AS glob_restricted_module_path
 FROM cr_binding_exact_targets target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE target.origin='declaration' AND (owner.blob_id=0 OR EXISTS(
 SELECT 1 FROM cr_authority_local_seeds seed WHERE seed.owner=owner.owner
 AND seed.namespace=target.namespace AND seed.name=target.name
 AND seed.declaration_blob_id=target.declaration_blob_id AND seed.declaration_site=target.declaration_site))
 UNION
 SELECT source.owner,edge.namespace,edge.name,edge.target_crate_key,edge.target_module_path,edge.target_name,
 target.declaration_blob_id,target.declaration_site,CASE source.is_glob WHEN 1 THEN 'glob' ELSE 'named_import' END,
 target.visibility,target.restricted_module_path,
 CASE WHEN source.is_glob=1 THEN edge.provider_crate_key END,
 CASE WHEN source.is_glob=1 THEN edge.provider_module_path END,
 CASE WHEN source.is_glob=1 THEN COALESCE(provider_source.rel_path,'') END,
 CASE WHEN source.is_glob=1 THEN COALESCE(provider_scope.identity_digest,X'') END,
 CASE WHEN source.is_glob=1 THEN source.visibility END,
 CASE WHEN source.is_glob=1 THEN source.restricted_module_path END
 FROM ({provenance}) edge
 CROSS JOIN cr_binding_imports source ON source.blob_id=edge.blob_id
 AND source.import_ordinal=edge.import_ordinal AND source.module_path=edge.module_path
 CROSS JOIN cr_binding_exact_targets target ON target.owner=source.owner
 AND target.namespace=edge.namespace AND target.name=edge.name
 AND target.target_crate_key=edge.target_crate_key AND target.target_module_path=edge.target_module_path
 AND target.target_name=edge.target_name
 LEFT JOIN cr_members provider_source ON edge.provider_blob_id<>0
 AND provider_source.blob_id=edge.provider_blob_id AND provider_source.module_path=edge.provider_module_path
 LEFT JOIN resolution_node_catalog provider_scope ON provider_scope.blob_id=edge.provider_blob_id
 AND provider_scope.source_scope=edge.provider_binder_scope
 UNION
 -- A named import's certain target is already decided per namespace. Its
 -- first hop can be a synthetic extern-prelude read (`use dep as alias;`)
 -- that has no provenance edge, so the witness cannot depend on one.
 SELECT owner.owner,target.namespace,target.name,target.target_crate_key,
 target.target_module_path,target.target_name,target.declaration_blob_id,target.declaration_site,
 'named_import',target.visibility,target.restricted_module_path,NULL,NULL,NULL,NULL,NULL,NULL
 FROM cr_binding_exact_targets target CROSS JOIN cr_binding_owners owner ON owner.owner=target.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 WHERE target.origin='reexport'
)
