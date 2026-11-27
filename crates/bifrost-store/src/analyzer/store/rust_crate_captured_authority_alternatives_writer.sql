WITH {captured},
{witnesses},
macro_items AS (
 SELECT identity.crate_key,item.module_path,item.namespace,item.name,item.blob_id,item.declaration_id,generated.exact_fqn
 FROM cr_macro_items item CROSS JOIN cr_identity identity
 LEFT JOIN source_declaration_units mapping ON mapping.blob_id=item.blob_id AND mapping.declaration_id=item.declaration_id
 LEFT JOIN code_units generated ON generated.blob_id=mapping.blob_id AND generated.unit_key=mapping.unit_key
 UNION ALL
 SELECT captured.crate_key,captured.module_path,captured.namespace,captured.name,captured.blob_id,captured.declaration_id,captured.exact_fqn
 FROM captured_foreign captured WHERE captured.lookup_kind='name'
)

 SELECT DISTINCT owner.module_path,owner.rel_path,owner.scope_identity,
 witness.namespace,witness.name,witness.target_crate_key,witness.target_module_path,witness.target_name,
 container.container_path,witness.origin,
 CASE WHEN witness.declaration_blob_id<>0 THEN witness.declaration_blob_id ELSE item.blob_id END,
 CASE WHEN witness.declaration_blob_id<>0 THEN witness.declaration_site END,
 item.declaration_id,witness.visibility,witness.restricted_module_path,
 witness.provider_crate_key,witness.provider_module_path,witness.provider_rel_path,witness.provider_scope_identity,
 witness.glob_visibility,witness.glob_restricted_module_path,
 COALESCE(source_path.rel_path,''),
 CASE WHEN witness.target_crate_key=(SELECT crate_key FROM cr_identity) THEN COALESCE(declaration_identity.identity_digest,shared_identity.identity_digest) ELSE NULL END,item.exact_fqn,
 CASE WHEN witness.target_crate_key<>(SELECT crate_key FROM cr_identity) THEN
   CASE WHEN item.name IS NOT NULL THEN 'generated' WHEN EXISTS(
     SELECT 1 FROM cr_foreign_binding_symbols symbol WHERE symbol.target_crate_key=witness.target_crate_key
     AND symbol.target_module_path=witness.target_module_path AND symbol.namespace=witness.namespace
     AND symbol.target_name=witness.target_name) OR EXISTS(SELECT 1 FROM cr_exports declaration WHERE declaration.crate_key=witness.target_crate_key AND declaration.module_path=witness.target_module_path AND declaration.namespace=witness.namespace AND declaration.name=witness.target_name AND declaration.origin='declaration') THEN 'declaration' ELSE 'module' END
 ELSE CASE WHEN witness.declaration_blob_id<>0 THEN 'declaration'
           WHEN item.name IS NOT NULL THEN 'generated' ELSE 'module' END END,
 CASE WHEN witness.target_crate_key<>(SELECT crate_key FROM cr_identity) THEN COALESCE(
 (SELECT max(captured.occurrences) FROM captured_foreign captured WHERE
  captured.lookup_kind='name' AND captured.crate_key=witness.target_crate_key
  AND captured.module_path=witness.target_module_path AND captured.namespace=witness.namespace
  AND captured.name=witness.target_name),
 (SELECT symbol.occurrences FROM cr_foreign_binding_endpoints symbol
  WHERE symbol.target_crate_key=witness.target_crate_key AND symbol.target_module_path=witness.target_module_path
  AND symbol.namespace=witness.namespace AND symbol.target_name=witness.target_name),1) ELSE 1 END
 FROM capture_witnesses witness CROSS JOIN cr_authority_owner_keys owner ON owner.owner=witness.owner
 LEFT JOIN cr_containers_all container ON container.crate_key=witness.target_crate_key
 AND container.container_path=CASE WHEN witness.target_name='self' THEN witness.target_module_path
 ELSE witness.target_module_path || '::' || witness.target_name END
 LEFT JOIN macro_items item ON COALESCE(witness.declaration_blob_id,0)=0
 AND witness.target_crate_key=item.crate_key
 AND item.module_path=witness.target_module_path AND item.namespace=witness.namespace AND item.name=witness.target_name
 LEFT JOIN resolution_semantic_sites declaration_site ON witness.target_crate_key=(SELECT crate_key FROM cr_identity) AND declaration_site.blob_id=witness.declaration_blob_id
 AND declaration_site.source_site=witness.declaration_site AND declaration_site.semantic_role='definition'
 LEFT JOIN resolution_semantic_catalog declaration_identity ON declaration_identity.blob_id=declaration_site.blob_id
 AND declaration_identity.local_key=declaration_site.semantic_key
 LEFT JOIN resolution_identities shared_identity ON shared_identity.id=declaration_identity.shared_identity
 LEFT JOIN cr_authority_source_paths source_path ON source_path.crate_key=witness.target_crate_key
 AND source_path.blob_id=COALESCE(NULLIF(witness.declaration_blob_id,0),item.blob_id)
 WHERE witness.name<>'self' ORDER BY 1,2,3,4,5,6,7,8,9,10,14,15,16,17,18,19,20,21,22,23,24;
