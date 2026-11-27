INSERT INTO cr_gaps(gap_kind,subject,detail,inventory_owner_module)
 WITH RECURSIVE {captured},
{secondary},
{rankless_conflicts},
{witnesses}

 SELECT 'open_export_inventory',owner.module_path || '::' || node.name,
 json_object('subject_level','binding','reason','InconsistentPrecedence','namespace',node.namespace,
 'member_blob',owner.blob_id,'binder_scope',owner.binder_scope,
 'dependency_ambiguity',json(CASE WHEN (SELECT COUNT(*) FROM choices target
 WHERE target.owner=node.owner AND target.namespace=node.namespace AND target.name=node.name)<2 THEN 'true' ELSE 'false' END),
 'targets',json((SELECT json_group_array(json_object('crate',hex(target.target_crate_key),'module',target.target_module_path,'name',target.target_name,
 'binding',json((SELECT CASE WHEN witness.target_crate_key=identity.crate_key THEN
 json_object('origin',witness.origin,'visibility',witness.visibility,
 'restriction',witness.restricted_module_path,'blob',witness.declaration_blob_id,'site',witness.declaration_site)
 ELSE json_object('unit_key',hex(witness.target_crate_key),'module_path',witness.target_module_path,
 'kind',CASE WHEN EXISTS(SELECT 1 FROM cr_foreign_binding_endpoints symbol WHERE symbol.target_crate_key=witness.target_crate_key AND symbol.target_module_path=witness.target_module_path AND symbol.namespace=witness.namespace AND symbol.target_name=witness.target_name) THEN 'declaration'
 WHEN EXISTS(SELECT 1 FROM captured_secondary generated
 WHERE generated.crate_key=witness.target_crate_key AND generated.lookup_kind='diagnostic_macro'
 AND generated.lookup_path=witness.target_module_path AND generated.lookup_namespace=witness.namespace
 AND generated.lookup_name=witness.target_name) THEN 'generated' ELSE 'module' END,
 'namespace',witness.namespace,'name',witness.target_name,'origin','declaration',
 'binding_origin',witness.origin,'visibility',witness.visibility,'restriction',witness.restricted_module_path) END
 FROM capture_witnesses witness WHERE witness.owner=target.owner AND witness.namespace=target.namespace AND witness.name=target.name
 AND witness.target_crate_key=target.target_crate_key AND witness.target_module_path=target.target_module_path AND witness.target_name=target.target_name)))
 ORDER BY target.target_crate_key,target.target_module_path,target.target_name)
 FROM choices target WHERE target.owner=node.owner AND target.namespace=node.namespace AND target.name=node.name))),
 owner.module_path
 FROM rendered_nodes rendered CROSS JOIN cr_binding_nodes node ON node.node=rendered.node
 CROSS JOIN cr_binding_publication_owners owner ON owner.owner=rendered.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key;
