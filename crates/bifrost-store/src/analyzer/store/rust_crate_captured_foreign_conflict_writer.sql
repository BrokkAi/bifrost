WITH {captured},
{secondary}
INSERT INTO cr_binding_targets
SELECT * FROM (
 SELECT owner.owner,provided.namespace,node.name,provided.target_crate_key,
 provided.target_module_path,provided.target_name,
 declared.declaration_blob_id,declared.declaration_site,
 provided.origin,provided.visibility,provided.restricted_module_path
 FROM cr_binding_name_delta node CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner
 CROSS JOIN captured_foreign provided ON provided.crate_key=owner.crate_key
 AND provided.lookup_path=owner.module_path||'::'||node.name
 AND provided.lookup_namespace=node.namespace AND provided.lookup_kind='subject'
 LEFT JOIN captured_secondary declared ON declared.crate_key=provided.target_crate_key
 AND declared.lookup_path=provided.target_module_path AND declared.lookup_namespace=provided.namespace
 AND declared.lookup_name=provided.target_name AND declared.lookup_kind='conflict_declaration'
) WHERE true ON CONFLICT DO NOTHING;
