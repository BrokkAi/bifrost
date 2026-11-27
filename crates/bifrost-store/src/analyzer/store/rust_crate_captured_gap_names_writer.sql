WITH {captured}
-- Module inventory can share a path with a parent binding; only binding-level gaps open names.
INSERT INTO cr_binding_open_names
 SELECT name.owner,name.namespace,name.name,'OpenBoundary',COALESCE(json_extract(gap.detail,'$.boundary'),'workspace_local'),
 COALESCE(json_extract(gap.detail,'$.inventory'),'null')
 FROM cr_binding_name_delta name CROSS JOIN cr_binding_owners owner ON owner.owner=name.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 CROSS JOIN cr_gaps gap ON gap.subject=owner.module_path || '::' || name.name
 AND gap.gap_kind IN ('open_export_inventory','unknown_activation')
 WHERE json_extract(gap.detail,'$.subject_level')='binding'
 AND (json_extract(gap.detail,'$.namespace') IS NULL OR json_extract(gap.detail,'$.namespace')=name.namespace)
 UNION
 SELECT name.owner,name.namespace,name.name,provided.reason,provided.boundary,provided.inventory
 FROM cr_binding_name_delta name CROSS JOIN cr_binding_owners owner ON owner.owner=name.owner
 CROSS JOIN captured_foreign provided ON provided.crate_key=owner.crate_key
 AND provided.lookup_path=owner.module_path||'::'||name.name
 AND provided.lookup_namespace=name.namespace
 ON CONFLICT DO NOTHING;
