WITH {captured}
INSERT INTO cr_authority_explicit_names SELECT * FROM (
 SELECT node.node FROM cr_binding_nodes node
 CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 CROSS JOIN cr_binding_targets target ON target.owner=node.owner
 AND target.namespace=node.namespace AND target.name=node.name AND target.origin='declaration'
 WHERE node.namespace IN ('type','value')
 AND NOT (target.visibility='restricted' AND target.restricted_module_path IS NULL)
 AND (owner.blob_id=0 OR EXISTS(
 SELECT 1 FROM cr_authority_local_seeds seed WHERE seed.owner=node.owner
 AND seed.namespace=node.namespace AND seed.name=node.name
 AND seed.declaration_blob_id=target.declaration_blob_id AND seed.declaration_site=target.declaration_site))
 UNION
 -- A dependency already published the same own-binding certificate. Its
 -- complete bit plus explicit provenance is the witness, not an alternative
 -- alone. Keep that certificate when validating a consumer's import route.
 SELECT node.node FROM cr_binding_nodes node
 CROSS JOIN cr_binding_owners owner ON owner.owner=node.owner AND owner.blob_id=0 AND owner.binder_scope=0
 CROSS JOIN captured_foreign certificate ON certificate.crate_key=owner.crate_key
 AND certificate.lookup_path=owner.module_path AND certificate.lookup_namespace=node.namespace
 AND certificate.lookup_name=node.name
 WHERE node.namespace IN ('type','value')
 UNION
 SELECT node.node
 FROM cr_binding_imports source CROSS JOIN cr_binding_nodes node
 ON node.owner=source.owner AND node.name=source.bound_name AND node.namespace IN ('type','value')
 LEFT JOIN cr_binding_import_complete done ON done.blob_id=source.blob_id
 AND done.import_ordinal=source.import_ordinal AND done.module_path=source.module_path
 AND done.namespace=node.namespace
 WHERE source.is_glob=0 AND source.import_ordinal>=0
 AND NOT (source.visibility='restricted' AND source.restricted_module_path IS NULL)
 AND (done.namespace=node.namespace AND EXISTS(SELECT 1 FROM cr_binding_import_present present
 WHERE present.blob_id=source.blob_id AND present.import_ordinal=source.import_ordinal
 AND present.module_path=source.module_path AND present.namespace=node.namespace))
) WHERE true ON CONFLICT DO NOTHING;
