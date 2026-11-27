WITH {captured}
INSERT INTO cr_surface_bindings
SELECT * FROM (
SELECT exports.crate_key,exports.module_path,exports.namespace,exports.name,exports.origin,
       exports.namespace = 'type' AND EXISTS (
         SELECT 1 FROM source_native_declaration_bridges AS bridge
         CROSS JOIN source_rust_declaration_properties AS properties
           ON properties.blob_id = bridge.blob_id
          AND properties.declaration_id = bridge.declaration_id
         WHERE bridge.blob_id = exports.declaration_blob_id
           AND bridge.source_site = exports.declaration_site
           AND properties.declaration_kind IN (1, 4, 5))
FROM cr_surface_frontier frontier
CROSS JOIN cr_exports exports ON exports.crate_key=frontier.crate_key AND exports.module_path=frontier.module_path
WHERE exports.crate_key=(SELECT crate_key FROM cr_identity) AND exports.visibility='public'
UNION ALL
SELECT captured.crate_key,captured.module_path,captured.namespace,captured.name,captured.origin,captured.is_container
FROM captured_foreign captured
CROSS JOIN cr_surface_frontier frontier ON captured.crate_key=frontier.crate_key
 AND captured.module_path=frontier.module_path
) WHERE true ON CONFLICT DO NOTHING;
