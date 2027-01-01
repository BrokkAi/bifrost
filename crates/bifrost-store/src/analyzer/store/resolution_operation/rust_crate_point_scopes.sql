WITH bounds AS MATERIALIZED (
 SELECT scope.blob_id, scope.ordinal,
        COALESCE(declaration.body_start_byte,0) AS lo,
        COALESCE(declaration.body_end_byte,manifest.source_bytes) AS hi
 FROM source_rust_module_scopes AS scope
 CROSS JOIN source_fact_manifests AS manifest ON manifest.blob_id=scope.blob_id
 LEFT JOIN source_rust_module_declarations AS declaration
  ON declaration.blob_id=scope.blob_id AND declaration.declaration_id=scope.declaration_id
 WHERE scope.blob_id=?1 AND scope.resolution_scope=?2
), nested AS MATERIALIZED (
 SELECT scope.ordinal AS outer_id,
        inner_declaration.body_start_byte AS lo, inner_declaration.body_end_byte AS hi
 FROM bounds AS scope
 CROSS JOIN source_rust_module_scopes AS inner_scope
  ON inner_scope.blob_id=scope.blob_id AND inner_scope.ordinal<>scope.ordinal
 CROSS JOIN source_rust_module_declarations AS inner_declaration
  ON inner_declaration.blob_id=inner_scope.blob_id
  AND inner_declaration.declaration_id=inner_scope.declaration_id
  AND inner_declaration.body_start_byte>=scope.lo AND inner_declaration.body_end_byte<=scope.hi
)
SELECT DISTINCT imports.native_scope
FROM bounds AS scope
CROSS JOIN source_imports AS import_declaration INDEXED BY source_imports_declaration_range
 ON import_declaration.blob_id=scope.blob_id
 AND import_declaration.declaration_start_byte BETWEEN scope.lo AND scope.hi
 AND import_declaration.declaration_end_byte<=scope.hi
CROSS JOIN source_rust_import_targets AS imports
 ON imports.blob_id=scope.blob_id
 AND unlikely(imports.source_import_id=import_declaration.import_id)
WHERE imports.native_scope IS NOT NULL
 AND NOT EXISTS (
  SELECT 1 FROM nested
  -- Probe the small materialized set without building an automatic index per point.
  WHERE +outer_id=scope.ordinal
   AND import_declaration.declaration_start_byte>=lo
   AND import_declaration.declaration_end_byte<=hi
 )
