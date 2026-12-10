WITH blob_modules AS MATERIALIZED (
  SELECT ordinal, body_start, body_end
  FROM main.rust_module_scopes
  WHERE blob_id=?1
), placed_bounds AS MATERIALIZED (
  SELECT imports.blob_id, imports.ordinal AS import_ordinal,
         imports.native_scope AS owner_scope, imports.local_start IS NULL AS extern_root_eligible,
         declaration.declaration_start_byte, declaration.declaration_end_byte,
         (SELECT MAX(inner_module.body_start)
          FROM blob_modules AS inner_module
          WHERE declaration.declaration_start_byte>=inner_module.body_start
            AND declaration.declaration_end_byte<=inner_module.body_end) AS deepest_start
  FROM main.source_rust_import_targets AS imports
  LEFT JOIN main.source_imports AS declaration
    ON declaration.blob_id=imports.blob_id AND declaration.import_id=imports.source_import_id
  WHERE imports.blob_id=?1
), placed AS (
  SELECT placed_bounds.blob_id, placed_bounds.import_ordinal,
         placed_bounds.owner_scope, placed_bounds.extern_root_eligible,
         COALESCE(module.ordinal, 0) AS module_scope
  FROM placed_bounds
  LEFT JOIN blob_modules AS module
    ON module.body_start=placed_bounds.deepest_start
   AND placed_bounds.declaration_start_byte>=module.body_start
   AND placed_bounds.declaration_end_byte<=module.body_end
)
SELECT placed.blob_id, placed.import_ordinal, placed.module_scope, placed.owner_scope,
       placed.owner_scope=module.resolution_scope AS module_import,
       placed.extern_root_eligible
FROM placed
LEFT JOIN main.source_rust_module_scopes AS module
  ON module.blob_id=placed.blob_id AND module.ordinal=placed.module_scope
