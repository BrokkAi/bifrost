-- The path-based bindings in scope for the unqualified macro invocation ?3 of
-- blob ?1, in selected summary ?2, member ?4 (#16577).
--
-- Returns one `scope` row with the byte range of the nearest enclosing module,
-- then one `import` row per import leaf declared in the invocation's path
-- scope. Path scope ends at the nearest module or file root, exactly as the
-- textual closure witness does: an import in an outer module is not visible
-- without a glob or a named import that brings it in.
--
-- A glob's resolved target comes from the summary's glob routes. The route is
-- keyed by the importing member, the source import id, and the module path, so
-- a route that names a different module cannot be mistaken for this glob. A
-- glob with no route keeps its row and an empty target; the caller fails
-- closed on it.
WITH RECURSIVE
invocation AS (
  SELECT expansion.context_occurrence_id AS context
  FROM source_rust_item_macro_expansions AS expansion
  WHERE expansion.blob_id=?1 AND expansion.invocation_occurrence_id=?3
),
chain(occurrence_id, parent_occurrence_id, context_kind, owner_declaration_id, depth) AS (
  SELECT context.occurrence_id, context.parent_occurrence_id, context.context_kind,
         context.owner_declaration_id, 0
  FROM invocation
  CROSS JOIN source_rust_item_contexts AS context
    ON context.blob_id=?1 AND context.occurrence_id=invocation.context
  UNION ALL
  SELECT context.occurrence_id, context.parent_occurrence_id, context.context_kind,
         context.owner_declaration_id, chain.depth+1
  FROM chain
  CROSS JOIN source_rust_item_contexts AS context
    ON context.blob_id=?1 AND context.occurrence_id=chain.parent_occurrence_id
  WHERE chain.depth<256
),
path_scope AS (
  SELECT occurrence_id FROM chain
  WHERE depth <= (SELECT min(depth) FROM chain WHERE context_kind IN (0,1))
),
module_scope AS (
  SELECT context_kind, owner_declaration_id FROM chain
  WHERE context_kind IN (0,1)
    AND depth=(SELECT min(depth) FROM chain WHERE context_kind IN (0,1))
),
scope AS (
  SELECT scope.context_kind,
         module.body_start_byte, module.body_end_byte
  FROM module_scope AS scope
  LEFT JOIN source_rust_module_declarations AS module
    ON module.blob_id=?1 AND module.declaration_id=scope.owner_declaration_id
),
scope_range AS (
  SELECT CASE WHEN scope.context_kind=1 THEN scope.body_start_byte ELSE 0 END AS start_byte,
         CASE WHEN scope.context_kind=1 THEN scope.body_end_byte ELSE manifest.source_bytes END AS end_byte
  FROM scope
  CROSS JOIN source_fact_manifests AS manifest
    ON manifest.blob_id=?1
  WHERE scope.context_kind=0 OR scope.body_start_byte IS NOT NULL
)
SELECT 'scope', NULL, NULL, 0, 0, 0, 'always', 0, NULL, NULL, NULL,
       scope_range.start_byte, scope_range.end_byte, NULL
FROM scope_range
UNION ALL
SELECT 'import', target.bound_name, target.module_path, target.is_glob,
       target.is_extern_crate, target.is_macro_use, target.cfg_condition,
       target.leading_absolute, target.source_import_id,
       route.target_unit_key, route.target_module_path, NULL, NULL,
       target.declaration_occurrence_id
FROM path_scope AS scope
CROSS JOIN source_rust_item_import_contexts AS import_context
  ON import_context.blob_id=?1
 AND import_context.context_occurrence_id=scope.occurrence_id
CROSS JOIN source_rust_import_targets AS target
  ON target.blob_id=?1
 AND target.declaration_occurrence_id=import_context.declaration_occurrence_id
LEFT JOIN main.rust_resolution_unit_summary_glob_imports AS route
  ON route.summary_id=?2 AND route.member_ordinal=?4
 AND route.source_import_id=target.source_import_id
WHERE target.is_glob=1 OR target.bound_name IS NOT NULL
