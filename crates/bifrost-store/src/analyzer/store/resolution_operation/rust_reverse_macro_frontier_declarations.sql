-- Declaration and macro names bound by an item in the module that encloses the
-- unqualified macro invocation ?2 of blob ?1 (#16577).
--
-- The invocation module is the nearest module or file-root context on the
-- invocation's context chain. Every declaration whose start byte falls inside
-- that module is conservative evidence: a nested function body, block or impl
-- can only add names, never remove a binding that would shadow the name.
--
-- Only the names the reverse proof has to resolve are read (?3), and an import
-- leaf is not a declaration item: its binding is reported by the path-binding
-- query instead, together with its namespace.
WITH RECURSIVE
invocation AS (
  SELECT expansion.context_occurrence_id AS context
  FROM source_rust_item_macro_expansions AS expansion
  WHERE expansion.blob_id=?1 AND expansion.invocation_occurrence_id=?2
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
module_scope AS (
  SELECT context_kind, owner_declaration_id FROM chain
  WHERE context_kind IN (0,1)
    AND depth=(SELECT min(depth) FROM chain WHERE context_kind IN (0,1))
),
scope_range AS (
  SELECT CASE WHEN scope.context_kind=1 THEN module.body_start_byte ELSE 0 END AS start_byte,
         CASE WHEN scope.context_kind=1 THEN module.body_end_byte ELSE manifest.source_bytes END AS end_byte
  FROM module_scope AS scope
  CROSS JOIN source_fact_manifests AS manifest
    ON manifest.blob_id=?1
  LEFT JOIN source_rust_module_declarations AS module
    ON module.blob_id=?1 AND module.declaration_id=scope.owner_declaration_id
  WHERE scope.context_kind=0 OR module.declaration_id IS NOT NULL
)
SELECT unit.identifier, unit.kind
FROM scope_range
CROSS JOIN source_declarations AS declaration
  ON declaration.blob_id=?1
 AND declaration.start_byte>=scope_range.start_byte
 AND declaration.start_byte<scope_range.end_byte
CROSS JOIN source_declaration_units AS bridge
  ON bridge.blob_id=declaration.blob_id
 AND bridge.declaration_id=declaration.declaration_id
CROSS JOIN code_units AS unit
  ON unit.blob_id=bridge.blob_id AND unit.unit_key=bridge.unit_key
 AND unit.lang='rust'
WHERE unit.identifier IN (SELECT value FROM json_each(?3))
  AND NOT EXISTS (
    SELECT 1 FROM source_imports AS import
    WHERE import.blob_id=declaration.blob_id
      AND import.declaration_occurrence_id=declaration.occurrence_id)
UNION ALL
SELECT module.module_name, 3
FROM scope_range
CROSS JOIN source_declarations AS declaration
  ON declaration.blob_id=?1
 AND declaration.start_byte>=scope_range.start_byte
 AND declaration.start_byte<scope_range.end_byte
CROSS JOIN source_rust_module_declarations AS module
  ON module.blob_id=declaration.blob_id
 AND module.declaration_id=declaration.declaration_id
WHERE module.module_name IN (SELECT value FROM json_each(?3))
