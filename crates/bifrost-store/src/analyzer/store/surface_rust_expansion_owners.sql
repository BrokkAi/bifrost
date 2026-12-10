WITH blob_modules AS MATERIALIZED (
  SELECT ordinal, body_start, body_end
  FROM main.rust_module_scopes
  WHERE blob_id=?1
), placed AS MATERIALIZED (
  SELECT expansion.blob_id, expansion.invocation_occurrence_id AS invocation,
         expansion.context_occurrence_id AS context,
         expansion.source_position IN (0, 1) AS item_position,
         expansion.invocation_start_byte, expansion.invocation_end_byte,
         (SELECT MAX(inner_module.body_start)
          FROM blob_modules AS inner_module
          WHERE expansion.invocation_start_byte>=inner_module.body_start
            AND expansion.invocation_end_byte<=inner_module.body_end) AS deepest_start
  FROM main.source_rust_item_macro_expansions AS expansion
  WHERE expansion.blob_id=?1
)
SELECT placed.blob_id, placed.invocation,
       COALESCE(module.ordinal, 0) AS module_scope,
       placed.context, placed.item_position
FROM placed
LEFT JOIN blob_modules AS module
  ON module.body_start=placed.deepest_start
 AND placed.invocation_start_byte>=module.body_start
 AND placed.invocation_end_byte<=module.body_end
