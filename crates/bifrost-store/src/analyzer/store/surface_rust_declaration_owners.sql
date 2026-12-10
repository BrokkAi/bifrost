WITH items AS (
  SELECT blob_id, declaration_id FROM main.source_rust_declaration_properties WHERE blob_id=?1
  UNION
  SELECT blob_id, declaration FROM main.resolution_rust_declaration_authorities WHERE blob_id=?1
  UNION
  SELECT blob_id, declaration_id FROM main.source_rust_items WHERE blob_id=?1 AND item_kind='impl'
), blob_modules AS MATERIALIZED (
  SELECT ordinal, body_start, body_end
  FROM main.rust_module_scopes
  WHERE blob_id=?1
), native_owners AS MATERIALIZED (
  SELECT DISTINCT authority.blob_id, authority.declaration, lexical.scope
  FROM temp.surface_rust_lexical_declarations_source AS lexical
  CROSS JOIN main.resolution_rust_declaration_authorities AS authority
    ON authority.blob_id=lexical.blob_id AND authority.semantic_key=lexical.semantic_key
  WHERE lexical.blob_id=?1
), resolved_owners AS (
  SELECT native.blob_id, native.declaration AS declaration_id, native.scope AS owner_scope
  FROM native_owners AS native
  LEFT JOIN main.source_rust_items AS impl_item
    ON impl_item.item_kind='impl' AND impl_item.blob_id=native.blob_id AND impl_item.declaration_id=native.declaration
  WHERE impl_item.declaration_id IS NULL
  UNION ALL
  SELECT item.blob_id, item.declaration_id,
         CASE WHEN impl_item.declaration_id IS NOT NULL THEN impl.enclosing_scope
              ELSE NULL END AS owner_scope
  FROM items AS item
  LEFT JOIN main.source_rust_items AS impl_item
    ON impl_item.item_kind='impl' AND impl_item.blob_id=item.blob_id AND impl_item.declaration_id=item.declaration_id
  LEFT JOIN main.resolution_rust_impl_declarations AS impl
    ON impl.blob_id=item.blob_id AND impl.declaration=item.declaration_id
  WHERE impl_item.declaration_id IS NOT NULL
     OR item.declaration_id NOT IN (SELECT declaration FROM native_owners)
), placed AS MATERIALIZED (
  SELECT resolved.blob_id, resolved.declaration_id, resolved.owner_scope,
         declaration.start_byte, declaration.end_byte,
         (SELECT MAX(inner_module.body_start)
          FROM blob_modules AS inner_module
          WHERE declaration.start_byte>=inner_module.body_start
            AND declaration.end_byte<=inner_module.body_end) AS deepest_start
  FROM resolved_owners AS resolved
  CROSS JOIN main.source_declarations AS declaration USING(blob_id, declaration_id)
)
SELECT DISTINCT placed.blob_id, placed.declaration_id,
       COALESCE(module.ordinal, 0) AS module_scope, placed.owner_scope
FROM placed
LEFT JOIN blob_modules AS module
  ON module.body_start=placed.deepest_start
 AND placed.start_byte>=module.body_start AND placed.end_byte<=module.body_end
-- NULL impl.enclosing_scope is unknown, including replayed impls. Never infer
-- its owner from the impl subject reference or replace it with a root identity.
