-- Several physical paths can place the same blob in the same module. Their
-- declaration facts have this content-level key; source paths remain in the
-- path-aware member relation.
INSERT INTO cr_source_declarations(
  module_path, blob_id, module_scope_ordinal, declaration_id, visibility, cfg_condition, activation,
  declaration_kind, macro_exported, nearest_declaration_boundary, identifier
)
SELECT * FROM (
SELECT declaration.module_path, declaration.blob_id, declaration.module_scope_ordinal, declaration.declaration_id,
       properties.visibility, properties.cfg_condition,
       cr_cfg(properties.cfg_condition, ?1),
       properties.declaration_kind, properties.macro_exported,
       properties.nearest_declaration_boundary, unit.identifier
FROM cr_placed_source_declarations AS declaration
CROSS JOIN source_declaration_visibilities AS visibility
  ON visibility.blob_id = declaration.blob_id
 AND visibility.declaration_id = declaration.declaration_id
CROSS JOIN source_rust_declaration_properties AS properties
  ON properties.blob_id = declaration.blob_id
 AND properties.declaration_id = declaration.declaration_id
CROSS JOIN source_declaration_units AS mapping
  ON mapping.blob_id = declaration.blob_id
 AND mapping.declaration_id = declaration.declaration_id
CROSS JOIN code_units AS unit
  ON unit.blob_id = mapping.blob_id AND unit.unit_key = mapping.unit_key
) AS declared WHERE declared.declaration_kind NOT IN (1,4,5) OR NOT EXISTS (
  SELECT 1 FROM cr_gaps gap
  WHERE gap.gap_kind='duplicate_placement'
    AND gap.subject=declared.module_path || '::' || declared.identifier
)
-- A module (kind 4 inline, kind 5 external) declared once but placed from two
-- files has no competing declaration. It stays declared, so the public
-- surface reports it unavailable instead of absent. Only a path with a second
-- container declaration is withdrawn as a collision.
OR (declared.declaration_kind IN (4,5) AND NOT EXISTS (
  SELECT 1 FROM cr_placed_source_declarations AS other
  CROSS JOIN source_rust_declaration_properties AS other_properties
    ON other_properties.blob_id = other.blob_id
   AND other_properties.declaration_id = other.declaration_id
  CROSS JOIN source_declaration_units AS other_mapping
    ON other_mapping.blob_id = other.blob_id
   AND other_mapping.declaration_id = other.declaration_id
  CROSS JOIN code_units AS other_unit
    ON other_unit.blob_id = other_mapping.blob_id AND other_unit.unit_key = other_mapping.unit_key
  WHERE other.module_path = declared.module_path
    AND other_unit.identifier = declared.identifier
    AND other_properties.declaration_kind IN (1,4,5)
    AND (other.blob_id <> declared.blob_id OR other.declaration_id <> declared.declaration_id)
))
ON CONFLICT DO NOTHING;
