ALTER TABLE semantic_ir_publications ADD COLUMN exceeded_partial_flow_procedures BLOB CHECK(exceeded_partial_flow_procedures IS NULL OR json_valid(exceeded_partial_flow_procedures, 8));
