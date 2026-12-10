hazards(blob_id, context, start_byte, is_attribute) AS (
  SELECT inputs.blob_id, inputs.occurrence_id, earlier.invocation_start_byte, 0
  FROM hazard_contexts AS inputs
  CROSS JOIN source_rust_item_macro_expansions AS earlier
    INDEXED BY source_rust_item_macro_expansions_fk_context_occurrence_id
    ON earlier.context_occurrence_id=inputs.occurrence_id AND earlier.blob_id=inputs.blob_id
  UNION ALL
  SELECT inputs.blob_id, inputs.occurrence_id, attribute_start.value, 1
  FROM hazard_contexts AS inputs
  CROSS JOIN json_each(inputs.expanding_attribute_starts) AS attribute_start
  UNION ALL
  SELECT inputs.blob_id, inputs.occurrence_id, -1, 0
  FROM hazard_contexts AS inputs
  WHERE inputs.expanding_attribute_starts IS NULL
)
