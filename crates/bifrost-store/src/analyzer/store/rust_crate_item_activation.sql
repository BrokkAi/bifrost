-- Activation of a declaration under its enclosing item-macro decisions.
CASE WHEN cr_cfg(properties.cfg_condition, ?2) <> 1
              THEN cr_cfg(properties.cfg_condition, ?2)
              WHEN EXISTS(SELECT 1 FROM source_rust_item_macro_expansions AS invocation
                          CROSS JOIN source_declarations AS placed
                            ON placed.blob_id = {item}.blob_id
                           AND placed.declaration_id = {item}.declaration_id
                          WHERE invocation.blob_id = {item}.blob_id
                            AND invocation.invocation_start_byte <= placed.start_byte
                            AND placed.end_byte <= invocation.invocation_end_byte
                            AND NOT EXISTS(SELECT 1 FROM temp.rust_module_walk_admitted AS admitted
                                           WHERE admitted.blob_id = invocation.blob_id
                                             AND admitted.invocation_occurrence_id = invocation.invocation_occurrence_id))
              THEN -1
              ELSE COALESCE((SELECT CASE WHEN SUM(cr_cfg(admitted.decoration_cfg, ?2) = 0) > 0 THEN 0
                                         ELSE MIN(cr_cfg(admitted.decoration_cfg, ?2)) END
                             FROM source_rust_item_macro_expansions AS invocation
                             CROSS JOIN source_declarations AS placed
                               ON placed.blob_id = {item}.blob_id
                              AND placed.declaration_id = {item}.declaration_id
                             CROSS JOIN temp.rust_module_walk_admitted AS admitted
                               ON admitted.blob_id = invocation.blob_id
                              AND admitted.invocation_occurrence_id = invocation.invocation_occurrence_id
                             WHERE invocation.blob_id = {item}.blob_id
                               AND invocation.invocation_start_byte <= placed.start_byte
                               AND placed.end_byte <= invocation.invocation_end_byte), 1)
         END
