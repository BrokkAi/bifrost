-- Per-declaration possible `#[macro_use]` scope on Rust `extern crate`
-- declarations (#14875):
--   macro_use_scope:
--     NULL = non-`extern crate` declaration or pre-migration row (readers MUST
--            fail closed to All when is_extern_crate = 1 and scope IS NULL)
--     0    = None (no macro_use form possible)
--     1    = Selective (only the sorted, deduplicated names in macro_use_names)
--     2    = All (argument-free #[macro_use], #[cfg_attr(..., macro_use)], or
--            fail-closed on malformed/unknown attributes)
--   macro_use_names:
--     Non-empty sorted JSONB array of macro names when macro_use_scope = 1;
--     NULL otherwise.
--
-- COMPATIBLE: additive nullable columns; older binaries leave them NULL and
-- readers fail closed to All on NULL for extern crate rows.
-- The migration runner supplies the atomic transaction with foreign keys enabled.

ALTER TABLE source_rust_import_contexts
  ADD COLUMN macro_use_scope INTEGER
  CHECK(macro_use_scope IS NULL OR macro_use_scope IN (0, 1, 2));

ALTER TABLE source_rust_import_contexts
  ADD COLUMN macro_use_names BLOB
  CHECK(macro_use_names IS NULL OR
        (json_valid(macro_use_names, 8) AND
         json_type(macro_use_names) = 'array'));

DROP VIEW IF EXISTS source_rust_import_targets;
CREATE VIEW source_rust_import_targets AS
SELECT target.blob_id, target.lang, target.ordinal, target.module_path, target.bound_name,
       CASE WHEN target.source_import_id IS NULL THEN target.imported_name
            WHEN source.is_wildcard = 0 AND target.module_path = (
              SELECT group_concat(segment.segment, '::' ORDER BY segment.ordinal)
              FROM source_import_segments AS segment
              WHERE segment.blob_id = source.blob_id
                AND segment.import_id = source.import_id) THEN 'self'
            ELSE source.identifier END AS imported_name,
       CASE WHEN target.source_import_id IS NULL THEN target.is_glob
            ELSE source.is_wildcard END AS is_glob,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.visibility
            ELSE context.visibility END AS visibility,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.owner_module
            WHEN context.declaration_occurrence_id IS NULL THEN NULL
            ELSE context.owner_module END AS owner_module,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.owner_start
            WHEN context.declaration_occurrence_id IS NULL THEN NULL
            WHEN context.owner_scope_occurrence_id IS NULL THEN 0
            ELSE context.owner_scope_start_byte END AS owner_start,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.owner_end
            WHEN context.declaration_occurrence_id IS NULL THEN NULL
            WHEN context.owner_scope_occurrence_id IS NULL THEN manifest.source_bytes
            ELSE context.owner_scope_end_byte END AS owner_end,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.local_start
            WHEN context.declaration_occurrence_id IS NULL OR context.local_scope_occurrence_id IS NULL THEN NULL
            ELSE context.local_scope_start_byte END AS local_start,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.local_end
            WHEN context.declaration_occurrence_id IS NULL OR context.local_scope_occurrence_id IS NULL THEN NULL
            ELSE context.local_scope_end_byte END AS local_end,
       CASE WHEN target.source_context_occurrence_id IS NULL THEN target.cfg_condition
            ELSE context.cfg_condition END AS cfg_condition,
       CASE WHEN target.source_import_id IS NULL THEN target.is_extern_crate
            ELSE CASE WHEN source.path_kind = 'extern_crate' THEN 1 ELSE 0 END END
         AS is_extern_crate,
       CASE WHEN target.source_import_id IS NULL THEN target.is_macro_use
            ELSE source.is_macro_use END AS is_macro_use,
       CASE WHEN target.source_import_id IS NULL THEN target.leading_absolute
            ELSE source.is_global END AS leading_absolute,
       CASE WHEN target.source_import_id IS NULL THEN target.declaration_occurrence_id ELSE source.declaration_occurrence_id END
         AS declaration_occurrence_id,
       CASE WHEN target.source_import_id IS NULL THEN target.target_occurrence_id ELSE source.target_occurrence_id END
         AS target_occurrence_id,
       CASE WHEN target.source_import_id IS NULL THEN target.alias_occurrence_id ELSE source.alias_occurrence_id END
         AS alias_occurrence_id,
       target.source_import_id AS source_import_id,
       context.native_scope AS native_scope,
       context.macro_use_scope AS macro_use_scope,
       context.macro_use_names AS macro_use_names
FROM rust_import_targets AS target
LEFT JOIN source_imports AS source
  ON source.blob_id = target.blob_id AND source.import_id = target.source_import_id
LEFT JOIN source_rust_import_contexts AS context
  ON context.blob_id = target.blob_id
 AND context.declaration_occurrence_id = target.source_context_occurrence_id
LEFT JOIN source_fact_manifests AS manifest
  ON manifest.blob_id = target.blob_id;
