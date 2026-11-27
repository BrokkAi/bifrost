-- #11173 M5 (migration 0543).
-- COMPATIBLE: two columns on derived Rust summary rows. Existing Rust summaries are
-- invalidated and rebuilt through the derivation token; no source facts change.
-- Fence: an older binary opens its own versioned cache file (the filename carries the
-- schema version) and, if pointed at this store, refuses the newer user_version as
-- DatabaseTooFarAhead; it never reads or writes these columns.
-- Old export children cannot satisfy the new declaration CHECK. Publication
-- headers remain for historical accounting; version 48 readers rederive them.
DELETE FROM rust_resolution_unit_summary_exports;
ALTER TABLE rust_resolution_unit_summary_exports ADD COLUMN declaration_kind TEXT
 CHECK(declaration_kind IN ('struct','enum','union','trait','inline_module','external_module','function','function_signature','field','enum_variant','const','static','macro','type_alias','associated_type'))
 CHECK((origin = 'declaration') = (declaration_kind IS NOT NULL));
ALTER TABLE rust_resolution_unit_summary_generated_names ADD COLUMN exact_fqn TEXT;
ALTER TABLE rust_resolution_unit_summary_generated_names ADD COLUMN fqn_ambiguous INTEGER NOT NULL DEFAULT 0
 CHECK(fqn_ambiguous IN (0,1)) CHECK(fqn_ambiguous = 0 OR exact_fqn IS NULL);
