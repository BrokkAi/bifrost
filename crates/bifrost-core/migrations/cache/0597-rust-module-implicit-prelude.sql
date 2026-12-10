-- #17487: preserve each declared Rust module's implicit-prelude state.
-- Provisional 99xx slot; renumber before Ready. NULL is unrecorded, not enabled.
ALTER TABLE source_rust_module_declarations ADD COLUMN implicit_prelude INTEGER;
