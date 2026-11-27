-- COMPATIBLE: indexes and planner statistics only. Stored row semantics are unchanged.
-- Derived refresh deletes stale resolution fragments; collection deletes blobs.
-- These foreign-key probes need indexes led by the child columns that name
-- the blob. Reapplying the same index definitions is safe.
CREATE INDEX IF NOT EXISTS resolution_path_endpoint_headers_blob
  ON resolution_path_endpoint_headers(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_root_references_blob
  ON rust_crate_root_references(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_unresolved_trait_impls_impl
  ON rust_crate_unresolved_trait_impls(impl_blob_id);

CREATE INDEX IF NOT EXISTS policy_units_seed_blob
  ON policy_units(seed_blob_id, lang);

CREATE INDEX IF NOT EXISTS rust_crate_binding_alternatives_declaration_blob
  ON rust_crate_binding_alternatives(declaration_blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_binding_owners_blob
  ON rust_crate_binding_owners(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_binding_provenance_blob
  ON rust_crate_binding_provenance(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_container_members_blob
  ON rust_crate_container_members(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_glob_imports_blob
  ON rust_crate_glob_imports(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_imports_blob
  ON rust_crate_imports(blob_id);

CREATE INDEX IF NOT EXISTS rust_crate_inactive_placements_blob
  ON rust_crate_inactive_placements(blob_id);

-- If the store already has planner statistics, the migrator also samples
-- these indexes. Old estimates alone can make the first DELETE choose scans.
-- Unanalyzed stores retain their full statistics repair on writer open.
