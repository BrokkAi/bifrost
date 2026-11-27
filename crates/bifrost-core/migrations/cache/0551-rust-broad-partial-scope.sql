-- COMPATIBLE (#14196): persist the partial-unit scope and Cargo workspace root
-- directory on `rust_crate_topologies` so path-scoped Rust route queries can
-- attribute `broad_complete = 0` units without poisoning unrelated workspaces.
ALTER TABLE rust_crate_topologies
  ADD COLUMN broad_partial_scope TEXT NOT NULL DEFAULT 'none'
    CHECK(broad_partial_scope IN ('none', 'manifest', 'global'));
ALTER TABLE rust_crate_topologies
  ADD COLUMN workspace_root_dir TEXT NOT NULL DEFAULT '';
UPDATE rust_crate_topologies
  SET broad_partial_scope = 'global'
  WHERE broad_complete = 0;
