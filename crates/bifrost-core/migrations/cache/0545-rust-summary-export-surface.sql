-- #11173 M5 lane 1 (prepares #12409): the projection a Rust summary export row belongs
-- to. A foreign consumer reads one projection of a crate's exports; today there is one,
-- `test` (library units are analyzed with cfg(test) on). #12409 adds a `production`
-- projection of the same unit, so the projection becomes part of the row's unique key.
--
-- COMPATIBLE, for four reasons:
--  1. The unique key of this table is not a table constraint. It is the two partial
--     unique indexes below, so adding a key component is an ADD COLUMN plus an index
--     swap, not a table rebuild. Rows, ids and foreign keys are untouched.
--  2. An older INSERT names no `surface` column and takes the default `test`.
--  3. Only `test` rows exist (nothing writes `production` until #12409), so the new
--     key collides exactly where the old key did.
--  4. Nothing uses ON CONFLICT on either index, and older readers do not select the
--     column. Older binaries keep their own versioned cache file anyway.
-- The column is the last key column, so every seek on (summary_id, module_path,
-- namespace, name) and the INDEXED BY uses of rust_summary_decl_export_endpoint keep
-- their plans. The CHECK admits `production` now because SQLite cannot widen a CHECK
-- without rebuilding the table; the Rust enum has only `test` until #12409.
-- A fifth reason applies to the module index below: it only adds a lookup path.
-- Migration 0545. Fence: an older binary opens its own
-- versioned cache file and refuses this newer user_version as DatabaseTooFarAhead.
ALTER TABLE rust_resolution_unit_summary_exports
  ADD COLUMN surface TEXT NOT NULL DEFAULT 'test' CHECK(surface IN ('test','production'));

DROP INDEX rust_summary_decl_export_endpoint;
DROP INDEX rust_summary_alias_export_endpoint;

CREATE UNIQUE INDEX rust_summary_decl_export_endpoint ON rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,declaration_member_ordinal,declaration_site,surface) WHERE origin='declaration';
CREATE UNIQUE INDEX rust_summary_alias_export_endpoint ON rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,target_unit_key,target_module_path,target_name,surface) WHERE origin<>'declaration';

-- The selected publication's exports of one module (the public-surface and macro-use readers
-- ask for every public export of a module, and the declaration and alias indexes above are
-- partial by origin, so neither can serve them): the topology table's (topology_id, module_path)
-- key, for summary rows.
CREATE INDEX rust_resolution_unit_summary_exports_module
  ON rust_resolution_unit_summary_exports(summary_id, module_path, namespace, visibility, surface);
