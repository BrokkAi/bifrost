-- #14451: whether the Cargo configuration that builds a crate can supply an
-- extern-prelude root that no dependency row names (a rustflags `--extern`, or
-- an incompletely acquired configuration). Drop and Copy absence certify no
-- standard macro, qualified or bare, of a crate whose premise is open.
-- Existing rows, and rows written by an older binary that does not know this
-- column, read as open (1), so nothing they hold can certify absence.
ALTER TABLE rust_crate_topologies
  ADD COLUMN extern_prelude_open INTEGER NOT NULL DEFAULT 1
  CHECK(extern_prelude_open IN (0, 1));
