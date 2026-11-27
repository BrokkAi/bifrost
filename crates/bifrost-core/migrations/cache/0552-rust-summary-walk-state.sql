-- #11173 M6-0, COMPATIBLE: additive recorded Rust summary input state.
-- Existing summaries have no row and therefore have Unknown walk state. Readers
-- rewalk them instead of treating missing values as false. Old writers do not
-- know this child: any Rust header update invalidates it before a new writer inserts
-- the state consumed by the replacement derivation. No existing rows or answers
-- are transformed. Working number assigned by the coordinator, renumber at Ready.
CREATE TABLE rust_resolution_unit_summary_walk_state (
 summary_id INTEGER PRIMARY KEY REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 forced INTEGER NOT NULL CHECK(forced IN (0,1)),
 walk_unbounded INTEGER NOT NULL CHECK(walk_unbounded IN (0,1)),
 depth_capped INTEGER NOT NULL CHECK(depth_capped IN (0,1))
) STRICT;

CREATE TRIGGER invalidate_rust_summary_walk_state
AFTER UPDATE ON resolution_unit_summaries
WHEN NEW.unit_kind = 'rust_crate'
BEGIN
 DELETE FROM rust_resolution_unit_summary_walk_state WHERE summary_id=NEW.summary_id;
END;
