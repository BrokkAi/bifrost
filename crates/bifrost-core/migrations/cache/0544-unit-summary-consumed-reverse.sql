-- #11173: find transitive topology consumers when dense foreign content moves
-- while the consumed unit's symbolic summary output remains equal, and record
-- the value each declared input file had, so a carried summary is reused only
-- while its inputs still have those values.
-- COMPATIBLE: one index and two nullable columns. SQLite maintains the index
-- for older writers; older readers ignore the columns, and rows written before
-- this migration hold NULL, which a carried-reuse check treats as a mismatch,
-- so expect one re-derivation of carried Rust summaries after upgrade.
-- No answer, minimum schema floor, or cache-state version changes.
-- Migration 0544.
-- Fence: an older binary opens its own versioned
-- cache file and refuses this newer user_version as DatabaseTooFarAhead.
CREATE INDEX resolution_unit_summary_consumed_units_reverse
 ON resolution_unit_summary_consumed_units(consumed_unit_key, summary_id);
ALTER TABLE resolution_unit_summary_input_files ADD COLUMN input_value_kind TEXT
 CHECK(input_value_kind IS NULL OR input_value_kind IN ('fingerprint','no_facts_oid','absent'));
ALTER TABLE resolution_unit_summary_input_files ADD COLUMN input_value ANY
 CHECK((input_value_kind IS NULL AND input_value IS NULL)
  OR (input_value_kind = 'absent' AND input_value IS NULL)
  OR (input_value_kind = 'fingerprint' AND typeof(input_value) = 'blob' AND length(input_value) = 32)
  OR (input_value_kind = 'no_facts_oid' AND typeof(input_value) = 'text' AND length(input_value) = 40));
