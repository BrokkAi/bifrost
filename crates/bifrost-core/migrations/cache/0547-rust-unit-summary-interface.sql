-- #11173 M6d. BREAKING at the user_version fence: older writers cannot fill
-- the Rust interface digest. No rows are deleted; Rust rows are unchanged. The accompanying
-- rust-unit-summary-derivation lever moves Rust lookup keys through
-- UnitSummaryLanguage::derivation_identity(), so old Rust summaries with NULL
-- interface_digest cannot be selected by the new producer. Consumption asserts
-- that invariant. Go and Python define their interface as output_digest; backfill those
-- existing rows without changing their keys or outputs. No source-fact or resolution-bundle identity changes.
-- Migration 0547.
ALTER TABLE resolution_unit_summaries ADD COLUMN interface_digest BLOB
 CHECK(interface_digest IS NULL OR length(interface_digest) = 32);

-- Existing non-Rust interfaces have the same meaning as their output product.
UPDATE resolution_unit_summaries SET interface_digest = output_digest
 WHERE lang <> 'rust';

-- Name the consumed product explicitly; existing non-Rust values remain valid.
ALTER TABLE resolution_unit_summary_dependencies
 RENAME COLUMN consumed_output_digest TO consumed_interface_digest;
ALTER TABLE resolution_unit_summary_consumed_units
 RENAME COLUMN consumed_output_digest TO consumed_interface_digest;
