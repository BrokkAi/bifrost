-- COMPATIBLE (#15125): additive nullable per-reader footprint integrity digest.
-- Existing legacy rows keep NULL, which always means unknown/legacy -> miss and
-- regenerate (never matches). Older binaries cannot open this user_version
-- (DatabaseTooFarAhead), and current-producer rows with NULL footprint_digest
-- fail StoreError::corrupt. No integrity digest is backfilled from unchecked rows.
ALTER TABLE rust_frontier_readers ADD COLUMN footprint_digest BLOB
    CHECK(footprint_digest IS NULL OR length(footprint_digest)=32);
