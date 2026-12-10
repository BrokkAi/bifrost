CREATE TABLE semantic_pack_active_state_new(
  singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
  active_set_digest TEXT NOT NULL
    CHECK(length(active_set_digest) = 64 AND active_set_digest NOT GLOB '*[^0-9a-f]*'),
  updated_at INTEGER NOT NULL,
  lineage BLOB NOT NULL CHECK(length(lineage) = 16),
  generation INTEGER NOT NULL CHECK(generation >= 1)
) STRICT;
INSERT INTO semantic_pack_active_state_new
  SELECT singleton, active_set_digest, updated_at, randomblob(16), 1 FROM semantic_pack_active_state;
DROP TABLE semantic_pack_active_state;
ALTER TABLE semantic_pack_active_state_new RENAME TO semantic_pack_active_state;
