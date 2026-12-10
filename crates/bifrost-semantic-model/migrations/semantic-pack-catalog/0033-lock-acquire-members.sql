-- Add the catalog lock-acquire members index.
CREATE TABLE catalog_lock_acquire_indexed_shards(
  shard_key INTEGER PRIMARY KEY REFERENCES catalog_semantic_rows_indexed_shards(shard_key) ON DELETE CASCADE,
  index_version INTEGER NOT NULL CHECK(index_version = 1)
) STRICT;
CREATE TABLE catalog_lock_acquire_members(
  record_key INTEGER PRIMARY KEY REFERENCES catalog_procedure_summaries(record_key) ON DELETE CASCADE,
  shard_key INTEGER NOT NULL REFERENCES catalog_lock_acquire_indexed_shards(shard_key) ON DELETE CASCADE,
  language TEXT NOT NULL, owner_fqn TEXT NOT NULL, member TEXT NOT NULL,
  has_receiver INTEGER NOT NULL CHECK(has_receiver IN (0,1))
) STRICT;
CREATE INDEX catalog_lock_acquire_members_shard_family ON catalog_lock_acquire_members(shard_key, language, member, has_receiver, owner_fqn);
-- Durable mutation epochs.
CREATE TRIGGER catalog_semantic_epoch_lock_acquire_indexed_shards_insert AFTER insert ON catalog_lock_acquire_indexed_shards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_lock_acquire_indexed_shards_delete AFTER delete ON catalog_lock_acquire_indexed_shards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_lock_acquire_indexed_shards_update AFTER update ON catalog_lock_acquire_indexed_shards
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_lock_acquire_members_insert AFTER insert ON catalog_lock_acquire_members
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_lock_acquire_members_delete AFTER delete ON catalog_lock_acquire_members
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
CREATE TRIGGER catalog_semantic_epoch_lock_acquire_members_update AFTER update ON catalog_lock_acquire_members
BEGIN UPDATE catalog_semantic_state SET mutation_epoch = mutation_epoch + 1 WHERE singleton = 1; END;
