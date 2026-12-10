CREATE TABLE catalog_activation_prepared(
  scope_id TEXT NOT NULL,
  attempt_id BLOB NOT NULL CHECK(length(attempt_id) = 16),
  manifest_digest TEXT NOT NULL REFERENCES catalog_packs(manifest_digest) ON DELETE CASCADE,
  source_kind TEXT NOT NULL CHECK(source_kind IN ('installed', 'generated', 'pre_shipped', 'workspace_produced')),
  source_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(scope_id, attempt_id, manifest_digest)
) STRICT;
CREATE INDEX catalog_activation_prepared_manifest ON catalog_activation_prepared(manifest_digest);
CREATE INDEX catalog_activation_prepared_scope_expiry ON catalog_activation_prepared(scope_id, expires_at);

CREATE TABLE catalog_activation_publication(
  scope_id TEXT PRIMARY KEY,
  store_lineage BLOB,
  store_generation INTEGER NOT NULL,
  active_set_digest TEXT NOT NULL CHECK(length(active_set_digest) = 64 AND active_set_digest NOT GLOB '*[^0-9a-f]*'),
  CHECK((store_lineage IS NULL AND store_generation = 0) OR
        (store_lineage IS NOT NULL AND length(store_lineage) = 16 AND store_generation >= 1))
) STRICT;
