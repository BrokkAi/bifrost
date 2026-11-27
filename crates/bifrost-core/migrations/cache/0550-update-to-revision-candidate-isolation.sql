-- #15006 (migration 0550):
-- Store-level candidate isolation and crash recovery for `update_to_revision`.
--
-- COMPATIBLE: additive tables only; older binaries ignore these tables. On open,
-- a current binary advances `workspace_revision_high_water` from any higher
-- live `workspace_revisions.revision` an older writer published, and crash
-- recovery rolls back ONLY explicit rows in `pending_candidate_revisions` whose
-- OS owner lock is free (never inferring candidates from `workspace_heads`).

CREATE TABLE workspace_revision_high_water(
  workspace_id TEXT NOT NULL
    CHECK(length(workspace_id) = 64 AND workspace_id NOT GLOB '*[^0-9a-f]*'),
  lang         TEXT NOT NULL CHECK(length(lang) > 0),
  generation   INTEGER NOT NULL CHECK(generation >= 0),
  high_water   INTEGER NOT NULL CHECK(high_water >= 0),
  PRIMARY KEY(workspace_id, lang, generation)
) WITHOUT ROWID, STRICT;

INSERT OR IGNORE INTO workspace_revision_high_water(
  workspace_id, lang, generation, high_water
)
SELECT workspace_id, lang, generation, MAX(revision)
FROM workspace_revisions
GROUP BY workspace_id, lang, generation;

CREATE TABLE pending_candidate_revisions(
  fence_id                              TEXT NOT NULL CHECK(length(fence_id) > 0),
  workspace_id                          TEXT NOT NULL
    CHECK(length(workspace_id) = 64 AND workspace_id NOT GLOB '*[^0-9a-f]*'),
  lang                                  TEXT NOT NULL CHECK(length(lang) > 0),
  generation                            INTEGER NOT NULL CHECK(generation >= 0),
  predecessor_revision                  INTEGER
    CHECK(predecessor_revision IS NULL OR predecessor_revision > 0),
  min_candidate_revision                INTEGER NOT NULL CHECK(min_candidate_revision > 0),
  predecessor_rust_reconciled_revision  INTEGER
    CHECK(predecessor_rust_reconciled_revision IS NULL OR predecessor_rust_reconciled_revision > 0),
  predecessor_rust_reconciled_derivation BLOB
    CHECK(predecessor_rust_reconciled_derivation IS NULL OR (typeof(predecessor_rust_reconciled_derivation) = 'blob' AND length(predecessor_rust_reconciled_derivation) = 32)),
  owner_lock_name                       TEXT NOT NULL CHECK(length(owner_lock_name) > 0),
  CHECK((predecessor_rust_reconciled_revision IS NULL) = (predecessor_rust_reconciled_derivation IS NULL)),
  PRIMARY KEY(workspace_id, lang, generation)
) WITHOUT ROWID, STRICT;

-- Snapshot of the predecessor's per-generation Rust feature projection tables
-- captured atomically when a pending candidate first opens a Rust revision.
-- A candidate may delete `rust_crate_reconciliations` (cascading these rows) or
-- overwrite them in place; rolling back the pending fence restores them
-- byte-for-byte. Cascaded away when the pending record is deleted on commit or
-- after rollback.
CREATE TABLE pending_candidate_rust_feature_discoveries(
  workspace_id         TEXT NOT NULL,
  lang                 TEXT NOT NULL CHECK(lang = 'rust'),
  generation           INTEGER NOT NULL,
  input_digest         BLOB NOT NULL CHECK(length(input_digest) = 32),
  publication_revision INTEGER NOT NULL CHECK(publication_revision > 0),
  PRIMARY KEY(workspace_id, lang, generation, input_digest),
  FOREIGN KEY(workspace_id, lang, generation)
    REFERENCES pending_candidate_revisions(workspace_id, lang, generation) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE TABLE pending_candidate_rust_feature_projections(
  workspace_id            TEXT NOT NULL,
  lang                    TEXT NOT NULL CHECK(lang = 'rust'),
  generation              INTEGER NOT NULL,
  input_digest            BLOB NOT NULL CHECK(length(input_digest) = 32),
  unit_key                BLOB NOT NULL CHECK(length(unit_key) = 32),
  projection_digest       BLOB NOT NULL CHECK(length(projection_digest) = 32),
  complete                INTEGER NOT NULL CHECK(complete IN (0, 1)),
  reason                  TEXT CHECK(reason IS NULL OR reason = 'activation_not_established'),
  manifest_path           TEXT NOT NULL,
  configuration_directory TEXT NOT NULL,
  CHECK((complete = 1 AND reason IS NULL) OR (complete = 0 AND reason IS NOT NULL)),
  PRIMARY KEY(workspace_id, lang, generation, input_digest, unit_key),
  FOREIGN KEY(workspace_id, lang, generation, input_digest)
    REFERENCES pending_candidate_rust_feature_discoveries(workspace_id, lang, generation, input_digest)
    ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE TABLE pending_candidate_rust_feature_projection_packages(
  workspace_id  TEXT NOT NULL,
  lang          TEXT NOT NULL CHECK(lang = 'rust'),
  generation    INTEGER NOT NULL,
  input_digest  BLOB NOT NULL,
  unit_key      BLOB NOT NULL,
  manifest_path TEXT NOT NULL,
  features      BLOB NOT NULL CHECK(json_valid(features, 8)),
  complete      INTEGER NOT NULL CHECK(complete IN (0, 1)),
  PRIMARY KEY(workspace_id, lang, generation, input_digest, unit_key, manifest_path),
  FOREIGN KEY(workspace_id, lang, generation, input_digest, unit_key)
    REFERENCES pending_candidate_rust_feature_projections(workspace_id, lang, generation, input_digest, unit_key)
    ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
