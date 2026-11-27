-- COMPATIBLE-ADDITIVE: durable Rust manifest-set digest per snapshot.
-- Older readers ignore these tables; older writers fire the AFTER triggers
-- below, marking affected snapshots 'never_computed' (fail closed).

CREATE TABLE rust_workspace_manifest_versions (
  file_version_id INTEGER PRIMARY KEY,
  workspace_id    TEXT    NOT NULL
    CHECK(length(workspace_id) = 64 AND workspace_id NOT GLOB '*[^0-9a-f]*'),
  lang            TEXT    NOT NULL CHECK(lang = 'rust'),
  generation      INTEGER NOT NULL CHECK(generation >= 0),
  input_kind      TEXT    NOT NULL CHECK(input_kind IN ('source', 'configuration')),
  rel_path        TEXT    NOT NULL CHECK(rel_path = 'Cargo.toml' OR rel_path LIKE '%/Cargo.toml'),
  blob_oid        TEXT    NOT NULL
    CHECK(length(blob_oid) = 40 AND blob_oid NOT GLOB '*[^0-9a-f]*'),
  valid_from      INTEGER NOT NULL CHECK(valid_from > 0),
  valid_until     INTEGER CHECK(valid_until IS NULL OR valid_until > valid_from),
  file_present    INTEGER CHECK(file_present IS NULL OR file_present IN (0, 1)),
  UNIQUE(workspace_id, lang, generation, input_kind, rel_path, valid_from),
  FOREIGN KEY(workspace_id, lang, generation, valid_from)
    REFERENCES workspace_revisions(workspace_id, lang, generation, revision)
      ON DELETE CASCADE
) STRICT;

-- FK-leading index for workspace_revisions ON DELETE CASCADE.
CREATE INDEX idx_rust_workspace_manifest_versions_fk
  ON rust_workspace_manifest_versions(workspace_id, lang, generation, valid_from);

-- Indexed active-manifest scan for a Rust revision in binary rel_path order.
CREATE INDEX idx_rust_workspace_manifest_versions_active
  ON rust_workspace_manifest_versions(workspace_id, lang, generation, rel_path, valid_from, valid_until, blob_oid, file_present);

-- Indexed lookup when workspace_input_sources toggles a manifest's retention bit.
CREATE INDEX idx_rust_workspace_manifest_versions_blob
  ON rust_workspace_manifest_versions(blob_oid, workspace_id, lang, generation, valid_from, valid_until);

CREATE TABLE rust_snapshot_manifest_set_digests (
  workspace_id        TEXT    NOT NULL
    CHECK(length(workspace_id) = 64 AND workspace_id NOT GLOB '*[^0-9a-f]*'),
  lang                TEXT    NOT NULL CHECK(lang = 'rust'),
  generation          INTEGER NOT NULL CHECK(generation >= 0),
  revision            INTEGER NOT NULL CHECK(revision > 0),
  state               TEXT    NOT NULL CHECK(state IN ('never_computed', 'computed')),
  manifest_set_digest BLOB
    CHECK((state = 'never_computed' AND manifest_set_digest IS NULL)
       OR (state = 'computed' AND typeof(manifest_set_digest) = 'blob' AND length(manifest_set_digest) = 32)),
  PRIMARY KEY(workspace_id, lang, generation, revision),
  FOREIGN KEY(workspace_id, lang, generation, revision)
    REFERENCES workspace_revisions(workspace_id, lang, generation, revision)
      ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

-- Fail-closed triggers for old binaries / direct SQL mutating workspace_file_versions.
-- Scoped to Rust Cargo.toml rows and relevant columns (excludes definition_inventory_state).
CREATE TRIGGER rust_manifest_set_digests_wfv_insert
AFTER INSERT ON workspace_file_versions
WHEN NEW.lang = 'rust' AND (NEW.rel_path = 'Cargo.toml' OR NEW.rel_path LIKE '%/Cargo.toml')
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE workspace_id = NEW.workspace_id AND lang = 'rust' AND generation = NEW.generation
    AND revision >= NEW.valid_from AND (NEW.valid_until IS NULL OR revision < NEW.valid_until)
    AND state <> 'never_computed';
END;

CREATE TRIGGER rust_manifest_set_digests_wfv_update
AFTER UPDATE OF workspace_id, lang, generation, rel_path, blob_oid, valid_from, valid_until, file_present
ON workspace_file_versions
WHEN (OLD.lang = 'rust' AND (OLD.rel_path = 'Cargo.toml' OR OLD.rel_path LIKE '%/Cargo.toml'))
  OR (NEW.lang = 'rust' AND (NEW.rel_path = 'Cargo.toml' OR NEW.rel_path LIKE '%/Cargo.toml'))
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE state <> 'never_computed'
    AND (
      (OLD.lang = 'rust' AND (OLD.rel_path = 'Cargo.toml' OR OLD.rel_path LIKE '%/Cargo.toml')
       AND workspace_id = OLD.workspace_id AND lang = 'rust' AND generation = OLD.generation
       AND revision >= OLD.valid_from AND (OLD.valid_until IS NULL OR revision < OLD.valid_until))
      OR
      (NEW.lang = 'rust' AND (NEW.rel_path = 'Cargo.toml' OR NEW.rel_path LIKE '%/Cargo.toml')
       AND workspace_id = NEW.workspace_id AND lang = 'rust' AND generation = NEW.generation
       AND revision >= NEW.valid_from AND (NEW.valid_until IS NULL OR revision < NEW.valid_until))
    );
END;

CREATE TRIGGER rust_manifest_set_digests_wfv_delete
AFTER DELETE ON workspace_file_versions
WHEN OLD.lang = 'rust' AND (OLD.rel_path = 'Cargo.toml' OR OLD.rel_path LIKE '%/Cargo.toml')
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE workspace_id = OLD.workspace_id AND lang = 'rust' AND generation = OLD.generation
    AND revision >= OLD.valid_from AND (OLD.valid_until IS NULL OR revision < OLD.valid_until)
    AND state <> 'never_computed';
END;

-- Fail-closed triggers for old binaries / direct SQL mutating workspace_input_sources.
-- Every 'computed' snapshot has an authoritative rust_workspace_manifest_versions mirror
-- (old-binary workspace_file_versions writes already marked affected snapshots 'never_computed'),
-- so drive the lookup from idx_rust_workspace_manifest_versions_blob instead of scanning digests.
CREATE TRIGGER rust_manifest_set_digests_wis_insert
AFTER INSERT ON workspace_input_sources
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE (workspace_id, lang, generation, revision) IN (
    SELECT d.workspace_id, d.lang, d.generation, d.revision
    FROM rust_workspace_manifest_versions AS mv INDEXED BY idx_rust_workspace_manifest_versions_blob
    JOIN rust_snapshot_manifest_set_digests AS d
      ON d.workspace_id = mv.workspace_id
     AND d.lang = 'rust'
     AND d.generation = mv.generation
     AND d.revision >= mv.valid_from
     AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
    WHERE mv.blob_oid = NEW.content_oid
      AND COALESCE(mv.file_present, 1) = 1
      AND d.state <> 'never_computed'
  );
END;

CREATE TRIGGER rust_manifest_set_digests_wis_update
AFTER UPDATE OF content_oid ON workspace_input_sources
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE (workspace_id, lang, generation, revision) IN (
    SELECT d.workspace_id, d.lang, d.generation, d.revision
    FROM rust_workspace_manifest_versions AS mv INDEXED BY idx_rust_workspace_manifest_versions_blob
    JOIN rust_snapshot_manifest_set_digests AS d
      ON d.workspace_id = mv.workspace_id
     AND d.lang = 'rust'
     AND d.generation = mv.generation
     AND d.revision >= mv.valid_from
     AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
    WHERE mv.blob_oid = OLD.content_oid
      AND COALESCE(mv.file_present, 1) = 1
      AND d.state <> 'never_computed'
    UNION
    SELECT d.workspace_id, d.lang, d.generation, d.revision
    FROM rust_workspace_manifest_versions AS mv INDEXED BY idx_rust_workspace_manifest_versions_blob
    JOIN rust_snapshot_manifest_set_digests AS d
      ON d.workspace_id = mv.workspace_id
     AND d.lang = 'rust'
     AND d.generation = mv.generation
     AND d.revision >= mv.valid_from
     AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
    WHERE mv.blob_oid = NEW.content_oid
      AND COALESCE(mv.file_present, 1) = 1
      AND d.state <> 'never_computed'
  );
END;

CREATE TRIGGER rust_manifest_set_digests_wis_delete
AFTER DELETE ON workspace_input_sources
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE (workspace_id, lang, generation, revision) IN (
    SELECT d.workspace_id, d.lang, d.generation, d.revision
    FROM rust_workspace_manifest_versions AS mv INDEXED BY idx_rust_workspace_manifest_versions_blob
    JOIN rust_snapshot_manifest_set_digests AS d
      ON d.workspace_id = mv.workspace_id
     AND d.lang = 'rust'
     AND d.generation = mv.generation
     AND d.revision >= mv.valid_from
     AND (mv.valid_until IS NULL OR d.revision < mv.valid_until)
    WHERE mv.blob_oid = OLD.content_oid
      AND COALESCE(mv.file_present, 1) = 1
      AND d.state <> 'never_computed'
  );
END;

-- Bump workspace_selection_epochs ONLY when digest VALUE or STATE actually changes.
-- No AFTER INSERT trigger: O(1) copy into a brand-new revision must NOT bump epoch.
CREATE TRIGGER workspace_selection_epochs_rust_manifest_set_update
AFTER UPDATE ON rust_snapshot_manifest_set_digests
WHEN (OLD.state IS NOT NEW.state OR OLD.manifest_set_digest IS NOT NEW.manifest_set_digest)
  AND EXISTS (
    SELECT 1 FROM workspace_revisions AS r
    WHERE r.workspace_id = NEW.workspace_id
      AND r.lang = NEW.lang
      AND r.generation = NEW.generation
      AND r.revision = NEW.revision
  )
BEGIN
  INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
  VALUES(NEW.workspace_id, NEW.lang, NEW.generation, NEW.revision, 1)
  ON CONFLICT(workspace_id, lang, generation, revision)
  DO UPDATE SET epoch = workspace_selection_epochs.epoch + 1;
END;

CREATE TRIGGER workspace_selection_epochs_rust_manifest_set_delete
AFTER DELETE ON rust_snapshot_manifest_set_digests
WHEN EXISTS (
  SELECT 1 FROM workspace_revisions AS r
  WHERE r.workspace_id = OLD.workspace_id
    AND r.lang = OLD.lang
    AND r.generation = OLD.generation
    AND r.revision = OLD.revision
)
BEGIN
  INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
  VALUES(OLD.workspace_id, OLD.lang, OLD.generation, OLD.revision, 1)
  ON CONFLICT(workspace_id, lang, generation, revision)
  DO UPDATE SET epoch = workspace_selection_epochs.epoch + 1;
END;
