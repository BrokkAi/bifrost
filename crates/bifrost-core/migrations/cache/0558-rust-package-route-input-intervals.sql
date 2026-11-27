-- #13926: route input history and exact publication coverage.
-- BREAKING: earlier writers cannot maintain these intervals or certify coverage.
-- Preserve authoritative phase-1 outputs and canonical facts; replay derived inputs.
DROP TABLE rust_package_route_input_reads;
DROP TABLE rust_package_route_source_inputs;
DROP TABLE rust_package_route_unit_inputs;
DROP INDEX rust_route_input_selection;
DROP INDEX rust_route_version_scope;
DELETE FROM rust_workspace_claimed_paths;

CREATE TABLE rust_package_route_input_versions(
  input_set_id INTEGER PRIMARY KEY,
  workspace_id TEXT NOT NULL CHECK(length(workspace_id)=64),
  generation INTEGER NOT NULL CHECK(generation>=0),
  manifest_path TEXT NOT NULL,
  manifest_file_version_id INTEGER NOT NULL REFERENCES workspace_file_versions(file_version_id),
  derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
  valid_from INTEGER NOT NULL CHECK(valid_from>0),
  valid_until INTEGER CHECK(valid_until IS NULL OR valid_until>valid_from),
  input_digest BLOB NOT NULL CHECK(length(input_digest)=32),
  UNIQUE(input_set_id,workspace_id,generation)
) STRICT;
CREATE UNIQUE INDEX rust_route_input_selection ON rust_package_route_input_versions(workspace_id,generation,manifest_path,valid_from);
CREATE UNIQUE INDEX rust_route_input_open ON rust_package_route_input_versions(workspace_id,generation,manifest_path) WHERE valid_until IS NULL;
CREATE INDEX rust_route_input_manifest_version ON rust_package_route_input_versions(manifest_file_version_id);

-- Presence of a unit row certifies its membership even when it claims no paths.
CREATE TABLE rust_package_route_unit_inputs(
  unit_input_id INTEGER PRIMARY KEY,
  input_set_id INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  unit_key BLOB NOT NULL CHECK(length(unit_key)=32),
  configuration_digest BLOB NOT NULL CHECK(length(configuration_digest)=32),
  topology_id INTEGER REFERENCES rust_crate_topologies(topology_id),
  walk_input_digest BLOB CHECK(walk_input_digest IS NULL OR length(walk_input_digest)=32),
  input_kind TEXT NOT NULL CHECK(input_kind IN ('healthy','unavailable')),
  CHECK((input_kind='healthy' AND topology_id IS NOT NULL AND walk_input_digest IS NULL)
     OR (input_kind='unavailable' AND topology_id IS NULL AND walk_input_digest IS NOT NULL)),
  UNIQUE(input_set_id,unit_key),
  UNIQUE(unit_input_id,workspace_id,generation),
  FOREIGN KEY(input_set_id,workspace_id,generation)
    REFERENCES rust_package_route_input_versions(input_set_id,workspace_id,generation) ON DELETE CASCADE
) STRICT;
CREATE INDEX rust_route_unit_topology ON rust_package_route_unit_inputs(topology_id);

-- A probe can select several case-colliding paths. Empty selected_path denotes
-- absence; path identities cannot be empty. Content identity is the selected
-- file OID, not a reusable SQLite blob row id.
CREATE TABLE rust_package_route_input_reads(
  unit_input_id INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  rel_path TEXT NOT NULL CHECK(length(rel_path)>0),
  read_kind TEXT NOT NULL CHECK(read_kind IN ('source','candidate')),
  probe_key TEXT NOT NULL,
  selected_path TEXT NOT NULL,
  content_oid TEXT,
  present INTEGER NOT NULL CHECK(present IN (0,1)),
  CHECK((present=0 AND selected_path='' AND content_oid IS NULL)
     OR (present=1 AND length(selected_path)>0 AND content_oid IS NOT NULL AND length(content_oid)=40)),
  PRIMARY KEY(unit_input_id,rel_path,read_kind,selected_path),
  FOREIGN KEY(unit_input_id,workspace_id,generation)
    REFERENCES rust_package_route_unit_inputs(unit_input_id,workspace_id,generation) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
CREATE INDEX rust_route_reads_path ON rust_package_route_input_reads(workspace_id,generation,rel_path,unit_input_id);
CREATE INDEX rust_route_reads_probe ON rust_package_route_input_reads(workspace_id,generation,probe_key,unit_input_id);

CREATE TABLE rust_package_route_source_inputs(
  input_set_id INTEGER NOT NULL REFERENCES rust_package_route_input_versions(input_set_id) ON DELETE CASCADE,
  rel_path TEXT NOT NULL,
  content_oid TEXT NOT NULL CHECK(length(content_oid)=40),
  input_kind TEXT NOT NULL CHECK(input_kind IN ('source','boundary')),
  owner_manifest TEXT NOT NULL,
  PRIMARY KEY(input_set_id,input_kind,rel_path)
) WITHOUT ROWID, STRICT;
CREATE INDEX rust_route_reads_selected ON rust_package_route_input_reads(workspace_id,generation,selected_path,unit_input_id) WHERE present=1;

-- Same-revision retries compare the attempt as well as the marker coordinates.
-- A legacy marker has no attempt until this writer replaces it.
ALTER TABLE rust_crate_reconciliations ADD COLUMN route_publication_attempt BLOB
  CHECK(route_publication_attempt IS NULL OR length(route_publication_attempt)=16);

-- Phase-1 imports have no receipts, including for a previously current marker.
-- Only complete publications can certify coverage. Partial rows record that
-- reconciliation completed with a gap at this revision and producer.
CREATE TABLE rust_package_route_publications(
  workspace_id TEXT NOT NULL,
  lang TEXT NOT NULL DEFAULT 'rust' CHECK(lang='rust'),
  generation INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
  complete INTEGER NOT NULL CHECK(complete IN (0,1)),
  PRIMARY KEY(workspace_id,lang,generation,revision,derivation_identity),
  FOREIGN KEY(workspace_id,lang,generation,revision)
    REFERENCES workspace_revisions(workspace_id,lang,generation,revision) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

-- M6c publishes summaries between topology waves. The live owner has a separate
-- attempt from the completed route marker, so a failed wave cannot move it.
CREATE TABLE rust_package_route_active_attempts(
  workspace_id TEXT NOT NULL,
  lang TEXT NOT NULL DEFAULT 'rust' CHECK(lang='rust'),
  generation INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  incarnation INTEGER NOT NULL,
  attempt_id BLOB NOT NULL CHECK(length(attempt_id)=16),
  PRIMARY KEY(workspace_id,generation),
  FOREIGN KEY(workspace_id,lang,generation,revision)
    REFERENCES workspace_revisions(workspace_id,lang,generation,revision) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

-- Candidate rollback restores the exact completed predecessor marker, when
-- it was usable at the time the candidate opened its first revision.
ALTER TABLE pending_candidate_revisions ADD COLUMN predecessor_rust_route_publication_attempt BLOB
  CHECK(predecessor_rust_route_publication_attempt IS NULL OR length(predecessor_rust_route_publication_attempt)=16);
