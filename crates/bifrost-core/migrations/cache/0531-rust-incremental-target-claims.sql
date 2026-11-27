-- #13926: per-unit ownership projection and dependency-complete package inputs.
-- BREAKING: older writers do not maintain these rows. Registry-derived cache
-- filenames and the exact user_version fence exclude mixed-version writers.
CREATE TABLE rust_workspace_claimed_paths(
  claim_id INTEGER PRIMARY KEY,
  workspace_id TEXT NOT NULL CHECK(length(workspace_id)=64),
  generation INTEGER NOT NULL CHECK(generation>=0),
  unit_key BLOB NOT NULL CHECK(length(unit_key)=32),
  rel_path TEXT NOT NULL,
  derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
  valid_from INTEGER NOT NULL CHECK(valid_from>0),
  valid_until INTEGER CHECK(valid_until IS NULL OR valid_until>=valid_from),
  UNIQUE(workspace_id,generation,unit_key,rel_path,valid_from)
) STRICT;
CREATE UNIQUE INDEX rust_claims_open ON rust_workspace_claimed_paths(workspace_id,generation,unit_key,rel_path) WHERE valid_until IS NULL;
-- Candidate membership never opens authoritative package claim payloads.
CREATE INDEX rust_claims_membership ON rust_workspace_claimed_paths(workspace_id,generation,rel_path,unit_key,valid_from,valid_until,derivation_identity);
CREATE INDEX rust_claims_unit_delta ON rust_workspace_claimed_paths(workspace_id,generation,unit_key,rel_path,valid_from,valid_until,derivation_identity);

-- Carry the route scope into read rows for bounded reverse invalidation.
-- Composite foreign keys keep the indexed scope tied to the owning route.
CREATE UNIQUE INDEX rust_route_version_scope ON rust_package_route_versions(route_set_id,workspace_id,generation);

-- Presence of a unit row certifies its membership even when it claims no paths.
CREATE TABLE rust_package_route_unit_inputs(
  unit_input_id INTEGER PRIMARY KEY,
  route_set_id INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  unit_key BLOB NOT NULL CHECK(length(unit_key)=32),
  configuration_digest BLOB NOT NULL CHECK(length(configuration_digest)=32),
  topology_id INTEGER REFERENCES rust_crate_topologies(topology_id),
  walk_input_digest BLOB CHECK(walk_input_digest IS NULL OR length(walk_input_digest)=32),
  input_kind TEXT NOT NULL CHECK(input_kind IN ('healthy','unavailable')),
  CHECK((input_kind='healthy' AND topology_id IS NOT NULL AND walk_input_digest IS NULL)
     OR (input_kind='unavailable' AND topology_id IS NULL AND walk_input_digest IS NOT NULL)),
  UNIQUE(route_set_id,unit_key),
  UNIQUE(unit_input_id,workspace_id,generation),
  FOREIGN KEY(route_set_id,workspace_id,generation)
    REFERENCES rust_package_route_versions(route_set_id,workspace_id,generation) ON DELETE CASCADE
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
  route_set_id INTEGER NOT NULL REFERENCES rust_package_route_versions(route_set_id) ON DELETE CASCADE,
  rel_path TEXT NOT NULL,
  content_oid TEXT NOT NULL CHECK(length(content_oid)=40),
  input_kind TEXT NOT NULL CHECK(input_kind IN ('source','boundary')),
  owner_manifest TEXT NOT NULL,
  PRIMARY KEY(route_set_id,input_kind,rel_path)
) WITHOUT ROWID, STRICT;
-- Scalar v3 cutoff by one package, without reopening its claims.
CREATE INDEX rust_route_input_selection ON rust_package_route_versions(workspace_id,generation,manifest_path,valid_from,valid_until,derivation_identity,manifest_file_version_id,input_digest);
