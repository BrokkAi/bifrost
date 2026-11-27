-- COMPATIBLE (#11173): additive placement route products.
-- Missing products or a missing revision certificate remain unavailable.
CREATE TABLE rust_placement_root_route_seals (
  summary_id INTEGER NOT NULL
    REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
  rel_path TEXT NOT NULL CHECK(length(rel_path)>0),
  blob_id INTEGER NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
  authority_digest BLOB NOT NULL CHECK(length(authority_digest)=32),
  derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
  interior_digest BLOB NOT NULL CHECK(length(interior_digest)=32),
  placement_digest BLOB NOT NULL CHECK(length(placement_digest)=32),
  placement_count INTEGER NOT NULL CHECK(placement_count>0),
  source_route_count INTEGER NOT NULL CHECK(source_route_count>=0),
  route_count INTEGER NOT NULL CHECK(route_count>=0),
  payload_bytes INTEGER NOT NULL CHECK(payload_bytes>=0),
  PRIMARY KEY(summary_id,rel_path,blob_id,authority_digest)
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_placement_root_route_seals_blob
 ON rust_placement_root_route_seals(blob_id);

CREATE TABLE rust_placement_root_routes (
  summary_id INTEGER NOT NULL,
  rel_path TEXT NOT NULL,
  blob_id INTEGER NOT NULL,
  authority_digest BLOB NOT NULL CHECK(length(authority_digest)=32),
  member_ordinal INTEGER NOT NULL CHECK(member_ordinal>=0),
  module_path TEXT NOT NULL CHECK(module_path='crate' OR module_path LIKE 'crate::%'),
  route_key INTEGER NOT NULL CHECK(route_key>=0),
  reference_source_site INTEGER NOT NULL CHECK(reference_source_site BETWEEN 0 AND 4294967295),
  target_unit_key BLOB NOT NULL CHECK(length(target_unit_key)=32),
  target_module_path TEXT NOT NULL
    CHECK(target_module_path='crate' OR target_module_path LIKE 'crate::%'),
  target_name TEXT NOT NULL CHECK(length(target_name)>0),
  PRIMARY KEY(summary_id,rel_path,blob_id,authority_digest,member_ordinal,
              module_path,route_key,reference_source_site,
              target_unit_key,target_module_path,target_name),
  FOREIGN KEY(summary_id,rel_path,blob_id,authority_digest)
    REFERENCES rust_placement_root_route_seals(summary_id,rel_path,blob_id,authority_digest)
    ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_placement_root_routes_target
 ON rust_placement_root_routes(target_unit_key,target_module_path,target_name,
    authority_digest,summary_id,rel_path,blob_id,reference_source_site,member_ordinal);

CREATE INDEX rust_placement_root_routes_point
 ON rust_placement_root_routes(summary_id,rel_path,blob_id,authority_digest,
    member_ordinal,reference_source_site,module_path,
    target_unit_key,target_module_path,target_name);

CREATE TABLE rust_placement_root_route_publications (
  workspace_id TEXT NOT NULL,
  lang TEXT NOT NULL CHECK(lang='rust'),
  generation INTEGER NOT NULL CHECK(generation>=0),
  revision INTEGER NOT NULL CHECK(revision>0),
  incarnation INTEGER NOT NULL CHECK(incarnation>=0),
  derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
  authority_digest BLOB NOT NULL CHECK(length(authority_digest)=32),
  expected_file_count INTEGER NOT NULL CHECK(expected_file_count>=0),
  PRIMARY KEY(workspace_id,lang,generation,revision),
  FOREIGN KEY(workspace_id,lang,generation,revision)
    REFERENCES workspace_revisions(workspace_id,lang,generation,revision)
    ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_placement_root_route_publications_authority
 ON rust_placement_root_route_publications(authority_digest);
