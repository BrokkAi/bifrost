-- #11173 M6-0, COMPATIBLE: additive walk evidence for Rust unit summaries.
-- Existing summaries have no receipt. A writer records the children and seals
-- the receipt last in the same transaction. Follows 0551.
CREATE TABLE rust_resolution_unit_summary_walk_receipts (
 summary_id INTEGER PRIMARY KEY
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 format_version INTEGER NOT NULL CHECK(format_version=1),
 sealed INTEGER NOT NULL CHECK(sealed=1),
 analysis_epoch TEXT NOT NULL,
 manifest_path TEXT NOT NULL,
 configuration_directory TEXT NOT NULL,
 root_path TEXT NOT NULL,
 compile_role TEXT NOT NULL,
 target_triple TEXT,
 raw_inventory_complete INTEGER NOT NULL CHECK(raw_inventory_complete IN (0,1)),
 broad_target_complete INTEGER NOT NULL CHECK(broad_target_complete IN (0,1)),
 inventory_error TEXT,
 walk_count INTEGER NOT NULL CHECK(walk_count >= 0),
 occurrence_count INTEGER NOT NULL CHECK(occurrence_count >= 0),
 scope_count INTEGER NOT NULL CHECK(scope_count >= 0),
 question_count INTEGER NOT NULL CHECK(question_count >= 0),
 result_count INTEGER NOT NULL CHECK(result_count >= 0),
 dependency_count INTEGER NOT NULL CHECK(dependency_count >= 0),
 dropped_edge_count INTEGER NOT NULL CHECK(dropped_edge_count >= 0),
 -- The question digest covers both questions and their results.
 walk_digest BLOB NOT NULL CHECK(length(walk_digest)=32),
 occurrence_digest BLOB NOT NULL CHECK(length(occurrence_digest)=32),
 module_scope_digest BLOB NOT NULL CHECK(length(module_scope_digest)=32),
 enum_scope_digest BLOB NOT NULL CHECK(length(enum_scope_digest)=32),
 question_digest BLOB NOT NULL CHECK(length(question_digest)=32),
 dependency_digest BLOB NOT NULL CHECK(length(dependency_digest)=32),
 dropped_edge_digest BLOB NOT NULL CHECK(length(dropped_edge_digest)=32),
 -- The receipt seal covers the scalars and the family digests in this order.
 witness_seal BLOB NOT NULL CHECK(length(witness_seal)=32)
) STRICT;

CREATE TABLE rust_resolution_unit_summary_walk_rows (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 walk_ordinal INTEGER NOT NULL CHECK(walk_ordinal >= 0),
 module_path TEXT NOT NULL CHECK(length(module_path) > 0),
 rel_path TEXT CHECK(rel_path IS NULL OR length(rel_path) > 0),
 parent_module_path TEXT,
 placement TEXT NOT NULL CHECK(placement IN
   ('root','inline','mod_declaration','path_attribute','include')),
 activation INTEGER NOT NULL CHECK(activation IN (-1,0,1)),
 frontier INTEGER NOT NULL CHECK(frontier IN (0,1)),
 depth_capped INTEGER NOT NULL CHECK(depth_capped IN (0,1)),
 scope_surface_ordinal INTEGER CHECK(scope_surface_ordinal >= 0),
 source_oid TEXT CHECK(length(source_oid)=40 AND source_oid NOT GLOB '*[^0-9a-f]*'),
 parse_variant BLOB CHECK(length(parse_variant) IN (0,32)),
 attachment TEXT NOT NULL CHECK(attachment IN
   ('unplaced','no_blob','no_manifest','building','complete')),
 mount_oid TEXT CHECK(length(mount_oid)=40 AND mount_oid NOT GLOB '*[^0-9a-f]*'),
 mount_start INTEGER CHECK(mount_start >= 0),
 multiplicity INTEGER NOT NULL CHECK(multiplicity > 0),
 PRIMARY KEY(summary_id,walk_ordinal),
 CHECK((rel_path IS NULL) = (source_oid IS NULL)),
 CHECK((attachment='unplaced') = (source_oid IS NULL)),
 CHECK((attachment IN ('no_manifest','building','complete')) = (parse_variant IS NOT NULL)),
 CHECK((placement='inline') = (scope_surface_ordinal IS NOT NULL)),
 CHECK((mount_oid IS NULL) = (mount_start IS NULL)),
 CHECK(placement NOT IN ('root','inline') OR mount_oid IS NULL),
 CHECK(placement <> 'include' OR activation <> 1 OR depth_capped <> 0 OR mount_oid IS NULL)
) WITHOUT ROWID, STRICT;

CREATE TABLE rust_resolution_unit_summary_walk_occurrences (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 placement_ordinal INTEGER NOT NULL CHECK(placement_ordinal >= 0),
 walk_ordinal INTEGER NOT NULL CHECK(walk_ordinal >= 0),
 parent_placement_ordinal INTEGER CHECK(parent_placement_ordinal >= 0),
 rel_path TEXT CHECK(rel_path IS NULL OR length(rel_path) > 0),
 path_role TEXT NOT NULL CHECK(path_role IN ('declared','include')),
 source_site_kind TEXT NOT NULL CHECK(source_site_kind IN
   ('root','module_declaration','include_invocation')),
 declaring_path TEXT CHECK(declaring_path IS NULL OR length(declaring_path) > 0),
 declaring_role TEXT CHECK(declaring_role IN ('declared','include')),
 source_site_surface_ordinal INTEGER CHECK(source_site_surface_ordinal >= 0),
 depth INTEGER NOT NULL CHECK(depth BETWEEN 0 AND 256),
 activation INTEGER NOT NULL CHECK(activation IN (-1,0,1)),
 PRIMARY KEY(summary_id,placement_ordinal),
 FOREIGN KEY(summary_id,walk_ordinal)
   REFERENCES rust_resolution_unit_summary_walk_rows(summary_id,walk_ordinal) ON DELETE CASCADE,
 FOREIGN KEY(summary_id,parent_placement_ordinal)
   REFERENCES rust_resolution_unit_summary_walk_occurrences(summary_id,placement_ordinal)
   DEFERRABLE INITIALLY DEFERRED,
 CHECK((source_site_kind='root') = (parent_placement_ordinal IS NULL)),
 CHECK((source_site_kind='root') = (declaring_path IS NULL)),
 CHECK((source_site_kind='root') = (declaring_role IS NULL)),
 CHECK((source_site_kind='root') = (source_site_surface_ordinal IS NULL)),
 CHECK((path_role='include') = (source_site_kind='include_invocation')),
 CHECK((depth=0) = (parent_placement_ordinal IS NULL)),
 CHECK(parent_placement_ordinal IS NULL OR parent_placement_ordinal < placement_ordinal)
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_summary_walk_occurrences_by_group
 ON rust_resolution_unit_summary_walk_occurrences(summary_id,walk_ordinal);
CREATE INDEX rust_summary_walk_occurrences_by_parent
 ON rust_resolution_unit_summary_walk_occurrences(summary_id,parent_placement_ordinal);
-- Also supplies the exact placement authority referenced by scopes.
CREATE UNIQUE INDEX rust_summary_walk_occurrences_by_path_role
 ON rust_resolution_unit_summary_walk_occurrences(summary_id,rel_path,path_role,placement_ordinal);
CREATE UNIQUE INDEX rust_summary_walk_occurrences_include_invocation
 ON rust_resolution_unit_summary_walk_occurrences
 (summary_id,parent_placement_ordinal,declaring_path,declaring_role,source_site_surface_ordinal)
 WHERE source_site_kind='include_invocation';

CREATE TABLE rust_resolution_unit_summary_dependencies (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
 extern_name TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('normal','dev','build')),
 assigned_key BLOB CHECK(length(assigned_key)=32),
 availability TEXT NOT NULL CHECK(availability IN ('published','unpublished','unsupported_manifest','unassigned')),
 PRIMARY KEY(summary_id,ordinal),
 CHECK((assigned_key IS NULL) = (availability='unassigned'))
) WITHOUT ROWID, STRICT;

CREATE TABLE rust_resolution_unit_summary_dropped_edges (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
 from_manifest TEXT NOT NULL,
 to_manifest TEXT NOT NULL,
 extern_name TEXT NOT NULL,
 PRIMARY KEY(summary_id,ordinal)
) WITHOUT ROWID, STRICT;

CREATE TABLE rust_resolution_unit_summary_path_questions (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 question_ordinal INTEGER NOT NULL CHECK(question_ordinal >= 0),
 phase TEXT NOT NULL CHECK(phase IN ('root','walk','naming')),
 question_kind TEXT NOT NULL CHECK(question_kind IN ('exact','fold')),
 question_key TEXT NOT NULL,
 -- NULL identifies a question owned by the unit root.
 placement_ordinal INTEGER CHECK(placement_ordinal >= 0),
 classification TEXT NOT NULL CHECK(classification IN ('absent','covered','unavailable')),
 PRIMARY KEY(summary_id,question_ordinal),
 FOREIGN KEY(summary_id,placement_ordinal)
   REFERENCES rust_resolution_unit_summary_walk_occurrences(summary_id,placement_ordinal)
   ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_summary_path_questions_reverse
 ON rust_resolution_unit_summary_path_questions(question_kind,question_key,phase,summary_id,question_ordinal);
CREATE INDEX rust_summary_path_questions_by_placement
 ON rust_resolution_unit_summary_path_questions(summary_id,placement_ordinal);

CREATE TABLE rust_resolution_unit_summary_path_question_results (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 phase TEXT NOT NULL CHECK(phase IN ('root','walk','naming')),
 question_kind TEXT NOT NULL CHECK(question_kind IN ('exact','fold')),
 question_key TEXT NOT NULL,
 exact_path TEXT NOT NULL,
 PRIMARY KEY(summary_id,phase,question_kind,question_key,exact_path)
) WITHOUT ROWID, STRICT;

CREATE TABLE rust_resolution_unit_summary_walk_scopes (
 summary_id INTEGER NOT NULL
   REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
 rel_path TEXT NOT NULL CHECK(length(rel_path) > 0),
 source_role TEXT NOT NULL CHECK(source_role IN ('declared','include')),
 placement_ordinal INTEGER NOT NULL CHECK(placement_ordinal >= 0),
 scope_ordinal INTEGER NOT NULL CHECK(scope_ordinal >= 0),
 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('module','enum')),
 source_oid TEXT NOT NULL CHECK(length(source_oid)=40 AND source_oid NOT GLOB '*[^0-9a-f]*'),
 parse_variant BLOB NOT NULL CHECK(length(parse_variant) IN (0,32)),
 scope_surface_ordinal INTEGER CHECK(scope_surface_ordinal >= 0),
 parent_rel_path TEXT CHECK(length(parent_rel_path) > 0),
 parent_source_role TEXT CHECK(parent_source_role IN ('declared','include')),
 parent_placement_ordinal INTEGER CHECK(parent_placement_ordinal >= 0),
 parent_scope_ordinal INTEGER CHECK(parent_scope_ordinal >= 0),
 PRIMARY KEY(summary_id,rel_path,source_role,placement_ordinal,scope_ordinal),
 FOREIGN KEY(summary_id,rel_path,source_role,placement_ordinal)
   REFERENCES rust_resolution_unit_summary_walk_occurrences(summary_id,rel_path,path_role,placement_ordinal)
   ON DELETE CASCADE,
 FOREIGN KEY(summary_id,parent_rel_path,parent_source_role,parent_placement_ordinal,parent_scope_ordinal)
   REFERENCES rust_resolution_unit_summary_walk_scopes(summary_id,rel_path,source_role,placement_ordinal,scope_ordinal)
   ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
 CHECK((parent_scope_ordinal IS NULL) = (parent_rel_path IS NULL)),
 CHECK((parent_scope_ordinal IS NULL) = (parent_source_role IS NULL)),
 CHECK((parent_scope_ordinal IS NULL) = (parent_placement_ordinal IS NULL)),
 CHECK((scope_kind='module') = (scope_ordinal=0)),
 CHECK(scope_kind <> 'module' OR parent_placement_ordinal IS NULL
   OR parent_placement_ordinal < placement_ordinal),
 CHECK(scope_kind<>'enum' OR (
   parent_placement_ordinal IS placement_ordinal AND parent_scope_ordinal IS 0
   AND parent_rel_path IS rel_path AND parent_source_role IS source_role
 ))
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_summary_walk_scopes_by_placement
 ON rust_resolution_unit_summary_walk_scopes(summary_id,placement_ordinal);
CREATE INDEX rust_summary_walk_scopes_by_parent
 ON rust_resolution_unit_summary_walk_scopes
 (summary_id,parent_rel_path,parent_source_role,parent_placement_ordinal,parent_scope_ordinal);

-- Walk rows own their occurrences and scopes; path questions and their deduplicated results are cleared together.
CREATE TRIGGER invalidate_rust_summary_walk_receipt
AFTER UPDATE ON resolution_unit_summaries
WHEN NEW.unit_kind = 'rust_crate'
BEGIN
 DELETE FROM rust_resolution_unit_summary_walk_receipts WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_path_questions WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_path_question_results WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_walk_rows WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_dependencies WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_dropped_edges WHERE summary_id=NEW.summary_id;
END;
