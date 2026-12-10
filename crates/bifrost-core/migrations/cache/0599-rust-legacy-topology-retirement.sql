-- Retire derived Rust topology bookkeeping after summary-keyed publication.
-- Derived route and frontier caches are cleared; summary versions, gap bytes,
-- roster evidence, and reconciliation state are preserved. The migration
-- runner owns the transaction and verifies foreign keys and schema shape.

-- 1. Empty topology-keyed frontier + all dependent evidence, drop 3 dead v1/v2 tables
-- (zero production readers/writers), and recreate rust_content_frontiers keyed on summary_id.
DROP TABLE rust_frontier_footprints;
DROP TABLE rust_frontier_footprints_v2;
DROP TABLE rust_frontier_readers;

DELETE FROM rust_frontier_footprints_v3;
DELETE FROM rust_frontier_readers_v2;
DELETE FROM rust_frontier_providers;
DELETE FROM rust_frontier_reader_sets;
DELETE FROM rust_content_frontiers;

-- Empty table: DROP + CREATE directly under final name avoids SQLite RENAME quoting.
DROP TABLE rust_content_frontiers;
CREATE TABLE rust_content_frontiers (
    frontier_id INTEGER PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    consumer_unit BLOB NOT NULL CHECK(length(consumer_unit)=32),
    summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
    attested INTEGER NOT NULL CHECK(attested IN (0, 1)),
    raw_input BLOB NOT NULL CHECK(length(raw_input)=32),
    content_key BLOB NOT NULL CHECK(length(content_key)=32),
    derivation_identity BLOB NOT NULL CHECK(length(derivation_identity)=32),
    captured_identities_digest BLOB NOT NULL CHECK(length(captured_identities_digest)=32),
    publication_context BLOB NOT NULL CHECK(length(publication_context)=32),
    provider_count INTEGER NOT NULL CHECK(provider_count>=0),
    reader_count INTEGER NOT NULL CHECK(reader_count>=0),
    key_count INTEGER NOT NULL CHECK(key_count>=0),
    footprint_count INTEGER NOT NULL CHECK(footprint_count>=0),
    UNIQUE(workspace_id,generation,consumer_unit,content_key)
) STRICT;
CREATE INDEX rust_content_frontiers_summary ON rust_content_frontiers(summary_id, consumer_unit, attested, frontier_id);
-- Do not recreate rust_content_frontiers_topology.

-- 2. Clear ALL package-route caches (including rust_package_target_claims and
-- rust_package_unavailable_targets BEFORE rust_package_route_versions — Gate 4 B1!).
DELETE FROM rust_package_route_input_reads;
DELETE FROM rust_package_route_unit_inputs;
DELETE FROM rust_package_route_source_inputs;
DELETE FROM rust_package_route_input_versions;
DELETE FROM rust_package_route_publications;
DELETE FROM rust_package_route_active_attempts;
DELETE FROM rust_package_target_claims;
DELETE FROM rust_package_unavailable_targets;
DELETE FROM rust_package_route_versions;

-- Empty table: DROP + CREATE directly under final name. Keep NO ACTION on summary_id
-- (ON DELETE CASCADE would be fail-open with PreparedPackageInputs::carries) and plain
-- rust_route_unit_summary index (required by foreign_key_lookup_plans.rs).
-- Note: dropping redundant input_kind column is optional to avoid schema-debt enum-check churn.
DROP TABLE rust_package_route_unit_inputs;
CREATE TABLE rust_package_route_unit_inputs (
  unit_input_id INTEGER PRIMARY KEY,
  input_set_id INTEGER NOT NULL,
  workspace_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  unit_key BLOB NOT NULL CHECK(length(unit_key)=32),
  configuration_digest BLOB NOT NULL CHECK(length(configuration_digest)=32),
  summary_id INTEGER REFERENCES resolution_unit_summaries(summary_id),
  walk_input_digest BLOB CHECK(walk_input_digest IS NULL OR length(walk_input_digest)=32),
  CHECK((summary_id IS NOT NULL AND walk_input_digest IS NULL)
     OR (summary_id IS NULL AND walk_input_digest IS NOT NULL)),
  UNIQUE(input_set_id,unit_key),
  UNIQUE(unit_input_id,workspace_id,generation),
  FOREIGN KEY(input_set_id,workspace_id,generation)
    REFERENCES rust_package_route_input_versions(input_set_id,workspace_id,generation) ON DELETE CASCADE
) STRICT;
CREATE INDEX rust_route_unit_summary ON rust_package_route_unit_inputs(summary_id);

-- Rebuild rust_resolution_unit_summary_versions without topology_id while retaining rows
-- (identity retirement via rust-unit-summary-derivation.tokens retires old authority cleanly
-- and GC reclaims it). Recreate all 3 selection-epoch triggers AFTER copy+rename verbatim
-- except dropping OLD.topology_id IS NEW.topology_id from UPDATE's WHEN predicate.
CREATE TABLE rust_resolution_unit_summary_versions_p3 (
  workspace_id TEXT NOT NULL,
  lang TEXT NOT NULL CHECK(lang = 'rust'),
  generation INTEGER NOT NULL CHECK(generation >= 0),
  unit_key BLOB NOT NULL CHECK(typeof(unit_key) = 'blob' AND length(unit_key) = 32),
  profile_digest BLOB NOT NULL DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000'
    CHECK(typeof(profile_digest) = 'blob' AND profile_digest = zeroblob(32)),
  valid_from INTEGER NOT NULL CHECK(valid_from > 0),
  summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
  manifest_file_version_id INTEGER REFERENCES workspace_file_versions(file_version_id),
  PRIMARY KEY(workspace_id, lang, generation, unit_key, valid_from),
  FOREIGN KEY(workspace_id, lang, generation, unit_key, profile_digest, valid_from)
    REFERENCES resolution_unit_summary_versions(workspace_id, lang, generation, unit_key, profile_digest, valid_from)
    ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
INSERT INTO rust_resolution_unit_summary_versions_p3
  (workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,manifest_file_version_id)
SELECT workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,manifest_file_version_id
FROM rust_resolution_unit_summary_versions;
DROP TABLE rust_resolution_unit_summary_versions;
ALTER TABLE rust_resolution_unit_summary_versions_p3 RENAME TO rust_resolution_unit_summary_versions;
CREATE INDEX rust_resolution_unit_summary_versions_gc_manifest_file_version_id
  ON rust_resolution_unit_summary_versions(+manifest_file_version_id)
  WHERE manifest_file_version_id IS NOT NULL AND +manifest_file_version_id IS NOT NULL;
CREATE INDEX rust_resolution_unit_summary_versions_gc_summary_id
  ON rust_resolution_unit_summary_versions(+summary_id) WHERE +summary_id IS NOT NULL;
CREATE INDEX rust_resolution_unit_summary_versions_manifest
  ON rust_resolution_unit_summary_versions(workspace_id,generation,manifest_file_version_id,unit_key,summary_id)
  WHERE manifest_file_version_id IS NOT NULL;
CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_delete
BEFORE DELETE ON rust_resolution_unit_summary_versions
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (v.workspace_id=OLD.workspace_id AND v.lang=OLD.lang AND v.generation=OLD.generation AND v.unit_key=OLD.unit_key AND v.valid_from=OLD.valid_from)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_insert
BEFORE INSERT ON rust_resolution_unit_summary_versions
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND v.workspace_id=NEW.workspace_id AND v.lang=NEW.lang AND v.generation=NEW.generation AND v.unit_key=NEW.unit_key AND v.valid_from=NEW.valid_from
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM rust_resolution_unit_summary_versions AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id AND v.workspace_id=displaced.workspace_id AND v.lang=displaced.lang AND v.generation=displaced.generation AND v.unit_key=displaced.unit_key AND v.valid_from=displaced.valid_from
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.unit_key=NEW.unit_key AND displaced.valid_from=NEW.valid_from
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_update
BEFORE UPDATE ON rust_resolution_unit_summary_versions
WHEN NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key AND OLD.valid_from IS NEW.valid_from AND OLD.summary_id IS NEW.summary_id AND OLD.manifest_file_version_id IS NEW.manifest_file_version_id)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (v.workspace_id=OLD.workspace_id AND v.lang=OLD.lang AND v.generation=OLD.generation AND v.unit_key=OLD.unit_key AND v.valid_from=OLD.valid_from)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND (v.workspace_id=NEW.workspace_id AND v.lang=NEW.lang AND v.generation=NEW.generation AND v.unit_key=NEW.unit_key AND v.valid_from=NEW.valid_from)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM rust_resolution_unit_summary_versions AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id AND v.workspace_id=displaced.workspace_id AND v.lang=displaced.lang AND v.generation=displaced.generation AND v.unit_key=displaced.unit_key AND v.valid_from=displaced.valid_from
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND displaced.workspace_id=NEW.workspace_id AND displaced.lang=NEW.lang AND displaced.generation=NEW.generation AND displaced.unit_key=NEW.unit_key AND displaced.valid_from=NEW.valid_from
 AND NOT (displaced.workspace_id IS OLD.workspace_id AND displaced.lang IS OLD.lang AND displaced.generation IS OLD.generation AND displaced.unit_key IS OLD.unit_key AND displaced.valid_from IS OLD.valid_from)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;



-- 3. Retire the 28 topology tables in child-first order + dependent view.
-- rust_crate_reconciliations stays; rust_feature_discoveries keeps its FK to it.
DROP VIEW rust_crate_broad_placements;
DROP TABLE rust_crate_binding_alternatives;
DROP TABLE rust_crate_binding_blockers;
DROP TABLE rust_crate_binding_provenance;
DROP TABLE rust_crate_container_sources;
DROP TABLE rust_crate_decided_item_macros;
DROP TABLE rust_crate_dependencies;
DROP TABLE rust_crate_exports;
DROP TABLE rust_crate_file_naming;
DROP TABLE rust_crate_gaps;
DROP TABLE rust_crate_glob_imports;
DROP TABLE rust_crate_glob_reexport_routes;
DROP TABLE rust_crate_imports;
DROP TABLE rust_crate_inactive_placements;
DROP TABLE rust_crate_inherent_impls;
DROP TABLE rust_crate_macro_items;
DROP TABLE rust_crate_path_probes;
DROP TABLE rust_crate_public_module_reachability;
DROP TABLE rust_crate_reexport_routes;
DROP TABLE rust_crate_root_references;
DROP TABLE rust_crate_trait_impls;
DROP TABLE rust_crate_unresolved_inherent_impls;
DROP TABLE rust_crate_unresolved_trait_impls;
DROP TABLE rust_crate_versions;
DROP TABLE rust_crate_binding_names;
DROP TABLE rust_crate_container_members;
DROP TABLE rust_crate_binding_owners;
DROP TABLE rust_crate_containers;
DROP TABLE rust_crate_topologies;
-- Delete the 5 dormant SQL files and their registrations/references in code:
-- rust_crate_public_surface{,_aliases,_globs,_inventories,_lookup}.sql

-- 4. Byte-preserving STRICT rowid rebuild of rust_resolution_unit_summary_gaps.
-- Keep PRIMARY KEY(summary_id, gap_kind, subject) (composite FK parent for
-- rust_resolution_unit_summary_gap_references) and detail CHECK.
DROP VIEW rust_resolution_unit_summary_all_gaps;
CREATE TABLE rust_resolution_unit_summary_gaps_p3 (
  summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
  gap_kind TEXT NOT NULL CHECK(length(gap_kind) > 0),
  subject TEXT NOT NULL,
  detail BLOB NOT NULL CHECK(json_valid(detail, 8) AND json_type(detail) = 'object'),
  PRIMARY KEY(summary_id, gap_kind, subject)
) STRICT;
INSERT INTO rust_resolution_unit_summary_gaps_p3(summary_id,gap_kind,subject,detail)
SELECT summary_id,gap_kind,subject,detail FROM rust_resolution_unit_summary_gaps;
DROP TABLE rust_resolution_unit_summary_gaps;
ALTER TABLE rust_resolution_unit_summary_gaps_p3 RENAME TO rust_resolution_unit_summary_gaps;
CREATE INDEX rust_resolution_unit_summary_gaps_subject
  ON rust_resolution_unit_summary_gaps(gap_kind, subject, summary_id);
CREATE VIEW rust_resolution_unit_summary_all_gaps AS
  SELECT summary_id,gap_kind,subject FROM rust_resolution_unit_summary_gaps
  UNION ALL
  SELECT summary_id,gap_kind,subject FROM rust_resolution_unit_summary_public_surface_gaps;

-- Generate current-schema.sql via scripts/generate-cache-schema.py (never hand-edit).
-- decisions.detail compaction stays deferred to P4a-Part-A/P4b.
