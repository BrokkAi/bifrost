-- BREAKING (#13570 slice b). Closed summary versions become reclaimable, so
-- this schema carries state that an older binary does not honor: leases are
-- files beside the database, `workspace_revisions.retiring` marks a revision
-- collection is about to retire, and a summary or topology header can be in
-- the new `reclaiming` publication state with a tombstone digest. An older
-- binary would read or republish rows in those states. It cannot reach them:
-- the store file is named by this migration's version
-- (`bifrost_cache.v<version>.db`), so an older binary opens its own file, and
-- a file whose user_version exceeds what a binary knows is refused with
-- DatabaseTooFarAhead. No derived product changes meaning, so no cache
-- identity lever moves.
--
-- The two header tables are rebuilt with AUTOINCREMENT so that deleting the
-- highest id cannot hand the same id to a later header while some memo still
-- names the old one. The rebuild never renames: the selection-epoch triggers
-- of other tables name these tables in their bodies, and a rename re-parses
-- them while the table is missing. The rows are staged in TEMP tables, the
-- headers are dropped and created again under their own names, and the
-- triggers that belonged to the dropped tables are recreated last. Migration
-- runs with foreign keys off, so the child rows are untouched, and the
-- migration's foreign_key_check proves they still match.
CREATE TEMP TABLE reclaim_stage_summaries AS SELECT * FROM resolution_unit_summaries;
CREATE TEMP TABLE reclaim_stage_topologies AS SELECT * FROM rust_crate_topologies;
DROP TABLE resolution_unit_summaries;

CREATE TABLE resolution_unit_summaries (
  summary_id          INTEGER PRIMARY KEY AUTOINCREMENT,
  lang                TEXT NOT NULL CHECK(length(lang) > 0),
  unit_kind           TEXT NOT NULL CHECK(unit_kind IN ('go_package', 'rust_crate', 'jvm_source_set', 'python_environment')),
  unit_key            BLOB NOT NULL CHECK(typeof(unit_key) = 'blob' AND length(unit_key) = 32),
  summary_digest      BLOB NOT NULL UNIQUE
    CHECK(typeof(summary_digest) = 'blob' AND length(summary_digest) = 32),
  producer_epoch      TEXT NOT NULL CHECK(length(producer_epoch) > 0),
  derivation_identity BLOB NOT NULL CHECK(typeof(derivation_identity)='blob' AND length(derivation_identity)=32),
  complete            INTEGER NOT NULL CHECK(complete IN (0, 1)),
  member_count        INTEGER NOT NULL DEFAULT 0 CHECK(member_count >= 0),
  export_count        INTEGER NOT NULL DEFAULT 0 CHECK(export_count >= 0),
  import_count        INTEGER NOT NULL DEFAULT 0 CHECK(import_count >= 0),
  output_digest       BLOB
    CHECK(output_digest IS NULL OR (typeof(output_digest) = 'blob' AND length(output_digest) = 32)),
  -- `reclaiming`: collection unbound this header and is deleting its children
  -- in bounded batches. The digest is a per-id tombstone and the output
  -- digest is NULL, so no writer reuses the header and no dedup finds it.
  publication_state   TEXT NOT NULL CHECK(publication_state IN ('building', 'complete', 'reclaiming')),
  lookup_digest BLOB NOT NULL
    DEFAULT X'0000000000000000000000000000000000000000000000000000000000000000'
    CHECK(typeof(lookup_digest) = 'blob' AND length(lookup_digest) = 32),
  interface_digest BLOB CHECK(interface_digest IS NULL OR length(interface_digest) = 32),
  consumed_count INTEGER CHECK(consumed_count IS NULL OR consumed_count >= 0),
  CHECK((publication_state = 'complete') = (output_digest IS NOT NULL))
) STRICT;
INSERT INTO resolution_unit_summaries(
  summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
  derivation_identity, complete, member_count, export_count, import_count,
  output_digest, publication_state, lookup_digest, interface_digest, consumed_count)
SELECT summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch,
  derivation_identity, complete, member_count, export_count, import_count,
  output_digest, publication_state, lookup_digest, interface_digest, consumed_count
FROM temp.reclaim_stage_summaries ORDER BY summary_id;

DROP TABLE rust_crate_topologies;
CREATE TABLE rust_crate_topologies(
  topology_id           INTEGER PRIMARY KEY AUTOINCREMENT,
  topology_digest       BLOB NOT NULL UNIQUE
    CHECK(typeof(topology_digest) = 'blob' AND length(topology_digest) = 32),
  crate_key             BLOB NOT NULL
    CHECK(typeof(crate_key) = 'blob' AND length(crate_key) = 32),
  producer_epoch        TEXT NOT NULL CHECK(length(producer_epoch) > 0),
  target_kind           TEXT NOT NULL CHECK(target_kind IN
    ('lib', 'bin', 'test', 'example', 'bench', 'build', 'detached')),
  crate_name            TEXT NOT NULL CHECK(length(crate_name) > 0),
  edition               TEXT NOT NULL CHECK(edition IN ('2015', '2018', '2021', '2024')),
  -- The crate's implicit prelude: `std`, `core` under `#![no_std]`, or none
  -- under `#![no_core]` (which wins over `no_std`), read from the crate root
  -- file's `source_rust_inner_attributes`.
  prelude               TEXT NOT NULL CHECK(prelude IN ('std', 'core', 'none')),
  -- the cfg set as a JSON array of atoms: ["test", "unix", "feature=\"serde\""];
  -- read whole by the cfg evaluator at derivation, never joined
  cfg_atoms             BLOB NOT NULL CHECK(json_valid(cfg_atoms, 8) AND json_type(cfg_atoms) = 'array'),
  inventory_complete    INTEGER NOT NULL CHECK(inventory_complete IN (0, 1)),
  export_surface_digest BLOB
    CHECK(export_surface_digest IS NULL OR
          (typeof(export_surface_digest) = 'blob' AND length(export_surface_digest) = 32)),
  -- `reclaiming`: see resolution_unit_summaries.publication_state.
  publication_state     TEXT NOT NULL CHECK(publication_state IN ('building', 'complete', 'reclaiming')),
  broad_complete        INTEGER NOT NULL DEFAULT 0 CHECK(broad_complete IN (0,1)),
  extern_prelude_open INTEGER NOT NULL DEFAULT 1 CHECK(extern_prelude_open IN (0, 1)),
  broad_partial_scope TEXT NOT NULL DEFAULT 'none'
    CHECK(broad_partial_scope IN ('none', 'manifest', 'global')),
  workspace_root_dir TEXT NOT NULL DEFAULT '',
  CHECK((publication_state = 'complete') = (export_surface_digest IS NOT NULL))
) STRICT;
INSERT INTO rust_crate_topologies(
  topology_id, topology_digest, crate_key, producer_epoch, target_kind,
  crate_name, edition, prelude, cfg_atoms, inventory_complete,
  export_surface_digest, publication_state, broad_complete, extern_prelude_open,
  broad_partial_scope, workspace_root_dir)
SELECT topology_id, topology_digest, crate_key, producer_epoch, target_kind,
  crate_name, edition, prelude, cfg_atoms, inventory_complete,
  export_surface_digest, publication_state, broad_complete, extern_prelude_open,
  broad_partial_scope, workspace_root_dir
FROM temp.reclaim_stage_topologies ORDER BY topology_id;
DROP TABLE temp.reclaim_stage_summaries;
DROP TABLE temp.reclaim_stage_topologies;

CREATE INDEX resolution_unit_summaries_lookup
  ON resolution_unit_summaries(lookup_digest);
CREATE INDEX rust_crate_topologies_crate_key ON rust_crate_topologies(crate_key, topology_id);
CREATE INDEX rust_crate_topologies_name_kind
  ON rust_crate_topologies(crate_name, target_kind, topology_id);

CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_delete
BEFORE DELETE ON resolution_unit_summaries
WHEN OLD.lang='rust'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r ON r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_insert
BEFORE INSERT ON resolution_unit_summaries
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r ON r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE NEW.lang='rust' AND v.lang='rust' AND v.summary_id=NEW.summary_id
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r ON r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.lang='rust' AND v.lang='rust'
 AND (displaced.summary_id=NEW.summary_id OR displaced.summary_digest=NEW.summary_digest)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_update
BEFORE UPDATE ON resolution_unit_summaries
WHEN NOT (OLD.summary_id IS NEW.summary_id AND OLD.summary_digest IS NEW.summary_digest AND OLD.lang IS NEW.lang AND OLD.unit_kind IS NEW.unit_kind AND OLD.producer_epoch IS NEW.producer_epoch AND OLD.derivation_identity IS NEW.derivation_identity AND OLD.publication_state IS NEW.publication_state)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r ON r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r ON r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r ON r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.lang='rust' AND v.lang='rust'
 AND (displaced.summary_id=NEW.summary_id OR displaced.summary_digest=NEW.summary_digest)
 AND NOT (displaced.summary_id IS OLD.summary_id)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

-- 0 = live. 1 = marked by a collection whose lease rescan has not finished; a
-- lease seen by that rescan clears it back to 0. 2 = retired: the rescan
-- finished without seeing a lease, so collection may already have pruned the
-- closed rows only this revision selected, and no later lease can clear it. A
-- reader refuses any value but 0.
ALTER TABLE workspace_revisions
  ADD COLUMN retiring INTEGER NOT NULL DEFAULT 0 CHECK(retiring IN (0, 1, 2));

-- Closed versions are the rows collection reclaims; the opportunistic trigger
-- asks whether any exist, which these answer from an empty index when none do.
CREATE INDEX resolution_unit_summary_versions_closed
  ON resolution_unit_summary_versions(workspace_id, lang, generation, valid_from, valid_until)
  WHERE valid_until IS NOT NULL;
CREATE INDEX rust_crate_versions_closed
  ON rust_crate_versions(workspace_id, lang, generation, valid_from, valid_until)
  WHERE valid_until IS NOT NULL;
CREATE INDEX rust_workspace_manifest_versions_closed
  ON rust_workspace_manifest_versions(valid_until)
  WHERE valid_until IS NOT NULL;
CREATE INDEX rust_package_route_input_versions_closed
    ON rust_package_route_input_versions(valid_until) WHERE valid_until IS NOT NULL;

-- A closed manifest only affects its own interval. Keep the upper limit in
-- the primary-key seek so collection never walks newer snapshots.
DROP TRIGGER IF EXISTS rust_manifest_set_digests_wfv_delete;
CREATE TRIGGER rust_manifest_set_digests_wfv_delete_open
AFTER DELETE ON workspace_file_versions
WHEN OLD.valid_until IS NULL AND OLD.lang = 'rust'
  AND (OLD.rel_path = 'Cargo.toml' OR OLD.rel_path LIKE '%/Cargo.toml')
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE workspace_id = OLD.workspace_id AND lang = 'rust' AND generation = OLD.generation
    AND revision >= OLD.valid_from
    AND state <> 'never_computed';
END;

CREATE TRIGGER rust_manifest_set_digests_wfv_delete_closed
AFTER DELETE ON workspace_file_versions
WHEN OLD.valid_until IS NOT NULL AND OLD.lang = 'rust'
  AND (OLD.rel_path = 'Cargo.toml' OR OLD.rel_path LIKE '%/Cargo.toml')
BEGIN
  UPDATE rust_snapshot_manifest_set_digests
  SET state = 'never_computed', manifest_set_digest = NULL
  WHERE workspace_id = OLD.workspace_id AND lang = 'rust' AND generation = OLD.generation
    AND revision >= OLD.valid_from AND revision < OLD.valid_until
    AND state <> 'never_computed';
END;

-- Collection and its opportunistic trigger ask whether a header is mid-reclaim;
-- these answer that from an empty index when none is.
CREATE INDEX resolution_unit_summaries_reclaiming
  ON resolution_unit_summaries(summary_id)
  WHERE publication_state = 'reclaiming';
CREATE INDEX rust_crate_topologies_reclaiming
  ON rust_crate_topologies(topology_id)
  WHERE publication_state = 'reclaiming';

-- Captured Go publication identities outlive closed intervals. Never reuse an
-- id after GC; the reader also checks its digest, domain and interval.
CREATE TEMP TABLE reclaim_stage_go_context_publications AS SELECT * FROM go_context_publications;
DROP TABLE go_context_publications;
CREATE TABLE go_context_publications (
  context_id INTEGER PRIMARY KEY AUTOINCREMENT,
  selection_id INTEGER NOT NULL REFERENCES go_context_selections(selection_id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL,
  lang TEXT NOT NULL CHECK(lang = 'go'),
  generation INTEGER NOT NULL CHECK(generation >= 0),
  valid_from INTEGER NOT NULL CHECK(valid_from > 0),
  valid_until INTEGER CHECK(valid_until IS NULL OR valid_until >= valid_from),
  -- Reconciliation-only validity key; answer paths use the interval, never this digest.
  input_digest BLOB NOT NULL CHECK(length(input_digest) = 32),
  publication_digest BLOB NOT NULL CHECK(length(publication_digest) = 32),
  complete INTEGER NOT NULL CHECK(complete IN (0, 1)),
  gaps BLOB NOT NULL CHECK(json_valid(gaps, 8) AND json_type(gaps) = 'array'),
  FOREIGN KEY(workspace_id, lang, generation, valid_from)
    REFERENCES workspace_revisions(workspace_id, lang, generation, revision) ON DELETE CASCADE
) STRICT;
INSERT INTO go_context_publications SELECT * FROM temp.reclaim_stage_go_context_publications;
DROP TABLE temp.reclaim_stage_go_context_publications;
CREATE UNIQUE INDEX go_context_publications_open ON go_context_publications(selection_id) WHERE valid_until IS NULL;
CREATE INDEX go_context_publications_revision ON go_context_publications(workspace_id, lang, generation, valid_from);
CREATE INDEX go_context_publications_selection_interval ON go_context_publications(selection_id, valid_from, valid_until);

-- Reclaiming a header nulls the ON DELETE SET NULL pointers that live
-- summaries' consumed rows hold at it, in bounded batches. Without this index
-- each batch (and SQLite's own SET NULL action) scans the whole table; nulled
-- rows leave the partial index, so every batch starts at the next referrer.
CREATE INDEX resolution_unit_summary_consumed_units_consumed
  ON resolution_unit_summary_consumed_units(+consumed_summary_id)
  WHERE consumed_summary_id IS NOT NULL AND +consumed_summary_id IS NOT NULL;

-- Collection sets and clears `retiring` on revisions that a reader may hold. The
-- trigger that discards a revision's completeness certificate on any update
-- would strip the certificate from a revision a reader just leased, and its
-- answers would degrade to incomplete. It depends only on the revision's
-- identity, so it fires only when an identity column is assigned.
DROP TRIGGER selected_set_completeness_workspace_revisions_update;
CREATE TRIGGER selected_set_completeness_workspace_revisions_update
BEFORE UPDATE OF workspace_id, lang, generation, revision ON workspace_revisions
BEGIN
 DELETE FROM workspace_selected_set_completeness WHERE workspace_id=OLD.workspace_id AND lang=OLD.lang AND generation=OLD.generation AND (revision=OLD.revision);
 DELETE FROM workspace_selected_set_completeness WHERE workspace_id=NEW.workspace_id AND lang=NEW.lang AND generation=NEW.generation AND (revision=NEW.revision);
END;

-- Closed file-version pruning probes this NO ACTION referrer by file id alone.
CREATE INDEX rust_crate_versions_manifest_file_version
  ON rust_crate_versions(+manifest_file_version_id)
  WHERE manifest_file_version_id IS NOT NULL AND +manifest_file_version_id IS NOT NULL;

-- GC-only FK/anchor indexes must be expression-keyed (or partial on a GC-only
-- lifecycle state) so ordinary reader equalities cannot select them. Unary +
-- preserves the stored value, unlike a numeric cast, but SQLite matches it only
-- to explicit GC expressions. A +key IS NOT NULL partial predicate also
-- prevents a reader from scanning the expression index as a covering index.
-- Even ordinary key IS NOT NULL partial indexes are available
-- to reader equalities, so nullable FK indexes need this expression fence too.
-- cache_gc_reclaim::gc_column supplies the matching expression and non-null
-- predicate. SQLite's implicit FK actions retain their pre-0563 access paths;
-- only the explicit, bounded GC walk uses these additional seeks.
CREATE INDEX csharp_project_references_gc_target_compilation_id
  ON csharp_project_references(+target_compilation_id)
  WHERE +target_compilation_id IS NOT NULL;
CREATE INDEX jvm_context_gaps_gc_input_file_version_id
  ON jvm_context_gaps(+input_file_version_id)
  WHERE input_file_version_id IS NOT NULL AND +input_file_version_id IS NOT NULL;
CREATE INDEX jvm_projects_gc_pom_file_version_id
  ON jvm_projects(+pom_file_version_id)
  WHERE +pom_file_version_id IS NOT NULL;
CREATE INDEX jvm_source_root_files_gc_source_file_version_id
  ON jvm_source_root_files(+source_file_version_id)
  WHERE +source_file_version_id IS NOT NULL;
CREATE INDEX rust_crate_binding_owners_gc_parent_owner_id
  ON rust_crate_binding_owners(+parent_owner_id)
  WHERE parent_owner_id IS NOT NULL AND +parent_owner_id IS NOT NULL;
CREATE INDEX rust_resolution_unit_summary_versions_gc_manifest_file_version_id
  ON rust_resolution_unit_summary_versions(+manifest_file_version_id)
  WHERE manifest_file_version_id IS NOT NULL AND +manifest_file_version_id IS NOT NULL;
CREATE INDEX rust_resolution_unit_summary_versions_gc_summary_id
  ON rust_resolution_unit_summary_versions(+summary_id)
  WHERE +summary_id IS NOT NULL;

-- The shared payload walk selects retired revision roots repeatedly between
-- batches, just as header walks select their reclaiming partial indexes.
CREATE INDEX workspace_revisions_retired
  ON workspace_revisions(workspace_id, lang, generation, revision)
  WHERE retiring = 2;

-- Anchor guards must seek the complete revision key, not a workspace bucket.
-- Both open and closed intervals can anchor a parent, so no narrower partial
-- predicate is safe; expression keys isolate these seeks from live readers.
CREATE INDEX workspace_file_versions_gc_revision_anchor
  ON workspace_file_versions(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;
CREATE INDEX workspace_source_refusals_gc_revision_anchor
  ON workspace_source_refusals(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;
CREATE INDEX csharp_compilation_members_gc_revision_anchor
  ON csharp_compilation_members(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;
CREATE INDEX csharp_compilation_using_coverage_gc_revision_anchor
  ON csharp_compilation_using_coverage(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;
CREATE INDEX csharp_global_using_extent_gc_revision_anchor
  ON csharp_global_using_extent(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;

-- Logical interval-origin references need the same isolated seek as FK roots.
CREATE INDEX go_context_publications_gc_origin
  ON go_context_publications(+workspace_id, lang, generation, valid_from)
  WHERE +workspace_id IS NOT NULL;

-- Captured set IDs must never address a later publication after GC. Both
-- rebuilt set tables use AUTOINCREMENT, preserving staged IDs and advancing
-- sqlite_sequence above every retained ID. Captured readers also verify their
-- publication digest; the numeric address alone is not content identity.
-- Selection-owned sets also use a one-way reclaiming fence (#13570 review).
-- Only GC marks it, under the build lock and in the same transaction as the
-- no-non-retired-selection check. Writers use a partial unique identity and
-- create a fresh set instead of reusing one GC is draining. No digest is
-- tombstoned. This is safe only because 0563 is already BREAKING: old binaries
-- open their own versioned file and refuse this one as DatabaseTooFarAhead,
-- so they can never see a reclaiming set or use its partial identity index.
-- Selection DELETE/UPDATE no longer owns physical reclamation; the common GC
-- payload walk drains the set before bounded selection and header deletes.
DROP TRIGGER csharp_compilation_selection_gc;
DROP TRIGGER csharp_compilation_selection_replacement_gc;
DROP TRIGGER dependency_selection_gc;
DROP TRIGGER dependency_selection_replacement_gc;

CREATE TEMP TABLE reclaim_stage_csharp_compilation_sets AS SELECT * FROM csharp_compilation_sets;
DROP TABLE csharp_compilation_sets;
CREATE TABLE "csharp_compilation_sets" (
    set_id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Fence probes must never traverse a diagnostic JSONB overflow chain.
    reclaiming INTEGER NOT NULL DEFAULT 0 CHECK(reclaiming IN (0,1)),
    workspace_id TEXT NOT NULL,
    lang TEXT NOT NULL CHECK(lang = 'csharp'),
    generation INTEGER NOT NULL,
    derivation_identity BLOB NOT NULL CHECK(typeof(derivation_identity)='blob' AND length(derivation_identity)=32),
    input_digest BLOB NOT NULL CHECK(length(input_digest) = 32),
    -- Digest of the rule rows below, for early cutoff by dependents.
    output_digest BLOB NOT NULL CHECK(length(output_digest) = 32),
    -- Positional [code, path, evidence] triples; read whole for diagnostics.
    gaps BLOB NOT NULL CHECK(json_valid(gaps, 8))
);
INSERT INTO csharp_compilation_sets(set_id, workspace_id, lang, generation, derivation_identity, input_digest, output_digest, gaps) SELECT set_id, workspace_id, lang, generation, derivation_identity, input_digest, output_digest, gaps FROM temp.reclaim_stage_csharp_compilation_sets;
DROP TABLE temp.reclaim_stage_csharp_compilation_sets;
CREATE UNIQUE INDEX csharp_compilation_sets_reusable ON csharp_compilation_sets(workspace_id, lang, generation, derivation_identity, input_digest) WHERE reclaiming = 0;
CREATE INDEX csharp_compilation_sets_reclaiming ON csharp_compilation_sets(set_id) WHERE reclaiming = 1;

CREATE TEMP TABLE reclaim_stage_dependency_evidence_sets AS SELECT * FROM dependency_evidence_sets;
DROP TABLE dependency_evidence_sets;
CREATE TABLE dependency_evidence_sets (
    set_id INTEGER PRIMARY KEY AUTOINCREMENT,
    reclaiming INTEGER NOT NULL DEFAULT 0 CHECK(reclaiming IN (0,1)),
    -- Unknown/older publishers must not expose owner-held rows to GC. Only an
    -- explicit selection owner is collectible; #14538 will migrate the other
    -- owner lifetimes to GC. 0563 remains BREAKING for its other changes above.
    ownership_kind TEXT NOT NULL DEFAULT 'separately_owned'
      CHECK(ownership_kind IN ('selection_owned','separately_owned')),
    workspace_id TEXT NOT NULL,
    lang TEXT NOT NULL,
    generation INTEGER NOT NULL,
    input_digest TEXT NOT NULL
);
INSERT INTO dependency_evidence_sets(set_id, workspace_id, lang, generation, input_digest) SELECT set_id, workspace_id, lang, generation, input_digest FROM temp.reclaim_stage_dependency_evidence_sets;
-- A retained selection proves ownership; unselected bound digests cannot
-- distinguish orphaned disk sets from live scoped sets, so keep the default.
UPDATE dependency_evidence_sets SET ownership_kind='selection_owned'
 WHERE EXISTS (SELECT 1 FROM dependency_evidence_selections AS selection
               WHERE selection.set_id=dependency_evidence_sets.set_id);
DROP TABLE temp.reclaim_stage_dependency_evidence_sets;
CREATE UNIQUE INDEX dependency_evidence_sets_reusable ON dependency_evidence_sets(workspace_id, lang, generation, input_digest) WHERE reclaiming = 0;
CREATE INDEX dependency_evidence_sets_reclaiming ON dependency_evidence_sets(set_id) WHERE reclaiming = 1;

-- Observable history is usually a small subset after retirement. Trigger
-- invalidation must seek it directly, not scan retired revisions to skip them.
CREATE INDEX workspace_revisions_observable
  ON workspace_revisions(workspace_id, lang, generation, revision)
  WHERE retiring <> 2;

-- Retired revisions cannot be selected again, so epoch invalidation must not
-- fan out over their history during bounded reclamation. Pending (1) marks
-- remain observable/rescuable and must still receive invalidation. Apply the
-- same rule to all summary/provider epoch triggers, including INSERT/UPDATE.
DROP TRIGGER workspace_selection_epochs_resolution_producer_epochs_delete;
CREATE TRIGGER workspace_selection_epochs_resolution_producer_epochs_delete
BEFORE DELETE ON resolution_producer_epochs
WHEN OLD.lang='rust'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS s
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=s.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE OLD.lang='rust' AND v.lang='rust' AND s.producer_epoch=OLD.producer_epoch
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_producer_epochs_insert;
CREATE TRIGGER workspace_selection_epochs_resolution_producer_epochs_insert
BEFORE INSERT ON resolution_producer_epochs
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS s
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=s.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE NEW.lang='rust' AND v.lang='rust' AND s.producer_epoch=NEW.producer_epoch
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_producer_epochs AS displaced
 JOIN resolution_unit_summaries AS s ON s.producer_epoch=displaced.producer_epoch
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=s.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.lang='rust' AND v.lang='rust' AND displaced.lang=NEW.lang
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_producer_epochs_update;
CREATE TRIGGER workspace_selection_epochs_resolution_producer_epochs_update
BEFORE UPDATE ON resolution_producer_epochs
WHEN NOT (OLD.lang IS NEW.lang AND OLD.producer_epoch IS NEW.producer_epoch)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS s
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=s.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE OLD.lang='rust' AND v.lang='rust' AND s.producer_epoch=OLD.producer_epoch
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS s
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=s.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE NEW.lang='rust' AND v.lang='rust' AND s.producer_epoch=NEW.producer_epoch
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_producer_epochs AS displaced
 JOIN resolution_unit_summaries AS s ON s.producer_epoch=displaced.producer_epoch
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=s.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.lang='rust' AND v.lang='rust' AND displaced.lang=NEW.lang
 AND NOT (displaced.lang IS OLD.lang)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summaries_delete;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_delete
BEFORE DELETE ON resolution_unit_summaries
WHEN OLD.lang='rust'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summaries_insert;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_insert
BEFORE INSERT ON resolution_unit_summaries
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE NEW.lang='rust' AND v.lang='rust' AND v.summary_id=NEW.summary_id
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.lang='rust' AND v.lang='rust'
 AND (displaced.summary_id=NEW.summary_id OR displaced.summary_digest=NEW.summary_digest)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summaries_update;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summaries_update
BEFORE UPDATE ON resolution_unit_summaries
WHEN NOT (OLD.summary_id IS NEW.summary_id AND OLD.summary_digest IS NEW.summary_digest AND OLD.lang IS NEW.lang AND OLD.unit_kind IS NEW.unit_kind AND OLD.producer_epoch IS NEW.producer_epoch AND OLD.derivation_identity IS NEW.derivation_identity AND OLD.publication_state IS NEW.publication_state)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summaries AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.lang='rust' AND v.lang='rust'
 AND (displaced.summary_id=NEW.summary_id OR displaced.summary_digest=NEW.summary_digest)
 AND NOT (displaced.summary_id IS OLD.summary_id)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summary_dependencies_delete;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_dependencies_delete
BEFORE DELETE ON resolution_unit_summary_dependencies
WHEN OLD.boundary='workspace'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summary_dependencies_insert;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_dependencies_insert
BEFORE INSERT ON resolution_unit_summary_dependencies
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE NEW.boundary='workspace' AND v.lang='rust' AND v.summary_id=NEW.summary_id
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_dependencies AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.boundary='workspace' AND v.lang='rust' AND displaced.summary_id=NEW.summary_id
 AND (displaced.dependency_ordinal=NEW.dependency_ordinal OR displaced.dependency_unit_key=NEW.dependency_unit_key)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summary_dependencies_update;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_dependencies_update
BEFORE UPDATE ON resolution_unit_summary_dependencies
WHEN NOT (OLD.summary_id IS NEW.summary_id AND OLD.dependency_ordinal IS NEW.dependency_ordinal AND OLD.dependency_unit_key IS NEW.dependency_unit_key AND OLD.boundary IS NEW.boundary)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (OLD.boundary='workspace')
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND (NEW.boundary='workspace')
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_dependencies AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE displaced.boundary='workspace' AND v.lang='rust' AND displaced.summary_id=NEW.summary_id
 AND (displaced.dependency_ordinal=NEW.dependency_ordinal OR displaced.dependency_unit_key=NEW.dependency_unit_key)
 AND NOT (displaced.summary_id IS OLD.summary_id AND displaced.dependency_ordinal IS OLD.dependency_ordinal)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summary_versions_delete;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_versions_delete
BEFORE DELETE ON resolution_unit_summary_versions
WHEN OLD.lang='rust'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT r.workspace_id, r.lang, r.generation, r.revision, 1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring <> 2 AND OLD.lang='rust' AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND r.revision>=OLD.valid_from AND (OLD.valid_until IS NULL OR r.revision<OLD.valid_until) AND (1)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summary_versions_insert;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_versions_insert
BEFORE INSERT ON resolution_unit_summary_versions
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT r.workspace_id, r.lang, r.generation, r.revision, 1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring <> 2 AND NEW.lang='rust' AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND r.revision>=NEW.valid_from AND (NEW.valid_until IS NULL OR r.revision<NEW.valid_until)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1 FROM resolution_unit_summary_versions AS v
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.workspace_id=NEW.workspace_id AND v.lang=NEW.lang AND v.generation=NEW.generation AND v.unit_key=NEW.unit_key AND v.profile_digest=NEW.profile_digest
 AND (v.valid_from=NEW.valid_from OR (v.valid_until IS NULL AND NEW.valid_until IS NULL))
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_resolution_unit_summary_versions_update;
CREATE TRIGGER workspace_selection_epochs_resolution_unit_summary_versions_update
BEFORE UPDATE ON resolution_unit_summary_versions
WHEN NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key AND OLD.profile_digest IS NEW.profile_digest AND OLD.valid_from IS NEW.valid_from AND OLD.valid_until IS NEW.valid_until AND OLD.summary_id IS NEW.summary_id)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT r.workspace_id, r.lang, r.generation, r.revision, 1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring <> 2 AND OLD.lang='rust' AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND r.revision>=OLD.valid_from AND (OLD.valid_until IS NULL OR r.revision<OLD.valid_until) AND (NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key AND OLD.profile_digest IS NEW.profile_digest AND OLD.valid_from IS NEW.valid_from AND OLD.summary_id IS NEW.summary_id) OR NOT (r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND r.revision>=NEW.valid_from AND (NEW.valid_until IS NULL OR r.revision<NEW.valid_until)))
 UNION
 SELECT r.workspace_id, r.lang, r.generation, r.revision, 1 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring <> 2 AND NEW.lang='rust' AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang AND r.generation=NEW.generation AND r.revision>=NEW.valid_from AND (NEW.valid_until IS NULL OR r.revision<NEW.valid_until) AND (NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key AND OLD.profile_digest IS NEW.profile_digest AND OLD.valid_from IS NEW.valid_from AND OLD.summary_id IS NEW.summary_id) OR NOT (r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang AND r.generation=OLD.generation AND r.revision>=OLD.valid_from AND (OLD.valid_until IS NULL OR r.revision<OLD.valid_until)))
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1 FROM resolution_unit_summary_versions AS v
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.workspace_id=NEW.workspace_id AND v.lang=NEW.lang AND v.generation=NEW.generation AND v.unit_key=NEW.unit_key AND v.profile_digest=NEW.profile_digest
 AND (v.valid_from=NEW.valid_from OR (v.valid_until IS NULL AND NEW.valid_until IS NULL))
 AND NOT (v.workspace_id IS OLD.workspace_id AND v.lang IS OLD.lang AND v.generation IS OLD.generation AND v.unit_key IS OLD.unit_key AND v.profile_digest IS OLD.profile_digest AND v.valid_from IS OLD.valid_from)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_contexts_delete;
CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_contexts_delete
BEFORE DELETE ON rust_resolution_unit_summary_contexts
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_contexts_insert;
CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_contexts_insert
BEFORE INSERT ON rust_resolution_unit_summary_contexts
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM rust_resolution_unit_summary_contexts AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND displaced.summary_id=NEW.summary_id
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_contexts_update;
CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_contexts_update
BEFORE UPDATE ON rust_resolution_unit_summary_contexts
WHEN NOT (OLD.summary_id IS NEW.summary_id)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=OLD.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND v.summary_id=NEW.summary_id AND (1)
 UNION
 SELECT DISTINCT r.workspace_id, r.lang, r.generation, r.revision, 1
 FROM rust_resolution_unit_summary_contexts AS displaced
 JOIN resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=displaced.summary_id
 JOIN workspace_revisions AS r INDEXED BY workspace_revisions_observable ON r.retiring <> 2 AND r.workspace_id=v.workspace_id AND r.lang=v.lang AND r.generation=v.generation AND r.revision>=v.valid_from AND (v.valid_until IS NULL OR r.revision<v.valid_until)
 WHERE v.lang='rust' AND displaced.summary_id=NEW.summary_id
 AND NOT (displaced.summary_id IS OLD.summary_id)
 ON CONFLICT(workspace_id, lang, generation, revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

DROP TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_delete;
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

DROP TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_insert;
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

DROP TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_update;
CREATE TRIGGER workspace_selection_epochs_rust_resolution_unit_summary_versions_update
BEFORE UPDATE ON rust_resolution_unit_summary_versions
WHEN NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key AND OLD.valid_from IS NEW.valid_from AND OLD.summary_id IS NEW.summary_id AND OLD.manifest_file_version_id IS NEW.manifest_file_version_id AND OLD.topology_id IS NEW.topology_id)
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

CREATE TRIGGER invalidate_rust_summary_walk_state
AFTER UPDATE ON resolution_unit_summaries
WHEN NEW.unit_kind = 'rust_crate' AND NEW.publication_state <> 'reclaiming'
BEGIN
 DELETE FROM rust_resolution_unit_summary_walk_state WHERE summary_id=NEW.summary_id;
END;

CREATE TRIGGER invalidate_rust_summary_walk_receipt
AFTER UPDATE ON resolution_unit_summaries
WHEN NEW.unit_kind = 'rust_crate' AND NEW.publication_state <> 'reclaiming'
BEGIN
 DELETE FROM rust_resolution_unit_summary_walk_receipts WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_path_questions WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_path_question_results WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_walk_rows WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_dependencies WHERE summary_id=NEW.summary_id;
 DELETE FROM rust_resolution_unit_summary_dropped_edges WHERE summary_id=NEW.summary_id;
END;
