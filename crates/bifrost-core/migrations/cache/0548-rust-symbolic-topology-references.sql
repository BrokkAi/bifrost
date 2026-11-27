-- #11187. Migration 0548, BREAKING: symbolic foreign Rust topology references.
-- The migration runner owns the transaction and disables foreign keys.
-- Withdraw Rust derived rows explicitly; source facts and other languages survive.
-- Every endpoint carries its owner and symbolic target in-row. Locality CHECKs
-- distinguish foreign references, located own targets and explicit no-location states.


UPDATE resolution_unit_summary_consumed_units SET consumed_summary_id = NULL
 WHERE consumed_summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');

DELETE FROM rust_resolution_unit_summary_gap_references;
DELETE FROM rust_resolution_unit_summary_versions;
DELETE FROM rust_resolution_unit_summary_binding_alternatives;
DELETE FROM rust_resolution_unit_summary_binding_blockers;
DELETE FROM rust_resolution_unit_summary_binding_completeness;
DELETE FROM rust_resolution_unit_summary_binding_names;
DELETE FROM rust_resolution_unit_summary_binding_owners;
DELETE FROM rust_resolution_unit_summary_contexts;
DELETE FROM rust_resolution_unit_summary_effective_bindings;
DELETE FROM rust_resolution_unit_summary_exports;
DELETE FROM rust_resolution_unit_summary_file_naming;
DELETE FROM rust_resolution_unit_summary_gaps;
DELETE FROM rust_resolution_unit_summary_generated_names;
DELETE FROM rust_resolution_unit_summary_glob_imports;
DELETE FROM rust_resolution_unit_summary_glob_reexport_routes;
DELETE FROM rust_resolution_unit_summary_import_route_provenance;
DELETE FROM rust_resolution_unit_summary_import_routes;
DELETE FROM rust_resolution_unit_summary_inactive_placements;
DELETE FROM rust_resolution_unit_summary_inherent_impls;
DELETE FROM rust_resolution_unit_summary_macro_decisions;
DELETE FROM rust_resolution_unit_summary_public_surface_gaps;
DELETE FROM rust_resolution_unit_summary_reexport_routes;
DELETE FROM rust_resolution_unit_summary_container_attributes;
DELETE FROM rust_resolution_unit_summary_root_routes;
DELETE FROM rust_resolution_unit_summary_trait_endpoints;
DELETE FROM rust_resolution_unit_summary_placement_attributes;
DELETE FROM rust_resolution_unit_summary_unresolved_inherent_impls;
DELETE FROM resolution_unit_summary_versions WHERE lang = 'rust';
DELETE FROM resolution_unit_summary_consumed_units
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_placements
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_containers
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_dependency_names
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_exports
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_gaps
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_imports
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_dependencies
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_input_files
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_members
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summary_reads
 WHERE summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');
DELETE FROM resolution_unit_summaries WHERE lang = 'rust';



DELETE FROM rust_crate_binding_alternatives;

DELETE FROM rust_crate_binding_blockers;

DELETE FROM rust_crate_binding_names;

DELETE FROM rust_crate_binding_owners;

DELETE FROM rust_crate_binding_provenance;

DELETE FROM rust_crate_container_sources;

DELETE FROM rust_crate_decided_item_macros;

DELETE FROM rust_crate_dependencies;

DELETE FROM rust_crate_exports;

DELETE FROM rust_crate_file_naming;

DELETE FROM rust_crate_gaps;

DELETE FROM rust_crate_glob_imports;

DELETE FROM rust_crate_glob_reexport_routes;

DELETE FROM rust_crate_imports;

DELETE FROM rust_crate_inactive_placements;

DELETE FROM rust_crate_inherent_impls;

DELETE FROM rust_crate_macro_items;

DELETE FROM rust_crate_path_probes;

DELETE FROM rust_crate_public_module_reachability;

-- The feature-projection cascade is disabled along with foreign keys.
DELETE FROM rust_feature_projection_packages;

DELETE FROM rust_feature_projections;

DELETE FROM rust_feature_discoveries;

DELETE FROM rust_crate_reconciliations;

DELETE FROM rust_crate_reexport_routes;

DELETE FROM rust_crate_root_references;

DELETE FROM rust_crate_container_members;

DELETE FROM rust_crate_trait_impls;

DELETE FROM rust_crate_unresolved_inherent_impls;

DELETE FROM rust_crate_unresolved_trait_impls;

DELETE FROM rust_crate_containers;

-- Package-route evidence (0517, 0531) is derivation-owned and names Rust
-- topologies and package routes. Withdraw it, children before parents,
-- before the topologies: the topology foreign key has no ON DELETE action
-- and the route CASCADEs do not run while foreign keys are off. The claim
-- projection has no foreign key; it is cleared so ownership is derived again.
DELETE FROM rust_package_route_input_reads;

DELETE FROM rust_package_route_source_inputs;

DELETE FROM rust_package_route_unit_inputs;

DELETE FROM rust_package_target_claims;

DELETE FROM rust_package_unavailable_targets;

DELETE FROM rust_package_route_versions;

DELETE FROM rust_workspace_claimed_paths;

DELETE FROM rust_crate_versions;

DELETE FROM rust_crate_topologies;

DROP VIEW rust_crate_impls_of_subject;

DROP TABLE rust_crate_exports;

CREATE TABLE "rust_crate_exports"(
  topology_id             INTEGER NOT NULL,
  module_path             TEXT NOT NULL,
  namespace               TEXT NOT NULL CHECK(namespace IN ('type', 'value', 'macro')),
  name                    TEXT NOT NULL CHECK(length(name) > 0),
  origin                  TEXT NOT NULL CHECK(origin IN ('declaration', 'reexport', 'glob_reexport')),
  visibility              TEXT NOT NULL CHECK(visibility IN ('public', 'crate', 'restricted', 'private')),
  restricted_module_path  TEXT CHECK(restricted_module_path IS NULL OR restricted_module_path LIKE 'crate%'),
  declaration_blob_id     INTEGER,
  declaration_site        INTEGER CHECK(declaration_site >= 0),   -- resolution_semantic_sites.source_site
  target_crate_key BLOB NOT NULL DEFAULT X'',
  target_module_path TEXT NOT NULL DEFAULT '',
  target_name TEXT NOT NULL DEFAULT '',
  owner_crate_key BLOB NOT NULL CHECK(length(owner_crate_key)=32),
  target_kind TEXT NOT NULL DEFAULT 'declaration' CHECK(target_kind IN ('module','declaration','generated')),
  target_occurrences INTEGER NOT NULL DEFAULT 1 CHECK(target_occurrences>0),
  target_declaration_kind TEXT NOT NULL DEFAULT 'unknown',
  CHECK((target_crate_key <> owner_crate_key
           AND declaration_blob_id IS NULL AND declaration_site IS NULL
           AND length(target_crate_key)=32 AND length(target_module_path)>0 AND length(target_name)>0)
     OR (target_crate_key = owner_crate_key AND target_kind IN ('declaration','generated')
           AND declaration_blob_id IS NOT NULL AND declaration_site IS NOT NULL)
     OR (target_crate_key = owner_crate_key AND target_kind='module'
           AND declaration_blob_id IS NULL AND declaration_site IS NULL)),
  PRIMARY KEY(topology_id, module_path, namespace, name,target_crate_key,target_module_path,target_name),
  CHECK((visibility = 'restricted') = (restricted_module_path IS NOT NULL)),
  FOREIGN KEY(topology_id, module_path) REFERENCES rust_crate_containers(topology_id, container_path) ON DELETE CASCADE,
  FOREIGN KEY(declaration_blob_id) REFERENCES blobs(id)
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_crate_exports_declaration
  ON rust_crate_exports(declaration_blob_id, declaration_site, topology_id, module_path, namespace, name);

DROP TABLE rust_crate_binding_alternatives;

CREATE TABLE rust_crate_binding_alternatives(
  alternative_id INTEGER PRIMARY KEY,
  owner_id INTEGER NOT NULL,
  namespace TEXT NOT NULL,
  name TEXT NOT NULL,
  target_crate_key BLOB NOT NULL CHECK(length(target_crate_key)=32),
  target_module_path TEXT NOT NULL,
  target_name TEXT NOT NULL CHECK(length(target_name)>0),
  target_container_path TEXT,
  origin TEXT NOT NULL CHECK(origin IN ('declaration','named_import','glob')),
  declaration_blob_id INTEGER REFERENCES blobs(id),
  declaration_site INTEGER CHECK(declaration_site >= 0),
  generated_declaration_id INTEGER CHECK(generated_declaration_id >= 0),
  visibility TEXT NOT NULL CHECK(visibility IN ('public','crate','restricted','private')),
  restricted_module_path TEXT,
  provider_crate_key BLOB CHECK(provider_crate_key IS NULL OR length(provider_crate_key)=32),
  provider_module_path TEXT,
  provider_rel_path TEXT,
  provider_scope_identity BLOB,
  glob_visibility TEXT CHECK(glob_visibility IN ('public','crate','restricted','private')),
  glob_restricted_module_path TEXT,
  owner_crate_key BLOB NOT NULL CHECK(length(owner_crate_key)=32),
  target_kind TEXT NOT NULL DEFAULT 'declaration' CHECK(target_kind IN ('module','declaration','generated')),
  target_occurrences INTEGER NOT NULL DEFAULT 1 CHECK(target_occurrences>0),
  target_form TEXT NOT NULL CHECK(target_form IN ('anchor','local_site','local_generated','foreign')),
  CHECK((target_crate_key <> owner_crate_key AND target_form='foreign'
           AND declaration_blob_id IS NULL AND declaration_site IS NULL AND generated_declaration_id IS NULL)
     OR (target_crate_key = owner_crate_key AND target_form='local_site'
           AND declaration_blob_id IS NOT NULL AND declaration_site IS NOT NULL AND generated_declaration_id IS NULL)
     OR (target_crate_key = owner_crate_key AND target_form='local_generated'
           AND declaration_blob_id IS NOT NULL AND declaration_site IS NULL AND generated_declaration_id IS NOT NULL)
     OR (target_crate_key = owner_crate_key AND target_form='anchor'
           AND declaration_blob_id IS NULL AND declaration_site IS NULL AND generated_declaration_id IS NULL)),
  CHECK((origin='glob')=(provider_crate_key IS NOT NULL)),
  CHECK((origin='glob')=(provider_module_path IS NOT NULL)),
  CHECK((origin='glob')=(provider_rel_path IS NOT NULL)),
  CHECK((origin='glob')=(provider_scope_identity IS NOT NULL)),
  CHECK((origin='glob')=(glob_visibility IS NOT NULL)),
  CHECK((glob_visibility='restricted') IS (glob_restricted_module_path IS NOT NULL)
        OR glob_visibility IS NULL),
  -- A crate/module anchor has neither a declaration site nor a generated id.
  CHECK(declaration_site IS NULL OR generated_declaration_id IS NULL),
  CHECK(declaration_site IS NULL OR declaration_blob_id IS NOT NULL),
  CHECK(generated_declaration_id IS NULL OR declaration_blob_id IS NOT NULL),
  CHECK((visibility='restricted')=(restricted_module_path IS NOT NULL)),
  FOREIGN KEY(owner_id,namespace,name)
    REFERENCES rust_crate_binding_names(owner_id,namespace,name) ON DELETE CASCADE
) STRICT;

CREATE INDEX rust_crate_binding_alternatives_name
  ON rust_crate_binding_alternatives(owner_id,namespace,name);

-- Recreate the blob cascade index that 0532 created on the dropped table.
CREATE INDEX rust_crate_binding_alternatives_declaration_blob
  ON rust_crate_binding_alternatives(declaration_blob_id);

DROP TABLE rust_crate_binding_blockers;

CREATE TABLE rust_crate_binding_blockers(
  owner_id INTEGER NOT NULL REFERENCES rust_crate_binding_owners(owner_id) ON DELETE CASCADE,
  namespace TEXT NOT NULL CHECK(namespace IN ('type','value','macro')),
  name TEXT NOT NULL,
  reason TEXT NOT NULL CHECK(length(reason)>0),
  boundary TEXT NOT NULL,
  evidence_crate_key BLOB NOT NULL CHECK(length(evidence_crate_key)=32),
  evidence_module_path TEXT NOT NULL,
  evidence_rel_path TEXT,
  evidence_kind TEXT NOT NULL,
  evidence_key INTEGER CHECK(evidence_key >= 0),
  owner_crate_key BLOB NOT NULL CHECK(length(owner_crate_key)=32),
  evidence_name TEXT,
  evidence_namespace TEXT,
  evidence_reason TEXT,
  evidence_occurrences INTEGER CHECK(evidence_occurrences>0),
  evidence_form TEXT NOT NULL CHECK(evidence_form IN ('local','owner','unplaced','foreign')),
  CHECK(((evidence_crate_key <> owner_crate_key AND evidence_form='foreign'
           AND evidence_rel_path IS NULL AND evidence_key IS NULL
           AND evidence_name IS NOT NULL AND evidence_namespace IS NOT NULL
           AND evidence_reason IS NOT NULL AND evidence_occurrences IS NOT NULL)
     OR (evidence_crate_key = owner_crate_key AND evidence_form='local'
           AND evidence_rel_path IS NOT NULL AND length(evidence_rel_path)>0 AND evidence_key IS NOT NULL)
     OR (evidence_crate_key = owner_crate_key AND evidence_form IN ('owner','unplaced')
           AND evidence_rel_path IS NULL AND evidence_key IS NULL)) IS TRUE),
  UNIQUE(owner_id,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,
              evidence_rel_path,evidence_kind,evidence_key)
) STRICT;

DROP TABLE rust_crate_inherent_impls;

CREATE TABLE rust_crate_inherent_impls(
  topology_id INTEGER NOT NULL,
  subject_declaration_blob_id INTEGER,
  subject_declaration_site INTEGER
    CHECK(subject_declaration_site BETWEEN 0 AND 4294967295),
  subject_rel_path TEXT CHECK(length(subject_rel_path) > 0),
  impl_blob_id INTEGER NOT NULL,
  -- A resolution reference site, distinct from the impl's source declaration.
  impl_site INTEGER NOT NULL CHECK(impl_site BETWEEN 0 AND 4294967295),
  impl_rel_path TEXT NOT NULL CHECK(length(impl_rel_path) > 0),
  impl_declaration_id INTEGER NOT NULL CHECK(impl_declaration_id BETWEEN 0 AND 4294967295), subject_unit_key BLOB CHECK(length(subject_unit_key)=32), subject_module_path TEXT, subject_kind TEXT, subject_namespace TEXT, subject_name TEXT, subject_origin TEXT CHECK((subject_unit_key IS NULL AND subject_module_path IS NULL AND subject_kind IS NULL AND subject_namespace IS NULL AND subject_name IS NULL AND subject_origin IS NULL) OR (subject_unit_key IS NOT NULL AND subject_module_path IS NOT NULL AND subject_kind IS NOT NULL AND subject_namespace IS NOT NULL AND subject_name IS NOT NULL AND subject_origin IS NOT NULL)),
  owner_crate_key BLOB NOT NULL CHECK(length(owner_crate_key)=32),
  CHECK(((subject_unit_key <> owner_crate_key AND subject_unit_key IS NOT NULL AND subject_module_path IS NOT NULL
          AND subject_kind IS NOT NULL AND subject_namespace IS NOT NULL AND subject_name IS NOT NULL
          AND subject_origin IS NOT NULL AND subject_declaration_blob_id IS NULL
          AND subject_declaration_site IS NULL AND subject_rel_path IS NULL)
      OR (subject_unit_key = owner_crate_key AND subject_unit_key IS NOT NULL AND subject_module_path IS NOT NULL
          AND subject_kind IS NOT NULL AND subject_namespace IS NOT NULL AND subject_name IS NOT NULL
          AND subject_origin IS NOT NULL AND subject_declaration_blob_id IS NOT NULL
          AND subject_declaration_site IS NOT NULL AND subject_rel_path IS NOT NULL)) IS TRUE),
  UNIQUE(topology_id, subject_declaration_blob_id, subject_declaration_site,
              subject_rel_path, impl_blob_id, impl_site, impl_rel_path),
  FOREIGN KEY(topology_id) REFERENCES rust_crate_topologies(topology_id) ON DELETE CASCADE,
  FOREIGN KEY(subject_declaration_blob_id) REFERENCES blobs(id),
  FOREIGN KEY(impl_blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX rust_crate_inherent_impls_impl ON rust_crate_inherent_impls(impl_blob_id);

CREATE INDEX rust_crate_inherent_impls_subject ON rust_crate_inherent_impls(
  subject_declaration_blob_id, subject_declaration_site, subject_rel_path,
  topology_id, impl_blob_id, impl_site, impl_rel_path, impl_declaration_id
);

DROP TABLE rust_crate_trait_impls;

CREATE TABLE rust_crate_trait_impls (
  topology_id INTEGER NOT NULL,
  -- Both ends are the declaration itself, as `rust_crate_exports` identifies
  -- one: a type reached through a re-export and the same type reached through
  -- its declaring module are one row here, where a (crate, module, name)
  -- triple would have been two that miss each other. A reader that wants the
  -- names joins `rust_crate_exports` by `rust_crate_exports_declaration`.
  --
  -- Each end also carries its placement: the file the crate places the
  -- declaring module in, as `rust_crate_container_sources.rel_path` spells it.
  -- A declaration's `(blob, site)` is content-addressed, so two byte-identical
  -- files declare one `(blob, site)`; the placement is what keeps
  -- `one::Runnable` and `two::Runnable` two ends, the way a resolution mount
  -- keeps them two mounts. A reader asks by a `CodeUnit`, whose file is this
  -- path. The impl's own crate is `topology_id`; an end declared in another
  -- crate names no topology, because crate rows refer across crates by crate
  -- key and a dependency's topology can be replaced without this crate being
  -- derived again.
  subject_declaration_blob_id INTEGER,
  subject_declaration_site INTEGER
    CHECK(subject_declaration_site BETWEEN 0 AND 4294967295),
  subject_rel_path TEXT CHECK(length(subject_rel_path) > 0),
  trait_declaration_blob_id INTEGER,
  trait_declaration_site INTEGER
    CHECK(trait_declaration_site BETWEEN 0 AND 4294967295),
  trait_rel_path TEXT CHECK(length(trait_rel_path) > 0),
  impl_blob_id INTEGER NOT NULL,
  impl_site INTEGER NOT NULL CHECK(impl_site BETWEEN 0 AND 4294967295),
  impl_rel_path TEXT NOT NULL CHECK(length(impl_rel_path) > 0),
  -- The impl item's own source declaration, the key the hierarchy source
  -- facts address it by. `impl_site` is the subject type's resolution site,
  -- which no source fact names; the derivation reaches the declaration through
  -- that reference's source occurrence, the path segment it is, and the impl
  -- item whose subject type the segment belongs to. NULL when that bridge does
  -- not name exactly one impl item, in which case a reader resolves the header.
  impl_declaration_id INTEGER
    CHECK(impl_declaration_id IS NULL OR impl_declaration_id BETWEEN 0 AND 4294967295), subject_declaring_crate_key BLOB
  CHECK(subject_declaring_crate_key IS NULL
        OR (typeof(subject_declaring_crate_key) = 'blob' AND length(subject_declaring_crate_key) = 32)), subject_declaring_module_path TEXT, subject_declaring_name TEXT
  CHECK((subject_declaring_crate_key IS NULL) = (subject_declaring_name IS NULL)
        AND (subject_declaring_crate_key IS NULL) = (subject_declaring_module_path IS NULL)
        AND (subject_declaring_name IS NULL OR length(subject_declaring_name) > 0)), trait_declaring_crate_key BLOB
  CHECK(trait_declaring_crate_key IS NULL
        OR (typeof(trait_declaring_crate_key) = 'blob' AND length(trait_declaring_crate_key) = 32)), trait_declaring_module_path TEXT, trait_declaring_name TEXT
  CHECK((trait_declaring_crate_key IS NULL) = (trait_declaring_name IS NULL)
        AND (trait_declaring_crate_key IS NULL) = (trait_declaring_module_path IS NULL)
        AND (trait_declaring_name IS NULL OR length(trait_declaring_name) > 0)),
  owner_crate_key BLOB NOT NULL CHECK(length(owner_crate_key)=32),
  subject_kind TEXT,
  subject_namespace TEXT,
  subject_origin TEXT,
  trait_kind TEXT,
  trait_namespace TEXT,
  trait_origin TEXT,
  CHECK(((subject_declaring_crate_key <> owner_crate_key AND subject_declaring_crate_key IS NOT NULL
          AND subject_declaring_module_path IS NOT NULL AND subject_declaring_name IS NOT NULL
          AND subject_kind IS NOT NULL AND subject_namespace IS NOT NULL AND subject_origin IS NOT NULL
          AND subject_declaration_blob_id IS NULL AND subject_declaration_site IS NULL AND subject_rel_path IS NULL)
      OR (subject_declaring_crate_key = owner_crate_key AND subject_declaring_crate_key IS NOT NULL
          AND subject_declaring_module_path IS NOT NULL AND subject_declaring_name IS NOT NULL
          AND subject_kind IS NOT NULL AND subject_namespace IS NOT NULL AND subject_origin IS NOT NULL
          AND subject_declaration_blob_id IS NOT NULL AND subject_declaration_site IS NOT NULL
          AND subject_rel_path IS NOT NULL)) IS TRUE),
  CHECK(((trait_declaring_crate_key <> owner_crate_key AND trait_declaring_crate_key IS NOT NULL
          AND trait_declaring_module_path IS NOT NULL AND trait_declaring_name IS NOT NULL
          AND trait_kind IS NOT NULL AND trait_namespace IS NOT NULL AND trait_origin IS NOT NULL
          AND trait_declaration_blob_id IS NULL AND trait_declaration_site IS NULL AND trait_rel_path IS NULL)
      OR (trait_declaring_crate_key = owner_crate_key AND trait_declaring_crate_key IS NOT NULL
          AND trait_declaring_module_path IS NOT NULL AND trait_declaring_name IS NOT NULL
          AND trait_kind IS NOT NULL AND trait_namespace IS NOT NULL AND trait_origin IS NOT NULL
          AND trait_declaration_blob_id IS NOT NULL AND trait_declaration_site IS NOT NULL
          AND trait_rel_path IS NOT NULL)) IS TRUE),
  UNIQUE(topology_id, subject_declaration_blob_id, subject_declaration_site,
              subject_rel_path, trait_declaration_blob_id, trait_declaration_site,
              trait_rel_path, impl_blob_id, impl_site, impl_rel_path),
  FOREIGN KEY(topology_id) REFERENCES rust_crate_topologies(topology_id) ON DELETE CASCADE,
  FOREIGN KEY(subject_declaration_blob_id) REFERENCES blobs(id),
  FOREIGN KEY(trait_declaration_blob_id) REFERENCES blobs(id),
  FOREIGN KEY(impl_blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX rust_crate_trait_impls_impl
  ON rust_crate_trait_impls(
    impl_blob_id, impl_declaration_id, impl_rel_path,
    trait_declaration_blob_id, trait_declaration_site, trait_rel_path
  );

CREATE INDEX rust_crate_trait_impls_subject
  ON rust_crate_trait_impls(
    subject_declaration_blob_id, subject_declaration_site, subject_rel_path,
    topology_id, trait_declaration_blob_id, trait_declaration_site, trait_rel_path,
    impl_blob_id, impl_site, impl_rel_path
  );

CREATE INDEX rust_crate_trait_impls_trait
  ON rust_crate_trait_impls(
    trait_declaration_blob_id, trait_declaration_site, trait_rel_path,
    topology_id, subject_declaration_blob_id, subject_declaration_site, subject_rel_path,
    impl_blob_id, impl_site, impl_rel_path, impl_declaration_id
  );

DROP TABLE rust_crate_unresolved_trait_impls;

CREATE TABLE rust_crate_unresolved_trait_impls (
  topology_id INTEGER NOT NULL,
  -- Which half of `impl Trait for Type` did not reach a declaration. Both
  -- halves are recorded: a reader asking whether a trait's implementations
  -- are enumerable wants the `trait` side, and one asking whether a type's
  -- implemented traits are wants `subject`.
  side TEXT NOT NULL CHECK(side IN ('subject', 'trait')),
  -- The head nominal name the unresolved side demanded, as written. This is
  -- the column the question is asked by: `rust_crate_gaps` already records
  -- the same evidence, but only inside its `detail` JSON keyed by module
  -- path, so asking "is anything spelled `Display` unbound here?" meant
  -- scanning and parsing every gap row.
  spelling TEXT NOT NULL CHECK(length(spelling) > 0),
  impl_blob_id INTEGER NOT NULL,
  impl_site INTEGER NOT NULL CHECK(impl_site BETWEEN 0 AND 4294967295),
  -- The file the crate places the impl in. Two byte-identical files are one
  -- blob, so without it an impl in either would send a reader to both.
  impl_rel_path TEXT NOT NULL CHECK(length(impl_rel_path) > 0),
  -- The impl item's source declaration, as `rust_crate_trait_impls` carries
  -- it; NULL when the bridge does not name exactly one impl item.
  impl_declaration_id INTEGER
    CHECK(impl_declaration_id IS NULL OR impl_declaration_id BETWEEN 0 AND 4294967295),
  -- Unbound reasons distinguish external and incomplete lookup; `bound_without_declaration`
  -- when a route bound a name whose declaration the derivation could not
  -- reach, and `resolved` when this side was fine and the impl is here because
  -- its other side was not. `owner_module_path`, not this column, keeps the
  -- verdicts of one impl placed in two modules apart.
  reason TEXT NOT NULL CHECK(reason IN ('bound_without_declaration', 'ambiguous', 'unbound_external', 'unbound_incomplete', 'resolved')),
  -- The module the route reached, when it reached one.
  target_module_path TEXT CHECK(target_module_path IS NULL OR length(target_module_path) > 0),
  -- The declaration the `resolved` half reached, so the unit-summary writer can
  -- publish it by identity; NULL exactly when the half is not `resolved`.
  declaration_blob_id INTEGER,
  declaration_site INTEGER
    CHECK(declaration_site IS NULL OR declaration_site BETWEEN 0 AND 4294967295),
  declaration_rel_path TEXT
    CHECK(declaration_rel_path IS NULL OR length(declaration_rel_path) > 0),
  -- The placing module, not the module declaring the subject or trait. One file
  -- may be placed in two modules: one::W and two::W can include the same
  -- shared.rs containing an impl for W, with a different declaration per owner.
  owner_module_path TEXT NOT NULL CHECK(length(owner_module_path) > 0), declaring_crate_key BLOB
  CHECK(declaring_crate_key IS NULL
        OR (typeof(declaring_crate_key) = 'blob' AND length(declaring_crate_key) = 32)), declaring_module_path TEXT, declaring_name TEXT
  CHECK((declaring_crate_key IS NULL) = (declaring_name IS NULL)
        AND (declaring_crate_key IS NULL) = (declaring_module_path IS NULL)
        AND (declaring_name IS NULL OR length(declaring_name) > 0)),
  owner_crate_key BLOB NOT NULL CHECK(length(owner_crate_key)=32),
  declaration_kind TEXT,
  declaration_namespace TEXT,
  declaration_origin TEXT,
  CHECK(((reason='resolved' AND declaring_crate_key <> owner_crate_key AND declaring_crate_key IS NOT NULL
          AND declaring_module_path IS NOT NULL AND declaring_name IS NOT NULL AND declaration_kind IS NOT NULL
          AND declaration_namespace IS NOT NULL AND declaration_origin IS NOT NULL AND declaration_blob_id IS NULL
          AND declaration_site IS NULL AND declaration_rel_path IS NULL)
      OR (reason='resolved' AND declaring_crate_key = owner_crate_key AND declaring_crate_key IS NOT NULL
          AND declaring_module_path IS NOT NULL AND declaring_name IS NOT NULL AND declaration_kind IS NOT NULL
          AND declaration_namespace IS NOT NULL AND declaration_origin IS NOT NULL
          AND declaration_blob_id IS NOT NULL AND declaration_site IS NOT NULL AND declaration_rel_path IS NOT NULL)
      OR (reason<>'resolved' AND declaring_crate_key IS NULL AND declaring_module_path IS NULL
          AND declaring_name IS NULL AND declaration_kind IS NULL AND declaration_namespace IS NULL
          AND declaration_origin IS NULL AND declaration_blob_id IS NULL AND declaration_site IS NULL
          AND declaration_rel_path IS NULL)) IS TRUE),
  CHECK((reason = 'resolved') = (declaring_crate_key IS NOT NULL)),
  CHECK((declaration_blob_id IS NULL AND declaration_site IS NULL AND declaration_rel_path IS NULL)
     OR (declaration_blob_id IS NOT NULL AND declaration_site IS NOT NULL AND declaration_rel_path IS NOT NULL)),
  PRIMARY KEY(topology_id, owner_module_path, side, spelling, impl_blob_id, impl_site, impl_rel_path, reason),
  FOREIGN KEY(topology_id) REFERENCES rust_crate_topologies(topology_id) ON DELETE CASCADE,
  FOREIGN KEY(impl_blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  FOREIGN KEY(declaration_blob_id) REFERENCES blobs(id)
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_crate_unresolved_trait_impls_declaration
  ON rust_crate_unresolved_trait_impls(declaration_blob_id);

CREATE INDEX rust_crate_unresolved_trait_impls_spelling
  ON rust_crate_unresolved_trait_impls(
    side, spelling, topology_id, impl_blob_id, impl_site, impl_rel_path, reason,
    impl_declaration_id
  );

-- Recreate the blob cascade index that 0532 created on the dropped table.
CREATE INDEX rust_crate_unresolved_trait_impls_impl
  ON rust_crate_unresolved_trait_impls(impl_blob_id);

-- M5 already stores declaration_kind for own declarations. Symbolic reexports
-- carry their target's kind as well, including unknown for ambiguous metadata.
-- All Rust summary exports were withdrawn above, so rebuild this empty Rust-only
-- relation with that contract while preserving every locality and foreign key.
CREATE TABLE rust_resolution_unit_summary_exports_replacement (
  summary_id INTEGER NOT NULL,
  module_path TEXT NOT NULL,
  namespace TEXT NOT NULL CHECK(namespace IN ('type', 'value', 'macro')),
  name TEXT NOT NULL CHECK(length(name) > 0),
  identity_id INTEGER NOT NULL REFERENCES resolution_identities(id),
  visibility TEXT NOT NULL CHECK(visibility IN ('public', 'crate', 'restricted', 'private')),
  restricted_module_path TEXT
    CHECK(restricted_module_path IS NULL OR restricted_module_path LIKE 'crate%'),
  origin TEXT NOT NULL CHECK(origin IN ('declaration', 'reexport', 'glob_reexport')),
  declaration_member_ordinal INTEGER CHECK(
    declaration_member_ordinal IS NULL OR declaration_member_ordinal >= 0),
  declaration_site INTEGER CHECK(declaration_site IS NULL OR declaration_site BETWEEN 0 AND 4294967295),
  alias_dependency_ordinal INTEGER CHECK(
    alias_dependency_ordinal IS NULL OR alias_dependency_ordinal >= 0),
  target_unit_key BLOB CHECK(target_unit_key IS NULL OR
    (typeof(target_unit_key) = 'blob' AND length(target_unit_key) = 32)),
  alias_identity_id INTEGER REFERENCES resolution_identities(id),
  target_module_path TEXT,
  target_name TEXT,
  surface TEXT NOT NULL DEFAULT 'test' CHECK(surface IN ('test','production')),
  declaration_kind TEXT NOT NULL DEFAULT 'unknown'
    CHECK(declaration_kind IN ('struct','enum','union','trait','inline_module','external_module','function','function_signature','field','enum_variant','const','static','macro','type_alias','associated_type','unknown')),
  CHECK((visibility = 'restricted') = (restricted_module_path IS NOT NULL)),
  CHECK((declaration_member_ordinal IS NULL) = (declaration_site IS NULL)),
  CHECK(origin <> 'declaration' OR
        (alias_dependency_ordinal IS NULL AND alias_identity_id IS NULL
         AND target_unit_key IS NULL AND target_module_path IS NULL AND target_name IS NULL)),
  CHECK(origin = 'declaration' OR
        (target_unit_key IS NOT NULL AND alias_identity_id IS NOT NULL
         AND target_module_path IS NOT NULL AND target_name IS NOT NULL)),
  CHECK((target_module_path IS NULL) = (target_name IS NULL)),
  -- A foreign alias selects its dependency and carries no declaration coordinate of that
  -- unit; the shared form of an export row keeps one locality per row (#11187).
  CHECK(alias_dependency_ordinal IS NULL OR declaration_member_ordinal IS NULL),
  FOREIGN KEY(summary_id, module_path)
    REFERENCES rust_resolution_unit_summary_container_attributes(summary_id, module_path) ON DELETE CASCADE,
  FOREIGN KEY(summary_id, declaration_member_ordinal)
    REFERENCES resolution_unit_summary_members(summary_id, member_ordinal) ON DELETE CASCADE,
  FOREIGN KEY(summary_id, alias_dependency_ordinal)
    REFERENCES resolution_unit_summary_dependencies(summary_id, dependency_ordinal) ON DELETE CASCADE
) STRICT;
DROP TABLE rust_resolution_unit_summary_exports;
ALTER TABLE rust_resolution_unit_summary_exports_replacement RENAME TO rust_resolution_unit_summary_exports;
CREATE INDEX rust_resolution_unit_summary_exports_alias_target
  ON rust_resolution_unit_summary_exports(
    target_unit_key, target_module_path, target_name, namespace, alias_identity_id,
    summary_id, module_path, name, identity_id, visibility)
  WHERE origin <> 'declaration';
CREATE INDEX rust_resolution_unit_summary_exports_declaration
  ON rust_resolution_unit_summary_exports(
    summary_id, declaration_member_ordinal, declaration_site, namespace, module_path)
  WHERE origin = 'declaration';
CREATE INDEX rust_resolution_unit_summary_exports_identity
  ON rust_resolution_unit_summary_exports(summary_id, identity_id, namespace);
CREATE INDEX rust_resolution_unit_summary_exports_module
  ON rust_resolution_unit_summary_exports(summary_id, module_path, namespace, visibility, surface);
CREATE INDEX rust_resolution_unit_summary_exports_name
  ON rust_resolution_unit_summary_exports(name, namespace, visibility, summary_id, module_path);
CREATE UNIQUE INDEX rust_summary_alias_export_endpoint ON rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,target_unit_key,target_module_path,target_name,surface) WHERE origin<>'declaration';
CREATE UNIQUE INDEX rust_summary_decl_export_endpoint ON rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,declaration_member_ordinal,declaration_site,surface) WHERE origin='declaration';

ALTER TABLE rust_resolution_unit_summary_exports ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1 CHECK(occurrences>0);

ALTER TABLE rust_resolution_unit_summary_generated_names ADD COLUMN name_occurrences INTEGER NOT NULL DEFAULT 1 CHECK(name_occurrences>0);

-- Foreign blocker evidence names a published owner selector, never its coordinates.
ALTER TABLE rust_resolution_unit_summary_binding_blockers ADD COLUMN evidence_reason TEXT;
ALTER TABLE rust_resolution_unit_summary_binding_blockers ADD COLUMN evidence_name TEXT;
ALTER TABLE rust_resolution_unit_summary_binding_blockers ADD COLUMN evidence_namespace TEXT;
ALTER TABLE rust_resolution_unit_summary_binding_blockers ADD COLUMN evidence_occurrences INTEGER CHECK(evidence_occurrences > 0);
