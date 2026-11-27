-- #11187 (#11173 Milestone 5, lane 3). BREAKING. Migration 0546. It runs after 0545, which
-- adds `surface` to the export rows: the rebuilt table below keeps that column and
-- recreates the unique indexes and the module index exactly as 0545 defines them. It also
-- keeps 0543's declaration_kind column and its CHECKs (0543 sorts below this migration).
--
-- Rust unit summaries gain a relational reference relation for gap evidence, and two
-- summary tables gain the CHECK that keeps one locality per row. The policy_read_keys
-- and class_set_summary_reads ledgers are also rebuilt to admit the decided Boolean
-- on macro inventory questions, preserving legacy NULL keys for unsupported-key
-- decoding to reject on reuse. The old summary rows hold gap
-- evidence in the old form and cannot be translated, and a SQLite table cannot gain a
-- CHECK in place, so every Rust unit summary is withdrawn and derived again from the
-- unchanged topology and source rows. Source facts, topologies and every other
-- language's summaries are untouched. An older binary keeps its own versioned store file
-- and refuses this user_version as DatabaseTooFarAhead. The Rust unit-summary derivation version (50) moves with
-- it, so a summary written under the old form is never selected; no per-file product reads
-- the rebuilt tables, so the resolution bundle epoch does not move.
-- The migration runner supplies the transaction and disables foreign keys, so no
-- cascade runs: every child is deleted explicitly, parents last.
UPDATE resolution_unit_summary_consumed_units SET consumed_summary_id = NULL
 WHERE consumed_summary_id IN (SELECT summary_id FROM resolution_unit_summaries WHERE lang = 'rust');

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

DROP TABLE rust_resolution_unit_summary_exports;
CREATE TABLE rust_resolution_unit_summary_exports (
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
  declaration_kind TEXT
    CHECK(declaration_kind IN ('struct','enum','union','trait','inline_module','external_module','function','function_signature','field','enum_variant','const','static','macro','type_alias','associated_type'))
    CHECK((origin = 'declaration') = (declaration_kind IS NOT NULL)),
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
CREATE INDEX rust_resolution_unit_summary_exports_name
  ON rust_resolution_unit_summary_exports(name, namespace, visibility, summary_id, module_path);
CREATE INDEX rust_resolution_unit_summary_exports_module
  ON rust_resolution_unit_summary_exports(summary_id, module_path, namespace, visibility, surface);
CREATE UNIQUE INDEX rust_summary_alias_export_endpoint ON rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,target_unit_key,target_module_path,target_name,surface) WHERE origin<>'declaration';
CREATE UNIQUE INDEX rust_summary_decl_export_endpoint ON rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,declaration_member_ordinal,declaration_site,surface) WHERE origin='declaration';

DROP TABLE rust_resolution_unit_summary_trait_endpoints;
CREATE TABLE rust_resolution_unit_summary_trait_endpoints (
  summary_id INTEGER NOT NULL,
  member_ordinal INTEGER NOT NULL CHECK(member_ordinal >= 0),
  owner_module_path TEXT NOT NULL,
  source_relation_key INTEGER NOT NULL CHECK(source_relation_key >= 0),
  endpoint_role TEXT NOT NULL CHECK(endpoint_role IN ('subject', 'trait')),
  endpoint_state TEXT NOT NULL CHECK(endpoint_state IN ('resolved', 'unresolved')),
  impl_site INTEGER NOT NULL CHECK(impl_site BETWEEN 0 AND 4294967295),
  impl_declaration_id INTEGER CHECK(
    impl_declaration_id IS NULL OR impl_declaration_id BETWEEN 0 AND 4294967295),
  target_unit_key BLOB CHECK(target_unit_key IS NULL OR
    (typeof(target_unit_key) = 'blob' AND length(target_unit_key) = 32)),
  target_module_path TEXT,
  target_identity_id INTEGER REFERENCES resolution_identities(id),
  local_target_member_ordinal INTEGER CHECK(
    local_target_member_ordinal IS NULL OR local_target_member_ordinal >= 0),
  dependency_ordinal INTEGER CHECK(dependency_ordinal IS NULL OR dependency_ordinal >= 0),
  unresolved_spelling TEXT CHECK(unresolved_spelling IS NULL OR length(unresolved_spelling) > 0),
  unresolved_reason TEXT CHECK(unresolved_reason IS NULL OR length(unresolved_reason) > 0),
  CHECK((endpoint_state = 'resolved' AND target_unit_key IS NOT NULL
         AND target_module_path IS NOT NULL AND target_identity_id IS NOT NULL
         AND unresolved_spelling IS NULL AND unresolved_reason IS NULL)
     OR (endpoint_state = 'unresolved' AND target_unit_key IS NULL
         AND target_identity_id IS NULL AND unresolved_spelling IS NOT NULL
         AND unresolved_reason IS NOT NULL)),
  -- A resolved endpoint in another unit is a published endpoint (dependency selector and
  -- name), never a member ordinal of this summary (#11187).
  CHECK(dependency_ordinal IS NULL OR local_target_member_ordinal IS NULL),
  PRIMARY KEY(summary_id, member_ordinal, owner_module_path, source_relation_key, endpoint_role),
  FOREIGN KEY(summary_id, member_ordinal)
    REFERENCES resolution_unit_summary_members(summary_id, member_ordinal) ON DELETE CASCADE,
  FOREIGN KEY(summary_id, owner_module_path, member_ordinal)
    REFERENCES rust_resolution_unit_summary_placement_attributes(summary_id, module_path, member_ordinal)
    ON DELETE CASCADE,
  FOREIGN KEY(summary_id, local_target_member_ordinal)
    REFERENCES resolution_unit_summary_members(summary_id, member_ordinal) ON DELETE CASCADE,
  FOREIGN KEY(summary_id, dependency_ordinal)
    REFERENCES resolution_unit_summary_dependencies(summary_id, dependency_ordinal) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_resolution_unit_summary_trait_endpoints_impl
  ON rust_resolution_unit_summary_trait_endpoints(
    summary_id, member_ordinal, impl_declaration_id, impl_site);
CREATE INDEX rust_resolution_unit_summary_trait_endpoints_target
  ON rust_resolution_unit_summary_trait_endpoints(
    target_unit_key, target_module_path, target_identity_id, summary_id, endpoint_role)
  WHERE endpoint_state = 'resolved';
CREATE INDEX rust_resolution_unit_summary_trait_endpoints_unresolved
  ON rust_resolution_unit_summary_trait_endpoints(endpoint_role, unresolved_spelling, summary_id)
  WHERE endpoint_state = 'unresolved';

-- Gap evidence references (#11187). One row per endpoint that a gap's evidence names: the
-- same published endpoint tuple in both forms. The 'local' form is this unit's own
-- location (member ordinal plus one typed coordinate) and also PUBLISHES the key that
-- other units' 'foreign' references resolve against in this unit's selected publication.
-- The 'foreign' form names another unit's endpoint by value, carries no member or
-- coordinate, and no allocated id of another publication: absence is reported by the
-- reader, never stored. `occurrences` is the number of invocations in this unit that
-- share an inventory key; it has one authority, the owner's local row.
CREATE TABLE rust_resolution_unit_summary_gap_references (
  summary_id INTEGER NOT NULL,
  gap_kind TEXT NOT NULL CHECK(length(gap_kind) > 0),
  subject TEXT NOT NULL,
  evidence_ordinal INTEGER NOT NULL CHECK(evidence_ordinal >= 0),
  ref_role TEXT NOT NULL CHECK(ref_role IN ('inventory', 'target')),
  ref_ordinal INTEGER NOT NULL CHECK(ref_ordinal >= 0),
  ref_form TEXT NOT NULL CHECK(ref_form IN ('local', 'foreign')),
  member_ordinal INTEGER CHECK(member_ordinal >= 0),
  coordinate_kind TEXT CHECK(coordinate_kind IN ('invocation', 'declaration_site')),
  coordinate INTEGER CHECK(coordinate BETWEEN 0 AND 4294967295),
  unit_key BLOB NOT NULL CHECK(typeof(unit_key) = 'blob' AND length(unit_key) = 32),
  module_path TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(length(kind) > 0),
  namespace TEXT NOT NULL CHECK(namespace IN ('type', 'value', 'macro', 'module')),
  -- A macro invocation written with a path has no head name in the evidence, so an inventory
  -- key may carry the empty name; a target never does.
  name TEXT NOT NULL,
  origin TEXT NOT NULL CHECK(length(origin) > 0),
  macro_name TEXT,
  reason TEXT CHECK(reason IS NULL OR length(reason) > 0),
  replay_covered INTEGER CHECK(replay_covered IN (0, 1)),
  decided INTEGER CHECK(decided IN (0, 1)),
  occurrences INTEGER CHECK(occurrences >= 1),
  CHECK(ref_role = 'inventory' OR length(name) > 0),
  CHECK((ref_form = 'local' AND member_ordinal IS NOT NULL AND coordinate_kind IS NOT NULL
         AND coordinate IS NOT NULL)
     OR (ref_form = 'foreign' AND member_ordinal IS NULL AND coordinate_kind IS NULL
         AND coordinate IS NULL)),
  CHECK((ref_role = 'inventory' AND macro_name IS NOT NULL AND reason IS NOT NULL
         AND replay_covered IS NOT NULL AND decided IS NOT NULL
         AND (occurrences IS NOT NULL) = (ref_form = 'local'))
     OR (ref_role = 'target' AND macro_name IS NULL AND reason IS NULL
         AND replay_covered IS NULL AND decided IS NULL AND occurrences IS NULL)),
  PRIMARY KEY(summary_id, gap_kind, subject, evidence_ordinal, ref_role, ref_ordinal),
  FOREIGN KEY(summary_id, gap_kind, subject)
    REFERENCES rust_resolution_unit_summary_gaps(summary_id, gap_kind, subject) ON DELETE CASCADE,
  FOREIGN KEY(summary_id, member_ordinal)
    REFERENCES resolution_unit_summary_members(summary_id, member_ordinal) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
-- A foreign reference resolves to the owner's local row by this key, in the owner's selected
-- publication; the same index answers which gaps of any unit name one endpoint.
CREATE INDEX rust_resolution_unit_summary_gap_references_endpoint
  ON rust_resolution_unit_summary_gap_references(
    unit_key, module_path, kind, namespace, name, origin, ref_form, summary_id);

-- Admit the decided Boolean on macro inventory keys in both generic read-key owners.
-- Preserve IDs, parent products and legacy NULL keys; typed unsupported-key decoding
-- invalidates only products carrying the previous name-only encoding.


CREATE TABLE "policy_read_keys_macro_new"(
  selected_receiver_question TEXT,
  selected_resolution_epoch TEXT,
  selected_application_digest BLOB,
  selected_receiver_digest BLOB,
  selected_transfer_rule_digest BLOB,
  selected_reference_digest BLOB,
  read_id     INTEGER PRIMARY KEY,
  key_digest  BLOB    NOT NULL CHECK(length(key_digest) = 32),
  kind        TEXT    NOT NULL CHECK(kind IN (
    'file', 'path_absent', 'index', 'lookup', 'artifact', 'scope', 'models',
    'policy', 'configuration', 'epoch'
  )),
  -- The index family, the lookup kind, or the derived-artifact kind.
  family      TEXT,
  -- The languages this key was folded over, as sorted configuration labels: one
  -- for a file read, the whole scope for a scope read.
  languages   TEXT,
  rel_path    TEXT,
  -- The qualified name a declaration question asks about.
  name        TEXT,
  structural_role TEXT,
  structural_keyword INTEGER CHECK(structural_keyword IN (0,1)),
  -- The exact bytes of a name-keyed index probe.
  index_key   BLOB,
  blob_oid    TEXT
    CHECK(blob_oid IS NULL
          OR (length(blob_oid) = 40 AND blob_oid NOT GLOB '*[^0-9a-f]*')),
  -- The 32-byte identity this key names: an artifact fingerprint, a call
  -- site's artifact, a summary identity, a content identity, or a policy's
  -- semantic hash.
  subject     BLOB    CHECK(subject IS NULL OR length(subject) = 32),
  parse_variant_kind TEXT CHECK(parse_variant_kind IS NULL OR parse_variant_kind IN ('empty', 'digest')),
  parse_variant_digest BLOB CHECK(parse_variant_digest IS NULL OR length(parse_variant_digest) = 32),
  start_byte  INTEGER CHECK(start_byte IS NULL OR start_byte >= 0),
  end_byte    INTEGER CHECK(end_byte IS NULL OR end_byte >= start_byte),
  -- The digest of the answer a lookup returned, or the non-source input a
  -- models, policy, configuration or epoch key names.
  digest      BLOB    CHECK(digest IS NULL OR length(digest) = 32), site_ordinal INTEGER
  -- NULL for a macro key is its legacy name-only encoding; the loader treats it as stale.
  CHECK(CASE WHEN kind = 'lookup' AND family IS 'procedure_dispatch'
        THEN site_ordinal IS NOT NULL AND site_ordinal >= 0
        WHEN kind = 'lookup' AND family IS 'rust_macro_invocations'
        THEN site_ordinal IS NULL OR site_ordinal IN (0,1)
        ELSE site_ordinal IS NULL END), decl_kind TEXT
  CHECK((decl_kind IS NOT NULL) = (kind = 'lookup' AND
        (family IS 'declaration_candidates' OR family IS 'declaration_facts' OR family IS 'signature_metadata'
         OR family IS 'callers' OR family IS 'callees' OR family IS 'usages'
         OR family IS 'reference_candidates' OR family IS 'descendants'))), decl_signature TEXT
  CHECK(decl_signature IS NULL OR decl_kind IS NOT NULL), workspace_fact_family TEXT
  CHECK((workspace_fact_family IS NOT NULL) =
        (kind = 'lookup' AND family IS 'workspace_fact')
        AND (workspace_fact_family IS NULL OR
             (length(workspace_fact_family) > 0 AND languages IS NOT NULL
              AND start_byte IS NULL AND end_byte IS NULL))), fact_member TEXT, fact_names BLOB
  CHECK(fact_names IS NULL OR (json_valid(fact_names, 8)
    AND json_type(fact_names) = 'array' AND json_array_length(fact_names) > 0))
  CHECK(CASE WHEN kind = 'lookup' AND family IS 'workspace_fact' THEN
        languages IS NOT NULL AND index_key IS NULL AND blob_oid IS NULL
        AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
        AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL
        AND (
          -- Whole / Class (subject distinguishes them).
          (rel_path IS NULL AND name IS NULL AND fact_member IS NULL AND fact_names IS NULL)
          -- File.
          OR (rel_path IS NOT NULL AND name IS NULL AND subject IS NULL AND fact_member IS NULL AND fact_names IS NULL)
          -- Named / NamedMember (fact_member distinguishes them).
          OR (rel_path IS NULL AND name IS NOT NULL AND subject IS NULL AND fact_names IS NULL)
          -- ClassMember.
          OR (rel_path IS NULL AND name IS NULL AND subject IS NOT NULL AND fact_member IS NOT NULL AND fact_names IS NULL)
          -- NameGroupMember.
          OR (rel_path IS NULL AND name IS NULL AND subject IS NULL AND fact_member IS NOT NULL AND fact_names IS NOT NULL)
          -- FileNamedMember; subject is its optional environment identity.
          OR (rel_path IS NOT NULL AND name IS NOT NULL AND fact_member IS NOT NULL AND fact_names IS NULL)
        )
      ELSE fact_member IS NULL AND fact_names IS NULL END), copy_owning_unit BLOB CHECK(copy_owning_unit IS NULL OR length(copy_owning_unit) = 32), copy_target_unit BLOB CHECK(copy_target_unit IS NULL OR length(copy_target_unit) = 32), copy_module_path TEXT, copy_target_identity_digest BLOB CHECK(copy_target_identity_digest IS NULL OR length(copy_target_identity_digest) = 32), copy_census_version INTEGER CHECK(copy_census_version IS NULL OR copy_census_version = 1), copy_config_digest BLOB CHECK(copy_config_digest IS NULL OR length(copy_config_digest) = 32), copy_producer_digest BLOB
  CHECK((family IS 'rust_copy_absence') =
    (copy_owning_unit IS NOT NULL AND copy_target_unit IS NOT NULL
     AND copy_module_path IS NOT NULL AND copy_target_identity_digest IS NOT NULL
     AND copy_census_version IS NOT NULL AND copy_config_digest IS NOT NULL
     AND copy_producer_digest IS NOT NULL))
  CHECK(family IS NOT 'rust_copy_absence' OR kind = 'lookup')
  CHECK(copy_producer_digest IS NULL OR length(copy_producer_digest) = 32)
  CHECK((family IS 'rust_copy_absence') OR
    (copy_owning_unit IS NULL AND copy_target_unit IS NULL AND copy_module_path IS NULL
     AND copy_target_identity_digest IS NULL AND copy_census_version IS NULL
     AND copy_config_digest IS NULL AND copy_producer_digest IS NULL)),drop_owning_unit BLOB CHECK(drop_owning_unit IS NULL OR length(drop_owning_unit) = 32),
 drop_module_path TEXT,
 drop_identity_digest BLOB CHECK(drop_identity_digest IS NULL OR length(drop_identity_digest) = 32),
 drop_config_digest BLOB CHECK(drop_config_digest IS NULL OR length(drop_config_digest) = 32),
 drop_proof_version INTEGER CHECK(drop_proof_version IS NULL OR drop_proof_version = 1),
 CHECK((family IS 'rust_drop_inventory') = (drop_owning_unit IS NOT NULL AND drop_module_path IS NOT NULL AND drop_identity_digest IS NOT NULL AND drop_config_digest IS NOT NULL AND drop_proof_version IS NOT NULL)),
 CHECK(family IS NOT 'rust_drop_inventory' OR kind = 'lookup'),
 CHECK(family NOT IN ('rust_drop_subject', 'rust_drop_inventory') OR
   (kind = 'lookup' AND languages IS NULL AND rel_path IS NOT NULL
    AND blob_oid IS NOT NULL AND start_byte IS NOT NULL AND end_byte IS NOT NULL
    AND digest IS NOT NULL AND name IS NULL AND subject IS NULL
    AND structural_role IS NULL AND structural_keyword IS NULL AND index_key IS NULL
    AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL
    AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL)),
 CHECK(family IS 'rust_drop_inventory' OR (drop_owning_unit IS NULL AND drop_module_path IS NULL AND drop_identity_digest IS NULL AND drop_config_digest IS NULL AND drop_proof_version IS NULL)),

  CHECK(CASE WHEN kind = 'lookup' AND family IS 'stored_semantic_ir_publication' THEN
    languages IS NOT NULL AND length(languages) > 0 AND languages NOT LIKE '%,%'
    AND rel_path IS NOT NULL AND length(rel_path) > 0 AND subject IS NOT NULL
    AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
    AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL
    AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL
    AND copy_owning_unit IS NULL AND copy_target_unit IS NULL
    AND copy_module_path IS NULL AND copy_target_identity_digest IS NULL
    AND copy_census_version IS NULL AND copy_config_digest IS NULL
    AND copy_producer_digest IS NULL
    AND parse_variant_kind IS NOT NULL AND parse_variant_kind IN ('empty', 'digest')
    AND ((parse_variant_kind = 'empty' AND parse_variant_digest IS NULL)
      OR (parse_variant_kind = 'digest' AND parse_variant_digest IS NOT NULL))
  WHEN kind='lookup' AND family IS 'selected_receiver_proof' THEN 1
  ELSE parse_variant_kind IS NULL AND parse_variant_digest IS NULL END),
  CHECK((kind = 'file' OR (kind = 'lookup' AND family IN ('rust_bound_trait_impl_inventory', 'rust_traits_implemented_by_inventory', 'rust_drop_subject', 'rust_drop_inventory', 'selected_receiver_proof'))) = (blob_oid IS NOT NULL)),
  CHECK((kind = 'index') = (index_key IS NOT NULL)),
  -- Only a call-site question locates itself inside its file.
  CHECK(start_byte IS NULL OR kind = 'lookup'),
  CHECK(kind <> 'lookup' OR digest IS NOT NULL),
  CHECK(kind <> 'scope' OR (languages IS NOT NULL AND digest IS NOT NULL)),
  CHECK(kind <> 'artifact' OR subject IS NOT NULL),
  CHECK(kind NOT IN ('models', 'configuration', 'epoch') OR digest IS NOT NULL),
  CHECK(kind <> 'policy' OR (subject IS NOT NULL AND digest IS NOT NULL)),
  CHECK((start_byte IS NULL) = (end_byte IS NULL)),
  CHECK((kind = 'lookup' AND family IS 'structural_role_name_inventory') =
        (structural_role IS NOT NULL)
    AND (kind = 'lookup' AND family IS 'structural_role_name_inventory') =
        (structural_keyword IS NOT NULL)),
  CHECK(family NOT IN ('rust_bound_trait_impl_inventory', 'rust_traits_implemented_by_inventory') OR (kind = 'lookup' AND languages IS 'rust' AND rel_path IS NOT NULL AND blob_oid IS NOT NULL AND start_byte IS NOT NULL AND start_byte <= 4294967295 AND end_byte IS start_byte AND digest IS NOT NULL AND name IS NULL AND subject IS NULL AND structural_role IS NULL AND structural_keyword IS NULL AND index_key IS NULL AND parse_variant_kind IS NULL AND parse_variant_digest IS NULL AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL AND copy_owning_unit IS NULL AND copy_target_unit IS NULL AND copy_module_path IS NULL AND copy_target_identity_digest IS NULL AND copy_census_version IS NULL AND copy_config_digest IS NULL AND copy_producer_digest IS NULL)),
  CHECK(family NOT IN ('rust_unresolved_trait_impl_inventory', 'rust_module_import_candidate_inventory', 'rust_identifier_occurrence_inventory', 'rust_alias_blob_inventory', 'rust_macro_expansion_inventory') OR (kind = 'lookup' AND languages IS 'rust' AND name IS NOT NULL AND digest IS NOT NULL AND rel_path IS NULL AND structural_role IS NULL AND structural_keyword IS NULL AND index_key IS NULL AND blob_oid IS NULL AND subject IS NULL AND parse_variant_kind IS NULL AND parse_variant_digest IS NULL AND start_byte IS NULL AND end_byte IS NULL AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL AND copy_owning_unit IS NULL AND copy_target_unit IS NULL AND copy_module_path IS NULL AND copy_target_identity_digest IS NULL AND copy_census_version IS NULL AND copy_config_digest IS NULL AND copy_producer_digest IS NULL)),
  CHECK(CASE WHEN kind='lookup' AND family IS 'selected_receiver_proof' THEN
    selected_receiver_question IS NOT NULL
    AND selected_receiver_question IN ('owner_application','current_instance_transfer','base_receiver_context')
    AND selected_resolution_epoch IS NOT NULL AND length(selected_resolution_epoch)>0
    AND languages IS NOT NULL AND length(languages)>0 AND languages NOT LIKE '%,%'
    AND rel_path IS NOT NULL AND length(rel_path)>0 AND blob_oid IS NOT NULL
    AND digest IS NOT NULL AND name IS NULL AND index_key IS NULL AND subject IS NULL
    AND start_byte IS NULL AND end_byte IS NULL AND site_ordinal IS NULL
    AND decl_kind IS NULL AND decl_signature IS NULL AND workspace_fact_family IS NULL
    AND fact_member IS NULL AND fact_names IS NULL AND structural_role IS NULL
    AND structural_keyword IS NULL
    AND parse_variant_kind IS NOT NULL AND parse_variant_kind IN ('empty','digest')
    AND ((parse_variant_kind='empty' AND parse_variant_digest IS NULL)
      OR (parse_variant_kind='digest' AND typeof(parse_variant_digest)='blob' AND length(parse_variant_digest)=32))
    AND ((selected_receiver_question='base_receiver_context'
      AND typeof(selected_reference_digest)='blob' AND length(selected_reference_digest)=32
      AND selected_application_digest IS NULL AND selected_receiver_digest IS NULL AND selected_transfer_rule_digest IS NULL)
      OR (selected_receiver_question='owner_application'
      AND selected_reference_digest IS NULL
      AND typeof(selected_application_digest)='blob' AND length(selected_application_digest)=32
      AND selected_receiver_digest IS NULL AND selected_transfer_rule_digest IS NULL)
      OR (selected_receiver_question='current_instance_transfer'
        AND selected_reference_digest IS NULL
        AND typeof(selected_application_digest)='blob' AND length(selected_application_digest)=32
        AND typeof(selected_receiver_digest)='blob' AND length(selected_receiver_digest)=32
        AND typeof(selected_transfer_rule_digest)='blob' AND length(selected_transfer_rule_digest)=32))
  ELSE selected_receiver_question IS NULL AND selected_resolution_epoch IS NULL
    AND selected_application_digest IS NULL AND selected_receiver_digest IS NULL
    AND selected_transfer_rule_digest IS NULL AND selected_reference_digest IS NULL END)

) STRICT;

INSERT INTO policy_read_keys_macro_new ("selected_receiver_question", "selected_resolution_epoch", "selected_application_digest", "selected_receiver_digest", "selected_transfer_rule_digest", "selected_reference_digest", "read_id", "key_digest", "kind", "family", "languages", "rel_path", "name", "structural_role", "structural_keyword", "index_key", "blob_oid", "subject", "parse_variant_kind", "parse_variant_digest", "start_byte", "end_byte", "digest", "site_ordinal", "decl_kind", "decl_signature", "workspace_fact_family", "fact_member", "fact_names", "copy_owning_unit", "copy_target_unit", "copy_module_path", "copy_target_identity_digest", "copy_census_version", "copy_config_digest", "copy_producer_digest", "drop_owning_unit", "drop_module_path", "drop_identity_digest", "drop_config_digest", "drop_proof_version") SELECT "selected_receiver_question", "selected_resolution_epoch", "selected_application_digest", "selected_receiver_digest", "selected_transfer_rule_digest", "selected_reference_digest", "read_id", "key_digest", "kind", "family", "languages", "rel_path", "name", "structural_role", "structural_keyword", "index_key", "blob_oid", "subject", "parse_variant_kind", "parse_variant_digest", "start_byte", "end_byte", "digest", "site_ordinal", "decl_kind", "decl_signature", "workspace_fact_family", "fact_member", "fact_names", "copy_owning_unit", "copy_target_unit", "copy_module_path", "copy_target_identity_digest", "copy_census_version", "copy_config_digest", "copy_producer_digest", "drop_owning_unit", "drop_module_path", "drop_identity_digest", "drop_config_digest", "drop_proof_version" FROM policy_read_keys;

DROP TABLE policy_read_keys;

ALTER TABLE policy_read_keys_macro_new RENAME TO policy_read_keys;

CREATE UNIQUE INDEX policy_read_keys_identity ON policy_read_keys(key_digest);

CREATE TABLE "class_set_summary_reads_macro_new"(
  selected_receiver_question TEXT,
  selected_resolution_epoch TEXT,
  selected_application_digest BLOB,
  selected_receiver_digest BLOB,
  selected_transfer_rule_digest BLOB,
  selected_reference_digest BLOB,
  summary_id   INTEGER NOT NULL,
  read_ordinal INTEGER NOT NULL CHECK(read_ordinal >= 0),
  key_digest   BLOB    NOT NULL CHECK(length(key_digest) = 32),
  kind         TEXT    NOT NULL CHECK(kind IN (
    'file', 'path_absent', 'index', 'lookup', 'artifact', 'scope', 'models',
    'policy', 'configuration', 'epoch'
  )),
  family       TEXT,
  languages    TEXT,
  rel_path     TEXT,
  name         TEXT,
  structural_role TEXT,
  structural_keyword INTEGER CHECK(structural_keyword IN (0,1)),
  index_key    BLOB,
  blob_oid     TEXT CHECK(blob_oid IS NULL OR
    (length(blob_oid) = 40 AND blob_oid NOT GLOB '*[^0-9a-f]*')),
  subject      BLOB CHECK(subject IS NULL OR length(subject) = 32),
  parse_variant_kind TEXT CHECK(parse_variant_kind IS NULL OR parse_variant_kind IN ('empty', 'digest')),
  parse_variant_digest BLOB CHECK(parse_variant_digest IS NULL OR length(parse_variant_digest) = 32),
  start_byte   INTEGER CHECK(start_byte IS NULL OR start_byte >= 0),
  end_byte     INTEGER CHECK(end_byte IS NULL OR end_byte >= start_byte),
  digest       BLOB CHECK(digest IS NULL OR length(digest) = 32), site_ordinal INTEGER
  -- NULL for a macro key is its legacy name-only encoding; the loader treats it as stale.
  CHECK(CASE WHEN kind = 'lookup' AND family IS 'procedure_dispatch'
        THEN site_ordinal IS NOT NULL AND site_ordinal >= 0
        WHEN kind = 'lookup' AND family IS 'rust_macro_invocations'
        THEN site_ordinal IS NULL OR site_ordinal IN (0,1)
        ELSE site_ordinal IS NULL END), decl_kind TEXT
  CHECK((decl_kind IS NOT NULL) = (kind = 'lookup' AND
        (family IS 'declaration_candidates' OR family IS 'declaration_facts' OR family IS 'signature_metadata'
         OR family IS 'callers' OR family IS 'callees' OR family IS 'usages'
         OR family IS 'reference_candidates' OR family IS 'descendants'))), decl_signature TEXT
  CHECK(decl_signature IS NULL OR decl_kind IS NOT NULL), workspace_fact_family TEXT
  CHECK((workspace_fact_family IS NOT NULL) =
        (kind = 'lookup' AND family IS 'workspace_fact')
        AND (workspace_fact_family IS NULL OR
             (length(workspace_fact_family) > 0 AND languages IS NOT NULL
              AND start_byte IS NULL AND end_byte IS NULL))),
  fact_member TEXT,
  fact_names BLOB
  CHECK(fact_names IS NULL OR (json_valid(fact_names, 8)
    AND json_type(fact_names) = 'array' AND json_array_length(fact_names) > 0))
  CHECK(CASE WHEN kind = 'lookup' AND family IS 'workspace_fact' THEN
        languages IS NOT NULL AND index_key IS NULL AND blob_oid IS NULL
        AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
        AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL
        AND (
          -- Whole / Class (subject distinguishes them).
          (rel_path IS NULL AND name IS NULL AND fact_member IS NULL AND fact_names IS NULL)
          -- File.
          OR (rel_path IS NOT NULL AND name IS NULL AND subject IS NULL AND fact_member IS NULL AND fact_names IS NULL)
          -- Named / NamedMember (fact_member distinguishes them).
          OR (rel_path IS NULL AND name IS NOT NULL AND subject IS NULL AND fact_names IS NULL)
          -- ClassMember.
          OR (rel_path IS NULL AND name IS NULL AND subject IS NOT NULL AND fact_member IS NOT NULL AND fact_names IS NULL)
          -- NameGroupMember.
          OR (rel_path IS NULL AND name IS NULL AND subject IS NULL AND fact_member IS NOT NULL AND fact_names IS NOT NULL)
          -- FileNamedMember; subject is its optional environment identity.
          OR (rel_path IS NOT NULL AND name IS NOT NULL AND fact_member IS NOT NULL AND fact_names IS NULL)
        )
      ELSE fact_member IS NULL AND fact_names IS NULL END),
drop_owning_unit BLOB CHECK(drop_owning_unit IS NULL OR length(drop_owning_unit) = 32),
 drop_module_path TEXT,
 drop_identity_digest BLOB CHECK(drop_identity_digest IS NULL OR length(drop_identity_digest) = 32),
 drop_config_digest BLOB CHECK(drop_config_digest IS NULL OR length(drop_config_digest) = 32),
 drop_proof_version INTEGER CHECK(drop_proof_version IS NULL OR drop_proof_version = 1),
 CHECK((family IS 'rust_drop_inventory') = (drop_owning_unit IS NOT NULL AND drop_module_path IS NOT NULL AND drop_identity_digest IS NOT NULL AND drop_config_digest IS NOT NULL AND drop_proof_version IS NOT NULL)),
 CHECK(family IS NOT 'rust_drop_inventory' OR kind = 'lookup'),
 CHECK(family NOT IN ('rust_drop_subject', 'rust_drop_inventory') OR
   (kind = 'lookup' AND languages IS NULL AND rel_path IS NOT NULL
    AND blob_oid IS NOT NULL AND start_byte IS NOT NULL AND end_byte IS NOT NULL
    AND digest IS NOT NULL AND name IS NULL AND subject IS NULL
    AND structural_role IS NULL AND structural_keyword IS NULL AND index_key IS NULL
    AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL
    AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL)),
 CHECK(family IS 'rust_drop_inventory' OR (drop_owning_unit IS NULL AND drop_module_path IS NULL AND drop_identity_digest IS NULL AND drop_config_digest IS NULL AND drop_proof_version IS NULL)),
  PRIMARY KEY(summary_id, read_ordinal),
  UNIQUE(summary_id, key_digest),
  FOREIGN KEY(summary_id) REFERENCES class_set_summaries(summary_id) ON DELETE CASCADE,
  CHECK(CASE WHEN kind = 'lookup' AND family IS 'stored_semantic_ir_publication' THEN
    languages IS NOT NULL AND length(languages) > 0 AND languages NOT LIKE '%,%'
    AND rel_path IS NOT NULL AND length(rel_path) > 0 AND subject IS NOT NULL
    AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
    AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL
    AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL
    AND parse_variant_kind IS NOT NULL AND parse_variant_kind IN ('empty', 'digest')
    AND ((parse_variant_kind = 'empty' AND parse_variant_digest IS NULL)
      OR (parse_variant_kind = 'digest' AND parse_variant_digest IS NOT NULL))
  WHEN kind='lookup' AND family IS 'selected_receiver_proof' THEN 1
  ELSE parse_variant_kind IS NULL AND parse_variant_digest IS NULL END),
  CHECK((kind = 'file' OR (kind = 'lookup' AND family IN ('rust_bound_trait_impl_inventory', 'rust_traits_implemented_by_inventory', 'rust_drop_subject', 'rust_drop_inventory', 'selected_receiver_proof'))) = (blob_oid IS NOT NULL)),
  CHECK((kind = 'index') = (index_key IS NOT NULL)),
  CHECK(start_byte IS NULL OR kind = 'lookup'),
  CHECK(kind <> 'lookup' OR digest IS NOT NULL),
  CHECK(kind <> 'scope' OR (languages IS NOT NULL AND digest IS NOT NULL)),
  CHECK(kind <> 'artifact' OR subject IS NOT NULL),
  CHECK(kind NOT IN ('models', 'configuration', 'epoch') OR digest IS NOT NULL),
  CHECK(kind <> 'policy' OR (subject IS NOT NULL AND digest IS NOT NULL)),
  CHECK((start_byte IS NULL) = (end_byte IS NULL)),
  CHECK(CASE kind
    WHEN 'file' THEN
      family IS NULL AND languages IS NOT NULL AND rel_path IS NOT NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NOT NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NULL
    WHEN 'path_absent' THEN
      family IS NULL AND languages IS NOT NULL AND rel_path IS NOT NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NULL
    WHEN 'index' THEN
      family IS NOT NULL AND languages IS NULL AND rel_path IS NULL
      AND name IS NULL AND index_key IS NOT NULL AND blob_oid IS NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NULL
    -- Preserve the lookup relaxation installed by migration 0468.
    WHEN 'lookup' THEN 1
    WHEN 'artifact' THEN
      family IS NOT NULL AND languages IS NULL AND name IS NULL AND index_key IS NULL
      AND blob_oid IS NULL AND subject IS NOT NULL AND start_byte IS NULL
      AND end_byte IS NULL AND digest IS NULL
    WHEN 'scope' THEN
      family IS NULL AND languages IS NOT NULL AND rel_path IS NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    WHEN 'policy' THEN
      family IS NULL AND languages IS NULL AND rel_path IS NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
      AND subject IS NOT NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    WHEN 'models' THEN
      family IS NULL AND languages IS NULL AND rel_path IS NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    WHEN 'configuration' THEN
      family IS NULL AND languages IS NULL AND rel_path IS NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    WHEN 'epoch' THEN
      family IS NULL AND languages IS NULL AND rel_path IS NULL
      AND name IS NULL AND index_key IS NULL AND blob_oid IS NULL
      AND subject IS NULL AND start_byte IS NULL AND end_byte IS NULL AND digest IS NOT NULL
    ELSE 0
  END),
  CHECK((kind = 'lookup' AND family IS 'structural_role_name_inventory') =
        (structural_role IS NOT NULL)
    AND (kind = 'lookup' AND family IS 'structural_role_name_inventory') =
        (structural_keyword IS NOT NULL)),
  CHECK(family NOT IN ('rust_bound_trait_impl_inventory', 'rust_traits_implemented_by_inventory') OR (kind = 'lookup' AND languages IS 'rust' AND rel_path IS NOT NULL AND blob_oid IS NOT NULL AND start_byte IS NOT NULL AND start_byte <= 4294967295 AND end_byte IS start_byte AND digest IS NOT NULL AND name IS NULL AND subject IS NULL AND structural_role IS NULL AND structural_keyword IS NULL AND index_key IS NULL AND parse_variant_kind IS NULL AND parse_variant_digest IS NULL AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL)),
  CHECK(family NOT IN ('rust_unresolved_trait_impl_inventory', 'rust_module_import_candidate_inventory', 'rust_identifier_occurrence_inventory', 'rust_alias_blob_inventory', 'rust_macro_expansion_inventory') OR (kind = 'lookup' AND languages IS 'rust' AND name IS NOT NULL AND digest IS NOT NULL AND rel_path IS NULL AND structural_role IS NULL AND structural_keyword IS NULL AND index_key IS NULL AND blob_oid IS NULL AND subject IS NULL AND parse_variant_kind IS NULL AND parse_variant_digest IS NULL AND start_byte IS NULL AND end_byte IS NULL AND site_ordinal IS NULL AND decl_kind IS NULL AND decl_signature IS NULL AND workspace_fact_family IS NULL AND fact_member IS NULL AND fact_names IS NULL)),
  CHECK(CASE WHEN kind='lookup' AND family IS 'selected_receiver_proof' THEN
    selected_receiver_question IS NOT NULL
    AND selected_receiver_question IN ('owner_application','current_instance_transfer','base_receiver_context')
    AND selected_resolution_epoch IS NOT NULL AND length(selected_resolution_epoch)>0
    AND languages IS NOT NULL AND length(languages)>0 AND languages NOT LIKE '%,%'
    AND rel_path IS NOT NULL AND length(rel_path)>0 AND blob_oid IS NOT NULL
    AND digest IS NOT NULL AND name IS NULL AND index_key IS NULL AND subject IS NULL
    AND start_byte IS NULL AND end_byte IS NULL AND site_ordinal IS NULL
    AND decl_kind IS NULL AND decl_signature IS NULL AND workspace_fact_family IS NULL
    AND fact_member IS NULL AND fact_names IS NULL AND structural_role IS NULL
    AND structural_keyword IS NULL
    AND parse_variant_kind IS NOT NULL AND parse_variant_kind IN ('empty','digest')
    AND ((parse_variant_kind='empty' AND parse_variant_digest IS NULL)
      OR (parse_variant_kind='digest' AND typeof(parse_variant_digest)='blob' AND length(parse_variant_digest)=32))
    AND ((selected_receiver_question='base_receiver_context'
      AND typeof(selected_reference_digest)='blob' AND length(selected_reference_digest)=32
      AND selected_application_digest IS NULL AND selected_receiver_digest IS NULL AND selected_transfer_rule_digest IS NULL)
      OR (selected_receiver_question='owner_application'
      AND selected_reference_digest IS NULL
      AND typeof(selected_application_digest)='blob' AND length(selected_application_digest)=32
      AND selected_receiver_digest IS NULL AND selected_transfer_rule_digest IS NULL)
      OR (selected_receiver_question='current_instance_transfer'
        AND selected_reference_digest IS NULL
        AND typeof(selected_application_digest)='blob' AND length(selected_application_digest)=32
        AND typeof(selected_receiver_digest)='blob' AND length(selected_receiver_digest)=32
        AND typeof(selected_transfer_rule_digest)='blob' AND length(selected_transfer_rule_digest)=32))
  ELSE selected_receiver_question IS NULL AND selected_resolution_epoch IS NULL
    AND selected_application_digest IS NULL AND selected_receiver_digest IS NULL
    AND selected_transfer_rule_digest IS NULL AND selected_reference_digest IS NULL END)

) WITHOUT ROWID, STRICT;

INSERT INTO class_set_summary_reads_macro_new ("selected_receiver_question", "selected_resolution_epoch", "selected_application_digest", "selected_receiver_digest", "selected_transfer_rule_digest", "selected_reference_digest", "summary_id", "read_ordinal", "key_digest", "kind", "family", "languages", "rel_path", "name", "structural_role", "structural_keyword", "index_key", "blob_oid", "subject", "parse_variant_kind", "parse_variant_digest", "start_byte", "end_byte", "digest", "site_ordinal", "decl_kind", "decl_signature", "workspace_fact_family", "fact_member", "fact_names", "drop_owning_unit", "drop_module_path", "drop_identity_digest", "drop_config_digest", "drop_proof_version") SELECT "selected_receiver_question", "selected_resolution_epoch", "selected_application_digest", "selected_receiver_digest", "selected_transfer_rule_digest", "selected_reference_digest", "summary_id", "read_ordinal", "key_digest", "kind", "family", "languages", "rel_path", "name", "structural_role", "structural_keyword", "index_key", "blob_oid", "subject", "parse_variant_kind", "parse_variant_digest", "start_byte", "end_byte", "digest", "site_ordinal", "decl_kind", "decl_signature", "workspace_fact_family", "fact_member", "fact_names", "drop_owning_unit", "drop_module_path", "drop_identity_digest", "drop_config_digest", "drop_proof_version" FROM class_set_summary_reads;

DROP TABLE class_set_summary_reads;

ALTER TABLE class_set_summary_reads_macro_new RENAME TO class_set_summary_reads;

CREATE INDEX class_set_summary_reads_by_key ON class_set_summary_reads(key_digest, summary_id);
