-- COMPATIBLE (#14160). Current Rust producers write the seal with their
-- decisions. Older summaries have no seal and carry no inventory authority.
ALTER TABLE rust_resolution_unit_summary_binding_blockers
  ADD COLUMN inventory_decision_count INTEGER CHECK(inventory_decision_count >= 0);

CREATE TABLE rust_summary_inventory_seals (
  summary_id INTEGER PRIMARY KEY REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE rust_summary_inventory_decisions (
  decision_id INTEGER PRIMARY KEY,
  summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
  inventory_owner_handle INTEGER CHECK(inventory_owner_handle >= 0),
  module_path TEXT NOT NULL,
  gap_kind TEXT NOT NULL,
  mirror_subject TEXT NOT NULL,
  mirror_element_ordinal INTEGER NOT NULL CHECK(mirror_element_ordinal >= 0),
  scope_kind TEXT NOT NULL CHECK(scope_kind IN ('module_inventory','namespace_inventory','unattributed')),
  subject_level TEXT,
  gap_namespace TEXT,
  source_namespace TEXT,
  source_unit_key BLOB NOT NULL CHECK(length(source_unit_key)=32),
  source_module_path TEXT NOT NULL,
  source_container_path TEXT,
  source_member_ordinal INTEGER CHECK(source_member_ordinal >= 0),
  source_kind TEXT NOT NULL CHECK(source_kind IN ('module','declaration','invocation','import','unplaced')),
  source_declaration_id INTEGER CHECK(source_declaration_id >= 0),
  source_invocation_occurrence_id INTEGER CHECK(source_invocation_occurrence_id >= 0),
  source_import_ordinal INTEGER CHECK(source_import_ordinal >= 0),
  reason TEXT NOT NULL CHECK(length(reason)>0),
  boundary TEXT NOT NULL CHECK(length(boundary)>0),
  decided INTEGER CHECK(decided IN (0,1)),
  replay_covered INTEGER CHECK(replay_covered IN (0,1)),
  invocation_name TEXT,
  macro_name TEXT,
  invocation_origin TEXT,
  detail BLOB NOT NULL CHECK(json_valid(detail,8) AND json_type(detail)='object'),
  UNIQUE(summary_id,decision_id),
  UNIQUE(summary_id,gap_kind,mirror_subject,mirror_element_ordinal),
  FOREIGN KEY(summary_id,inventory_owner_handle)
    REFERENCES rust_resolution_unit_summary_binding_owners(summary_id,owner_handle) ON DELETE CASCADE,
  FOREIGN KEY(summary_id,source_container_path,source_member_ordinal)
    REFERENCES resolution_unit_summary_placements(summary_id,container_path,member_ordinal) ON DELETE CASCADE,
  CHECK(scope_kind='unattributed' OR inventory_owner_handle IS NOT NULL),
  CHECK((source_container_path IS NULL)=(source_member_ordinal IS NULL)),
  CHECK((source_kind IN ('declaration','invocation','import'))=(source_member_ordinal IS NOT NULL)),
  CHECK((source_kind='declaration')=(source_declaration_id IS NOT NULL)),
  CHECK((source_kind='invocation')=(source_invocation_occurrence_id IS NOT NULL)),
  CHECK((source_kind='import')=(source_import_ordinal IS NOT NULL)),
  CHECK(source_kind<>'invocation' OR (decided IS NOT NULL AND replay_covered IS NOT NULL))
) STRICT;

CREATE INDEX rust_summary_inventory_decisions_module
 ON rust_summary_inventory_decisions(summary_id,module_path,gap_kind);
CREATE INDEX rust_summary_inventory_decisions_owner
 ON rust_summary_inventory_decisions(summary_id,inventory_owner_handle);
CREATE INDEX rust_summary_inventory_decisions_placement
 ON rust_summary_inventory_decisions(summary_id,source_container_path,source_member_ordinal);

CREATE TABLE rust_summary_inventory_blocker_links (
  summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
  owner_handle INTEGER NOT NULL,
  namespace TEXT NOT NULL,
  name TEXT NOT NULL,
  blocker_ordinal INTEGER NOT NULL,
  decision_id INTEGER NOT NULL,
  PRIMARY KEY(summary_id,owner_handle,namespace,name,blocker_ordinal,decision_id),
  FOREIGN KEY(summary_id,owner_handle,namespace,name,blocker_ordinal)
    REFERENCES rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,blocker_ordinal)
      ON DELETE CASCADE,
  FOREIGN KEY(summary_id,decision_id)
    REFERENCES rust_summary_inventory_decisions(summary_id,decision_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

CREATE INDEX rust_summary_inventory_links_decision
 ON rust_summary_inventory_blocker_links(summary_id,decision_id);

CREATE TABLE rust_summary_inventory_name_coverage (
  summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries(summary_id) ON DELETE CASCADE,
  owner_handle INTEGER NOT NULL,
  namespace TEXT NOT NULL CHECK(namespace IN ('type','value','macro')),
  name TEXT NOT NULL CHECK(length(name)>0),
  complete INTEGER NOT NULL CHECK(complete IN (0,1)),
  explicit_target_occurrences INTEGER NOT NULL CHECK(explicit_target_occurrences >= 0),
  PRIMARY KEY(summary_id,owner_handle,namespace,name),
  FOREIGN KEY(summary_id,owner_handle)
    REFERENCES rust_resolution_unit_summary_binding_owners(summary_id,owner_handle) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;
