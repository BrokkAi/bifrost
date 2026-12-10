-- #11173: seek summary frontiers, cache the roster certificate's Step C per
-- retained selection, and bound the head summary-repair retry by its tuple.
-- Follows the 0586 cache baseline.

-- Summary-first frontier discovery seeks a unit's newest complete summaries.
CREATE INDEX resolution_unit_summaries_unit ON resolution_unit_summaries(unit_key, summary_id);

-- Source-inventory Go tests seek the real plain package by structured name
-- and directory, even when that package has no staged source unit.
CREATE INDEX go_package_instances_inventory_directory_name
 ON go_package_instances(context_id, provider_directory, package_name)
 WHERE provider_provenance='source_inventory' AND for_test='';

-- Roster bindings change the connection-local materialized selection, so a
-- retained selection must refresh Steps A/B/C. Receipts and active route
-- attempts are read live per request and need no epoch trigger.
CREATE TRIGGER workspace_selection_epochs_rust_unit_manifest_bindings_insert
BEFORE INSERT ON rust_unit_manifest_bindings
WHEN NEW.lang='rust'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1
 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring<>2 AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang
   AND r.generation=NEW.generation AND r.revision>=NEW.valid_from
   AND (NEW.valid_until IS NULL OR r.revision<NEW.valid_until)
 ON CONFLICT(workspace_id,lang,generation,revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_rust_unit_manifest_bindings_delete
BEFORE DELETE ON rust_unit_manifest_bindings
WHEN OLD.lang='rust'
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1
 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring<>2 AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang
   AND r.generation=OLD.generation AND r.revision>=OLD.valid_from
   AND (OLD.valid_until IS NULL OR r.revision<OLD.valid_until)
 ON CONFLICT(workspace_id,lang,generation,revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

CREATE TRIGGER workspace_selection_epochs_rust_unit_manifest_bindings_update
BEFORE UPDATE ON rust_unit_manifest_bindings
WHEN OLD.lang='rust'
 AND NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang
          AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key
          AND OLD.valid_from IS NEW.valid_from AND OLD.valid_until IS NEW.valid_until
          AND OLD.manifest_file_version_id IS NEW.manifest_file_version_id
          AND OLD.eligible IS NEW.eligible)
BEGIN
 INSERT INTO workspace_selection_epochs(workspace_id,lang,generation,revision,epoch)
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1
 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring<>2 AND r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang
   AND r.generation=OLD.generation AND r.revision>=OLD.valid_from
   AND (OLD.valid_until IS NULL OR r.revision<OLD.valid_until)
   AND (NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang
             AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key
             AND OLD.valid_from IS NEW.valid_from
             AND OLD.manifest_file_version_id IS NEW.manifest_file_version_id
             AND OLD.eligible IS NEW.eligible)
        OR NOT (r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang
                AND r.generation=NEW.generation AND r.revision>=NEW.valid_from
                AND (NEW.valid_until IS NULL OR r.revision<NEW.valid_until)))
 UNION
 SELECT DISTINCT r.workspace_id,r.lang,r.generation,r.revision,1
 FROM workspace_revisions AS r INDEXED BY workspace_revisions_observable
 WHERE r.retiring<>2 AND r.workspace_id=NEW.workspace_id AND r.lang=NEW.lang
   AND r.generation=NEW.generation AND r.revision>=NEW.valid_from
   AND (NEW.valid_until IS NULL OR r.revision<NEW.valid_until)
   AND (NOT (OLD.workspace_id IS NEW.workspace_id AND OLD.lang IS NEW.lang
             AND OLD.generation IS NEW.generation AND OLD.unit_key IS NEW.unit_key
             AND OLD.valid_from IS NEW.valid_from
             AND OLD.manifest_file_version_id IS NEW.manifest_file_version_id
             AND OLD.eligible IS NEW.eligible)
        OR NOT (r.workspace_id=OLD.workspace_id AND r.lang=OLD.lang
                AND r.generation=OLD.generation AND r.revision>=OLD.valid_from
                AND (OLD.valid_until IS NULL OR r.revision<OLD.valid_until)))
 ON CONFLICT(workspace_id,lang,generation,revision)
 DO UPDATE SET epoch=workspace_selection_epochs.epoch+1;
END;

-- The head summary-repair retry bound: the parsed-content sequence and the
-- tuple of the last completed summary attempt. Candidate rollback clears the
-- attempt so a rolled-back pass is never mistaken for a completed one.
ALTER TABLE rust_crate_reconciliations ADD COLUMN head_parsed_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rust_crate_reconciliations ADD COLUMN summary_attempted_revision INTEGER;
ALTER TABLE rust_crate_reconciliations ADD COLUMN summary_attempted_derivation_identity BLOB
  CHECK(summary_attempted_derivation_identity IS NULL OR length(summary_attempted_derivation_identity)=32);
ALTER TABLE rust_crate_reconciliations ADD COLUMN summary_attempted_seq INTEGER;

-- Scoped reasons a published roster is incomplete. Readers consult these only
-- for an incomplete receipt; no row on an incomplete receipt means global
-- unknown, including stores published before this carrier existed.
CREATE TABLE rust_unit_manifest_binding_receipt_failures (
  workspace_id TEXT NOT NULL,
  lang TEXT NOT NULL,
  generation INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  roster TEXT NOT NULL,
  derivation_identity BLOB NOT NULL,
  scope_path TEXT NOT NULL,
  category TEXT NOT NULL,
  PRIMARY KEY(workspace_id,lang,generation,revision,roster,derivation_identity,scope_path,category),
  FOREIGN KEY(workspace_id,lang,generation,revision,roster,derivation_identity)
    REFERENCES rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity)
    ON DELETE CASCADE
) STRICT;

-- Detached ownership proof seeks item contexts inside a declaration's span.
CREATE INDEX source_rust_item_contexts_by_span
  ON source_rust_item_contexts(blob_id, start_byte, end_byte);

-- Bound each detached item proof to evidence starting inside its span.
CREATE INDEX source_rust_item_macro_expansions_by_span
  ON source_rust_item_macro_expansions(blob_id, invocation_start_byte, invocation_end_byte);
CREATE INDEX source_rust_macro_invocations_by_span
  ON source_rust_macro_invocations(blob_id, start_byte, end_byte);
CREATE INDEX rust_include_edges_by_span
  ON rust_include_edges(blob_id, include_start);
