-- Rebuild from the revision-valid summary predicate and verified member inputs.
DELETE FROM temp.selected_rust_unit_closure;
DELETE FROM temp.selected_rust_unit_summaries;
DELETE FROM temp.selected_rust_unverified_summaries;
INSERT INTO temp.selected_rust_unit_summaries
SELECT selected.workspace_id, selected.lang, selected.generation, selected.revision,
       versions.unit_key, versions.valid_from, versions.summary_id,
       rust_versions.manifest_file_version_id
FROM selected_workspace_revisions AS selected
CROSS JOIN main.resolution_unit_summary_versions AS versions
  ON versions.workspace_id = selected.workspace_id
 AND versions.lang = selected.lang AND versions.generation = selected.generation
CROSS JOIN main.resolution_unit_summaries AS summaries
  ON summaries.summary_id = versions.summary_id
CROSS JOIN main.resolution_producer_epochs AS epochs
  ON epochs.lang = versions.lang AND epochs.producer_epoch = summaries.producer_epoch
CROSS JOIN main.rust_resolution_unit_summary_versions AS rust_versions
  ON rust_versions.workspace_id = versions.workspace_id
 AND rust_versions.lang = versions.lang AND rust_versions.generation = versions.generation
 AND rust_versions.unit_key = versions.unit_key AND rust_versions.valid_from = versions.valid_from
 AND rust_versions.profile_digest = versions.profile_digest AND rust_versions.summary_id = versions.summary_id

CROSS JOIN main.rust_resolution_unit_summary_contexts AS contexts
  INDEXED BY rust_resolution_unit_summary_contexts_live
  ON contexts.summary_id = versions.summary_id
WHERE selected.lang = 'rust'
  AND versions.valid_from <= selected.revision
  AND (versions.valid_until IS NULL OR selected.revision < versions.valid_until)
  AND :rust_selected_publication_integrity
  -- The epoch triggers watch the placement_impl family read here.
  AND EXISTS(SELECT 1 FROM main.rust_summary_coordinate_families AS seal
             WHERE seal.summary_id=versions.summary_id AND seal.family='placement_impl'
               AND seal.list_digest=:rust_current_list_digest)
  AND summaries.publication_state = 'complete'
  AND summaries.derivation_identity = :rust_unit_summary_derivation_identity;

-- P1.3 roster certificate, Step C. The duplicate check is one linear GROUP BY
-- (not a correlated duplicate count), and the row aggregate validates every
-- selected binding's eligibility and manifest file version. The cached table
-- is cleared even when invalid; readers require the state bit before using it.
DELETE FROM temp.selected_rust_roster_bindings;
DELETE FROM temp.selected_rust_roster_state;
INSERT INTO temp.selected_rust_roster_state(roster_bindings_valid)
WITH selected AS (
  SELECT workspace_id, generation, revision
  FROM selected_workspace_revisions WHERE lang='rust'
), bindings AS (
  -- The file-version epoch triggers watch configuration and source inputs;
  -- selected source attachments are read through the selected workspace views.
  SELECT b.unit_key, b.eligible, b.manifest_file_version_id,
         selected.workspace_id, selected.generation, selected.revision
  FROM selected
  JOIN main.rust_unit_manifest_bindings AS b
    ON b.workspace_id=selected.workspace_id AND b.lang='rust'
   AND b.generation=selected.generation
   AND b.valid_from<=selected.revision
   AND (b.valid_until IS NULL OR selected.revision<b.valid_until)
)
SELECT NOT EXISTS(SELECT 1 FROM bindings GROUP BY unit_key HAVING count(*)<>1)
   AND NOT EXISTS(
     SELECT 1 FROM bindings AS b
     WHERE b.eligible IS NULL OR b.eligible NOT IN (0,1)
        OR (b.manifest_file_version_id IS NULL AND b.eligible<>1)
        OR (b.manifest_file_version_id IS NOT NULL AND NOT EXISTS(
             SELECT 1 FROM main.workspace_file_versions AS f
             WHERE f.file_version_id=b.manifest_file_version_id
               AND f.workspace_id=b.workspace_id AND f.lang='rust'
               AND f.generation=b.generation AND f.input_kind='configuration'
               AND f.file_present=1
               AND f.valid_from<=b.revision
               AND (f.valid_until IS NULL OR b.revision<f.valid_until))));
INSERT INTO temp.selected_rust_roster_bindings(
  unit_key, eligible, manifest_file_version_id)
SELECT b.unit_key, b.eligible, b.manifest_file_version_id
FROM selected_workspace_revisions AS selected
JOIN main.rust_unit_manifest_bindings AS b
  ON b.workspace_id=selected.workspace_id AND b.lang='rust'
 AND b.generation=selected.generation
 AND b.valid_from<=selected.revision
 AND (b.valid_until IS NULL OR selected.revision<b.valid_until)
WHERE selected.lang='rust'
  AND (SELECT roster_bindings_valid FROM temp.selected_rust_roster_state)=1;

-- Record refused attachments even if another crate covers the same path.
-- Keep revision-visible summaries so interrupted reconciliation can still
-- report stale-publication obligations. Coordinate readers use the verified
-- attachment bridge, and inventories with a refusal cannot claim completeness.
INSERT INTO temp.selected_rust_unverified_summaries
SELECT DISTINCT unit.summary_id
FROM temp.selected_rust_unit_summaries AS unit
WHERE EXISTS(
    SELECT 1 FROM main.resolution_unit_summary_members AS members
    WHERE members.summary_id = unit.summary_id
      AND NOT EXISTS(
          SELECT 1 FROM temp.selected_unit_member_blobs AS attachment
          WHERE attachment.summary_id = members.summary_id
            AND attachment.member_ordinal = members.member_ordinal
            AND attachment.rel_path = members.rel_path
            AND attachment.workspace_id = unit.workspace_id
            AND attachment.lang = unit.lang AND attachment.generation = unit.generation
            AND attachment.revision = unit.revision));

-- Compute missing eligible units once per selected roster, after member
-- verification. The live roster certificate still gates every answer.
DELETE FROM temp.selected_rust_missing_summaries;
INSERT INTO temp.selected_rust_missing_summaries(unit_key,manifest_path)
:rust_missing_eligible_summary_sql;

INSERT INTO temp.selected_rust_unit_closure
WITH RECURSIVE closure(root_unit_key, unit_key, summary_id, workspace_id, generation) AS (
 SELECT unit_key, unit_key, summary_id, workspace_id, generation
 FROM selected_rust_unit_summaries
 UNION
 SELECT closure.root_unit_key, child.unit_key, child.summary_id,
        child.workspace_id, child.generation
 FROM closure
 CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id=closure.summary_id AND dependency.boundary='workspace'
 CROSS JOIN selected_rust_unit_summaries AS child
  ON child.unit_key=dependency.dependency_unit_key
 AND child.workspace_id=closure.workspace_id AND child.generation=closure.generation
)
SELECT * FROM closure;
