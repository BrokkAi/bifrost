-- Whether selected summary ?1 records extern dependency ?2 as the reviewed
-- crates.io package ?2 at one of the reviewed exact versions ?3, audited
-- checksum ?4, declared under the same Cargo key in the summary's manifest,
-- and locked by that manifest's own Cargo workspace (#16577).
--
-- The store records the Cargo dependency key as `extern_name` and has no
-- rename column, so identity is proven from the selected dependency evidence:
--
-- * the topology declares extern name ?2 at the external boundary and names no
--   workspace unit for it;
-- * the summary's own manifest has a complete `declared` row whose
--   `cargo.alias` condition is ?2 and whose package is ?2. Every declared row
--   of that manifest must be complete and name its key, and no row of that
--   manifest may alias ?2 to another package, whatever dependency section it
--   came from. Otherwise the extern name might name a different package;
-- * a complete lock row for package ?2 uses a reviewed exact version, the
--   crates.io registry source and the audited checksum, and comes from the
--   lockfile at the root of the Cargo workspace named by the declaration's
--   `cargo.workspace_manifest` condition. A git, path, alternate-registry or
--   `[patch]` dependency fails the source or checksum condition, and a lock
--   row from another Cargo workspace in the same repository is not this
--   package's lock. Every lock row for package ?2 must satisfy the same
--   conditions, so an ambiguous instance keeps the frontier open.
--
-- A missing manifest, key, workspace fact, lock, checksum or reviewed version
-- returns false and the frontier stays open.
WITH selected AS (
  SELECT unit.workspace_id, unit.lang, unit.generation, unit.revision,
         unit.summary_id, unit.manifest_file_version_id
  FROM temp.selected_rust_unit_summaries AS unit
  WHERE unit.summary_id=?1
),
manifest AS (
  SELECT version.rel_path
  FROM selected
  CROSS JOIN main.workspace_file_versions AS version
    ON version.file_version_id=selected.manifest_file_version_id
  WHERE version.lang='rust'
),
-- Every selected evidence row, not only this package's: the manifest's
-- declared keys and their workspace are properties of the whole manifest.
evidence AS (
  SELECT evidence.kind, evidence.package, evidence.exact_version,
         evidence.complete, evidence.build_file, evidence.source,
         evidence.version_requirement, evidence.conditions, evidence.locator
  FROM selected
  CROSS JOIN dependency_evidence_selections AS selection
    ON selection.workspace_id=selected.workspace_id
   AND selection.lang=selected.lang
   AND selection.generation=selected.generation
   AND selection.revision=selected.revision
  CROSS JOIN dependency_evidence_sets AS evidence_set
    ON evidence_set.set_id=selection.set_id AND evidence_set.reclaiming=0
  CROSS JOIN dependency_file_evidence AS evidence
    ON evidence.set_id=evidence_set.set_id
),
package_evidence AS (
  SELECT * FROM evidence WHERE package=?2
),
manifest_declared AS (
  SELECT evidence.package, evidence.complete, evidence.version_requirement,
         evidence.source, evidence.conditions,
         (SELECT json_extract(condition.value, '$[1]')
          FROM json_each(evidence.conditions) AS condition
          WHERE json_extract(condition.value, '$[0]')='cargo.alias'
          LIMIT 1) AS alias,
         (SELECT json_extract(condition.value, '$[1]')
          FROM json_each(evidence.conditions) AS condition
          WHERE json_extract(condition.value, '$[0]')='cargo.workspace_manifest'
          LIMIT 1) AS workspace_manifest
  FROM evidence
  CROSS JOIN manifest
  WHERE evidence.kind='declared'
    AND replace(evidence.build_file, '\', '/')=replace(manifest.rel_path, '\', '/')
),
reviewed_declared AS (
  SELECT * FROM manifest_declared
  WHERE complete=1 AND alias=?2 AND package=?2
),
-- The lockfile Cargo uses for this manifest's workspace. The declaration
-- records the workspace manifest path; Cargo always puts its lockfile beside
-- it. Backslashes are normalized so a Windows checkout compares equal.
reviewed_lock AS (
  SELECT min(lock_path) AS first_lock, max(lock_path) AS last_lock,
         count(lock_path) AS known_locks, count(*) AS declared_locks,
         (SELECT count(*) FROM reviewed_declared
          WHERE workspace_manifest IS NULL) AS unknown_workspaces
  FROM (
    SELECT CASE
             WHEN replace(workspace_manifest, '\', '/')='Cargo.toml'
               THEN 'Cargo.lock'
             WHEN replace(workspace_manifest, '\', '/') LIKE '%/Cargo.toml'
               THEN substr(replace(workspace_manifest, '\', '/'), 1,
                           length(replace(workspace_manifest, '\', '/')) - 10)
                    || 'Cargo.lock'
           END AS lock_path
    FROM reviewed_declared
  )
),
-- One distinct lock identity may have several evidence rows, one per
-- declaration that reaches it. min/max avoid a sort of the request-local set.
invoking_locks AS (
  SELECT min(package_evidence.locator) AS first_locator,
         max(package_evidence.locator) AS last_locator,
         count(*) AS lock_rows
  FROM package_evidence
  WHERE package_evidence.kind='locked'
    AND replace(package_evidence.build_file, '\', '/')=(
      SELECT first_lock FROM reviewed_lock)
)
SELECT
  EXISTS (
    SELECT 1 FROM selected
    CROSS JOIN main.rust_resolution_unit_summary_dependencies AS dependency
      ON dependency.summary_id=selected.summary_id
     AND dependency.extern_name=?2
    WHERE dependency.availability='unassigned'
      AND dependency.assigned_key IS NULL
      -- A duplicate or conflicting extern name is ambiguous: leave the
      -- macro frontier open rather than trusting one existential row.
      AND (SELECT count(*) FROM main.rust_resolution_unit_summary_dependencies AS same
           WHERE same.summary_id=selected.summary_id AND same.extern_name=?2)=1),
  EXISTS (SELECT 1 FROM manifest),
  EXISTS (SELECT 1 FROM reviewed_declared),
  NOT EXISTS (
    SELECT 1 FROM manifest_declared
    WHERE complete<>1 OR alias IS NULL),
  NOT EXISTS (
    SELECT 1 FROM manifest_declared
    WHERE alias=?2 AND package<>?2),
  (SELECT unknown_workspaces=0 AND known_locks=declared_locks
          AND known_locks>0 AND first_lock=last_lock
   FROM reviewed_lock),
  EXISTS (
    SELECT 1 FROM package_evidence
    WHERE package_evidence.kind='locked' AND package_evidence.complete=1
      AND package_evidence.exact_version IN (SELECT value FROM json_each(?3))
      AND package_evidence.source='registry+https://github.com/rust-lang/crates.io-index'
      AND EXISTS (
        SELECT 1 FROM json_each(package_evidence.conditions) AS condition
        WHERE json_extract(condition.value, '$[0]')='cargo.checksum'
          AND json_extract(condition.value, '$[1]')=?4)
      AND replace(package_evidence.build_file, '\', '/')=(
        SELECT first_lock FROM reviewed_lock)),
  -- Only the invoking workspace's own lockfile can contradict the proof; a
  -- lock row from another Cargo workspace in the same repository is out of
  -- scope in both directions.
  NOT EXISTS (
    SELECT 1 FROM package_evidence
    WHERE package_evidence.kind='locked'
      AND replace(package_evidence.build_file, '\', '/')=(
        SELECT first_lock FROM reviewed_lock)
      AND (package_evidence.complete<>1
        OR package_evidence.exact_version IS NULL
        OR package_evidence.exact_version NOT IN (SELECT value FROM json_each(?3))
        OR package_evidence.source IS NOT 'registry+https://github.com/rust-lang/crates.io-index'
        OR NOT EXISTS (
          SELECT 1 FROM json_each(package_evidence.conditions) AS condition
          WHERE json_extract(condition.value, '$[0]')='cargo.checksum'
            AND json_extract(condition.value, '$[1]')=?4))),
  -- Every reviewed declaration must state a version requirement the audited
  -- locked version satisfies, and must not override the registry source.
  (SELECT json_group_array(declared.version_requirement)
   FROM reviewed_declared AS declared),
  NOT EXISTS (
    SELECT 1 FROM reviewed_declared AS declared
    WHERE declared.source IS NOT 'registry+https://github.com/rust-lang/crates.io-index'
      OR EXISTS (
        SELECT 1 FROM json_each(declared.conditions) AS condition
        WHERE json_extract(condition.value, '$[0]') IN (
                'cargo.path', 'cargo.git', 'cargo.branch', 'cargo.tag',
                'cargo.rev', 'cargo.registry-index')
           OR (json_extract(condition.value, '$[0]')='cargo.registry'
               AND json_extract(condition.value, '$[1]')<>'crates-io'))),
  -- The invoking workspace lockfile holds exactly one row for this package.
  (SELECT lock_rows>0 AND first_locator=last_locator FROM invoking_locks),
  (SELECT exact_version FROM package_evidence
   WHERE package_evidence.kind='locked'
     AND replace(package_evidence.build_file, '\', '/')=(
       SELECT first_lock FROM reviewed_lock)
   LIMIT 1)
