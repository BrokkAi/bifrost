-- Gap evidence references of one Rust unit summary (?1 = summary_id), written beside the
-- unchanged `rust_resolution_unit_summary_gaps.detail` (#11187). One row per endpoint that
-- a gap's evidence names, in the published endpoint tuple. An endpoint of this unit is
-- 'local': it names the member and one coordinate, and PUBLISHES the key that other units'
-- 'foreign' rows resolve against. An endpoint of another unit is 'foreign': value only.
--
-- A local reference names the lowest member ordinal that holds its blob in its module
-- placement. Identical bytes in different modules retain their distinct file members. A target whose
-- blob is 0 is the module anchor, which has no location, and gets no row. A local
-- reference whose blob has no member fails the table's CHECK instead of vanishing.
--
-- Every producer writes reason, replay_covered and decided on an inventory. One that lacks them
-- is corrupt evidence: the table's CHECK fails this statement instead of inventing a key. The
-- key columns are compared with IS in the count join.
--
-- An invocation written with a path has no name in the evidence: its key carries the empty
-- name and macro name, and every such invocation of one module is one key.
--
-- `occurrences` is the number of DISTINCT sites in this unit that share an inventory key
-- (member and invocation occurrence), so an invocation that two gap rows both name is one.
INSERT INTO rust_resolution_unit_summary_gap_references(
  summary_id, gap_kind, subject, evidence_ordinal, ref_role, ref_ordinal, ref_form,
  member_ordinal, coordinate_kind, coordinate, unit_key, module_path, kind, namespace, name,
  origin, macro_name, reason, replay_covered, decided, occurrences)
WITH own AS MATERIALIZED (
  SELECT hex(unit_key) AS key FROM resolution_unit_summaries WHERE summary_id = ?1
), first_member AS MATERIALIZED (
  SELECT member.blob_id,
         CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END AS module_path,
         MIN(member.member_ordinal) AS member_ordinal
  FROM resolution_unit_summary_members member
  JOIN resolution_unit_summary_placements placement USING(summary_id, member_ordinal)
  WHERE member.summary_id = ?1 AND member.blob_id IS NOT NULL
  GROUP BY member.blob_id, placement.container_path
), evidence AS MATERIALIZED (
  SELECT gap.gap_kind, gap.subject, CAST(item.key AS INTEGER) AS ordinal, item.value AS body
  FROM rust_resolution_unit_summary_gaps gap, jsonb_each(gap.detail, '$.evidence') item
  WHERE gap.summary_id = ?1
), inventory_objects AS (
  SELECT gap_kind, subject, ordinal, body AS object FROM evidence
  WHERE json_extract(body, '$.reason') = 'UnsupportedMacroGeneratedModule'
    AND json_type(body, '$.unit_key') = 'text'
  UNION ALL
  SELECT gap_kind, subject, ordinal, jsonb_extract(body, '$.inventory') FROM evidence
  WHERE json_type(body, '$.inventory') = 'object'
), inventory_values AS MATERIALIZED (
  -- Gap subjects repeat the same invocation. Decode each distinct object once,
  -- then reattach all original gap/evidence positions below.
  SELECT DISTINCT object FROM inventory_objects
), inventory_keys AS MATERIALIZED (
  SELECT object.object AS object,
         CASE WHEN json_extract(object.object, '$.unit_key') = own.key THEN 'local' ELSE 'foreign' END AS ref_form,
         member.member_ordinal AS member_ordinal,
         CASE WHEN json_extract(object.object, '$.unit_key') = own.key THEN 'invocation' END AS coordinate_kind,
         CASE WHEN json_extract(object.object, '$.unit_key') = own.key
              THEN json_extract(object.object, '$.invocation_occurrence') END AS coordinate,
         unhex(json_extract(object.object, '$.unit_key')) AS unit_key,
         json_extract(object.object, '$.module_path') AS module_path,
         json_extract(object.object, '$.kind') AS kind,
         json_extract(object.object, '$.namespace') AS namespace,
         COALESCE(json_extract(object.object, '$.name'), '') AS name,
         json_extract(object.object, '$.origin') AS origin,
         COALESCE(json_extract(object.object, '$.macro'), '') AS macro_name,
         json_extract(object.object, '$.reason') AS reason,
         json_extract(object.object, '$.replay_covered') AS replay_covered,
         json_extract(object.object, '$.decided') AS decided
  FROM inventory_values object CROSS JOIN own
  LEFT JOIN first_member member
    ON json_extract(object.object, '$.unit_key') = own.key
   AND member.blob_id = json_extract(object.object, '$.member_blob')
   AND member.module_path = json_extract(object.object, '$.module_path')
), inventories AS (
 SELECT object.gap_kind,object.subject,object.ordinal,'inventory' AS ref_role,0 AS ref_ordinal,
        k.ref_form,k.member_ordinal,k.coordinate_kind,k.coordinate,k.unit_key,k.module_path,
        k.kind,k.namespace,k.name,k.origin,k.macro_name,k.reason,k.replay_covered,k.decided
  FROM inventory_objects object JOIN inventory_keys k ON k.object=object.object
), targets AS (
  SELECT e.gap_kind, e.subject, e.ordinal, 'target' AS ref_role, CAST(t.key AS INTEGER) AS ref_ordinal,
         CASE WHEN json_type(t.value, '$.binding.unit_key') = 'text' THEN 'foreign' ELSE 'local' END AS ref_form,
         member.member_ordinal AS member_ordinal,
         CASE WHEN json_type(t.value, '$.binding.unit_key') IS NOT 'text' THEN 'declaration_site' END AS coordinate_kind,
         CASE WHEN json_type(t.value, '$.binding.unit_key') IS NOT 'text'
              THEN json_extract(t.value, '$.binding.site') END AS coordinate,
         unhex(COALESCE(json_extract(t.value, '$.binding.unit_key'), json_extract(t.value, '$.crate'))) AS unit_key,
         COALESCE(json_extract(t.value, '$.binding.module_path'), json_extract(t.value, '$.module')) AS module_path,
         COALESCE(json_extract(t.value, '$.binding.kind'), 'declaration') AS kind,
         COALESCE(json_extract(t.value, '$.binding.namespace'), json_extract(e.body, '$.namespace')) AS namespace,
         COALESCE(json_extract(t.value, '$.binding.name'), json_extract(t.value, '$.name')) AS name,
         COALESCE(json_extract(t.value, '$.binding.origin'), 'declaration') AS origin,
         NULL AS macro_name, NULL AS reason, NULL AS replay_covered, NULL AS decided
  FROM evidence e, jsonb_each(e.body, '$.targets') t
  LEFT JOIN first_member member
    ON json_type(t.value, '$.binding.unit_key') IS NOT 'text'
   AND member.blob_id = json_extract(t.value, '$.binding.blob')
   AND member.module_path = COALESCE(json_extract(t.value, '$.binding.module_path'), json_extract(t.value, '$.module'))
  WHERE json_type(t.value, '$.binding') = 'object'
    AND (json_type(t.value, '$.binding.unit_key') = 'text'
         OR json_extract(t.value, '$.binding.blob') <> 0)
), refs AS (
  SELECT * FROM inventories UNION ALL SELECT * FROM targets
), sites AS (
  SELECT unit_key, module_path, kind, namespace, name, origin, macro_name, reason,
         replay_covered, decided, COUNT(*) AS occurrences
  FROM (SELECT DISTINCT unit_key, module_path, kind, namespace, name, origin, macro_name, reason,
               replay_covered, decided, member_ordinal, coordinate
        FROM inventory_keys WHERE ref_form = 'local')
  GROUP BY unit_key, module_path, kind, namespace, name, origin, macro_name, reason,
           replay_covered, decided
)
SELECT ?1, refs.gap_kind, refs.subject, refs.ordinal, refs.ref_role, refs.ref_ordinal, refs.ref_form,
       refs.member_ordinal, refs.coordinate_kind, refs.coordinate, refs.unit_key, refs.module_path,
       refs.kind, refs.namespace, refs.name, refs.origin, refs.macro_name, refs.reason,
       refs.replay_covered, refs.decided, sites.occurrences
FROM refs
LEFT JOIN sites
  ON refs.ref_role = 'inventory' AND refs.ref_form = 'local'
 AND sites.unit_key IS refs.unit_key AND sites.module_path IS refs.module_path
 AND sites.kind IS refs.kind AND sites.namespace IS refs.namespace AND sites.name IS refs.name
 AND sites.origin IS refs.origin AND sites.macro_name IS refs.macro_name
 AND sites.reason IS refs.reason AND sites.replay_covered IS refs.replay_covered
 AND sites.decided IS refs.decided
