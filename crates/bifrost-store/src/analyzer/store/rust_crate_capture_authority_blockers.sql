-- SQLite may auto-index m: multiplicity is built only from selected summary-keyed blockers.
-- SQLite may auto-index found: blockers is built only from selected summary-keyed owners and blockers.
-- Only published symbolic interface facts. Neither evidence placement nor a
-- topology fallback participates in a dependent derivation.
WITH selected AS MATERIALIZED (
 SELECT k.*,s.summary_id, f.crate_key IS NOT NULL AND s.summary_id IS NULL AS unpublished
 FROM cr_capture_keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
), counted AS MATERIALIZED (
 -- Only a selector with a non-foreign blocker needs a count: a foreign row
 -- carries its own evidence_occurrences. DISTINCT selectors also absorb two
 -- capture keys naming one owner. Here and in the row projection below,
 -- CROSS JOIN keeps the order key -> owner -> blocker with or without planner
 -- statistics, and naming the three namespaces the schema allows lets the
 -- primary key (summary, owner, namespace, name) seek to name='' instead of
 -- scanning the owner's per-name blockers.
 SELECT DISTINCT b.summary_id,b.owner_handle,b.namespace,b.reason,b.evidence_kind
 FROM selected s CROSS JOIN rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=s.summary_id AND o.module_path=s.path AND o.kind='module'
 CROSS JOIN rust_resolution_unit_summary_binding_blockers b
 ON b.summary_id=o.summary_id AND b.owner_handle=o.owner_handle
 AND b.namespace IN ('type','value','macro') AND b.name=''
 WHERE b.evidence_form<>'foreign'
), multiplicity AS MATERIALIZED (
 -- One count per counted selector, over all of its rows (foreign ones too),
 -- so N invocations sharing a selector cost N rows instead of N correlated
 -- scans of those N rows.
 SELECT c.*,(SELECT count(*) FROM rust_resolution_unit_summary_binding_blockers matching
 WHERE matching.summary_id=c.summary_id AND matching.owner_handle=c.owner_handle
 AND matching.namespace=c.namespace AND matching.name='' AND matching.reason=c.reason
 AND matching.evidence_kind=c.evidence_kind) AS occurrences
 FROM counted c
), blockers AS MATERIALIZED (
 SELECT s.ordinal,s.summary_id,o.module_path,b.namespace,b.name,b.reason,b.boundary,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_unit_key ELSE s.crate_key END AS evidence_unit_key,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_module_path ELSE o.module_path END AS evidence_module_path,
 b.evidence_kind,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_reason ELSE b.reason END AS evidence_reason,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_name ELSE b.name END AS evidence_name,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_namespace ELSE b.namespace END AS evidence_namespace,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_occurrences ELSE m.occurrences END
 AS evidence_occurrences
 FROM selected s CROSS JOIN rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=s.summary_id AND o.module_path=s.path AND o.kind='module'
 CROSS JOIN rust_resolution_unit_summary_binding_blockers b
 ON b.summary_id=o.summary_id AND b.owner_handle=o.owner_handle
 AND b.namespace IN ('type','value','macro') AND b.name=''
 LEFT JOIN multiplicity m ON m.summary_id=b.summary_id AND m.owner_handle=b.owner_handle
 AND m.reason=b.reason AND m.evidence_kind=b.evidence_kind AND m.namespace=b.namespace
)
SELECT ordinal,1,
 json_array(summary_id,module_path,namespace,name,reason,boundary,hex(evidence_unit_key),
 evidence_module_path,'',evidence_kind,0,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences),
 json_array(namespace,name,reason,boundary,hex(evidence_unit_key),evidence_module_path,
 evidence_kind,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
FROM blockers
UNION ALL
SELECT s.ordinal,0,CASE WHEN s.unpublished THEN NULL ELSE json_array() END,json_array()
FROM selected s WHERE s.unpublished OR NOT EXISTS(SELECT 1 FROM blockers found WHERE found.ordinal=s.ordinal)
ORDER BY 1;
