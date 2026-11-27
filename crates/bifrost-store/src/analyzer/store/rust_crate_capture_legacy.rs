//! Temporary migration oracle: frozen B1 capture SQL, test-support only.
//! Delete this file in #11173 M6c-2 when the topology schema is retired.

pub(super) const BINDING_ROOT: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)
SELECT k.ordinal,r.topology_id IS NOT NULL,
 json_array(r.topology_id,r.module_path,r.bound_name,hex(r.target_crate_key),r.target_module_path,r.target_name,r.visibility,r.restricted_module_path),json_array(r.bound_name,hex(r.target_crate_key),r.target_module_path,r.visibility,r.restricted_module_path)
FROM keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
LEFT JOIN rust_crate_reexport_routes r ON r.topology_id=f.topology_id AND r.module_path=k.path AND r.visibility='public' AND r.target_name='self'

ORDER BY k.ordinal;
"###;

pub(super) const BINDING_OPEN: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)
-- Match gap_evidence, including flat single-item details. The captured fields
-- are exactly the evidence used by the local inventory-openness view.
, items AS MATERIALIZED (
 SELECT DISTINCT k.ordinal,json_extract(e.value,'$.subject_level') AS subject_level,
 NULLIF(json_extract(e.value,'$.namespace'),'') AS namespace
 FROM keys k CROSS JOIN cr_foreign f ON f.crate_key=k.crate_key
 CROSS JOIN rust_crate_gaps g ON g.topology_id=f.topology_id AND g.subject=k.path
 AND g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
 CROSS JOIN json_each(CASE WHEN json_type(g.detail,'$.evidence') IS NOT NULL
  THEN json_extract(g.detail,'$.evidence') ELSE json_array(json(g.detail)) END) e
)
SELECT k.ordinal,i.ordinal IS NOT NULL,json_array(i.subject_level,i.namespace),json_array(i.subject_level,i.namespace)
FROM keys k LEFT JOIN items i ON i.ordinal=k.ordinal
ORDER BY k.ordinal,i.subject_level,i.namespace;
"###;

pub(super) const EXPLICIT_NAMES: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)
, evaluated AS MATERIALIZED (SELECT k.ordinal,EXISTS(SELECT 1 FROM cr_foreign f JOIN rust_crate_binding_owners o ON o.topology_id=f.topology_id AND o.module_path=k.path AND o.kind='module' JOIN rust_crate_binding_names n ON n.owner_id=o.owner_id AND n.namespace=k.namespace AND n.name=k.name AND n.complete=1 WHERE f.crate_key=k.crate_key AND EXISTS(SELECT 1 FROM rust_crate_binding_alternatives a WHERE a.owner_id=o.owner_id AND a.namespace=k.namespace AND a.name=k.name AND a.origin IN ('declaration','named_import'))) AS present FROM keys k)
SELECT ordinal,present,json_array(present),json_array() FROM evaluated ORDER BY ordinal;
"###;

pub(super) const CONFLICT: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)

SELECT k.ordinal,t.value IS NOT NULL,
 json_array(g.topology_id,g.subject,json_extract(e.value,'$.namespace'),json_extract(t.value,'$.crate'),
 json_extract(t.value,'$.module'),json_extract(t.value,'$.name'),
 coalesce(json_extract(t.value,'$.binding.binding_origin'),json_extract(t.value,'$.binding.origin')),
 json_extract(t.value,'$.binding.visibility'),json_extract(t.value,'$.binding.restriction')),
 json_array(json_extract(e.value,'$.namespace'),json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),
 json_extract(t.value,'$.name'),coalesce(json_extract(t.value,'$.binding.binding_origin'),json_extract(t.value,'$.binding.origin')),
 json_extract(t.value,'$.binding.visibility'),json_extract(t.value,'$.binding.restriction'))
FROM keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
LEFT JOIN rust_crate_gaps g ON g.topology_id=f.topology_id AND g.subject=k.path AND g.gap_kind='open_export_inventory'
LEFT JOIN json_each(g.detail,'$.evidence') e ON json_extract(e.value,'$.reason')='InconsistentPrecedence'
 AND json_extract(e.value,'$.namespace')=k.namespace AND json_extract(e.value,'$.member_blob')=0 AND json_extract(e.value,'$.binder_scope')=0
LEFT JOIN json_each(e.value,'$.targets') t ON json_extract(t.value,'$.binding.visibility') IS NOT NULL
WHERE k.kind='subject'
UNION ALL
SELECT k.ordinal,d.summary_id IS NOT NULL,
 json_array(NULL,NULL),json_array(d.declaration_kind,count(d.summary_id))
FROM keys k LEFT JOIN cr_foreign_summary f ON f.crate_key=k.crate_key
LEFT JOIN rust_resolution_unit_summary_exports d ON d.summary_id=f.summary_id AND d.module_path=k.path
 AND d.namespace=k.namespace AND d.name=k.name AND d.origin='declaration' AND d.surface=?2
WHERE k.kind='conflict_declaration'
GROUP BY k.ordinal,d.declaration_kind ORDER BY 1;
"###;

pub(super) const UNCERTAIN: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)

SELECT k.ordinal,t.value IS NOT NULL,
 json_array(json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),json_extract(t.value,'$.name')),
 json_array(json_extract(t.value,'$.crate'),json_extract(t.value,'$.module'),json_extract(t.value,'$.name'))
FROM keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
LEFT JOIN rust_crate_gaps g ON g.topology_id=f.topology_id AND g.subject=k.path AND g.gap_kind='open_export_inventory'
LEFT JOIN json_each(g.detail,'$.evidence') e ON json_extract(e.value,'$.reason')='UnsupportedGlobConflictVisibility'
 AND json_extract(e.value,'$.namespace')=k.namespace AND json_extract(e.value,'$.member_blob')=0 AND json_extract(e.value,'$.binder_scope')=0
LEFT JOIN json_each(e.value,'$.targets') t ON true
ORDER BY k.ordinal;
"###;

pub(super) const PENDING: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)
, inventories AS MATERIALIZED (
 SELECT k.ordinal,e.value AS evidence,
 CASE WHEN json_extract(e.value,'$.reason')='UnsupportedMacroGeneratedModule'
 THEN e.value ELSE 'null' END AS inventory
 FROM keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
 LEFT JOIN rust_crate_gaps g ON g.topology_id=f.topology_id AND g.subject=k.path
 AND g.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
 LEFT JOIN json_each(g.detail,'$.evidence') e ON true
)
SELECT i.ordinal,i.evidence IS NOT NULL,json_array(i.inventory || ''),
 json_array(json(i.inventory))
FROM inventories i
ORDER BY i.ordinal;
"###;

pub(super) const GAP_NAMES: &str = r###"WITH keys AS MATERIALIZED (
 SELECT CAST(input.key AS INTEGER) AS ordinal,
 unhex(json_extract(input.value,'$[0]')) AS crate_key,
 json_extract(input.value,'$[1]') AS kind,
 json_extract(input.value,'$[2]') AS path,
 json_extract(input.value,'$[3]') AS namespace,
 json_extract(input.value,'$[4]') AS name
 FROM json_each(?1) input
)
, evidence AS MATERIALIZED (
 SELECT k.ordinal,e.value,
 CASE WHEN json_extract(e.value,'$.reason')='CyclicExpansion' THEN 'CyclicExpansion' ELSE 'OpenBoundary' END AS reason,
 coalesce(json_extract(e.value,'$.boundary'),'workspace_local') AS boundary,
 coalesce(json_extract(e.value,'$.inventory'),'null') AS inventory
 FROM keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
 LEFT JOIN rust_crate_gaps g ON g.topology_id=f.topology_id AND g.subject=k.path
 AND g.gap_kind IN ('open_export_inventory','unknown_activation')
 LEFT JOIN json_each(g.detail,'$.evidence') e ON json_extract(e.value,'$.subject_level')='binding'
 AND json_extract(e.value,'$.reason') IS NOT 'InconsistentPrecedence'
 AND json_extract(e.value,'$.reason') IS NOT 'UnsupportedGlobConflictVisibility'
 AND (json_extract(e.value,'$.namespace') IS NULL OR json_extract(e.value,'$.namespace')=k.namespace)
 AND (json_extract(e.value,'$.binder_scope') IS NULL OR json_extract(e.value,'$.member_blob')=0)
)
SELECT e.ordinal,e.value IS NOT NULL,json_array(e.reason,e.boundary,e.inventory || ''),
 json_array(e.reason,e.boundary,json(e.inventory))
FROM evidence e ORDER BY e.ordinal;
"###;
