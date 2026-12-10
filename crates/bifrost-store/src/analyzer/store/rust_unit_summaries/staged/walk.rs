//! C2 child publication from owned worker products, without topology payload reads.
use super::super::{GAP_REFERENCES_SQL, UnitInputs, lower_hex_string};
use super::{Result, StoreError, sql};
use rusqlite::{Connection, params};

// Walk admission withholds colliding paths before these sources are staged.
// Ranking deduplicates repeated reachability of an admitted source.
const CONTAINERS: &str = "WITH candidates AS (
 SELECT module_path container_path,'module' kind,placement,0 priority,row_ordinal
 FROM $stage.sources WHERE unit_key=?2 AND placement<>'include'
 UNION ALL SELECT container_path,kind,source_kind,1,row_ordinal
 FROM $stage.containers WHERE unit_key=?2
), ranked AS (
 SELECT *,row_number() OVER(PARTITION BY container_path ORDER BY priority,row_ordinal) choice
 FROM candidates
)";
pub(super) const SOURCES: &str = "WITH placement_candidates AS (
 SELECT unit_key,module_path container_path,blob_id,rel_path,
 CASE placement WHEN 'include' THEN 'include' ELSE 'declared' END source_kind,
 NULL enum_scope_node_key,scope_ordinal,parent_path parent_container_path,0 priority,row_ordinal,
 CASE WHEN placement='include' THEN (SELECT owner.placement FROM $stage.sources owner
 WHERE owner.unit_key=?2 AND owner.module_path=source.module_path AND owner.placement<>'include'
 ORDER BY owner.row_ordinal LIMIT 1) ELSE placement END placement
 FROM $stage.sources source WHERE unit_key=?2
 UNION ALL SELECT unit_key,container_path,blob_id,rel_path,source_kind,enum_scope_node_key,scope_ordinal,parent_container_path,1,row_ordinal,'enum_declaration'
 FROM $stage.container_sources WHERE unit_key=?2
), sources AS (
 SELECT *,row_number() OVER(PARTITION BY container_path,blob_id,rel_path ORDER BY priority,row_ordinal) choice
 FROM placement_candidates
), container_candidates AS (
 SELECT module_path container_path,placement,0 priority,row_ordinal
 FROM $stage.sources WHERE unit_key=?2 AND placement<>'include'
 UNION ALL SELECT container_path,source_kind,1,row_ordinal FROM $stage.containers WHERE unit_key=?2
), containers AS (
 SELECT *,row_number() OVER(PARTITION BY container_path ORDER BY priority,row_ordinal) choice
 FROM container_candidates
)";
// The two subject indexes let SQLite merge the arms in gap key order.
// Select the earliest row in each family, with discovery taking precedence,
// so the ordered stream never has to sort gap detail payloads.
pub(super) const GAPS: &str = "WITH RECURSIVE gaps AS (
 SELECT gap_kind,subject,detail,NULL AS inventory_detail FROM $stage.discovery_gaps AS gap
 WHERE gap.unit_key=?2 AND gap.row_ordinal=(
   SELECT first.row_ordinal FROM $stage.discovery_gaps AS first
   WHERE first.unit_key=?2 AND first.gap_kind IS gap.gap_kind AND first.subject IS gap.subject
   ORDER BY first.row_ordinal LIMIT 1)
 UNION ALL
 SELECT gap_kind,subject,detail,inventory_detail FROM $stage.gaps AS gap
 WHERE gap.unit_key=?2 AND gap.row_ordinal=(
   SELECT first.row_ordinal FROM $stage.gaps AS first
   WHERE first.unit_key=?2 AND first.gap_kind IS gap.gap_kind AND first.subject IS gap.subject
   ORDER BY first.row_ordinal LIMIT 1)
 AND NOT EXISTS(SELECT 1 FROM $stage.discovery_gaps AS discovery
   WHERE discovery.unit_key=?2 AND discovery.gap_kind IS gap.gap_kind AND discovery.subject IS gap.subject)
 ORDER BY gap_kind,subject
)";

// The Rust-specific mirror and its inventory links need every producer
// element when discovery and export evidence share an activation subject.
// The generic gap stream retains the discovery row.
pub(super) fn with_inventory_gaps(query: &str) -> String {
    format!(
        "{GAPS}, inventory_gaps AS (
         SELECT gap_kind,subject,
           CASE WHEN gap.inventory_detail IS NOT NULL THEN gap.inventory_detail
           WHEN gap.gap_kind='unknown_activation' AND EXISTS(
             SELECT 1 FROM $stage.discovery_gaps AS discovery INDEXED BY $stage_index.discovery_gaps_subject
             WHERE discovery.unit_key=?2
               AND discovery.gap_kind IS gap.gap_kind AND discovery.subject IS gap.subject
           ) THEN COALESCE((
             SELECT CASE WHEN json_array_length(exporter.detail,'$.evidence')>1
                         THEN COALESCE(exporter.inventory_detail,exporter.detail) END
             FROM $stage.gaps AS exporter INDEXED BY $stage_index.gaps_subject
             WHERE exporter.unit_key=?2 AND exporter.gap_kind IS gap.gap_kind AND exporter.subject IS gap.subject
             ORDER BY exporter.row_ordinal LIMIT 1
           ),gap.detail) ELSE gap.detail END AS detail
         FROM gaps AS gap
        ) {query}"
    )
}

// Publish unit gaps and propagate conditional (cfg-unknown) bindings across
// resolved same-crate and cross-crate module-scope glob edges, resolving
// relative `pub(in ...)` restrictions through the module tree walk and
// preserving conditional visibility and damaged-evidence handling (#15024, #14762, #15082).
const STAGED_GAPS_TEMPLATE: &str = ", container_candidates AS (
 SELECT module_path container_path,'module' kind,0 priority,row_ordinal
 FROM $stage.sources WHERE unit_key=?2 AND placement<>'include'
 UNION ALL SELECT container_path,kind,1,row_ordinal
 FROM $stage.containers WHERE unit_key=?2
), containers AS (
 SELECT container_path,kind,row_number() OVER(PARTITION BY container_path ORDER BY priority,row_ordinal) choice
 FROM container_candidates
), placement_candidates AS (
 SELECT module_path container_path,blob_id,rel_path,
        CASE placement WHEN 'include' THEN 'include' ELSE 'declared' END source_kind,
        scope_ordinal,parent_path parent_container_path,0 priority,row_ordinal
 FROM $stage.sources WHERE unit_key=?2
 UNION ALL SELECT container_path,blob_id,rel_path,source_kind,scope_ordinal,parent_container_path,1,row_ordinal
 FROM $stage.container_sources WHERE unit_key=?2
), container_sources AS (
 SELECT container_path,blob_id,rel_path,source_kind,scope_ordinal,parent_container_path,
        row_number() OVER(PARTITION BY container_path,blob_id,rel_path ORDER BY priority,row_ordinal) choice
 FROM placement_candidates
), conditional AS (
 SELECT gap.subject, evidence.value AS detail,
        evidence.value->>'member_blob' AS blob_id,
        evidence.value->>'declaration_id' AS declaration_id,
        evidence.value->>'import_ordinal' AS import_ordinal
 FROM inventory_gaps gap
 CROSS JOIN json_each(gap.detail,'$.evidence') evidence
 WHERE gap.gap_kind='unknown_activation'
 AND evidence.value->>'subject_level'='binding'
 AND evidence.value->>'binder_scope' IS NULL
), decl_sources AS (
 SELECT CASE WHEN item.macro_exported=1 THEN 'crate' ELSE source.container_path END AS module_path,
        source.container_path AS origin_module,
        source.rel_path, unit.identifier AS name,
        CASE WHEN item.macro_exported=1 THEN 'public' ELSE item.visibility END AS visibility,
        CASE
         WHEN item.declaration_kind IN (0,1,2,3,4,5,13) THEN 'type'
         WHEN item.declaration_kind IN (6,7,10,11) THEN 'value'
         WHEN item.declaration_kind=12 THEN 'macro'
        END AS namespace,
        item.constructor_non_exhaustive AS constructor,
        seed.blob_id, seed.declaration_id, seed.detail
 FROM conditional seed
 CROSS JOIN main.source_rust_declaration_properties item
  ON item.blob_id=seed.blob_id AND item.declaration_id=seed.declaration_id
 CROSS JOIN main.source_declaration_units mapping
  ON mapping.blob_id=item.blob_id AND mapping.declaration_id=item.declaration_id
 CROSS JOIN main.code_units unit ON unit.blob_id=mapping.blob_id AND unit.unit_key=mapping.unit_key
 CROSS JOIN container_sources source ON source.choice=1
  AND source.container_path=substr(seed.subject,1,length(seed.subject)-length(unit.identifier)-2)
  AND source.blob_id=item.blob_id
 WHERE source.scope_ordinal IS NOT NULL AND seed.subject=source.container_path || '::' || unit.identifier
), names AS (
 SELECT module_path,origin_module,rel_path,name,namespace,detail,visibility,
        blob_id,declaration_id,NULL AS constructor
 FROM decl_sources WHERE namespace IS NOT NULL
 UNION ALL
 SELECT source.module_path,source.origin_module,source.rel_path,source.name,'value',
        source.detail,source.visibility,source.blob_id,source.declaration_id,source.constructor
 FROM decl_sources source WHERE source.constructor IS NOT NULL
 UNION ALL
 SELECT source.container_path,source.container_path,source.rel_path,
        item.bound_name,namespace.value,seed.detail,item.visibility,NULL,NULL,NULL
 FROM conditional seed
 CROSS JOIN main.source_rust_import_targets item ON item.blob_id=seed.blob_id AND item.ordinal=seed.import_ordinal
 CROSS JOIN container_sources source ON source.choice=1
  AND source.container_path=substr(seed.subject,1,length(seed.subject)-length(item.bound_name)-2)
  AND source.blob_id=item.blob_id
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') namespace
 WHERE source.scope_ordinal IS NOT NULL AND seed.subject=source.container_path || '::' || item.bound_name
  AND (COALESCE(seed.detail->>'namespace','') NOT IN ('type','value','macro')
       OR seed.detail->>'namespace'=namespace.value)
  AND NOT (item.is_extern_crate=1 AND seed.detail->>'namespace'='macro')
), visibility_inputs AS (
 SELECT module_path,origin_module,rel_path,name,namespace,detail,visibility FROM names
 UNION ALL
 SELECT name.module_path,name.origin_module,name.rel_path,name.name,name.namespace,
        name.detail,field.visibility
 FROM names name
 CROSS JOIN main.source_rust_constructor_fields field
  ON field.blob_id=name.blob_id AND field.declaration_id=name.declaration_id
 WHERE name.constructor IS NOT NULL
 UNION ALL
 SELECT module_path,origin_module,rel_path,name,namespace,detail,'crate'
 FROM names WHERE constructor=1
), same_crate_edges_raw AS NOT MATERIALIZED (
 SELECT glob.target_module_path AS provider,glob.module_path AS consumer,
        COALESCE(item.visibility,'public') AS visibility
 FROM $stage.globs glob
 CROSS JOIN main.source_rust_import_targets item ON item.blob_id=glob.blob_id AND item.ordinal=glob.import_ordinal
 CROSS JOIN containers source_module ON source_module.choice=1
  AND source_module.container_path=glob.module_path AND source_module.kind='module'
 CROSS JOIN containers target_module ON target_module.choice=1
  AND target_module.container_path=glob.target_module_path AND target_module.kind='module'
 CROSS JOIN container_sources source ON source.choice=1
  AND source.container_path=glob.module_path AND source.blob_id=glob.blob_id
 CROSS JOIN main.source_rust_module_scopes scope ON scope.blob_id=source.blob_id
  AND scope.ordinal=source.scope_ordinal AND scope.resolution_scope=glob.binder_scope
 WHERE glob.unit_key=?2 AND glob.target_crate_key=?2
), foreign_units AS MATERIALIZED (
 SELECT unhex(entry.value->>0) AS unit_key,
        entry.value->>0 AS unit_key_hex,
        entry.value->>1 AS summary_id
 FROM json_each(?3) entry
), foreign_edges_raw AS MATERIALIZED (
 SELECT DISTINCT unit.unit_key_hex, unit.summary_id AS provider_summary_id,
        glob.target_module_path AS provider_module,
        glob.module_path AS consumer,
        COALESCE(item.visibility,'public') AS visibility
 FROM foreign_units unit
 CROSS JOIN $stage.globs glob
  ON glob.unit_key=?2 AND glob.target_crate_key=unit.unit_key
 CROSS JOIN main.source_rust_import_targets item
  ON item.blob_id=glob.blob_id AND item.ordinal=glob.import_ordinal
 CROSS JOIN containers source_module
  ON source_module.choice=1
 AND source_module.container_path=glob.module_path AND source_module.kind='module'
 CROSS JOIN container_sources source
  ON source.choice=1
 AND source.container_path=glob.module_path AND source.blob_id=glob.blob_id
 CROSS JOIN main.source_rust_module_scopes scope
  ON scope.blob_id=source.blob_id AND scope.ordinal=source.scope_ordinal
 AND scope.resolution_scope=glob.binder_scope
 WHERE unit.summary_id IS NULL
    OR EXISTS (
     SELECT 1 FROM main.rust_resolution_unit_summary_container_attributes target_module
     WHERE target_module.summary_id=unit.summary_id
       AND target_module.module_path=glob.target_module_path
       AND target_module.kind='module'
    )
), module_parents AS MATERIALIZED (
 SELECT DISTINCT container_path AS module_path, parent_container_path AS parent_module_path
 FROM container_sources
 WHERE choice=1 AND source_kind<>'include' AND scope_ordinal IS NOT NULL
), restriction_inputs AS (
 SELECT module_path, visibility FROM visibility_inputs
 WHERE cr_visibility(COALESCE(visibility,'public'))='restricted'
 UNION
 SELECT consumer, visibility FROM same_crate_edges_raw
 WHERE cr_visibility(visibility)='restricted'
 UNION
 SELECT consumer, visibility FROM foreign_edges_raw
 WHERE cr_visibility(visibility)='restricted'
), restriction_routes(module_path, visibility, target_module_path, position) AS (
 SELECT module_path, visibility,
        CASE WHEN json_extract(cr_visibility_segments(visibility),'$[0]') IN ('self','super','crate')
             THEN module_path ELSE 'crate' END, 0
 FROM restriction_inputs
 UNION
 SELECT route.module_path, route.visibility,
        CASE WHEN segment.value='crate' AND route.position=0 THEN 'crate'
             WHEN segment.value='self' THEN route.target_module_path
             WHEN segment.value='super' THEN parent.parent_module_path
             ELSE child.container_path END,
        route.position+1
 FROM restriction_routes AS route
 CROSS JOIN json_each(cr_visibility_segments(route.visibility)) AS segment ON segment.key=route.position
 LEFT JOIN module_parents AS parent ON parent.module_path=route.target_module_path
 LEFT JOIN containers AS child
  ON child.choice=1 AND child.kind='module'
 AND child.container_path=route.target_module_path || '::' || segment.value
 WHERE ((segment.value='crate' AND route.position=0)
    OR segment.value='self'
    OR (segment.value='super' AND parent.parent_module_path IS NOT NULL)
    OR child.container_path IS NOT NULL)
), resolved_restrictions AS MATERIALIZED (
 SELECT route.module_path, route.visibility, route.target_module_path AS domain
 FROM restriction_routes AS route
 WHERE route.position=json_array_length(cr_visibility_segments(route.visibility))
  AND route.position>0
  AND (route.module_path=route.target_module_path
       OR substr(route.module_path,1,length(route.target_module_path)+2)=route.target_module_path || '::')
), edge_domains AS NOT MATERIALIZED (
 SELECT edge.provider, edge.consumer,
        CASE cr_visibility(edge.visibility)
         WHEN 'private' THEN edge.consumer
         WHEN 'crate' THEN 'crate'
         WHEN 'restricted' THEN (
          SELECT r.domain FROM resolved_restrictions r
          WHERE r.module_path=edge.consumer AND r.visibility=edge.visibility
         )
        END AS domain
 FROM same_crate_edges_raw edge
), foreign_edge_domains AS MATERIALIZED (
 SELECT edge.unit_key_hex, edge.provider_summary_id, edge.provider_module, edge.consumer,
        CASE cr_visibility(edge.visibility)
         WHEN 'private' THEN edge.consumer
         WHEN 'crate' THEN 'crate'
         WHEN 'restricted' THEN (
          SELECT r.domain FROM resolved_restrictions r
          WHERE r.module_path=edge.consumer AND r.visibility=edge.visibility
         )
        END AS domain
 FROM foreign_edges_raw edge
), source_domains AS (
 SELECT input.module_path, input.origin_module, input.rel_path, input.name, input.namespace, input.detail,
        CASE cr_visibility(COALESCE(input.visibility,'public'))
         WHEN 'private' THEN input.module_path
         WHEN 'crate' THEN 'crate'
         WHEN 'restricted' THEN (
          SELECT r.domain FROM resolved_restrictions r
          WHERE r.module_path=input.module_path AND r.visibility=input.visibility
         )
        END AS domain
 FROM visibility_inputs input
), foreign_name_gaps AS (
 SELECT edge.unit_key_hex, edge.provider_module, edge.consumer, edge.domain,
        substr(gap.subject, length(edge.provider_module) + 3) AS name,
        gap.detail
 FROM foreign_edge_domains edge
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap
   INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1
   ON gap.summary_id=edge.provider_summary_id
  AND gap.gap_kind='conditional_binding'
  AND gap.subject>edge.provider_module || '::'
  AND gap.subject<edge.provider_module || ':;'
 WHERE edge.provider_summary_id IS NOT NULL
   AND instr(substr(gap.subject, length(edge.provider_module) + 3), '::')=0
), foreign_module_gaps AS (
 SELECT edge.unit_key_hex, edge.provider_module, edge.consumer, edge.domain,
        '' AS name, gap.detail
 FROM foreign_edge_domains edge
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap
   INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1
   ON gap.summary_id=edge.provider_summary_id
  AND gap.gap_kind='conditional_binding'
  AND gap.subject='module:' || edge.provider_module
 WHERE edge.provider_summary_id IS NOT NULL
), foreign_gap_rows AS (
 SELECT * FROM foreign_name_gaps
 UNION ALL
 SELECT * FROM foreign_module_gaps
), foreign_witnesses AS (
 SELECT row.unit_key_hex, row.provider_module, row.consumer, row.domain, row.name,
        CASE WHEN ev.type IS 'object' THEN ev.value END AS ev_value,
        CASE WHEN ev.type IS 'object' THEN json_type(ev.value,'$.access_domain') END AS access_domain_type,
        CASE WHEN ev.type IS 'object' THEN ev.value->>'namespace' END AS ev_namespace,
        (json_type(row.detail,'$.evidence') IS NOT 'array'
         OR json_type(row.detail,'$.evidence_count') IS NOT 'integer'
         OR COALESCE(row.detail->>'evidence_count', 0)<=0
         OR json_array_length(row.detail,'$.evidence') IS NOT row.detail->>'evidence_count'
         OR ev.type IS NOT 'object') AS row_damaged,
        CASE WHEN ev.type IS NOT 'object' THEN 0 ELSE (
         COALESCE(json_type(ev.value,'$.access_domain'), '') NOT IN ('null','text')
         OR (json_type(ev.value,'$.access_domain') IS 'text' AND NOT (
          (ev.value->>'access_domain' IS 'crate'
           OR (COALESCE(length(ev.value->>'access_domain'), 0)>7
               AND substr(ev.value->>'access_domain',1,7) IS 'crate::'
               AND substr(ev.value->>'access_domain',-2) IS NOT '::'
               AND instr(ev.value->>'access_domain','::::') IS 0))
          AND (row.provider_module IS ev.value->>'access_domain'
               OR substr(row.provider_module,1,length(ev.value->>'access_domain')+2)
                  IS (ev.value->>'access_domain') || '::')))
        ) END AS domain_damaged,
        CASE WHEN ev.type IS NOT 'object' THEN 0 ELSE (
         ev.value->>'reason' IS NOT 'UnknownActivation'
         OR CASE WHEN row.name='' THEN (
          ev.value->>'subject_level' IS NOT 'module'
          OR json_type(ev.value,'$.origin_unit_key') IS NOT 'text'
          OR COALESCE(length(ev.value->>'origin_unit_key'), -1)<>64
          OR json_type(ev.value,'$.origin_module') IS NOT 'text'
          OR (json_type(ev.value,'$.shadowed') IS NOT NULL
              AND (json_type(ev.value,'$.shadowed') IS NOT 'array'
                   OR EXISTS (
                    SELECT 1 FROM json_each(ev.value,'$.shadowed') s
                    WHERE s.type IS NOT 'array'
                       OR json_array_length(s.value) IS NOT 2
                       OR COALESCE(s.value->>0,'') NOT IN ('type','value','macro')
                       OR json_type(s.value,'$[1]') IS NOT 'text'
                       OR COALESCE(length(s.value->>1),0)=0
                   )))
         ) ELSE (
          COALESCE(ev.value->>'namespace','') NOT IN ('type','value','macro')
          OR json_type(ev.value,'$.cfg_condition') IS NOT 'text'
          OR json_type(ev.value,'$.origin_module') IS NOT 'text'
          OR json_type(ev.value,'$.rel_path') IS NOT 'text'
          OR NOT (
           (json_type(ev.value,'$.origin_unit_key') IS NULL
            AND json_type(ev.value,'$.member_blob') IS 'integer'
            AND (json_type(ev.value,'$.declaration_id') IS 'integer'
                 OR json_type(ev.value,'$.import_ordinal') IS 'integer'))
           OR (json_type(ev.value,'$.origin_unit_key') IS 'text'
               AND COALESCE(length(ev.value->>'origin_unit_key'), -1)=64
               AND json_type(ev.value,'$.member_blob') IS NULL
               AND json_type(ev.value,'$.declaration_id') IS NULL
               AND json_type(ev.value,'$.import_ordinal') IS NULL))
         ) END
        ) END AS payload_damaged
 FROM foreign_gap_rows row
 LEFT JOIN json_each(row.detail,'$.evidence') ev
   ON json_type(row.detail,'$.evidence') IS 'array'
), foreign_seeds AS (
 SELECT fw.consumer AS module_path, fw.name, fw.ev_namespace AS namespace,
        fw.ev_value->>'origin_module' AS origin_module, fw.ev_value->>'rel_path' AS rel_path,
        json_object(
         'subject_level', COALESCE(fw.ev_value->>'subject_level','binding'),
         'cfg_condition', fw.ev_value->>'cfg_condition',
         'origin_unit_key', COALESCE(fw.ev_value->>'origin_unit_key', fw.unit_key_hex)
        ) AS detail,
        fw.domain, 0 AS damaged, NULL AS shadowed
 FROM foreign_witnesses fw
 WHERE fw.name<>''
   AND NOT fw.row_damaged AND NOT fw.domain_damaged AND NOT fw.payload_damaged
   AND fw.access_domain_type IS 'null'
 UNION ALL
 SELECT fw.consumer, '', '',
        fw.ev_value->>'origin_module', '',
        json_object(
         'subject_level', 'module',
         'origin_unit_key', fw.ev_value->>'origin_unit_key'
        ),
        fw.domain, 0,
        (SELECT CASE WHEN COUNT(*)=0 THEN NULL ELSE json_group_array(json(pair) ORDER BY pair) END
         FROM (
          SELECT json(s.value) AS pair
          FROM json_each(fw.ev_value,'$.shadowed') s
          WHERE json_type(fw.ev_value,'$.shadowed') IS 'array'
          UNION
          SELECT json_array(cert.namespace, cert.name) AS pair
          FROM $stage.binding_owners owner
          CROSS JOIN $stage.binding_names cert
           ON cert.unit_key=?2 AND cert.module_path=owner.module_path
          AND cert.rel_path=owner.rel_path AND cert.scope_identity=owner.scope_identity
          AND cert.complete=1
          CROSS JOIN $stage.binding_alternatives binding
           ON binding.unit_key=?2 AND binding.module_path=owner.module_path
          AND binding.rel_path=owner.rel_path AND binding.scope_identity=owner.scope_identity
          AND binding.namespace=cert.namespace AND binding.name=cert.name
          AND binding.origin IN ('declaration','named_import')
          WHERE owner.unit_key=?2 AND owner.module_path=fw.consumer
          AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
         ))
 FROM foreign_witnesses fw
 WHERE fw.name=''
   AND NOT fw.row_damaged AND NOT fw.domain_damaged AND NOT fw.payload_damaged
   AND fw.access_domain_type IS 'null'
 UNION ALL
 SELECT fw.consumer, fw.name, ns.value, '', '',
        json_object('reason','UnknownActivation'),
        fw.domain, 1, NULL
 FROM foreign_witnesses fw
 CROSS JOIN json_each('[\"type\",\"value\",\"macro\"]') ns
 WHERE fw.name<>''
   AND (fw.row_damaged OR fw.domain_damaged
        OR (fw.payload_damaged AND fw.access_domain_type IS 'null'))
   AND (fw.row_damaged
        OR COALESCE(fw.ev_namespace,'') NOT IN ('type','value','macro')
        OR ns.value=fw.ev_namespace)
 UNION ALL
 SELECT fw.consumer, '', '', '', '',
        json_object('reason','UnknownActivation'),
        fw.domain, 1, NULL
 FROM foreign_witnesses fw
 WHERE fw.name=''
   AND (fw.row_damaged OR fw.domain_damaged
        OR (fw.payload_damaged AND fw.access_domain_type IS 'null'))
 UNION ALL
 SELECT edge.consumer, '', '', edge.provider_module, '',
        json_object(
         'subject_level', 'module',
         'origin_unit_key', edge.unit_key_hex
        ),
        edge.domain, 0,
        (SELECT CASE WHEN COUNT(*)=0 THEN NULL ELSE json_group_array(json(pair) ORDER BY pair) END
         FROM (
          SELECT DISTINCT json_array(cert.namespace, cert.name) AS pair
          FROM $stage.binding_owners owner
          CROSS JOIN $stage.binding_names cert
           ON cert.unit_key=?2 AND cert.module_path=owner.module_path
          AND cert.rel_path=owner.rel_path AND cert.scope_identity=owner.scope_identity
          AND cert.complete=1
          CROSS JOIN $stage.binding_alternatives binding
           ON binding.unit_key=?2 AND binding.module_path=owner.module_path
          AND binding.rel_path=owner.rel_path AND binding.scope_identity=owner.scope_identity
          AND binding.namespace=cert.namespace AND binding.name=cert.name
          AND binding.origin IN ('declaration','named_import')
          WHERE owner.unit_key=?2 AND owner.module_path=edge.consumer
          AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
         ))
 FROM foreign_edge_domains edge
 WHERE edge.provider_summary_id IS NULL
), reach(module_path,name,namespace,origin_module,rel_path,detail,domain,damaged,seed_shadowed) AS (
 SELECT module_path,name,namespace,origin_module,rel_path,detail,MAX(domain),0,NULL
 FROM source_domains
 GROUP BY module_path,origin_module,rel_path,name,namespace,detail
 UNION
 SELECT seed.module_path,seed.name,seed.namespace,seed.origin_module,seed.rel_path,
        seed.detail,seed.domain,seed.damaged,seed.shadowed
 FROM foreign_seeds seed
 WHERE seed.name='' OR NOT EXISTS (
  SELECT 1 FROM $stage.binding_owners owner
  CROSS JOIN $stage.binding_names cert
   ON cert.unit_key=?2 AND cert.module_path=owner.module_path
  AND cert.rel_path=owner.rel_path AND cert.scope_identity=owner.scope_identity
  AND cert.namespace=seed.namespace AND cert.name=seed.name AND cert.complete=1
  CROSS JOIN $stage.binding_alternatives binding
   ON binding.unit_key=?2 AND binding.module_path=owner.module_path
  AND binding.rel_path=owner.rel_path AND binding.scope_identity=owner.scope_identity
  AND binding.namespace=cert.namespace AND binding.name=cert.name
  AND binding.origin IN ('declaration','named_import')
  WHERE owner.unit_key=?2 AND owner.module_path=seed.module_path
  AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
 )
 UNION
 SELECT edge.consumer,reach.name,reach.namespace,reach.origin_module,reach.rel_path,reach.detail,
        CASE WHEN reach.domain IS NULL THEN edge.domain
             WHEN edge.domain IS NULL THEN reach.domain
             ELSE max(edge.domain,reach.domain) END,
        reach.damaged,
        reach.seed_shadowed
 FROM reach
 CROSS JOIN edge_domains edge ON edge.provider=reach.module_path
 WHERE (reach.domain IS NULL OR edge.consumer=reach.domain
        OR substr(edge.consumer,1,length(reach.domain)+2)=reach.domain || '::')
 AND (reach.name='' OR NOT EXISTS (
  SELECT 1 FROM $stage.binding_owners owner
  CROSS JOIN $stage.binding_names cert
   ON cert.unit_key=?2 AND cert.module_path=owner.module_path
  AND cert.rel_path=owner.rel_path AND cert.scope_identity=owner.scope_identity
  AND cert.namespace=reach.namespace AND cert.name=reach.name AND cert.complete=1
  CROSS JOIN $stage.binding_alternatives binding
   ON binding.unit_key=?2 AND binding.module_path=owner.module_path
  AND binding.rel_path=owner.rel_path AND binding.scope_identity=owner.scope_identity
  AND binding.namespace=cert.namespace AND binding.name=cert.name
  AND binding.origin IN ('declaration','named_import')
  WHERE owner.unit_key=?2 AND owner.module_path=edge.consumer
  AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
 ))
), resolved_reach AS (
 SELECT DISTINCT
  reach.module_path,reach.name,reach.namespace,reach.origin_module,reach.rel_path,
  reach.detail,reach.domain,reach.damaged,
  CASE WHEN reach.name='' AND reach.damaged=0 THEN (
   SELECT CASE WHEN COUNT(*)=0 THEN NULL ELSE json_group_array(json(pair) ORDER BY pair) END
   FROM (
    SELECT json(s.value) AS pair
    FROM json_each(reach.seed_shadowed) s
    WHERE reach.seed_shadowed IS NOT NULL
    UNION
    SELECT json_array(cert.namespace, cert.name) AS pair
    FROM $stage.binding_owners owner
    CROSS JOIN $stage.binding_names cert
     ON cert.unit_key=?2 AND cert.module_path=owner.module_path
    AND cert.rel_path=owner.rel_path AND cert.scope_identity=owner.scope_identity
    AND cert.complete=1
    CROSS JOIN $stage.binding_alternatives binding
     ON binding.unit_key=?2 AND binding.module_path=owner.module_path
    AND binding.rel_path=owner.rel_path AND binding.scope_identity=owner.scope_identity
    AND binding.namespace=cert.namespace AND binding.name=cert.name
    AND binding.origin IN ('declaration','named_import')
    WHERE owner.unit_key=?2 AND owner.module_path=reach.module_path
    AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
   )
  ) END AS shadowed
 FROM reach
)
INSERT INTO main.rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
SELECT ?1,gap_kind,subject,jsonb(detail) FROM inventory_gaps WHERE subject NOT LIKE 'public-module-surface:%'
UNION ALL
SELECT ?1,'conditional_binding',
       CASE WHEN name='' THEN 'module:' || module_path ELSE module_path || '::' || name END,
       jsonb_object('evidence_count',COUNT(*),'evidence',json_group_array(
        CASE
         WHEN damaged=1 THEN
          CASE WHEN namespace='' THEN
           json_object('reason','UnknownActivation','access_domain',domain)
          ELSE
           json_object('reason','UnknownActivation','namespace',namespace,'access_domain',domain)
          END
         WHEN name='' THEN
          CASE WHEN shadowed IS NOT NULL THEN
           json_set(detail,'$.origin_module',origin_module,'$.access_domain',domain,
                    '$.reason','UnknownActivation','$.shadowed',json(shadowed))
          ELSE
           json_set(detail,'$.origin_module',origin_module,'$.access_domain',domain,
                    '$.reason','UnknownActivation')
          END
         ELSE
          json_set(detail,'$.namespace',namespace,'$.origin_module',origin_module,
                   '$.rel_path',rel_path,'$.access_domain',domain,'$.reason','UnknownActivation')
        END
        ORDER BY damaged,namespace,origin_module,rel_path,detail,domain,shadowed
       ))
FROM resolved_reach
GROUP BY module_path,name";

pub(in crate::analyzer::store) fn gaps_sql() -> String {
    let sql = sql(&with_inventory_gaps(STAGED_GAPS_TEMPLATE));
    let insert = "INSERT INTO main.rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)\nSELECT ?1,gap_kind,subject,jsonb(detail)";
    assert!(
        sql.contains(insert),
        "gap query must contain the expected insertion"
    );
    sql.replacen(insert, "SELECT ?1,gap_kind,subject,jsonb(detail)", 1)
}

#[cfg(test)]
fn gaps_insert_sql() -> String {
    sql(&with_inventory_gaps(STAGED_GAPS_TEMPLATE))
}

/// Compute gap rows on the derivation connection using recorded glob selections.
pub(in crate::analyzer::store::rust_unit_summaries) fn derive_gaps(
    conn: &Connection,
    unit: &UnitInputs,
    foreign_globs: &[([u8; 32], Option<i64>)],
    spool: &mut super::SummarySpool<'_>,
) -> Result<()> {
    let foreign_units: Vec<_> = foreign_globs
        .iter()
        .map(|(key, summary)| serde_json::json!([lower_hex_string(key), summary]))
        .collect();
    let foreign_json =
        serde_json::to_string(&foreign_units).expect("foreign conditional units serialize");
    let query = gaps_sql();
    let mut statement = conn.prepare_cached(&query)?;
    let mut rows = statement.query(params![
        unit.unit_id,
        unit.unit_key.as_slice(),
        foreign_json
    ])?;
    spool.append(
        "summary_propagated_gaps",
        std::iter::from_fn(|| match rows.next() {
            Ok(Some(row)) => Some((|| Ok(vec![row.get(1)?, row.get(2)?, row.get(3)?]))()),
            Ok(None) => None,
            Err(error) => Some(Err(error.into())),
        }),
    )
}

/// Record foreign glob targets during derivation, including unavailable units.
pub(in crate::analyzer::store::rust_unit_summaries) fn write(
    conn: &Connection,
    unit: &UnitInputs,
    summary: i64,
    cancellation: &crate::CancellationToken,
    spool: Option<&super::owned::OwnedRows>,
) -> Result<usize> {
    let key = unit.unit_key.as_slice();
    let (kind, name, manifest_version, bytes, selected): (
        String,
        String,
        Option<i64>,
        Option<Vec<u8>>,
        bool,
    ) = conn
        .prepare_cached(&sql(&format!(
            "SELECT target_kind,crate_name,manifest_version,manifest_bytes,({})
             FROM $stage.context WHERE unit_key=?1",
            super::SELECTED_SQL
        )))?
        .query_row(
            params![
                key,
                super::super::rust_unit_summary_derivation_identity().as_slice()
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
    assert!(
        selected,
        "summary publication requires owned staged products: {}",
        unit.label
    );
    let digest = crate::analyzer::store::surface_relations::list_digest(
        crate::analyzer::store::surface_relations::RUST_RELATIONS,
    );
    // Merge the topology's inactive-placement key before surface translation.
    // Duplicate active non-include module placements use unknown activation.
    let inactive_sql = sql("WITH counts AS (
      SELECT module_path,count(*) n FROM $stage.walk WHERE unit_key=?2
      AND placement<>'include' AND activation=1 GROUP BY module_path
    ), candidates AS (
      SELECT w.*, CASE WHEN w.activation=1 THEN -1 ELSE w.activation END inactive_activation
      FROM $stage.walk w LEFT JOIN counts USING(module_path)
      WHERE w.unit_key=?2 AND w.rel_path IS NOT NULL
        AND (w.activation<>1 OR (w.blob_id IS NOT NULL AND (counts.n>1 OR EXISTS(SELECT 1 FROM $stage.discovery_gaps gap WHERE gap.unit_key=?2 AND gap.gap_kind='duplicate_placement' AND gap.subject=w.module_path))))
    ), ranked AS (
      SELECT *,min(inactive_activation) OVER placement_key merged_activation,
        row_number() OVER (placement_key ORDER BY row_ordinal) choice
      FROM candidates WINDOW placement_key AS (PARTITION BY module_path,rel_path,placement,
        COALESCE(mount_blob_id,-1),COALESCE(mount_start_byte,-1),scope_ordinal)
    ), grouped AS (
      SELECT module_path,rel_path,placement,scope_ordinal,blob_id,merged_activation activation
      FROM ranked WHERE choice=1
    ) SELECT DISTINCT p.module_path,i.input_ordinal,p.placement,ids.surface_ordinal,
        p.activation,p.blob_id,p.scope_ordinal
      FROM grouped p JOIN resolution_unit_summary_input_files i
        ON i.summary_id=?1 AND i.rel_path=p.rel_path AND i.source_role='inactive_source'
      LEFT JOIN surface_sets sets ON sets.blob_id=p.blob_id AND sets.list_digest=?3
      LEFT JOIN surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=7 AND ids.dense_id=p.scope_ordinal");
    use super::super::{MainReadRule, with_writer_insert, with_writer_main_reads};
    let inactive = with_writer_main_reads(
        &[
            MainReadRule {
                table: "resolution_unit_summary_input_files",
                columns: Some(&["summary_id", "rel_path", "source_role", "input_ordinal"]),
            },
            MainReadRule {
                table: "surface_sets",
                columns: Some(&["blob_id", "list_digest", "set_id"]),
            },
            MainReadRule {
                table: "surface_ids",
                columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
            },
        ],
        || {
            Ok(conn
                .prepare_cached(&inactive_sql)?
                .query_map(params![summary, key, digest], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
    )?;
    let mut placements = std::collections::BTreeSet::new();
    for (module, input, placement, scope, activation, blob, dense_scope) in inactive {
        assert!(
            scope.is_some() || (blob.is_none() && dense_scope == 0),
            "inactive scope missing surface translation: {:?}",
            (
                &module,
                input,
                &placement,
                scope,
                activation,
                blob,
                dense_scope
            )
        );
        placements.insert((module, input, placement, scope, activation));
    }
    let mut written = 0;
    for (ordinal, (module, input, placement, scope, activation)) in
        placements.into_iter().enumerate()
    {
        written += with_writer_insert(
            "rust_resolution_unit_summary_inactive_placements",
            &[],
            || {
                Ok(conn.prepare_cached("INSERT INTO rust_resolution_unit_summary_inactive_placements(summary_id,placement_ordinal,module_path,input_file_ordinal,placement,module_scope_surface_ordinal,activation) VALUES(?1,?2,?3,?4,?5,?6,?7)")?
            .execute(params![summary,ordinal as i64,module,input,placement,scope,activation])?)
            },
        )?;
    }
    for (target, statement, rules) in [
        ("rust_resolution_unit_summary_container_attributes", container_attributes_sql(), &[] as &'static [MainReadRule]),
        ("rust_resolution_unit_summary_placement_attributes_surface", placement_attributes_sql(), &[
            MainReadRule { table: "resolution_unit_summary_members", columns: Some(&["summary_id", "rel_path", "source_role", "blob_id", "member_ordinal"]) },
            MainReadRule { table: "surface_ids", columns: Some(&["surface_ordinal", "set_id", "id_space", "dense_id"]) },
            MainReadRule { table: "resolution_member_scope_properties", columns: Some(&["blob_id", "definition_semantic_key", "scope_head_node_key", "scope_kind"]) },
        ]),
        ("rust_resolution_unit_summary_file_naming", "INSERT INTO rust_resolution_unit_summary_file_naming
            SELECT ?1,m.member_ordinal,jsonb(n.package_components),
                COALESCE((SELECT group_concat(value,'.' ORDER BY CAST(key AS INTEGER)) FROM json_each(n.package_components)),''),jsonb(n.root_components)
            FROM $stage.naming n JOIN resolution_unit_summary_members m
                ON m.summary_id=?1 AND m.rel_path=n.rel_path WHERE n.unit_key=?2".into(), &[
            MainReadRule { table: "resolution_unit_summary_members", columns: Some(&["summary_id", "member_ordinal", "rel_path"]) },
        ]),
        ("rust_resolution_unit_summary_public_surface_gaps", format!("{GAPS} INSERT INTO rust_resolution_unit_summary_public_surface_gaps
            SELECT ?1,gap_kind,subject FROM gaps WHERE subject LIKE 'public-module-surface:%'"), &[]),
    ] {
        written += with_writer_insert(target, rules, || Ok(conn.prepare_cached(&sql(&statement))?.execute(params![summary, key])?))?;
    }
    if let Some(spool) = spool {
        with_writer_insert("rust_resolution_unit_summary_gaps", &[], || {
            spool.visit("summary_propagated_gaps", 4, |rows, _| {
                let mut values: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(rows.len() * 4);
                for row in rows {
                    assert_eq!(row.len(), 3, "propagated gap row: {row:?}");
                    values.push(&summary);
                    values.extend(row.iter().map(|value| value as &dyn rusqlite::ToSql));
                }
                if !super::super::super::row_batch::insert_rows(
                    conn,
                    "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail) VALUES",
                    "(?,?,?,?)",
                    4,
                    &values,
                    cancellation,
                )? {
                    return Err(StoreError::cancelled("Rust summary gap publication cancelled"));
                }
                written += rows.len();
                Ok(())
            })
        })?;
    }
    // Structured evidence constraints remain enforced by the existing endpoint
    // writer and child CHECKs, including mandatory local/foreign coordinates.
    written += with_writer_insert(
        "rust_resolution_unit_summary_gap_references",
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_gaps",
                columns: None,
            },
            MainReadRule {
                table: "resolution_unit_summaries",
                columns: Some(&["summary_id", "unit_key"]),
            },
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&["summary_id", "blob_id", "member_ordinal"]),
            },
            MainReadRule {
                table: "resolution_unit_summary_placements",
                columns: Some(&["summary_id", "member_ordinal", "container_path"]),
            },
        ],
        || {
            Ok(conn
                .prepare_cached(GAP_REFERENCES_SQL)?
                .execute([summary])?)
        },
    )?;
    assert_eq!(manifest_version.is_some(), bytes.is_some());
    let development_capable = if let Some(bytes) = bytes {
        let manifest: toml::Value = toml::from_str(
            std::str::from_utf8(&bytes)
                .map_err(|e| StoreError::corrupt(format!("Cargo manifest is not UTF-8: {e}")))?,
        )
        .map_err(|e| StoreError::corrupt(format!("invalid Cargo manifest: {e}")))?;
        match kind.as_str() {
            "lib" => manifest
                .get("lib")
                .and_then(|t| t.get("test"))
                .and_then(toml::Value::as_bool)
                .unwrap_or(true),
            "bin" => manifest
                .get("bin")
                .and_then(toml::Value::as_array)
                .and_then(|targets| {
                    targets.iter().find(|t| {
                        t.get("name")
                            .and_then(toml::Value::as_str)
                            .is_some_and(|n| n.replace('-', "_") == name)
                    })
                })
                .and_then(|t| t.get("test"))
                .and_then(toml::Value::as_bool)
                .unwrap_or(true),
            "example" | "test" | "bench" => true,
            "build" => false,
            "detached" => unreachable!("detached Rust context has no manifest"),
            other => panic!("unknown Rust target kind {other:?}"),
        }
    } else {
        assert_eq!(kind, "detached");
        false
    };
    let contexts = with_writer_insert(
        "rust_resolution_unit_summary_contexts",
        &[MainReadRule {
            table: "rust_resolution_unit_summary_contexts",
            columns: Some(&["", "summary_id"]),
        }],
        || {
            Ok(conn.prepare_cached(&sql("INSERT INTO rust_resolution_unit_summary_contexts
        SELECT ?1,target_kind,crate_name,edition,prelude,jsonb(cfg_atoms),inventory_complete,?3,broad_complete,extern_prelude_open,broad_partial_scope,workspace_root_dir,public_surface_digest
        FROM $stage.context WHERE unit_key=?2"))?.execute(params![summary,key,development_capable])?)
        },
    )?;
    assert_eq!(contexts, 1, "{} has one Rust unit context", unit.label);
    let probes = with_writer_insert("rust_resolution_unit_summary_path_probes", &[], || {
        Ok(conn
            .prepare_cached(&sql(
                "INSERT INTO rust_resolution_unit_summary_path_probes(probe_key,summary_id)
        SELECT DISTINCT probe_key,?1 FROM $stage.path_probes WHERE unit_key=?2",
            ))?
            .execute(params![summary, key])?)
    })?;
    Ok(written + contexts + probes)
}

// Each source carries its own placement; path-level container priority cannot classify it.
pub(super) fn placement_attributes_sql() -> String {
    format!(
        "{SOURCES} INSERT INTO rust_resolution_unit_summary_placement_attributes_surface
            SELECT ?1,CASE s.container_path WHEN 'crate' THEN '' ELSE s.container_path END,
                m.member_ordinal,s.placement,s.source_kind,{enum_ordinal}
            FROM sources s JOIN containers c USING(container_path)
            JOIN resolution_unit_summary_members m ON m.summary_id=?1 AND m.rel_path=s.rel_path
                AND m.source_role=s.source_kind AND m.blob_id=s.blob_id
            WHERE s.choice=1 AND c.choice=1",
        enum_ordinal = super::super::placement_impl::enum_ordinal(
            "m.member_ordinal",
            "s.blob_id",
            "s.enum_scope_node_key"
        ),
    )
}

pub(super) fn container_attributes_sql() -> String {
    format!(
        "{CONTAINERS} INSERT INTO rust_resolution_unit_summary_container_attributes
            SELECT ?1,CASE container_path WHEN 'crate' THEN '' ELSE container_path END,kind
            FROM ranked WHERE choice=1"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity;
    use crate::analyzer::store::sealed_families::Fixture;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15082+#15292: staged gaps must propagate shadows and fail closed on malformed evidence across re-export hops"
    )]
    fn staged_gaps_sql_propagates_shadows_and_fails_closed_on_malformed_shadowed() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        crate::analyzer::store::rust_crates::register_point_export_functions(&conn).unwrap();
        let _fixture = Fixture::new(&conn);
        super::super::prepare(&conn).unwrap();

        let missing_key = [1u8; 32];
        let provider_key = [2u8; 32];
        let facade_key = [3u8; 32];
        let reexport_key = [4u8; 32];
        let missing_hex = lower_hex_string(&missing_key);
        let provider_hex = lower_hex_string(&provider_key);

        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'test-epoch')
             ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch",
            [],
        )
        .unwrap();
        let insert_summary = |key: &[u8; 32], digest: &[u8; 32]| -> i64 {
            conn.execute(
                "INSERT INTO resolution_unit_summaries(
                    lang, unit_kind, unit_key, summary_digest, producer_epoch,
                    derivation_identity, complete, output_digest, publication_state,
                    lookup_digest, interface_digest, consumed_count)
                 VALUES('rust', 'rust_crate', ?1, ?2, 'test-epoch', ?3, 1, ?2, 'complete', ?2, ?2, 0)",
                params![
                    key.as_slice(),
                    digest.as_slice(),
                    rust_unit_summary_derivation_identity().as_slice(),
                ],
            )
            .unwrap();
            conn.last_insert_rowid()
        };
        let provider_sum = insert_summary(&provider_key, &[12u8; 32]);
        let facade_sum = insert_summary(&facade_key, &[13u8; 32]);
        let reexport_sum = insert_summary(&reexport_key, &[14u8; 32]);

        let insert_blob = |oid: &str| -> i64 {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'rust')",
                [oid],
            )
            .unwrap();
            let blob_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO blob_meta(
                    blob_id, lang, contains_tests, content_package, stored_unit_count,
                    range_count, signature_count, signature_metadata_count, supertype_count,
                    child_count, import_statement_count, type_identifier_count, is_complete)
                 VALUES(?1, 'rust', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 0)",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_fact_manifests(
                    blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
                    declaration_unit_count, node_count, role_count, occurrence_role_count,
                    logical_rows, payload_bytes, publication_state)
                 VALUES(?1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 'building')",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_manifests(
                    blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,
                    item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,
                    macro_contexts_version,census_version,impl_count,boundary_count,arguments_version)
                 VALUES(?1,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1)",
                [blob_id],
            )
            .unwrap();
            blob_id
        };
        let provider_blob = insert_blob(&"a".repeat(40));
        let facade_blob = insert_blob(&"b".repeat(40));
        let reexport_blob = insert_blob(&"c".repeat(40));

        for (blob, ordinal, parent, name, scope) in [
            (provider_blob, 0i64, None, "", 0i64),
            (provider_blob, 1, Some(0), "inner", 1),
            (provider_blob, 2, Some(0), "from_inner", 2),
            (facade_blob, 0, None, "", 0),
            (reexport_blob, 0, None, "", 0),
        ] {
            conn.execute(
                "INSERT INTO source_rust_module_scopes(
                    blob_id, ordinal, parent_ordinal, declaration_id, module_name, imports_macros, resolution_scope)
                 VALUES(?1, ?2, ?3, NULL, ?4, 0, ?5)",
                params![blob, ordinal, parent, name, scope],
            )
            .unwrap();
        }
        for (blob, ordinal, module_path) in [
            (provider_blob, 0i64, "missing::upstream"),
            (provider_blob, 1, "missing::upstream"),
            (provider_blob, 2, "crate::inner"),
            (facade_blob, 0, "provider"),
            (reexport_blob, 0, "facade"),
        ] {
            conn.execute(
                "INSERT INTO rust_import_targets(
                    blob_id, lang, ordinal, module_path, is_glob, visibility,
                    owner_module, owner_start, owner_end, cfg_condition)
                 VALUES(?1, 'rust', ?2, ?3, 1, 'public', 'crate', 0, 0, 'always')",
                params![blob, ordinal, module_path],
            )
            .unwrap();
        }

        // Stage provider modules (`crate`, `crate::inner`, `crate::from_inner`) and globs.
        for (ord, module_path, scope_ord, parent) in [
            (0i64, "crate", 0i64, None),
            (1, "crate::inner", 1, Some("crate")),
            (2, "crate::from_inner", 2, Some("crate")),
        ] {
            conn.execute(
                &sql("INSERT INTO $stage.sources(unit_key, row_ordinal, module_path, blob_id, scope_ordinal, rel_path, placement, parent_path)
                      VALUES(?1, ?2, ?3, ?4, ?5, 'provider/src/lib.rs', 'inline', ?6)"),
                params![provider_key.as_slice(), ord, module_path, provider_blob, scope_ord, parent],
            )
            .unwrap();
        }
        for (ord, module_path, import_ord, binder_scope, target_key, target_module) in [
            (
                0i64,
                "crate",
                0i64,
                0i64,
                missing_key.as_slice(),
                "crate::upstream",
            ),
            (
                1,
                "crate::inner",
                1,
                1,
                missing_key.as_slice(),
                "crate::upstream",
            ),
            (
                2,
                "crate::from_inner",
                2,
                2,
                provider_key.as_slice(),
                "crate::inner",
            ),
        ] {
            conn.execute(
                &sql("INSERT INTO $stage.globs(unit_key, row_ordinal, module_path, blob_id, import_ordinal, binder_scope, target_crate_key, target_module_path)
                      VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"),
                params![provider_key.as_slice(), ord, module_path, provider_blob, import_ord, binder_scope, target_key, target_module],
            )
            .unwrap();
        }
        // Stage provider explicit shadows (complete declaration in crate and crate::inner;
        // incomplete binding `cond_only` and glob binding `via_glob` must be excluded).
        for (ord, module_path) in [
            (0i64, "crate"),
            (1, "crate::inner"),
            (2, "crate::from_inner"),
        ] {
            conn.execute(
                &sql("INSERT INTO $stage.binding_owners(unit_key, row_ordinal, module_path, kind, rel_path, scope_identity, closed)
                      VALUES(?1, ?2, ?3, 'module', '', X'', 1)"),
                params![provider_key.as_slice(), ord, module_path],
            )
            .unwrap();
        }
        for (ord, module_path, ns, name, complete, origin) in [
            (0i64, "crate", "value", "shadowed_fn", 1i64, "declaration"),
            (1, "crate", "value", "cond_only", 0, "declaration"),
            (2, "crate", "value", "via_glob", 1, "glob"),
            (3, "crate::inner", "value", "inner_shadow", 1, "declaration"),
            (
                4,
                "crate::from_inner",
                "type",
                "FromInnerShadow",
                1,
                "named_import",
            ),
        ] {
            conn.execute(
                &sql("INSERT INTO $stage.binding_names(unit_key, row_ordinal, module_path, rel_path, scope_identity, namespace, name, complete)
                      VALUES(?1, ?2, ?3, '', X'', ?4, ?5, ?6)"),
                params![provider_key.as_slice(), ord, module_path, ns, name, complete],
            )
            .unwrap();
            conn.execute(
                &sql("INSERT INTO $stage.binding_alternatives(unit_key, row_ordinal, module_path, rel_path, scope_identity, namespace, name, origin)
                      VALUES(?1, ?2, ?3, '', X'', ?4, ?5, ?6)"),
                params![provider_key.as_slice(), ord, module_path, ns, name, origin],
            )
            .unwrap();
        }

        // Publish provider's module container attribute so facade's foreign glob recognizes it.
        conn.execute(
            "INSERT INTO resolution_unit_summary_containers(summary_id, container_path, parent_container_path)
             VALUES(?1, '', NULL)",
            [provider_sum],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id, container_path, kind)
             VALUES(?1, '', 'module')",
            [provider_sum],
        )
        .unwrap();

        // Stage facade (`pub use provider::*` + explicit named_import `facade_shadow`).
        conn.execute(
            &sql("INSERT INTO $stage.sources(unit_key, row_ordinal, module_path, blob_id, scope_ordinal, rel_path, placement, parent_path)
                  VALUES(?1, 0, 'crate', ?2, 0, 'facade/src/lib.rs', 'inline', NULL)"),
            params![facade_key.as_slice(), facade_blob],
        )
        .unwrap();
        conn.execute(
            &sql("INSERT INTO $stage.globs(unit_key, row_ordinal, module_path, blob_id, import_ordinal, binder_scope, target_crate_key, target_module_path)
                  VALUES(?1, 0, 'crate', ?2, 0, 0, ?3, 'crate')"),
            params![facade_key.as_slice(), facade_blob, provider_key.as_slice()],
        )
        .unwrap();
        conn.execute(
            &sql("INSERT INTO $stage.binding_owners(unit_key, row_ordinal, module_path, kind, rel_path, scope_identity, closed)
                  VALUES(?1, 0, 'crate', 'module', '', X'', 1)"),
            params![facade_key.as_slice()],
        )
        .unwrap();
        conn.execute(
            &sql("INSERT INTO $stage.binding_names(unit_key, row_ordinal, module_path, rel_path, scope_identity, namespace, name, complete)
                  VALUES(?1, 0, 'crate', '', X'', 'value', 'facade_shadow', 1)"),
            params![facade_key.as_slice()],
        )
        .unwrap();
        conn.execute(
            &sql("INSERT INTO $stage.binding_alternatives(unit_key, row_ordinal, module_path, rel_path, scope_identity, namespace, name, origin)
                  VALUES(?1, 0, 'crate', '', X'', 'value', 'facade_shadow', 'named_import')"),
            params![facade_key.as_slice()],
        )
        .unwrap();

        // A second foreign hop exercises the same damaged evidence after it
        // has been republished by the first facade.
        conn.execute("INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path) VALUES(?1,'',NULL)", [facade_sum]).unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind) VALUES(?1,'','module')", [facade_sum]).unwrap();
        conn.execute(&sql("INSERT INTO $stage.sources(unit_key,row_ordinal,module_path,blob_id,scope_ordinal,rel_path,placement) VALUES(?1,0,'crate',?2,0,'reexport/src/lib.rs','inline')"), params![reexport_key.as_slice(),reexport_blob]).unwrap();
        conn.execute(&sql("INSERT INTO $stage.globs(unit_key,row_ordinal,module_path,blob_id,import_ordinal,binder_scope,target_crate_key,target_module_path) VALUES(?1,0,'crate',?2,0,0,?3,'crate')"), params![reexport_key.as_slice(),reexport_blob,facade_key.as_slice()]).unwrap();

        let gaps = gaps_insert_sql();
        let unavailable_missing =
            serde_json::json!([[missing_hex, serde_json::Value::Null]]).to_string();
        conn.execute(
            &gaps,
            params![provider_sum, provider_key.as_slice(), unavailable_missing],
        )
        .unwrap();

        let detail_json = |sum: i64, subject: &str| -> serde_json::Value {
            let text: String = conn
                .query_row(
                    "SELECT json(detail) FROM rust_resolution_unit_summary_gaps
                     WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject=?2",
                    params![sum, subject],
                    |r| r.get(0),
                )
                .unwrap();
            serde_json::from_str(&text).unwrap()
        };

        let prov_root = detail_json(provider_sum, "module:crate");
        assert_eq!(
            prov_root["evidence"][0]["shadowed"],
            serde_json::json!([["value", "shadowed_fn"]]),
            "provider module:crate must carry only complete explicit shadows: {prov_root}"
        );
        let prov_from_inner = detail_json(provider_sum, "module:crate::from_inner");
        assert_eq!(
            prov_from_inner["evidence"][0]["shadowed"],
            serde_json::json!([["type", "FromInnerShadow"], ["value", "inner_shadow"]]),
            "same-crate hop must union upstream and consumer explicit shadows in canonical order: {prov_from_inner}"
        );

        let facade_foreign = serde_json::json!([[provider_hex, provider_sum]]).to_string();
        let assert_worker_rows = |summary, key: &[u8], foreign: &str| {
            let mut statement = conn.prepare(&gaps_sql()).unwrap();
            let mut worker = statement
                .query_map(params![summary, key, foreign], |row| {
                    Ok((
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let mut statement = conn.prepare("SELECT gap_kind,subject,detail FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1").unwrap();
            let mut written = statement
                .query_map([summary], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            worker.sort();
            written.sort();
            assert_eq!(
                worker, written,
                "worker gap rows must match the original writer bytes"
            );
        };
        conn.execute(
            &gaps,
            params![facade_sum, facade_key.as_slice(), facade_foreign],
        )
        .unwrap();
        assert_worker_rows(facade_sum, facade_key.as_slice(), &facade_foreign);
        let facade_root = detail_json(facade_sum, "module:crate");
        assert_eq!(
            facade_root["evidence"][0]["shadowed"],
            serde_json::json!([["value", "facade_shadow"], ["value", "shadowed_fn"]]),
            "cross-crate hop must union upstream provider and consumer facade explicit shadows: {facade_root}"
        );

        let original: Vec<u8> = conn.query_row(
            "SELECT detail FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='module:crate'",
            [provider_sum], |row| row.get(0),
        ).unwrap();
        // Corrupt provider's shadowed array and verify staged walk fails closed on facade.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_gaps
             SET detail=jsonb_set(detail, '$.evidence[0].shadowed', json('[[\"bogus\",\"shadowed_fn\"]]'))
             WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='module:crate'",
            [provider_sum],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1",
            [facade_sum],
        )
        .unwrap();
        conn.execute(
            &gaps,
            params![facade_sum, facade_key.as_slice(), facade_foreign],
        )
        .unwrap();
        assert_worker_rows(facade_sum, facade_key.as_slice(), &facade_foreign);
        let facade_damaged = detail_json(facade_sum, "module:crate");
        assert_eq!(
            facade_damaged["evidence"],
            serde_json::json!([{"reason": "UnknownActivation", "access_domain": null}]),
            "malformed upstream shadowed array must fail closed in staged walk: {facade_damaged}"
        );

        let reexport_foreign =
            serde_json::json!([[lower_hex_string(&facade_key), facade_sum]]).to_string();
        for (label, corruption) in [
            (
                "non-object",
                "jsonb('{\"evidence_count\":1,\"evidence\":[\"bad\"]}')",
            ),
            (
                "invalid access",
                "jsonb_set(detail,'$.evidence[0].access_domain','bogus')",
            ),
            (
                "missing import",
                "jsonb_remove(detail,'$.evidence[0].import_ordinal')",
            ),
            ("count mismatch", "jsonb_set(detail,'$.evidence_count',2)"),
        ] {
            conn.execute("UPDATE rust_resolution_unit_summary_gaps SET detail=?2 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='module:crate'", params![provider_sum,original]).unwrap();
            conn.execute(&format!("UPDATE rust_resolution_unit_summary_gaps SET detail={corruption} WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='module:crate'"), [provider_sum]).unwrap();
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_gaps WHERE summary_id IN (?1,?2)",
                params![facade_sum, reexport_sum],
            )
            .unwrap();
            conn.execute(
                &gaps,
                params![facade_sum, facade_key.as_slice(), facade_foreign],
            )
            .unwrap();
            conn.execute(
                &gaps,
                params![reexport_sum, reexport_key.as_slice(), reexport_foreign],
            )
            .unwrap();
            assert_worker_rows(facade_sum, facade_key.as_slice(), &facade_foreign);
            assert_worker_rows(reexport_sum, reexport_key.as_slice(), &reexport_foreign);
            let forwarded = detail_json(reexport_sum, "module:crate");
            assert!(
                forwarded["evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|e| e["reason"] == "UnknownActivation"),
                "{label}: {forwarded}"
            );
        }

        super::super::clear(&conn).unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15292: diamond and cyclic same-crate glob graphs must not enumerate 2^N shadow sets"
    )]
    fn staged_gaps_sql_stays_bounded_through_diamond_and_cyclic_same_crate_globs() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        crate::analyzer::store::rust_crates::register_point_export_functions(&conn).unwrap();
        let _fixture = Fixture::new(&conn);
        super::super::prepare(&conn).unwrap();

        let missing_key = [7u8; 32];
        let unit_key = [8u8; 32];
        let missing_hex = lower_hex_string(&missing_key);

        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'test-epoch')
             ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(
                lang, unit_kind, unit_key, summary_digest, producer_epoch,
                derivation_identity, complete, output_digest, publication_state,
                lookup_digest, interface_digest, consumed_count)
             VALUES('rust', 'rust_crate', ?1, ?2, 'test-epoch', ?3, 1, ?2, 'complete', ?2, ?2, 0)",
            params![
                unit_key.as_slice(),
                [18u8; 32].as_slice(),
                rust_unit_summary_derivation_identity().as_slice(),
            ],
        )
        .unwrap();
        let summary_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'rust')",
            ["c".repeat(40)],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
                blob_id, lang, contains_tests, content_package, stored_unit_count,
                range_count, signature_count, signature_metadata_count, supertype_count,
                child_count, import_statement_count, type_identifier_count, is_complete)
             VALUES(?1, 'rust', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 0)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(
                blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
                declaration_unit_count, node_count, role_count, occurrence_role_count,
                logical_rows, payload_bytes, publication_state)
             VALUES(?1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_rust_manifests(
                blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,
                item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,
                macro_contexts_version,census_version,impl_count,boundary_count,arguments_version)
             VALUES(?1,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1)",
            [blob_id],
        )
        .unwrap();

        // Build crate root + 20 stacked diamonds (m0 -> a_i/b_i -> m_i) plus back-edge cycle m20 -> m0.
        // Without keeping `shadowed` out of recursive state, this produces >= 2^20 states.
        const STAGES: usize = 20;
        let mut modules: Vec<(String, String)> = vec![("".into(), "crate".into())];
        modules.push(("m0".into(), "crate::m0".into()));
        for i in 1..=STAGES {
            modules.push((format!("a{i}"), format!("crate::a{i}")));
            modules.push((format!("b{i}"), format!("crate::b{i}")));
            modules.push((format!("m{i}"), format!("crate::m{i}")));
        }

        let mut scope_of = std::collections::HashMap::new();
        for (ord, (short, path)) in modules.iter().enumerate() {
            let ord_i64 = ord as i64;
            let parent_ord = if ord == 0 { None } else { Some(0i64) };
            let parent_path = if ord == 0 { None } else { Some("crate") };
            conn.execute(
                "INSERT INTO source_rust_module_scopes(
                    blob_id, ordinal, parent_ordinal, declaration_id, module_name, imports_macros, resolution_scope)
                 VALUES(?1, ?2, ?3, NULL, ?4, 0, ?2)",
                params![blob_id, ord_i64, parent_ord, short],
            )
            .unwrap();
            conn.execute(
                &sql("INSERT INTO $stage.sources(unit_key, row_ordinal, module_path, blob_id, scope_ordinal, rel_path, placement, parent_path)
                      VALUES(?1, ?2, ?3, ?4, ?2, 'crate/src/lib.rs', 'inline', ?5)"),
                params![unit_key.as_slice(), ord_i64, path, blob_id, parent_path],
            )
            .unwrap();
            if ord > 0 {
                let shadow_name = format!("s_{short}");
                conn.execute(
                    &sql("INSERT INTO $stage.binding_owners(unit_key, row_ordinal, module_path, kind, rel_path, scope_identity, closed)
                          VALUES(?1, ?2, ?3, 'module', '', X'', 1)"),
                    params![unit_key.as_slice(), ord_i64, path],
                )
                .unwrap();
                conn.execute(
                    &sql("INSERT INTO $stage.binding_names(unit_key, row_ordinal, module_path, rel_path, scope_identity, namespace, name, complete)
                          VALUES(?1, ?2, ?3, '', X'', 'value', ?4, 1)"),
                    params![unit_key.as_slice(), ord_i64, path, shadow_name],
                )
                .unwrap();
                conn.execute(
                    &sql("INSERT INTO $stage.binding_alternatives(unit_key, row_ordinal, module_path, rel_path, scope_identity, namespace, name, origin)
                          VALUES(?1, ?2, ?3, '', X'', 'value', ?4, 'declaration')"),
                    params![unit_key.as_slice(), ord_i64, path, shadow_name],
                )
                .unwrap();
            }
            scope_of.insert(path.clone(), ord_i64);
        }

        let mut glob_ord = 0i64;
        let mut add_glob = |consumer: &str, target_key: &[u8; 32], target_module: &str| {
            let scope = scope_of[consumer];
            conn.execute(
                "INSERT INTO rust_import_targets(
                    blob_id, lang, ordinal, module_path, is_glob, visibility,
                    owner_module, owner_start, owner_end, cfg_condition)
                 VALUES(?1, 'rust', ?2, ?3, 1, 'public', 'crate', 0, 0, 'always')",
                params![blob_id, glob_ord, target_module],
            )
            .unwrap();
            conn.execute(
                &sql("INSERT INTO $stage.globs(unit_key, row_ordinal, module_path, blob_id, import_ordinal, binder_scope, target_crate_key, target_module_path)
                      VALUES(?1, ?2, ?3, ?4, ?2, ?5, ?6, ?7)"),
                params![
                    unit_key.as_slice(),
                    glob_ord,
                    consumer,
                    blob_id,
                    scope,
                    target_key.as_slice(),
                    target_module
                ],
            )
            .unwrap();
            glob_ord += 1;
        };

        // Unavailable foreign glob enters at crate::m0.
        add_glob("crate::m0", &missing_key, "crate::upstream");
        for i in 1..=STAGES {
            let prev = format!("crate::m{}", i - 1);
            let a = format!("crate::a{i}");
            let b = format!("crate::b{i}");
            let next = format!("crate::m{i}");
            add_glob(&a, &unit_key, &prev);
            add_glob(&b, &unit_key, &prev);
            add_glob(&next, &unit_key, &a);
            add_glob(&next, &unit_key, &b);
        }
        // Close the cycle back to m0.
        add_glob("crate::m0", &unit_key, &format!("crate::m{STAGES}"));

        let unavailable_missing =
            serde_json::json!([[missing_hex, serde_json::Value::Null]]).to_string();
        conn.execute(
            &gaps_insert_sql(),
            params![summary_id, unit_key.as_slice(), unavailable_missing],
        )
        .unwrap();

        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id=?1 AND gap_kind='conditional_binding'",
                [summary_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, (1 + 3 * STAGES) as i64);

        let m20_text: String = conn
            .query_row(
                "SELECT json(detail) FROM rust_resolution_unit_summary_gaps
                 WHERE summary_id=?1 AND gap_kind='conditional_binding' AND subject='module:crate::m20'",
                [summary_id],
                |r| r.get(0),
            )
            .unwrap();
        let m20: serde_json::Value = serde_json::from_str(&m20_text).unwrap();
        assert_eq!(
            m20["evidence_count"], 1,
            "m20 must collapse to 1 witness: {m20}"
        );
        assert_eq!(
            m20["evidence"][0]["shadowed"],
            serde_json::json!([["value", "s_m0"], ["value", "s_m20"]]),
            "m20 must preserve seed + destination shadows without leaking diamond branches: {m20}"
        );

        super::super::clear(&conn).unwrap();
    }
}
