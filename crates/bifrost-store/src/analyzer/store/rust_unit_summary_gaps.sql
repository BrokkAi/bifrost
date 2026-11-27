-- A conditional producer has no active endpoint to carry it through the
-- binding fixpoint. Keep its name and source witness at the origin and at
-- each module that could import it, using resolved same-crate and cross-crate
-- module-scope glob edges and the same access domains as ordinary bindings.
-- Relative `pub(in ...)` restrictions resolve through the same module tree walk
-- as `rust_crate_visibility_routes.sql`; an unresolved restriction preserves
-- any known domain and otherwise leaves access open.
WITH RECURSIVE conditional AS (
 SELECT gap.subject, evidence.value AS detail,
        evidence.value->>'member_blob' AS blob_id,
        evidence.value->>'declaration_id' AS declaration_id,
        evidence.value->>'import_ordinal' AS import_ordinal
 FROM main.rust_resolution_unit_summary_gaps gap
 CROSS JOIN json_each(gap.detail,'$.evidence') evidence
 WHERE gap.summary_id=?1 AND gap.gap_kind='unknown_activation'
 AND evidence.value->>'subject_level'='binding'
), sources AS (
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
 CROSS JOIN main.rust_crate_container_sources source ON source.topology_id=?2
  AND source.container_path=substr(seed.subject,1,length(seed.subject)-length(unit.identifier)-2)
  AND source.blob_id=item.blob_id
 WHERE source.scope_ordinal IS NOT NULL AND seed.subject=source.container_path || '::' || unit.identifier
), names AS (
 SELECT module_path,origin_module,rel_path,name,namespace,detail,visibility,
        blob_id,declaration_id,NULL AS constructor
 FROM sources WHERE namespace IS NOT NULL
 UNION ALL
 -- Only struct tuple/unit constructors contribute a second namespace. The
 -- cap from private fields or non-exhaustiveness can only narrow access.
 SELECT source.module_path,source.origin_module,source.rel_path,source.name,'value',
        source.detail,source.visibility,source.blob_id,source.declaration_id,source.constructor
 FROM sources source WHERE source.constructor IS NOT NULL
 UNION ALL
 -- An inactive named import can bind any namespace its target admits, unless
 -- the gap already narrows its namespace (for example a plain extern crate,
 -- #14762). An unnarrowed inactive route supplies no proof of the namespace,
 -- so keep all three.
 SELECT source.container_path,source.container_path,source.rel_path,
        item.bound_name,namespace.value,seed.detail,item.visibility,NULL,NULL,NULL
 FROM conditional seed
 CROSS JOIN main.source_rust_import_targets item ON item.blob_id=seed.blob_id AND item.ordinal=seed.import_ordinal
 CROSS JOIN main.rust_crate_container_sources source ON source.topology_id=?2
  AND source.container_path=substr(seed.subject,1,length(seed.subject)-length(item.bound_name)-2)
  AND source.blob_id=item.blob_id
 CROSS JOIN json_each('["type","value","macro"]') namespace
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
 FROM main.rust_crate_topologies topology
 CROSS JOIN main.rust_crate_glob_imports glob INDEXED BY rust_crate_glob_imports_target ON glob.topology_id=topology.topology_id
  AND glob.target_crate_key=topology.crate_key
 CROSS JOIN main.source_rust_import_targets item ON item.blob_id=glob.blob_id AND item.ordinal=glob.import_ordinal
 CROSS JOIN main.rust_crate_containers source_module ON source_module.topology_id=glob.topology_id
  AND source_module.container_path=glob.module_path AND source_module.kind='module'
 CROSS JOIN main.rust_crate_containers target_module ON target_module.topology_id=glob.topology_id
  AND target_module.container_path=glob.target_module_path AND target_module.kind='module'
 CROSS JOIN main.rust_crate_container_sources source ON source.topology_id=glob.topology_id
  AND source.container_path=glob.module_path AND source.blob_id=glob.blob_id
 -- The parser gives each inline module its own native binder scope.
 CROSS JOIN main.source_rust_module_scopes scope ON scope.blob_id=source.blob_id
  AND scope.ordinal=source.scope_ordinal AND scope.resolution_scope=glob.binder_scope
 WHERE topology.topology_id=?2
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
 CROSS JOIN main.rust_crate_glob_imports glob
  ON glob.topology_id=?2 AND glob.target_crate_key=unit.unit_key
 CROSS JOIN main.source_rust_import_targets item
  ON item.blob_id=glob.blob_id AND item.ordinal=glob.import_ordinal
 CROSS JOIN main.rust_crate_containers source_module
  ON source_module.topology_id=glob.topology_id
 AND source_module.container_path=glob.module_path AND source_module.kind='module'
 CROSS JOIN main.rust_crate_container_sources source
  ON source.topology_id=glob.topology_id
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
 FROM main.rust_crate_container_sources
 WHERE topology_id=?2 AND source_kind<>'include' AND scope_ordinal IS NOT NULL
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
 LEFT JOIN main.rust_crate_containers AS child
  ON child.topology_id=?2 AND child.kind='module'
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
 -- Direct name-level children of provider_module: PK range seek on
 -- (summary_id, gap_kind, subject). Exclude deeper submodules via instr=0.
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
 -- Module-level unavailable-target witness at provider_module: exact PK seek.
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
 -- Valid public foreign name-level witnesses: strip provider dense coordinates
 -- and preserve name-level origin provenance.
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
 -- Valid public foreign module-level unavailable-target witnesses: union
 -- upstream shadows with this consumer module's explicit shadows.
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
          FROM main.rust_crate_binding_owners owner
          CROSS JOIN main.rust_crate_binding_names cert
           ON cert.owner_id=owner.owner_id AND cert.complete=1
          CROSS JOIN main.rust_crate_binding_alternatives binding
           ON binding.owner_id=owner.owner_id AND binding.namespace=cert.namespace
          AND binding.name=cert.name AND binding.origin IN ('declaration','named_import')
          WHERE owner.topology_id=?2 AND owner.module_path=fw.consumer
          AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
         ))
 FROM foreign_witnesses fw
 WHERE fw.name=''
   AND NOT fw.row_damaged AND NOT fw.domain_damaged AND NOT fw.payload_damaged
   AND fw.access_domain_type IS 'null'
 UNION ALL
 -- Damaged foreign name-level rows fail closed across hops: do not invent
 -- provenance fields so downstream readers continue to flag missing_evidence.
 SELECT fw.consumer, fw.name, ns.value, '', '',
        json_object('reason','UnknownActivation'),
        fw.domain, 1, NULL
 FROM foreign_witnesses fw
 CROSS JOIN json_each('["type","value","macro"]') ns
 WHERE fw.name<>''
   AND (fw.row_damaged OR fw.domain_damaged
        OR (fw.payload_damaged AND fw.access_domain_type IS 'null'))
   AND (fw.row_damaged
        OR COALESCE(fw.ev_namespace,'') NOT IN ('type','value','macro')
        OR ns.value=fw.ev_namespace)
 UNION ALL
 -- Damaged foreign module-level rows fail closed across hops.
 SELECT fw.consumer, '', '', '', '',
        json_object('reason','UnknownActivation'),
        fw.domain, 1, NULL
 FROM foreign_witnesses fw
 WHERE fw.name=''
   AND (fw.row_damaged OR fw.domain_damaged
        OR (fw.payload_damaged AND fw.access_domain_type IS 'null'))
 UNION ALL
 -- Unavailable/unsettled foreign glob target fails closed at module level until
 -- the target settles and this unit re-derives, carrying this module's explicit
 -- complete declaration/named_import shadows.
 SELECT edge.consumer, '', '', edge.provider_module, '',
        json_object(
         'subject_level', 'module',
         'origin_unit_key', edge.unit_key_hex
        ),
        edge.domain, 0,
        (SELECT CASE WHEN COUNT(*)=0 THEN NULL ELSE json_group_array(json(pair) ORDER BY pair) END
         FROM (
          SELECT DISTINCT json_array(cert.namespace, cert.name) AS pair
          FROM main.rust_crate_binding_owners owner
          CROSS JOIN main.rust_crate_binding_names cert
           ON cert.owner_id=owner.owner_id AND cert.complete=1
          CROSS JOIN main.rust_crate_binding_alternatives binding
           ON binding.owner_id=owner.owner_id AND binding.namespace=cert.namespace
          AND binding.name=cert.name AND binding.origin IN ('declaration','named_import')
          WHERE owner.topology_id=?2 AND owner.module_path=edge.consumer
          AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
         ))
 FROM foreign_edge_domains edge
 WHERE edge.provider_summary_id IS NULL
), reach(module_path,name,namespace,origin_module,rel_path,detail,domain,damaged,seed_shadowed) AS (
 -- UNION bounds cyclic and diamond globs by name, witness, module, access
 -- domain, damaged flag and the immutable seed_shadowed set (never mutating
 -- shadow sets inside recursion, avoiding 2^N subset enumeration).
 SELECT module_path,name,namespace,origin_module,rel_path,detail,MAX(domain),0,NULL
 FROM source_domains
 GROUP BY module_path,origin_module,rel_path,name,namespace,detail
 UNION
 SELECT seed.module_path,seed.name,seed.namespace,seed.origin_module,seed.rel_path,
        seed.detail,seed.domain,seed.damaged,seed.shadowed
 FROM foreign_seeds seed
 WHERE seed.name='' OR NOT EXISTS (
  SELECT 1 FROM main.rust_crate_binding_owners owner
  CROSS JOIN main.rust_crate_binding_names cert
   ON cert.owner_id=owner.owner_id AND cert.namespace=seed.namespace
  AND cert.name=seed.name AND cert.complete=1
  CROSS JOIN main.rust_crate_binding_alternatives binding
   ON binding.owner_id=owner.owner_id AND binding.namespace=cert.namespace
  AND binding.name=cert.name AND binding.origin IN ('declaration','named_import')
  WHERE owner.topology_id=?2 AND owner.module_path=seed.module_path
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
 -- Both domains contain the consumer, so their intersection is the narrower prefix.
 WHERE (reach.domain IS NULL OR edge.consumer=reach.domain
        OR substr(edge.consumer,1,length(reach.domain)+2)=reach.domain || '::')
 AND (reach.name='' OR NOT EXISTS (
  SELECT 1 FROM main.rust_crate_binding_owners owner
  CROSS JOIN main.rust_crate_binding_names cert
   ON cert.owner_id=owner.owner_id AND cert.namespace=reach.namespace
  AND cert.name=reach.name AND cert.complete=1
  CROSS JOIN main.rust_crate_binding_alternatives binding
   ON binding.owner_id=owner.owner_id AND binding.namespace=cert.namespace
  AND binding.name=cert.name AND binding.origin IN ('declaration','named_import')
  WHERE owner.topology_id=?2 AND owner.module_path=edge.consumer
  AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
 ))
), resolved_reach AS (
 -- Union each reachable module's own explicit shadows once after recursion so
 -- every emitted witness carries shadows guaranteed on all paths from its seed
 -- to the destination module, while deduplicating post-union witnesses.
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
    FROM main.rust_crate_binding_owners owner
    CROSS JOIN main.rust_crate_binding_names cert
     ON cert.owner_id=owner.owner_id AND cert.complete=1
    CROSS JOIN main.rust_crate_binding_alternatives binding
     ON binding.owner_id=owner.owner_id AND binding.namespace=cert.namespace
    AND binding.name=cert.name AND binding.origin IN ('declaration','named_import')
    WHERE owner.topology_id=?2 AND owner.module_path=reach.module_path
    AND owner.kind='module' AND owner.rel_path='' AND owner.scope_identity=X''
   )
  ) END AS shadowed
 FROM reach
)
INSERT INTO main.rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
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
GROUP BY module_path,name
