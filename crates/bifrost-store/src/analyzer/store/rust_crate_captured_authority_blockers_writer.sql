INSERT INTO cr_authority_blockers
 SELECT * FROM (
WITH RECURSIVE {captured}, inputs(owner,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,
 evidence_rel_path,evidence_kind,evidence_key,owner_gap,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences,inventory_gap,inventory_only) AS (
 -- Module evidence names the invoked macro's namespace, while the opaque
 -- expansion can introduce names in every output namespace.
 SELECT owner.owner,CASE WHEN json_extract(gap.detail,'$.subject_level')='module' THEN namespace.value
 ELSE COALESCE(json_extract(gap.detail,'$.namespace'),namespace.value) END,
 CASE WHEN matched.inventory_only AND gap.inventory_binding_name IS NOT NULL THEN gap.inventory_binding_name
      WHEN gap.subject=owner.module_path THEN '' ELSE substr(gap.subject,length(owner.module_path)+3) END,
 COALESCE(json_extract(gap.detail,'$.reason'),gap.gap_kind),
 COALESCE(json_extract(gap.detail,'$.boundary'),'workspace_local'),owner.crate_key,
 CASE WHEN matched.inventory_only AND gap.inventory_binding_name IS NOT NULL THEN gap.inventory_source_module
      WHEN json_extract(gap.detail,'$.subject_level')='module' THEN gap.subject ELSE owner.module_path END,
 COALESCE(member.rel_path,''),
 CASE WHEN json_extract(gap.detail,'$.declaration_id') IS NOT NULL THEN 'declaration'
 WHEN json_extract(gap.detail,'$.invocation_occurrence') IS NOT NULL THEN 'macro'
 WHEN json_extract(gap.detail,'$.import_ordinal') IS NOT NULL THEN 'import' ELSE 'owner' END,
 COALESCE(json_extract(gap.detail,'$.declaration_id'),json_extract(gap.detail,'$.invocation_occurrence'),
 json_extract(gap.detail,'$.import_ordinal'),0),
 gap.subject=owner.module_path AND (owner.blob_id<>0 OR json_type(gap.detail,'$.binder_scope') IS NULL),
 -- The producer owns its module decision. Its parent Type binding may also
 -- consult that same decision when the child module is actually placed there.
 NULL,NULL,NULL,NULL,CASE WHEN owner.blob_id=0 AND owner.binder_scope=0
     AND (gap.inventory_owner_module IS NULL OR gap.inventory_owner_module=owner.module_path
          OR (namespace.value='type' AND gap.inventory_owner_module=gap.subject
              AND json_extract(gap.detail,'$.subject_level')='module'
              AND EXISTS(SELECT 1 FROM cr_members child WHERE child.module_path=gap.subject
                         AND child.parent_module_path=owner.module_path AND child.placement<>'include')
              AND EXISTS(SELECT 1 FROM cr_binding_names parent_name WHERE parent_name.owner=owner.owner
                         AND parent_name.namespace='type'
                         AND parent_name.name=substr(gap.subject,length(owner.module_path)+3))))
     AND (gap.inventory_namespace IS NULL OR gap.inventory_namespace=namespace.value
          OR gap.inventory_secondary_namespace=namespace.value)
     AND (gap.inventory_source_path IS NULL OR gap.inventory_source_path=member.rel_path
          -- Rehomed body-local macro exports use an unplaced legacy blocker
          -- in the root. The decision still has its original source member.
          OR (gap.subject='crate' AND gap.inventory_source_module<>gap.inventory_owner_module
              AND json_extract(gap.detail,'$.namespace')='macro'
              AND json_extract(gap.detail,'$.reason')='UnloweredDeclaration'))
   THEN COALESCE(origin.value,gap.rowid) ELSE 0 END,matched.inventory_only
 FROM (SELECT owner.owner AS owner,gap.rowid AS gap,0 AS inventory_only FROM cr_binding_owners owner
 CROSS JOIN cr_gaps gap ON gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility','unplaced_module','duplicate_placement') AND gap.subject=owner.module_path
 UNION SELECT owner.owner,gap.rowid,0 FROM cr_binding_names name
 CROSS JOIN cr_binding_owners owner ON owner.owner=name.owner
 CROSS JOIN cr_gaps gap ON gap.gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility','unplaced_module','duplicate_placement')
 AND gap.subject=owner.module_path || '::' || name.name
 -- Crate-root selective `#[macro_use(name)] extern crate` gaps enter the crate's
 -- macro_use prelude for every submodule even when the crate root itself has no
 -- `cr_binding_names` entry for `name` (#14875). Only extern-crate macro_use gaps
 -- carry both `import_ordinal` and `namespace = 'macro'`; range-seek `cr_gaps_subject`
 -- and exclude deeper submodule subjects (`crate::sub::name`).
 UNION SELECT owner.owner,gap.rowid,0 FROM cr_binding_owners owner
 CROSS JOIN cr_gaps gap ON gap.gap_kind='unknown_activation'
 AND gap.subject>='crate::' AND gap.subject<'crate:;'
 AND instr(substr(gap.subject,8),'::')=0
 AND json_extract(gap.detail,'$.subject_level')='binding'
 AND json_extract(gap.detail,'$.namespace')='macro'
 AND json_extract(gap.detail,'$.import_ordinal') IS NOT NULL
 WHERE owner.blob_id=0 AND owner.binder_scope=0 AND owner.module_path='crate'
 UNION
 -- A conditional source is known before a lookup asks for its name. Publish
 -- its scoped proof without adding a name to the legacy topology interface.
 SELECT owner.owner,gap.rowid,1 FROM cr_gaps gap
 CROSS JOIN cr_identity identity
 CROSS JOIN cr_binding_owners owner ON owner.crate_key=identity.crate_key
  AND owner.module_path=gap.inventory_owner_module AND owner.blob_id=0 AND owner.binder_scope=0
 WHERE gap.gap_kind='unknown_activation' AND json_extract(gap.detail,'$.subject_level')='binding'
 AND gap.subject<>owner.module_path
 AND (json_type(gap.detail,'$.declaration_id')='integer' OR json_type(gap.detail,'$.import_ordinal')='integer'
      OR (gap.inventory_namespace='type' AND json_type(gap.detail,'$.path')='text'
          AND json_extract(gap.detail,'$.activation')=-1))
 -- The crate-root selective macro gaps already have legacy blockers above.
 AND NOT (owner.module_path='crate' AND gap.inventory_namespace IS 'macro'
          AND json_type(gap.detail,'$.import_ordinal') IS 'integer')
 AND (gap.inventory_binding_name IS NOT NULL
      OR NOT EXISTS(SELECT 1 FROM cr_binding_names name WHERE name.owner=owner.owner
        AND name.name=substr(gap.subject,length(owner.module_path)+3)))) matched
 CROSS JOIN cr_binding_owners owner ON owner.owner=matched.owner
 CROSS JOIN cr_gaps gap ON gap.rowid=matched.gap
 CROSS JOIN cr_identity identity ON identity.crate_key=owner.crate_key
 CROSS JOIN json_each('["type","value","macro"]') namespace
 LEFT JOIN cr_members member ON member.module_path=CASE
  WHEN matched.inventory_only AND gap.inventory_binding_name IS NOT NULL THEN gap.inventory_source_module
  WHEN json_extract(gap.detail,'$.subject_level')='module' THEN gap.subject ELSE owner.module_path END
 AND member.blob_id=json_extract(gap.detail,'$.member_blob')
 LEFT JOIN json_each(gap.inventory_source_gaps) origin ON true
 WHERE (json_extract(gap.detail,'$.binder_scope') IS NULL
 OR (json_extract(gap.detail,'$.binder_scope')=owner.binder_scope AND json_extract(gap.detail,'$.member_blob')=owner.blob_id))
 AND (owner.blob_id=0 OR json_extract(gap.detail,'$.member_blob')=owner.blob_id)
 AND (NOT matched.inventory_only OR gap.inventory_namespace IS NULL
      OR gap.inventory_namespace=namespace.value OR gap.inventory_secondary_namespace=namespace.value)
 UNION
 SELECT source.owner,namespace.value,'','OpenBoundary',
 CASE WHEN opened.namespace IS NULL THEN 'workspace_local' ELSE 'external_declared_unindexed' END,
 (SELECT crate_key FROM cr_identity),source.module_path,member.rel_path,'import',source.import_ordinal,0,NULL,NULL,NULL,NULL,0,0
 FROM cr_binding_imports source CROSS JOIN json_each('["type","value","macro"]') namespace
 CROSS JOIN cr_members member ON member.blob_id=source.blob_id AND member.module_path=source.module_path
 LEFT JOIN cr_binding_open_sources opened ON opened.blob_id=source.blob_id
 AND opened.import_ordinal=source.import_ordinal AND opened.module_path=source.module_path AND opened.namespace=namespace.value
 WHERE source.is_glob=1 AND NOT EXISTS(SELECT 1 FROM cr_binding_import_complete complete
 WHERE complete.blob_id=source.blob_id AND complete.import_ordinal=source.import_ordinal
 AND complete.module_path=source.module_path AND complete.namespace=namespace.value)
 UNION
 SELECT owner.owner,blocker.namespace,blocker.name,blocker.reason,blocker.boundary,
 blocker.evidence_crate_key,blocker.evidence_module_path,blocker.evidence_rel_path,blocker.evidence_kind,blocker.evidence_key,0,
 blocker.evidence_reason,blocker.evidence_name,blocker.evidence_namespace,blocker.evidence_occurrences,0,0
 FROM cr_binding_owners owner CROSS JOIN captured_foreign blocker ON blocker.crate_key=owner.crate_key
 AND blocker.module_path=owner.module_path
 WHERE owner.blob_id=0 AND owner.binder_scope=0
 UNION
 SELECT glob.owner,input.namespace,input.name,input.reason,input.boundary,
 input.evidence_crate_key,input.evidence_module_path,input.evidence_rel_path,input.evidence_kind,input.evidence_key,0,
 input.evidence_reason,input.evidence_name,input.evidence_namespace,input.evidence_occurrences,input.inventory_gap,input.inventory_only
 FROM inputs input CROSS JOIN cr_binding_globs glob ON glob.target_owner=input.owner WHERE input.name=''
 ), conditional_names AS MATERIALIZED (
 -- The empty domain is public. Unknown restricted visibility remains open.
 SELECT input.*,
  CASE cr_visibility(gap.inventory_visibility)
   WHEN 'public' THEN '' WHEN 'private' THEN gap.inventory_owner_module WHEN 'crate' THEN 'crate'
   ELSE COALESCE(restriction.restricted_module_path,'') END AS domain
 FROM inputs input
 CROSS JOIN cr_gaps gap ON gap.rowid=input.inventory_gap
 LEFT JOIN cr_restrictions restriction ON restriction.module_path=gap.inventory_source_module
  AND restriction.visibility=gap.inventory_visibility
 WHERE input.name<>'' AND input.reason='unknown_activation' AND gap.inventory_visibility IS NOT NULL
 ), local_glob_names(owner,origin_owner,namespace,name,inventory_gap,domain) AS (
 SELECT owner,owner,namespace,name,inventory_gap,domain FROM conditional_names
 UNION
 -- Follow the actual module-scope import route. Its visibility narrows the
 -- domain for the next hop; never synthesize a name in the binding graph.
 SELECT consumer.owner,current.origin_owner,current.namespace,current.name,current.inventory_gap,
  CASE source.visibility
   WHEN 'public' THEN current.domain
   WHEN 'private' THEN consumer.module_path
   WHEN 'crate' THEN CASE WHEN current.domain='' THEN 'crate' ELSE current.domain END
   ELSE CASE WHEN length(source.restricted_module_path)>length(current.domain)
             THEN source.restricted_module_path ELSE current.domain END END
 FROM local_glob_names current
 CROSS JOIN cr_binding_globs glob ON glob.target_owner=current.owner
 CROSS JOIN cr_binding_owners consumer ON consumer.owner=glob.owner
 CROSS JOIN cr_identity identity ON identity.crate_key=consumer.crate_key
 CROSS JOIN cr_binding_destinations destination INDEXED BY cr_binding_destinations_glob_owner
  ON destination.owner=glob.owner AND destination.is_glob=1
 CROSS JOIN cr_binding_imports source ON source.blob_id=destination.blob_id
  AND source.import_ordinal=destination.import_ordinal AND source.module_path=destination.module_path
 CROSS JOIN cr_binding_paths path ON path.blob_id=source.blob_id
  AND path.import_ordinal=source.import_ordinal AND path.module_path=source.module_path
  AND path.position=source.segments AND path.owner=current.owner
 WHERE consumer.blob_id=0 AND consumer.binder_scope=0
 AND (current.domain='' OR consumer.module_path=current.domain
      OR substr(consumer.module_path,1,length(current.domain)+2)=current.domain || '::')
 AND NOT EXISTS(SELECT 1 FROM cr_binding_targets own
   WHERE own.owner=consumer.owner AND own.namespace=current.namespace AND own.name=current.name
     AND own.origin='declaration')
 AND NOT EXISTS(SELECT 1 FROM cr_binding_imports named
   WHERE named.owner=source.owner AND named.is_glob=0 AND named.bound_name=current.name
   AND NOT EXISTS(SELECT 1 FROM cr_binding_import_releases_namespace absent
     WHERE absent.blob_id=named.blob_id AND absent.import_ordinal=named.import_ordinal
       AND absent.module_path=named.module_path AND absent.namespace=current.namespace))
 ), output AS (
 SELECT * FROM inputs
 UNION ALL
 SELECT route.owner,original.namespace,original.name,original.reason,original.boundary,
  original.evidence_crate_key,original.evidence_module_path,original.evidence_rel_path,
  original.evidence_kind,original.evidence_key,0,original.evidence_reason,original.evidence_name,
  original.evidence_namespace,original.evidence_occurrences,original.inventory_gap,1
 FROM local_glob_names route
 CROSS JOIN conditional_names original ON original.owner=route.origin_owner
  AND original.namespace=route.namespace AND original.name=route.name
  AND original.inventory_gap=route.inventory_gap
 WHERE route.owner<>route.origin_owner
 ) SELECT owner,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,
 evidence_rel_path,evidence_kind,evidence_key,owner_gap,COALESCE(evidence_reason,reason),
 COALESCE(evidence_name,name),COALESCE(evidence_namespace,namespace),COALESCE(evidence_occurrences,1),inventory_gap,inventory_only FROM output
) WHERE true ON CONFLICT DO NOTHING;
