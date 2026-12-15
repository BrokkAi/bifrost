-- Materialize each target's host blobs, summary-backed name closure, and candidate sites
-- once. The result feeds the two reference-inventory gap checks for this target.
-- Parameters: ?1 definition mount, ?2 target names (JSON), ?3 admitted (0/1),
-- ?4 admitted fragments (JSON), ?5 member-reference site kind, ?6 target owner
-- is a type scope, ?7 callable-reference site kind, ?8-?12 macro/expression gap
-- origins, ?13 target key, ?14 malformed-syntax gap origin.
INSERT INTO temp.selected_rust_reverse_gap_sites(target_key,host,blob_id,site)
WITH RECURSIVE target_scope(summary_id,crate_key) AS (
  SELECT placement.summary_id,placement.unit_key
  FROM temp.selected_rust_container_placements AS placement
  WHERE placement.mount_ordinal=?1
  UNION
  SELECT importer.summary_id,importer.unit_key
  FROM target_scope AS target
  JOIN main.resolution_unit_summary_dependencies AS dependency
    INDEXED BY resolution_unit_summary_dependencies_unit
    ON dependency.dependency_unit_key=target.crate_key
   AND dependency.boundary='workspace'
  JOIN selected_rust_unit_summaries AS importer
    ON importer.summary_id=dependency.summary_id
),
target_hosts(host,summary_id,blob_id) AS (
  SELECT DISTINCT mount.mount_ordinal,host_owner.summary_id,mount.blob_id
  FROM target_scope AS scope
  -- Seek the selected publication and its members before probing mounts;
  -- joining the placement view by summary_id alone walks every Rust mount.
  CROSS JOIN selected_rust_unit_summaries AS host_owner
    INDEXED BY selected_rust_unit_summaries_summary
    ON host_owner.summary_id=scope.summary_id
  CROSS JOIN main.resolution_unit_summary_members AS member
    ON member.summary_id=host_owner.summary_id
  CROSS JOIN temp.selected_resolution_mounts AS mount
    ON mount.storage_language='rust'
   AND mount.persisted_relative_path=member.rel_path
  CROSS JOIN temp.selected_resolution_scope_mounts AS selected
    ON selected.mount_ordinal=mount.mount_ordinal
  WHERE (?3=0 OR mount.mount_ordinal IN (SELECT value FROM json_each(?4)))
    AND EXISTS (
      SELECT 1
      FROM temp.selected_rust_container_placements AS placement
      WHERE placement.mount_ordinal=mount.mount_ordinal
        AND placement.summary_id=host_owner.summary_id
        AND placement.member_ordinal=member.member_ordinal
    )
  UNION
  SELECT DISTINCT mount.mount_ordinal,NULL,mount.blob_id
  FROM json_each(?4) AS fragment
  JOIN temp.selected_resolution_scope_mounts AS selected
    ON selected.mount_ordinal=fragment.value
  JOIN temp.selected_resolution_mounts AS mount
    ON mount.mount_ordinal=selected.mount_ordinal
  WHERE ?1 IS NULL
),
target_name_closure(host,name,namespace) AS (
  SELECT host.host,seed.value->>0,seed.value->>1
  FROM target_hosts AS host
  CROSS JOIN json_each(?2) AS seed
  WHERE seed.value->>2 IS NULL OR EXISTS (
    SELECT 1 FROM temp.selected_rust_container_placements AS placement
    WHERE placement.mount_ordinal=host.host
      AND placement.summary_id=seed.value->>2
      AND placement.container_path=seed.value->>3
  )
  UNION
  SELECT names.host,imported.bound_name,names.namespace
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN source_imports AS source INDEXED BY idx_source_imports_identifier
    ON source.blob_id=host.blob_id AND source.identifier=names.name
  CROSS JOIN rust_import_targets AS imported INDEXED BY idx_rust_import_targets_source_import
    ON imported.blob_id=source.blob_id AND imported.source_import_id=source.import_id
  WHERE imported.bound_name IS NOT NULL
    AND imported.bound_name<>names.name
    -- Exact reverse discovery already seeds every selected import binding to
    -- this declaration. A bound import of a same-named decoy cannot invent
    -- another alias here; only unresolved imports need the name closure.
    -- Bind the import through its selected canonical module placement: a
    -- file-local `crate` scope can be mounted as `crate::child`.
    AND NOT EXISTS (
      SELECT 1 FROM temp.selected_rust_container_placements AS placement
      JOIN main.rust_resolution_unit_summary_import_routes AS bound
        INDEXED BY rust_resolution_unit_summary_import_routes_site
        ON bound.summary_id=placement.summary_id
       AND bound.member_ordinal=placement.member_ordinal
       AND bound.module_path=placement.container_path
       AND bound.import_id=imported.source_import_id
       AND bound.route_ordinal=imported.ordinal
      WHERE placement.mount_ordinal=host.host
        AND placement.summary_id=host.summary_id
        AND placement.blob_id=host.blob_id
        AND ((names.namespace='type' AND bound.namespace='type')
          OR (names.namespace='macro' AND bound.namespace='macro')
          OR (names.namespace IN ('value','callable','constant') AND bound.namespace='value')
          OR (names.namespace='constructor' AND bound.namespace IN ('type','value')))
    )
  UNION
  SELECT names.host,imported.bound_name,names.namespace
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN rust_import_targets AS imported INDEXED BY idx_rust_import_targets_imported_name
    ON imported.blob_id=host.blob_id AND imported.imported_name=names.name
  WHERE imported.source_import_id IS NULL
    AND imported.bound_name IS NOT NULL
    AND imported.bound_name<>names.name
    AND NOT EXISTS (
      SELECT 1 FROM temp.selected_rust_container_placements AS placement
      JOIN main.rust_resolution_unit_summary_import_routes AS bound
        INDEXED BY rust_resolution_unit_summary_import_routes_site
        ON bound.summary_id=placement.summary_id
       AND bound.member_ordinal=placement.member_ordinal
       AND bound.module_path=placement.container_path
       AND bound.import_id=imported.source_import_id
       AND bound.route_ordinal=imported.ordinal
      WHERE placement.mount_ordinal=host.host
        AND placement.summary_id=host.summary_id
        AND placement.blob_id=host.blob_id
        AND ((names.namespace='type' AND bound.namespace='type')
          OR (names.namespace='macro' AND bound.namespace='macro')
          OR (names.namespace IN ('value','callable','constant') AND bound.namespace='value')
          OR (names.namespace='constructor' AND bound.namespace IN ('type','value')))
    )
  UNION
  SELECT names.host,imported.bound_name,names.namespace
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host
    ON host.host=names.host
  CROSS JOIN source_imports AS unresolved
    ON unresolved.blob_id=host.blob_id
   AND unresolved.identifier IS NULL
  CROSS JOIN rust_import_targets AS imported INDEXED BY idx_rust_import_targets_unresolved_source_alias
    ON imported.blob_id=unresolved.blob_id
   AND imported.source_import_id=unresolved.import_id
  WHERE imported.bound_name IS NOT NULL
    AND imported.bound_name<>names.name
    AND NOT EXISTS (
      SELECT 1 FROM temp.selected_rust_container_placements AS placement
      JOIN main.rust_resolution_unit_summary_import_routes AS bound
        INDEXED BY rust_resolution_unit_summary_import_routes_site
        ON bound.summary_id=placement.summary_id
       AND bound.member_ordinal=placement.member_ordinal
       AND bound.module_path=placement.container_path
       AND bound.import_id=imported.source_import_id
       AND bound.route_ordinal=imported.ordinal
      WHERE placement.mount_ordinal=host.host
        AND placement.summary_id=host.summary_id
        AND placement.blob_id=host.blob_id
        AND ((names.namespace='type' AND bound.namespace='type')
          OR (names.namespace='macro' AND bound.namespace='macro')
          OR (names.namespace IN ('value','callable','constant') AND bound.namespace='value')
          OR (names.namespace='constructor' AND bound.namespace IN ('type','value')))
    )
  UNION
  SELECT names.host,imported.bound_name,names.namespace
  FROM target_name_closure AS names
  JOIN target_hosts AS host ON host.host=names.host
  JOIN rust_import_targets AS imported INDEXED BY idx_rust_import_targets_unresolved_legacy_alias
    ON imported.blob_id=host.blob_id
   AND imported.source_import_id IS NULL
   AND imported.imported_name IS NULL
  WHERE imported.bound_name IS NOT NULL
    AND imported.bound_name<>names.name
    AND NOT EXISTS (
      SELECT 1 FROM temp.selected_rust_container_placements AS placement
      JOIN main.rust_resolution_unit_summary_import_routes AS bound
        INDEXED BY rust_resolution_unit_summary_import_routes_site
        ON bound.summary_id=placement.summary_id
       AND bound.member_ordinal=placement.member_ordinal
       AND bound.module_path=placement.container_path
       AND bound.import_id=imported.source_import_id
       AND bound.route_ordinal=imported.ordinal
      WHERE placement.mount_ordinal=host.host
        AND placement.summary_id=host.summary_id
        AND placement.blob_id=host.blob_id
        AND ((names.namespace='type' AND bound.namespace='type')
          OR (names.namespace='macro' AND bound.namespace='macro')
          OR (names.namespace IN ('value','callable','constant') AND bound.namespace='value')
          OR (names.namespace='constructor' AND bound.namespace IN ('type','value')))
    )
  UNION
  -- Keep the selected name and host ahead of shared fact rows so alias
  -- discovery seeks both the source name index and the selected blob.
  SELECT names.host,alias_unit.identifier,'type'
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN resolution_identities AS identity INDEXED BY resolution_identities_spelling
    ON identity.spelling=names.name
  CROSS JOIN resolution_reference_lookup_identities AS lookup
    INDEXED BY resolution_reference_lookup_identities_identity
    ON lookup.identity_id=identity.id AND lookup.blob_id=host.blob_id
  CROSS JOIN resolution_binding_projections AS projection
    INDEXED BY resolution_binding_projections_output
    ON projection.blob_id=lookup.blob_id
   AND projection.reference=lookup.semantic_key
  CROSS JOIN resolution_underlying_types AS underlying
    INDEXED BY resolution_underlying_types_slot
    ON underlying.blob_id=projection.blob_id
   AND underlying.slot=projection.output_slot
  CROSS JOIN resolution_semantic_sites AS alias_site
    ON alias_site.blob_id=underlying.blob_id
   AND alias_site.semantic_role='definition'
   AND alias_site.semantic_key=underlying.definition
  CROSS JOIN source_native_declaration_bridges AS bridge
    ON bridge.blob_id=alias_site.blob_id
   AND bridge.source_site=alias_site.source_site
  CROSS JOIN source_declaration_units AS alias_declaration
    ON alias_declaration.blob_id=bridge.blob_id
   AND alias_declaration.declaration_id=bridge.declaration_id
  CROSS JOIN code_units AS alias_unit
    ON alias_unit.blob_id=alias_declaration.blob_id
   AND alias_unit.unit_key=alias_declaration.unit_key
   AND alias_unit.is_type_alias=1
  WHERE names.namespace='type'
  UNION
  SELECT names.host,alias_unit.identifier,'type'
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN source_rust_type_segments AS terminal
    INDEXED BY source_rust_type_segments_name
    ON terminal.name=names.name AND terminal.blob_id=host.blob_id
  CROSS JOIN source_rust_alias_items AS alias
    ON alias.blob_id=terminal.blob_id
   AND alias.target_type_occurrence_id=terminal.type_occurrence_id
  CROSS JOIN source_rust_type_segments AS root
    ON root.blob_id=terminal.blob_id
   AND root.type_occurrence_id=terminal.type_occurrence_id
   AND root.ordinal=0
  CROSS JOIN main.rust_unit_summary_dependency_names AS dependency_name
    ON dependency_name.summary_id=host.summary_id
   AND dependency_name.extern_name=root.name
  CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
    ON dependency.summary_id=dependency_name.summary_id
   AND dependency.dependency_ordinal=dependency_name.dependency_ordinal
  CROSS JOIN target_scope AS reachable
    ON reachable.crate_key=dependency.dependency_unit_key
  CROSS JOIN source_declaration_units AS alias_declaration
    ON alias_declaration.blob_id=alias.blob_id
   AND alias_declaration.declaration_id=alias.declaration_id
  CROSS JOIN code_units AS alias_unit
    ON alias_unit.blob_id=alias_declaration.blob_id
   AND alias_unit.unit_key=alias_declaration.unit_key
   AND alias_unit.is_type_alias=1
  WHERE names.namespace='type'
    AND terminal.ordinal>0
),
-- A `Self` spelling means the target only inside one of the target type's
-- impl bodies or its own declaration. The reverse candidate name `Self` is
-- global to the file's name index, so without this scope every unrelated
-- impl's `Self` site could be nominated for this target and every resolution
-- gap there would keep the target's inventory open.
target_self_scopes(host,blob_id,start_byte,end_byte) AS (
  SELECT DISTINCT names.host,impl.blob_id,impl.body_start_byte,impl.body_end_byte
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.source_rust_type_segments AS segment
    INDEXED BY source_rust_type_segments_name
    ON segment.name=names.name
   AND segment.blob_id=host.blob_id
  CROSS JOIN main.source_rust_types AS typ
    ON typ.blob_id=segment.blob_id
   AND typ.occurrence_id=segment.type_occurrence_id
  CROSS JOIN main.source_rust_impl_items AS impl
    ON impl.blob_id=typ.blob_id
   AND impl.target_type_occurrence_id=typ.occurrence_id
  WHERE names.namespace='type'
    AND names.name<>'Self'
    AND segment.ordinal=(
      SELECT max(terminal.ordinal)
      FROM main.source_rust_type_segments AS terminal
      WHERE terminal.blob_id=segment.blob_id
        AND terminal.type_occurrence_id=segment.type_occurrence_id
    )
  UNION
  SELECT mount.mount_ordinal,bridge.blob_id,context.start_byte,context.end_byte
  FROM temp.selected_resolution_mounts AS mount
  JOIN main.resolution_semantic_sites AS semantic
    ON semantic.blob_id=mount.blob_id
   AND semantic.semantic_key=?13
   AND semantic.semantic_role='definition'
  JOIN main.source_native_declaration_bridges AS bridge
    ON bridge.blob_id=semantic.blob_id
   AND bridge.source_site=semantic.source_site
  JOIN main.source_rust_item_contexts AS context
    ON context.blob_id=bridge.blob_id
   AND context.owner_declaration_id=bridge.declaration_id
  WHERE mount.mount_ordinal=?1
),
macro_wildcard_hosts(host,blob_id,has_non_self) AS (
  SELECT host.host,host.blob_id,MAX(CASE WHEN names.name<>'Self' THEN 1 ELSE 0 END)
  FROM target_hosts AS host
  JOIN target_name_closure AS names ON names.host=host.host
  GROUP BY host.host,host.blob_id
),
candidate_sites_unfiltered(host,blob_id,site) AS (
  -- The name-keyed branches use CROSS JOIN so the name closure drives the loop
  -- and each name seeks the candidate name index. A plain JOIN let the planner
  -- scan that index once per branch with a bloom filter on the names. The
  -- wildcard branches below key on the constant '*' and keep their order.
  SELECT names.host,candidate.blob_id,candidate.site
  FROM target_name_closure AS names
  JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.candidate_name=names.name
   AND candidate.blob_id=host.blob_id
   AND candidate.namespace=names.namespace
  WHERE names.name<>'Self' OR EXISTS (
    SELECT 1
    FROM target_self_scopes AS scope
    WHERE scope.host=names.host
      AND scope.blob_id=candidate.blob_id
      AND (
        EXISTS (
          SELECT 1
          FROM main.resolution_sites AS span
          WHERE span.blob_id=candidate.blob_id
            AND span.site=candidate.site
            AND span.start_byte>=scope.start_byte
            AND span.start_byte<scope.end_byte
        )
        OR EXISTS (
          SELECT 1
          FROM main.source_rust_macro_inputs AS input
          WHERE input.blob_id=candidate.blob_id
            AND input.native_gap_site=candidate.site
            AND input.start_byte>=scope.start_byte
            AND input.start_byte<scope.end_byte
        )
      )
  )
  UNION
  SELECT names.host,candidate.blob_id,candidate.site
  FROM target_name_closure AS names
  JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.candidate_name=names.name
   AND candidate.blob_id=host.blob_id
   AND candidate.namespace='*'
  WHERE names.name<>'Self' OR EXISTS (
    SELECT 1
    FROM target_self_scopes AS scope
    WHERE scope.host=names.host
      AND scope.blob_id=candidate.blob_id
      AND (
        EXISTS (
          SELECT 1
          FROM main.resolution_sites AS span
          WHERE span.blob_id=candidate.blob_id
            AND span.site=candidate.site
            AND span.start_byte>=scope.start_byte
            AND span.start_byte<scope.end_byte
        )
        OR EXISTS (
          SELECT 1
          FROM main.source_rust_macro_inputs AS input
          WHERE input.blob_id=candidate.blob_id
            AND input.native_gap_site=candidate.site
            AND input.start_byte>=scope.start_byte
            AND input.start_byte<scope.end_byte
        )
      )
  )
  UNION
  SELECT names.host,candidate.blob_id,candidate.site
  FROM target_name_closure AS names
  JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.candidate_name=names.name
   AND candidate.blob_id=host.blob_id
   AND names.namespace='callable'
   AND candidate.namespace='value'
  UNION
  SELECT names.host,candidate.blob_id,candidate.site
  FROM target_name_closure AS names
  JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.candidate_name=names.name
   AND candidate.blob_id=host.blob_id
   AND candidate.namespace='type_or_value'
  WHERE names.namespace IN ('type','value','callable','constructor')
    AND (names.name<>'Self' OR EXISTS (
      SELECT 1
      FROM target_self_scopes AS scope
      WHERE scope.host=names.host
        AND scope.blob_id=candidate.blob_id
        AND (
          EXISTS (
            SELECT 1
            FROM main.resolution_sites AS span
            WHERE span.blob_id=candidate.blob_id
              AND span.site=candidate.site
              AND span.start_byte>=scope.start_byte
              AND span.start_byte<scope.end_byte
          )
          OR EXISTS (
            SELECT 1
            FROM main.source_rust_macro_inputs AS input
            WHERE input.blob_id=candidate.blob_id
              AND input.native_gap_site=candidate.site
              AND input.start_byte>=scope.start_byte
              AND input.start_byte<scope.end_byte
          )
        )
    ))
  UNION
  -- Parse recovery can hide a reference without naming it in any structured
  -- node, so a target-name occurrence anywhere in the blob keeps a malformed
  -- wildcard gap open. Other wildcard gaps are not parse recovery: an explicit
  -- macro frontier is bounded by its invocation input and definition below,
  -- and an unsupported scope or binder that parsed cleanly cannot hide an
  -- authored spelling. Nominating those here let an unrelated target-name
  -- occurrence in the same blob open every gap in it. Keep each selected
  -- name and host ahead of the wildcard seek: the global wildcard bucket may
  -- contain gaps for every unrelated blob in the store.
  SELECT names.host,candidate.blob_id,candidate.site
  FROM target_name_closure AS names
  CROSS JOIN target_hosts AS host ON host.host=names.host
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.blob_id=host.blob_id
   AND candidate.candidate_name='*' AND candidate.namespace='*'
  JOIN main.resolution_gap_reasons AS reason
    INDEXED BY resolution_gap_reasons_site
    ON reason.blob_id=candidate.blob_id
   AND reason.site=candidate.site
   AND reason.origin=?14
  JOIN main.rust_identifier_occurrences AS occurrence
    ON occurrence.blob_id=host.blob_id
   AND occurrence.identifier=names.name
   AND (occurrence.context_mask & 1)<>0
  WHERE names.name<>'Self' OR EXISTS (
    SELECT 1
    FROM target_self_scopes AS scope
    WHERE scope.host=names.host
      AND scope.blob_id=candidate.blob_id
      AND (
        EXISTS (
          SELECT 1
          FROM main.resolution_sites AS span
          WHERE span.blob_id=candidate.blob_id
            AND span.site=candidate.site
            AND span.start_byte>=scope.start_byte
            AND span.start_byte<scope.end_byte
        )
        OR EXISTS (
          SELECT 1
          FROM main.source_rust_macro_inputs AS input
          WHERE input.blob_id=candidate.blob_id
            AND input.native_gap_site=candidate.site
            AND input.start_byte>=scope.start_byte
            AND input.start_byte<scope.end_byte
        )
      )
  )
  UNION
  -- An unexpanded macro frontier can synthesize a reference without spelling
  -- the target in its input. Expression-position macros are recorded as
  -- UnsupportedExpression. Keep these typed frontiers even when the name
  -- index has no target occurrence; ordinary nameless gaps stay name-scoped.
  -- As above, seek the wildcard by selected host rather than scanning the
  -- store-wide wildcard bucket for every request.
  SELECT host.host,candidate.blob_id,candidate.site
  FROM macro_wildcard_hosts AS host
  CROSS JOIN main.source_rust_macro_inputs AS input
    ON input.blob_id=host.blob_id
   AND input.native_gap_site IS NOT NULL
  CROSS JOIN main.resolution_rust_reverse_gap_candidates AS candidate
    INDEXED BY resolution_rust_reverse_gap_candidates_name
    ON candidate.candidate_name='*' AND candidate.namespace='*'
   AND candidate.blob_id=input.blob_id AND candidate.site=input.native_gap_site
  CROSS JOIN main.resolution_gap_reasons AS reason
    INDEXED BY resolution_gap_reasons_site
    ON reason.blob_id=candidate.blob_id AND reason.site=candidate.site
  WHERE reason.origin IN (?8,?9,?10,?11,?12)
    AND (host.has_non_self=1 OR EXISTS (
      SELECT 1
      FROM target_self_scopes AS scope
      WHERE scope.host=host.host
        AND scope.blob_id=candidate.blob_id
        AND (
          (input.start_byte>=scope.start_byte AND input.start_byte<scope.end_byte)
          OR EXISTS (
            SELECT 1
            FROM main.resolution_sites AS span
            WHERE span.blob_id=candidate.blob_id
              AND span.site=candidate.site
              AND span.start_byte>=scope.start_byte
              AND span.start_byte<scope.end_byte
          )
        )
    ))
),
candidate_sites(host,blob_id,site) AS (
  -- A member call cannot name a free function. Conversely, a method target
  -- cannot be named by an unqualified callable reference. Keep malformed or
  -- recovered sites whose shape is missing; only exclude a structured shape
  -- that proves the candidate belongs to the other call form.
  SELECT DISTINCT candidate.host,candidate.blob_id,candidate.site
  FROM candidate_sites_unfiltered AS candidate
  LEFT JOIN main.resolution_sites AS source_site
    ON source_site.blob_id=candidate.blob_id
   AND source_site.site=candidate.site
   AND source_site.role=0
  WHERE source_site.site IS NULL
     OR (?6=0 AND source_site.site_kind IS NOT ?5)
     OR (?6=1 AND (source_site.site_kind IS NOT ?7 OR source_site.unqualified IS NOT 1))
)
SELECT ?13,candidate.host,candidate.blob_id,candidate.site
FROM candidate_sites AS candidate;
