-- Rust-only module placement uses the empty parse variant.
-- A module declaration resolves against one of two bases, and the walk carries
-- both because Rust does.
--
-- `module_dir` is the logical module directory: `<dir>/foo` for `foo.rs` and
-- for `foo/mod.rs` alike, which is where an ordinary `mod bar;` looks.
-- `path_dir` is the directory of the source file that holds the declaration,
-- which is what a `#[path = "..."]` attribute written at a file's top level is
-- relative to. The two agree for a crate root and for a `mod.rs`, and differ
-- for ordinary module files, which is why carrying only `module_dir` placed
-- `#[path]` declarations in `lib.rs` and lost the identical declaration in an
-- ordinary module file. An inline `mod` sets both bases to its explicit
-- `#[path]` relative to path_dir, or advances module_dir by its name.
-- Like a mod.rs, include! resets module_dir and path_dir to the included
-- file's own parent directory.
--
-- The request-local admitted table carries this crate's item-position macro
-- decisions. A `mod
-- child;` written inside an invocation is a module route with one gate per
-- enclosing invocation. When every gate is decided, the route's activation is
-- its own `cfg` combined with each gate's decoration, the `cfg` the
-- invocation's rules add to the item (`cfg_unix! { pub mod x; }` mounts `x`
-- only where `unix` holds). A no-route decision carries the encoded empty
-- `any()` predicate and closes the route. An undecided gate keeps the `-1`
-- unknown activation that publishes `UnsupportedMacroGeneratedModule`. The caller derives the decisions
-- from `rust_crate_item_macro_decisions.sql` and re-runs this walk until its
-- module placements and macro decisions reach a fixed point.
--
-- `path_candidate` is a JSON array of the files a module declaration or an
-- `include!` names, whether or not the selection holds them: `rel_path` is NULL
-- for an unselected target, so only this column says which names the listing
-- certificate must cover to prove it absent, and which selected names that
-- differ only by case make it unproven. An ordinary `mod foo;` names
-- `foo.rs` and `foo/mod.rs`, a `#[path]` attribute and an `include!` one file.
-- NULL for an inline module and the crate root.
--
-- `parent_path` is the module that declares this one: NULL for the crate root,
-- the enclosing module for an inline or file module, and the host module's own
-- parent for an included file, which belongs to its host's module.
-- `ancestor_files` is query-local: inline scopes inherit it, and a file mount
-- appends its exact path. A repeated file is an unknown cyclic occurrence and
-- is never expanded. Distinct branches can still mount the same file.
WITH RECURSIVE modules(module_path, blob_id, scope_ordinal, rel_path,
                       placement, module_dir, path_dir, activation, depth,
                       mount_blob_id, mount_start_byte, parent_path, frontier,
                       path_candidate, site_key, parent_site_key, site_id,
                       ancestor_files, cycle) AS (
  SELECT 'crate', blobs.id, 0, files.rel_path, 'root', cr_parent(files.rel_path),
         cr_parent(files.rel_path), 1, 0, NULL, NULL, NULL, 1, NULL, 'r', NULL, NULL,
         json_array(files.rel_path), 0
  FROM selected_workspace_file_versions AS files
  LEFT JOIN blobs ON blobs.blob_oid = files.blob_oid AND blobs.lang = files.lang
            AND blobs.generation = files.generation AND blobs.parse_variant = x''
  WHERE files.rel_path = ?1 AND files.lang = 'rust'
  UNION ALL
  -- An inline module written inside item-macro invocations
  -- (`plain! { pub mod m { .. } }`) exists only if every enclosing invocation
  -- expands, so it takes the same gates a `mod child;` route does: each
  -- enclosing invocation must be decided, and its decoration combines with
  -- the module's own `cfg`. The enclosing invocations are the item-macro
  -- expansions of the same blob whose range holds the module's declaration.
  SELECT parent.module_path || '::' || declarations.module_name, parent.blob_id,
         scopes.ordinal, parent.rel_path, 'inline',
         cr_module_candidate(parent.module_dir, parent.path_dir, declarations.module_name, declarations.path_attribute, ''),
         cr_module_candidate(parent.module_dir, parent.path_dir, declarations.module_name, declarations.path_attribute, '/'),
         CASE WHEN parent.activation = 0 THEN 0
              WHEN parent.activation = -1 THEN
                CASE WHEN ({inline_item_activation}) = 0 THEN 0 ELSE -1 END
              ELSE {inline_item_activation} END,
         parent.depth + 1,
         NULL, NULL, parent.module_path,
         parent.frontier = 1 AND parent.activation = 1, NULL,
         parent.site_key || '/s' || scopes.ordinal, parent.site_key, declarations.declaration_id,
         parent.ancestor_files, 0
  FROM modules AS parent
  CROSS JOIN source_rust_module_scopes AS scopes
    ON scopes.blob_id = parent.blob_id AND scopes.parent_ordinal = parent.scope_ordinal
  CROSS JOIN source_rust_module_declarations AS declarations
    ON declarations.blob_id = scopes.blob_id AND declarations.declaration_id = scopes.declaration_id
   AND declarations.body_occurrence_id IS NOT NULL
  CROSS JOIN source_rust_declaration_properties AS properties
    ON properties.blob_id = declarations.blob_id AND properties.declaration_id = declarations.declaration_id
  WHERE parent.depth < 256 AND parent.cycle = 0
  UNION ALL
  SELECT parent.module_path || '::' || declarations.module_name, blobs.id,
         0, files.rel_path,
         CASE WHEN declarations.path_attribute IS NULL THEN 'mod_declaration' ELSE 'path_attribute' END,
         CASE WHEN declarations.path_attribute IS NULL
              THEN cr_join(parent.module_dir, declarations.module_name)
              ELSE cr_parent(files.rel_path) END,
         cr_parent(files.rel_path),
         CASE WHEN parent.activation = 0 THEN 0
              WHEN parent.activation = -1 THEN
                CASE WHEN (CASE WHEN cr_cfg(properties.cfg_condition, ?2) <> 1 THEN cr_cfg(properties.cfg_condition, ?2)
              WHEN NOT EXISTS(SELECT 1 FROM source_rust_module_route_gates AS gates
                          WHERE gates.blob_id = routes.blob_id AND gates.route_ordinal = routes.ordinal)
              THEN 1
              WHEN NOT EXISTS(SELECT 1 FROM source_rust_module_route_gates AS gates
                          WHERE gates.blob_id = routes.blob_id AND gates.route_ordinal = routes.ordinal
                            AND NOT EXISTS(SELECT 1 FROM temp.rust_module_walk_admitted AS admitted
                                           WHERE admitted.blob_id = gates.blob_id
                                             AND admitted.invocation_occurrence_id = gates.invocation_occurrence_id))
              THEN (SELECT CASE WHEN SUM(cr_cfg(admitted.decoration_cfg, ?2) = 0) > 0 THEN 0
                                ELSE MIN(cr_cfg(admitted.decoration_cfg, ?2)) END
                    FROM source_rust_module_route_gates AS gates
                    CROSS JOIN temp.rust_module_walk_admitted AS admitted
                      ON admitted.blob_id = gates.blob_id
                     AND admitted.invocation_occurrence_id = gates.invocation_occurrence_id
                    WHERE gates.blob_id = routes.blob_id AND gates.route_ordinal = routes.ordinal)
              ELSE -1 END) = 0 THEN 0 ELSE -1 END
              ELSE CASE WHEN cr_cfg(properties.cfg_condition, ?2) <> 1 THEN cr_cfg(properties.cfg_condition, ?2)
              WHEN NOT EXISTS(SELECT 1 FROM source_rust_module_route_gates AS gates
                          WHERE gates.blob_id = routes.blob_id AND gates.route_ordinal = routes.ordinal)
              THEN 1
              WHEN NOT EXISTS(SELECT 1 FROM source_rust_module_route_gates AS gates
                          WHERE gates.blob_id = routes.blob_id AND gates.route_ordinal = routes.ordinal
                            AND NOT EXISTS(SELECT 1 FROM temp.rust_module_walk_admitted AS admitted
                                           WHERE admitted.blob_id = gates.blob_id
                                             AND admitted.invocation_occurrence_id = gates.invocation_occurrence_id))
              THEN (SELECT CASE WHEN SUM(cr_cfg(admitted.decoration_cfg, ?2) = 0) > 0 THEN 0
                                ELSE MIN(cr_cfg(admitted.decoration_cfg, ?2)) END
                    FROM source_rust_module_route_gates AS gates
                    CROSS JOIN temp.rust_module_walk_admitted AS admitted
                      ON admitted.blob_id = gates.blob_id
                     AND admitted.invocation_occurrence_id = gates.invocation_occurrence_id
                    WHERE gates.blob_id = routes.blob_id AND gates.route_ordinal = routes.ordinal)
              ELSE -1 END END,
         parent.depth + 1,
         parent.blob_id, route_declaration.start_byte, parent.module_path,
         parent.frontier = 1 AND parent.activation = 1,
         -- Must stay identical to the selected-file join below.
         cr_module_candidates(parent.module_dir, parent.path_dir, declarations.module_name, declarations.path_attribute),
         parent.site_key || '/m' || routes.ordinal || ':' || COALESCE(files.file_version_id, ''),
         parent.site_key, routes.declaration_id,
         json_insert(parent.ancestor_files, '$[#]', files.rel_path),
         EXISTS(SELECT 1 FROM json_each(parent.ancestor_files) ancestor WHERE ancestor.value=files.rel_path)
  FROM modules AS parent
  CROSS JOIN source_rust_module_routes AS routes
    ON routes.blob_id = parent.blob_id AND routes.scope_ordinal = parent.scope_ordinal
  CROSS JOIN source_rust_module_declarations AS declarations
    ON declarations.blob_id = routes.blob_id AND declarations.declaration_id = routes.declaration_id
   AND declarations.body_occurrence_id IS NULL
  CROSS JOIN source_rust_declaration_properties AS properties
    ON properties.blob_id = declarations.blob_id AND properties.declaration_id = declarations.declaration_id
  CROSS JOIN source_declarations AS route_declaration
    ON route_declaration.blob_id = routes.blob_id
   AND route_declaration.declaration_id = routes.declaration_id
  -- The join below must stay identical to the path_candidate column above.
  LEFT JOIN workspace_file_versions AS files ON files.file_version_id IN (
    SELECT selected.file_version_id FROM selected_workspace_file_versions AS selected
    WHERE selected.lang = 'rust' AND selected.rel_path IN (
      cr_module_candidate(parent.module_dir, parent.path_dir, declarations.module_name, declarations.path_attribute, '.rs'),
      cr_module_candidate(parent.module_dir, parent.path_dir, declarations.module_name, declarations.path_attribute, '/mod.rs')))
  LEFT JOIN blobs ON blobs.blob_oid = files.blob_oid AND blobs.lang = files.lang
                 AND blobs.generation = files.generation AND blobs.parse_variant = x''
  WHERE parent.blob_id IS NOT NULL AND parent.depth < 256 AND parent.cycle = 0
  UNION ALL
  SELECT parent.module_path, blobs.id, 0, files.rel_path, 'include',
         -- include! keeps the host module name but resets both search bases.
         cr_parent(files.rel_path), cr_parent(files.rel_path),
         CASE WHEN parent.activation = 0 THEN 0
              WHEN parent.activation = -1 THEN
                CASE WHEN ({include_item_activation}) = 0 THEN 0 ELSE -1 END
              ELSE {include_item_activation} END,
         parent.depth + 1, parent.blob_id, edge.include_start, parent.parent_path,
         parent.frontier = 1 AND parent.activation = 1,
         -- Must stay identical to the selected-file join below. rustc compiles
         -- an included file as Rust tokens whatever its name, so an unselected
         -- target such as gen.inc is unproven, not absent.
         CASE WHEN cr_join(cr_parent(parent.rel_path), edge.relative_path) IS NULL THEN NULL
              ELSE json_array(cr_join(cr_parent(parent.rel_path), edge.relative_path)) END,
         parent.site_key || '/e' || edge.ordinal, parent.site_key, edge.invocation_occurrence_id,
         json_insert(parent.ancestor_files, '$[#]', files.rel_path),
         EXISTS(SELECT 1 FROM json_each(parent.ancestor_files) ancestor WHERE ancestor.value=files.rel_path)
  FROM modules AS parent
  CROSS JOIN rust_include_edges AS edge ON edge.blob_id = parent.blob_id
  LEFT JOIN source_rust_macro_inputs AS include_input
    ON include_input.blob_id = edge.blob_id
   AND include_input.invocation_occurrence_id = edge.invocation_occurrence_id
  LEFT JOIN source_rust_module_scopes AS scope
    ON scope.blob_id = parent.blob_id AND scope.ordinal = parent.scope_ordinal
  LEFT JOIN source_rust_module_declarations AS declaration
    ON declaration.blob_id = scope.blob_id AND declaration.declaration_id = scope.declaration_id
  LEFT JOIN workspace_file_versions AS files ON files.file_version_id IN (
    SELECT selected.file_version_id FROM selected_workspace_file_versions AS selected
    -- The join below must stay identical to the path_candidate column above.
    WHERE selected.lang = 'rust' AND selected.rel_path = cr_join(cr_parent(parent.rel_path), edge.relative_path))
  LEFT JOIN blobs ON blobs.blob_oid = files.blob_oid AND blobs.lang = files.lang
                 AND blobs.generation = files.generation AND blobs.parse_variant = x''
  WHERE parent.depth < 256 AND parent.cycle = 0
    AND (parent.scope_ordinal = 0
         OR edge.include_start BETWEEN declaration.body_start_byte AND declaration.body_end_byte - 1)
    AND NOT EXISTS(
      SELECT 1 FROM source_rust_module_scopes AS inner_scope
      JOIN source_rust_module_declarations AS inner_declaration
        ON inner_declaration.blob_id = inner_scope.blob_id AND inner_declaration.declaration_id = inner_scope.declaration_id
      WHERE inner_scope.blob_id = parent.blob_id AND inner_scope.parent_ordinal = parent.scope_ordinal
        AND edge.include_start BETWEEN inner_declaration.body_start_byte AND inner_declaration.body_end_byte - 1)

), enum_declarations AS MATERIALIZED (
  -- Compute the enclosing module once per enum declaration, not once per
  -- walked module. The scope view finds it by scanning the blob's intervals.
  SELECT declaration.*
  -- Only occurrences the enum claim fold consumes. The CASE form keeps SQLite
  -- from building an automatic index on activation over the materialized walk.
  FROM (SELECT DISTINCT blob_id FROM modules
        WHERE blob_id IS NOT NULL
          AND CASE WHEN activation = 1 THEN depth < 256 ELSE 0 END) AS walked_blobs
  CROSS JOIN source_rust_declaration_properties AS properties
    ON properties.blob_id = walked_blobs.blob_id
   AND properties.declaration_kind = 1 AND properties.nearest_declaration_boundary = 0
  CROSS JOIN rust_source_declaration_scopes AS declaration
    ON declaration.blob_id = properties.blob_id
   AND declaration.declaration_id = properties.declaration_id
)
-- Each row is one occurrence: one way the walk reached a module or included
-- file. `site_key` names the occurrence by the chain of declaring sites from
-- the root (scope, route and file, or include edge ordinals), so it is unique
-- within one walk and `parent_site_key` names the occurrence that declared it.
-- Both are attempt-local join keys built from integers only; nothing reads
-- their structure. `site_id` is the dense declaration of a module (an inline
-- `mod m { .. }` or a `mod m;` route) or the invocation occurrence of an
-- `include!`, and NULL for the crate root. An include edge recorded without
-- its invocation occurrence keeps a NULL `site_id`.
--
-- The caller groups the occurrences into the legacy walk rows (`WalkGrouper`):
-- one file reached from two module files is two modules, several include
-- routes reaching the same file in the same module are one member, and
-- `path_candidate` never splits a row.
SELECT module_path, blob_id, scope_ordinal, rel_path, placement, mount_blob_id,
       mount_start_byte, CASE WHEN cycle AND activation=1 THEN -1 ELSE activation END AS activation,
       parent_path, frontier, depth, path_candidate,
       site_key, parent_site_key, site_id,
       CASE WHEN placement='root' THEN (
         SELECT json_group_array(json_array(child_path,blob_id,declaration_id,rel_path))
         FROM (
           SELECT parent.module_path || '::' || unit.identifier AS child_path,
                  declaration.blob_id,declaration.declaration_id,parent.rel_path
           FROM modules parent
           CROSS JOIN enum_declarations declaration
             ON declaration.blob_id=parent.blob_id
            AND declaration.module_scope_ordinal=parent.scope_ordinal
           CROSS JOIN source_rust_declaration_properties properties
             ON properties.blob_id=declaration.blob_id AND properties.declaration_id=declaration.declaration_id
           CROSS JOIN source_declaration_units mapping
             ON mapping.blob_id=declaration.blob_id AND mapping.declaration_id=declaration.declaration_id
           CROSS JOIN code_units unit ON unit.blob_id=mapping.blob_id AND unit.unit_key=mapping.unit_key
           -- Scan the already-materialized walk once; an automatic index on
           -- its activation column duplicates the CTE for this bounded fold.
           WHERE CASE WHEN parent.activation=1 AND parent.cycle=0 THEN parent.depth<256 ELSE 0 END
             AND properties.declaration_kind=1 AND properties.nearest_declaration_boundary=0
             AND ({enum_item_activation})=1
           -- Each include expansion claims its own declaration. Reaching the
           -- exact same expansion twice must still count only once.
           GROUP BY child_path,parent.site_key,declaration.blob_id,declaration.declaration_id,parent.rel_path
           ORDER BY child_path,parent.site_key,declaration.blob_id,declaration.declaration_id,parent.rel_path
         )
       ) ELSE '[]' END AS enum_claims,
       cycle
FROM modules
