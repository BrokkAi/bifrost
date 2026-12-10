-- Every (summary, module path, name) a lookup of name ?4 in module ?2 of
-- summary ?1 reaches, as seen from module ?6 of summary ?5: re-export
-- routes, glob re-exports, the named imports and glob imports that bind in
-- the requesting module and its ancestors, and the crate-wide macro scope.
-- Only external-binding and unindexed-scope queries continue from this walk.
-- Export, completion and module-start readers use published own bindings.
-- ?3 is the namespace.
-- Retain only whether a route has been followed: private named imports and
-- macro-root lookup distinguish the seed from subsequent targets. Including
-- path depth in UNION identity revisits cycles at every depth and duplicates
-- inventory evidence. This finite fixed point also reaches chains beyond 64
-- hops without silently losing their terminal declarations or open inventory.
WITH RECURSIVE root_coverage AS MATERIALIZED (
 SELECT * FROM temp.selected_rust_root_route_coverage
), targets(summary_id, module_path, name, followed) AS (
 SELECT ?1, ?2, ?4, 0
 UNION
 SELECT dependency.summary_id, route.target_module_path, route.target_name, 1
 FROM targets
 CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=targets.summary_id
 CROSS JOIN main.rust_resolution_unit_summary_reexport_routes AS route
  ON route.summary_id=owner.summary_id AND route.module_path=targets.module_path
 AND route.bound_name=targets.name
 CROSS JOIN selected_rust_unit_summaries AS dependency
  ON dependency.unit_key=route.target_unit_key
 WHERE (route.visibility='public' OR (targets.summary_id=?5 AND (route.visibility='crate' OR (route.visibility='private' AND (?6=route.module_path OR substr(?6,1,length(route.module_path)+2)=route.module_path || '::')) OR (route.visibility='restricted' AND (?6=route.restricted_module_path OR substr(?6,1,length(route.restricted_module_path)+2)=route.restricted_module_path || '::')))))
 UNION
 SELECT dependency.summary_id, route.target_module_path, targets.name, 1
 FROM targets
 CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=targets.summary_id
 CROSS JOIN main.rust_resolution_unit_summary_glob_reexport_routes AS route
  ON route.summary_id=owner.summary_id AND route.module_path=targets.module_path
 CROSS JOIN selected_rust_unit_summaries AS dependency
  ON dependency.unit_key=route.target_unit_key
 WHERE (route.visibility='public' OR (targets.summary_id=?5 AND (route.visibility='crate' OR (route.visibility='private' AND (?6=route.module_path OR substr(?6,1,length(route.module_path)+2)=route.module_path || '::')) OR (route.visibility='restricted' AND (?6=route.restricted_module_path OR substr(?6,1,length(route.restricted_module_path)+2)=route.restricted_module_path || '::')))))
  -- Re-exported globs have the same precedence as private glob imports:
  -- a declaration or spelled module-level import in this module wins.
  -- Test the module traversed here, not the requesting descendant; otherwise
  -- `use super::execution::...` can pick up the requester's child module
  -- through its parent's `pub use search::*`.
  AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_exports_surface AS declared
                 WHERE declared.summary_id=owner.summary_id
                   AND declared.module_path=targets.module_path
                   AND declared.namespace=?3 AND declared.name=targets.name
                   AND declared.origin IN ('declaration','reexport'))
  AND NOT EXISTS(
       SELECT 1 FROM temp.rust_unit_summary_placements AS source
       CROSS JOIN main.resolution_unit_summary_members AS member
         ON member.summary_id=source.summary_id
        AND member.member_ordinal=source.member_ordinal
       CROSS JOIN main.resolution_unit_summary_placements AS shared_placement
        INDEXED BY resolution_unit_summary_placements_member
        ON shared_placement.summary_id=source.summary_id
       AND shared_placement.member_ordinal=source.member_ordinal
       AND shared_placement.container_path=CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
       CROSS JOIN source_rust_module_scopes AS scope
         ON scope.blob_id=member.blob_id
        AND scope.ordinal=(SELECT dense.dense_id FROM temp.surface_dense AS dense
                           WHERE dense.blob_id=scope.blob_id AND dense.id_space=7
                            AND dense.surface_ordinal=shared_placement.scope_surface_ordinal)
       CROSS JOIN main.rust_resolution_unit_summary_import_routes AS spelled
        INDEXED BY rust_resolution_unit_summary_import_routes_binder
         ON spelled.summary_id=source.summary_id
        AND spelled.member_ordinal=source.member_ordinal
        AND spelled.module_path=source.module_path
        /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
        AND spelled.binder_scope=scope.resolution_scope
        AND spelled.namespace=?3 AND spelled.bound_name=targets.name
        AND (spelled.target_unit_key=owner.unit_key OR EXISTS(
          -- Rust-only derived-from blob until #11183 M3 converts Rust child rows.
          SELECT 1 FROM main.source_import_segments AS local_root
          WHERE local_root.blob_id=member.blob_id AND local_root.import_id=spelled.import_id
           AND local_root.ordinal=0 AND local_root.segment IN ('crate','self','super'))
         OR EXISTS(SELECT 1 FROM main.resolution_unit_summary_imports AS shared_import

          WHERE shared_import.summary_id=source.summary_id
           AND shared_import.member_ordinal=(SELECT min(shared_member.member_ordinal)
            FROM main.resolution_unit_summary_members AS shared_member
             INDEXED BY resolution_unit_summary_members_blob
            WHERE shared_member.summary_id=member.summary_id
             AND shared_member.blob_id=member.blob_id)
           AND shared_import.import_surface_ordinal=(SELECT import_surface.surface_ordinal
            FROM temp.surface_dense AS import_surface
            WHERE import_surface.blob_id=member.blob_id AND import_surface.id_space=4
             AND import_surface.dense_id=spelled.import_id)))
       WHERE source.summary_id=owner.summary_id
         AND source.module_path=targets.module_path
         AND shared_placement.scope_surface_ordinal IS NOT NULL)
 UNION
 SELECT dependency.summary_id, route.target_module_path, route.target_name, 1
 FROM targets
 CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=targets.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS source
  ON source.summary_id=owner.summary_id AND source.module_path=targets.module_path
 AND shared_placement.scope_surface_ordinal IS NOT NULL
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=source.summary_id AND member.member_ordinal=source.member_ordinal
 CROSS JOIN main.resolution_unit_summary_placements AS shared_placement
  INDEXED BY resolution_unit_summary_placements_member
  ON shared_placement.summary_id=source.summary_id
 AND shared_placement.member_ordinal=source.member_ordinal
 AND shared_placement.container_path=CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
 CROSS JOIN source_rust_module_scopes AS scope
  ON scope.blob_id=member.blob_id
 AND scope.ordinal=(SELECT dense.dense_id FROM temp.surface_dense AS dense
                    WHERE dense.blob_id=scope.blob_id AND dense.id_space=7
                     AND dense.surface_ordinal=shared_placement.scope_surface_ordinal)
 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
  INDEXED BY rust_resolution_unit_summary_import_routes_binder
  ON route.summary_id=source.summary_id AND route.member_ordinal=source.member_ordinal
 AND route.module_path=source.module_path
 /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
 AND route.binder_scope=scope.resolution_scope AND route.namespace=?3
 AND route.bound_name=targets.name
 AND (route.target_unit_key=owner.unit_key OR EXISTS(
  -- Rust-only derived-from blob until #11183 M3 converts Rust child rows.
  SELECT 1 FROM main.source_import_segments AS local_root
  WHERE local_root.blob_id=member.blob_id AND local_root.import_id=route.import_id
   AND local_root.ordinal=0 AND local_root.segment IN ('crate','self','super'))
 OR EXISTS(SELECT 1 FROM main.resolution_unit_summary_imports AS shared_import

  WHERE shared_import.summary_id=source.summary_id
   AND shared_import.member_ordinal=(SELECT min(shared_member.member_ordinal)
    FROM main.resolution_unit_summary_members AS shared_member
     INDEXED BY resolution_unit_summary_members_blob
    WHERE shared_member.summary_id=member.summary_id
     AND shared_member.blob_id=member.blob_id)
   AND shared_import.import_surface_ordinal=(SELECT import_surface.surface_ordinal
    FROM temp.surface_dense AS import_surface
    WHERE import_surface.blob_id=member.blob_id AND import_surface.id_space=4
     AND import_surface.dense_id=route.import_id)))
 CROSS JOIN selected_rust_unit_summaries AS dependency
  ON dependency.unit_key=route.target_unit_key
 -- A row that binds a crate's root (`use dep as alias;`, target `crate`/`self`,
 -- `rust_crate_import_bindings.sql`) ends the walk with no export row to
 -- check visibility against, so the requester must see the import itself: a
 -- public one travels as a re-export route instead.
 WHERE (targets.followed=1 AND route.target_name<>'self')
    OR (targets.summary_id=?5 AND (?6=targets.module_path OR substr(?6,1,length(targets.module_path)+2)=targets.module_path || '::'))
 UNION
 -- A private unresolved import still has a rooted source occurrence. Follow
 -- each covered endpoint to the selected target inventory.
 SELECT dependency.summary_id, route.target_module_path, route.target_name, 1
 FROM targets
 CROSS JOIN temp.selected_rust_unit_summaries AS owner
  ON owner.summary_id=targets.summary_id
 CROSS JOIN main.rust_resolution_unit_summary_gaps AS gap
  ON gap.summary_id=owner.summary_id AND gap.gap_kind='unresolved_import'
 AND gap.subject=targets.module_path || '::' || targets.name
 CROSS JOIN temp.rust_unit_summary_placements AS source
  ON source.summary_id=owner.summary_id AND source.module_path=targets.module_path
 CROSS JOIN main.resolution_unit_summary_placements AS placed
  ON placed.summary_id=source.summary_id AND placed.member_ordinal=source.member_ordinal
 AND placed.container_path=CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
 CROSS JOIN temp.selected_unit_member_blobs AS attachment
  ON attachment.summary_id=source.summary_id AND attachment.member_ordinal=source.member_ordinal
 CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.storage_language='rust' AND mount.persisted_relative_path=attachment.rel_path
 AND mount.blob_id=attachment.blob_id
 CROSS JOIN main.source_rust_module_scopes AS scope
  ON scope.blob_id=attachment.blob_id
 AND scope.ordinal=(SELECT dense.dense_id FROM temp.surface_dense AS dense
                     WHERE dense.blob_id=attachment.blob_id AND dense.id_space=7
                       AND dense.surface_ordinal=placed.scope_surface_ordinal)
 CROSS JOIN root_coverage AS coverage
 CROSS JOIN main.rust_placement_root_route_selections AS selection
  ON selection.workspace_id=coverage.workspace_id AND selection.lang='rust'
 AND selection.generation=coverage.generation AND selection.unit_key=owner.unit_key
 AND selection.rel_path=attachment.rel_path AND selection.summary_id=source.summary_id AND selection.blob_id=attachment.blob_id
 AND selection.valid_from<=coverage.revision
 AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
 CROSS JOIN main.rust_placement_root_route_seals AS seal
  ON seal.summary_id=source.summary_id AND seal.rel_path=attachment.rel_path
 AND seal.blob_id=attachment.blob_id AND seal.authority_digest=selection.product_digest
 AND seal.derivation_identity=coverage.derivation_identity
 CROSS JOIN main.source_rust_import_targets AS imported
  ON imported.blob_id=scope.blob_id AND imported.native_scope=scope.resolution_scope
 AND imported.bound_name=targets.name AND imported.is_glob=0
 CROSS JOIN main.resolution_rust_reference_contexts AS reference
  ON reference.blob_id=imported.blob_id AND reference.source_occurrence=imported.target_occurrence_id
 CROSS JOIN main.resolution_semantic_sites AS bridge
  ON bridge.blob_id=reference.blob_id AND bridge.source_site=reference.source_site
 AND bridge.semantic_key=reference.semantic_key
 CROSS JOIN main.rust_placement_root_routes AS route INDEXED BY rust_placement_root_routes_point
  ON route.summary_id=seal.summary_id AND route.rel_path=seal.rel_path
 AND route.blob_id=seal.blob_id AND route.authority_digest=seal.authority_digest
 AND route.member_ordinal=source.member_ordinal
 AND route.reference_source_site=bridge.source_site AND route.module_path=source.module_path
 CROSS JOIN temp.selected_rust_unit_summaries AS dependency
  ON dependency.unit_key=route.target_unit_key
 WHERE targets.followed=1 OR (targets.summary_id=?5
   AND (?6=targets.module_path OR substr(?6,1,length(targets.module_path)+2)=targets.module_path || '::'))
 UNION
 -- A module's own glob imports bind names in that module and in the modules
 -- it declares, whether or not the glob re-exports them.
 -- The summary glob-reexport relation carries only the non-private globs, so a
 -- private `use crate::*;` was invisible here and a name it binds looked like
 -- a route that left the workspace. The binding is private to the module that
 -- writes it, and a private binding is in scope in that module's descendants:
 -- `use crate::ops::*;` in `crate::mapping` is what `use super::*;` in
 -- `crate::mapping::test` re-exposes, and no export row records it. The
 -- named-import arm above already states that rule with the same predicate.
 -- The requesting module `?6` decides it, so a module the walk merely stepped
 -- into still contributes nothing.
 SELECT dependency.summary_id, glob.target_module_path, targets.name, 1
 FROM targets
 CROSS JOIN selected_rust_unit_summaries AS owner ON owner.summary_id=targets.summary_id
 CROSS JOIN temp.rust_unit_summary_placements AS source
  ON source.summary_id=owner.summary_id AND source.module_path=targets.module_path
 AND shared_placement.scope_surface_ordinal IS NOT NULL
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=source.summary_id AND member.member_ordinal=source.member_ordinal
 CROSS JOIN main.resolution_unit_summary_placements AS shared_placement
  INDEXED BY resolution_unit_summary_placements_member
  ON shared_placement.summary_id=source.summary_id
 AND shared_placement.member_ordinal=source.member_ordinal
 AND shared_placement.container_path=CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
 CROSS JOIN source_rust_module_scopes AS scope
  ON scope.blob_id=member.blob_id
 AND scope.ordinal=(SELECT dense.dense_id FROM temp.surface_dense AS dense
                    WHERE dense.blob_id=scope.blob_id AND dense.id_space=7
                     AND dense.surface_ordinal=shared_placement.scope_surface_ordinal)
 CROSS JOIN main.rust_resolution_unit_summary_glob_imports AS glob
  ON glob.summary_id=source.summary_id AND glob.member_ordinal=source.member_ordinal
 AND glob.module_path=source.module_path
 /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
 AND glob.binder_scope=scope.resolution_scope
 CROSS JOIN selected_rust_unit_summaries AS dependency
  ON dependency.unit_key=glob.target_unit_key
 WHERE targets.summary_id=?5
  AND (?6=targets.module_path OR substr(?6,1,length(targets.module_path)+2)=targets.module_path || '::')
  -- A glob import is the weakest binder Rust has. An item the globbing
  -- module declares, and a name it imports by spelling, both shadow it, in
  -- that module -- not in the module asking. The shadow belongs to
  -- `targets.module_path`, the module that wrote the glob;
  -- `rust_crate_export_fixpoint.sql` states the same rule for the rows it
  -- derives, with the same `is_glob = 0` test.
  --
  -- The spelled half reuses `scope`, which is this module's own scope and is
  -- already what restricts the glob itself. That is what carries the binder
  -- scope: a `use` written inside a function has its own binder scope, shadows
  -- only within it, and does not match here. `data/src/dim/tree.rs` holds a
  -- function-local `use super::super::sym::SymbolValues;` while the module
  -- globs `sym::*`, and both the glob route and the local binding are right.
  AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_exports_surface AS declared
                 WHERE declared.summary_id=owner.summary_id
                   AND declared.module_path=targets.module_path
                   AND declared.namespace=?3 AND declared.name=targets.name
                   AND declared.origin IN ('declaration','reexport'))
  AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_import_routes AS spelled
                  INDEXED BY rust_resolution_unit_summary_import_routes_binder
                 WHERE spelled.summary_id=source.summary_id
                   AND spelled.member_ordinal=source.member_ordinal
                   AND spelled.module_path=source.module_path
                   /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
                   AND spelled.binder_scope=scope.resolution_scope
                   AND spelled.namespace=?3 AND spelled.bound_name=targets.name)
 UNION
 -- `#[macro_use] extern crate rocket;` is written at the crate root and binds
 -- the macros it imports for every module of the crate. That scope is the
 -- crate, not a lexical module: a `routes![..]` written in one file names a
 -- macro another file imported, and no module walk connects the two. A macro
 -- lookup that started in a module of the requesting crate therefore continues
 -- at that crate's root, which is where the import row is. Only the macro
 -- namespace continues: `#[macro_use]` imports macros, so a value or type name
 -- gets no crate-wide scope from it.
 SELECT targets.summary_id, 'crate', targets.name, 1
 FROM targets
 WHERE ?3='macro' AND targets.followed=0 AND targets.summary_id=?5
   AND targets.module_path<>'crate'
)
